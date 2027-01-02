//! Changing messages: adding, copying, moving, removing, and their flags.

use std::ops::Range;

use hopmail_core::secret::SecretVec;
use hopmail_model::{
    Applied, Commit, Filter, Keyword, MailChange, Mailbox, MailboxId, Message, MessageId,
    MessageUpdate, NewMessage, OnRefusal, Refusal, SetChange, Uid,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::Instant;

use crate::command::{AppendTo, Flags, Set, StoreKind};
use crate::conn::Size;
use crate::memory::{FREE, Room};
use crate::pieces::CHUNK;
use crate::reply::{Done, Reply, Stop};
use crate::session::{PAGE, Signed};
use crate::view::{compact, number, take};

/// The most messages changed by one commit.
const BATCH: usize = 5_000;
/// About how many bytes the answer to one write may have. Well below what the store may send: an
/// answer that's refused on its way would be about a commit that was made.
const ANSWER: usize = 4 << 20;
/// How often messages that someone else is changing are tried.
const TRIES: usize = 3;

/// A `STORE`.
pub(crate) struct Store<'a> {
    pub uid: bool,
    pub set: &'a Set,
    pub kind: StoreKind,
    pub silent: bool,
    pub flags: &'a Flags,
    pub unchanged_since: Option<Commit>,
}

impl Store<'_> {
    fn keywords(&self) -> SetChange<Keyword> {
        let given = self.flags.keywords.iter().cloned();
        match self.kind {
            StoreKind::Replace => SetChange::Replace(given.collect()),
            StoreKind::Add => SetChange::add(given),
            StoreKind::Remove => SetChange::remove(given),
        }
    }

    fn deleted(&self) -> Option<bool> {
        match self.kind {
            StoreKind::Replace => Some(self.flags.deleted),
            StoreKind::Add => self.flags.deleted.then_some(true),
            StoreKind::Remove => self.flags.deleted.then_some(false),
        }
    }
}

/// About how long an answer about `message` is.
pub(crate) fn weight(message: &Message) -> usize {
    let keywords = message.keywords.iter().map(|k| k.as_str().len() + 8);
    256 + message.places.len() * 64 + keywords.sum::<usize>()
}

/// A message that's gone although the client gave its number.
pub(crate) fn finish(missing: bool, uid: bool) -> Reply {
    if missing && !uid {
        Reply::no("EXPUNGEISSUED", "Some of them are gone")
    } else {
        Reply::ok("Done")
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Signed<'_, S> {
    /// The first of these messages, as many as one write may change. Each may get `more` bytes longer
    /// by that.
    pub(crate) async fn batch(&self, ids: &[MessageId], more: usize) -> Done<Vec<Option<Message>>> {
        let mut batch = Vec::new();
        let mut room = ANSWER;
        while batch.len() < ids.len().min(BATCH) {
            let page = &ids[batch.len()..];
            for message in self.messages(&page[..page.len().min(PAGE)]).await? {
                let weight = message.as_ref().map_or(0, weight) + more;
                if weight > room && !batch.is_empty() {
                    return Ok(batch);
                }
                room = room.saturating_sub(weight);
                batch.push(message);
            }
        }
        batch.truncate(BATCH);
        Ok(batch)
    }

    pub(crate) async fn store(&mut self, store: &Store<'_>) -> Done {
        if store.unchanged_since.is_some() {
            self.use_condstore();
        }
        let mailbox = self.writable()?.mailbox;
        let mut ranges = self.resolve(store.set, store.uid)?;
        let more = store.flags.keywords.iter().map(|k| k.as_str().len() + 8);
        let more = more.sum();
        let (mut missing, mut modified) = (false, Vec::new());
        loop {
            let places = take(&mut ranges, PAGE);
            if places.is_empty() {
                break;
            }
            let mut rest = &places[..];
            while !rest.is_empty() {
                let ids = self.ids(rest)?;
                let batch = self.batch(&ids, more).await?;
                let (now, later) = rest.split_at(batch.len());
                rest = later;
                let mut here = Vec::with_capacity(now.len());
                let mut changes = Vec::with_capacity(now.len());
                for (at, message) in now.iter().zip(batch) {
                    let Some(message) = message.filter(|m| m.places.contains_key(&mailbox)) else {
                        missing = true;
                        continue;
                    };
                    let mut update = MessageUpdate::new(message.id);
                    update.unchanged_since = store.unchanged_since;
                    update.keywords = store.keywords();
                    update.deleted = store.deleted().map(|deleted| (mailbox, deleted));
                    changes.push(MailChange::UpdateMessage(update));
                    here.push((*at, message.modified));
                }
                if changes.is_empty() {
                    continue;
                }
                let written = self.write(changes, OnRefusal::MakeTheRest).await?;
                for ((at, before), answer) in here.into_iter().zip(written.answers) {
                    match answer {
                        Ok(Applied::Message(message)) => {
                            self.put_stored(at, before, &message, store.silent);
                        }
                        Err(Refusal::Changed) => {
                            let entry = self.view()?.entries[at];
                            modified.push(if store.uid { entry.uid } else { number(at) });
                        }
                        _ => missing = true,
                    }
                }
                self.past(written.state).await?;
                self.conn.flush_some().await?;
            }
        }
        if modified.is_empty() {
            return Ok(finish(missing, store.uid));
        }
        let code = format!("MODIFIED {}", compact(modified));
        let status = if missing && !store.uid { "NO" } else { "OK" };
        Ok(Reply::new(status, code, "Some were changed meanwhile"))
    }

    /// Tells what a message's flags are after the client changed them, as far as it wants to know.
    fn put_stored(&mut self, at: usize, before: Commit, message: &Message, silent: bool) {
        let Some(view) = &mut self.view else { return };
        let uid = view.entries[at].uid;
        // What others did that the client wasn't told of has to be told, silent or not.
        let news = before > view.state.commit && view.told.get(&message.id) != Some(&before);
        view.told.insert(message.id, message.modified);
        if !silent || news {
            self.put_message_flags(at, uid, message);
        } else if self.condstore {
            self.conn.put(format_args!(
                "* {} FETCH (UID {uid} MODSEQ ({}))\r\n",
                number(at),
                message.modified
            ));
        }
    }

    /// The messages at these places.
    pub(crate) fn ids(&self, places: &[usize]) -> Result<Vec<MessageId>, Reply> {
        let entries = &self.view()?.entries;
        Ok(places.iter().map(|at| entries[*at].id).collect())
    }

    pub(crate) async fn copy(&mut self, uid: bool, set: &Set, to: &[u8], take_out: bool) -> Done {
        let from = if take_out {
            self.writable()?
        } else {
            self.view()?
        };
        let from = from.mailbox;
        let mut ranges = self.resolve(set, uid)?;
        let to = self.target(to).await?;
        if take_out && to.id == from {
            return Ok(Reply::no("CANNOT", "They're in that mailbox already"));
        }
        let validity = to.uid_validity.0;
        let (mut missing, mut old, mut new) = (false, Vec::new(), Vec::new());
        // What to take back if not all can be copied: it's all or none (RFC 9051 section 6.4.7).
        let mut added = Vec::new();
        loop {
            let places = take(&mut ranges, BATCH);
            if places.is_empty() {
                break;
            }
            let mut rest = &places[..];
            while !rest.is_empty() {
                let batch = self.batch(&self.ids(rest)?, 64).await;
                let batch = match batch {
                    Ok(batch) => batch,
                    Err(stop) => return Err(self.take_back(added, to.id, stop).await),
                };
                let (now, later) = rest.split_at(batch.len());
                rest = later;
                let before = added.len();
                let mut here = Vec::with_capacity(now.len());
                let mut changes = Vec::with_capacity(now.len());
                for (at, message) in now.iter().zip(batch) {
                    let Some(message) = message.filter(|m| m.places.contains_key(&from)) else {
                        missing = true;
                        continue;
                    };
                    if !take_out && !message.places.contains_key(&to.id) {
                        added.push(message.id);
                    }
                    changes.push(into(message.id, to.id, take_out.then_some(from)));
                    here.push(self.view()?.entries[*at].uid);
                }
                if changes.is_empty() {
                    continue;
                }
                let on_refusal = if take_out {
                    OnRefusal::MakeTheRest
                } else {
                    OnRefusal::MakeNone
                };
                let written = match self.write(changes, on_refusal).await {
                    Ok(written) => written,
                    Err(error) => return Err(self.take_back(added, to.id, error.into()).await),
                };
                let mut refused = None;
                for (uid, answer) in here.into_iter().zip(written.answers) {
                    match answer {
                        Ok(Applied::Message(message)) => {
                            if let Some(place) = message.places.get(&to.id) {
                                old.push(uid);
                                new.push(place.uid.get());
                            }
                        }
                        Ok(_) | Err(Refusal::Abandoned) => {}
                        Err(refusal) => refused = Some(refusal),
                    }
                }
                if let Some(refusal) = refused {
                    if !take_out {
                        // None of this batch was copied.
                        added.truncate(before);
                        return Err(self.take_back(added, to.id, refusal.into()).await);
                    }
                    missing = true;
                    if refusal == Refusal::NoSuchMailbox {
                        self.put_moved(validity, &mut old, &mut new);
                        return Err(refusal.into());
                    }
                }
                if take_out {
                    // Before they're said to be gone (RFC 6851 section 4.3).
                    self.put_moved(validity, &mut old, &mut new);
                }
            }
        }
        let done = finish(missing, uid);
        if old.is_empty() || done.status != "OK" {
            return Ok(done);
        }
        let code = format!("COPYUID {validity} {} {}", compact(old), compact(new));
        Ok(Reply::new("OK", code, "Copied"))
    }

    fn put_moved(
        &mut self,
        validity: std::num::NonZeroU32,
        old: &mut Vec<u32>,
        new: &mut Vec<u32>,
    ) {
        if !old.is_empty() {
            let (old, new) = (compact(old.drain(..)), compact(new.drain(..)));
            self.conn.put(format_args!(
                "* OK [COPYUID {validity} {old} {new}] Moved\r\n"
            ));
        }
    }

    /// Takes copies out again, and gives why.
    async fn take_back(&self, added: Vec<MessageId>, to: MailboxId, why: Stop) -> Stop {
        for ids in added.chunks(BATCH) {
            let changes = ids.iter().map(|id| MailChange::TakeOut {
                message: *id,
                mailbox: to,
                unchanged_since: None,
            });
            if let Err(error) = self.write(changes.collect(), OnRefusal::MakeTheRest).await {
                tracing::warn!(kind = hopmail_core::telemetry::kind::DELIVERY, %error, "copies couldn't be taken back");
                break;
            }
        }
        why
    }

    /// Moves everything in one mailbox to another.
    pub(crate) async fn empty_into(&mut self, from: MailboxId, to: MailboxId) -> Done<()> {
        let mut after = 0;
        loop {
            let page = self.some(from, after).await?;
            let ids: Vec<_> = page.messages.iter().map(|m| m.message).collect();
            after = page.messages.last().map_or(after, |m| m.uid.get());
            let mut rest = &ids[..];
            while !rest.is_empty() {
                let batch = self.batch(rest, 64).await?;
                rest = &rest[batch.len()..];
                let there = batch.into_iter().flatten();
                let there = there.filter(|m| m.places.contains_key(&from));
                let changes: Vec<_> = there.map(|m| into(m.id, to, Some(from))).collect();
                if !changes.is_empty() {
                    self.write(changes, OnRefusal::MakeTheRest).await?;
                }
            }
            if !page.more {
                return Ok(());
            }
        }
    }

    /// Removes what's marked `\Deleted`, of these UIDs or of all. Gives whether there was any.
    async fn remove(&mut self, set: Option<&Set>) -> Done<bool> {
        let mailbox = self.writable()?.mailbox;
        let all: Vec<Range<usize>> = match set {
            Some(set) => self.resolve(set, true)?,
            None => std::iter::once(0..self.view()?.entries.len()).collect(),
        };
        let marked = self.find(&Filter::MarkedDeleted(mailbox), all).await?;
        let mut any = false;
        let mut left = self.ids(&marked)?;
        for _ in 0..TRIES {
            let (mut rest, mut again) = (&left[..], Vec::new());
            while !rest.is_empty() {
                let batch = self.batch(rest, 0).await?;
                rest = &rest[batch.len()..];
                let there = batch.into_iter().flatten();
                // Someone may have thought better of it.
                let there = there.filter(|m| m.places.get(&mailbox).is_some_and(|p| p.deleted));
                let (ids, changes): (Vec<_>, Vec<_>) = there
                    .map(|m| {
                        let change = MailChange::TakeOut {
                            message: m.id,
                            mailbox,
                            unchanged_since: Some(m.modified),
                        };
                        (m.id, change)
                    })
                    .unzip();
                if changes.is_empty() {
                    continue;
                }
                let written = self.write(changes, OnRefusal::MakeTheRest).await?;
                for (id, answer) in ids.into_iter().zip(written.answers) {
                    match answer {
                        Ok(_) => any = true,
                        Err(Refusal::Changed) => again.push(id),
                        Err(_) => {}
                    }
                }
            }
            if again.is_empty() {
                break;
            }
            left = again;
        }
        Ok(any)
    }

    pub(crate) async fn expunge(&mut self, set: Option<&Set>) -> Done {
        self.writable()?;
        // What the client doesn't know of yet may be marked too.
        self.refresh(true).await?;
        let any = self.remove(set).await;
        self.refresh(true).await?;
        if any? && self.condstore {
            let code = format!("HIGHESTMODSEQ {}", self.highest());
            return Ok(Reply::new("OK", code, "Done"));
        }
        Ok(Reply::ok("Done"))
    }

    /// Removes what's marked, without a word about it, and lets go of the mailbox.
    pub(crate) async fn close(&mut self) -> Done {
        let removed = if self.view()?.read_only {
            Ok(false)
        } else {
            self.remove(None).await
        };
        self.leave();
        removed?;
        Ok(Reply::ok("Closed"))
    }

    pub(crate) async fn append(&mut self, append: AppendTo, size: Size) -> Done {
        let settings = &self.imap.settings;
        let (max, most) = (settings.max_command, settings.max_message);
        let ready = async {
            let to = self.append_to(&append, size).await?;
            // While it moves to a larger block it's there twice.
            let all = size.bytes.saturating_mul(2);
            Ok((to, self.share.announced(all, settings.patience).await?))
        };
        let (to, mut room) = match ready.await {
            Ok(ready) => ready,
            Err(stop) => {
                self.conn.skip(size, max, most).await?;
                return Err(stop);
            }
        };
        self.conn.go_ahead(size);
        let bytes = self.receive(size.bytes, &mut room).await?;
        if !self.conn.nothing_more(max).await? {
            return Ok(Reply::bad("One message at a time"));
        }
        let object = self.upload(bytes).await?;
        // What comes now may wait for the client.
        drop(room);
        let mut new = NewMessage::new(object, to.id);
        let flags = append.flags.unwrap_or_default();
        new.keywords = flags.keywords.into_iter().collect();
        new.received = append.received;
        let id = new.id;
        let mut changes = vec![MailChange::AddMessage(new)];
        if flags.deleted {
            let mut update = MessageUpdate::new(id);
            update.deleted = Some((to.id, true));
            changes.push(MailChange::UpdateMessage(update));
        }
        let written = self.write(changes, OnRefusal::MakeNone).await?;
        let mut uid: Option<Uid> = None;
        for answer in written.answers {
            match answer {
                Ok(Applied::Message(message)) => uid = message.places.get(&to.id).map(|p| p.uid),
                Err(refusal) if refusal != Refusal::Abandoned => return Err(refusal.into()),
                _ => {}
            }
        }
        self.refresh(true).await?;
        let Some(uid) = uid else {
            return Ok(Reply::ok("Added"));
        };
        let code = format!("APPENDUID {} {uid}", to.uid_validity.0);
        Ok(Reply::new("OK", code, "Added"))
    }

    /// Takes a message of `size` bytes. Only what has come needs common room, and the block it's in
    /// grows with it, to at most four times that.
    async fn receive(&mut self, size: u64, room: &mut Room<'_>) -> Done<SecretVec> {
        let settings = &self.imap.settings;
        let end = Instant::now() + settings.message_time;
        let (mut bytes, mut block) = (SecretVec::default(), 0);
        while (bytes.len() as u64) < size {
            let have = bytes.len() as u64;
            if have == block {
                block = size.min(block.saturating_mul(4).max(FREE));
                if let Err(stop) = room.more(have + block, settings.patience).await {
                    // The others need the room more than the rest of this is worth.
                    drop(bytes);
                    room.keep(0);
                    let rest = Size {
                        bytes: size - have,
                        waits: false,
                    };
                    let (max, most) = (settings.max_command, settings.max_message);
                    self.conn.allow(end);
                    self.conn.skip(rest, max, most).await?;
                    return Err(stop);
                }
                let mut larger = SecretVec::with_capacity(usize::try_from(block).unwrap_or(0));
                larger.extend_from_slice(&bytes);
                bytes = larger;
            }
            self.conn.allow(end);
            let next = (block - have).min(CHUNK);
            self.conn.take(next, Some(&mut bytes)).await?;
        }
        Ok(bytes)
    }

    /// Where a message goes. Looked at before the message is sent.
    async fn append_to(&self, append: &AppendTo, size: Size) -> Done<Mailbox> {
        if size.bytes > self.imap.settings.max_message {
            return Err(Reply::no("TOOBIG", "The message is too large").into());
        }
        if size.bytes == 0 {
            return Err(Reply::no("CANNOT", "There's no message in it").into());
        }
        if append.flags.is_none() {
            return Err(Reply::no("CANNOT", "That flag can't be kept").into());
        }
        self.target(&append.name).await
    }
}

/// Puts a message in a mailbox, maybe out of another. One that's there already, but marked
/// `\Deleted`, is wanted again.
fn into(message: MessageId, to: MailboxId, from: Option<MailboxId>) -> MailChange {
    let mut update = MessageUpdate::new(message);
    update.mailboxes = SetChange::Patch {
        add: [to].into(),
        remove: from.into_iter().collect(),
    };
    update.deleted = Some((to, false));
    MailChange::UpdateMessage(update)
}
