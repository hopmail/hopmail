//! An account's mail, and how writes change it.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;

use async_trait::async_trait;

use super::{Account, MemorySession};
use crate::{
    Applied, Commit, Contents, Counts, DeliveryFacts, Error, Filter, IdChanges, Keyword, Listing,
    Mail, MailChange, MailChanges, MailWrite, Mailbox, MailboxId, MailboxUpdate, Mailboxes,
    Message, MessageId, MessageUpdate, NewMailbox, NewMessage, ObjectId, OnRefusal, Outcome,
    Parsed, Place, Placed, Protocol, Query, QueryAnswer, Refusal, RemovedUid, Result, Role,
    Snippet, State, Summary, Thread, ThreadId, Time, Uid, UidValidity, Written,
};

/// A message, with what was read in it and what its edge said.
#[derive(Clone)]
pub(super) struct Stored {
    pub(super) message: Message,
    pub(super) parsed: Arc<Parsed>,
    facts: Option<Arc<DeliveryFacts>>,
}

/// What a commit did to one thing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Event {
    Created,
    Updated,
    Destroyed,
}

/// What one commit changed, in order.
#[derive(Clone, Default)]
struct Log {
    commit: Commit,
    mailboxes: Vec<(MailboxId, Event)>,
    counts: BTreeSet<MailboxId>,
    messages: Vec<(MessageId, Event)>,
    threads: Vec<(ThreadId, Event)>,
    removed: Vec<RemovedUid>,
}

impl Log {
    fn is_empty(&self) -> bool {
        self.mailboxes.is_empty() && self.messages.is_empty()
    }
}

/// Each thing once, by what became of it in the end.
fn collapse<T: Ord + Copy>(events: impl Iterator<Item = (T, Event)>) -> IdChanges<T> {
    let mut all: BTreeMap<T, (Event, Event)> = BTreeMap::new();
    for (id, event) in events {
        let (_, last) = all.entry(id).or_insert((event, event));
        *last = event;
    }
    let mut changes = IdChanges::default();
    for (id, (first, last)) in all {
        match (first, last) {
            (Event::Created, Event::Destroyed) => {}
            (Event::Created, _) => changes.created.push(id),
            (_, Event::Destroyed) => changes.destroyed.push(id),
            _ => changes.updated.push(id),
        }
    }
    changes
}

#[derive(Clone)]
pub(super) struct MailState {
    mailboxes: BTreeMap<MailboxId, Mailbox>,
    pub(super) messages: BTreeMap<MessageId, Stored>,
    /// Every id there ever was: none is used twice.
    used: BTreeSet<[u8; 16]>,
    next_validity: NonZeroU32,
    /// The changes of every commit after `forgotten`.
    log: Vec<Log>,
    forgotten: Commit,
}

impl MailState {
    /// A new account's: a mailbox for each role, all made by `commit`.
    pub(super) fn new(commit: Commit) -> Self {
        let mut mail = Self {
            mailboxes: BTreeMap::new(),
            messages: BTreeMap::new(),
            used: BTreeSet::new(),
            next_validity: NonZeroU32::MIN,
            log: Vec::new(),
            forgotten: Commit::ZERO,
        };
        let mut log = Log {
            commit,
            ..Log::default()
        };
        for (order, role) in (0..).zip(Role::ALL) {
            if let Ok(name) = format!("{role:?}").parse() {
                let mut new = NewMailbox::new(name);
                new.role = Some(role);
                new.sort_order = order;
                let made = mail.create_mailbox(&new, &mut log);
                debug_assert!(made.is_ok());
            }
        }
        mail.log.push(log);
        mail
    }

    pub(super) fn forget(&mut self, until: Commit) {
        self.log.clear();
        self.forgotten = until;
    }

    fn with_role(&self, role: Role) -> Option<MailboxId> {
        let found = self.mailboxes.values().find(|m| m.role == Some(role));
        found.map(|m| m.id)
    }

    fn members(&self, mailbox: MailboxId) -> impl Iterator<Item = (Place, &Message)> {
        let all = self.messages.values();
        all.filter_map(move |m| Some((*m.message.places.get(&mailbox)?, &m.message)))
    }

    /// The thread's messages, in the order they arrived.
    pub(super) fn thread(&self, id: ThreadId) -> Vec<&Message> {
        let all = self.messages.values().map(|m| &m.message);
        let mut found: Vec<_> = all.filter(|m| m.thread == id).collect();
        found.sort_by_key(|m| (m.received, m.id));
        found
    }

    fn mailbox(&self, id: MailboxId) -> Option<Mailbox> {
        let unread = |m: &Message| !m.has(Keyword::SEEN) && !m.has(Keyword::DRAFT);
        let trash = self.with_role(Role::Trash);
        // For the unread threads: the trash is a world of its own.
        let same_side = |m: &Message| {
            let mut places = m.places.iter().filter(|(_, p)| !p.deleted);
            if Some(id) == trash {
                places.any(|(b, _)| *b == id)
            } else {
                places.any(|(b, _)| Some(*b) != trash)
            }
        };
        let mut counts = Counts::default();
        let mut threads = BTreeSet::new();
        for (place, message) in self.members(id) {
            counts.messages += 1;
            counts.size += message.size;
            counts.deleted += u64::from(place.deleted);
            counts.unseen += u64::from(!message.has(Keyword::SEEN));
            if !place.deleted {
                counts.emails += 1;
                counts.unread_emails += u64::from(unread(message));
                threads.insert(message.thread);
            }
        }
        counts.threads = threads.len() as u64;
        let unread_thread =
            |t: &ThreadId| self.thread(*t).iter().any(|m| unread(m) && same_side(m));
        counts.unread_threads = threads.iter().filter(|t| unread_thread(t)).count() as u64;
        Some(Mailbox {
            counts,
            ..self.mailboxes.get(&id)?.clone()
        })
    }

    /// The thread a message with these keys joins: the oldest that shares an id and the subject.
    fn thread_for(&self, parsed: &Parsed) -> ThreadId {
        let shares = |m: &&Stored| {
            let theirs = &m.parsed.thread;
            theirs.subject == parsed.thread.subject
                && theirs.ids.iter().any(|id| parsed.thread.ids.contains(id))
        };
        let related = self.messages.values().filter(shares);
        related
            .min_by_key(|m| (m.message.received, m.message.id))
            .map_or_else(ThreadId::random, |m| m.message.thread)
    }

    /// Logs every mailbox the thread is in. An unread message counts in all of them, so a change to
    /// one message can change the counts of a mailbox it isn't in. Call it with the thread as it
    /// was and as it is.
    fn log_counts(&self, thread: ThreadId, log: &mut Log) {
        for message in self.thread(thread) {
            log.counts.extend(message.places.keys());
        }
    }

    fn place(&mut self, mailbox: MailboxId) -> Option<Place> {
        let mailbox = self.mailboxes.get_mut(&mailbox)?;
        let uid = mailbox.next_uid;
        mailbox.next_uid = Uid(uid.0.saturating_add(1));
        Some(Place {
            uid,
            deleted: false,
        })
    }

    pub(super) fn deliver(
        &mut self,
        commit: Commit,
        object: ObjectId,
        size: u64,
        parsed: Parsed,
        facts: DeliveryFacts,
        junk: bool,
    ) {
        // Junk may have been removed. The inbox is always there.
        let role = if junk { Role::Junk } else { Role::Inbox };
        let mailbox = self.with_role(role).or(self.with_role(Role::Inbox));
        let Some(mailbox) = mailbox else { return };
        let mut log = Log {
            commit,
            ..Log::default()
        };
        let new = NewMessage::new(object, mailbox);
        let added = self.add(
            &new,
            size,
            Arc::new(parsed),
            Some(Arc::new(facts)),
            &mut log,
        );
        debug_assert!(added.is_ok());
        self.log.push(log);
    }

    fn add(
        &mut self,
        new: &NewMessage,
        size: u64,
        parsed: Arc<Parsed>,
        facts: Option<Arc<DeliveryFacts>>,
        log: &mut Log,
    ) -> Result<Applied, Refusal> {
        if new.mailboxes.is_empty() {
            return Err(Refusal::NoMailbox);
        }
        if !new.mailboxes.iter().all(|m| self.mailboxes.contains_key(m)) {
            return Err(Refusal::NoSuchMailbox);
        }
        if !self.used.insert(new.id.to_bytes()) {
            return Err(Refusal::AlreadyExists);
        }
        let thread = self.thread_for(&parsed);
        let event = if self.thread(thread).is_empty() {
            Event::Created
        } else {
            Event::Updated
        };
        let mut places = BTreeMap::new();
        for &mailbox in &new.mailboxes {
            places.extend(self.place(mailbox).map(|place| (mailbox, place)));
        }
        let message = Message {
            id: new.id,
            thread,
            object: new.object,
            size,
            received: new.received.unwrap_or_else(Time::now),
            places,
            keywords: new.keywords.clone(),
            parsed: !matches!(parsed.outcome, Outcome::Failed(_)),
            modified: log.commit,
        };
        log.messages.push((new.id, Event::Created));
        log.threads.push((thread, event));
        let stored = Stored {
            message: message.clone(),
            parsed,
            facts,
        };
        self.messages.insert(new.id, stored);
        self.log_counts(thread, log);
        Ok(Applied::Message(Box::new(message)))
    }

    /// Whether another mailbox stands in the way of this name, parent or role.
    fn check_mailbox(&self, want: &Mailbox) -> Result<(), Refusal> {
        let mut above = want.parent;
        while let Some(id) = above {
            if id == want.id {
                return Err(Refusal::Loop);
            }
            above = self
                .mailboxes
                .get(&id)
                .ok_or(Refusal::NoSuchMailbox)?
                .parent;
        }
        let inbox = want.role == Some(Role::Inbox);
        if !inbox && want.parent.is_none() && want.name.as_str().eq_ignore_ascii_case("inbox") {
            return Err(Refusal::AlreadyExists);
        }
        let mut others = self.mailboxes.values().filter(|m| m.id != want.id);
        let clash = others.any(|m| {
            (m.parent == want.parent && m.name == want.name)
                || (want.role.is_some() && m.role == want.role)
        });
        if clash {
            return Err(Refusal::AlreadyExists);
        }
        Ok(())
    }

    fn create_mailbox(&mut self, new: &NewMailbox, log: &mut Log) -> Result<Applied, Refusal> {
        let mailbox = Mailbox {
            id: new.id,
            name: new.name.clone(),
            parent: new.parent,
            role: new.role,
            subscribed: new.subscribed,
            sort_order: new.sort_order,
            uid_validity: UidValidity(self.next_validity),
            next_uid: Uid::FIRST,
            modified: log.commit,
            counts: Counts::default(),
        };
        self.check_mailbox(&mailbox)?;
        if !self.used.insert(new.id.to_bytes()) {
            return Err(Refusal::AlreadyExists);
        }
        self.next_validity = self.next_validity.saturating_add(1);
        log.mailboxes.push((new.id, Event::Created));
        self.mailboxes.insert(new.id, mailbox.clone());
        Ok(Applied::Mailbox(Box::new(mailbox)))
    }

    fn update_mailbox(&mut self, to: &MailboxUpdate, log: &mut Log) -> Result<Applied, Refusal> {
        let old = self.mailboxes.get(&to.id).ok_or(Refusal::NotFound)?;
        let mut new = old.clone();
        if let Some(name) = &to.name {
            new.name = name.clone();
        }
        new.parent = to.parent.unwrap_or(new.parent);
        new.role = to.role.unwrap_or(new.role);
        new.subscribed = to.subscribed.unwrap_or(new.subscribed);
        new.sort_order = to.sort_order.unwrap_or(new.sort_order);
        if old.role == Some(Role::Inbox) && (new.role != old.role || new.parent.is_some()) {
            return Err(Refusal::Inbox);
        }
        if new != *old {
            self.check_mailbox(&new)?;
            if (new.role == Some(Role::Trash)) != (old.role == Some(Role::Trash)) {
                // The trash's unread threads count apart, so this can change any mailbox's.
                log.counts.extend(self.mailboxes.keys());
            }
            new.modified = log.commit;
            log.mailboxes.push((to.id, Event::Updated));
            self.mailboxes.insert(to.id, new);
        }
        let now = self.mailbox(to.id).ok_or(Refusal::NotFound)?;
        Ok(Applied::Mailbox(Box::new(now)))
    }

    fn remove_mailbox(
        &mut self,
        id: MailboxId,
        contents: Contents,
        log: &mut Log,
    ) -> Result<Applied, Refusal> {
        let mailbox = self.mailboxes.get(&id).ok_or(Refusal::NotFound)?;
        if mailbox.role == Some(Role::Inbox) {
            return Err(Refusal::Inbox);
        }
        if self.mailboxes.values().any(|m| m.parent == Some(id)) {
            return Err(Refusal::HasChildren);
        }
        let members: Vec<_> = self.members(id).map(|(_, m)| m.id).collect();
        if contents == Contents::Refuse && !members.is_empty() {
            return Err(Refusal::NotEmpty);
        }
        for message in members {
            self.take_out(message, id, log)?;
        }
        log.mailboxes.push((id, Event::Destroyed));
        self.mailboxes.remove(&id);
        Ok(Applied::Removed)
    }

    fn update_message(&mut self, to: &MessageUpdate, log: &mut Log) -> Result<Applied, Refusal> {
        let old = self.messages.get(&to.id).ok_or(Refusal::NotFound)?;
        let old = old.message.clone();
        let before: BTreeSet<_> = old.places.keys().copied().collect();
        let after = to.mailboxes.apply(&before);
        if after.is_empty() {
            return Err(Refusal::NoMailbox);
        }
        if !after.iter().all(|m| self.mailboxes.contains_key(m)) {
            return Err(Refusal::NoSuchMailbox);
        }
        if to
            .deleted
            .is_some_and(|(mailbox, _)| !after.contains(&mailbox))
        {
            return Err(Refusal::NotFound);
        }
        let mut new = old.clone();
        new.keywords = to.keywords.apply(&old.keywords);
        for mailbox in before.difference(&after) {
            if let Some(place) = new.places.remove(mailbox) {
                log.removed.push(RemovedUid {
                    mailbox: *mailbox,
                    uid: place.uid,
                    commit: log.commit,
                });
            }
        }
        for &mailbox in after.difference(&before) {
            let place = self.place(mailbox);
            new.places.extend(place.map(|place| (mailbox, place)));
        }
        if let Some((mailbox, deleted)) = to.deleted
            && let Some(place) = new.places.get_mut(&mailbox)
        {
            place.deleted = deleted;
        }
        if new != old {
            new.modified = log.commit;
            log.messages.push((to.id, Event::Updated));
            self.log_counts(old.thread, log);
            if let Some(stored) = self.messages.get_mut(&to.id) {
                stored.message = new.clone();
            }
            self.log_counts(old.thread, log);
        }
        Ok(Applied::Message(Box::new(new)))
    }

    fn take_out(
        &mut self,
        id: MessageId,
        mailbox: MailboxId,
        log: &mut Log,
    ) -> Result<Applied, Refusal> {
        let message = &self.messages.get(&id).ok_or(Refusal::NotFound)?.message;
        if !message.places.contains_key(&mailbox) {
            return Err(Refusal::NotFound);
        }
        if message.places.len() == 1 {
            return self.remove_message(id, log);
        }
        // The mailboxes the thread is in afterwards are among these.
        self.log_counts(message.thread, log);
        let stored = self.messages.get_mut(&id).ok_or(Refusal::NotFound)?;
        let message = &mut stored.message;
        let uid = message
            .places
            .remove(&mailbox)
            .ok_or(Refusal::NotFound)?
            .uid;
        message.modified = log.commit;
        log.messages.push((id, Event::Updated));
        log.removed.push(RemovedUid {
            mailbox,
            uid,
            commit: log.commit,
        });
        Ok(Applied::Removed)
    }

    fn remove_message(&mut self, id: MessageId, log: &mut Log) -> Result<Applied, Refusal> {
        let gone = self.messages.remove(&id).ok_or(Refusal::NotFound)?.message;
        log.counts.extend(gone.places.keys());
        self.log_counts(gone.thread, log);
        for (&mailbox, place) in &gone.places {
            log.removed.push(RemovedUid {
                mailbox,
                uid: place.uid,
                commit: log.commit,
            });
        }
        log.messages.push((id, Event::Destroyed));
        let left = !self.thread(gone.thread).is_empty();
        let event = if left {
            Event::Updated
        } else {
            Event::Destroyed
        };
        log.threads.push((gone.thread, event));
        Ok(Applied::Removed)
    }

    /// Makes one change, or refuses it and changes nothing. `found` is what the write began with.
    fn apply(
        &mut self,
        change: &MailChange,
        found: &Self,
        new: &BTreeMap<ObjectId, (u64, Arc<Parsed>)>,
        log: &mut Log,
    ) -> Result<Applied, Refusal> {
        let mailbox_modified = |id| found.mailboxes.get(&id).map(|m| m.modified);
        let message_modified = |id| found.messages.get(&id).map(|m| m.message.modified);
        let check = |modified: Option<Commit>, since: Option<Commit>| match (modified, since) {
            (Some(modified), Some(since)) if modified > since => Err(Refusal::Changed),
            _ => Ok(()),
        };
        match change {
            MailChange::CreateMailbox(new) => self.create_mailbox(new, log),
            MailChange::UpdateMailbox(to) => {
                check(mailbox_modified(to.id), to.unchanged_since)?;
                self.update_mailbox(to, log)
            }
            MailChange::RemoveMailbox {
                mailbox,
                contents,
                unchanged_since,
            } => {
                check(mailbox_modified(*mailbox), *unchanged_since)?;
                self.remove_mailbox(*mailbox, *contents, log)
            }
            MailChange::AddMessage(message) => {
                let (size, parsed) = new.get(&message.object).ok_or(Refusal::NoSuchObject)?;
                self.add(message, *size, parsed.clone(), None, log)
            }
            MailChange::UpdateMessage(to) => {
                check(message_modified(to.id), to.unchanged_since)?;
                self.update_message(to, log)
            }
            MailChange::TakeOut {
                message,
                mailbox,
                unchanged_since,
            } => {
                check(message_modified(*message), *unchanged_since)?;
                self.take_out(*message, *mailbox, log)
            }
            MailChange::RemoveMessage {
                message,
                unchanged_since,
            } => {
                check(message_modified(*message), *unchanged_since)?;
                self.remove_message(*message, log)
            }
        }
    }

    fn changes(&self, since: State, now: State, limit: Option<usize>) -> Result<MailChanges> {
        if since.incarnation != now.incarnation
            || since.commit > now.commit
            || since.commit < self.forgotten
        {
            return Err(Error::CannotCalculate);
        }
        let gather = |logs: &[Log], to: Commit| {
            let mailboxes = collapse(logs.iter().flat_map(|l| l.mailboxes.iter().copied()));
            let listed = logs.iter().flat_map(|l| &l.mailboxes);
            let listed: BTreeSet<_> = listed.map(|(id, _)| *id).collect();
            let counts: BTreeSet<_> = logs.iter().flat_map(|l| l.counts.iter().copied()).collect();
            MailChanges {
                state: State { commit: to, ..now },
                more: to < now.commit,
                mailboxes,
                counts: counts.difference(&listed).copied().collect(),
                messages: collapse(logs.iter().flat_map(|l| l.messages.iter().copied())),
                threads: collapse(logs.iter().flat_map(|l| l.threads.iter().copied())),
                removed_uids: logs
                    .iter()
                    .flat_map(|l| l.removed.iter().copied())
                    .collect(),
            }
        };
        let from = self.log.partition_point(|l| l.commit <= since.commit);
        let logs = &self.log[from..];
        let all = gather(logs, now.commit);
        let limit = limit.unwrap_or(usize::MAX);
        let fits = |c: &MailChanges| {
            c.mailboxes.len() <= limit
                && c.counts.len() <= limit
                && c.messages.len() <= limit
                && c.threads.len() <= limit
        };
        if fits(&all) || logs.len() <= 1 {
            return Ok(all);
        }
        let mut page = gather(&logs[..1], logs[0].commit);
        for n in 2..logs.len() {
            let next = gather(&logs[..n], logs[n - 1].commit);
            if !fits(&next) {
                break;
            }
            page = next;
        }
        Ok(page)
    }
}

impl Account {
    fn write(
        &mut self,
        write: &MailWrite,
        found: State,
        new: &BTreeMap<ObjectId, (u64, Arc<Parsed>)>,
    ) -> Result<Written> {
        if let Some(first) = self.writes.get(&write.id) {
            return Ok(first.clone());
        }
        if write.if_state.is_some_and(|state| state != found) {
            return Err(Error::Stale);
        }
        let mut log = Log {
            commit: found.commit.next(),
            ..Log::default()
        };
        let mut next = self.mail.clone();
        let mut answers: Vec<_> = write
            .changes
            .iter()
            .map(|change| next.apply(change, &self.mail, new, &mut log))
            .collect();
        if write.on_refusal == OnRefusal::MakeNone && answers.iter().any(Result::is_err) {
            for answer in &mut answers {
                if answer.is_ok() {
                    *answer = Err(Refusal::Abandoned);
                }
            }
            log = Log::default();
        }
        if log.is_empty() {
            return Ok(Written {
                state: found,
                answers,
            });
        }
        let commit = log.commit;
        next.log.push(log);
        // A delivered object goes with the last message it was the bytes of. An uploaded one stays:
        // it's promised for a day, and nothing here lives that long.
        let objects = |mail: &MailState| -> BTreeSet<_> {
            mail.messages.values().map(|m| m.message.object).collect()
        };
        let uploaded: BTreeSet<_> = self.uploads.values().map(|info| info.id).collect();
        for gone in objects(&self.mail).difference(&objects(&next)) {
            if !uploaded.contains(gone) {
                self.objects.remove(gone);
            }
        }
        self.mail = next;
        self.commit.send_replace(commit);
        let written = Written {
            state: State { commit, ..found },
            answers,
        };
        self.writes.insert(write.id, written.clone());
        Ok(written)
    }
}

#[async_trait]
impl Mail for MemorySession {
    async fn mailboxes(&self) -> Result<Mailboxes> {
        self.with(|account, state| {
            let mail = &account.mail;
            let mailboxes = mail.mailboxes.keys().filter_map(|id| mail.mailbox(*id));
            Ok(Mailboxes {
                state,
                mailboxes: mailboxes.collect(),
            })
        })
    }

    async fn list(&self, mailbox: MailboxId, after: Option<Uid>, limit: usize) -> Result<Listing> {
        self.with(|account, state| {
            if !account.mail.mailboxes.contains_key(&mailbox) {
                return Err(Error::NotFound);
            }
            let members = account.mail.members(mailbox);
            let mut messages: Vec<_> = members
                .filter(|(place, _)| Some(place.uid) > after)
                .map(|(place, message)| Placed {
                    uid: place.uid,
                    deleted: place.deleted,
                    message: message.id,
                    keywords: message.keywords.clone(),
                    modified: message.modified,
                })
                .collect();
            messages.sort_by_key(|m| m.uid);
            let more = messages.len() > limit;
            messages.truncate(limit);
            Ok(Listing {
                state,
                messages,
                more,
            })
        })
    }

    async fn messages(&self, ids: &[MessageId]) -> Result<Vec<Option<Message>>> {
        self.with(|account, _| {
            let get = |id| account.mail.messages.get(id).map(|m| m.message.clone());
            Ok(ids.iter().map(get).collect())
        })
    }

    async fn summaries(&self, ids: &[MessageId]) -> Result<Vec<Option<Summary>>> {
        self.with(|account, _| {
            let get = |id| {
                account
                    .mail
                    .messages
                    .get(id)
                    .map(|m| m.parsed.summary.clone())
            };
            Ok(ids.iter().map(get).collect())
        })
    }

    async fn threads(&self, ids: &[ThreadId]) -> Result<Vec<Option<Thread>>> {
        self.with(|account, _| {
            let get = |id: &ThreadId| {
                let messages: Vec<_> = account.mail.thread(*id).iter().map(|m| m.id).collect();
                (!messages.is_empty()).then_some(Thread { id: *id, messages })
            };
            Ok(ids.iter().map(get).collect())
        })
    }

    async fn holding(&self, objects: &[ObjectId]) -> Result<Vec<Vec<MessageId>>> {
        self.with(|account, _| {
            let holding = |object: &ObjectId| {
                let all = account.mail.messages.values().map(|m| &m.message);
                all.filter(|m| m.object == *object).map(|m| m.id).collect()
            };
            Ok(objects.iter().map(holding).collect())
        })
    }

    async fn delivery(&self, message: MessageId) -> Result<Option<DeliveryFacts>> {
        self.with(|account, _| {
            let stored = account.mail.messages.get(&message).ok_or(Error::NotFound)?;
            Ok(stored.facts.as_deref().cloned())
        })
    }

    async fn changes(&self, since: State, limit: Option<usize>) -> Result<MailChanges> {
        self.with(|account, state| account.mail.changes(since, state, limit))
    }

    async fn query(&self, query: &Query) -> Result<QueryAnswer> {
        query.filter.check()?;
        let words = super::search::words(&query.filter, &*self.parser).await;
        self.with(|account, state| super::search::query(account, state, query, &words))
    }

    async fn snippets(
        &self,
        filter: &Filter,
        messages: &[MessageId],
    ) -> Result<Vec<Option<Snippet>>> {
        filter.check()?;
        let words = super::search::words(filter, &*self.parser).await;
        self.with(|account, _| {
            let get = |id| {
                let stored = account.mail.messages.get(id)?;
                Some(super::search::snippet(&stored.parsed, filter, &words))
            };
            Ok(messages.iter().map(get).collect())
        })
    }

    async fn write(&self, write: &MailWrite) -> Result<Written> {
        // Parsing takes a while, so it's done before anything is locked.
        let mut new = BTreeMap::new();
        for change in &write.changes {
            if let MailChange::AddMessage(message) = change
                && let Ok(bytes) = self.object(message.object)
            {
                let size = bytes.len() as u64;
                let parsed = Arc::new(self.parser.parse(bytes).await);
                new.insert(message.object, (size, parsed));
            }
        }
        self.with(|account, state| {
            debug_assert_eq!(self.protocol, Protocol::Mail);
            new.retain(|object, _| account.objects.contains_key(object));
            account.write(write, state, &new)
        })
    }
}
