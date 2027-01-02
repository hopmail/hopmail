//! Working out what a write changes, beside the state it starts from.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;

use hopmail_model::{
    Applied, Commit, Contents, Counts, EdgeName, MailChange, MailWrite, Mailbox, MailboxId,
    MailboxUpdate, Message, MessageId, MessageUpdate, NewMailbox, NewMessage, ObjectId, OnRefusal,
    Place, Protocol, Refusal, Role, ThreadId, Time, Uid, UidValidity,
};

use super::record::{Change, Folder, Letter, Loose, Removal, ThreadKey};
use super::state::{MailState, View};
use crate::object::Commitment;

/// What a message that's to be added is made of.
#[derive(Clone)]
pub(crate) struct New {
    pub commitment: Commitment,
    pub size: u64,
    /// Whether it could be parsed (FLO.4).
    pub parsed: bool,
    pub keys: Vec<ThreadKey>,
    pub edge: Option<(EdgeName, bool)>,
}

/// The state, as some changes would leave it.
///
/// A change is made completely or refused, and one that's refused leaves nothing behind.
pub(crate) struct Draft<'a> {
    state: &'a MailState,
    /// The commit this becomes.
    at: Commit,
    now: Time,
    /// What's different from the state. `None` for what's gone.
    folders: BTreeMap<MailboxId, Option<Folder>>,
    letters: BTreeMap<MessageId, Option<Arc<Letter>>>,
    removal: Removal,
    validity: u32,
}

impl View for Draft<'_> {
    fn mailbox(&self, id: MailboxId) -> Option<&Mailbox> {
        self.folder(id).map(|f| &f.mailbox)
    }

    fn all_mailboxes(&self) -> Vec<&Mailbox> {
        let old = self.state.all_mailboxes().into_iter();
        let old = old.filter(|m| !self.folders.contains_key(&m.id));
        let new = self.folders.values().flatten().map(|f| &f.mailbox);
        old.chain(new).collect()
    }

    fn letter(&self, id: MessageId) -> Option<&Arc<Letter>> {
        match self.letters.get(&id) {
            Some(letter) => letter.as_ref(),
            None => self.state.letter(id),
        }
    }

    fn members(&self, mailbox: MailboxId) -> Vec<&Letter> {
        let old = self.unchanged(self.state.members(mailbox));
        let new = self.changed();
        let new = new.filter(|l| l.message.places.contains_key(&mailbox));
        old.chain(new).collect()
    }

    fn thread(&self, id: ThreadId) -> Vec<&Letter> {
        let old = self.unchanged(self.state.thread(id));
        let new = self.changed().filter(|l| l.message.thread == id);
        let mut all: Vec<_> = old.chain(new).collect();
        all.sort_by_key(|l| (l.message.received, l.message.id));
        all
    }
}

impl<'a> Draft<'a> {
    /// No change yet, to become commit `at`.
    pub fn new(state: &'a MailState, at: Commit, now: Time) -> Self {
        Self {
            state,
            at,
            now,
            folders: BTreeMap::new(),
            letters: BTreeMap::new(),
            removal: Removal {
                at: now,
                ..Removal::default()
            },
            validity: state.validity,
        }
    }

    /// A new account's mailboxes: one for each role.
    pub fn furnish(&mut self) {
        for (order, role) in (0..).zip(Role::ALL) {
            if let Ok(name) = format!("{role:?}").parse() {
                let mut new = NewMailbox::new(name);
                new.role = Some(role);
                new.sort_order = order;
                let made = self.create_mailbox(&new);
                debug_assert!(made.is_ok());
            }
        }
    }

    /// Makes a write's changes, in order, and answers each. `new` has what's to become of the
    /// objects it adds.
    pub fn write(
        &mut self,
        write: &MailWrite,
        new: &BTreeMap<ObjectId, New>,
    ) -> Vec<Result<Applied, Refusal>> {
        let changes = write.changes.iter();
        let mut answers: Vec<_> = changes.map(|change| self.apply(change, new)).collect();
        if write.on_refusal == OnRefusal::MakeNone && answers.iter().any(Result::is_err) {
            for answer in &mut answers {
                if answer.is_ok() {
                    *answer = Err(Refusal::Abandoned);
                }
            }
            *self = Self::new(self.state, self.at, self.now);
        }
        answers
    }

    /// Puts a delivered message where it goes.
    pub fn deliver(&mut self, object: ObjectId, new: &New, junk: bool) -> Result<(), Refusal> {
        // Junk may have been removed. The inbox is always there.
        let role = if junk { Role::Junk } else { Role::Inbox };
        let mailbox = self.with_role(role).or(self.with_role(Role::Inbox));
        let mailbox = mailbox.ok_or(Refusal::NoSuchMailbox)?;
        let mut message = NewMessage::new(object, mailbox);
        message.received = Some(self.now);
        self.add(&message, new).map(|_| ())
    }

    /// The changes to commit: none if nothing is different.
    pub fn finish(mut self) -> Vec<Change> {
        let mut changes = Vec::new();
        for (id, folder) in std::mem::take(&mut self.folders) {
            if folder.is_some() || self.state.folder(id).is_some() {
                changes.push(Change::Folder(id, folder));
            }
        }
        // What only the messages that go were made of goes too. An upload stays as long as it was
        // promised to.
        let gone = self.letters.iter().filter(|(_, new)| new.is_none());
        let gone = gone.filter_map(|(id, _)| self.state.letter(*id));
        // Each object with one of those letters, and how many there are. Counted once for them all:
        // one object may have as many messages as the account.
        let mut objects = BTreeMap::new();
        for letter in gone {
            let (_, gone) = objects.entry(letter.message.object).or_insert((letter, 0));
            *gone += 1;
        }
        let needed: BTreeSet<_> = self.changed().map(|l| l.message.object).collect();
        for (object, (letter, gone)) in objects {
            let used = needed.contains(&object) || self.state.users(object).count() > gone;
            if used || self.state.is_loose(object) {
                continue;
            }
            let loose = Loose {
                commitment: letter.commitment,
                size: letter.message.size,
                protocol: Protocol::Mail,
                upload: None,
                gone: Some(self.now),
            };
            changes.push(Change::Loose(object, Some(loose)));
        }
        for (id, letter) in self.letters {
            if letter.is_some() || self.state.letter(id).is_some() {
                changes.push(Change::Letter(id, letter));
            }
        }
        changes.extend(self.removal.parts(self.at));
        changes
    }

    fn folder(&self, id: MailboxId) -> Option<&Folder> {
        match self.folders.get(&id) {
            Some(folder) => folder.as_ref(),
            None => self.state.folder(id),
        }
    }

    fn unchanged<'b>(&'b self, letters: Vec<&'b Letter>) -> impl Iterator<Item = &'b Letter> {
        let letters = letters.into_iter();
        letters.filter(|l| !self.letters.contains_key(&l.message.id))
    }

    fn changed(&self) -> impl Iterator<Item = &Letter> {
        self.letters.values().flatten().map(|l| &**l)
    }

    /// Whether an id is or was in use.
    fn used(&self, id: [u8; 16]) -> bool {
        let (mailbox, message) = (MailboxId::from_bytes(id), MessageId::from_bytes(id));
        self.state.gone.contains_key(&id)
            || self.state.folder(mailbox).is_some()
            || self.state.letter(message).is_some()
            || self.folders.contains_key(&mailbox)
            || self.letters.contains_key(&message)
    }

    /// The mailbox with its counts.
    fn counted(&self, id: MailboxId) -> Option<Box<Mailbox>> {
        let mailbox = self.mailbox(id)?.clone();
        let counts = self.count(id);
        Some(Box::new(Mailbox { counts, ..mailbox }))
    }

    /// The thread a message with these keys joins: that of the oldest one that shares any.
    fn thread_for(&self, keys: &[ThreadKey]) -> ThreadId {
        let old = self.state.related(keys);
        let old = old.filter(|(_, id)| !self.letters.contains_key(id));
        let new = self.changed();
        let new = new.filter(|l| l.keys.iter().any(|key| keys.contains(key)));
        let new = new.map(|l| (l.message.received, l.message.id));
        let oldest = old.chain(new).min().and_then(|(_, id)| self.letter(id));
        oldest.map_or_else(ThreadId::random, |l| l.message.thread)
    }

    /// Takes the next UID of each mailbox, or of none if one has run out.
    fn place(
        &mut self,
        mailboxes: impl IntoIterator<Item = MailboxId>,
    ) -> Result<Vec<(MailboxId, Place)>, Refusal> {
        let mut placed = Vec::new();
        for id in mailboxes {
            let mut folder = self.folder(id).ok_or(Refusal::NoSuchMailbox)?.clone();
            let uid = folder.mailbox.next_uid;
            // A UID never comes back (ACC.3).
            let next = uid.0.checked_add(1).ok_or(Refusal::OverLimit)?;
            folder.mailbox.next_uid = Uid(next);
            let place = Place {
                uid,
                deleted: false,
            };
            placed.push((id, place, folder));
        }
        let placed = placed.into_iter().map(|(id, place, folder)| {
            self.folders.insert(id, Some(folder));
            (id, place)
        });
        Ok(placed.collect())
    }

    fn add(&mut self, message: &NewMessage, new: &New) -> Result<Applied, Refusal> {
        if message.mailboxes.is_empty() {
            return Err(Refusal::NoMailbox);
        }
        let there = |id: &MailboxId| self.folder(*id).is_some();
        if !message.mailboxes.iter().all(there) {
            return Err(Refusal::NoSuchMailbox);
        }
        if self.used(message.id.to_bytes()) {
            return Err(Refusal::AlreadyExists);
        }
        let thread = self.thread_for(&new.keys);
        let places = self.place(message.mailboxes.iter().copied())?;
        let message = Message {
            id: message.id,
            thread,
            object: message.object,
            size: new.size,
            received: message.received.unwrap_or(self.now),
            places: places.into_iter().collect(),
            keywords: message.keywords.clone(),
            parsed: new.parsed,
            modified: self.at,
        };
        let letter = Letter {
            message: message.clone(),
            commitment: new.commitment,
            made: self.at,
            keys: new.keys.clone(),
            edge: new.edge.clone(),
        };
        self.letters.insert(message.id, Some(Arc::new(letter)));
        Ok(Applied::Message(Box::new(message)))
    }

    /// Whether another mailbox stands in the way of this name, parent or role.
    fn check_mailbox(&self, want: &Mailbox) -> Result<(), Refusal> {
        let mut above = want.parent;
        while let Some(id) = above {
            if id == want.id {
                return Err(Refusal::Loop);
            }
            above = self.mailbox(id).ok_or(Refusal::NoSuchMailbox)?.parent;
        }
        let inbox = want.role == Some(Role::Inbox);
        if !inbox && want.parent.is_none() && want.name.as_str().eq_ignore_ascii_case("inbox") {
            return Err(Refusal::AlreadyExists);
        }
        let clash = self.all_mailboxes().into_iter().any(|m| {
            m.id != want.id
                && ((m.parent == want.parent && m.name == want.name)
                    || (want.role.is_some() && m.role == want.role))
        });
        if clash {
            return Err(Refusal::AlreadyExists);
        }
        Ok(())
    }

    fn create_mailbox(&mut self, new: &NewMailbox) -> Result<Applied, Refusal> {
        // The time in seconds, so that one never comes back even once it's forgotten that it was
        // there. A restore sets them like this too (BAK.7).
        let time = u32::try_from(self.now.0 / 1000).unwrap_or(0);
        let validity = self.validity.checked_add(1).ok_or(Refusal::OverLimit)?;
        let validity = validity.max(time);
        let mailbox = Mailbox {
            id: new.id,
            name: new.name.clone(),
            parent: new.parent,
            role: new.role,
            subscribed: new.subscribed,
            sort_order: new.sort_order,
            uid_validity: UidValidity(NonZeroU32::new(validity).ok_or(Refusal::OverLimit)?),
            next_uid: Uid::FIRST,
            modified: self.at,
            counts: Counts::default(),
        };
        self.check_mailbox(&mailbox)?;
        if self.used(new.id.to_bytes()) {
            return Err(Refusal::AlreadyExists);
        }
        self.validity = validity;
        let folder = Folder {
            mailbox: mailbox.clone(),
            made: self.at,
            counted: self.at,
        };
        self.folders.insert(new.id, Some(folder));
        Ok(Applied::Mailbox(Box::new(mailbox)))
    }

    fn update_mailbox(&mut self, to: &MailboxUpdate) -> Result<Applied, Refusal> {
        let folder = self.folder(to.id).ok_or(Refusal::NotFound)?;
        let old = &folder.mailbox;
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
            new.modified = self.at;
            let folder = Folder {
                mailbox: new,
                ..*folder
            };
            self.folders.insert(to.id, Some(folder));
        }
        let now = self.counted(to.id).ok_or(Refusal::NotFound)?;
        Ok(Applied::Mailbox(now))
    }

    fn remove_mailbox(&mut self, id: MailboxId, contents: Contents) -> Result<Applied, Refusal> {
        let folder = self.folder(id).ok_or(Refusal::NotFound)?;
        let (mailbox, made) = (&folder.mailbox, folder.made);
        let validity = mailbox.uid_validity;
        if mailbox.role == Some(Role::Inbox) {
            return Err(Refusal::Inbox);
        }
        if self.all_mailboxes().iter().any(|m| m.parent == Some(id)) {
            return Err(Refusal::HasChildren);
        }
        let members: Vec<_> = self.members(id).iter().map(|l| l.message.id).collect();
        if contents == Contents::Refuse && !members.is_empty() {
            return Err(Refusal::NotEmpty);
        }
        for message in members {
            self.take_out(message, id)?;
        }
        self.folders.insert(id, None);
        self.removal.mailboxes.push((id, made, validity));
        Ok(Applied::Removed)
    }

    fn update_message(&mut self, to: &MessageUpdate) -> Result<Applied, Refusal> {
        let letter = self.letter(to.id).ok_or(Refusal::NotFound)?.clone();
        let old = &letter.message;
        let before: BTreeSet<_> = old.places.keys().copied().collect();
        let after = to.mailboxes.apply(&before);
        if after.is_empty() {
            return Err(Refusal::NoMailbox);
        }
        if !after.iter().all(|id| self.folder(*id).is_some()) {
            return Err(Refusal::NoSuchMailbox);
        }
        if to.deleted.is_some_and(|(id, _)| !after.contains(&id)) {
            return Err(Refusal::NotFound);
        }
        let mut new = old.clone();
        new.keywords = to.keywords.apply(&old.keywords);
        new.places
            .extend(self.place(after.difference(&before).copied())?);
        for mailbox in before.difference(&after) {
            if let Some(place) = new.places.remove(mailbox) {
                self.removal.uids.push((*mailbox, place.uid));
            }
        }
        if let Some((mailbox, deleted)) = to.deleted
            && let Some(place) = new.places.get_mut(&mailbox)
        {
            place.deleted = deleted;
        }
        if new != *old {
            new.modified = self.at;
            self.change(&letter, new.clone());
        }
        Ok(Applied::Message(Box::new(new)))
    }

    fn change(&mut self, letter: &Letter, message: Message) {
        let id = message.id;
        let letter = Letter {
            message,
            ..letter.clone()
        };
        self.letters.insert(id, Some(Arc::new(letter)));
    }

    fn take_out(&mut self, id: MessageId, mailbox: MailboxId) -> Result<Applied, Refusal> {
        let letter = self.letter(id).ok_or(Refusal::NotFound)?.clone();
        let mut message = letter.message.clone();
        let place = message.places.remove(&mailbox).ok_or(Refusal::NotFound)?;
        if message.places.is_empty() {
            return self.remove_message(id);
        }
        message.modified = self.at;
        self.removal.uids.push((mailbox, place.uid));
        self.change(&letter, message);
        Ok(Applied::Removed)
    }

    fn remove_message(&mut self, id: MessageId) -> Result<Applied, Refusal> {
        let letter = self.letter(id).ok_or(Refusal::NotFound)?.clone();
        let message = &letter.message;
        let uids = message.places.iter().map(|(id, place)| (*id, place.uid));
        self.removal.uids.extend(uids);
        let gone = (id, letter.made, message.thread);
        self.removal.messages.push(gone);
        self.letters.insert(id, None);
        Ok(Applied::Removed)
    }

    fn apply(
        &mut self,
        change: &MailChange,
        new: &BTreeMap<ObjectId, New>,
    ) -> Result<Applied, Refusal> {
        // Against what the write began with: its own changes don't count.
        let mailbox = |id| self.state.folder(id).map(|f| f.mailbox.modified);
        let message = |id| self.state.letter(id).map(|l| l.message.modified);
        let check = |modified: Option<Commit>, since: Option<Commit>| match (modified, since) {
            (Some(modified), Some(since)) if modified > since => Err(Refusal::Changed),
            _ => Ok(()),
        };
        match change {
            MailChange::CreateMailbox(new) => self.create_mailbox(new),
            MailChange::UpdateMailbox(to) => {
                check(mailbox(to.id), to.unchanged_since)?;
                self.update_mailbox(to)
            }
            MailChange::RemoveMailbox {
                mailbox: id,
                contents,
                unchanged_since,
            } => {
                check(mailbox(*id), *unchanged_since)?;
                self.remove_mailbox(*id, *contents)
            }
            MailChange::AddMessage(to) => {
                let there = self.state.object(to.object, Protocol::Mail);
                let new = new.get(&to.object).filter(|_| there.is_some());
                self.add(to, new.ok_or(Refusal::NoSuchObject)?)
            }
            MailChange::UpdateMessage(to) => {
                check(message(to.id), to.unchanged_since)?;
                self.update_message(to)
            }
            MailChange::TakeOut {
                message: id,
                mailbox,
                unchanged_since,
            } => {
                check(message(*id), *unchanged_since)?;
                self.take_out(*id, *mailbox)
            }
            MailChange::RemoveMessage {
                message: id,
                unchanged_since,
            } => {
                check(message(*id), *unchanged_since)?;
                self.remove_message(*id)
            }
            // One this build doesn't know.
            _ => Err(Refusal::NotFound),
        }
    }
}
