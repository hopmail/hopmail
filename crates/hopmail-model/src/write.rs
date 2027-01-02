//! Changing mail.

use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};

use crate::{
    Commit, Keyword, Mailbox, MailboxId, MailboxName, Message, MessageId, ObjectId, Role, State,
    Time, WriteId,
};

/// Changes that become one commit, whole or absent (FLO.6).
///
/// They're made in order, and each sees the ones before it. A change is made completely or refused,
/// and its neighbours go ahead or not as [`on_refusal`](Self::on_refusal) says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MailWrite {
    /// Names this write for a day or more. If it has been committed, a retry changes nothing and
    /// gets the first answer, whatever it asks for (FLO.9). A write that committed nothing isn't
    /// remembered, and is judged afresh.
    pub id: WriteId,
    /// Refuse the whole write with [`Stale`](crate::Error::Stale) unless the account is at exactly
    /// this state (FLO.8). JMAP's `ifInState`.
    pub if_state: Option<State>,
    /// What a refused change means for the others.
    pub on_refusal: OnRefusal,
    /// The changes.
    pub changes: Vec<MailChange>,
}

impl MailWrite {
    /// `changes` under a new id, each one on its own.
    pub fn new(changes: Vec<MailChange>) -> Self {
        Self {
            id: WriteId::random(),
            if_state: None,
            on_refusal: OnRefusal::default(),
            changes,
        }
    }
}

/// What a refused change means for the others of the write.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OnRefusal {
    /// Make the others. JMAP's `set`, and IMAP's `STORE`.
    #[default]
    MakeTheRest,
    /// Make none. IMAP's `COPY` and `MOVE`.
    MakeNone,
}

/// One change.
///
/// Those that take `unchanged_since` are refused with [`Refusal::Changed`] if a commit after that
/// one changed the thing (FLO.8). Changes of the same write don't count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum MailChange {
    /// Make a mailbox.
    CreateMailbox(NewMailbox),
    /// Change one.
    UpdateMailbox(MailboxUpdate),
    /// Remove one. Not the inbox, and not one that has others in it.
    RemoveMailbox {
        /// The mailbox.
        mailbox: MailboxId,
        /// What happens to its messages.
        contents: Contents,
        /// See [`MailChange`].
        unchanged_since: Option<Commit>,
    },
    /// Add a message from an object that was uploaded, or that is another message's.
    AddMessage(NewMessage),
    /// Change a message's mailboxes, keywords or marks: storing flags, copying and moving.
    UpdateMessage(MessageUpdate),
    /// Take a message out of one mailbox, and remove it if that was the last. IMAP's `EXPUNGE`.
    TakeOut {
        /// The message.
        message: MessageId,
        /// The mailbox.
        mailbox: MailboxId,
        /// See [`MailChange`].
        unchanged_since: Option<Commit>,
    },
    /// Remove a message from everywhere.
    RemoveMessage {
        /// The message.
        message: MessageId,
        /// See [`MailChange`].
        unchanged_since: Option<Commit>,
    },
}

/// A mailbox to make.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NewMailbox {
    /// Its id, for the caller to pick at random and use later in the same write.
    pub id: MailboxId,
    /// Its name.
    pub name: MailboxName,
    /// The mailbox it goes in.
    pub parent: Option<MailboxId>,
    /// What it's for.
    pub role: Option<Role>,
    /// Whether to subscribe to it.
    pub subscribed: bool,
    /// Where it goes among others.
    pub sort_order: u32,
}

impl NewMailbox {
    /// One called `name` at the top, subscribed to, under a new id.
    pub fn new(name: MailboxName) -> Self {
        Self {
            id: MailboxId::random(),
            name,
            parent: None,
            role: None,
            subscribed: true,
            sort_order: 0,
        }
    }
}

/// Changes to a mailbox. What's `None` stays.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MailboxUpdate {
    /// The mailbox.
    pub id: MailboxId,
    /// See [`MailChange`].
    pub unchanged_since: Option<Commit>,
    /// A new name. UIDs stay what they are.
    pub name: Option<MailboxName>,
    /// A new parent; `Some(None)` is the top.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub parent: Option<Option<MailboxId>>,
    /// A new role; `Some(None)` is none.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub role: Option<Option<Role>>,
    /// Subscribe, or not.
    pub subscribed: Option<bool>,
    /// A new place among others.
    pub sort_order: Option<u32>,
}

impl MailboxUpdate {
    /// No change to `id` yet.
    pub fn new(id: MailboxId) -> Self {
        Self {
            id,
            unchanged_since: None,
            name: None,
            parent: None,
            role: None,
            subscribed: None,
            sort_order: None,
        }
    }
}

/// Reads a field that is there. `None` and `Some(None)` are written alike, so a field that's `None`
/// is left out instead.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// What happens to the messages of a mailbox that's removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Contents {
    /// Refuse if there are any, with [`Refusal::NotEmpty`].
    Refuse,
    /// Take them out of it, and remove those that are in no other.
    TakeOut,
}

/// A message to add.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NewMessage {
    /// Its id, for the caller to pick at random.
    pub id: MessageId,
    /// Its bytes.
    pub object: ObjectId,
    /// The mailboxes it goes in: at least one.
    pub mailboxes: BTreeSet<MailboxId>,
    /// Its keywords.
    pub keywords: BTreeSet<Keyword>,
    /// When it was received. `None` is now.
    pub received: Option<Time>,
}

impl NewMessage {
    /// `object` as a message in `mailbox`, under a new id.
    pub fn new(object: ObjectId, mailbox: MailboxId) -> Self {
        Self {
            id: MessageId::random(),
            object,
            mailboxes: [mailbox].into(),
            keywords: BTreeSet::new(),
            received: None,
        }
    }
}

/// Changes to a message.
///
/// A message added to a mailbox gets a new UID there. One that's in it already keeps its UID: it's
/// never in one mailbox twice (ACC.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MessageUpdate {
    /// The message.
    pub id: MessageId,
    /// See [`MailChange`]. IMAP's `UNCHANGEDSINCE`.
    pub unchanged_since: Option<Commit>,
    /// The mailboxes it's in. Leaving none is refused with [`Refusal::NoMailbox`];
    /// [`MailChange::TakeOut`] is for that.
    pub mailboxes: SetChange<MailboxId>,
    /// Its keywords.
    pub keywords: SetChange<Keyword>,
    /// Mark it `\Deleted` in a mailbox it's then in, or take the mark away.
    pub deleted: Option<(MailboxId, bool)>,
}

impl MessageUpdate {
    /// No change to `id` yet.
    pub fn new(id: MessageId) -> Self {
        Self {
            id,
            unchanged_since: None,
            mailboxes: SetChange::Keep,
            keywords: SetChange::Keep,
            deleted: None,
        }
    }
}

/// A change to a set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(deserialize = "T: Ord + Deserialize<'de>"))]
pub enum SetChange<T> {
    /// None.
    #[default]
    Keep,
    /// Add some and take some out, whatever else is in it. What's in both is added.
    Patch {
        /// To add.
        add: BTreeSet<T>,
        /// To take out.
        remove: BTreeSet<T>,
    },
    /// Make it exactly this.
    Replace(BTreeSet<T>),
}

impl<T: Ord + Clone> SetChange<T> {
    /// Add these.
    pub fn add(items: impl IntoIterator<Item = T>) -> Self {
        Self::Patch {
            add: items.into_iter().collect(),
            remove: BTreeSet::new(),
        }
    }

    /// Take these out.
    pub fn remove(items: impl IntoIterator<Item = T>) -> Self {
        Self::Patch {
            add: BTreeSet::new(),
            remove: items.into_iter().collect(),
        }
    }

    /// What `set` becomes.
    #[must_use]
    pub fn apply(&self, set: &BTreeSet<T>) -> BTreeSet<T> {
        match self {
            Self::Keep => set.clone(),
            Self::Patch { add, remove } => set.difference(remove).chain(add).cloned().collect(),
            Self::Replace(new) => new.clone(),
        }
    }
}

/// The answer to a [`MailWrite`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Written {
    /// The account's state after it. A write that changed nothing makes no commit, and this is then
    /// the state it found.
    pub state: State,
    /// What became of each change, in order.
    pub answers: Vec<Result<Applied, Refusal>>,
}

/// A change that was made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Applied {
    /// The mailbox as the change left it.
    Mailbox(Box<Mailbox>),
    /// The message as the change left it, with the UID it got in each mailbox.
    Message(Box<Message>),
    /// It's gone.
    Removed,
}

/// Why one change wasn't made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum Refusal {
    /// The mailbox or message to change isn't there, or isn't in the mailbox named.
    #[error("not found")]
    NotFound,
    /// A mailbox to put it in isn't there.
    #[error("no such mailbox to put it in")]
    NoSuchMailbox,
    /// The object to make a message of isn't there.
    #[error("no such object")]
    NoSuchObject,
    /// It was changed after `unchanged_since`.
    #[error("changed since")]
    Changed,
    /// The id is or was in use, or the name or role is taken.
    #[error("already exists")]
    AlreadyExists,
    /// The mailbox has others in it.
    #[error("has mailboxes in it")]
    HasChildren,
    /// The mailbox has messages in it.
    #[error("has messages in it")]
    NotEmpty,
    /// The message would be in no mailbox.
    #[error("would be in no mailbox")]
    NoMailbox,
    /// The mailbox would be inside itself.
    #[error("would be inside itself")]
    Loop,
    /// The inbox stays what it is.
    #[error("the inbox can't change this way")]
    Inbox,
    /// A limit on mailboxes, keywords or size is reached.
    #[error("over a limit")]
    OverLimit,
    /// Another change was refused, and this write makes all or none.
    #[error("another change was refused")]
    Abandoned,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_set_change_adds_takes_out_and_replaces() {
        let set = BTreeSet::from([1, 2, 3]);
        assert_eq!(SetChange::Keep.apply(&set), set);
        assert_eq!(SetChange::add([4]).apply(&set), [1, 2, 3, 4].into());
        assert_eq!(SetChange::remove([2, 9]).apply(&set), [1, 3].into());
        assert_eq!(SetChange::Replace([7].into()).apply(&set), [7].into());
        let both = SetChange::Patch {
            add: [1].into(),
            remove: [1, 2].into(),
        };
        assert_eq!(both.apply(&set), [1, 3].into());
    }
}
