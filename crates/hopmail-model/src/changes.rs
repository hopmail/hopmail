//! What has changed since a state.

use serde::{Deserialize, Serialize};

use crate::{Commit, MailboxId, MessageId, State, ThreadId, Uid};

/// What became of things of one kind. Nothing is in two of the lists, and what was both made and
/// removed in between is in none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdChanges<T> {
    /// Made since, whatever happened to them afterwards.
    pub created: Vec<T>,
    /// Changed since, and there before.
    pub updated: Vec<T>,
    /// Gone since.
    pub destroyed: Vec<T>,
}

impl<T> Default for IdChanges<T> {
    fn default() -> Self {
        Self {
            created: Vec::new(),
            updated: Vec::new(),
            destroyed: Vec::new(),
        }
    }
}

impl<T> IdChanges<T> {
    /// How many ids there are.
    pub fn len(&self) -> usize {
        self.created.len() + self.updated.len() + self.destroyed.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A UID that no longer stands for a message: it was taken out of the mailbox, or removed. IMAP's
/// `VANISHED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemovedUid {
    /// The mailbox it was in.
    pub mailbox: MailboxId,
    /// The UID.
    pub uid: Uid,
    /// The commit that removed it.
    pub commit: Commit,
}

/// What has changed in an account's mail.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailChanges {
    /// The state these lead to. Ask again from here if there's [`more`](Self::more).
    pub state: State,
    /// Whether more has changed since that state.
    pub more: bool,
    /// Mailboxes: their name, parent, role, order or subscription.
    pub mailboxes: IdChanges<MailboxId>,
    /// Mailboxes that didn't change themselves, but whose counts may have. In none of the lists
    /// above. None whose counts did change is missing, even if the changed message isn't in it:
    /// [`unread_threads`](crate::Counts::unread_threads) depends on the whole thread, and on which
    /// mailbox is the trash.
    pub counts: Vec<MailboxId>,
    /// Messages: their mailboxes, keywords or marks. One whose every place is now marked `\Deleted`
    /// is `updated` here, and gone to a JMAP client ([`Message::visible`](crate::Message::visible)).
    pub messages: IdChanges<MessageId>,
    /// Threads: which messages are in them.
    pub threads: IdChanges<ThreadId>,
    /// UIDs that are gone, a removed mailbox's too. Some may never have been shown to the client.
    pub removed_uids: Vec<RemovedUid>,
}
