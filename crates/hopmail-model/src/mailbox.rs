//! Mailboxes.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization as _;

use crate::{Commit, MailboxId, State, Uid, UidValidity};

/// Text that can't name a mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a mailbox name")]
pub struct BadName;

/// One level of a mailbox's path, in Unicode's composed form (NFC), so that what looks the same is
/// the same.
///
/// From 1 to [`MailboxName::MAX`] bytes, without control characters, without spaces at either end,
/// and without `/`, which IMAP puts between the levels. `Debug` doesn't show it: a name is as
/// personal as a subject.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct MailboxName(String);

impl MailboxName {
    /// The longest name, in bytes: JMAP's `maxSizeMailboxName`, which must be 100 or more (RFC 8621
    /// section 1.3.1).
    pub const MAX: usize = 255;

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for MailboxName {
    type Error = BadName;
    fn try_from(s: String) -> Result<Self, BadName> {
        let name: String = s.nfc().collect();
        if name.is_empty()
            || name.len() > Self::MAX
            || name.trim() != name
            || name.chars().any(|c| c.is_control() || c == '/')
        {
            return Err(BadName);
        }
        Ok(Self(name))
    }
}

impl FromStr for MailboxName {
    type Err = BadName;
    fn from_str(s: &str) -> Result<Self, BadName> {
        s.to_owned().try_into()
    }
}

impl From<MailboxName> for String {
    fn from(name: MailboxName) -> Self {
        name.0
    }
}

impl fmt::Debug for MailboxName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MailboxName")
    }
}

/// What a mailbox is for. At most one mailbox of an account has each role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Role {
    /// Where mail arrives. It always exists: the mailbox can't be removed, moved below another or
    /// lose the role.
    Inbox,
    /// Kept, out of the way.
    Archive,
    /// Not sent yet.
    Drafts,
    /// Probably unwanted.
    Junk,
    /// Sent.
    Sent,
    /// Removed, for now.
    Trash,
}

impl Role {
    /// The roles a new account has a mailbox for, each named like its role.
    pub const ALL: [Self; 6] = [
        Self::Inbox,
        Self::Archive,
        Self::Drafts,
        Self::Junk,
        Self::Sent,
        Self::Trash,
    ];
}

/// A mailbox.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mailbox {
    /// Its id, for as long as it exists.
    pub id: MailboxId,
    /// Its name. No two mailboxes with the same parent share one, and none at the top but the inbox
    /// is called `inbox` in any case, which IMAP keeps for it.
    pub name: MailboxName,
    /// The mailbox it's in. `None` at the top.
    pub parent: Option<MailboxId>,
    /// What it's for.
    pub role: Option<Role>,
    /// Whether clients that show only some mailboxes show this one.
    pub subscribed: bool,
    /// Where it goes among others, lowest first. Ties go by name.
    pub sort_order: u32,
    /// Goes with every UID in it.
    pub uid_validity: UidValidity,
    /// The UID the next message in it gets, or a lower bound of that.
    pub next_uid: Uid,
    /// The commit that last changed the mailbox itself. Its messages and counts don't count.
    pub modified: Commit,
    /// How many messages are in it.
    pub counts: Counts,
}

/// How many messages a mailbox has, as IMAP and as JMAP count them.
///
/// A message IMAP has marked `\Deleted` is still there for IMAP, and isn't shown by JMAP (RFC 8621
/// section 4.1.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    /// IMAP `MESSAGES`: all of them.
    pub messages: u64,
    /// IMAP `DELETED`: those marked `\Deleted` here.
    pub deleted: u64,
    /// IMAP `UNSEEN`: those without `$seen`.
    pub unseen: u64,
    /// IMAP `SIZE`: their bytes.
    pub size: u64,
    /// JMAP `totalEmails`: those not marked `\Deleted` here.
    pub emails: u64,
    /// JMAP `unreadEmails`: of those, the ones with neither `$seen` nor `$draft`.
    pub unread_emails: u64,
    /// JMAP `totalThreads`: the threads of those emails.
    pub threads: u64,
    /// JMAP `unreadThreads`: of those threads, the ones with any unread email, wherever it is. What's
    /// only in the trash counts for the trash, and nothing else does.
    pub unread_threads: u64,
}

/// An account's mailboxes at one moment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mailboxes {
    /// The moment.
    pub state: State,
    /// All of them, in no particular order.
    pub mailboxes: Vec<Mailbox>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_has_one_form() {
        let name = |s: &str| s.parse::<MailboxName>();
        assert_eq!(name("Menu\u{308}"), name("Men\u{fc}"));
        assert_eq!(name("Work").unwrap().as_str(), "Work");
    }

    #[test]
    fn a_name_that_would_confuse_is_refused() {
        let long = "a".repeat(MailboxName::MAX + 1);
        for bad in ["", " ", " a", "a ", "a/b", "a\nb", "a\0", &long] {
            assert_eq!(bad.parse::<MailboxName>(), Err(BadName), "{bad:?}");
        }
        assert!("a".repeat(MailboxName::MAX).parse::<MailboxName>().is_ok());
    }
}
