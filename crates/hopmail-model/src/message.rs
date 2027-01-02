//! Messages, and reading an account's mail.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::{
    Commit, DeliveryFacts, Filter, MailChanges, MailWrite, MailboxId, Mailboxes, MessageId,
    ObjectId, Query, QueryAnswer, Result, Snippet, State, Summary, ThreadId, Time, Uid, Written,
};

/// Text that can't be a keyword.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a keyword")]
pub struct BadKeyword;

/// A word a message is marked with, in lower case: 1 to 255 printable ASCII characters but
/// `( ) { ] % * " \`, as both protocols allow. IMAP's `\Seen` is `$seen`, and so on.
///
/// IMAP's `\Deleted` isn't one, because it's about a message in one mailbox
/// ([`Place::deleted`]), and `\Recent` isn't kept at all.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Keyword(String);

impl Keyword {
    /// It has been read.
    pub const SEEN: &str = "$seen";
    /// It matters.
    pub const FLAGGED: &str = "$flagged";
    /// It was replied to.
    pub const ANSWERED: &str = "$answered";
    /// It's being written.
    pub const DRAFT: &str = "$draft";

    /// The keyword.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Keyword {
    type Error = BadKeyword;
    fn try_from(mut s: String) -> Result<Self, BadKeyword> {
        let fits = |b: u8| b.is_ascii_graphic() && !b"(){]%*\"\\".contains(&b);
        if !(1..=255).contains(&s.len()) || !s.bytes().all(fits) {
            return Err(BadKeyword);
        }
        s.make_ascii_lowercase();
        Ok(Self(s))
    }
}

impl FromStr for Keyword {
    type Err = BadKeyword;
    fn from_str(s: &str) -> Result<Self, BadKeyword> {
        s.to_owned().try_into()
    }
}

impl From<Keyword> for String {
    fn from(k: Keyword) -> Self {
        k.0
    }
}

impl fmt::Display for Keyword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A message in one mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// Its UID there.
    pub uid: Uid,
    /// Whether IMAP has marked it `\Deleted` there. It belongs to the mailbox and not the message:
    /// a client that moves by copying, marking and expunging means the old place only.
    pub deleted: bool,
}

/// A message, without its content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    /// Its id, the same in every mailbox (ACC.2).
    pub id: MessageId,
    /// The thread it's in, for good.
    pub thread: ThreadId,
    /// Its bytes (ACC.4).
    pub object: ObjectId,
    /// How many there are.
    pub size: u64,
    /// When it arrived, or the time a client gave when adding it. IMAP's `INTERNALDATE`.
    pub received: Time,
    /// The mailboxes it's in: at least one.
    pub places: BTreeMap<MailboxId, Place>,
    /// Its keywords.
    pub keywords: BTreeSet<Keyword>,
    /// Whether it was parsed. If not, it's whole but can be shown only as it came (FLO.4).
    pub parsed: bool,
    /// The commit that last changed it: its mailboxes, keywords or marks.
    pub modified: Commit,
}

impl Message {
    /// Whether it has `keyword`.
    pub fn has(&self, keyword: &str) -> bool {
        self.keywords.iter().any(|k| k.as_str() == keyword)
    }

    /// Whether JMAP shows it: not if it's marked `\Deleted` everywhere.
    pub fn visible(&self) -> bool {
        self.places.values().any(|p| !p.deleted)
    }
}

/// A line of a mailbox's [`Listing`]: what IMAP keeps per message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Placed {
    /// Its UID here.
    pub uid: Uid,
    /// Whether it's marked `\Deleted` here.
    pub deleted: bool,
    /// The message.
    pub message: MessageId,
    /// Its keywords.
    pub keywords: BTreeSet<Keyword>,
    /// The commit that last changed it.
    pub modified: Commit,
}

/// Some of a mailbox's messages, by UID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    /// The moment it shows. Later pages may show a later one: read the changes since the first
    /// page's state to bring all of them to the same.
    pub state: State,
    /// In UID order.
    pub messages: Vec<Placed>,
    /// Whether there are more after these.
    pub more: bool,
}

/// Messages that belong together.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thread {
    /// Its id.
    pub id: ThreadId,
    /// Its messages, in the order they arrived.
    pub messages: Vec<MessageId>,
}

/// One account's mail.
///
/// Calls that take a list of ids answer for each, in the same order, with `None` for what isn't
/// there. Every change goes through [`write`](Self::write), and through the same commits as a
/// delivery (FLO.7).
#[async_trait]
pub trait Mail: Send + Sync {
    /// Every mailbox, with its counts.
    async fn mailboxes(&self) -> Result<Mailboxes>;

    /// At most `limit` of a mailbox's messages with a UID after `after`, in UID order.
    async fn list(&self, mailbox: MailboxId, after: Option<Uid>, limit: usize) -> Result<Listing>;

    /// Messages, without what's in them.
    async fn messages(&self, ids: &[MessageId]) -> Result<Vec<Option<Message>>>;

    /// What a list of messages shows of each, as the [`Parser`](crate::Parser) read it when the
    /// message came. For a message that wasn't parsed, whatever could be read.
    async fn summaries(&self, ids: &[MessageId]) -> Result<Vec<Option<Summary>>>;

    /// Threads.
    async fn threads(&self, ids: &[ThreadId]) -> Result<Vec<Option<Thread>>>;

    /// The messages whose bytes each object is. For JMAP's `Blob/lookup`.
    async fn holding(&self, objects: &[ObjectId]) -> Result<Vec<Vec<MessageId>>>;

    /// What the edge said about a message when it delivered it. `None` if it didn't come by
    /// delivery.
    async fn delivery(&self, message: MessageId) -> Result<Option<DeliveryFacts>>;

    /// What has changed since `since`, oldest first, and up to where that goes.
    ///
    /// No list of ids is longer than `limit`, unless the very next commit alone changed more: a
    /// commit is never split (FLO.6). [`CannotCalculate`](crate::Error::CannotCalculate) if
    /// `since` is from another incarnation, hasn't happened yet, or is older than what's
    /// remembered, which is at least 90 days (ACC.5). A client then starts over.
    async fn changes(&self, since: State, limit: Option<usize>) -> Result<MailChanges>;

    /// Finds messages.
    async fn query(&self, query: &Query) -> Result<QueryAnswer>;

    /// Where `filter`'s words are in each message, for showing. The answer is empty for a filter
    /// without words.
    async fn snippets(
        &self,
        filter: &Filter,
        messages: &[MessageId],
    ) -> Result<Vec<Option<Snippet>>>;

    /// Makes changes, as one commit.
    async fn write(&self, write: &MailWrite) -> Result<Written>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_keyword_is_lower_case_and_an_atom() {
        assert_eq!("$Seen".parse::<Keyword>().unwrap().as_str(), Keyword::SEEN);
        let long = "a".repeat(256);
        for bad in ["", "a b", "a(", "a]", "a\\", "\u{e9}", "a\n", &long] {
            assert_eq!(bad.parse::<Keyword>(), Err(BadKeyword), "{bad:?}");
        }
    }
}
