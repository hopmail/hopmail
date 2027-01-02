//! Finding messages: one filter tree and sort for JMAP and IMAP.

use serde::{Deserialize, Serialize};

use crate::debug::debug_shows_only;
use crate::{Commit, Error, Keyword, MailboxId, MessageId, Result, State, Time, UidSet};

debug_shows_only! {
    Filter {}
    Marked {}
}

/// Which messages.
///
/// | | JMAP | IMAP |
/// | --- | --- | --- |
/// | In a mailbox | `InMailbox` and not `MarkedDeleted` | `InMailbox` |
/// | Anywhere | `Visible` | – |
/// | `text`, `TEXT` | `Anywhere`, `Words` | `Anywhere`, `Substring` |
/// | `minSize: n`, `LARGER n` | `SizeAtLeast(n)` | `SizeAtLeast(n + 1)` |
/// | `NOT` of several | `Not(Or(…))` | – |
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Filter {
    /// Those that match every one. With none, all messages.
    And(Vec<Filter>),
    /// Those that match any. With none, no message.
    Or(Vec<Filter>),
    /// Those that don't match.
    Not(Box<Filter>),
    /// In this mailbox, marked `\Deleted` or not.
    InMailbox(MailboxId),
    /// In a mailbox other than these.
    InMailboxOtherThan(Vec<MailboxId>),
    /// With one of these UIDs in this mailbox.
    Uids(MailboxId, UidSet),
    /// Marked `\Deleted` in this mailbox.
    MarkedDeleted(MailboxId),
    /// In some mailbox without being marked `\Deleted` there: what JMAP may show.
    Visible,
    /// With this keyword.
    Keyword(Keyword),
    /// In a thread whose every message has this keyword.
    AllInThread(Keyword),
    /// In a thread with a message that has this keyword.
    SomeInThread(Keyword),
    /// Received before.
    ReceivedBefore(Time),
    /// Received at or after.
    ReceivedSince(Time),
    /// Sent before, by its `Date`. One without a readable date matches neither this nor
    /// [`SentSince`](Self::SentSince).
    SentBefore(Time),
    /// Sent at or after, by its `Date`.
    SentSince(Time),
    /// This many bytes or more.
    SizeAtLeast(u64),
    /// Fewer bytes than this.
    SizeBelow(u64),
    /// With an attachment.
    HasAttachment,
    /// Last changed after this commit. IMAP's `MODSEQ`.
    ChangedAfter(Commit),
    /// With this text.
    Text {
        /// Where.
        field: TextField,
        /// What to look for, as the person wrote it.
        text: String,
        /// What counts as a match.
        matching: Matching,
    },
    /// With a header field of this name whose text contains `value`, in any case. An empty one
    /// matches any field of the name.
    Header {
        /// The field's name, in any case.
        name: String,
        /// What its text contains.
        value: String,
    },
}

impl Filter {
    /// How deep a filter may be nested. Whoever walks one recurses, so there has to be a limit; no
    /// search a person builds comes near this one.
    pub const MAX_DEPTH: usize = 32;

    /// Every message.
    pub const ALL: Self = Self::And(Vec::new());

    /// Refuses a filter nested deeper than [`Self::MAX_DEPTH`]. A store checks this first.
    pub fn check(&self) -> Result<()> {
        fn fits(filter: &Filter, left: usize) -> bool {
            left > 0
                && match filter {
                    Filter::And(all) | Filter::Or(all) => all.iter().all(|f| fits(f, left - 1)),
                    Filter::Not(one) => fits(one, left - 1),
                    _ => true,
                }
        }
        if fits(self, Self::MAX_DEPTH) {
            Ok(())
        } else {
            Err(Error::Invalid("the filter is nested too deep".into()))
        }
    }
}

/// Where text is looked for, or found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TextField {
    /// Everywhere: the fields below, and for [`Matching::Substring`] the whole header.
    Anywhere,
    /// Names and addresses in `From`.
    From,
    /// Names and addresses in `To`.
    To,
    /// Names and addresses in `Cc`.
    Cc,
    /// Names and addresses in `Bcc`.
    Bcc,
    /// The subject.
    Subject,
    /// The text of the message and its attachments.
    Body,
    /// The names of attached files.
    FileName,
}

/// What counts as finding a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Matching {
    /// Every word is there, in any order, without regard to case, accents or width (SEA.5). In
    /// quotes, the exact phrase. The last word outside quotes also matches as a beginning.
    Words,
    /// The characters are there, in a row, in any case (SEA.7).
    Substring,
}

/// What to sort by.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SortKey {
    /// When it was received.
    Received,
    /// When it was sent, by its `Date`; without one, when it was received.
    Sent,
    /// Its size.
    Size,
    /// The first sender's name, or address if there's none.
    From,
    /// The first recipient's name, or address if there's none.
    To,
    /// The subject, without `Re:` and the like.
    Subject,
    /// Its UID in this mailbox. Those not in it come first.
    Uid(MailboxId),
    /// Whether it has this keyword. Those without come first.
    Keyword(Keyword),
    /// Whether all its thread has this keyword. Those where not come first.
    AllInThread(Keyword),
    /// Whether any of its thread has this keyword. Those where none has come first.
    SomeInThread(Keyword),
}

/// One thing to sort by.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sort {
    /// What.
    pub key: SortKey,
    /// Largest or latest first.
    pub descending: bool,
}

/// Which of the results to give.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Window {
    /// From this place on, counted from 0. A negative one counts from the end.
    At(i64),
    /// From where this message is, plus an offset, but never before the first. Without the message
    /// among the results, [`NotFound`](crate::Error::NotFound).
    Around(MessageId, i64),
}

/// A search.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Query {
    /// Which messages.
    pub filter: Filter,
    /// In what order. What's left equal is ordered by id, so that pages fit together.
    pub sort: Vec<Sort>,
    /// Give only the first message of each thread.
    pub collapse_threads: bool,
    /// Which of the results.
    pub window: Window,
    /// At most how many.
    pub limit: Option<usize>,
    /// Whether to count them all.
    pub count: bool,
}

impl Query {
    /// All that match, in order of id.
    pub fn new(filter: Filter) -> Self {
        Self {
            filter,
            sort: Vec::new(),
            collapse_threads: false,
            window: Window::At(0),
            limit: None,
            count: false,
        }
    }
}

/// What a search found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryAnswer {
    /// The state it was answered at.
    pub state: State,
    /// Where among all results the first of these is.
    pub position: u64,
    /// The results.
    pub messages: Vec<MessageId>,
    /// How many there are in all, if asked.
    pub total: Option<u64>,
    /// Some messages couldn't be searched yet, and may be missing (SEA.8).
    pub partial: bool,
}

/// Text with matches in it. Nothing in it is escaped.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marked {
    /// The text.
    pub text: String,
    /// Each match, as byte offsets where it starts and ends, in order and apart.
    pub marks: Vec<(usize, usize)>,
}

/// Where a search's words are in one message.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    /// The subject, if a match is in it.
    pub subject: Option<Marked>,
    /// A piece of the text around a match, if there's one.
    pub body: Option<Marked>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_filter_nested_too_deep_is_refused() {
        let nested = |n| (1..n).fold(Filter::Visible, |f, _| Filter::Not(Box::new(f)));
        assert_eq!(nested(Filter::MAX_DEPTH).check(), Ok(()));
        assert!(nested(Filter::MAX_DEPTH + 1).check().is_err());
    }
}
