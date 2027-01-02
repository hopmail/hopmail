//! How a command ends.

use std::borrow::Cow;

use hopmail_core::telemetry::kind;
use hopmail_model::{Ended, Error, Refusal};

/// The connection is over.
#[derive(Debug)]
pub(crate) enum Over {
    /// The client has gone, doesn't read its answers, or can't be told any more.
    Gone,
    /// This is said first.
    Bye(Cow<'static, str>),
}

/// The tagged answer to a command.
#[derive(Debug)]
pub(crate) struct Reply {
    pub status: &'static str,
    /// A response code, without its brackets, or nothing.
    pub code: Cow<'static, str>,
    pub text: Cow<'static, str>,
}

impl Reply {
    pub fn ok(text: &'static str) -> Self {
        Self::new("OK", "", text)
    }

    pub fn no(code: &'static str, text: impl Into<Cow<'static, str>>) -> Self {
        Self::new("NO", code, text)
    }

    pub fn bad(text: &'static str) -> Self {
        Self::new("BAD", "", text)
    }

    pub fn new(
        status: &'static str,
        code: impl Into<Cow<'static, str>>,
        text: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            status,
            code: code.into(),
            text: text.into(),
        }
    }
}

/// Why a command stopped early.
#[derive(Debug)]
pub(crate) enum Stop {
    /// This answers it.
    Reply(Reply),
    /// The connection is over.
    Over(Over),
}

/// What a command comes to.
pub(crate) type Done<T = Reply> = Result<T, Stop>;

impl From<Over> for Stop {
    fn from(over: Over) -> Self {
        Self::Over(over)
    }
}

impl From<Reply> for Stop {
    fn from(reply: Reply) -> Self {
        Self::Reply(reply)
    }
}

/// What a client is told when its session is over (PWD.8).
pub(crate) fn goodbye(why: Ended) -> Over {
    Over::Bye(Cow::Borrowed(match why {
        Ended::Revoked => "[UNAVAILABLE] This app password was revoked",
        Ended::Suspended => "[UNAVAILABLE] This account is suspended",
        _ => "[UNAVAILABLE] The session has ended, sign in again",
    }))
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        let (code, text) = match &error {
            Error::SessionEnded(why) => return goodbye(*why).into(),
            Error::NotFound => ("NONEXISTENT", "There's no such thing"),
            Error::AlreadyExists => ("ALREADYEXISTS", "It's there already"),
            Error::TooLarge { .. } => ("LIMIT", "That's more than is allowed at once"),
            Error::Full => ("OVERQUOTA", "There's no space left"),
            Error::Damaged => ("CORRUPTION", "What's stored is damaged"),
            Error::SlowDown { retry_after_ms } => {
                let seconds = retry_after_ms.div_ceil(1000);
                let text = format!("Too many attempts, try again in {seconds} seconds");
                return Reply::no("LIMIT", text).into();
            }
            Error::NotReady | Error::Unavailable => {
                ("UNAVAILABLE", "The store isn't there, try again later")
            }
            _ => ("CANNOT", "That can't be done"),
        };
        if error.is_temporary() {
            tracing::warn!(kind = kind::DELIVERY, %error, "the store didn't do what an IMAP client asked");
        }
        Reply::no(code, text).into()
    }
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Self {
        Self::Reply(refusal.into())
    }
}

impl From<Refusal> for Reply {
    fn from(refusal: Refusal) -> Self {
        let (code, text) = match refusal {
            Refusal::NotFound => ("NONEXISTENT", "It isn't there any more"),
            Refusal::NoSuchMailbox => ("TRYCREATE", "There's no such mailbox"),
            Refusal::NoSuchObject => ("UNAVAILABLE", "The message was lost on the way, try again"),
            Refusal::Changed => ("EXPUNGEISSUED", "It was changed meanwhile"),
            Refusal::AlreadyExists => ("ALREADYEXISTS", "There's a mailbox of that name"),
            Refusal::HasChildren => ("HASCHILDREN", "It has mailboxes in it"),
            Refusal::Inbox => ("CANNOT", "The inbox stays what it is"),
            Refusal::Loop => ("CANNOT", "It would be inside itself"),
            Refusal::OverLimit => ("LIMIT", "A limit is reached"),
            _ => ("CANNOT", "That can't be done"),
        };
        Self::no(code, text)
    }
}
