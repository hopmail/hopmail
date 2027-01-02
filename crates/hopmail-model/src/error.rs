//! What can go wrong with a call as a whole. What can go wrong with one change of a write is
//! [`Refusal`](crate::Refusal).

use serde::{Deserialize, Serialize};

use crate::Ended;

/// The answer to a call.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Why a call wasn't done. None of them names an address, a subject or a secret, so any may be
/// logged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The credential isn't good for this protocol. Never says which part was wrong (PWD.12).
    #[error("sign-in refused")]
    Denied,
    /// Too many wrong guesses at this id or from this network (PWD.9).
    #[error("try again in {retry_after_ms} ms")]
    SlowDown {
        /// How long to wait.
        retry_after_ms: u64,
    },
    /// The session is over. Close the client's connection (PWD.8).
    #[error("the session has ended")]
    SessionEnded(Ended),
    /// There's no such thing in this account, or this session may not know of it.
    #[error("not found")]
    NotFound,
    /// It's there already, or an address of it belongs to another account.
    #[error("already exists")]
    AlreadyExists,
    /// No account has this address.
    #[error("no such recipient")]
    UnknownRecipient,
    /// The state the whole write depended on isn't the current one (FLO.8).
    #[error("something has changed since")]
    Stale,
    /// The changes since that state aren't known: it's from another life of the volume, from a
    /// commit that hasn't happened, or older than what's remembered.
    #[error("can't calculate the changes since then")]
    CannotCalculate,
    /// It's over a limit, in bytes or in number.
    #[error("over the limit of {max}")]
    TooLarge {
        /// The limit.
        max: u64,
    },
    /// The request makes no sense, and never will.
    #[error("invalid: {0}")]
    Invalid(String),
    /// The volume's recovery key hasn't been typed back yet (KEY.5).
    #[error("the volume isn't ready")]
    NotReady,
    /// The disk, or this account, is full.
    #[error("no space")]
    Full,
    /// What's stored doesn't verify. Someone has been alerted.
    #[error("damaged")]
    Damaged,
    /// The store can't be reached, or failed. Whether the call was done isn't known: retry with
    /// the same write id.
    #[error("unavailable")]
    Unavailable,
    /// This session's protocol, or this store, doesn't have it.
    #[error("not supported")]
    Unsupported,
}

impl Error {
    /// Whether the same call may work later. An SMTP front end answers `4xx` if so, and `5xx` if
    /// not (INB.2).
    pub fn is_temporary(&self) -> bool {
        matches!(
            self,
            Self::SlowDown { .. } | Self::NotReady | Self::Full | Self::Damaged | Self::Unavailable
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// INB.2: mail is tried again after one of these, and bounced after any other.
    #[test]
    fn only_what_may_pass_is_temporary() {
        let temporary = [
            Error::SlowDown { retry_after_ms: 1 },
            Error::NotReady,
            Error::Full,
            Error::Damaged,
            Error::Unavailable,
        ];
        let permanent = [
            Error::Denied,
            Error::SessionEnded(Ended::Revoked),
            Error::SessionEnded(Ended::Suspended),
            Error::SessionEnded(Ended::Closed),
            Error::NotFound,
            Error::AlreadyExists,
            Error::UnknownRecipient,
            Error::Stale,
            Error::CannotCalculate,
            Error::TooLarge { max: 1 },
            Error::Invalid(String::new()),
            Error::Unsupported,
        ];
        for error in &temporary {
            assert!(error.is_temporary(), "{error:?}");
        }
        for error in &permanent {
            assert!(!error.is_temporary(), "{error:?}");
        }
        // A new variant doesn't compile until it's here, and then belongs in a list above.
        for error in temporary.iter().chain(&permanent) {
            match error {
                Error::Denied
                | Error::SlowDown { .. }
                | Error::SessionEnded(Ended::Revoked | Ended::Suspended | Ended::Closed)
                | Error::NotFound
                | Error::AlreadyExists
                | Error::UnknownRecipient
                | Error::Stale
                | Error::CannotCalculate
                | Error::TooLarge { .. }
                | Error::Invalid(_)
                | Error::NotReady
                | Error::Full
                | Error::Damaged
                | Error::Unavailable
                | Error::Unsupported => {}
            }
        }
    }
}
