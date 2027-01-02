//! What can go wrong with a journal.

use std::io;

use crate::report::Finding;

/// Why a journal couldn't be read or written. Never holds anything from inside the seal (CRY.8).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A file couldn't be opened or sealed, for a reason other than damage: a key that isn't there,
    /// or a version this build doesn't know. Nothing was written.
    #[error(transparent)]
    Container(#[from] hopmail_container::Error),
    /// The filesystem said no.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// Something whole that this build can't make sense of: another build wrote it.
    #[error("not in a form known here: {0}")]
    Malformed(&'static str),
    /// A value that a later version may have given a meaning.
    #[error("{0} isn't known here")]
    Unknown(&'static str),
    /// Over a limit of the format.
    #[error("too large: {0}")]
    TooLarge(&'static str),
    /// The caller asked for something a journal doesn't allow.
    #[error("can't be written: {0}")]
    Invalid(&'static str),
    /// There's no journal here: no segment and no checkpoint, in either copy.
    #[error("there is no journal here")]
    Missing,
    /// There's a journal here already.
    #[error("there is a journal here already")]
    Exists,
    /// The account has no current key.
    #[error("the account has no key to seal with")]
    NoKey,
    /// The journal was written under a higher term than the one given (UPG.2).
    #[error("term {given} is lower than term {found} in the journal")]
    Term {
        /// The caller's.
        given: u64,
        /// The journal's.
        found: u64,
    },
    /// Commits that may have been acknowledged are gone from both copies. Nothing was written, so
    /// that a backup can still fill the hole. [`read`](crate::read) gives what's left.
    #[error("the journal is damaged after commit {after}, in both copies")]
    Lost {
        /// The last commit that verifies.
        after: u64,
        /// Everything found wrong.
        findings: Vec<Finding>,
    },
}

/// A result with this crate's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
