//! What can go wrong with a container.

use std::io;

/// Why a file couldn't be read or written. Never holds a key or anything from inside the seal
/// (CRY.8).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The filesystem said no.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The file doesn't start as a container does.
    #[error("not a container")]
    NotAContainer,
    /// A container version this build can't read.
    #[error("container version {0} isn't known here")]
    Version(u16),
    /// A suite this build can't read.
    #[error("suite {0} isn't known here")]
    Suite(u16),
    /// Suite 2: sealed to recipients' public keys.
    #[error("sealed to recipients (suite 2), which this build can't open")]
    Recipients,
    /// A value that a later version may have given a meaning.
    #[error("{0} isn't known here")]
    Unknown(&'static str),
    /// Sealed under a key that isn't the one given.
    #[error("sealed under another key")]
    OtherKey,
    /// The bytes aren't those that were written.
    #[error("damaged: {0}")]
    Damaged(&'static str),
    /// Something whole that this build can't make sense of. Inside the seal, every byte is as it was
    /// written, so another build wrote it.
    #[error("not in a form known here: {0}")]
    Malformed(&'static str),
    /// A sound file, in the wrong place.
    #[error("not the file expected here: {0}")]
    Misplaced(&'static str),
    /// Over a limit of the format.
    #[error("too large: {0}")]
    TooLarge(&'static str),
    /// The caller asked for something the format doesn't allow.
    #[error("can't be written: {0}")]
    Invalid(&'static str),
    /// A [`Sealer`](crate::Sealer) that has sealed its last frame, or failed.
    #[error("nothing more can be sealed in this file")]
    Spent,
    /// Neither copy of a key file exists.
    #[error("neither copy exists")]
    Missing,
    /// Both copies of a key file verify, with one generation and different contents.
    #[error("the two copies have the same generation and differ")]
    Disagree,
    /// An earlier write of a key file failed half-way: open it again first (KEY.4).
    #[error("an earlier write failed; the file must be opened again")]
    Stale,
}

/// A result with this crate's [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
