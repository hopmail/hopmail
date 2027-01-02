//! The standalone reader: a stranger with the recovery key, the storage pages and ordinary libraries.
//! It shares no code with the server, so the two check each other.
//!
//! It's written from `docs/storage/`, and never writes to a volume. [`verify()`] says everything that's
//! wrong with one; [`extract()`] writes what it holds as plain files.

mod cbor;
mod container;
mod extract;
mod journal;
mod key;
mod records;
mod report;
mod trailers;
mod volume;

pub use container::{Fault, Header, Meta, Opened, Place, Purpose, open};
pub use extract::{Written, extract};
pub use key::{Key, KeyError, KeyText, key_id};
pub use report::{Finding, Report, Severity};
pub use volume::verify;

/// 16 random bytes that name a file, an account, a key or a record.
pub type Id = [u8; 16];

/// A SHA-256, a commitment or a chain hash.
pub type Hash = [u8; 32];

/// The server's own account.
pub const SERVER: Id = [0; 16];

/// Why not everything was read or written out.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The volume isn't a directory that can be read.
    #[error("the volume can't be read: {0}")]
    Volume(std::io::Error),
    /// Neither copy of the keyring opens with the key that was given.
    #[error("no keyring opens with this key")]
    Locked(Report),
    /// The directory to write to is inside the volume, which is never written to.
    #[error("the output directory is inside the volume")]
    Inside,
    /// The directory to write to has something in it.
    #[error("the output directory isn't empty")]
    NotEmpty,
    /// The directory to write to can't be used. Nothing was written out.
    #[error("can't write the output: {0}")]
    Output(std::io::Error),
    /// Writing failed partway: some of the output is there, and some isn't.
    #[error("the output isn't complete, as writing it failed: {why}")]
    Stopped {
        /// What was found until then.
        report: Report,
        /// What was written until then.
        written: Written,
        /// What failed.
        why: std::io::Error,
    },
}
