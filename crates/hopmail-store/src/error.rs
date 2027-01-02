//! What goes wrong with files, and what callers are told of it.
//!
//! A caller learns only what it can act on. What a person must act on is logged here, once, with
//! its kind (OBS.3), and never with anything from inside the seal (CRY.8).

use std::io::{self, ErrorKind};
use std::path::PathBuf;

use hopmail_container::Error as Sealed;
use hopmail_core::telemetry::kind;
use hopmail_journal::Error as Journal;
use hopmail_model::Error;

/// Why a volume can't be opened.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OpenError {
    /// The filesystem said no.
    #[error("{path}: {error}")]
    Io {
        /// What was to be read or written.
        path: PathBuf,
        /// What it said.
        error: io::Error,
    },
    /// Another store has it (UPG.1).
    #[error("another process holds the volume")]
    Held,
    /// Locks and fsync mean less there (UPG.3).
    #[error("the volume is on a network filesystem, or one that may be ({0:#x}): use a local one")]
    Network(u64),
    /// A later version wrote it (UPG.5), or something else did.
    #[error("FORMAT: this build doesn't know `{0}`")]
    Format(String),
    /// The root key's file doesn't hold one.
    #[error("the root key's file: {0}")]
    RootKey(hopmail_container::WrittenKeyError),
    /// The keyring can't be opened. Most often the root key is another volume's.
    #[error("the keyring: {0}")]
    Keyring(Sealed),
    /// The server's own journal can't be opened.
    #[error("the server's journal: {0}")]
    Journal(#[from] Journal),
    /// It can't be made here: there's something that would be lost.
    #[error("there are accounts here, but no FORMAT: this was a volume, and isn't touched")]
    Accounts,
}

impl OpenError {
    /// Says which file an I/O error is about.
    pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(io::Error) -> Self {
        let path = path.into();
        move |error| Self::Io { path, error }
    }
}

/// An I/O error, for the caller.
pub(crate) fn io(error: &io::Error, what: &'static str) -> Error {
    match error.kind() {
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => {
            tracing::error!(kind = kind::QUEUE_FULL, what, "the volume is full");
            Error::Full
        }
        // Whoever asks has a name for it, so it was there.
        ErrorKind::NotFound => {
            tracing::error!(kind = kind::DAMAGE, what, "a file is missing");
            Error::Damaged
        }
        _ => {
            tracing::error!(kind = kind::SPOOL_IO, what, %error, "the volume can't be used");
            Error::Unavailable
        }
    }
}

/// A container's error, for the caller.
pub(crate) fn sealed(error: &Sealed, what: &'static str) -> Error {
    match error {
        Sealed::Io(e) => io(e, what),
        Sealed::TooLarge(_) => Error::TooLarge { max: 1 << 30 },
        _ => {
            tracing::error!(kind = kind::DAMAGE, what, %error, "a file doesn't verify");
            Error::Damaged
        }
    }
}

/// A journal's error, for the caller.
pub(crate) fn journal(error: &Journal) -> Error {
    const WHAT: &str = "a journal";
    match error {
        Journal::Io(e) => io(e, WHAT),
        Journal::Container(e) => sealed(e, WHAT),
        Journal::TooLarge(_) => Error::TooLarge { max: 16 << 20 },
        _ => {
            tracing::error!(kind = kind::STATE_DB, %error, "a journal can't be written");
            Error::Unavailable
        }
    }
}
