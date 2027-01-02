//! The container: the one file format for everything hopmail-server keeps at rest, and the two small
//! files that hold its keys.
//!
//! The format is `docs/storage/container.md`, and what's inside the seal `docs/storage/schema.md`.
//! Nothing here knows accounts, mail or where files go: an id is 16 plain bytes, and a caller says
//! what it expects to find at a path.
//!
//! | To | Use |
//! | --- | --- |
//! | Write a file, once and durably | [`write()`] |
//! | Read one, whole or in part | [`Reader`] |
//! | Check a closed file without a key | [`check_closed`] |
//! | Keep account keys, and the root key sealed for recovery | [`KeyringFile`], [`RecoveryFile`] |
//! | Make, write down and type in the root and recovery keys | [`RootKey`], [`RecoveryKey`] |
//! | Seal a journal's own frames | [`Header`], [`Sealer`], [`Opener`] |
//! | Encode and decode what's inside | [`cbor`] |
//!
//! Each module uses only those before it in this list: `error`, `random`, `cbor`, `key`, `seal`,
//! `layout`, `header`, `metadata`, `compress`, `source`, `read`, `durable`, `write`, `copies`,
//! `keyring` and `recovery`.
//!
//! # Memory
//!
//! Keys and plaintext are zeroed when dropped (KEY.6). What this can't reach: the working memory of
//! the zstd library, which is why a file of keys isn't compressed, and a CBOR string longer than the
//! decoder's buffer while it grows, which no key is. See
//! [`hopmail_core::secret`] for what the host has to do about that.

mod compress;
mod copies;
mod durable;
mod error;
mod header;
mod key;
mod keyring;
mod layout;
mod metadata;
mod random;
mod read;
mod recovery;
mod seal;
mod source;
mod write;

pub mod cbor;

#[cfg(test)]
mod tests;

pub use copies::{Contents, Restored, TwoCopies, Why};
pub use durable::is_temporary;
pub use error::{Error, Result};
pub use header::{Header, Purpose};
pub use key::{
    Id, Key, MasterKey, MasterKind, Recovery, RecoveryKey, Root, RootKey, SERVER, WrittenKeyError,
    random_id,
};
pub use keyring::{AccountKey, Keyring, KeyringFile};
pub use layout::TRAILER_LEN;
pub use metadata::{About, Checkpoint, Edge, Encoding, Envelope, Kind, Metadata};
pub use read::{Place, Reader, check_closed};
pub use recovery::{RecoveryFile, RootKeys};
pub use seal::{Opener, Sealer, TAG_LEN};
pub use source::Source;
pub use write::{Written, write};
