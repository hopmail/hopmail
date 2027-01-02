//! Sealed objects: bytes that are written once and never change.

use std::ops::Range;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::{ObjectId, Plaintext, Result, WriteId};

/// Some of an object's bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRange {
    /// The first byte, from 0.
    pub start: u64,
    /// How many.
    pub len: u64,
}

impl ByteRange {
    /// All of it.
    pub const WHOLE: Self = Self {
        start: 0,
        len: u64::MAX,
    };

    /// The part of this that lies within `size` bytes.
    pub fn within(self, size: usize) -> Range<usize> {
        let cut = |n: u64| usize::try_from(n).unwrap_or(usize::MAX).min(size);
        cut(self.start)..cut(self.start.saturating_add(self.len))
    }
}

/// An object, without its bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectInfo {
    /// The object.
    pub id: ObjectId,
    /// Its size in bytes.
    pub size: u64,
}

/// Reading objects, and uploading ones that aren't in anything yet.
///
/// A session sees only its own account's objects, and only those its protocol may read: a
/// calendar's password can't read mail (PWD.5). Any other is [`NotFound`](crate::Error::NotFound).
#[async_trait]
pub trait Objects: Send + Sync {
    /// Keeps `bytes`, durably, for at least a day or for as long as something uses them. A retry
    /// with the same `id` gives the same object.
    ///
    /// This may take a commit, one in which nothing a client can see has changed.
    async fn upload(&self, id: WriteId, bytes: Plaintext) -> Result<ObjectInfo>;

    /// An object's size.
    async fn info(&self, object: ObjectId) -> Result<ObjectInfo>;

    /// The bytes of `object` in `range`. A range past the end gives what there is, maybe nothing.
    /// Every byte given has been verified (STO.3).
    async fn read(&self, object: ObjectId, range: ByteRange) -> Result<Plaintext>;
}
