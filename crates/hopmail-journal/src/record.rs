//! What a commit is made of.

use std::fmt;

use ciborium::Value;
use hopmail_container::cbor::{self, Document};
use hopmail_core::secret::{SecretVec, Zeroize};

use crate::error::{Error, Result};

/// One change: the whole new value of something, or that it's gone. What the kinds, keys and values
/// mean is the store's business.
#[derive(Clone)]
pub struct Record {
    /// What it is, as `docs/storage/schema.md` numbers it.
    pub kind: u64,
    /// Which one.
    pub key: Vec<u8>,
    /// Its whole new value, a map with unsigned numbers as keys; `None` for a tombstone.
    pub value: Option<Document>,
}

impl Record {
    /// Something's whole new value: a map with unsigned numbers as keys.
    pub fn set(kind: u64, key: impl Into<Vec<u8>>, value: Document) -> Self {
        Self {
            kind,
            key: key.into(),
            value: Some(value),
        }
    }

    /// A tombstone.
    pub fn removed(kind: u64, key: impl Into<Vec<u8>>) -> Self {
        Self {
            kind,
            key: key.into(),
            value: None,
        }
    }

    pub(crate) fn encode(&self) -> Result<SecretVec> {
        let value = self.value.as_ref().map(Document::value);
        if !value.is_none_or(is_value) {
            return Err(Error::Invalid("a record whose value isn't a map of fields"));
        }
        Ok(cbor::encode(Document::new(Value::Array(vec![
            self.kind.into(),
            Value::Bytes(self.key.clone()),
            value.cloned().unwrap_or(Value::Null),
        ])))?)
    }

    pub(crate) fn decode(value: &Value) -> Result<Self> {
        const BAD: Error = Error::Malformed("a record");
        let [kind, key, value] = value.as_array().ok_or(BAD)?.as_slice() else {
            return Err(BAD);
        };
        if !value.is_null() && !is_value(value) {
            return Err(BAD);
        }
        Ok(Self {
            kind: uint(kind).ok_or(BAD)?,
            key: key.as_bytes().ok_or(BAD)?.clone(),
            value: (!value.is_null()).then(|| Document::new(value.clone())),
        })
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// A key can be a contact's UID, and a value anything: neither is shown.
impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("kind", &self.kind)
            .field("removed", &self.value.is_none())
            .finish_non_exhaustive()
    }
}

fn is_value(value: &Value) -> bool {
    value
        .as_map()
        .is_some_and(|m| m.iter().all(|(key, _)| uint(key).is_some()))
}

/// `value` as an unsigned number.
pub(crate) fn uint(value: &Value) -> Option<u64> {
    value.as_integer().and_then(|n| n.try_into().ok())
}
