//! The root key, sealed to the recovery key.

use ciborium::Value;
use hopmail_core::secret::SecretVec;

use crate::cbor::{self, Document};
use crate::copies::{Contents, TwoCopies};
use crate::error::{Error, Result};
use crate::key::{Key, RecoveryKey, RootKey};
use crate::metadata::Kind;

/// The files `recovery` and `recovery.2`.
pub type RecoveryFile = TwoCopies<RootKeys>;

/// The root key. While it's being replaced, the old one and the new.
#[derive(Clone)]
pub struct RootKeys(Vec<RootKey>);

impl RootKeys {
    /// Just one.
    pub fn one(key: RootKey) -> Self {
        Self(vec![key])
    }

    /// The old one and its replacement.
    pub fn both(old: RootKey, new: RootKey) -> Self {
        Self(vec![old, new])
    }

    /// The keys, at least one.
    pub fn keys(&self) -> &[RootKey] {
        &self.0
    }
}

impl Contents for RootKeys {
    type Opener = RecoveryKey;
    const KIND: Kind = Kind::Recovery;
    const NAMES: [&'static str; 2] = ["recovery", "recovery.2"];

    fn encode(&self, _recovery: &Key) -> Result<SecretVec> {
        let keys = self.0.iter().map(|k| {
            Value::Array(vec![
                Value::Bytes(k.as_ref().id().to_vec()),
                Value::Bytes(k.as_ref().expose().to_vec()),
            ])
        });
        cbor::encode(Document::new(Value::Map(vec![(
            0.into(),
            Value::Array(keys.collect()),
        )])))
    }

    fn decode(bytes: &[u8], _recovery: &Key) -> Result<Self> {
        const BAD: Error = Error::Malformed("the sealed root key isn't laid out as one");
        let document = cbor::decode(bytes)?;
        let [(zero, keys)] = document.value().as_map().ok_or(BAD)?.as_slice() else {
            return Err(BAD);
        };
        let keys = keys.as_array().ok_or(BAD)?;
        if cbor::uint(zero) != Some(0) || keys.is_empty() {
            return Err(BAD);
        }
        let keys = keys.iter().map(root_key);
        Ok(Self(keys.collect::<Option<_>>().ok_or(BAD)?))
    }
}

/// A root key whose id is the one that follows from it.
fn root_key(value: &Value) -> Option<RootKey> {
    let [id, key] = value.as_array()?.as_slice() else {
        return None;
    };
    let key = RootKey::from_bytes(cbor::bytes(key)?);
    (cbor::bytes(id)? == &key.as_ref().id()).then_some(key)
}
