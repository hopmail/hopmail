//! Plaintext and secrets as they cross the contract.
//!
//! Both are zeroed when the last holder drops them and say nothing through `Debug`. Serialising
//! one writes what it holds: that's for the sockets between hopmail's own processes, never for a
//! log or a file. What a serialiser buffers on the way isn't zeroed by these types.

use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use hopmail_core::secret::{ExposeSecret as _, SecretString, SecretVec};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ByteRange;

/// Someone's bytes: a message, a part of one, an upload. Cloning shares them.
#[derive(Clone, Default)]
pub struct Plaintext(Arc<SecretVec>);

impl Plaintext {
    /// Takes `bytes` over.
    pub fn new(bytes: impl Into<Self>) -> Self {
        bytes.into()
    }

    /// The bytes in `range`, as far as there are any. A whole range copies nothing.
    #[must_use]
    pub fn slice(&self, range: ByteRange) -> Self {
        let inside = range.within(self.len());
        if inside.len() == self.len() {
            return self.clone();
        }
        let mut part = SecretVec::with_capacity(inside.len());
        part.extend_from_slice(&self[inside]);
        part.into()
    }
}

impl Deref for Plaintext {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl From<SecretVec> for Plaintext {
    fn from(bytes: SecretVec) -> Self {
        Self(Arc::new(bytes))
    }
}

impl From<Vec<u8>> for Plaintext {
    fn from(bytes: Vec<u8>) -> Self {
        SecretVec::from_vec(bytes).into()
    }
}

impl From<&[u8]> for Plaintext {
    fn from(bytes: &[u8]) -> Self {
        bytes.to_vec().into()
    }
}

impl PartialEq for Plaintext {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Eq for Plaintext {}

impl fmt::Debug for Plaintext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Plaintext({} bytes)", self.len())
    }
}

impl Serialize for Plaintext {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self)
    }
}

impl<'de> Deserialize<'de> for Plaintext {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Bytes;
        impl<'de> Visitor<'de> for Bytes {
            type Value = Plaintext;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bytes")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Plaintext, E> {
                Ok(v.into())
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Plaintext, E> {
                Ok(v.into())
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Plaintext, A::Error> {
                let mut bytes = SecretVec::default();
                while let Some(b) = seq.next_element::<u8>()? {
                    bytes.extend_from_slice(&[b]);
                }
                Ok(bytes.into())
            }
        }
        d.deserialize_byte_buf(Bytes)
    }
}

/// A password or a written key.
#[derive(Clone)]
pub struct SecretText(SecretString);

impl SecretText {
    /// The text. Keep it out of anything that outlives the use.
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl From<String> for SecretText {
    fn from(text: String) -> Self {
        Self(text.into())
    }
}

impl From<&str> for SecretText {
    fn from(text: &str) -> Self {
        Self(text.into())
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText")
    }
}

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_cross_a_socket_unchanged() {
        let all: Plaintext = (0..=255).collect::<Vec<u8>>().into();
        let mut cbor = Vec::new();
        ciborium::into_writer(&all, &mut cbor).unwrap();
        assert_eq!(cbor.len(), 256 + 3, "a byte string, not an array");
        assert_eq!(
            ciborium::from_reader::<Plaintext, _>(&cbor[..]).unwrap(),
            all
        );
        let json = serde_json::to_string(&all).unwrap();
        assert_eq!(serde_json::from_str::<Plaintext>(&json).unwrap(), all);
    }

    #[test]
    fn debug_shows_nothing() {
        assert_eq!(
            format!("{:?}", Plaintext::new(&b"hi"[..])),
            "Plaintext(2 bytes)"
        );
        assert_eq!(format!("{:?}", SecretText::from("hi")), "SecretText");
    }

    #[test]
    fn a_slice_is_cut_at_the_end() {
        let p = Plaintext::new(&b"abcdef"[..]);
        let cut = |start, len| p.slice(ByteRange { start, len }).to_vec();
        assert_eq!(cut(1, 2), b"bc");
        assert_eq!(cut(4, 9), b"ef");
        assert_eq!(cut(6, 1), b"");
        assert_eq!(cut(u64::MAX, u64::MAX), b"");
        assert_eq!(p.slice(ByteRange::WHOLE), p);
    }
}
