//! Deterministic CBOR (RFC 8949, section 4.2.1): one way to write each value.
//!
//! The library underneath writes the shortest numbers but keeps maps as it's given them, and reads
//! any form. So [`encode`] sorts every map's keys by their encoded bytes, and [`decode`] accepts
//! only what [`encode`] would have written: shortest forms, known lengths, sorted keys, no key
//! twice, and nothing after the value.

use std::io;

use ciborium::Value;
use hopmail_core::secret::{SecretVec, Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// A CBOR value whose strings are zeroed when it's dropped.
#[derive(Clone)]
pub struct Document(Value);

impl Document {
    /// Takes `value` over.
    pub fn new(value: Value) -> Self {
        Self(value)
    }

    /// The value.
    pub fn value(&self) -> &Value {
        &self.0
    }

    /// Adds an entry, if this is a map.
    pub(crate) fn push(&mut self, key: Value, value: Value) {
        if let Value::Map(map) = &mut self.0 {
            map.push((key, value));
        }
    }
}

impl Drop for Document {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

fn wipe(value: &mut Value) {
    match value {
        Value::Bytes(b) => b.zeroize(),
        Value::Text(t) => t.zeroize(),
        Value::Tag(_, v) => wipe(v),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Map(m) => m.iter_mut().for_each(|(k, v)| {
            wipe(k);
            wipe(v);
        }),
        _ => {}
    }
}

/// Encodes `value`, sorting its maps. Fails if a map has a key twice.
pub fn encode(mut value: Document) -> Result<SecretVec> {
    sort(&mut value.0)?;
    let mut out = SecretVec::default();
    ciborium::into_writer(&value.0, &mut out)
        .map_err(|_| Error::Invalid("a value CBOR can't hold"))?;
    Ok(out)
}

/// Decodes the one value that `bytes` are, and refuses any form but the deterministic one.
pub fn decode(bytes: &[u8]) -> Result<Document> {
    const BAD: Error = Error::Malformed("not deterministic CBOR");
    let mut rest = bytes;
    let mut buffer = Zeroizing::new([0; 4096]);
    let value = Document(
        ciborium::de::from_reader_with_buffer(&mut rest, buffer.as_mut_slice()).map_err(|_| BAD)?,
    );
    let mut same = Same(bytes);
    let written = ciborium::into_writer(&value.0, &mut same);
    if !rest.is_empty() || written.is_err() || !same.0.is_empty() || !sorted(&value.0) {
        return Err(BAD);
    }
    Ok(value)
}

fn encoded(key: &Value) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    ciborium::into_writer(key, &mut *out).expect("a Vec takes every byte");
    out
}

fn sort(value: &mut Value) -> Result<()> {
    match value {
        Value::Tag(_, v) => sort(v),
        Value::Array(a) => a.iter_mut().try_for_each(sort),
        Value::Map(m) => {
            for (k, v) in m.iter_mut() {
                sort(k)?;
                sort(v)?;
            }
            m.sort_by(|(a, _), (b, _)| encoded(a).cmp(&*encoded(b)));
            if m.windows(2).any(|w| encoded(&w[0].0) == encoded(&w[1].0)) {
                return Err(Error::Invalid("a map with the same key twice"));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn sorted(value: &Value) -> bool {
    match value {
        Value::Tag(_, v) => sorted(v),
        Value::Array(a) => a.iter().all(sorted),
        Value::Map(m) => {
            m.iter().all(|(k, v)| sorted(k) && sorted(v))
                && m.windows(2).all(|w| *encoded(&w[0].0) < *encoded(&w[1].0))
        }
        _ => true,
    }
}

/// A writer that accepts only the bytes it holds.
struct Same<'a>(&'a [u8]);

impl io::Write for Same<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .strip_prefix(bytes)
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `value` as an unsigned number.
pub(crate) fn uint(value: &Value) -> Option<u64> {
    value.as_integer().and_then(|n| n.try_into().ok())
}

/// `value` as a signed number.
pub(crate) fn int(value: &Value) -> Option<i64> {
    value.as_integer().and_then(|n| n.try_into().ok())
}

/// `value` as exactly `N` bytes.
pub(crate) fn bytes<const N: usize>(value: &Value) -> Option<&[u8; N]> {
    value.as_bytes()?.as_slice().try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(hex: &str) {
        let bytes = hex::decode(hex).unwrap();
        assert!(decode(&bytes).is_err(), "{hex}");
    }

    #[test]
    fn maps_are_written_in_the_order_of_their_encoded_keys() {
        // The order of RFC 8949, section 4.2.1's own example.
        let keys = [
            Value::from(false),
            Value::from(vec![Value::from(-1)]),
            Value::from("aa"),
            Value::from("z"),
            Value::from(-1),
            Value::from(100),
            Value::from(10),
        ];
        let map = Value::Map(keys.into_iter().map(|k| (k, Value::Null)).collect());
        let bytes = encode(Document::new(map)).unwrap();
        assert_eq!(
            hex::encode(&bytes),
            "a70af61864f620f6617af6626161f68120f6f4f6"
        );
        decode(&bytes).unwrap();
    }

    #[test]
    fn a_key_twice_is_refused_both_ways() {
        let twice = vec![(Value::from(1), Value::Null), (Value::from(1), Value::Null)];
        assert!(encode(Document::new(Value::Map(twice))).is_err());
        refused("a201f601f6");
    }

    #[test]
    fn other_forms_of_the_same_value_are_refused() {
        for other in [
            "1800",               // 0 in two bytes
            "190001",             // 1 in three
            "5f4101ff",           // bytes of unknown length
            "9f01ff",             // an array of unknown length
            "bf01f6ff",           // a map of unknown length
            "a202f601f6",         // keys out of order
            "fb3ff8000000000000", // 1.5 in eight bytes
            "0000",               // something after the value
            "82a202f601f600",     // out of order, further in
            "18",                 // cut short
            "",
        ] {
            refused(other);
        }
    }

    #[test]
    fn a_dropped_value_leaves_no_strings() {
        let text = || Value::from("secret");
        let mut value = Value::Map(vec![(
            text(),
            Value::Array(vec![vec![7u8; 4].into(), text()]),
        )]);
        wipe(&mut value);
        let nothing = Value::Array(vec![Value::Bytes(vec![]), "".into()]);
        assert_eq!(value, Value::Map(vec![("".into(), nothing)]));
    }

    #[test]
    fn deep_nesting_is_refused() {
        refused(&"81".repeat(100_000));
    }
}
