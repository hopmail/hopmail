//! Deterministic CBOR (RFC 8949, section 4.2.1), as far as the schema uses it.

use std::collections::BTreeMap;

use ciborium::Value;

/// A map whose keys are numbers, as every map of the schema is.
pub type Fields = BTreeMap<u64, Value>;

/// The one value these bytes are. `Err` says why they aren't one.
pub fn decode(bytes: &[u8]) -> Result<Value, &'static str> {
    let mut rest = bytes;
    let value: Value = ciborium::from_reader(&mut rest).map_err(|_| "isn't CBOR")?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err("has bytes after its CBOR")
    }
}

/// Whether these bytes are the only ones that say `value`: shortest forms, and keys in order.
pub fn is_deterministic(bytes: &[u8], value: &Value) -> bool {
    let mut again = Vec::with_capacity(bytes.len());
    ciborium::into_writer(value, &mut again).is_ok() && again == bytes && ordered(value)
}

fn ordered(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().all(ordered),
        Value::Tag(_, inner) => ordered(inner),
        Value::Map(pairs) => {
            let encoded = pairs.iter().map(|(key, _)| {
                let mut out = Vec::new();
                ciborium::into_writer(key, &mut out).map(|()| out).ok()
            });
            let keys: Option<Vec<_>> = encoded.collect();
            keys.is_some_and(|k| k.is_sorted_by(|a, b| a < b))
                && pairs.iter().all(|(k, v)| ordered(k) && ordered(v))
        }
        _ => true,
    }
}

/// The map's fields by number. `None` if it isn't a map, or a key isn't a number or is there twice.
pub fn fields(value: Value) -> Option<Fields> {
    let Value::Map(pairs) = value else {
        return None;
    };
    let mut out = Fields::new();
    for (key, value) in pairs {
        if out.insert(uint(&key)?, value).is_some() {
            return None;
        }
    }
    Some(out)
}

/// Whether a map has a number above the highest the schema gives it, or isn't encoded
/// deterministically.
pub fn odd(bytes: &[u8], highest: u64) -> bool {
    let Ok(value) = decode(bytes) else {
        return true;
    };
    !is_deterministic(bytes, &value)
        || fields(value).is_none_or(|f| f.last_key_value().is_some_and(|(n, _)| *n > highest))
}

pub fn uint(value: &Value) -> Option<u64> {
    u64::try_from(value.as_integer()?).ok()
}

pub fn int(value: &Value) -> Option<i64> {
    i64::try_from(value.as_integer()?).ok()
}

pub fn bytes<const N: usize>(value: &Value) -> Option<[u8; N]> {
    value.as_bytes()?.as_slice().try_into().ok()
}

pub fn text(value: &Value) -> Option<String> {
    value.as_text().map(ToOwned::to_owned)
}

pub fn flag(value: &Value) -> Option<bool> {
    value.as_bool()
}

/// Every item of an array, each read by `item`.
pub fn list<T>(value: &Value, item: impl Fn(&Value) -> Option<T>) -> Option<Vec<T>> {
    value.as_array()?.iter().map(item).collect()
}

#[cfg(test)]
mod tests {
    use super::{decode, is_deterministic};

    #[test]
    fn only_the_shortest_form_in_order_is_deterministic() {
        let says = |hex: &str| {
            let bytes = hex::decode(hex).unwrap();
            is_deterministic(&bytes, &decode(&bytes).unwrap())
        };
        assert!(says("a2000101a0"));
        assert!(!says("a201a00001"), "keys out of order");
        assert!(!says("a200010001"), "a key twice");
        assert!(!says("a1001801"), "a number in a longer form");
        assert!(!says("9f01ff"), "a list without a length");
        assert!(decode(&[0x01, 0x01]).is_err());
        assert!(decode(&[0x82, 0x01]).is_err());
    }
}
