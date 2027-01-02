//! Reading JSON as JMAP wants it: I-JSON (RFC 7493), where no object has two members of one name,
//! and every integer is one that a double holds exactly.

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// The largest integer JMAP has, 2⁵³ − 1 (RFC 8620 section 1.3).
pub(crate) const MAX_INT: u64 = (1 << 53) - 1;

/// Reads the one value `bytes` hold.
pub(crate) fn read(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    let mut json = serde_json::Deserializer::from_slice(bytes);
    let value = json.deserialize_any(Strict)?;
    json.end()?;
    Ok(value)
}

/// What any value weighs, besides what's in it.
pub(crate) const OVERHEAD: usize = 8;

/// About how many bytes `value` takes, without writing it.
pub(crate) fn weight(value: &Value) -> usize {
    match value {
        Value::String(s) => OVERHEAD + s.len(),
        Value::Array(all) => all.iter().map(weight).sum::<usize>() + OVERHEAD,
        Value::Object(map) => weight_of(map),
        _ => OVERHEAD,
    }
}

/// [`weight`] of an object.
pub(crate) fn weight_of(map: &Map<String, Value>) -> usize {
    map.iter().map(|(k, v)| k.len() + weight(v)).sum::<usize>() + OVERHEAD
}

struct Strict;

impl<'de> DeserializeSeed<'de> for Strict {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

fn too_large<E: de::Error>() -> E {
    E::custom("an integer that a double can't hold")
}

impl<'de> Visitor<'de> for Strict {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        if v > MAX_INT {
            return Err(too_large());
        }
        Ok(v.into())
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        if v.unsigned_abs() > MAX_INT {
            return Err(too_large());
        }
        Ok(v.into())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        // An integer too long for `u64` comes as this. Above 2⁵³ every double is an integer.
        #[allow(clippy::cast_precision_loss, reason = "2⁵³ − 1 is exact")]
        if v.abs() > MAX_INT as f64 {
            return Err(too_large());
        }
        Ok(v.into())
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut all = Vec::new();
        while let Some(value) = seq.next_element_seed(Self)? {
            all.push(value);
        }
        Ok(all.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut all = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            let value = map.next_value_seed(Self)?;
            if all.insert(name, value).is_some() {
                // The name may be someone's text, so it isn't told.
                return Err(de::Error::custom("two members of an object share a name"));
            }
        }
        Ok(all.into())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    #[test]
    fn reads_what_json_has() {
        let text = br#" {"a":[1,-2,0.5,"\u00e9",true,null],"b":{"a":{}}} "#;
        let value = json!({"a": [1, -2, 0.5, "\u{e9}", true, null], "b": {"a": {}}});
        assert_eq!(read(text).unwrap(), value);
    }

    #[test]
    fn a_name_used_twice_is_refused() {
        assert!(read(br#"{"a":1,"a":1}"#).is_err());
        assert!(read(br#"[{"b":{"a":1,"c":2,"\u0061":1}}]"#).is_err());
        assert!(read(br#"[{"a":1},{"a":1}]"#).is_ok());
    }

    #[test]
    fn an_integer_must_fit_a_double() {
        for fits in ["9007199254740991", "-9007199254740991", "1e3", "1.5"] {
            assert!(read(fits.as_bytes()).is_ok(), "{fits}");
        }
        for not in [
            "9007199254740992",
            "-9007199254740992",
            "18446744073709551616",
            "-9223372036854775809",
            "1e300",
            "1e999",
        ] {
            assert!(read(not.as_bytes()).is_err(), "{not}");
        }
    }

    #[test]
    fn only_one_value_and_only_json_is_taken() {
        let deep = "[".repeat(100_000);
        let broken = ["", "{}{}", "{'a':1}", "nul", "\"\\ud800\"", "NaN", &deep];
        for text in broken {
            assert!(read(text.as_bytes()).is_err(), "{text:.20}");
        }
        assert!(read(b"\"\xff\"").is_err());
    }

    proptest! {
        #[test]
        fn any_bytes_are_survived(bytes: Vec<u8>) {
            if let Ok(value) = read(&bytes) {
                prop_assert_eq!(read(value.to_string().as_bytes()).unwrap(), value);
            }
        }
    }
}
