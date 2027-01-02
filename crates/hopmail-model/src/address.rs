//! Mail addresses.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization as _;

/// Text that can't be an address here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not a mail address")]
pub struct BadAddress;

/// A mail address, as it was written. `Debug` doesn't show it (OBS.4).
///
/// Only the shape is checked: something, `@`, something, no control characters, at most
/// [`Address::MAX`] bytes. What SMTP allows is for the front end that reads SMTP.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Address(String);

impl Address {
    /// The longest one taken, in bytes: more than SMTP's 256, for internationalized addresses.
    pub const MAX: usize = 512;

    /// As written.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// What comes before the last `@`.
    pub fn local_part(&self) -> &str {
        self.0.rsplit_once('@').map_or("", |(local, _)| local)
    }

    /// What comes after the last `@`.
    pub fn domain(&self) -> &str {
        self.0.rsplit_once('@').map_or("", |(_, domain)| domain)
    }

    /// The form two spellings of one mailbox here share: one Unicode form, without case. An
    /// address elsewhere may tell case apart, so use it only for our own.
    pub fn lookup_key(&self) -> String {
        self.0.nfc().collect::<String>().to_lowercase()
    }
}

impl FromStr for Address {
    type Err = BadAddress;
    fn from_str(s: &str) -> Result<Self, BadAddress> {
        s.to_owned().try_into()
    }
}

impl TryFrom<String> for Address {
    type Error = BadAddress;
    fn try_from(s: String) -> Result<Self, BadAddress> {
        let (local, domain) = s.rsplit_once('@').ok_or(BadAddress)?;
        if local.is_empty()
            || domain.is_empty()
            || s.len() > Self::MAX
            || s.chars().any(char::is_control)
        {
            return Err(BadAddress);
        }
        Ok(Self(s))
    }
}

impl From<Address> for String {
    fn from(a: Address) -> Self {
        a.0
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Address")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_at_the_last_at_sign() {
        let a: Address = "\"a@b\"@example.org".parse().unwrap();
        assert_eq!((a.local_part(), a.domain()), ("\"a@b\"", "example.org"));
    }

    #[test]
    fn refuses_what_has_no_shape() {
        let long = format!("{}@example.org", "a".repeat(Address::MAX));
        for bad in [
            "",
            "ada",
            "@example.org",
            "ada@",
            "a\r\nb@example.org",
            &long,
        ] {
            assert_eq!(bad.parse::<Address>(), Err(BadAddress), "{bad:?}");
        }
    }

    #[test]
    fn one_mailbox_has_one_lookup_key() {
        let key = |s: &str| s.parse::<Address>().unwrap().lookup_key();
        assert_eq!(key("Ada@Example.ORG"), key("ada@example.org"));
        assert_eq!(key("jose\u{301}@example.org"), key("jos\u{e9}@example.org"));
    }

    #[test]
    fn debug_shows_nothing() {
        let a: Address = "ada@example.org".parse().unwrap();
        assert_eq!(format!("{a:?}"), "Address");
    }
}
