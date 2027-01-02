//! What an app password looks like: `hop_<id>_<secret>_<check>`.

use std::str::FromStr;

use data_encoding::{Encoding, Specification};
use hopmail_core::secret::Zeroizing;
use rand::TryRng as _;
use sha2::{Digest as _, Sha256};

use crate::{Error, SecretText};

const ID: usize = 12;
const SECRET: usize = 32;
const CHECK: usize = 6;

/// Text that isn't an app password, or is a mistyped one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not an app password")]
pub struct BadPassword;

/// An app password in its parts: 60 bits of id, 160 of secret and 30 to catch typos, in lower-case
/// base32. Made here and never chosen (PWD.1).
///
/// What a store keeps, and how it compares, is the store's (PWD.2).
#[derive(Clone, Debug)]
pub struct Password {
    id: String,
    secret: SecretText,
}

/// RFC 4648's alphabet in lower case, which has no 0, 1, 8 or 9.
fn base32() -> Encoding {
    let mut spec = Specification::new();
    spec.symbols.push_str("abcdefghijklmnopqrstuvwxyz234567");
    spec.encoding().unwrap_or(data_encoding::BASE32_NOPAD)
}

impl Password {
    /// A new one, from the kernel's randomness.
    pub fn generate() -> Result<Self, Error> {
        // Each character holds 5 bits, so taking them from the front of whole bytes loses none.
        let mut random = Zeroizing::new([0u8; 30]);
        rand::rngs::SysRng
            .try_fill_bytes(&mut *random)
            .map_err(|_| Error::Unavailable)?;
        let text = Zeroizing::new(base32().encode(&*random));
        Ok(Self {
            id: text[..ID].to_owned(),
            secret: text[ID..ID + SECRET].into(),
        })
    }

    /// The one with this id and secret, to test that a store tells them apart.
    #[cfg(feature = "contract")]
    pub(crate) fn from_parts(id: &str, secret: &str) -> Self {
        Self {
            id: id.to_owned(),
            secret: secret.into(),
        }
    }

    /// Finds its record. Safe to show and to log.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Proves it.
    pub fn secret(&self) -> &SecretText {
        &self.secret
    }

    /// All of it, as shown once to its owner (PWD.3).
    pub fn to_text(&self) -> SecretText {
        let body = Zeroizing::new(format!("hop_{}_{}", self.id, self.secret.expose()));
        format!("{}_{}", *body, check(&body)).into()
    }
}

fn check(body: &str) -> String {
    let mut text = base32().encode(&Sha256::digest(body));
    text.truncate(CHECK);
    text
}

impl FromStr for Password {
    type Err = BadPassword;

    /// Refuses a typo before anything is looked up.
    fn from_str(s: &str) -> Result<Self, BadPassword> {
        let (body, found) = s.rsplit_once('_').ok_or(BadPassword)?;
        let (id, secret) = body
            .strip_prefix("hop_")
            .and_then(|rest| rest.split_once('_'))
            .ok_or(BadPassword)?;
        if (id.len(), secret.len()) != (ID, SECRET) || check(body) != found {
            return Err(BadPassword);
        }
        Ok(Self {
            id: id.to_owned(),
            secret: secret.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_the_documented_shape() {
        let text = Password::generate().unwrap().to_text();
        let parts: Vec<_> = text.expose().split('_').collect();
        let lengths: Vec<_> = parts.iter().map(|p| p.len()).collect();
        assert_eq!(lengths, [3, 12, 32, 6]);
        assert_eq!(parts[0], "hop");
        assert!(
            parts[1..]
                .concat()
                .chars()
                .all(|c| matches!(c, 'a'..='z' | '2'..='7'))
        );
    }

    #[test]
    fn round_trips_and_differs_each_time() {
        let one = Password::generate().unwrap();
        let again: Password = one.to_text().expose().parse().unwrap();
        assert_eq!(again.id(), one.id());
        assert_eq!(again.secret().expose(), one.secret().expose());
        let other = Password::generate().unwrap();
        assert_ne!(other.id(), one.id());
        assert_ne!(other.secret().expose(), one.secret().expose());
    }

    #[test]
    fn a_typo_anywhere_is_caught() {
        let text = Password::generate().unwrap().to_text();
        for i in 0..text.expose().len() {
            let mut typo = text.expose().as_bytes().to_vec();
            typo[i] = if typo[i] == b'a' { b'b' } else { b'a' };
            let typo = String::from_utf8(typo).unwrap();
            assert!(typo.parse::<Password>().is_err(), "at {i}");
        }
        assert!("".parse::<Password>().is_err());
        assert!("hop___".parse::<Password>().is_err());
    }
}
