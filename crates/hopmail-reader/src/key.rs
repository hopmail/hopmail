//! Keys as they're written down, and the two small files they open.

use std::collections::BTreeMap;

use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::cbor;
use crate::container::{Opened, Place, Purpose, open};
use crate::journal::ODD;
use crate::report::Report;
use crate::volume::Files;
use crate::{Hash, Id, SERVER};

const ROOT: &str = "HOPROOT1-";
const RECOVERY: &str = "HOPRECOVERY1-";

pub type Secret = Zeroizing<[u8; 32]>;

/// What someone typed, erased when dropped.
pub type KeyText = Zeroizing<String>;

/// The key a volume is opened with.
pub enum Key {
    /// The one that opens the keyring.
    Root(Secret),
    /// The one that opens the root key.
    Recovery(Secret),
}

/// Why what was typed isn't a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// It starts like neither kind.
    #[error("a key starts with HOPRECOVERY1- or HOPROOT1-")]
    Prefix,
    /// It has a character, or a length, that no key has.
    #[error("this isn't a whole key: a character is missing, or isn't one that keys have")]
    Text,
    /// Its checksum is another's.
    #[error("this key is mistyped: its checksum doesn't match")]
    Checksum,
}

impl Key {
    /// Reads a key as it's written down. Case, spaces and where the dashes are don't matter.
    pub fn from_written(text: &str) -> Result<Self, KeyError> {
        let text: KeyText = Zeroizing::new(
            text.chars()
                .filter(|c| !c.is_whitespace())
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        let (make, rest): (fn(Secret) -> Self, _) = if let Some(rest) = text.strip_prefix(ROOT) {
            (Self::Root, rest)
        } else if let Some(rest) = text.strip_prefix(RECOVERY) {
            (Self::Recovery, rest)
        } else {
            return Err(KeyError::Prefix);
        };
        let letters: KeyText = Zeroizing::new(rest.chars().filter(|c| *c != '-').collect());
        let bytes = BASE32_NOPAD.decode(letters.as_bytes());
        let bytes = Zeroizing::new(bytes.map_err(|_| KeyError::Text)?);
        let Some((key, check)) = bytes.split_first_chunk::<32>() else {
            return Err(KeyError::Text);
        };
        if check.len() != 4 {
            return Err(KeyError::Text);
        }
        let sum = Sha256::digest(key);
        if !bool::from(sum[..4].ct_eq(check)) {
            return Err(KeyError::Checksum);
        }
        Ok(make(Zeroizing::new(*key)))
    }
}

/// The id of a root or recovery key.
pub fn key_id(key: &[u8; 32]) -> Id {
    let hash = Sha256::new_with_prefix(b"hopmail key").chain_update(key);
    let mut id = Id::default();
    id.copy_from_slice(&hash.finalize()[..16]);
    id
}

/// An account's key.
pub struct AccountKey {
    pub account: Id,
    pub epoch: u64,
    pub key: Secret,
}

/// Every key the keyring has, by its id.
#[derive(Default)]
pub struct Keys(BTreeMap<Id, AccountKey>);

impl Keys {
    pub fn get(&self, id: &Id) -> Option<&AccountKey> {
        self.0.get(id)
    }
}

/// The account keys, by way of the root key where it's the recovery key that was given.
pub fn unlock(files: &Files, key: &Key, report: &mut Report) -> Option<Keys> {
    let roots = match key {
        Key::Root(key) => vec![key.clone()],
        Key::Recovery(key) => {
            let keys = BTreeMap::from([(key_id(key), key.clone())]);
            let body = pair(files, "recovery", Purpose::Recovery, &keys, report)?;
            if cbor::odd(&body, 0) {
                report.note("recovery", ODD);
            }
            recovery(&body).or_else(|| {
                report.damage(
                    "recovery",
                    "opens, but its contents aren't in the schema's form",
                );
                None
            })?
        }
    };
    let roots: BTreeMap<_, _> = roots.into_iter().map(|k| (key_id(&k), k)).collect();
    let body = pair(files, "keyring", Purpose::Keyring, &roots, report)?;
    if cbor::odd(&body, 1) {
        report.note("keyring", ODD);
    }
    let (root, keys) = keyring(&body).or_else(|| {
        report.damage(
            "keyring",
            "opens, but its contents aren't in the schema's form",
        );
        None
    })?;
    if !roots.contains_key(&root) {
        report.damage(
            "keyring",
            "names another root key than the one that opens it",
        );
    }
    check_epochs(&keys, report);
    Some(Keys(
        keys.into_iter().map(|(id, key, _)| (id, key)).collect(),
    ))
}

/// Opens both copies, and takes the body of the one with the highest generation (KEY.4). Says
/// what's wrong with the other.
fn pair(
    files: &Files,
    name: &str,
    purpose: Purpose,
    keys: &BTreeMap<Id, Secret>,
    report: &mut Report,
) -> Option<Zeroizing<Vec<u8>>> {
    let mut good: Vec<(String, Opened)> = Vec::new();
    for path in [name.to_owned(), format!("{name}.2")] {
        let Some(bytes) = files.read(&path, report) else {
            continue;
        };
        let place = Place {
            purpose,
            account: SERVER,
            id: None,
        };
        match open(&bytes, &place, |id| keys.get(id).cloned()) {
            Ok(opened) => {
                for flaw in &opened.flaws {
                    report.damage(&path, flaw.to_string());
                }
                good.push((path, opened));
            }
            Err(fault) => report.damage(&path, fault.explain(&bytes)),
        }
    }
    if let [(_, one), (second, two)] = good.as_slice() {
        if one.meta.generation == two.meta.generation {
            if one.body != two.body {
                report.damage(
                    second,
                    "has the other copy's generation, and other contents",
                );
            }
        } else {
            let older = usize::from(one.meta.generation > two.meta.generation);
            report.note(&good[older].0, "is older than the other copy");
        }
    }
    // One whose trailer or padding is wrong doesn't verify, so it's only used if there's no other.
    // The first wins a tie, where `max_by_key` would take the last.
    let best = good
        .into_iter()
        .rev()
        .max_by_key(|(_, o)| (o.flaws.is_empty(), o.meta.generation));
    if best.is_none() {
        report.damage(name, "neither copy opens");
    }
    best.map(|(_, opened)| Zeroizing::new(opened.body))
}

/// `{ 0: [+ [id, key]] }`
fn recovery(body: &[u8]) -> Option<Vec<Secret>> {
    let fields = cbor::fields(cbor::decode(body).ok()?)?;
    let keys = cbor::list(fields.get(&0)?, |pair| match pair.as_array()?.as_slice() {
        [id, key] => {
            let key = Zeroizing::new(cbor::bytes::<32>(key)?);
            (cbor::bytes::<16>(id)? == key_id(&key)).then_some(key)
        }
        _ => None,
    })?;
    (!keys.is_empty()).then_some(keys)
}

type Entry = (Id, AccountKey, bool);

/// `{ 0: id, 1: [* [id, id, uint, key, 0 / 1, time]] }`
fn keyring(body: &[u8]) -> Option<(Id, Vec<Entry>)> {
    let fields = cbor::fields(cbor::decode(body).ok()?)?;
    let keys = cbor::list(fields.get(&1)?, |entry| {
        let [id, account, epoch, key, current, made] = entry.as_array()?.as_slice() else {
            return None;
        };
        cbor::int(made)?;
        let key = AccountKey {
            account: cbor::bytes(account)?,
            epoch: cbor::uint(epoch)?,
            key: Zeroizing::new(cbor::bytes(key)?),
        };
        let current = match cbor::uint(current)? {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some((cbor::bytes(id)?, key, current))
    })?;
    Some((cbor::bytes(fields.get(&0)?)?, keys))
}

/// Every key id once; every epoch once per account, from 1; only the highest may be current.
fn check_epochs(keys: &[Entry], report: &mut Report) {
    let mut ids = std::collections::BTreeSet::new();
    let mut epochs: BTreeMap<Id, Vec<(u64, bool)>> = BTreeMap::new();
    for (id, key, current) in keys {
        if !ids.insert(id) {
            report.damage("keyring", format!("has key {} twice", hex::encode(id)));
        }
        let of = epochs.entry(key.account).or_default();
        of.push((key.epoch, *current));
    }
    for (account, mut of) in epochs {
        of.sort_unstable();
        let counted = of.iter().zip(1..).all(|((epoch, _), n)| *epoch == n);
        let current = of.iter().rev().skip(1).any(|(_, current)| *current);
        if !counted || current {
            report.damage(
                "keyring",
                format!(
                    "the key epochs of account {} don't count from 1 to the current one",
                    hex::encode(account)
                ),
            );
        }
    }
}

/// SHA-256 of these bytes.
pub fn sha256(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::{Key, KeyError};

    /// 32 bytes of 7, and the first 4 bytes of their SHA-256, by another Base32.
    const WRITTEN: &str =
        "HOPRECOVERY1-A4DQ-OBYH-A4DQ-OBYH-A4DQ-OBYH-A4DQ-OBYH-A4DQ-OBYH-A4DQ-OBYH-A4DU-XMDP-RY";

    #[test]
    fn a_key_reads_however_its_typed() {
        for text in [
            WRITTEN.to_owned(),
            WRITTEN.to_lowercase(),
            format!("  {}\n", WRITTEN.replace('-', " - ")),
        ] {
            let Ok(Key::Recovery(key)) = Key::from_written(&text) else {
                panic!("{text}");
            };
            assert_eq!(*key, [7; 32]);
        }
    }

    #[test]
    fn a_mistyped_key_is_told_apart() {
        let wrong = |text: &str| Key::from_written(text).err();
        assert_eq!(wrong("HOPMAIL1-AAAA"), Some(KeyError::Prefix));
        assert_eq!(wrong("HOPROOT1-AAAA"), Some(KeyError::Text));
        assert_eq!(
            wrong(&WRITTEN.replace("A4DU", "A4D1")),
            Some(KeyError::Text)
        );
        assert_eq!(
            wrong(&WRITTEN.replacen("A4DQ", "A4DR", 1)),
            Some(KeyError::Checksum)
        );
    }
}
