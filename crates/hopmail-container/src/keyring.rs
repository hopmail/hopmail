//! The keyring: every account's keys, sealed to the root key.

use ciborium::Value;
use hopmail_core::secret::SecretVec;

use crate::cbor::{self, Document};
use crate::copies::{Contents, TwoCopies};
use crate::error::{Error, Result};
use crate::key::{Id, Key, RootKey, random_id};
use crate::metadata::Kind;

/// The files `keyring` and `keyring.2`.
pub type KeyringFile = TwoCopies<Keyring>;

/// An account's key for one epoch.
#[derive(Clone)]
pub struct AccountKey {
    key: Key,
    account: Id,
    epoch: u64,
    current: bool,
    made: i64,
}

impl AccountKey {
    /// The account.
    pub fn account(&self) -> Id {
        self.account
    }

    /// Its epoch, from 1.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Whether new files are sealed under it. If not, it only opens old ones.
    pub fn is_current(&self) -> bool {
        self.current
    }

    /// When it was made, in milliseconds since 1970.
    pub fn made(&self) -> i64 {
        self.made
    }
}

impl AsRef<Key> for AccountKey {
    fn as_ref(&self) -> &Key {
        &self.key
    }
}

/// All accounts' keys, the server's own among them. Each is random (KEY.2).
#[derive(Clone, Default)]
pub struct Keyring(Vec<AccountKey>);

impl Keyring {
    /// Every key.
    pub fn keys(&self) -> &[AccountKey] {
        &self.0
    }

    /// The key with this id, which a file's header names.
    pub fn get(&self, id: Id) -> Option<&AccountKey> {
        self.0.iter().find(|k| k.key.id() == id)
    }

    /// The key that an account's new files are sealed under.
    pub fn current(&self, account: Id) -> Option<&AccountKey> {
        self.0.iter().find(|k| k.current && k.account == account)
    }

    /// Makes an account a new key for its next epoch, or its first, and retires the one before.
    ///
    /// Nothing may be sealed under it until the keyring has been written (KEY.8).
    pub fn add(&mut self, account: Id, time: i64) -> Result<Id> {
        let of_account = self.0.iter().filter(|k| k.account == account);
        let epoch = of_account.map(|k| k.epoch).max().unwrap_or(0);
        let epoch = epoch.checked_add(1).ok_or(Error::TooLarge("the epoch"))?;
        let id = random_id()?;
        let key = Key::generate(id)?;
        for old in self.0.iter_mut().filter(|k| k.account == account) {
            old.current = false;
        }
        self.0.push(AccountKey {
            key,
            account,
            epoch,
            current: true,
            made: time,
        });
        Ok(id)
    }

    /// Drops every key of an account. Once written, nothing opens its files any more (KEY.2).
    pub fn erase(&mut self, account: Id) {
        self.0.retain(|k| k.account != account);
    }

    /// Whether each key has its own id and epoch, from 1, and only an account's newest is current.
    fn makes_sense(&self) -> bool {
        let mut ids: Vec<_> = self.0.iter().map(|k| k.key.id()).collect();
        ids.sort_unstable();
        let mut epochs: Vec<_> = self
            .0
            .iter()
            .map(|k| (k.account, k.epoch, k.current))
            .collect();
        epochs.sort_unstable();
        ids.windows(2).all(|w| w[0] != w[1])
            && epochs.iter().all(|&(_, epoch, _)| epoch > 0)
            && epochs.windows(2).all(|w| {
                let ((account, epoch, current), next) = (w[0], w[1]);
                account != next.0 || (epoch != next.1 && !current)
            })
    }
}

impl Contents for Keyring {
    type Opener = RootKey;
    const KIND: Kind = Kind::Keyring;
    const NAMES: [&'static str; 2] = ["keyring", "keyring.2"];

    fn encode(&self, root: &Key) -> Result<SecretVec> {
        let keys = self.0.iter().map(|k| {
            Value::Array(vec![
                Value::Bytes(k.key.id().to_vec()),
                Value::Bytes(k.account.to_vec()),
                k.epoch.into(),
                Value::Bytes(k.key.expose().to_vec()),
                u64::from(k.current).into(),
                k.made.into(),
            ])
        });
        cbor::encode(Document::new(Value::Map(vec![
            (0.into(), Value::Bytes(root.id().to_vec())),
            (1.into(), Value::Array(keys.collect())),
        ])))
    }

    fn decode(bytes: &[u8], root: &Key) -> Result<Self> {
        const BAD: Error = Error::Malformed("the keyring isn't laid out as one");
        let document = cbor::decode(bytes)?;
        let [(zero, id), (one, keys)] = document.value().as_map().ok_or(BAD)?.as_slice() else {
            return Err(BAD);
        };
        if cbor::uint(zero) != Some(0)
            || cbor::uint(one) != Some(1)
            || cbor::bytes(id) != Some(&root.id())
        {
            return Err(BAD);
        }
        let keys = keys.as_array().ok_or(BAD)?.iter().map(account_key);
        let keyring = Self(keys.collect::<Option<_>>().ok_or(BAD)?);
        if !keyring.makes_sense() {
            return Err(Error::Malformed("the keyring's keys contradict each other"));
        }
        Ok(keyring)
    }
}

fn account_key(value: &Value) -> Option<AccountKey> {
    let [id, account, epoch, key, current, made] = value.as_array()?.as_slice() else {
        return None;
    };
    Some(AccountKey {
        key: Key::from_bytes(*cbor::bytes(id)?, cbor::bytes(key)?),
        account: *cbor::bytes(account)?,
        epoch: cbor::uint(epoch)?,
        current: match cbor::uint(current)? {
            0 => false,
            1 => true,
            _ => return None,
        },
        made: cbor::int(made)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANN: Id = [1; 16];
    const BOB: Id = [2; 16];

    fn survives(keyring: &Keyring) -> bool {
        let root = RootKey::generate().unwrap();
        let bytes = keyring.encode(root.as_ref()).unwrap();
        Keyring::decode(&bytes, root.as_ref()).is_ok()
    }

    #[test]
    fn a_new_key_retires_the_one_before_and_keeps_it() {
        let mut keyring = Keyring::default();
        let first = keyring.add(ANN, 1).unwrap();
        keyring.add(BOB, 2).unwrap();
        let second = keyring.add(ANN, 3).unwrap();
        assert_eq!(keyring.current(ANN).unwrap().as_ref().id(), second);
        assert_eq!(keyring.current(ANN).unwrap().epoch(), 2);
        let old = keyring.get(first).unwrap();
        assert!(!old.is_current() && old.epoch() == 1 && old.made() == 1);
        assert!(survives(&keyring));

        keyring.erase(ANN);
        assert!(keyring.get(first).is_none() && keyring.get(second).is_none());
        assert!(keyring.current(BOB).is_some());
    }

    #[test]
    fn a_keyring_that_contradicts_itself_is_refused() {
        let mut good = Keyring::default();
        good.add(ANN, 1).unwrap();
        good.add(ANN, 1).unwrap();
        assert!(survives(&good));
        let broken = |change: fn(&mut Vec<AccountKey>)| {
            let mut keyring = good.clone();
            change(&mut keyring.0);
            !survives(&keyring)
        };
        assert!(broken(|k| k[0].current = true), "two current keys");
        assert!(broken(|k| k[0].epoch = 2), "one epoch twice");
        assert!(broken(|k| k[0].epoch = 0), "no epoch");
        assert!(broken(|k| k.push(k[0].clone())), "one key twice");
        assert!(
            broken(|k| {
                k[0].current = true;
                k[1].current = false;
            }),
            "an old epoch is current"
        );
    }

    #[test]
    fn a_keyring_names_its_root_key() {
        let (root, other) = (RootKey::generate().unwrap(), RootKey::generate().unwrap());
        let bytes = Keyring::default().encode(root.as_ref()).unwrap();
        assert!(Keyring::decode(&bytes, other.as_ref()).is_err());
    }
}
