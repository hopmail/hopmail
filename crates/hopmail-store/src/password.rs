//! App passwords: what's kept of them, and wrong guesses (PWD.2, PWD.9).

use std::collections::BTreeMap;

use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use aws_lc_rs::hmac::{self, HMAC_SHA256};
use hopmail_container::{Contents as _, Error as Sealed, Id, Keyring, RootKey, SERVER, cbor};
use hopmail_core::secret::Zeroizing;
use hopmail_model::{Client, Password, Time};

/// What the key is derived under. The schema has it too.
const LABEL: &[u8] = b"hopmail app passwords";

/// What's stored in a password's place, and the system key it was made under.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Proof {
    pub key: Id,
    pub tag: [u8; 32],
}

/// Makes and checks [`Proof`]s.
pub(crate) struct Prover {
    /// One for each system key, the current one last.
    keys: Vec<(Id, hmac::Key)>,
}

impl Prover {
    /// Derives its keys from the system keys in `keyring`.
    pub fn new(keyring: &Keyring, root: &RootKey) -> Result<Self, Sealed> {
        // The container gives out no key, only keyrings as they're sealed. So this seals nothing,
        // and holds no account's key.
        let mut system = keyring.clone();
        for key in keyring.keys().iter().filter(|k| k.account() != SERVER) {
            system.erase(key.account());
        }
        let encoded = cbor::decode(&system.encode(root.as_ref())?)?;
        let fields = encoded.value().as_map();
        let listed = fields.and_then(|f| f.iter().find_map(|(_, v)| v.as_array()));
        let bytes = |key: &[ciborium::Value]| key.get(3)?.as_bytes().cloned();
        let mut keys = Vec::new();
        for (key, listed) in system.keys().iter().zip(listed.into_iter().flatten()) {
            let secret = listed.as_array().and_then(|k| bytes(k)).map(Zeroizing::new);
            let secret = secret.ok_or(Sealed::Malformed("the system key"))?;
            let prk = Salt::new(HKDF_SHA256, b"").extract(&secret);
            let okm = prk.expand(&[LABEL], HMAC_SHA256);
            let okm = okm.map_err(|_| Sealed::Malformed("the system key"))?;
            keys.push((key.is_current(), key.as_ref().id(), okm.into()));
        }
        keys.sort_by_key(|(current, ..)| *current);
        if !keys.last().is_some_and(|(current, ..)| *current) {
            return Err(Sealed::Malformed("no current system key"));
        }
        Ok(Self {
            keys: keys.into_iter().map(|(_, id, key)| (id, key)).collect(),
        })
    }

    /// What to store.
    pub fn prove(&self, password: &Password) -> Option<Proof> {
        let (id, key) = self.keys.last()?;
        let mut tag = [0; 32];
        tag.copy_from_slice(hmac::sign(key, text(password).as_bytes()).as_ref());
        Some(Proof { key: *id, tag })
    }

    /// Whether `password` is the one `proof` was made from, in constant time. Without a proof it
    /// isn't, and that takes as long.
    pub fn check(&self, password: &Password, proof: Option<&Proof>) -> bool {
        let with = |id: Id| self.keys.iter().find(|(key, _)| *key == id);
        let found = proof.and_then(|proof| Some((with(proof.key)?, proof.tag)));
        let Some(((_, key), tag)) = found.or_else(|| Some((self.keys.last()?, [0; 32]))) else {
            return false;
        };
        hmac::verify(key, text(password).as_bytes(), &tag).is_ok() && proof.is_some()
    }
}

/// What's proved: the id as well, so that one's proof is worth nothing to another.
fn text(password: &Password) -> Zeroizing<String> {
    let secret = password.secret().expose();
    Zeroizing::new(format!("hop_{}_{secret}", password.id()))
}

/// Who guessed wrong.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Who {
    Id(String),
    Network(String),
}

struct Tries {
    wrong: u32,
    last: Time,
}

/// Wrong guesses, by password id and by network, never by account.
#[derive(Default)]
pub(crate) struct Guesses(BTreeMap<Who, Tries>);

/// A time without wrong guesses after which the earlier ones are forgotten.
const QUIET: i64 = 15 * 60 * 1000;
/// Wrong guesses before one has to wait: somebody mistyping, or an old device that won't give up.
const FREE_ID: u32 = 5;
/// The same for a network, which may be a whole office.
const FREE_NETWORK: u32 = 20;
/// The longest wait is this many doublings of a second.
const DOUBLINGS: u32 = 6;
/// How many are remembered. Strangers choose what's in here, so there has to be a limit.
const MOST: usize = 10_000;

impl Guesses {
    /// Counts a wrong guess. If there were too many, says in how many milliseconds to try again.
    pub fn wrong(&mut self, id: Option<&str>, client: &Client, now: Time) -> Option<u64> {
        let id = id.map(|id| (Who::Id(id.to_owned()), FREE_ID));
        let network = client.coarse_network();
        let network = network.map(|network| (Who::Network(network), FREE_NETWORK));
        let waits = id
            .into_iter()
            .chain(network)
            .map(|(who, free)| self.count(who, free, now));
        // Both are counted, whichever is longer.
        waits.collect::<Vec<_>>().into_iter().flatten().max()
    }

    fn count(&mut self, who: Who, free: u32, now: Time) -> Option<u64> {
        if self.0.len() >= MOST && !self.0.contains_key(&who) {
            self.0.retain(|_, t| now.0 - t.last.0 < QUIET);
            if self.0.len() >= MOST {
                let oldest = self.0.iter().min_by_key(|(_, t)| t.last);
                let oldest = oldest.map(|(who, _)| who.clone())?;
                self.0.remove(&oldest);
            }
        }
        let tries = self.0.entry(who).or_insert(Tries {
            wrong: 0,
            last: now,
        });
        if now.0 - tries.last.0 >= QUIET {
            tries.wrong = 0;
        }
        tries.wrong = tries.wrong.saturating_add(1);
        tries.last = now;
        let over = tries.wrong.checked_sub(free + 1)?;
        Some(1000 << over.min(DOUBLINGS))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keyring() -> (Keyring, RootKey) {
        let mut keyring = Keyring::default();
        keyring.add([7; 16], 0).unwrap();
        keyring.add(SERVER, 0).unwrap();
        (keyring, RootKey::generate().unwrap())
    }

    #[test]
    fn a_proof_is_of_one_password_under_one_key() {
        let (mut keyring, root) = keyring();
        let prover = Prover::new(&keyring, &root).unwrap();
        let [one, other] = [0; 2].map(|_| Password::generate().unwrap());
        let proof = prover.prove(&one).unwrap();
        assert!(prover.check(&one, Some(&proof)));
        assert!(!prover.check(&other, Some(&proof)));
        assert!(!prover.check(&one, None));

        // A new system key leaves the passwords there are as they are.
        keyring.add(SERVER, 1).unwrap();
        let later = Prover::new(&keyring, &root).unwrap();
        assert!(later.check(&one, Some(&proof)));
        let new = later.prove(&one).unwrap();
        assert!(new.key != proof.key && new.tag != proof.tag);

        let (stranger, root) = self::keyring();
        let stranger = Prover::new(&stranger, &root).unwrap();
        assert!(!stranger.check(&one, Some(&proof)));
    }

    /// The derivation the schema gives, done by hand.
    #[test]
    fn the_key_is_derived_as_the_schema_says() {
        let (keyring, root) = keyring();
        let encoded = cbor::decode(&keyring.encode(root.as_ref()).unwrap()).unwrap();
        let (_, keys) = &encoded.value().as_map().unwrap()[1];
        let system = keys.as_array().unwrap()[1].as_array().unwrap()[3].as_bytes();
        let sign =
            |key: &[u8], message: &[u8]| hmac::sign(&hmac::Key::new(HMAC_SHA256, key), message);
        let prk = sign(&[0; 32], system.unwrap());
        let key = sign(prk.as_ref(), b"hopmail app passwords\x01");
        let password = Password::generate().unwrap();
        let text = password.to_text();
        let (body, _) = text.expose().rsplit_once('_').unwrap();
        let proof = Prover::new(&keyring, &root).unwrap().prove(&password);
        assert_eq!(
            proof.unwrap().tag,
            sign(key.as_ref(), body.as_bytes()).as_ref()
        );
    }

    /// PWD.9, PWD.15.
    #[test]
    fn guesses_slow_an_id_and_a_network_apart() {
        let mut guesses = Guesses::default();
        let at = |ip: &str| Client::at(Some(ip.parse().unwrap()));
        let (here, there) = (at("192.0.2.1"), at("198.51.100.1"));
        let now = Time(0);
        for _ in 0..FREE_ID {
            assert_eq!(guesses.wrong(Some("a"), &here, now), None);
        }
        assert_eq!(guesses.wrong(Some("a"), &there, now), Some(1000));
        assert_eq!(guesses.wrong(Some("a"), &there, now), Some(2000));
        assert_eq!(guesses.wrong(Some("b"), &there, now), None);
        for _ in FREE_ID..FREE_NETWORK {
            assert_eq!(guesses.wrong(None, &here, now), None);
        }
        assert_eq!(guesses.wrong(Some("c"), &here, now), Some(1000));
        assert_eq!(guesses.wrong(Some("c"), &Client::default(), now), None);
        for _ in 0..100 {
            guesses.wrong(Some("a"), &there, now);
        }
        assert_eq!(guesses.wrong(Some("a"), &there, now), Some(64_000));
        assert_eq!(guesses.wrong(Some("a"), &there, Time(QUIET)), None);
    }

    #[test]
    fn strangers_cannot_fill_the_memory() {
        let mut guesses = Guesses::default();
        for n in 0..MOST + 50 {
            let now = Time(i64::try_from(n).unwrap());
            guesses.wrong(Some(&n.to_string()), &Client::default(), now);
        }
        assert_eq!(guesses.0.len(), MOST);
    }
}
