//! Keys, and the written form of the two that people handle.

use std::marker::PhantomData;

use aws_lc_rs::digest;
use data_encoding::BASE32_NOPAD;
use hopmail_core::secret::{ExposeSecret, SecretBox, SecretString, Zeroizing};
use subtle::ConstantTimeEq;

use crate::error::Result;
use crate::random;

/// Names a file, an account or a key: 16 random bytes.
pub type Id = [u8; 16];

/// A new random id, for a file or a key.
pub fn random_id() -> std::io::Result<Id> {
    let mut id = Id::default();
    random::fill(&mut id)?;
    Ok(id)
}

/// The server's own account id.
pub const SERVER: Id = [0; 16];

/// Bytes of a key.
const KEY_LEN: usize = 32;
/// Bytes of a written key's check.
const CHECK_LEN: usize = 4;
/// What is written in Base32.
const WRITTEN_LEN: usize = KEY_LEN + CHECK_LEN;
/// Its length in Base32.
const WRITTEN_CHARS: usize = (WRITTEN_LEN * 8).div_ceil(5);

/// A 256-bit key and its id. Zeroed on drop, and never shown (KEY.6).
pub struct Key {
    id: Id,
    secret: SecretBox<[u8; KEY_LEN]>,
}

impl Key {
    /// A new random key under `id`.
    pub(crate) fn generate(id: Id) -> Result<Self> {
        let mut filled = Ok(());
        let secret = SecretBox::init_with_mut(|k: &mut [u8; KEY_LEN]| filled = random::fill(k));
        filled?;
        Ok(Self { id, secret })
    }

    /// The key that `bytes` are, under `id`.
    pub(crate) fn from_bytes(id: Id, bytes: &[u8; KEY_LEN]) -> Self {
        Self {
            id,
            secret: SecretBox::init_with_mut(|k: &mut [u8; KEY_LEN]| k.copy_from_slice(bytes)),
        }
    }

    /// Its id, which the header of every file it seals shows.
    pub fn id(&self) -> Id {
        self.id
    }

    pub(crate) fn expose(&self) -> &[u8; KEY_LEN] {
        self.secret.expose_secret()
    }
}

impl Clone for Key {
    fn clone(&self) -> Self {
        Self::from_bytes(self.id, self.expose())
    }
}

/// Which of the two keys people handle a [`MasterKey`] is.
pub trait MasterKind {
    /// What its written form starts with.
    const PREFIX: &'static str;
    /// What it's called.
    const NAME: &'static str;
}

/// Opens the keyring. Never on the volume (KEY.1).
pub enum Root {}

/// Opens the sealed root key. Kept offline.
pub enum Recovery {}

impl MasterKind for Root {
    const PREFIX: &'static str = "HOPROOT1";
    const NAME: &'static str = "root key";
}

impl MasterKind for Recovery {
    const PREFIX: &'static str = "HOPRECOVERY1";
    const NAME: &'static str = "recovery key";
}

/// The root key.
pub type RootKey = MasterKey<Root>;
/// The recovery key.
pub type RecoveryKey = MasterKey<Recovery>;

/// A key that people write down and type in. Its id comes from the key itself.
pub struct MasterKey<K> {
    key: Key,
    kind: PhantomData<K>,
}

impl<K: MasterKind> MasterKey<K> {
    /// A new random key.
    pub fn generate() -> Result<Self> {
        let key = Key::generate(Id::default())?;
        Ok(Self::from_bytes(key.expose()))
    }

    pub(crate) fn from_bytes(bytes: &[u8; KEY_LEN]) -> Self {
        let mut hash = digest::Context::new(&digest::SHA256);
        hash.update(b"hopmail key");
        hash.update(bytes);
        let mut id = Id::default();
        id.copy_from_slice(&hash.finish().as_ref()[..16]);
        Self {
            key: Key::from_bytes(id, bytes),
            kind: PhantomData,
        }
    }

    /// The form to write down: `HOPROOT1-` or `HOPRECOVERY1-`, then groups of four.
    pub fn written(&self) -> SecretString {
        let mut bytes = Zeroizing::new([0; WRITTEN_LEN]);
        bytes[..KEY_LEN].copy_from_slice(self.key.expose());
        bytes[KEY_LEN..].copy_from_slice(&check(self.key.expose()));
        let mut chars = Zeroizing::new([0; WRITTEN_CHARS]);
        BASE32_NOPAD.encode_mut(&*bytes, &mut *chars);
        // Exactly as long as it gets, so that no block is left behind when it grows or shrinks.
        let len = K::PREFIX.len() + WRITTEN_CHARS + WRITTEN_CHARS.div_ceil(4);
        let mut text = String::with_capacity(len);
        text.push_str(K::PREFIX);
        for group in chars.chunks(4) {
            text.push('-');
            text.extend(group.iter().map(|&c| char::from(c)));
        }
        text.into()
    }

    /// Reads the written form as a person types it: in either case, with or without the dashes,
    /// and with spaces or line breaks anywhere.
    pub fn from_written(text: &str) -> std::result::Result<Self, WrittenKeyError> {
        let mut plain = Zeroizing::new(Vec::with_capacity(text.len()));
        plain.extend(
            text.bytes()
                .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
                .map(|b| b.to_ascii_uppercase()),
        );
        let Some(chars) = plain.strip_prefix(K::PREFIX.as_bytes()) else {
            let other = [
                (Root::PREFIX, Root::NAME),
                (Recovery::PREFIX, Recovery::NAME),
            ]
            .into_iter()
            .find(|(prefix, _)| plain.starts_with(prefix.as_bytes()));
            return Err(match other {
                Some((_, found)) => WrittenKeyError::Other {
                    found,
                    wanted: K::NAME,
                },
                None => WrittenKeyError::NotAKey {
                    wanted: K::NAME,
                    prefix: K::PREFIX,
                },
            });
        };
        if chars.len() != WRITTEN_CHARS {
            return Err(WrittenKeyError::Mistyped(K::NAME));
        }
        let mut bytes = Zeroizing::new([0; WRITTEN_LEN]);
        BASE32_NOPAD
            .decode_mut(chars, &mut *bytes)
            .map_err(|_| WrittenKeyError::Mistyped(K::NAME))?;
        let (key, given) = bytes
            .split_first_chunk::<KEY_LEN>()
            .expect("longer than a key");
        if !bool::from(check(key).as_slice().ct_eq(given)) {
            return Err(WrittenKeyError::Mistyped(K::NAME));
        }
        Ok(Self::from_bytes(key))
    }
}

impl<K> Clone for MasterKey<K> {
    fn clone(&self) -> Self {
        Self {
            key: self.key.clone(),
            kind: PhantomData,
        }
    }
}

impl<K> AsRef<Key> for MasterKey<K> {
    fn as_ref(&self) -> &Key {
        &self.key
    }
}

fn check(key: &[u8; KEY_LEN]) -> [u8; CHECK_LEN] {
    let mut out = [0; CHECK_LEN];
    out.copy_from_slice(&digest::digest(&digest::SHA256, key).as_ref()[..CHECK_LEN]);
    out
}

/// Why a typed key wasn't taken. Says nothing of what was typed (CRY.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum WrittenKeyError {
    /// It doesn't start as either key does.
    #[error("that isn't a {wanted}: one starts with {prefix}-")]
    NotAKey {
        /// The key asked for.
        wanted: &'static str,
        /// What it starts with.
        prefix: &'static str,
    },
    /// It's the other key.
    #[error("that's a {found}; the {wanted} is needed here")]
    Other {
        /// The key given.
        found: &'static str,
        /// The key asked for.
        wanted: &'static str,
    },
    /// The start is right, but a character is wrong, missing or too many.
    #[error("the {0} is mistyped: its check doesn't match")]
    Mistyped(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;

    const WRITTEN: &str =
        "HOPROOT1-AMFB-CGA7-EYWT-IO2C-JFIF-OXTF-NRZX-VAMI-R6LJ-3JFL-WK44-BR6O-2XOK-WX4L-LQ";

    fn root() -> RootKey {
        RootKey::from_bytes(&std::array::from_fn(|i| u8::try_from(i * 7 + 3).unwrap()))
    }

    #[test]
    fn a_known_key_has_a_known_written_form_and_id() {
        // Worked out with Python's hashlib and base64.
        assert_eq!(root().written().expose_secret(), WRITTEN);
        assert_eq!(
            hex::encode(root().as_ref().id()),
            "d0b1569af5fa8908c8c0b0f2c50a514f"
        );
    }

    #[test]
    fn written_keys_are_read_as_people_type_them() {
        for typed in [
            WRITTEN.to_owned(),
            WRITTEN.to_lowercase(),
            WRITTEN.replace('-', ""),
            format!("  {}\n", WRITTEN.replace('-', " ")),
        ] {
            let read = RootKey::from_written(&typed).ok().unwrap();
            assert_eq!(read.as_ref().expose(), root().as_ref().expose());
        }
        let key = RecoveryKey::generate().unwrap();
        let read = RecoveryKey::from_written(key.written().expose_secret());
        assert_eq!(read.ok().unwrap().as_ref().id(), key.as_ref().id());
    }

    #[test]
    fn every_mistyped_character_is_named_as_such() {
        let start = "HOPROOT1-".len();
        for at in (start..WRITTEN.len()).filter(|&at| &WRITTEN[at..=at] != "-") {
            for c in ["A", "B", "7", "1", "é"] {
                if &WRITTEN[at..=at] == c {
                    continue;
                }
                let mut typed = WRITTEN.to_owned();
                typed.replace_range(at..=at, c);
                assert_eq!(
                    RootKey::from_written(&typed).err(),
                    Some(WrittenKeyError::Mistyped("root key")),
                    "{at} {c}"
                );
            }
        }
        for typed in [&WRITTEN[..WRITTEN.len() - 1], &format!("{WRITTEN}A")] {
            assert_eq!(
                RootKey::from_written(typed).err(),
                Some(WrittenKeyError::Mistyped("root key"))
            );
        }
    }

    #[test]
    fn the_other_key_is_named() {
        let message = |e: Option<WrittenKeyError>| e.unwrap().to_string();
        assert_eq!(
            message(RecoveryKey::from_written(WRITTEN).err()),
            "that's a root key; the recovery key is needed here"
        );
        assert_eq!(
            message(RootKey::from_written("hunter2").err()),
            "that isn't a root key: one starts with HOPROOT1-"
        );
    }
}
