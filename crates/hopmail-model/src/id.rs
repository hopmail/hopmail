//! Ids, positions in an account's history, and times.

use std::fmt;
use std::num::NonZeroU32;
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha256};

/// Text that isn't an id, or isn't a [`State`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("not an id")]
pub struct BadId;

/// Bytes as lower-case hex in text formats, and as they are in binary ones.
struct FixedBytes<const N: usize>;

impl<const N: usize> Visitor<'_> for FixedBytes<N> {
    type Value = [u8; N];

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{N} bytes")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        from_hex(v).map_err(E::custom)
    }
}

fn to_hex(bytes: &[u8]) -> String {
    data_encoding::HEXLOWER.encode(bytes)
}

fn from_hex<const N: usize>(s: &str) -> Result<[u8; N], BadId> {
    let v = data_encoding::HEXLOWER
        .decode(s.as_bytes())
        .map_err(|_| BadId)?;
    v.try_into().map_err(|_| BadId)
}

macro_rules! bytes_id {
    ($(#[$doc:meta])* $name:ident, $n:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; $n]);

        impl $name {
            /// The id these bytes are.
            pub const fn from_bytes(bytes: [u8; $n]) -> Self {
                Self(bytes)
            }

            /// Its bytes.
            pub const fn to_bytes(self) -> [u8; $n] {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&to_hex(&self.0))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({self})", stringify!($name))
            }
        }

        impl FromStr for $name {
            type Err = BadId;
            fn from_str(s: &str) -> Result<Self, BadId> {
                from_hex(s).map(Self)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                if s.is_human_readable() {
                    s.collect_str(self)
                } else {
                    s.serialize_bytes(&self.0)
                }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                if d.is_human_readable() {
                    d.deserialize_str(FixedBytes::<$n>).map(Self)
                } else {
                    d.deserialize_bytes(FixedBytes::<$n>).map(Self)
                }
            }
        }
    };
}

macro_rules! random_id {
    ($($(#[$doc:meta])* $name:ident;)*) => {$(
        bytes_id! { $(#[$doc])* $name, 16 }

        impl $name {
            /// A new one: 128 random bits.
            pub fn random() -> Self {
                Self(rand::random())
            }
        }
    )*};
}

random_id! {
    /// An account. Front ends are shown it ([`Profile`](crate::Profile)) and can never pass one in
    /// (ARC.11).
    AccountId;
    /// A mailbox. Whoever creates it picks the id, so one write can create a mailbox and use it.
    MailboxId;
    /// A message, however many mailboxes it's in (ACC.2). Whoever adds it picks the id.
    MessageId;
    /// A thread. The store decides which one a message joins.
    ThreadId;
    /// A sealed object: a message's bytes, or an upload. Its bytes never change.
    ObjectId;
    /// Names one write, so that a retry is answered as the first time was (FLO.9).
    WriteId;
    /// A life of the volume: random, and new after every restore.
    Incarnation;
}

bytes_id! {
    /// The SHA-256 of a message's bytes.
    MessageHash, 32
}

impl MessageHash {
    /// The hash of `message`.
    pub fn of(message: &[u8]) -> Self {
        Self(Sha256::digest(message).into())
    }
}

/// A commit's number in its account. They count up from 1 without gaps, below 2⁶³ (JRN.2), and one
/// counter serves every protocol (FLO.7). IMAP shows it as `MODSEQ`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Commit(pub u64);

impl Commit {
    /// Before the first commit.
    pub const ZERO: Self = Self(0);

    /// The commit after this one.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0 + 1)
    }
}

impl fmt::Display for Commit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A point in an account's history that a client can hold on to: JMAP's `state`, DAV's
/// `sync-token`. Written `incarnation-commit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct State {
    /// The volume's life it belongs to.
    pub incarnation: Incarnation,
    /// The last commit it includes.
    pub commit: Commit,
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.incarnation, self.commit)
    }
}

impl FromStr for State {
    type Err = BadId;

    /// Accepts only what [`Display`](fmt::Display) writes, so equal states are equal text.
    fn from_str(s: &str) -> Result<Self, BadId> {
        let (incarnation, commit) = s.split_once('-').ok_or(BadId)?;
        let state = Self {
            incarnation: incarnation.parse()?,
            commit: Commit(commit.parse().map_err(|_| BadId)?),
        };
        if state.to_string() == s {
            Ok(state)
        } else {
            Err(BadId)
        }
    }
}

/// A message's number in one mailbox. It only goes up, and once shown never means another message
/// (ACC.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Uid(pub NonZeroU32);

impl Uid {
    /// The first UID of a mailbox.
    pub const FIRST: Self = Self(NonZeroU32::MIN);

    /// The UID `n`, unless it's 0.
    pub fn new(n: u32) -> Option<Self> {
        NonZeroU32::new(n).map(Self)
    }

    /// As a number.
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl fmt::Display for Uid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Changes when a mailbox's UIDs no longer mean what they did. No two mailboxes of an account
/// share one, so a mailbox made again under an old name isn't taken for the old one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UidValidity(pub NonZeroU32);

/// UIDs, as inclusive ranges. IMAP's `*` is resolved before one is made.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct UidSet(pub Vec<(Uid, Uid)>);

impl UidSet {
    /// Whether `uid` is in it. A range's ends may come in either order.
    pub fn contains(&self, uid: Uid) -> bool {
        self.0
            .iter()
            .any(|&(a, b)| (a.min(b)..=a.max(b)).contains(&uid))
    }
}

/// Milliseconds since 1970 in UTC.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Time(pub i64);

impl Time {
    /// The clock's time.
    pub fn now() -> Self {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        Self(i64::try_from(since.as_millis()).unwrap_or(i64::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_round_trips_as_text_and_as_bytes() {
        let id = MessageId::random();
        assert_eq!(id.to_string().len(), 32);
        assert_eq!(id.to_string().parse(), Ok(id));
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{id}\""));
        assert_eq!(serde_json::from_str::<MessageId>(&json).unwrap(), id);
        let mut cbor = Vec::new();
        ciborium::into_writer(&id, &mut cbor).unwrap();
        assert_eq!(cbor.len(), 17);
        assert_eq!(
            ciborium::from_reader::<MessageId, _>(&cbor[..]).unwrap(),
            id
        );
    }

    #[test]
    fn an_id_of_another_length_is_refused() {
        assert_eq!("00ff".parse::<MessageId>(), Err(BadId));
        assert_eq!("00FF".repeat(8).parse::<MessageId>(), Err(BadId));
        assert!(ciborium::from_reader::<MessageId, _>(&[0x42, 1, 2][..]).is_err());
    }

    #[test]
    fn a_state_has_one_spelling() {
        let state = State {
            incarnation: Incarnation::random(),
            commit: Commit(42),
        };
        let text = state.to_string();
        assert_eq!(text.parse(), Ok(state));
        for other in [
            text.replace("-42", "-042"),
            text.replace("-42", "-+42"),
            text.replace("-42", ""),
            String::new(),
        ] {
            assert_eq!(other.parse::<State>(), Err(BadId), "{other}");
        }
    }

    #[test]
    fn a_uid_set_takes_its_ranges_either_way_round() {
        let uid = |n| Uid::new(n).unwrap();
        let set = UidSet(vec![(uid(5), uid(3)), (uid(9), uid(9))]);
        let inside: Vec<_> = (1..=10).filter(|&n| set.contains(uid(n))).collect();
        assert_eq!(inside, [3, 4, 5, 9]);
    }
}
