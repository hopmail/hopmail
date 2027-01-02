//! The 96 bytes every file starts with, and the keys derived from them.

use aws_lc_rs::aead::{AES_256_GCM, LessSafeKey, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use hopmail_core::secret::Zeroizing;
use subtle::ConstantTimeEq;

use crate::error::{Error, Result};
use crate::key::{Id, Key};
use crate::layout::{HEADER_LEN, SEGMENT_LOG2};
use crate::random;
use crate::seal::{Opener, Sealer};

const MAGIC: [u8; 8] = *b"\x89HOP\r\n\x1a\n";
const VERSION: u16 = 1;
/// AES-256-GCM under a key shared by reader and writer. The only suite here.
const SUITE: u16 = 1;
/// The same, its key sealed to recipients. Known, and refused.
const SUITE_RECIPIENTS: u16 = 2;
const LABEL: &[u8] = b"hopmail container 1";
/// The header up to the commitment: what the file's keys are derived with.
const PREFIX_LEN: usize = 64;

/// What a file is for. Part of its key derivation, so one kind can't pass as another (KEY.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Purpose {
    /// A message, event, contact or attachment.
    Object = 1,
    /// A journal segment: frames of varying length, sealed by the journal itself.
    Journal = 2,
    /// The keyring.
    Keyring = 3,
    /// The sealed root key.
    Recovery = 4,
    /// A piece of a derived index.
    Index = 5,
    /// Mail held by a relay that can't read it. Needs suite 2.
    Relayed = 6,
    /// A journal's whole state.
    Checkpoint = 7,
}

impl Purpose {
    fn from_byte(byte: u8) -> Option<Self> {
        [
            Self::Object,
            Self::Journal,
            Self::Keyring,
            Self::Recovery,
            Self::Index,
            Self::Relayed,
            Self::Checkpoint,
        ]
        .into_iter()
        .find(|&p| p as u8 == byte)
    }

    fn segment_log2(self) -> u8 {
        match self {
            Self::Journal => 0,
            _ => SEGMENT_LOG2,
        }
    }
}

/// A file's header. It's in the clear: anyone with the file can read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    purpose: Purpose,
    key_id: Id,
    salt: [u8; 32],
    commitment: [u8; 32],
}

impl Header {
    /// Bytes of an encoded header.
    pub const LEN: usize = HEADER_LEN;

    /// Starts a new file under `key`: a fresh salt, and so a key of its own (STO.2).
    pub fn create(purpose: Purpose, key: &Key) -> Result<(Self, Sealer)> {
        let mut salt = [0; 32];
        random::fill(&mut salt)?;
        Self::with_salt(purpose, key, salt)
    }

    /// [`create`](Self::create) with a salt that isn't random. For fixed vectors only: a salt used
    /// twice repeats nonces.
    pub(crate) fn with_salt(purpose: Purpose, key: &Key, salt: [u8; 32]) -> Result<(Self, Sealer)> {
        if purpose == Purpose::Relayed {
            return Err(Error::Invalid("relayed mail needs suite 2"));
        }
        let mut header = Self {
            purpose,
            key_id: key.id(),
            salt,
            commitment: [0; 32],
        };
        let (seal_key, commitment) = header.derive(key);
        header.commitment = commitment;
        Ok((header, Sealer::new(seal_key)))
    }

    /// Reads the header that `bytes` start with.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let Some((magic, _)) = bytes.split_first_chunk() else {
            return Err(Error::NotAContainer);
        };
        if *magic != MAGIC {
            return Err(Error::NotAContainer);
        }
        let Some((bytes, _)) = bytes.split_first_chunk::<HEADER_LEN>() else {
            return Err(Error::Damaged("cut short"));
        };
        let u16_at = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        if u16_at(8) != VERSION {
            return Err(Error::Version(u16_at(8)));
        }
        match u16_at(10) {
            SUITE => {}
            SUITE_RECIPIENTS => return Err(Error::Recipients),
            other => return Err(Error::Suite(other)),
        }
        let purpose = Purpose::from_byte(bytes[13]).ok_or(Error::Unknown("the purpose"))?;
        if purpose == Purpose::Relayed {
            return Err(Error::Damaged("relayed mail without recipients"));
        }
        if bytes[12] != purpose.segment_log2() {
            return Err(Error::Unknown("the segment size"));
        }
        if u16_at(14) != 0 {
            return Err(Error::Damaged("recipients in suite 1"));
        }
        let mut header = Self {
            purpose,
            key_id: Id::default(),
            salt: [0; 32],
            commitment: [0; 32],
        };
        header.key_id.copy_from_slice(&bytes[16..32]);
        header.salt.copy_from_slice(&bytes[32..64]);
        header.commitment.copy_from_slice(&bytes[64..]);
        Ok(header)
    }

    /// The header as it's written.
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0; HEADER_LEN];
        out[..PREFIX_LEN].copy_from_slice(&self.prefix());
        out[PREFIX_LEN..].copy_from_slice(&self.commitment);
        out
    }

    /// What opens this file's frames, if `key` is the one that sealed it. Checks the commitment.
    pub fn opener(&self, key: &Key) -> Result<Opener> {
        if key.id() != self.key_id {
            return Err(Error::OtherKey);
        }
        let (seal_key, commitment) = self.derive(key);
        if !bool::from(commitment.ct_eq(&self.commitment)) {
            return Err(Error::Damaged("the key commitment doesn't match"));
        }
        Ok(Opener::new(seal_key))
    }

    /// What the file is for.
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// The id of the key it's sealed under.
    pub fn key_id(&self) -> Id {
        self.key_id
    }

    /// The key commitment. With the file's id, it names this file and no other (JRN.7).
    pub fn commitment(&self) -> [u8; 32] {
        self.commitment
    }

    fn prefix(&self) -> [u8; PREFIX_LEN] {
        let mut out = [0; PREFIX_LEN];
        out[..8].copy_from_slice(&MAGIC);
        out[8..10].copy_from_slice(&VERSION.to_be_bytes());
        out[10..12].copy_from_slice(&SUITE.to_be_bytes());
        out[12] = self.purpose.segment_log2();
        out[13] = self.purpose as u8;
        // 14..16: no recipients.
        out[16..32].copy_from_slice(&self.key_id);
        out[32..].copy_from_slice(&self.salt);
        out
    }

    /// The sealing key and the commitment that `key` gives with this header.
    fn derive(&self, key: &Key) -> (LessSafeKey, [u8; 32]) {
        struct Length;
        impl KeyType for Length {
            fn len(&self) -> usize {
                64
            }
        }

        let no_recipients = digest(&SHA256, b"");
        let info = [LABEL, &self.prefix(), no_recipients.as_ref()];
        let mut okm = Zeroizing::new([0; 64]);
        Salt::new(HKDF_SHA256, &self.salt)
            .extract(key.expose())
            .expand(&info, Length)
            .and_then(|o| o.fill(okm.as_mut_slice()))
            .expect("HKDF gives 64 bytes");
        let (seal, commit) = okm.split_at(32);
        let seal = UnboundKey::new(&AES_256_GCM, seal).expect("32 bytes are an AES-256 key");
        let mut commitment = [0; 32];
        commitment.copy_from_slice(commit);
        (LessSafeKey::new(seal), commitment)
    }
}
