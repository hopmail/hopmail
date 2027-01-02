//! What the sealed part starts with: the metadata of `docs/storage/schema.md`.

use std::fmt;

use ciborium::Value;
use hopmail_core::secret::{SecretVec, Zeroize};

use crate::cbor::{self, Document};
use crate::error::{Error, Result};
use crate::header::Purpose;
use crate::key::Id;

const SCHEMA: u64 = 1;
/// The largest commit number (JRN.2).
const MAX_COMMIT: u64 = i64::MAX as u64;

/// What a file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// A message, the exact bytes received or sent.
    Message = 1,
    /// A calendar object.
    Event = 2,
    /// A contact.
    Contact = 3,
    /// An attachment or photo.
    Attachment = 4,
    /// The keyring.
    Keyring = 16,
    /// The sealed root key.
    Recovery = 17,
    /// A journal's whole state.
    Checkpoint = 18,
}

impl Kind {
    fn from_number(number: u64) -> Option<Self> {
        [
            Self::Message,
            Self::Event,
            Self::Contact,
            Self::Attachment,
            Self::Keyring,
            Self::Recovery,
            Self::Checkpoint,
        ]
        .into_iter()
        .find(|&k| k as u64 == number)
    }

    /// Whether its body is made of keys.
    pub(crate) fn holds_keys(self) -> bool {
        matches!(self, Self::Keyring | Self::Recovery)
    }

    /// The purpose of the files that hold it.
    pub fn purpose(self) -> Purpose {
        match self {
            Self::Message | Self::Event | Self::Contact | Self::Attachment => Purpose::Object,
            Self::Keyring => Purpose::Keyring,
            Self::Recovery => Purpose::Recovery,
            Self::Checkpoint => Purpose::Checkpoint,
        }
    }
}

/// How the body is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// As it is.
    AsIs,
    /// As one zstd frame.
    Zstd,
}

/// Where a checkpoint stands in its journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The commit it's the state after.
    pub commit: u64,
    /// The chain hash at that commit.
    pub chain: [u8; 32],
    /// The oldest commit whose tombstones are all still there.
    pub oldest: u64,
}

/// Who a message was from and for, as SMTP had it.
#[derive(Clone, PartialEq, Eq)]
pub struct Envelope {
    /// The sender; empty for a bounce.
    pub sender: String,
    /// The recipients, at least one.
    pub recipients: Vec<String>,
}

/// What an edge said about a message it handed over. Zeroed on drop.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Edge {
    /// The edge's own id for it.
    pub id: Option<String>,
    /// Who it was from and for.
    pub envelope: Option<Envelope>,
    /// `Authentication-Results`, as the edge gave it.
    pub results: Option<String>,
    /// Facts about the TLS connection it came over. An empty list isn't written.
    pub tls: Vec<(String, String)>,
}

impl Drop for Edge {
    fn drop(&mut self) {
        self.id.zeroize();
        self.results.zeroize();
        if let Some(envelope) = &mut self.envelope {
            envelope.sender.zeroize();
            envelope.recipients.zeroize();
        }
        for (name, value) in &mut self.tls {
            name.zeroize();
            value.zeroize();
        }
    }
}

/// What a writer says about a file. The body's sizes and hash are the format's to add.
///
/// Its `Debug` leaves out everything that may hold an address.
#[derive(Clone)]
pub struct About {
    /// The file.
    pub file: Id,
    /// Whose it is.
    pub account: Id,
    /// What it holds.
    pub kind: Kind,
    /// When it was received or made, in milliseconds since 1970.
    pub time: i64,
    /// Which writing of a key file this is. Those have one, and nothing else does.
    pub generation: Option<u64>,
    /// Where a checkpoint stands. Those have one, and nothing else does.
    pub checkpoint: Option<Checkpoint>,
    /// What the edge said.
    pub edge: Edge,
    /// Fields from a later version, kept as they were.
    unknown: Document,
}

impl About {
    /// The fields every file has.
    pub fn new(file: Id, account: Id, kind: Kind, time: i64) -> Self {
        Self {
            file,
            account,
            kind,
            time,
            generation: None,
            checkpoint: None,
            edge: Edge::default(),
            unknown: Document::new(Value::Map(Vec::new())),
        }
    }

    /// The fields this build has no name for, as a CBOR map. Writing this file again keeps them.
    pub fn unknown(&self) -> &Document {
        &self.unknown
    }

    /// Adds a field as a later version might.
    #[cfg(test)]
    pub(crate) fn add_unknown(&mut self, key: u64, value: Value) {
        self.unknown.push(key.into(), value);
    }

    fn check(&self) -> std::result::Result<(), &'static str> {
        if self.generation.is_some() != self.kind.holds_keys() {
            return Err("a generation is for key files, and they need one");
        }
        if self.checkpoint.is_some() != (self.kind == Kind::Checkpoint) {
            return Err("a position is for checkpoints, and they need one");
        }
        if let Some(c) = self.checkpoint
            && ![c.commit, c.oldest]
                .iter()
                .all(|n| (1..=MAX_COMMIT).contains(n))
        {
            return Err("a commit number out of range");
        }
        if let Some(e) = &self.edge.envelope
            && e.recipients.is_empty()
        {
            return Err("an envelope without recipients");
        }
        Ok(())
    }
}

impl fmt::Debug for About {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("About")
            .field("file", &self.file)
            .field("account", &self.account)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Everything a file says about itself inside the seal.
#[derive(Clone, Debug)]
pub struct Metadata {
    /// What the writer said.
    pub about: About,
    /// How the body is stored.
    pub encoding: Encoding,
    /// Bytes of the body as stored.
    pub stored: u64,
    /// Bytes of the body itself.
    pub original: u64,
    /// SHA-256 of the body itself (STO.9).
    pub hash: [u8; 32],
}

impl Metadata {
    /// Encodes it, or says what the format doesn't allow.
    pub(crate) fn encode(&self) -> Result<SecretVec> {
        let about = &self.about;
        about.check().map_err(Error::Invalid)?;
        let bytes = |b: &[u8]| Value::Bytes(b.to_vec());
        let encoding = match self.encoding {
            Encoding::AsIs => 0,
            Encoding::Zstd => 1,
        };
        let mut map: Vec<(Value, Value)> = Vec::with_capacity(16);
        let mut put = |key: u64, value: Value| map.push((key.into(), value));
        put(0, SCHEMA.into());
        put(1, bytes(&about.file));
        put(2, bytes(&about.account));
        put(3, (about.kind as u64).into());
        put(4, encoding.into());
        put(5, self.stored.into());
        put(6, self.original.into());
        put(7, bytes(&self.hash));
        put(8, about.time.into());
        if let Some(generation) = about.generation {
            put(9, generation.into());
        }
        if let Some(c) = about.checkpoint {
            put(
                10,
                Value::Array(vec![c.commit.into(), bytes(&c.chain), c.oldest.into()]),
            );
        }
        if let Some(id) = &about.edge.id {
            put(16, id.as_str().into());
        }
        if let Some(e) = &about.edge.envelope {
            let recipients = e.recipients.iter().map(|r| r.as_str().into()).collect();
            put(
                17,
                Value::Array(vec![e.sender.as_str().into(), Value::Array(recipients)]),
            );
        }
        if let Some(results) = &about.edge.results {
            put(18, results.as_str().into());
        }
        if !about.edge.tls.is_empty() {
            let facts = about.edge.tls.iter();
            let facts = facts.map(|(k, v)| (k.as_str().into(), v.as_str().into()));
            put(19, Value::Map(facts.collect()));
        }
        if let Value::Map(unknown) = about.unknown.value() {
            map.extend(unknown.iter().cloned());
        }
        cbor::encode(Document::new(Value::Map(map)))
    }

    /// Decodes it. Fields this build has no name for are kept.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        let document = cbor::decode(bytes)?;
        let Value::Map(map) = document.value() else {
            return Err(Error::Malformed("the metadata isn't a map"));
        };
        let get = |key: u64| {
            let found = map.iter().find(|(k, _)| cbor::uint(k) == Some(key));
            found.map(|(_, value)| value)
        };
        if get(0).and_then(cbor::uint).ok_or(BAD)? != SCHEMA {
            return Err(Error::Unknown("the schema version"));
        }
        let kind = get(3).and_then(cbor::uint).ok_or(BAD)?;
        let encoding = get(4).and_then(cbor::uint).ok_or(BAD)?;
        let mut unknown = Document::new(Value::Map(Vec::new()));
        for (key, value) in map {
            let key = cbor::uint(key).ok_or(BAD)?;
            if !matches!(key, 0..=10 | 16..=19) {
                unknown.push(key.into(), value.clone());
            }
        }
        let about = About {
            file: *get(1).and_then(cbor::bytes).ok_or(BAD)?,
            account: *get(2).and_then(cbor::bytes).ok_or(BAD)?,
            kind: Kind::from_number(kind).ok_or(Error::Unknown("the type"))?,
            time: get(8).and_then(cbor::int).ok_or(BAD)?,
            generation: optional(get(9), cbor::uint)?,
            checkpoint: optional(get(10), checkpoint)?,
            edge: Edge {
                id: optional(get(16), text)?,
                envelope: optional(get(17), envelope)?,
                results: optional(get(18), text)?,
                tls: optional(get(19), facts)?.unwrap_or_default(),
            },
            unknown,
        };
        about.check().map_err(Error::Malformed)?;
        Ok(Self {
            about,
            encoding: match encoding {
                0 => Encoding::AsIs,
                1 => Encoding::Zstd,
                _ => return Err(Error::Unknown("the body's encoding")),
            },
            stored: get(5).and_then(cbor::uint).ok_or(BAD)?,
            original: get(6).and_then(cbor::uint).ok_or(BAD)?,
            hash: *get(7).and_then(cbor::bytes).ok_or(BAD)?,
        })
    }
}

const BAD: Error = Error::Malformed("the metadata lacks a field, or has one of the wrong type");

/// A field that may be missing, but not of the wrong type.
fn optional<T>(value: Option<&Value>, read: impl Fn(&Value) -> Option<T>) -> Result<Option<T>> {
    value.map(|v| read(v).ok_or(BAD)).transpose()
}

fn text(value: &Value) -> Option<String> {
    value.as_text().map(str::to_owned)
}

fn checkpoint(value: &Value) -> Option<Checkpoint> {
    let [commit, chain, oldest] = value.as_array()?.as_slice() else {
        return None;
    };
    Some(Checkpoint {
        commit: cbor::uint(commit)?,
        chain: *cbor::bytes(chain)?,
        oldest: cbor::uint(oldest)?,
    })
}

fn envelope(value: &Value) -> Option<Envelope> {
    let [sender, recipients] = value.as_array()?.as_slice() else {
        return None;
    };
    Some(Envelope {
        sender: text(sender)?,
        recipients: recipients
            .as_array()?
            .iter()
            .map(text)
            .collect::<Option<_>>()?,
    })
}

fn facts(value: &Value) -> Option<Vec<(String, String)>> {
    let facts = value.as_map()?.iter();
    facts.map(|(k, v)| Some((text(k)?, text(v)?))).collect()
}
