//! What's inside the seal: a segment's head, commits and tail, a checkpoint's body, and the frames
//! they're put in. The bytes are those of `docs/storage/journal.md` and `docs/storage/schema.md`.

use aws_lc_rs::digest::{Context, SHA256};
use ciborium::Value;
use hopmail_container::cbor::{self, Document};
use hopmail_container::{Id, Opener, Sealer, TAG_LEN};
use hopmail_core::secret::{SecretVec, Zeroizing};

use crate::error::{Error, Result};
use crate::record::{Record, uint};
use crate::report::{Position, What};

/// The largest commit number (JRN.2).
pub(crate) const MAX_COMMIT: u64 = i64::MAX as u64;
/// Bytes of a frame's own length.
const PREFIX: usize = 4;
/// Most bytes of a frame's ciphertext and tag.
const MAX_SEALED: usize = 16 << 20;
/// A frame's plaintext is a multiple of this.
const BLOCK: usize = 256;
/// Bytes of the smallest frame.
pub(crate) const FRAME: usize = PREFIX + BLOCK + TAG_LEN;
/// Bytes of the CBOR's length.
const LENGTH: usize = 4;
/// Most CBOR in a frame.
const MAX_CBOR: usize = (MAX_SEALED - TAG_LEN) / BLOCK * BLOCK - LENGTH;
const SCHEMA: u64 = 1;

/// The chain hash after a commit whose frames' CBOR is `parts` (JRN.4).
pub(crate) fn link<'a>(chain: &[u8; 32], parts: impl IntoIterator<Item = &'a [u8]>) -> [u8; 32] {
    let mut hash = Context::new(&SHA256);
    hash.update(chain);
    for part in parts {
        hash.update(part);
    }
    finish(hash)
}

pub(crate) fn finish(hash: Context) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(hash.finish().as_ref());
    out
}

/// Seals `cbor` as the next frame and puts it at the end of `out`.
pub(crate) fn seal_frame(
    sealer: &mut Sealer,
    last: bool,
    cbor: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    if cbor.len() > MAX_CBOR {
        return Err(Error::TooLarge("a frame"));
    }
    let length = u32::try_from(cbor.len()).map_err(|_| Error::TooLarge("a frame"))?;
    let plain = (LENGTH + cbor.len()).next_multiple_of(BLOCK);
    let n = u32::try_from(plain + TAG_LEN).map_err(|_| Error::TooLarge("a frame"))?;
    let n = n.to_be_bytes();
    // Made whole and zeroed, so that no plaintext is in a block that's outgrown, and sealed before
    // it's moved.
    let mut frame = Zeroizing::new(vec![0; plain]);
    frame[..LENGTH].copy_from_slice(&length.to_be_bytes());
    frame[LENGTH..LENGTH + cbor.len()].copy_from_slice(cbor);
    let tag = sealer.seal(last, &n, &mut frame)?;
    out.extend_from_slice(&n);
    out.extend_from_slice(&frame);
    out.extend_from_slice(&tag);
    Ok(())
}

/// A frame that verifies.
pub(crate) struct Frame {
    plain: Zeroizing<Vec<u8>>,
    /// Bytes of it in the file.
    pub size: usize,
    /// Whether it's the segment's last.
    pub last: bool,
}

/// Opens frame `number`, which `bytes` start with. `None` if it isn't there whole, or doesn't verify.
pub(crate) fn open_frame(opener: &Opener, number: u32, bytes: &[u8]) -> Option<Frame> {
    let (n, rest) = bytes.split_first_chunk::<PREFIX>()?;
    let sealed = rest.get(..usize::try_from(u32::from_be_bytes(*n)).ok()?)?;
    if sealed.len() > MAX_SEALED || sealed.len() < TAG_LEN {
        return None;
    }
    [false, true].into_iter().find_map(|last| {
        let mut plain = Zeroizing::new(sealed.to_vec());
        opener.open(number, last, n, &mut plain).ok()?;
        plain.truncate(sealed.len() - TAG_LEN);
        Some(Frame {
            plain,
            size: PREFIX + sealed.len(),
            last,
        })
    })
}

impl Frame {
    /// What it holds, after checking the padding.
    pub fn cbor(&self) -> Result<&[u8]> {
        const BAD: Error = Error::Malformed("a frame's padding");
        let (length, rest) = self.plain.split_first_chunk::<LENGTH>().ok_or(BAD)?;
        let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| BAD)?;
        let (cbor, padding) = rest.split_at_checked(length).ok_or(BAD)?;
        let plain = (LENGTH + length).next_multiple_of(BLOCK);
        if plain != self.plain.len() || padding.iter().any(|&b| b != 0) {
            return Err(BAD);
        }
        Ok(cbor)
    }
}

/// What a segment says about itself, in its first frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Head {
    pub file: Id,
    pub account: Id,
    pub segment: u64,
    pub term: u64,
    pub epoch: u64,
    /// The chain hash before its first commit.
    pub chain: [u8; 32],
    pub first: u64,
    pub started: i64,
}

impl Head {
    pub fn encode(&self) -> Result<SecretVec> {
        let fields: [Value; 9] = [
            SCHEMA.into(),
            Value::Bytes(self.file.to_vec()),
            Value::Bytes(self.account.to_vec()),
            self.segment.into(),
            self.term.into(),
            self.epoch.into(),
            Value::Bytes(self.chain.to_vec()),
            self.first.into(),
            self.started.into(),
        ];
        let map = (0u64..).map(Value::from).zip(fields).collect();
        Ok(cbor::encode(Document::new(Value::Map(map)))?)
    }

    pub fn decode(cbor: &[u8]) -> Result<Self> {
        let document = cbor::decode(cbor)?;
        let fields = Fields::of(&document, "a segment's head")?;
        if fields.get(0, uint)? != SCHEMA {
            return Err(Error::Unknown("the journal's schema version"));
        }
        fields.only(0..=8)?;
        Ok(Self {
            file: fields.get(1, bytes)?,
            account: fields.get(2, bytes)?,
            segment: fields.get(3, uint)?,
            term: fields.get(4, uint)?,
            epoch: fields.get(5, uint)?,
            chain: fields.get(6, bytes)?,
            first: fields.get(7, commit)?,
            started: fields.get(8, int)?,
        })
    }

    /// Where the journal stood before this segment.
    pub fn before(&self) -> Position {
        Position {
            commit: self.first - 1,
            chain: self.chain,
        }
    }
}

/// What a closed segment ends with: where the journal stands after it.
pub(crate) fn encode_tail(end: &Position) -> Result<SecretVec> {
    Ok(cbor::encode(Document::new(Value::Map(vec![
        (0.into(), end.commit.into()),
        (1.into(), Value::Bytes(end.chain.to_vec())),
    ])))?)
}

pub(crate) fn decode_tail(cbor: &[u8]) -> Result<Position> {
    let document = cbor::decode(cbor)?;
    let fields = Fields::of(&document, "a segment's tail")?;
    fields.only(0..=1)?;
    Ok(Position {
        commit: fields.get(0, commit)?,
        chain: fields.get(1, bytes)?,
    })
}

/// A commit, as it's read back.
#[derive(Debug)]
pub struct Commit {
    /// Its number.
    pub number: u64,
    /// When it was made, in milliseconds since 1970.
    pub time: i64,
    /// The client's own id for the write, if it gave one.
    pub write_id: Option<Vec<u8>>,
    /// What it changed.
    pub records: Vec<Record>,
}

/// The CBOR of a commit's frames: as many as it takes to keep each near `target` bytes.
pub(crate) fn encode_commit(
    number: u64,
    time: i64,
    write_id: Option<&[u8]>,
    records: &[Record],
    target: usize,
) -> Result<Vec<SecretVec>> {
    let mut start = SecretVec::default();
    put(&mut start, 0, 0);
    put(&mut start, 0, number);
    put(&mut start, 0, 1);
    match u64::try_from(time) {
        Ok(time) => put(&mut start, 0, time),
        // CBOR counts negative numbers down from -1.
        Err(_) => put(&mut start, 1, time.unsigned_abs() - 1),
    }
    if let Some(id) = write_id {
        put(&mut start, 0, 2);
        put(&mut start, 2, id.len() as u64);
        start.extend_from_slice(id);
    }
    // The map's own first byte, `3:`, the records' count, and `4: true`.
    let fixed = start.len() + 1 + 1 + 9 + 2;
    let room = MAX_CBOR
        .checked_sub(fixed)
        .ok_or(Error::TooLarge("the write id"))?;

    let mut groups = vec![(0, SecretVec::default())];
    for record in records {
        let record = record.encode()?;
        if record.len() > room {
            return Err(Error::TooLarge("a record"));
        }
        let (count, group) = groups.last_mut().expect("never empty");
        if *count > 0 && group.len() + record.len() > target.min(room) {
            groups.push((1, record));
        } else {
            *count += 1;
            group.extend_from_slice(&record);
        }
    }
    let last = groups.len() - 1;
    let frames = groups.iter().enumerate().map(|(i, (count, group))| {
        let more = i < last;
        let fields = 3 + u64::from(write_id.is_some()) + u64::from(more);
        let mut cbor = SecretVec::with_capacity(fixed + group.len());
        put(&mut cbor, 5, fields);
        cbor.extend_from_slice(&start);
        put(&mut cbor, 0, 3);
        put(&mut cbor, 4, *count);
        cbor.extend_from_slice(group);
        if more {
            put(&mut cbor, 0, 4);
            cbor.extend_from_slice(&[TRUE]);
        }
        cbor
    });
    Ok(frames.collect())
}

/// One frame of a commit, and whether more follow.
pub(crate) fn decode_entry(cbor: &[u8]) -> Result<(Commit, bool)> {
    let document = cbor::decode(cbor)?;
    let fields = Fields::of(&document, "a commit")?;
    fields.only(0..=4)?;
    let part = Commit {
        number: fields.get(0, commit)?,
        time: fields.get(1, int)?,
        write_id: fields.optional(2, |v| v.as_bytes().cloned())?,
        records: fields.records(3)?,
    };
    // `4: false` isn't a form there is.
    let more = fields.optional(4, |v| v.as_bool().filter(|&more| more))?;
    Ok((part, more.is_some()))
}

/// What a checkpoint says beside its records, so that what it replaced can be deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Base {
    /// The highest writer's term before it.
    pub term: u64,
    /// The key epoch it's sealed under, and the highest before it.
    pub epoch: u64,
    /// The first segment that isn't part of it.
    pub next: u64,
}

impl Base {
    /// What's wrong with a file that says this, if one before it has `term` and `epoch`.
    pub fn after(&self, term: u64, epoch: u64) -> Option<What> {
        if self.term < term {
            Some(What::TermWentBack)
        } else if self.epoch < epoch {
            Some(What::EpochWentBack)
        } else {
            None
        }
    }
}

pub(crate) fn encode_checkpoint(base: Base, records: &[Record]) -> Result<SecretVec> {
    let mut body = SecretVec::default();
    put(&mut body, 5, 4);
    for (key, value) in [(0, base.term), (1, base.epoch), (2, base.next)] {
        put(&mut body, 0, key);
        put(&mut body, 0, value);
    }
    put(&mut body, 0, 3);
    put(&mut body, 4, records.len() as u64);
    for record in records {
        body.extend_from_slice(&record.encode()?);
    }
    Ok(body)
}

pub(crate) struct CheckpointBody(Document);

impl CheckpointBody {
    pub fn decode(cbor: &[u8]) -> Result<Self> {
        let body = Self(cbor::decode(cbor)?);
        body.fields()?.only(0..=3)?;
        Ok(body)
    }

    fn fields(&self) -> Result<Fields<'_>> {
        Fields::of(&self.0, "a checkpoint")
    }

    pub fn base(&self) -> Result<Base> {
        let fields = self.fields()?;
        Ok(Base {
            term: fields.get(0, uint)?,
            epoch: fields.get(1, uint)?,
            next: fields.get(2, uint)?,
        })
    }

    pub fn records(&self) -> Result<Vec<Record>> {
        self.fields()?.records(3)
    }
}

const TRUE: u8 = 0xf5;

/// Writes the start of a CBOR item: its major type, and its value, count or length, in the shortest
/// form there is.
fn put(out: &mut SecretVec, major: u8, n: u64) {
    let be = n.to_be_bytes();
    let (info, skip) = match n {
        0..24 => (be[7], 8),
        24..0x100 => (24, 7),
        0x100..0x1_0000 => (25, 6),
        0x1_0000..0x1_0000_0000 => (26, 4),
        _ => (27, 0),
    };
    out.extend_from_slice(&[major << 5 | info]);
    out.extend_from_slice(&be[skip..]);
}

/// A map with small numbers as keys.
struct Fields<'a> {
    map: &'a [(Value, Value)],
    of: &'static str,
}

impl<'a> Fields<'a> {
    fn of(document: &'a Document, of: &'static str) -> Result<Self> {
        let map = document.value().as_map().ok_or(Error::Malformed(of))?;
        Ok(Self { map, of })
    }

    /// Refuses fields from a later version: what they change can't be guessed (UPG.5).
    fn only(&self, known: std::ops::RangeInclusive<u64>) -> Result<()> {
        let known = |key: &Value| uint(key).is_some_and(|key| known.contains(&key));
        if self.map.iter().all(|(key, _)| known(key)) {
            Ok(())
        } else {
            Err(Error::Unknown("a field of the journal"))
        }
    }

    fn optional<T>(&self, key: u64, read: impl Fn(&Value) -> Option<T>) -> Result<Option<T>> {
        let found = self.map.iter().find(|(k, _)| uint(k) == Some(key));
        found
            .map(|(_, value)| read(value).ok_or(Error::Malformed(self.of)))
            .transpose()
    }

    fn get<T>(&self, key: u64, read: impl Fn(&Value) -> Option<T>) -> Result<T> {
        self.optional(key, read)?.ok_or(Error::Malformed(self.of))
    }

    fn records(&self, key: u64) -> Result<Vec<Record>> {
        let found = self.map.iter().find(|(k, _)| uint(k) == Some(key));
        let records = found.and_then(|(_, value)| value.as_array());
        let records = records.ok_or(Error::Malformed(self.of))?;
        records.iter().map(Record::decode).collect()
    }
}

fn int(value: &Value) -> Option<i64> {
    value.as_integer().and_then(|n| n.try_into().ok())
}

fn commit(value: &Value) -> Option<u64> {
    uint(value).filter(|n| (1..=MAX_COMMIT).contains(n))
}

fn bytes<const N: usize>(value: &Value) -> Option<[u8; N]> {
    value.as_bytes()?.as_slice().try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(key: &[u8], len: usize) -> Record {
        let value = Value::Map(vec![(0.into(), Value::Bytes(vec![7; len]))]);
        Record::set(2, key, Document::new(value))
    }

    fn hex_of(commit: &[SecretVec]) -> Vec<String> {
        commit.iter().map(hex::encode).collect()
    }

    #[test]
    fn a_commit_has_known_bytes() {
        let records = [record(b"a", 1), Record::removed(300, b"b")];
        let one = encode_commit(1, 1000, Some(b"id"), &records, 1000).unwrap();
        assert_eq!(
            hex_of(&one),
            ["a40001011903e802426964038283024161a10041078319012c4162f6"]
        );
        let two = encode_commit(24, -1, None, &records, 1).unwrap();
        assert_eq!(
            hex_of(&two),
            [
                "a40018180120038183024161a100410704f5",
                "a3001818012003818319012c4162f6"
            ]
        );
        let none = encode_commit(1, 0, None, &[], 1).unwrap();
        assert_eq!(hex_of(&none), ["a3000101000380"]);
    }

    #[test]
    fn commits_read_back_whatever_the_size_of_their_numbers() {
        for n in [1, 23, 24, 255, 256, 65_535, 65_536, u32::MAX.into()] {
            for number in [n, n + 1, MAX_COMMIT] {
                let time = i64::try_from(n).unwrap();
                for time in [time, -time, i64::MIN, i64::MAX] {
                    let frames = encode_commit(number, time, None, &[], 100).unwrap();
                    let (commit, more) = decode_entry(&frames[0]).unwrap();
                    assert_eq!((commit.number, commit.time, more), (number, time, false));
                }
            }
        }
    }

    #[test]
    fn what_a_frame_cannot_hold_is_refused() {
        let encode = |r: &Record| encode_commit(1, 0, None, std::slice::from_ref(r), 100);
        assert!(encode(&record(b"a", MAX_CBOR - 100)).is_ok());
        assert!(matches!(
            encode(&record(b"a", MAX_CBOR)),
            Err(Error::TooLarge(_))
        ));
        let long = vec![0; MAX_CBOR];
        let id = encode_commit(1, 0, Some(&long), &[], 100);
        assert!(matches!(id, Err(Error::TooLarge(_))));
        let text = Document::new(Value::Map(vec![("a".into(), Value::Null)]));
        for value in [Document::new(Value::Null), text] {
            let bad = encode(&Record::set(1, b"", value));
            assert!(matches!(bad, Err(Error::Invalid(_))));
        }
    }

    #[test]
    fn fields_and_forms_from_elsewhere_are_refused() {
        for (bytes, unknown) in [
            ("a400010100038005f5", true),  // a fifth field
            ("a400010100038004f4", false), // more: false
            ("a3000001000380", false),     // commit 0
            ("a200010100", false),         // no records
            ("a300010100038183010203", false),
        ] {
            let bytes = hex::decode(bytes).unwrap();
            match decode_entry(&bytes) {
                Err(Error::Unknown(_)) => assert!(unknown),
                Err(Error::Malformed(_)) => assert!(!unknown),
                other => panic!("{other:?}"),
            }
        }
    }
}
