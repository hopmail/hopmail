//! The journal's records, as far as `docs/storage/schema.md` numbers their fields.

use std::collections::{BTreeMap, BTreeSet};

use ciborium::Value;

use crate::cbor::{self, Fields};
use crate::report::Report;
use crate::{Hash, Id};

/// `[kind, key, whole new value / tombstone]`
#[derive(Clone, Debug)]
pub struct Record {
    pub kind: u64,
    pub key: Vec<u8>,
    pub value: Option<Fields>,
}

impl Record {
    pub fn read(value: &Value) -> Option<Self> {
        let [kind, key, value] = value.as_array()?.as_slice() else {
            return None;
        };
        let value = match value {
            Value::Null => None,
            value => Some(cbor::fields(value.clone())?),
        };
        Some(Self {
            kind: cbor::uint(kind)?,
            key: key.as_bytes()?.clone(),
            value,
        })
    }
}

/// The fields of each kind whose fields the schema numbers: those that have to be there, and those
/// that may be.
fn numbered(kind: u64) -> Option<(&'static [u64], &'static [u64])> {
    Some(match kind {
        1 => (&[0, 3, 4, 5, 6, 7, 8, 9], &[1, 2]),
        2 => (&[0, 1, 2, 3, 4, 5, 6, 7, 9, 10, 11], &[12]),
        11 => (&[0], &[1]),
        12 => (&[0, 1], &[]),
        14 => (&[0, 1, 2], &[3, 4]),
        15 => (&[0, 1, 2, 3], &[]),
        32 => (&[0, 1, 2, 3], &[]),
        34 => (&[0, 1, 2, 3, 4, 5], &[6, 7]),
        37 => (&[0, 1], &[]),
        38 => (&[0, 1], &[2]),
        _ => return None,
    })
}

pub const MAILBOX: u64 = 1;
pub const MESSAGE: u64 = 2;
pub const SPARE: u64 = 14;
pub const ACCOUNT: u64 = 32;
pub const POSITION: u64 = 37;

/// Everything a journal says, each record's latest value.
#[derive(Default)]
pub struct State(BTreeMap<u64, BTreeMap<Vec<u8>, Fields>>);

pub struct Mailbox {
    pub name: String,
    pub parent: Option<Id>,
    pub role: Option<u64>,
    pub subscribed: Option<bool>,
    pub sort_order: Option<u64>,
    pub uid_validity: u64,
}

pub struct Message {
    pub id: Id,
    pub object: Id,
    pub commitment: Hash,
    pub size: u64,
    pub thread: Id,
    pub received: i64,
    /// Mailbox, UID, and whether it's marked `\Deleted`.
    pub places: Vec<(Id, u64, bool)>,
    pub keywords: Vec<String>,
}

/// An object that no message needs: an upload, or what a removed message left.
pub struct Spare {
    pub commitment: Hash,
    /// Nothing can use it any more, so its file may be gone already.
    pub expired: bool,
}

pub struct Account {
    pub name: String,
    pub addresses: Vec<String>,
}

impl State {
    pub fn apply(&mut self, record: &Record) {
        let of = self.0.entry(record.kind).or_default();
        match &record.value {
            Some(value) => of.insert(record.key.clone(), value.clone()),
            None => of.remove(&record.key),
        };
    }

    /// Says what the schema doesn't number, and what isn't as it numbers it.
    pub fn check(&self, place: &str, report: &mut Report) {
        for (kind, records) in &self.0 {
            let Some((needed, optional)) = numbered(*kind) else {
                // Kind 13 is all key: its value has nothing in it.
                if records.values().any(|v| !v.is_empty()) || *kind != 13 {
                    report.note(
                        place,
                        format!(
                            "{} records of kind {kind} are skipped: the schema doesn't number \
                             their fields",
                            records.len()
                        ),
                    );
                }
                continue;
            };
            let mut unknown: BTreeSet<u64> = BTreeSet::new();
            let mut missing: BTreeSet<u64> = BTreeSet::new();
            for value in records.values() {
                let known = |n: &&u64| needed.contains(n) || optional.contains(n);
                unknown.extend(value.keys().filter(|n| !known(n)));
                missing.extend(needed.iter().filter(|n| !value.contains_key(n)));
            }
            for n in unknown {
                report.note(
                    place,
                    format!("field {n} of records of kind {kind} is skipped: the schema doesn't number it"),
                );
            }
            for n in missing {
                report.damage(
                    place,
                    format!("a record of kind {kind} lacks its field {n}"),
                );
            }
        }
    }

    /// The records of one kind that `read` can read, and a word on each it can't.
    fn all<T>(
        &self,
        kind: u64,
        place: &str,
        report: &mut Report,
        read: impl Fn(&Fields) -> Option<T>,
    ) -> Vec<(Id, T)> {
        let mut out = Vec::new();
        for (key, fields) in self.0.get(&kind).into_iter().flatten() {
            match (Id::try_from(key.as_slice()), read(fields)) {
                (Ok(id), Some(value)) => out.push((id, value)),
                _ => report.damage(
                    place,
                    format!(
                        "record {} of kind {kind} isn't in the schema's form",
                        hex::encode(key)
                    ),
                ),
            }
        }
        out
    }

    pub fn mailboxes(&self, place: &str, report: &mut Report) -> BTreeMap<Id, Mailbox> {
        let all = self.all(MAILBOX, place, report, |f| {
            Some(Mailbox {
                name: cbor::text(f.get(&0)?)?,
                parent: maybe(f, 1, cbor::bytes)?,
                role: maybe(f, 2, cbor::uint)?,
                subscribed: maybe(f, 3, cbor::flag)?,
                sort_order: maybe(f, 4, cbor::uint)?,
                uid_validity: cbor::uint(f.get(&5)?)?,
            })
        });
        all.into_iter().collect()
    }

    pub fn messages(&self, place: &str, report: &mut Report) -> Vec<Message> {
        let all = self.all(MESSAGE, place, report, |f| {
            Some(Message {
                id: Id::default(),
                object: cbor::bytes(f.get(&0)?)?,
                size: cbor::uint(f.get(&1)?)?,
                thread: cbor::bytes(f.get(&2)?)?,
                received: cbor::int(f.get(&3)?)?,
                places: cbor::list(f.get(&4)?, |p| match p.as_array()?.as_slice() {
                    [mailbox, uid, deleted] => Some((
                        cbor::bytes(mailbox)?,
                        cbor::uint(uid)?,
                        cbor::flag(deleted)?,
                    )),
                    _ => None,
                })?,
                keywords: cbor::list(f.get(&5)?, cbor::text)?,
                commitment: cbor::bytes(f.get(&9)?)?,
            })
        });
        let named = all.into_iter().map(|(id, m)| Message { id, ..m });
        named.collect()
    }

    pub fn spares(&self, place: &str, report: &mut Report) -> BTreeMap<Id, Spare> {
        let all = self.all(SPARE, place, report, |f| {
            Some(Spare {
                commitment: cbor::bytes(f.get(&0)?)?,
                expired: f.contains_key(&4),
            })
        });
        all.into_iter().collect()
    }

    pub fn accounts(&self, place: &str, report: &mut Report) -> BTreeMap<Id, Account> {
        let all = self.all(ACCOUNT, place, report, |f| {
            Some(Account {
                name: cbor::text(f.get(&0)?)?,
                addresses: cbor::list(f.get(&1)?, cbor::text)?,
            })
        });
        all.into_iter().collect()
    }

    /// How far the server's journal says each account's has come (JRN.11).
    pub fn positions(&self, place: &str, report: &mut Report) -> BTreeMap<Id, (u64, Hash)> {
        let all = self.all(POSITION, place, report, |f| {
            Some((cbor::uint(f.get(&0)?)?, cbor::bytes(f.get(&1)?)?))
        });
        all.into_iter().collect()
    }
}

/// A field that may be missing. `None` if it's there and can't be read.
#[allow(
    clippy::option_option,
    reason = "missing and unreadable are two things"
)]
fn maybe<T>(fields: &Fields, n: u64, read: impl Fn(&Value) -> Option<T>) -> Option<Option<T>> {
    match fields.get(&n) {
        None => Some(None),
        Some(value) => read(value).map(Some),
    }
}
