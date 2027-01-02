//! What an account's journal says, record by record. The numbers are in `docs/storage/schema.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ciborium::Value;
use hopmail_journal::Record;
use hopmail_model::{
    Applied, Commit, Counts, EdgeName, Incarnation, Mailbox, MailboxId, Message, MessageHash,
    MessageId, ObjectId, Parsed, Place, Protocol, Refusal, State, ThreadId, Time, Uid, UidValidity,
    WriteId, Written,
};

use crate::fields::{Field, Reading, Writing, value};
use crate::object::Commitment;

const MAILBOX: u64 = 1;
const MESSAGE: u64 = 2;
const SEEN: u64 = 11;
const OBJECT: u64 = 14;
const REMOVAL: u64 = 15;

/// The most answers in one record, and the most of each thing that one removal lists. A record has to
/// fit in a frame, and nothing bounds how much one write changes, so what's longer is split.
pub(crate) const PART: usize = 1000;

/// Two messages that share one are in one thread: a hash of the subject and of one id, as
/// [`thread_keys`] makes it.
pub(crate) type ThreadKey = [u8; 8];

/// The most that are kept of a message. The first come from its own id and what it answers.
const MOST_KEYS: usize = 200;

/// What decides a message's thread (RFC 8621 section 3).
pub(crate) fn thread_keys(parsed: &Parsed) -> Vec<ThreadKey> {
    let keys = parsed.thread.ids.iter().take(MOST_KEYS);
    let keys = keys.map(|id| {
        let both = [parsed.thread.subject.as_bytes(), &[0], id.as_bytes()].concat();
        let mut key = ThreadKey::default();
        key.copy_from_slice(&MessageHash::of(&both).to_bytes()[..8]);
        key
    });
    keys.collect()
}

/// A mailbox, and what isn't shown of it.
#[derive(Clone)]
pub(crate) struct Folder {
    /// Its counts are left at nothing: they're worked out when asked for.
    pub mailbox: Mailbox,
    /// The commit that made it.
    pub made: Commit,
    /// The last commit that may have changed its counts.
    pub counted: Commit,
}

/// A message, and what isn't shown of it.
#[derive(Clone)]
pub(crate) struct Letter {
    pub message: Message,
    /// What its object has to be (JRN.7).
    pub commitment: Commitment,
    /// The commit that added it.
    pub made: Commit,
    pub keys: Vec<ThreadKey>,
    /// Who delivered it, and whether it was marked as internationalized, if it was delivered.
    pub edge: Option<(EdgeName, bool)>,
}

/// An object that needs no message to be there.
#[derive(Clone, Copy)]
pub(crate) struct Loose {
    pub commitment: Commitment,
    pub size: u64,
    /// Who may read it.
    pub protocol: Protocol,
    /// How it was uploaded, if it was.
    pub upload: Option<Upload>,
    /// Since when nothing can use it any more. Its file follows.
    pub gone: Option<Time>,
}

#[derive(Clone, Copy)]
pub(crate) struct Upload {
    pub at: Time,
    pub write: WriteId,
}

/// What's remembered so that it isn't done twice.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SeenKey {
    /// A write (FLO.9), and which part of its answers, from 0.
    Write(WriteId, u32),
    /// A delivery (FLO.3): a hash of all that makes it the same one.
    Delivery([u8; 32]),
}

#[derive(Clone)]
pub(crate) struct Seen {
    pub at: Time,
    /// What was answered, or a part of that. For a delivery, that it's stored.
    pub answer: Option<Arc<Written>>,
}

impl Seen {
    /// What a write was answered, to be remembered.
    pub fn answered(write: WriteId, at: Time, written: &Written) -> impl Iterator<Item = Change> {
        let parts = (0..).zip(written.answers.chunks(PART));
        parts.map(move |(part, answers)| {
            let answer = Written {
                state: written.state,
                answers: answers.to_vec(),
            };
            let seen = Self {
                at,
                answer: Some(Arc::new(answer)),
            };
            Change::Seen(SeenKey::Write(write, part), Some(seen))
        })
    }
}

/// What one commit took away, or a part of that. Tombstones say what's gone; this, when and from where.
#[derive(Clone, Default)]
pub(crate) struct Removal {
    pub at: Time,
    /// Each with the commit that had made it, and its thread.
    pub messages: Vec<(MessageId, Commit, ThreadId)>,
    /// Each with the commit that had made it.
    pub mailboxes: Vec<(MailboxId, Commit, UidValidity)>,
    pub uids: Vec<(MailboxId, Uid)>,
}

impl Removal {
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty() && self.mailboxes.is_empty() && self.uids.is_empty()
    }

    /// As the changes of commit `commit`: none if it's empty.
    pub fn parts(self, commit: Commit) -> impl Iterator<Item = Change> {
        fn part<T: Clone>(all: &[T], n: usize) -> Vec<T> {
            all.chunks(PART).nth(n).unwrap_or_default().to_vec()
        }
        let parts = (0..).zip(0..).map(move |(number, n)| {
            let removal = Self {
                at: self.at,
                messages: part(&self.messages, n),
                mailboxes: part(&self.mailboxes, n),
                uids: part(&self.uids, n),
            };
            (number, removal)
        });
        let parts = parts.take_while(|(_, removal)| !removal.is_empty());
        parts.map(move |(number, removal)| Change::Removal((commit, number), Some(removal)))
    }
}

/// One thing's whole new value, or that it's gone.
#[derive(Clone)]
pub(crate) enum Change {
    Folder(MailboxId, Option<Folder>),
    Letter(MessageId, Option<Arc<Letter>>),
    Seen(SeenKey, Option<Seen>),
    Loose(ObjectId, Option<Loose>),
    /// By the commit, and which part, from 0.
    Removal((Commit, u32), Option<Removal>),
}

fn record(kind: u64, key: &[u8], value: Option<Writing>) -> Record {
    Record {
        kind,
        key: key.to_vec(),
        value: value.map(Writing::document),
    }
}

/// The key of one part of something.
fn parted<const N: usize>(key: [u8; N], part: u32) -> Vec<u8> {
    [&key[..], &part.to_be_bytes()].concat()
}

/// Undoes [`parted`]. `None` if it isn't of that length.
fn part_of<const N: usize>(key: &[u8]) -> Option<([u8; N], u32)> {
    let (key, part) = key.split_last_chunk()?;
    Some((key.try_into().ok()?, u32::from_be_bytes(*part)))
}

impl Change {
    pub fn write(&self) -> Record {
        match self {
            Self::Folder(id, folder) => {
                let value = folder.as_ref().map(|f| {
                    let map = mailbox(&f.mailbox);
                    map.put(8, &f.made).put(9, &f.counted)
                });
                record(MAILBOX, &id.to_bytes(), value)
            }
            Self::Letter(id, letter) => {
                let value = letter.as_deref().map(|l| {
                    let edge = l.edge.as_ref().map(|(name, i)| (name.0.clone(), *i));
                    message(&l.message)
                        .put(9, &l.commitment)
                        .put(10, &l.made)
                        .put(11, &l.keys)
                        .maybe(12, edge.as_ref())
                });
                record(MESSAGE, &id.to_bytes(), value)
            }
            Self::Seen(key, seen) => {
                let value = seen.as_ref().map(|s| {
                    let answer = s.answer.as_deref().map(answer);
                    Writing::default().put(0, &s.at).maybe(1, answer.as_ref())
                });
                match key {
                    SeenKey::Write(id, part) => record(SEEN, &parted(id.to_bytes(), *part), value),
                    SeenKey::Delivery(hash) => record(SEEN, hash, value),
                }
            }
            Self::Loose(id, loose) => {
                let value = loose.as_ref().map(|l| {
                    Writing::default()
                        .put(0, &l.commitment)
                        .put(1, &l.size)
                        .put(2, &l.protocol)
                        .maybe(3, l.upload.map(|u| (u.at, u.write)).as_ref())
                        .maybe(4, l.gone.as_ref())
                });
                record(OBJECT, &id.to_bytes(), value)
            }
            Self::Removal((commit, part), removal) => {
                let value = removal.as_ref().map(|r| {
                    Writing::default()
                        .put(0, &r.at)
                        .put(1, &r.messages)
                        .put(2, &r.mailboxes)
                        .put(3, &r.uids)
                });
                record(REMOVAL, &parted(commit.0.to_be_bytes(), *part), value)
            }
        }
    }

    /// `None` if this build can't make sense of it. Answers that were given belong to
    /// `incarnation`.
    pub fn read(record: &Record, incarnation: Incarnation) -> Option<Self> {
        let id = || <[u8; 16]>::try_from(record.key.as_slice()).ok();
        Some(match record.kind {
            MAILBOX => {
                let id = MailboxId::from_bytes(id()?);
                let folder = value(record, |fields| {
                    Some(Folder {
                        mailbox: read_mailbox(id, fields)?,
                        made: fields.need(8)?,
                        counted: fields.need(9)?,
                    })
                });
                Self::Folder(id, folder?)
            }
            MESSAGE => {
                let id = MessageId::from_bytes(id()?);
                let letter = value(record, |fields| {
                    let edge: Option<(String, bool)> = fields.maybe(12)?;
                    Some(Arc::new(Letter {
                        message: read_message(id, fields)?,
                        commitment: fields.need(9)?,
                        made: fields.need(10)?,
                        keys: fields.need(11)?,
                        edge: edge.map(|(name, i)| (EdgeName(name), i)),
                    }))
                });
                Self::Letter(id, letter?)
            }
            SEEN => {
                let key = match part_of(&record.key) {
                    Some((id, part)) => SeenKey::Write(WriteId::from_bytes(id), part),
                    None => SeenKey::Delivery(record.key.as_slice().try_into().ok()?),
                };
                let seen = value(record, |fields| {
                    let answer: Option<Answer> = fields.maybe(1)?;
                    Some(Seen {
                        at: fields.need(0)?,
                        answer: answer.map(|(commit, answers)| {
                            let state = State {
                                incarnation,
                                commit,
                            };
                            let answers = answers.into_iter().map(|one| one.0).collect();
                            Arc::new(Written { state, answers })
                        }),
                    })
                });
                Self::Seen(key, seen?)
            }
            OBJECT => {
                let loose = value(record, |fields| {
                    let upload: Option<(Time, WriteId)> = fields.maybe(3)?;
                    Some(Loose {
                        commitment: fields.need(0)?,
                        size: fields.need(1)?,
                        protocol: fields.need(2)?,
                        upload: upload.map(|(at, write)| Upload { at, write }),
                        gone: fields.maybe(4)?,
                    })
                });
                Self::Loose(ObjectId::from_bytes(id()?), loose?)
            }
            REMOVAL => {
                let (commit, part) = part_of(&record.key)?;
                let commit = Commit(u64::from_be_bytes(commit));
                let removal = value(record, |fields| {
                    Some(Removal {
                        at: fields.need(0)?,
                        messages: fields.need(1)?,
                        mailboxes: fields.need(2)?,
                        uids: fields.need(3)?,
                    })
                });
                Self::Removal((commit, part), removal?)
            }
            _ => return None,
        })
    }
}

/// What everyone may see of a mailbox, but its counts.
fn mailbox(m: &Mailbox) -> Writing {
    Writing::default()
        .put(0, &m.name)
        .maybe(1, m.parent.as_ref())
        .maybe(2, m.role.as_ref())
        .put(3, &m.subscribed)
        .put(4, &m.sort_order)
        .put(5, &m.uid_validity)
        .put(6, &m.next_uid)
        .put(7, &m.modified)
}

fn read_mailbox(id: MailboxId, fields: &mut Reading<'_>) -> Option<Mailbox> {
    Some(Mailbox {
        id,
        name: fields.need(0)?,
        parent: fields.maybe(1)?,
        role: fields.maybe(2)?,
        subscribed: fields.need(3)?,
        sort_order: fields.need(4)?,
        uid_validity: fields.need(5)?,
        next_uid: fields.need(6)?,
        modified: fields.need(7)?,
        counts: Counts::default(),
    })
}

/// What everyone may see of a message.
fn message(m: &Message) -> Writing {
    let places = m.places.iter().map(|(id, p)| (*id, p.uid, p.deleted));
    Writing::default()
        .put(0, &m.object)
        .put(1, &m.size)
        .put(2, &m.thread)
        .put(3, &m.received)
        .put(4, &places.collect::<Vec<_>>())
        .put(5, &m.keywords)
        .put(6, &m.parsed)
        .put(7, &m.modified)
}

fn read_message(id: MessageId, fields: &mut Reading<'_>) -> Option<Message> {
    let places: Vec<(MailboxId, Uid, bool)> = fields.need(4)?;
    let places = places.into_iter();
    let places = places.map(|(mailbox, uid, deleted)| (mailbox, Place { uid, deleted }));
    Some(Message {
        id,
        object: fields.need(0)?,
        size: fields.need(1)?,
        thread: fields.need(2)?,
        received: fields.need(3)?,
        places: places.collect::<BTreeMap<_, _>>(),
        keywords: fields.need::<BTreeSet<_>>(5)?,
        parsed: fields.need(6)?,
        modified: fields.need(7)?,
    })
}

/// A write's commit, and what became of each change.
type Answer = (Commit, Vec<OneAnswer>);

fn answer(written: &Written) -> Answer {
    let answers = written.answers.iter().cloned().map(OneAnswer);
    (written.state.commit, answers.collect())
}

struct OneAnswer(Result<Applied, Refusal>);

/// Every reason to refuse a change, as the schema numbers them, from 1.
const REFUSALS: [Refusal; 12] = [
    Refusal::NotFound,
    Refusal::NoSuchMailbox,
    Refusal::NoSuchObject,
    Refusal::Changed,
    Refusal::AlreadyExists,
    Refusal::HasChildren,
    Refusal::NotEmpty,
    Refusal::NoMailbox,
    Refusal::Loop,
    Refusal::Inbox,
    Refusal::OverLimit,
    Refusal::Abandoned,
];

impl Field for OneAnswer {
    fn write(&self) -> Value {
        match &self.0 {
            Ok(Applied::Removed) => Value::Null,
            Ok(Applied::Message(m)) => Value::Array(vec![m.id.write(), message(m).value()]),
            Ok(Applied::Mailbox(m)) => {
                Value::Array(vec![m.id.write(), mailbox(m).value(), m.counts.write()])
            }
            // One that's not in the list is 0, which can't be read, and isn't committed.
            Ok(_) => 0.into(),
            Err(refusal) => {
                let at = REFUSALS.iter().position(|r| r == refusal);
                at.map_or(0, |at| at as u64 + 1).into()
            }
        }
    }

    fn read(value: &Value) -> Option<Self> {
        if value.is_null() {
            return Some(Self(Ok(Applied::Removed)));
        }
        let Some(parts) = value.as_array() else {
            let at = usize::try_from(u64::read(value)?).ok()?.checked_sub(1)?;
            return Some(Self(Err(*REFUSALS.get(at)?)));
        };
        let (id, fields) = (parts.first()?, parts.get(1)?);
        let mut fields = Reading::new(fields)?;
        let applied = match parts.get(2) {
            None => {
                let message = read_message(Field::read(id)?, &mut fields)?;
                Applied::Message(Box::new(message))
            }
            Some(counts) => {
                let mut mailbox = read_mailbox(Field::read(id)?, &mut fields)?;
                mailbox.counts = Field::read(counts)?;
                Applied::Mailbox(Box::new(mailbox))
            }
        };
        fields.end(Self(Ok(applied)))
    }
}

/// A checkpoint's tombstone.
pub(crate) fn tombstones(removal: &Removal) -> impl Iterator<Item = Change> {
    let messages = removal.messages.iter().map(|m| Change::Letter(m.0, None));
    let mailboxes = removal.mailboxes.iter().map(|m| Change::Folder(m.0, None));
    messages.chain(mailboxes)
}
