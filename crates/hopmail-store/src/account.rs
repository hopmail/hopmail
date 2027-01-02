//! One account: its journal, its objects, and everything that's done to its mail. What's here
//! blocks, but for parsing.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use hopmail_container::{Edge, Keyring};
use hopmail_core::crash;
use hopmail_core::telemetry::kind;
use hopmail_journal::{Error as Broken, Position};
use hopmail_model::{
    AccountId, ByteRange, Commit, DeliveryFacts, Error, Inbound, Incarnation, MailChanges,
    MailWrite, MessageHash, ObjectId, ObjectInfo, Outcome, Parsed, Parser, Plaintext, Protocol,
    Result, State, Time, WriteId, Written,
};

use crate::error;
use crate::ledger::{Ledger, Whose};
use crate::mail::search::{Brief, Content};
use crate::mail::{Change, Draft, Loose, MailState, New, Seen, SeenKey, Upload, thread_keys};
use crate::object::{Commitment, Files, said};

/// Where a test can kill the process with [`hopmail_core::crash`] during a delivery, beside the
/// points the container and the journal have: once the object is durable, and once the commit is,
/// before anyone is told.
pub const CRASH_POINTS: [&str; 2] = ["store.object", "store.committed"];

pub(crate) struct Account {
    id: AccountId,
    files: Files,
    ledger: Ledger<MailState>,
    /// Reads this account's mail and no other's (ARC.12).
    parser: Arc<dyn Parser>,
    briefs: Mutex<Briefs>,
    /// Whether someone has been alerted that the volume went back in time.
    alerted: AtomicBool,
}

/// What makes a delivery the same as an earlier one (FLO.3).
pub(crate) fn delivery_key(mail: &Inbound, recipient: &str, hash: MessageHash) -> Option<SeenKey> {
    let id = mail.edge_id.as_ref()?;
    let mut all = Vec::new();
    for part in [mail.edge.0.as_str(), id, recipient] {
        // With its length, so that no part can pass for the start of the next.
        all.extend((part.len() as u64).to_be_bytes());
        all.extend(part.as_bytes());
    }
    all.extend(hash.to_bytes());
    Some(SeenKey::Delivery(MessageHash::of(&all).to_bytes()))
}

impl Account {
    /// Makes an account's journal, with a mailbox for each role. `whose.dir` must not be there yet.
    pub fn create(
        whose: &Whose<'_>,
        incarnation: Incarnation,
        parser: Arc<dyn Parser>,
        now: Time,
    ) -> Result<Self> {
        let ledger = Ledger::create(whose, MailState::new(incarnation));
        let account = Self::new(whose, ledger.map_err(|e| error::journal(&e))?, parser);
        account.ledger.commit(now, None, |state, next| {
            let mut draft = Draft::new(state, next, now);
            draft.furnish();
            Ok((draft.finish(), ()))
        })?;
        Ok(account)
    }

    /// Opens an account whose journal once stood at `recorded`, or later.
    pub fn open(
        whose: &Whose<'_>,
        incarnation: Incarnation,
        parser: Arc<dyn Parser>,
        recorded: Option<Position>,
    ) -> Result<Self, Broken> {
        let (ledger, opened) = Ledger::open(whose, MailState::new(incarnation))?;
        let account = Self::new(whose, ledger, parser);
        // What's missing from the end of both copies shows only here (JRN.11).
        if let Some(recorded) = recorded {
            let (is, was) = (opened.position, recorded);
            if is.commit < was.commit || (is.commit == was.commit && is.chain != was.chain) {
                tracing::error!(
                    kind = kind::ROLLBACK,
                    account = %whose.account,
                    at = is.commit,
                    was_at = was.commit,
                    "the journal went back in time"
                );
                return Err(Broken::Lost {
                    after: is.commit,
                    findings: opened.findings,
                });
            }
        }
        account.compare_files().map_err(Broken::Io)?;
        Ok(account)
    }

    fn new(whose: &Whose<'_>, ledger: Ledger<MailState>, parser: Arc<dyn Parser>) -> Self {
        Self {
            id: whose.account,
            files: Files::new(whose.account, whose.dir.clone(), whose.keys.clone()),
            ledger,
            parser,
            briefs: Mutex::default(),
            alerted: AtomicBool::new(false),
        }
    }

    pub fn id(&self) -> AccountId {
        self.id
    }

    pub fn ledger(&self) -> &Ledger<MailState> {
        &self.ledger
    }

    pub fn parser(&self) -> &Arc<dyn Parser> {
        &self.parser
    }

    /// Reports the objects that no record names, and those that are named and gone. Nothing is
    /// changed: if the journal is what's damaged, it's all there is (JRN.10).
    fn compare_files(&self) -> io::Result<()> {
        let there: BTreeSet<_> = self.files.list()?.into_iter().collect();
        let named = self.ledger.state().named();
        let unnamed = there.iter().filter(|id| !named.contains_key(id)).count();
        if unnamed > 0 {
            tracing::warn!(
                kind = kind::DAMAGE,
                account = %self.id,
                unnamed,
                "objects that the journal doesn't name are kept: a crash leaves one, damage many"
            );
        }
        let missing = named
            .iter()
            .filter(|(id, must)| **must && !there.contains(id));
        let missing = missing.count();
        if missing > 0 {
            tracing::error!(
                kind = kind::DAMAGE,
                account = %self.id,
                missing,
                "objects are missing: put them back from a backup"
            );
        }
        Ok(())
    }

    /// Reads a message for the first time.
    pub async fn parse(&self, bytes: Plaintext) -> Parsed {
        let parsed = self.parser.parse(bytes).await;
        if let Outcome::Failed(problem) = parsed.outcome {
            tracing::warn!(kind = kind::PARSE, account = %self.id, ?problem, "stored unparsed");
        }
        parsed
    }

    /// Stores a delivered message, and says whether it had been delivered before.
    pub fn deliver(
        &self,
        mail: &Inbound,
        facts: &DeliveryFacts,
        key: Option<SeenKey>,
        parsed: &Parsed,
        now: Time,
    ) -> Result<bool> {
        let (object, commitment) = self.files.write(&mail.message, now, said(facts))?;
        crash::point(CRASH_POINTS[0]);
        let new = New {
            commitment,
            size: mail.message.len() as u64,
            edge: Some((facts.edge.clone(), facts.internationalized)),
            ..described(parsed)
        };
        let repeated = self.naming(object, now, None, |state, next| {
            if key.is_some_and(|key| state.delivered(key)) {
                return Ok((Vec::new(), true));
            }
            let mut draft = Draft::new(state, next, now);
            let filed = draft.deliver(object, &new, mail.junk);
            filed.map_err(|_| Error::Full)?;
            let mut changes = draft.finish();
            changes.extend(key.map(|key| {
                let seen = Seen {
                    at: now,
                    answer: None,
                };
                Change::Seen(key, Some(seen))
            }));
            Ok((changes, false))
        })?;
        crash::point(CRASH_POINTS[1]);
        Ok(repeated)
    }

    /// Commits what names a new object. If it turns out that nothing will, its file goes again; but
    /// not if a commit was tried, which may be there after all.
    fn naming<T>(
        &self,
        object: ObjectId,
        now: Time,
        write: Option<WriteId>,
        plan: impl FnOnce(&MailState, Commit) -> Result<(Vec<Change>, T)>,
    ) -> Result<T> {
        let tried = Cell::new(false);
        let done = self.ledger.commit(now, write, |state, next| {
            let (changes, answer) = plan(state, next)?;
            tried.set(!changes.is_empty());
            Ok((changes, answer))
        });
        if !tried.get() {
            self.files.delete(object)?;
        }
        done
    }

    /// Keeps an upload.
    pub fn upload(
        &self,
        write: WriteId,
        bytes: &[u8],
        protocol: Protocol,
        now: Time,
    ) -> Result<ObjectInfo> {
        let earlier = |state: &MailState| {
            let (id, size) = state.uploaded(write, protocol)?;
            Some(ObjectInfo { id, size })
        };
        if let Some(info) = earlier(&self.ledger.state()) {
            return Ok(info);
        }
        let (id, commitment) = self.files.write(bytes, now, Edge::default())?;
        let size = bytes.len() as u64;
        self.naming(id, now, Some(write), |state, _| {
            if let Some(info) = earlier(state) {
                return Ok((Vec::new(), info));
            }
            let loose = Loose {
                commitment,
                size,
                protocol,
                upload: Some(Upload { at: now, write }),
                gone: None,
            };
            let change = Change::Loose(id, Some(loose));
            Ok((vec![change], ObjectInfo { id, size }))
        })
    }

    /// Makes a write's changes. `new` has what was read of the objects it adds.
    pub fn write(
        &self,
        write: &MailWrite,
        new: &BTreeMap<ObjectId, New>,
        now: Time,
    ) -> Result<Written> {
        self.ledger.commit(now, Some(write.id), |state, next| {
            if let Some(first) = state.answered(write.id) {
                return Ok((Vec::new(), first.clone()));
            }
            if write.if_state.is_some_and(|wanted| wanted != state.now()) {
                return Err(Error::Stale);
            }
            let mut draft = Draft::new(state, next, now);
            let answers = draft.write(write, new);
            let mut changes = draft.finish();
            let mut written = Written {
                state: state.now(),
                answers,
            };
            if !changes.is_empty() {
                written.state.commit = next;
                let seen = Seen {
                    at: now,
                    answer: Some(Arc::new(written.clone())),
                };
                changes.push(Change::Seen(SeenKey::Write(write.id), Some(seen)));
            }
            Ok((changes, written))
        })
    }

    /// What's changed since a state. One that hasn't happened yet alerts, once.
    pub fn changes(&self, since: State, limit: Option<usize>) -> Result<MailChanges> {
        let state = self.ledger.state();
        let now = state.now();
        if since.incarnation == now.incarnation
            && since.commit > now.commit
            && !self.alerted.swap(true, Ordering::Relaxed)
        {
            tracing::error!(
                kind = kind::ROLLBACK,
                account = %self.id,
                at = now.commit.0,
                "a client holds a token from a commit that hasn't happened: the volume may have \
                 gone back in time"
            );
        }
        state.changes(since, limit)
    }

    /// An object's commitment and size, if `protocol` may read it.
    pub fn object(&self, id: ObjectId, protocol: Protocol) -> Result<(Commitment, u64)> {
        let found = self.ledger.state().object(id, protocol);
        found.ok_or(Error::NotFound)
    }

    /// See [`Files::read`].
    pub fn read(
        &self,
        id: ObjectId,
        commitment: &Commitment,
        range: ByteRange,
    ) -> Result<Plaintext> {
        self.files.read(id, commitment, range)
    }

    /// See [`Files::facts`].
    pub fn facts(&self, message: hopmail_model::MessageId) -> Result<Option<DeliveryFacts>> {
        let letter = self.ledger.state().letter(message).cloned();
        let letter = letter.ok_or(Error::NotFound)?;
        let Some((edge, internationalized)) = letter.edge.clone() else {
            return Ok(None);
        };
        let object = letter.message.object;
        let facts = self
            .files
            .facts(object, &letter.commitment, edge, internationalized);
        facts.map(Some)
    }

    /// What a list shows of an object, if it was read not long ago.
    pub fn brief(&self, object: ObjectId) -> Option<Arc<Brief>> {
        self.briefs().get(object)
    }

    /// Keeps that for later.
    pub fn keep_brief(&self, object: ObjectId, content: &Content) -> Arc<Brief> {
        let brief = Arc::new(Brief::of(&content.parsed));
        self.briefs().put(object, brief.clone());
        brief
    }

    fn briefs(&self) -> std::sync::MutexGuard<'_, Briefs> {
        self.briefs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Lets go of what's been kept for long enough, and writes the state down now and then.
    pub fn tidy(&self, now: Time) -> Result<()> {
        self.ledger.commit(now, None, |state, _| {
            let (files, changes) = state.sweep(now);
            // Before the commit: were it the other way round, a crash in between would leave files
            // that nothing names.
            for id in files {
                self.files.delete(id)?;
            }
            Ok((changes, ()))
        })?;
        self.ledger.forget(|state| state.forget(now));
        self.ledger.tidy(now)
    }
}

/// What the journal keeps of what was read in a message.
pub(crate) fn described(parsed: &Parsed) -> New {
    New {
        commitment: [0; 32],
        size: 0,
        parsed: !matches!(parsed.outcome, Outcome::Failed(_)),
        keys: thread_keys(parsed),
        edge: None,
    }
}

/// What was read of messages lately, so that a list isn't parsed each time it's shown. Objects never
/// change, so nothing here is ever wrong.
#[derive(Default)]
struct Briefs {
    /// What was put here or used since `older` was filled.
    newer: BTreeMap<ObjectId, Arc<Brief>>,
    older: BTreeMap<ObjectId, Arc<Brief>>,
}

/// At most twice this many are kept. Each is about a kilobyte.
const BRIEFS: usize = 5_000;

impl Briefs {
    fn get(&mut self, id: ObjectId) -> Option<Arc<Brief>> {
        if let Some(found) = self.newer.get(&id) {
            return Some(found.clone());
        }
        let found = self.older.remove(&id)?;
        self.put(id, found.clone());
        Some(found)
    }

    fn put(&mut self, id: ObjectId, brief: Arc<Brief>) {
        if self.newer.len() >= BRIEFS {
            self.older = std::mem::take(&mut self.newer);
        }
        self.newer.insert(id, brief);
    }
}

/// The directory of an account.
pub(crate) fn directory(volume: &Path, account: AccountId) -> PathBuf {
    volume.join("accounts").join(account.to_string())
}

/// Only this account's keys.
pub(crate) fn own_keys(keyring: &Keyring, account: AccountId) -> Keyring {
    let account = account.to_bytes();
    let mut own = keyring.clone();
    for key in keyring.keys().iter().filter(|k| k.account() != account) {
        own.erase(key.account());
    }
    own
}
