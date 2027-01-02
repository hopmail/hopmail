//! A volume, or a backup of one: `docs/storage/backup.md`. Nothing here writes.

use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::container::{MAX_FILE, Opened, Place, Purpose, TRAILER, open};
use crate::journal::{self, Journal};
use crate::key::{Key, Keys, unlock};
use crate::records::{self, Mailbox, Message, Spare};
use crate::report::Report;
use crate::{Error, Hash, Id, SERVER, trailers};

/// What `FORMAT` has to say, and all that it may (`docs/storage/backup.md`).
const FORMATS: [&str; 3] = ["hopmail-volume 1", "container 1", "schema 1"];
/// Far more than `FORMAT` has with its comments.
const MAX_FORMAT: u64 = 1 << 16;
/// How much of a file is read at once where all of it isn't needed at once.
const PIECE: usize = 1 << 16;

/// The volume's files, by their paths from its top.
pub struct Files {
    root: PathBuf,
}

/// What a file's name says it is.
pub enum Name {
    Segment(u64),
    Checkpoint(u64),
    Temporary,
    Other,
}

impl Name {
    pub fn of(name: &str) -> Self {
        // In decimal, without zeros in front: two names for one segment would be two segments.
        let number = |digits: &str| {
            let n: u64 = digits.parse().ok()?;
            (n.to_string() == digits).then_some(n)
        };
        if name.starts_with(".tmp-") {
            return Self::Temporary;
        }
        if let Some(n) = name.strip_suffix(".seg").and_then(number) {
            return Self::Segment(n);
        }
        match name.strip_suffix(".ckp").and_then(number) {
            Some(n) => Self::Checkpoint(n),
            None => Self::Other,
        }
    }
}

/// The id that lower-case hex says.
pub fn id_of(name: &str) -> Option<Id> {
    let mut id = Id::default();
    hex::decode_to_slice(name, &mut id).ok()?;
    (hex::encode(id) == name).then_some(id)
}

/// An open file, read a piece at a time: its length may be what's damaged, so nothing is made that
/// large.
pub struct Stored {
    file: File,
    pub len: u64,
}

impl Stored {
    /// The `n` bytes from `at` on, or as many as there are.
    pub fn at(&self, at: u64, n: usize) -> io::Result<Vec<u8>> {
        let left = self.len.saturating_sub(at);
        let mut bytes = vec![0; usize::try_from(left).map_or(n, |left| left.min(n))];
        self.file.read_exact_at(&mut bytes, at)?;
        Ok(bytes)
    }

    /// Every byte before `end`, a piece at a time, for as long as `each` wants more.
    fn pieces(&self, end: u64, mut each: impl FnMut(&[u8]) -> bool) -> io::Result<()> {
        let mut at = 0;
        while at < end {
            let n = usize::try_from(end - at).map_or(PIECE, |left| left.min(PIECE));
            let piece = self.at(at, n)?;
            if piece.is_empty() || !each(&piece) {
                break;
            }
            at += piece.len() as u64;
        }
        Ok(())
    }

    /// Whether it ends with the SHA-256 of what's before it.
    pub fn trailer(&self) -> io::Result<bool> {
        let Some(end) = self.len.checked_sub(TRAILER as u64) else {
            return Ok(false);
        };
        let mut hash = Sha256::new();
        self.pieces(end, |piece| {
            hash.update(piece);
            true
        })?;
        Ok(self.at(end, TRAILER)? == hash.finalize().as_slice())
    }

    /// How many bytes it has in common with `bytes` from the start.
    pub fn common(&self, bytes: &[u8]) -> io::Result<usize> {
        let mut same = 0;
        self.pieces(bytes.len() as u64, |piece| {
            let pairs = piece.iter().zip(&bytes[same..]);
            let n = pairs.take_while(|(a, b)| a == b).count();
            same += n;
            n == piece.len()
        })?;
        Ok(same)
    }

    /// Whether it starts with the whole of `other`.
    pub fn starts_with(&self, other: &Self) -> io::Result<bool> {
        if other.len > self.len {
            return Ok(false);
        }
        let (mut at, mut failed) = (0, None);
        let mut same = true;
        other.pieces(other.len, |piece| {
            match self.at(at, piece.len()) {
                Ok(bytes) => same = bytes == piece,
                Err(e) => failed = Some(e),
            }
            at += piece.len() as u64;
            same && failed.is_none()
        })?;
        failed.map_or(Ok(same), Err)
    }
}

impl Files {
    pub fn open(root: &Path) -> Result<Self, Error> {
        std::fs::read_dir(root).map_err(Error::Volume)?;
        Ok(Self {
            root: root.to_owned(),
        })
    }

    pub fn exists(&self, path: &str) -> bool {
        self.root.join(path).exists()
    }

    pub fn is_dir(&self, path: &str) -> bool {
        self.root.join(path).is_dir()
    }

    /// The whole of a container that should be there.
    pub fn read(&self, path: &str, report: &mut Report) -> Option<Vec<u8>> {
        self.read_up_to(path, MAX_FILE, report)
    }

    fn read_up_to(&self, path: &str, max: u64, report: &mut Report) -> Option<Vec<u8>> {
        let file = self.stored(path, max, report)?;
        match file.at(0, usize::try_from(file.len).unwrap_or(usize::MAX)) {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                report.damage(path, format!("can't be read: {e}"));
                None
            }
        }
    }

    /// A file that should be there, and has `max` bytes at most.
    pub fn stored(&self, path: &str, max: u64, report: &mut Report) -> Option<Stored> {
        let full = self.root.join(path);
        let opened = std::fs::metadata(&full).and_then(|meta| {
            // A pipe or a device would be waited on for ever.
            if !meta.is_file() {
                return Err(io::Error::other("it isn't a file"));
            }
            let file = File::open(&full)?;
            let len = file.metadata()?.len();
            if len > max {
                return Err(io::Error::other("it's larger than any such file may be"));
            }
            Ok(Stored { file, len })
        });
        match opened {
            Ok(file) => {
                report.files += 1;
                Some(file)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                report.damage(path, "is missing");
                None
            }
            Err(e) => {
                report.damage(path, format!("can't be read: {e}"));
                None
            }
        }
    }

    /// The names in a directory that should be there, in order.
    pub fn list(&self, path: &str, report: &mut Report) -> Vec<String> {
        let list = || -> io::Result<Vec<String>> {
            let mut names = Vec::new();
            for entry in std::fs::read_dir(self.root.join(path))? {
                names.push(entry?.file_name().to_string_lossy().into_owned());
            }
            names.sort_unstable();
            Ok(names)
        };
        match list() {
            Ok(names) => names,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                report.damage(path, "is missing");
                Vec::new()
            }
            Err(e) => {
                report.damage(path, format!("can't be listed: {e}"));
                Vec::new()
            }
        }
    }

    /// Every object of an account, by its id. Nothing if no object was ever written.
    pub fn objects(&self, dir: &str, report: &mut Report) -> BTreeMap<Id, String> {
        let mut out = BTreeMap::new();
        let base = format!("{dir}/objects");
        if !self.root.join(&base).exists() {
            return out;
        }
        for first in self.list(&base, report) {
            let shelf = format!("{base}/{first}");
            if !self.is_dir(&shelf) {
                report.note(shelf, "isn't a directory of objects");
                continue;
            }
            for name in self.list(&shelf, report) {
                let path = format!("{shelf}/{name}");
                match id_of(&name) {
                    Some(id) if first.len() == 2 && name.starts_with(&first) => {
                        out.insert(id, path);
                    }
                    // Still worth reading, unless it's also where it belongs.
                    Some(id) => {
                        report.damage(&path, "isn't in the directory its id starts with");
                        out.entry(id).or_insert(path);
                    }
                    None if name.starts_with(".tmp-") => {
                        report.note(path, "was left by a write that a crash cut");
                    }
                    None => report.note(path, "isn't an object"),
                }
            }
        }
        out
    }

    /// The accounts there are directories for, the server's own first.
    pub fn accounts(&self, report: &mut Report) -> Vec<Id> {
        let mut out = Vec::new();
        for name in self.list("accounts", report) {
            match id_of(&name) {
                Some(id) => out.push(id),
                None => report.note(format!("accounts/{name}"), "isn't an account"),
            }
        }
        out
    }

    /// What lies at the top, apart from what's read elsewhere.
    fn top(&self, report: &mut Report) {
        for name in self.list("", report) {
            match name.as_str() {
                "FORMAT" | "SPEC" | "recovery" | "recovery.2" | "keyring" | "keyring.2"
                | "lock" | "accounts" | "index" => {}
                // Some filesystems make one in every root.
                "lost+found" => {}
                _ if name.starts_with(".tmp-") => {
                    report.note(name, "was left by a write that a crash cut");
                }
                _ => report.note(name, "isn't a volume's file"),
            }
        }
        self.format(report);
    }

    /// Whether `FORMAT` says the versions that this reader knows. Every file says its own again, so
    /// they're read all the same.
    fn format(&self, report: &mut Report) {
        let Some(bytes) = self.read_up_to("FORMAT", MAX_FORMAT, report) else {
            return;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            report.damage("FORMAT", "isn't text");
            return;
        };
        let lines = text.lines().map(str::trim);
        let lines: Vec<&str> = lines
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect();
        for line in lines.iter().filter(|line| !FORMATS.contains(line)) {
            let line: String = line.chars().take(80).collect();
            let line = line.escape_debug();
            let what = format!("says `{line}`, which this reader doesn't know");
            report.damage("FORMAT", what);
        }
        for known in FORMATS.iter().filter(|known| !lines.contains(known)) {
            report.damage("FORMAT", format!("doesn't say `{known}`"));
        }
    }
}

/// An account, as its journal and the server's have it.
pub struct Account {
    pub id: Id,
    /// What the server's journal says of it.
    pub info: Option<records::Account>,
    pub mailboxes: BTreeMap<Id, Mailbox>,
    /// By the object each is in.
    pub messages: BTreeMap<Id, Vec<Message>>,
    pub spares: BTreeMap<Id, Spare>,
}

/// An object that opened.
pub struct Object {
    pub id: Id,
    pub opened: Opened,
    /// Whether the journal names it, by this commitment (JRN.7).
    pub named: bool,
}

/// Where what's read goes.
pub trait Sink {
    type Error;
    fn account(&mut self, account: &Account) -> Result<(), Self::Error>;
    fn object(&mut self, account: &Account, object: &Object) -> Result<(), Self::Error>;
    fn end(&mut self, account: &Account) -> Result<(), Self::Error>;
}

/// For [`verify`], which only looks.
struct Nowhere;

impl Sink for Nowhere {
    type Error = Infallible;

    fn account(&mut self, _: &Account) -> Result<(), Infallible> {
        Ok(())
    }
    fn object(&mut self, _: &Account, _: &Object) -> Result<(), Infallible> {
        Ok(())
    }
    fn end(&mut self, _: &Account) -> Result<(), Infallible> {
        Ok(())
    }
}

/// Checks a whole volume and says everything that's wrong with it. Without a key, it checks the
/// trailers (BAK.4), and that the two copies agree.
pub fn verify(volume: &Path, key: Option<&Key>) -> Result<Report, Error> {
    let files = Files::open(volume)?;
    let mut report = Report::default();
    let keys = key.and_then(|key| unlock(&files, key, &mut report));
    if let Some(keys) = keys {
        if let Some(Key::Root(_)) = key {
            trailers::pair(&files, "recovery", &mut report);
        }
        let Ok(()) = walk(&files, &keys, &mut report, &mut Nowhere);
    } else {
        // What the key would have opened, its trailer still vouches for.
        if key.is_none() {
            trailers::pair(&files, "recovery", &mut report);
            trailers::pair(&files, "keyring", &mut report);
        }
        files.top(&mut report);
        trailers::accounts(&files, &mut report);
    }
    Ok(report)
}

/// Reads every account and every object, and hands them on.
pub fn walk<S: Sink>(
    files: &Files,
    keys: &Keys,
    report: &mut Report,
    sink: &mut S,
) -> Result<(), S::Error> {
    files.top(report);
    let mut accounts = files.accounts(report);
    // The server's own journal names the others, so it's read first. Its id sorts first.
    if accounts.first() != Some(&SERVER) {
        accounts.insert(0, SERVER);
    }
    let mut known = BTreeMap::new();
    let mut positions = BTreeMap::new();
    for id in &accounts {
        let dir = format!("accounts/{}", hex::encode(id));
        let place = format!("{dir}/journal");
        if !files.is_dir(&dir) {
            report.damage(&dir, "is missing");
            continue;
        }
        let seen = positions.get(id).map(|(commit, _)| *commit);
        let journal = journal::read(files, &dir, *id, keys, seen, report);
        journal.state.check(&place, report);
        if *id == SERVER {
            known = journal.state.accounts(&place, report);
            positions = journal.state.positions(&place, report);
        } else if let Some((commit, chain)) = positions.get(id) {
            position(&journal, *commit, chain, &place, report);
        }
        let account = Account::new(*id, known.remove(id), &journal, &place, report);
        sink.account(&account)?;
        objects(files, &dir, &account, keys, report, sink)?;
        sink.end(&account)?;
    }
    for id in known.keys() {
        let dir = format!("accounts/{}", hex::encode(id));
        report.damage(dir, "is missing, and the server's journal has this account");
    }
    Ok(())
}

/// Whether an account's journal still has what the server's journal says it had (JRN.11).
fn position(journal: &Journal, commit: u64, chain: &Hash, place: &str, report: &mut Report) {
    if commit > journal.last {
        report.damage(
            place,
            format!(
                "ends at commit {}, and the server's journal has seen commit {commit}",
                journal.last
            ),
        );
    } else if journal.seen.is_some_and(|c| c != *chain) {
        report.damage(
            place,
            format!("has another commit {commit} than the server's journal has seen"),
        );
    }
}

impl Account {
    fn new(
        id: Id,
        info: Option<records::Account>,
        journal: &Journal,
        place: &str,
        report: &mut Report,
    ) -> Self {
        if info.is_none() && id != SERVER {
            report.note(
                place,
                "is of an account that the server's journal doesn't name",
            );
        }
        let mailboxes = journal.state.mailboxes(place, report);
        let mut messages: BTreeMap<Id, Vec<Message>> = BTreeMap::new();
        for message in journal.state.messages(place, report) {
            let mut places = message.places.iter();
            if places.any(|(mailbox, ..)| !mailboxes.contains_key(mailbox)) {
                let id = hex::encode(message.id);
                report.damage(
                    place,
                    format!("message {id} is in a mailbox that isn't there"),
                );
            }
            messages.entry(message.object).or_default().push(message);
        }
        Self {
            id,
            info,
            mailboxes,
            messages,
            spares: journal.state.spares(place, report),
        }
    }

    /// The commitments that the journal names an object by.
    fn named(&self, object: &Id) -> impl Iterator<Item = &Hash> {
        let messages = self.messages.get(object).into_iter().flatten();
        let spare = self.spares.get(object).map(|s| &s.commitment);
        messages.map(|m| &m.commitment).chain(spare)
    }
}

fn objects<S: Sink>(
    files: &Files,
    dir: &str,
    account: &Account,
    keys: &Keys,
    report: &mut Report,
    sink: &mut S,
) -> Result<(), S::Error> {
    let there = files.objects(dir, report);
    for (id, path) in &there {
        let Some(bytes) = files.read(path, report) else {
            continue;
        };
        let place = Place {
            purpose: Purpose::Object,
            account: account.id,
            id: Some(*id),
        };
        let mut whose = account.id;
        let opened = open(&bytes, &place, |id| {
            let key = keys.get(id)?;
            whose = key.account;
            Some(key.key.clone())
        });
        let opened = match opened {
            Ok(opened) => opened,
            Err(fault) => {
                report.damage(path, fault.explain(&bytes));
                continue;
            }
        };
        if whose != account.id {
            report.damage(path, "is sealed with another account's key");
            continue;
        }
        for flaw in &opened.flaws {
            report.damage(path, flaw.to_string());
        }
        for n in &opened.meta.unknown {
            let what = format!("metadata field {n} is skipped: the schema doesn't number it");
            report.note(path, what);
        }
        let commitments: BTreeSet<&Hash> = account.named(id).collect();
        let named = commitments.contains(&opened.commitment);
        if commitments.iter().any(|c| **c != opened.commitment) {
            report.damage(
                path,
                "isn't the object its journal names: the commitment is another",
            );
        } else if !named {
            report.note(
                path,
                "isn't named by the journal, as far as this reader can tell",
            );
        }
        let sizes = account.messages.get(id).into_iter().flatten();
        if named
            && sizes
                .into_iter()
                .any(|m| m.size != opened.body.len() as u64)
        {
            report.damage(path, "hasn't the size its journal says");
        }
        let object = Object {
            id: *id,
            opened,
            named,
        };
        sink.object(account, &object)?;
    }
    for (id, messages) in &account.messages {
        if !there.contains_key(id) {
            report.damage(
                format!(
                    "{dir}/objects/{}/{}",
                    hex::encode(&id[..1]),
                    hex::encode(id)
                ),
                format!("is missing: {} message(s) are lost", messages.len()),
            );
        }
    }
    for (id, spare) in &account.spares {
        if !there.contains_key(id) && !spare.expired && !account.messages.contains_key(id) {
            report.damage(
                format!(
                    "{dir}/objects/{}/{}",
                    hex::encode(&id[..1]),
                    hex::encode(id)
                ),
                "is missing, and the journal still has it as an upload",
            );
        }
    }
    Ok(())
}
