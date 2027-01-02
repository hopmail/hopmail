//! A journal from its two copies: `docs/storage/journal.md`.
//!
//! Each frame is taken from whichever copy it verifies in. What both give together is then held
//! against each, to tell a write that a crash cut from damage.

use std::collections::BTreeMap;

use ciborium::Value;

use crate::cbor;
use crate::container::{
    Fault, HEADER, Header, Opened, Place, Purpose, Seal, TAG, TRAILER, open, trailer,
};
use crate::key::{Keys, sha256};
use crate::records::{Record, State};
use crate::report::{Report, Severity};
use crate::volume::{Files, Name};
use crate::{Hash, Id};

const MAX_FRAME: usize = 16 << 20;
const BLOCK: usize = 256;
/// Said of what can be read, but isn't quite in the schema's form.
pub const ODD: &str = "has a field that the schema doesn't number, which is skipped, or isn't \
                       encoded deterministically";
const COPIES: [&str; 2] = ["journal", "journal.2"];

/// What a journal comes to.
#[derive(Default)]
pub struct Journal {
    pub state: State,
    /// The number of the last commit, 0 if there's none.
    pub last: u64,
    /// The chain hash after each commit that's still there.
    pub chain: BTreeMap<u64, Hash>,
}

struct Head {
    term: u64,
    epoch: u64,
    chain: Hash,
    first: u64,
}

struct Commit {
    number: u64,
    /// The chain hash before it.
    before: Hash,
    chain: Hash,
    records: Vec<Record>,
    /// Where its first frame starts.
    start: usize,
}

/// A segment, as its copies give it together.
struct Segment {
    head: Head,
    commits: Vec<Commit>,
    /// Every byte up to the end of the last whole commit, or of the trailer if it's closed.
    bytes: Vec<u8>,
    /// Where the tail's frame starts, if it's closed.
    tail: Option<usize>,
    /// Whether something in it isn't quite as the schema says, though it can be read.
    odd: bool,
    /// Why reading stopped, if something was there that isn't a cut write.
    stopped: Option<&'static str>,
}

struct Checkpoint {
    commit: u64,
    chain: Hash,
    term: u64,
    epoch: u64,
    /// The first segment after it.
    next: u64,
    records: Vec<Record>,
}

/// Where the chain has got to.
struct Position {
    commit: u64,
    chain: Hash,
    term: u64,
    epoch: u64,
}

type Pair = [Option<Vec<u8>>; 2];

/// Reads the journal of the account whose directory is `dir`.
pub fn read(files: &Files, dir: &str, account: Id, keys: &Keys, report: &mut Report) -> Journal {
    let (segments, checkpoints) = collect(files, dir, report);
    let base = format!("{dir}/journal");
    let last_segment = segments.keys().next_back().copied();
    let last_checkpoint = checkpoints.keys().next_back().copied();

    let mut read = BTreeMap::new();
    for (number, copies) in &segments {
        let place = format!("{base}/{number}.seg");
        match Segment::read(copies, *number, account, keys) {
            Ok(segment) => {
                read.insert(*number, segment);
            }
            Err(fault) => report.damage(place, format!("neither copy can be read: one {fault}")),
        }
    }
    let mut opened = BTreeMap::new();
    for (commit, copies) in &checkpoints {
        let newest = Some(*commit) == last_checkpoint;
        let place = format!("{dir}/{{}}/{commit}.ckp");
        if let Some(checkpoint) =
            Checkpoint::read(copies, *commit, newest, account, keys, &place, report)
        {
            opened.insert(*commit, checkpoint);
        }
    }

    let from = opened
        .iter()
        .rev()
        .find(|(commit, checkpoint)| {
            let older = opened.range(..*commit).map(|(_, c)| (c.term, c.epoch));
            let replaced = read.range(..checkpoint.next);
            let replaced = replaced.map(|(_, s)| (s.head.term, s.head.epoch));
            let sound = older
                .chain(replaced)
                .all(|(term, epoch)| term <= checkpoint.term && epoch <= checkpoint.epoch);
            if !sound {
                report.damage(
                    format!("{base}/{commit}.ckp"),
                    "is passed over: its term or key epoch is lower than that of a file it \
                     replaced. Commits may be lost",
                );
            }
            sound
        })
        .map(|(_, checkpoint)| checkpoint);
    if from.is_none() && !checkpoints.is_empty() {
        report.damage(&base, "no checkpoint can be used. Commits may be lost");
    }

    let next = from.map_or(1, |c| c.next);
    compare_all(files, dir, &segments, &read, next, last_segment, report);

    let mut journal = Journal::default();
    replaced(&read, next, from, &base, &mut journal, report);
    let mut at = Position {
        commit: from.map_or(0, |c| c.commit),
        chain: from.map_or([0; 32], |c| c.chain),
        term: from.map_or(0, |c| c.term),
        epoch: from.map_or(0, |c| c.epoch),
    };
    for record in from.into_iter().flat_map(|c| &c.records) {
        journal.state.apply(record);
    }
    journal.chain.insert(at.commit, at.chain);
    let whole = follow(
        &segments,
        &read,
        next,
        from.is_some(),
        &mut at,
        &base,
        report,
    );
    for commit in whole {
        for record in &commit.records {
            journal.state.apply(record);
        }
        journal.chain.insert(commit.number, commit.chain);
    }
    if segments.is_empty() && checkpoints.is_empty() {
        report.damage(&base, "has no segment and no checkpoint");
    }
    journal.last = at.commit;
    journal
}

/// Both copies of every file there is.
fn collect(
    files: &Files,
    dir: &str,
    report: &mut Report,
) -> (BTreeMap<u64, Pair>, BTreeMap<u64, Pair>) {
    let mut segments: BTreeMap<u64, Pair> = BTreeMap::new();
    let mut checkpoints: BTreeMap<u64, Pair> = BTreeMap::new();
    for (i, copy) in COPIES.into_iter().enumerate() {
        let path = format!("{dir}/{copy}");
        for name in files.list(&path, report) {
            let (of, number) = match Name::of(&name) {
                Name::Segment(n) => (&mut segments, n),
                Name::Checkpoint(n) => (&mut checkpoints, n),
                Name::Temporary => {
                    report.note(
                        format!("{path}/{name}"),
                        "was left by a write that a crash cut",
                    );
                    continue;
                }
                Name::Other => {
                    report.note(format!("{path}/{name}"), "isn't a journal's file");
                    continue;
                }
            };
            of.entry(number).or_default()[i] = files.read(&format!("{path}/{name}"), report);
        }
    }
    (segments, checkpoints)
}

/// Follows the chain through the segments from `next`, and gives its commits.
fn follow<'a>(
    segments: &BTreeMap<u64, Pair>,
    read: &'a BTreeMap<u64, Segment>,
    mut next: u64,
    anchored: bool,
    at: &mut Position,
    base: &str,
    report: &mut Report,
) -> Vec<&'a Commit> {
    let mut whole: Vec<&Commit> = Vec::new();
    let mut open_ended = false;
    let mut started = anchored;
    for number in segments.range(next..).map(|(n, _)| *n) {
        let place = format!("{base}/{number}.seg");
        if number != next {
            report.damage(&place, format!("segment {next}, before it, is missing"));
        }
        next = number.saturating_add(1);
        let Some(segment) = read.get(&number) else {
            continue;
        };
        let head = &segment.head;
        if !started && number != 1 {
            report.damage(
                &place,
                "is where reading starts: what came before it is missing",
            );
            at.commit = head.first.saturating_sub(1);
            at.chain = head.chain;
        }
        started = true;
        // The last commit of a segment without a tail may be one whose write failed. The next
        // segment then starts with its number.
        let undone = whole.last().is_some_and(|last| {
            open_ended && last.number == head.first && last.before == head.chain
        });
        if undone && let Some(last) = whole.pop() {
            report.note(
                &place,
                format!("settles that commit {} never happened", last.number),
            );
            at.commit = last.number - 1;
            at.chain = last.before;
        }
        if head.first != at.commit + 1 || head.chain != at.chain {
            report.damage(
                &place,
                format!(
                    "doesn't follow commit {}. It and what's after it are left out: commits may \
                     be lost",
                    at.commit
                ),
            );
            break;
        }
        if head.term < at.term || head.epoch < at.epoch {
            report.damage(
                &place,
                "has a lower term or key epoch than what's before it, and is left out",
            );
            break;
        }
        (at.term, at.epoch) = (head.term, head.epoch);
        whole.extend(&segment.commits);
        if let Some(last) = segment.commits.last() {
            (at.commit, at.chain) = (last.number, last.chain);
        }
        open_ended = segment.tail.is_none() && !segment.commits.is_empty();
    }
    whole
}

/// Checks the segments that the checkpoint replaced, and that they end where it starts.
fn replaced(
    read: &BTreeMap<u64, Segment>,
    next: u64,
    from: Option<&Checkpoint>,
    base: &str,
    journal: &mut Journal,
    report: &mut Report,
) {
    let mut before: Option<(u64, &Segment)> = None;
    for (number, segment) in read.range(..next) {
        if let Some((n, previous)) = before
            && n + 1 == *number
            && !previous.leads_to(segment.head.first, &segment.head.chain)
        {
            let place = format!("{base}/{number}.seg");
            report.damage(place, format!("doesn't follow segment {n}"));
        }
        for commit in &segment.commits {
            journal.chain.insert(commit.number, commit.chain);
        }
        before = Some((*number, segment));
    }
    if let (Some((n, last)), Some(from)) = (before, from)
        && n + 1 == next
        && !last.leads_to(from.commit + 1, &from.chain)
    {
        report.damage(
            format!("{base}/{}.ckp", from.commit),
            format!("doesn't follow segment {n}, which it replaced"),
        );
    }
}

/// Holds both copies of every segment against what they give together.
fn compare_all(
    files: &Files,
    dir: &str,
    segments: &BTreeMap<u64, Pair>,
    read: &BTreeMap<u64, Segment>,
    next: u64,
    last: Option<u64>,
    report: &mut Report,
) {
    // One whole copy that's gone is one thing wrong, not as many as there are files.
    let gone = COPIES.map(|copy| !files.is_dir(&format!("{dir}/{copy}")));
    for (number, segment) in read {
        for (i, copy) in segments[number].iter().enumerate() {
            let place = format!("{dir}/{}/{number}.seg", COPIES[i]);
            let newest = Some(*number) == last;
            match copy {
                None if gone[i] => {}
                None if *number < next => {
                    report.note(place, "is missing, but a checkpoint has replaced it");
                }
                None if i == 1 && newest && segment.commits.is_empty() => {
                    report.note(place, "is missing: a crash came before it was made");
                }
                None => report.damage(place, "is missing"),
                Some(bytes) => {
                    let other = segments[number][1 - i].as_deref();
                    if let Some((severity, what)) = segment.compare(bytes, other, i == 1, newest) {
                        report.add(severity, place, what);
                    }
                }
            }
        }
        let place = format!("{dir}/journal/{number}.seg");
        if segment.odd {
            report.note(&place, ODD);
        }
        if let Some(why) = segment.stopped {
            report.damage(place, format!("{why}. Commits may be lost"));
        }
    }
}

impl Segment {
    fn read(copies: &Pair, number: u64, account: Id, keys: &Keys) -> Result<Self, Fault> {
        let mut best: Option<Self> = None;
        let mut fault = Fault::Short;
        let mut tried: Option<&[u8]> = None;
        for copy in copies.iter().flatten() {
            let header = copy.get(..HEADER);
            if header.is_some() && header == tried {
                continue;
            }
            tried = header;
            match Self::read_under(copy, copies, number, account, keys) {
                Ok(segment) => {
                    let length = |s: &Self| (s.commits.len(), s.tail.is_some());
                    if best.as_ref().is_none_or(|b| length(b) < length(&segment)) {
                        best = Some(segment);
                    }
                }
                Err(why) => fault = why,
            }
        }
        best.ok_or(fault)
    }

    /// Reads every frame that verifies under one copy's header, in whichever copy it does.
    fn read_under(
        with: &[u8],
        copies: &Pair,
        number: u64,
        account: Id,
        keys: &Keys,
    ) -> Result<Self, Fault> {
        let header = Header::read(with, Purpose::Journal)?;
        let key = keys.get(&header.key).ok_or(Fault::Key(header.key))?;
        if key.account != account {
            return Err(Fault::Account(key.account));
        }
        let seal = header.seal(&key.key)?;
        let mut bytes = with[..HEADER].to_vec();
        let frame = |i: u32, at: usize| {
            let copies = copies.iter().flatten();
            copies
                .filter_map(|copy| Frame::open(&seal, i, copy.get(at..)?))
                .next()
        };

        let first = frame(0, HEADER).ok_or(Fault::Segment(0))?;
        let form = Fault::Metadata("isn't a segment's head");
        let head = first.cbor().and_then(|cbor| {
            let head = cbor::fields(cbor::decode(cbor).ok()?)?;
            let uint = |n| head.get(&n).and_then(cbor::uint);
            let belongs = uint(0)? == 1
                && cbor::bytes::<16>(head.get(&1)?).is_some()
                && cbor::bytes::<16>(head.get(&2)?)? == account
                && uint(3)? == number
                && uint(5)? == key.epoch
                && cbor::int(head.get(&8)?).is_some();
            belongs.then_some(Head {
                term: uint(4)?,
                epoch: uint(5)?,
                chain: cbor::bytes(head.get(&6)?)?,
                first: uint(7).filter(|n| (1..1 << 63).contains(n))?,
            })
        });
        let head = head.filter(|_| !first.last).ok_or(form)?;
        bytes.extend_from_slice(&first.sealed);

        let mut out = Self {
            commits: Vec::new(),
            bytes: Vec::new(),
            tail: None,
            odd: first.cbor().is_some_and(|c| cbor::odd(c, 8)),
            stopped: None,
            head,
        };
        // A commit takes effect when all its frames are there, so part of one is cut off again.
        let end = out.frames(&mut bytes, frame);
        bytes.truncate(end);
        out.bytes = bytes;
        Ok(out)
    }

    /// Reads the commits after the head, and the tail. Gives where the last whole one of them ends.
    fn frames(
        &mut self,
        bytes: &mut Vec<u8>,
        frame: impl Fn(u32, usize) -> Option<Frame>,
    ) -> usize {
        let mut number = self.head.first;
        let mut chain = self.head.chain;
        // The commit whose frames aren't all read yet.
        let mut partial: Option<(Entry, Vec<u8>)> = None;
        let mut at = bytes.len();
        let mut start = at;
        for i in 1.. {
            let Some(frame) = frame(i, at) else {
                break;
            };
            at += frame.sealed.len();
            let cbor = frame.cbor();
            if frame.last {
                let right = partial.is_none() && cbor.and_then(tail) == Some((number - 1, chain));
                if right {
                    self.odd |= cbor.is_some_and(|c| cbor::odd(c, 1));
                    self.tail = Some(start);
                    bytes.extend_from_slice(&frame.sealed);
                    let sum = sha256(bytes);
                    bytes.extend_from_slice(&sum);
                    return bytes.len();
                }
                self.stopped = Some("has a tail that isn't its commits'");
                return start;
            }
            let Some((cbor, entry)) = cbor.and_then(|c| Some((c, Entry::read(c)?))) else {
                self.stopped = Some("has a commit that isn't in the schema's form");
                return start;
            };
            self.odd |= entry.odd;
            let (mut whole, mut said) = match partial.take() {
                None => (entry, Vec::new()),
                Some((mut first, said)) => {
                    if !first.takes(entry) {
                        self.stopped = Some("has a commit whose frames don't belong together");
                        return start;
                    }
                    (first, said)
                }
            };
            if whole.number != number {
                self.stopped = Some("has a commit out of order");
                return start;
            }
            bytes.extend_from_slice(&frame.sealed);
            said.extend_from_slice(cbor);
            if whole.more {
                whole.more = false;
                partial = Some((whole, said));
                continue;
            }
            let before = chain;
            chain = sha256(&[chain.as_slice(), &said].concat());
            self.commits.push(Commit {
                number,
                before,
                chain,
                records: whole.records,
                start,
            });
            number += 1;
            start = at;
        }
        start
    }

    /// Whether a segment or checkpoint whose first commit and chain hash are these comes next.
    fn leads_to(&self, first: u64, chain: &Hash) -> bool {
        let (number, at) = self
            .commits
            .last()
            .map_or((self.head.first - 1, &self.head.chain), |c| {
                (c.number, &c.chain)
            });
        let undone = || {
            let last = self.commits.last();
            last.is_some_and(|c| self.tail.is_none() && c.number == first && c.before == *chain)
        };
        (number + 1 == first && at == chain) || undone()
    }

    /// What's wrong with one copy, by the page's table of what a crash can leave.
    fn compare(
        &self,
        copy: &[u8],
        other: Option<&[u8]>,
        second: bool,
        newest: bool,
    ) -> Option<(Severity, String)> {
        let whole = self.bytes.as_slice();
        if copy == whole {
            return None;
        }
        // Only the newest segment, or one that a failed write ended, can show a cut write: the
        // others were made the same again before anything was written after them.
        let crash = newest || self.tail.is_none();
        let number = self
            .commits
            .last()
            .map_or(self.head.first - 1, |c| c.number);
        let same = copy.iter().zip(whole).take_while(|(a, b)| a == b).count();
        if same == whole.len() {
            if self.tail.is_some() {
                return Some((Severity::Damage, "has bytes after its trailer".to_owned()));
            }
            let why = if second {
                "the second copy goes on"
            } else if other.is_none_or(|o| o.len() < whole.len()) {
                "the second copy doesn't reach that far"
            } else {
                let what = format!("ends with a write that was cut, after commit {number}");
                return Some((Severity::Note, what));
            };
            let what = format!(
                "has bytes after commit {number} that don't verify, and {why}. Commits may be lost"
            );
            return Some((Severity::Damage, what));
        }
        // What the second copy may still lack: the last commit, or the tail.
        let settled = self
            .tail
            .or(self.commits.last().map(|c| c.start))
            .unwrap_or(whole.len());
        if second && crash && same >= settled {
            let what = if same == copy.len() {
                "ends before the first copy: a write was cut"
            } else {
                "ends otherwise than the first copy: a write was cut, or it's damaged"
            };
            return Some((Severity::Note, what.to_owned()));
        }
        let what = if same == copy.len() {
            format!("is cut short at byte {same}; the other copy has the rest")
        } else {
            format!("is damaged at byte {same}; the other copy is good there")
        };
        Some((Severity::Damage, what))
    }
}

/// A frame that verified.
struct Frame {
    last: bool,
    /// Its length, ciphertext and tag, as they are in the file.
    sealed: Vec<u8>,
    plain: Vec<u8>,
}

impl Frame {
    /// The frame that starts here. Nothing outside the seal says whether it's the last, so it's
    /// tried as both.
    fn open(seal: &Seal, i: u32, from: &[u8]) -> Option<Self> {
        let (length, rest) = from.split_first_chunk::<4>()?;
        let n = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        if n > MAX_FRAME {
            return None;
        }
        let sealed = rest.get(..n)?;
        [false, true].into_iter().find_map(|last| {
            Some(Self {
                last,
                plain: seal.open(i, last, sealed, length)?,
                sealed: from[..4 + n].to_vec(),
            })
        })
    }

    /// What it holds, if it's padded with zeros and with as few as it has to be.
    fn cbor(&self) -> Option<&[u8]> {
        let (length, rest) = self.plain.split_first_chunk::<4>()?;
        let n = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        let (cbor, padding) = rest.split_at_checked(n)?;
        let fits = self.plain.len() == (4 + n).next_multiple_of(BLOCK);
        (fits && padding.iter().all(|b| *b == 0)).then_some(cbor)
    }
}

/// `{ 0: commit, 1: time, ? 2: bstr, 3: [* record], ? 4: true }`
struct Entry {
    number: u64,
    time: i64,
    write: Option<Vec<u8>>,
    records: Vec<Record>,
    more: bool,
    odd: bool,
}

impl Entry {
    fn read(cbor: &[u8]) -> Option<Self> {
        let fields = cbor::fields(cbor::decode(cbor).ok()?)?;
        let write = match fields.get(&2) {
            None => None,
            Some(id) => Some(id.as_bytes()?.clone()),
        };
        let more = match fields.get(&4) {
            None => false,
            Some(Value::Bool(true)) => true,
            Some(_) => return None,
        };
        Some(Self {
            number: cbor::uint(fields.get(&0)?)?,
            time: cbor::int(fields.get(&1)?)?,
            write,
            records: cbor::list(fields.get(&3)?, Record::read)?,
            more,
            odd: cbor::odd(cbor, 4),
        })
    }

    /// Adds the next frame of the same commit, if it's that.
    fn takes(&mut self, next: Self) -> bool {
        let same = (self.number, self.time, &self.write) == (next.number, next.time, &next.write);
        self.records.extend(next.records);
        self.more = next.more;
        same
    }
}

/// `{ 0: commit, 1: hash }`
fn tail(cbor: &[u8]) -> Option<(u64, Hash)> {
    let fields = cbor::fields(cbor::decode(cbor).ok()?)?;
    Some((cbor::uint(fields.get(&0)?)?, cbor::bytes(fields.get(&1)?)?))
}

impl Checkpoint {
    /// Opens whichever copy is good. `place` has `{}` where the copy's directory goes.
    fn read(
        copies: &Pair,
        commit: u64,
        newest: bool,
        account: Id,
        keys: &Keys,
        place: &str,
        report: &mut Report,
    ) -> Option<Self> {
        let mut good: Option<(Opened, u64)> = None;
        for (i, copy) in copies.iter().enumerate() {
            let path = place.replace("{}", COPIES[i]);
            let Some(bytes) = copy else {
                if newest && i == 0 {
                    report.damage(path, "is missing; the other copy is there");
                } else if newest {
                    report.note(path, "is missing: a crash came before it was made");
                } else {
                    report.note(path, "is missing, but a later checkpoint has replaced it");
                }
                continue;
            };
            let of = Place {
                purpose: Purpose::Checkpoint,
                account,
                id: None,
            };
            let mut epoch = 0;
            let opened = open(bytes, &of, |id| {
                let key = keys.get(id).filter(|key| key.account == account)?;
                epoch = key.epoch;
                Some(key.key.clone())
            });
            match opened {
                Ok(opened) => {
                    for flaw in &opened.flaws {
                        report.damage(&path, flaw.to_string());
                    }
                    let better = |(best, _): &(Opened, u64)| best.flaws.len() > opened.flaws.len();
                    if good.as_ref().is_none_or(better) {
                        good = Some((opened, epoch));
                    }
                }
                Err(fault) => report.damage(&path, fault.explain(bytes)),
            }
        }
        if let [Some(one), Some(two)] = copies
            && one != two
            && trailer(one)
            && trailer(two)
        {
            report.damage(
                place.replace("{}", COPIES[1]),
                "isn't the first copy's bytes",
            );
        }
        let (opened, epoch) = good?;
        let path = place.replace("{}", COPIES[0]);
        if !opened.meta.unknown.is_empty() || cbor::odd(&opened.body, 3) {
            report.note(&path, ODD);
        }
        let checkpoint = Self::contents(&opened, epoch);
        match checkpoint {
            Some(checkpoint) if checkpoint.commit == commit => Some(checkpoint),
            Some(_) => {
                report.damage(path, "is named after another commit");
                None
            }
            None => {
                report.damage(path, "opens, but its contents aren't in the schema's form");
                None
            }
        }
    }

    /// `{ 0: uint, 1: uint, 2: uint, 3: [* record] }`
    fn contents(opened: &Opened, epoch: u64) -> Option<Self> {
        let fields = cbor::fields(cbor::decode(&opened.body).ok()?)?;
        let uint = |n| fields.get(&n).and_then(cbor::uint);
        let (commit, chain, _) = opened.meta.checkpoint?;
        Some(Self {
            commit,
            chain,
            term: uint(0)?,
            epoch: uint(1).filter(|e| *e == epoch)?,
            next: uint(2)?,
            records: cbor::list(fields.get(&3)?, Record::read)?,
        })
    }
}

/// What can be told of a segment without its key: whether its frames' lengths lead to a trailer.
pub fn looks_closed(file: &[u8]) -> bool {
    let mut rest = file.get(HEADER..).unwrap_or_default();
    while let Some((length, after)) = rest.split_first_chunk::<4>() {
        let n = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
        if n < BLOCK + TAG || n > MAX_FRAME || n > after.len() {
            break;
        }
        rest = &after[n..];
    }
    rest.len() == TRAILER && file.len() > HEADER + TRAILER
}
