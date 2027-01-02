//! A journal from its two copies: `docs/storage/journal.md`.
//!
//! Each frame is taken from whichever copy it verifies in. What both give together is then held
//! against each, to tell a write that was cut from damage.
//!
//! One file is held in memory at a time, both copies of it at most. So all are read once to check
//! them, which gives an [`Outline`] of each, and those that the state comes from are read again.

use std::collections::BTreeMap;

use ciborium::Value;

use crate::cbor;
use crate::container::{
    Fault, HEADER, Header, Opened, Place, Purpose, Seal, TAG, TRAILER, open, trailer,
};
use crate::key::{Keys, sha256};
use crate::records::{Record, State};
use crate::report::{Report, Severity};
use crate::volume::{Files, Name, Stored};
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
    /// The chain hash after the commit that was asked for, if it's still there.
    pub seen: Option<Hash>,
}

/// An account's journal, and how to open it.
struct Source<'a> {
    files: &'a Files,
    dir: &'a str,
    account: Id,
    keys: &'a Keys,
    /// The commit whose chain hash is asked for.
    wanted: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Head {
    term: u64,
    epoch: u64,
    chain: Hash,
    first: u64,
}

struct Commit {
    link: Link,
    records: Vec<Record>,
}

/// A commit's place in the chain.
#[derive(Clone, Copy)]
struct Link {
    number: u64,
    /// The chain hash before it.
    before: Hash,
    chain: Hash,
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

/// What's kept of a segment once it's been checked.
struct Outline {
    head: Head,
    last: Option<Link>,
    closed: bool,
    /// The chain hash after the commit that's asked for, if it's in here.
    seen: Option<Hash>,
    /// Which copies there are.
    there: [bool; 2],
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

/// What comes after a segment, which settles how its last commit ended.
#[derive(Clone, Copy)]
enum After {
    /// Nothing: it's the newest.
    Nothing,
    /// A segment whose first commit this is, or a checkpoint just before that commit.
    Commit(u64, Hash),
    /// Something that can't be read, or doesn't come right after it.
    Unknown,
}

/// Where the chain has got to.
struct Position {
    commit: u64,
    chain: Hash,
    term: u64,
    epoch: u64,
}

/// Which copies of each file there are, by its number.
type Names = BTreeMap<u64, [bool; 2]>;
type Pair = [Option<Stored>; 2];

/// Reads the journal of the account whose directory is `dir`. `wanted` is a commit to give the chain
/// hash of.
pub fn read(
    files: &Files,
    dir: &str,
    account: Id,
    keys: &Keys,
    wanted: Option<u64>,
    report: &mut Report,
) -> Journal {
    let source = Source {
        files,
        dir,
        account,
        keys,
        wanted,
    };
    let base = format!("{dir}/journal");
    let (segments, checkpoints) = source.names(report);
    let mut opened = BTreeMap::new();
    let newest = checkpoints.keys().next_back();
    for (commit, there) in &checkpoints {
        let newest = Some(commit) == newest;
        if let Some(mut checkpoint) = source.checkpoint(*commit, *there, newest, report) {
            checkpoint.records = Vec::new();
            opened.insert(*commit, checkpoint);
        }
    }
    let read = source.outlines(&segments, &opened, report);

    let from = opened.iter().rev().find(|(commit, checkpoint)| {
        let older = opened.range(..*commit).map(|(_, c)| (c.term, c.epoch));
        let replaced = read.range(..checkpoint.next);
        let replaced = replaced.map(|(_, s)| (s.head.term, s.head.epoch));
        let sound = older
            .chain(replaced)
            .all(|(term, epoch)| term <= checkpoint.term && epoch <= checkpoint.epoch);
        if !sound {
            report.damage(
                format!("{base}/{commit}.ckp"),
                "is passed over: its term or key epoch is lower than that of a file it replaced. \
                 Commits may be lost",
            );
        }
        sound
    });
    let from = from.map(|(_, checkpoint)| checkpoint);
    if from.is_none() && !checkpoints.is_empty() {
        report.damage(&base, "no checkpoint can be used. Commits may be lost");
    }

    let next = from.map_or(1, |c| c.next);
    source.missing(&read, next, report);
    replaced(&read, next, from, &base, report);
    let mut journal = Journal {
        seen: read.range(..next).filter_map(|(_, s)| s.seen).next_back(),
        ..Journal::default()
    };
    if let Some(from) = from {
        // It was read and reported on above.
        let again = source.checkpoint(
            from.commit,
            checkpoints[&from.commit],
            true,
            &mut Report::default(),
        );
        match again {
            Some(again) if again.chain == from.chain => {
                for record in again.records {
                    journal.state.apply(record);
                }
            }
            _ => report.damage(format!("{base}/{}.ckp", from.commit), CHANGED),
        }
    }
    let at = Position {
        commit: from.map_or(0, |c| c.commit),
        chain: from.map_or([0; 32], |c| c.chain),
        term: from.map_or(0, |c| c.term),
        epoch: from.map_or(0, |c| c.epoch),
    };
    if wanted == Some(at.commit) {
        journal.seen = Some(at.chain);
    }
    source.follow(
        &segments,
        &read,
        next,
        from.is_some(),
        at,
        &mut journal,
        report,
    );
    if segments.is_empty() && checkpoints.is_empty() {
        report.damage(&base, "has no segment and no checkpoint");
    }
    journal
}

const CHANGED: &str = "changed while it was being read";

impl Journal {
    fn take(&mut self, commit: Commit, wanted: Option<u64>) {
        if wanted == Some(commit.link.number) {
            self.seen = Some(commit.link.chain);
        }
        for record in commit.records {
            self.state.apply(record);
        }
    }
}

impl Source<'_> {
    /// Every segment and every checkpoint there is.
    fn names(&self, report: &mut Report) -> (Names, Names) {
        let (mut segments, mut checkpoints) = (Names::new(), Names::new());
        for (i, copy) in COPIES.into_iter().enumerate() {
            let path = format!("{}/{copy}", self.dir);
            for name in self.files.list(&path, report) {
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
                of.entry(number).or_default()[i] = true;
            }
        }
        (segments, checkpoints)
    }

    fn open(&self, number: u64, there: [bool; 2], report: &mut Report) -> Pair {
        [0, 1].map(|i| {
            let path = format!("{}/{}/{number}.seg", self.dir, COPIES[i]);
            // A segment may have any length, so it's never read by that.
            there[i]
                .then(|| self.files.stored(&path, u64::MAX, report))
                .flatten()
        })
    }

    /// Checks every segment, the newest first: what comes after one tells what it may lack.
    fn outlines(
        &self,
        segments: &Names,
        checkpoints: &BTreeMap<u64, Checkpoint>,
        report: &mut Report,
    ) -> BTreeMap<u64, Outline> {
        let mut out: BTreeMap<u64, Outline> = BTreeMap::new();
        let mut said = Vec::new();
        for (number, there) in segments.iter().rev() {
            let mut of = Report::default();
            let copies = self.open(*number, *there, &mut of);
            match Segment::read(&copies, *number, self.account, self.keys) {
                Ok(segment) => {
                    let after = after(*number, segments, &out, checkpoints);
                    self.compare(*number, &segment, &copies, after, &mut of);
                    let mut links = segment.commits.iter().map(|c| c.link);
                    let seen = links.find(|l| Some(l.number) == self.wanted);
                    let outline = Outline {
                        head: segment.head,
                        last: segment.commits.last().map(|c| c.link),
                        closed: segment.tail.is_some(),
                        seen: seen.map(|l| l.chain),
                        there: *there,
                    };
                    out.insert(*number, outline);
                }
                Err(fault) => of.damage(
                    format!("{}/journal/{number}.seg", self.dir),
                    format!("neither copy can be read: one {fault}"),
                ),
            }
            said.push(of);
        }
        for of in said.into_iter().rev() {
            report.files += of.files;
            report.findings.extend(of.findings);
        }
        out
    }

    /// Holds both copies of a segment against what they give together.
    fn compare(
        &self,
        number: u64,
        segment: &Segment,
        copies: &Pair,
        after: After,
        report: &mut Report,
    ) {
        let place = |i: usize| format!("{}/{}/{number}.seg", self.dir, COPIES[i]);
        let seen = [0, 1].map(|i| {
            let copy = copies[i].as_ref()?;
            match copy.common(&segment.bytes) {
                Ok(same) => Some(Seen {
                    same,
                    len: copy.len,
                }),
                Err(e) => {
                    report.damage(place(i), format!("can't be read: {e}"));
                    None
                }
            }
        });
        for i in [0, 1] {
            if let Some((severity, what)) = segment.judge(&seen, i, after) {
                report.add(severity, place(i), what);
            }
        }
        if segment.odd {
            report.note(place(0), ODD);
        }
        if let Some(why) = segment.stopped {
            report.damage(place(0), format!("{why}. Commits may be lost"));
        }
    }

    /// Says which copies aren't there. `next` is the first segment that no checkpoint replaced.
    fn missing(&self, read: &BTreeMap<u64, Outline>, next: u64, report: &mut Report) {
        // One whole copy that's gone is one thing wrong, not as many as there are files.
        let gone = COPIES.map(|copy| !self.files.is_dir(&format!("{}/{copy}", self.dir)));
        let newest = read.keys().next_back();
        for (number, segment) in read {
            for i in [0, 1] {
                if segment.there[i] || gone[i] {
                    continue;
                }
                let place = format!("{}/{}/{number}.seg", self.dir, COPIES[i]);
                if *number < next {
                    report.note(place, "is missing, but a checkpoint has replaced it");
                } else if i == 1 && Some(number) == newest && segment.last.is_none() {
                    report.note(place, "is missing: a crash came before it was made");
                } else {
                    report.damage(place, "is missing");
                }
            }
        }
    }

    /// Follows the chain through the segments from `next`, and takes its commits.
    #[allow(clippy::too_many_arguments, reason = "each is another thing")]
    fn follow(
        &self,
        segments: &Names,
        read: &BTreeMap<u64, Outline>,
        mut next: u64,
        anchored: bool,
        mut at: Position,
        journal: &mut Journal,
        report: &mut Report,
    ) {
        // The last commit of a segment without a tail may be one whose write failed. The next segment
        // then starts with its number, so it's only taken once that's known.
        let mut unsettled: Option<Commit> = None;
        let mut started = anchored;
        for (number, there) in segments.range(next..) {
            let number = *number;
            let place = format!("{}/journal/{number}.seg", self.dir);
            if number != next {
                report.damage(&place, format!("segment {next}, before it, is missing"));
            }
            next = number.saturating_add(1);
            let Some(Outline { head, .. }) = read.get(&number) else {
                continue;
            };
            if !started && number != 1 {
                report.damage(
                    &place,
                    "is where reading starts: what came before it is missing",
                );
                at.commit = head.first.saturating_sub(1);
                at.chain = head.chain;
            }
            started = true;
            if let Some(last) = unsettled.take() {
                if last.link.undone_by(head.first, &head.chain) {
                    report.note(
                        &place,
                        format!("settles that commit {} never happened", last.link.number),
                    );
                    at.commit = last.link.number - 1;
                    at.chain = last.link.before;
                } else {
                    journal.take(last, self.wanted);
                }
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
            // It was read and reported on before.
            let copies = self.open(number, *there, &mut Report::default());
            let again = Segment::read(&copies, number, self.account, self.keys);
            let again = again.ok().filter(|s| s.head == *head);
            let Some(mut segment) = again else {
                report.damage(&place, CHANGED);
                break;
            };
            if let Some(last) = segment.commits.last() {
                (at.commit, at.chain) = (last.link.number, last.link.chain);
            }
            if segment.tail.is_none() {
                unsettled = segment.commits.pop();
            }
            for commit in segment.commits {
                journal.take(commit, self.wanted);
            }
        }
        if let Some(last) = unsettled {
            journal.take(last, self.wanted);
        }
        journal.last = at.commit;
    }
}

/// What comes after segment `number`, given the outlines of all that are newer.
fn after(
    number: u64,
    segments: &Names,
    read: &BTreeMap<u64, Outline>,
    checkpoints: &BTreeMap<u64, Checkpoint>,
) -> After {
    let next = number.saturating_add(1);
    if let Some(Outline { head, .. }) = read.get(&next) {
        return After::Commit(head.first, head.chain);
    }
    if let Some(checkpoint) = checkpoints.values().find(|c| c.next == next) {
        return After::Commit(checkpoint.commit.saturating_add(1), checkpoint.chain);
    }
    if segments.range(next..).next().is_some() || checkpoints.values().any(|c| c.next > next) {
        After::Unknown
    } else {
        After::Nothing
    }
}

/// Checks the segments that the checkpoint replaced, and that they end where it starts.
fn replaced(
    read: &BTreeMap<u64, Outline>,
    next: u64,
    from: Option<&Checkpoint>,
    base: &str,
    report: &mut Report,
) {
    let mut before: Option<(u64, &Outline)> = None;
    for (number, segment) in read.range(..next) {
        if let Some((n, previous)) = before
            && n + 1 == *number
            && !previous.leads_to(segment.head.first, &segment.head.chain)
        {
            let place = format!("{base}/{number}.seg");
            report.damage(place, format!("doesn't follow segment {n}"));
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

impl Link {
    /// Whether what comes next says that this commit, the last of a segment without a tail, never
    /// happened.
    fn undone_by(&self, first: u64, chain: &Hash) -> bool {
        self.number == first && self.before == *chain
    }
}

impl Outline {
    /// Whether a segment or checkpoint whose first commit and chain hash are these comes next.
    fn leads_to(&self, first: u64, chain: &Hash) -> bool {
        let (number, at) = self
            .last
            .as_ref()
            .map_or((self.head.first - 1, &self.head.chain), |l| {
                (l.number, &l.chain)
            });
        let undone = || !self.closed && self.last.is_some_and(|l| l.undone_by(first, chain));
        (number + 1 == first && at == chain) || undone()
    }
}

/// How one copy compares with what both give together.
#[derive(Clone, Copy)]
struct Seen {
    /// How many bytes are the same, from the start.
    same: usize,
    len: u64,
}

impl Segment {
    fn read(copies: &Pair, number: u64, account: Id, keys: &Keys) -> Result<Self, Fault> {
        let mut best: Option<Self> = None;
        let mut fault = Fault::Short;
        let mut tried: Option<Vec<u8>> = None;
        for copy in copies.iter().flatten() {
            // One that can't be read is as good as none here, and is reported where they're compared.
            let header = copy.at(0, HEADER).unwrap_or_default();
            if tried.as_ref() == Some(&header) {
                continue;
            }
            let read = Self::read_under(&header, copies, number, account, keys);
            tried = Some(header);
            match read {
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

    /// Reads every frame that verifies under one copy's header, in whichever copy it does, until one
    /// doesn't: a length that's damaged is never followed any further.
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
        let mut bytes = with.to_vec();
        let frame = |i: u32, at: usize| {
            let mut copies = copies.iter().flatten();
            copies.find_map(|copy| Frame::open(&seal, i, copy, at as u64))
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
                link: Link {
                    number,
                    before,
                    chain,
                    start,
                },
                records: whole.records,
            });
            number += 1;
            start = at;
        }
        start
    }

    /// What's wrong with one copy, by the page's table of what a crash or a failed write can leave.
    fn judge(
        &self,
        seen: &[Option<Seen>; 2],
        i: usize,
        after: After,
    ) -> Option<(Severity, String)> {
        let copy = seen[i]?;
        let other = seen[1 - i];
        let whole = self.bytes.len();
        let last = self.commits.last().map(|c| c.link);
        let number = last.map_or(self.head.first - 1, |l| l.number);
        if copy.same == whole && copy.len == whole as u64 {
            return None;
        }
        // The second copy is only begun once the first is whole. So what's after the chain is a write
        // that was cut only if it's in the first, and the second reaches the chain's end.
        let beyond = if self.tail.is_some() || copy.len <= whole as u64 {
            None
        } else if i == 1 {
            Some("the second copy goes on")
        } else if other.is_none_or(|o| o.len < whole as u64) {
            Some("the second copy doesn't reach that far")
        } else {
            None
        };
        // What comes next says which commit this was the last before.
        let lost = match after {
            After::Commit(..) => "",
            After::Nothing | After::Unknown => ". Commits may be lost",
        };
        if copy.same == whole {
            if self.tail.is_some() {
                return Some((Severity::Damage, "has bytes after its trailer".to_owned()));
            }
            let Some(why) = beyond else {
                let what = format!("ends with a write that was cut, after commit {number}");
                return Some((Severity::Note, what));
            };
            let what =
                format!("has bytes after commit {number} that don't verify, and {why}{lost}");
            return Some((Severity::Damage, what));
        }

        // The last thing written, which a crash or a failed write can have cut: the tail, or a commit
        // that nothing after it counts. Any other is in both copies (JRN.1).
        let unfinished = match (self.tail, last, after) {
            (Some(tail), ..) => Some(tail),
            (None, Some(last), After::Nothing) => Some(last.start),
            (None, Some(last), After::Commit(first, chain)) => {
                last.undone_by(first, &chain).then_some(last.start)
            }
            _ => None,
        };
        let cut = copy.same as u64 == copy.len;
        if let Some(from) = unfinished
            && copy.same >= from
            && copy.len <= whole as u64
        {
            // Both can lack the end of the trailer, which is then worked out from the rest.
            if i == 0 && other.is_some_and(|o| o.len == from as u64) {
                let what = format!("ends with a write that was cut, after commit {number}");
                return Some((Severity::Note, what));
            }
            if i == 1 && cut {
                let what = "ends before the first copy: a write was cut";
                return Some((Severity::Note, what.to_owned()));
            }
            // A closed segment that others follow has had time to be damaged, and its trailer is there
            // to show it.
            if i == 1 && (self.tail.is_none() || matches!(after, After::Nothing)) {
                let what = "ends otherwise than the first copy: a write was cut, or it's damaged";
                return Some((Severity::Note, what.to_owned()));
            }
        }
        let (how, good) = if cut {
            ("is cut short", "has the rest")
        } else {
            ("is damaged", "is good there")
        };
        let mut what = format!("{how} at byte {}", copy.same);
        if other.is_some_and(|o| o.same > copy.same) {
            what = format!("{what}; the other copy {good}");
        }
        // As much may be lost when the copy is damaged earlier too.
        if let Some(why) = beyond {
            what = format!("{what}. It has bytes after commit {number}, and {why}{lost}");
        }
        Some((Severity::Damage, what))
    }
}

/// How many bytes the frame at `at` says it has after its length, if it may and they're there.
fn length(copy: &Stored, at: u64) -> Option<usize> {
    let length: [u8; 4] = copy.at(at, 4).ok()?.try_into().ok()?;
    let n = u32::from_be_bytes(length);
    let size = usize::try_from(n).ok()?;
    ((BLOCK + TAG..=MAX_FRAME).contains(&size) && at + 4 + u64::from(n) <= copy.len).then_some(size)
}

/// A frame that verified.
struct Frame {
    last: bool,
    /// Its length, ciphertext and tag, as they are in the file.
    sealed: Vec<u8>,
    plain: Vec<u8>,
}

impl Frame {
    /// The frame that starts at `at`. Nothing outside the seal says whether it's the last, so it's
    /// tried as both.
    fn open(seal: &Seal, i: u32, copy: &Stored, at: u64) -> Option<Self> {
        let n = length(copy, at)?;
        let sealed = copy.at(at, 4 + n).ok()?;
        let (length, rest) = sealed.split_first_chunk::<4>()?;
        let (last, plain) = [false, true]
            .into_iter()
            .find_map(|last| Some((last, seal.open(i, last, rest, length)?)))?;
        Some(Self {
            last,
            sealed,
            plain,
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

impl Source<'_> {
    /// Opens whichever copy of a checkpoint is good.
    fn checkpoint(
        &self,
        commit: u64,
        there: [bool; 2],
        newest: bool,
        report: &mut Report,
    ) -> Option<Checkpoint> {
        let paths = COPIES.map(|copy| format!("{}/{copy}/{commit}.ckp", self.dir));
        let mut good: Option<(Opened, u64)> = None;
        // What the first copy comes to, and whether its trailer vouches for it.
        let mut first: Option<(Hash, bool)> = None;
        for (i, path) in paths.iter().enumerate() {
            if !there[i] {
                if newest && i == 0 {
                    report.damage(path, "is missing; the other copy is there");
                } else if newest {
                    report.note(path, "is missing: a crash came before it was made");
                } else {
                    report.note(path, "is missing, but a later checkpoint has replaced it");
                }
                continue;
            }
            let Some(bytes) = self.files.read(path, report) else {
                continue;
            };
            let sum = sha256(&bytes);
            if good.as_ref().is_some_and(|(o, _)| o.flaws.is_empty())
                && first.is_some_and(|(other, _)| other == sum)
            {
                continue;
            }
            let of = Place {
                purpose: Purpose::Checkpoint,
                account: self.account,
                id: None,
            };
            let mut epoch = 0;
            let opened = open(&bytes, &of, |id| {
                let key = self
                    .keys
                    .get(id)
                    .filter(|key| key.account == self.account)?;
                epoch = key.epoch;
                Some(key.key.clone())
            });
            match opened {
                Ok(opened) => {
                    for flaw in &opened.flaws {
                        report.damage(path, flaw.to_string());
                    }
                    let better = |(best, _): &(Opened, u64)| best.flaws.len() > opened.flaws.len();
                    if good.as_ref().is_none_or(better) {
                        good = Some((opened, epoch));
                    }
                }
                Err(fault) => report.damage(path, fault.explain(&bytes)),
            }
            let vouched = trailer(&bytes);
            if vouched && first.is_some_and(|(other, vouched)| vouched && other != sum) {
                report.damage(path, "isn't the first copy's bytes");
            }
            first = Some((sum, vouched));
        }
        let (opened, epoch) = good?;
        let [path, _] = paths;
        if !opened.meta.unknown.is_empty() || cbor::odd(&opened.body, 3) {
            report.note(&path, ODD);
        }
        match Checkpoint::contents(&opened, epoch) {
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
}

impl Checkpoint {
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

/// What can be told of a segment without its key: where the last of the frames that its lengths lead
/// through starts, and whether a trailer is all that follows it.
pub fn last_frame(file: &Stored) -> (u64, bool) {
    let (mut start, mut at) = (HEADER as u64, HEADER as u64);
    while let Some(n) = length(file, at) {
        start = at;
        at += 4 + n as u64;
    }
    (start, at > start && at + TRAILER as u64 == file.len)
}
