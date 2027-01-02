//! A crash or a failure at every step, and what's there afterwards.

use proptest::prelude::*;

use super::sim::{Left, Sim};
use super::*;
use crate::{Error, What};

#[derive(Clone, Debug)]
enum Act {
    /// A commit of this many records with values of this size.
    Commit(usize, usize),
    Checkpoint,
    /// Closes the journal and opens it again.
    Reopen,
    /// Drops it and opens it again.
    Abandon,
}
use Act::*;

/// What was asked of a journal, and what it said.
#[derive(Default)]
struct Story {
    /// The contents after each commit acknowledged.
    states: Vec<Contents>,
    /// Those after each that failed since the last that succeeded.
    failed: Vec<Contents>,
    attempts: u64,
}

impl Story {
    fn state(&self) -> Contents {
        self.states.last().cloned().unwrap_or_default()
    }

    fn commit(&mut self, journal: &mut Journal, records: usize, size: usize) -> Result<()> {
        self.attempts += 1;
        let n = self.attempts;
        // Each attempt differs, so that one that failed can't pass for another.
        let mut records: Vec<_> = (0..records)
            .map(|i| {
                let mut value = vec![0; size];
                value.extend_from_slice(&n.to_be_bytes());
                record(&format!("{}", (n + i as u64) % 7), &value)
            })
            .collect();
        records.push(Record::removed(2, format!("gone {n}")));
        let mut state = self.state();
        apply(&mut state, &records);
        let before = journal.position();
        let id = n.to_be_bytes();
        match journal.commit(1000, (n % 2 == 0).then_some(&id), &records) {
            Ok(position) => {
                self.states.push(state);
                self.failed.clear();
                assert_eq!(position.commit, self.states.len() as u64);
                assert_eq!(position, journal.position());
                Ok(())
            }
            Err(e) => {
                assert_eq!(journal.position(), before);
                self.failed.push(state);
                Err(e)
            }
        }
    }

    /// Checks that what was replayed is what was acknowledged, or that and the commit that failed.
    /// The story goes on from there.
    fn check(&mut self, position: u64, replayed: &Replayed) {
        let acknowledged = self.states.len() as u64;
        if position == acknowledged + 1 {
            // Of several that failed, the one that's there may be any.
            assert!(
                self.failed.contains(&replayed.contents),
                "a commit from nowhere"
            );
            self.states.push(replayed.contents.clone());
        }
        assert_eq!(
            position,
            self.states.len() as u64,
            "{acknowledged} acknowledged"
        );
        assert_eq!(replayed.contents, self.state());
        self.failed.clear();
    }
}

/// Opens the journal, or starts it if nothing was ever acknowledged.
fn resume(disk: &Sim, keys: &Keyring, story: &mut Story) -> Result<Journal> {
    match open(disk, keys) {
        Err(Error::Missing) => {
            assert_eq!(story.states.len(), 0, "the journal is gone");
            create(disk, keys)
        }
        Err(e) => Err(e),
        Ok((journal, opened, replayed)) => {
            for finding in &opened.findings {
                assert_eq!(finding.what, What::Interrupted, "{finding:?}");
            }
            assert_eq!(opened.position, journal.position());
            story.check(opened.position.commit, &replayed);
            Ok(journal)
        }
    }
}

/// Follows a script until the disk crashes. Anything else that fails is tried once more.
fn run(disk: &Sim, keys: &Keyring, script: &[Act], story: &mut Story) {
    let Some(mut journal) = again(disk, || resume(disk, keys, story)) else {
        return;
    };
    for act in script {
        match act {
            Commit(records, size) => {
                again(disk, || story.commit(&mut journal, *records, *size));
            }
            Checkpoint => {
                let state = whole(&story.state());
                again(disk, || journal.checkpoint(2000, 1, &state));
            }
            Reopen | Abandon => {
                if matches!(act, Reopen) {
                    let _ = journal.close();
                }
                match again(disk, || resume(disk, keys, story)) {
                    Some(opened) => journal = opened,
                    None => return,
                }
            }
        }
        if disk.crashed() {
            return;
        }
    }
    let _ = journal.close();
}

fn again<T>(disk: &Sim, mut act: impl FnMut() -> Result<T>) -> Option<T> {
    match act() {
        Ok(done) => Some(done),
        Err(_) if disk.crashed() => None,
        Err(Error::Io(_)) => match act() {
            Ok(done) => Some(done),
            Err(_) if disk.crashed() => None,
            Err(e) => panic!("failed twice: {e}"),
        },
        Err(e) => panic!("{e}"),
    }
}

/// Opens it and checks everything, then goes on, and checks that nothing is left to repair.
fn check(disk: &Sim, keys: &Keyring, mut story: Story, failing: bool) {
    if let Ok((opened, replayed)) = read(disk, keys) {
        assert!(!opened.lost, "{opened:?}");
        for finding in &opened.findings {
            assert_eq!(finding.what, What::Interrupted, "{finding:?}");
        }
        let acknowledged = story.states.len() as u64;
        assert!((acknowledged..=acknowledged + 1).contains(&opened.position.commit));
        drop(replayed);
    }
    let mut journal = resume(disk, keys, &mut story).unwrap();
    // What opening found is durable.
    disk.power_cycle(Left::Nothing);
    story.commit(&mut journal, 1, 10).unwrap();
    story.commit(&mut journal, 5, 300).unwrap();
    journal.close().unwrap();
    disk.power_cycle(Left::Nothing);

    let (journal, opened, replayed) = open(disk, keys).unwrap();
    for finding in &opened.findings {
        // A process that starts after a sync failed can't know that closing didn't reach the disk.
        assert!(failing && finding.what == What::Interrupted, "{finding:?}");
    }
    story.check(opened.position.commit, &replayed);
    drop(journal);
    assert_eq!(read(disk, keys).unwrap().0.position, opened.position);
}

const LEFT: [Left; 5] = [
    Left::Nothing,
    Left::Everything,
    Left::Some(0x2545_f491_4f6c_dd1d),
    Left::Some(0x9e37_79b9_7f4a_7c15),
    Left::Some(0xd1b5_4a32_d192_ed03),
];

/// Commits small and large, segments that fill up, checkpoints, and both ways to stop.
fn script() -> Vec<Act> {
    vec![
        Commit(1, 10),
        Commit(6, 200),
        Abandon,
        Commit(1, 0),
        Commit(0, 0),
        Commit(3, 900),
        Checkpoint,
        Commit(2, 20),
        Reopen,
        Commit(8, 150),
        Checkpoint,
        Checkpoint,
        Commit(1, 10),
    ]
    .into_iter()
    .scan(false, |checkpointed, act| {
        // A second checkpoint at the same commit is refused.
        let twice = *checkpointed && matches!(act, Checkpoint);
        *checkpointed = matches!(act, Checkpoint);
        Some((!twice).then_some(act))
    })
    .flatten()
    .collect()
}

fn steps(keys: &Keyring) -> usize {
    let disk = disk();
    let mut story = Story::default();
    run(&disk, keys, &script(), &mut story);
    assert_eq!(story.states.len(), 8);
    disk.steps()
}

#[test]
fn a_power_cut_at_any_step_loses_nothing_acknowledged() {
    let keys = keys();
    for step in 0..steps(&keys) {
        for left in LEFT {
            let (disk, mut story) = (disk(), Story::default());
            disk.crash_at(step);
            run(&disk, &keys, &script(), &mut story);
            assert!(disk.crashed(), "{step}");
            disk.power_cycle(left);
            check(&disk, &keys, story, false);
        }
    }
}

#[test]
fn a_process_killed_at_any_step_loses_nothing_acknowledged() {
    let keys = keys();
    for step in 0..steps(&keys) {
        let (disk, mut story) = (disk(), Story::default());
        disk.crash_at(step);
        run(&disk, &keys, &script(), &mut story);
        disk.restart();
        check(&disk, &keys, story, false);
    }
}

#[test]
fn a_crash_while_opening_after_a_crash_loses_nothing_either() {
    const THREADS: usize = 4;
    let keys = &keys();
    let steps = steps(keys);
    let crash_twice = |step| {
        for second in 0.. {
            let (disk, mut story) = (disk(), Story::default());
            disk.crash_at(step);
            run(&disk, keys, &script(), &mut story);
            disk.restart();
            disk.crash_at(second);
            if resume(&disk, keys, &mut story).is_ok() {
                break;
            }
            assert!(disk.crashed());
            disk.power_cycle(LEFT[second % LEFT.len()]);
            check(&disk, keys, story, false);
        }
    };
    // Every step: each leaves something else behind.
    std::thread::scope(|scope| {
        for first in 0..THREADS {
            scope.spawn(move || (first..steps).step_by(THREADS).for_each(crash_twice));
        }
    });
}

#[test]
fn a_step_that_fails_loses_nothing_and_the_journal_goes_on() {
    let keys = keys();
    for step in 0..steps(&keys) {
        for left in [None, Some(Left::Nothing), Some(LEFT[2])] {
            let (disk, mut story) = (disk(), Story::default());
            disk.fail_at(step);
            run(&disk, &keys, &script(), &mut story);
            if let Some(left) = left {
                disk.power_cycle(left);
            }
            check(&disk, &keys, story, true);
        }
    }
}

#[test]
fn a_crash_after_a_failure_loses_nothing() {
    let keys = keys();
    let steps = steps(&keys);
    for fail in (0..steps).step_by(2) {
        for crash in fail + 1..(fail + 12).min(steps) {
            let (disk, mut story) = (disk(), Story::default());
            disk.fail_at(fail);
            disk.crash_at(crash);
            run(&disk, &keys, &script(), &mut story);
            disk.power_cycle(LEFT[crash % LEFT.len()]);
            check(&disk, &keys, story, true);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..Default::default() })]
    #[test]
    fn commits_of_any_size_survive_any_crash(
        acts in prop::collection::vec(
            prop_oneof![
                6 => (0usize..12, 0usize..1500).prop_map(|(n, size)| Commit(n, size)),
                1 => Just(Reopen),
                1 => Just(Abandon),
            ],
            1..12,
        ),
        step in 0usize..120,
        seed: u64,
    ) {
        let keys = keys();
        let (disk, mut story) = (disk(), Story::default());
        disk.crash_at(step);
        run(&disk, &keys, &acts, &mut story);
        disk.power_cycle(Left::Some(seed));
        check(&disk, &keys, story, false);
    }
}
