//! Files whose seals hold and whose contents make no sense. Damage can't do that, so nothing is
//! written over them.

use hopmail_container::{Header, Purpose};
use hopmail_core::secret::SecretVec;

use super::*;
use crate::checkpoint::{self, Stand};
use crate::format::{Base, Head, encode_commit, encode_tail, link, seal_frame};
use crate::{Error, Position, What};

/// What the frames after the head hold, and whether one is the last.
type Frames = Vec<(SecretVec, bool)>;

fn head(epoch: u64) -> Head {
    Head {
        file: [1; 16],
        account: ACCOUNT,
        segment: 1,
        term: TERM,
        epoch,
        chain: [0; 32],
        first: 1,
        started: 0,
    }
}

/// A disk with such a segment in both copies.
fn sealed(keys: &Keyring, head: &Head, frames: &Frames) -> Sim {
    let key = keys.current(ACCOUNT).unwrap();
    let (header, mut sealer) = Header::create(Purpose::Journal, key.as_ref()).unwrap();
    let mut bytes = header.to_bytes().to_vec();
    seal_frame(&mut sealer, false, &head.encode().unwrap(), &mut bytes).unwrap();
    for (cbor, last) in frames {
        seal_frame(&mut sealer, *last, cbor, &mut bytes).unwrap();
    }
    let disk = disk();
    create(&disk, keys).unwrap();
    for copy in 0..2 {
        disk.put(&path(copy, "1.seg"), bytes.clone());
    }
    disk
}

/// A commit in two frames.
fn commit(number: u64, time: i64, write_id: Option<&[u8]>) -> Frames {
    let records = [record("a", b"1"), record("b", b"2")];
    let frames = encode_commit(number, time, write_id, &records, 1).unwrap();
    assert_eq!(frames.len(), 2);
    frames.into_iter().map(|cbor| (cbor, false)).collect()
}

fn assert_refused(disk: &Sim, keys: &Keyring, why: &str) {
    let before = (disk.files(), disk.steps());
    for refused in [open(disk, keys).err(), read(disk, keys).err()] {
        let Some(Error::Malformed(found)) = refused else {
            panic!("{why}: {refused:?}");
        };
        assert_eq!(found, why);
    }
    assert!(before == (disk.files(), disk.steps()), "{why}");
}

#[test]
fn a_segment_that_contradicts_itself_is_refused() {
    let keys = keys();
    let whole = || commit(1, 5, Some(b"id"));
    let chain = link(&[0; 32], whole().iter().map(|(cbor, _)| cbor.as_slice()));
    let tail = |commit, chain| (encode_tail(&Position { commit, chain }).unwrap(), true);
    let with = |mut frames: Frames, more: Frames| {
        frames.extend(more);
        frames
    };
    // As it should be: what follows differs from this in one thing each.
    let disk = sealed(&keys, &head(1), &with(whole(), vec![tail(1, chain)]));
    let (_, opened, _) = open(&disk, &keys).unwrap();
    assert_eq!(opened.position, Position { commit: 1, chain });

    let first = || whole().drain(..1).collect::<Frames>();
    let second = |mut frames: Frames| frames.split_off(1);
    let epoch = "a segment's epoch isn't its key's";
    let (end, differ, number) = (
        "a segment's tail",
        "a commit's frames differ",
        "a commit's number",
    );
    for (epoch_in_head, frames, why) in [
        (2, whole(), epoch),
        (1, with(whole(), vec![tail(2, chain)]), end),
        (1, with(whole(), vec![tail(1, [9; 32])]), end),
        // In the middle of a commit.
        (1, with(first(), vec![tail(1, chain)]), end),
        (1, with(first(), second(commit(2, 5, Some(b"id")))), differ),
        (1, with(first(), second(commit(1, 6, Some(b"id")))), differ),
        (1, with(first(), second(commit(1, 5, Some(b"di")))), differ),
        (1, with(first(), second(commit(1, 5, None))), differ),
        (1, commit(2, 5, None), number),
        (1, with(whole(), whole()), number),
        (1, with(whole(), commit(3, 5, None)), number),
    ] {
        let disk = sealed(&keys, &head(epoch_in_head), &frames);
        assert_refused(&disk, &keys, why);
    }
}

/// A disk with a checkpoint at commit 5 that says it's sealed under the key of `epoch`.
fn checkpointed(keys: &Keyring, epoch: u64) -> Sim {
    let disk = disk();
    create(&disk, keys).unwrap();
    let stand = Stand {
        position: Position {
            commit: 5,
            chain: [3; 32],
        },
        oldest: 1,
        base: Base {
            term: TERM,
            epoch,
            next: 2,
        },
        time: 0,
    };
    let key = keys.current(ACCOUNT).unwrap();
    checkpoint::write(&disk, &place().copies(), ACCOUNT, key, &stand, &[]).unwrap();
    disk
}

#[test]
fn a_checkpoint_that_contradicts_itself_is_refused() {
    let keys = keys();
    open(&checkpointed(&keys, 1), &keys).unwrap();
    let disk = checkpointed(&keys, 2);
    assert_refused(&disk, &keys, "a checkpoint's epoch isn't its key's");
}

#[test]
fn a_checkpoint_under_the_name_of_another_commit_is_damage() {
    let keys = keys();
    let disk = checkpointed(&keys, 1);
    for copy in 0..2 {
        let bytes = disk.files().remove(&path(copy, "5.ckp")).unwrap();
        disk.put(&path(copy, "6.ckp"), bytes);
    }
    // There may have been a commit 6.
    let (opened, _) = read(&disk, &keys).unwrap();
    assert!(opened.lost);
    assert_eq!(opened.position.commit, 5);
    let found: Vec<_> = opened.findings.iter().map(|f| f.what).collect();
    assert_eq!(found, [What::Damaged("it has another number"); 2]);
    let steps = disk.steps();
    assert!(matches!(
        open(&disk, &keys),
        Err(Error::Lost { after: 5, .. })
    ));
    assert_eq!(disk.steps(), steps);
}
