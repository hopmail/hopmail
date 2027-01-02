//! Checkpoints: a journal's whole state in one container.

use std::path::PathBuf;

use hopmail_container::{
    About, AccountKey, Checkpoint, Id, Keyring, Kind, Place, Purpose, Reader, random_id,
};
use hopmail_core::crash;

use crate::disk::{Disk, Existing, Points, WHOLE, write_whole};
use crate::error::{Error, Result};
use crate::files::{Fault, MISSING, checkpoint_name, header, read_both, same_inside};
use crate::format::{Base, CheckpointBody, encode_checkpoint};
use crate::record::Record;
use crate::report::{Position, What};

/// The crash point between the two copies. The container has those of the first.
pub(crate) const FIRST: &str = "journal.checkpoint.1.durable";
/// Those of the second copy.
pub(crate) const SECOND: Points = [
    "journal.checkpoint.2.written",
    "journal.checkpoint.2.synced",
    "journal.checkpoint.2.renamed",
    "journal.checkpoint.2.durable",
];

/// Where a checkpoint stands.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stand {
    pub position: Position,
    /// The oldest commit whose tombstones are all still there.
    pub oldest: u64,
    pub base: Base,
    /// When it was made.
    pub time: i64,
}

/// A checkpoint that verifies, in at least one copy.
pub(crate) struct Found {
    pub stand: Stand,
    body: CheckpointBody,
    bytes: Vec<u8>,
    /// What's wrong with each copy, if anything.
    pub copies: [Option<What>; 2],
}

pub(crate) enum Loaded {
    Found(Box<Found>),
    Unreadable([&'static str; 2]),
}

/// Writes one in both copies, the second byte for byte the first.
pub(crate) fn write(
    disk: &dyn Disk,
    dirs: &[PathBuf; 2],
    account: Id,
    key: &AccountKey,
    stand: &Stand,
    records: &[Record],
) -> Result<()> {
    let mut about = About::new(random_id()?, account, Kind::Checkpoint, stand.time);
    about.checkpoint = Some(Checkpoint {
        commit: stand.position.commit,
        chain: stand.position.chain,
        oldest: stand.oldest,
    });
    let body = encode_checkpoint(stand.base, records)?;
    let name = checkpoint_name(stand.position.commit);
    let first = dirs[0].join(&name);
    disk.seal(&first, &about, &body, key.as_ref())?;
    crash::point(FIRST);
    let bytes = disk.read(&first, WHOLE)?;
    write_whole(disk, &dirs[1], &name, &bytes, Existing::Keep, &SECOND)?;
    Ok(())
}

/// Reads both copies of the checkpoint at `commit`.
pub(crate) fn load(
    disk: &dyn Disk,
    dirs: &[PathBuf; 2],
    commit: u64,
    account: Id,
    keys: &Keyring,
) -> Result<Loaded> {
    let copies = read_both(disk, dirs, &checkpoint_name(commit), WHOLE)?;
    let opened = copies.each_ref().map(|copy| match copy {
        Ok(bytes) => open(bytes, commit, account, keys),
        Err(why) => Err(Fault::Damage(why)),
    });
    let alike = matches!(&copies, [Ok(a), Ok(b)] if same_inside(a, b));
    let sound = opened.iter().any(std::result::Result::is_ok);
    let mut why = [None; 2];
    let mut good = None;
    for (i, opened) in opened.into_iter().enumerate() {
        match opened {
            // The first wins: the second is only ever a copy of it.
            Ok(opened) => good = good.or(Some((i, opened))),
            Err(Fault::Damage(reason)) => why[i] = Some(reason),
            Err(Fault::Other(_)) if sound && alike => why[i] = Some("its header"),
            Err(Fault::Other(e)) => return Err(e),
        }
    }
    let Some((winner, (stand, body))) = good else {
        return Ok(Loaded::Unreadable(why.map(Option::unwrap_or_default)));
    };
    let differs = copies[0] != copies[1];
    let states = [0, 1].map(|i| match why[i] {
        // A crash can come between writing the two.
        Some(MISSING) if i == 1 => Some(What::Interrupted),
        Some(reason) => Some(What::Damaged(reason)),
        None if i != winner && differs => Some(What::Damaged("it differs from the other copy")),
        None => None,
    });
    let [first, second] = copies;
    Ok(Loaded::Found(Box::new(Found {
        stand,
        body,
        bytes: if winner == 0 { first } else { second }.unwrap_or_default(),
        copies: states,
    })))
}

fn open(
    bytes: &[u8],
    commit: u64,
    account: Id,
    keys: &Keyring,
) -> std::result::Result<(Stand, CheckpointBody), Fault> {
    let other = Fault::Other;
    let (_, key) = header(bytes, Purpose::Checkpoint, account, keys)?;
    let place = Place {
        purpose: Purpose::Checkpoint,
        account,
        file: None,
    };
    let reader = Reader::open(bytes, key.as_ref(), &place)?;
    let about = &reader.metadata().about;
    let stands = about
        .checkpoint
        .ok_or(Fault::Damage("it has no position"))?;
    if stands.commit != commit {
        return Err(Fault::Damage("it has another number"));
    }
    let body = CheckpointBody::decode(&reader.body()?).map_err(other)?;
    let base = body.base().map_err(other)?;
    if base.epoch != key.epoch() {
        return Err(other(Error::Malformed(
            "a checkpoint's epoch isn't its key's",
        )));
    }
    let stand = Stand {
        position: Position {
            commit,
            chain: stands.chain,
        },
        oldest: stands.oldest,
        base,
        time: about.time,
    };
    Ok((stand, body))
}

impl Found {
    pub fn records(&self) -> Result<Vec<Record>> {
        self.body.records()
    }

    /// Its bytes, as both copies should have them.
    pub fn truth(&self) -> &[u8] {
        &self.bytes
    }
}
