//! Where a journal's files are, and how their two copies are read.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use hopmail_container::{AccountKey, Error as Sealed, Header, Id, Keyring, Purpose};
use rustix::io::Errno;

use crate::disk::Disk;
use crate::error::{Error, Result};

/// Where an account's journal is, and whose it is.
#[derive(Clone, Debug)]
pub struct Place {
    /// The account's directory, which holds `journal` and `journal.2`.
    pub dir: PathBuf,
    /// The account.
    pub account: Id,
}

/// The two directories of copies. The first is always written, and durable, before the second.
pub(crate) const COPIES: [&str; 2] = ["journal", "journal.2"];

impl Place {
    pub(crate) fn copies(&self) -> [PathBuf; 2] {
        COPIES.map(|name| self.dir.join(name))
    }
}

pub(crate) fn segment_name(number: u64) -> String {
    format!("{number}.seg")
}

pub(crate) fn checkpoint_name(commit: u64) -> String {
    format!("{commit}.ckp")
}

/// The files in one copy.
#[derive(Debug, Default)]
pub(crate) struct Names {
    pub segments: BTreeSet<u64>,
    pub checkpoints: BTreeSet<u64>,
}

impl Names {
    /// Those in `dir`. A directory that isn't there has none.
    pub fn in_dir(disk: &dyn Disk, dir: &Path) -> io::Result<Self> {
        let names = match disk.list(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            names => names?,
        };
        let mut found = Self::default();
        for name in names.iter().filter_map(|name| name.to_str()) {
            let Some((stem, kind)) = name.split_once('.') else {
                continue;
            };
            // Only as it's written here: `01.seg` isn't one.
            let Some(number) = stem.parse().ok().filter(|n: &u64| n.to_string() == stem) else {
                continue;
            };
            match kind {
                "seg" => found.segments.insert(number),
                "ckp" => found.checkpoints.insert(number),
                _ => false,
            };
        }
        Ok(found)
    }

    /// Those in both copies of `dirs`. The second is listed first: what it has, the first had before
    /// it, even while a writer is at work.
    pub fn of_both(disk: &dyn Disk, dirs: &[PathBuf; 2]) -> io::Result<[Self; 2]> {
        let second = Self::in_dir(disk, &dirs[1])?;
        Ok([Self::in_dir(disk, &dirs[0])?, second])
    }
}

/// Why a copy of a file can't be used.
#[derive(Debug)]
pub(crate) enum Fault {
    /// It isn't what was written there, for this reason.
    Damage(&'static str),
    /// It may be sound: nothing may be written over it, or in spite of it.
    Other(Error),
}

/// What's wrong with a copy that isn't there.
pub(crate) const MISSING: &str = "it's missing";

impl From<Sealed> for Fault {
    fn from(error: Sealed) -> Self {
        match error {
            Sealed::NotAContainer => Self::Damage("it isn't a container"),
            Sealed::Damaged(why) | Sealed::Misplaced(why) => Self::Damage(why),
            Sealed::Io(e) => e.into(),
            other => Self::Other(other.into()),
        }
    }
}

impl From<io::Error> for Fault {
    fn from(error: io::Error) -> Self {
        if error.kind() == io::ErrorKind::NotFound {
            Self::Damage(MISSING)
        } else if error.raw_os_error() == Some(Errno::IO.raw_os_error()) {
            Self::Damage("the drive can't read it")
        } else {
            Self::Other(error.into())
        }
    }
}

/// Reads the first `most` bytes of both copies of a file, the second first: what it has, the first
/// had before it.
pub(crate) fn read_both(
    disk: &dyn Disk,
    dirs: &[PathBuf; 2],
    name: &str,
    most: u64,
) -> Result<[std::result::Result<Vec<u8>, &'static str>; 2]> {
    let read = |dir: &PathBuf| match disk.read(&dir.join(name), most).map_err(Fault::from) {
        Ok(bytes) => Ok(Ok(bytes)),
        Err(Fault::Damage(why)) => Ok(Err(why)),
        Err(Fault::Other(e)) => Err(e),
    };
    let second = read(&dirs[1])?;
    Ok([read(&dirs[0])?, second])
}

/// The header that `bytes` start with, and the key it names, if it's one of `account`'s.
pub(crate) fn header<'k>(
    bytes: &[u8],
    purpose: Purpose,
    account: Id,
    keys: &'k Keyring,
) -> std::result::Result<(Header, &'k AccountKey), Fault> {
    let header = Header::parse(bytes)?;
    if header.purpose() != purpose {
        return Err(Fault::Damage("it has another purpose"));
    }
    let key = keys.get(header.key_id()).ok_or(Sealed::OtherKey)?;
    if key.account() != account {
        return Err(Fault::Damage("it belongs to another account"));
    }
    Ok((header, key))
}

/// Whether two copies go on alike after their headers, for at least a tag's worth. They're then the
/// same file, and a header that differs is damaged, whatever it seems to say.
pub(crate) fn same_inside(a: &[u8], b: &[u8]) -> bool {
    const START: std::ops::Range<usize> = Header::LEN..Header::LEN + 64;
    a.get(START).is_some_and(|a| Some(a) == b.get(START))
}

/// How many bytes two files have in common from the start.
pub(crate) fn common(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(a, b)| a == b).count()
}
