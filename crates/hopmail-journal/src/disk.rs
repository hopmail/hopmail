//! The filesystem, as much of it as a journal needs. Tests put one that fails in its place.

use std::ffi::OsString;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::Path;

use hopmail_container::{About, Key, random_id};
use hopmail_core::crash;
use rustix::fs::{CWD, RenameFlags, renameat_with};
use rustix::io::Errno;

use crate::error::Result;

pub(crate) trait Disk: Send + Sync {
    fn list(&self, dir: &Path) -> io::Result<Vec<OsString>>;
    /// The first `most` bytes of a file, or all if it has fewer.
    fn read(&self, path: &Path, most: u64) -> io::Result<Vec<u8>>;
    fn create_dir(&self, dir: &Path) -> io::Result<()>;
    fn sync_dir(&self, dir: &Path) -> io::Result<()>;
    /// A new, empty file to write to.
    fn create(&self, path: &Path) -> io::Result<Box<dyn Log>>;
    /// Syncs what any process wrote to a file.
    fn sync(&self, path: &Path) -> io::Result<()>;
    fn rename(&self, from: &Path, to: &Path, existing: Existing) -> io::Result<()>;
    fn remove(&self, path: &Path) -> io::Result<()>;
    /// Writes a whole container, durably.
    fn seal(&self, path: &Path, about: &About, body: &[u8], key: &Key) -> Result<()>;
}

/// As many bytes as a file has.
pub(crate) const WHOLE: u64 = u64::MAX;

/// A file that only grows.
pub(crate) trait Log: Send {
    fn append(&mut self, bytes: &[u8]) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
}

/// What a rename does about a file that's already there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Existing {
    Keep,
    Replace,
}

/// The crash points of writing a whole file: written, synced, renamed, and durable.
pub(crate) type Points = [&'static str; 4];

/// Writes a file that's there whole, or not at all (STO.1), and can be added to afterwards.
pub(crate) fn write_whole(
    disk: &dyn Disk,
    dir: &Path,
    name: &str,
    bytes: &[u8],
    existing: Existing,
    points: &Points,
) -> io::Result<Box<dyn Log>> {
    let id = u128::from_be_bytes(random_id()?);
    let temporary = dir.join(format!(".tmp-{id:032x}"));
    let mut file = disk.create(&temporary)?;
    let written = (|| {
        file.append(bytes)?;
        crash::point(points[0]);
        file.sync()?;
        crash::point(points[1]);
        disk.rename(&temporary, &dir.join(name), existing)
    })();
    if let Err(e) = written {
        // Best effort: one that stays is known by its name.
        let _ = disk.remove(&temporary);
        return Err(e);
    }
    crash::point(points[2]);
    disk.sync_dir(dir)?;
    crash::point(points[3]);
    Ok(file)
}

/// The real one.
pub(crate) struct Filesystem;

impl Disk for Filesystem {
    fn list(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        std::fs::read_dir(dir)?
            .map(|entry| Ok(entry?.file_name()))
            .collect()
    }

    fn read(&self, path: &Path, most: u64) -> io::Result<Vec<u8>> {
        let file = File::open(path)?;
        let len = file.metadata()?.len().min(most);
        let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or_default());
        file.take(most).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    fn create_dir(&self, dir: &Path) -> io::Result<()> {
        DirBuilder::new().mode(0o700).create(dir)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        File::open(dir)?.sync_all()
    }

    fn create(&self, path: &Path) -> io::Result<Box<dyn Log>> {
        let file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        Ok(Box::new(file))
    }

    fn sync(&self, path: &Path) -> io::Result<()> {
        File::open(path)?.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path, existing: Existing) -> io::Result<()> {
        if existing == Existing::Replace {
            return std::fs::rename(from, to);
        }
        match renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE) {
            // A filesystem that can't do it in one step. Only one process writes here (UPG.1).
            Err(Errno::INVAL | Errno::NOSYS | Errno::NOTSUP) => {
                if to.symlink_metadata().is_ok() {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                std::fs::rename(from, to)
            }
            done => Ok(done?),
        }
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        std::fs::remove_file(path)
    }

    fn seal(&self, path: &Path, about: &About, body: &[u8], key: &Key) -> Result<()> {
        hopmail_container::write(path, about, body, key)?;
        Ok(())
    }
}

impl Log for File {
    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.write_all(bytes)
    }

    fn sync(&mut self) -> io::Result<()> {
        // The size is synced with the data, and nothing reads the times (STO.8).
        self.sync_data()
    }
}
