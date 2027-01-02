//! Writing a file so that it's there whole, or not at all (STO.1).

use std::ffi::OsStr;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use hopmail_core::crash;
use rustix::fs::{CWD, RenameFlags, renameat_with};
use rustix::io::Errno;

use crate::error::Result;
use crate::key::random_id;

const TEMPORARY: &str = ".tmp-";

/// Whether a file's name is that of one still being written. One found at start is what a crash
/// left, and can be deleted.
pub fn is_temporary(name: &OsStr) -> bool {
    name.as_encoded_bytes().starts_with(TEMPORARY.as_bytes())
}

/// What to do about a file that's already there.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Existing {
    /// Fail, and leave it as it is.
    Keep,
    /// Put the new one in its place, in one step.
    Replace,
}

/// Writes `path` under a temporary name with `fill`, and gives it its own once it's durable.
/// Directories on the way are made, and are as durable as the file.
///
/// After an error the file may be there under its name, but may not survive a crash.
pub(crate) fn write<T>(
    path: &Path,
    existing: Existing,
    fill: impl FnOnce(&File) -> Result<T>,
) -> Result<T> {
    let dir = parent(path);
    make_dirs(dir)?;
    let temporary = Temporary::new(dir)?;
    let filled = fill(&temporary.file)?;
    crash::point("container.written");
    temporary.file.sync_all()?;
    crash::point("container.synced");
    temporary.rename(path, existing)?;
    crash::point("container.renamed");
    sync_dir(dir)?;
    crash::point("container.durable");
    Ok(filled)
}

/// A file under a temporary name, deleted unless it's renamed.
struct Temporary {
    path: PathBuf,
    file: File,
    renamed: bool,
}

impl Temporary {
    fn new(dir: &Path) -> io::Result<Self> {
        let id = u128::from_be_bytes(random_id()?);
        let path = dir.join(format!("{TEMPORARY}{id:032x}"));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Ok(Self {
            path,
            file,
            renamed: false,
        })
    }

    fn rename(mut self, to: &Path, existing: Existing) -> io::Result<()> {
        match existing {
            Existing::Replace => std::fs::rename(&self.path, to)?,
            Existing::Keep => rename_new(&self.path, to)?,
        }
        self.renamed = true;
        Ok(())
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if !self.renamed {
            // Best effort: one that stays is known by its name.
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Renames without replacing anything.
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    match renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE) {
        // A filesystem that can't do it in one step. Names are random, so nobody races for one.
        Err(Errno::INVAL | Errno::NOSYS | Errno::NOTSUP) => {
            if to.symlink_metadata().is_ok() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            std::fs::rename(from, to)
        }
        done => Ok(done?),
    }
}

/// Makes `dir` and every directory missing above it, each durable before the next.
///
/// One at a time: whoever finds a directory here finds one whose maker has synced it.
fn make_dirs(dir: &Path) -> io::Result<()> {
    static MAKING: Mutex<()> = Mutex::new(());
    fn make(dir: &Path) -> io::Result<()> {
        if dir.is_dir() {
            return Ok(());
        }
        let above = parent(dir);
        make(above)?;
        DirBuilder::new().mode(0o700).create(dir)?;
        sync_dir(above).inspect_err(|_| {
            // Or the next to look would take it for durable.
            let _ = std::fs::remove_dir(dir);
        })
    }
    let _one = MAKING.lock().unwrap_or_else(PoisonError::into_inner);
    make(dir)
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        // `/` has none, and a bare name's is empty.
        Some(_) => Path::new("."),
        None => path,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::Error;

    fn put(path: &Path, existing: Existing, bytes: &[u8]) -> Result<()> {
        write(path, existing, |mut f| Ok(f.write_all(bytes)?))
    }

    fn names(dir: &Path) -> Vec<String> {
        let entries = std::fs::read_dir(dir).unwrap();
        entries
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    #[test]
    fn a_file_and_its_directories_are_private_and_nothing_else_is_left() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a/b/file");
        put(&path, Existing::Keep, b"x").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"x");
        assert_eq!(names(path.parent().unwrap()), ["file"]);
        let mode = |p: &Path| p.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir.path().join("a")), 0o700);
        assert_eq!(mode(&dir.path().join("a/b")), 0o700);
    }

    #[test]
    fn a_file_is_never_replaced_unless_asked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        put(&path, Existing::Keep, b"old").unwrap();
        let again = put(&path, Existing::Keep, b"new");
        assert!(matches!(again, Err(Error::Io(e)) if e.kind() == io::ErrorKind::AlreadyExists));
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        put(&path, Existing::Replace, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(names(dir.path()), ["file"]);
    }

    #[test]
    fn a_failed_write_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        let failed: Result<()> = write(&path, Existing::Keep, |_| {
            let name = names(dir.path()).remove(0);
            assert!(is_temporary(name.as_ref()));
            Err(Error::Spent)
        });
        assert!(failed.is_err());
        assert_eq!(names(dir.path()).len(), 0);
        assert!(!is_temporary("file".as_ref()));
    }
}
