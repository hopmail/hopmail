//! Small files that everything depends on, kept twice (KEY.4).

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use hopmail_core::crash;
use hopmail_core::secret::SecretVec;
use rustix::io::Errno;

use crate::durable::Existing;
use crate::error::{Error, Result};
use crate::key::{Key, SERVER, random_id};
use crate::metadata::{About, Kind, Metadata};
use crate::read::{Place, Reader};
use crate::write::write_over;

/// What a pair of copies holds: a [`Keyring`](crate::Keyring) or the [`RootKeys`](crate::RootKeys).
pub trait Contents: Sized {
    /// The key that seals and opens it.
    type Opener: AsRef<Key>;
    /// The type of its files.
    const KIND: Kind;
    /// The names of its two files.
    const NAMES: [&'static str; 2];

    /// Its CBOR, in files sealed under `key`.
    fn encode(&self, key: &Key) -> Result<SecretVec>;

    /// Reads that CBOR, and checks that it makes sense.
    fn decode(bytes: &[u8], key: &Key) -> Result<Self>;
}

/// Two files with the same contents, each sealed on its own, with a generation number that grows
/// with every change.
pub struct TwoCopies<T> {
    paths: [PathBuf; 2],
    contents: T,
    generation: u64,
    /// Whether a write failed, so that the copies may differ.
    stale: bool,
}

/// A copy that was rewritten from the other on opening.
#[derive(Debug)]
pub struct Restored {
    /// The copy.
    pub path: PathBuf,
    /// What was wrong with it.
    pub why: Why,
}

/// Why a copy was rewritten.
#[derive(Debug)]
pub enum Why {
    /// It wasn't there.
    Missing,
    /// It had an older generation: a crash came between writing the two.
    Older,
    /// It didn't verify. Worth an alert.
    Damaged(Error),
}

/// One copy that verifies.
struct Copy<'k, T> {
    contents: T,
    metadata: Metadata,
    key: &'k Key,
    body: SecretVec,
}

impl<T> Copy<'_, T> {
    fn generation(&self) -> u64 {
        self.metadata.about.generation.unwrap_or_default()
    }
}

impl<T: Contents> TwoCopies<T> {
    /// Writes both copies for the first time, in `dir`. Fails if either exists.
    pub fn create(dir: &Path, contents: T, key: &T::Opener, time: i64) -> Result<Self> {
        let paths = T::NAMES.map(|name| dir.join(name));
        for path in &paths {
            if path.try_exists()? {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
            }
        }
        store(&paths, &contents, FIRST, key, time, Existing::Keep)?;
        Ok(Self {
            paths,
            contents,
            generation: FIRST,
            stale: false,
        })
    }

    /// Opens the copies in `dir` with whichever of `keys` seals each.
    ///
    /// The highest generation that verifies wins. If the other copy isn't the same, it's rewritten
    /// before this returns, and the caller is told why. A copy that can't be opened but isn't damaged,
    /// such as one from a later version, is an error, and nothing is written.
    pub fn open(dir: &Path, keys: &[&T::Opener]) -> Result<(Self, Option<Restored>)> {
        let paths = T::NAMES.map(|name| dir.join(name));
        let (winner, other, why) = match paths.each_ref().map(|path| load::<T>(path, keys)) {
            [Ok(first), Ok(second)] => {
                let (a, b) = (first.generation(), second.generation());
                if a == b && *first.body != *second.body {
                    return Err(Error::Disagree);
                }
                let why = (a != b).then_some(Why::Older);
                if a >= b {
                    (first, 1, why)
                } else {
                    (second, 0, why)
                }
            }
            [Ok(good), Err(bad)] => (good, 1, Some(reason(bad)?)),
            [Err(bad), Ok(good)] => (good, 0, Some(reason(bad)?)),
            // The one that's there says more than the one that isn't.
            [Err(Error::Missing), Err(e)] | [Err(e), Err(_)] => return Err(e),
        };
        if why.is_some() {
            let mut about = winner.metadata.about.clone();
            about.file = random_id()?;
            write_over(
                &paths[other],
                &about,
                &winner.body,
                winner.key,
                Existing::Replace,
            )?;
        }
        let restored = why.map(|why| Restored {
            path: paths[other].clone(),
            why,
        });
        let opened = Self {
            generation: winner.generation(),
            contents: winner.contents,
            paths,
            stale: false,
        };
        Ok((opened, restored))
    }

    /// What they hold.
    pub fn contents(&self) -> &T {
        &self.contents
    }

    /// The generation both copies have.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Puts `contents` in both copies, sealed under `key`, which may be a new one. Both are durable
    /// when this returns.
    ///
    /// After an error, one copy may be new and the other old: nothing more can be written until
    /// they've been opened again.
    pub fn replace(&mut self, contents: T, key: &T::Opener, time: i64) -> Result<()> {
        if self.stale {
            return Err(Error::Stale);
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::TooLarge("the generation"))?;
        self.stale = true;
        store(
            &self.paths,
            &contents,
            generation,
            key,
            time,
            Existing::Replace,
        )?;
        self.stale = false;
        self.generation = generation;
        self.contents = contents;
        Ok(())
    }
}

const FIRST: u64 = 1;

/// Writes both copies, each durable before the next.
fn store<T: Contents>(
    paths: &[PathBuf; 2],
    contents: &T,
    generation: u64,
    key: &T::Opener,
    time: i64,
    existing: Existing,
) -> Result<()> {
    let key = key.as_ref();
    let body = contents.encode(key)?;
    for path in paths {
        let mut about = About::new(random_id()?, SERVER, T::KIND, time);
        about.generation = Some(generation);
        write_over(path, &about, &body, key, existing)?;
        crash::point("container.copy");
    }
    Ok(())
}

/// Opens one copy with whichever of `keys` seals it.
fn load<'k, T: Contents>(path: &Path, keys: &[&'k T::Opener]) -> Result<Copy<'k, T>> {
    let file = File::open(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => Error::Missing,
        _ => e.into(),
    })?;
    let place = Place {
        purpose: T::KIND.purpose(),
        account: SERVER,
        file: None,
    };
    for &key in keys {
        let key = key.as_ref();
        let reader = match Reader::open(&file, key, &place) {
            Err(Error::OtherKey) => continue,
            opened => opened?,
        };
        let body = reader.body()?;
        return Ok(Copy {
            contents: T::decode(&body, key)?,
            metadata: reader.metadata().clone(),
            key,
            body,
        });
    }
    Err(Error::OtherKey)
}

/// What was wrong with a copy, if it's missing or damaged. Any other error is given back: the copy
/// may be sound and the newer one, so it isn't to be touched.
fn reason(error: Error) -> Result<Why> {
    match error {
        Error::Missing => Ok(Why::Missing),
        Error::NotAContainer | Error::Damaged(_) => Ok(Why::Damaged(error)),
        // The drive can't read back what it was given.
        Error::Io(ref e) if e.raw_os_error() == Some(Errno::IO.raw_os_error()) => {
            Ok(Why::Damaged(error))
        }
        other => Err(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_read_error_of_the_drive_is_damage() {
        let io = |e: Errno| reason(io::Error::from(e).into());
        assert!(matches!(io(Errno::IO), Ok(Why::Damaged(Error::Io(_)))));
        for other in [Errno::ACCESS, Errno::MFILE, Errno::NOMEM, Errno::STALE] {
            assert!(matches!(io(other), Err(Error::Io(_))), "{other}");
        }
    }
}
