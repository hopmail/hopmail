//! A disk that forgets what wasn't synced, and fails when told to.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use hopmail_container::{About, Key};
use rustix::io::Errno;

use crate::disk::{Disk, Existing, Log};
use crate::error::Result;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Node {
    Dir,
    File(usize),
}

#[derive(Clone, Default)]
struct Inode {
    bytes: Vec<u8>,
    /// How many of them are on the platter.
    durable: usize,
    /// Whether a sync failed. Later ones succeed and write nothing, as on Linux.
    failed: bool,
    /// What reading it fails with, if it does.
    unreadable: Option<Errno>,
}

#[derive(Clone, Default)]
struct State {
    nodes: BTreeMap<PathBuf, Node>,
    durable: BTreeMap<PathBuf, Node>,
    inodes: Vec<Inode>,
    /// Writes, syncs, renames and the like so far.
    steps: usize,
    crash_at: Option<usize>,
    fail_at: Option<usize>,
    crashed: bool,
}

/// What's left of unsynced writes when the power goes.
#[derive(Clone, Copy, Debug)]
pub enum Left {
    Nothing,
    Everything,
    /// Some of each, with garbage in between.
    Some(u64),
}

#[derive(Clone, Default)]
pub struct Sim(Arc<Mutex<State>>);

fn random(seed: &mut u64) -> usize {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    usize::try_from(*seed >> 33).unwrap()
}

impl Sim {
    /// A disk with one directory.
    pub fn new(dir: &Path) -> Self {
        let sim = Self::default();
        let mut state = sim.state();
        state.nodes.insert(dir.into(), Node::Dir);
        state.durable = state.nodes.clone();
        drop(state);
        sim
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    /// Another disk with the same on it.
    pub fn copy(&self) -> Self {
        Self(Arc::new(Mutex::new(self.state().clone())))
    }

    pub fn steps(&self) -> usize {
        self.state().steps
    }

    /// Crashes half-way through a step, counted from now.
    pub fn crash_at(&self, step: usize) {
        let mut state = self.state();
        state.crash_at = Some(state.steps + step);
    }

    /// Fails half-way through a step, once.
    pub fn fail_at(&self, step: usize) {
        let mut state = self.state();
        state.fail_at = Some(state.steps + step);
    }

    pub fn crashed(&self) -> bool {
        self.state().crashed
    }

    /// The process was killed, and the next one starts: nothing written is gone.
    pub fn restart(&self) {
        let mut state = self.state();
        state.crashed = false;
        state.crash_at = None;
        state.fail_at = None;
    }

    /// The power went, and is back.
    pub fn power_cycle(&self, left: Left) {
        self.restart();
        let state = &mut *self.state();
        let mut seed = match left {
            Left::Some(seed) => seed | 1,
            _ => 1,
        };
        let mut keep = |left| match left {
            Left::Nothing => false,
            Left::Everything => true,
            Left::Some(_) => random(&mut seed) % 2 == 0,
        };
        let paths: BTreeSet<_> = state.nodes.keys().chain(state.durable.keys()).collect();
        let mut after = BTreeMap::new();
        for path in paths {
            let nodes = if keep(left) {
                &state.nodes
            } else {
                &state.durable
            };
            // In a directory that isn't there, nothing is.
            let above = path.parent().is_none_or(|p| after.contains_key(p));
            let top = !state.nodes.contains_key(path.parent().unwrap());
            if let Some(&node) = nodes.get(path)
                && (above || top)
            {
                after.insert(path.clone(), node);
            }
        }
        state.nodes = after;
        state.durable = state.nodes.clone();
        for inode in &mut state.inodes {
            let unsynced = inode.bytes.len() - inode.durable;
            match left {
                Left::Nothing => inode.bytes.truncate(inode.durable),
                Left::Everything => {}
                Left::Some(_) if unsynced > 0 => {
                    let more = random(&mut seed) % (unsynced + 1);
                    inode.bytes.truncate(inode.durable + more);
                    if more > 0 && random(&mut seed) % 2 == 0 {
                        // A page that never got there.
                        let from = inode.durable + random(&mut seed) % more;
                        let to = (from + 100).min(inode.bytes.len());
                        inode.bytes[from..to].fill(0);
                    }
                }
                Left::Some(_) => {}
            }
            inode.durable = inode.bytes.len();
            inode.failed = false;
        }
    }

    pub fn files(&self) -> BTreeMap<PathBuf, Vec<u8>> {
        let state = self.state();
        let files = state.nodes.iter().filter_map(|(path, node)| match node {
            Node::File(i) => Some((path.clone(), state.inodes[*i].bytes.clone())),
            Node::Dir => None,
        });
        files.collect()
    }

    /// Puts a file there, or changes one, as nothing that's tested does.
    pub fn put(&self, path: &Path, bytes: Vec<u8>) {
        let mut state = self.state();
        let inode = state.inodes.len();
        state.inodes.push(Inode {
            durable: bytes.len(),
            bytes,
            ..Inode::default()
        });
        state.nodes.insert(path.into(), Node::File(inode));
        state.durable.insert(path.into(), Node::File(inode));
    }

    /// Makes reading a file fail from now on. One put in its place can be read.
    pub fn fail_reading(&self, path: &Path, error: Errno) {
        let mut state = self.state();
        let inode = state.file(path).unwrap();
        state.inodes[inode].unreadable = Some(error);
    }

    pub fn delete(&self, path: &Path) {
        let mut state = self.state();
        state.nodes.retain(|p, _| !p.starts_with(path));
        state.durable.retain(|p, _| !p.starts_with(path));
    }
}

impl State {
    /// Counts a step. `Err` if it's to go wrong half-way, or there's no process any more.
    fn step(&mut self) -> io::Result<()> {
        let now = self.steps;
        if self.crashed {
            return Err(io::Error::other("crashed"));
        }
        self.steps += 1;
        if self.crash_at == Some(now) {
            self.crashed = true;
            return Err(io::Error::other("crashed"));
        }
        if self.fail_at == Some(now) {
            return Err(io::ErrorKind::StorageFull.into());
        }
        Ok(())
    }

    fn file(&self, path: &Path) -> io::Result<usize> {
        match self.nodes.get(path) {
            Some(Node::File(inode)) => Ok(*inode),
            _ => Err(io::ErrorKind::NotFound.into()),
        }
    }

    fn sync(&mut self, inode: usize) -> io::Result<()> {
        let stepped = self.step();
        let crashed = self.crashed;
        let inode = &mut self.inodes[inode];
        if crashed {
            return stepped;
        }
        if stepped.is_err() {
            inode.failed = true;
        } else if !inode.failed {
            inode.durable = inode.bytes.len();
        }
        stepped
    }
}

impl Disk for Sim {
    fn list(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        let state = self.state();
        if state.nodes.get(dir) != Some(&Node::Dir) {
            return Err(io::ErrorKind::NotFound.into());
        }
        let inside = state.nodes.keys().filter(|p| p.parent() == Some(dir));
        Ok(inside.map(|p| p.file_name().unwrap().into()).collect())
    }

    fn read(&self, path: &Path, most: u64) -> io::Result<Vec<u8>> {
        let state = self.state();
        let inode = &state.inodes[state.file(path)?];
        if let Some(error) = inode.unreadable {
            return Err(error.into());
        }
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        Ok(inode.bytes[..inode.bytes.len().min(most)].to_vec())
    }

    fn create_dir(&self, dir: &Path) -> io::Result<()> {
        let mut state = self.state();
        if state.nodes.contains_key(dir) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state.step()?;
        assert!(state.nodes.contains_key(dir.parent().unwrap()));
        state.nodes.insert(dir.into(), Node::Dir);
        Ok(())
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        let state = &mut *self.state();
        state.step()?;
        let inside = |p: &Path| p.parent() == Some(dir);
        state.durable.retain(|p, _| !inside(p));
        let now = state.nodes.iter().filter(|(p, _)| inside(p));
        state.durable.extend(now.map(|(p, n)| (p.clone(), *n)));
        Ok(())
    }

    fn create(&self, path: &Path) -> io::Result<Box<dyn Log>> {
        let mut state = self.state();
        state.step()?;
        assert!(state.nodes.contains_key(path.parent().unwrap()));
        assert!(!state.nodes.contains_key(path));
        let inode = state.inodes.len();
        state.inodes.push(Inode::default());
        state.nodes.insert(path.into(), Node::File(inode));
        Ok(Box::new(Open(self.clone(), inode)))
    }

    fn sync(&self, path: &Path) -> io::Result<()> {
        let mut state = self.state();
        let inode = state.file(path)?;
        state.sync(inode)
    }

    fn rename(&self, from: &Path, to: &Path, existing: Existing) -> io::Result<()> {
        let mut state = self.state();
        state.step()?;
        let inode = state.file(from)?;
        if existing == Existing::Keep && state.nodes.contains_key(to) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state.nodes.remove(from);
        state.nodes.insert(to.into(), Node::File(inode));
        Ok(())
    }

    fn remove(&self, path: &Path) -> io::Result<()> {
        let mut state = self.state();
        state.step()?;
        state.file(path)?;
        state.nodes.remove(path);
        Ok(())
    }

    fn seal(&self, path: &Path, about: &About, body: &[u8], key: &Key) -> Result<()> {
        // The container only writes real files. Its bytes then go through the steps it took.
        let real = tempfile::tempdir()?;
        hopmail_container::write(&real.path().join("file"), about, body, key)?;
        let bytes = std::fs::read(real.path().join("file"))?;
        let dir = path.parent().unwrap();
        let temporary = dir.join(format!(".tmp-{}", self.steps()));
        let mut file = self.create(&temporary)?;
        file.append(&bytes)?;
        file.sync()?;
        self.rename(&temporary, path, Existing::Keep)?;
        self.sync_dir(dir)?;
        Ok(())
    }
}

struct Open(Sim, usize);

impl Log for Open {
    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        let mut state = self.0.state();
        let stepped = state.step();
        let bytes = match &stepped {
            Ok(()) => bytes,
            Err(_) => &bytes[..bytes.len() / 2],
        };
        state.inodes[self.1].bytes.extend_from_slice(bytes);
        stepped
    }

    fn sync(&mut self) -> io::Result<()> {
        self.0.state().sync(self.1)
    }
}
