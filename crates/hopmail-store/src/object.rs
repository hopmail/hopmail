//! Sealed objects: files that are written once and never change (STO.1).

use std::fs::File;
use std::io::{self, ErrorKind};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use hopmail_container::{
    About, Edge, Envelope, Error as Sealed, Header, Keyring, Kind, Place, Purpose, Reader,
    is_temporary, write,
};
use hopmail_core::disk::available;
use hopmail_model::{
    AccountId, Address, ByteRange, DeliveryFacts, EdgeName, Error, ObjectId, Plaintext, Result,
    Time,
};

use crate::error;

/// Names one file's contents and no other's (JRN.7).
pub(crate) type Commitment = [u8; 32];

/// Space that's left for the journals: with none, mail couldn't even be removed.
pub(crate) const SPARE: u64 = 64 << 20;

const WHAT: &str = "an object";

/// One account's objects.
pub(crate) struct Files {
    account: AccountId,
    /// The account's directory.
    dir: PathBuf,
    keys: Keyring,
    /// What a test says is left on the volume, however much there is.
    #[cfg(test)]
    pub left: std::sync::OnceLock<u64>,
}

impl Files {
    pub fn new(account: AccountId, dir: PathBuf, keys: Keyring) -> Self {
        Self {
            account,
            dir,
            keys,
            #[cfg(test)]
            left: std::sync::OnceLock::new(),
        }
    }

    /// Bytes that can still be written.
    fn left(&self) -> io::Result<u64> {
        #[cfg(test)]
        if let Some(left) = self.left.get() {
            return Ok(*left);
        }
        available(&self.dir)
    }

    fn path(&self, id: ObjectId) -> PathBuf {
        let name = id.to_string();
        // The id's first byte.
        self.dir.join("objects").join(&name[..2]).join(name)
    }

    /// Seals `bytes` as a new object. It's durable when this returns, and nothing until a commit
    /// names it.
    pub fn write(&self, bytes: &[u8], time: Time, edge: Edge) -> Result<(ObjectId, Commitment)> {
        let space = self.left().map_err(|e| error::io(&e, WHAT))?;
        if space < SPARE.saturating_add(bytes.len() as u64) {
            return Err(error::io(&ErrorKind::StorageFull.into(), WHAT));
        }
        let account = self.account.to_bytes();
        let key = self.keys.current(account).ok_or(Error::Unavailable)?;
        let id = ObjectId::random();
        let mut about = About::new(id.to_bytes(), account, Kind::Message, time.0);
        about.edge = edge;
        let written = write(&self.path(id), &about, bytes, key.as_ref());
        let written = written.map_err(|e| error::sealed(&e, WHAT))?;
        Ok((id, written.commitment))
    }

    fn open(&self, id: ObjectId, commitment: &Commitment) -> Result<Reader<File>, Sealed> {
        let file = File::open(self.path(id))?;
        let mut header = [0; Header::LEN];
        file.read_exact_at(&mut header, 0).map_err(cut)?;
        let key = self.keys.get(Header::parse(&header)?.key_id());
        let place = Place {
            purpose: Purpose::Object,
            account: self.account.to_bytes(),
            file: Some(id.to_bytes()),
        };
        let reader = Reader::open(file, key.ok_or(Sealed::OtherKey)?.as_ref(), &place)?;
        if reader.header().commitment() != *commitment {
            return Err(Sealed::Misplaced("the journal names another file"));
        }
        Ok(reader)
    }

    /// The bytes of an object in `range`, each of them verified (STO.3).
    pub fn read(
        &self,
        id: ObjectId,
        commitment: &Commitment,
        range: ByteRange,
    ) -> Result<Plaintext> {
        let read = || {
            let mut reader = self.open(id, commitment)?;
            if range == ByteRange::WHOLE {
                reader.body()
            } else {
                reader.range(range.start, range.len)
            }
        };
        match read() {
            Ok(bytes) => Ok(bytes.into()),
            Err(e) => Err(error::sealed(&e, WHAT)),
        }
    }

    /// What the edge said, as far as it's kept beside the message. The rest is given.
    pub fn facts(
        &self,
        id: ObjectId,
        commitment: &Commitment,
        edge: EdgeName,
        internationalized: bool,
    ) -> Result<DeliveryFacts> {
        let reader = self.open(id, commitment);
        let reader = reader.map_err(|e| error::sealed(&e, WHAT))?;
        let said = &reader.metadata().about.edge;
        let envelope = said.envelope.as_ref().ok_or(Error::Damaged)?;
        let [recipient] = &envelope.recipients[..] else {
            return Err(Error::Damaged);
        };
        let address = |text: &str| text.parse::<Address>().map_err(|_| Error::Damaged);
        Ok(DeliveryFacts {
            edge,
            edge_id: said.id.clone(),
            sender: match envelope.sender.as_str() {
                "" => None,
                sender => Some(address(sender)?),
            },
            recipient: address(recipient)?,
            results: said.results.clone(),
            tls: said.tls.iter().cloned().collect(),
            internationalized,
        })
    }

    /// Deletes an object's file. One that's gone already is no error.
    pub fn delete(&self, id: ObjectId) -> Result<()> {
        remove(&self.path(id)).map_err(|e| error::io(&e, WHAT))
    }

    /// Every object there's a file for. Deletes what a crash left half written.
    pub fn list(&self) -> io::Result<Vec<ObjectId>> {
        let mut found = Vec::new();
        for shelf in read_dir(&self.dir.join("objects"))? {
            for path in read_dir(&shelf)? {
                let Some(name) = path.file_name() else {
                    continue;
                };
                if is_temporary(name) {
                    std::fs::remove_file(&path)?;
                    continue;
                }
                let id = name.to_str().and_then(|name| name.parse().ok());
                found.extend(id.filter(|&id| self.path(id) == path));
            }
        }
        Ok(found)
    }
}

/// What the metadata keeps of what an edge said. Its name and whether the message was marked as
/// internationalized are in the journal.
pub(crate) fn said(facts: &DeliveryFacts) -> Edge {
    let text = |address: &Address| address.as_str().to_owned();
    let mut edge = Edge::default();
    edge.id.clone_from(&facts.edge_id);
    edge.envelope = Some(Envelope {
        sender: facts.sender.as_ref().map_or_default(text),
        recipients: vec![text(&facts.recipient)],
    });
    edge.results.clone_from(&facts.results);
    edge.tls = facts.tls.clone().into_iter().collect();
    edge
}

/// What's in a directory, or nothing if there's none.
fn read_dir(dir: &Path) -> io::Result<Vec<PathBuf>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    std::fs::read_dir(dir)?.map(|e| Ok(e?.path())).collect()
}

/// Deletes a file, durably. One that's gone already is no error.
pub(crate) fn remove(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        done => done?,
    }
    path.parent()
        .map_or(Ok(()), |dir| File::open(dir)?.sync_all())
}

fn cut(error: io::Error) -> Sealed {
    match error.kind() {
        ErrorKind::UnexpectedEof => Sealed::Damaged("cut short"),
        _ => error.into(),
    }
}
