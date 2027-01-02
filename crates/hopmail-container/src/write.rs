//! Writing a file, once.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

use aws_lc_rs::digest::{Context, SHA256, digest};
use hopmail_core::secret::{SecretVec, Zeroizing};

use crate::compress::compress;
use crate::durable::{self, Existing};
use crate::error::{Error, Result};
use crate::header::Header;
use crate::key::Key;
use crate::layout::Layout;
use crate::metadata::{About, Encoding, Metadata};
use crate::read::{LENGTH_LEN, MAX_METADATA, Place, Reader};
use crate::seal::Sealer;

/// What was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// The file's key commitment. With its id, it names this file and no other (JRN.7).
    pub commitment: [u8; 32],
    /// The file's size in bytes.
    pub size: u64,
}

/// Writes `body` to a new file at `path`, sealed under `key`.
///
/// When this returns, the file is durable, and has been read back, decompressed and compared with
/// `body` (STO.1, BEN.2). A file already there is never replaced. Blocks until the disk is done.
pub fn write(path: &Path, about: &About, body: &[u8], key: &Key) -> Result<Written> {
    write_over(path, about, body, key, Existing::Keep)
}

/// [`write()`], with a say in what happens to a file already there.
pub(crate) fn write_over(
    path: &Path,
    about: &About,
    body: &[u8],
    key: &Key,
    existing: Existing,
) -> Result<Written> {
    durable::write(path, existing, |file: &File| {
        let (header, sealer) = Header::create(about.kind.purpose(), key)?;
        let mut out = BufWriter::new(file);
        let written = seal(&mut out, about, body, &header, sealer)?;
        out.flush()?;
        drop(out);
        let place = Place {
            purpose: header.purpose(),
            account: about.account,
            file: Some(about.file),
        };
        if *Reader::open(file, key, &place)?.body()? != *body {
            return Err(Error::Damaged("what was written doesn't read back"));
        }
        Ok(written)
    })
}

/// Writes the bytes of a whole file to `out`.
pub(crate) fn seal(
    out: &mut impl Write,
    about: &About,
    body: &[u8],
    header: &Header,
    mut sealer: Sealer,
) -> Result<Written> {
    let compressed = if about.kind.holds_keys() {
        // zstd's working memory isn't zeroed (KEY.6).
        None
    } else {
        compress(body)?
    };
    let stored = compressed.as_ref().map_or(body, |c| c.as_slice());
    let mut hash = [0; 32];
    hash.copy_from_slice(digest(&SHA256, body).as_ref());
    let metadata = Metadata {
        about: about.clone(),
        encoding: if compressed.is_some() {
            Encoding::Zstd
        } else {
            Encoding::AsIs
        },
        stored: stored.len() as u64,
        original: body.len() as u64,
        hash,
    }
    .encode()?;
    if metadata.len() > MAX_METADATA {
        return Err(Error::TooLarge("the metadata"));
    }
    let length = u32::try_from(metadata.len()).map_err(|_| Error::TooLarge("the metadata"))?;
    let mut head = SecretVec::with_capacity(LENGTH_LEN + metadata.len());
    head.extend_from_slice(&length.to_be_bytes());
    head.extend_from_slice(&metadata);

    let layout = Layout::of_content((head.len() + stored.len()) as u64)?;
    let mut out = Hashed {
        out,
        hash: Context::new(&SHA256),
    };
    out.write(&header.to_bytes())?;
    let mut segment = Zeroizing::new(vec![0; layout.len_of(0)]);
    let (mut head, mut stored) = (&head[..], stored);
    for i in 0..layout.segments {
        let plain = &mut segment[..layout.len_of(i)];
        let mut at = 0;
        for piece in [&mut head, &mut stored] {
            let (now, later) = piece.split_at(piece.len().min(plain.len() - at));
            plain[at..at + now.len()].copy_from_slice(now);
            at += now.len();
            *piece = later;
        }
        plain[at..].fill(0);
        let tag = sealer.seal(layout.is_last(i), &[], plain)?;
        out.write(plain)?;
        out.write(&tag)?;
    }
    let trailer = out.hash.finish();
    out.out.write_all(trailer.as_ref())?;
    Ok(Written {
        commitment: header.commitment(),
        size: layout.file(),
    })
}

/// Hashes what it passes on.
struct Hashed<W> {
    out: W,
    hash: Context,
}

impl<W: Write> Hashed<W> {
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.hash.update(bytes);
        Ok(self.out.write_all(bytes)?)
    }
}
