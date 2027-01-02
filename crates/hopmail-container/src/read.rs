//! Opening a file, and letting out only what has verified.

use std::io;
use std::ops::Range;

use aws_lc_rs::digest::{Context, SHA256, digest};
use hopmail_core::secret::{SecretVec, Zeroizing};

use crate::compress::Unpacker;
use crate::error::{Error, Result};
use crate::header::{Header, Purpose};
use crate::key::{Id, Key};
use crate::layout::{HEADER_LEN, Layout, SEGMENT, TRAILER_LEN};
use crate::metadata::Metadata;
use crate::seal::{Opener, TAG_LEN};
use crate::source::Source;

/// Most bytes of metadata. A thousand long recipients fit several times over.
pub(crate) const MAX_METADATA: usize = 1 << 20;
/// Bytes of the metadata's length.
pub(crate) const LENGTH_LEN: usize = 4;

/// What a reader expects a file to be, from where it found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    /// What such a file is for.
    pub purpose: Purpose,
    /// Whose it must be.
    pub account: Id,
    /// The id its name gives, if its name is one.
    pub file: Option<Id>,
}

/// An open file, whose metadata has verified.
pub struct Reader<S> {
    source: S,
    header: Header,
    opener: Opener,
    layout: Layout,
    metadata: Metadata,
    /// The plaintext of the first segments: as many as the metadata reaches into.
    head: SecretVec,
    /// How many those are.
    head_segments: u32,
    /// Where the body starts in the content.
    body_at: u64,
    /// The hash of the file so far, up to the end of `head`.
    hash: Context,
    /// Whether the last segment has verified, and so the file's length.
    ends: bool,
}

impl<S: Source> Reader<S> {
    /// Opens a file sealed under `key` and checks that it's the one that belongs in `place`.
    ///
    /// Reads no further than the metadata. That a file is whole shows only when
    /// [`body`](Self::body) has read all of it.
    pub fn open(source: S, key: &Key, place: &Place) -> Result<Self> {
        let size = source.size()?;
        let (header, header_bytes) = read_header(&source, size)?;
        let layout = Layout::of_file(size)?;
        let opener = header.opener(key)?;
        if header.purpose() != place.purpose {
            return Err(Error::Misplaced("it has another purpose"));
        }
        if header.purpose() == Purpose::Journal {
            return Err(Error::Invalid("a journal has frames, not segments"));
        }
        let mut hash = Context::new(&SHA256);
        hash.update(&header_bytes);

        let mut segments = Segments {
            source: &source,
            opener: &opener,
            layout,
            buffer: Zeroizing::default(),
        };
        let mut head = SecretVec::default();
        head.extend_from_slice(segments.open(0, Some(&mut hash))?);
        let mut head_segments = 1;
        let length = head
            .first_chunk::<LENGTH_LEN>()
            .ok_or(Error::Damaged("no metadata"))?;
        let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
        if length > MAX_METADATA {
            return Err(Error::TooLarge("the metadata"));
        }
        let body_at = LENGTH_LEN + length;
        if body_at as u64 > layout.content {
            return Err(Error::Damaged("the metadata is longer than the file"));
        }
        while head.len() < body_at {
            head.extend_from_slice(segments.open(head_segments, Some(&mut hash))?);
            head_segments += 1;
        }
        let metadata = Metadata::decode(&head[LENGTH_LEN..body_at])?;
        let about = &metadata.about;
        if about.kind.purpose() != place.purpose {
            return Err(Error::Misplaced("its type isn't one for its purpose"));
        }
        if about.account != place.account {
            return Err(Error::Misplaced("it belongs to another account"));
        }
        if place.file.is_some_and(|id| id != about.file) {
            return Err(Error::Misplaced("it has another id"));
        }
        let fits = (body_at as u64)
            .checked_add(metadata.stored)
            .filter(|&len| len <= layout.content)
            .is_some_and(|len| Layout::of_content(len).is_ok_and(|l| l == layout));
        if !fits {
            return Err(Error::Damaged("the body's size isn't the file's"));
        }
        Ok(Self {
            body_at: body_at as u64,
            ends: layout.segments == 1,
            source,
            header,
            opener,
            layout,
            metadata,
            head,
            head_segments,
            hash,
        })
    }

    /// The header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The metadata.
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// The whole body, after every check there is: each tag, the trailer, the padding, and the
    /// body's own hash (STO.9).
    pub fn body(&self) -> Result<SecretVec> {
        let m = &self.metadata;
        let mut unpack = Unpacker::new(m.encoding, m.stored, m.original, 0..m.original)?;
        let body = self.body_at..self.body_at + m.stored;
        let mut take = |at: u64, plain: &[u8]| {
            unpack.push(overlap(plain, at, &body))?;
            let padding = overlap(plain, at, &(body.end..self.layout.content));
            if padding.iter().any(|&b| b != 0) {
                return Err(Error::Damaged("the padding isn't zeros"));
            }
            Ok(())
        };
        take(0, &self.head)?;
        let mut hash = self.hash.clone();
        let mut segments = self.segments();
        for i in self.head_segments..self.layout.segments {
            take(start_of(i), segments.open(i, Some(&mut hash))?)?;
        }
        let mut trailer = [0; TRAILER_LEN];
        read(
            &self.source,
            &mut trailer,
            self.layout.file() - TRAILER_LEN as u64,
        )?;
        if hash.finish().as_ref() != trailer {
            return Err(TRAILER);
        }
        let whole = unpack.whole()?;
        if digest(&SHA256, &whole).as_ref() != m.hash {
            return Err(Error::Damaged("the body's hash doesn't match"));
        }
        Ok(whole)
    }

    /// `len` bytes of the body from `start` on, or as many as there are.
    ///
    /// Every byte has verified, and so has the file's length, but not the parts that weren't
    /// needed, the trailer or the body's own hash. A body stored as it is costs only the segments
    /// the range is in; a compressed one is decompressed from its start each time.
    pub fn range(&mut self, start: u64, len: u64) -> Result<SecretVec> {
        let m = &self.metadata;
        let end = start.saturating_add(len).min(m.original);
        if start >= end {
            return Ok(SecretVec::default());
        }
        let mut segments = self.segments();
        if !self.ends {
            segments.open(self.layout.segments - 1, None)?;
        }
        let mut unpack = Unpacker::new(m.encoding, m.stored, m.original, start..end)?;
        let needs = unpack.needs(m.stored);
        unpack.start_at(needs.start);
        let needs = self.body_at + needs.start..self.body_at + needs.end;
        unpack.push(overlap(&self.head, 0, &needs))?;
        let first = u32::try_from(needs.start / SEGMENT as u64).unwrap_or(u32::MAX);
        for i in first.max(self.head_segments)..self.layout.segments {
            if start_of(i) >= needs.end || unpack.satisfied() {
                break;
            }
            unpack.push(overlap(segments.open(i, None)?, start_of(i), &needs))?;
        }
        let part = unpack.part()?;
        self.ends = true;
        Ok(part)
    }

    fn segments(&self) -> Segments<'_, S> {
        Segments {
            source: &self.source,
            opener: &self.opener,
            layout: self.layout,
            buffer: Zeroizing::default(),
        }
    }
}

const TRAILER: Error = Error::Damaged("the trailer doesn't match");

/// Checks a closed file against its trailer, without any key (BAK.4).
///
/// This finds damage, not forgery. A journal segment that's still open, or was cut by a crash, has
/// no trailer and fails.
pub fn check_closed(source: &(impl Source + ?Sized)) -> Result<()> {
    let size = source.size()?;
    let mut hash = Context::new(&SHA256);
    let (_, header) = read_header(source, size)?;
    hash.update(&header);
    let end = size
        .checked_sub(TRAILER_LEN as u64)
        .filter(|&end| end > HEADER_LEN as u64)
        .ok_or(Error::Damaged("cut short"))?;
    let mut buffer = vec![0; SEGMENT];
    let mut at = HEADER_LEN as u64;
    while at < end {
        let len = usize::try_from(end - at).map_or(SEGMENT, |left| left.min(SEGMENT));
        read(source, &mut buffer[..len], at)?;
        hash.update(&buffer[..len]);
        at += len as u64;
    }
    let mut trailer = [0; TRAILER_LEN];
    read(source, &mut trailer, end)?;
    if hash.finish().as_ref() != trailer {
        return Err(TRAILER);
    }
    Ok(())
}

fn read_header(source: &(impl Source + ?Sized), size: u64) -> Result<(Header, Vec<u8>)> {
    let len = usize::try_from(size).map_or(HEADER_LEN, |size| size.min(HEADER_LEN));
    let mut bytes = vec![0; len];
    read(source, &mut bytes, 0)?;
    Ok((Header::parse(&bytes)?, bytes))
}

/// Reads, and calls a file that ends early what it is: damaged since its size was read.
fn read(source: &(impl Source + ?Sized), out: &mut [u8], at: u64) -> Result<()> {
    source.read_at(out, at).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => Error::Damaged("cut short"),
        _ => e.into(),
    })
}

/// Where segment `i` starts in the content.
fn start_of(i: u32) -> u64 {
    u64::from(i) * SEGMENT as u64
}

/// The part of `bytes`, which start at `at`, that lies in `range`.
fn overlap<'b>(bytes: &'b [u8], at: u64, range: &Range<u64>) -> &'b [u8] {
    let cut = |to: u64| {
        usize::try_from(to.saturating_sub(at)).map_or(bytes.len(), |to| to.min(bytes.len()))
    };
    &bytes[cut(range.start)..cut(range.end)]
}

/// Opens segments one at a time in one buffer.
struct Segments<'a, S> {
    source: &'a S,
    opener: &'a Opener,
    layout: Layout,
    buffer: Zeroizing<Vec<u8>>,
}

impl<S: Source> Segments<'_, S> {
    /// The plaintext of segment `i`. Its bytes in the file go into `hash`.
    fn open(&mut self, i: u32, hash: Option<&mut Context>) -> Result<&[u8]> {
        let len = self.layout.len_of(i) + TAG_LEN;
        if self.buffer.len() < len {
            self.buffer = Zeroizing::new(vec![0; len]);
        }
        let sealed = &mut self.buffer[..len];
        read(self.source, sealed, Layout::offset_of(i))?;
        if let Some(hash) = hash {
            hash.update(sealed);
        }
        Ok(self.opener.open(i, self.layout.is_last(i), &[], sealed)?)
    }
}
