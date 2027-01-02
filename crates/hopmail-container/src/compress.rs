//! A body as it's stored: one zstd frame, or as it is when that isn't smaller (STO.6).

use std::ops::Range;

use hopmail_core::secret::{SecretVec, Zeroizing};
use zstd::stream::raw::{DParameter, Decoder, Operation};

use crate::error::{Error, Result};
use crate::metadata::Encoding;

/// Provisional until the benchmark has measured others.
const LEVEL: i32 = 3;
/// Largest window a frame may ask for: 2²³ bytes, as RFC 9659 has it.
const WINDOW_LOG_MAX: u32 = 23;
/// Most bytes one stored byte may stand for. What compresses better is stored as it is.
const MAX_RATIO: u64 = 1024;
/// Largest body, before compression.
const MAX_BODY: u64 = 1 << 30;

/// Compresses `body`, or gives `None` if it's to be stored as it is.
pub(crate) fn compress(body: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>> {
    if body.len() as u64 > MAX_BODY {
        return Err(Error::TooLarge("the body"));
    }
    let mut out = Zeroizing::new(vec![0; zstd::zstd_safe::compress_bound(body.len())]);
    let len = zstd::bulk::compress_to_buffer(body, out.as_mut_slice(), LEVEL)?;
    out.truncate(len);
    let worth_it = len < body.len() && within_ratio(len as u64, body.len() as u64);
    Ok(worth_it.then_some(out))
}

fn within_ratio(stored: u64, original: u64) -> bool {
    original <= stored.saturating_mul(MAX_RATIO)
}

/// Turns stored bytes back into the body, or a range of it. Trusts no size but its own count, so
/// a hostile frame is stopped rather than obeyed (BEN.4).
pub(crate) struct Unpacker {
    decoder: Option<Decoder<'static>>,
    ended: bool,
    buffer: Zeroizing<Vec<u8>>,
    original: u64,
    produced: u64,
    want: Range<u64>,
    out: SecretVec,
}

impl Unpacker {
    /// For a body of `original` bytes held in `stored`, of which `want` are wanted.
    pub fn new(encoding: Encoding, stored: u64, original: u64, want: Range<u64>) -> Result<Self> {
        if original > MAX_BODY {
            return Err(Error::TooLarge("the body"));
        }
        let decoder = match encoding {
            Encoding::AsIs if stored != original => {
                return Err(Error::Damaged("the body's two sizes differ"));
            }
            Encoding::AsIs => None,
            Encoding::Zstd if !within_ratio(stored, original) => {
                return Err(Error::TooLarge("the body, for what's stored"));
            }
            Encoding::Zstd => {
                let mut decoder = Decoder::new()?;
                decoder.set_parameter(DParameter::WindowLogMax(WINDOW_LOG_MAX))?;
                Some(decoder)
            }
        };
        let room =
            usize::try_from(want.end - want.start).map_err(|_| Error::TooLarge("a range"))?;
        let buffer = if decoder.is_some() { 64 * 1024 } else { 0 };
        Ok(Self {
            decoder,
            ended: false,
            buffer: Zeroizing::new(vec![0; buffer]),
            original,
            produced: 0,
            want,
            out: SecretVec::with_capacity(room),
        })
    }

    /// The stored bytes, counted from the body's start, that hold what's wanted.
    pub fn needs(&self, stored: u64) -> Range<u64> {
        match self.decoder {
            None => self.want.clone(),
            Some(_) => 0..stored,
        }
    }

    /// Says that the next bytes pushed are from `at` on, in a body stored as it is.
    pub fn start_at(&mut self, at: u64) {
        if self.decoder.is_none() {
            self.produced = at;
        }
    }

    /// Takes the next stored bytes.
    pub fn push(&mut self, mut stored: &[u8]) -> Result<()> {
        const BAD: Error = Error::Damaged("the body isn't one zstd frame");
        let Some(mut decoder) = self.decoder.take() else {
            return self.take(stored);
        };
        // Moved out for the loop, so that `take` can borrow the rest.
        let mut buffer = std::mem::take(&mut *self.buffer);
        let result = loop {
            if self.ended {
                break if stored.is_empty() { Ok(()) } else { Err(BAD) };
            }
            let Ok(step) = decoder.run_on_buffers(stored, &mut buffer) else {
                break Err(BAD);
            };
            stored = &stored[step.bytes_read..];
            self.ended = step.remaining == 0;
            if let Err(e) = self.take(&buffer[..step.bytes_written]) {
                break Err(e);
            }
            if !self.ended && stored.is_empty() && step.bytes_written < buffer.len() {
                break Ok(());
            }
            if step.bytes_read == 0 && step.bytes_written == 0 && !self.ended {
                break Err(BAD);
            }
        };
        *self.buffer = buffer;
        self.decoder = Some(decoder);
        result
    }

    fn take(&mut self, bytes: &[u8]) -> Result<()> {
        let from = self.produced;
        self.produced += bytes.len() as u64;
        if self.produced > self.original {
            return Err(Error::Damaged("the body is longer than it says"));
        }
        let cut = |at: u64| {
            usize::try_from(at.saturating_sub(from)).map_or(bytes.len(), |at| at.min(bytes.len()))
        };
        self.out
            .extend_from_slice(&bytes[cut(self.want.start)..cut(self.want.end)]);
        Ok(())
    }

    /// Whether everything wanted is there.
    pub fn satisfied(&self) -> bool {
        self.out.len() as u64 == self.want.end - self.want.start
    }

    /// What was wanted. The body's end isn't checked.
    pub fn part(self) -> Result<SecretVec> {
        if !self.satisfied() {
            return Err(Error::Damaged("the body is shorter than it says"));
        }
        Ok(self.out)
    }

    /// The whole body, once it has ended where it should.
    pub fn whole(self) -> Result<SecretVec> {
        if self.produced != self.original || (self.decoder.is_some() && !self.ended) {
            return Err(Error::Damaged("the body is shorter than it says"));
        }
        self.part()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unpack(stored: &[u8], original: u64) -> Result<SecretVec> {
        let mut u = Unpacker::new(Encoding::Zstd, stored.len() as u64, original, 0..original)?;
        // In small pieces, as they come from segments.
        for piece in stored.chunks(7) {
            u.push(piece)?;
        }
        u.whole()
    }

    fn mail(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| b"Received: from mail.example.org by mx "[(i * i / 97) % 38])
            .collect()
    }

    #[test]
    fn a_body_survives() {
        for len in [500, 64 * 1024, 64 * 1024 + 1, 300_000] {
            let body = mail(len);
            let stored = compress(&body).unwrap().unwrap();
            assert_eq!(&*unpack(&stored, body.len() as u64).unwrap(), &body[..]);
        }
    }

    #[test]
    fn what_does_not_shrink_or_shrinks_too_well_is_stored_as_it_is() {
        assert!(compress(b"").unwrap().is_none());
        assert!(compress(b"Hi").unwrap().is_none());
        assert!(compress(&vec![b'a'; 10 << 20]).unwrap().is_none());
        assert!(compress(&vec![b'a'; 10_000]).unwrap().is_some());
    }

    #[test]
    fn a_bomb_is_refused_before_it_is_opened() {
        let bomb = zstd::bulk::compress(&vec![0; 10 << 20], LEVEL).unwrap();
        assert!(matches!(unpack(&bomb, 10 << 20), Err(Error::TooLarge(_))));
        // And stopped when it lies about its size.
        assert!(matches!(unpack(&bomb, 1000), Err(Error::Damaged(_))));
    }

    #[test]
    fn a_wide_window_is_refused() {
        use zstd::stream::raw::CParameter;
        // A frame of unknown size has to state its window.
        let frame = |log| {
            let mut e = zstd::stream::write::Encoder::new(Vec::new(), LEVEL).unwrap();
            e.set_parameter(CParameter::WindowLog(log)).unwrap();
            std::io::Write::write_all(&mut e, &mail(5000)).unwrap();
            e.finish().unwrap()
        };
        unpack(&frame(WINDOW_LOG_MAX), 5000).unwrap();
        assert!(unpack(&frame(WINDOW_LOG_MAX + 1), 5000).is_err());
    }

    #[test]
    fn only_one_whole_frame_is_a_body() {
        let body = mail(5000);
        let stored = compress(&body).unwrap().unwrap();
        assert!(unpack(&stored[..stored.len() - 1], 5000).is_err());
        assert!(unpack(&stored, 4999).is_err());
        assert!(unpack(&stored, 5001).is_err());
        assert!(unpack(&[&stored[..], b"x"].concat(), 5000).is_err());
        assert!(unpack(&[&stored[..], &stored[..]].concat(), 10_000).is_err());
        // An empty skippable frame first.
        let skippable = [0x50, 0x2a, 0x4d, 0x18, 0, 0, 0, 0];
        assert!(unpack(&[&skippable[..], &stored[..]].concat(), 5000).is_err());
    }
}
