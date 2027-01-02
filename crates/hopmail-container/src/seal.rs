//! Sealing numbered frames under one file's key.

use aws_lc_rs::aead::{Aad, LessSafeKey, NONCE_LEN, Nonce};
use hopmail_core::secret::Zeroize;

use crate::error::{Error, Result};

/// Bytes of the tag after every segment or frame.
pub const TAG_LEN: usize = 16;

/// `7 zero bytes ‖ u32 number ‖ u8 final`.
fn nonce(number: u32, last: bool) -> Nonce {
    let mut bytes = [0; NONCE_LEN];
    bytes[7..11].copy_from_slice(&number.to_be_bytes());
    bytes[11] = last.into();
    Nonce::assume_unique_for_key(bytes)
}

/// Seals a new file's frames in order, from number 0.
///
/// It counts them itself, and there's no way to make one for a file that exists, so a number is
/// never sealed twice under one key (STO.2, JRN.3).
pub struct Sealer {
    key: LessSafeKey,
    next: Option<u32>,
}

impl Sealer {
    pub(crate) fn new(key: LessSafeKey) -> Self {
        Self { key, next: Some(0) }
    }

    /// The number the next frame gets. `None` after the last one, or after a failure.
    pub fn next(&self) -> Option<u32> {
        self.next
    }

    /// Seals the next frame in place and returns its tag. Nothing can follow the `last` one.
    pub fn seal(
        &mut self,
        last: bool,
        associated: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; TAG_LEN]> {
        // Taken before anything is sealed: whatever happens, this number is used up.
        let number = self.next.take().ok_or(Error::Spent)?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce(number, last), Aad::from(associated), in_out)
            .map_err(|_| Error::TooLarge("a frame"))?;
        if !last {
            self.next = number.checked_add(1);
        }
        let mut out = [0; TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }
}

/// Opens a file's frames, in any order.
pub struct Opener {
    key: LessSafeKey,
}

impl Opener {
    pub(crate) fn new(key: LessSafeKey) -> Self {
        Self { key }
    }

    /// Opens frame `number` in place, `sealed` being its ciphertext and tag, and returns the
    /// plaintext. If the tag doesn't verify, `sealed` is zeroed: no byte of it gets out (STO.3).
    pub fn open<'b>(
        &self,
        number: u32,
        last: bool,
        associated: &[u8],
        sealed: &'b mut [u8],
    ) -> Result<&'b mut [u8]> {
        let opened = self
            .key
            .open_in_place(nonce(number, last), Aad::from(associated), sealed)
            .map(|plain| plain.len());
        if let Ok(len) = opened {
            Ok(&mut sealed[..len])
        } else {
            sealed.zeroize();
            Err(Error::Damaged("a segment doesn't verify"))
        }
    }
}
