//! Randomness, straight from the kernel (CRY.7).

use std::io;

use rustix::io::Errno;
use rustix::rand::{GetRandomFlags, getrandom};

/// Fills `out` with random bytes.
pub(crate) fn fill(out: &mut [u8]) -> io::Result<()> {
    let mut at = 0;
    while at < out.len() {
        match getrandom(&mut out[at..], GetRandomFlags::empty()) {
            Ok(n) => at += n,
            Err(Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
