//! Whole files: known bytes, damage, truncation, ranges, and the two copies of the key files.

mod copies;
mod damage;
mod files;
mod memory;
mod vectors;

use crate::error::Result;
use crate::header::{Header, Purpose};
use crate::key::{Id, Key};
use crate::metadata::{About, Kind};
use crate::read::{Place, Reader};
use crate::write::seal;

const FILE: Id = *b"the file's id 16";
const ACCOUNT: Id = *b"the account's id";
const PLACE: Place = Place {
    purpose: Purpose::Object,
    account: ACCOUNT,
    file: Some(FILE),
};

/// 00 01 02 … 1f.
fn key() -> Key {
    let bytes = std::array::from_fn(|i| u8::try_from(i).unwrap());
    Key::from_bytes(*b"the key's own id", &bytes)
}

fn about() -> About {
    About::new(FILE, ACCOUNT, Kind::Message, 1_700_000_000_000)
}

/// The bytes of a file, with a salt of 0x40 throughout.
fn sealed(about: &About, body: &[u8]) -> Vec<u8> {
    let (header, sealer) = Header::with_salt(about.kind.purpose(), &key(), [0x40; 32]).unwrap();
    let mut out = Vec::new();
    let written = seal(&mut out, about, body, &header, sealer).unwrap();
    assert_eq!(written.size, out.len() as u64);
    out
}

fn open(bytes: &[u8]) -> Result<Reader<&[u8]>> {
    Reader::open(bytes, &key(), &PLACE)
}

/// Bytes that zstd can't make smaller, the same every time.
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    let next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x.to_le_bytes()[3]
    };
    std::iter::repeat_with(next).take(len).collect()
}

/// Bytes that zstd does make smaller, but not by much.
fn text(len: usize) -> Vec<u8> {
    let noise = noise(len);
    noise.into_iter().map(|b| b'a' + b % 16).collect()
}
