//! Known inputs to known bytes. `tests/independent.rs` opens the same files without this crate.
//!
//! A vector only changes with the format. To write them after such a change:
//! `cargo test -p hopmail-container --lib -- --ignored write_the_vectors`

use super::*;
use crate::cbor;
use crate::copies::Contents;
use crate::metadata::{Edge, Envelope};
use crate::{RootKey, RootKeys};

const MESSAGE: &[u8] = b"Subject: Hi\r\n\r\nHello, Ann.\r\n";

fn message() -> Vec<u8> {
    let mut about = about();
    about.edge = Edge {
        id: Some("edge-1".to_owned()),
        envelope: Some(Envelope {
            sender: "bob@example.net".to_owned(),
            recipients: vec!["ann@example.org".to_owned()],
        }),
        results: None,
        tls: Vec::new(),
    };
    sealed(&about, MESSAGE)
}

fn recovery() -> Vec<u8> {
    let mut about = About::new(FILE, crate::SERVER, Kind::Recovery, 1_700_000_000_000);
    about.generation = Some(1);
    let root = RootKey::from_bytes(&[0x22; 32]);
    let body = RootKeys::one(root).encode(&key()).unwrap();
    sealed(&about, &body)
}

fn path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name)
}

#[test]
fn known_inputs_give_known_bytes() {
    for (name, bytes) in [("message.bin", message()), ("recovery.bin", recovery())] {
        assert!(std::fs::read(path(name)).unwrap() == bytes, "{name}");
    }
}

/// Only read, since another release of zstd may compress it differently.
#[test]
fn a_known_compressed_file_is_read() {
    let bytes = std::fs::read(path("compressed.bin")).unwrap();
    assert_eq!(&*open(&bytes).unwrap().body().unwrap(), &text(100_000)[..]);
}

#[test]
#[ignore = "writes the vectors"]
fn write_the_vectors() {
    std::fs::write(path("message.bin"), message()).unwrap();
    std::fs::write(path("recovery.bin"), recovery()).unwrap();
    std::fs::write(path("compressed.bin"), sealed(&about(), &text(100_000))).unwrap();
}

/// The appendix A examples of RFC 8949 that are deterministic and that metadata may hold.
#[test]
fn cbor_matches_the_rfcs_examples() {
    for example in [
        "00",
        "17",
        "1818",
        "1903e8",
        "1b000000e8d4a51000",
        "1bffffffffffffffff",
        "20",
        "3903e7",
        "f4",
        "f5",
        "f6",
        "40",
        "4401020304",
        "60",
        "6449455446",
        "62c3bc",
        "80",
        "83010203",
        "8301820203820405",
        "a0",
        "a201020304",
        "a26161016162820203",
        "826161a161626163",
        "a56161614161626142616361436164614461656145",
        "c11a514b67b0",
        "f93c00",
        "fb3ff199999999999a",
    ] {
        let bytes = hex::decode(example).unwrap();
        let value = cbor::decode(&bytes).unwrap();
        assert_eq!(hex::encode(cbor::encode(value).unwrap()), example);
    }
}
