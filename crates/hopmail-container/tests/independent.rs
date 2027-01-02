//! Reads what this crate writes using none of its code: `RustCrypto` instead of AWS-LC, and ruzstd
//! instead of the zstd library (BEN.1, CRY.9). Written from `docs/storage/container.md`.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::io::Read as _;
use std::path::Path;

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ciborium::Value;
use hkdf::Hkdf;
use hopmail_container::{
    About, Header, Keyring, KeyringFile, Kind, Purpose, RootKey, SERVER, write,
};
use hopmail_core::secret::ExposeSecret as _;
use sha2::{Digest as _, Sha256};

/// The sealing key, once the commitment matches.
fn derive(file: &[u8], key: &[u8]) -> Aes256Gcm {
    assert_eq!(&file[..8], b"\x89HOP\r\n\x1a\n");
    assert_eq!(&file[8..12], [0, 1, 0, 1], "version and suite");
    assert_eq!(&file[14..16], [0, 0], "recipients");
    let info = [
        b"hopmail container 1",
        &file[..64],
        &Sha256::digest(b"")[..],
    ]
    .concat();
    let mut okm = [0; 64];
    Hkdf::<Sha256>::new(Some(&file[32..64]), key)
        .expand(&info, &mut okm)
        .unwrap();
    assert_eq!(&okm[32..], &file[64..96], "commitment");
    Aes256Gcm::new_from_slice(&okm[..32]).unwrap()
}

fn open(aead: &Aes256Gcm, number: u32, last: bool, aad: &[u8], sealed: &[u8]) -> Vec<u8> {
    let mut nonce = [0; 12];
    nonce[7..11].copy_from_slice(&number.to_be_bytes());
    nonce[11] = last.into();
    let payload = Payload { msg: sealed, aad };
    aead.decrypt(&Nonce::from(nonce), payload).unwrap()
}

/// The metadata and the body, decompressed.
fn read(file: &[u8], key: &[u8]) -> (Vec<(Value, Value)>, Vec<u8>) {
    let (rest, trailer) = file.split_at(file.len() - 32);
    assert_eq!(&Sha256::digest(rest)[..], trailer);
    assert_eq!(file[12], 16);
    let aead = derive(file, key);
    let segments: Vec<_> = rest[96..].chunks(65_536 + 16).collect();
    let mut content = Vec::new();
    for (i, segment) in segments.iter().enumerate() {
        let last = i + 1 == segments.len();
        content.extend(open(&aead, i.try_into().unwrap(), last, b"", segment));
    }
    let (length, content) = content.split_first_chunk().unwrap();
    let (metadata, content) = content.split_at(u32::from_be_bytes(*length) as usize);
    let Value::Map(metadata) = ciborium::from_reader(metadata).unwrap() else {
        panic!("not a map");
    };
    let (stored, padding) = content.split_at(number(&metadata, 5));
    assert!(padding.iter().all(|&b| b == 0));
    let body = match number(&metadata, 4) {
        0 => stored.to_vec(),
        1 => {
            let mut out = Vec::new();
            let mut decoder = ruzstd::decoding::StreamingDecoder::new(stored).unwrap();
            decoder.read_to_end(&mut out).unwrap();
            out
        }
        other => panic!("encoding {other}"),
    };
    assert_eq!(body.len(), number(&metadata, 6));
    assert_eq!(
        get(&metadata, 7).as_bytes().unwrap()[..],
        Sha256::digest(&body)[..]
    );
    (metadata, body)
}

fn get(map: &[(Value, Value)], key: u64) -> &Value {
    &map.iter().find(|(k, _)| *k == key.into()).unwrap().1
}

fn number(map: &[(Value, Value)], key: u64) -> usize {
    get(map, key).as_integer().unwrap().try_into().unwrap()
}

fn vector(name: &str) -> Vec<u8> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    std::fs::read(dir.join(name)).unwrap()
}

/// 00 01 02 … 1f, the key of every vector.
fn vector_key() -> Vec<u8> {
    (0..32).collect()
}

/// The 32 bytes of a written key.
fn unwritten(written: &str) -> Vec<u8> {
    let (_, chars) = written.split_once('-').unwrap();
    let chars = chars.replace('-', "");
    let bytes = data_encoding::BASE32_NOPAD
        .decode(chars.as_bytes())
        .unwrap();
    assert_eq!(bytes[32..], Sha256::digest(&bytes[..32])[..4]);
    bytes[..32].to_vec()
}

#[test]
fn the_vectors_are_what_the_page_says() {
    let file = vector("message.bin");
    assert_eq!(file.len(), 4096);
    let (metadata, body) = read(&file, &vector_key());
    assert_eq!(body, b"Subject: Hi\r\n\r\nHello, Ann.\r\n");
    assert_eq!(get(&metadata, 1).as_bytes().unwrap(), b"the file's id 16");
    assert_eq!(get(&metadata, 2).as_bytes().unwrap(), b"the account's id");
    assert_eq!(number(&metadata, 8), 1_700_000_000_000);
    let envelope = Value::Array(vec![
        "bob@example.net".into(),
        Value::Array(vec!["ann@example.org".into()]),
    ]);
    assert_eq!(*get(&metadata, 17), envelope);

    let (metadata, body) = read(&vector("recovery.bin"), &vector_key());
    assert_eq!((number(&metadata, 3), number(&metadata, 9)), (17, 1));
    assert_eq!(number(&metadata, 4), 0, "keys are stored as they are");
    let id = Sha256::digest([b"hopmail key", &[0x22; 32][..]].concat());
    // { 0: [[id, key]] }
    let expected = [b"\xa1\x00\x81\x82\x50", &id[..16], b"\x58\x20", &[0x22; 32]].concat();
    assert_eq!(body, expected);

    let (metadata, body) = read(&vector("compressed.bin"), &vector_key());
    assert_eq!((number(&metadata, 4), body.len()), (1, 100_000));
}

#[test]
fn files_and_keyrings_written_now_are_read() {
    let dir = tempfile::tempdir().unwrap();
    let root = RootKey::generate().unwrap();
    let mut keyring = Keyring::default();
    keyring.add([7; 16], 1).unwrap();
    let file = KeyringFile::create(dir.path(), keyring, &root, 1).unwrap();
    let root = unwritten(root.written().expose_secret());

    // Down from the root key, as someone without hopmail would.
    for name in ["keyring", "keyring.2"] {
        let (_, body) = read(&std::fs::read(dir.path().join(name)).unwrap(), &root);
        let keyring: Value = ciborium::from_reader(&body[..]).unwrap();
        let keys = get(keyring.as_map().unwrap(), 1).as_array().unwrap();
        let key = keys[0].as_array().unwrap()[3].as_bytes().unwrap().clone();

        let account_key = file.contents().current([7; 16]).unwrap().as_ref();
        let text = "Received: from mx.example.org; Mon, 1 Jan 2024\r\n";
        for len in [0, 10, 5000, 65_536, 1_000_000] {
            let body: Vec<u8> = text.bytes().cycle().take(len).collect();
            let path = dir.path().join(format!("{name}-{len}"));
            let about = About::new([1; 16], [7; 16], Kind::Message, 1);
            write(&path, &about, &body, account_key).unwrap();
            assert!(
                read(&std::fs::read(&path).unwrap(), &key).1 == body,
                "{len}"
            );
        }
    }
}

#[test]
fn a_journals_frames_are_read() {
    let root = RootKey::generate().unwrap();
    let (header, mut sealer) = Header::create(Purpose::Journal, root.as_ref()).unwrap();
    let header = header.to_bytes();
    assert_eq!(header[12..14], [0, 2]);
    let aead = derive(&header, &unwritten(root.written().expose_secret()));
    for (number, last) in [(0, false), (1, true)] {
        let mut frame = *b"frame";
        let tag = sealer.seal(last, &21u32.to_be_bytes(), &mut frame).unwrap();
        let sealed = [&frame[..], &tag].concat();
        assert_eq!(
            open(&aead, number, last, &21u32.to_be_bytes(), &sealed),
            b"frame"
        );
    }
    assert_eq!(SERVER, [0; 16]);
}
