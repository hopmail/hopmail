//! What a sound file gives back, and which files are refused for what they are.

use ciborium::Value;
use proptest::prelude::*;

use super::*;
use crate::cbor::{self, Document};
use crate::metadata::{Checkpoint, Edge, Encoding, Envelope, Metadata};
use crate::read::check_closed;
use crate::write::{Written, write};
use crate::{Error, SERVER};

/// Seals `metadata` and `body` as they are, sound or not.
fn sealed_raw(metadata: &[u8], body: &[u8], padding: u8) -> Vec<u8> {
    let layout =
        crate::layout::Layout::of_content((4 + metadata.len() + body.len()) as u64).unwrap();
    assert_eq!(layout.segments, 1);
    let (header, mut sealer) = Header::with_salt(Purpose::Object, &key(), [0x40; 32]).unwrap();
    let mut plain = u32::try_from(metadata.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    plain.extend([metadata, body].concat());
    plain.resize(layout.content.try_into().unwrap(), padding);
    let tag = sealer.seal(true, &[], &mut plain).unwrap();
    let mut out = [&header.to_bytes()[..], &plain, &tag].concat();
    let trailer = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &out);
    out.extend(trailer.as_ref());
    out
}

fn metadata_for(body: &[u8]) -> Metadata {
    let mut hash = [0; 32];
    hash.copy_from_slice(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, body).as_ref());
    Metadata {
        about: about(),
        encoding: Encoding::AsIs,
        stored: body.len() as u64,
        original: body.len() as u64,
        hash,
    }
}

fn why(bytes: &[u8]) -> String {
    let read = open(bytes).and_then(|r| r.body());
    read.expect_err("refused").to_string()
}

#[test]
fn a_written_file_reads_back_and_is_never_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("objects/74/file");
    let body = text(200_000);
    let Written { commitment, size } = write(&path, &about(), &body, &key()).unwrap();
    let file = std::fs::File::open(&path).unwrap();
    assert_eq!(size, file.metadata().unwrap().len());
    check_closed(&file).unwrap();
    let reader = Reader::open(file, &key(), &PLACE).unwrap();
    assert_eq!(reader.header().commitment(), commitment);
    assert_eq!(reader.metadata().encoding, Encoding::Zstd);
    assert_eq!(&*reader.body().unwrap(), &body[..]);
    assert!(write(&path, &about(), b"other", &key()).is_err());

    // The same again elsewhere has its own salt, and so its own key (STO.2).
    let again = write(&dir.path().join("2"), &about(), &body, &key()).unwrap();
    assert_ne!(again.commitment, commitment);
}

#[test]
fn every_field_survives() {
    let mut full = about();
    full.edge = Edge {
        id: Some("01J".to_owned()),
        envelope: Some(Envelope {
            sender: String::new(),
            recipients: vec!["ann@example.org".to_owned(), "bob@example.org".to_owned()],
        }),
        results: Some("mx; spf=pass".to_owned()),
        tls: vec![
            ("version".to_owned(), "TLSv1.3".to_owned()),
            ("cipher".to_owned(), "AES".to_owned()),
        ],
    };
    full.time = -1;
    let bytes = sealed(&full, b"x");
    let read = open(&bytes).unwrap().metadata().about.clone();
    full.edge.tls.reverse();
    assert!(read.edge == full.edge && read.time == -1);
    assert!(!format!("{read:?}").contains("example"), "shows an address");

    let mut checkpoint = About::new(FILE, SERVER, Kind::Checkpoint, 1);
    checkpoint.checkpoint = Some(Checkpoint {
        commit: 9,
        chain: [7; 32],
        oldest: 3,
    });
    let bytes = sealed(&checkpoint, b"x");
    let place = Place {
        purpose: Purpose::Checkpoint,
        account: SERVER,
        file: None,
    };
    let read = Reader::open(&bytes[..], &key(), &place).unwrap();
    assert_eq!(read.metadata().about.checkpoint, checkpoint.checkpoint);
}

#[test]
fn fields_from_a_later_version_are_kept() {
    let now = metadata_for(b"x").encode().unwrap();
    let mut map = cbor::decode(&now)
        .unwrap()
        .value()
        .as_map()
        .unwrap()
        .clone();
    map.push((Value::from(40), Value::from("later")));
    let later = cbor::encode(Document::new(Value::Map(map))).unwrap();
    let bytes = sealed_raw(&later, b"x", 0);
    let about = open(&bytes).unwrap().metadata().about.clone();
    assert_eq!(about.unknown().value().as_map().unwrap().len(), 1);
    // And written again with the rest.
    assert_eq!(sealed(&about, b"x"), bytes);
}

#[test]
fn a_file_in_the_wrong_place_is_refused() {
    let bytes = sealed(&about(), b"x");
    let other_key = Key::from_bytes([1; 16], &[1; 32]);
    let same_id = Key::from_bytes(key().id(), &[1; 32]);
    let refused = |key: &Key, place: Place| Reader::open(&bytes[..], key, &place).err().unwrap();
    assert!(matches!(refused(&other_key, PLACE), Error::OtherKey));
    assert!(matches!(refused(&same_id, PLACE), Error::Damaged(_)));
    for place in [
        Place {
            purpose: Purpose::Checkpoint,
            ..PLACE
        },
        Place {
            account: SERVER,
            ..PLACE
        },
        Place {
            file: Some([0; 16]),
            ..PLACE
        },
    ] {
        assert!(matches!(refused(&key(), place), Error::Misplaced(_)));
    }
}

#[test]
fn a_sealed_file_that_breaks_the_rules_is_refused() {
    let good = metadata_for(b"body");
    let seal = |m: &Metadata, body: &[u8], padding| sealed_raw(&m.encode().unwrap(), body, padding);
    assert!(open(&seal(&good, b"body", 0)).unwrap().body().is_ok());
    assert!(why(&seal(&good, b"body", 1)).contains("padding"));
    assert!(why(&seal(&good, b"bodY", 0)).contains("hash"));
    let mut wrong = good.clone();
    wrong.original = 5;
    assert!(why(&seal(&wrong, b"body", 0)).contains("sizes differ"));
    wrong.stored = 1 << 40;
    wrong.original = 1 << 40;
    assert!(why(&seal(&wrong, b"body", 0)).contains("size isn't the file's"));
    wrong.stored = u64::MAX;
    assert!(why(&seal(&wrong, b"body", 0)).contains("size isn't the file's"));
    // A type that isn't one for the purpose (KEY.7).
    let mut wrong = good.clone();
    wrong.about.kind = Kind::Keyring;
    wrong.about.generation = Some(1);
    assert!(why(&seal(&wrong, b"body", 0)).contains("type"));
}

#[test]
fn metadata_of_the_wrong_shape_is_refused() {
    let good = cbor::decode(&metadata_for(b"").encode().unwrap()).unwrap();
    let good = good.value().as_map().unwrap();
    let refused = |map: Vec<(Value, Value)>| {
        let bytes = cbor::encode(Document::new(Value::Map(map))).unwrap();
        assert!(Metadata::decode(&bytes).is_err(), "{}", hex::encode(&bytes));
    };
    for i in 0..good.len() {
        let mut without = good.clone();
        without.remove(i);
        refused(without);
        let mut mistyped = good.clone();
        mistyped[i].1 = Value::Null;
        refused(mistyped);
    }
    let int = |n: u64| Value::from(n);
    for (key, value) in [
        (9, int(1)),
        (
            10,
            Value::Array(vec![int(1), Value::Bytes(vec![0; 32]), int(1)]),
        ),
        (16, int(1)),
        (17, Value::Array(vec!["a".into(), Value::Array(vec![])])),
        (19, Value::Map(vec![("a".into(), int(1))])),
    ] {
        let mut extra = good.clone();
        extra.push((int(key), value));
        refused(extra);
    }
    let mut named = good.clone();
    named.push(("name".into(), Value::Null));
    refused(named);
}

#[test]
fn what_the_format_does_not_allow_is_not_written() {
    let refused = |about: &About| metadata_for(b"").clone_with(about).encode().is_err();
    let mut wrong = about();
    wrong.generation = Some(1);
    assert!(refused(&wrong));
    assert!(refused(&About::new(FILE, SERVER, Kind::Keyring, 0)));
    assert!(refused(&About::new(FILE, SERVER, Kind::Checkpoint, 0)));
    let mut wrong = about();
    wrong.edge.tls = vec![(String::new(), String::new()); 2];
    assert!(refused(&wrong));
    assert!(Header::create(Purpose::Relayed, &key()).is_err());
}

impl Metadata {
    fn clone_with(&self, about: &About) -> Self {
        Self {
            about: about.clone(),
            ..self.clone()
        }
    }
}

#[test]
fn metadata_may_span_segments() {
    let mut long = about();
    long.edge.results = Some(String::from_utf8(text(150_000)).unwrap());
    let body = noise(100_000);
    let bytes = sealed(&long, &body);
    let mut reader = open(&bytes).unwrap();
    assert!(reader.metadata().about.edge == long.edge);
    assert_eq!(&*reader.body().unwrap(), &body[..]);
    assert_eq!(&*reader.range(99_990, 100).unwrap(), &body[99_990..]);

    long.edge.results = Some("a".repeat(1 << 20));
    let (header, sealer) = Header::create(Purpose::Object, &key()).unwrap();
    let written = seal(&mut Vec::new(), &long, b"", &header, sealer);
    assert!(matches!(written, Err(Error::TooLarge(_))));
}

#[test]
fn a_journals_frames_can_be_sealed_and_opened() {
    let (header, mut sealer) = Header::create(Purpose::Journal, &key()).unwrap();
    let parsed = Header::parse(&header.to_bytes()).unwrap();
    assert_eq!(parsed, header);
    let opener = parsed.opener(&key()).unwrap();
    for (number, last) in [(0, false), (1, false), (2, true)] {
        assert_eq!(sealer.next(), Some(number));
        let mut frame = *b"frame............................";
        let (plain, tag) = frame.split_at_mut(17);
        tag.copy_from_slice(&sealer.seal(last, b"aad", plain).unwrap());
        for (n, l, aad) in [
            (number + 1, last, b"aad"),
            (number, !last, b"aad"),
            (number, last, b"AAD"),
        ] {
            let mut wrong = frame;
            assert!(opener.open(n, l, aad, &mut wrong).is_err());
            assert_eq!(wrong, [0; 33], "something got out");
        }
        let opened = opener.open(number, last, b"aad", &mut frame).unwrap();
        assert_eq!(opened, b"frame............");
    }
    assert_eq!(sealer.next(), None);
    assert!(matches!(
        sealer.seal(false, &[], &mut []),
        Err(Error::Spent)
    ));
    // A journal isn't read as segments.
    let place = Place {
        purpose: Purpose::Journal,
        ..PLACE
    };
    let bytes = [&header.to_bytes()[..], &[0; 100]].concat();
    assert!(Reader::open(&bytes[..], &key(), &place).is_err());
}

/// Lengths around the edges of segments and of padding.
fn lengths() -> impl Strategy<Value = usize> {
    let near = |n: usize| n.saturating_sub(200)..n + 40;
    prop_oneof![
        0..20usize,
        near(3952),
        near(65_536),
        near(2 * 65_536),
        near(67_584),
        0..300_000usize,
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn every_length_survives(len in lengths(), squeeze: bool, from in 0..320_000u64, count in 0..140_000u64) {
        let body = if squeeze { text(len) } else { noise(len) };
        let bytes = sealed(&about(), &body);
        check_closed(&bytes[..]).unwrap();
        let mut reader = open(&bytes).unwrap();
        prop_assert!(*reader.body().unwrap() == body[..]);
        let start = usize::try_from(from).unwrap().min(len);
        let end = usize::try_from(from + count).unwrap().min(len);
        prop_assert!(*reader.range(from, count).unwrap() == body[start..end]);
        prop_assert!(*reader.range(0, u64::MAX).unwrap() == body[..]);
    }
}
