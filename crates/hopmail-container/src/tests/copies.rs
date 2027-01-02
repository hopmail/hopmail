//! KEY.4: two copies, the highest that verifies wins.

use std::path::Path;

use tempfile::TempDir;

use ciborium::Value;

use super::*;
use crate::cbor::{self, Document};
use crate::copies::Contents as _;
use crate::durable::Existing;
use crate::metadata::Encoding;
use crate::write::write_over;
use crate::{
    Error, Keyring, KeyringFile, RecoveryFile, RecoveryKey, RootKey, RootKeys, SERVER, Why,
};

struct Volume {
    dir: TempDir,
    root: RootKey,
}

impl Volume {
    /// A keyring with one key, written once.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = RootKey::generate().unwrap();
        let mut keyring = Keyring::default();
        keyring.add(SERVER, 1).unwrap();
        KeyringFile::create(dir.path(), keyring, &root, 1).unwrap();
        Self { dir, root }
    }

    fn path(&self, copy: usize) -> std::path::PathBuf {
        self.dir.path().join(["keyring", "keyring.2"][copy])
    }

    fn open(&self) -> crate::Result<(KeyringFile, Option<crate::Restored>)> {
        KeyringFile::open(self.dir.path(), &[&self.root])
    }

    /// Adds a key, and puts back what `copy` was before.
    fn change_all_but(&self, copy: usize) {
        let old = std::fs::read(self.path(copy)).unwrap();
        let mut file = self.open().unwrap().0;
        let mut keyring = file.contents().clone();
        keyring.add(SERVER, 2).unwrap();
        file.replace(keyring, &self.root, 2).unwrap();
        std::fs::write(self.path(copy), old).unwrap();
    }

    /// Opens it, and then again with nothing left to restore.
    fn restores(&self, copy: usize, keys: usize) -> Why {
        let (file, restored) = self.open().unwrap();
        assert_eq!(file.contents().keys().len(), keys);
        let restored = restored.expect("something to restore");
        assert_eq!(restored.path, self.path(copy));
        let (again, none) = self.open().unwrap();
        assert!(none.is_none());
        assert_eq!(again.generation(), file.generation());
        // Each copy is enough alone.
        std::fs::remove_file(self.path(1 - copy)).unwrap();
        assert_eq!(self.open().unwrap().0.contents().keys().len(), keys);
        restored.why
    }
}

fn damage(path: &Path) {
    let mut bytes = std::fs::read(path).unwrap();
    bytes[2000] ^= 1;
    std::fs::write(path, bytes).unwrap();
}

#[test]
fn a_missing_copy_is_restored() {
    for copy in [0, 1] {
        let v = Volume::new();
        std::fs::remove_file(v.path(copy)).unwrap();
        assert!(matches!(v.restores(copy, 1), Why::Missing));
    }
}

#[test]
fn a_damaged_copy_is_restored() {
    for copy in [0, 1] {
        let v = Volume::new();
        damage(&v.path(copy));
        assert!(matches!(
            v.restores(copy, 1),
            Why::Damaged(Error::Damaged(_))
        ));
    }
}

#[test]
fn an_older_copy_is_replaced() {
    for copy in [0, 1] {
        let v = Volume::new();
        v.change_all_but(copy);
        assert!(matches!(v.restores(copy, 2), Why::Older));
    }
}

#[test]
fn an_older_copy_wins_if_the_newer_is_damaged() {
    let v = Volume::new();
    v.change_all_but(1);
    damage(&v.path(0));
    assert!(matches!(v.restores(0, 1), Why::Damaged(_)));
}

#[test]
fn without_a_copy_that_verifies_nothing_is_written() {
    let v = Volume::new();
    let other = RootKey::generate().unwrap();
    let before = [0, 1].map(|c| std::fs::read(v.path(c)).unwrap());
    let opened = KeyringFile::open(v.dir.path(), &[&other]);
    assert!(matches!(opened.err(), Some(Error::OtherKey)));
    assert_eq!(before, [0, 1].map(|c| std::fs::read(v.path(c)).unwrap()));

    damage(&v.path(1));
    std::fs::remove_file(v.path(0)).unwrap();
    assert!(matches!(v.open().err(), Some(Error::Damaged(_))));
    std::fs::remove_file(v.path(1)).unwrap();
    assert!(matches!(v.open().err(), Some(Error::Missing)));
}

#[test]
fn copies_that_disagree_are_left_alone() {
    let (v, w) = (Volume::new(), tempfile::tempdir().unwrap());
    let mut keyring = Keyring::default();
    keyring.add(SERVER, 1).unwrap();
    KeyringFile::create(w.path(), keyring, &v.root, 1).unwrap();
    std::fs::copy(w.path().join("keyring.2"), v.path(1)).unwrap();
    assert!(matches!(v.open().err(), Some(Error::Disagree)));
}

#[test]
fn a_copy_that_cannot_be_read_for_another_reason_is_left_alone() {
    let v = Volume::new();
    std::fs::remove_file(v.path(1)).unwrap();
    std::fs::create_dir(v.path(1)).unwrap();
    assert!(matches!(v.open().err(), Some(Error::Io(_))));
}

/// A copy that's sound, but not for this build, may be the newer one.
#[test]
fn a_copy_this_build_does_not_know_is_left_alone() {
    /// Writes the copy at `path` as another build might.
    type Change = fn(&Path, &RootKey);
    type Expected = fn(&Error) -> bool;
    fn set(path: &Path, at: usize, value: u8) {
        let mut bytes = std::fs::read(path).unwrap();
        bytes[at] = value;
        std::fs::write(path, bytes).unwrap();
    }
    fn newer(path: &Path, account: Id, body: &[u8], root: &RootKey) {
        let mut about = About::new(FILE, account, Kind::Keyring, 2);
        about.generation = Some(2);
        write_over(path, &about, body, root.as_ref(), Existing::Replace).unwrap();
    }
    fn empty(root: &RootKey) -> Vec<u8> {
        Keyring::default().encode(root.as_ref()).unwrap().to_vec()
    }
    let cases: [(Change, Expected); 8] = [
        (|p, _| set(p, 9, 2), |e| matches!(e, Error::Version(2))),
        (|p, _| set(p, 11, 2), |e| matches!(e, Error::Recipients)),
        (|p, _| set(p, 11, 3), |e| matches!(e, Error::Suite(3))),
        (|p, _| set(p, 12, 17), |e| matches!(e, Error::Unknown(_))),
        (|p, _| set(p, 13, 9), |e| matches!(e, Error::Unknown(_))),
        (
            |p, root| {
                let body = cbor::decode(&empty(root)).unwrap();
                let mut map = body.value().as_map().unwrap().clone();
                map.push((2.into(), "later".into()));
                let body = cbor::encode(Document::new(Value::Map(map))).unwrap();
                newer(p, SERVER, &body, root);
            },
            |e| matches!(e, Error::Malformed(_)),
        ),
        (
            |p, _| {
                let root = RootKey::generate().unwrap();
                newer(p, SERVER, &empty(&root), &root);
            },
            |e| matches!(e, Error::OtherKey),
        ),
        (
            |p, root| newer(p, ACCOUNT, &empty(root), root),
            |e| matches!(e, Error::Misplaced(_)),
        ),
    ];
    for (i, (change, expected)) in cases.into_iter().enumerate() {
        for copy in [0, 1] {
            let v = Volume::new();
            change(&v.path(copy), &v.root);
            let before = [0, 1].map(|c| std::fs::read(v.path(c)).unwrap());
            let error = v.open().err().expect("refused");
            assert!(expected(&error), "case {i}: {error}");
            let after = [0, 1].map(|c| std::fs::read(v.path(c)).unwrap());
            assert!(before == after, "case {i}: something was written");
        }
    }
}

/// KEY.6: zstd's working memory isn't zeroed, so keys stay out of it.
#[test]
fn keys_are_never_compressed() {
    // These would shrink.
    let mut keyring = Keyring::default();
    for _ in 0..50 {
        keyring.add(SERVER, 1).unwrap();
    }
    let root = RootKey::from_bytes(&[7; 32]);
    let roots = RootKeys::both(root.clone(), root.clone());
    for (kind, body) in [
        (Kind::Keyring, keyring.encode(root.as_ref()).unwrap()),
        (Kind::Recovery, roots.encode(root.as_ref()).unwrap()),
    ] {
        assert!(crate::compress::compress(&body).unwrap().is_some());
        let mut about = About::new(FILE, SERVER, kind, 1);
        about.generation = Some(1);
        let bytes = sealed(&about, &body);
        let place = Place {
            purpose: kind.purpose(),
            account: SERVER,
            file: None,
        };
        let reader = Reader::open(&bytes[..], &key(), &place).unwrap();
        assert_eq!(reader.metadata().encoding, Encoding::AsIs);
        assert!(*reader.body().unwrap() == *body);
    }
}

#[test]
fn metadata_from_a_later_version_outlives_a_change() {
    let v = Volume::new();
    let mut about = About::new(FILE, SERVER, Kind::Keyring, 2);
    about.generation = Some(2);
    about.add_unknown(40, "later".into());
    let body = Keyring::default().encode(v.root.as_ref()).unwrap();
    write_over(
        &v.path(0),
        &about,
        &body,
        v.root.as_ref(),
        Existing::Replace,
    )
    .unwrap();

    let (mut file, restored) = v.open().unwrap();
    assert!(restored.is_some());
    let place = Place {
        purpose: Purpose::Keyring,
        account: SERVER,
        file: None,
    };
    let check = |generation, time| {
        let ids = [0, 1].map(|copy| {
            let copy = std::fs::File::open(v.path(copy)).unwrap();
            let reader = Reader::open(copy, v.root.as_ref(), &place).unwrap();
            let now = &reader.metadata().about;
            assert_eq!((now.generation, now.time), (Some(generation), time));
            assert_eq!(now.unknown().value(), about.unknown().value());
            now.file
        });
        assert_ne!(ids[0], ids[1]);
    };
    check(2, 2);
    file.replace(Keyring::default(), &v.root, 3).unwrap();
    check(3, 3);
}

#[test]
fn the_copies_are_sealed_apart_and_never_made_twice() {
    let v = Volume::new();
    let salts = [0, 1].map(|c| std::fs::read(v.path(c)).unwrap()[32..64].to_vec());
    assert_ne!(salts[0], salts[1]);
    for copy in [0, 1] {
        std::fs::remove_file(v.path(1 - copy)).unwrap();
        let again = KeyringFile::create(v.dir.path(), Keyring::default(), &v.root, 1);
        assert!(again.is_err());
        v.open().unwrap();
    }
}

#[test]
fn after_a_failed_write_it_has_to_be_opened_again() {
    let v = Volume::new();
    let (mut file, _) = v.open().unwrap();
    // The second copy can't be renamed over a directory that isn't empty.
    std::fs::remove_file(v.path(1)).unwrap();
    std::fs::create_dir_all(v.path(1).join("x")).unwrap();
    let keyring = file.contents().clone();
    assert!(file.replace(keyring.clone(), &v.root, 2).is_err());
    std::fs::remove_dir_all(v.path(1)).unwrap();
    assert!(matches!(
        file.replace(keyring, &v.root, 3),
        Err(Error::Stale)
    ));
    let (file, restored) = v.open().unwrap();
    assert_eq!(file.generation(), 2);
    assert!(restored.is_some());
}

#[test]
fn the_root_key_is_recovered_and_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let recovery = RecoveryKey::generate().unwrap();
    let (old, new) = (RootKey::generate().unwrap(), RootKey::generate().unwrap());
    let ids = |f: &RecoveryFile| -> Vec<Id> {
        let keys = f.contents().keys().iter();
        keys.map(|k| k.as_ref().id()).collect()
    };
    let mut file =
        RecoveryFile::create(dir.path(), RootKeys::one(old.clone()), &recovery, 1).unwrap();
    KeyringFile::create(dir.path(), Keyring::default(), &old, 1).unwrap();

    file.replace(RootKeys::both(old.clone(), new.clone()), &recovery, 2)
        .unwrap();
    let (mut file, _) = RecoveryFile::open(dir.path(), &[&recovery]).unwrap();
    assert_eq!(ids(&file), [old.as_ref().id(), new.as_ref().id()]);

    // Stopped between the two keyrings, either key in the mount opens the volume.
    let path = dir.path().join("keyring.2");
    let sealed_to_old = std::fs::read(&path).unwrap();
    let (mut keyring, _) = KeyringFile::open(dir.path(), &[&old, &new]).unwrap();
    keyring.replace(Keyring::default(), &new, 3).unwrap();
    std::fs::write(&path, sealed_to_old).unwrap();
    let (keyring, restored) = KeyringFile::open(dir.path(), &[&old, &new]).unwrap();
    assert_eq!(keyring.generation(), 2);
    assert!(restored.is_some());

    file.replace(RootKeys::one(new.clone()), &recovery, 4)
        .unwrap();
    assert_eq!(ids(&file), [new.as_ref().id()]);
    KeyringFile::open(dir.path(), &[&new]).unwrap();
    assert!(KeyringFile::open(dir.path(), &[&old]).is_err());
}
