//! Making a volume, and who may open it.

use hopmail_model::contract::{person, ready};
use hopmail_model::{Accounts as _, Confirmation, Error, VolumeStatus, Volumes as _};

use super::{Bench, Place};
use crate::OpenError;

/// UPG.1.
#[tokio::test]
async fn one_process_has_it() {
    let bench = Bench::new().await;
    assert!(matches!(bench.place.open().await, Err(OpenError::Held)));
    // A session may still write, so it keeps the lock.
    let account = bench.account();
    let Bench { place, store, desk } = bench;
    let session = desk.session.clone();
    drop((store, desk));
    assert!(matches!(place.open().await, Err(OpenError::Held)));
    // So does a write that nobody waits for any more: all it has is the account.
    drop(session);
    assert!(matches!(place.open().await, Err(OpenError::Held)));
    drop(account);
    place.open().await.unwrap();
}

/// UPG.2.
#[tokio::test]
async fn every_holder_has_a_higher_term() {
    let place = Place::new();
    ready(&place.open().await.unwrap()).await;
    let mut last = 0;
    for _ in 0..3 {
        let store = place.open().await.unwrap();
        let term = store.world().server().state().volume.unwrap().term;
        assert!(term > last);
        last = term;
    }
}

/// UPG.5.
#[tokio::test]
async fn a_newer_format_is_refused() {
    let bench = Bench::new().await;
    let place = bench.place.copy();
    let path = place.volume().join("FORMAT");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("schema 1", "schema 2")).unwrap();
    let before = place.files();
    assert!(matches!(place.open().await, Err(OpenError::Format(_))));
    assert_eq!(place.files(), before);
}

/// KEY.5: until the recovery key was typed back there's no volume, and it can be made again.
#[tokio::test]
async fn an_unconfirmed_volume_starts_over() {
    let place = Place::new();
    let store = place.open().await.unwrap();
    let old = store.create_volume().await.unwrap();
    drop(store);
    assert!(!place.volume().join("FORMAT").exists());

    let store = place.open().await.unwrap();
    assert_eq!(store.volume().await, Ok(VolumeStatus::Unconfirmed));
    assert_eq!(store.accounts().await, Err(Error::NotReady));
    let root = std::fs::read(place.root_key()).unwrap();
    let new = store.create_volume().await.unwrap();
    assert_eq!(std::fs::read(place.root_key()).unwrap(), root);
    let wrong = store.confirm_recovery_key(&old).await;
    assert_eq!(wrong, Ok(Confirmation::Wrong));
    let right = store.confirm_recovery_key(&new).await;
    assert_eq!(right, Ok(Confirmation::Confirmed));
    assert!(matches!(
        store.create_volume().await,
        Err(Error::AlreadyExists)
    ));
    person(&store, "ada").await;
}

/// It was cut short after the journal was made, and before `FORMAT`.
#[tokio::test]
async fn confirming_can_be_repeated() {
    let place = Place::new();
    let store = place.open().await.unwrap();
    let key = store.create_volume().await.unwrap();
    store.confirm_recovery_key(&key).await.unwrap();
    drop(store);
    std::fs::remove_file(place.volume().join("FORMAT")).unwrap();
    let store = place.open().await.unwrap();
    assert_eq!(store.volume().await, Ok(VolumeStatus::Unconfirmed));
    let right = store.confirm_recovery_key(&key).await;
    assert_eq!(right, Ok(Confirmation::Confirmed));
    person(&store, "ada").await;
}

#[tokio::test]
async fn a_volume_with_accounts_is_never_made_again() {
    let bench = Bench::new().await;
    let place = bench.place.copy();
    std::fs::remove_file(place.volume().join("FORMAT")).unwrap();
    let before = place.files();
    let store = place.open().await.unwrap();
    assert!(matches!(store.create_volume().await, Err(Error::Damaged)));
    drop(store);
    assert_eq!(place.files(), before);
}

#[tokio::test]
async fn another_root_key_opens_nothing() {
    let bench = Bench::new().await;
    let place = bench.place.copy();
    let other = Place::new();
    ready(&other.open().await.unwrap()).await;
    std::fs::copy(other.root_key(), place.root_key()).unwrap();
    assert!(matches!(place.open().await, Err(OpenError::Keyring(_))));
    std::fs::write(place.root_key(), "not a key").unwrap();
    assert!(matches!(place.open().await, Err(OpenError::RootKey(_))));
}

#[tokio::test]
async fn a_lost_or_damaged_key_file_is_made_again() {
    let bench = Bench::new().await;
    for name in ["keyring", "keyring.2"] {
        let place = bench.place.copy();
        let path = place.volume().join(name);
        let good = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        place.open().await.unwrap();
        assert_eq!(std::fs::read(&path).unwrap().len(), good.len());
        std::fs::write(&path, &good[..good.len() / 2]).unwrap();
        let again = Bench::at(place, &bench.desk.ada).await;
        assert_eq!(std::fs::read(&path).unwrap().len(), good.len());
        drop(again);
    }
}
