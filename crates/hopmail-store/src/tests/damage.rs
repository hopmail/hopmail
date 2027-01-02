//! Files that were changed, swapped, lost or put back, and what can be read in them.

use std::fs;

use hopmail_model::contract::{address, inbound, message, person};
use hopmail_model::{
    Accounts as _, Delivery as _, Error, Filter, Matching, NewAppPassword, Protocol, Query,
    TextField, Time,
};

use super::Bench;

/// JRN.7: both are this account's, sealed with its key, and whole.
#[tokio::test]
async fn a_swapped_object_is_caught() {
    let bench = Bench::new().await;
    let desk = &bench.desk;
    let first = desk.deliver(&["Subject: one"], "the same length").await;
    let second = desk.deliver(&["Subject: two"], "the same length").await;
    let place = bench.place.copy();
    let objects = place.files_in("objects/");
    let [a, b] = [0, 1].map(|i| fs::read(place.at(&objects[i])).unwrap());
    fs::write(place.at(&objects[0]), b).unwrap();
    fs::write(place.at(&objects[1]), a).unwrap();
    let again = Bench::at(place, &desk.ada).await;
    for id in [first, second] {
        let object = again.desk.message(id).await.object;
        let read = again.session().objects();
        let read = read.read(object, hopmail_model::ByteRange::WHOLE).await;
        assert_eq!(read, Err(Error::Damaged));
    }
}

/// The others are found, and the answer says that it isn't all.
#[tokio::test]
async fn a_damaged_message_is_left_out_of_a_search() {
    let bench = Bench::new().await;
    let desk = &bench.desk;
    let text = |text: &str| {
        Query::new(Filter::Text {
            field: TextField::Anywhere,
            text: text.to_owned(),
            matching: Matching::Words,
        })
    };
    let good = desk.deliver(&["Subject: good"], "needle").await;
    let place = bench.place.copy();
    let kept = place.files_in("objects/");
    desk.deliver(&["Subject: bad"], "needle").await;
    let place = bench.place.copy();
    let mut bad = place.files_in("objects/");
    bad.retain(|path| !kept.contains(path));
    let path = place.at(&bad[0]);
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(path, bytes).unwrap();
    let again = Bench::at(place, &desk.ada).await;
    let found = again.desk.mail().query(&text("needle")).await.unwrap();
    assert_eq!((found.messages, found.partial), (vec![good], true));
    let found = desk.mail().query(&text("needle")).await.unwrap();
    assert_eq!((found.messages.len(), found.partial), (2, false));
}

/// STO.4: nothing anyone said, or is called, can be read in any file.
#[tokio::test]
async fn nothing_can_be_read_without_the_key() {
    let bench = Bench::new().await;
    let desk = &bench.desk;
    let mut mail = inbound(
        "edge-id-secret",
        message(&["Subject: subjsecret"], "bodysecret"),
    );
    mail.sender = Some(address("sendersecret@example.com"));
    bench
        .store
        .deliver(&mail, std::slice::from_ref(&desk.ada.address))
        .await;
    desk.make_mailbox("Mailboxsecret").await;
    let first = desk.query(&Query::new(Filter::And(vec![]))).await.unwrap()[0];
    desk.mark(first, &["keywordsecret"]).await;
    desk.upload(b"uploadsecret".to_vec()).await;
    let bob = person(&*bench.store, "bobsecret").await;
    let new = NewAppPassword::new("devicesecret", [Protocol::Mail]);
    let made = bench.store.create_app_password(bob.account, &new).await;
    let password = made.unwrap().password;
    let now = Time::now();
    bench.account().ledger().checkpoint(now).unwrap();
    bench.store.world().server().checkpoint(now).unwrap();

    let secret = password.expose().rsplit('_').next().unwrap();
    for path in bench.place.files_in("volume/") {
        let bytes = fs::read(bench.place.at(&path)).unwrap();
        let text = String::from_utf8_lossy(&bytes).to_lowercase();
        for word in ["secret", "ada", "example", "inbox", secret] {
            // Three letters turn up in random bytes.
            let chance = word == "ada";
            assert!(chance || !text.contains(word), "{word} in {path:?}");
        }
    }
}

/// JRN.11: both copies of an account's journal were put back, together.
#[tokio::test]
async fn an_account_that_went_back_in_time_is_not_served() {
    let bench = Bench::new().await;
    let bob = person(&*bench.store, "bob").await;
    let old = bench.place.copy();
    bench.desk.deliver(&["Subject: lost"], "lost").await;
    bench.store.world().tidy(Time::now());
    let place = bench.place.copy();
    let account = bench.desk.ada.account.to_string();
    for path in place.files_in(&account) {
        if path.to_str().unwrap().contains("/journal") {
            fs::remove_file(place.at(path)).unwrap();
        }
    }
    for path in old.files_in(&account) {
        if path.to_str().unwrap().contains("/journal") {
            fs::copy(old.at(&path), place.at(&path)).unwrap();
        }
    }
    let store = place.open().await.unwrap();
    let mail = inbound("next", message(&["Subject: next"], "next"));
    let to = [bench.desk.ada.address.clone(), bob.address.clone()];
    let answers = store.deliver(&mail, &to).await;
    assert_eq!(answers[0], Err(Error::Damaged));
    assert!(answers[1].is_ok());
    let client = hopmail_model::Client::default();
    let refused = {
        use hopmail_model::SignIn as _;
        let credential = bench.desk.ada.credential();
        store.sign_in(&credential, Protocol::Mail, &client).await
    };
    assert_eq!(refused.err(), Some(Error::Damaged));
    bob.sign_in(&store, Protocol::Mail).await;
}

/// It was cut short after the account's journal was made, and before the server's journal had it.
#[tokio::test]
async fn an_account_that_was_half_made_can_be_made() {
    let bench = Bench::new().await;
    let place = bench.place.copy();
    let bob = person(&*bench.store, "bob").await;
    for path in bench.place.files() {
        let name = path.to_str().unwrap();
        if name.contains(&bob.account.to_string()) || name.contains("keyring") {
            fs::create_dir_all(place.at(&path).parent().unwrap()).unwrap();
            fs::copy(bench.place.at(&path), place.at(&path)).unwrap();
        }
    }
    let store = place.open().await.unwrap();
    assert_eq!(store.accounts().await.unwrap().len(), 1);
    let again = person(&store, "bob").await;
    assert_ne!(again.account, bob.account);
    again.sign_in(&store, Protocol::Mail).await;
    assert_eq!(place.files_in(&bob.account.to_string()).len(), 2);
}

#[tokio::test]
async fn an_object_nothing_names_is_kept() {
    let bench = Bench::new().await;
    let place = bench.place.copy();
    let id = bench.desk.upload(b"stray".to_vec()).await;
    let stray = bench.place.files_in("objects/").remove(0);
    fs::create_dir_all(place.at(&stray).parent().unwrap()).unwrap();
    fs::copy(bench.place.at(&stray), place.at(&stray)).unwrap();
    let again = Bench::at(place, &bench.desk.ada).await;
    let info = again.session().objects().info(id).await;
    assert_eq!(info, Err(Error::NotFound));
    again.store.world().tidy(Time(i64::MAX / 2));
    assert!(again.place.at(&stray).exists());
}

/// JRN.6: the second copy is short and the first is damaged at the recorded commit, so what's left
/// verifies and stands before it. Opening it would cut the first copy down to that.
#[tokio::test]
async fn a_refused_account_is_left_as_it_is() {
    let bench = Bench::new().await;
    let account = bench.desk.ada.account.to_string();
    let [first, second] = ["journal", "journal.2"].map(|copy| {
        let files = bench.place.files_in(&format!("{account}/{copy}/"));
        assert_eq!(files.len(), 1);
        files[0].clone()
    });
    let short = fs::read(bench.place.at(&second)).unwrap();
    bench.desk.deliver(&["Subject: lost"], "lost").await;
    bench.store.world().tidy(Time::now());

    let place = bench.place.copy();
    let mut damaged = fs::read(place.at(&first)).unwrap();
    assert!(damaged.len() > short.len());
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(place.at(&first), damaged).unwrap();
    fs::write(place.at(&second), short).unwrap();
    let bytes = || {
        let files = place.files_in(&account).into_iter();
        files
            .map(|path| (fs::read(place.at(&path)).unwrap(), path))
            .collect::<Vec<_>>()
    };
    let before = bytes();
    let store = place.open().await.unwrap();
    let mail = inbound("next", message(&["Subject: next"], "next"));
    let to = [bench.desk.ada.address.clone()];
    assert_eq!(store.deliver(&mail, &to).await, [Err(Error::Damaged)]);
    store.close().await.unwrap();
    assert!(bytes() == before, "its files were changed");
}
