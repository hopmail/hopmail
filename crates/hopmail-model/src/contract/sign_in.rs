//! Signing in, and sessions that end.

use super::*;
use crate::{Ended, Error};

async fn refused(store: &dyn Store, user: &str, password: &str) -> Option<Error> {
    let credential = Credential::AppPassword {
        user: user.into(),
        password: password.into(),
    };
    let client = Client::default();
    let session = store.sign_in(&credential, Protocol::Mail, &client).await;
    session.err()
}

/// ARC.11.
pub async fn a_password_opens_its_own_account(store: Arc<dyn Store>) {
    ready(&*store).await;
    let ada = person(&*store, "ada").await;
    let bob = person(&*store, "bob").await;
    for who in [&ada, &bob] {
        let session = who.sign_in(&*store, Protocol::Mail).await;
        assert_eq!(session.protocol(), Protocol::Mail);
        let profile = session.profile().await.unwrap();
        assert_eq!(profile.account, who.account);
        assert_eq!(profile.name, who.name);
        assert_eq!(profile.addresses, std::slice::from_ref(&who.address));
    }
    let by_name = refused(&*store, "Ada", ada.password.expose()).await;
    assert_eq!(by_name, None, "the name, in any case, will do");
}

/// PWD.12: nothing is learnt from the answer.
pub async fn every_wrong_credential_gets_the_same_answer(store: Arc<dyn Store>) {
    ready(&*store).await;
    let ada = person(&*store, "ada").await;
    let bob = person(&*store, "bob").await;
    let right = ada.password.expose();
    // The right id with another's secret, and a check that fits.
    let own: crate::Password = right.parse().unwrap();
    let others: crate::Password = bob.password.expose().parse().unwrap();
    let mixed = crate::Password::from_parts(own.id(), others.secret().expose());
    let unknown = crate::Password::generate().unwrap();
    for (user, password) in [
        ("ada", ""),
        ("ada", "secret"),
        ("ada", &right[..right.len() - 1]),
        ("ada", mixed.to_text().expose()),
        ("ada", unknown.to_text().expose()),
        ("bob", right),
        ("nobody", right),
        ("", right),
    ] {
        let answer = refused(&*store, user, password).await;
        assert_eq!(answer, Some(Error::Denied), "{user}");
    }
    assert_eq!(refused(&*store, "ada", right).await, None);
}

/// PWD.5, PWD.6.
pub async fn a_password_opens_only_its_protocols(store: Arc<dyn Store>) {
    ready(&*store).await;
    let ada = person(&*store, "ada").await;
    let new = NewAppPassword::new("wall calendar", [Protocol::Calendars]);
    let made = store.create_app_password(ada.account, &new).await.unwrap();
    let credential = Credential::AppPassword {
        user: "ada".into(),
        password: made.password,
    };
    let client = Client::default();
    let mail = store.sign_in(&credential, Protocol::Mail, &client).await;
    assert_eq!(mail.err(), Some(Error::Denied));
    let session = store.sign_in(&credential, Protocol::Calendars, &client);
    let session = session.await.ok().unwrap();
    assert_eq!(session.mail().err(), Some(Error::Unsupported));
}

/// PWD.9.
pub async fn wrong_guesses_never_lock_out_the_right_password(store: Arc<dyn Store>) {
    ready(&*store).await;
    let ada = person(&*store, "ada").await;
    let own: crate::Password = ada.password.expose().parse().unwrap();
    for _ in 0..50 {
        let guess = crate::Password::generate().unwrap();
        let guess = crate::Password::from_parts(own.id(), guess.secret().expose());
        let answer = refused(&*store, "ada", guess.to_text().expose()).await;
        assert!(matches!(
            answer,
            Some(Error::Denied | Error::SlowDown { .. })
        ));
    }
    assert_eq!(refused(&*store, "ada", ada.password.expose()).await, None);
}

/// PWD.8.
pub async fn revoking_a_password_ends_its_sessions_only(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let new = NewAppPassword::new("laptop", [Protocol::Mail]);
    let made = desk.store.create_app_password(desk.ada.account, &new).await;
    let laptop = Person {
        password: made.unwrap().password,
        ..desk.ada.clone()
    };
    let other = laptop.sign_in(&*desk.store, Protocol::Mail).await;
    let waiting = {
        let session = desk.session.clone();
        tokio::spawn(async move { session.ended().await })
    };

    let Person { account, .. } = desk.ada;
    let revoked = desk
        .store
        .revoke_app_password(account, &desk.ada.password_id);
    revoked.await.unwrap();

    assert_eq!(waiting.await.unwrap(), Ended::Revoked);
    assert_eq!(desk.session.ended().await, Ended::Revoked, "asked later");
    let over = Error::SessionEnded(Ended::Revoked);
    assert_eq!(desk.session.state().await, Err(over.clone()));
    assert_eq!(desk.session.profile().await, Err(over.clone()));
    assert_eq!(desk.mail().mailboxes().await, Err(over.clone()));
    let write = MailWrite::new(vec![]);
    assert_eq!(desk.mail().write(&write).await, Err(over));
    assert!(other.state().await.is_ok());
    let again = refused(&*desk.store, "ada", desk.ada.password.expose()).await;
    assert_eq!(again, Some(Error::Denied));
}

/// REV.6, REV.10.
pub async fn suspending_ends_every_session_until_lifted(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let bob = person(&*desk.store, "bob").await;
    let bobs = bob.sign_in(&*desk.store, Protocol::Mail).await;
    let account = desk.ada.account;
    let suspended = desk.store.set_suspended(account, true).await;
    suspended.unwrap();
    assert_eq!(desk.session.ended().await, Ended::Suspended);
    let over = Error::SessionEnded(Ended::Suspended);
    assert_eq!(desk.session.state().await, Err(over.clone()));
    let password = desk.ada.password.expose();
    let answer = refused(&*desk.store, "ada", password).await;
    assert_eq!(answer, Some(Error::Denied));
    assert!(bobs.state().await.is_ok());
    assert!(desk.store.accounts().await.unwrap()[0].suspended);

    let lifted = desk.store.set_suspended(account, false).await;
    lifted.unwrap();
    let session = desk.ada.sign_in(&*desk.store, Protocol::Mail).await;
    assert!(session.state().await.is_ok());
    let old = desk.session.state().await;
    assert_eq!(old, Err(over), "an old session stays over");
}
