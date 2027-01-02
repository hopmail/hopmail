//! The volume, accounts and app passwords.

use super::*;
use crate::{Error, VolumeStatus};

/// KEY.5.
pub async fn a_volume_is_ready_once_its_recovery_key_is_typed_back(store: Arc<dyn Store>) {
    assert_eq!(store.volume().await, Ok(VolumeStatus::Absent));
    let key = store.create_volume().await.unwrap();
    assert_eq!(store.volume().await, Ok(VolumeStatus::Unconfirmed));
    let confirmed = store.confirm_recovery_key(&key).await;
    assert_eq!(confirmed, Ok(Confirmation::Confirmed));
    assert_eq!(store.volume().await, Ok(VolumeStatus::Ready));

    let again = store.create_volume().await;
    assert_eq!(again.unwrap_err(), Error::AlreadyExists);
    assert_eq!(store.accounts().await, Ok(vec![]));
    let confirmed = store.confirm_recovery_key(&key).await;
    assert_eq!(confirmed, Ok(Confirmation::Confirmed));
}

/// KEY.5.
pub async fn a_wrong_recovery_key_is_told_from_a_mistyped_one(store: Arc<dyn Store>) {
    let old = store.create_volume().await.unwrap();
    let key = store.create_volume().await.unwrap();
    let typed = |text: &str| SecretText::from(text);
    let mut cut = key.expose().to_owned();
    cut.pop();
    for mistyped in ["", "what was it", &cut] {
        let answer = store.confirm_recovery_key(&typed(mistyped)).await;
        assert_eq!(answer, Ok(Confirmation::Mistyped));
    }
    let answer = store.confirm_recovery_key(&old).await;
    assert_eq!(answer, Ok(Confirmation::Wrong));
    assert_eq!(store.volume().await, Ok(VolumeStatus::Unconfirmed));
    let answer = store.confirm_recovery_key(&key).await;
    assert_eq!(answer, Ok(Confirmation::Confirmed));
}

/// KEY.5: whatever isn't about making the volume waits for it.
pub async fn nothing_works_before_the_volume_is_ready(store: Arc<dyn Store>) {
    let ada = address("ada@example.org");
    let credential = Credential::AppPassword {
        user: "ada".into(),
        password: crate::Password::generate().unwrap().to_text(),
    };
    for _ in 0..2 {
        let refused = Error::NotReady;
        let new = NewAccount::new("ada", [ada.clone()]);
        assert_eq!(store.create_account(&new).await, Err(refused.clone()));
        assert_eq!(store.accounts().await, Err(refused.clone()));
        assert_eq!(store.recipient_exists(&ada).await, Err(refused.clone()));
        let mail = inbound("1", message(&["Subject: hi"], "hi"));
        let answers = store.deliver(&mail, std::slice::from_ref(&ada)).await;
        assert_eq!(answers, [Err(refused.clone())]);
        let edge = EdgeName("mx".into());
        assert_eq!(store.edge_check(&edge).await, Err(refused.clone()));
        let client = Client::default();
        let session = store.sign_in(&credential, Protocol::Mail, &client).await;
        assert_eq!(session.err(), Some(refused));
        // The second time round there's a volume, not confirmed yet.
        store.create_volume().await.unwrap();
    }
}

/// Losing the first key before it was confirmed costs nothing.
pub async fn an_unconfirmed_volume_can_be_made_again(store: Arc<dyn Store>) {
    let first = store.create_volume().await.unwrap();
    let second = store.create_volume().await.unwrap();
    assert_ne!(first.expose(), second.expose());
    let confirmed = store.confirm_recovery_key(&second).await;
    assert_eq!(confirmed, Ok(Confirmation::Confirmed));
}

/// Names and addresses, in any case.
pub async fn a_name_or_address_belongs_to_one_account(store: Arc<dyn Store>) {
    ready(&*store).await;
    let ada = person(&*store, "ada").await;
    for (name, mail) in [("ADA", "other@example.org"), ("other", "Ada@Example.org")] {
        let new = NewAccount::new(name, [address(mail)]);
        let refused = store.create_account(&new).await;
        assert_eq!(refused, Err(Error::AlreadyExists), "{name}");
    }
    let bob = person(&*store, "bob").await;
    let all = store.accounts().await.unwrap();
    let ids: Vec<_> = all.iter().map(|a| a.id).collect();
    assert_eq!(ids, [ada.account, bob.account]);
    assert_eq!(all[0].addresses, [ada.address]);
}

/// An address moves with its mail staying where it is.
pub async fn addresses_can_be_changed(store: Arc<dyn Store>) {
    ready(&*store).await;
    let ada = person(&*store, "ada").await;
    let bob = person(&*store, "bob").await;
    let taken = [ada.address.clone(), bob.address.clone()];
    let refused = store.set_addresses(ada.account, &taken).await;
    assert_eq!(refused, Err(Error::AlreadyExists));
    assert_eq!(store.recipient_exists(&ada.address).await, Ok(true));

    let new = address("countess@example.org");
    let changed = store
        .set_addresses(ada.account, std::slice::from_ref(&new))
        .await;
    assert_eq!(changed, Ok(()));
    assert_eq!(store.recipient_exists(&ada.address).await, Ok(false));
    assert_eq!(store.recipient_exists(&new).await, Ok(true));
    let session = store
        .sign_in(
            &Credential::AppPassword {
                user: new.as_str().to_owned(),
                password: ada.password.clone(),
            },
            Protocol::Mail,
            &Client::default(),
        )
        .await;
    let profile = session.ok().unwrap().profile().await.unwrap();
    assert_eq!(profile.addresses, [new]);

    let nobody = store.set_addresses(AccountId::random(), &[]).await;
    assert_eq!(nobody, Err(Error::NotFound));
}

/// PWD.3, PWD.5, PWD.10.
pub async fn an_app_password_is_listed_without_its_secret(store: Arc<dyn Store>) {
    ready(&*store).await;
    let ada = person(&*store, "ada").await;
    let none = NewAppPassword::new("nothing", []);
    let refused = store.create_app_password(ada.account, &none).await;
    assert!(matches!(refused, Err(Error::Invalid(_))));

    let phone = NewAppPassword::new("phone", [Protocol::Mail]);
    let made = store.create_app_password(ada.account, &phone).await;
    let made = made.unwrap();
    let parsed: crate::Password = made.password.expose().parse().unwrap();
    assert_eq!(parsed.id(), made.info.id);

    let listed = store.app_passwords(ada.account).await.unwrap();
    assert_eq!(listed[1], made.info);
    assert_eq!(listed[1].protocols, [Protocol::Mail].into());
    assert_eq!(listed[1].last_use, None);
    let shown = format!("{listed:?}");
    assert!(!shown.contains(parsed.secret().expose()));

    let credential = Credential::AppPassword {
        user: "ada".into(),
        password: made.password,
    };
    let client = Client::at(Some("192.0.2.77".parse().unwrap()));
    let session = store.sign_in(&credential, Protocol::Mail, &client).await;
    assert!(session.is_ok());
    let listed = store.app_passwords(ada.account).await.unwrap();
    let last = listed[1].last_use.as_ref().unwrap();
    assert_eq!(last.network.as_deref(), Some("192.0.2.0/24"));
}

/// Only the account's own, and only once.
pub async fn a_revoked_password_is_gone(store: Arc<dyn Store>) {
    ready(&*store).await;
    let ada = person(&*store, "ada").await;
    let bob = person(&*store, "bob").await;
    let others = store.revoke_app_password(bob.account, &ada.password_id);
    assert_eq!(others.await, Err(Error::NotFound));
    let own = store.revoke_app_password(ada.account, &ada.password_id);
    assert_eq!(own.await, Ok(()));
    assert_eq!(store.app_passwords(ada.account).await, Ok(vec![]));
    let again = store.revoke_app_password(ada.account, &ada.password_id);
    assert_eq!(again.await, Err(Error::NotFound));
}
