//! Mail arriving, and edges.

use super::*;
use crate::{CheckToken, Delivered, EdgeCheck, Error, Filter};

const NEW: Result<Delivered, Error> = Ok(Delivered { repeated: false });
const REPEATED: Result<Delivered, Error> = Ok(Delivered { repeated: true });

async fn all(desk: &Desk) -> Vec<MessageId> {
    desk.query(&Query::new(Filter::ALL)).await.unwrap()
}

/// INB.21.
pub async fn a_recipient_exists_or_not(store: Arc<dyn Store>) {
    ready(&*store).await;
    let ada = person(&*store, "ada").await;
    for (text, exists) in [
        (ada.address.as_str(), true),
        ("ADA@Example.ORG", true),
        ("bob@example.org", false),
        ("ada@example.com", false),
    ] {
        let answer = store.recipient_exists(&address(text)).await;
        assert_eq!(answer, Ok(exists), "{text}");
    }
}

/// FLO.2, FLO.1, ACC.4.
pub async fn each_recipient_is_answered_separately(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let bob = person(&*desk.store, "bob").await;
    let bytes = message(&["Subject: hi"], "both of you\0\u{e9}");
    let to = [
        desk.ada.address.clone(),
        address("nobody@example.org"),
        bob.address.clone(),
    ];
    let answers = desk.store.deliver(&inbound("1", bytes.clone()), &to).await;
    assert_eq!(answers, [NEW, Err(Error::UnknownRecipient), NEW]);

    let id = all(&desk).await[0];
    assert_eq!(desk.bytes(id).await, bytes);
    let stored = desk.message(id).await;
    assert_eq!(stored.size, bytes.len() as u64);
    assert!(stored.keywords.is_empty());
    assert!(stored.places.contains_key(&desk.role(Role::Inbox).await));
    let bobs = bob.sign_in(&*desk.store, Protocol::Mail).await;
    let found = bobs.mail().unwrap().query(&Query::new(Filter::ALL)).await;
    assert_eq!(found.unwrap().messages.len(), 1);
}

/// INB.3: kept beside the message, which stays as it was.
pub async fn what_the_edge_said_is_kept(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let bob = person(&*desk.store, "bob").await;
    let mut mail = inbound("4XyZ", message(&["Subject: hi"], "hi"));
    mail.sender = Some(address("eve@example.com"));
    mail.results = Some("mx; dmarc=pass".into());
    mail.tls = [("version".to_owned(), "TLSv1.3".to_owned())].into();
    mail.internationalized = true;
    let to = [desk.ada.address.clone(), bob.address];
    desk.store.deliver(&mail, &to).await;
    let id = all(&desk).await[0];
    let facts = desk.mail().delivery(id).await.unwrap().unwrap();
    assert_eq!(facts.edge, mail.edge);
    assert_eq!(facts.edge_id, mail.edge_id);
    assert_eq!(facts.sender, mail.sender);
    assert_eq!(facts.recipient, desk.ada.address);
    assert_eq!(facts.results, mail.results);
    assert_eq!(facts.tls, mail.tls);
    assert!(facts.internationalized);

    let drafts = desk.role(Role::Drafts).await;
    let own = desk.append(drafts, message(&["Subject: draft"], "")).await;
    assert_eq!(desk.mail().delivery(own.id).await, Ok(None));
    let nothing = desk.mail().delivery(MessageId::random()).await;
    assert_eq!(nothing, Err(Error::NotFound));
}

/// FIL.5.
pub async fn junk_is_filed_as_junk(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let mut mail = inbound("1", message(&["Subject: win"], "a prize"));
    mail.junk = true;
    let to = [desk.ada.address.clone()];
    assert_eq!(desk.store.deliver(&mail, &to).await, [NEW]);
    let places = desk.message(all(&desk).await[0]).await.places;
    let places: Vec<_> = places.into_keys().collect();
    assert_eq!(places, [desk.role(Role::Junk).await]);
}

/// FLO.3.
pub async fn a_repeat_is_recognised(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let mail = inbound("1", message(&["Subject: hi"], "hi"));
    let to = [desk.ada.address.clone()];
    assert_eq!(desk.store.deliver(&mail, &to).await, [NEW]);
    let state = desk.session.state().await;
    assert_eq!(desk.store.deliver(&mail, &to).await, [REPEATED]);
    assert_eq!(all(&desk).await.len(), 1);
    assert_eq!(desk.session.state().await, state);

    // Not even once its owner removed it.
    let message = all(&desk).await[0];
    let removed = desk.change(MailChange::RemoveMessage {
        message,
        unchanged_since: None,
    });
    assert_eq!(removed.await, Ok(Applied::Removed));
    assert_eq!(desk.store.deliver(&mail, &to).await, [REPEATED]);
    assert_eq!(all(&desk).await, []);
}

/// FLO.3: queue ids are used again, so the id alone proves nothing.
pub async fn only_the_same_delivery_is_a_repeat(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let second = address("countess@example.org");
    let both = [desk.ada.address.clone(), second.clone()];
    let changed = desk.store.set_addresses(desk.ada.account, &both).await;
    changed.unwrap();
    let first = inbound("1", message(&["Subject: hi"], "hi"));
    let to = [desk.ada.address.clone()];
    assert_eq!(desk.store.deliver(&first, &to).await, [NEW]);

    let mut other_edge = first.clone();
    other_edge.edge = EdgeName("mx2".into());
    let other_id = inbound("2", first.message.to_vec());
    let other_message = inbound("1", message(&["Subject: hi"], "ho"));
    for other in [&other_edge, &other_id, &other_message] {
        assert_eq!(desk.store.deliver(other, &to).await, [NEW]);
    }
    let other_recipient = desk.store.deliver(&first, &[second]).await;
    assert_eq!(other_recipient, [NEW]);

    let mut without = first.clone();
    without.edge_id = None;
    for _ in 0..2 {
        assert_eq!(desk.store.deliver(&without, &to).await, [NEW]);
    }
    assert_eq!(all(&desk).await.len(), 7);
}

/// FLO.4.
pub async fn an_unparsed_message_is_stored_all_the_same(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let to = [desk.ada.address.clone()];
    for bytes in [
        message(&["X-Fake-Parse: fail"], "hi"),
        b"\xff\xfe no header at all".to_vec(),
        Vec::new(),
    ] {
        let before = desk.session.state().await.unwrap();
        let mail = inbound("1", bytes.clone());
        assert_eq!(desk.store.deliver(&mail, &to).await, [NEW]);
        let changes = desk.mail().changes(before, None).await.unwrap();
        let id = changes.messages.created[0];
        assert!(!desk.message(id).await.parsed);
        assert_eq!(desk.bytes(id).await, bytes);
        let summaries = desk.mail().summaries(&[id]).await.unwrap();
        assert!(summaries[0].is_some(), "an empty one, not none");
    }
    let whole = desk.deliver(&["Subject: hi"], "hi").await;
    assert!(desk.message(whole).await.parsed);
}

/// REV.7.
pub async fn a_suspended_account_still_receives(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let Person {
        account, address, ..
    } = &desk.ada;
    desk.store.set_suspended(*account, true).await.unwrap();
    assert_eq!(desk.store.recipient_exists(address).await, Ok(true));
    let mail = inbound("1", message(&["Subject: hi"], "hi"));
    let answers = desk.store.deliver(&mail, std::slice::from_ref(address));
    assert_eq!(answers.await, [NEW]);
    desk.store.set_suspended(*account, false).await.unwrap();
    let session = desk.ada.sign_in(&*desk.store, Protocol::Mail).await;
    let all = Query::new(Filter::ALL);
    let found = session.mail().unwrap().query(&all).await;
    assert_eq!(found.unwrap().messages.len(), 1);
}

/// INB.25.
pub async fn an_edge_is_believed_once_its_check_passed(store: Arc<dyn Store>) {
    ready(&*store).await;
    let (edge, other) = (EdgeName("mx".into()), EdgeName("mx2".into()));
    assert_eq!(store.edge_check(&edge).await, Ok(EdgeCheck::Never));
    let token = store.start_edge_check(&edge).await.unwrap();
    let waiting = store.edge_check(&edge).await.unwrap();
    assert!(matches!(waiting, EdgeCheck::Waiting { .. }) && !waiting.passed());
    let passed = store.complete_edge_check(&edge, &token, true).await;
    assert!(passed.as_ref().unwrap().passed());
    assert_eq!(store.edge_check(&edge).await, passed);
    assert_eq!(store.edge_check(&other).await, Ok(EdgeCheck::Never));

    // Asking again is doubting the first answer.
    let token = store.start_edge_check(&edge).await.unwrap();
    assert!(!store.edge_check(&edge).await.unwrap().passed());
    let failed = store.complete_edge_check(&edge, &token, false).await;
    assert!(matches!(failed, Ok(EdgeCheck::Failed { .. })));
    assert!(!store.edge_check(&edge).await.unwrap().passed());
}

/// INB.25: a stray test message proves nothing.
pub async fn a_check_is_completed_by_its_own_token(store: Arc<dyn Store>) {
    ready(&*store).await;
    let (edge, other) = (EdgeName("mx".into()), EdgeName("mx2".into()));
    let old = store.start_edge_check(&edge).await.unwrap();
    let token = store.start_edge_check(&edge).await.unwrap();
    let others = store.start_edge_check(&other).await.unwrap();
    for wrong in [&old, &others, &CheckToken("guess".into())] {
        let answer = store.complete_edge_check(&edge, wrong, true).await;
        assert_eq!(answer, Err(Error::NotFound));
    }
    let waiting = store.edge_check(&edge).await.unwrap();
    assert!(matches!(waiting, EdgeCheck::Waiting { .. }));
    let passed = store.complete_edge_check(&edge, &token, true).await;
    assert!(passed.unwrap().passed());
    let again = store.complete_edge_check(&edge, &token, false).await;
    assert_eq!(again, Err(Error::NotFound), "a token works once");
    assert!(store.edge_check(&edge).await.unwrap().passed());
}
