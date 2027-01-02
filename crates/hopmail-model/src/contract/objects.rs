//! Objects and uploads.

use super::*;
use crate::{Error, Filter};

pub async fn an_object_is_read_whole_or_in_part(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let bytes: Vec<u8> = (0..200_000u32).flat_map(u32::to_le_bytes).collect();
    let id = desk.upload(bytes.clone()).await;
    let objects = desk.session.objects();
    let size = objects.info(id).await.unwrap().size;
    assert_eq!(size, bytes.len() as u64);
    let read = async |start, len| {
        let range = ByteRange { start, len };
        objects.read(id, range).await.unwrap().to_vec()
    };
    let whole = objects.read(id, ByteRange::WHOLE).await.unwrap();
    assert_eq!(*whole, *bytes);
    assert_eq!(read(65_530, 20).await, bytes[65_530..65_550]);
    assert_eq!(read(size - 3, 10).await, bytes[bytes.len() - 3..]);
    assert_eq!(read(size, 10).await, b"");
    assert_eq!(read(u64::MAX, u64::MAX).await, b"");
    assert_eq!(read(5, 0).await, b"");
    let unknown = ObjectId::random();
    assert_eq!(objects.info(unknown).await, Err(Error::NotFound));
    let nothing = objects.read(unknown, ByteRange::WHOLE).await;
    assert_eq!(nothing, Err(Error::NotFound));
}

pub async fn an_upload_is_no_message_until_it_is_added(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let before = desk.session.state().await.unwrap();
    let bytes = message(&["Subject: hi"], "hi");
    let object = desk.upload(bytes.clone()).await;
    let none = desk.query(&Query::new(Filter::ALL)).await;
    assert_eq!(none, Ok(vec![]));
    let changes = desk.mail().changes(before, None).await.unwrap();
    assert!(changes.messages.is_empty() && changes.mailboxes.is_empty());

    let mut new = NewMessage::new(object, desk.role(Role::Drafts).await);
    new.keywords = [keyword(Keyword::DRAFT)].into();
    new.received = Some(crate::Time(1_700_000_000_000));
    let added = desk
        .changed_message(MailChange::AddMessage(new.clone()))
        .await;
    assert_eq!((added.id, added.object), (new.id, object));
    assert_eq!(added.keywords, new.keywords);
    assert_eq!(Some(added.received), new.received);
    assert_eq!(desk.bytes(new.id).await, bytes);
}

/// FLO.9.
pub async fn an_upload_retried_is_the_same_object(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let objects = desk.session.objects();
    let id = WriteId::random();
    let bytes = crate::Plaintext::new(&b"photo"[..]);
    let first = objects.upload(id, bytes.clone()).await.unwrap();
    let retried = objects.upload(id, bytes.clone()).await;
    assert_eq!(retried, Ok(first.clone()));
    let other = objects.upload(WriteId::random(), bytes).await.unwrap();
    assert_ne!(other.id, first.id, "never deduplicated (STO.7)");
}

/// An upload is kept for a day, whatever becomes of a message made from it meanwhile.
pub async fn an_upload_outlives_its_message(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let objects = desk.session.objects();
    let id = WriteId::random();
    let bytes = crate::Plaintext::from(message(&["Subject: hi"], "hi"));
    let upload = objects.upload(id, bytes.clone()).await.unwrap();
    let drafts = desk.role(Role::Drafts).await;
    for _ in 0..2 {
        let add = MailChange::AddMessage(NewMessage::new(upload.id, drafts));
        let message = desk.changed_message(add).await.id;
        let gone = desk.change(MailChange::RemoveMessage {
            message,
            unchanged_since: None,
        });
        gone.await.unwrap();
        let retried = objects.upload(id, bytes.clone()).await;
        assert_eq!(retried, Ok(upload.clone()));
        let read = objects.read(upload.id, ByteRange::WHOLE).await;
        assert_eq!(read, Ok(bytes.clone()));
    }
}

/// ARC.11, PWD.5.
pub async fn objects_are_their_own_accounts(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let bob = person(&*desk.store, "bob").await;
    let id = desk.deliver(&["Subject: hi"], "hi").await;
    let object = desk.message(id).await.object;
    let bobs = bob.sign_in(&*desk.store, Protocol::Mail).await;
    let calendars = desk.ada.sign_in(&*desk.store, Protocol::Calendars).await;
    for session in [bobs, calendars] {
        let read = session.objects().read(object, ByteRange::WHOLE).await;
        assert_eq!(read, Err(Error::NotFound));
        let info = session.objects().info(object).await;
        assert_eq!(info, Err(Error::NotFound));
    }
}

pub async fn an_object_tells_what_it_is_in(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let drafts = desk.role(Role::Drafts).await;
    let one = desk.append(drafts, message(&["Subject: hi"], "")).await;
    let again = NewMessage::new(one.object, drafts);
    let two = desk.changed_message(MailChange::AddMessage(again)).await;
    let unused = desk.upload(b"photo".to_vec()).await;
    let asked = [unused, one.object, ObjectId::random()];
    let mut holding = desk.mail().holding(&asked).await.unwrap();
    holding[1].sort_unstable();
    let mut both = vec![one.id, two.id];
    both.sort_unstable();
    assert_eq!(holding, [vec![], both, vec![]]);

    // The bytes stay for as long as a message needs them.
    let gone = desk.change(MailChange::RemoveMessage {
        message: one.id,
        unchanged_since: None,
    });
    gone.await.unwrap();
    assert_eq!(desk.bytes(two.id).await, message(&["Subject: hi"], ""));
}
