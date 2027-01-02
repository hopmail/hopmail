//! More in one write than one record holds, and a volume with no room.

use hopmail_model::contract::{inbound, keyword, message};
use hopmail_model::{
    Delivery as _, Error, Filter, MailChange, MailWrite, MessageId, MessageUpdate, NewMessage,
    Query, Role, SetChange, Time, WriteId,
};

use super::Bench;
use crate::mail::PART;
use crate::object::SPARE;
use crate::time::REPLACED;

fn remove(message: MessageId) -> MailChange {
    MailChange::RemoveMessage {
        message,
        unchanged_since: None,
    }
}

/// A record has to fit in a frame, whatever one write does.
#[tokio::test]
async fn a_write_is_split_over_as_many_records_as_it_needs() {
    let bench = Bench::new().await;
    let (desk, mail) = (&bench.desk, bench.desk.mail());
    let inbox = desk.role(Role::Inbox).await;
    let object = desk.upload(message(&["Subject: many"], "many")).await;
    let count = 2 * PART + 1;
    let add = |_| MailChange::AddMessage(NewMessage::new(object, inbox));
    desk.write((0..count).map(add).collect()).await;
    let all = desk.query(&Query::new(Filter::And(vec![]))).await.unwrap();
    assert_eq!(all.len(), count);
    let had = bench.session().state().await.unwrap();

    let mark = |id: &MessageId| {
        let mut update = MessageUpdate::new(*id);
        update.keywords = SetChange::add([keyword("$seen")]);
        MailChange::UpdateMessage(update)
    };
    let mark = MailWrite::new(all.iter().map(mark).collect());
    let marked = mail.write(&mark).await.unwrap();
    let removal = MailWrite::new(all.iter().copied().map(remove).collect());
    let removed = mail.write(&removal).await.unwrap();
    assert_eq!(removed.answers.len(), count);
    let changes = mail.changes(had, None).await.unwrap();
    assert_eq!(changes.messages.destroyed.len(), count);
    assert_eq!(changes.removed_uids.len(), count);

    let checkpointed = bench.killed().await;
    let ledger = checkpointed.account();
    ledger.ledger().checkpoint(Time::now()).unwrap();
    for again in [&bench, &bench.killed().await, &checkpointed.killed().await] {
        let mail = again.desk.mail();
        // Every part, in order.
        assert_eq!(mail.write(&mark).await.unwrap(), marked);
        assert_eq!(mail.write(&removal).await.unwrap(), removed);
        assert_eq!(mail.changes(had, None).await.unwrap(), changes);
    }
}

/// An object goes with the last message made of it, however many go at once.
#[tokio::test]
async fn an_object_stays_while_any_message_needs_it() {
    let bench = Bench::new().await;
    let desk = &bench.desk;
    let inbox = desk.role(Role::Inbox).await;
    let first = desk.deliver(&["Subject: hi"], "hi").await;
    let object = desk.message(first).await.object;
    let add = || NewMessage::new(object, inbox);
    let (second, third, fourth) = (add(), add(), add());
    let ids = [second.id, third.id, fourth.id];
    let must = || bench.account().ledger().state().named()[&object];
    desk.write(vec![
        MailChange::AddMessage(second),
        MailChange::AddMessage(third),
    ])
    .await;
    desk.write(vec![remove(first), remove(ids[0])]).await;
    assert!(must(), "one that isn't touched needs it");
    desk.write(vec![remove(ids[1]), MailChange::AddMessage(fourth)])
        .await;
    assert!(must(), "one that came with the same write needs it");
    desk.write(vec![remove(ids[2])]).await;
    assert!(!must());
}

/// With no more left than the journals need, nothing new is taken, and what's there can still be
/// removed to make room.
#[tokio::test]
async fn a_full_volume_takes_no_mail_but_lets_it_go() {
    let bench = Bench::new().await;
    let desk = &bench.desk;
    let old = desk.deliver(&["Subject: old"], "old").await;
    let full = bench.killed().await;
    let mail = inbound("new", message(&["Subject: new"], "new"));
    let to = [desk.ada.address.clone()];
    let size = mail.message.len() as u64;
    let left = |bench: &Bench, left| bench.account().files().left.set(left).unwrap();

    left(&full, SPARE + size - 1);
    assert_eq!(full.store.deliver(&mail, &to).await, [Err(Error::Full)]);
    let objects = full.session().objects();
    let upload = objects.upload(WriteId::random(), mail.message.clone());
    assert_eq!(upload.await, Err(Error::Full));
    assert_eq!(full.place.files_in("objects/").len(), 1);

    full.desk.mark(old, &["$seen"]).await;
    full.desk.write(vec![remove(old)]).await;
    assert!(full.desk.find(old).await.is_none());
    let week = Time(Time::now().0 + REPLACED);
    full.store.world().tidy(week);
    assert_eq!(full.place.files_in("objects/").len(), 0);

    // To the byte.
    left(&bench, SPARE + size);
    assert!(bench.store.deliver(&mail, &to).await[0].is_ok());
}
