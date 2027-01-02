//! What's let go of, and when.

use hopmail_model::contract::{inbound, message};
use hopmail_model::{Delivery as _, Error, Filter, MailChange, Query, Time, WriteId};

use super::Bench;
use crate::time::{DELIVERY, REPLACED, TOMBSTONE, UPLOAD};

/// This long from now.
fn after(long: i64) -> Time {
    Time(Time::now().0 + long)
}

impl Bench {
    fn objects(&self) -> usize {
        self.place.files_in("objects/").len()
    }

    async fn remove_all(&self) {
        let all = self.desk.query(&Query::new(Filter::And(vec![]))).await;
        for message in all.unwrap() {
            let removed = self.desk.change(MailChange::RemoveMessage {
                message,
                unchanged_since: None,
            });
            removed.await.unwrap();
        }
    }
}

/// JRN.9.
#[tokio::test]
async fn a_removed_messages_file_stays_a_week() {
    let bench = Bench::new().await;
    bench.desk.deliver(&["Subject: hi"], "hi").await;
    bench.remove_all().await;
    bench.store.world().tidy(after(REPLACED - 60_000));
    assert_eq!(bench.objects(), 1);
    let again = bench.killed().await;
    again.store.world().tidy(after(REPLACED));
    assert_eq!(again.objects(), 0);
    let again = again.killed().await;
    assert!(again.account().ledger().state().named().is_empty());
}

#[tokio::test]
async fn an_upload_is_kept_a_day_or_as_long_as_its_message() {
    let bench = Bench::new().await;
    let desk = &bench.desk;
    let unused = desk.upload(b"unused".to_vec()).await;
    let inbox = desk.role(hopmail_model::Role::Inbox).await;
    let used = desk
        .append(inbox, message(&["Subject: used"], "used"))
        .await;
    bench.store.world().tidy(after(UPLOAD - 60_000));
    let objects = bench.session().objects();
    objects.info(unused).await.unwrap();

    bench.store.world().tidy(after(UPLOAD));
    assert_eq!(objects.info(unused).await, Err(Error::NotFound));
    objects.info(used.object).await.unwrap();
    bench.store.world().tidy(after(UPLOAD + REPLACED));
    assert_eq!(bench.objects(), 1);
    assert_eq!(
        desk.bytes(used.id).await,
        message(&["Subject: used"], "used")
    );
}

/// JRN.8.
#[tokio::test]
async fn removals_are_forgotten_after_ninety_days() {
    let bench = Bench::new().await;
    let desk = &bench.desk;
    let start = bench.session().state().await.unwrap();
    let id = desk.deliver(&["Subject: hi"], "hi").await;
    let had = bench.session().state().await.unwrap();
    bench.remove_all().await;
    let removed = bench.session().state().await.unwrap();
    desk.deliver(&["Subject: last"], "last").await;

    bench.store.world().tidy(after(TOMBSTONE - 60_000));
    let changes = desk.mail().changes(had, None).await.unwrap();
    assert_eq!(changes.messages.destroyed, [id]);

    bench.store.world().tidy(after(TOMBSTONE));
    bench.account().ledger().checkpoint(Time::now()).unwrap();
    for bench in [&bench, &bench.killed().await] {
        let mail = bench.desk.mail();
        for old in [start, had] {
            let changes = mail.changes(old, None).await;
            assert_eq!(changes, Err(Error::CannotCalculate));
        }
        let changes = mail.changes(removed, None).await;
        assert!(changes.is_err() || changes.unwrap().messages.destroyed.is_empty());
        let now = bench.session().state().await.unwrap();
        mail.changes(now, None).await.unwrap();
    }
}

#[tokio::test]
async fn a_delivery_is_remembered_thirty_days() {
    let bench = Bench::new().await;
    let to = [bench.desk.ada.address.clone()];
    let mail = inbound("once", message(&["Subject: once"], "once"));
    for (wait, repeated) in [(0, false), (DELIVERY - 60_000, true), (DELIVERY, false)] {
        bench.store.world().tidy(after(wait));
        let answer = bench.store.deliver(&mail, &to).await.remove(0).unwrap();
        assert_eq!(answer.repeated, repeated);
    }
}

/// Retention frees the journal too.
#[tokio::test]
async fn a_replaced_journal_goes_after_a_week() {
    let bench = Bench::new().await;
    for n in 0..3 {
        bench.desk.upload(format!("{n}").into_bytes()).await;
        bench.account().ledger().checkpoint(Time::now()).unwrap();
    }
    let account = bench.desk.ada.account.to_string();
    let count = || bench.place.files_in(&format!("{account}/journal")).len();
    let before = count();
    bench.account().ledger().tidy(after(0)).unwrap();
    assert_eq!(count(), before);
    bench.account().ledger().tidy(after(REPLACED)).unwrap();
    assert!(count() < before);
    bench.killed().await;
}

/// The two don't wait for each other, and neither sees half of the other's.
#[tokio::test(flavor = "multi_thread")]
async fn everything_at_once() {
    let bench = Bench::new().await;
    let to = [bench.desk.ada.address.clone()];
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..20 {
        let (store, session, to) = (bench.store.clone(), bench.desk.session.clone(), to.clone());
        tasks.spawn(async move {
            let mail = inbound(&n.to_string(), message(&["Subject: hi"], &n.to_string()));
            store.deliver(&mail, &to).await.remove(0).unwrap();
            let upload = session.objects().upload(WriteId::random(), vec![n].into());
            upload.await.unwrap();
            let world = store.world();
            tokio::task::spawn_blocking(move || world.tidy(Time::now()))
                .await
                .unwrap();
        });
    }
    tasks.join_all().await;
    let all = Query::new(Filter::And(vec![]));
    assert_eq!(bench.desk.query(&all).await.unwrap().len(), 20);
    let again = bench.killed().await;
    assert_eq!(again.desk.query(&all).await.unwrap().len(), 20);
}
