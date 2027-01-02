//! A store that's killed and started again gives the answers it gave before.

use std::fmt::Write as _;
use std::path::Path;

use hopmail_model::contract::{address, inbound, message, person};
use hopmail_model::{
    Accounts as _, ByteRange, Contents, Delivery as _, EdgeChecks as _, EdgeName, Filter,
    MailChange, MailWrite, MailboxUpdate, MessageUpdate, NewAppPassword, NewMailbox, NewMessage,
    Protocol, Query, Role, State, Time, WriteId,
};

use super::Bench;

/// Everything a front end can ask, as text.
async fn all(bench: &Bench, since: &[State]) -> String {
    let (store, mail) = (&bench.store, bench.desk.mail());
    let mut said = String::new();
    let now = mail.mailboxes().await.unwrap();
    for mailbox in &now.mailboxes {
        let list = mail.list(mailbox.id, None, usize::MAX).await;
        writeln!(said, "{mailbox:?}\n{list:?}").unwrap();
    }
    let found = mail.query(&Query::new(Filter::And(vec![]))).await.unwrap();
    for id in &found.messages {
        let message = bench.desk.message(*id).await;
        let bytes = bench.desk.bytes(*id).await;
        writeln!(said, "{message:?} {bytes:?}").unwrap();
        writeln!(said, "{:?}", mail.threads(&[message.thread]).await).unwrap();
        writeln!(said, "{:?}", mail.holding(&[message.object]).await).unwrap();
        writeln!(said, "{:?}", mail.delivery(*id).await).unwrap();
    }
    writeln!(said, "{:?}", mail.summaries(&found.messages).await).unwrap();
    for state in since {
        writeln!(said, "{:?}", mail.changes(*state, None).await).unwrap();
    }
    writeln!(said, "{found:?} {:?}", now.state).unwrap();
    writeln!(said, "{:?}", store.accounts().await).unwrap();
    for mut password in store.app_passwords(bench.desk.ada.account).await.unwrap() {
        // Only written down once an hour.
        password.last_use = None;
        writeln!(said, "{password:?}").unwrap();
    }
    let check = store.edge_check(&EdgeName("mx".into())).await;
    writeln!(said, "{check:?}").unwrap();
    said
}

/// Kills and starts it, with and without checkpoints, and compares.
async fn same(bench: &Bench, since: &mut Vec<State>, after: &str) {
    since.push(bench.session().state().await.unwrap());
    let before = all(bench, since).await;
    let again = bench.killed().await;
    assert_eq!(all(&again, since).await, before, "after {after}");
    let now = Time::now();
    again.account().ledger().checkpoint(now).unwrap();
    again.store.world().server().checkpoint(now).unwrap();
    assert_eq!(all(&again, since).await, before, "{after}, checkpoint");
    let again = again.killed().await;
    assert_eq!(
        all(&again, since).await,
        before,
        "{after}, after a checkpoint"
    );
}

#[tokio::test]
async fn every_kind_of_change_survives() {
    let bench = Bench::new().await;
    let (desk, store) = (&bench.desk, &bench.store);
    let mut since = Vec::new();
    same(&bench, &mut since, "nothing").await;

    let first = desk
        .deliver(&["Subject: hi", "Message-ID: <a@x>"], "hi")
        .await;
    same(&bench, &mut since, "a delivery").await;
    let answer = ["Subject: Re: hi", "Message-ID: <b@x>", "References: <a@x>"];
    let second = desk.deliver(&answer, "hello").await;
    same(&bench, &mut since, "an answer").await;
    let mut odd = inbound("odd", message(&["X-Fake-Parse: fail"], "?"));
    odd.internationalized = true;
    odd.junk = true;
    odd.sender = Some("someone@example.com".parse().unwrap());
    let answers = store
        .deliver(&odd, std::slice::from_ref(&desk.ada.address))
        .await;
    assert!(answers[0].is_ok());
    same(&bench, &mut since, "junk that can't be read").await;

    let lists = desk.make_mailbox("Lists").await;
    let mut inner = NewMailbox::new("Inner".parse().unwrap());
    inner.parent = Some(lists);
    let inner = desk.changed_mailbox(MailChange::CreateMailbox(inner)).await;
    same(&bench, &mut since, "new mailboxes").await;
    desk.copy(first, lists).await;
    desk.mark(first, &["$seen", "work"]).await;
    same(&bench, &mut since, "a copy and keywords").await;
    let mut update = MessageUpdate::new(first);
    update.deleted = Some((lists, true));
    desk.changed_message(MailChange::UpdateMessage(update))
        .await;
    same(&bench, &mut since, "a deleted mark").await;
    let mut update = MailboxUpdate::new(inner.id);
    update.name = Some("Renamed".parse().unwrap());
    update.parent = Some(None);
    update.sort_order = Some(7);
    desk.changed_mailbox(MailChange::UpdateMailbox(update))
        .await;
    same(&bench, &mut since, "a mailbox renamed and moved").await;
    let own = desk
        .append(inner.id, message(&["Subject: own"], "me"))
        .await;
    same(&bench, &mut since, "an append").await;

    let out = MailChange::TakeOut {
        message: first,
        mailbox: lists,
        unchanged_since: None,
    };
    let remove = |message| MailChange::RemoveMessage {
        message,
        unchanged_since: None,
    };
    let remove_mailbox = |mailbox| MailChange::RemoveMailbox {
        mailbox,
        contents: Contents::TakeOut,
        unchanged_since: None,
    };
    let inbox = desk.role(Role::Inbox).await;
    for (change, what) in [
        (out, "a message taken out"),
        (remove(second), "a message removed"),
        (remove_mailbox(inner.id), "a full mailbox removed"),
        (remove_mailbox(inbox), "a refusal"),
    ] {
        let refused = desk.change(change).await.is_err();
        assert_eq!(refused, what == "a refusal");
        same(&bench, &mut since, what).await;
    }
    assert!(desk.find(own.id).await.is_none());

    let new = NewAppPassword::new("other", [Protocol::Mail]);
    let other = store.create_app_password(desk.ada.account, &new).await;
    same(&bench, &mut since, "an app password").await;
    let id = other.unwrap().info.id;
    let revoked = store.revoke_app_password(desk.ada.account, &id).await;
    revoked.unwrap();
    same(&bench, &mut since, "one revoked").await;
    let bob = person(&**store, "bob").await;
    same(&bench, &mut since, "another account").await;
    let addresses = [address("b@example.org"), address("bob@example.com")];
    let set = store.set_addresses(bob.account, &addresses).await;
    set.unwrap();
    same(&bench, &mut since, "other addresses").await;
    store.set_suspended(bob.account, true).await.unwrap();
    same(&bench, &mut since, "a suspension").await;
    let edge = EdgeName("mx".into());
    let token = store.start_edge_check(&edge).await.unwrap();
    same(&bench, &mut since, "a check started").await;
    let checked = store.complete_edge_check(&edge, &token, true).await;
    checked.unwrap();
    same(&bench, &mut since, "a check passed").await;
}

#[tokio::test]
async fn a_client_goes_on_from_the_next_uid_and_thread() {
    let bench = Bench::new().await;
    let first = ["Subject: hi", "Message-ID: <a@x>"];
    let first = bench.desk.deliver(&first, "hi").await;
    let old = bench.desk.message(first).await;
    bench
        .desk
        .write(vec![MailChange::RemoveMessage {
            message: first,
            unchanged_since: None,
        }])
        .await;
    let inbox = bench.desk.role(Role::Inbox).await;
    let next = ["Subject: hi", "Message-ID: <b@x>"];
    let second = bench.desk.deliver(&next, "again").await;
    for _ in 0..2 {
        let again = bench.killed().await;
        let answer = ["Subject: Re: hi", "Message-ID: <c@x>", "References: <b@x>"];
        let third = again.desk.deliver(&answer, "yes").await;
        let (second, third) = (
            again.desk.message(second).await,
            again.desk.message(third).await,
        );
        // Its key came from the journal: nothing was parsed again.
        assert_eq!(second.thread, third.thread);
        assert!(third.places[&inbox].uid > second.places[&inbox].uid);
        assert!(second.places[&inbox].uid > old.places[&inbox].uid);
        bench.account().ledger().checkpoint(Time::now()).unwrap();
    }
}

/// FLO.3 and FLO.9.
#[tokio::test]
async fn what_was_done_isnt_done_again() {
    let bench = Bench::new().await;
    let (desk, to) = (&bench.desk, [bench.desk.ada.address.clone()]);
    let mail = inbound("once", message(&["Subject: once"], "once"));
    assert!(
        !bench.store.deliver(&mail, &to).await[0]
            .as_ref()
            .unwrap()
            .repeated
    );
    let upload = WriteId::random();
    let bytes = message(&["Subject: up"], "up");
    let objects = desk.session.objects();
    let info = objects.upload(upload, bytes.clone().into()).await.unwrap();
    let inbox = desk.role(Role::Inbox).await;
    let write = MailWrite::new(vec![
        MailChange::CreateMailbox(NewMailbox::new("New".parse().unwrap())),
        MailChange::AddMessage(NewMessage::new(info.id, inbox)),
        MailChange::CreateMailbox(NewMailbox::new("New".parse().unwrap())),
        MailChange::TakeOut {
            message: desk.query(&Query::new(Filter::And(vec![]))).await.unwrap()[0],
            mailbox: inbox,
            unchanged_since: None,
        },
    ]);
    let written = desk.mail().write(&write).await.unwrap();
    assert_eq!(written.answers.iter().filter(|a| a.is_err()).count(), 1);

    let checkpointed = bench.killed().await;
    let ledger = checkpointed.account();
    ledger.ledger().checkpoint(Time::now()).unwrap();
    for again in [bench.killed().await, checkpointed.killed().await] {
        let before = again.session().state().await.unwrap();
        assert!(
            again.store.deliver(&mail, &to).await[0]
                .as_ref()
                .unwrap()
                .repeated
        );
        assert_eq!(again.desk.mail().write(&write).await.unwrap(), written);
        let objects = again.desk.session.objects();
        let same = objects.upload(upload, bytes.clone().into()).await;
        assert_eq!(same.unwrap(), info);
        assert_eq!(again.session().state().await.unwrap(), before);
    }
}

/// Every moment a delivery can be cut short at, as the disk would show it: what was there before is
/// there after, the message is there whole or not at all, and the edge can send it again.
#[tokio::test]
async fn a_delivery_cut_short_loses_nothing() {
    let bench = Bench::new().await;
    let old = bench.desk.deliver(&["Subject: old"], "old").await;
    let (before, to) = (bench.place.copy(), [bench.desk.ada.address.clone()]);
    let mail = inbound("new", message(&["Subject: new"], "new"));
    bench.store.deliver(&mail, &to).await.remove(0).unwrap();

    let read = |path: &Path| std::fs::read(path).unwrap_or_default();
    let mut changed = bench.place.files();
    changed.retain(|path| read(&before.at(path)) != read(&bench.place.at(path)));
    // In the order they're written.
    let kind = |path: &Path| {
        let path = path.to_str().unwrap();
        ["objects/", "journal/", "journal.2/"]
            .iter()
            .position(|part| path.contains(part))
            .unwrap()
    };
    changed.sort_by_key(|path| kind(path));
    let kinds: Vec<_> = changed.iter().map(|path| kind(path)).collect();
    assert_eq!(kinds, [0, 1, 2]);

    let mut durable = 0;
    for (step, path) in changed.iter().enumerate() {
        let new = read(&bench.place.at(path));
        let had = read(&before.at(path)).len();
        for cut in [
            had,
            had + 1,
            had + 50,
            usize::midpoint(had, new.len()),
            new.len(),
        ] {
            let cut = cut.min(new.len());
            let place = before.copy();
            let put = |path: &Path, bytes: &[u8]| {
                let to = place.at(path);
                std::fs::create_dir_all(to.parent().unwrap()).unwrap();
                std::fs::write(to, bytes).unwrap();
            };
            for earlier in &changed[..step] {
                put(earlier, &read(&bench.place.at(earlier)));
            }
            if step == 0 && cut < new.len() {
                // An object has its name only once it's whole.
                put(&path.with_file_name(".tmp-0123456789abcdef"), &new[..cut]);
            } else {
                put(path, &new[..cut]);
            }
            let again = Bench::at(place, &bench.desk.ada).await;
            assert_eq!(again.desk.bytes(old).await, bench.desk.bytes(old).await);
            let all = Query::new(Filter::And(vec![]));
            let found = again.desk.query(&all).await.unwrap().len();
            let there = found == 2;
            assert!(there || found == 1);
            // Once both copies have it, it may have been acknowledged.
            assert!(there || step < 2 || cut < new.len(), "step {step}, {cut}");
            durable += usize::from(there);
            let answer = again.store.deliver(&mail, &to).await.remove(0);
            assert_eq!(answer.unwrap().repeated, there);
            assert_eq!(again.desk.query(&all).await.unwrap().len(), 2);
        }
    }
    assert!(durable > 0);
}

#[tokio::test]
async fn closing_writes_down_who_signed_in_last() {
    let bench = Bench::new().await;
    let ada = bench.desk.ada.clone();
    let used = |list: Vec<hopmail_model::AppPasswordInfo>| list[0].last_use.clone();
    let before = used(bench.store.app_passwords(ada.account).await.unwrap());
    assert!(before.is_some());
    bench.store.close().await.unwrap();
    let late = bench.store.accounts().await.unwrap();
    assert_eq!(late.len(), 1);
    let refused = bench.store.set_suspended(ada.account, true).await;
    assert!(refused.is_err());
    let again = bench.place.copy().open().await.unwrap();
    let after = used(again.app_passwords(ada.account).await.unwrap());
    assert_eq!(after, before);
}

#[tokio::test]
async fn objects_are_read_in_part() {
    let bench = Bench::new().await;
    let bytes: Vec<u8> = (0..200_000u32).flat_map(u32::to_be_bytes).collect();
    let id = bench.desk.upload(bytes.clone()).await;
    let objects = bench.session().objects();
    for (start, len) in [(0, 10), (65_530, 20), (799_990, 100), (800_000, 5), (3, 0)] {
        let part = objects.read(id, ByteRange { start, len }).await.unwrap();
        let start = usize::try_from(start).unwrap();
        let end = (start + usize::try_from(len).unwrap()).min(bytes.len());
        assert_eq!(part.to_vec(), bytes[start..end]);
    }
}
