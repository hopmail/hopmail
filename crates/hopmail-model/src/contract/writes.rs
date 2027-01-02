//! Writes: one commit, conditions and retries.

use super::*;
use crate::{Error, MailboxUpdate, OnRefusal};

fn mark(id: MessageId, word: &str) -> MessageUpdate {
    let mut update = MessageUpdate::new(id);
    update.keywords = SetChange::add([keyword(word)]);
    update
}

async fn two_messages(desk: &Desk) -> [MessageId; 2] {
    [
        desk.deliver(&["Subject: one"], "").await,
        desk.deliver(&["Subject: two"], "").await,
    ]
}

/// FLO.6.
pub async fn several_changes_are_one_commit(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let ids = two_messages(&desk).await;
    let before = desk.session.state().await.unwrap();
    let written = desk
        .write(vec![
            MailChange::CreateMailbox(NewMailbox::new("Work".parse().unwrap())),
            MailChange::UpdateMessage(mark(ids[0], Keyword::SEEN)),
            MailChange::RemoveMessage {
                message: ids[1],
                unchanged_since: None,
            },
        ])
        .await;
    assert!(written.answers.iter().all(Result::is_ok));
    assert_eq!(written.state.commit, before.commit.next());
    assert_eq!(desk.session.state().await, Ok(written.state));
    let modified = desk.message(ids[0]).await.modified;
    assert_eq!(modified, written.state.commit);
}

/// The caller picks ids, so nothing has to be referred to by its place in the write.
pub async fn a_change_sees_the_ones_before_it(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let parent = NewMailbox::new("Work".parse().unwrap());
    let mut child = NewMailbox::new("Urgent".parse().unwrap());
    child.parent = Some(parent.id);
    let object = desk.upload(message(&["Subject: hi"], "")).await;
    let new = NewMessage::new(object, child.id);
    let mut seen = mark(new.id, Keyword::SEEN);
    // Made by this very write, so not changed since.
    seen.unchanged_since = Some(desk.session.state().await.unwrap().commit);
    let (id, mailbox) = (new.id, child.id);
    let written = desk
        .write(vec![
            MailChange::CreateMailbox(parent),
            MailChange::CreateMailbox(child),
            MailChange::AddMessage(new),
            MailChange::UpdateMessage(seen),
        ])
        .await;
    assert!(written.answers.iter().all(Result::is_ok));
    let stored = desk.message(id).await;
    assert!(stored.places.contains_key(&mailbox) && stored.has(Keyword::SEEN));
}

/// JMAP's `set`: each change has its own answer.
pub async fn a_refused_change_leaves_the_others_alone(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let ids = two_messages(&desk).await;
    let written = desk
        .write(vec![
            MailChange::UpdateMessage(mark(ids[0], Keyword::SEEN)),
            MailChange::UpdateMessage(mark(MessageId::random(), Keyword::SEEN)),
            MailChange::UpdateMessage(mark(ids[1], Keyword::SEEN)),
        ])
        .await;
    assert_eq!(written.answers[1], Err(Refusal::NotFound));
    for id in ids {
        assert!(desk.message(id).await.has(Keyword::SEEN));
    }
}

/// FLO.6. IMAP's `COPY` and `MOVE`.
pub async fn all_or_none_makes_none(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let ids = two_messages(&desk).await;
    let before = desk.session.state().await;
    let mut write = MailWrite::new(vec![
        MailChange::UpdateMessage(mark(ids[0], Keyword::SEEN)),
        MailChange::UpdateMessage(mark(MessageId::random(), Keyword::SEEN)),
    ]);
    write.on_refusal = OnRefusal::MakeNone;
    let written = desk.mail().write(&write).await.unwrap();
    let refused = [Err(Refusal::Abandoned), Err(Refusal::NotFound)];
    assert_eq!(written.answers, refused);
    assert_eq!(desk.session.state().await, before);
    assert!(!desk.message(ids[0]).await.has(Keyword::SEEN));

    let all = ids.map(|id| MailChange::UpdateMessage(mark(id, Keyword::SEEN)));
    let mut write = MailWrite::new(all.into());
    write.on_refusal = OnRefusal::MakeNone;
    let written = desk.mail().write(&write).await.unwrap();
    assert!(written.answers.iter().all(Result::is_ok));
}

/// FLO.8. JMAP's `ifInState`.
pub async fn a_write_from_a_stale_state_is_refused(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let ids = two_messages(&desk).await;
    let stale = desk.session.state().await.unwrap();
    desk.mark(ids[0], &[Keyword::SEEN]).await;
    let mut write = MailWrite::new(vec![MailChange::UpdateMessage(mark(ids[1], "late"))]);
    write.if_state = Some(stale);
    let refused = desk.mail().write(&write).await;
    assert_eq!(refused, Err(Error::Stale));
    assert!(!desk.message(ids[1]).await.has("late"));
    write.if_state = Some(desk.session.state().await.unwrap());
    let written = desk.mail().write(&write).await.unwrap();
    assert!(written.answers[0].is_ok(), "refused is not remembered");
}

/// FLO.8. IMAP's `UNCHANGEDSINCE`.
pub async fn a_stale_message_is_refused_alone(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let work = desk.make_mailbox("Work").await;
    let ids = two_messages(&desk).await;
    let since = Some(desk.session.state().await.unwrap().commit);
    desk.mark(ids[0], &[Keyword::SEEN]).await;
    let mut update = MailboxUpdate::new(work);
    update.sort_order = Some(1);
    desk.changed_mailbox(MailChange::UpdateMailbox(update.clone()))
        .await;

    let late = ids.map(|id| {
        let mut update = mark(id, "late");
        update.unchanged_since = since;
        MailChange::UpdateMessage(update)
    });
    let written = desk.write(late.into()).await;
    assert_eq!(written.answers[0], Err(Refusal::Changed));
    assert!(written.answers[1].is_ok());
    assert!(!desk.message(ids[0]).await.has("late"));

    update.unchanged_since = since;
    let inbox = desk.role(Role::Inbox).await;
    for change in [
        MailChange::UpdateMailbox(update),
        MailChange::RemoveMailbox {
            mailbox: work,
            contents: crate::Contents::Refuse,
            unchanged_since: since,
        },
        MailChange::TakeOut {
            message: ids[0],
            mailbox: inbox,
            unchanged_since: since,
        },
        MailChange::RemoveMessage {
            message: ids[0],
            unchanged_since: since,
        },
    ] {
        assert_eq!(desk.change(change).await, Err(Refusal::Changed));
    }
}

/// FLO.9.
pub async fn a_retry_gets_the_first_answer(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let drafts = desk.role(Role::Drafts).await;
    let object = desk.upload(message(&["Subject: hi"], "")).await;
    let new = NewMessage::new(object, drafts);
    let mut write = MailWrite::new(vec![MailChange::AddMessage(new.clone())]);
    write.if_state = Some(desk.session.state().await.unwrap());
    let first = desk.mail().write(&write).await.unwrap();
    desk.mark(new.id, &[Keyword::SEEN]).await;
    let state = desk.session.state().await;

    // From another connection, as after a lost one, and though the state has moved on.
    let again = desk.ada.sign_in(&*desk.store, Protocol::Mail).await;
    let retried = again.mail().unwrap().write(&write).await;
    assert_eq!(retried, Ok(first));
    assert_eq!(desk.session.state().await, state);
    assert_eq!(desk.mailbox(drafts).await.unwrap().counts.messages, 1);
}

pub async fn a_write_that_changes_nothing_makes_no_commit(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let ids = two_messages(&desk).await;
    let inbox = desk.role(Role::Inbox).await;
    let seen = desk.mark(ids[0], &[Keyword::SEEN]).await;
    let state = desk.session.state().await.unwrap();
    let mut same = MailboxUpdate::new(inbox);
    same.subscribed = Some(true);
    for changes in [
        vec![],
        vec![MailChange::UpdateMessage(mark(ids[0], Keyword::SEEN))],
        vec![MailChange::UpdateMessage(MessageUpdate::new(ids[1]))],
        vec![MailChange::UpdateMailbox(same)],
    ] {
        let written = desk.write(changes).await;
        assert_eq!(written.state, state);
        assert!(written.answers.iter().all(Result::is_ok));
    }
    assert_eq!(desk.session.state().await, Ok(state));
    assert_eq!(desk.message(ids[0]).await.modified, seen.modified);
}

pub async fn a_message_needs_an_object_and_a_mailbox(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let drafts = desk.role(Role::Drafts).await;
    let object = desk.upload(message(&["Subject: hi"], "")).await;
    let mut nowhere = NewMessage::new(object, drafts);
    nowhere.mailboxes.clear();
    for (new, refusal) in [
        (nowhere, Refusal::NoMailbox),
        (
            NewMessage::new(object, MailboxId::random()),
            Refusal::NoSuchMailbox,
        ),
        (
            NewMessage::new(ObjectId::random(), drafts),
            Refusal::NoSuchObject,
        ),
    ] {
        let answer = desk.change(MailChange::AddMessage(new)).await;
        assert_eq!(answer, Err(refusal));
    }
}

/// An id a client still holds never comes to mean something else.
pub async fn an_id_is_used_once(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let drafts = desk.role(Role::Drafts).await;
    let object = desk.upload(message(&["Subject: hi"], "")).await;
    let new = NewMessage::new(object, drafts);
    let add = MailChange::AddMessage(new.clone());
    assert!(desk.change(add.clone()).await.is_ok());
    assert_eq!(desk.change(add).await, Err(Refusal::AlreadyExists));
    let mut mailbox = NewMailbox::new("Work".parse().unwrap());
    mailbox.id = drafts;
    let answer = desk.change(MailChange::CreateMailbox(mailbox)).await;
    assert_eq!(answer, Err(Refusal::AlreadyExists));

    let gone = MailChange::RemoveMessage {
        message: new.id,
        unchanged_since: None,
    };
    desk.change(gone).await.unwrap();
    let object = desk.upload(message(&["Subject: hi"], "")).await;
    let again = MailChange::AddMessage(NewMessage { object, ..new });
    assert_eq!(desk.change(again).await, Err(Refusal::AlreadyExists));
}
