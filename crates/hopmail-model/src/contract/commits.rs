//! The commit counter, changes since a state, and being told of them.

use std::time::Duration;

use super::*;
use crate::{
    Commit, Contents, Ended, Error, IdChanges, Incarnation, MailboxUpdate, RemovedUid, State,
};

fn remove(message: MessageId) -> MailChange {
    MailChange::RemoveMessage {
        message,
        unchanged_since: None,
    }
}

/// JRN.2, FLO.7.
pub async fn every_change_counts_up_one_counter(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let other = desk.ada.sign_in(&*desk.store, Protocol::Calendars).await;
    let first = desk.session.state().await.unwrap();
    let id = desk.deliver(&["Subject: hi"], "hi").await;
    let second = desk.session.state().await.unwrap();
    let marked = desk.mark(id, &[Keyword::SEEN]).await;
    let third = desk.session.state().await.unwrap();
    assert!(first.commit < second.commit && second.commit < third.commit);
    assert_eq!(first.incarnation, third.incarnation);
    assert_eq!(marked.modified, third.commit);
    assert_eq!(other.state().await, Ok(third), "one for every protocol");

    let bob = person(&*desk.store, "bob").await;
    let bobs = bob.sign_in(&*desk.store, Protocol::Mail).await;
    let before = bobs.state().await;
    desk.mark(id, &[Keyword::FLAGGED]).await;
    assert_eq!(bobs.state().await, before, "one for each account");
}

pub async fn changes_say_what_was_made_changed_and_removed(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let old = desk.make_mailbox("Old").await;
    let kept = desk.make_mailbox("Kept").await;
    let marked = desk.deliver(&["Subject: marked"], "").await;
    let gone = desk.deliver(&["Subject: gone"], "").await;
    let thread = desk.message(gone).await.thread;
    let since = desk.session.state().await.unwrap();
    let none = desk.mail().changes(since, None).await.unwrap();
    assert!(none.messages.is_empty() && none.threads.is_empty());
    assert!(none.mailboxes.is_empty() && !none.more);
    assert_eq!(none.state, since);

    desk.mark(marked, &[Keyword::SEEN]).await;
    desk.mark(marked, &[Keyword::FLAGGED]).await;
    desk.change(remove(gone)).await.unwrap();
    let made = desk.deliver(&["Subject: made"], "").await;
    desk.mark(made, &[Keyword::SEEN]).await;
    let new = desk.make_mailbox("New").await;
    let mut update = MailboxUpdate::new(kept);
    update.sort_order = Some(3);
    desk.changed_mailbox(MailChange::UpdateMailbox(update))
        .await;
    let removed = desk.change(MailChange::RemoveMailbox {
        mailbox: old,
        contents: Contents::Refuse,
        unchanged_since: None,
    });
    removed.await.unwrap();

    let changes = desk.mail().changes(since, None).await.unwrap();
    assert_eq!(changes.state, desk.session.state().await.unwrap());
    assert!(!changes.more);
    let messages = IdChanges {
        created: vec![made],
        updated: vec![marked],
        destroyed: vec![gone],
    };
    assert_eq!(changes.messages, messages);
    let mailboxes = IdChanges {
        created: vec![new],
        updated: vec![kept],
        destroyed: vec![old],
    };
    assert_eq!(changes.mailboxes, mailboxes);
    assert_eq!(changes.threads.created, [desk.message(made).await.thread]);
    assert_eq!(changes.threads.updated, []);
    assert_eq!(changes.threads.destroyed, [thread]);
}

pub async fn what_came_and_went_is_not_mentioned(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let since = desk.session.state().await.unwrap();
    let id = desk.deliver(&["Subject: hi"], "hi").await;
    desk.change(remove(id)).await.unwrap();
    let changes = desk.mail().changes(since, None).await.unwrap();
    assert!(changes.messages.is_empty() && changes.threads.is_empty());
    assert!(changes.state.commit > since.commit);
}

/// What QRESYNC's `VANISHED` is made from.
pub async fn changes_name_the_uids_that_are_gone(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let (inbox, work) = (
        desk.role(Role::Inbox).await,
        desk.make_mailbox("Work").await,
    );
    let one = desk.deliver(&["Subject: one"], "").await;
    let two = desk.deliver(&["Subject: two"], "").await;
    desk.copy(one, work).await;
    let since = desk.session.state().await.unwrap();
    let mut update = MessageUpdate::new(one);
    update.mailboxes = SetChange::remove([inbox]);
    let moved = desk
        .changed_message(MailChange::UpdateMessage(update))
        .await;
    desk.change(remove(two)).await.unwrap();
    let state = desk.session.state().await.unwrap();

    let changes = desk.mail().changes(since, None).await.unwrap();
    let gone = |uid, commit| RemovedUid {
        mailbox: inbox,
        uid: crate::Uid::new(uid).unwrap(),
        commit,
    };
    let expected = [gone(1, moved.modified), gone(2, state.commit)];
    assert_eq!(changes.removed_uids, expected);
    assert_eq!(changes.messages.updated, [one]);
}

/// FLO.6, for a client that asks for a few at a time.
pub async fn changes_come_in_pages_of_whole_commits(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(desk.deliver(&["Subject: hi"], "").await);
    }
    let since = desk.session.state().await.unwrap();
    desk.mark(ids[0], &[Keyword::SEEN]).await;
    desk.mark(ids[1], &[Keyword::SEEN]).await;
    let all = ids.iter().map(|&id| {
        let mut update = MessageUpdate::new(id);
        update.keywords = SetChange::add([keyword(Keyword::FLAGGED)]);
        MailChange::UpdateMessage(update)
    });
    desk.write(all.collect()).await;
    desk.mark(ids[2], &[Keyword::SEEN]).await;

    let (mut at, mut pages) = (since, Vec::new());
    loop {
        let page = desk.mail().changes(at, Some(1)).await.unwrap();
        assert!(page.state.commit > at.commit, "always further");
        at = page.state;
        pages.push(page.messages.updated.len());
        if !page.more {
            break;
        }
    }
    assert_eq!(at, desk.session.state().await.unwrap());
    // Three in one commit can't be split, and nothing else joins them.
    assert_eq!(pages, [1, 1, 3, 1]);
    let two = desk.mail().changes(since, Some(2)).await.unwrap();
    assert_eq!(two.messages.updated.len(), 2);
    assert!(two.more);
    let enough = desk.mail().changes(since, Some(3)).await.unwrap();
    assert!(!enough.more);
}

/// `docs/storage/journal.md`, "Tokens clients hold".
pub async fn changes_since_an_unknown_state_cannot_be_calculated(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let now = desk.session.state().await.unwrap();
    let elsewhere = State {
        incarnation: Incarnation::random(),
        ..now
    };
    let ahead = State {
        commit: now.commit.next(),
        ..now
    };
    for since in [elsewhere, ahead] {
        let answer = desk.mail().changes(since, None).await;
        assert_eq!(answer, Err(Error::CannotCalculate));
    }
    assert!(desk.mail().changes(now, None).await.is_ok());
}

/// JMAP tells clients that only the counts changed, so that they fetch no more.
pub async fn a_mailbox_whose_counts_changed_is_listed_apart(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let (inbox, work) = (
        desk.role(Role::Inbox).await,
        desk.make_mailbox("Work").await,
    );
    let since = desk.session.state().await.unwrap();
    let id = desk.deliver(&["Subject: hi"], "hi").await;
    let changes = desk.mail().changes(since, None).await.unwrap();
    assert_eq!(changes.counts, [inbox]);
    assert!(changes.mailboxes.is_empty());

    let since = changes.state;
    desk.copy(id, work).await;
    let mut update = MailboxUpdate::new(work);
    update.sort_order = Some(3);
    desk.changed_mailbox(MailChange::UpdateMailbox(update))
        .await;
    let changes = desk.mail().changes(since, None).await.unwrap();
    assert_eq!(changes.mailboxes.updated, [work]);
    assert!(!changes.counts.contains(&work));
}

/// For IDLE and push.
pub async fn a_commit_wakes_whoever_waits(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let now = desk.session.state().await.unwrap().commit;
    let waiting = {
        let session = desk.session.clone();
        tokio::spawn(async move { session.changed(now).await })
    };
    let idle = tokio::time::timeout(Duration::from_millis(20), desk.session.changed(now));
    assert!(idle.await.is_err(), "nothing has happened");
    desk.deliver(&["Subject: hi"], "hi").await;
    let next = desk.session.state().await.unwrap().commit;
    assert!(waiting.await.unwrap().unwrap() > now);
    let late = desk.session.changed(Commit::ZERO).await;
    assert_eq!(late, Ok(next), "told at once of what was missed");
}

/// PWD.8.
pub async fn a_wait_ends_with_its_session(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let now = desk.session.state().await.unwrap().commit;
    let waiting = {
        let session = desk.session.clone();
        tokio::spawn(async move { session.changed(now).await })
    };
    let Person {
        account,
        password_id,
        ..
    } = &desk.ada;
    let revoked = desk.store.revoke_app_password(*account, password_id);
    revoked.await.unwrap();
    let over = Err(Error::SessionEnded(Ended::Revoked));
    assert_eq!(waiting.await.unwrap(), over);
}
