//! Mailboxes, messages and threads.

use super::*;
use crate::{Contents, Counts, Filter, MailboxUpdate, Refusal, Thread, Uid};

fn remove(mailbox: MailboxId, contents: Contents) -> MailChange {
    MailChange::RemoveMailbox {
        mailbox,
        contents,
        unchanged_since: None,
    }
}

fn take_out(message: MessageId, mailbox: MailboxId) -> MailChange {
    MailChange::TakeOut {
        message,
        mailbox,
        unchanged_since: None,
    }
}

fn hi(subject: &str) -> Vec<u8> {
    message(&[&format!("Subject: {subject}")], "hi")
}

pub async fn a_new_account_has_a_mailbox_for_each_role(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let all = desk.mail().mailboxes().await.unwrap();
    assert_eq!(all.state, desk.session.state().await.unwrap());
    let mut roles: Vec<_> = all.mailboxes.iter().map(|m| m.role.unwrap()).collect();
    roles.sort_unstable();
    assert_eq!(roles, Role::ALL);
    for mailbox in &all.mailboxes {
        let role = format!("{:?}", mailbox.role.unwrap());
        assert_eq!(mailbox.name.as_str(), role);
        assert!(mailbox.subscribed && mailbox.parent.is_none());
        assert_eq!(mailbox.counts, Counts::default());
        assert_eq!(mailbox.next_uid, Uid::FIRST);
    }
}

pub async fn a_mailbox_can_be_made_changed_and_removed(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let mut new = NewMailbox::new("Work".parse().unwrap());
    new.subscribed = false;
    new.sort_order = 7;
    let made = desk.changed_mailbox(MailChange::CreateMailbox(new.clone()));
    let made = made.await;
    assert_eq!((made.id, made.sort_order), (new.id, 7));
    assert!(!made.subscribed);
    assert_eq!(desk.mailbox(new.id).await, Some(made.clone()));
    let first = desk.append(new.id, hi("one")).await;

    let mut update = MailboxUpdate::new(new.id);
    update.name = Some("Play".parse().unwrap());
    update.subscribed = Some(true);
    let changed = desk
        .changed_mailbox(MailChange::UpdateMailbox(update))
        .await;
    assert_eq!(changed.name.as_str(), "Play");
    assert!(changed.subscribed);
    assert_eq!(changed.sort_order, 7, "what isn't named stays");
    assert_eq!(changed.uid_validity, made.uid_validity);
    assert!(changed.modified > made.modified);
    let places = desk.message(first.id).await.places;
    assert_eq!(places, first.places, "a new name changes no UID");

    let gone = desk.change(remove(new.id, Contents::TakeOut)).await;
    assert_eq!(gone, Ok(Applied::Removed));
    assert_eq!(desk.mailbox(new.id).await, None);
    let again = desk.change(remove(new.id, Contents::TakeOut)).await;
    assert_eq!(again, Err(Refusal::NotFound));
    let listed = desk.mail().list(new.id, None, 1).await;
    assert_eq!(listed, Err(Error::NotFound));
}

pub async fn a_mailbox_name_is_taken_once(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let work = desk.make_mailbox("Work").await;
    let make = |name: &str, parent, role| {
        let mut new = NewMailbox::new(name.parse().unwrap());
        (new.parent, new.role) = (parent, role);
        desk.change(MailChange::CreateMailbox(new))
    };
    let taken = Err(Refusal::AlreadyExists);
    assert_eq!(make("Work", None, None).await, taken);
    assert_eq!(make("INBOX", None, None).await, taken, "in any case");
    assert_eq!(make("Old", None, Some(Role::Sent)).await, taken);
    assert!(make("Work", Some(work), None).await.is_ok());
    assert!(make("inbox", Some(work), None).await.is_ok());

    let other = desk.make_mailbox("Other").await;
    let mut update = MailboxUpdate::new(other);
    update.name = Some("Work".parse().unwrap());
    let renamed = desk.change(MailChange::UpdateMailbox(update)).await;
    assert_eq!(renamed, taken);
}

pub async fn mailboxes_nest_without_loops(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let (a, b) = (desk.make_mailbox("A").await, desk.make_mailbox("B").await);
    let put = |mailbox, parent| {
        let mut update = MailboxUpdate::new(mailbox);
        update.parent = Some(parent);
        desk.change(MailChange::UpdateMailbox(update))
    };
    assert!(put(b, Some(a)).await.is_ok());
    assert_eq!(desk.mailbox(b).await.unwrap().parent, Some(a));
    assert_eq!(put(a, Some(b)).await, Err(Refusal::Loop));
    assert_eq!(put(a, Some(a)).await, Err(Refusal::Loop));
    let nowhere = Some(MailboxId::random());
    assert_eq!(put(a, nowhere).await, Err(Refusal::NoSuchMailbox));
    let removed = desk.change(remove(a, Contents::TakeOut)).await;
    assert_eq!(removed, Err(Refusal::HasChildren));
    assert!(put(b, None).await.is_ok());
    let removed = desk.change(remove(a, Contents::TakeOut)).await;
    assert_eq!(removed, Ok(Applied::Removed));
}

pub async fn the_inbox_stays(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let inbox = desk.role(Role::Inbox).await;
    let stays = Err(Refusal::Inbox);
    let removed = desk.change(remove(inbox, Contents::TakeOut)).await;
    assert_eq!(removed, stays);
    let mut demoted = MailboxUpdate::new(inbox);
    demoted.role = Some(None);
    let mut moved = MailboxUpdate::new(inbox);
    moved.parent = Some(Some(desk.make_mailbox("Work").await));
    for update in [demoted, moved] {
        let answer = desk.change(MailChange::UpdateMailbox(update)).await;
        assert_eq!(answer, stays);
    }
    // Mail arrives even where there's no Junk.
    let junk = desk.role(Role::Junk).await;
    desk.change(remove(junk, Contents::Refuse)).await.unwrap();
    let mut mail = inbound("1", hi("win"));
    mail.junk = true;
    let to = [desk.ada.address.clone()];
    assert!(desk.store.deliver(&mail, &to).await[0].is_ok());
    assert_eq!(desk.mailbox(inbox).await.unwrap().counts.messages, 1);
}

/// ACC.3, for a client that knew the old one by its name.
pub async fn a_mailbox_made_again_has_another_uid_validity(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let first = desk.make_mailbox("Work").await;
    let old = desk.mailbox(first).await.unwrap().uid_validity;
    desk.change(remove(first, Contents::Refuse)).await.unwrap();
    let second = desk.make_mailbox("Work").await;
    let new = desk.mailbox(second).await.unwrap().uid_validity;
    assert!(new > old);
}

pub async fn a_mailbox_with_messages_is_removed_only_when_told_to(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let work = desk.make_mailbox("Work").await;
    let only = desk.append(work, hi("only here")).await;
    let both = desk.append(work, hi("here too")).await;
    desk.copy(both.id, desk.role(Role::Archive).await).await;
    let refused = desk.change(remove(work, Contents::Refuse)).await;
    assert_eq!(refused, Err(Refusal::NotEmpty));
    let removed = desk.change(remove(work, Contents::TakeOut)).await;
    assert_eq!(removed, Ok(Applied::Removed));
    assert_eq!(desk.find(only.id).await, None);
    let left: Vec<_> = desk.message(both.id).await.places.into_keys().collect();
    assert_eq!(left, [desk.role(Role::Archive).await]);
}

/// ACC.2, ACC.3.
pub async fn a_message_in_two_mailboxes_is_one_message_with_two_uids(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let (inbox, work) = (
        desk.role(Role::Inbox).await,
        desk.make_mailbox("Work").await,
    );
    desk.append(work, hi("before")).await;
    let id = desk.deliver(&["Subject: hi"], "hi").await;
    let copied = desk.copy(id, work).await;
    assert_eq!(copied.places[&inbox].uid, Uid::FIRST);
    assert_eq!(copied.places[&work].uid, Uid::new(2).unwrap());
    for mailbox in [inbox, work] {
        let listed = desk.mail().list(mailbox, None, 10).await.unwrap();
        let last = listed.messages.last().unwrap();
        assert_eq!((last.message, last.uid), (id, copied.places[&mailbox].uid));
    }
    let seen = desk.mark(id, &[Keyword::SEEN]).await;
    let listed = desk.mail().list(work, None, 10).await.unwrap();
    assert_eq!(listed.messages[1].keywords, seen.keywords);
    let again = desk.copy(id, work).await;
    assert_eq!(again.places, copied.places, "never in one mailbox twice");

    let moved = {
        let mut update = MessageUpdate::new(id);
        update.mailboxes = SetChange::Patch {
            add: [desk.role(Role::Archive).await].into(),
            remove: [inbox].into(),
        };
        desk.changed_message(MailChange::UpdateMessage(update))
            .await
    };
    assert!(!moved.places.contains_key(&inbox) && moved.places.len() == 2);
    assert_eq!(moved.places[&work], copied.places[&work]);
}

/// ACC.3.
pub async fn a_uid_is_never_used_again(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let (work, archive) = (
        desk.make_mailbox("Work").await,
        desk.role(Role::Archive).await,
    );
    let first = desk.append(work, hi("one")).await;
    let second = desk.append(work, hi("two")).await;
    desk.copy(second.id, archive).await;
    desk.change(take_out(second.id, work)).await.unwrap();
    let back = desk.copy(second.id, work).await;
    assert_eq!(back.places[&work].uid, Uid::new(3).unwrap());
    desk.change(take_out(first.id, work)).await.unwrap();
    let third = desk.append(work, hi("three")).await;
    assert_eq!(third.places[&work].uid, Uid::new(4).unwrap());
    let next = desk.mailbox(work).await.unwrap().next_uid;
    assert!(next > third.places[&work].uid);
}

pub async fn a_listing_goes_page_by_page(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let work = desk.make_mailbox("Work").await;
    let mut ids = Vec::new();
    for n in 0..5 {
        ids.push(desk.append(work, hi(&n.to_string())).await.id);
    }
    let (mut after, mut seen, mut pages) = (None, Vec::new(), 0);
    loop {
        let page = desk.mail().list(work, after, 2).await.unwrap();
        assert!(page.messages.len() <= 2);
        after = page.messages.last().map(|m| m.uid);
        seen.extend(page.messages.iter().map(|m| m.message));
        pages += 1;
        if !page.more {
            break;
        }
    }
    assert_eq!((seen, pages), (ids, 3));
    let past = desk.mail().list(work, after, 2).await.unwrap();
    assert!(past.messages.is_empty() && !past.more);
}

pub async fn keywords_are_added_taken_out_and_replaced(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let id = desk.deliver(&["Subject: hi"], "hi").await;
    let set = |change| {
        let mut update = MessageUpdate::new(id);
        update.keywords = change;
        desk.changed_message(MailChange::UpdateMessage(update))
    };
    let before = desk.message(id).await;
    let after = desk.mark(id, &[Keyword::SEEN, "Work"]).await;
    assert!(after.has(Keyword::SEEN) && after.has("work"));
    assert!(after.modified > before.modified);
    assert_eq!(after.places, before.places);
    let after = set(SetChange::remove([keyword("work"), keyword("other")])).await;
    assert_eq!(after.keywords, [keyword(Keyword::SEEN)].into());
    let after = set(SetChange::Replace([keyword(Keyword::FLAGGED)].into())).await;
    assert_eq!(after.keywords, [keyword(Keyword::FLAGGED)].into());
    assert_eq!(desk.message(id).await, after);
}

/// A client that moves by copying, marking and expunging must not lose the copy.
pub async fn marked_deleted_is_about_one_mailbox(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let (inbox, work) = (
        desk.role(Role::Inbox).await,
        desk.make_mailbox("Work").await,
    );
    let id = desk.deliver(&["Subject: hi"], "hi").await;
    desk.copy(id, work).await;
    let mark = |mailbox, deleted| {
        let mut update = MessageUpdate::new(id);
        update.deleted = Some((mailbox, deleted));
        desk.change(MailChange::UpdateMessage(update))
    };
    assert!(mark(inbox, true).await.is_ok());
    let marked = desk.message(id).await;
    assert!(marked.places[&inbox].deleted && !marked.places[&work].deleted);
    assert!(marked.visible());
    let listed = desk.mail().list(inbox, None, 10).await.unwrap();
    assert!(listed.messages[0].deleted);

    desk.change(take_out(id, inbox)).await.unwrap();
    let left = desk.message(id).await;
    assert_eq!(left.places.len(), 1);
    assert!(!left.places[&work].deleted);
    assert_eq!(mark(inbox, true).await, Err(Refusal::NotFound));

    assert!(mark(work, true).await.is_ok());
    assert!(!desk.message(id).await.visible());
    assert!(mark(work, false).await.is_ok());
    assert!(desk.message(id).await.visible());
}

pub async fn a_message_taken_out_of_its_last_mailbox_is_gone(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let (inbox, work) = (
        desk.role(Role::Inbox).await,
        desk.make_mailbox("Work").await,
    );
    let id = desk.deliver(&["Subject: hi"], "hi").await;
    let message = desk.copy(id, work).await;
    let elsewhere = desk.role(Role::Sent).await;
    let refused = desk.change(take_out(id, elsewhere)).await;
    assert_eq!(refused, Err(Refusal::NotFound));
    desk.change(take_out(id, inbox)).await.unwrap();
    assert!(desk.find(id).await.is_some());
    desk.change(take_out(id, work)).await.unwrap();
    assert_eq!(desk.find(id).await, None);
    let thread = desk.mail().threads(&[message.thread]).await;
    assert_eq!(thread, Ok(vec![None]));
}

/// Two clients that each take a message out of a mailbox must not remove it between them.
pub async fn a_message_stays_in_some_mailbox(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let inbox = desk.role(Role::Inbox).await;
    let id = desk.deliver(&["Subject: hi"], "hi").await;
    let refusals = [
        (SetChange::remove([inbox]), Refusal::NoMailbox),
        (SetChange::Replace([].into()), Refusal::NoMailbox),
        (
            SetChange::add([MailboxId::random()]),
            Refusal::NoSuchMailbox,
        ),
    ];
    for (change, refusal) in refusals {
        let mut update = MessageUpdate::new(id);
        update.mailboxes = change;
        update.keywords = SetChange::add([keyword(Keyword::SEEN)]);
        let answer = desk.change(MailChange::UpdateMessage(update)).await;
        assert_eq!(answer, Err(refusal));
    }
    let message = desk.message(id).await;
    assert!(message.places.contains_key(&inbox));
    assert!(!message.has(Keyword::SEEN), "refused as a whole");
}

pub async fn counts_are_what_imap_and_jmap_count(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let inbox = desk.role(Role::Inbox).await;
    let mut size = 0;
    let mut ids = Vec::new();
    for headers in [
        ["Subject: tea", "Message-ID: <1@x>"],
        ["Subject: Re: tea", "References: <1@x>"],
        ["Subject: draft", "Message-ID: <3@x>"],
        ["Subject: read", "Message-ID: <4@x>"],
        ["Subject: gone", "Message-ID: <5@x>"],
    ] {
        let id = desk.deliver(&headers, "hi").await;
        size += desk.message(id).await.size;
        ids.push(id);
    }
    desk.mark(ids[2], &[Keyword::DRAFT]).await;
    desk.mark(ids[3], &[Keyword::SEEN]).await;
    let mut update = MessageUpdate::new(ids[4]);
    update.deleted = Some((inbox, true));
    desk.changed_message(MailChange::UpdateMessage(update))
        .await;
    let counts = desk.mailbox(inbox).await.unwrap().counts;
    let expected = Counts {
        messages: 5,
        deleted: 1,
        unseen: 4,
        size,
        emails: 4,
        unread_emails: 2,
        threads: 3,
        unread_threads: 1,
    };
    assert_eq!(counts, expected);
}

/// RFC 8621 section 2, on `unreadThreads`.
pub async fn the_trash_counts_its_unread_threads_apart(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let (inbox, trash) = (desk.role(Role::Inbox).await, desk.role(Role::Trash).await);
    let archive = desk.role(Role::Archive).await;
    let read = desk
        .deliver(&["Subject: tea", "Message-ID: <1@x>"], "")
        .await;
    desk.mark(read, &[Keyword::SEEN]).await;
    let reply = message(&["Subject: tea", "References: <1@x>"], "");
    let unread = desk.append(trash, reply).await;
    assert_eq!(unread.thread, desk.message(read).await.thread);
    let count = async |mailbox| desk.mailbox(mailbox).await.unwrap().counts.unread_threads;
    assert_eq!((count(inbox).await, count(trash).await), (0, 1));
    desk.copy(unread.id, archive).await;
    assert_eq!((count(inbox).await, count(trash).await), (1, 1));
}

/// RFC 8621 section 3.
pub async fn a_reply_joins_its_thread(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let first = desk
        .deliver(&["Subject: tea", "Message-ID: <1@x>"], "")
        .await;
    let reply = [
        "Subject: Re: tea",
        "Message-ID: <2@x>",
        "In-Reply-To: <1@x>",
    ];
    let second = desk.deliver(&reply, "").await;
    let third = ["Subject: RE: re: Tea", "References: <2@x>"];
    let third = desk.deliver(&third, "").await;
    let thread = desk.message(first).await.thread;
    for id in [second, third] {
        assert_eq!(desk.message(id).await.thread, thread);
    }
    let found = desk.mail().threads(&[thread]).await.unwrap();
    let mut messages = found[0].as_ref().unwrap().messages.clone();
    messages.sort_unstable();
    let mut expected = vec![first, second, third];
    expected.sort_unstable();
    assert_eq!(messages, expected);

    // In the order they arrived.
    let sent = desk.role(Role::Sent).await;
    let own = message(&["Subject: tea", "References: <1@x>"], "");
    let mut new = NewMessage::new(desk.upload(own).await, sent);
    new.received = Some(crate::Time(1));
    desk.changed_message(MailChange::AddMessage(new.clone()))
        .await;
    let found = desk.mail().threads(&[thread]).await.unwrap();
    let Thread { messages, .. } = found[0].clone().unwrap();
    assert_eq!(messages[0], new.id);
}

pub async fn another_subject_starts_a_thread(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let first = desk
        .deliver(&["Subject: tea", "Message-ID: <1@x>"], "")
        .await;
    let first = desk.message(first).await.thread;
    for headers in [
        ["Subject: coffee", "References: <1@x>"],
        ["Subject: tea", "Message-ID: <9@x>"],
    ] {
        let other = desk.deliver(&headers, "").await;
        assert_ne!(desk.message(other).await.thread, first);
    }
}

pub async fn a_summary_shows_what_the_parser_read(store: Arc<dyn Store>) {
    let desk = Desk::new(store).await;
    let id = desk
        .deliver(&["Subject: tea", "From: Bob <bob@example.com>"], "At four?")
        .await;
    let asked = [MessageId::random(), id];
    let summaries = desk.mail().summaries(&asked).await.unwrap();
    assert_eq!(summaries[0], None);
    let summary = summaries[1].as_ref().unwrap();
    assert_eq!(summary.subject.as_deref(), Some("tea"));
    let from = &summary.from[0].addresses[0];
    assert_eq!(from.address, "bob@example.com");
    assert!(summary.preview.starts_with("At four?"));
    let messages = desk.mail().messages(&asked).await.unwrap();
    assert!(messages[0].is_none() && messages[1].is_some());
    let unread = Query::new(Filter::Not(Box::new(Filter::Keyword(keyword(
        Keyword::SEEN,
    )))));
    assert_eq!(
        desk.query(&unread).await,
        Ok(vec![id]),
        "showing isn't reading"
    );
}
