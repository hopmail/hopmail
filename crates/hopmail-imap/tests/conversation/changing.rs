//! Flags, copying, moving, removing and adding.

use std::sync::atomic::Ordering;

use hopmail_model::{Contents, MailChange, MailboxId, MessageId, Refusal, Role};

use crate::harness::{Office, Step, office, office_with};

async fn bytes_in(office: &Office, role: Role) -> Vec<Vec<u8>> {
    let mailbox = office.desk.role(role).await;
    let listed = office.desk.mail().list(mailbox, None, 1000).await.unwrap();
    let mut all = Vec::new();
    for placed in listed.messages {
        all.push(office.desk.bytes(placed.message).await);
    }
    all
}

#[tokio::test]
async fn flags_are_added_removed_and_replaced() {
    let office = office().await;
    let id = office.deliver("one").await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client
        .say("STORE 1 +FLAGS (\\Seen $Work)")
        .await
        .says(["* 1 FETCH (UID 1 FLAGS (\\Seen $work))"]);
    client
        .say("STORE 1 +FLAGS \\Deleted")
        .await
        .says(["* 1 FETCH (UID 1 FLAGS (\\Deleted \\Seen $work))"]);
    client
        .say("UID STORE 1 -FLAGS.SILENT ($work)")
        .await
        .says::<&str>([]);
    client
        .say("FETCH 1 FLAGS")
        .await
        .says(["* 1 FETCH (FLAGS (\\Deleted \\Seen))"]);
    client
        .say("STORE 1 FLAGS (\\Answered \\Draft \\Recent)")
        .await
        .says(["* 1 FETCH (UID 1 FLAGS (\\Answered \\Draft))"]);
    client
        .say("STORE 1 FLAGS ()")
        .await
        .says(["* 1 FETCH (UID 1 FLAGS ())"]);
    client.say("STORE 1 +FLAGS (\\Strange)").await.ends("NO");
    assert!(office.desk.message(id).await.keywords.is_empty());
    client.say("EXAMINE INBOX").await.ends("OK [READ-ONLY]");
    client.say("STORE 1 +FLAGS (\\Seen)").await.ends("NO");
    client.say("EXPUNGE").await.ends("NO");
}

/// ACC.2: the mark belongs to the place, and everything else to the message.
#[tokio::test]
async fn deleted_is_about_one_mailbox() {
    let office = office().await;
    let id = office.deliver("one").await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client
        .say("COPY 1 Archive")
        .await
        .ends("OK [COPYUID 2 1 1]");
    client
        .say("STORE 1 +FLAGS (\\Deleted \\Flagged)")
        .await
        .ok();
    client.say("SELECT Archive").await.ok();
    client
        .say("FETCH 1 FLAGS")
        .await
        .says(["* 1 FETCH (FLAGS (\\Flagged))"]);
    client.say("SELECT INBOX").await.ok();
    client.say("EXPUNGE").await.says(["* 1 EXPUNGE"]);
    assert_eq!(office.desk.message(id).await.places.len(), 1);
}

#[tokio::test]
async fn expunge_removes_what_is_marked() {
    let office = office().await;
    office.deliver_many(6).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client
        .say("STORE 2,3,6 +FLAGS.SILENT (\\Deleted)")
        .await
        .ok();
    client
        .say("UID EXPUNGE 1:2")
        .await
        .says(["* 2 EXPUNGE"])
        .ends("OK");
    client
        .say("EXPUNGE")
        .await
        .says(["* 5 EXPUNGE", "* 2 EXPUNGE"]);
    client.say("UID SEARCH ALL").await.says(["* SEARCH 1 4 5"]);
    client.say("EXPUNGE").await.says::<&str>([]);
    client.say("STORE 1 +FLAGS.SILENT (\\Deleted)").await.ok();
    client.say("CLOSE").await.says::<&str>([]);
    client.say("FETCH 1 UID").await.ends("BAD");
    client
        .say("STATUS INBOX (MESSAGES)")
        .await
        .has("MESSAGES 2");
}

#[tokio::test]
async fn unselect_and_examine_remove_nothing() {
    let office = office().await;
    office.deliver("one").await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.say("STORE 1 +FLAGS (\\Deleted)").await.ok();
    client.say("UNSELECT").await.ok();
    client.say("UNSELECT").await.ends("BAD");
    client.say("EXAMINE INBOX").await.ok();
    client.say("CLOSE").await.ok();
    client.say("CLOSE").await.ends("BAD");
    client
        .say("STATUS INBOX (MESSAGES)")
        .await
        .has("MESSAGES 1");
}

#[tokio::test]
async fn copying_names_the_new_uids() {
    let office = office().await;
    office.deliver_many(5).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client
        .say("COPY 2:3,5 Trash")
        .await
        .ends("OK [COPYUID 6 2:3,5 1:3]");
    client.say("UID COPY 9 Trash").await.ends("OK Done");
    client.say("COPY 1 Nowhere").await.ends("NO [TRYCREATE]");
    client.say("UID COPY 4 trash").await.ends("NO [TRYCREATE]");
    // Once more: it keeps its place there, and a mark there is taken away.
    client.say("SELECT Trash").await.ok();
    client.say("STORE 1 +FLAGS (\\Deleted)").await.ok();
    client.say("SELECT INBOX").await.ok();
    client.say("COPY 2 Trash").await.ends("OK [COPYUID 6 2 1]");
    client
        .say("STATUS Trash (MESSAGES DELETED)")
        .await
        .has("(MESSAGES 3 DELETED 0)");
}

#[tokio::test]
async fn moving_takes_messages_out() {
    let office = office().await;
    office.deliver_many(4).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.say("MOVE 2:3 Archive").await.says([
        "* OK [COPYUID 2 2:3 1:2] Moved",
        "* 3 EXPUNGE",
        "* 2 EXPUNGE",
    ]);
    client
        .say("UID MOVE 4 Archive")
        .await
        .says(["* OK [COPYUID 2 4 3] Moved", "* 2 EXPUNGE"]);
    client.say("MOVE 1 INBOX").await.ends("NO [CANNOT]");
    client.say("MOVE 1 Nowhere").await.ends("NO [TRYCREATE]");
    client
        .say("FETCH 1:* UID")
        .await
        .says(["* 1 FETCH (UID 1)"]);
    client.say("EXAMINE INBOX").await.ok();
    client.say("MOVE 1 Archive").await.ends("NO");
    client.say("COPY 1 Archive").await.ok();
}

#[tokio::test]
async fn a_message_is_added_as_it_is() {
    let office = office().await;
    let mut client = office.ada().await;
    let message = "Subject: a\r\n\r\nb\0c";
    let size = message.len();
    client
        .send(format!(
            "a APPEND Drafts (\\Draft \\Deleted) {{{size}}}\r\n"
        ))
        .await;
    assert_eq!(client.line().await, "+ Ready");
    client.send(format!("{message}\r\n")).await;
    client.until("a").await.ends("OK [APPENDUID 3 1]");
    for kind in ["{N+}", "~{N}", "~{N+}"] {
        let literal = kind.replace('N', &size.to_string());
        client
            .send(format!("a APPEND \"Drafts\" {literal}\r\n"))
            .await;
        if !kind.contains('+') {
            client.line().await;
        }
        client.send(format!("{message}\r\n")).await;
        client.until("a").await.ends("OK [APPENDUID 3 ");
    }
    assert_eq!(
        bytes_in(&office, Role::Drafts).await,
        vec![message.as_bytes(); 4]
    );
    client.say("SELECT Drafts").await.ok();
    client
        .say("FETCH 1 FLAGS")
        .await
        .says(["* 1 FETCH (FLAGS (\\Deleted \\Draft))"]);
    // Into the mailbox that's open.
    client.send("a APPEND {6}\r\n").await;
    client.line().await;
    client.send("Drafts {3+}\r\nA:b\r\n").await;
    client
        .until("a")
        .await
        .says(["* 5 EXISTS"])
        .ends("OK [APPENDUID 3 5]");
}

#[tokio::test]
async fn a_message_that_cannot_be_added_is_refused_before_it_comes() {
    let office = office_with(|s| s.max_message = 1000).await;
    let mut client = office.ada().await;
    client
        .say("APPEND Nowhere {5}")
        .await
        .ends("NO [TRYCREATE]");
    client.say("APPEND INBOX {1001}").await.ends("NO [TOOBIG]");
    client.say("APPEND INBOX {0}").await.ends("NO");
    client.say("APPEND INBOX (\\Strange) {5}").await.ends("NO");
    // Not an `APPEND` at all, which shows once the command is whole.
    client
        .say("APPEND INBOX (\\Seen {3+}\r\nA:b")
        .await
        .says::<&str>([])
        .ends("BAD");
}

#[tokio::test]
async fn what_comes_unasked_is_passed_over() {
    let office = office_with(|s| s.max_message = 1000).await;
    let mut client = office.ada().await;
    client
        .send("a APPEND Nowhere {18+}\r\nb SELECT INBOX\r\n x\r\n")
        .await;
    client.until("a").await.ends("NO [TRYCREATE]");
    client.say("FETCH 1 UID").await.ends("BAD");
    client.send("a APPEND INBOX {3+}\r\nA:b {3}\r\n").await;
    client.until("a").await.ends("BAD");
    client
        .say("STATUS INBOX (MESSAGES)")
        .await
        .has("MESSAGES 0");
    // So much isn't worth reading.
    client.send("a APPEND INBOX {1001+}\r\n").await;
    assert!(client.rest().await.starts_with("* BYE [TOOBIG]"));
}

/// FLO.9.
#[tokio::test(start_paused = true)]
async fn a_write_whose_answer_is_lost_is_made_once() {
    let office = office().await;
    let mut client = office.ada().await;
    office.how.lost.store(2, Ordering::Relaxed);
    client.send("a APPEND INBOX {3+}\r\nA:b\r\n").await;
    client.until("a").await.ends("OK [APPENDUID 1 1]");
    let writes = office.how.writes.lock().unwrap().clone();
    assert_eq!(writes.len(), 3);
    assert!(writes.iter().all(|id| *id == writes[0]));
    client
        .say("STATUS INBOX (MESSAGES)")
        .await
        .has("MESSAGES 1");
}

/// RFC 9051 section 6.4.7.
#[tokio::test(start_paused = true)]
async fn a_copy_that_fails_leaves_nothing_behind() {
    let office = office().await;
    office.deliver_many(3).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.say("COPY 3 Archive").await.ok();
    // It's made, but nobody hears of it, however often it's asked for.
    office.how.lost.store(3, Ordering::Relaxed);
    client
        .say("COPY 1:3 Archive")
        .await
        .ends("NO [UNAVAILABLE]");
    // What was there before stays.
    client
        .say("STATUS Archive (MESSAGES)")
        .await
        .has("MESSAGES 1");
}

fn take_out(message: MessageId, mailbox: MailboxId) -> MailChange {
    MailChange::TakeOut {
        message,
        mailbox,
        unchanged_since: None,
    }
}

/// How many messages are in a mailbox, and how many of them are marked `\Deleted`.
async fn counts(office: &Office, mailbox: MailboxId) -> (usize, usize) {
    let listed = office.desk.mail().list(mailbox, None, 1000).await.unwrap();
    let marked = listed.messages.iter().filter(|m| m.deleted);
    (listed.messages.len(), marked.count())
}

/// RFC 9051 section 6.4.7, when one of them has gone and the client doesn't know.
#[tokio::test]
async fn a_copy_of_something_that_is_gone_copies_nothing() {
    let office = office().await;
    let (inbox, archive) = (
        office.desk.role(Role::Inbox).await,
        office.desk.role(Role::Archive).await,
    );
    let ids = office.deliver_many(4).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    office.desk.change(take_out(ids[1], inbox)).await.unwrap();
    let answer = client.say("COPY 1:3 Archive").await;
    answer.ends("NO [EXPUNGEISSUED]").has("* 2 EXPUNGE");
    assert_eq!(counts(&office, archive).await, (0, 0));
    // By UID, that's how it's meant to be.
    client
        .say("UID COPY 1:3 Archive")
        .await
        .ends("OK [COPYUID 2 1,3 1:2]");
    // Gone between looking and writing.
    office.how.plan([Step::After(take_out(ids[3], inbox))]);
    client
        .say("COPY 1:3 Trash")
        .await
        .ends("NO [EXPUNGEISSUED]");
    assert_eq!(
        counts(&office, office.desk.role(Role::Trash).await).await.0,
        0
    );
}

/// Taking copies back takes nothing from a message that has no other place by then.
#[tokio::test]
async fn taking_copies_back_loses_no_message() {
    let office = office().await;
    let (inbox, archive) = (
        office.desk.role(Role::Inbox).await,
        office.desk.role(Role::Archive).await,
    );
    let ids = office.add_heavy(70).await;
    let mut client = office.ada().await;
    // One was there and was marked.
    client.say("SELECT INBOX").await.ok();
    client.say("COPY 3 Archive").await.ok();
    client.say("SELECT Archive").await.ok();
    client.say("STORE 1 +FLAGS.SILENT (\\Deleted)").await.ok();
    client.say("SELECT INBOX").await.ok();
    office.how.plan([
        // The first are copied and the rest aren't. Just before the copies are taken out, someone
        // takes one of those messages out of the inbox.
        Step::Nothing,
        Step::Refuse(Refusal::OverLimit),
        Step::After(take_out(ids[1], inbox)),
    ]);
    client.say("COPY 1:* Archive").await.ends("NO [LIMIT]");
    assert_eq!(counts(&office, archive).await, (2, 1));
    let places = office.desk.message(ids[1]).await.places;
    assert!(places.keys().eq([&archive]));
}

/// A change that's refused isn't said to be made.
#[tokio::test]
async fn a_refusal_is_told_with_its_code() {
    let office = office().await;
    office.deliver_many(4).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    for uid in ["", "UID "] {
        office.how.plan([Step::Refuse(Refusal::OverLimit)]);
        let answer = client.say(&format!("{uid}STORE 1:2 +FLAGS (a)")).await;
        answer.ends("NO [LIMIT]").has("* 2 FETCH").lacks("* 1 ");
    }
    client.say("STORE 3 +FLAGS.SILENT (\\Seen)").await.ok();
    office.how.plan([Step::Refuse(Refusal::OverLimit)]);
    client
        .say("STORE 1:3 (UNCHANGEDSINCE 1) +FLAGS (b)")
        .await
        .ends("NO [MODIFIED 2:3]")
        .has("* NO [LIMIT]");
    office.how.plan([Step::Refuse(Refusal::OverLimit)]);
    client
        .say("UID MOVE 1:2 Archive")
        .await
        .ends("NO [LIMIT]")
        .has("* OK [COPYUID 2 2 1]")
        .has("* 2 EXPUNGE");
    office
        .how
        .plan([Step::Nothing, Step::Refuse(Refusal::OverLimit)]);
    client.say("RENAME INBOX Old").await.ends("NO [LIMIT]");
    client
        .say("STATUS INBOX (MESSAGES)")
        .await
        .has("(MESSAGES 1)");
}

#[tokio::test]
async fn a_move_ends_when_its_target_goes() {
    let office = office().await;
    office.add_heavy(70).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    let gone = MailChange::RemoveMailbox {
        mailbox: office.desk.role(Role::Archive).await,
        contents: Contents::TakeOut,
        unchanged_since: None,
    };
    office.how.plan([Step::Nothing, Step::After(gone)]);
    let answer = client.say("MOVE 1:* Archive").await;
    answer.ends("NO [TRYCREATE]").has("* OK [COPYUID 2 1:");
    // What wasn't moved is where it was.
    let moved = answer.with("EXPUNGE").len();
    let left = counts(&office, office.desk.role(Role::Inbox).await).await.0;
    assert!(moved > 0 && left > 0, "{moved} {left}");
    assert_eq!(moved + left, 70);
}

/// What was done is said to be done, even if the store then can't say what else is new.
#[tokio::test]
async fn a_store_that_goes_away_after_a_write_does_not_hide_it() {
    let office = office().await;
    let ids = office.deliver_many(3).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    for (command, end) in [
        ("APPEND INBOX {3+}\r\nA:b", "OK [APPENDUID 1 4]"),
        ("COPY 1 Archive", "OK [COPYUID 2 1 1]"),
        ("STORE 1 +FLAGS (\\Seen)", "OK"),
        ("FETCH 2 BODY[]", "OK"),
        ("CREATE New", "OK"),
    ] {
        // Something else to tell of.
        office.desk.mark(ids[2], &["$seen", "$flagged"]).await;
        office.how.plan([Step::Mute]);
        client.say(command).await.ends(end);
        client.say("NOOP").await.ends("NO [UNAVAILABLE]");
        office.how.mute.store(false, Ordering::Relaxed);
        office.desk.mark(ids[2], &[]).await;
        client.say("NOOP").await.ok();
    }
    client.say("FETCH 4 UID").await.says(["* 4 FETCH (UID 4)"]);
    // New messages that couldn't be listed are told of later.
    office.deliver("late").await;
    office.how.unlisted.store(1, Ordering::Relaxed);
    client.say("NOOP").await.ends("NO [UNAVAILABLE]");
    client.say("NOOP").await.says(["* 5 EXISTS"]).ok();
}

#[tokio::test]
async fn a_message_that_went_meanwhile_is_said_to_be_gone() {
    let office = office().await;
    let ids = office.deliver_many(3).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    let gone = MailChange::RemoveMessage {
        message: ids[1],
        unchanged_since: None,
    };
    office.desk.change(gone).await.unwrap();
    // The numbers stay while the client counts on them.
    let answer = client.say("FETCH 1:3 (UID FLAGS)").await;
    answer
        .says(["* 1 FETCH (UID 1 FLAGS ())", "* 3 FETCH (UID 3 FLAGS ())"])
        .ends("NO [EXPUNGEISSUED]");
    client
        .say("STORE 2 +FLAGS (\\Seen)")
        .await
        .ends("NO [EXPUNGEISSUED]");
    client
        .say("UID FETCH 2:3 FLAGS")
        .await
        .says(["* 3 FETCH (UID 3 FLAGS ())", "* 2 EXPUNGE"]);
}
