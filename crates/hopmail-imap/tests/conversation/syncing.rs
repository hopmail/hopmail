//! What a client is told of changes: while it's there, and when it comes back.

use std::time::Duration;

use hopmail_model::{MailChange, MessageId, Role};

use crate::harness::{Office, office};

async fn commit(office: &Office) -> u64 {
    office.desk.session.state().await.unwrap().commit.0
}

async fn remove(office: &Office, message: MessageId) {
    let gone = MailChange::RemoveMessage {
        message,
        unchanged_since: None,
    };
    office.desk.change(gone).await.unwrap();
}

#[tokio::test]
async fn selecting_says_what_is_there() {
    let office = office().await;
    let ids = office.deliver_many(3).await;
    office.desk.mark(ids[0], &["$seen", "$work"]).await;
    let now = commit(&office).await;
    let mut client = office.ada().await;
    let flags = "\\Answered \\Flagged \\Deleted \\Seen \\Draft $work";
    client
        .say("SELECT INBOX")
        .await
        .says([
            "* 3 EXISTS",
            "* 0 RECENT",
            &format!("* FLAGS ({flags})"),
            &format!("* OK [PERMANENTFLAGS ({flags} \\*)] All are kept"),
            "* OK [UIDVALIDITY 1] They stay",
            "* OK [UIDNEXT 4] Next",
            &format!("* OK [HIGHESTMODSEQ {now}] Newest"),
            "* OK [UNSEEN 2] First unread",
        ])
        .ends("OK [READ-WRITE]");
    client.say("SELECT Nowhere").await.ends("NO [NONEXISTENT]");
    // That one failed, and the one before is closed all the same.
    client.say("FETCH 1 UID").await.ends("BAD");

    let mut client = office.ada2().await;
    let answer = client.say("EXAMINE INBOX").await;
    answer.ends("OK [READ-ONLY]");
    answer.lacks("RECENT").lacks("UNSEEN").lacks("CLOSED");
    answer.has("* LIST (\\HasNoChildren) \"/\" \"INBOX\"");
    answer.has("* OK [PERMANENTFLAGS ()]");
    client.say("SELECT Sent").await.has("* OK [CLOSED]");
}

/// RFC 9051 section 7.5.1: numbers stay while a client counts on them.
#[tokio::test]
async fn two_clients_hear_of_each_other() {
    let office = office().await;
    office.deliver_many(4).await;
    let (mut one, mut two) = (office.ada().await, office.ada().await);
    one.say("SELECT INBOX").await.ok();
    two.say("SELECT INBOX").await.ok();
    one.say("STORE 1:2 +FLAGS.SILENT (\\Deleted)")
        .await
        .says::<&str>([]);
    two.say("NOOP").await.says([
        "* 1 FETCH (UID 1 FLAGS (\\Deleted))",
        "* 2 FETCH (UID 2 FLAGS (\\Deleted))",
    ]);
    one.say("EXPUNGE").await.ok();
    office.deliver("new").await;
    // New messages can be told of at any time, missing ones can't.
    two.say("FETCH 4 UID")
        .await
        .says(["* 4 FETCH (UID 4)", "* 5 EXISTS"]);
    two.say("SEARCH ALL").await.says(["* SEARCH 1 2 3 4 5"]);
    two.say("STORE 3 +FLAGS (\\Seen)")
        .await
        .says(["* 3 FETCH (UID 3 FLAGS (\\Seen))"]);
    two.say("UID SEARCH 1:5").await.lacks("EXPUNGE");
    two.say("NOOP").await.says(["* 2 EXPUNGE", "* 1 EXPUNGE"]);
    two.say("FETCH 1 UID").await.says(["* 1 FETCH (UID 3)"]);
    one.say("CHECK")
        .await
        .says(["* 1 FETCH (UID 3 FLAGS (\\Seen))", "* 3 EXISTS"]);
    one.say("NOOP").await.says::<&str>([]);
}

/// A client's own silent change is silent, unless someone else changed the same message.
#[tokio::test]
async fn a_silent_change_hides_nothing_from_others() {
    let office = office().await;
    let id = office.deliver("one").await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    office.desk.mark(id, &["$flagged"]).await;
    client
        .say("STORE 1 +FLAGS.SILENT (\\Seen)")
        .await
        .says(["* 1 FETCH (UID 1 FLAGS (\\Flagged \\Seen))"]);
    client.say("NOOP").await.says::<&str>([]);
    // What changes nothing makes no commit, and still says what it found.
    office.desk.mark(id, &["$answered"]).await;
    client
        .say("STORE 1 +FLAGS.SILENT (\\Seen)")
        .await
        .has("FLAGS (\\Answered \\Flagged \\Seen)");
}

#[tokio::test]
async fn idle_tells_at_once() {
    let office = office().await;
    let id = office.deliver("one").await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.send("a IDLE\r\n").await;
    assert_eq!(client.line().await, "+ Idling");
    office.deliver("two").await;
    assert_eq!(client.line().await, "* 2 EXISTS");
    office.desk.mark(id, &["$seen"]).await;
    assert_eq!(client.line().await, "* 1 FETCH (UID 1 FLAGS (\\Seen))");
    remove(&office, id).await;
    assert_eq!(client.line().await, "* 1 EXPUNGE");
    client.send("DO").await;
    client.send("NE\r\n").await;
    client.until("a").await.ok();
    client.send("b IDLE\r\n").await;
    client.line().await;
    client.send("b NOOP\r\n").await;
    client.until("b").await.ends("BAD");
}

#[tokio::test(start_paused = true)]
async fn an_idle_client_is_kept_for_half_an_hour() {
    let office = office().await;
    let mut client = office.ada().await;
    let begun = tokio::time::Instant::now();
    client.send("a IDLE\r\n").await;
    client.line().await;
    assert_eq!(client.line().await, "* OK Still here");
    assert!(begun.elapsed() <= Duration::from_mins(3));
    assert!(client.rest().await.contains("* BYE"));
    assert!(begun.elapsed() >= Duration::from_mins(30));
}

#[tokio::test]
async fn a_removed_mailbox_is_empty() {
    let office = office().await;
    office.deliver("one").await;
    let (mut one, mut two) = (office.ada().await, office.ada().await);
    one.say("SELECT INBOX").await.ok();
    one.say("CREATE Work").await.ok();
    one.say("COPY 1 Work").await.ok();
    two.say("SELECT Work").await.has("* 1 EXISTS");
    one.say("DELETE Work").await.ok();
    two.say("NOOP").await.says(["* 1 EXPUNGE"]);
    two.say("NOOP").await.ok();
    two.say("FETCH 1:* UID").await.says::<&str>([]);
}

#[tokio::test]
async fn enabling_says_what_is_new() {
    let office = office().await;
    let mut client = office.ada().await;
    client
        .say("ENABLE QRESYNC X-NOTHING imap4rev2")
        .await
        .says(["* ENABLED QRESYNC IMAP4rev2"]);
    client
        .say("ENABLE QRESYNC CONDSTORE")
        .await
        .says(["* ENABLED"]);
    let mut client = office.ada().await;
    client
        .say("ENABLE CONDSTORE")
        .await
        .says(["* ENABLED CONDSTORE"]);
}

/// FLO.8.
#[tokio::test]
async fn a_stale_store_is_refused() {
    let office = office().await;
    let ids = office.deliver_many(3).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX (CONDSTORE)").await.ok();
    let known = commit(&office).await;
    office.desk.mark(ids[1], &["$flagged"]).await;
    let other = commit(&office).await;
    let answer = client
        .say(&format!(
            "STORE 1:3 (UNCHANGEDSINCE {known}) +FLAGS.SILENT (\\Deleted)"
        ))
        .await;
    let mine = commit(&office).await;
    answer.ends("OK [MODIFIED 2]").says([
        format!("* 1 FETCH (UID 1 MODSEQ ({mine}))"),
        format!("* 3 FETCH (UID 3 MODSEQ ({mine}))"),
        format!("* 2 FETCH (UID 2 FLAGS (\\Flagged) MODSEQ ({other}))"),
    ]);
    client
        .say(&format!(
            "UID STORE 2 (UNCHANGEDSINCE {other}) +FLAGS (\\Seen)"
        ))
        .await
        .has("FLAGS (\\Flagged \\Seen) MODSEQ (")
        .ends("OK Done");
    client
        .say("STORE 1 (UNCHANGEDSINCE 0) +FLAGS (\\Seen)")
        .await
        .ends("OK [MODIFIED 1]");
}

#[tokio::test]
async fn only_what_changed_is_fetched() {
    let office = office().await;
    let ids = office.deliver_many(5).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    let known = commit(&office).await;
    office.desk.mark(ids[3], &["$seen"]).await;
    office.desk.mark(ids[1], &["$seen"]).await;
    let (first, last) = (known + 1, known + 2);
    let fetch = format!("FETCH 1:* (FLAGS) (CHANGEDSINCE {known})");
    let changed = [
        format!("* 2 FETCH (MODSEQ ({last}) FLAGS (\\Seen))"),
        format!("* 4 FETCH (MODSEQ ({first}) FLAGS (\\Seen))"),
    ];
    let answer = client.say(&fetch).await;
    assert_eq!(answer.lines[1..3], changed);
    client
        .say(&format!("FETCH 1:3 UID (CHANGEDSINCE {known})"))
        .await
        .says([format!("* 2 FETCH (MODSEQ ({last}) UID 2)")]);
    // The same, when the store doesn't remember and everything is looked at.
    office.memory.forget_changes();
    client.say(&fetch).await.says(&changed);
    client
        .say(&format!(
            "UID FETCH 1:* FLAGS (CHANGEDSINCE {known} VANISHED)"
        ))
        .await
        .ends("BAD");
    client.say("ENABLE QRESYNC").await.ok();
    client
        .say(&format!("FETCH 1:* FLAGS (CHANGEDSINCE {known} VANISHED)"))
        .await
        .ends("BAD");
}

#[tokio::test]
async fn a_client_that_comes_back_hears_what_it_missed() {
    let office = office().await;
    let ids = office.deliver_many(8).await;
    let known = commit(&office).await;
    office.desk.mark(ids[6], &["$seen"]).await;
    let marked = commit(&office).await;
    for at in [1, 2, 5] {
        remove(&office, ids[at]).await;
    }
    let now = commit(&office).await;
    let mut client = office.ada().await;
    client
        .say(&format!("SELECT INBOX (QRESYNC (1 {known}))"))
        .await
        .ends("BAD");
    client.say("ENABLE QRESYNC").await.ok();
    let missed = [
        "* VANISHED (EARLIER) 2:3,6".to_owned(),
        format!("* 4 FETCH (UID 7 FLAGS (\\Seen) MODSEQ ({marked}))"),
    ];
    let answer = client
        .say(&format!("SELECT INBOX (QRESYNC (1 {known}))"))
        .await;
    answer
        .has("* 5 EXISTS")
        .has(&format!("* OK [HIGHESTMODSEQ {now}]"));
    assert_eq!(answer.lines[answer.lines.len() - 2..], missed);
    // Only about what it knows.
    let answer = client
        .say(&format!(
            "SELECT INBOX (QRESYNC (1 {known} 1:2,8 (1:2 1:2)))"
        ))
        .await;
    answer
        .has("* VANISHED (EARLIER) 2")
        .lacks("FETCH")
        .lacks("2:3");
    // Nothing is missed.
    let answer = client
        .say(&format!("SELECT INBOX (QRESYNC (1 {now}))"))
        .await;
    answer.lacks("VANISHED").lacks("FETCH");
    // It knew another mailbox under this name.
    let answer = client
        .say(&format!("SELECT INBOX (QRESYNC (9 {known}))"))
        .await;
    answer.lacks("VANISHED").lacks("FETCH");
    client
        .say(&format!(
            "UID FETCH 1:5 UID (CHANGEDSINCE {known} VANISHED)"
        ))
        .await
        .says(["* VANISHED (EARLIER) 2:3"]);
}

/// An open end reaches past the last message there is: those that went may have been the last.
#[tokio::test]
async fn an_open_end_covers_the_last_ones_that_went() {
    let office = office().await;
    let ids = office.deliver_many(5).await;
    let known = commit(&office).await;
    let mut client = office.ada().await;
    client.say("ENABLE QRESYNC").await.ok();
    remove(&office, ids[1]).await;
    remove(&office, ids[4]).await;
    client.say("SELECT INBOX").await.ok();
    let fetch = |set| format!("UID FETCH {set} UID (CHANGEDSINCE {known} VANISHED)");
    for (set, gone) in [("1:*", "2,5"), ("*:3", "5"), ("9:*", "5"), ("1:4", "2")] {
        let answer = client.say(&fetch(set)).await;
        answer.says([format!("* VANISHED (EARLIER) {gone}")]).ok();
    }
    client.say(&fetch("*")).await.says::<&str>([]).ok();
    for at in [0, 2, 3] {
        remove(&office, ids[at]).await;
    }
    client.say("SELECT INBOX").await.ok();
    client
        .say(&fetch("1:*"))
        .await
        .says(["* VANISHED (EARLIER) 1:5"]);
}

/// A token that's too old, and one from a commit that hasn't happened: every UID that's gone is
/// told (docs/storage/journal.md).
#[tokio::test]
async fn a_token_nobody_knows_gets_everything() {
    let office = office().await;
    let ids = office.deliver_many(5).await;
    let known = commit(&office).await;
    remove(&office, ids[0]).await;
    remove(&office, ids[3]).await;
    remove(&office, ids[4]).await;
    office.desk.mark(ids[1], &["$seen"]).await;
    office.memory.forget_changes();
    let mut client = office.ada().await;
    client.say("ENABLE QRESYNC").await.ok();
    let answer = client
        .say(&format!("SELECT INBOX (QRESYNC (1 {known}))"))
        .await;
    answer
        .has("* VANISHED (EARLIER) 1,4:5")
        .has("* 1 FETCH (UID 2 FLAGS (\\Seen)");
    assert_eq!(answer.with("FETCH").len(), 1);
    let answer = client.say("SELECT INBOX (QRESYNC (1 999999 1:3))").await;
    answer.has("* VANISHED (EARLIER) 1");
    // What the client knows may be wrong, so it's told all of it.
    assert_eq!(answer.with("FETCH").len(), 2);
}

#[tokio::test]
async fn with_qresync_uids_vanish() {
    let office = office().await;
    let ids = office.deliver_many(6).await;
    let mut client = office.ada().await;
    client.say("ENABLE QRESYNC").await.ok();
    client.say("SELECT INBOX").await.ok();
    client
        .say("STORE 2:3,5 +FLAGS.SILENT (\\Deleted)")
        .await
        .ok();
    let answer = client.say("EXPUNGE").await;
    let now = commit(&office).await;
    answer
        .says([
            "* VANISHED 2:3,5".to_owned(),
            format!("* OK [HIGHESTMODSEQ {now}] Newest"),
        ])
        .ends(&format!("OK [HIGHESTMODSEQ {now}]"));
    client.say("MOVE 1 Archive").await.has("* VANISHED 1");

    // RFC 7162 section 6: one that has to wait holds the client's token back.
    remove(&office, ids[3]).await;
    let gone = commit(&office).await;
    office.desk.mark(ids[5], &["$seen"]).await;
    let answer = client.say("FETCH 1:* FLAGS").await;
    answer
        .lacks("VANISHED")
        .has(&format!("* OK [HIGHESTMODSEQ {}]", gone - 1));
    let answer = client.say("NOOP").await;
    answer.says([
        "* VANISHED 4".to_owned(),
        format!("* OK [HIGHESTMODSEQ {}] Newest", gone + 1),
    ]);
}

/// A connection that outlives what the store remembers.
#[tokio::test]
async fn an_open_connection_catches_up_by_looking_again() {
    let office = office().await;
    let ids = office.deliver_many(5).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    remove(&office, ids[0]).await;
    remove(&office, ids[4]).await;
    office.desk.mark(ids[2], &["$seen"]).await;
    office.deliver("new").await;
    office.memory.forget_changes();
    client.say("NOOP").await.says([
        "* 3 FETCH (UID 3 FLAGS (\\Seen))",
        "* 5 EXPUNGE",
        "* 1 EXPUNGE",
        "* 4 EXISTS",
    ]);
    client.say("NOOP").await.says::<&str>([]);
}

/// ACC.3.
#[tokio::test]
async fn a_mailbox_made_again_is_another() {
    let office = office().await;
    let mut client = office.ada().await;
    client.say("CREATE Work").await.ok();
    let first = client
        .say("STATUS Work (UIDVALIDITY)")
        .await
        .number("UIDVALIDITY ");
    client.say("DELETE Work").await.ok();
    client.say("CREATE Work").await.ok();
    let second = client
        .say("STATUS Work (UIDVALIDITY)")
        .await
        .number("UIDVALIDITY ");
    assert_ne!(first, second);
    let inbox = office.desk.role(Role::Inbox).await;
    let id = office.deliver("one").await;
    remove(&office, id).await;
    office.desk.append(inbox, b"A: b\r\n\r\n".to_vec()).await;
    client.say("SELECT INBOX").await.ok();
    client.say("FETCH 1 UID").await.says(["* 1 FETCH (UID 2)"]);
}
