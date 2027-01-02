//! What a client can't make the front end do.

use std::sync::atomic::Ordering;

use hopmail_model::{MailChange, MessageUpdate, Role, SetChange};

use crate::harness::{office, office_with};

/// However the bytes arrive, they're the same command.
#[tokio::test]
async fn commands_can_be_split_anywhere() {
    let office = office().await;
    let mut client = office.ada().await;
    let script = "a CREATE {4+}\r\nWork\r\nb APPEND {4+}\r\nWork (\\Seen) ~{9+}\r\nA: b\r\n\r\nc\r\n\
                  c SELECT \"Work\"\r\nd SEARCH HEADER {1+}\r\nA {1+}\r\nb SEEN\r\n";
    for at in 0..script.len() {
        let (first, second) = script.split_at(at);
        client.send(first).await;
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        client.send(second).await;
        client.until("a").await.ok();
        client.until("b").await.ends("OK [APPENDUID");
        client.until("c").await.has("* 1 EXISTS");
        client.until("d").await.says(["* SEARCH 1"]);
        client.say("DELETE Work").await.ok();
    }
    // One byte at a time.
    for byte in script.as_bytes() {
        client.send([*byte]).await;
        tokio::task::yield_now().await;
    }
    client.until("c").await.has("* 1 EXISTS");
    client.until("d").await.says(["* SEARCH 1"]);
}

#[tokio::test]
async fn a_line_without_end_ends_the_connection() {
    let office = office_with(|s| s.max_command = 10_000).await;
    let mut client = office.connect().await;
    client.send("a".repeat(8 << 10)).await;
    client.send("a").await;
    assert!(client.rest().await.starts_with("* BYE [LIMIT]"));
    let mut client = office.ada().await;
    client.send("a".repeat(10_001)).await;
    assert!(client.rest().await.starts_with("* BYE [LIMIT]"));
}

/// Literals count together, before any is read.
#[tokio::test]
async fn literals_count_towards_the_command() {
    let office = office_with(|s| (s.max_command, s.max_message) = (1000, 5000)).await;
    let mut client = office.ada().await;
    client.say("SELECT {1001}").await.ends("NO [LIMIT]");
    client
        .say("SELECT {99999999999999999999}")
        .await
        .ends("NO [LIMIT]");
    client.send("a SEARCH TEXT {600}\r\n").await;
    client.line().await;
    client
        .send(format!("{} TEXT {{600}}\r\n", "x".repeat(600)))
        .await;
    client.until("a").await.ends("NO [LIMIT]");
    // Unasked, they're passed over up to the size of a message.
    client
        .send(format!(
            "a SELECT {{4000+}}\r\n{} {{3+}}\r\nabc\r\n",
            "x".repeat(4000)
        ))
        .await;
    client.until("a").await.ends("NO [LIMIT]");
    client.say("NOOP").await.ok();
    client.send("a SELECT {5001+}\r\n").await;
    assert!(client.rest().await.starts_with("* BYE [TOOBIG]"));
    // Before sign-in there's less.
    let mut client = office.connect().await;
    client.say("NOOP {1001}").await.ends("NO [LIMIT]");
}

#[tokio::test(start_paused = true)]
async fn a_command_that_trickles_in_is_cut_off() {
    let office = office().await;
    let mut client = office.ada().await;
    let begun = tokio::time::Instant::now();
    for byte in "a SELECT aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".bytes() {
        if client.served.is_finished() {
            break;
        }
        client.send([byte]).await;
        tokio::time::sleep(std::time::Duration::from_secs(20)).await;
    }
    assert!(client.rest().await.starts_with("* BYE"));
    assert!(begun.elapsed().as_secs() < 400);
}

#[tokio::test]
async fn items_and_keys_are_counted() {
    let office = office().await;
    office.deliver("one").await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    let items = vec!["BODY.PEEK[]"; 101].join(" ");
    client
        .say(&format!("FETCH 1 ({items})"))
        .await
        .ends("NO [LIMIT]");
    // As many as are allowed, but the same: given once.
    let items = vec!["BODY.PEEK[]"; 100].join(" ");
    let answer = client.say(&format!("FETCH 1 ({items})")).await;
    assert_eq!(answer.lines[0].matches("BODY[]").count(), 1);
    let keys = vec!["TEXT a"; 257].join(" ");
    client
        .say(&format!("SEARCH {keys}"))
        .await
        .ends("NO [LIMIT]");
    let deep = format!("{}SEEN{}", "(".repeat(20_000), ")".repeat(20_000));
    client
        .say(&format!("SEARCH {deep}"))
        .await
        .ends("NO [LIMIT]");
    let patterns = vec!["*"; 33].join(" ");
    client
        .say(&format!("LIST \"\" ({patterns})"))
        .await
        .ends("NO [LIMIT]");
    let pattern = "%a*".repeat(9);
    client
        .say(&format!("LIST \"\" {pattern}"))
        .await
        .ends("NO [LIMIT]");
}

/// A set names each message once, however often it's in it.
#[tokio::test]
async fn a_repeated_range_is_answered_once() {
    let office = office().await;
    office.deliver_many(3).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    let set = vec!["1:*"; 10_000].join(",");
    let answer = client.say(&format!("FETCH {set} UID")).await;
    assert_eq!(answer.lines.len(), 3);
    client
        .say(&format!("UID STORE {set} +FLAGS (\\Seen)"))
        .await
        .ok();
    assert_eq!(office.how.changes.load(Ordering::Relaxed), 3);
    client
        .say(&format!("SEARCH NOT {set}"))
        .await
        .says(["* SEARCH"]);
}

/// Ranges inside other keys are looked at for every message, so there can't be many.
#[tokio::test]
async fn ranges_inside_a_search_are_counted() {
    let office = office().await;
    let inbox = office.desk.role(Role::Inbox).await;
    let object = office.desk.upload(b"A: b\r\n\r\n".to_vec()).await;
    let new = |_| MailChange::AddMessage(hopmail_model::NewMessage::new(object, inbox));
    office.desk.write((0..4010).map(new).collect()).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.has("* 4010 EXISTS");
    let odd: Vec<_> = (0..2001).map(|n| (2 * n + 1).to_string()).collect();
    let set = odd.join(",");
    client
        .say(&format!("SEARCH NOT {set}"))
        .await
        .ends("NO [LIMIT]");
    // At the top they aren't passed on.
    let answer = client
        .say(&format!("SEARCH RETURN (COUNT) {set} UNSEEN"))
        .await;
    answer.has("COUNT 2001");
}

#[tokio::test]
async fn a_mailbox_with_too_many_messages_is_not_opened() {
    let office = office_with(|s| s.max_selected = 3).await;
    office.deliver_many(3).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    office.deliver("four").await;
    client.say("NOOP").await.ok();
    client.say("SELECT INBOX").await.ends("NO [LIMIT]");
    assert_eq!(office.how.lists.load(Ordering::Relaxed), 2);
}

/// A write is one answer, and the store must not refuse that once it's made. Long keywords make a
/// write smaller.
#[tokio::test]
async fn a_write_stays_small_enough_to_be_answered() {
    let office = office().await;
    let inbox = office.desk.role(Role::Inbox).await;
    let object = office.desk.upload(b"A: b\r\n\r\n".to_vec()).await;
    let keywords: std::collections::BTreeSet<_> = (0..250)
        .map(|n| format!("{n:0>250}").parse().unwrap())
        .collect();
    let new = |_| {
        let mut new = hopmail_model::NewMessage::new(object, inbox);
        new.keywords.clone_from(&keywords);
        MailChange::AddMessage(new)
    };
    office.desk.write((0..100).map(new).collect()).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.say("STORE 1:* +FLAGS.SILENT (\\Seen)").await.ok();
    let largest = office.how.changes.load(Ordering::Relaxed);
    // 64 KiB each, and 4 MiB in all.
    assert!((50..70).contains(&largest), "{largest}");
    client.say("SEARCH UNSEEN").await.says(["* SEARCH"]);
}

/// Whole messages are held only while there's room for them, and wait otherwise.
#[tokio::test(start_paused = true)]
async fn whole_messages_wait_for_room() {
    let office = office_with(|s| {
        s.max_message = 100 << 10;
        s.max_memory = 0;
    })
    .await;
    office.deliver("one").await;
    let (mut one, mut two) = (office.ada().await, office.ada().await);
    two.say("SELECT INBOX").await.ok();
    // Twice the largest message is the least there is. This takes it all.
    let size = 100 << 10;
    let mut three = office.ada().await;
    for client in [&mut one, &mut three] {
        client.send(format!("a APPEND INBOX {{{size}}}\r\n")).await;
        assert_eq!(client.line().await, "+ Ready");
    }
    two.send("b FETCH 1 BODYSTRUCTURE\r\n").await;
    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    one.send("x".repeat(size)).await;
    one.send("\r\n").await;
    one.until("a").await.ok();
    two.until("b").await.has("BODYSTRUCTURE (").ok();
    // Who never gets any is told so.
    one.send(format!("a APPEND INBOX {{{size}}}\r\n")).await;
    one.line().await;
    two.say("FETCH 2 BODYSTRUCTURE").await.ends("NO [LIMIT]");
}

#[tokio::test]
async fn binary_garbage_is_answered_or_cut_off() {
    let office = office().await;
    for garbage in [
        &b"\0\0\0\r\n"[..],
        b"\xff\xfe a\r\n",
        b"\r\n",
        b" \r\n",
        b"a\r\n",
        b"a \r\n",
        b"a {\r\n",
        b"a }\r\n",
        b"a UID\r\n",
        b"a UID NOOP\r\n",
        b"a FETCH\r\n",
        b"a FETCH 1:2:3 UID\r\n",
        b"a FETCH 4294967296 UID\r\n",
        b"a SELECT \"a\r\n",
        b"a SELECT \"\\x\"\r\n",
        b"a STATUS INBOX\r\n",
        b"a LIST (\r\n",
        b"a SEARCH RETURN\r\n",
        b"a SEARCH CHARSET\r\n",
        b"a APPEND INBOX \"x\"\r\n",
        b"a ENABLE\r\n",
    ] {
        let mut client = office.ada().await;
        client.send(garbage).await;
        client.send("z NOOP\r\n").await;
        let answer = client.until("z").await;
        assert!(answer.lines[0].contains(" BAD "), "{garbage:?}: {answer:?}");
        answer.ok();
    }
}

/// What someone else does between two looks doesn't take a message away that's wanted again.
#[tokio::test]
async fn a_message_that_is_wanted_again_is_not_removed() {
    let office = office().await;
    let id = office.deliver("one").await;
    let inbox = office.desk.role(Role::Inbox).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.say("STORE 1 +FLAGS (\\Deleted)").await.ok();
    let mut update = MessageUpdate::new(id);
    update.deleted = Some((inbox, false));
    update.keywords = SetChange::Keep;
    office
        .desk
        .changed_message(MailChange::UpdateMessage(update))
        .await;
    client
        .say("EXPUNGE")
        .await
        .says(["* 1 FETCH (UID 1 FLAGS ())"]);
    client.say("CLOSE").await.ok();
    assert!(office.desk.find(id).await.is_some());
}
