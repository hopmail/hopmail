//! Finding messages.

use hopmail_model::Role;

use crate::harness::{Client, Office, office};

async fn library(office: &Office) -> Client {
    let desk = &office.desk;
    desk.deliver(
        &[
            "From: Bob <bob@example.net>",
            "To: ada@example.org",
            "Subject: Lunch on Friday",
            "Date: Mon, 7 Feb 1994 21:52:25 +0000",
        ],
        "Shall we eat?",
    )
    .await;
    desk.deliver(
        &[
            "From: Eve <eve@example.net>",
            "Cc: bob@example.net",
            "Subject: Gr\u{fc}\u{df}e",
            "X-Spam: no",
        ],
        "The quarterly report is attached.",
    )
    .await;
    desk.deliver(
        &["From: Bob <bob@example.net>", "Subject: Re: Lunch"],
        &"long ".repeat(300),
    )
    .await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client
        .say("STORE 2 +FLAGS.SILENT (\\Seen $work)")
        .await
        .ok();
    client
        .say("STORE 3 +FLAGS.SILENT (\\Flagged \\Deleted)")
        .await
        .ok();
    client
}

#[tokio::test]
async fn every_key_finds_what_it_should() {
    let office = office().await;
    let mut client = library(&office).await;
    for (keys, found) in [
        ("ALL", "1 2 3"),
        ("SEEN", "2"),
        ("UNSEEN", "1 3"),
        ("FLAGGED", "3"),
        ("UNFLAGGED", "1 2"),
        ("DELETED", "3"),
        ("UNDELETED", "1 2"),
        ("ANSWERED", ""),
        ("UNANSWERED UNDRAFT", "1 2 3"),
        ("DRAFT", ""),
        ("KEYWORD $Work", "2"),
        ("UNKEYWORD $work", "1 3"),
        ("NEW", ""),
        ("RECENT", ""),
        ("OLD", "1 2 3"),
        ("FROM bob", "1 3"),
        ("FROM OB@EXAM", "1 3"),
        ("TO ada", "1"),
        ("CC bob", "2"),
        ("BCC bob", ""),
        ("SUBJECT unch", "1 3"),
        ("SUBJECT \"lunch on\"", "1"),
        ("BODY uarter", "2"),
        ("BODY bob", ""),
        ("TEXT x-spam", "2"),
        ("TEXT \"\"", "1 2 3"),
        ("HEADER X-Spam \"\"", "2"),
        ("HEADER subject lunch", "1 3"),
        ("LARGER 1000", "3"),
        ("SMALLER 1000", "1 2"),
        ("SENTON 7-Feb-1994", "1"),
        ("SENTBEFORE 7-Feb-1994", ""),
        ("SENTSINCE 1-Feb-1994 SENTBEFORE 8-Feb-1994", "1"),
        ("SINCE 1-Jan-2020", "1 2 3"),
        ("BEFORE 1-Jan-2020", ""),
        ("2:3", "2 3"),
        ("UID 3,1", "1 3"),
        ("* UID 2:*", "3"),
        ("NOT 2", "1 3"),
        ("NOT (SEEN UNSEEN)", "1 2 3"),
        ("OR SEEN FLAGGED", "2 3"),
        ("OR (FROM bob UNFLAGGED) UID 2", "1 2"),
        ("(FROM bob) (SUBJECT friday)", "1"),
        ("CHARSET UTF-8 SUBJECT {7+}\r\nGR\u{dc}\u{df}E", "2"),
    ] {
        let space = if found.is_empty() { "" } else { " " };
        let answer = client.say(&format!("SEARCH {keys}")).await;
        assert_eq!(answer.lines, [format!("* SEARCH{space}{found}")], "{keys}");
        answer.ok();
    }
    for wrong in [
        "",
        "WHAT",
        "OR SEEN",
        "NOT",
        "(SEEN",
        "KEYWORD",
        "SINCE yesterday",
        "LARGER x",
        "9",
        "0",
    ] {
        client.say(&format!("SEARCH {wrong}")).await.ends("BAD");
        // Too many errors in a row would end the connection.
        client.say("NOOP").await.ok();
    }
    client
        .say("SEARCH CHARSET KOI8-R TEXT x")
        .await
        .ends("NO [BADCHARSET (UTF-8 US-ASCII)]");
}

#[tokio::test]
async fn results_can_be_first_last_counted_or_all() {
    let office = office().await;
    office.deliver_many(7).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.say("STORE 1 +FLAGS.SILENT (\\Deleted)").await.ok();
    client.say("EXPUNGE").await.ok();
    client.say("STORE 1:3,5 +FLAGS.SILENT (\\Seen)").await.ok();
    client
        .say("SEARCH RETURN (MIN MAX COUNT ALL) SEEN")
        .await
        .says(["* ESEARCH (TAG \"t6\") MIN 1 MAX 5 COUNT 4 ALL 1:3,5"]);
    client
        .say("UID SEARCH RETURN () SEEN")
        .await
        .says(["* ESEARCH (TAG \"t7\") UID ALL 2:4,6"]);
    client
        .say("SEARCH RETURN (MIN COUNT ALL) ANSWERED")
        .await
        .says(["* ESEARCH (TAG \"t8\") COUNT 0"]);
    client.say("SEARCH RETURN (WHAT) SEEN").await.ends("BAD");
    // In rev2 it's always the new answer.
    client.say("ENABLE IMAP4rev2").await.ok();
    client
        .say("SEARCH SEEN")
        .await
        .says(["* ESEARCH (TAG \"t11\") ALL 1:3,5"]);
}

#[tokio::test]
async fn a_result_can_be_saved_and_used() {
    let office = office().await;
    office.deliver_many(6).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.say("STORE 2,4,6 +FLAGS.SILENT (\\Seen)").await.ok();
    client.say("FETCH $ UID").await.says::<&str>([]).ok();
    client
        .say("SEARCH RETURN (SAVE) SEEN")
        .await
        .says::<&str>([])
        .ok();
    client.say("SEARCH $").await.says(["* SEARCH 2 4 6"]);
    client
        .say("UID SEARCH UID $ NOT 4")
        .await
        .says(["* SEARCH 2 6"]);
    client.say("SEARCH OR $ 1").await.says(["* SEARCH 1 2 4 6"]);
    client
        .say("SEARCH $ 2:5 $ OR $ 1 NOT (NOT $ NOT 3)")
        .await
        .says(["* SEARCH 2 4"]);
    // A message that goes leaves the result too.
    client.say("STORE 2 +FLAGS.SILENT (\\Deleted)").await.ok();
    client.say("EXPUNGE").await.ok();
    client
        .say("UID FETCH $ UID")
        .await
        .says(["* 3 FETCH (UID 4)", "* 5 FETCH (UID 6)"]);
    client
        .say("UID SEARCH RETURN (SAVE MIN) 2:*")
        .await
        .has("UID MIN 3");
    client.say("FETCH $ UID").await.says(["* 2 FETCH (UID 3)"]);
    client
        .say("UID SEARCH RETURN (SAVE MIN MAX) ALL")
        .await
        .ok();
    client
        .say("FETCH $ UID")
        .await
        .says(["* 1 FETCH (UID 1)", "* 5 FETCH (UID 6)"]);
    client
        .say("UID SEARCH RETURN (SAVE MIN COUNT) 1:3")
        .await
        .ok();
    client
        .say("COPY $ Archive")
        .await
        .ends("OK [COPYUID 2 1,3:4 1:3]");
    // A search that fails leaves nothing, one that makes no sense changes nothing.
    client.say("SEARCH RETURN (SAVE) WHAT").await.ends("BAD");
    client.say("STORE $ +FLAGS.SILENT ($x)").await.ok();
    client
        .say("SEARCH KEYWORD $x")
        .await
        .says(["* SEARCH 1 2 3"]);
    client
        .say("SEARCH RETURN (SAVE) CHARSET X ALL")
        .await
        .ends("NO");
    client.say("FETCH $ UID").await.says::<&str>([]).ok();
    client.say("SEARCH RETURN (SAVE) ALL").await.ok();
    client.say("SELECT INBOX").await.ok();
    client.say("FETCH $ UID").await.says::<&str>([]).ok();
}

#[tokio::test]
async fn a_search_by_commit_says_the_newest_it_found() {
    let office = office().await;
    office.deliver_many(3).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.say("STORE 1 +FLAGS.SILENT (\\Seen)").await.ok();
    client.say("STORE 2 +FLAGS.SILENT (\\Seen)").await.ok();
    let commit = office.desk.session.state().await.unwrap().commit.0;
    let first = commit - 1;
    client.say(&format!("SEARCH MODSEQ {first} 1")).await.says([
        format!("* OK [HIGHESTMODSEQ {commit}] From now on"),
        format!("* SEARCH 1 (MODSEQ {first})"),
    ]);
    client
        .say(&format!("SEARCH MODSEQ \"/flags/\\\\draft\" all {commit}"))
        .await
        .says([format!("* SEARCH 2 (MODSEQ {commit})")]);
    client
        .say(&format!("SEARCH RETURN (MIN) MODSEQ {first}"))
        .await
        .says([format!("* ESEARCH (TAG \"t7\") MIN 1 MODSEQ {first}")]);
    client
        .say(&format!("SEARCH MODSEQ {}", commit + 1))
        .await
        .says(["* SEARCH"]);
}

#[tokio::test]
async fn what_is_in_other_mailboxes_is_not_found() {
    let office = office().await;
    office.deliver("one").await;
    let archive = office.desk.role(Role::Archive).await;
    let bytes = b"Subject: one\r\n\r\n".to_vec();
    office.desk.append(archive, bytes).await;
    let mut client = office.ada().await;
    client.say("SELECT Archive").await.ok();
    client.say("SEARCH SUBJECT one").await.says(["* SEARCH 1"]);
}
