//! Before and while signing in, and how connections end.

use hopmail_model::contract::person;

use crate::harness::{office, office_with, plain};

#[tokio::test]
async fn a_client_is_told_what_is_offered() {
    let office = office().await;
    let mut client = office.connect().await;
    let answer = client.say("CAPABILITY").await;
    let before = answer.with("* CAPABILITY")[0].to_owned();
    for word in [
        "IMAP4rev1",
        "IMAP4rev2",
        "AUTH=PLAIN",
        "LOGINDISABLED",
        "SASL-IR",
        "LITERAL+",
    ] {
        assert!(before.contains(word), "{word}");
    }
    let mut client = office.ada().await;
    let answer = client.say("CAPABILITY").await;
    let after = answer.with("* CAPABILITY")[0].to_owned();
    for word in
        "IMAP4rev1 IMAP4rev2 LITERAL+ ENABLE ID IDLE NAMESPACE UNSELECT UIDPLUS MOVE ESEARCH \
                 SEARCHRES SPECIAL-USE LIST-EXTENDED LIST-STATUS CONDSTORE QRESYNC"
            .split(' ')
    {
        assert!(after.split(' ').any(|w| w == word), "{word}");
    }
    // Nothing unfinished.
    for word in ["BINARY", "STATUS=SIZE", "OBJECTID", "AUTH="] {
        assert!(!after.contains(word), "{word}");
    }
}

#[tokio::test]
async fn plain_signs_in_with_and_without_an_initial_response() {
    let office = office().await;
    let mut client = office.connect().await;
    let response = office.plain();
    client
        .say(&format!("authenticate plain {response}"))
        .await
        .ok();

    let mut client = office.connect().await;
    client.send("a AUTHENTICATE PLAIN\r\n").await;
    assert_eq!(client.line().await, "+ ");
    client.send(format!("{response}\r\n")).await;
    client.until("a").await.ok();
    client.say("NOOP").await.ok();
    client.say("AUTHENTICATE PLAIN =").await.ends("BAD");
}

/// All of signing in has one limit, also the wait for a response.
#[tokio::test(start_paused = true)]
async fn a_response_that_does_not_come_ends_the_connection() {
    let office = office().await;
    let begun = tokio::time::Instant::now();
    let mut client = office.connect().await;
    tokio::time::sleep(std::time::Duration::from_secs(100)).await;
    client.send("a AUTHENTICATE PLAIN\r\n").await;
    assert_eq!(client.line().await, "+ ");
    assert!(client.rest().await.starts_with("* BYE"));
    assert_eq!(begun.elapsed().as_secs(), 120);
}

#[tokio::test]
async fn whatever_is_wrong_gets_the_same_answer() {
    let office = office().await;
    let eve = person(&*office.desk.store, "eve").await;
    let ada = office.desk.ada.address.as_str();
    let mut ends = Vec::new();
    for response in [
        plain(ada, "hunter2"),
        plain(ada, eve.password.expose()),
        plain("nobody@example.org", eve.password.expose()),
    ] {
        let mut client = office.connect().await;
        let answer = client.say(&format!("AUTHENTICATE PLAIN {response}")).await;
        ends.push(answer.end);
    }
    assert!(ends[0].starts_with("NO [AUTHENTICATIONFAILED]"));
    assert!(ends.iter().all(|end| *end == ends[0]), "{ends:?}");
}

/// PWD.11.
#[tokio::test]
async fn login_is_refused_before_the_password_comes() {
    let office = office().await;
    let mut client = office.connect().await;
    client.say("LOGIN ada secret").await.ends("NO");
    // The client waits for a go-ahead, and gets none.
    client.say("LOGIN ada {6}").await.ends("NO");
    client.say("LOGIN {3}").await.ends("NO");
    // What comes unasked is passed over.
    client.send("a LOGIN {3+}\r\nada {6+}\r\nsecret\r\n").await;
    client.until("a").await.ends("NO");
    client.say("NOOP").await.ok();
}

#[tokio::test]
async fn other_ways_to_sign_in_are_refused() {
    let office = office().await;
    let mut client = office.connect().await;
    client.say("AUTHENTICATE CRAM-MD5").await.ends("NO");
    client.send("a AUTHENTICATE PLAIN\r\n").await;
    client.line().await;
    client.send("*\r\n").await;
    client.until("a").await.ends("BAD");

    let mut client = office.connect().await;
    let for_eve = format!("eve\0ada\0{}", office.desk.ada.password.expose());
    let engine = base64::engine::general_purpose::STANDARD;
    let response = base64::Engine::encode(&engine, for_eve);
    let answer = client.say(&format!("AUTHENTICATE PLAIN {response}")).await;
    answer.ends("NO [AUTHORIZATIONFAILED]");
    client.say("AUTHENTICATE PLAIN !!!").await.ends("BAD");
}

#[tokio::test]
async fn nothing_else_works_before_signing_in() {
    let office = office().await;
    let mut client = office.connect().await;
    for command in ["SELECT INBOX", "LIST \"\" *", "ENABLE CONDSTORE", "IDLE"] {
        client.say(command).await.ends("BAD");
    }
    client.say("APPEND INBOX {5}").await.ends("BAD");
    client
        .say("ID NIL")
        .await
        .says(["* ID (\"name\" \"hopmail\")"]);
    client.say("NOOP").await.ok();
}

#[tokio::test]
async fn guessing_and_nonsense_end_the_connection() {
    let office = office().await;
    let mut client = office.connect().await;
    for _ in 0..3 {
        let guess = plain("ada", "guess");
        client
            .say(&format!("AUTHENTICATE PLAIN {guess}"))
            .await
            .ends("NO");
    }
    assert!(client.rest().await.starts_with("* BYE"));

    let mut client = office.connect().await;
    for _ in 0..10 {
        client.say("WHAT").await.ends("BAD");
    }
    assert!(client.rest().await.starts_with("* BYE"));
}

#[tokio::test(start_paused = true)]
async fn a_client_has_little_time_to_sign_in() {
    let office = office().await;
    let mut client = office.connect().await;
    let begun = tokio::time::Instant::now();
    assert!(client.rest().await.starts_with("* BYE"));
    assert!(begun.elapsed().as_secs() <= 120);
    // Keeping busy doesn't help.
    let mut client = office.connect().await;
    for _ in 0..11 {
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        client.say("NOOP").await.ok();
    }
    assert!(client.rest().await.starts_with("* BYE"));
}

/// PWD.8.
#[tokio::test]
async fn a_connection_closes_when_its_session_ends() {
    let office = office().await;
    let mut waiting = office.ada().await;
    let mut idling = office.ada().await;
    idling.say("SELECT INBOX").await.ok();
    idling.send("i IDLE\r\n").await;
    assert_eq!(idling.line().await, "+ Idling");
    let ada = &office.desk.ada;
    let accounts = &office.desk.store;
    accounts
        .revoke_app_password(ada.account, &ada.password_id)
        .await
        .unwrap();
    assert!(waiting.rest().await.starts_with("* BYE [UNAVAILABLE]"));
    assert!(idling.rest().await.starts_with("* BYE [UNAVAILABLE]"));
}

#[tokio::test]
async fn a_connection_ends_when_the_server_stops() {
    let office = office().await;
    let mut before = office.connect().await;
    let mut after = office.ada().await;
    let mut idling = office.ada().await;
    idling.send("i IDLE\r\n").await;
    idling.line().await;
    office.stop();
    for client in [&mut before, &mut after, &mut idling] {
        assert!(client.rest().await.starts_with("* BYE"));
    }
}

#[tokio::test]
async fn logout_says_goodbye() {
    let office = office().await;
    for mut client in [office.connect().await, office.ada().await] {
        client.send("a LOGOUT\r\n").await;
        let bye = client.rest().await;
        assert!(
            bye.starts_with("* BYE") && bye.ends_with("a OK Bye\r\n"),
            "{bye}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_silent_client_is_let_go_after_half_an_hour() {
    let office = office().await;
    let mut client = office.ada().await;
    let begun = tokio::time::Instant::now();
    assert!(client.rest().await.starts_with("* BYE"));
    assert!(begun.elapsed().as_secs() >= 30 * 60);
}

#[tokio::test(start_paused = true)]
async fn a_client_that_does_not_read_is_let_go() {
    let office = office_with(|s| s.max_message = 4 << 20).await;
    let message = format!("Subject: big\r\n\r\n{}", "x".repeat(1 << 20));
    let inbox = office.desk.role(hopmail_model::Role::Inbox).await;
    office.desk.append(inbox, message.into_bytes()).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.send("a FETCH 1 BODY.PEEK[]\r\n").await;
    (&mut client.served).await.unwrap();
}
