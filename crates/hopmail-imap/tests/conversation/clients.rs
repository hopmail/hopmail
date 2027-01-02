//! A first sync as the clients people have do it.

use crate::harness::office;

/// Apple Mail, from technote TN3191: rev1, `CONDSTORE`, lists with their status, envelopes and
/// structures in batches, then parts, then `IDLE`.
#[tokio::test]
async fn apple_mail_syncs() {
    let office = office().await;
    office.deliver_many(3).await;
    let mut mail = office.connect().await;
    mail.say("CAPABILITY").await.has("SASL-IR");
    mail.say("ID (\"name\" \"com.apple.mail\" \"version\" \"1\" \"os\" \"iOS\")")
        .await
        .has("hopmail");
    mail.say(&format!("AUTHENTICATE PLAIN {}", office.plain()))
        .await
        .ok();
    mail.say("CAPABILITY").await.has("SPECIAL-USE");
    mail.say("ENABLE CONDSTORE").await.has("CONDSTORE");
    mail.say("NAMESPACE").await.ok();
    let answer = mail
        .say("LIST \"\" \"*\" RETURN (SPECIAL-USE STATUS (MESSAGES UIDNEXT UIDVALIDITY UNSEEN HIGHESTMODSEQ))")
        .await;
    assert_eq!(answer.lines.len(), 12);
    answer
        .has("\\Sent")
        .has("* STATUS \"INBOX\" (MESSAGES 3 UIDNEXT 4");
    let answer = mail.say("SELECT INBOX (CONDSTORE)").await;
    answer.ends("OK [READ-WRITE]");
    let known = answer.number("HIGHESTMODSEQ ");
    mail.say("UID SEARCH RETURN (ALL) 1:* NOT DELETED")
        .await
        .has("UID ALL 1:3");
    let answer = mail
        .say(
            "UID FETCH 1:3 (INTERNALDATE UID RFC822.SIZE FLAGS MODSEQ BODY.PEEK[HEADER.FIELDS \
             (date subject from to cc message-id in-reply-to references content-type \
             x-priority)])",
        )
        .await;
    assert_eq!(answer.with("FETCH (").len(), 3);
    answer.has("Subject: 2\r\n");
    mail.say("UID FETCH 3 (BODYSTRUCTURE BODY.PEEK[HEADER])")
        .await
        .has("\"PLAIN\"");
    mail.say("UID FETCH 3 (BODY.PEEK[1]<0.65536>)")
        .await
        .has("Hello");
    mail.say("UID STORE 3 +FLAGS.SILENT (\\Seen)")
        .await
        .has("MODSEQ (");
    mail.send("i IDLE\r\n").await;
    mail.line().await;
    office.deliver("new").await;
    assert_eq!(mail.line().await, "* 4 EXISTS");
    mail.send("DONE\r\n").await;
    mail.until("i").await.ok();
    // Another time, only what changed.
    let answer = mail
        .say(&format!("UID FETCH 1:* (FLAGS) (CHANGEDSINCE {known})"))
        .await;
    assert_eq!(answer.with("FETCH (").len(), 2);
    mail.say("LOGOUT").await.ok();
}

/// Thunderbird, from its documentation and source: commands sent ahead, `UID FETCH 1:*` with flags
/// first, headers in the message's own order, parts by range, moves by `UID MOVE`.
#[tokio::test]
async fn thunderbird_syncs() {
    let office = office().await;
    office.deliver_many(4).await;
    let mut bird = office.connect().await;
    bird.send("1 capability\r\n").await;
    bird.until("1").await.ok();
    bird.send(format!("2 authenticate PLAIN\r\n{}\r\n", office.plain()))
        .await;
    bird.until("2").await.has("+ ");
    // All of these before any answer.
    bird.send(
        "3 capability\r\n4 ID (\"name\" \"Thunderbird\" \"version\" \"140\")\r\n5 enable \
         CONDSTORE\r\n6 namespace\r\n7 list (subscribed) \"\" \"*\" return (special-use)\r\n8 list \
         \"\" \"INBOX\"\r\n9 select \"INBOX\" (CONDSTORE)\r\n",
    )
    .await;
    for tag in ["3", "4", "5", "6", "7", "8"] {
        bird.until(tag).await.ok();
    }
    bird.until("9").await.has("* 4 EXISTS").has("HIGHESTMODSEQ");
    let answer = bird.say("UID fetch 1:* (FLAGS)").await;
    assert_eq!(answer.with("FETCH (UID ").len(), 4);
    let answer = bird
        .say(
            "UID fetch 1:4 (UID RFC822.SIZE FLAGS BODY.PEEK[HEADER.FIELDS (From To Cc Bcc Subject \
             Date Message-ID Priority X-Priority References Newsgroups In-Reply-To Content-Type \
             Reply-To)])",
        )
        .await;
    assert_eq!(answer.with("From: Bob <bob@example.net>").len(), 4);
    bird.say("UID fetch 2 (UID RFC822.SIZE BODY[]<0.20480>)")
        .await
        .has("Subject: 2")
        .has("\\Seen");
    bird.say("UID move 2 \"Archive\"")
        .await
        .has("COPYUID")
        .has("* 2 EXPUNGE");
    bird.say("create \"Trash/Old\"").await.ok();
    bird.say("UID store 1 +Flags (\\Deleted)").await.ok();
    bird.say("UID expunge 1").await.has("* 1 EXPUNGE");
    bird.say("status \"Archive\" (UIDNEXT MESSAGES UNSEEN RECENT)")
        .await
        .says(["* STATUS \"Archive\" (UIDNEXT 2 MESSAGES 1 UNSEEN 0 RECENT 0)"]);
    bird.say("close").await.ok();
    bird.say("logout").await.ok();
}
