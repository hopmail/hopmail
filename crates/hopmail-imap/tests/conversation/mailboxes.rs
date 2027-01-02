//! Listing, making, renaming and removing mailboxes.

use crate::harness::office;

#[tokio::test]
async fn a_new_account_has_its_mailboxes_listed() {
    let office = office().await;
    let mut client = office.ada().await;
    client.say("LIST \"\" \"*\"").await.says([
        "* LIST (\\HasNoChildren) \"/\" \"INBOX\"",
        "* LIST (\\HasNoChildren \\Archive) \"/\" \"Archive\"",
        "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Drafts\"",
        "* LIST (\\HasNoChildren \\Junk) \"/\" \"Junk\"",
        "* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"",
        "* LIST (\\HasNoChildren \\Trash) \"/\" \"Trash\"",
    ]);
    client
        .say("LIST \"\" \"\"")
        .await
        .says(["* LIST (\\Noselect) \"/\" \"\""]);
    client
        .say("LIST \"\" inbox")
        .await
        .says(["* LIST (\\HasNoChildren) \"/\" \"INBOX\""]);
    client
        .say("NAMESPACE")
        .await
        .says(["* NAMESPACE ((\"\" \"/\")) NIL NIL"]);
}

#[tokio::test]
async fn mailboxes_are_made_with_those_above_them() {
    let office = office().await;
    let mut client = office.ada().await;
    client.say("CREATE Work/2027/Trips").await.ok();
    client.say("CREATE Plans/").await.ok();
    client.say("LIST \"\" Work*").await.says([
        "* LIST (\\HasChildren) \"/\" \"Work\"",
        "* LIST (\\HasChildren) \"/\" \"Work/2027\"",
        "* LIST (\\HasNoChildren) \"/\" \"Work/2027/Trips\"",
    ]);
    client
        .say("LIST Work/ %")
        .await
        .says(["* LIST (\\HasChildren) \"/\" \"Work/2027\""]);
    client.say("LIST \"\" P%").await.has("Plans");
    client.say("CREATE Work").await.ends("NO [ALREADYEXISTS]");
    client
        .say("CREATE Work/2027/Trips")
        .await
        .ends("NO [ALREADYEXISTS]");
    client.say("CREATE INBOX").await.ends("NO [ALREADYEXISTS]");
    client.say("CREATE \"\"").await.ends("NO [CANNOT]");
    client.say("CREATE a//b").await.ends("NO [CANNOT]");
    client.say("CREATE \" a\"").await.ends("NO [CANNOT]");
    client.say("CREATE inbox/Lists").await.ok();
    client.say("LIST \"\" InBoX/*").await.has("\"INBOX/Lists\"");
}

#[tokio::test]
async fn mailboxes_are_removed_one_at_a_time() {
    let office = office().await;
    let mut client = office.ada().await;
    client.say("CREATE a/b").await.ok();
    client.say("DELETE a").await.ends("NO [HASCHILDREN]");
    client.say("DELETE a/b").await.ok();
    client.say("DELETE a").await.ok();
    client.say("DELETE a").await.ends("NO [NONEXISTENT]");
    client.say("DELETE INBOX").await.ends("NO [CANNOT]");
}

#[tokio::test]
async fn a_renamed_mailbox_keeps_its_messages_and_those_in_it() {
    let office = office().await;
    let mut client = office.ada().await;
    client.say("CREATE a/b").await.ok();
    client.say("RENAME a x/y").await.ok();
    let answer = client.say("LIST \"\" x*").await;
    answer.has("\"x\"").has("\"x/y\"").has("\"x/y/b\"");
    client.say("LIST \"\" a*").await.says::<&str>([]);
    client
        .say("RENAME nothing b")
        .await
        .ends("NO [NONEXISTENT]");
    client
        .say("RENAME x/y Sent")
        .await
        .ends("NO [ALREADYEXISTS]");
    client.say("RENAME x x/y/z").await.ends("NO [CANNOT]");
}

/// RFC 9051 section 6.3.6.
#[tokio::test]
async fn renaming_the_inbox_moves_what_is_in_it() {
    let office = office().await;
    office.deliver_many(3).await;
    let mut client = office.ada().await;
    client.say("RENAME INBOX Old/2026").await.ok();
    client
        .say("STATUS INBOX (MESSAGES)")
        .await
        .says(["* STATUS \"INBOX\" (MESSAGES 0)"]);
    client
        .say("STATUS Old/2026 (MESSAGES)")
        .await
        .says(["* STATUS \"Old/2026\" (MESSAGES 3)"]);
}

#[tokio::test]
async fn names_are_utf7_in_rev1_and_utf8_in_rev2() {
    let office = office().await;
    let mut one = office.ada().await;
    let mut two = office.ada2().await;
    one.say("CREATE \"Entw&APw-rfe &- mehr\"").await.ok();
    one.say("LIST \"\" Entw*")
        .await
        .says(["* LIST (\\HasNoChildren) \"/\" \"Entw&APw-rfe &- mehr\""]);
    two.say("LIST \"\" Entw*")
        .await
        .says(["* LIST (\\HasNoChildren) \"/\" \"Entwürfe & mehr\""]);
    two.say("STATUS \"Entwürfe & mehr\" (MESSAGES)")
        .await
        .says(["* STATUS \"Entwürfe & mehr\" (MESSAGES 0)"]);
    two.say("SELECT \"Entwürfe & mehr\"").await.ok();
    two.send("a EXAMINE {16+}\r\nEntwürfe & mehr\r\n").await;
    two.until("a").await.ok();
    one.say("SELECT \"Entw&APw-rfe &- mehr\"").await.ok();
    one.say("SELECT \"R&D\"").await.ends("NO [CANNOT]");
    // Another spelling is the same name, and the client is told so.
    let answer = two.say("CREATE \"Mu\u{308}ll\"").await;
    answer.says([
        "* LIST (\\HasNoChildren \\Subscribed) \"/\" \"M\u{fc}ll\" (\"OLDNAME\" (\"Mu\u{308}ll\"))",
    ]);
}

#[tokio::test]
async fn subscriptions_are_listed() {
    let office = office().await;
    let mut client = office.ada().await;
    client.say("CREATE a/b/c").await.ok();
    for name in [
        "a", "a/b", "Junk", "Trash", "Drafts", "Archive", "Sent", "INBOX",
    ] {
        client.say(&format!("UNSUBSCRIBE {name}")).await.ok();
    }
    client
        .say("SUBSCRIBE nothing")
        .await
        .ends("NO [NONEXISTENT]");
    client
        .say("LSUB \"\" *")
        .await
        .says(["* LSUB () \"/\" \"a/b/c\""]);
    client
        .say("LSUB \"\" %")
        .await
        .says(["* LSUB (\\Noselect) \"/\" \"a\""]);
    client
        .say("LIST (SUBSCRIBED) \"\" *")
        .await
        .says(["* LIST (\\HasNoChildren \\Subscribed) \"/\" \"a/b/c\""]);
    client
        .say("LIST (SUBSCRIBED RECURSIVEMATCH) \"\" %")
        .await
        .says(["* LIST (\\HasChildren) \"/\" \"a\" (\"CHILDINFO\" (\"SUBSCRIBED\"))"]);
    client.say("LIST (RECURSIVEMATCH) \"\" %").await.ends("BAD");
    client.say("SUBSCRIBE a").await.ok();
    client
        .say("LIST \"\" (\"a\" \"a/%\") RETURN (SUBSCRIBED CHILDREN)")
        .await
        .says([
            "* LIST (\\HasChildren \\Subscribed) \"/\" \"a\"",
            "* LIST (\\HasChildren) \"/\" \"a/b\"",
        ]);
}

#[tokio::test]
async fn a_list_can_have_roles_only_and_each_status() {
    let office = office().await;
    office.deliver("one").await;
    let mut client = office.ada().await;
    let answer = client.say("LIST (SPECIAL-USE) \"\" *").await;
    assert_eq!(answer.lines.len(), 5);
    let answer = client
        .say("LIST \"\" (INBOX Sent) RETURN (SPECIAL-USE STATUS (MESSAGES UNSEEN))")
        .await;
    answer.says([
        "* LIST (\\HasNoChildren) \"/\" \"INBOX\"",
        "* STATUS \"INBOX\" (MESSAGES 1 UNSEEN 1)",
        "* LIST (\\HasNoChildren \\Sent) \"/\" \"Sent\"",
        "* STATUS \"Sent\" (MESSAGES 0 UNSEEN 0)",
    ]);
}

#[tokio::test]
async fn status_counts_everything_rev2_needs() {
    let office = office().await;
    office.deliver_many(2).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.say("STORE 1 +FLAGS (\\Deleted \\Seen)").await.ok();
    let answer = client
        .say(
            "STATUS inbox (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN DELETED SIZE HIGHESTMODSEQ \
             MESSAGES)",
        )
        .await;
    let commit = office.desk.session.state().await.unwrap().commit;
    answer.says([
        format!("* OK [HIGHESTMODSEQ {commit}] From now on"),
        format!(
            "* STATUS \"inbox\" (MESSAGES 2 RECENT 0 UIDNEXT 3 UIDVALIDITY 1 UNSEEN 1 DELETED 1 \
             SIZE 100 HIGHESTMODSEQ {commit})"
        ),
    ]);
    client.say("STATUS inbox (WEIGHT)").await.ends("BAD");
    client
        .say("STATUS nothing (MESSAGES)")
        .await
        .ends("NO [NONEXISTENT]");
}

/// A path is made of every name above it, so many short names could make one answer huge.
#[tokio::test]
async fn what_is_nested_too_deep_is_not_listed() {
    use hopmail_model::{MailChange, NewMailbox};
    let office = office().await;
    let (mut parent, mut changes) = (None, Vec::new());
    for _ in 0..200 {
        let mut new = NewMailbox::new("n".repeat(200).parse().unwrap());
        new.parent = parent;
        parent = Some(new.id);
        changes.push(MailChange::CreateMailbox(new));
    }
    office.desk.write(changes).await;
    let mut client = office.ada().await;
    let answer = client.say("LIST \"\" n*").await;
    // 201 bytes a level, and 8 KiB in all.
    assert_eq!(answer.lines.len(), 40);
    answer.ok();
    let deep = vec!["a"; 65].join("/");
    client
        .say(&format!("CREATE {deep}"))
        .await
        .ends("NO [LIMIT]");
}
