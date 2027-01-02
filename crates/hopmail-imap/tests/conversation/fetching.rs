//! Reading messages.

use std::sync::atomic::Ordering;

use base64::Engine as _;
use hopmail_model::Role;
use imap_codec::ResponseCodec;
use imap_codec::decode::Decoder as _;

use crate::harness::{Client, Office, office, office_with};

/// A message with everything in it that a structure shows.
const RICH: &str = "From: \"B\u{f6}b\" <bob@example.net>\r\n\
To: Friends: ada@example.org, Eve <eve@example.org>;\r\n\
Subject: =?utf-8?Q?Gr=C3=BC=C3=9Fe?=\r\n\
Date: Mon, 7 Feb 1994 21:52:25 -0800\r\n\
Message-ID: <one@example.net>\r\n\
In-Reply-To: <zero@example.org>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\
\r\n\
--b\r\n\
Content-Type: text/plain; charset=iso-8859-1\r\n\
Content-Transfer-Encoding: quoted-printable\r\n\
\r\n\
100=A3\r\n\
--b\r\n\
Content-Type: application/octet-stream; name=\"a.bin\"\r\n\
Content-Transfer-Encoding: base64\r\n\
Content-Disposition: attachment; filename=\"a.bin\"\r\n\
\r\n\
AAEC\r\n\
--b\r\n\
Content-Type: message/rfc822\r\n\
\r\n\
Subject: inner\r\n\
From: eve@example.org\r\n\
Content-Type: multipart/alternative; boundary=\"c\"\r\n\
\r\n\
--c\r\n\
\r\n\
deep\r\n\
--c--\r\n\
--b--\r\n";

async fn with_message(office: &Office, message: &str) -> Client {
    let inbox = office.desk.role(Role::Inbox).await;
    office.desk.append(inbox, message.as_bytes().to_vec()).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client
}

/// What's in the literal a line has.
fn literal(line: &str) -> &str {
    let (_, rest) = line.split_once("}\r\n").unwrap_or_else(|| panic!("{line}"));
    rest.strip_suffix(')').unwrap()
}

/// ACC.4.
#[tokio::test]
async fn a_message_is_given_byte_for_byte() {
    let office = office().await;
    let mut client = with_message(&office, RICH).await;
    for item in ["BODY.PEEK[]", "BINARY.PEEK[]"] {
        let answer = client.say(&format!("FETCH 1 {item}")).await;
        assert_eq!(literal(&answer.lines[0]), RICH, "{item}");
    }
    let (head, body) = RICH.split_once("\r\n\r\n").unwrap();
    let answer = client.say("FETCH 1 BODY.PEEK[HEADER]").await;
    assert_eq!(literal(&answer.lines[0]), format!("{head}\r\n\r\n"));
    let answer = client.say("FETCH 1 RFC822.HEADER").await;
    assert_eq!(literal(&answer.lines[0]), format!("{head}\r\n\r\n"));
    let answer = client.say("FETCH 1 BODY.PEEK[TEXT]").await;
    assert_eq!(literal(&answer.lines[0]), body);
}

#[tokio::test]
async fn each_section_is_found() {
    let office = office().await;
    let mut client = with_message(&office, RICH).await;
    for (section, text) in [
        ("1", "100=A3"),
        (
            "1.MIME",
            "Content-Type: text/plain; charset=iso-8859-1\r\n\
                    Content-Transfer-Encoding: quoted-printable\r\n\r\n",
        ),
        ("2", "AAEC"),
        ("3.1", "deep"),
        ("3.HEADER.FIELDS (SUBJECT)", "Subject: inner\r\n\r\n"),
        (
            "3.HEADER.FIELDS.NOT (Subject Content-Type)",
            "From: eve@example.org\r\n\r\n",
        ),
        ("3.TEXT", "--c\r\n\r\ndeep\r\n--c--"),
        (
            "HEADER.FIELDS (Subject X-None)",
            "Subject: =?utf-8?Q?Gr=C3=BC=C3=9Fe?=\r\n\r\n",
        ),
        ("HEADER.FIELDS (X-None)", "\r\n"),
    ] {
        let answer = client.say(&format!("FETCH 1 (BODY.PEEK[{section}])")).await;
        let start = format!("* 1 FETCH (BODY[{section}] {{");
        assert!(answer.lines[0].starts_with(&start), "{answer:?}");
        assert_eq!(literal(&answer.lines[0]), text, "{section}");
    }
    for none in ["9", "1.1.1", "1.HEADER", "2.TEXT"] {
        client
            .say(&format!("FETCH 1 BODY.PEEK[{none}]"))
            .await
            .says([format!("* 1 FETCH (BODY[{none}] NIL)")]);
    }
}

#[tokio::test]
async fn a_range_of_a_section_is_cut_out() {
    let office = office().await;
    let mut client = with_message(&office, RICH).await;
    let answer = client.say("FETCH 1 BODY.PEEK[]<6.5>").await;
    answer.says([format!("* 1 FETCH (BODY[]<6> {{5}}\r\n{})", &RICH[6..11])]);
    let answer = client.say("FETCH 1 BODY.PEEK[1]<4.100>").await;
    answer.says(["* 1 FETCH (BODY[1]<4> {2}\r\nA3)"]);
    let answer = client.say("FETCH 1 BODY.PEEK[]<100000.5>").await;
    answer.says(["* 1 FETCH (BODY[]<100000> {0}\r\n)"]);
}

/// Every byte of a message that takes many reads, whatever the pieces.
#[tokio::test]
async fn a_large_message_goes_in_pieces() {
    let office = office_with(|s| s.max_message = 8 << 20).await;
    let lines: Vec<_> = (0..200_000).map(|n| format!("line {n}\r\n")).collect();
    let lines = lines.concat();
    let message = format!("Subject: large\r\n\r\n{lines}");
    let mut client = with_message(&office, &message).await;
    let answer = client.say("FETCH 1 BODY.PEEK[]").await;
    assert_eq!(literal(&answer.lines[0]), message);
    let answer = client.say("FETCH 1 BODY.PEEK[TEXT]<300000.1000000>").await;
    assert_eq!(literal(&answer.lines[0]), &lines[300_000..1_300_000]);
    assert!(office.how.read.load(Ordering::Relaxed) <= 256 << 10);
}

#[tokio::test]
async fn binary_undoes_the_encoding_and_nothing_else() {
    let office = office().await;
    let mut client = with_message(&office, RICH).await;
    client
        .send("a FETCH 1 (BINARY.PEEK[1] BINARY.SIZE[1])\r\n")
        .await;
    let line = client.bytes().await.unwrap();
    // The character set stays what it was.
    assert_eq!(
        line,
        b"* 1 FETCH (BINARY[1] {4}\r\n100\xa3 BINARY.SIZE[1] 4)"
    );
    client.until("a").await.ok();
    client.send("a FETCH 1 BINARY.PEEK[2]\r\n").await;
    // It has a NUL.
    let line = client.bytes().await.unwrap();
    assert_eq!(line, b"* 1 FETCH (BINARY[2] ~{3}\r\n\0\x01\x02)");
    client.until("a").await.ok();
    client.send("a FETCH 1 BINARY.PEEK[2]<1.1>\r\n").await;
    let line = client.bytes().await.unwrap();
    assert_eq!(line, b"* 1 FETCH (BINARY[2]<1> {1}\r\n\x01)");
}

#[tokio::test]
async fn an_unknown_encoding_is_refused() {
    let office = office().await;
    let message = "Content-Transfer-Encoding: x-secret\r\nContent-Type: image/png\r\n\r\nabc";
    let mut client = with_message(&office, message).await;
    client
        .say("FETCH 1 BINARY.PEEK[1]")
        .await
        .ends("NO [UNKNOWN-CTE]");
    client
        .say("FETCH 1 BINARY.SIZE[1]")
        .await
        .ends("NO [UNKNOWN-CTE]");
    client.say("FETCH 1 BODY.PEEK[1]").await.ok();
    // Nobody has read what couldn't be given.
    client
        .say("FETCH 1 BINARY[1]")
        .await
        .ends("NO [UNKNOWN-CTE]");
    client
        .say("FETCH 1 FLAGS")
        .await
        .says(["* 1 FETCH (FLAGS ())"]);
}

/// However many ranges are asked for, a part is decoded and a header looked through once.
#[tokio::test]
async fn many_items_are_found_in_one_go() {
    let office = office().await;
    let body = base64::engine::general_purpose::STANDARD.encode([b'x'; 3_000]);
    let fields: Vec<_> = (0..100).map(|n| format!("X-{n}: {n}\r\n")).collect();
    let fields = fields.concat();
    let message = format!("{fields}Content-Transfer-Encoding: base64\r\n\r\n{body}");
    let mut client = with_message(&office, &message).await;
    let items: Vec<_> = (0..100).map(|n| format!("BINARY.PEEK[1]<{n}.2>")).collect();
    let answer = client.say(&format!("FETCH 1 ({})", items.join(" "))).await;
    answer.ok();
    assert!(answer.lines[0].ends_with("BINARY[1]<99> {2}\r\nxx)"));
    let decoded = office.how.decoded.load(Ordering::Relaxed);
    assert!(decoded <= 2 * body.len(), "{decoded}");
    let items: Vec<_> = (0..100)
        .map(|n| format!("BODY.PEEK[HEADER.FIELDS (X-{n})]"))
        .collect();
    let answer = client.say(&format!("FETCH 1 ({})", items.join(" "))).await;
    answer.ok();
    for n in 0..100 {
        let field = format!("X-{n}: {n}\r\n\r\n");
        let text = format!("(X-{n})] {{{}}}\r\n{field}", field.len());
        assert!(answer.lines[0].contains(&text), "{text}");
    }
}

/// RFC 7162 section 3.1: once a client has asked for it, every change is told with its MODSEQ.
#[tokio::test]
async fn being_read_is_told_with_its_modseq() {
    let office = office().await;
    office.deliver("one").await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX (CONDSTORE)").await.ok();
    let answer = client.say("FETCH 1 BODY[TEXT]").await;
    let now = client.say("NOOP").await;
    now.says::<&str>([]).ok();
    let modseq = answer.number("MODSEQ (");
    answer.has("FLAGS (\\Seen)");
    client
        .say("FETCH 1 MODSEQ")
        .await
        .has(&format!("MODSEQ ({modseq})"));
}

#[tokio::test]
async fn the_envelope_and_structure_say_what_the_parser_found() {
    let office = office().await;
    let mut client = with_message(&office, RICH).await;
    let bob = "((\"=?utf-8?B?QsO2Yg==?=\" NIL \"bob\" \"example.net\"))";
    client.say("FETCH 1 ENVELOPE").await.says([format!(
        "* 1 FETCH (ENVELOPE (\"Mon, 7 Feb 1994 21:52:25 -0800\" \"=?utf-8?B?R3LDvMOfZQ==?=\" \
         {bob} {bob} {bob} ((NIL NIL \"Friends\" NIL)(NIL NIL \"ada\" \"example.org\")\
         (\"Eve\" NIL \"eve\" \"example.org\")(NIL NIL NIL NIL)) NIL NIL \
         \"<zero@example.org>\" \"<one@example.net>\"))"
    )]);
    let eve = "((NIL NIL \"eve\" \"example.org\"))";
    let inner = format!("(NIL \"inner\" {eve} {eve} {eve} NIL NIL NIL NIL NIL)");
    let answer = client.say("FETCH 1 BODY").await;
    let inner_size = answer.number("\"RFC822\" NIL NIL NIL \"7BIT\" ");
    answer.says([format!(
        "* 1 FETCH (BODY ((\"TEXT\" \"PLAIN\" (\"charset\" \"iso-8859-1\") NIL NIL \
         \"QUOTED-PRINTABLE\" 6 1)(\"APPLICATION\" \"OCTET-STREAM\" (\"name\" \"a.bin\") NIL NIL \
         \"BASE64\" 4)(\"MESSAGE\" \"RFC822\" NIL NIL NIL \"7BIT\" {inner_size} {inner} \
         ((\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 4 1) \"ALTERNATIVE\") 8) \"MIXED\"))"
    )]);
    let answer = client.say("FETCH 1 BODYSTRUCTURE").await;
    answer
        .has("\"BASE64\" 4 NIL (\"attachment\" (\"filename\" \"a.bin\")) NIL NIL)")
        .has("\"MIXED\" (\"boundary\" \"b\") NIL NIL NIL))");
}

/// A client's parser takes what ours writes.
#[tokio::test]
async fn answers_are_what_another_implementation_reads() {
    let office = office().await;
    let odd = "Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n";
    let empty = "Content-Type: multipart/mixed; boundary=x\r\n\r\nnothing\r\n";
    let long = format!(
        "Subject: {}\r\nFrom: nobody\r\n\r\n",
        "\u{1f600}".repeat(300)
    );
    let messages = [
        RICH,
        odd,
        empty,
        &long,
        "",
        "no header\r\n",
        "\r\n\r\n",
        "A:\r\n\r\n\0\x01",
    ];
    let inbox = office.desk.role(Role::Inbox).await;
    for message in messages {
        office.desk.append(inbox, message.as_bytes().to_vec()).await;
    }
    let mut client = office.ada().await;
    client.say("SELECT INBOX (CONDSTORE)").await.ok();
    let all = "FETCH 1:* (UID FLAGS INTERNALDATE RFC822.SIZE MODSEQ ENVELOPE BODY BODYSTRUCTURE \
               BODY.PEEK[HEADER.FIELDS (To From)] BODY.PEEK[1.MIME])";
    client.send(format!("a {all}\r\n")).await;
    for n in 1..=messages.len() {
        let mut line = client.bytes().await.unwrap();
        line.extend_from_slice(b"\r\n");
        let text = String::from_utf8_lossy(&line).into_owned();
        assert!(text.starts_with(&format!("* {n} FETCH ")), "{text}");
        let read = ResponseCodec::default().decode(&line);
        let (rest, _) = read.unwrap_or_else(|e| panic!("{e:?}: {text}"));
        assert_eq!(rest, b"");
    }
    client.until("a").await.ok();
}

#[tokio::test]
async fn looking_marks_a_message_as_read_unless_told_not_to() {
    let office = office().await;
    office.deliver_many(4).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    client.say("FETCH 1 BODY.PEEK[TEXT]").await.lacks("FLAGS");
    client.say("FETCH 1 RFC822.HEADER").await.lacks("FLAGS");
    let answer = client.say("FETCH 1 BODY[TEXT]").await;
    answer.says(["* 1 FETCH (BODY[TEXT] {7}\r\nHello\r\n FLAGS (\\Seen))"]);
    // Once is enough.
    client.say("FETCH 1 BODY[TEXT]").await.lacks("FLAGS");
    client
        .say("FETCH 2 (FLAGS RFC822.TEXT)")
        .await
        .says(["* 2 FETCH (FLAGS (\\Seen) RFC822.TEXT {7}\r\nHello\r\n)"]);
    client
        .say("UID FETCH 3 BINARY[1]")
        .await
        .has("FLAGS (\\Seen)");
    client.say("EXAMINE INBOX").await.ok();
    client.say("FETCH 4 BODY[]").await.lacks("Seen");
    client
        .say("FETCH 4 FLAGS")
        .await
        .says(["* 4 FETCH (FLAGS ())"]);
}

#[tokio::test]
async fn macros_and_simple_items() {
    let office = office().await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    let date = "\" 7-Feb-1994 21:52:25 -0800\"";
    client
        .send(format!(
            "a APPEND INBOX (\\Seen) {date} {{15+}}\r\nSubject: a\r\n\r\nb\r\n"
        ))
        .await;
    client.until("a").await.ok();
    let fast = "FLAGS (\\Seen) INTERNALDATE \" 8-Feb-1994 05:52:25 +0000\" RFC822.SIZE 15";
    client
        .say("FETCH 1 FAST")
        .await
        .says([format!("* 1 FETCH ({fast})")]);
    client.say("FETCH 1 ALL").await.has(" ENVELOPE (");
    client.say("FETCH 1 FULL").await.has(" BODY (\"TEXT\"");
    // Twice is once.
    client
        .say("FETCH 1 (UID UID UID)")
        .await
        .says(["* 1 FETCH (UID 1)"]);
    client
        .say("UID FETCH 1 FLAGS")
        .await
        .says(["* 1 FETCH (UID 1 FLAGS (\\Seen))"]);
    client.say("FETCH 1 (WHAT)").await.ends("BAD");
    client.say("FETCH 2 UID").await.ends("BAD");
    client.say("UID FETCH 7 UID").await.says::<&str>([]).ok();
    client.say("CLOSE").await.ok();
    client.say("FETCH 1 UID").await.ends("BAD");
}

/// Whatever is marked before a connection breaks looks read, and wasn't.
#[tokio::test]
async fn few_messages_are_marked_as_read_ahead() {
    let office = office().await;
    office.deliver_many(50).await;
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.ok();
    let answer = client.say("FETCH 1:* BODY[TEXT]").await;
    assert_eq!(answer.with("FLAGS (\\Seen)").len(), 50);
    assert_eq!(office.how.changes.load(Ordering::Relaxed), 20);
}

/// The store refuses an answer that's too long, and the front end asks for less.
#[tokio::test]
async fn long_lists_come_page_by_page() {
    let office = office().await;
    office.deliver_many(23).await;
    *office.how.most.lock().unwrap() = Some(3);
    let mut client = office.ada().await;
    client.say("SELECT INBOX").await.has("* 23 EXISTS");
    let answer = client.say("FETCH 1:* (FLAGS ENVELOPE)").await;
    assert_eq!(answer.lines.len(), 23);
    for (i, line) in answer.lines.iter().enumerate() {
        let n = i + 1;
        assert!(line.starts_with(&format!("* {n} FETCH (FLAGS () ENVELOPE (NIL \"{n}\" ")));
    }
    client.say("STORE 1:* +FLAGS (\\Flagged)").await.ok();
    client.say("COPY 1:* Archive").await.ok();
    client
        .say("STATUS Archive (MESSAGES)")
        .await
        .has("MESSAGES 23");
}
