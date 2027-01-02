//! Awkward messages, all made up for these tests, and the limits.

#![expect(clippy::unwrap_used, reason = "a panic is the failure report")]

use std::fmt::Write as _;

use hopmail_model::{
    Decoded, Encoding, HeaderForm, HeaderValue, Outcome, Parsed, Parser as _, Part, PartBody,
    PartId, Plaintext, Problem, SearchText, TextField, Time,
};
use hopmail_parse::MessageReader;
use hopmail_parse::limits::{
    MAX_DEPTH, MAX_FIELDS, MAX_HEADER, MAX_IDS, MAX_PARTS, MAX_PREVIEW, MAX_TEXT, MAX_VALUES,
    MAX_WORDS,
};

const LIMIT: Outcome = Outcome::Partly(Problem::Limit);
const DAMAGED: Outcome = Outcome::Partly(Problem::Malformed);

/// Writes line ends as mail has them.
fn crlf(text: &str) -> Vec<u8> {
    text.replace('\n', "\r\n").into_bytes()
}

async fn parse(message: &[u8]) -> Parsed {
    MessageReader::new().parse(message.into()).await
}

async fn read(text: &str) -> Parsed {
    parse(&crlf(text)).await
}

async fn decode(message: &[u8], parsed: &Parsed, id: &str) -> Decoded {
    let part = part(parsed, id);
    let body = Plaintext::from(message).slice(part.body);
    MessageReader::new().decode(part, body).await
}

/// Decodes the one part of a message with these fields and this body.
async fn decode_one(fields: &str, body: &[u8]) -> (String, bool, bool) {
    let mut message = crlf(&format!("Subject: x\n{fields}\n\n"));
    message.extend_from_slice(body);
    let parsed = parse(&message).await;
    let decoded = decode(&message, &parsed, "1").await;
    (
        String::from_utf8(decoded.content.to_vec()).unwrap(),
        decoded.encoding_problem,
        decoded.charset_problem,
    )
}

fn part<'a>(parsed: &'a Parsed, id: &str) -> &'a Part {
    let root = parsed.root.as_ref().unwrap();
    root.find(&PartId(id.into())).unwrap()
}

/// The tree as `id type` lines, in order.
fn outline(part: &Part) -> Vec<String> {
    let mut all = vec![format!("{} {}/{}", part.id, part.media_type, part.subtype)];
    match &part.inside {
        PartBody::Leaf => {}
        PartBody::Multipart(parts) => all.extend(parts.iter().flat_map(outline)),
        PartBody::Message(nested) => all.extend(outline(&nested.root)),
    }
    all
}

fn ids(all: &[PartId]) -> Vec<&str> {
    all.iter().map(|id| id.0.as_str()).collect()
}

fn text(parsed: &Parsed, field: TextField) -> Vec<&SearchText> {
    parsed.text.iter().filter(|t| t.field == field).collect()
}

const NEWSLETTER: &str = "\
From: =?utf-8?Q?Ren=C3=A9e?= <renee@example.org>
To: Team: Ada <ada@example.org>, bob@example.org;, \"Cy, Jr.\" <cy@example.org>
Cc: undisclosed-recipients:;
Subject: Re: [Tea] =?utf-8?B?R3LDvG5lcg==?= tea
Date: Tue, 2 Jan 2024 03:04:05 +0530
Message-ID: <2@example.org>
In-Reply-To: <1@example.org>
References: <0@example.org>
 <1@example.org>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=\"outer\"

This is a preamble.
--outer
Content-Type: multipart/alternative; boundary=inner

--inner
Content-Type: text/plain; charset=utf-8; format=flowed
Content-Transfer-Encoding: quoted-printable

Hello   Ada,
ros=C3=A9 at four.
--inner
Content-Type: text/html; charset=utf-8

<style>p { color: red }</style><p>Hello <b>Ada</b>,</p><p>ros&eacute;</p>
--inner--

--outer
Content-Type: application/pdf; name=\"old.pdf\"
Content-Disposition: attachment; filename*=utf-8''r%C3%A9sum%C3%A9_2024.pdf
Content-Transfer-Encoding: base64
Content-ID: <file@example.org>
Content-Description: The =?utf-8?Q?r=C3=A9sum=C3=A9?=
Content-Language: fr, en
Content-Location: https://example.org/r.pdf
Content-MD5: Q2hlY2sgSW50ZWdyaXR5IQ==

JVBERi0xLjQK
--outer
Content-Type: message/rfc822

From: cy@example.org
Subject: Inside
Content-Type: multipart/mixed; boundary=deep

--deep

forwarded words
--deep
Content-Type: image/png; name=dot.png

x
--deep--
--outer
Content-Type: message/rfc822

Subject: Plain inside

second forward
--outer--
";

#[tokio::test]
async fn reads_a_message_with_everything() {
    let message = crlf(NEWSLETTER);
    let parsed = parse(&message).await;
    assert_eq!(parsed.outcome, Outcome::Whole);

    let summary = &parsed.summary;
    let from = &summary.from[0].addresses[0];
    assert_eq!(from.name.as_deref(), Some("Renée"));
    assert_eq!(from.address, "renee@example.org");
    let to: Vec<_> = summary
        .to
        .iter()
        .map(|g| (g.name.as_deref(), g.addresses.len()))
        .collect();
    assert_eq!(to, [(Some("Team"), 2), (None, 1)]);
    assert_eq!(summary.to[1].addresses[0].name.as_deref(), Some("Cy, Jr."));
    assert_eq!(
        summary.cc[0].name.as_deref(),
        Some("undisclosed-recipients")
    );
    assert_eq!(summary.cc[0].addresses.len(), 0);
    assert_eq!(summary.bcc.len(), 0);
    assert_eq!(summary.subject.as_deref(), Some("Re: [Tea] Grüner tea"));
    let sent = summary.sent.unwrap();
    assert_eq!(sent.at, Time(1_704_144_845_000));
    assert_eq!(sent.offset_minutes, 330);
    assert_eq!(summary.message_id, ["2@example.org"]);
    assert_eq!(summary.in_reply_to, ["1@example.org"]);
    assert_eq!(summary.references, ["0@example.org", "1@example.org"]);
    assert!(summary.has_attachment);
    assert_eq!(summary.preview, "Hello Ada, rosé at four.");

    assert_eq!(
        parsed.thread.ids,
        ["2@example.org", "1@example.org", "0@example.org"]
    );
    assert_eq!(parsed.thread.subject, "grünertea");

    assert_eq!(
        outline(parsed.root.as_ref().unwrap()),
        [
            " multipart/mixed",
            "1 multipart/alternative",
            "1.1 text/plain",
            "1.2 text/html",
            "2 application/pdf",
            "3 message/rfc822",
            "3 multipart/mixed",
            "3.1 text/plain",
            "3.2 image/png",
            "4 message/rfc822",
            "4.1 text/plain",
        ]
    );
    assert_eq!(ids(&parsed.text_body), ["1.1"]);
    assert_eq!(ids(&parsed.html_body), ["1.2"]);
    assert_eq!(ids(&parsed.attachments), ["2", "3", "4"]);
}

#[tokio::test]
async fn describes_each_part() {
    let message = crlf(NEWSLETTER);
    let parsed = parse(&message).await;
    let slice = |range| Plaintext::from(&message[..]).slice(range).to_vec();

    let plain = part(&parsed, "1.1");
    assert_eq!(plain.encoding, Encoding::QuotedPrintable);
    assert_eq!(slice(plain.body), crlf("Hello   Ada,\nros=C3=A9 at four."));
    assert!(slice(plain.header).ends_with(b"quoted-printable\r\n\r\n"));
    assert_eq!(plain.lines, 2);
    assert_eq!(plain.decoded_size, Some(28));
    let parameters: Vec<_> = plain.parameters.iter().map(|(n, v)| (&**n, &**v)).collect();
    assert_eq!(parameters, [("charset", "utf-8"), ("format", "flowed")]);

    let pdf = part(&parsed, "2");
    assert_eq!(pdf.file_name.as_deref(), Some("résumé_2024.pdf"));
    let disposition = pdf.disposition.as_ref().unwrap();
    assert_eq!(disposition.kind, "attachment");
    assert_eq!(
        disposition.parameters,
        [("filename".into(), "résumé_2024.pdf".into())]
    );
    assert_eq!(pdf.content_id.as_deref(), Some("file@example.org"));
    assert_eq!(pdf.description.as_deref(), Some("The résumé"));
    assert_eq!(pdf.language, ["fr", "en"]);
    assert_eq!(pdf.location.as_deref(), Some("https://example.org/r.pdf"));
    assert_eq!(pdf.md5.as_deref(), Some("Q2hlY2sgSW50ZWdyaXR5IQ=="));
    assert_eq!(pdf.decoded_size, Some(9));
    assert_eq!(
        &*decode(&message, &parsed, "2").await.content,
        b"%PDF-1.4\n"
    );
    let header = &pdf.headers[3];
    assert_eq!(header.name, "Content-ID");
    assert_eq!(slice(header.field), b"Content-ID: <file@example.org>\r\n");
    assert_eq!(slice(header.value), b" <file@example.org>\r\n");

    let forward = part(&parsed, "4");
    assert_eq!(
        slice(forward.body),
        crlf("Subject: Plain inside\n\nsecond forward")
    );
    assert_eq!(forward.lines, 3);
    let PartBody::Message(nested) = &forward.inside else {
        panic!("not a message");
    };
    assert_eq!(nested.summary.subject.as_deref(), Some("Plain inside"));
    assert_eq!(nested.summary.preview, "", "no list shows it");
    assert_eq!(slice(nested.root.header), crlf("Subject: Plain inside\n\n"));
}

#[tokio::test]
async fn gives_the_text_to_search() {
    let parsed = read(NEWSLETTER).await;
    let fields: Vec<_> = parsed.text.iter().map(|t| t.field).collect();
    assert_eq!(
        fields,
        [
            TextField::Subject,
            TextField::From,
            TextField::To,
            TextField::Cc,
            TextField::FileName,
            TextField::FileName,
            TextField::Body,
            TextField::Body,
            TextField::Body,
            TextField::Body,
            TextField::Body,
            TextField::Body,
        ]
    );
    let to = text(&parsed, TextField::To)[0];
    assert_eq!(
        to.text,
        "Team, Ada <ada@example.org>, bob@example.org, Cy, Jr. <cy@example.org>"
    );
    let names = text(&parsed, TextField::FileName);
    assert_eq!(names[0].words, ["resume", "2024", "pdf"]);
    let bodies = text(&parsed, TextField::Body);
    // A forwarded message is found by its subject and sender, as part of the body.
    assert_eq!(bodies[0].text, "Inside\ncy@example.org");
    assert_eq!(bodies[0].words, ["inside", "cy", "example", "org"]);
    assert_eq!(bodies[1].text, "Plain inside");
    let bodies = &bodies[2..];
    assert_eq!(bodies[0].words, ["hello", "ada", "rose", "at", "four"]);
    // HTML is only ever text, without its style sheets (ACC.9).
    assert_eq!(bodies[1].words, ["hello", "ada", "rose"]);
    assert_eq!(bodies[2].text, "forwarded words");

    let reader = MessageReader::new();
    assert_eq!(reader.words("ROSÉ 東京都").await, ["rose", "東京", "京都"]);
}

#[tokio::test]
async fn threads_by_ids_and_base_subject() {
    let base = async |subject: &str| {
        read(&format!("Subject: {subject}\n\n"))
            .await
            .thread
            .subject
    };
    for same in [
        "Green tea",
        "Re: Green tea",
        "RE: Fwd: [list] green\n  Tea (fwd)",
        "AW: Green  tea",
    ] {
        assert_eq!(base(same).await, "greentea", "{same}");
    }
    assert_eq!(base("Re:").await, "");

    // Repeated, in a comment's company, without brackets, and no id at all.
    let parsed = read(
        "Message-ID: 9@x\nIn-Reply-To: <1@x> (your message)\nReferences: <1@x><2@\n x> <1@x>\n\n",
    )
    .await;
    assert_eq!(parsed.thread.ids, ["9@x", "1@x", "2@x"]);
    let parsed = read("In-Reply-To: Your message of Monday\n\n").await;
    assert_eq!(parsed.thread.ids.len(), 0);
}

/// INB.22, INB.23, INB.32.
#[tokio::test]
async fn tells_the_facts_a_delivery_needs() {
    let parsed = read(
        "Authentication-Results: mx.example;\n\tspf=pass;\n\tdmarc=pass\n\
         Received: from a by mx.example with LMTP\n\tid 4XyZ; Tue, 2 Jan 2024 00:00:00 +0000\n\
         X-Hopmail-Id: 01ABC\n\
         Authentication-Results: eve; dmarc=fail\n\
         Received: by eve id old; now\n\
         X-Hopmail-Id: 02DEF\n\n",
    )
    .await;
    let results = parsed.facts.results.unwrap();
    assert_eq!(results.server, "mx.example");
    assert_eq!(results.results, "spf=pass;\tdmarc=pass");
    assert_eq!(parsed.facts.queue_id.as_deref(), Some("4XyZ"));
    assert_eq!(parsed.facts.hopmail_id.as_deref(), Some("01ABC"));
    assert!(!parsed.facts.delivery_report);
    assert_eq!(
        read("Subject: x\n\n").await.facts,
        hopmail_model::Facts::default()
    );

    let report = async |kind: &str, second: &str| {
        let message = format!(
            "Content-Type: {kind}; boundary=b\n\n--b\n\nSorry.\n--b\nContent-Type: {second}\n\n\
             Reporting-MTA: dns; mx.example\n--b--\n"
        );
        read(&message).await.facts.delivery_report
    };
    let real = "Multipart/Report; report-type=\"Delivery-Status\"";
    assert!(report(real, "message/delivery-status").await);
    assert!(report(real, "message/global-delivery-status").await);
    assert!(!report(real, "text/plain").await);
    assert!(!report("multipart/report", "message/delivery-status").await);
    assert!(!report("multipart/mixed", "message/delivery-status").await);
}

/// FLO.4: what isn't a message is an answer.
#[tokio::test]
async fn says_what_is_no_message() {
    for bad in [
        &b""[..],
        b"\0",
        b"no header",
        b"no header\r\n\r\nno field",
        b"\r\nbody\r\n",
    ] {
        let parsed = parse(bad).await;
        assert_eq!(
            parsed.outcome,
            Outcome::Failed(Problem::Malformed),
            "{bad:?}"
        );
    }
    // What's there can still be looked through.
    let parsed = parse(b"\r\nbody\r\n").await;
    assert_eq!(text(&parsed, TextField::Body)[0].words, ["body"]);
}

#[tokio::test]
async fn reads_a_header_that_does_not_end() {
    for cut in [
        "Subject: Hi",
        "Subject: Hi\n",
        "From: a@b\nSubject: Hi\nX-Cut",
    ] {
        let parsed = read(cut).await;
        assert_eq!(parsed.outcome, Outcome::Whole, "{cut}");
        assert_eq!(parsed.summary.subject.as_deref(), Some("Hi"));
        let root = parsed.root.unwrap();
        assert_eq!((root.body.len, root.lines), (0, 0));
    }
    // A line that is no field doesn't end it.
    let parsed = read("Subject: Hi\nwhat is this\nFrom: a@b\n\nbody\n").await;
    assert_eq!(parsed.summary.from[0].addresses[0].address, "a@b");
}

#[tokio::test]
async fn takes_the_last_of_repeated_fields() {
    let parsed = read("Subject: one\nDate: nonsense\nSubject: two\nSubject:\n two again\n\n").await;
    assert_eq!(parsed.summary.subject.as_deref(), Some("two again"));
    assert_eq!(parsed.summary.sent, None);
}

#[tokio::test]
async fn reads_a_message_with_bare_line_feeds() {
    let message = b"Subject: Hi\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\none\n--b--\n";
    let parsed = parse(message).await;
    assert_eq!(parsed.outcome, Outcome::Whole);
    assert_eq!(&*decode(message, &parsed, "1").await.content, b"one");
}

#[tokio::test]
async fn reads_a_multipart_without_its_end() {
    let parsed = read(
        "Subject: x\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\none\n--b\n\ntwo, cut",
    )
    .await;
    assert_eq!(parsed.outcome, DAMAGED);
    assert_eq!(parsed.summary.preview, "one two, cut");
    assert_eq!(ids(&parsed.text_body), ["1", "2"]);
}

/// A multipart without parts is its text: neither protocol can say anything else.
#[tokio::test]
async fn shows_a_multipart_without_a_boundary_as_text() {
    for kind in [
        "multipart/alternative",
        "multipart/mixed; boundary=\"\"",
        "multipart/mixed; boundary=never",
        "multipart",
    ] {
        let parsed = read(&format!(
            "Subject: x\nContent-Type: {kind}\n\nHello there\n"
        ))
        .await;
        assert_eq!(parsed.outcome, DAMAGED, "{kind}");
        assert_eq!(outline(parsed.root.as_ref().unwrap()), ["1 text/plain"]);
        assert_eq!(parsed.summary.preview, "Hello there");
        assert!(!parsed.summary.has_attachment);
        assert_eq!(ids(&parsed.text_body), ["1"]);
        assert_eq!(ids(&parsed.html_body), ["1"]);
        assert_eq!(parsed.attachments.len(), 0);
    }
    let parsed = read("Subject: x\nContent-Type: multipart/mixed; boundary=b\n\n--b--\n").await;
    assert_eq!(parsed.outcome, DAMAGED);
    assert_eq!(outline(parsed.root.as_ref().unwrap()), ["1 text/plain"]);
}

#[tokio::test]
async fn copes_with_a_boundary_used_twice() {
    let parsed = read(
        "Subject: x\nContent-Type: multipart/mixed; boundary=b\n\n\
         --b\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\none\n--b--\n\
         --b\n\ntwo\n--b--\n",
    )
    .await;
    assert_ne!(parsed.outcome, Outcome::Failed(Problem::Malformed));
    let bodies = text(&parsed, TextField::Body);
    assert!(bodies.iter().any(|t| t.text.contains("one")));
}

#[tokio::test]
async fn takes_parts_of_a_digest_for_messages() {
    let parsed = read(
        "Subject: x\nContent-Type: multipart/digest; boundary=b\n\n--b\n\nSubject: inner\n\nhi\n--b--\n",
    )
    .await;
    assert_eq!(
        outline(parsed.root.as_ref().unwrap()),
        [" multipart/digest", "1 message/rfc822", "1.1 text/plain"]
    );
}

/// Its bytes can't be named by a range of the message, so it stays closed.
#[tokio::test]
async fn leaves_an_encoded_message_closed() {
    let message = crlf(
        "Subject: x\nContent-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n\
         U3ViamVjdDogaW5uZXINCg0KaGkNCg==\n",
    );
    let parsed = parse(&message).await;
    assert_eq!(part(&parsed, "1").inside, PartBody::Leaf);
    assert_eq!(ids(&parsed.attachments), ["1"]);
    let decoded = decode(&message, &parsed, "1").await;
    assert_eq!(&*decoded.content, b"Subject: inner\r\n\r\nhi\r\n");
}

#[tokio::test]
async fn counts_only_what_a_person_calls_an_attachment() {
    let with = async |part: &str| {
        let message = format!(
            "Subject: x\nContent-Type: multipart/mixed; boundary=b\n\n--b\n\nhi\n--b\n{part}\n\nx\n--b--\n"
        );
        read(&message).await.summary.has_attachment
    };
    assert!(with("Content-Type: application/pdf").await);
    assert!(with("Content-Type: text/plain\nContent-Disposition: attachment").await);
    assert!(with("Content-Type: message/rfc822\n\nSubject: y").await);
    assert!(!with("Content-Type: image/png\nContent-Disposition: inline").await);
    assert!(!with("Content-Type: application/pgp-signature; name=signature.asc").await);
}

#[tokio::test]
async fn joins_encoded_words_split_within_a_character() {
    for (raw, subject) in [
        ("=?utf-8?Q?ros=C3?= =?utf-8?Q?=A9?=", "rosé"),
        ("=?utf-8?B?w6k=?=\n =?utf-8?B?w6k=?=", "éé"),
        ("=?utf-8?Q?cut=C3?=", "cut\u{fffd}"),
        ("=?utf-8?Q?open", "=?utf-8?Q?open"),
        ("=?iso-8859-1?Q?ros=E9?= bar", "rosé bar"),
        ("=?utf-8?Q?a=0D=0ABcc:_b=00?=", "aBcc: b"),
    ] {
        let parsed = read(&format!("Subject: {raw}\n\n")).await;
        assert_eq!(parsed.summary.subject.as_deref(), Some(subject), "{raw}");
    }
}

#[tokio::test]
async fn decodes_character_sets_and_says_when_it_guessed() {
    let content = |charset| format!("Content-Type: text/plain; charset={charset}");
    let cases: &[(String, &[u8], &str, bool)] = &[
        (content("utf-8"), b"ros\xc3\xa9", "rosé", false),
        (content("iso-8859-1"), b"ros\xe9", "rosé", false),
        (content("shift_jis"), b"\x93\x8c\x8b\x9e", "東京", false),
        (content("koi8-r"), b"\xda\xc1\xca", "зай", false),
        // Wrong, unknown or missing.
        (content("utf-8"), b"ros\xe9", "ros\u{fffd}", true),
        (content("x-nobody"), b"ros\xc3\xa9", "rosé", true),
        (content("x-nobody"), b"rose", "rose", true),
        (content("us-ascii"), b"rose", "rose", false),
        (content("us-ascii"), b"ros\xc3\xa9", "rosé", true),
        (content("us-ascii"), b"ros\xe9", "rosé", true),
        ("X-None: 1".into(), b"rose", "rose", false),
        ("X-None: 1".into(), b"\x93ros\xe9\x94", "“rosé”", true),
        (
            "X-None: 1".into(),
            b"\xc3\xa9 ros\xc3",
            "é ros\u{fffd}",
            true,
        ),
    ];
    for (fields, body, expected, guessed) in cases {
        let (text, encoding_problem, charset_problem) = decode_one(fields, body).await;
        assert_eq!(text, *expected, "{fields} {body:?}");
        assert!(!encoding_problem);
        assert_eq!(charset_problem, *guessed, "{fields} {body:?}");
    }
}

#[tokio::test]
async fn decodes_transfer_encodings_and_says_when_they_are_broken() {
    for (encoding, body, expected, problem) in [
        ("base64", "aGVs\r\nbG8=", "hello", false),
        ("BASE64 (really)", "aGVsbG8=", "hello", false),
        ("base64", "aGVs*bG8=", "hello", true),
        ("quoted-printable", "a=3Db=\r\nc", "a=bc", false),
        ("quoted-printable", "a=ZZ", "a=ZZ", true),
        ("x-uuencode", "as it is", "as it is", true),
        ("8bit", "as it is", "as it is", false),
        ("binary", "as it is", "as it is", false),
    ] {
        let fields = format!("Content-Transfer-Encoding: {encoding}");
        let (text, encoding_problem, _) = decode_one(&fields, body.as_bytes()).await;
        assert_eq!(text, expected, "{encoding} {body}");
        assert_eq!(encoding_problem, problem, "{encoding} {body}");
    }
    let parsed = read("Subject: x\nContent-Transfer-Encoding: X-Odd\n\n").await;
    assert_eq!(part(&parsed, "1").encoding, Encoding::Other("x-odd".into()));
}

/// What isn't text comes out byte for byte.
#[tokio::test]
async fn leaves_bytes_that_are_not_text_alone() {
    let mut message = crlf("Subject: x\nContent-Type: image/png; charset=utf-8\n\n");
    message.extend_from_slice(b"\xff\x00\xe9\r\n");
    let parsed = parse(&message).await;
    let decoded = decode(&message, &parsed, "1").await;
    assert_eq!(&*decoded.content, b"\xff\x00\xe9\r\n");
    assert!(!decoded.charset_problem);
    assert_eq!(text(&parsed, TextField::Body).len(), 0);
}

#[tokio::test]
async fn reads_a_header_field_in_each_form() {
    let read = async |form, raw: &[u8]| MessageReader::new().header(form, raw.into()).await;
    let strings = |all: &[&str]| Some(all.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>());

    let text = read(HeaderForm::Text, b" =?utf-8?Q?e=CC=81?=\r\n tea \r\n").await;
    assert_eq!(
        text,
        HeaderValue::Text("é tea".into()),
        "composed, as JMAP asks"
    );
    let people = read(HeaderForm::Addresses, b" A: \"B\" <b@c>, d@e;\r\n").await;
    let HeaderValue::Addresses(groups) = people else {
        panic!("not addresses");
    };
    assert_eq!(groups[0].name.as_deref(), Some("A"));
    assert_eq!(groups[0].addresses[1].address, "d@e");
    let none = read(HeaderForm::Addresses, b" \r\n").await;
    assert_eq!(none, HeaderValue::Addresses(Vec::new()));

    let ids = read(HeaderForm::MessageIds, b" <1@x>\r\n\t(c) <2@x>\r\n").await;
    assert_eq!(ids, HeaderValue::MessageIds(strings(&["1@x", "2@x"])));
    let none = read(HeaderForm::MessageIds, b" not an id\r\n").await;
    assert_eq!(none, HeaderValue::MessageIds(None));
    let urls = read(
        HeaderForm::Urls,
        b" <https://a.example/?b>, <mailto:c> (c)\r\n",
    )
    .await;
    assert_eq!(
        urls,
        HeaderValue::Urls(strings(&["https://a.example/?b", "mailto:c"]))
    );
    let none = read(HeaderForm::Urls, b" https://a.example\r\n").await;
    assert_eq!(none, HeaderValue::Urls(None));

    let HeaderValue::Date(Some(date)) =
        read(HeaderForm::Date, b" 1 Jan 1970 01:00:01 -0130\r\n").await
    else {
        panic!("not a date");
    };
    assert_eq!((date.at, date.offset_minutes), (Time(9_001_000), -90));
    let none = read(HeaderForm::Date, b" yesterday\r\n").await;
    assert_eq!(none, HeaderValue::Date(None));
}

#[tokio::test]
async fn cuts_the_preview() {
    for (body, length) in [
        ("x".repeat(MAX_PREVIEW), MAX_PREVIEW),
        ("é".repeat(MAX_PREVIEW + 1), MAX_PREVIEW),
        ("ab ".repeat(MAX_PREVIEW), MAX_PREVIEW),
        ("a ".repeat(MAX_PREVIEW), MAX_PREVIEW - 1),
    ] {
        let parsed = read(&format!(
            "Content-Type: text/plain; charset=utf-8\n\n{body}\n"
        ))
        .await;
        assert_eq!(parsed.outcome, Outcome::Whole);
        assert_eq!(parsed.summary.preview.chars().count(), length, "{body}");
    }
}

/// A multipart in a multipart, `levels` deep with the message, around a word.
fn nested(levels: usize) -> String {
    let mut message = "Subject: x\n".to_owned();
    for n in 1..levels {
        write!(
            message,
            "Content-Type: multipart/mixed; boundary=b{n}x\n\n--b{n}x\n"
        )
        .unwrap();
    }
    message += "\ndeepest\n";
    for n in (1..levels).rev() {
        writeln!(message, "--b{n}x--").unwrap();
    }
    message
}

#[tokio::test]
async fn limits_depth() {
    let parsed = read(&nested(MAX_DEPTH)).await;
    assert_eq!(parsed.outcome, Outcome::Whole);
    let deepest = vec!["1"; MAX_DEPTH - 1].join(".");
    assert_eq!(part(&parsed, &deepest).subtype, "plain");
    // Whoever gets this reads it with a limit on depth of their own.
    let json = serde_json::to_string(&parsed).unwrap();
    assert_eq!(serde_json::from_str::<Parsed>(&json).unwrap(), parsed);

    let parsed = read(&nested(MAX_DEPTH + 1)).await;
    assert_eq!(parsed.outcome, LIMIT);
    let closed = part(&parsed, &deepest);
    assert_eq!(
        (closed.subtype.as_str(), &closed.inside),
        ("plain", &PartBody::Leaf)
    );
    assert!(text(&parsed, TextField::Body)[0].text.contains("deepest"));
}

#[tokio::test]
async fn limits_depth_of_messages_in_messages() {
    let message = |levels: usize| {
        "Subject: x\nContent-Type: message/rfc822\n\n".repeat(levels - 1) + "Subject: in\n\nhi\n"
    };
    let parsed = read(&message(MAX_DEPTH)).await;
    assert_eq!(parsed.outcome, Outcome::Whole);
    let json = serde_json::to_string(&parsed).unwrap();
    assert_eq!(serde_json::from_str::<Parsed>(&json).unwrap(), parsed);
    assert_eq!(read(&message(MAX_DEPTH + 1)).await.outcome, LIMIT);
    assert_eq!(read(&message(20_000)).await.outcome, LIMIT);
}

#[tokio::test]
async fn limits_parts() {
    // The multipart is a part too.
    let message = |parts: usize| {
        let parts = "--b\n\nx\n".repeat(parts - 1);
        format!("Subject: x\nContent-Type: multipart/mixed; boundary=b\n\n{parts}--b--\n")
    };
    let parsed = read(&message(MAX_PARTS)).await;
    assert_eq!(parsed.outcome, Outcome::Whole);
    assert_eq!(parsed.text_body.len(), MAX_PARTS - 1);
    let parsed = read(&message(MAX_PARTS + 1)).await;
    assert_eq!(parsed.outcome, LIMIT);
    assert_eq!(parsed.text_body.len(), MAX_PARTS - 1);
}

#[tokio::test]
async fn limits_the_size_of_a_header() {
    let message = |size: usize| {
        let start = "Subject: x\r\nX-Long: ";
        let long = "y".repeat(size - start.len() - 2);
        format!("{start}{long}\r\n\r\nbody\r\n").into_bytes()
    };
    let parsed = parse(&message(MAX_HEADER)).await;
    assert_eq!(parsed.outcome, Outcome::Whole);
    assert_eq!(parsed.root.unwrap().headers.len(), 2);
    let parsed = parse(&message(MAX_HEADER + 1)).await;
    assert_eq!(parsed.outcome, LIMIT);
    assert_eq!(parsed.summary.subject.as_deref(), Some("x"));
    assert_eq!(parsed.summary.preview, "body");
    assert_eq!(parsed.root.unwrap().headers.len(), 1);
}

#[tokio::test]
async fn limits_the_size_of_a_raw_value() {
    let read = async |size: usize| {
        let raw = "x".repeat(size - 1) + "y";
        let reader = MessageReader::new();
        let value = reader.header(HeaderForm::Text, raw.as_bytes().into());
        let HeaderValue::Text(text) = value.await else {
            panic!("not text");
        };
        (text.len(), text.ends_with('y'))
    };
    assert_eq!(read(MAX_HEADER).await, (MAX_HEADER, true));
    assert_eq!(read(MAX_HEADER + 1).await, (MAX_HEADER, false));
}

#[tokio::test]
async fn limits_header_fields() {
    let message = |fields: usize| "A: b\n".repeat(fields) + "\nbody\n";
    assert_eq!(read(&message(MAX_FIELDS)).await.outcome, Outcome::Whole);
    let parsed = read(&message(MAX_FIELDS + 1)).await;
    assert_eq!(parsed.outcome, LIMIT);
    assert_eq!(parsed.root.unwrap().headers.len(), MAX_FIELDS);
}

/// It's the header section after the one that passes the limit that isn't read.
#[tokio::test]
async fn limits_values_in_header_fields() {
    let message = |values: usize| {
        let to = "a,".repeat(values);
        format!("To: {to}\nContent-Type: message/rfc822\n\nSubject: in\n\nbody\n")
    };
    // The type counts for none, having no parameters.
    let parsed = read(&message(MAX_VALUES - 1)).await;
    assert_eq!(parsed.outcome, Outcome::Whole);
    assert_eq!(parsed.summary.to[0].addresses.len(), MAX_VALUES - 1);
    assert_eq!(read(&message(MAX_VALUES)).await.outcome, LIMIT);
}

#[tokio::test]
async fn limits_ids() {
    let message = |ids: usize| {
        let ids = (0..ids)
            .map(|n| format!(" <{n}@x>\n"))
            .collect::<Vec<_>>()
            .concat();
        format!("Subject: x\nReferences:{ids}\n")
    };
    let parsed = read(&message(MAX_IDS)).await;
    assert_eq!(parsed.outcome, Outcome::Whole);
    assert_eq!(parsed.thread.ids.len(), MAX_IDS);
    let parsed = read(&message(MAX_IDS + 5)).await;
    assert_eq!(parsed.outcome, LIMIT);
    let ids = parsed.thread.ids;
    assert_eq!(ids.len(), MAX_IDS);
    assert_eq!((&*ids[0], &*ids[1]), ("0@x", "6@x"));
    assert_eq!(ids[MAX_IDS - 1], format!("{}@x", MAX_IDS + 4));
}

#[tokio::test]
async fn limits_text() {
    let message = |size: usize| {
        let (one, two) = ("x".repeat(size / 2), "y".repeat(size - size / 2));
        format!(
            "Subject: x\nContent-Type: multipart/mixed; boundary=b\n\n\
             --b\n\n{one}\n--b\n\n{two}\n--b--\n"
        )
    };
    let size = |parsed: &Parsed| -> usize {
        text(parsed, TextField::Body)
            .iter()
            .map(|t| t.text.len())
            .sum()
    };
    let parsed = read(&message(MAX_TEXT)).await;
    assert_eq!((parsed.outcome, size(&parsed)), (Outcome::Whole, MAX_TEXT));
    let parsed = read(&message(MAX_TEXT + 1)).await;
    assert_eq!((parsed.outcome, size(&parsed)), (LIMIT, MAX_TEXT));
}

#[tokio::test]
async fn limits_words() {
    // One word of these is the subject.
    let message = |words: usize| format!("Subject: x\n\n{}\n", "a ".repeat(words - 1));
    let count = |parsed: &Parsed| -> usize { parsed.text.iter().map(|t| t.words.len()).sum() };
    let parsed = read(&message(MAX_WORDS)).await;
    assert_eq!(
        (parsed.outcome, count(&parsed)),
        (Outcome::Whole, MAX_WORDS)
    );
    let parsed = read(&message(MAX_WORDS + 1)).await;
    assert_eq!((parsed.outcome, count(&parsed)), (LIMIT, MAX_WORDS));
    // The header comes first, so a long body can't push it out.
    assert_eq!(text(&parsed, TextField::Subject)[0].words, ["x"]);
}
