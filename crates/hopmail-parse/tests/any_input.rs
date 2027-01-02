//! No input makes the reader panic, and what it says of one always holds together.

#![expect(clippy::unwrap_used, reason = "a panic is the failure report")]

use std::collections::HashSet;
use std::time::{Duration, Instant};

use hopmail_model::{
    ByteRange, HeaderForm, Parsed, Parser as _, Part, PartBody, PartId, Plaintext,
};
use hopmail_parse::MessageReader;
use hopmail_parse::limits::{MAX_DEPTH, MAX_HEADER, MAX_PREVIEW};
use proptest::prelude::*;

/// Pieces that mean something to a parser, in any order.
const PIECES: &[&str] = &[
    "\r\n",
    "\n",
    "\r",
    "\r\n\r\n",
    " ",
    "\t",
    "--b",
    "--b--",
    "--c",
    "--c--",
    "--",
    ":",
    ";",
    ",",
    "<",
    ">",
    "(",
    ")",
    "\"",
    "\\",
    "=",
    "=?utf-8?Q?=C3?=",
    "=?utf-8?B?w6k=?=",
    "=?x?Q?",
    "Content-Type: multipart/mixed; boundary=b\r\n",
    "Content-Type: multipart/alternative; boundary=\"c\"\r\n",
    "Content-Type: multipart/digest; boundary=b\r\n",
    "Content-Type: multipart/related; boundary=\r\n",
    "Content-Type: message/rfc822\r\n",
    "Content-Type: text/html; charset=utf-16\r\n",
    "Content-Type: text/plain; charset=x; name*0*=u''%C3; name*1=x\r\n",
    "Content-Type: text",
    "Content-Transfer-Encoding: base64\r\n",
    "Content-Transfer-Encoding: quoted-printable\r\n",
    "Content-Disposition: attachment; filename=\"a\\\"b",
    "Content-ID: <c>\r\n",
    "From: A: b <c@d>, e;\r\n",
    "Subject: Re: [x] y\r\n",
    "Date: Mon, 1 Jan 2024 00:00:00 +9999\r\n",
    "References: <a@b> <c",
    "Authentication-Results: mx (; x\r\n",
    "Received: from id by x id y; z\r\n",
    "<p>a<style>b</style>&amp;&#xfffffff;<!--",
    "w6k=",
    "=C3=A9=",
    "é",
    "東京",
    "\u{fdfa}",
    "x",
];

fn piece() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        8 => proptest::sample::select(PIECES).prop_map(|p| p.as_bytes().to_vec()),
        1 => proptest::collection::vec(any::<u8>(), 0..8),
    ]
}

fn message() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(piece(), 0..60).prop_map(|pieces| pieces.concat())
}

fn end(range: ByteRange) -> u64 {
    range.start + range.len
}

fn check_part(part: &Part, around: ByteRange, depth: usize, ids: &mut HashSet<PartId>) {
    assert!(depth <= MAX_DEPTH);
    assert_eq!(end(part.header), part.body.start);
    assert!(around.start <= part.header.start && end(part.body) <= end(around));
    assert!(part.lines <= part.body.len);
    for header in &part.headers {
        assert!(part.header.start <= header.field.start);
        assert!(header.field.start <= header.value.start);
        assert_eq!(end(header.field), end(header.value));
    }
    match &part.inside {
        PartBody::Leaf => assert_ne!(part.media_type, "multipart"),
        PartBody::Multipart(parts) => {
            assert_eq!(part.media_type, "multipart");
            assert_ne!(parts.len(), 0);
            for (i, inner) in parts.iter().enumerate() {
                assert!(ids.insert(inner.id.clone()), "{} is there twice", inner.id);
                let number = (i + 1).to_string();
                assert_eq!(inner.id.0.rsplit('.').next(), Some(&*number));
                check_part(inner, part.body, depth + 1, ids);
            }
        }
        PartBody::Message(nested) => check_part(&nested.root, part.body, depth + 1, ids),
    }
}

fn every_part<'a>(part: &'a Part, all: &mut Vec<&'a Part>) {
    all.push(part);
    match &part.inside {
        PartBody::Leaf => {}
        PartBody::Multipart(parts) => parts.iter().for_each(|p| every_part(p, all)),
        PartBody::Message(nested) => every_part(&nested.root, all),
    }
}

async fn check(bytes: &[u8]) -> Parsed {
    let (reader, message) = (MessageReader::new(), Plaintext::from(bytes));
    let parsed = reader.parse(message.clone()).await;
    assert!(parsed.summary.preview.chars().count() <= MAX_PREVIEW);
    let Some(root) = &parsed.root else {
        return parsed;
    };
    let whole = ByteRange {
        start: 0,
        len: bytes.len() as u64,
    };
    check_part(root, whole, 1, &mut HashSet::new());
    for id in [&parsed.text_body, &parsed.html_body, &parsed.attachments]
        .into_iter()
        .flatten()
    {
        assert!(root.find(id).is_some(), "{id} is listed and isn't there");
    }
    let mut parts = Vec::new();
    every_part(root, &mut parts);
    for part in parts {
        for range in part.headers.iter().flat_map(|h| [h.field, h.value]) {
            assert!(end(range) <= whole.len);
        }
        let decoded = reader.decode(part, message.slice(part.body)).await;
        if part.media_type == "text" {
            assert!(std::str::from_utf8(&decoded.content).is_ok());
        } else if let (Some(size), PartBody::Leaf) = (part.decoded_size, &part.inside) {
            assert_eq!(decoded.content.len() as u64, size);
        }
    }
    parsed
}

fn block_on<T>(work: impl Future<Output = T>) -> T {
    let runtime = tokio::runtime::Builder::new_current_thread().build();
    runtime.unwrap().block_on(work)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2_000, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn any_message_is_read(bytes in message()) {
        block_on(check(&bytes));
    }

    #[test]
    fn any_bytes_are_read(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
        block_on(check(&bytes));
    }

    #[test]
    fn any_field_is_read(raw in message()) {
        let reader = MessageReader::new();
        for form in [
            HeaderForm::Text,
            HeaderForm::Addresses,
            HeaderForm::MessageIds,
            HeaderForm::Date,
            HeaderForm::Urls,
        ] {
            block_on(reader.header(form, raw[..].into()));
        }
    }

}

proptest! {
    // Splitting depends on how scripts, marks and punctuation meet, which takes more tries to hit.
    #![proptest_config(ProptestConfig { cases: 20_000, failure_persistence: None, ..ProptestConfig::default() })]

    /// Folding what's folded changes nothing, so an index can be searched with what's in it.
    #[test]
    fn any_text_is_split_into_folded_words(text in any::<String>()) {
        let reader = MessageReader::new();
        for word in block_on(reader.words(&text)) {
            prop_assert!(!word.is_empty());
            prop_assert_eq!(block_on(reader.words(&word)), [word]);
        }
    }
}

/// Messages made to take long: each has something that is easy to read in quadratic time. That would
/// be minutes for any of these, which take about a second in a build without optimisation.
#[test]
fn no_message_takes_long() {
    let fill = |piece: &str, size: usize| piece.repeat(size / piece.len());
    let header =
        |field: &str, piece: &str| format!("{field}: {}\r\n\r\n", fill(piece, MAX_HEADER - 100));
    let body =
        |kind: &str, piece: &str| format!("Content-Type: {kind}\r\n\r\n{}", fill(piece, 512 << 10));
    let messages = [
        header("From", "("),
        header("From", "\"\\"),
        header("To", "a:"),
        header("To", "a,"),
        header("References", "<"),
        header("References", "<a>"),
        header("Subject", "=?utf-8?Q?a?= "),
        header("Subject", "=?"),
        header("Subject", "[a]"),
        header("Subject", "re:"),
        header("Received", "("),
        header("Received", "from id "),
        header("Authentication-Results", "\"\\"),
        header("Content-Type", "a*1=b;"),
        header("Content-Type", "a*0*=u'e'b;"),
        fill("A:\r\n", MAX_HEADER),
        fill("no field\r\n", 512 << 10),
        body("multipart/mixed; boundary=b", "--b"),
        body("multipart/mixed; boundary=b", "--b\r\n"),
        body("multipart/mixed; boundary=b", "\r\n--"),
        body(
            "multipart/mixed; boundary=b",
            "--b\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n",
        ),
        body(
            "multipart/mixed; boundary=b",
            "--b\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n",
        ),
        body("message/rfc822", "Content-Type: message/rfc822\r\n\r\n"),
        body("text/html", "<"),
        body("text/html", "<!--"),
        body("text/html", "<a b=\""),
        body("text/html", "&"),
        body("text/html", "<style>"),
        body("text/plain", "\u{300}"),
        body("text/plain", "a.\u{300}"),
        body("text/plain", "\u{1F1E6}"),
        body("text/plain", "\u{1F468}\u{200D}"),
        body("text/plain", "\u{FDFA}"),
        body("text/plain", "東"),
    ];
    for message in messages {
        let start = Instant::now();
        block_on(MessageReader::new().parse(message.as_bytes().into()));
        let took = start.elapsed();
        let what: String = message.chars().take(60).collect();
        assert!(took < Duration::from_secs(60), "{took:?} for {what:?}");
    }
}
