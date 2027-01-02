//! A parser for tests. It reads plain messages right and makes no effort at anything else.

use std::sync::Arc;

use async_trait::async_trait;

use crate::{
    AddressGroup, AuthResults, ByteRange, Decoded, EmailAddress, Facts, Header, HeaderForm,
    HeaderValue, Outcome, Parsed, Parser, Parsers, Part, PartBody, PartId, Plaintext, Problem,
    SearchText, SentDate, Summary, TextField, ThreadKeys, Time,
};

/// Reads the header fields and takes the whole body as plain text, so that a store or front end can
/// be tested without `hopmail-parse`.
///
/// No MIME, no encoded words, no comments. Three things are made up, for tests: a message with a
/// field `X-Fake-Parse: fail` can't be parsed, one with `X-Fake-Attachment: <name>` has an
/// attachment of that name, and `Date` is milliseconds since 1970.
#[derive(Clone, Copy, Debug, Default)]
pub struct FakeParser;

impl Parsers for FakeParser {
    fn parser(&self) -> Arc<dyn Parser> {
        Arc::new(*self)
    }
}

/// Letters and digits in a row, in lower case.
fn fold(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn unfold(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw).replace("\r\n", "");
    text.trim().to_owned()
}

fn ids(text: &str) -> Vec<String> {
    text.split_whitespace()
        .map(|id| id.trim_matches(['<', '>']).to_owned())
        .collect()
}

fn addresses(text: &str) -> Vec<AddressGroup> {
    let addresses: Vec<_> = text
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(|a| match a.split_once('<') {
            Some((name, address)) => EmailAddress {
                name: Some(name.trim().trim_matches('"').to_owned()).filter(|n| !n.is_empty()),
                address: address.trim_end_matches('>').to_owned(),
            },
            None => EmailAddress {
                name: None,
                address: a.to_owned(),
            },
        })
        .collect();
    if addresses.is_empty() {
        return Vec::new();
    }
    vec![AddressGroup {
        name: None,
        addresses,
    }]
}

fn date(text: &str) -> Option<SentDate> {
    Some(SentDate {
        at: Time(text.parse().ok()?),
        offset_minutes: 0,
    })
}

fn base_subject(subject: &str) -> String {
    let mut rest = subject.trim();
    while let Some((prefix, after)) = rest.split_at_checked(3)
        && prefix.eq_ignore_ascii_case("re:")
    {
        rest = after.trim();
    }
    rest.to_lowercase()
}

/// The header fields, and where the body starts. `None` if there's no header section.
fn split(message: &[u8]) -> Option<(Vec<Header>, usize)> {
    let range = |from: usize, to: usize| ByteRange {
        start: from as u64,
        len: (to - from) as u64,
    };
    let (mut headers, mut at) = (Vec::new(), 0);
    loop {
        if message[at..].starts_with(b"\r\n") {
            return Some((headers, at + 2));
        }
        let mut end = at;
        loop {
            end += message[end..].windows(2).position(|w| w == b"\r\n")? + 2;
            if !matches!(message.get(end), Some(b' ' | b'\t')) {
                break;
            }
        }
        let colon = at + message[at..end].iter().position(|&b| b == b':')?;
        headers.push(Header {
            name: String::from_utf8(message[at..colon].to_vec()).ok()?,
            field: range(at, end),
            value: range(colon + 1, end),
        });
        at = end;
    }
}

fn read(message: &Plaintext) -> Option<Parsed> {
    let (headers, start) = split(message)?;
    let get = |name: &str| {
        headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
            .map(|h| unfold(&message.slice(h.value)))
    };
    if get("X-Fake-Parse").as_deref() == Some("fail") {
        return None;
    }
    let people = |name| get(name).map_or_default(|t| addresses(&t));
    let list = |name| get(name).map_or_default(|t| ids(&t));
    let body = String::from_utf8_lossy(&message[start..]).into_owned();
    let attachment = get("X-Fake-Attachment");
    let summary = Summary {
        from: people("From"),
        sender: people("Sender"),
        reply_to: people("Reply-To"),
        to: people("To"),
        cc: people("Cc"),
        bcc: people("Bcc"),
        subject: get("Subject"),
        sent: get("Date").and_then(|d| date(&d)),
        message_id: list("Message-ID"),
        in_reply_to: list("In-Reply-To"),
        references: list("References"),
        has_attachment: attachment.is_some(),
        preview: body.chars().take(256).collect(),
    };

    let mut thread = ThreadKeys {
        ids: Vec::new(),
        subject: base_subject(summary.subject.as_deref().unwrap_or("")),
    };
    for id in [
        &summary.message_id,
        &summary.in_reply_to,
        &summary.references,
    ]
    .into_iter()
    .flatten()
    {
        if !thread.ids.contains(id) {
            thread.ids.push(id.clone());
        }
    }
    let text = [
        (TextField::Subject, summary.subject.clone()),
        (TextField::From, get("From")),
        (TextField::To, get("To")),
        (TextField::Cc, get("Cc")),
        (TextField::Bcc, get("Bcc")),
        (TextField::FileName, attachment),
        (TextField::Body, Some(body)),
    ]
    .into_iter()
    .filter_map(|(field, text)| {
        text.map(|text| SearchText {
            field,
            words: fold(&text),
            text,
        })
    })
    .collect();
    let facts = Facts {
        results: get("Authentication-Results").map(|r| {
            let (server, results) = r.split_once(';').unwrap_or((&r, ""));
            AuthResults {
                server: server.trim().to_owned(),
                results: results.trim().to_owned(),
            }
        }),
        hopmail_id: get("X-Hopmail-Id"),
        queue_id: get("Received").and_then(|r| {
            let mut words = r.split_whitespace().skip_while(|w| *w != "id").skip(1);
            words.next().map(|w| w.trim_end_matches(';').to_owned())
        }),
        delivery_report: get("Content-Type").is_some_and(|t| t.contains("delivery-status")),
    };

    let body = ByteRange {
        start: start as u64,
        len: (message.len() - start) as u64,
    };
    // With one part, IMAP's `1` is the message's own body.
    let id = PartId("1".into());
    let root = Part {
        id: id.clone(),
        media_type: "text".into(),
        subtype: "plain".into(),
        headers,
        header: ByteRange {
            start: 0,
            len: start as u64,
        },
        body,
        lines: message[start..].split(|b| *b == b'\n').count() as u64 - 1,
        decoded_size: Some(body.len),
        inside: PartBody::Leaf,
        ..Part::default()
    };
    Some(Parsed {
        outcome: Outcome::Whole,
        summary,
        root: Some(root),
        text_body: vec![id.clone()],
        html_body: vec![id],
        attachments: Vec::new(),
        thread,
        text,
        facts,
    })
}

#[async_trait]
impl Parser for FakeParser {
    async fn parse(&self, message: Plaintext) -> Parsed {
        read(&message).unwrap_or_else(|| Parsed {
            outcome: Outcome::Failed(Problem::Malformed),
            ..Parsed::default()
        })
    }

    async fn decode(&self, _: &Part, body: Plaintext) -> Decoded {
        Decoded {
            content: body,
            ..Decoded::default()
        }
    }

    async fn header(&self, form: HeaderForm, raw: Plaintext) -> HeaderValue {
        let text = unfold(&raw);
        match form {
            HeaderForm::Text => HeaderValue::Text(text),
            HeaderForm::Addresses => HeaderValue::Addresses(addresses(&text)),
            HeaderForm::MessageIds => HeaderValue::MessageIds(Some(ids(&text))),
            HeaderForm::Date => HeaderValue::Date(date(&text)),
            HeaderForm::Urls => HeaderValue::Urls(Some(ids(&text))),
        }
    }

    async fn words(&self, text: &str) -> Vec<String> {
        fold(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: &[u8] = b"Authentication-Results: mx.example; dmarc=pass\r\n\
        Received: from a by b\r\n\tid 4XyZ; now\r\n\
        From: Ada <ada@example.org>, bob@example.org\r\n\
        Subject: Re: RE: Tea\r\n\
        Message-ID: <2@x>\r\nReferences: <1@x> <2@x>\r\n\r\nHello there\r\n";

    #[tokio::test]
    async fn reads_a_plain_message() {
        let message = Plaintext::from(MESSAGE);
        let parsed = FakeParser.parse(message.clone()).await;
        assert_eq!(parsed.outcome, Outcome::Whole);
        let from = &parsed.summary.from[0].addresses;
        assert_eq!(from[0].name.as_deref(), Some("Ada"));
        assert_eq!(from[1].address, "bob@example.org");
        assert_eq!(parsed.thread.subject, "tea");
        assert_eq!(parsed.thread.ids, ["2@x", "1@x"]);
        assert_eq!(parsed.facts.queue_id.as_deref(), Some("4XyZ"));
        assert_eq!(parsed.facts.results.unwrap().results, "dmarc=pass");
        let root = parsed.root.unwrap();
        assert_eq!(&*message.slice(root.body), b"Hello there\r\n");
        assert_eq!(
            &*message.slice(root.headers[3].field),
            b"Subject: Re: RE: Tea\r\n"
        );
    }

    /// INB.23, INB.32.
    #[tokio::test]
    async fn tells_the_facts_a_delivery_needs() {
        let facts = async |message: &[u8]| FakeParser.parse(message.into()).await.facts;
        let report = facts(
            b"X-Hopmail-Id: 7\r\n\
            Content-Type: multipart/report;\r\n\treport-type=delivery-status\r\n\r\nhi\r\n",
        );
        let report = report.await;
        assert_eq!(report.hopmail_id.as_deref(), Some("7"));
        assert!(report.delivery_report);
        let letter = facts(b"Content-Type: text/plain\r\n\r\ndelivery-status\r\n").await;
        assert_eq!(letter, Facts::default());
        // Of several, the topmost counts: whatever is below came with the message (INB.22).
        let twice = facts(
            b"Authentication-Results: mx; dmarc=fail\r\nReceived: by mx id new; now\r\n\
            Authentication-Results: eve; dmarc=pass\r\nReceived: by eve id old; now\r\n\r\n",
        );
        let twice = twice.await;
        assert_eq!(twice.results.unwrap().server, "mx");
        assert_eq!(twice.queue_id.as_deref(), Some("new"));
    }

    #[tokio::test]
    async fn gives_a_body_as_it_is() {
        let body = Plaintext::from(&b"calf=C3=A9\r\n"[..]);
        let decoded = FakeParser.decode(&Part::default(), body.clone()).await;
        assert_eq!(decoded.content, body);
        assert!(!decoded.encoding_problem && !decoded.charset_problem);
    }

    #[tokio::test]
    async fn reads_a_header_field_in_each_form() {
        let read = |form, raw: &[u8]| {
            let raw = Plaintext::from(raw);
            async move { FakeParser.header(form, raw).await }
        };
        let strings = |all: [&str; 2]| Some(all.map(str::to_owned).to_vec());

        let text = read(HeaderForm::Text, b" Green\r\n tea\r\n").await;
        assert_eq!(text, HeaderValue::Text("Green tea".into()));
        let ids = read(HeaderForm::MessageIds, b" <1@x>\r\n\t<2@x>\r\n").await;
        assert_eq!(ids, HeaderValue::MessageIds(strings(["1@x", "2@x"])));
        let urls = read(HeaderForm::Urls, b" <https://a.example> <mailto:b>\r\n").await;
        assert_eq!(
            urls,
            HeaderValue::Urls(strings(["https://a.example", "mailto:b"]))
        );
        let date = read(HeaderForm::Date, b" 1700000000000\r\n").await;
        let sent = SentDate {
            at: Time(1_700_000_000_000),
            offset_minutes: 0,
        };
        assert_eq!(date, HeaderValue::Date(Some(sent)));
        let no_date = read(HeaderForm::Date, b" yesterday\r\n").await;
        assert_eq!(no_date, HeaderValue::Date(None));

        let people = read(
            HeaderForm::Addresses,
            b" \"Ada\" <ada@example.org>, b@c\r\n",
        )
        .await;
        let person = |name: Option<&str>, address: &str| EmailAddress {
            name: name.map(str::to_owned),
            address: address.to_owned(),
        };
        let group = AddressGroup {
            name: None,
            addresses: vec![person(Some("Ada"), "ada@example.org"), person(None, "b@c")],
        };
        assert_eq!(people, HeaderValue::Addresses(vec![group]));
    }

    #[tokio::test]
    async fn fails_when_told_to_and_on_what_has_no_header() {
        for bad in [
            &b"X-Fake-Parse: fail\r\n\r\nhi"[..],
            b"no header",
            b"",
            b"Subject: cut",
        ] {
            let parsed = FakeParser.parse(bad.into()).await;
            assert_eq!(parsed.outcome, Outcome::Failed(Problem::Malformed));
            assert_eq!(parsed.root, None);
        }
    }
}
