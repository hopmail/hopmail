//! Reading a whole message.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use hopmail_model::{
    AddressGroup, ByteRange, Disposition, Encoding, Header, Nested, Outcome, Parsed, Part,
    PartBody, PartId, Problem, SearchText, Summary, TextField, ThreadKeys,
};
use mail_parser::{
    ContentType, HeaderForm, HeaderName, MessageParser, MessagePart, MessageRef, PartFlags,
    thread_name,
};

use crate::limits::{MAX_PREVIEW, MAX_TEXT, MAX_WORDS};
use crate::{fields, text, words};

/// Reads `message`, or only its header if it has more than `max` bytes.
pub(crate) fn read(parser: &MessageParser, message: &[u8], max: usize) -> Parsed {
    let fits = message.len() <= max;
    let parsed = if fits {
        parser.parse(message)
    } else {
        parser.parse_headers(&message[..max])
    };
    let Some(parsed) = parsed else {
        let problem = if fits {
            Problem::Malformed
        } else {
            Problem::Limit
        };
        return Parsed {
            outcome: Outcome::Failed(problem),
            ..Parsed::default()
        };
    };

    let mut reader = Reader {
        message,
        lines: Lines::new(message),
        fits,
        whole: fits,
        damaged: false,
        room: MAX_WORDS,
        bodies: Vec::new(),
        body_of: HashMap::new(),
        ids: HashMap::new(),
        file_names: Vec::new(),
        inner_headers: Vec::new(),
    };
    let root = reader.root(parsed.root_part(), None);
    let mut summary = reader.summary(parsed.root());
    let thread = thread_keys(&summary);
    // The header's words first: if there are too many, those of the bodies are left out.
    let mut text = reader.header_text(&summary);
    if fits {
        reader.read_bodies(parsed.parts());
        summary.preview = reader.preview(parsed.root());
    }
    text.append(&mut reader.bodies);
    let has_header = !parsed.headers().is_empty() || !reader.whole;
    let (text_body, html_body, attachments) = reader.lists(parsed.root(), &root);
    let mut facts = fields::facts(parsed.headers());
    facts.delivery_report = is_delivery_report(parsed.root_part());
    Parsed {
        outcome: match (has_header, reader.whole, reader.damaged) {
            (false, ..) => Outcome::Failed(Problem::Malformed),
            (_, false, _) => Outcome::Partly(Problem::Limit),
            (_, _, true) => Outcome::Partly(Problem::Malformed),
            _ => Outcome::Whole,
        },
        summary,
        root: Some(root),
        text_body,
        html_body,
        attachments,
        thread,
        text,
        facts,
    }
}

struct Reader<'m> {
    message: &'m [u8],
    lines: Lines<'m>,
    /// Whether the message was small enough to look for parts.
    fits: bool,
    /// Whether no limit was met.
    whole: bool,
    damaged: bool,
    /// How many more words there may be.
    room: usize,
    /// The text of the parts.
    bodies: Vec<SearchText>,
    /// Which of them is from which part.
    body_of: HashMap<mail_parser::PartId, usize>,
    ids: HashMap<mail_parser::PartId, PartId>,
    file_names: Vec<String>,
    /// What the headers of messages inside the message say, each as one text.
    inner_headers: Vec<String>,
}

impl Reader<'_> {
    /// The text of every part that is text, in messages inside the message too.
    fn read_bodies<'p>(&mut self, parts: impl Iterator<Item = MessagePart<'p>>) {
        let mut room = MAX_TEXT;
        for part in parts {
            if !part.is_text() && !is_closed_multipart(&part) {
                continue;
            }
            let charset = part.content_type().and_then(|t| t.attribute("charset"));
            let (text, used, whole) = text::readable(
                part.raw_body(),
                &encoding(&part),
                charset,
                part.is_content_type("text", "html"),
                room,
            );
            room -= used;
            self.whole &= whole;
            if let Some(text) = self.search_text(TextField::Body, text) {
                self.body_of.insert(part.id(), self.bodies.len());
                self.bodies.push(text);
            }
        }
    }

    fn search_text(&mut self, field: TextField, text: String) -> Option<SearchText> {
        if text.trim().is_empty() {
            return None;
        }
        let (words, whole) = words::split(&text, self.room);
        self.room -= words.len();
        self.whole &= whole;
        Some(SearchText { field, text, words })
    }

    fn header_text(&mut self, summary: &Summary) -> Vec<SearchText> {
        let mut texts = vec![
            (
                TextField::Subject,
                summary.subject.clone().unwrap_or_default(),
            ),
            (TextField::From, written(&summary.from)),
            (TextField::To, written(&summary.to)),
            (TextField::Cc, written(&summary.cc)),
            (TextField::Bcc, written(&summary.bcc)),
        ];
        let names = std::mem::take(&mut self.file_names);
        texts.extend(names.into_iter().map(|name| (TextField::FileName, name)));
        // To IMAP and JMAP what's inside is the body: a forwarded message is found by its sender,
        // but isn't from them.
        let inner = std::mem::take(&mut self.inner_headers);
        texts.extend(inner.into_iter().map(|text| (TextField::Body, text)));
        texts
            .into_iter()
            .filter_map(|(field, text)| self.search_text(field, text))
            .collect()
    }

    /// The part that is a whole message: the outermost one, or the one inside part `outer`.
    fn root(&mut self, part: MessagePart<'_>, outer: Option<&PartId>) -> Part {
        let id = match (outer, is_multipart(&part)) {
            (None, true) => String::new(),
            (None, false) => "1".to_owned(),
            (Some(outer), true) => outer.0.clone(),
            (Some(outer), false) => format!("{outer}.1"),
        };
        self.part(part, PartId(id))
    }

    /// Goes no deeper than `MAX_DEPTH`, since `mail-parser` opened no part below that.
    fn part(&mut self, part: MessagePart<'_>, id: PartId) -> Part {
        self.ids.insert(part.id(), id.clone());
        self.note_flags(&part);

        let file_name = part
            .attachment_name()
            .map(fields::clean)
            .filter(|name| !name.is_empty());
        self.file_names.extend(file_name.clone());
        let (media_type, subtype, parameters) = media_type(&part);
        let encoding = encoding(&part);
        let (start, body) = (part.offset_header() as usize, part.offset_body() as usize);
        let end = if self.fits {
            part.offset_end() as usize
        } else {
            self.message.len()
        };
        let headers = part.headers();
        let text = |name: HeaderName<'static>| {
            let value = headers.get(name)?.parse_as(HeaderForm::Text);
            Some(fields::text(value.value())).filter(|text| !text.is_empty())
        };
        let content_id = headers.get(HeaderName::ContentId);
        let content_id = content_id.and_then(|h| fields::ids(h.value(), h.raw_value()).0.pop());

        let inside = if let Some(nested) = part.nested() {
            let summary = self.summary(nested);
            self.inner_headers.push(header_lines(&summary));
            let root = self.root(nested.root_part(), Some(&id));
            PartBody::Message(Box::new(Nested { summary, root }))
        } else if is_multipart(&part) {
            let below = |n: usize| match id.0.as_str() {
                "" => PartId(n.to_string()),
                id => PartId(format!("{id}.{n}")),
            };
            let children = part.children().enumerate();
            PartBody::Multipart(children.map(|(i, p)| self.part(p, below(i + 1))).collect())
        } else {
            PartBody::Leaf
        };
        let decoded_size = match inside {
            PartBody::Leaf if self.fits => {
                Some(text::transfer(&encoding).decoded_len(part.raw_body()) as u64)
            }
            PartBody::Message(_) => Some((end - body) as u64),
            _ => None,
        };
        Part {
            media_type,
            subtype,
            parameters,
            disposition: part.content_disposition().map(|d| Disposition {
                kind: fields::clean(d.ctype()),
                parameters: parameters_of(&d),
            }),
            file_name,
            content_id,
            description: text(HeaderName::ContentDescription),
            language: part
                .content_language()
                .into_iter()
                .flat_map(|list| list.iter())
                .map(fields::clean)
                .filter(|tag| !tag.is_empty())
                .collect(),
            location: text(HeaderName::ContentLocation),
            md5: text(HeaderName::Other("Content-MD5".into())),
            encoding,
            headers: headers
                .iter()
                .map(|h| Header {
                    name: h.raw_name().to_owned(),
                    field: range(h.offset_field() as usize..h.offset_end() as usize),
                    value: range(h.offset_start() as usize..h.offset_end() as usize),
                })
                .collect(),
            header: range(start..body),
            body: range(body..end),
            lines: self.lines.within(body..end),
            decoded_size,
            inside,
            id,
        }
    }

    fn note_flags(&mut self, part: &MessagePart<'_>) {
        let flags = part.flags();
        if flags.intersects(
            PartFlags::LIMIT_REACHED | PartFlags::HEADER_LIMIT | PartFlags::NESTING_LIMIT,
        ) {
            self.whole = false;
        }
        // A message may be only a header. A part without an empty line was cut.
        let cut = part.parent().is_some() && flags.contains(PartFlags::NO_BLANK_LINE);
        self.damaged |= cut
            || is_closed_multipart(part)
            || flags.intersects(
                PartFlags::MISSING_DELIMITER
                    | PartFlags::FALLBACK_DELIMITER
                    | PartFlags::UNTERMINATED,
            );
    }

    /// What the header says. Of a field that's there more than once, the last counts, as JMAP has
    /// it (RFC 8621 section 4.1.3).
    fn summary(&mut self, message: MessageRef<'_>) -> Summary {
        let headers = message.headers();
        let people = |name: HeaderName<'static>| {
            headers.value(name).map_or_else(Vec::new, fields::addresses)
        };
        let mut ids = |name: HeaderName<'static>| {
            let header = headers.get(name);
            let (ids, whole) = header.map_or_else(
                || (Vec::new(), true),
                |h| fields::ids(h.value(), h.raw_value()),
            );
            self.whole &= whole;
            ids
        };
        Summary {
            message_id: ids(HeaderName::MessageId),
            in_reply_to: ids(HeaderName::InReplyTo),
            references: ids(HeaderName::References),
            from: people(HeaderName::From),
            sender: people(HeaderName::Sender),
            reply_to: people(HeaderName::ReplyTo),
            to: people(HeaderName::To),
            cc: people(HeaderName::Cc),
            bcc: people(HeaderName::Bcc),
            subject: headers.value(HeaderName::Subject).map(fields::text),
            sent: headers.value(HeaderName::Date).and_then(fields::date),
            // Too large to look into, it's one thing to save, as `lists` has it.
            has_attachment: !self.fits || message.attachments().any(|part| is_attachment(&part)),
            // Only a list shows it, and no list has messages that are inside others.
            preview: String::new(),
        }
    }

    fn preview(&self, message: MessageRef<'_>) -> String {
        let root = message.root_part();
        // Nothing lists a multipart that is only text, but it's all this message has to show.
        let shown = is_closed_multipart(&root).then_some(root);
        let texts = shown
            .into_iter()
            .chain(message.text_body())
            .filter_map(|part| self.bodies.get(*self.body_of.get(&part.id())?));
        let mut preview = String::new();
        let mut left = MAX_PREVIEW;
        for word in texts.flat_map(|text| text.text.split_whitespace()) {
            let space = usize::from(!preview.is_empty());
            if left <= space {
                break;
            }
            if space == 1 {
                preview.push(' ');
            }
            left -= space;
            for c in word.chars().filter(|c| !c.is_control()).take(left) {
                preview.push(c);
                left -= 1;
            }
        }
        preview.truncate(preview.trim_end().len());
        preview
    }

    /// JMAP's `textBody`, `htmlBody` and `attachments`.
    fn lists(
        &self,
        message: MessageRef<'_>,
        root: &Part,
    ) -> (Vec<PartId>, Vec<PartId>, Vec<PartId>) {
        if !self.fits {
            // Nobody wants to be shown this much, but anybody may want to save it.
            return (Vec::new(), Vec::new(), vec![root.id.clone()]);
        }
        if is_closed_multipart(&message.root_part()) {
            return (vec![root.id.clone()], vec![root.id.clone()], Vec::new());
        }
        let id = |part: MessagePart<'_>| self.ids.get(&part.id()).cloned();
        (
            message.text_body().filter_map(id).collect(),
            message.html_body().filter_map(id).collect(),
            message.attachments().filter_map(id).collect(),
        )
    }
}

/// Whether it has parts. One that says so and hasn't is read as text, its type notwithstanding: a
/// `BODYSTRUCTURE` has no way to write a multipart without parts.
fn is_multipart(part: &MessagePart<'_>) -> bool {
    part.is_multipart() && part.children().len() > 0
}

/// A multipart with no boundary, with one that never comes, or nested too deep.
fn is_closed_multipart(part: &MessagePart<'_>) -> bool {
    part.content_type()
        .is_some_and(|t| t.ctype() == "multipart")
        && !is_multipart(part)
}

/// Type, subtype and parameters, or what's meant when they're missing (RFC 2045 section 5.2, RFC
/// 2046 section 5.1.5).
fn media_type(part: &MessagePart<'_>) -> (String, String, Vec<(String, String)>) {
    let plain = || ("text".to_owned(), "plain".to_owned(), Vec::new());
    if is_closed_multipart(part) {
        return plain();
    }
    let Some(given) = part.content_type() else {
        let in_digest = part
            .parent()
            .is_some_and(|p| p.is_content_type("multipart", "digest"));
        return if in_digest {
            ("message".to_owned(), "rfc822".to_owned(), Vec::new())
        } else {
            plain()
        };
    };
    let (kind, subtype) = match (given.ctype(), given.subtype()) {
        (kind, Some(subtype)) => (kind, subtype),
        ("text", None) => ("text", "plain"),
        ("multipart", None) => ("multipart", "mixed"),
        (_, None) => ("application", "octet-stream"),
    };
    (
        fields::clean(kind),
        fields::clean(subtype),
        parameters_of(&given),
    )
}

fn parameters_of(given: &ContentType<'_>) -> Vec<(String, String)> {
    let attributes = given.attributes();
    attributes
        .map(|(name, value)| (fields::clean(name), fields::clean(value)))
        .collect()
}

fn encoding(part: &MessagePart<'_>) -> Encoding {
    text::encoding(part.content_transfer_encoding().unwrap_or_default())
}

/// Whether a person would call it an attachment: not if it's shown in the text, nor if it's a
/// signature that programs check.
fn is_attachment(part: &MessagePart<'_>) -> bool {
    let signature = part.content_type().is_some_and(|t| {
        t.ctype() == "application"
            && matches!(
                t.subtype(),
                Some("pgp-signature" | "pkcs7-signature" | "x-pkcs7-signature")
            )
    });
    !part.is_inline() && !signature && !is_closed_multipart(part)
}

/// RFC 3464 and, for internationalized addresses, RFC 6533. A type that only says so isn't enough
/// (INB.32): the report itself must be there.
fn is_delivery_report(root: MessagePart<'_>) -> bool {
    let says_so = root.is_content_type("multipart", "report")
        && root.content_type().is_some_and(|t| {
            let kind = t.attribute("report-type").unwrap_or_default();
            kind.eq_ignore_ascii_case("delivery-status")
                || kind.eq_ignore_ascii_case("global-delivery-status")
        });
    says_so
        && root.children().any(|part| {
            part.is_content_type("message", "delivery-status")
                || part.is_content_type("message", "global-delivery-status")
        })
}

fn thread_keys(summary: &Summary) -> ThreadKeys {
    let all = [
        &summary.message_id,
        &summary.in_reply_to,
        &summary.references,
    ];
    let mut seen = HashSet::new();
    let ids = all.into_iter().flatten().filter(|id| seen.insert(*id));
    let subject = summary.subject.as_deref().unwrap_or_default();
    // `thread_name` takes translations of `Re:` too. Mail programs change spaces when they fold a
    // long subject, and some change case.
    let base = thread_name(subject).to_lowercase();
    ThreadKeys {
        ids: ids.cloned().collect(),
        subject: base.split_whitespace().collect(),
    }
}

/// The subject and people of a message inside another, as text to search.
fn header_lines(summary: &Summary) -> String {
    let people = [&summary.from, &summary.to, &summary.cc, &summary.bcc];
    let mut lines = vec![summary.subject.clone().unwrap_or_default()];
    lines.extend(people.map(|groups| written(groups)));
    lines.retain(|line| !line.is_empty());
    lines.join("\n")
}

/// Addresses as text to search.
fn written(groups: &[AddressGroup]) -> String {
    let mut all = Vec::new();
    for group in groups {
        all.extend(group.name.clone());
        all.extend(group.addresses.iter().map(|one| match &one.name {
            Some(name) => format!("{name} <{}>", one.address),
            None => one.address.clone(),
        }));
    }
    all.join(", ")
}

fn range(bytes: Range<usize>) -> ByteRange {
    ByteRange {
        start: bytes.start as u64,
        len: bytes.len() as u64,
    }
}

/// Counts lines without going over nested parts once for each part around them.
struct Lines<'m> {
    message: &'m [u8],
    /// How many line ends there are before each `STEP` bytes.
    before: Vec<usize>,
}

impl<'m> Lines<'m> {
    const STEP: usize = 4096;

    fn new(message: &'m [u8]) -> Self {
        let mut before = vec![0];
        let mut count = 0;
        for chunk in message.chunks(Self::STEP) {
            count += line_ends(chunk);
            before.push(count);
        }
        Self { message, before }
    }

    fn up_to(&self, at: usize) -> usize {
        let step = at / Self::STEP;
        self.before[step] + line_ends(&self.message[step * Self::STEP..at])
    }

    /// The lines in `bytes`, with one that has no end.
    fn within(&self, bytes: Range<usize>) -> u64 {
        let open = !bytes.is_empty() && self.message[bytes.end - 1] != b'\n';
        (self.up_to(bytes.end) - self.up_to(bytes.start)) as u64 + u64::from(open)
    }
}

#[expect(
    clippy::naive_bytecount,
    reason = "the compiler makes this fast enough, and a crate for it isn't worth its audit"
)]
fn line_ends(bytes: &[u8]) -> usize {
    bytes.iter().filter(|b| **b == b'\n').count()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real limit would take a message too large for a quick test.
    #[test]
    fn reads_only_the_header_of_a_message_that_is_too_large() {
        let message = b"Subject: Hi\r\nX-Hopmail-Id: 7\r\n\
            Content-Type: multipart/mixed; boundary=b\r\n\r\n\
            --b\r\n\r\nHello\r\n--b--\r\n";
        let parser = MessageParser::new();
        let fits = read(&parser, message, message.len());
        assert_eq!(fits.outcome, Outcome::Whole);
        assert_eq!(fits.summary.preview, "Hello");

        let large = read(&parser, message, message.len() - 1);
        assert_eq!(large.outcome, Outcome::Partly(Problem::Limit));
        assert_eq!(large.summary.subject.as_deref(), Some("Hi"));
        assert_eq!(large.facts.hopmail_id.as_deref(), Some("7"));
        assert_eq!(large.attachments, [PartId("1".into())]);
        assert!(large.summary.has_attachment && !fits.summary.has_attachment);
        let root = large.root.unwrap();
        assert_eq!(root.body.start + root.body.len, message.len() as u64);
        assert_eq!(root.inside, PartBody::Leaf);

        let nothing = read(&parser, b"no header at all", 2);
        assert_eq!(nothing.outcome, Outcome::Failed(Problem::Limit));
    }

    #[test]
    fn counts_lines_across_steps() {
        let mut message = b"ab\n".repeat(Lines::STEP);
        message.extend_from_slice(b"end");
        let lines = Lines::new(&message);
        let slow = |bytes: Range<usize>| message[bytes].split_inclusive(|b| *b == b'\n').count();
        for start in [0, 1, 2, 3, Lines::STEP - 1, Lines::STEP, 3 * Lines::STEP] {
            for end in [start, Lines::STEP, Lines::STEP + 1, 9000, message.len()] {
                if start <= end {
                    assert_eq!(lines.within(start..end), slow(start..end) as u64);
                }
            }
        }
    }
}
