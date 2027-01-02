//! `ENVELOPE` and `BODYSTRUCTURE`, and where a message's parts are.

use std::fmt::Write as _;
use std::io::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hopmail_core::secret::SecretVec;
use hopmail_model::{AddressGroup, ByteRange, Encoding, Part, PartBody, SentDate, Summary, Time};
use time::{OffsetDateTime, UtcOffset};

/// The longest text in quotes. What's longer is a literal.
const MAX_QUOTED: usize = 1000;
/// Bytes of text in one encoded word, of which RFC 2047 allows 75 characters.
const ENCODED: usize = 42;

/// Adds text to what's sent. Writing to memory doesn't fail.
macro_rules! put {
    ($out:expr, $($text:tt)*) => { let _ = write!($out, $($text)*); };
}

/// A string that may have any bytes but NUL, which is left out.
fn string(out: &mut SecretVec, text: &[u8]) {
    let plain = |b: &u8| (b' '..=b'~').contains(b);
    if text.len() > MAX_QUOTED || !text.iter().all(plain) {
        let text: Vec<u8> = text.iter().copied().filter(|b| *b != 0).collect();
        put!(out, "{{{}}}\r\n", text.len());
        out.extend_from_slice(&text);
        return;
    }
    out.extend_from_slice(b"\"");
    for b in text {
        if b"\"\\".contains(b) {
            out.extend_from_slice(b"\\");
        }
        out.extend_from_slice(&[*b]);
    }
    out.extend_from_slice(b"\"");
}

fn nstring(out: &mut SecretVec, text: Option<&str>) {
    match text {
        Some(text) => string(out, text.as_bytes()),
        None => out.extend_from_slice(b"NIL"),
    }
}

/// Text from a header, which was decoded: as encoded words again if it needs them. Every client
/// reads those, whichever revision it speaks.
fn words(out: &mut SecretVec, text: Option<&str>) {
    let Some(text) = text else {
        return out.extend_from_slice(b"NIL");
    };
    if text.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return string(out, text.as_bytes());
    }
    let (mut coded, mut rest) = (String::new(), text);
    while !rest.is_empty() {
        let (word, after) = rest.split_at(rest.floor_char_boundary(ENCODED));
        rest = after;
        if !coded.is_empty() {
            coded.push(' ');
        }
        coded.push_str("=?utf-8?B?");
        STANDARD.encode_string(word, &mut coded);
        coded.push_str("?=");
    }
    string(out, coded.as_bytes());
}

const DAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn moment(time: Time) -> OffsetDateTime {
    let moment = OffsetDateTime::from_unix_timestamp(time.0.div_euclid(1000));
    // Only four digits of a year can be written.
    let moment = moment.ok().filter(|m| (1..=9998).contains(&m.year()));
    moment.unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// `INTERNALDATE`, in UTC.
pub(crate) fn internal_date(time: Time) -> String {
    let t = moment(time);
    let (hour, minute, second) = t.time().as_hms();
    format!(
        "\"{:2}-{}-{:04} {hour:02}:{minute:02}:{second:02} +0000\"",
        t.day(),
        MONTHS[usize::from(u8::from(t.month())) - 1],
        t.year(),
    )
}

/// A date as a header has it.
fn header_date(date: SentDate) -> String {
    let minutes = i32::from(date.offset_minutes);
    let zone = UtcOffset::from_whole_seconds(minutes * 60);
    let t = moment(date.at);
    let (t, minutes) = zone.map_or((t, 0), |zone| (t.to_offset(zone), minutes));
    let (hour, minute, second) = t.time().as_hms();
    let sign = if minutes < 0 { '-' } else { '+' };
    let minutes = minutes.abs();
    format!(
        "{}, {} {} {:04} {hour:02}:{minute:02}:{second:02} {sign}{:02}{:02}",
        DAYS[usize::from(t.weekday().number_days_from_monday())],
        t.day(),
        MONTHS[usize::from(u8::from(t.month())) - 1],
        t.year(),
        minutes / 60,
        minutes % 60,
    )
}

fn addresses(out: &mut SecretVec, groups: &[AddressGroup]) {
    if groups
        .iter()
        .all(|g| g.name.is_none() && g.addresses.is_empty())
    {
        return out.extend_from_slice(b"NIL");
    }
    out.extend_from_slice(b"(");
    for group in groups {
        if group.name.is_some() {
            out.extend_from_slice(b"(NIL NIL ");
            words(out, group.name.as_deref());
            out.extend_from_slice(b" NIL)");
        }
        for address in &group.addresses {
            let whole = address.address.as_str();
            // Without a host it would begin a group.
            let (local, host) = whole.rsplit_once('@').unwrap_or((whole, ""));
            out.extend_from_slice(b"(");
            words(out, address.name.as_deref());
            out.extend_from_slice(b" NIL ");
            string(out, local.as_bytes());
            out.extend_from_slice(b" ");
            string(out, host.as_bytes());
            out.extend_from_slice(b")");
        }
        if group.name.is_some() {
            out.extend_from_slice(b"(NIL NIL NIL NIL)");
        }
    }
    out.extend_from_slice(b")");
}

fn ids(out: &mut SecretVec, ids: &[String]) {
    if ids.is_empty() {
        return out.extend_from_slice(b"NIL");
    }
    let ids: Vec<_> = ids.iter().map(|id| format!("<{id}>")).collect();
    string(out, ids.join(" ").as_bytes());
}

/// `ENVELOPE`.
pub(crate) fn envelope(out: &mut SecretVec, summary: &Summary) {
    fn or<'a>(own: &'a Vec<AddressGroup>, from: &'a Vec<AddressGroup>) -> &'a Vec<AddressGroup> {
        if own.is_empty() { from } else { own }
    }
    out.extend_from_slice(b"(");
    nstring(out, summary.sent.map(header_date).as_deref());
    out.extend_from_slice(b" ");
    words(out, summary.subject.as_deref());
    for people in [
        &summary.from,
        or(&summary.sender, &summary.from),
        or(&summary.reply_to, &summary.from),
        &summary.to,
        &summary.cc,
        &summary.bcc,
    ] {
        out.extend_from_slice(b" ");
        addresses(out, people);
    }
    out.extend_from_slice(b" ");
    ids(out, &summary.in_reply_to);
    out.extend_from_slice(b" ");
    ids(out, &summary.message_id);
    out.extend_from_slice(b")");
}

fn parameters(out: &mut SecretVec, all: &[(String, String)]) {
    if all.is_empty() {
        return out.extend_from_slice(b"NIL");
    }
    for (i, (name, value)) in all.iter().enumerate() {
        out.extend_from_slice(if i == 0 { b"(" } else { b" " });
        if value.is_ascii() {
            string(out, name.as_bytes());
            out.extend_from_slice(b" ");
            string(out, value.as_bytes());
            continue;
        }
        // As RFC 2231 writes what isn't ASCII.
        string(out, format!("{name}*").as_bytes());
        let mut coded = String::from("utf-8''");
        for b in value.bytes() {
            if b.is_ascii_alphanumeric() || b"-._".contains(&b) {
                coded.push(char::from(b));
            } else {
                let _ = write!(coded, "%{b:02X}");
            }
        }
        out.extend_from_slice(b" ");
        string(out, coded.as_bytes());
    }
    out.extend_from_slice(b")");
}

fn encoding(encoding: &Encoding) -> String {
    match encoding {
        Encoding::SevenBit => "7BIT".into(),
        Encoding::EightBit => "8BIT".into(),
        Encoding::Binary => "BINARY".into(),
        Encoding::Base64 => "BASE64".into(),
        Encoding::QuotedPrintable => "QUOTED-PRINTABLE".into(),
        Encoding::Other(name) => name.to_ascii_uppercase(),
    }
}

/// A part that isn't there but has to be something.
const NOTHING: &[u8] = b"(\"TEXT\" \"PLAIN\" NIL NIL NIL \"7BIT\" 0 0)";

/// `BODYSTRUCTURE`, or `BODY` if it isn't `extended`. Goes as deep as the parser did, which has a
/// limit.
pub(crate) fn body(out: &mut SecretVec, part: &Part, extended: bool) {
    out.extend_from_slice(b"(");
    if let PartBody::Multipart(parts) = &part.inside {
        for part in parts {
            body(out, part, extended);
        }
        if parts.is_empty() {
            out.extend_from_slice(NOTHING);
        }
        out.extend_from_slice(b" ");
        string(out, part.subtype.to_ascii_uppercase().as_bytes());
        if extended {
            out.extend_from_slice(b" ");
            parameters(out, &part.parameters);
        }
    } else {
        // What has no type is text (RFC 2045 section 5.2).
        let typed = |kind: &str, or: &str| {
            let kind = if part.media_type.is_empty() { or } else { kind };
            kind.to_ascii_uppercase()
        };
        string(out, typed(&part.media_type, "TEXT").as_bytes());
        out.extend_from_slice(b" ");
        string(out, typed(&part.subtype, "PLAIN").as_bytes());
        out.extend_from_slice(b" ");
        parameters(out, &part.parameters);
        out.extend_from_slice(b" ");
        let id = part.content_id.as_ref().map(|id| format!("<{id}>"));
        nstring(out, id.as_deref());
        out.extend_from_slice(b" ");
        words(out, part.description.as_deref());
        out.extend_from_slice(b" ");
        string(out, encoding(&part.encoding).as_bytes());
        put!(out, " {}", part.body.len);
        let is_message =
            part.media_type == "message" && matches!(part.subtype.as_str(), "rfc822" | "global");
        if is_message {
            out.extend_from_slice(b" ");
            if let PartBody::Message(nested) = &part.inside {
                envelope(out, &nested.summary);
                out.extend_from_slice(b" ");
                body(out, &nested.root, extended);
            } else {
                envelope(out, &Summary::default());
                out.extend_from_slice(b" ");
                out.extend_from_slice(NOTHING);
            }
        }
        if is_message || matches!(part.media_type.as_str(), "text" | "") {
            put!(out, " {}", part.lines);
        }
        if extended {
            out.extend_from_slice(b" ");
            nstring(out, part.md5.as_deref());
        }
    }
    if extended {
        out.extend_from_slice(b" ");
        match &part.disposition {
            Some(disposition) => {
                out.extend_from_slice(b"(");
                string(out, disposition.kind.as_bytes());
                out.extend_from_slice(b" ");
                parameters(out, &disposition.parameters);
                out.extend_from_slice(b")");
            }
            None => out.extend_from_slice(b"NIL"),
        }
        out.extend_from_slice(b" ");
        match part.language.as_slice() {
            [] => out.extend_from_slice(b"NIL"),
            tags => {
                for (i, tag) in tags.iter().enumerate() {
                    out.extend_from_slice(if i == 0 { b"(" } else { b" " });
                    string(out, tag.as_bytes());
                }
                out.extend_from_slice(b")");
            }
        }
        out.extend_from_slice(b" ");
        nstring(out, part.location.as_deref());
    }
    out.extend_from_slice(b")");
}

/// A header field: where it begins, where its name ends, and where the next one begins.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Field {
    start: u32,
    name: u32,
    end: u32,
}

/// The header section of a message that isn't parsed for it, so that lists of messages are quick.
#[derive(Debug, Default)]
pub(crate) struct Headers {
    /// The section, with the empty line that ends it.
    bytes: SecretVec,
    fields: Vec<Field>,
    /// Where the line that's looked at next begins.
    at: usize,
    ended: bool,
}

impl Headers {
    /// The longest header section: what the parser reads of one. What follows counts as the body.
    pub const MAX: usize = 512 << 10;
    /// The most fields that are found by name, as many as the parser reads.
    const MAX_FIELDS: usize = 10_000;

    /// Takes the next bytes of a message. Gives whether the section goes on.
    pub fn add(&mut self, bytes: &[u8]) -> bool {
        let room = Self::MAX - self.bytes.len();
        self.bytes
            .extend_from_slice(&bytes[..bytes.len().min(room)]);
        while let Some(n) = self.bytes[self.at..].iter().position(|b| *b == b'\n') {
            self.line(self.at + n + 1);
            if self.ended {
                return false;
            }
        }
        self.bytes.len() < Self::MAX
    }

    fn line(&mut self, end: usize) {
        let place = |at: usize| u32::try_from(at).unwrap_or(u32::MAX);
        let line = &self.bytes[self.at..end];
        if matches!(line, b"\r\n" | b"\n") {
            self.ended = true;
            self.at = end;
            self.bytes.truncate(end);
            return;
        }
        let folded = matches!(line[0], b' ' | b'\t');
        let full = self.fields.len() == Self::MAX_FIELDS;
        match self.fields.last_mut() {
            Some(last) if folded => {
                // It may go on from one that's past the limit.
                if last.end == place(self.at) {
                    last.end = place(end);
                }
            }
            _ if full => {}
            _ => {
                let name = line.iter().position(|b| *b == b':').unwrap_or(0);
                let name = line[..name].trim_ascii_end().len();
                self.fields.push(Field {
                    start: place(self.at),
                    name: place(self.at + name),
                    end: place(end),
                });
            }
        }
        self.at = end;
    }

    /// Call it once there are no more bytes: the last line may have no end.
    pub fn finish(&mut self) {
        if !self.ended && self.at < self.bytes.len() {
            self.line(self.bytes.len());
        }
    }

    /// How long the section is.
    pub fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    /// The section itself: the first bytes of the message.
    pub fn into_bytes(self) -> SecretVec {
        self.bytes
    }

    /// Each field's name as written, and the whole of it.
    pub fn fields(&self) -> impl Iterator<Item = (&[u8], ByteRange)> {
        self.fields.iter().map(|f| {
            let range = ByteRange {
                start: f.start.into(),
                len: (f.end - f.start).into(),
            };
            (&self.bytes[f.start as usize..f.name as usize], range)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(write: impl FnOnce(&mut SecretVec)) -> String {
        let mut out = SecretVec::default();
        write(&mut out);
        String::from_utf8(out.to_vec()).unwrap()
    }

    #[test]
    fn strings_are_quoted_or_literal() {
        let string = |s: &str| written(|out| string(out, s.as_bytes()));
        assert_eq!(string("a \"b\" \\"), r#""a \"b\" \\""#);
        assert_eq!(string("a\r\nb"), "{4}\r\na\r\nb");
        assert_eq!(string("\u{e9}\0"), "{2}\r\n\u{e9}");
        assert!(string(&"a".repeat(MAX_QUOTED + 1)).starts_with("{1001}\r\n"));
    }

    #[test]
    fn what_is_not_ascii_is_in_encoded_words() {
        let words = |s: &str| written(|out| words(out, Some(s)));
        assert_eq!(words("plain"), "\"plain\"");
        assert_eq!(words("Grüße"), "\"=?utf-8?B?R3LDvMOfZQ==?=\"");
        let long = words(&"ü".repeat(100));
        assert!(long.trim_matches('"').split(' ').all(|w| w.len() <= 75));
    }

    #[test]
    fn dates_are_written_as_each_place_has_them() {
        assert_eq!(internal_date(Time(0)), "\" 1-Jan-1970 00:00:00 +0000\"");
        assert_eq!(internal_date(Time(-1)), "\"31-Dec-1969 23:59:59 +0000\"");
        let date = |at, offset_minutes| {
            header_date(SentDate {
                at: Time(at),
                offset_minutes,
            })
        };
        assert_eq!(
            date(760_686_745_000, -480),
            "Mon, 7 Feb 1994 21:52:25 -0800"
        );
        assert_eq!(date(0, 330), "Thu, 1 Jan 1970 05:30:00 +0530");
        // Not a year anyone can write.
        assert_eq!(date(i64::MAX, 0), "Thu, 1 Jan 1970 00:00:00 +0000");
    }

    fn headers(pieces: &[&[u8]]) -> (u64, Vec<(String, u64, u64)>) {
        let mut headers = Headers::default();
        for piece in pieces {
            if !headers.add(piece) {
                break;
            }
        }
        headers.finish();
        let fields = headers.fields().map(|(name, range)| {
            let name = String::from_utf8_lossy(name).into_owned();
            (name, range.start, range.len)
        });
        (headers.len(), fields.collect())
    }

    #[test]
    fn header_fields_are_found_however_they_come() {
        let message = b"To: a\r\nSubject : b\r\n c\r\n\r\nbody: x\r\n";
        let expected = (26, vec![("To".into(), 0, 7), ("Subject".into(), 7, 17)]);
        assert_eq!(headers(&[message]), expected);
        for at in 0..message.len() {
            let (a, b) = message.split_at(at);
            assert_eq!(headers(&[a, b]), expected, "split at {at}");
        }
        assert_eq!(headers(&[b"A: 1\nB: 2"]).0, 9);
        assert_eq!(headers(&[b"\r\nbody"]), (2, vec![]));
        assert_eq!(headers(&[b""]), (0, vec![]));
    }

    #[test]
    fn a_header_section_ends_somewhere() {
        let line = b"X: y\r\n".repeat(Headers::MAX / 6 + 10);
        let (len, fields) = headers(&[&line]);
        assert_eq!(len, Headers::MAX as u64);
        assert_eq!(fields.len(), Headers::MAX_FIELDS);
        // What goes on after one that isn't found belongs to none.
        let folded = [&line[..6 * Headers::MAX_FIELDS + 6], b" z\r\n\r\n"].concat();
        let (_, fields) = headers(&[&folded]);
        assert_eq!(fields.last().map(|f| f.2), Some(6));
    }
}
