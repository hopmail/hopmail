//! The header section of a message as it arrives: whether it is one, what is odd about it, and which
//! fields don't belong in it ([inbound.md](../../../docs/mail/inbound.md), "Message" and INB.12).

use std::ops::Range;

use hopmail_core::secret::SecretVec;

/// More `Received` fields than this are a loop (RFC 5321, 6.3).
pub const MAX_RECEIVED: usize = 100;

/// Fields that may appear once (RFC 5322, 3.6; RFC 2045, 3). `From` has a check of its own.
const ONCE: [&str; 13] = [
    "Date",
    "Sender",
    "Reply-To",
    "To",
    "Cc",
    "Bcc",
    "Message-ID",
    "In-Reply-To",
    "References",
    "Subject",
    "MIME-Version",
    "Content-Type",
    "Content-Transfer-Encoding",
];

/// Collects a header section from the chunks a message arrives in.
#[derive(Debug, Default)]
pub struct Head {
    buf: SecretVec,
}

impl Head {
    /// Takes what belongs to the header section, up to and including the empty line that ends it.
    /// Returns how much of `chunk` that was, once the section has ended.
    pub fn push(&mut self, chunk: &[u8]) -> Option<usize> {
        let before = self.buf.len();
        self.buf.extend_from_slice(chunk);
        let end = if self.buf.starts_with(b"\r\n") {
            2
        } else {
            let from = before.saturating_sub(3);
            from + 4 + self.buf[from..].windows(4).position(|w| w == b"\r\n\r\n")?
        };
        self.buf.truncate(end);
        Some(end - before)
    }

    /// The section so far.
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

/// What a header section holds.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Section {
    /// It has no fields, or a line that is neither a field nor the continuation of one.
    pub malformed: bool,
    /// How many `Received` fields it has.
    pub received: usize,
    /// It holds bytes beyond ASCII.
    pub eight_bit: bool,
    /// What is odd but often genuine: missing and repeated fields.
    pub odd: Vec<String>,
    /// What to keep: everything but the results that name our host.
    pub keep: Vec<Range<usize>>,
}

impl Section {
    /// Reads `section`, which ends with its empty line if it has one, as received by `host`.
    pub fn read(section: &[u8], host: &str) -> Self {
        let mut out = Self {
            eight_bit: !section.is_ascii(),
            ..Self::default()
        };
        let mut fields: Vec<Field<'_>> = Vec::new();
        let mut at = 0;
        // Whether an indented line has a field to continue.
        let mut open = false;
        for line in section.split_inclusive(|b| *b == b'\n') {
            let start = at;
            at += line.len();
            if line == b"\r\n" {
                break;
            }
            if matches!(line[0], b' ' | b'\t') {
                match fields.last_mut().filter(|_| open) {
                    Some(f) => f.range.end = at,
                    None => out.malformed = true,
                }
                continue;
            }
            let name = field_name(line);
            open = name.is_some();
            match name {
                Some(name) => fields.push(Field {
                    name,
                    range: start..at,
                }),
                None => out.malformed = true,
            }
        }
        out.malformed |= fields.is_empty();
        let count = |name: &str| {
            fields
                .iter()
                .filter(|f| f.name.eq_ignore_ascii_case(name.as_bytes()))
                .count()
        };
        out.received = count("Received");
        for name in ["Date", "Message-ID"] {
            if count(name) == 0 {
                out.odd.push(format!("no {name}"));
            }
        }
        for name in ONCE {
            if count(name) > 1 {
                out.odd.push(format!("{name} repeated"));
            }
        }
        let mut from = 0;
        for f in &fields {
            if f.name.eq_ignore_ascii_case(b"Authentication-Results")
                && names_host(f.value(section), host)
            {
                out.keep.push(from..f.range.start);
                from = f.range.end;
            }
        }
        out.keep.push(from..section.len());
        out.keep.retain(|r| !r.is_empty());
        out
    }
}

struct Field<'a> {
    name: &'a [u8],
    range: Range<usize>,
}

impl Field<'_> {
    fn value<'s>(&self, section: &'s [u8]) -> &'s [u8] {
        let field = &section[self.range.clone()];
        let colon = field.iter().position(|b| *b == b':');
        colon.map_or(&[], |c| &field[c + 1..])
    }
}

/// The name of the field that starts on `line`: printable ASCII up to a colon, with blanks before it
/// allowed as RFC 5322's obsolete syntax has them.
fn field_name(line: &[u8]) -> Option<&[u8]> {
    let name = line[..line.iter().position(|b| *b == b':')?].trim_ascii_end();
    (!name.is_empty() && name.iter().all(u8::is_ascii_graphic)).then_some(name)
}

/// Whether an `Authentication-Results` value claims to come from `host`. One whose author can't be
/// read does if it has the name anywhere: a program that reads on would find it.
fn names_host(value: &[u8], host: &str) -> bool {
    let host = host.trim_end_matches('.').as_bytes();
    match authserv_id(value) {
        Some(id) => id
            .strip_suffix(b".")
            .unwrap_or(&id)
            .eq_ignore_ascii_case(host),
        None => value
            .windows(host.len().max(1))
            .any(|w| w.eq_ignore_ascii_case(host)),
    }
}

/// The name before the results (RFC 8601, 2.2): a word or a quoted string, after any comments. `None`
/// if a comment or a quote never ends.
fn authserv_id(value: &[u8]) -> Option<Vec<u8>> {
    let blank = |b: u8| b <= b' ' || b == 0x7f;
    let mut rest = value.iter().copied().peekable();
    let mut depth = 0;
    while let Some(&b) = rest.peek() {
        match b {
            b'(' => depth += 1,
            b')' if depth > 0 => depth -= 1,
            b'\\' if depth > 0 => {
                rest.next();
            }
            _ if depth > 0 || blank(b) => {}
            _ => break,
        }
        rest.next();
    }
    if depth > 0 {
        return None;
    }
    if rest.next_if_eq(&b'"').is_none() {
        return Some(
            rest.take_while(|b| !blank(*b) && !matches!(b, b';' | b'('))
                .collect(),
        );
    }
    let mut id = Vec::new();
    loop {
        match rest.next()? {
            b'"' => return Some(id.trim_ascii().to_vec()),
            b'\\' => id.push(rest.next()?),
            b'\r' | b'\n' => {}
            b => id.push(b),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::*;

    const HOST: &str = "mx.example.org";

    fn read(section: &str) -> Section {
        Section::read(section.as_bytes(), HOST)
    }

    fn kept(section: &[u8]) -> Vec<u8> {
        let read = Section::read(section, HOST);
        read.keep
            .iter()
            .flat_map(|r| &section[r.clone()])
            .copied()
            .collect()
    }

    #[test]
    fn the_section_ends_at_its_empty_line_however_it_arrives() {
        for (message, head) in [
            (&b"A: b\r\n\r\nbody\r\n\r\nmore"[..], &b"A: b\r\n\r\n"[..]),
            (b"\r\nA: b\r\n\r\nbody", b"\r\n"),
            (b"A: b\r\nC: d\r\n", b"A: b\r\nC: d\r\n"),
        ] {
            for size in 1..=message.len() {
                let (mut h, mut body) = (Head::default(), None::<Vec<u8>>);
                for chunk in message.chunks(size) {
                    match &mut body {
                        Some(b) => b.extend(chunk),
                        None => body = h.push(chunk).map(|n| chunk[n..].to_vec()),
                    }
                }
                assert_eq!(h.as_slice(), head, "in chunks of {size}");
                assert_eq!(body.unwrap_or_default(), message[head.len()..]);
            }
        }
    }

    #[test]
    fn message_a_header_section_has_only_fields() {
        for good in [
            "A: b\r\n\r\n",
            "A:\r\n\r\n",
            "A: b\r\n c\r\n\td: e\r\n \r\nF: g\r\n\r\n",
            "A \t: b\r\n\r\n",
            "X-Od!d_~: \u{fc}\r\n\r\n",
            "A: b\r\n",
            "A: b",
        ] {
            assert!(!read(good).malformed, "{good:?}");
        }
        for bad in [
            "",
            "\r\n",
            "hello\r\n\r\n",
            "A: b\r\nhello\r\nC: d\r\n\r\n",
            " A: b\r\n\r\n",
            "A: b\r\nhello\r\n c\r\n\r\n",
            ": b\r\n\r\n",
            " : b\r\n\r\n",
            "A b: c\r\n\r\n",
            "A\u{1}: b\r\n\r\n",
            "\u{b}A: b\r\n\r\n",
            "\u{fc}: b\r\n\r\n",
            "A\r\n : b\r\n\r\n",
            "From x@other.example Thu Jan  1 00:00:00 2026\r\nA: b\r\n\r\n",
        ] {
            assert!(read(bad).malformed, "{bad:?}");
        }
    }

    #[test]
    fn message_missing_and_repeated_fields_are_noted() {
        let s = read("Date: x\r\nMessage-Id: <x>\r\nTo: a\r\nX: 1\r\nX: 2\r\n\r\n");
        assert_eq!(s.odd, Vec::<String>::new());
        let s = read("subject: a\r\nSUBJECT : b\r\nTo: a\r\nTo: b\r\nTo: c\r\n\r\n");
        assert_eq!(
            s.odd,
            [
                "no Date",
                "no Message-ID",
                "To repeated",
                "Subject repeated"
            ]
        );
        assert!(!s.eight_bit);
        assert!(read("Subject: \u{fc}\r\n\r\n").eight_bit);
    }

    #[test]
    fn message_received_fields_are_counted() {
        let s = read("Received: a\r\nreceived : b\r\n c\r\nX-Received: d\r\n\r\n");
        assert_eq!(s.received, 2);
    }

    /// Every way a result can name our host, and some that name another.
    #[test]
    fn inb_12_results_naming_our_host_are_removed() {
        let (top, end) = ("X: 1\r\n", "Y: 2\r\n\r\n");
        for ours in [
            "Authentication-Results: mx.example.org; dkim=pass\r\n",
            "authentication-results :mx.example.org;spf=pass\r\n",
            "AUTHENTICATION-RESULTS: MX.Example.ORG 1; none\r\n",
            "Authentication-Results:\r\n\tmx.example.org;\r\n\tdkim=pass\r\n",
            "Authentication-Results: (a \\) (b) c) mx.example.org(x); dkim=pass\r\n",
            "Authentication-Results: \"mx.example.org\"; dkim=pass\r\n",
            "Authentication-Results: \"mx.ex\\ample.org\"; dkim=pass\r\n",
            "Authentication-Results: mx.example.org.; dkim=pass\r\n",
            "Authentication-Results: mx.example.org\r\n",
            "Authentication-Results: (mx.example.org; dkim=pass\r\n",
            "Authentication-Results: \"MX.example.org; dkim=pass\r\n",
        ] {
            let got = kept(format!("{top}{ours}{end}").as_bytes());
            assert_eq!(got, format!("{top}{end}").as_bytes(), "{ours:?}");
            let got = kept(format!("{ours}{ours}{top}{ours}{end}").as_bytes());
            assert_eq!(got, format!("{top}{end}").as_bytes(), "{ours:?}");
        }
        for other in [
            "Authentication-Results: mx.example.net; dkim=pass\r\n",
            "Authentication-Results: a.mx.example.org; dkim=pass\r\n",
            "Authentication-Results: mx.example.org.example; dkim=pass\r\n",
            "Authentication-Results: other.example; x=y reason=\"mx.example.org\"\r\n",
            "Authentication-Results: (mx.example.org) other.example; dkim=pass\r\n",
            "Authentication-Results:\r\n",
            "X-Authentication-Results: mx.example.org; dkim=pass\r\n",
            "ARC-Authentication-Results: i=1; mx.example.org; dkim=pass\r\n",
        ] {
            let all = format!("{top}{other}{end}");
            assert_eq!(kept(all.as_bytes()), all.as_bytes());
        }
    }

    #[test]
    fn inb_12_no_other_byte_changes() {
        let all = b"X:  odd \t\r\n  fold\r\nnot a field\r\nY:\xff\x01\r\n\r\n";
        assert_eq!(kept(all), all);
        assert_eq!(kept(b""), b"");
    }
}
