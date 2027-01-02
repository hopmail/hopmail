//! Reads the authors in From the way a wary reader does: whatever two mail programs could read
//! differently, with an address in it nobody checked, is no From to accept.
//!
//! mail-auth takes the domain that DMARC judges from its own parser. That parser leaves out what it
//! can't read as an address, or joins it to the next one, while a person's mail program may show it.
//! So this second reading, by its own code, has to come to the same domains.

use std::collections::BTreeSet;

/// What the From lines of a message hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authors {
    /// Addresses, and nothing beside them that could be read as another one.
    Addresses,
    /// No address with a domain, and nothing that shows as one: a name, `<>` or `<MAILER-DAEMON@>`.
    Names,
    /// Anything else.
    Unclear,
}

/// Reads `values`, one for each From line. `judged` are the addresses mail-auth found in them.
pub fn read(values: &[&[u8]], judged: &[String]) -> Authors {
    let mut seen = Seen::default();
    for value in values {
        let value = trim(value);
        if has_controls(value) {
            return Authors::Unclear;
        }
        seen.ats += ats(value);
        scan(value, &mut seen);
    }
    let judged: BTreeSet<String> = judged
        .iter()
        .filter_map(|a| a.rsplit_once('@'))
        .map(|(_, d)| d.trim().to_lowercase())
        .collect();
    // However it's taken apart, there's no other domain to show.
    if judged.len() == 1 && one_domain(values).is_some_and(|d| judged.contains(&d)) {
        return Authors::Addresses;
    }
    if seen.unclear {
        return Authors::Unclear;
    }
    if seen.domains.is_empty() {
        let names = seen.ats == seen.no_domain && !seen.shown && !seen.unknown_charset;
        return if names && values.len() == 1 {
            Authors::Names
        } else {
            Authors::Unclear
        };
    }
    if seen.no_address || seen.shown {
        return Authors::Unclear;
    }
    // With a single `@`, a stray quote or bracket leaves nothing to mistake.
    if seen.domains != judged || seen.malformed && seen.ats > 1 {
        return Authors::Unclear;
    }
    Authors::Addresses
}

/// The one domain that follows every `@` in `values`, in lowercase, if each is written plainly: right
/// after its `@`, and with nothing behind it that a reader who skips blanks could take for more of it
/// (`x@bank.co m@bank.co`). An author without a domain, `<root>`, is none; `<>` is nobody. An `@` in an encoded word, or one that only looks like it, is not plain.
fn one_domain(values: &[&[u8]]) -> Option<String> {
    let mut found: Option<String> = None;
    for value in values {
        let mut hidden = Seen::default();
        let plain = value.split(|b| *b == b'@').skip(1).count();
        if ats(value) != plain
            || decoded(value, &mut hidden) > 0
            || hidden.unknown_charset
            || value.contains(&b'\\')
        {
            return None;
        }
        for angle in value.split(|b| *b == b'<').skip(1) {
            let inner = angle.split(|b| *b == b'>').next().unwrap_or_default();
            if !trim(inner).is_empty() && !inner.contains(&b'@') {
                return None;
            }
        }
        for part in value.split(|b| *b == b'@').skip(1) {
            let end = part
                .iter()
                .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
                .unwrap_or(part.len());
            let (domain, rest) = part.split_at(end);
            let after = trim(rest).first();
            if domain.is_empty() || after.is_some_and(|b| !b"<>[]),;".contains(b)) {
                return None;
            }
            let domain = String::from_utf8_lossy(domain).to_lowercase();
            if found.get_or_insert_with(|| domain.clone()) != &domain {
                return None;
            }
        }
    }
    found
}

#[derive(Default)]
struct Seen {
    /// `@` and what looks like it, anywhere.
    ats: usize,
    /// The addresses' domains, in lowercase.
    domains: BTreeSet<String>,
    /// Addresses with nothing after their `@`.
    no_domain: usize,
    /// `<…>` without an address in it.
    no_address: bool,
    /// Something that isn't an address but has an `@` in it.
    shown: bool,
    /// An encoded word this can't decode.
    unknown_charset: bool,
    /// Quotes, comments or brackets that don't match, or text where none belongs.
    malformed: bool,
    /// Several addresses run together.
    unclear: bool,
}

/// One entry of the list, or a group's name.
#[derive(Default)]
struct Member {
    /// Outside quotes, comments and `<…>`; a quoted string leaves a `"`.
    text: Vec<u8>,
    /// Everything outside `<…>`, as it's written.
    all: Vec<u8>,
    /// What `<…>` held, likewise.
    angle: Option<Vec<u8>>,
    group: bool,
    /// `@` in its quoted strings.
    quoted_ats: usize,
    /// Inside an address's `[…]`, where a colon belongs to it.
    literal: bool,
}

fn scan(value: &[u8], seen: &mut Seen) {
    let mut member = Member::default();
    let mut in_angle = false;
    let mut i = 0;
    while let Some(&b) = value.get(i) {
        i += 1;
        match b {
            b'"' | b'(' => {
                let (end, closed) = skip(value, i, b);
                seen.malformed |= !closed;
                let inner = &value[i..end];
                i = (end + usize::from(closed)).min(value.len());
                match &mut member.angle {
                    Some(a) if in_angle => {
                        seen.ats += decoded(inner, seen);
                        if b == b'"' {
                            a.push(b'"');
                        } else {
                            seen.malformed |= ats(inner) > 0;
                        }
                    }
                    angle => {
                        if b == b'"' {
                            seen.malformed |= angle.is_some();
                            member.text.push(b'"');
                            member.quoted_ats += ats(inner);
                        }
                        member.all.push(b' ');
                        member.all.extend_from_slice(inner);
                        member.all.push(b' ');
                    }
                }
            }
            b'<' => {
                // A second one in the same entry, not only one inside the first.
                seen.unclear |= member.angle.is_some() && !in_angle;
                seen.malformed |= in_angle;
                if let Some(dropped) = member.angle.replace(Vec::new()) {
                    seen.ats += decoded(&dropped, seen);
                }
                in_angle = true;
            }
            b'>' if in_angle => in_angle = false,
            b',' | b';' if !in_angle => std::mem::take(&mut member).judge(seen),
            b':' if !in_angle && !member.literal => {
                member.group = true;
                std::mem::take(&mut member).judge(seen);
            }
            _ => {
                // An escape has no meaning outside quotes, but some readers give it one.
                let next = value.get(i).filter(|n| b"\"(),:;<>@\\".contains(n));
                let escaped = next.filter(|_| b == b'\\');
                seen.malformed |= b == b'>' || escaped.is_some();
                i += usize::from(escaped.is_some());
                for b in std::iter::once(b).chain(escaped.copied()) {
                    if let Some(a) = member.angle.as_mut().filter(|_| in_angle) {
                        a.push(b);
                        continue;
                    }
                    seen.malformed |= member.angle.is_some() && !b.is_ascii_whitespace();
                    match b {
                        b'[' => member.literal = trim(&member.text).ends_with(b"@"),
                        b']' => member.literal = false,
                        _ => {}
                    }
                    member.text.push(b);
                    member.all.push(b);
                }
            }
        }
    }
    seen.malformed |= in_angle;
    member.judge(seen);
}

impl Member {
    fn judge(self, seen: &mut Seen) {
        let hidden = decoded(&self.all, seen);
        seen.ats += hidden;
        let text = trim(&self.text);
        let (address, bracketed) = match &self.angle {
            Some(a) => (trim(a), true),
            None => (text, false),
        };
        // An encoded word has no place in an address, but some readers decode it there too.
        let encoded = decoded(address, seen);
        if bracketed {
            seen.ats += encoded;
        }
        let n = ats(address) + encoded;
        // Only as an address's local part, `"a@b"@c`, may quotes hold one without brackets.
        let beside = !bracketed && self.quoted_ats + hidden > 0 && !address.starts_with(b"\"@");
        if n > 1 || n == 1 && beside {
            seen.unclear = true;
        } else if n == 0 || self.group {
            if bracketed {
                seen.no_address = true;
            } else {
                seen.shown |= ats(&self.all) + hidden > 0;
            }
        } else if let Some(at) = address.iter().position(|b| *b == b'@') {
            let domain = trim(&address[at + 1..]);
            if domain.is_empty() {
                seen.no_domain += 1;
            } else {
                seen.domains
                    .insert(String::from_utf8_lossy(domain).to_lowercase());
            }
        } else {
            // Only something that looks like an `@`.
            seen.shown = true;
        }
    }
}

/// Where the quoted string or comment that opened before `from` ends, and whether it does.
fn skip(value: &[u8], from: usize, open: u8) -> (usize, bool) {
    let mut depth = 1usize;
    let mut i = from;
    while let Some(&b) = value.get(i) {
        match b {
            b'\\' => i += 1,
            b'"' if open == b'"' => return (i, true),
            b'(' if open == b'(' => depth += 1,
            b')' if open == b'(' => {
                depth -= 1;
                if depth == 0 {
                    return (i, true);
                }
            }
            _ => {}
        }
        i += 1;
    }
    (value.len(), false)
}

/// Any control character but a tab, and a line break that folds nothing.
fn has_controls(value: &[u8]) -> bool {
    value.iter().enumerate().any(|(i, b)| match b {
        b'\t' => false,
        b'\r' => value.get(i + 1) != Some(&b'\n'),
        b'\n' => !matches!(value.get(i + 1), Some(b' ' | b'\t')),
        b => *b < b' ' || *b == 0x7f,
    })
}

/// How often `@`, or its fullwidth or small form in UTF-8, is in `b`.
fn ats(b: &[u8]) -> usize {
    let like =
        |i: usize| b[i..].starts_with(b"\xef\xbc\xa0") || b[i..].starts_with(b"\xef\xb9\xab");
    (0..b.len()).filter(|&i| b[i] == b'@' || like(i)).count()
}

fn trim(b: &[u8]) -> &[u8] {
    b.trim_ascii()
}

/// How many `@` the encoded words in `text` (RFC 2047) decode to, read as one since a character may
/// be split between two of them.
fn decoded(text: &[u8], seen: &mut Seen) -> usize {
    use base64::Engine as _;
    const LENIENT: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    let mut out = Vec::new();
    let mut wide = Vec::new();
    let mut hidden = 0;
    let mut rest = text;
    while let Some(start) = find(rest, b"=?") {
        rest = &rest[start + 2..];
        let Some(charset_end) = rest.iter().position(|b| *b == b'?') else {
            break;
        };
        let (charset, tail) = rest.split_at(charset_end);
        let (Some(encoding), Some(b'?')) = (tail.get(1), tail.get(2)) else {
            continue;
        };
        let body = &tail[3..];
        let Some(end) = find(body, b"?=") else {
            break;
        };
        rest = &body[end + 2..];
        let body = &body[..end];
        let bytes = match encoding {
            b'q' | b'Q' => unquoted(body),
            b'b' | b'B' => {
                let mut word: Vec<u8> = body.to_vec();
                word.retain(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'));
                LENIENT.decode(word).unwrap_or_else(|_| b"@".to_vec())
            }
            _ => continue,
        };
        let charset = String::from_utf8_lossy(charset).to_ascii_lowercase();
        let charset = charset.split('*').next().unwrap_or_default();
        if ["utf-8", "utf8", "us-ascii", "ascii"].contains(&charset)
            || charset.starts_with("iso-8859-")
            || charset.starts_with("windows-125")
            || charset.starts_with("koi8-")
        {
            out.extend_from_slice(&bytes);
            continue;
        }
        if WIDE_CHARSETS.contains(&charset) {
            wide.extend(if charset == "iso-2022-jp" {
                eight_bit(&bytes)
            } else {
                bytes
            });
            continue;
        }
        // Others may write an `@` in more ways than this knows, or use its byte in another character.
        seen.unknown_charset = true;
        let plain = bytes.iter().all(|b| b.is_ascii() && *b != 0x1b);
        hidden += usize::from(charset.contains("utf-7") || plain && bytes.contains(&b'@'));
    }
    // Its byte may also be half of another character here. Then a name is refused for nothing, which
    // is rare; the other way round would show an address.
    let in_wide = wide.contains(&b'@') || wide.windows(2).any(|w| WIDE_ATS.contains(&[w[0], w[1]]));
    hidden + ats(&out) + usize::from(in_wide)
}

/// Charsets with characters of two bytes and more, whose every `@` is that byte or in [`WIDE_ATS`].
const WIDE_CHARSETS: &[&str] = &[
    "gb2312",
    "gbk",
    "gb18030",
    "big5",
    "big5-hkscs",
    "euc-kr",
    "ks_c_5601-1987",
    "euc-jp",
    "iso-2022-jp",
    "shift_jis",
];

/// The fullwidth and the small `@` in them: GB and EUC-KR, GB, Big5, Big5, EUC-JP, Shift JIS.
const WIDE_ATS: &[[u8; 2]] = &[
    [0xa3, 0xc0],
    [0xa9, 0x88],
    [0xa2, 0x49],
    [0xa2, 0x4e],
    [0xa1, 0xf7],
    [0x81, 0x97],
];

/// ISO-2022-JP as EUC-JP: without its escapes, and with the high bit on what they make Japanese.
fn eight_bit(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut high = 0;
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == 0x1b && i + 2 < bytes.len() {
            high = if bytes[i + 1] == b'$' { 0x80 } else { 0 };
            i += 3;
        } else {
            out.push(b | high);
            i += 1;
        }
    }
    out
}

/// `Q` encoding.
fn unquoted(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while let Some(&b) = body.get(i) {
        let hex = (b == b'=')
            .then(|| body.get(i + 1..i + 3))
            .flatten()
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u8::from_str_radix(h, 16).ok());
        out.push(hex.unwrap_or(b));
        i += if hex.is_some() { 3 } else { 1 };
    }
    out
}

fn find(b: &[u8], what: &[u8]) -> Option<usize> {
    b.windows(what.len()).position(|w| w == what)
}
