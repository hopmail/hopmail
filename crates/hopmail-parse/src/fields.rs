//! Reading header fields.

use hopmail_model::{
    AddressGroup, AuthResults, EmailAddress, Facts, HeaderForm, HeaderValue, SentDate, Time,
};
use mail_parser::{HeaderForm as Form, HeaderValue as Value, Headers};
use unicode_normalization::UnicodeNormalization as _;

use crate::limits::MAX_IDS;

/// Reads a field's raw value as `form`.
pub(crate) fn read(form: HeaderForm, raw: &[u8]) -> HeaderValue {
    match form {
        HeaderForm::Text => HeaderValue::Text(text(Form::Text.parse(raw).value())),
        HeaderForm::Addresses => {
            HeaderValue::Addresses(addresses(Form::Addresses.parse(raw).value()))
        }
        HeaderForm::MessageIds => {
            let (ids, _) = ids(Form::MessageIds.parse(raw).value(), raw);
            HeaderValue::MessageIds(Some(ids).filter(|ids| !ids.is_empty()))
        }
        HeaderForm::Date => HeaderValue::Date(date(Form::Date.parse(raw).value())),
        HeaderForm::Urls => {
            // Without brackets it isn't what RFC 2369 calls a list of URLs.
            let urls = if raw.contains(&b'<') {
                ids(Form::MessageIds.parse(raw).value(), raw).0
            } else {
                Vec::new()
            };
            HeaderValue::Urls(Some(urls).filter(|urls| !urls.is_empty()))
        }
    }
}

/// As JMAP's Text form has it (RFC 8621 section 4.1.2.2): composed, and without the control
/// characters an encoded word can smuggle in.
pub(crate) fn clean(text: &str) -> String {
    let composed: String = text
        .nfc()
        .filter(|c| *c == '\t' || !c.is_control())
        .collect();
    composed.trim().to_owned()
}

pub(crate) fn text(value: Value<'_>) -> String {
    clean(value.as_text().unwrap_or_default())
}

pub(crate) fn addresses(value: Value<'_>) -> Vec<AddressGroup> {
    let some = |text: Option<&str>| text.map(clean).filter(|text| !text.is_empty());
    let Some(list) = value.as_address() else {
        return Vec::new();
    };
    list.groups()
        .map(|(name, members)| AddressGroup {
            // A group without a name is still one.
            name: name.map(clean),
            addresses: members
                .map(|one| EmailAddress {
                    name: some(one.name()),
                    address: some(one.address()).unwrap_or_default(),
                })
                .filter(|one| one.name.is_some() || !one.address.is_empty())
                .collect(),
        })
        .filter(|group| group.name.is_some() || !group.addresses.is_empty())
        .collect()
}

/// What's in angle brackets, and whether that was all. Without brackets, a single word is taken for
/// an id, since some programs leave them out.
pub(crate) fn ids(value: Value<'_>, raw: &[u8]) -> (Vec<String>, bool) {
    let has_brackets = raw.contains(&b'<');
    let mut ids: Vec<String> = value
        .as_text_list()
        .into_iter()
        .flat_map(|list| list.iter())
        .filter(|id| has_brackets || !id.contains(char::is_whitespace))
        .map(|id| {
            let visible = |c: &char| !c.is_whitespace() && !c.is_control();
            id.chars().filter(visible).collect()
        })
        .filter(|id: &String| !id.is_empty())
        .collect();
    let whole = ids.len() <= MAX_IDS;
    if !whole {
        ids.drain(1..=ids.len() - MAX_IDS);
    }
    (ids, whole)
}

pub(crate) fn date(value: Value<'_>) -> Option<SentDate> {
    let date = value
        .as_datetime()
        .filter(mail_parser::DateTime::is_valid)?;
    let east = i16::from(date.tz_hour) * 60 + i16::from(date.tz_minute);
    Some(SentDate {
        at: Time(date.to_timestamp() * 1000),
        offset_minutes: if date.tz_before_gmt { -east } else { east },
    })
}

/// Everything in [`Facts`] but whether it's a delivery report. Of several fields, the topmost
/// counts: whatever is below came with the message (INB.22).
pub(crate) fn facts(headers: Headers<'_>) -> Facts {
    let topmost = |name: &'static str| {
        let header = headers.all(name).next()?;
        Some(unfold(header.raw_value()))
    };
    Facts {
        results: topmost("Authentication-Results").and_then(|value| auth_results(&value)),
        hopmail_id: topmost("X-Hopmail-Id").filter(|id| !id.is_empty()),
        queue_id: topmost("Received").and_then(|value| queue_id(&value)),
        delivery_report: false,
    }
}

fn unfold(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    text.replace(['\r', '\n'], "").trim().to_owned()
}

/// RFC 8601 section 2.2: a name, maybe a version, and the results after a semicolon.
fn auth_results(value: &str) -> Option<AuthResults> {
    let mut tokens = Tokens(value);
    let Some(Token::Word(server)) = tokens.next() else {
        return None;
    };
    tokens.find(|token| matches!(token, Token::Semicolon));
    Some(AuthResults {
        server: server.trim_matches('"').to_owned(),
        results: tokens.0.trim().to_owned(),
    })
}

/// RFC 5321 section 4.4: pairs of a keyword and its value, up to the semicolon before the date.
/// Going by pairs, a host that calls itself `id` doesn't get to name the queue id.
fn queue_id(value: &str) -> Option<String> {
    let mut tokens = Tokens(value).map_while(|token| match token {
        Token::Word(word) => Some(word),
        Token::Semicolon => None,
    });
    while let Some(word) = tokens.next() {
        let is = |keyword: &&str| word.eq_ignore_ascii_case(keyword);
        if is(&"id") {
            return tokens.next().map(str::to_owned);
        }
        if ["from", "by", "via", "with", "for"].iter().any(is) {
            tokens.next();
        }
    }
    None
}

enum Token<'a> {
    Word(&'a str),
    Semicolon,
}

/// The words and semicolons of a structured field, without comments. A quoted string is part of the
/// word it's in.
struct Tokens<'a>(&'a str);

impl<'a> Iterator for Tokens<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Token<'a>> {
        self.skip_blanks();
        if let Some(rest) = self.0.strip_prefix(';') {
            self.0 = rest;
            return Some(Token::Semicolon);
        }
        let (mut quoted, mut escaped) = (false, false);
        let end = self.0.find(|c: char| {
            if escaped {
                escaped = false;
                return false;
            }
            match c {
                '\\' if quoted => escaped = true,
                '"' => quoted = !quoted,
                ';' | '(' => return !quoted,
                c => return !quoted && c.is_whitespace(),
            }
            false
        });
        let (word, rest) = self.0.split_at(end.unwrap_or(self.0.len()));
        self.0 = rest;
        (!word.is_empty()).then_some(Token::Word(word))
    }
}

impl Tokens<'_> {
    /// Skips white space and comments, which can be nested. One that isn't closed goes on to the
    /// end.
    fn skip_blanks(&mut self) {
        let (mut depth, mut escaped) = (0_usize, false);
        let end = self.0.find(|c: char| {
            if escaped {
                escaped = false;
                return false;
            }
            match c {
                '\\' if depth > 0 => escaped = true,
                '(' => depth += 1,
                ')' if depth > 0 => depth -= 1,
                c => return depth == 0 && !c.is_whitespace(),
            }
            false
        });
        self.0 = &self.0[end.unwrap_or(self.0.len())..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_who_wrote_the_results() {
        let read = |value| auth_results(value).map(|r| (r.server, r.results));
        let some = |server: &str, results: &str| Some((server.to_owned(), results.to_owned()));
        assert_eq!(
            read("mx.example; spf=pass; dmarc=pass (p=none)"),
            some("mx.example", "spf=pass; dmarc=pass (p=none)")
        );
        assert_eq!(read("mx.example 1; none"), some("mx.example", "none"));
        assert_eq!(
            read("(eve; (x)) \"mx.example\" (v;) 1 ;dkim=fail"),
            some("mx.example", "dkim=fail")
        );
        assert_eq!(read("mx.example"), some("mx.example", ""));
        assert_eq!(read("; dmarc=pass"), None);
        assert_eq!(read("(mx.example; dmarc=pass"), None);
        assert_eq!(read(""), None);
    }

    #[test]
    fn finds_the_queue_id() {
        for (value, id) in [
            (
                "from a.example (a.example [192.0.2.1]) by mx.example (Postfix) with ESMTPS id \
                 4XyZ1q2 for <b@mx.example>; Mon, 1 Jan 2024 00:00:00 +0000",
                Some("4XyZ1q2"),
            ),
            ("from id by mx.example with SMTP id real; now", Some("real")),
            (
                "from a (id fake) by mx (x \\) id fake) ID real;now",
                Some("real"),
            ),
            ("by mx for <\"x id fake\"@mx> id real", Some("real")),
            ("from a by mx; id late", None),
            ("from a by mx id", None),
            ("from a (never closed id fake", None),
            ("", None),
        ] {
            assert_eq!(queue_id(value).as_deref(), id, "{value}");
        }
    }
}
