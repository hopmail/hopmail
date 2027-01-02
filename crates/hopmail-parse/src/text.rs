//! Decoding bodies.

use std::borrow::Cow;

use hopmail_model::{Decoded, Encoding, Part, Plaintext};
use mail_parser::{Charset, html_to_text};

/// Decodes `body` as `part` says it's encoded. What's past `max` bytes of it is left out, and
/// called an encoding problem: the model has no other way to say that this isn't all.
pub(crate) fn decode(part: &Part, body: &[u8], max: usize) -> Decoded {
    let within = &body[..body.len().min(max)];
    let (bytes, broken) = transfer(&part.encoding).decode_checked(within);
    let unknown = matches!(part.encoding, Encoding::Other(_));
    let (content, charset_problem) = if part.media_type == "text" {
        let label = part.parameters.iter().find(|(name, _)| name == "charset");
        let (text, problem) = to_utf8(&bytes, label.map(|(_, label)| label.as_str()));
        (text.into_owned().into_bytes(), problem)
    } else {
        (bytes.into_owned(), false)
    };
    Decoded {
        content: Plaintext::from(content),
        encoding_problem: broken || unknown || within.len() < body.len(),
        charset_problem,
    }
}

/// Reads `Content-Transfer-Encoding`.
pub(crate) fn encoding(value: &str) -> Encoding {
    let name = value.split('(').next().unwrap_or_default();
    match name.trim().to_ascii_lowercase().as_str() {
        "" | "7bit" => Encoding::SevenBit,
        "8bit" => Encoding::EightBit,
        "binary" => Encoding::Binary,
        "base64" => Encoding::Base64,
        "quoted-printable" => Encoding::QuotedPrintable,
        other => Encoding::Other(other.to_owned()),
    }
}

/// How `mail-parser` undoes an encoding. One nobody knows is left as it is.
pub(crate) fn transfer(encoding: &Encoding) -> mail_parser::Encoding {
    match encoding {
        Encoding::Base64 => mail_parser::Encoding::Base64,
        Encoding::QuotedPrintable => mail_parser::Encoding::QuotedPrintable,
        _ => mail_parser::Encoding::None,
    }
}

/// The text of `bytes`, and whether any of it is a guess. Without a character set that can be
/// right, it's UTF-8 if it could be, and otherwise what Western programs write.
fn to_utf8<'x>(bytes: &'x [u8], label: Option<&str>) -> (Cow<'x, str>, bool) {
    let label = label.map(str::trim).filter(|label| !label.is_empty());
    let is_ascii = label.is_none_or(|label| {
        label.eq_ignore_ascii_case("us-ascii") || label.eq_ignore_ascii_case("ascii")
    });
    let known = label.and_then(|label| Charset::from_label(label.as_bytes()));
    if let Some(charset) = known
        && !is_ascii
    {
        return charset.decode_checked(bytes);
    }
    let guessed = !is_ascii || !bytes.is_ascii();
    let charset = match std::str::from_utf8(bytes) {
        Ok(_) => Charset::Utf8,
        // Cut within a character, it's UTF-8 all the same, if it had any before that.
        Err(e) if e.error_len().is_none() && !bytes[..e.valid_up_to()].is_ascii() => Charset::Utf8,
        Err(_) => Charset::Windows1252,
    };
    (charset.decode(bytes), guessed)
}

/// Text for searching: at most `room` bytes of it, from before HTML is turned into text. Gives how
/// many were used, and whether that was all.
pub(crate) fn readable(
    body: &[u8],
    encoding: &Encoding,
    charset: Option<&str>,
    is_html: bool,
    room: usize,
) -> (String, usize, bool) {
    // Few encodings need even six bytes for one of text, so what this leaves out is past `room`. If
    // one does need more, the answer still says that this wasn't all.
    let enough = &body[..body.len().min(room.saturating_add(1).saturating_mul(8))];
    let (bytes, _) = transfer(encoding).decode_checked(enough);
    let (text, _) = to_utf8(&bytes, charset);
    let cut = &text[..text.floor_char_boundary(room)];
    let whole = cut.len() == text.len() && enough.len() == body.len();
    let readable = if is_html {
        html_to_text(cut)
    } else {
        cut.to_owned()
    };
    (readable, cut.len(), whole)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real limit would take a body too large for a quick test.
    #[test]
    fn cuts_a_body_that_is_too_large() {
        let part = |encoding| Part {
            media_type: "application".into(),
            encoding,
            ..Part::default()
        };
        for (encoding, body, all, max, cut) in [
            (Encoding::Binary, "abcd", "abcd", 3, "abc"),
            (Encoding::Base64, "YWJjZGVm", "abcdef", 4, "abc"),
        ] {
            let part = part(encoding);
            let whole = decode(&part, body.as_bytes(), body.len());
            assert_eq!(&*whole.content, all.as_bytes());
            assert!(!whole.encoding_problem);

            let short = decode(&part, body.as_bytes(), max);
            assert_eq!(&*short.content, cut.as_bytes());
            assert!(short.encoding_problem);
        }
    }
}
