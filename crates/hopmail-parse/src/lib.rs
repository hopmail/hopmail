//! The one place that reads what's inside a message: hostile bytes in, facts out, within limits.
//!
//! [`MessageReader`] is the real [`Parser`]. It opens no file, makes no connection and remembers
//! nothing between calls, so the process around it can be confined (ARC.12, ARC.14). It doesn't
//! panic on any input; what it can't read, it says so about (FLO.4).
//!
//! `mail-parser` finds the parts and reads the header fields, without recursion and with the limits
//! given here. This crate maps what it found to the model, and adds what it doesn't have: part
//! numbers, line counts, a better guess at a missing character set, search words and the facts a
//! delivery needs.

mod fields;
pub mod limits;
mod message;
mod text;
mod words;

use std::sync::Arc;

use async_trait::async_trait;
use hopmail_model::{
    ByteRange, Decoded, HeaderForm, HeaderValue, Parsed, Parser, Parsers, Part, Plaintext,
};
use mail_parser::MessageParser;

/// Reads messages, within [`limits`].
#[derive(Clone, Debug)]
pub struct MessageReader(MessageParser);

impl MessageReader {
    /// A reader. It's cheap, and one is like another.
    pub fn new() -> Self {
        let parser = MessageParser::new()
            .max_depth(limits::MAX_DEPTH)
            .max_parts(limits::MAX_PARTS)
            .max_headers(limits::MAX_FIELDS)
            .max_header_size(limits::MAX_HEADER)
            .max_header_values(limits::MAX_VALUES)
            // What's inside an encoded message has no place in the bytes that a range could name.
            .max_encoded_nesting(0);
        Self(parser)
    }
}

impl Default for MessageReader {
    fn default() -> Self {
        Self::new()
    }
}

impl Parsers for MessageReader {
    fn parser(&self) -> Arc<dyn Parser> {
        Arc::new(Self::new())
    }
}

#[async_trait]
impl Parser for MessageReader {
    async fn parse(&self, message: Plaintext) -> Parsed {
        message::read(&self.0, &message, limits::MAX_MESSAGE)
    }

    async fn decode(&self, part: &Part, body: Plaintext) -> Decoded {
        text::decode(part, &body, limits::MAX_MESSAGE)
    }

    async fn header(&self, form: HeaderForm, raw: Plaintext) -> HeaderValue {
        let within = ByteRange::WHOLE.within(raw.len().min(limits::MAX_HEADER));
        fields::read(form, &raw[within])
    }

    async fn words(&self, text: &str) -> Vec<String> {
        words::split(text, limits::MAX_WORDS).0
    }
}
