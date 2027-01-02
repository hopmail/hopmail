//! How much of a message is read. Real mail stays far below these. Past one, the answer is
//! [`Partly`](hopmail_model::Outcome::Partly) with [`Limit`](hopmail_model::Problem::Limit), unless
//! it says otherwise here.

/// Bytes in a message. Of a larger one only the header is read, and the whole of it is given as one
/// attachment.
///
/// Also bytes in a body to decode. A longer one is cut there and reported as an
/// [encoding problem](hopmail_model::Decoded::encoding_problem).
pub const MAX_MESSAGE: usize = 128 << 20;

/// Bytes in one header section, of the message or of a part. Fields that end past it are left out.
///
/// A field's raw value given by itself is cut there, which isn't reported.
pub const MAX_HEADER: usize = 512 << 10;

/// Header fields, in all parts together.
pub const MAX_FIELDS: usize = 10_000;

/// Addresses, ids and parameters in header fields, in all parts together. It's looked at before
/// each header section, so the one that passes it is still read.
pub const MAX_VALUES: usize = 100_000;

/// Parts, those that contain others included. What follows belongs to the last one.
pub const MAX_PARTS: usize = 1_000;

/// How deep parts are nested, the message itself being the first level. What's deeper is one part,
/// unopened.
///
/// The tree of parts is walked and serialised by recursion, here and by whoever gets it. This stays
/// below what JSON and CBOR readers accept.
pub const MAX_DEPTH: usize = 32;

/// Ids in one `References`, `In-Reply-To` or `Message-ID`. Of more, the first and the last ones
/// stay: where the thread began, and what this answers.
pub const MAX_IDS: usize = 1_000;

/// Bytes of decoded text taken from a message's parts for searching, before HTML is turned into
/// text.
pub const MAX_TEXT: usize = 4 << 20;

/// Words for searching, in one message.
pub const MAX_WORDS: usize = 1_000_000;

/// Characters in a word. A longer one is cut, in a message as in a query, so it's still found; this
/// isn't reported.
pub const MAX_WORD: usize = 64;

/// Characters in a preview, which is JMAP's limit (RFC 8621 section 4.1.4). Cutting there is normal
/// and isn't reported.
pub const MAX_PREVIEW: usize = 256;
