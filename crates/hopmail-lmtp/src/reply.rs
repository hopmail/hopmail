//! What the front end answers. No text says more than the code does, or quotes the peer (INB.4).

use hopmail_model::Error;

/// An answer with its enhanced status code (RFC 3463).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reply(pub u16, pub &'static str, pub &'static str);

impl Reply {
    pub const OK: Self = Self(250, "2.0.0", "OK");
    pub const SENDER: Self = Self(250, "2.1.0", "Sender OK");
    pub const RECIPIENT: Self = Self(250, "2.1.5", "Recipient OK");
    pub const STORED: Self = Self(250, "2.0.0", "Stored");
    pub const BYE: Self = Self(221, "2.0.0", "Bye");
    pub const CANNOT_VERIFY: Self = Self(252, "2.5.0", "Cannot verify");

    pub const UNKNOWN_PEER: Self = Self(421, "4.7.0", "Your certificate isn't known here");
    pub const STOPPING: Self = Self(421, "4.3.2", "Shutting down, try again later");
    pub const IDLE: Self = Self(421, "4.4.2", "Nothing heard for too long, closing");
    pub const TOO_LONG: Self = Self(421, "4.4.2", "This took too long, closing");
    pub const TOO_MANY_ERRORS: Self = Self(421, "4.7.0", "Too many errors, closing");

    pub const TRY_LATER: Self = Self(451, "4.3.0", "Temporary problem, try again later");
    pub const NO_MEMORY: Self = Self(452, "4.3.1", "Too much mail at once, try again later");
    pub const NO_SPACE: Self = Self(452, "4.3.1", "Insufficient storage, try again later");
    pub const TOO_MANY_RECIPIENTS: Self = Self(452, "4.5.3", "Too many recipients");

    pub const UNKNOWN_COMMAND: Self = Self(500, "5.5.1", "Command unrecognized");
    pub const NOT_SMTP: Self = Self(500, "5.5.1", "This is LMTP: say LHLO");
    pub const BARE_COMMAND: Self = Self(500, "5.5.2", "Bare CR or LF; end lines with CRLF");
    pub const LINE_TOO_LONG: Self = Self(500, "5.5.6", "Line too long");
    pub const SYNTAX: Self = Self(501, "5.5.2", "Syntax error");
    pub const PARAMETER: Self = Self(501, "5.5.4", "Invalid parameter");
    pub const BAD_SENDER: Self = Self(501, "5.1.7", "Bad sender address syntax");
    pub const BAD_RECIPIENT: Self = Self(501, "5.1.3", "Bad recipient address syntax");
    pub const NOT_OFFERED: Self = Self(502, "5.5.1", "Command not offered");
    pub const NO_LHLO: Self = Self(503, "5.5.1", "Send LHLO first");
    pub const NESTED_MAIL: Self = Self(503, "5.5.1", "Nested MAIL command");
    pub const NO_MAIL: Self = Self(503, "5.5.1", "Need MAIL first");
    pub const NO_RECIPIENTS: Self = Self(503, "5.5.1", "No valid recipients");
    pub const UNKNOWN_PARAMETER: Self = Self(555, "5.5.4", "Unsupported parameter");

    pub const NO_SUCH_RECIPIENT: Self = Self(550, "5.1.1", "Recipient address rejected");
    pub const BARE_MESSAGE: Self = Self(550, "5.6.0", "Bare CR or LF in message");
    pub const ONLY_REPORTS: Self = Self(550, "5.7.1", "Only delivery reports are taken from you");
    pub const TOO_BIG: Self = Self(552, "5.3.4", "Message too big");
    pub const REFUSED: Self = Self(554, "5.3.0", "Can't be delivered");

    /// Writes it as a line.
    pub fn write(self, out: &mut Vec<u8>) {
        let Self(code, status, text) = self;
        out.extend_from_slice(format!("{code} {status} {text}\r\n").as_bytes());
    }
}

/// What a store's error is to the peer: `4xx` if the same may work later, and `5xx` if not (INB.2).
impl From<&Error> for Reply {
    fn from(error: &Error) -> Self {
        match error {
            Error::UnknownRecipient => Self::NO_SUCH_RECIPIENT,
            Error::TooLarge { .. } => Self::TOO_BIG,
            Error::Full => Self::NO_SPACE,
            e if e.is_temporary() => Self::TRY_LATER,
            _ => Self::REFUSED,
        }
    }
}
