//! The IMAP front end, written against the store contract: `IMAP4rev1` and `IMAP4rev2` (DEC.33),
//! with the extensions `docs/mail/access.md` marks as must.
//!
//! [`Imap`] serves one connection at a time from a stream that is already inside TLS. It knows the
//! store only through [`SignIn`] and the [`Session`](hopmail_model::Session) that gives, and a
//! message's structure only through a [`Parser`](hopmail_model::Parser) that belongs to one
//! session. Nothing outlives a connection (ARC.17).
//!
//! A client speaks rev1 until it enables rev2. What differs: mailbox names are in UTF-8 instead of
//! modified UTF-7, a search is always answered with `ESEARCH`, and `\Recent` is never mentioned.
//!
//! What a client asks for is counted before it's read, copied or looked up. Lists from the store
//! come page by page, and a message goes to the client piece by piece.
//!
//! | Module | |
//! | --- | --- |
//! | `conn` | Lines, literals and time limits |
//! | `command` | Commands, as `imap-codec` reads them |
//! | `grammar` | The grammar it lacks |
//! | `session` | The conversation, and sign-in |
//! | `mailboxes`, `names` | Mailboxes and how they're written |
//! | `view` | The selected mailbox as the client knows it |
//! | `fetch`, `structure` | Reading messages |
//! | `search` | Finding them |
//! | `change` | Changing them |

mod change;
mod command;
mod conn;
mod fetch;
mod grammar;
mod mailboxes;
mod names;
mod reply;
mod search;
mod session;
mod structure;
mod view;

use std::sync::Arc;
use std::time::Duration;

use hopmail_model::{Client, Parsers, SignIn};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, watch};

/// What the front end is told.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Settings {
    /// What it calls itself.
    pub hostname: String,
    /// The largest message taken, in bytes.
    pub max_message: u64,
    /// The longest command, in bytes, with every literal in it but a message. Before sign-in it's
    /// never more than 8192.
    pub max_command: usize,
    /// How many bytes of whole messages all connections hold at once: those being added, and those
    /// whose structure is being read. Whoever needs more waits. Never less than reading one message
    /// of the largest size needs: twice that size.
    pub max_memory: u64,
    /// The most messages in a mailbox that's selected. Each takes 20 bytes for every connection
    /// that has selected it.
    pub max_selected: usize,
    /// How long a client may say nothing. RFC 9051 section 5.4 asks for at least 30 minutes.
    pub idle: Duration,
    /// How long it may take to sign in.
    pub sign_in_time: Duration,
    /// How long it may take to send one command, once begun, and how long to take an answer.
    pub patience: Duration,
    /// How long it may take to send one message.
    pub message_time: Duration,
    /// How often an idle client is told that the connection is still there.
    pub keep_alive: Duration,
}

impl Settings {
    /// Settings with the usual limits.
    pub fn new(hostname: impl Into<String>, max_message: u64) -> Self {
        Self {
            hostname: hostname.into(),
            max_message,
            max_command: 64 << 10,
            max_memory: max_message.saturating_mul(4),
            max_selected: 2_000_000,
            idle: Duration::from_mins(31),
            sign_in_time: Duration::from_mins(2),
            patience: Duration::from_mins(5),
            message_time: Duration::from_mins(30),
            keep_alive: Duration::from_mins(2),
        }
    }
}

/// The front end. One serves every connection.
pub struct Imap {
    settings: Settings,
    sign_in: Arc<dyn SignIn>,
    parsers: Arc<dyn Parsers>,
    /// What's left of [`Settings::max_memory`], in units of 1024 bytes.
    memory: Semaphore,
}

/// `bytes` in the units that [`Imap::memory`] counts, and at least one.
fn kib(bytes: u64) -> u32 {
    u32::try_from(bytes.div_ceil(1 << 10).max(1)).unwrap_or(u32::MAX)
}

impl Imap {
    /// A front end for who can sign in with `sign_in`, which has `parsers` read messages.
    pub fn new(settings: Settings, sign_in: Arc<dyn SignIn>, parsers: Arc<dyn Parsers>) -> Self {
        let least = settings.max_message.saturating_mul(2);
        let memory = Semaphore::new(kib(settings.max_memory.max(least)) as usize);
        Self {
            settings,
            sign_in,
            parsers,
            memory,
        }
    }

    /// Serves one connection until it's over. Once `stop` is true it ends after the command in
    /// hand.
    ///
    /// Dropping the future is safe: a change is made whole or not at all (FLO.6).
    pub async fn serve<S>(&self, stream: S, client: &Client, stop: watch::Receiver<bool>)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin,
    {
        session::serve(self, stream, client, stop).await;
    }
}
