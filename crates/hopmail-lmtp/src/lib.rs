//! The LMTP front end: mail arrives from an edge whose certificate the server knows, and is answered
//! once it's stored.
//!
//! [`Lmtp`] serves one connection at a time from a stream that is already inside TLS. It knows the
//! store only through [`Delivery`] and [`EdgeChecks`], and a message's content only through a
//! [`Parser`](hopmail_model::Parser) that has seen no other message.
//!
//! What a peer may do depends on the name in its certificate ([`Role`]). What a message says about
//! itself counts for nothing, except for what the peer put on top of it: its own
//! `Authentication-Results` once its deployment check has passed, and the drain's junk mark.

mod body;
mod judge;
mod reply;
mod results;
mod session;

use std::sync::Arc;
use std::time::Duration;

use hopmail_model::{Delivery, EdgeChecks, Parsers};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Semaphore, watch};

pub use judge::{CHECK_HEADER, JUNK_HEADER, check_message};

/// Who may deliver, by the name in its certificate (INB.20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    /// A DNS name. An edge also writes its `Authentication-Results` under it (INB.22).
    pub name: String,
    /// What it may do.
    pub role: Role,
}

/// What a peer may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Deliver mail, and have its results believed once its check has passed (INB.30).
    Edge,
    /// The same, and mark mail as junk (INB.31).
    Drain,
    /// Deliver delivery reports, and nothing else (INB.32).
    Mta,
}

/// What the front end is told.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Settings {
    /// What it calls itself.
    pub hostname: String,
    /// The domains with accounts here. `<postmaster>` alone means the first one's.
    pub domains: Vec<String>,
    /// Who may deliver.
    pub peers: Vec<Peer>,
    /// The largest message taken, in bytes.
    pub max_message: u64,
    /// The most recipients of one message.
    pub max_recipients: usize,
    /// How many bytes of messages all connections hold at once. One more waits at its edge, which
    /// is told to try later. Never less than one message of the largest size needs while it grows:
    /// twice that size.
    pub max_memory: u64,
    /// How long a peer may say nothing, or not take an answer.
    pub idle: Duration,
    /// How long one message may take to arrive.
    pub message_time: Duration,
    /// How long a connection is kept. It ends between two messages, not inside one.
    pub session_time: Duration,
}

impl Settings {
    /// Settings with the usual limits. RFC 5321 section 4.5.3 asks for 100 recipients and five
    /// minutes of patience at least.
    pub fn new(hostname: impl Into<String>, peers: Vec<Peer>, max_message: u64) -> Self {
        Self {
            hostname: hostname.into(),
            domains: Vec::new(),
            peers,
            max_message,
            max_recipients: 1000,
            max_memory: max_message.saturating_mul(4),
            idle: Duration::from_mins(5),
            message_time: Duration::from_mins(15),
            session_time: Duration::from_hours(1),
        }
    }
}

/// The front end. One serves every connection.
pub struct Lmtp {
    settings: Settings,
    delivery: Arc<dyn Delivery>,
    checks: Arc<dyn EdgeChecks>,
    parsers: Arc<dyn Parsers>,
    /// What's left of [`Settings::max_memory`].
    memory: Arc<Semaphore>,
}

impl Lmtp {
    /// A front end that delivers to `delivery`, and reads messages with `parsers`.
    pub fn new(
        settings: Settings,
        delivery: Arc<dyn Delivery>,
        checks: Arc<dyn EdgeChecks>,
        parsers: Arc<dyn Parsers>,
    ) -> Self {
        let memory = body::memory(settings.max_memory, settings.max_message);
        Self {
            settings,
            delivery,
            checks,
            parsers,
            memory,
        }
    }

    /// Serves one connection until it's over. `names` are those in the peer's certificate, which
    /// whoever ended the TLS has verified. Once `stop` is true the connection ends after the message
    /// in hand.
    ///
    /// Dropping the future is safe: what wasn't answered is delivered again (FLO.3).
    pub async fn serve<S>(&self, stream: S, names: &[String], stop: watch::Receiver<bool>)
    where
        S: AsyncRead + AsyncWrite + Send + Unpin,
    {
        session::serve(self, stream, self.known(names), stop).await;
    }

    /// The one peer these names are of. A certificate with the names of two could be either.
    fn known(&self, names: &[String]) -> Option<&Peer> {
        let named = |peer: &&Peer| names.iter().any(|n| n.eq_ignore_ascii_case(&peer.name));
        let mut known = self.settings.peers.iter().filter(named);
        known.next().filter(|_| known.next().is_none())
    }
}
