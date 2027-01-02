//! Mail arriving, and whether an edge's word is believed.

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::debug::debug_shows_only;
use crate::{Address, Plaintext, Result, Time};

// An edge's results name the addresses it checked.
debug_shows_only! {
    Inbound { edge, edge_id, message, tls, internationalized, junk }
    DeliveryFacts { edge, edge_id, tls, internationalized }
}

/// An inbound edge, by the name in its certificate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EdgeName(pub String);

impl fmt::Display for EdgeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A message as an edge hands it over.
#[derive(Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Inbound {
    /// Who delivers it.
    pub edge: EdgeName,
    /// The edge's stable id for it (INB.23). Without one no repeat can be recognised, and each
    /// delivery is a new message.
    pub edge_id: Option<String>,
    /// The envelope's sender. `None` is the empty one.
    pub sender: Option<Address>,
    /// The message, byte for byte.
    pub message: Plaintext,
    /// The edge's own `Authentication-Results`, if it's to be believed (INB.22, INB.25).
    pub results: Option<String>,
    /// What's known of the TLS the message came by, by name.
    pub tls: BTreeMap<String, String>,
    /// Whether it came marked as internationalized (`SMTPUTF8`).
    pub internationalized: bool,
    /// Whether it goes to Junk and not the inbox (FIL.5).
    pub junk: bool,
}

impl Inbound {
    /// `message` from `edge`, with nothing known about it.
    pub fn new(edge: EdgeName, message: impl Into<Plaintext>) -> Self {
        Self {
            edge,
            edge_id: None,
            sender: None,
            message: message.into(),
            results: None,
            tls: BTreeMap::new(),
            internationalized: false,
            junk: false,
        }
    }
}

/// A message is stored for one recipient, and will survive a crash (FLO.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivered {
    /// Whether it had been delivered before, so that nothing was stored now (FLO.3).
    pub repeated: bool,
}

/// What's kept beside a delivered message: what the edge said, and nothing the message says of
/// itself.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryFacts {
    /// Who delivered it.
    pub edge: EdgeName,
    /// The edge's id for it.
    pub edge_id: Option<String>,
    /// The envelope's sender.
    pub sender: Option<Address>,
    /// The address it was delivered to. Only this copy's: the others may be blind copies.
    pub recipient: Address,
    /// The edge's `Authentication-Results`.
    pub results: Option<String>,
    /// What was known of its TLS.
    pub tls: BTreeMap<String, String>,
    /// Whether it came marked as internationalized.
    pub internationalized: bool,
}

/// Where mail arrives. Only the LMTP front end holds this, and it learns nothing about accounts
/// from it but which addresses exist.
#[async_trait]
pub trait Delivery: Send + Sync {
    /// Whether an account has this address, suspended or not (REV.7). For refusing at `RCPT`
    /// (INB.21).
    async fn recipient_exists(&self, address: &Address) -> Result<bool>;

    /// Stores `mail` for each recipient, and answers for each, in the order given.
    ///
    /// Each one is committed on its own, so one that fails never costs another (FLO.2). `Ok` means
    /// durable (FLO.1). The same edge, edge id, recipient and message hash as an earlier delivery
    /// is a repeat, and `Ok` (FLO.3). A message that can't be parsed is stored all the same
    /// (FLO.4).
    async fn deliver(&self, mail: &Inbound, recipients: &[Address]) -> Vec<Result<Delivered>>;
}

/// What a deployment check's test message carries, so that it's recognised.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CheckToken(pub String);

/// Where an edge stands with its deployment check (INB.25). Its results count only once it
/// [`passed`](Self::passed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeCheck {
    /// None was ever started.
    #[default]
    Never,
    /// Started, and the test message hasn't come through yet.
    Waiting {
        /// Since when.
        since: Time,
    },
    /// The planted result was gone.
    Passed {
        /// When it was seen.
        at: Time,
    },
    /// The planted result came through: the edge would vouch for forgeries.
    Failed {
        /// When it was seen.
        at: Time,
    },
}

impl EdgeCheck {
    /// Whether the edge's results count.
    pub fn passed(self) -> bool {
        matches!(self, Self::Passed { .. })
    }
}

/// The deployment check of each edge: an administrator starts it, the LMTP front end sees the test
/// message arrive and completes it. The answer is durable.
#[async_trait]
pub trait EdgeChecks: Send + Sync {
    /// Starts a check. An earlier one, even if it passed, no longer counts: whoever asks for a new
    /// check has a reason to doubt the old one.
    async fn start_edge_check(&self, edge: &EdgeName) -> Result<CheckToken>;

    /// Completes the check `token` started, with whether the planted result was gone. Any other
    /// token, an old one included, is [`NotFound`](crate::Error::NotFound), and changes nothing.
    async fn complete_edge_check(
        &self,
        edge: &EdgeName,
        token: &CheckToken,
        clean: bool,
    ) -> Result<EdgeCheck>;

    /// Where the edge stands.
    async fn edge_check(&self, edge: &EdgeName) -> Result<EdgeCheck>;
}
