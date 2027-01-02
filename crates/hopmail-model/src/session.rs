//! Signing in, and what a signed-in front end may reach.

use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::debug::debug_shows_only;
use crate::{AccountId, Address, Commit, Error, Mail, Objects, Result, SecretText, State};

// What someone signs in as is often an address.
debug_shows_only! {
    Credential {}
    Profile { account }
}

/// What an app password can be for (PWD.5), and what one session serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Protocol {
    /// Reading and filing mail, by IMAP or JMAP.
    Mail,
    /// Handing over mail to send.
    Sending,
    /// Calendars, by `CalDAV` or JMAP.
    Calendars,
    /// Address books, by `CardDAV` or JMAP.
    Contacts,
}

/// What a client presents. The store checks it, not the front end (ARC.11).
#[derive(Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Credential {
    /// An app password, by `PLAIN` or HTTP Basic (PWD.11).
    AppPassword {
        /// The account's name, or one of its addresses.
        user: String,
        /// The password, as typed.
        password: SecretText,
    },
}

/// What a front end knows of the client. It's assumed to be able to lie about it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Client {
    /// The client's real address. `None` when it isn't known, as behind a proxy that isn't
    /// listed: then only the id is slowed after wrong guesses, never the network (PWD.15).
    pub network: Option<IpAddr>,
}

impl Client {
    /// A client at `network`.
    pub fn at(network: Option<IpAddr>) -> Self {
        Self { network }
    }

    /// Its network, coarse enough to show its owner and no finer (PWD.10): a /24 or a /48, about
    /// what one site has.
    pub fn coarse_network(&self) -> Option<String> {
        Some(match self.network?.to_canonical() {
            IpAddr::V4(a) => {
                let [a, b, c, _] = a.octets();
                format!("{a}.{b}.{c}.0/24")
            }
            IpAddr::V6(a) => {
                let [a, b, c, ..] = a.segments();
                format!("{a:x}:{b:x}:{c:x}::/48")
            }
        })
    }
}

/// Why a session is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Ended {
    /// Its app password was revoked.
    Revoked,
    /// Its account was suspended.
    Suspended,
    /// The store is stopping, or can't be reached any more. Signing in again may work.
    Closed,
}

/// Where a session comes from.
#[async_trait]
pub trait SignIn: Send + Sync {
    /// Checks `credential` and opens a session for the one account it belongs to and the one
    /// protocol asked for.
    ///
    /// Whatever is wrong, a mistyped password, an unknown one, one for another protocol, a name
    /// that isn't the account's or an account that's suspended, the answer is the same
    /// [`Error::Denied`]. Wrong guesses may be answered [`Error::SlowDown`]; the right secret
    /// never is (PWD.9).
    async fn sign_in(
        &self,
        credential: &Credential,
        protocol: Protocol,
        client: &Client,
    ) -> Result<Arc<dyn Session>>;
}

/// Who a session is for.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// The account. To show to clients that want one (JMAP's `accountId`); no call takes it.
    pub account: AccountId,
    /// The account's name.
    pub name: String,
    /// Its addresses, the first being the one to show.
    pub addresses: Vec<Address>,
}

/// One account, by one protocol, until it ends.
///
/// Dropping it signs out. Once it has ended, every call answers [`Error::SessionEnded`].
#[async_trait]
pub trait Session: Send + Sync {
    /// The protocol it was opened for.
    fn protocol(&self) -> Protocol;

    /// Who it's for.
    async fn profile(&self) -> Result<Profile>;

    /// Waits until the session is over, and says why (PWD.8, REV.6). Dropping the future is fine.
    async fn ended(&self) -> Ended;

    /// The account's newest state.
    ///
    /// A client that reads and is then told a state must not miss what happened in between, so ask
    /// for the state first and read after: reading changes twice is harmless.
    async fn state(&self) -> Result<State>;

    /// Waits until the account has a commit after `after`, and gives the newest. Answers at once if
    /// there is one already, so none is missed between two calls. For IDLE and push; what changed
    /// is then asked for. Dropping the future is fine.
    async fn changed(&self, after: Commit) -> Result<Commit>;

    /// The account's sealed objects, as far as this protocol may read them.
    fn objects(&self) -> &dyn Objects;

    /// The account's mail. [`Error::Unsupported`] unless this is a [`Protocol::Mail`] session.
    fn mail(&self) -> Result<&dyn Mail> {
        Err(Error::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_is_shown_coarsely() {
        let coarse = |ip: &str| {
            Client::at(Some(ip.parse().unwrap()))
                .coarse_network()
                .unwrap()
        };
        assert_eq!(coarse("192.0.2.77"), "192.0.2.0/24");
        assert_eq!(coarse("::ffff:192.0.2.77"), "192.0.2.0/24");
        assert_eq!(coarse("2001:db8:1:2::3"), "2001:db8:1::/48");
        assert_eq!(Client::default().coarse_network(), None);
    }
}
