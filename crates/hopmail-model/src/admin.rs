//! What an administrator does. Only the server's own command line reaches this, so here, and only
//! here, calls name accounts.

use std::collections::BTreeSet;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::debug::debug_shows_only;
use crate::{AccountId, Address, Protocol, Result, SecretText, Time};

// An account's name is often an address.
debug_shows_only! {
    NewAccount {}
    AccountInfo { id, suspended, created }
}

/// How far a volume is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VolumeStatus {
    /// There's none.
    Absent,
    /// Its recovery key hasn't been typed back. It can't be used (KEY.5).
    Unconfirmed,
    /// In use.
    Ready,
}

/// What typing the recovery key back came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confirmation {
    /// It's the one. The volume is [`Ready`](VolumeStatus::Ready).
    Confirmed,
    /// It isn't a recovery key: a typo. Nothing changed; type it again.
    Mistyped,
    /// It's a recovery key, but another volume's. Nothing changed.
    Wrong,
}

/// Making a volume. Until it's ready, every other trait answers
/// [`NotReady`](crate::Error::NotReady).
#[async_trait]
pub trait Volumes: Send + Sync {
    /// How far it is.
    async fn volume(&self) -> Result<VolumeStatus>;

    /// Makes the volume and its keys, and gives the recovery key in its written form, this once. An
    /// unconfirmed volume is made anew, with another key. A ready one is
    /// [`AlreadyExists`](crate::Error::AlreadyExists), and untouched.
    async fn create_volume(&self) -> Result<SecretText>;

    /// Checks the recovery key as a person typed it back (KEY.5). On a volume that's ready it only
    /// checks.
    async fn confirm_recovery_key(&self, typed: &SecretText) -> Result<Confirmation>;
}

/// An account to make.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NewAccount {
    /// What it's called, and what its owner can sign in as. No other account has the same, in any
    /// case.
    pub name: String,
    /// Its addresses, the one to show first.
    pub addresses: Vec<Address>,
}

impl NewAccount {
    /// An account called `name` with `addresses`.
    pub fn new(name: impl Into<String>, addresses: impl IntoIterator<Item = Address>) -> Self {
        Self {
            name: name.into(),
            addresses: addresses.into_iter().collect(),
        }
    }
}

/// An account, as an administrator sees it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountInfo {
    /// Its id.
    pub id: AccountId,
    /// Its name.
    pub name: String,
    /// Its addresses.
    pub addresses: Vec<Address>,
    /// Whether it's suspended.
    pub suspended: bool,
    /// When it was made.
    pub created: Time,
}

/// An app password to make.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct NewAppPassword {
    /// What its owner calls the device.
    pub name: String,
    /// What it's for: at least one (PWD.5).
    pub protocols: BTreeSet<Protocol>,
}

impl NewAppPassword {
    /// One called `name`, for `protocols`.
    pub fn new(name: impl Into<String>, protocols: impl IntoIterator<Item = Protocol>) -> Self {
        Self {
            name: name.into(),
            protocols: protocols.into_iter().collect(),
        }
    }
}

/// An app password that was just made.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NewPassword {
    /// What's kept of it.
    pub info: AppPasswordInfo,
    /// The password itself, shown this once (PWD.3).
    pub password: SecretText,
}

/// An app password, as its owner sees it (PWD.10). Never the secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPasswordInfo {
    /// Its id, the part that's safe to show.
    pub id: String,
    /// What its owner calls the device.
    pub name: String,
    /// What it's for.
    pub protocols: BTreeSet<Protocol>,
    /// When it was made.
    pub created: Time,
    /// When and from where it last signed in.
    pub last_use: Option<LastUse>,
}

/// A sign-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastUse {
    /// When.
    pub at: Time,
    /// From which network, coarsely, if it was known.
    pub network: Option<String>,
}

/// Accounts and their app passwords.
#[async_trait]
pub trait Accounts: Send + Sync {
    /// Makes an account, with a mailbox for each [`Role`](crate::Role).
    /// [`AlreadyExists`](crate::Error::AlreadyExists) if its name or an address is another's.
    async fn create_account(&self, account: &NewAccount) -> Result<AccountId>;

    /// Every account, by name.
    async fn accounts(&self) -> Result<Vec<AccountInfo>>;

    /// Gives an account exactly these addresses. Mail already delivered stays.
    async fn set_addresses(&self, account: AccountId, addresses: &[Address]) -> Result<()>;

    /// Suspends an account, or lifts that. Suspending ends every session it has and refuses new
    /// ones at once; its mail still arrives (REV.6, REV.7). Nothing else lifts it (REV.10).
    async fn set_suspended(&self, account: AccountId, suspended: bool) -> Result<()>;

    /// Makes an app password. Nobody chooses one (PWD.1).
    async fn create_app_password(
        &self,
        account: AccountId,
        password: &NewAppPassword,
    ) -> Result<NewPassword>;

    /// An account's app passwords, oldest first.
    async fn app_passwords(&self, account: AccountId) -> Result<Vec<AppPasswordInfo>>;

    /// Revokes one by its id, and ends its sessions at once (PWD.8).
    async fn revoke_app_password(&self, account: AccountId, id: &str) -> Result<()>;
}
