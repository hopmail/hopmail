//! A store in memory, for tests and for building a front end before the real one is there.
//!
//! It keeps the whole contract but the durable part: nothing survives the process. Passwords and
//! the recovery key are kept as they are.

mod mail;
mod parser;
mod search;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use subtle::ConstantTimeEq as _;
use tokio::sync::watch;

pub use self::parser::FakeParser;

use self::mail::MailState;
use crate::{
    AccountId, AccountInfo, Accounts, Address, AppPasswordInfo, ByteRange, CheckToken, Client,
    Commit, Confirmation, Credential, Delivered, Delivery, DeliveryFacts, EdgeCheck, EdgeChecks,
    EdgeName, Ended, Error, Inbound, Incarnation, LastUse, Mail, MessageHash, NewAccount,
    NewAppPassword, NewPassword, ObjectId, ObjectInfo, Objects, Parser, Parsers, Password,
    Plaintext, Profile, Protocol, Result, SecretText, Session, SignIn, State, Time, VolumeStatus,
    Volumes, WriteId, Written,
};

/// The store. Clones share what's in it.
#[derive(Clone)]
pub struct MemoryStore {
    parsers: Arc<dyn Parsers>,
    world: Arc<Mutex<World>>,
}

struct World {
    status: VolumeStatus,
    recovery_key: SecretText,
    incarnation: Incarnation,
    accounts: BTreeMap<AccountId, Account>,
    edges: BTreeMap<EdgeName, (EdgeCheck, Option<CheckToken>)>,
}

struct Account {
    info: AccountInfo,
    parser: Arc<dyn Parser>,
    passwords: Vec<AppPassword>,
    commit: watch::Sender<Commit>,
    mail: MailState,
    objects: BTreeMap<ObjectId, (Protocol, Plaintext)>,
    uploads: BTreeMap<WriteId, ObjectInfo>,
    writes: BTreeMap<WriteId, Written>,
    delivered: BTreeSet<(EdgeName, String, String, MessageHash)>,
}

struct AppPassword {
    info: AppPasswordInfo,
    secret: SecretText,
    /// Tells this password's sessions that they're over.
    ended: watch::Sender<Option<Ended>>,
}

impl Account {
    fn has_address(&self, address: &Address) -> bool {
        let key = address.lookup_key();
        self.info.addresses.iter().any(|a| a.lookup_key() == key)
    }

    fn end_sessions(&mut self, why: Ended) {
        for password in &mut self.passwords {
            password.ended.send_replace(Some(why));
            // Sessions opened later, once the account is back, have their own.
            password.ended = watch::Sender::new(None);
        }
    }
}

impl World {
    fn ready(&mut self) -> Result<&mut Self> {
        match self.status {
            VolumeStatus::Ready => Ok(self),
            VolumeStatus::Absent | VolumeStatus::Unconfirmed => Err(Error::NotReady),
        }
    }

    fn account(&mut self, id: AccountId) -> Result<&mut Account> {
        self.ready()?.accounts.get_mut(&id).ok_or(Error::NotFound)
    }

    fn addresses_free(&self, addresses: &[Address], but: Option<AccountId>) -> bool {
        let mut others = self.accounts.values().filter(|a| Some(a.info.id) != but);
        !others.any(|a| addresses.iter().any(|new| a.has_address(new)))
    }
}

impl MemoryStore {
    /// An empty one, without a volume yet, that reads messages with `parsers`.
    pub fn new(parsers: Arc<dyn Parsers>) -> Self {
        Self {
            parsers,
            world: Arc::new(Mutex::new(World {
                status: VolumeStatus::Absent,
                recovery_key: "".into(),
                incarnation: Incarnation::random(),
                accounts: BTreeMap::new(),
                edges: BTreeMap::new(),
            })),
        }
    }

    /// Forgets what changed in every account up to now, as if 90 days had passed. For testing what
    /// a client with an old token is told.
    pub fn forget_changes(&self) {
        for account in self.world().accounts.values_mut() {
            account.mail.forget(*account.commit.borrow());
        }
    }

    fn world(&self) -> MutexGuard<'_, World> {
        // A test that panicked while holding it has already failed.
        self.world.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn deliver_one(&self, mail: &Inbound, recipient: &Address) -> Result<Delivered> {
        let repeat = mail.edge_id.as_ref().map(|id| {
            let hash = MessageHash::of(&mail.message);
            (mail.edge.clone(), id.clone(), recipient.lookup_key(), hash)
        });
        let known = |account: &Account| {
            repeat
                .as_ref()
                .is_some_and(|r| account.delivered.contains(r))
        };
        let (id, parser) = {
            let mut world = self.world();
            let mut accounts = world.ready()?.accounts.values();
            let account = accounts
                .find(|a| a.has_address(recipient))
                .ok_or(Error::UnknownRecipient)?;
            if known(account) {
                return Ok(Delivered { repeated: true });
            }
            (account.info.id, account.parser.clone())
        };

        let parsed = parser.parse(mail.message.clone()).await;

        let mut world = self.world();
        let account = world.account(id)?;
        if known(account) {
            return Ok(Delivered { repeated: true });
        }
        let object = ObjectId::random();
        let facts = DeliveryFacts {
            edge: mail.edge.clone(),
            edge_id: mail.edge_id.clone(),
            sender: mail.sender.clone(),
            recipient: recipient.clone(),
            results: mail.results.clone(),
            tls: mail.tls.clone(),
            internationalized: mail.internationalized,
        };
        let commit = account.commit.borrow().next();
        let size = mail.message.len() as u64;
        account
            .mail
            .deliver(commit, object, size, parsed, facts, mail.junk);
        let stored = (Protocol::Mail, mail.message.clone());
        account.objects.insert(object, stored);
        account.delivered.extend(repeat);
        account.commit.send_replace(commit);
        Ok(Delivered { repeated: false })
    }
}

#[async_trait]
impl Volumes for MemoryStore {
    async fn volume(&self) -> Result<VolumeStatus> {
        Ok(self.world().status)
    }

    async fn create_volume(&self) -> Result<SecretText> {
        let key = format!("MEMORY-{}", Incarnation::random());
        let mut world = self.world();
        if world.status == VolumeStatus::Ready {
            return Err(Error::AlreadyExists);
        }
        world.status = VolumeStatus::Unconfirmed;
        world.recovery_key = key.as_str().into();
        Ok(key.into())
    }

    async fn confirm_recovery_key(&self, typed: &SecretText) -> Result<Confirmation> {
        let typed = typed.expose().trim();
        let well_formed = typed
            .strip_prefix("MEMORY-")
            .is_some_and(|hex| hex.parse::<Incarnation>().is_ok());
        let mut world = self.world();
        if world.status == VolumeStatus::Absent {
            return Err(Error::NotReady);
        }
        if !well_formed {
            return Ok(Confirmation::Mistyped);
        }
        if typed != world.recovery_key.expose() {
            return Ok(Confirmation::Wrong);
        }
        world.status = VolumeStatus::Ready;
        Ok(Confirmation::Confirmed)
    }
}

#[async_trait]
impl Accounts for MemoryStore {
    async fn create_account(&self, new: &NewAccount) -> Result<AccountId> {
        let mut world = self.world();
        let world = world.ready()?;
        if new.name.trim().is_empty() {
            return Err(Error::Invalid("an account needs a name".into()));
        }
        let name = new.name.to_lowercase();
        let taken = |a: &Account| a.info.name.to_lowercase() == name;
        if world.accounts.values().any(taken) || !world.addresses_free(&new.addresses, None) {
            return Err(Error::AlreadyExists);
        }
        let id = AccountId::random();
        let account = Account {
            info: AccountInfo {
                id,
                name: new.name.clone(),
                addresses: new.addresses.clone(),
                suspended: false,
                created: Time::now(),
            },
            parser: self.parsers.parser(),
            passwords: Vec::new(),
            commit: watch::Sender::new(Commit(1)),
            mail: MailState::new(Commit(1)),
            objects: BTreeMap::new(),
            uploads: BTreeMap::new(),
            writes: BTreeMap::new(),
            delivered: BTreeSet::new(),
        };
        world.accounts.insert(id, account);
        Ok(id)
    }

    async fn accounts(&self) -> Result<Vec<AccountInfo>> {
        let mut world = self.world();
        let accounts = world.ready()?.accounts.values();
        let mut all: Vec<_> = accounts.map(|a| a.info.clone()).collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(all)
    }

    async fn set_addresses(&self, account: AccountId, addresses: &[Address]) -> Result<()> {
        let mut world = self.world();
        world.account(account)?;
        if !world.addresses_free(addresses, Some(account)) {
            return Err(Error::AlreadyExists);
        }
        world.account(account)?.info.addresses = addresses.to_vec();
        Ok(())
    }

    async fn set_suspended(&self, account: AccountId, suspended: bool) -> Result<()> {
        let mut world = self.world();
        let account = world.account(account)?;
        account.info.suspended = suspended;
        if suspended {
            account.end_sessions(Ended::Suspended);
        }
        Ok(())
    }

    async fn create_app_password(
        &self,
        account: AccountId,
        new: &NewAppPassword,
    ) -> Result<NewPassword> {
        let mut world = self.world();
        let account = world.account(account)?;
        if new.protocols.is_empty() {
            return Err(Error::Invalid("an app password needs a protocol".into()));
        }
        let password = Password::generate()?;
        let info = AppPasswordInfo {
            id: password.id().to_owned(),
            name: new.name.clone(),
            protocols: new.protocols.clone(),
            created: Time::now(),
            last_use: None,
        };
        account.passwords.push(AppPassword {
            info: info.clone(),
            secret: password.secret().clone(),
            ended: watch::Sender::new(None),
        });
        Ok(NewPassword {
            info,
            password: password.to_text(),
        })
    }

    async fn app_passwords(&self, account: AccountId) -> Result<Vec<AppPasswordInfo>> {
        let mut world = self.world();
        let passwords = &world.account(account)?.passwords;
        Ok(passwords.iter().map(|p| p.info.clone()).collect())
    }

    async fn revoke_app_password(&self, account: AccountId, id: &str) -> Result<()> {
        let mut world = self.world();
        let passwords = &mut world.account(account)?.passwords;
        let at = passwords.iter().position(|p| p.info.id == id);
        let gone = passwords.remove(at.ok_or(Error::NotFound)?);
        gone.ended.send_replace(Some(Ended::Revoked));
        Ok(())
    }
}

#[async_trait]
impl EdgeChecks for MemoryStore {
    async fn start_edge_check(&self, edge: &EdgeName) -> Result<CheckToken> {
        let token = CheckToken(WriteId::random().to_string());
        let check = EdgeCheck::Waiting { since: Time::now() };
        let mut world = self.world();
        let edges = &mut world.ready()?.edges;
        edges.insert(edge.clone(), (check, Some(token.clone())));
        Ok(token)
    }

    async fn complete_edge_check(
        &self,
        edge: &EdgeName,
        token: &CheckToken,
        clean: bool,
    ) -> Result<EdgeCheck> {
        let mut world = self.world();
        let edges = &mut world.ready()?.edges;
        let (check, waiting) = edges.get_mut(edge).ok_or(Error::NotFound)?;
        if waiting.as_ref() != Some(token) {
            return Err(Error::NotFound);
        }
        let at = Time::now();
        *waiting = None;
        *check = if clean {
            EdgeCheck::Passed { at }
        } else {
            EdgeCheck::Failed { at }
        };
        Ok(*check)
    }

    async fn edge_check(&self, edge: &EdgeName) -> Result<EdgeCheck> {
        let mut world = self.world();
        let found = world.ready()?.edges.get(edge);
        Ok(found.map_or_default(|(check, _)| *check))
    }
}

#[async_trait]
impl Delivery for MemoryStore {
    async fn recipient_exists(&self, address: &Address) -> Result<bool> {
        let mut world = self.world();
        let mut accounts = world.ready()?.accounts.values();
        Ok(accounts.any(|a| a.has_address(address)))
    }

    async fn deliver(&self, mail: &Inbound, recipients: &[Address]) -> Vec<Result<Delivered>> {
        let mut answers = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            answers.push(self.deliver_one(mail, recipient).await);
        }
        answers
    }
}

#[async_trait]
impl SignIn for MemoryStore {
    async fn sign_in(
        &self,
        credential: &Credential,
        protocol: Protocol,
        client: &Client,
    ) -> Result<Arc<dyn Session>> {
        let Credential::AppPassword { user, password } = credential;
        let mut world = self.world();
        let mut accounts = world.ready()?.accounts.values_mut();
        let typed: Password = password.expose().parse().map_err(|_| Error::Denied)?;
        let found = accounts.find_map(|a| {
            let at = a.passwords.iter().position(|p| p.info.id == typed.id())?;
            Some((a, at))
        });
        let (account, at) = found.ok_or(Error::Denied)?;
        let named = account.info.name.to_lowercase() == user.to_lowercase()
            || user.parse().is_ok_and(|a| account.has_address(&a));
        let suspended = account.info.suspended;
        let (id, parser) = (account.info.id, account.parser.clone());
        let commit = account.commit.subscribe();
        let found = &mut account.passwords[at];
        let secret = found.secret.expose().as_bytes();
        let right: bool = secret.ct_eq(typed.secret().expose().as_bytes()).into();
        if !right || !named || suspended || !found.info.protocols.contains(&protocol) {
            return Err(Error::Denied);
        }
        found.info.last_use = Some(LastUse {
            at: Time::now(),
            network: client.coarse_network(),
        });
        Ok(Arc::new(MemorySession {
            store: self.clone(),
            account: id,
            protocol,
            parser,
            commit,
            ended: found.ended.subscribe(),
        }))
    }
}

struct MemorySession {
    store: MemoryStore,
    account: AccountId,
    protocol: Protocol,
    parser: Arc<dyn Parser>,
    commit: watch::Receiver<Commit>,
    ended: watch::Receiver<Option<Ended>>,
}

impl MemorySession {
    /// Does something with the account, unless the session is over.
    fn with<T>(&self, f: impl FnOnce(&mut Account, State) -> Result<T>) -> Result<T> {
        let mut world = self.store.world();
        if let Some(why) = *self.ended.borrow() {
            return Err(Error::SessionEnded(why));
        }
        let incarnation = world.incarnation;
        let account = world.account(self.account)?;
        let commit = *account.commit.borrow();
        let state = State {
            incarnation,
            commit,
        };
        f(account, state)
    }

    fn object(&self, id: ObjectId) -> Result<Plaintext> {
        self.with(|account, _| match account.objects.get(&id) {
            Some((protocol, bytes)) if *protocol == self.protocol => Ok(bytes.clone()),
            _ => Err(Error::NotFound),
        })
    }
}

#[async_trait]
impl Session for MemorySession {
    fn protocol(&self) -> Protocol {
        self.protocol
    }

    async fn profile(&self) -> Result<Profile> {
        self.with(|account, _| {
            Ok(Profile {
                account: account.info.id,
                name: account.info.name.clone(),
                addresses: account.info.addresses.clone(),
            })
        })
    }

    async fn ended(&self) -> Ended {
        let mut ended = self.ended.clone();
        let why = ended.wait_for(Option::is_some).await;
        why.ok().and_then(|why| *why).unwrap_or(Ended::Closed)
    }

    async fn state(&self) -> Result<State> {
        self.with(|_, state| Ok(state))
    }

    async fn changed(&self, after: Commit) -> Result<Commit> {
        let mut commit = self.commit.clone();
        tokio::select! {
            biased;
            why = self.ended() => Err(Error::SessionEnded(why)),
            newest = commit.wait_for(|c| *c > after) => {
                newest.map(|c| *c).map_err(|_| Error::SessionEnded(Ended::Closed))
            }
        }
    }

    fn objects(&self) -> &dyn Objects {
        self
    }

    fn mail(&self) -> Result<&dyn Mail> {
        match self.protocol {
            Protocol::Mail => Ok(self),
            _ => Err(Error::Unsupported),
        }
    }
}

#[async_trait]
impl Objects for MemorySession {
    async fn upload(&self, id: WriteId, bytes: Plaintext) -> Result<ObjectInfo> {
        self.with(|account, _| {
            if let Some(first) = account.uploads.get(&id) {
                return Ok(first.clone());
            }
            let info = ObjectInfo {
                id: ObjectId::random(),
                size: bytes.len() as u64,
            };
            account.objects.insert(info.id, (self.protocol, bytes));
            account.uploads.insert(id, info.clone());
            Ok(info)
        })
    }

    async fn info(&self, object: ObjectId) -> Result<ObjectInfo> {
        Ok(ObjectInfo {
            id: object,
            size: self.object(object)?.len() as u64,
        })
    }

    async fn read(&self, object: ObjectId, range: ByteRange) -> Result<Plaintext> {
        Ok(self.object(object)?.slice(range))
    }
}
