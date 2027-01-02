//! What the server's own journal adds up to: accounts, app passwords, edges, and where every
//! account's journal stood. The numbers are in `docs/storage/schema.md`.

use std::collections::{BTreeMap, BTreeSet};

use hopmail_journal::{Position, Record};
use hopmail_model::{
    AccountId, AccountInfo, Address, AppPasswordInfo, CheckToken, Commit, EdgeCheck, EdgeName,
    Incarnation, LastUse, Time,
};

use crate::fields::{Reading, Writing, value};
use crate::ledger;
use crate::password::Proof;

const VOLUME: u64 = 12;
const ACCOUNT: u64 = 32;
const PASSWORD: u64 = 34;
const POSITION: u64 = 37;
const EDGE: u64 = 38;

/// The volume itself.
#[derive(Clone, Copy)]
pub(crate) struct Volume {
    pub incarnation: Incarnation,
    /// The term of whoever holds it (UPG.2).
    pub term: u64,
}

/// An app password, without the secret (PWD.2).
#[derive(Clone)]
pub(crate) struct AppPassword {
    pub account: AccountId,
    pub proof: Proof,
    pub info: AppPasswordInfo,
}

/// An edge's deployment check (INB.25), and the token it still waits for.
#[derive(Clone)]
pub(crate) struct Checked {
    pub check: EdgeCheck,
    pub token: Option<CheckToken>,
}

/// One thing's whole new value, or that it's gone.
#[derive(Clone)]
pub(crate) enum Change {
    Volume(Volume),
    Account(AccountId, Option<AccountInfo>),
    Password(String, Option<AppPassword>),
    Position(AccountId, Option<Position>),
    Edge(EdgeName, Option<Checked>),
}

/// The state.
#[derive(Default)]
pub(crate) struct Directory {
    pub volume: Option<Volume>,
    accounts: BTreeMap<AccountId, AccountInfo>,
    passwords: BTreeMap<String, AppPassword>,
    /// Ids of those that were revoked. They're few, and each tombstone is kept for good.
    revoked: BTreeSet<String>,
    pub positions: BTreeMap<AccountId, Position>,
    edges: BTreeMap<EdgeName, Checked>,
    /// Whose each address is, by [`Address::lookup_key`]. Follows from the accounts.
    addresses: BTreeMap<String, AccountId>,
    commit: Commit,
}

impl Directory {
    pub fn account(&self, id: AccountId) -> Option<&AccountInfo> {
        self.accounts.get(&id)
    }

    pub fn accounts(&self) -> impl Iterator<Item = &AccountInfo> {
        self.accounts.values()
    }

    /// Whose address this is.
    pub fn owner(&self, address: &Address) -> Option<AccountId> {
        self.addresses.get(&address.lookup_key()).copied()
    }

    /// Whether `user` is what an account's owner signs in as.
    pub fn is_user(&self, account: &AccountInfo, user: &str) -> bool {
        account.name.to_lowercase() == user.to_lowercase()
            || user
                .parse()
                .is_ok_and(|address| self.owner(&address) == Some(account.id))
    }

    pub fn password(&self, id: &str) -> Option<&AppPassword> {
        self.passwords.get(id)
    }

    /// An account's app passwords, oldest first.
    pub fn passwords(&self, account: AccountId) -> Vec<&AppPassword> {
        let own = self.passwords.values().filter(|p| p.account == account);
        let mut own: Vec<_> = own.collect();
        own.sort_by_key(|p| p.info.created);
        own
    }

    pub fn edge(&self, name: &EdgeName) -> Option<&Checked> {
        self.edges.get(name)
    }

    fn put(&mut self, change: Change) {
        match change {
            Change::Volume(volume) => self.volume = Some(volume),
            Change::Account(id, account) => {
                self.addresses.retain(|_, owner| *owner != id);
                match account {
                    Some(account) => {
                        let keys = account.addresses.iter().map(Address::lookup_key);
                        self.addresses.extend(keys.map(|key| (key, id)));
                        self.accounts.insert(id, account);
                    }
                    None => drop(self.accounts.remove(&id)),
                }
            }
            Change::Password(id, Some(password)) => {
                self.passwords.insert(id, password);
            }
            Change::Password(id, None) => {
                self.passwords.remove(&id);
                self.revoked.insert(id);
            }
            Change::Position(id, Some(position)) => {
                self.positions.insert(id, position);
            }
            Change::Position(id, None) => {
                self.positions.remove(&id);
            }
            Change::Edge(name, Some(checked)) => {
                self.edges.insert(name, checked);
            }
            Change::Edge(name, None) => {
                self.edges.remove(&name);
            }
        }
    }
}

fn account(info: &AccountInfo) -> Writing {
    Writing::default()
        .put(0, &info.name)
        .put(1, &info.addresses)
        .put(2, &info.suspended)
        .put(3, &info.created)
}

fn password(password: &AppPassword) -> Writing {
    let AppPassword {
        account,
        proof,
        info,
    } = password;
    Writing::default()
        .put(0, account)
        .put(1, &proof.tag)
        .put(2, &proof.key)
        .put(3, &info.name)
        .put(4, &info.protocols)
        .put(5, &info.created)
        .maybe(6, info.last_use.as_ref().map(|u| &u.at))
        .maybe(7, info.last_use.as_ref().and_then(|u| u.network.as_ref()))
}

fn edge(checked: &Checked) -> Writing {
    let (how, at) = match checked.check {
        EdgeCheck::Never => (0u64, Time(0)),
        EdgeCheck::Waiting { since } => (1, since),
        EdgeCheck::Passed { at } => (2, at),
        EdgeCheck::Failed { at } => (3, at),
    };
    Writing::default()
        .put(0, &how)
        .put(1, &at)
        .maybe(2, checked.token.as_ref().map(|t| &t.0))
}

fn read_edge(fields: &mut Reading<'_>) -> Option<Checked> {
    let (how, at): (u64, _) = (fields.need(0)?, fields.need(1)?);
    Some(Checked {
        check: match how {
            0 => EdgeCheck::Never,
            1 => EdgeCheck::Waiting { since: at },
            2 => EdgeCheck::Passed { at },
            3 => EdgeCheck::Failed { at },
            _ => return None,
        },
        token: fields.maybe(2)?.map(CheckToken),
    })
}

impl ledger::State for Directory {
    type Change = Change;

    fn write(change: &Change) -> Record {
        let (kind, key, value) = match change {
            Change::Volume(volume) => {
                let value = Writing::default().put(0, &volume.incarnation);
                (VOLUME, Vec::new(), Some(value.put(1, &volume.term)))
            }
            Change::Account(id, info) => {
                let value = info.as_ref().map(account);
                (ACCOUNT, id.to_bytes().to_vec(), value)
            }
            Change::Password(id, kept) => {
                let value = kept.as_ref().map(password);
                (PASSWORD, id.as_bytes().to_vec(), value)
            }
            Change::Position(id, position) => {
                let value = position.as_ref().map(|p| {
                    let value = Writing::default().put(0, &p.commit);
                    value.put(1, &p.chain)
                });
                (POSITION, id.to_bytes().to_vec(), value)
            }
            Change::Edge(name, checked) => {
                let value = checked.as_ref().map(edge);
                (EDGE, name.0.as_bytes().to_vec(), value)
            }
        };
        Record {
            kind,
            key,
            value: value.map(Writing::document),
        }
    }

    fn read(&self, record: &Record) -> Option<Change> {
        let text = || String::from_utf8(record.key.clone()).ok();
        let id = || {
            let id = record.key.as_slice().try_into().ok()?;
            Some(AccountId::from_bytes(id))
        };
        Some(match record.kind {
            VOLUME if record.key.is_empty() => {
                let volume = value(record, |fields| {
                    Some(Volume {
                        incarnation: fields.need(0)?,
                        term: fields.need(1)?,
                    })
                });
                Change::Volume(volume??)
            }
            ACCOUNT => {
                let id = id()?;
                let info = value(record, |fields| {
                    Some(AccountInfo {
                        id,
                        name: fields.need(0)?,
                        addresses: fields.need(1)?,
                        suspended: fields.need(2)?,
                        created: fields.need(3)?,
                    })
                });
                Change::Account(id, info?)
            }
            PASSWORD => {
                let id = text()?;
                let kept = value(record, |fields| {
                    let last: Option<Time> = fields.maybe(6)?;
                    let network: Option<String> = fields.maybe(7)?;
                    Some(AppPassword {
                        account: fields.need(0)?,
                        proof: Proof {
                            tag: fields.need(1)?,
                            key: fields.need(2)?,
                        },
                        info: AppPasswordInfo {
                            id: id.clone(),
                            name: fields.need(3)?,
                            protocols: fields.need(4)?,
                            created: fields.need(5)?,
                            last_use: last.map(|at| LastUse { at, network }),
                        },
                    })
                });
                Change::Password(id, kept?)
            }
            POSITION => {
                let position = value(record, |fields| {
                    Some(Position {
                        commit: fields.need(0)?,
                        chain: fields.need(1)?,
                    })
                });
                Change::Position(id()?, position?)
            }
            EDGE => Change::Edge(EdgeName(text()?), value(record, read_edge)?),
            _ => return None,
        })
    }

    fn apply(&mut self, commit: Commit, _: Time, changes: Vec<Change>) {
        for change in changes {
            self.put(change);
        }
        self.commit = commit;
    }

    fn restore(&mut self, changes: Vec<Change>) {
        for change in changes {
            self.put(change);
        }
    }

    fn settle(&mut self, last: Commit, _: Commit) {
        self.commit = last;
    }

    fn whole(&self) -> (Commit, Vec<Change>) {
        let volume = self.volume.into_iter().map(Change::Volume);
        let revoked = self.revoked.iter();
        let revoked = revoked.map(|id| Change::Password(id.clone(), None));
        let accounts = self.accounts.iter();
        let accounts = accounts.map(|(id, a)| Change::Account(*id, Some(a.clone())));
        let passwords = self.passwords.iter();
        let passwords = passwords.map(|(id, p)| Change::Password(id.clone(), Some(p.clone())));
        let positions = self.positions.iter();
        let positions = positions.map(|(id, p)| Change::Position(*id, Some(*p)));
        let edges = self.edges.iter();
        let edges = edges.map(|(name, e)| Change::Edge(name.clone(), Some(e.clone())));
        let all = volume.chain(accounts).chain(revoked).chain(passwords);
        (Commit(1), all.chain(positions).chain(edges).collect())
    }
}
