//! What the parts of hopmail-server agree on: ids, domain types and the store contract. No I/O.
//!
//! The store holds the keys and the volume. Everything else reaches mail through the traits here,
//! each held as `Arc<dyn …>` so that an in-memory store, the real one, or a client of it in
//! another process can stand behind the same front end. Every type that crosses a trait is
//! serialisable, and every future is `Send`.
//!
//! | Trait | Who holds it |
//! | --- | --- |
//! | [`SignIn`] | Front ends clients talk to. Gives a [`Session`] |
//! | [`Session`], [`Objects`], [`Mail`] | The same, for one account and one protocol (ARC.11) |
//! | [`Delivery`] | The LMTP front end |
//! | [`EdgeChecks`] | The LMTP front end, and the administrator's commands |
//! | [`Volumes`], [`Accounts`] | The administrator's commands only |
//! | [`Parser`], [`Parsers`] | The store, and front ends that show a message's structure |
//!
//! # Adding to the contract
//!
//! Calendars, contacts and the outbox each become a module with its own trait, reached from a
//! [`Session`] by a new method with a default body, as [`Session::mail`] is. Nothing that exists
//! has to change. Types a caller fills in are `#[non_exhaustive]` with a `new`, so a field can be
//! added; types only a store or a parser fills in are plain, so a new field shows every place that
//! must supply it.
//!
//! A type that may hold an address, a subject, a query or content doesn't show it through `Debug`
//! (OBS.4, SEA.9).
//!
//! # Features
//!
//! `memory` has [`memory::MemoryStore`] and a fake parser. `contract` has the tests every
//! implementation must pass ([`contract_tests!`]) and helpers to fill a store.

mod address;
mod admin;
mod changes;
mod debug;
mod delivery;
mod error;
mod id;
mod mailbox;
mod message;
mod object;
mod parse;
mod password;
mod plaintext;
mod search;
mod session;
mod write;

#[cfg(feature = "contract")]
pub mod contract;
#[cfg(feature = "memory")]
pub mod memory;

pub use address::{Address, BadAddress};
pub use admin::{
    AccountInfo, Accounts, AppPasswordInfo, Confirmation, LastUse, NewAccount, NewAppPassword,
    NewPassword, VolumeStatus, Volumes,
};
pub use changes::{IdChanges, MailChanges, RemovedUid};
pub use delivery::{
    CheckToken, Delivered, Delivery, DeliveryFacts, EdgeCheck, EdgeChecks, EdgeName, Inbound,
};
pub use error::{Error, Result};
pub use id::{
    AccountId, BadId, Commit, Incarnation, MailboxId, MessageHash, MessageId, ObjectId, State,
    ThreadId, Time, Uid, UidSet, UidValidity, WriteId,
};
pub use mailbox::{BadName, Counts, Mailbox, MailboxName, Mailboxes, Role};
pub use message::{BadKeyword, Keyword, Listing, Mail, Message, Place, Placed, Thread};
pub use object::{ByteRange, ObjectInfo, Objects};
pub use parse::{
    AddressGroup, AuthResults, Decoded, Disposition, EmailAddress, Encoding, Facts, Header,
    HeaderForm, HeaderValue, Nested, Outcome, Parsed, Parser, Parsers, Part, PartBody, PartId,
    Problem, SearchText, SentDate, Summary, ThreadKeys,
};
pub use password::{BadPassword, Password};
pub use plaintext::{Plaintext, SecretText};
pub use search::{
    Filter, Marked, Matching, Query, QueryAnswer, Snippet, Sort, SortKey, TextField, Window,
};
pub use session::{Client, Credential, Ended, Profile, Protocol, Session, SignIn};
pub use write::{
    Applied, Contents, MailChange, MailWrite, MailboxUpdate, MessageUpdate, NewMailbox, NewMessage,
    OnRefusal, Refusal, SetChange, Written,
};

/// Everything a whole store does. A front end asks for the narrowest trait it needs, not for this.
pub trait Store: SignIn + Delivery + EdgeChecks + Volumes + Accounts {}

impl<T: SignIn + Delivery + EdgeChecks + Volumes + Accounts> Store for T {}
