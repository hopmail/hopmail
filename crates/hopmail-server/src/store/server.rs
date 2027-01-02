//! The store's side of a socket.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use hopmail_core::secret::SecretVec;
use hopmail_model::{Ended, Error, Mail, Result, Session, SignIn, Store};
use serde::Serialize;

use super::{Access, Request, SPEAKS, SessionId, SessionRequest};
use crate::wire::{self, Service, Stream, WireError, encode};

/// Sessions one peer may have open.
const SESSIONS: usize = 1 << 16;

/// Serves one peer until it goes away. Its sessions end with the socket.
pub async fn serve<S: Stream>(
    stream: S,
    store: Arc<dyn Store>,
    access: Access,
    max: usize,
) -> Result<(), WireError> {
    let parts = Parts {
        sign_in: store.clone(),
        store,
    };
    serve_parts(stream, parts, access, max).await
}

/// The store, and who signs people in. They're apart only for a test.
pub(super) struct Parts {
    pub sign_in: Arc<dyn SignIn>,
    pub store: Arc<dyn Store>,
}

pub(super) async fn serve_parts<S: Stream>(
    stream: S,
    parts: Parts,
    access: Access,
    max: usize,
) -> Result<(), WireError> {
    let peer = Peer {
        parts,
        access,
        sessions: Mutex::default(),
        next: AtomicU64::new(1),
    };
    wire::serve(stream, SPEAKS, max, Arc::new(peer)).await
}

struct Peer {
    parts: Parts,
    access: Access,
    sessions: Mutex<HashMap<SessionId, Arc<dyn Session>>>,
    next: AtomicU64,
}

/// What the peer wasn't given.
fn refuse() -> SecretVec {
    encode(&Err::<(), _>(Error::Unsupported))
}

impl Peer {
    fn sessions(&self) -> MutexGuard<'_, HashMap<SessionId, Arc<dyn Session>>> {
        // Nothing here panics while holding it.
        let sessions = self.sessions.lock();
        sessions.unwrap_or_else(PoisonError::into_inner)
    }

    fn open(&self, session: Arc<dyn Session>) -> Result<SessionId> {
        let mut sessions = self.sessions();
        if sessions.len() >= SESSIONS {
            return Err(Error::Unavailable);
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        sessions.insert(id, session);
        Ok(id)
    }

    async fn administer(&self, request: Request) -> SecretVec {
        let store = &self.parts.store;
        match request {
            Request::Volume => encode(&store.volume().await),
            Request::CreateVolume => encode(&store.create_volume().await),
            Request::ConfirmRecoveryKey(typed) => encode(&store.confirm_recovery_key(&typed).await),
            Request::CreateAccount(new) => encode(&store.create_account(&new).await),
            Request::Accounts => encode(&store.accounts().await),
            Request::SetAddresses(id, all) => encode(&store.set_addresses(id, &all).await),
            Request::SetSuspended(id, yes) => encode(&store.set_suspended(id, yes).await),
            Request::CreateAppPassword(id, new) => {
                encode(&store.create_app_password(id, &new).await)
            }
            Request::AppPasswords(id) => encode(&store.app_passwords(id).await),
            Request::RevokeAppPassword(id, password) => {
                encode(&store.revoke_app_password(id, &password).await)
            }
            Request::StartEdgeCheck(edge) => encode(&store.start_edge_check(&edge).await),
            _ => refuse(),
        }
    }

    async fn deliver(&self, request: Request) -> SecretVec {
        let store = &self.parts.store;
        match request {
            Request::RecipientExists(address) => encode(&store.recipient_exists(&address).await),
            // Wrapped like every other answer, so a refusal of the whole looks the same.
            Request::Deliver(mail, to) => encode(&Ok::<_, Error>(store.deliver(&mail, &to).await)),
            Request::CompleteEdgeCheck(edge, token, clean) => {
                encode(&store.complete_edge_check(&edge, &token, clean).await)
            }
            _ => refuse(),
        }
    }
}

#[async_trait]
impl Service for Peer {
    type Request = Request;

    fn waits(request: &Request) -> bool {
        use SessionRequest::{Changed, Ended};
        matches!(request, Request::In(_, Ended | Changed(_)))
    }

    async fn answer(&self, request: Request) -> SecretVec {
        match request {
            Request::Volume
            | Request::CreateVolume
            | Request::ConfirmRecoveryKey(_)
            | Request::CreateAccount(_)
            | Request::Accounts
            | Request::SetAddresses(..)
            | Request::SetSuspended(..)
            | Request::CreateAppPassword(..)
            | Request::AppPasswords(_)
            | Request::RevokeAppPassword(..)
            | Request::StartEdgeCheck(_)
                if self.access.administer =>
            {
                self.administer(request).await
            }
            Request::EdgeCheck(edge) if self.access.administer || self.access.deliver => {
                encode(&self.parts.store.edge_check(&edge).await)
            }
            Request::RecipientExists(_) | Request::Deliver(..) | Request::CompleteEdgeCheck(..)
                if self.access.deliver =>
            {
                self.deliver(request).await
            }
            Request::SignIn(credential, protocol, client)
                if self.access.sign_in.contains(&protocol) =>
            {
                let sign_in = &self.parts.sign_in;
                let session = sign_in.sign_in(&credential, protocol, &client).await;
                encode(&session.and_then(|s| self.open(s)))
            }
            Request::SignOut(id) => {
                self.sessions().remove(&id);
                encode(&Ok::<_, Error>(()))
            }
            Request::In(id, request) => {
                let session = self.sessions().get(&id).cloned();
                match session {
                    Some(session) => in_session(&*session, request).await,
                    None => encode(&Err::<(), _>(Error::SessionEnded(Ended::Closed))),
                }
            }
            _ => refuse(),
        }
    }
}

/// What `ask` answers, or that this session has no mail.
async fn in_mail<'s, A: Serialize, F: Future<Output = Result<A>>>(
    session: &'s dyn Session,
    ask: impl FnOnce(&'s dyn Mail) -> F,
) -> SecretVec {
    match session.mail() {
        Ok(mail) => encode(&ask(mail).await),
        Err(e) => encode(&Err::<(), _>(e)),
    }
}

async fn in_session(session: &dyn Session, request: SessionRequest) -> SecretVec {
    use SessionRequest as R;
    let objects = session.objects();
    match request {
        R::Profile => encode(&session.profile().await),
        R::Ended => encode(&Ok::<_, Error>(session.ended().await)),
        R::State => encode(&session.state().await),
        R::Changed(after) => encode(&session.changed(after).await),
        R::Upload(id, bytes) => encode(&objects.upload(id, bytes).await),
        R::Info(object) => encode(&objects.info(object).await),
        R::Read(object, range) => encode(&objects.read(object, range).await),
        R::Mailboxes => in_mail(session, Mail::mailboxes).await,
        R::List(mailbox, after, limit) => in_mail(session, |m| m.list(mailbox, after, limit)).await,
        R::Messages(ids) => in_mail(session, |m| m.messages(&ids)).await,
        R::Summaries(ids) => in_mail(session, |m| m.summaries(&ids)).await,
        R::Threads(ids) => in_mail(session, |m| m.threads(&ids)).await,
        R::Holding(objects) => in_mail(session, |m| m.holding(&objects)).await,
        R::Delivery(message) => in_mail(session, |m| m.delivery(message)).await,
        R::Changes(since, limit) => in_mail(session, |m| m.changes(since, limit)).await,
        R::Query(query) => in_mail(session, |m| m.query(&query)).await,
        R::Snippets(filter, messages) => in_mail(session, |m| m.snippets(&filter, &messages)).await,
        R::Write(write) => in_mail(session, |m| m.write(&write)).await,
    }
}
