//! What the processes count, and the supervisor shows on `/metrics`.
//!
//! A role can't be asked for its metrics over HTTP: it may open no socket. It counts in memory, and
//! now and then tells the supervisor what was added since. The supervisor believes none of it
//! blindly: a label it doesn't know becomes `other` (OBS.6).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use hopmail_core::telemetry::kind;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::registry::Registry;
use serde::{Deserialize, Serialize};

use crate::role::Role;

/// What a process has counted since it last said.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    /// Logged warnings and errors, by kind (OBS.2).
    pub errors: BTreeMap<String, u64>,
    /// Connections taken.
    pub accepted: u64,
    /// Connections closed before they got anywhere, by reason.
    pub refused: BTreeMap<String, u64>,
    /// Handshakes, by how the key was exchanged.
    pub tls: BTreeMap<String, u64>,
    /// Connections open now. Not since last time.
    pub open: u64,
    /// When the first certificate in use expires, in seconds since 1970. Not since last time.
    pub certificate_expires: Option<i64>,
}

static COUNTS: Mutex<Counts> = Mutex::new(Counts {
    errors: BTreeMap::new(),
    accepted: 0,
    refused: BTreeMap::new(),
    tls: BTreeMap::new(),
    open: 0,
    certificate_expires: None,
});

/// Changes this process's counts.
pub fn with<T>(change: impl FnOnce(&mut Counts) -> T) -> T {
    change(&mut COUNTS.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Counts a logged warning or error.
pub fn count(kind: &str) {
    with(|c| *c.errors.entry(kind.to_owned()).or_default() += 1);
}

/// What's been counted since the last call.
pub fn take() -> Counts {
    with(|c| {
        let now = Counts {
            open: c.open,
            certificate_expires: c.certificate_expires,
            ..Counts::default()
        };
        std::mem::replace(c, now)
    })
}

const KINDS: &[&str] = &[
    kind::SPOOL_IO,
    kind::LOST,
    kind::STATE_DB,
    kind::SEAL,
    kind::OPEN,
    kind::DELIVERY,
    kind::TLS,
    kind::PANIC,
    kind::SANDBOX,
    kind::MEMORY,
    kind::DAMAGE,
    kind::ROLLBACK,
    kind::CERTIFICATE,
    kind::PARSE,
];

/// Why a connection was closed before it got anywhere.
pub const REFUSED: &[&str] = &["handshake", "name", "group"];

/// How keys were exchanged.
pub const GROUPS: &[&str] = &["hybrid", "classical"];

fn known(label: &str, all: &[&str]) -> String {
    let label = if all.contains(&label) { label } else { "other" };
    label.to_owned()
}

type Labels = Vec<(&'static str, String)>;

/// What `/metrics` shows.
#[derive(Clone, Default)]
pub struct ServerMetrics {
    errors: Family<Labels, Counter>,
    up: Family<Labels, Gauge>,
    starts: Family<Labels, Counter>,
    accepted: Family<Labels, Counter>,
    refused: Family<Labels, Counter>,
    tls: Family<Labels, Counter>,
    open: Family<Labels, Gauge>,
    certificate_expires: Family<Labels, Gauge>,
}

impl ServerMetrics {
    /// Creates and registers them.
    pub fn new(r: &mut Registry) -> Self {
        let m = Self::default();
        let (name, help) = ("hopmail_errors", "Logged errors, by kind");
        r.register(name, help, m.errors.clone());
        let (name, help) = ("hopmail_server_role_up", "Whether a role is ready");
        r.register(name, help, m.up.clone());
        let (name, help) = ("hopmail_server_role_starts", "Processes started, by role");
        r.register(name, help, m.starts.clone());
        let (name, help) = ("hopmail_server_connections", "Connections taken, by role");
        r.register(name, help, m.accepted.clone());
        r.register(
            "hopmail_server_connections_refused",
            "Connections closed before they got anywhere, by role and reason",
            m.refused.clone(),
        );
        r.register(
            "hopmail_server_tls_handshakes",
            "Handshakes, by role and kind of key exchange: classical isn't post-quantum",
            m.tls.clone(),
        );
        let (name, help) = ("hopmail_server_connections_open", "Connections open now");
        r.register(name, help, m.open.clone());
        r.register(
            "hopmail_server_certificate_expires_seconds",
            "When the first certificate a role uses expires, in seconds since 1970",
            m.certificate_expires.clone(),
        );
        m
    }

    /// Adds what a process counted.
    pub fn add(&self, role: Role, counts: &Counts) {
        let role = ("role", role.to_string());
        for (kind, n) in &counts.errors {
            let kind = vec![("kind", known(kind, KINDS))];
            self.errors.get_or_create(&kind).inc_by(*n);
        }
        for (reason, n) in &counts.refused {
            let labels = vec![role.clone(), ("reason", known(reason, REFUSED))];
            self.refused.get_or_create(&labels).inc_by(*n);
        }
        for (group, n) in &counts.tls {
            let labels = vec![role.clone(), ("group", known(group, GROUPS))];
            self.tls.get_or_create(&labels).inc_by(*n);
        }
        let labels = vec![role];
        if counts.accepted > 0 {
            self.accepted.get_or_create(&labels).inc_by(counts.accepted);
        }
        let open = i64::try_from(counts.open).unwrap_or(i64::MAX);
        if open > 0 || self.open.get(&labels).is_some() {
            self.open.get_or_create(&labels).set(open);
        }
        if let Some(at) = counts.certificate_expires {
            self.certificate_expires.get_or_create(&labels).set(at);
        }
    }

    /// Counts a warning or error the supervisor logged itself.
    pub fn count(&self, kind: &'static str) {
        self.errors
            .get_or_create(&vec![("kind", kind.into())])
            .inc();
    }

    /// A process of `role` was started.
    pub fn started(&self, role: Role) {
        let labels = vec![("role", role.to_string())];
        self.starts.get_or_create(&labels).inc();
    }

    /// Whether `role` is ready. What a process that's gone had open is closed.
    pub fn up(&self, role: Role, up: bool) {
        let labels = vec![("role", role.to_string())];
        self.up.get_or_create(&labels).set(up.into());
        if !up && self.open.get(&labels).is_some() {
            self.open.get_or_create(&labels).set(0);
        }
    }
}

/// Which roles are ready, for `/readyz`.
#[derive(Clone, Default)]
pub struct Readiness(Arc<Mutex<BTreeMap<Role, bool>>>);

impl Readiness {
    /// Notes whether `role` is ready.
    pub fn set(&self, role: Role, ready: bool) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.insert(role, ready);
    }

    /// Whether all are, or which aren't.
    pub fn check(&self) -> Result<(), String> {
        let all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let waiting: Vec<_> = all.iter().filter(|(_, ready)| !**ready).collect();
        if all.is_empty() {
            return Err("starting".to_owned());
        }
        if waiting.is_empty() {
            return Ok(());
        }
        let names: Vec<_> = waiting.iter().map(|(role, _)| role.to_string()).collect();
        Err(format!("not up: {}", names.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(r: &Registry) -> String {
        let mut out = String::new();
        prometheus_client::encoding::text::encode(&mut out, r).unwrap();
        out
    }

    /// OBS.6: a process that's been taken over can't write labels of its own.
    #[test]
    fn only_known_labels_are_shown() {
        let mut registry = Registry::default();
        let metrics = ServerMetrics::new(&mut registry);
        let counts = Counts {
            errors: [("tls".into(), 2), ("ada@example.org".into(), 1)].into(),
            refused: [("name".into(), 1), ("canary".into(), 1)].into(),
            tls: [("hybrid".into(), 3), ("canary".into(), 1)].into(),
            accepted: 4,
            open: 2,
            certificate_expires: Some(7),
        };
        metrics.add(Role::Imap, &counts);
        metrics.up(Role::Imap, true);
        let text = shown(&registry);
        assert!(!text.contains("ada") && !text.contains("canary"), "{text}");
        for line in [
            "hopmail_errors_total{kind=\"tls\"} 2",
            "hopmail_errors_total{kind=\"other\"} 1",
            "hopmail_server_connections_total{role=\"imap\"} 4",
            "hopmail_server_connections_open{role=\"imap\"} 2",
            "hopmail_server_role_up{role=\"imap\"} 1",
            "hopmail_server_tls_handshakes_total{role=\"imap\",group=\"hybrid\"} 3",
            "hopmail_server_certificate_expires_seconds{role=\"imap\"} 7",
        ] {
            assert!(text.contains(line), "{line} in {text}");
        }
        metrics.up(Role::Imap, false);
        let text = shown(&registry);
        assert!(text.contains("connections_open{role=\"imap\"} 0"), "{text}");
    }

    #[test]
    fn ready_once_every_role_is() {
        let ready = Readiness::default();
        assert!(ready.check().is_err());
        ready.set(Role::Store, true);
        ready.set(Role::Imap, false);
        assert_eq!(ready.check(), Err("not up: imap".into()));
        ready.set(Role::Imap, true);
        assert_eq!(ready.check(), Ok(()));
    }
}
