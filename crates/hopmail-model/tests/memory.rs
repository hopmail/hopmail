//! The in-memory store against the contract, and what only it can do.
#![cfg(feature = "contract")]

use std::sync::Arc;

use hopmail_model::contract::Desk;
use hopmail_model::memory::{FakeParser, MemoryStore};
use hopmail_model::{Error, Store};

async fn empty() -> Arc<dyn Store> {
    Arc::new(MemoryStore::new(Arc::new(FakeParser)))
}

hopmail_model::contract_tests!(empty);

/// A test in the suite that the macro doesn't name would never run.
#[test]
fn the_suite_runs_every_test_it_has() {
    let suite = include_str!("../src/contract/mod.rs");
    for (module, source) in [
        ("admin", include_str!("../src/contract/admin.rs")),
        ("sign_in", include_str!("../src/contract/sign_in.rs")),
        ("delivery", include_str!("../src/contract/delivery.rs")),
        ("mail", include_str!("../src/contract/mail.rs")),
        ("objects", include_str!("../src/contract/objects.rs")),
        ("commits", include_str!("../src/contract/commits.rs")),
        ("writes", include_str!("../src/contract/writes.rs")),
        ("search", include_str!("../src/contract/search.rs")),
    ] {
        let (_, list) = suite.split_once(&format!(" {module}: [")).unwrap();
        let (list, _) = list.split_once(']').unwrap();
        let listed: Vec<_> = list
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .collect();
        let written: Vec<_> = source
            .lines()
            .filter_map(|line| line.strip_prefix("pub async fn ")?.split('(').next())
            .collect();
        assert_eq!(listed, written, "{module}");
    }
}

/// JRN.8: a client that was away for longer than changes are remembered starts over.
#[tokio::test]
async fn changes_from_before_they_were_forgotten_cannot_be_calculated() {
    let memory = MemoryStore::new(Arc::new(FakeParser));
    let desk = Desk::new(Arc::new(memory.clone())).await;
    let old = desk.session.state().await.unwrap();
    desk.deliver(&["Subject: hi"], "hi").await;
    let now = desk.session.state().await.unwrap();
    memory.forget_changes();
    let mail = desk.session.mail().unwrap();
    assert_eq!(mail.changes(old, None).await, Err(Error::CannotCalculate));
    let none = mail.changes(now, None).await.unwrap();
    assert!(none.messages.is_empty() && !none.more);
}
