//! The contract's own tests, which the store in memory passes too.

use std::sync::Arc;

use hopmail_model::memory::FakeParser;
use hopmail_model::{Parser, Parsers, Store};

use super::Place;
use crate::VolumeStore;

/// Keeps the volume for as long as the store that has this.
struct Keeping(#[expect(dead_code, reason = "dropping it deletes the volume")] Place);

impl Parsers for Keeping {
    fn parser(&self) -> Arc<dyn Parser> {
        Arc::new(FakeParser)
    }
}

async fn empty() -> Arc<dyn Store> {
    let place = Place::new();
    let settings = place.settings();
    let store = VolumeStore::open(settings, Arc::new(Keeping(place))).await;
    Arc::new(store.unwrap())
}

hopmail_model::contract_tests!(empty);
