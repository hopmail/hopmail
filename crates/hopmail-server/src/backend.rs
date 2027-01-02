//! Which store and which parser stand behind the contract.
//!
//! Until `hopmail-store` and `hopmail-parse` are built, both are the ones in memory from
//! `hopmail-model`. Each of them is one function here, and nothing else names them.

use std::sync::Arc;

use hopmail_core::telemetry::kind;
use hopmail_model::memory::{FakeParser, MemoryStore};
use hopmail_model::{Parser, Parsers, Store, Volumes as _};

use crate::role::StoreSettings;

/// Opens the volume, inside the store's process, reading messages with `parsers`.
pub async fn store(
    settings: &StoreSettings,
    parsers: Arc<dyn Parsers>,
) -> Result<Arc<dyn Store>, String> {
    let store = MemoryStore::new(parsers);
    if !settings.first_start {
        // What a first start made in memory went with its process. There are no keys to lose here,
        // so an empty volume is made ready each time, rather than never serving anything.
        let made = async {
            let key = store.create_volume().await?;
            store.confirm_recovery_key(&key).await
        };
        made.await.map_err(|e| e.to_string())?;
        crate::metrics::count(kind::LOST);
        tracing::warn!(
            kind = kind::LOST,
            "this build keeps everything in memory: accounts and mail are gone when it stops"
        );
    }
    Ok(Arc::new(store))
}

/// What reads messages, inside a parser's process.
pub fn parser() -> Arc<dyn Parser> {
    Arc::new(FakeParser)
}
