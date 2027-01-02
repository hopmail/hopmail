//! What someone is alerted to.

use std::sync::{Arc, Mutex};

use hopmail_core::telemetry::kind;
use hopmail_model::{Commit, Error, Incarnation, State};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

use super::Bench;

/// Keeps the kind of every error that's logged.
#[derive(Clone, Default)]
struct Alerts(Arc<Mutex<Vec<String>>>);

impl Alerts {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl Visit for Alerts {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "kind" {
            self.0.lock().unwrap().push(value.to_owned());
        }
    }

    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}

impl Subscriber for Alerts {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() == Level::ERROR
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        event.record(&mut self.clone());
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// It means that the volume went back in time. Once is enough: a client asks again and again.
#[tokio::test]
async fn a_token_from_a_commit_that_hasnt_happened_alerts_once() {
    let alerts = Alerts::default();
    let _here = tracing::subscriber::set_default(alerts.clone());
    let bench = Bench::new().await;
    let now = bench.session().state().await.unwrap();
    let next = State {
        commit: Commit(now.commit.0 + 1),
        ..now
    };
    let other = State {
        incarnation: Incarnation::random(),
        ..next
    };
    let mail = bench.desk.mail();
    alerts.take();

    mail.changes(now, None).await.unwrap();
    assert_eq!(mail.changes(other, None).await, Err(Error::CannotCalculate));
    assert!(alerts.take().is_empty(), "another incarnation is no alert");
    assert_eq!(mail.changes(next, None).await, Err(Error::CannotCalculate));
    assert_eq!(alerts.take(), [kind::ROLLBACK]);
    assert_eq!(mail.changes(next, None).await, Err(Error::CannotCalculate));
    assert!(alerts.take().is_empty(), "once");
}
