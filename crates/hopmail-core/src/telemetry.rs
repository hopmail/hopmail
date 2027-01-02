//! Logs and traces.
//!
//! Every log line is structured (JSON by default) and carries the span fields of what it belongs
//! to: `session` for an SMTP session, `msg` for a message, `lease` for a handoff. Warnings and
//! errors carry a stable `kind` field (see [`kind`]) so alerts can match on it rather than on
//! message text. Addresses never appear; they're logged as keyed hashes.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tracing::field::{Field, Visit};
use tracing::level_filters::LevelFilter;
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::filter::Filtered;
use tracing_subscriber::layer::{Context, Filter, Layered, SubscriberExt as _};
use tracing_subscriber::util::SubscriberInitExt as _;
use tracing_subscriber::{EnvFilter, Layer, Registry};

use crate::config::{LogConfig, LogFormat, RefusalLevel, TelemetryConfig};

/// Whether `log.refusals` is `debug`; set once by [`init`].
static REFUSALS_AT_DEBUG: AtomicBool = AtomicBool::new(false);

/// The level SMTP refusals are logged at (`log.refusals`): `info` until [`init`] says otherwise.
pub fn refusal_level() -> RefusalLevel {
    if REFUSALS_AT_DEBUG.load(Ordering::Relaxed) {
        RefusalLevel::Debug
    } else {
        RefusalLevel::Info
    }
}

/// Stable values of the `kind` field on warnings and errors. Alert on these.
pub mod kind {
    /// Defines each kind, and [`ALL`] of them, so that none can be left out of the count.
    macro_rules! kinds {
        ($($(#[$doc:meta])* $name:ident = $value:literal,)*) => {
            $($(#[$doc])* pub const $name: &str = $value;)*
            /// Every kind there is.
            pub const ALL: &[&str] = &[$($name),*];
        };
    }

    kinds! {
        /// The relay's spool or the drain's custody couldn't be written or synced.
        SPOOL_IO = "spool_io",
        /// A message that was answered `250`, or taken into custody, is gone.
        LOST = "lost",
        /// The state database failed.
        STATE_DB = "state_db",
        /// A message couldn't be sealed.
        SEAL = "seal",
        /// A message couldn't be opened (wrong key or corruption).
        OPEN = "open",
        /// A message was sealed to an unexpected key set.
        PINNING = "pinning",
        /// Downstream refused or failed a delivery.
        DELIVERY = "delivery",
        /// Mail went to a fallback mailbox: an alias, a target or an account is misconfigured.
        FALLBACK = "fallback",
        /// The link between relay and drain failed, or an offer didn't go through.
        HANDOFF = "handoff",
        /// A TLS certificate couldn't be loaded or reloaded.
        TLS = "tls",
        /// DNS lookups for authentication failed.
        DNS = "dns",
        /// `OpenID` Connect sign-in failed on the provider's side.
        OIDC = "oidc",
        /// A message has been queued longer than `max_age`.
        QUEUE_AGE = "queue_age",
        /// The queue is above its high-water mark and refusing new mail.
        QUEUE_FULL = "queue_full",
        /// A thread panicked. The process then aborts.
        PANIC = "panic",
        /// The Landlock sandbox isn't fully in force.
        SANDBOX = "sandbox",
        /// The memory limit is below what the config may need.
        MEMORY = "memory",
        /// A stored file, or a frame in one, doesn't verify.
        DAMAGE = "damage",
        /// The volume went back in time: a client holds a token from a commit that hasn't happened, or
        /// the writer's term goes backwards.
        ROLLBACK = "rollback",
        /// A certificate is close to expiring, or already has.
        CERTIFICATE = "certificate",
        /// A message couldn't be parsed. It's stored as it came, and flagged.
        PARSE = "parse",
        /// A setting has no effect.
        CONFIG = "config",
        /// Shutdown signals can't be listened for, or a second one cut the shutdown short.
        SIGNAL = "signal",
    }
}

/// Logged warnings and errors: one count for each of [`kind::ALL`], then one for the rest.
static ERRORS: [AtomicU64; kind::ALL.len() + 1] = [const { AtomicU64::new(0) }; _];

/// How many warnings and errors hopmail's own code has logged since the last call, by `kind`, once
/// [`init`] has run. One that the log filter hides counts too. One without a kind from
/// [`kind::ALL`] is under `other`.
pub fn take_errors() -> BTreeMap<&'static str, u64> {
    let kinds = kind::ALL.iter().copied().chain(["other"]);
    kinds
        .zip(&ERRORS)
        .map(|(kind, count)| (kind, count.swap(0, Ordering::Relaxed)))
        .filter(|(_, count)| *count > 0)
        .collect()
}

/// Counts what's logged for [`take_errors`]. It neither logs, locks nor allocates, so it can't get
/// in its own way, not even in a panic.
struct CountErrors;

impl CountErrors {
    /// Only events of hopmail's own: a dependency's have no kind, and nobody decided that they
    /// matter. Not `tracing::enabled!`, which asks whether a line would be shown.
    fn counts(metadata: &Metadata<'_>) -> bool {
        metadata.is_event()
            && *metadata.level() <= Level::WARN
            && metadata.target().starts_with("hopmail")
    }
}

impl<S> Filter<S> for CountErrors {
    fn enabled(&self, metadata: &Metadata<'_>, _: &Context<'_, S>) -> bool {
        Self::counts(metadata)
    }

    /// Never "always", though it's always the same: then an event isn't asked about, and what
    /// `tracing::enabled!` was told just before it on this thread would hold for it too.
    fn callsite_enabled(&self, metadata: &'static Metadata<'static>) -> Interest {
        if Self::counts(metadata) {
            Interest::sometimes()
        } else {
            Interest::never()
        }
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(LevelFilter::WARN)
    }
}

impl<S: Subscriber> Layer<S> for CountErrors {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let mut kind = KindOf(kind::ALL.len());
        event.record(&mut kind);
        ERRORS[kind.0].fetch_add(1, Ordering::Relaxed);
    }
}

/// The registry with [`CountErrors`] on it.
type Counted = Layered<Filtered<CountErrors, CountErrors, Registry>, Registry>;

/// Where in [`ERRORS`] an event belongs.
struct KindOf(usize);

impl Visit for KindOf {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "kind"
            && let Some(known) = kind::ALL.iter().position(|kind| *kind == value)
        {
            self.0 = known;
        }
    }

    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}

/// Keeps trace export alive; flushes on drop.
pub struct Guard {
    #[cfg(feature = "otlp")]
    provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        #[cfg(feature = "otlp")]
        if let Some(p) = self.provider.take() {
            let _ = p.shutdown();
        }
    }
}

/// Builds the log filter: `RUST_LOG` wins, then `-v`/`-q`, then the config's `level`.
pub fn filter(log: &LogConfig, verbosity: i8) -> Result<EnvFilter, String> {
    if let Ok(env) = std::env::var("RUST_LOG")
        && !env.is_empty()
    {
        return EnvFilter::try_new(env).map_err(|e| format!("RUST_LOG: {e}"));
    }
    let base = match verbosity {
        i8::MIN..=-2 => "error".to_owned(),
        -1 => "warn".to_owned(),
        0 => log.level.clone(),
        1 => "debug".to_owned(),
        _ => "trace".to_owned(),
    };
    // Dependencies are noisy at debug and below; keep them at info unless asked by name. A full
    // directive (`hickory_net=debug,info`) is taken as written.
    let bare_verbose = matches!(base.trim(), "debug" | "trace");
    let base = if bare_verbose {
        format!("info,hopmail={base},hopmail_core={base},hopmail_relay={base},hopmail_drain={base}")
    } else {
        base
    };
    EnvFilter::try_new(&base).map_err(|e| format!("log.level `{base}`: {e}"))
}

/// What [`init`] installs. The filter decides what's shown and given to `traces`, not what's
/// counted.
fn subscriber<T>(format: LogFormat, filter: EnvFilter, traces: Option<T>) -> impl Subscriber
where
    T: Layer<Counted> + Send + Sync + 'static,
{
    let fmt = match format {
        LogFormat::Json => tracing_subscriber::fmt::layer()
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .with_span_list(true)
            .with_target(true)
            .with_writer(std::io::stderr)
            .boxed(),
        LogFormat::Pretty => tracing_subscriber::fmt::layer()
            .with_target(true)
            .with_writer(std::io::stderr)
            .boxed(),
    };
    tracing_subscriber::registry()
        .with(CountErrors.with_filter(CountErrors))
        .with(fmt.and_then(traces).with_filter(filter))
}

/// Installs the global subscriber and panic hook. Call once, first thing.
pub fn init(
    log: &LogConfig,
    telemetry: &TelemetryConfig,
    verbosity: i8,
    service: &str,
) -> Result<Guard, String> {
    let filter = filter(log, verbosity)?;
    REFUSALS_AT_DEBUG.store(log.refusals == RefusalLevel::Debug, Ordering::Relaxed);

    #[cfg(feature = "otlp")]
    let guard = {
        let (layer, provider) = match &telemetry.otlp_endpoint {
            Some(endpoint) => {
                let (layer, provider) = otlp_layer(endpoint, telemetry.otlp_sample_ratio, service)?;
                (Some(layer), Some(provider))
            }
            None => (None, None),
        };
        subscriber(log.format, filter, layer)
            .try_init()
            .map_err(|e| e.to_string())?;
        Guard { provider }
    };
    #[cfg(not(feature = "otlp"))]
    let guard = {
        let _ = service;
        subscriber(
            log.format,
            filter,
            None::<tracing_subscriber::layer::Identity>,
        )
        .try_init()
        .map_err(|e| e.to_string())?;
        if telemetry.otlp_endpoint.is_some() {
            tracing::warn!(
                kind = kind::CONFIG,
                "telemetry.otlp_endpoint is set but this binary was built without the `otlp` feature"
            );
        }
        Guard {}
    };

    install_panic_hook();
    Ok(guard)
}

#[cfg(feature = "otlp")]
fn otlp_layer<S>(
    endpoint: &str,
    ratio: Option<f64>,
    service: &str,
) -> Result<(impl Layer<S>, opentelemetry_sdk::trace::SdkTracerProvider), String>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    use opentelemetry::trace::TracerProvider as _;
    use opentelemetry_otlp::WithExportConfig as _;

    let endpoint = format!("{}/v1/traces", endpoint.trim_end_matches('/'));
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(endpoint)
        .build()
        .map_err(|e| format!("OTLP exporter: {e}"))?;
    let sampler = opentelemetry_sdk::trace::Sampler::ParentBased(Box::new(
        opentelemetry_sdk::trace::Sampler::TraceIdRatioBased(ratio.unwrap_or(1.0)),
    ));
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .with_sampler(sampler)
        .with_resource(
            opentelemetry_sdk::Resource::builder()
                .with_service_name(service.to_owned())
                .with_attribute(opentelemetry::KeyValue::new(
                    "service.version",
                    env!("CARGO_PKG_VERSION"),
                ))
                .build(),
        )
        .build();
    let layer = tracing_opentelemetry::layer().with_tracer(provider.tracer("hopmail"));
    Ok((layer, provider))
}

/// Panics become one structured error line, so they're caught by the same alerts as errors.
/// Logs a panic's location, never its message: a message can carry whatever the panicking code
/// was holding (an address, a header, a key). No backtrace is captured either. With the release
/// profile's `panic = "abort"`, the process ends right after.
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()));
        let shown = tracing::enabled!(Level::ERROR);
        // Even if it isn't shown, it's counted.
        tracing::error!(kind = kind::PANIC, location, "panic");
        if !shown {
            let _ = writeln!(
                std::io::stderr(),
                "panic at {}",
                location.as_deref().unwrap_or("an unknown location")
            );
        }
    }));
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tracing::span::{Attributes, Id};

    use super::*;

    fn log(level: &str) -> Guard {
        let log = LogConfig {
            level: level.into(),
            ..LogConfig::default()
        };
        init(&log, &TelemetryConfig::default(), 0, "test").unwrap()
    }

    /// nextest runs each test in its own process, so each has its own subscriber and count.
    #[test]
    fn what_hopmail_core_logs_is_counted_once_by_kind() {
        let _guard = log("info");
        crate::harden::report(crate::harden::SandboxStatus::Off);
        crate::harden::report(crate::harden::SandboxStatus::Full);
        assert_eq!(take_errors(), [(kind::SANDBOX, 1)].into());
        assert_eq!(take_errors(), BTreeMap::new());
    }

    #[test]
    fn what_the_filter_hides_is_counted_and_still_hidden() {
        if std::env::var_os("RUST_LOG").is_some() {
            return;
        }
        let _guard = log("off");
        assert!(!tracing::enabled!(Level::ERROR));
        tracing::warn!(kind = kind::TLS, "hidden");
        let _ = std::panic::catch_unwind(|| panic!("hidden too"));
        assert_eq!(take_errors(), [(kind::PANIC, 1), (kind::TLS, 1)].into());
    }

    /// Asking whether a line would be shown leaves nothing behind that hides the next from the count.
    #[test]
    fn a_line_after_a_question_about_the_filter_is_counted() {
        let _guard = log("info");
        for _ in 0..2 {
            let _ = tracing::enabled!(Level::ERROR);
            tracing::error!(kind = kind::TLS, "counted");
        }
        let _ = std::panic::catch_unwind(|| panic!("counted"));
        assert_eq!(take_errors(), [(kind::PANIC, 1), (kind::TLS, 2)].into());
    }

    #[test]
    fn only_hopmails_own_warnings_and_errors_are_counted() {
        let _guard = log("trace");
        tracing::info!(kind = kind::TLS, "nothing's wrong");
        tracing::error!(target: "rustls::conn", "a dependency's");
        tracing::error!(target: "hopmail_server::tls", kind = kind::TLS, "ours");
        tracing::error!("no kind");
        tracing::warn!(kind = "ada@example.org", "not a kind");
        assert_eq!(take_errors(), [(kind::TLS, 1), ("other", 2)].into());
    }

    /// Stands in for the OTLP layer: keeps the name of each span and the level of each event.
    #[derive(Clone, Default)]
    struct Traces(Arc<Mutex<Vec<String>>>);

    impl<S: Subscriber> Layer<S> for Traces {
        fn on_new_span(&self, span: &Attributes<'_>, _: &Id, _: Context<'_, S>) {
            let name = span.metadata().name().to_owned();
            self.0.lock().unwrap().push(name);
        }

        fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
            let level = event.metadata().level().to_string();
            self.0.lock().unwrap().push(level);
        }
    }

    #[test]
    fn what_the_filter_hides_is_not_traced() {
        let traces = Traces::default();
        let filter = EnvFilter::new("error");
        let subscriber = subscriber(LogFormat::Json, filter, Some(traces.clone()));
        tracing::subscriber::with_default(subscriber, || {
            let _hidden = tracing::info_span!("hidden").entered();
            tracing::info!("hidden");
            tracing::warn!(kind = kind::TLS, "hidden, but counted");
            let _shown = tracing::error_span!("shown").entered();
            tracing::error!(kind = kind::TLS, "shown");
        });
        assert_eq!(*traces.0.lock().unwrap(), ["shown", "ERROR"]);
        assert_eq!(take_errors(), [(kind::TLS, 2)].into());
    }

    #[test]
    fn verbosity_overrides_the_configured_level() {
        // SAFETY of the assertion: RUST_LOG must be unset in the test environment for this to
        // be meaningful; when it is set the filter comes from it and this test is vacuous.
        if std::env::var_os("RUST_LOG").is_some() {
            return;
        }
        let log = LogConfig::default();
        assert_eq!(filter(&log, 0).unwrap().to_string(), "info");
        assert!(
            filter(&log, 1)
                .unwrap()
                .to_string()
                .contains("hopmail_relay=debug")
        );
        assert_eq!(filter(&log, -2).unwrap().to_string(), "error");
        let debug = LogConfig {
            level: "debug".into(),
            ..LogConfig::default()
        };
        let f = filter(&debug, 0).unwrap().to_string();
        assert!(
            f.contains("hopmail_drain=debug") && f.contains("info"),
            "{f}"
        );
        let exact = LogConfig {
            level: "hickory_net=debug,warn".into(),
            ..LogConfig::default()
        };
        assert_eq!(
            filter(&exact, 0).unwrap().to_string(),
            "hickory_net=debug,warn"
        );
        let bad = LogConfig {
            level: "info,=[".into(),
            ..LogConfig::default()
        };
        assert!(filter(&bad, 0).is_err());
    }
}
