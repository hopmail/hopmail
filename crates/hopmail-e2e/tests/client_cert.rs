//! The drain and a mail server that takes mail only from a client certificate, over STARTTLS.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use hopmail_core::config::{Deliver, DrainFile, RelayFile};
use hopmail_core::secret::ExposeSecret as _;
use hopmail_core::telemetry::kind;
use hopmail_drain::deliver::{Downstream, Outcome};
use hopmail_e2e::harness::{
    free_port, free_udp_port, link_key, lmtp_tls_sink, send, wait_for_port, wait_until,
};
use rcgen::{CertificateParams, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, SupportedProtocolVersion};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

const DAY: Duration = Duration::from_hours(24);

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert: rcgen::Certificate,
}

impl Ca {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        Self {
            issuer: Issuer::new(params, key),
            cert,
        }
    }

    /// A certificate for `name` that began 30 days ago and ends in `days`, and its key.
    fn sign(&self, name: &str, days: u32) -> (rcgen::Certificate, KeyPair) {
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.not_before = (SystemTime::now() - DAY * 30).into();
        params.not_after = (SystemTime::now() + DAY * days).into();
        let key = KeyPair::generate().unwrap();
        (params.signed_by(&key, &self.issuer).unwrap(), key)
    }

    /// The same, in `cert.pem` and `key.pem` in `dir`.
    fn write(&self, dir: &Path, name: &str, days: u32) -> CertificateDer<'static> {
        let (cert, key) = self.sign(name, days);
        std::fs::write(dir.join("cert.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("key.pem"), key.serialize_pem()).unwrap();
        cert.der().clone()
    }

    /// TLS for a server called `name` that wants a client certificate from this CA.
    fn server(&self, name: &str, version: &'static SupportedProtocolVersion) -> ServerConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        let provider = hopmail_core::tls::provider();
        let clients =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let (cert, key) = self.sign(name, 90);
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_client_cert_verifier(clients)
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap()
    }
}

/// A mail server on loopback, the certificates it was shown and the mail it took.
struct Server {
    addr: SocketAddr,
    peers: mpsc::UnboundedReceiver<CertificateDer<'static>>,
    mail: mpsc::UnboundedReceiver<(String, String)>,
}

impl Server {
    async fn start(tls: ServerConfig) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shown, peers) = mpsc::unbounded_channel();
        let (took, mail) = mpsc::unbounded_channel();
        let reply = Arc::new(Mutex::new("250 2.0.0 delivered"));
        let tls = Arc::new(tls).into();
        tokio::spawn(lmtp_tls_sink(listener, tls, shown, reply, took));
        Self { addr, peers, mail }
    }

    /// The subject line of the next message, and the certificate it came with.
    async fn next(&mut self) -> (String, CertificateDer<'static>) {
        let (_, mail) = tokio::time::timeout(Duration::from_secs(15), self.mail.recv())
            .await
            .expect("delivered within 15s")
            .unwrap();
        let subject = mail.lines().find(|l| l.starts_with("Subject:")).unwrap();
        (subject.to_owned(), self.peers.recv().await.unwrap())
    }
}

/// `drain.deliver` for the server at `port`, with the files in `dir`.
fn deliver(dir: &Path, port: u16) -> String {
    let dir = dir.display();
    format!(
        r#"{{ lmtp = "localhost:{port}", timeout = "5s", starttls = "require", ca = "{dir}/ca.pem", cert = "{dir}/cert.pem", key = "{dir}/key.pem" }}"#
    )
}

/// From the relay to a server that wants a certificate, which is renewed on the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_goes_out_with_the_certificate_in_the_files() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), Ca::new());
    let p = |f: &str| -> PathBuf { dir.path().join(f) };
    std::fs::write(p("ca.pem"), ca.cert.pem()).unwrap();
    let first = ca.write(dir.path(), "mx.example.org", 90);
    let mut server = Server::start(ca.server("localhost", &rustls::version::TLS13)).await;

    let keys = hopmail_core::seal::generate();
    std::fs::write(p("drain.key"), keys.identity.expose_secret()).unwrap();
    std::fs::write(
        p("directory.key"),
        hopmail_core::hash::HashKey::generate().to_hex().as_str(),
    )
    .unwrap();
    let (smtp, link) = (free_port(), free_udp_port());
    let (relay_key, drain_key) = (
        link_key(&p("relay-link.key")),
        link_key(&p("drain-link.key")),
    );
    let at = dir.path().display();
    let relay = RelayFile::parse(&format!(
        r#"
[relay]
hostname = "mx.example.org"
domains = ["example.org"]
listen = "127.0.0.1:{smtp}"
data_dir = "{at}/relay"
directory_key_file = "{at}/directory.key"
default_target = "me@mail.internal"
seal = {{ recipients = ["{}"] }}
limits = {{ banner_delay = "0s" }}

[relay.link]
listen = "127.0.0.1:{link}"
key = "{at}/relay-link.key"
drain_key = "{drain_key}"
"#,
        keys.recipient
    ))
    .unwrap()
    .relay;
    let drain = DrainFile::parse(&format!(
        r#"
[drain]
data_dir = "{at}/drain"
retry_interval = "300ms"
identities = ["{at}/drain.key"]
expect_stanzas = 1
deliver = {}

[drain.link]
relay = "127.0.0.1:{link}"
key = "{at}/drain-link.key"
relay_key = "{relay_key}"
"#,
        deliver(dir.path(), server.addr.port())
    ))
    .unwrap()
    .drain;

    let (stop, stopped) = watch::channel(false);
    let mut registry = prometheus_client::registry::Registry::default();
    let parts = hopmail_relay::run::open(&relay, &mut registry).unwrap();
    add_alias(&parts).await;
    let deps = hopmail_relay::run::Deps {
        verify: Arc::new(hopmail_relay::auth::Offline::default()),
    };
    tokio::spawn(hopmail_relay::run::run(
        parts,
        deps,
        registry,
        None,
        stopped.clone(),
    ));
    wait_for_port(smtp).await;
    let mut registry = prometheus_client::registry::Registry::default();
    let prepared = hopmail_drain::run::prepare(&drain, &mut registry).unwrap();
    let metrics = prepared.metrics.clone();
    tokio::spawn(hopmail_drain::run::run(
        drain, prepared, registry, None, stopped,
    ));
    let warned = || {
        let labels = vec![("kind", kind::CERTIFICATE.to_owned())];
        metrics.errors.get_or_create(&labels).get()
    };

    let sent = send(smtp, "shop@example.org", "Subject: one\r\n\r\nbody").await;
    assert!(sent.starts_with("250"), "{sent}");
    assert_eq!(server.next().await, ("Subject: one".to_owned(), first));
    assert_eq!(warned(), 0);

    // The next one ends soon, which is told as soon as it's in use.
    let second = ca.write(dir.path(), "mx.example.org", 5);
    let hangup = std::process::Command::new("kill")
        .args(["-HUP", &std::process::id().to_string()])
        .status();
    assert!(hangup.unwrap().success());
    wait_until("the renewed certificate is in use", || warned() == 1).await;
    let sent = send(smtp, "shop@example.org", "Subject: two\r\n\r\nbody").await;
    assert!(sent.starts_with("250"), "{sent}");
    assert_eq!(server.next().await, ("Subject: two".to_owned(), second));
    stop.send(true).unwrap();
}

async fn add_alias(parts: &hopmail_relay::run::Parts) {
    let user = hopmail_relay::model::User {
        id: "local:me".into(),
        name: "me".into(),
        sealed_target: None,
        account_public: None,
        admin: true,
        chosen_alias_limit: 10,
        created_at: 0,
    };
    parts.aliases.ensure_user(user).await.unwrap();
    let alias = hopmail_relay::aliases::NewAlias {
        email: Some("shop@example.org".into()),
        state: Some(hopmail_relay::model::AliasState::Enabled),
        ..Default::default()
    };
    parts.aliases.create("local:me", alias).await.unwrap();
}

/// Whoever isn't the configured server, or doesn't want this client, gets no mail, and it waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_waits_unless_both_sides_know_each_other_over_tls_1_3() {
    let (ca, other) = (Ca::new(), Ca::new());
    let v13 = &rustls::version::TLS13;
    for (what, tls, client, with_cert, fine) in [
        (
            "as it should be",
            ca.server("localhost", v13),
            &ca,
            true,
            true,
        ),
        (
            "another server's name",
            ca.server("mail.test", v13),
            &ca,
            true,
            false,
        ),
        (
            "an older TLS",
            ca.server("localhost", &rustls::version::TLS12),
            &ca,
            true,
            false,
        ),
        (
            "another CA's client",
            ca.server("localhost", v13),
            &other,
            true,
            false,
        ),
        (
            "no certificate",
            ca.server("localhost", v13),
            &ca,
            false,
            false,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ca.pem"), ca.cert.pem()).unwrap();
        client.write(dir.path(), "mx.example.org", 90);
        let mut server = Server::start(tls).await;
        let text = format!("deliver = {}", deliver(dir.path(), server.addr.port()));
        let mut config = config(&text);
        if !with_cert {
            (config.cert, config.key) = (None, None);
        }
        let outcome = Downstream::new(&config)
            .unwrap()
            .deliver(
                "a@shop.test",
                "me@mail.internal",
                b"",
                b"Subject: t\r\n\r\nhi\r\n",
            )
            .await;
        assert_eq!(
            matches!(outcome, Outcome::Delivered(_)),
            fine,
            "{what}: {outcome:?}"
        );
        assert_eq!(
            matches!(outcome, Outcome::TempFail(_)),
            !fine,
            "{what}: {outcome:?}"
        );
        assert_eq!(server.mail.try_recv().is_ok(), fine, "{what}");
    }
}

/// `deliver` out of a drain's config that has nothing else of note.
fn config(deliver: &str) -> Deliver {
    let example = include_str!("../../../examples/drain.toml");
    let text: Vec<_> = example
        .lines()
        .map(|l| {
            if l.starts_with("deliver = ") {
                deliver
            } else {
                l
            }
        })
        .collect();
    DrainFile::parse(&text.join("\n")).unwrap().drain.deliver
}
