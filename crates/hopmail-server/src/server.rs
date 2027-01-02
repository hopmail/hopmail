//! The commands that need processes: running the server, making its volume, and reaching a server
//! that runs.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hopmail_core::telemetry::kind;
use prometheus_client::registry::Registry;
use tokio::net::{UnixListener, UnixStream};

use crate::channel::{self, Channel, Down, Up};
use crate::config::Config;
use crate::first_start::{self, Terminal};
use crate::metrics::{Readiness, ServerMetrics};
use crate::role::{Role, Settings};
use crate::store::{Access, Link, StoreClient, max_frame};
use crate::supervisor::{Handle, Launch, Plan, Supervisor, ThisBinary};

/// How long the store may take to say that it's up, when its volume is made.
const UP: Duration = Duration::from_secs(60);

/// Runs the server until it's told to stop.
pub async fn run(config: Config, verbosity: i8) -> Result<(), String> {
    // Everything that can fail for good does so before there's a process.
    let control = Control::bind(&config.control).await?;
    let plan = Plan {
        listeners: listen(&config)?,
        settings: Role::ALL
            .into_iter()
            .filter_map(|role| Some((role, Settings::new(&config, role, verbosity)?)))
            .collect(),
    };
    let mut registry = Registry::default();
    hopmail_core::ops::register_build_info(&mut registry);
    let metrics = ServerMetrics::new(&mut registry);
    let readiness = Readiness::default();
    let (supervisor, handle) = Supervisor::new(
        Arc::new(ThisBinary),
        plan,
        metrics.clone(),
        readiness.clone(),
    );

    let stop = hopmail_core::cli::signals();
    let ops = config.telemetry.listen.map(|addr| {
        let mut stop = stop.clone();
        let ready = Arc::new(move || readiness.check());
        let stopped = async move {
            let _ = stop.wait_for(|stop| *stop).await;
        };
        tokio::spawn(hopmail_core::ops::serve(
            addr,
            Arc::new(registry),
            ready,
            stopped,
        ))
    });
    let hangups = tokio::spawn(reload_on_hangup(handle.clone()));
    let commands = tokio::spawn(control.serve(handle));
    let mut running = tokio::spawn(supervisor.run(stop));
    let ran = match ops {
        None => running.await,
        Some(ops) => tokio::select! {
            ran = &mut running => ran,
            // It only ends early if it can't listen. Nobody would see that the server runs blind.
            Err(e) = async { ops.await.map_err(|e| e.to_string()).flatten() } => {
                metrics.count(kind::PANIC);
                tracing::error!(kind = kind::PANIC, error = e, "no metrics or health checks");
                running.await
            }
        },
    };
    hangups.abort();
    commands.abort();
    ran.map_err(|e| e.to_string())?
}

/// The listening socket of each front end.
fn listen(config: &Config) -> Result<BTreeMap<Role, OwnedFd>, String> {
    let lmtp = config.lmtp.as_ref().map(|l| &l.listener);
    let fronts = [
        (Role::Lmtp, lmtp),
        (Role::Imap, config.imap.as_ref()),
        (Role::Jmap, config.jmap.as_ref()),
    ];
    let mut listeners = BTreeMap::new();
    for (role, listener) in fronts {
        let Some(listener) = listener else { continue };
        let listening = std::net::TcpListener::bind(listener.listen)
            .map_err(|e| format!("server.{role}.listen {}: {e}", listener.listen))?;
        listeners.insert(role, listening.into());
    }
    Ok(listeners)
}

async fn reload_on_hangup(handle: Handle) {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut hangup) = signal(SignalKind::hangup()) else {
        return;
    };
    while hangup.recv().await.is_some() {
        handle.reload().await;
    }
}

/// The socket administrators' commands come in by. Whoever can open the file is an administrator:
/// the server's own user, and root.
pub struct Control {
    path: PathBuf,
    listener: UnixListener,
}

impl Control {
    /// Makes the socket. One that's there and answers belongs to another server; one that doesn't
    /// is left from a server that had no time to take it away.
    pub async fn bind(path: &Path) -> Result<Self, String> {
        let failed = |e: io::Error| format!("server.control {}: {e}", path.display());
        if let Some(directory) = path.parent() {
            hopmail_core::cli::create_private_dir(directory).map_err(failed)?;
        }
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(failed(e)),
            Ok(there) if !there.file_type().is_socket() => {
                return Err(failed(io::Error::other("something else is there")));
            }
            Ok(_) => match UnixStream::connect(path).await {
                Ok(_) => return Err(failed(io::Error::other("a server runs here already"))),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path).map_err(failed)?;
                }
                Err(e) => return Err(failed(e)),
            },
        }
        let listener = UnixListener::bind(path).map_err(failed)?;
        let path = path.to_owned();
        // `main` set the umask; this says so where it matters.
        let owner = std::os::unix::fs::PermissionsExt::from_mode(0o600);
        std::fs::set_permissions(&path, owner)
            .map_err(|e| format!("server.control {}: {e}", path.display()))?;
        Ok(Self { path, listener })
    }

    async fn serve(self, handle: Handle) {
        loop {
            let Ok((stream, _)) = self.listener.accept().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            let own = rustix::process::geteuid().as_raw();
            let peer = stream.peer_cred().map(|peer| peer.uid());
            if !matches!(peer, Ok(uid) if uid == own || uid == 0) {
                continue;
            }
            // It goes to the store unread, and the supervisor keeps nothing of it.
            if let Ok(stream) = stream.into_std() {
                handle.administer(stream.into()).await;
            }
        }
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Connects to the server that runs with `config`, as an administrator.
pub async fn connect(config: &Config) -> Result<StoreClient, String> {
    let path = config.control.display();
    let stream = UnixStream::connect(&config.control)
        .await
        .map_err(|e| format!("no server answers at {path} ({e}): is it running, and as you?"))?;
    let link = Link::default();
    link.connect(stream, max_frame(config.max_message_size.bytes()))
        .await
        .map_err(|e| format!("the server at {path}: {e}"))?;
    Ok(StoreClient::new(link))
}

/// Makes the volume and its keys with the person at `terminal`. The keys are made in a store of its
/// own, as confined as any.
pub async fn init(
    config: &Config,
    verbosity: i8,
    launch: &dyn Launch,
    terminal: &mut dyn Terminal,
) -> Result<(), String> {
    if UnixStream::connect(&config.control).await.is_ok() {
        return Err("the server is running, so its volume is ready".to_owned());
    }
    let settings = Settings::first_start(config, verbosity).ok_or("no store")?;
    let gone = |e: io::Error| format!("the store's process: {e}");
    let (ours, theirs) = channel::pair().map_err(gone)?;
    let mut process = launch.launch(Role::Store, theirs).map_err(gone)?;
    let channel = Channel::new(ours).map_err(gone)?;
    let start = Down::Start(Box::new(settings));
    channel.send(&start, None).await.map_err(gone)?;
    let up = async {
        loop {
            match channel.receive::<Up>().await.map_err(gone)? {
                Some((Up::Ready, _)) => return Ok(()),
                Some((Up::Refuse(why) | Up::Failed(why), _)) => return Err(why),
                Some(_) => {}
                None => return Err("the store's process ended".to_owned()),
            }
        }
    };
    tokio::time::timeout(UP, up)
        .await
        .map_err(|_| "the store doesn't start")??;

    let (ours, theirs) = channel::stream_pair().map_err(gone)?;
    let peer = Down::Peer(Access::administrator());
    channel.send(&peer, Some(theirs)).await.map_err(gone)?;
    let link = Link::default();
    let stream = channel::stream(ours).map_err(gone)?;
    link.connect(stream, max_frame(config.max_message_size.bytes()))
        .await
        .map_err(|e| format!("the store's process: {e}"))?;
    let conversed = first_start::converse(&StoreClient::new(link), terminal).await;
    let _ = channel.send(&Down::Stop, None).await;
    if tokio::time::timeout(Duration::from_secs(5), process.wait())
        .await
        .is_err()
    {
        process.kill();
    }
    conversed
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    #[tokio::test]
    async fn the_control_socket_is_its_owners() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run/server.sock");
        let control = Control::bind(&path).await.unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);
        let second = Control::bind(&path).await.err().unwrap();
        assert!(second.contains("already"), "{second}");
        drop(control);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn a_socket_left_behind_is_replaced_and_nothing_else_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("server.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        drop(Control::bind(&path).await.unwrap());
        std::fs::write(&path, "precious").unwrap();
        assert!(Control::bind(&path).await.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"precious");
    }
}
