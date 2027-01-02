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

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    use async_trait::async_trait;

    use super::*;
    use crate::first_start::tests::{Does, person};
    use crate::process;
    use crate::supervisor::tests::{Task, in_memory};
    use crate::supervisor::{Exit, Process};

    /// What the store that's launched does.
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Works,
        Refuses,
        Fails,
        Ends,
        SaysNothing,
        NeverStops,
    }

    struct One {
        does: Kind,
        launched: Mutex<Vec<Role>>,
        ended: Arc<AtomicUsize>,
        killed: Arc<AtomicUsize>,
    }

    /// A task, and how it came to its end.
    struct Watched(Task, Arc<AtomicUsize>, Arc<AtomicUsize>);

    #[async_trait]
    impl Process for Watched {
        async fn wait(&mut self) -> Exit {
            let exit = self.0.wait().await;
            self.1.fetch_add(1, SeqCst);
            exit
        }
        fn kill(&mut self) {
            self.2.fetch_add(1, SeqCst);
            self.0.kill();
        }
    }

    impl Launch for One {
        fn launch(&self, role: Role, channel: OwnedFd) -> io::Result<Box<dyn Process>> {
            self.launched.lock().unwrap().push(role);
            let does = self.does;
            let task = tokio::spawn(async move {
                let channel = Channel::new(channel).unwrap();
                let Some((Down::Start(settings), _)) = channel.receive().await.unwrap() else {
                    panic!("the settings come first");
                };
                let open = |settings, parsers| in_memory(settings, parsers, true);
                let up = match does {
                    Kind::Works => {
                        return process::run_with(role, *settings, None, channel, open, async {
                            Ok(())
                        })
                        .await;
                    }
                    Kind::NeverStops => {
                        let _ = process::run_with(role, *settings, None, channel, open, async {
                            Ok(())
                        })
                        .await;
                        return std::future::pending().await;
                    }
                    Kind::SaysNothing => return std::future::pending().await,
                    Kind::Ends => return Ok(()),
                    Kind::Refuses => Up::Refuse("the disk is full".into()),
                    Kind::Fails => Up::Failed("no such key".into()),
                };
                channel.send(&up, None).await.unwrap();
                Ok(())
            });
            let (ended, killed) = (self.ended.clone(), self.killed.clone());
            Ok(Box::new(Watched(Task(Some(task)), ended, killed)))
        }
    }

    struct Tried {
        ended: Result<(), String>,
        launched: Vec<Role>,
        finished: usize,
        killed: usize,
        took: Duration,
    }

    fn config(directory: &Path) -> Config {
        let at = |path: &str| directory.join(path).display().to_string();
        let text = format!(
            "[server]\nhostname = \"mail.example.org\"\ndomains = [\"example.org\"]\n\
             volume = \"{}\"\nroot_key = \"{}\"\ncontrol = \"{}\"\n\
             tls = {{ cert = \"/tls/c.pem\", key = \"/tls/k.pem\" }}\nimap = {{}}",
            at("volume"),
            at("keys/root.key"),
            at("run/server.sock"),
        );
        Config::parse(&text).unwrap()
    }

    async fn try_init(config: &Config, does: Kind, person_does: Vec<Does>) -> Tried {
        let launch = One {
            does,
            launched: Mutex::default(),
            ended: Arc::default(),
            killed: Arc::default(),
        };
        let began = tokio::time::Instant::now();
        let ended = init(config, 0, &launch, &mut person(person_does)).await;
        Tried {
            ended,
            launched: launch.launched.into_inner().unwrap(),
            finished: launch.ended.load(SeqCst),
            killed: launch.killed.load(SeqCst),
            took: began.elapsed(),
        }
    }

    /// KEY.5.
    #[tokio::test(start_paused = true)]
    async fn init_makes_the_volume_in_a_store_of_its_own_and_stops_it() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        let typed = || vec![Does::PressesEnter, Does::TypesIt];
        let tried = try_init(&config, Kind::Works, typed()).await;
        assert_eq!(tried.ended, Ok(()));
        assert_eq!(tried.launched, [Role::Store]);
        assert_eq!((tried.finished, tried.killed), (1, 0));

        // Whoever leaves hears so, and the store stops all the same.
        let tried = try_init(&config, Kind::Works, vec![Does::PressesEnter]).await;
        assert!(tried.ended.unwrap_err().contains("wasn't typed back"));
        assert_eq!((tried.finished, tried.killed), (1, 0));

        let tried = try_init(&config, Kind::NeverStops, typed()).await;
        assert_eq!(tried.ended, Ok(()));
        assert_eq!((tried.finished, tried.killed), (0, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn init_says_why_the_store_does_not_start() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        for (does, why) in [
            (Kind::Refuses, "the disk is full"),
            (Kind::Fails, "no such key"),
            (Kind::Ends, "the store's process ended"),
        ] {
            let tried = try_init(&config, does, vec![]).await;
            assert_eq!(tried.ended, Err(why.to_owned()));
            assert!(tried.took < UP);
        }
        let tried = try_init(&config, Kind::SaysNothing, vec![]).await;
        assert_eq!(tried.ended, Err("the store doesn't start".to_owned()));
        assert!(tried.took >= UP);
    }

    #[tokio::test]
    async fn init_leaves_a_running_server_alone() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path());
        let _control = Control::bind(&config.control).await.unwrap();
        let tried = try_init(&config, Kind::Works, vec![]).await;
        assert!(tried.ended.unwrap_err().contains("is running"));
        assert_eq!(tried.launched, []);
    }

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
