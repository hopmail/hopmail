//! Starts the roles, hands each its sockets (ARC.15), and starts one that dies again without
//! touching the rest (ARC.16).
//!
//! It's the only part that starts processes, and it reads nothing a stranger sends. It makes the
//! sockets between roles but keeps neither end, so it sees nothing that passes through them, an
//! administrator's commands included.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hopmail_core::telemetry::kind;
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::Instant;

use crate::channel::{self, Channel, Down, Up};
use crate::metrics::{Readiness, ServerMetrics};
use crate::role::{Role, Settings};
use crate::store::Access;

/// How long front ends may take to finish what's in hand.
const FINISH: Duration = Duration::from_secs(20);
/// How long the store and the parsers may take after that. Both together stay below the 30 seconds
/// orchestrators give by default.
const CLOSE: Duration = Duration::from_secs(5);
/// The wait before a role is started again: this, then twice as long each time.
const AGAIN: Duration = Duration::from_millis(100);
const AGAIN_AT_MOST: Duration = Duration::from_secs(30);
/// A role that ran this long starts over at the shortest wait.
const SETTLED: Duration = Duration::from_secs(60);
/// Parsers one role may have at a time. The next ones wait for one to end.
const PARSERS: usize = 64;
/// Requests for a parser one role may have waiting. More are forgotten: whoever asks gives up.
const WAITING: usize = 1024;
/// Messages to a process that it hasn't read. One that lets more pile up is stuck.
const UNREAD: usize = 256;

/// How a process ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exit {
    /// Whether it said that all went well.
    pub clean: bool,
    /// Its exit code or signal, for the log.
    pub how: String,
}

/// A running process.
#[async_trait]
pub trait Process: Send {
    /// Waits until it ends. Dropping the future is fine.
    async fn wait(&mut self) -> Exit;
    /// Ends it now.
    fn kill(&mut self);
}

/// Starts processes.
pub trait Launch: Send + Sync {
    /// Starts one that will be `role`, with this end of its channel.
    fn launch(&self, role: Role, channel: OwnedFd) -> io::Result<Box<dyn Process>>;
}

/// Starts this same binary again, whatever has become of its file since.
pub struct ThisBinary;

struct Child(tokio::process::Child);

impl Launch for ThisBinary {
    fn launch(&self, role: Role, channel: OwnedFd) -> io::Result<Box<dyn Process>> {
        let mut command = tokio::process::Command::new("/proc/self/exe");
        command
            .arg0("hopmail-server")
            .args(["role", role.name()])
            .stdin(channel)
            .stdout(std::process::Stdio::null())
            .env_clear()
            .envs(std::env::var_os("RUST_LOG").map(|v| ("RUST_LOG", v)))
            .envs(hopmail_core::crash::environment())
            .current_dir("/")
            // A terminal's Ctrl-C is for the supervisor, which then stops everyone in order.
            .process_group(0)
            .kill_on_drop(true);
        Ok(Box::new(Child(command.spawn()?)))
    }
}

#[async_trait]
impl Process for Child {
    async fn wait(&mut self) -> Exit {
        match self.0.wait().await {
            Ok(status) => Exit {
                clean: status.success(),
                how: status.to_string(),
            },
            Err(e) => Exit {
                clean: false,
                how: e.to_string(),
            },
        }
    }

    fn kill(&mut self) {
        let _ = self.0.start_kill();
    }
}

/// What to run.
pub struct Plan {
    /// What each role that runs here is told. The store and the parser are always among them.
    pub settings: BTreeMap<Role, Settings>,
    /// The listening socket of each front end.
    pub listeners: BTreeMap<Role, OwnedFd>,
}

type Id = u64;

/// A process, from its start until it has ended.
struct Member {
    role: Role,
    down: mpsc::Sender<(Down, Option<OwnedFd>)>,
    kill: Arc<Notify>,
    since: Instant,
    /// Why it said it would end.
    failed: Option<String>,
    /// Whether it was told to end, or a parser has someone to read for.
    dismissed: bool,
    /// For a parser, who asked for it.
    reads_for: Option<Id>,
    /// Parsers it waits for.
    wants: usize,
}

enum Event {
    Said(Id, Up),
    Ended(Id, Exit),
    Again(Role),
}

/// Asks a running supervisor for things.
#[derive(Clone)]
pub struct Handle(mpsc::Sender<Request>);

enum Request {
    Administer(OwnedFd),
    Reload,
}

impl Handle {
    /// Connects an administrator's command to the store. Its stream is closed if there's none.
    pub async fn administer(&self, stream: OwnedFd) {
        let _ = self.0.send(Request::Administer(stream)).await;
    }

    /// Has every front end look whether its files have changed.
    pub async fn reload(&self) {
        let _ = self.0.send(Request::Reload).await;
    }
}

/// The supervisor.
pub struct Supervisor {
    launch: Arc<dyn Launch>,
    plan: Plan,
    metrics: ServerMetrics,
    readiness: Readiness,
    members: BTreeMap<Id, Member>,
    next: Id,
    /// A parser that has nobody yet, so that the next to ask needn't wait for a process to start.
    spare: Option<Id>,
    /// How often in a row each role ended early.
    failures: BTreeMap<Role, u32>,
    /// Roles whose next start is set. Nobody starts them sooner, so each has one retry at most.
    due: BTreeSet<Role>,
    /// Front ends start once the store is ready for the first time (KEY.5).
    opened: bool,
    events: mpsc::Sender<Event>,
    happened: mpsc::Receiver<Event>,
    requests: mpsc::Receiver<Request>,
}

impl Supervisor {
    /// One that will run `plan`.
    pub fn new(
        launch: Arc<dyn Launch>,
        plan: Plan,
        metrics: ServerMetrics,
        readiness: Readiness,
    ) -> (Self, Handle) {
        let (events, happened) = mpsc::channel(64);
        let (handle, requests) = mpsc::channel(16);
        for role in plan.settings.keys() {
            readiness.set(*role, false);
            metrics.up(*role, false);
        }
        let supervisor = Self {
            launch,
            plan,
            metrics,
            readiness,
            members: BTreeMap::new(),
            next: 0,
            spare: None,
            failures: BTreeMap::new(),
            due: BTreeSet::new(),
            opened: false,
            events,
            happened,
            requests,
        };
        (supervisor, Handle(handle))
    }

    /// Runs everything until `stop`, then stops it in order. An error is for a person: the store
    /// can't start.
    pub async fn run(mut self, mut stop: watch::Receiver<bool>) -> Result<(), String> {
        self.start(Role::Store);
        self.start(Role::Parse);
        let mut refused = None;
        loop {
            let event = tokio::select! {
                _ = stop.wait_for(|stop| *stop) => break,
                Some(event) = self.happened.recv() => event,
                Some(request) = self.requests.recv() => {
                    self.request(request);
                    continue;
                }
            };
            match event {
                Event::Said(id, Up::Refuse(why)) if self.is(id, Role::Store) => {
                    refused = Some(why);
                    break;
                }
                other => self.handle(other),
            }
        }
        self.stop().await;
        refused.map_or(Ok(()), Err)
    }

    fn is(&self, id: Id, role: Role) -> bool {
        self.members.get(&id).is_some_and(|m| m.role == role)
    }

    fn one(&self, role: Role) -> Option<Id> {
        let mut all = self.members.iter();
        all.find(|(_, m)| m.role == role).map(|(id, _)| *id)
    }

    fn front_ends(&self) -> Vec<Role> {
        let roles = self.plan.settings.keys().copied();
        roles.filter(|r| r.access().is_some()).collect()
    }

    /// Starts a process of `role`, and has another go later if it can't. Does nothing if that's
    /// already to come.
    fn start(&mut self, role: Role) {
        if self.due.contains(&role) {
            return;
        }
        if let Err(e) = self.try_start(role) {
            self.failed(role, None, &format!("it can't be started: {e}"));
        }
    }

    fn try_start(&mut self, role: Role) -> io::Result<()> {
        let Some(settings) = self.plan.settings.get(&role).cloned() else {
            return Ok(());
        };
        let listener = self.plan.listeners.get(&role);
        let listener = listener.map(OwnedFd::try_clone).transpose()?;
        let (ours, theirs) = channel::pair()?;
        let channel = Arc::new(Channel::new(ours)?);
        let process = self.launch.launch(role, theirs)?;
        self.metrics.started(role);

        let id = self.next;
        self.next += 1;
        let (down, unread) = mpsc::channel(UNREAD);
        let kill = Arc::new(Notify::new());
        tokio::spawn(speak(channel.clone(), unread));
        tokio::spawn(mind(
            id,
            process,
            channel,
            kill.clone(),
            self.events.clone(),
        ));
        let member = Member {
            role,
            down,
            kill,
            since: Instant::now(),
            failed: None,
            dismissed: false,
            reads_for: None,
            wants: 0,
        };
        self.members.insert(id, member);
        self.tell(id, Down::Start(Box::new(settings)), listener);
        match role {
            Role::Parse => self.spare = Some(id),
            Role::Store => {
                for front in self.front_ends() {
                    self.link(front);
                }
            }
            _ => self.link(role),
        }
        Ok(())
    }

    /// Tells a process something, and ends it if it has stopped reading.
    fn tell(&self, id: Id, message: Down, with: Option<OwnedFd>) {
        let Some(member) = self.members.get(&id) else {
            return;
        };
        if let Err(mpsc::error::TrySendError::Full(_)) = member.down.try_send((message, with)) {
            member.kill.notify_one();
        }
    }

    /// Gives two processes the ends of a new stream.
    fn join(&self, one: (Id, Down), other: (Id, Down)) {
        match channel::stream_pair() {
            Ok((a, b)) => {
                self.tell(one.0, one.1, Some(a));
                self.tell(other.0, other.1, Some(b));
            }
            Err(e) => self.report(kind::PANIC, one.0, &format!("no socket for it: {e}")),
        }
    }

    /// Connects a front end to the store, if both are there. If not, the later one's start will.
    fn link(&self, front: Role) {
        let ends = (self.one(front), self.one(Role::Store), front.access());
        if let (Some(front), Some(store), Some(access)) = ends {
            self.join((front, Down::Store), (store, Down::Peer(access)));
        }
    }

    fn request(&self, request: Request) {
        match request {
            Request::Administer(stream) => {
                if let Some(store) = self.one(Role::Store) {
                    let access = Access::administrator();
                    self.tell(store, Down::Peer(access), Some(stream));
                }
            }
            Request::Reload => {
                for front in self.front_ends() {
                    if let Some(id) = self.one(front) {
                        self.tell(id, Down::Reload, None);
                    }
                }
            }
        }
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Said(id, up) => self.said(id, up),
            Event::Ended(id, exit) => self.ended(id, &exit),
            Event::Again(role) => {
                self.due.remove(&role);
                if self.one(role).is_none() || (role == Role::Parse && self.spare.is_none()) {
                    self.start(role);
                }
                if role == Role::Parse {
                    self.serve_waiting();
                }
            }
        }
    }

    fn said(&mut self, id: Id, up: Up) {
        let Some(member) = self.members.get_mut(&id) else {
            return;
        };
        let role = member.role;
        match up {
            Up::Ready => {
                tracing::info!(%role, "up");
                self.readiness.set(role, true);
                self.metrics.up(role, true);
                if role == Role::Store && !self.opened {
                    self.opened = true;
                    for front in self.front_ends() {
                        self.start(front);
                    }
                }
            }
            Up::Counted(counts) => self.metrics.add(role, &counts),
            Up::Failed(why) => member.failed = Some(why),
            Up::NeedParser if role != Role::Parse => {
                member.wants = (member.wants + 1).min(WAITING);
                self.give_parsers(id);
            }
            // Only the store has a say in whether the server runs, and a parser needs nothing.
            Up::Refuse(_) | Up::NeedParser => member.kill.notify_one(),
        }
    }

    /// Gives parsers to everyone who waits for one.
    fn serve_waiting(&mut self) {
        let waiting = self.members.iter().filter(|(_, m)| m.wants > 0);
        let waiting: Vec<_> = waiting.map(|(id, _)| *id).collect();
        for id in waiting {
            self.give_parsers(id);
        }
    }

    /// Gives `id` the parsers it waits for, as many as it may have.
    fn give_parsers(&mut self, id: Id) {
        loop {
            let has = self.members.values().filter(|m| m.reads_for == Some(id));
            let has = has.count();
            let Some(member) = self.members.get_mut(&id) else {
                return;
            };
            if member.wants == 0 || has >= PARSERS {
                return;
            }
            if self.spare.is_none() {
                self.start(Role::Parse);
            }
            // If none could be started, whoever waits is served once one can.
            let Some(parser) = self.spare.take() else {
                return;
            };
            if let Some(member) = self.members.get_mut(&id) {
                member.wants -= 1;
            }
            if let Some(member) = self.members.get_mut(&parser) {
                member.dismissed = true;
                member.reads_for = Some(id);
            }
            self.join((parser, Down::Read), (id, Down::Parser));
            self.start(Role::Parse);
        }
    }

    fn ended(&mut self, id: Id, exit: &Exit) {
        let Some(member) = self.members.remove(&id) else {
            return;
        };
        if let Some(asker) = member.reads_for {
            if exit.clean {
                // Parsers work, so one failure later isn't the next of a row.
                self.failures.remove(&Role::Parse);
            } else {
                // The store says which message it was, if it's one that's stored.
                self.metrics.count(kind::PARSE);
                tracing::warn!(kind = kind::PARSE, how = exit.how, "a parser died");
            }
            self.give_parsers(asker);
            return;
        }
        if self.spare == Some(id) {
            self.spare = None;
        }
        if member.dismissed {
            if !exit.clean {
                self.metrics.count(kind::PANIC);
                let (role, how) = (member.role, &exit.how);
                tracing::warn!(kind = kind::PANIC, %role, how, "a process didn't stop cleanly");
            }
            return;
        }
        let why = match member.failed {
            Some(why) => format!("{why} ({})", exit.how),
            None => exit.how.clone(),
        };
        self.failed(member.role, Some(member.since), &why);
    }

    /// Notes that `role` is down, and when to start it again.
    fn failed(&mut self, role: Role, since: Option<Instant>, why: &str) {
        self.readiness.set(role, false);
        self.metrics.up(role, false);
        let failures = self.failures.entry(role).or_default();
        if since.is_some_and(|since| since.elapsed() >= SETTLED) {
            *failures = 0;
        }
        let wait = AGAIN.saturating_mul(1 << (*failures).min(20));
        let wait = wait.min(AGAIN_AT_MOST);
        *failures += 1;
        self.metrics.count(kind::PANIC);
        tracing::error!(
            kind = kind::PANIC,
            %role,
            how = why,
            again_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            "a process ended, and is started again"
        );
        if !self.due.insert(role) {
            return;
        }
        let events = self.events.clone();
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            let _ = events.send(Event::Again(role)).await;
        });
    }

    fn report(&self, kind: &'static str, id: Id, what: &str) {
        let role = self.members.get(&id).map(|m| m.role.name());
        self.metrics.count(kind);
        tracing::error!(kind, role, "{what}");
    }

    /// Front ends first, while the store and parsers are still there for them, and the store last.
    async fn stop(&mut self) {
        let fronts = |role: Role| role.access().is_some();
        self.dismiss(fronts, FINISH).await;
        self.dismiss(|role| role == Role::Parse, CLOSE / 2).await;
        self.dismiss(|role| role == Role::Store, CLOSE).await;
    }

    async fn dismiss(&mut self, which: impl Fn(Role) -> bool, patience: Duration) {
        for (id, member) in &mut self.members {
            if which(member.role) {
                member.dismissed = true;
                // What can't be told is ended below.
                let _ = member.down.try_send((Down::Stop, None));
                tracing::debug!(id, role = %member.role, "stopping");
            }
        }
        let mut until = Instant::now() + patience;
        let mut killed = false;
        while self.members.values().any(|m| which(m.role)) {
            let Ok(event) = tokio::time::timeout_at(until, self.happened.recv()).await else {
                if killed {
                    return;
                }
                killed = true;
                until = Instant::now() + CLOSE / 2;
                for member in self.members.values().filter(|m| which(m.role)) {
                    tracing::info!(role = %member.role, "not waiting any longer");
                    member.kill.notify_one();
                }
                continue;
            };
            match event {
                // Nothing that ends now is started again, but what runs may still need a parser.
                None => {}
                Some(Event::Again(role)) => {
                    self.due.remove(&role);
                    self.serve_waiting();
                }
                Some(event) => self.handle(event),
            }
        }
    }
}

/// Sends a process what it's told, in order.
async fn speak(channel: Arc<Channel>, mut unread: mpsc::Receiver<(Down, Option<OwnedFd>)>) {
    while let Some((message, with)) = unread.recv().await {
        if channel.send(&message, with).await.is_err() {
            return;
        }
    }
}

/// Passes on what a process says, until it has ended.
async fn mind(
    id: Id,
    mut process: Box<dyn Process>,
    channel: Arc<Channel>,
    kill: Arc<Notify>,
    events: mpsc::Sender<Event>,
) {
    let mut open = true;
    let exit = loop {
        tokio::select! {
            said = channel.receive::<Up>(), if open => match said {
                Ok(Some((up, _))) => {
                    let _ = events.send(Event::Said(id, up)).await;
                }
                Ok(None) => open = false,
                // It talks nonsense.
                Err(_) => {
                    open = false;
                    process.kill();
                }
            },
            exit = process.wait() => break exit,
            () = kill.notified() => process.kill(),
        }
    };
    // What it said last is still there to read.
    while open && let Ok(Some((up, _))) = channel.receive::<Up>().await {
        let _ = events.send(Event::Said(id, up)).await;
    }
    let _ = events.send(Event::Ended(id, exit)).await;
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::Ordering::SeqCst;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    use hopmail_core::config::LogFormat;
    use hopmail_model::memory::MemoryStore;
    use hopmail_model::{Accounts as _, Delivery as _, Parsers as _, Volumes as _};
    use prometheus_client::registry::Registry;

    use super::*;
    use crate::config::CertFiles;
    use crate::process;
    use crate::role::{FrontSettings, Own, StoreSettings};
    use crate::store::{Link, StoreClient, max_frame};
    use crate::tls::Clients;

    const MESSAGE: u64 = 1 << 20;

    /// A "process" that is a task.
    pub(crate) struct Task(pub Option<tokio::task::JoinHandle<Result<(), String>>>);

    #[async_trait]
    impl Process for Task {
        async fn wait(&mut self) -> Exit {
            let Some(task) = &mut self.0 else {
                return std::future::pending().await;
            };
            let ended = task.await;
            self.0 = None;
            Exit {
                clean: matches!(ended, Ok(Ok(()))),
                how: match ended {
                    Ok(Ok(())) => "0".into(),
                    Ok(Err(_)) => "1".into(),
                    Err(_) => "killed".into(),
                },
            }
        }
        fn kill(&mut self) {
            if let Some(task) = &self.0 {
                task.abort();
            }
        }
    }

    /// A store in memory, with its volume made unless it's the first start.
    pub(crate) async fn in_memory(
        settings: StoreSettings,
        parsers: Arc<dyn hopmail_model::Parsers>,
        confirmed: bool,
    ) -> Result<Arc<dyn hopmail_model::Store>, String> {
        let store = MemoryStore::new(parsers);
        if !settings.first_start {
            let key = store.create_volume().await.unwrap();
            if confirmed {
                store.confirm_recovery_key(&key).await.unwrap();
            }
        }
        Ok(Arc::new(store))
    }

    /// What a fake front end was given.
    enum Given {
        Started,
        Store(Link),
        Parser,
        Reload,
        Stop,
    }

    type Fronts = mpsc::UnboundedReceiver<(Role, Given)>;

    /// Runs the store and parsers as they are, and front ends that only tell what they're given.
    struct Fakes {
        given: mpsc::UnboundedSender<(Role, Given)>,
        launched: Mutex<Vec<(Role, tokio::task::AbortHandle)>>,
        /// Front ends don't stop when told to.
        deaf: bool,
        /// Ends each store before it does anything.
        broken: AtomicBool,
        /// No parser can be started.
        no_parsers: AtomicBool,
        /// How often one was to be started nonetheless.
        refused: AtomicUsize,
        /// The volume's recovery key was never typed back.
        unconfirmed: AtomicBool,
    }

    async fn fake_front(
        role: Role,
        channel: OwnedFd,
        given: mpsc::UnboundedSender<(Role, Given)>,
        deaf: bool,
    ) -> Result<(), String> {
        let channel = Channel::new(channel).unwrap();
        let link = Link::default();
        while let Some((down, with)) = channel.receive::<Down>().await.unwrap() {
            let tell = match down {
                Down::Start(settings) => {
                    assert!(matches!(settings.own, Own::Front(_)) && with.is_some());
                    channel.send(&Up::Ready, None).await.unwrap();
                    channel.send(&Up::NeedParser, None).await.unwrap();
                    Given::Started
                }
                Down::Store => {
                    let stream = channel::stream(with.unwrap()).unwrap();
                    link.connect(stream, max_frame(MESSAGE)).await.unwrap();
                    Given::Store(link.clone())
                }
                Down::Parser => {
                    let parser = Once(Mutex::new(with));
                    let parsers = crate::parsers::Processes::new(Arc::new(parser), MESSAGE);
                    let parser = parsers.parser();
                    let parsed = parser.parse(b"Subject: hi\r\n\r\n"[..].into()).await;
                    assert_eq!(parsed.summary.subject.as_deref(), Some("hi"));
                    Given::Parser
                }
                Down::Reload => Given::Reload,
                Down::Stop => Given::Stop,
                Down::Peer(_) | Down::Read => panic!("not for a front end"),
            };
            let stop = matches!(tell, Given::Stop);
            let _ = given.send((role, tell));
            if stop && !deaf {
                return Ok(());
            }
        }
        Ok(())
    }

    struct Once(Mutex<Option<OwnedFd>>);

    #[async_trait]
    impl crate::parsers::Source for Once {
        async fn start(&self) -> io::Result<Box<dyn crate::wire::Stream>> {
            let fd = self.0.lock().unwrap().take();
            Ok(Box::new(channel::stream(fd.unwrap())?))
        }
    }

    impl Launch for Fakes {
        fn launch(&self, role: Role, channel: OwnedFd) -> io::Result<Box<dyn Process>> {
            let broken = self.broken.load(SeqCst);
            let unconfirmed = self.unconfirmed.load(SeqCst);
            if role == Role::Parse && self.no_parsers.load(SeqCst) {
                self.refused.fetch_add(1, SeqCst);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let given = self.given.clone();
            let deaf = self.deaf;
            let task = tokio::spawn(async move {
                if role.access().is_some() {
                    return fake_front(role, channel, given, deaf).await;
                }
                let channel = Channel::new(channel).unwrap();
                if broken && role == Role::Store {
                    return Err("broken".into());
                }
                let Some((Down::Start(settings), _)) = channel.receive().await.unwrap() else {
                    return Ok(());
                };
                let open = |settings, parsers| in_memory(settings, parsers, !unconfirmed);
                process::run_with(role, *settings, None, channel, open, async { Ok(()) }).await
            });
            let mut launched = self.launched.lock().unwrap();
            launched.push((role, task.abort_handle()));
            Ok(Box::new(Task(Some(task))))
        }
    }

    struct Running {
        fakes: Arc<Fakes>,
        fronts: Fronts,
        handle: Handle,
        readiness: Readiness,
        registry: Registry,
        stop: watch::Sender<bool>,
        done: tokio::task::JoinHandle<Result<(), String>>,
    }

    fn settings(own: Own) -> Settings {
        Settings {
            log_level: "info".into(),
            log_format: LogFormat::Json,
            verbosity: 0,
            max_message: MESSAGE,
            own,
        }
    }

    fn start(first_start: bool, deaf: bool, broken: bool) -> Running {
        let front = || {
            settings(Own::Front(FrontSettings {
                hostname: "mail.example.org".into(),
                domains: vec!["example.org".into()],
                tls: CertFiles {
                    cert: "c".into(),
                    key: "k".into(),
                },
                clients: Clients::Anyone { alpn: vec![] },
                peers: vec![],
                max_connections: 1,
            }))
        };
        let store = StoreSettings {
            volume: "/volume".into(),
            root_key: "/keys/root.key".into(),
            first_start,
        };
        let plan = Plan {
            settings: [
                (Role::Store, settings(Own::Store(store))),
                (Role::Parse, settings(Own::Parse)),
                (Role::Imap, front()),
                (Role::Lmtp, front()),
            ]
            .into(),
            // Any descriptor will do for a fake.
            listeners: [Role::Imap, Role::Lmtp]
                .map(|r| (r, channel::pair().unwrap().0))
                .into(),
        };
        let (given, fronts) = mpsc::unbounded_channel();
        let fakes = Arc::new(Fakes {
            given,
            launched: Mutex::default(),
            deaf,
            broken: broken.into(),
            no_parsers: false.into(),
            refused: 0.into(),
            unconfirmed: false.into(),
        });
        let mut registry = Registry::default();
        let readiness = Readiness::default();
        let (supervisor, handle) = Supervisor::new(
            fakes.clone(),
            plan,
            ServerMetrics::new(&mut registry),
            readiness.clone(),
        );
        let (stop, stopped) = watch::channel(false);
        Running {
            fakes,
            fronts,
            handle,
            readiness,
            registry,
            stop,
            done: tokio::spawn(supervisor.run(stopped)),
        }
    }

    impl Running {
        /// Waits until `role` is given something that `is` what's expected.
        async fn until<T>(&mut self, role: Role, is: impl Fn(&Given) -> Option<T>) -> T {
            loop {
                let (to, given) = self.fronts.recv().await.unwrap();
                if let Some(found) = is(&given).filter(|_| to == role) {
                    return found;
                }
            }
        }

        /// Waits until both front ends are.
        async fn everyone(&mut self, is: impl Fn(&Given) -> bool) {
            let mut missing = vec![Role::Imap, Role::Lmtp];
            while !missing.is_empty() {
                let (to, given) = self.fronts.recv().await.unwrap();
                missing.retain(|role| *role != to || !is(&given));
            }
        }

        async fn link(&mut self, role: Role) -> StoreClient {
            let link = self.until(role, |g| match g {
                Given::Store(link) => Some(link.clone()),
                _ => None,
            });
            StoreClient::new(link.await)
        }

        async fn administer(&self) -> StoreClient {
            let (ours, theirs) = channel::stream_pair().unwrap();
            self.handle.administer(theirs).await;
            let link = Link::default();
            let stream = channel::stream(ours).unwrap();
            link.connect(stream, max_frame(MESSAGE)).await.unwrap();
            StoreClient::new(link)
        }

        fn launched(&self, role: Role) -> usize {
            let launched = self.fakes.launched.lock().unwrap();
            launched.iter().filter(|(r, _)| *r == role).count()
        }

        /// Kills the newest process of `role`.
        fn kill(&self, role: Role) {
            let launched = self.fakes.launched.lock().unwrap();
            let newest = launched.iter().rev().find(|(r, _)| *r == role);
            newest.unwrap().1.abort();
        }

        async fn ready(&self) {
            while self.readiness.check().is_err() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
    }

    fn started(g: &Given) -> Option<()> {
        matches!(g, Given::Started).then_some(())
    }

    /// ARC.15, ARC.11: everyone gets the sockets of their role, and the store knows whose is whose.
    #[tokio::test(start_paused = true)]
    async fn every_role_gets_its_sockets() {
        let mut server = start(false, false, false);
        let imap = server.link(Role::Imap).await;
        assert!(imap.accounts().await.is_err(), "not an administrator");
        server
            .until(Role::Imap, |g| matches!(g, Given::Parser).then_some(()))
            .await;
        server.ready().await;
        let admin = server.administer().await;
        assert_eq!(admin.accounts().await, Ok(vec![]));
        server.handle.reload().await;
        server.everyone(|g| matches!(g, Given::Reload)).await;
    }

    /// KEY.5: the server ends, saying what to do, and nobody could connect meanwhile.
    #[tokio::test(start_paused = true)]
    async fn a_volume_that_was_never_confirmed_is_not_served() {
        let server = start(false, false, false);
        server.fakes.unconfirmed.store(true, SeqCst);
        let ended = tokio::time::timeout(Duration::from_secs(60), server.done).await;
        let ended = ended.expect("it doesn't run").unwrap();
        assert_eq!(ended, Err(process::NOT_READY.to_owned()));
        let launched = server.fakes.launched.lock().unwrap();
        assert!(launched.iter().all(|(role, _)| role.access().is_none()));
    }

    /// Well before whoever asked gives up.
    #[tokio::test(start_paused = true)]
    async fn whoever_waits_for_a_parser_is_served_once_one_can_be_started() {
        let mut server = start(false, false, false);
        server.fakes.no_parsers.store(true, SeqCst);
        server.everyone(|g| matches!(g, Given::Started)).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(server.launched(Role::Parse), 0);
        server.fakes.no_parsers.store(false, SeqCst);
        let served = server.everyone(|g| matches!(g, Given::Parser));
        let served = tokio::time::timeout(Duration::from_secs(30), served).await;
        assert!(served.is_ok());
    }

    /// Two front ends wait all the while, and there's still one retry at a time.
    #[tokio::test(start_paused = true)]
    async fn a_long_time_without_parsers_takes_no_more_starts_than_one_role_has() {
        let mut server = start(false, false, false);
        server.fakes.no_parsers.store(true, SeqCst);
        server.everyone(|g| matches!(g, Given::Started)).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        let first_minute = server.fakes.refused.load(SeqCst);
        assert!((8..=12).contains(&first_minute), "{first_minute}");
        tokio::time::sleep(Duration::from_secs(3600)).await;
        let in_an_hour = server.fakes.refused.load(SeqCst) - first_minute;
        assert!((119..=121).contains(&in_an_hour), "{in_an_hour}");
        server.fakes.no_parsers.store(false, SeqCst);
        let served = server.everyone(|g| matches!(g, Given::Parser));
        let served = tokio::time::timeout(Duration::from_secs(31), served).await;
        assert!(served.is_ok());

        // Those parsers have worked, so the next failure is the first of a row again.
        server.ready().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let launched = server.launched(Role::Parse);
        server.kill(Role::Parse);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(server.launched(Role::Parse), launched + 1);
    }

    /// Front ends may finish what's in hand, and that can take a parser.
    #[tokio::test(start_paused = true)]
    async fn who_waits_for_a_parser_while_stopping_is_still_served() {
        let mut server = start(false, true, false);
        server.fakes.no_parsers.store(true, SeqCst);
        server.everyone(|g| matches!(g, Given::Started)).await;
        server.stop.send_replace(true);
        server.everyone(|g| matches!(g, Given::Stop)).await;
        server.fakes.no_parsers.store(false, SeqCst);
        let served = server.everyone(|g| matches!(g, Given::Parser));
        assert!(tokio::time::timeout(FINISH, served).await.is_ok());
        assert_eq!(server.done.await.unwrap(), Ok(()));
    }

    /// KEY.5.
    #[tokio::test(start_paused = true)]
    async fn front_ends_wait_for_the_volume() {
        // A store on its first start is up, but has no volume for anyone.
        let (ours, theirs) = channel::pair().unwrap();
        let channel = Channel::new(ours).unwrap();
        let fakes = start(true, false, false).fakes;
        let _store = fakes.launch(Role::Store, theirs).unwrap();
        let store = settings(Own::Store(StoreSettings {
            volume: "/volume".into(),
            root_key: "/keys/root.key".into(),
            first_start: true,
        }));
        let start = Down::Start(Box::new(store));
        channel.send(&start, None).await.unwrap();
        let (up, _) = channel.receive::<Up>().await.unwrap().unwrap();
        assert!(matches!(up, Up::Ready));
        let (ours, theirs) = channel::stream_pair().unwrap();
        let peer = Down::Peer(Access::administrator());
        channel.send(&peer, Some(theirs)).await.unwrap();
        let link = Link::default();
        let stream = channel::stream(ours).unwrap();
        link.connect(stream, max_frame(MESSAGE)).await.unwrap();
        let status = StoreClient::new(link).volume().await;
        assert_eq!(status, Ok(hopmail_model::VolumeStatus::Absent));
    }

    /// ARC.16.
    #[tokio::test(start_paused = true)]
    async fn a_front_end_that_dies_is_started_again_alone() {
        let mut server = start(false, false, false);
        let lmtp = server.link(Role::Lmtp).await;
        server.ready().await;
        server.kill(Role::Imap);
        server.until(Role::Imap, started).await;
        let imap = server.link(Role::Imap).await;
        assert!(imap.accounts().await.is_err());
        server.ready().await;
        assert_eq!(server.launched(Role::Imap), 2);
        assert_eq!(server.launched(Role::Store), 1);
        assert_eq!(server.launched(Role::Lmtp), 1);
        let someone = "ada@example.org".parse().unwrap();
        assert_eq!(lmtp.recipient_exists(&someone).await, Ok(false));
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &server.registry).unwrap();
        assert!(
            text.contains("hopmail_errors_total{kind=\"panic\"} 1"),
            "{text}"
        );
        assert!(
            text.contains("role_starts_total{role=\"imap\"} 2"),
            "{text}"
        );
    }

    /// The store's old sockets end, and everyone is given new ones.
    #[tokio::test(start_paused = true)]
    async fn a_store_that_dies_is_linked_again() {
        let mut server = start(false, false, false);
        server.link(Role::Lmtp).await;
        server.ready().await;
        server.kill(Role::Store);
        let lmtp = server.link(Role::Lmtp).await;
        let someone = "ada@example.org".parse().unwrap();
        assert_eq!(lmtp.recipient_exists(&someone).await, Ok(false));
        assert_eq!(server.launched(Role::Lmtp), 1);
        assert_eq!(server.launched(Role::Store), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_role_that_keeps_dying_is_started_ever_more_slowly() {
        let server = start(false, false, true);
        tokio::time::sleep(Duration::from_secs(60)).await;
        let first_minute = server.launched(Role::Store);
        assert!((8..=12).contains(&first_minute), "{first_minute}");
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert_eq!(server.launched(Role::Store), first_minute + 10);
        assert_eq!(server.launched(Role::Imap), 0, "nothing without a store");
        assert!(server.readiness.check().is_err());
        server.fakes.broken.store(false, SeqCst);
        server.ready().await;
    }

    /// ARC.12: a parser that was used is never used again.
    #[tokio::test(start_paused = true)]
    async fn each_parser_is_a_new_process() {
        let server = start(false, false, false);
        server.ready().await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(server.launched(Role::Parse), 3, "one for each, and a spare");
        server.kill(Role::Parse);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(server.launched(Role::Parse), 4);
        assert_eq!(server.readiness.check(), Ok(()));
    }

    #[tokio::test(start_paused = true)]
    async fn stopping_goes_from_the_front_to_the_store() {
        let mut server = start(false, false, false);
        server.ready().await;
        let admin = server.administer().await;
        server.stop.send_replace(true);
        server.everyone(|g| matches!(g, Given::Stop)).await;
        assert_eq!(server.done.await.unwrap(), Ok(()));
        let gone = admin.volume().await;
        assert_eq!(gone, Err(hopmail_model::Error::Unavailable));
        let launched = server.fakes.launched.lock().unwrap();
        assert!(launched.iter().all(|(_, task)| task.is_finished()));
    }

    #[tokio::test(start_paused = true)]
    async fn who_does_not_stop_is_stopped() {
        let server = start(false, true, false);
        server.ready().await;
        let asked = Instant::now();
        server.stop.send_replace(true);
        assert_eq!(server.done.await.unwrap(), Ok(()));
        let took = asked.elapsed();
        assert!(took >= FINISH && took < Duration::from_secs(30), "{took:?}");
    }
}
