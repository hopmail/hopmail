//! A client that says what a test tells it, and a store that a test can hinder.

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use hopmail_imap::{Imap, Settings};
use hopmail_model::contract::{Desk, Person};
use hopmail_model::memory::MemoryStore;
use hopmail_model::{
    ByteRange, Client as Peer, Commit, Credential, Decoded, DeliveryFacts, Ended, Error, Filter,
    HeaderForm, HeaderValue, Listing, Mail, MailChange, MailChanges, MailWrite, MailboxId,
    Mailboxes, Message, MessageId, NewMessage, ObjectId, ObjectInfo, Objects, OnRefusal, Parsed,
    Parser, Parsers, Part, Plaintext, Profile, Protocol, Query, QueryAnswer, Refusal, Result, Role,
    Session, SignIn, Snippet, State, Store, Summary, Thread, ThreadId, Uid, WriteId, Written,
};
use hopmail_parse::MessageReader;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

/// What happens at a write.
pub enum Step {
    Nothing,
    /// Someone else changes this first.
    After(MailChange),
    /// The first of the changes is refused.
    Refuse(Refusal),
    /// It's made, and then the store is [mute](Hindrance::mute).
    Mute,
}

/// What gets in the way between the front end and the store.
#[derive(Default)]
pub struct Hindrance {
    /// The most things in one answer, as the limit on answers between processes has it.
    pub most: Mutex<Option<usize>>,
    /// How many writes are made without their answer arriving.
    pub lost: AtomicUsize,
    /// What happens at each of the next writes.
    pub script: Mutex<VecDeque<Step>>,
    /// Whether the store no longer says what state it's in.
    pub mute: AtomicBool,
    /// How many times it won't list a mailbox.
    pub unlisted: AtomicUsize,
    /// The ids of the writes that came.
    pub writes: Mutex<Vec<WriteId>>,
    /// The most bytes read at once.
    pub read: AtomicUsize,
    /// How many changes were asked for, in the largest write.
    pub changes: AtomicUsize,
    /// How many times the mailbox was listed.
    pub lists: AtomicUsize,
    /// How many messages are being parsed for clients.
    parsing: AtomicUsize,
    /// The most at once.
    pub parsed_at_once: AtomicUsize,
    /// How many bytes were decoded for clients.
    pub decoded: AtomicUsize,
}

/// The real parser, which takes a moment as another process would.
struct Watched(Arc<dyn Parser>, Arc<Hindrance>);

impl Parsers for Watched {
    fn parser(&self) -> Arc<dyn Parser> {
        Arc::new(Self(self.0.clone(), self.1.clone()))
    }
}

#[async_trait]
impl Parser for Watched {
    async fn parse(&self, message: Plaintext) -> Parsed {
        let now = self.1.parsing.fetch_add(1, Ordering::Relaxed) + 1;
        self.1.parsed_at_once.fetch_max(now, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(1)).await;
        let parsed = self.0.parse(message).await;
        self.1.parsing.fetch_sub(1, Ordering::Relaxed);
        parsed
    }
    async fn decode(&self, part: &Part, body: Plaintext) -> Decoded {
        self.1.decoded.fetch_add(body.len(), Ordering::Relaxed);
        self.0.decode(part, body).await
    }
    async fn header(&self, form: HeaderForm, raw: Plaintext) -> HeaderValue {
        self.0.header(form, raw).await
    }
    async fn words(&self, text: &str) -> Vec<String> {
        self.0.words(text).await
    }
}

/// Takes one off. Gives whether there was any.
fn one_less(count: &AtomicUsize) -> bool {
    let less = |n: usize| n.checked_sub(1);
    count
        .try_update(Ordering::Relaxed, Ordering::Relaxed, less)
        .is_ok()
}

impl Hindrance {
    /// Sets what happens at the next writes.
    pub fn plan(&self, steps: impl IntoIterator<Item = Step>) {
        self.script.lock().unwrap().extend(steps);
    }

    fn fits(&self, n: usize) -> Result<()> {
        match *self.most.lock().unwrap() {
            Some(max) if n > max => Err(Error::TooLarge { max: max as u64 }),
            _ => Ok(()),
        }
    }
}

struct Hindered {
    store: Arc<dyn Store>,
    how: Arc<Hindrance>,
}

struct HinderedSession {
    session: Arc<dyn Session>,
    how: Arc<Hindrance>,
}

#[async_trait]
impl SignIn for Hindered {
    async fn sign_in(
        &self,
        credential: &Credential,
        protocol: Protocol,
        client: &Peer,
    ) -> Result<Arc<dyn Session>> {
        let session = self.store.sign_in(credential, protocol, client).await?;
        let how = self.how.clone();
        Ok(Arc::new(HinderedSession { session, how }))
    }
}

#[async_trait]
impl Session for HinderedSession {
    fn protocol(&self) -> Protocol {
        self.session.protocol()
    }
    async fn profile(&self) -> Result<Profile> {
        self.session.profile().await
    }
    async fn ended(&self) -> Ended {
        self.session.ended().await
    }
    async fn state(&self) -> Result<State> {
        if self.how.mute.load(Ordering::Relaxed) {
            return Err(Error::Unavailable);
        }
        self.session.state().await
    }
    async fn changed(&self, after: Commit) -> Result<Commit> {
        self.session.changed(after).await
    }
    fn objects(&self) -> &dyn Objects {
        self
    }
    fn mail(&self) -> Result<&dyn Mail> {
        Ok(self)
    }
}

#[async_trait]
impl Objects for HinderedSession {
    async fn upload(&self, id: WriteId, bytes: Plaintext) -> Result<ObjectInfo> {
        self.session.objects().upload(id, bytes).await
    }
    async fn info(&self, object: ObjectId) -> Result<ObjectInfo> {
        self.session.objects().info(object).await
    }
    async fn read(&self, object: ObjectId, range: ByteRange) -> Result<Plaintext> {
        let bytes = self.session.objects().read(object, range).await?;
        self.how.read.fetch_max(bytes.len(), Ordering::Relaxed);
        Ok(bytes)
    }
}

impl HinderedSession {
    fn inner(&self) -> &dyn Mail {
        self.session.mail().unwrap()
    }
}

#[async_trait]
impl Mail for HinderedSession {
    async fn mailboxes(&self) -> Result<Mailboxes> {
        self.inner().mailboxes().await
    }
    async fn list(&self, mailbox: MailboxId, after: Option<Uid>, limit: usize) -> Result<Listing> {
        self.how.lists.fetch_add(1, Ordering::Relaxed);
        if one_less(&self.how.unlisted) {
            return Err(Error::Unavailable);
        }
        let listing = self.inner().list(mailbox, after, limit).await?;
        self.how.fits(listing.messages.len())?;
        Ok(listing)
    }
    async fn messages(&self, ids: &[MessageId]) -> Result<Vec<Option<Message>>> {
        self.how.fits(ids.len())?;
        self.inner().messages(ids).await
    }
    async fn summaries(&self, ids: &[MessageId]) -> Result<Vec<Option<Summary>>> {
        self.how.fits(ids.len())?;
        self.inner().summaries(ids).await
    }
    async fn threads(&self, ids: &[ThreadId]) -> Result<Vec<Option<Thread>>> {
        self.inner().threads(ids).await
    }
    async fn holding(&self, objects: &[ObjectId]) -> Result<Vec<Vec<MessageId>>> {
        self.inner().holding(objects).await
    }
    async fn delivery(&self, message: MessageId) -> Result<Option<DeliveryFacts>> {
        self.inner().delivery(message).await
    }
    async fn changes(&self, since: State, limit: Option<usize>) -> Result<MailChanges> {
        let changes = self.inner().changes(since, limit).await?;
        // A single commit can't be made smaller.
        if changes.state.commit > since.commit.next() {
            self.how.fits(changes.messages.len())?;
        }
        Ok(changes)
    }
    async fn query(&self, query: &Query) -> Result<QueryAnswer> {
        self.inner().query(query).await
    }
    async fn snippets(&self, f: &Filter, m: &[MessageId]) -> Result<Vec<Option<Snippet>>> {
        self.inner().snippets(f, m).await
    }
    async fn write(&self, write: &MailWrite) -> Result<Written> {
        self.how.writes.lock().unwrap().push(write.id);
        self.how
            .changes
            .fetch_max(write.changes.len(), Ordering::Relaxed);
        let step = self.how.script.lock().unwrap().pop_front();
        let written = match step {
            Some(Step::Refuse(refusal)) => {
                let all = write.on_refusal == OnRefusal::MakeNone;
                let mut rest = write.clone();
                rest.changes
                    .drain(..if all { rest.changes.len() } else { 1 });
                let mut written = self.inner().write(&rest).await?;
                if all {
                    written.answers = vec![Err(Refusal::Abandoned); write.changes.len() - 1];
                }
                written.answers.insert(0, Err(refusal));
                written
            }
            Some(Step::After(change)) => {
                self.inner().write(&MailWrite::new(vec![change])).await?;
                self.inner().write(write).await?
            }
            step => {
                let written = self.inner().write(write).await?;
                if matches!(step, Some(Step::Mute)) {
                    self.how.mute.store(true, Ordering::Relaxed);
                }
                written
            }
        };
        if one_less(&self.how.lost) {
            return Err(Error::Unavailable);
        }
        Ok(written)
    }
}

/// A front end in front of a store with one person, Ada.
pub struct Office {
    pub desk: Desk,
    pub memory: MemoryStore,
    pub how: Arc<Hindrance>,
    imap: Arc<Imap>,
    stop: watch::Sender<bool>,
}

pub async fn office() -> Office {
    office_with(|_| {}).await
}

pub async fn office_with(change: impl FnOnce(&mut Settings)) -> Office {
    let memory = MemoryStore::new(Arc::new(MessageReader::new()));
    let store: Arc<dyn Store> = Arc::new(memory.clone());
    let desk = Desk::new(store.clone()).await;
    let mut settings = Settings::new("mail.example.org", 1 << 20);
    change(&mut settings);
    let how = Arc::new(Hindrance::default());
    let sign_in = Hindered {
        store,
        how: how.clone(),
    };
    let parsers = Watched(Arc::new(MessageReader::new()), how.clone());
    let imap = Imap::new(settings, Arc::new(sign_in), Arc::new(parsers));
    Office {
        desk,
        memory,
        how,
        imap: Arc::new(imap),
        stop: watch::Sender::new(false),
    }
}

impl Office {
    /// A connection, after the greeting.
    pub async fn connect(&self) -> Client {
        let mut client = self.connect_through(64 << 10);
        let greeting = client.line().await;
        assert!(greeting.starts_with("* OK [CAPABILITY "), "{greeting}");
        client
    }

    /// A connection through a pipe that holds so many bytes.
    pub fn connect_through(&self, bytes: usize) -> Client {
        let (ours, theirs) = duplex(bytes);
        let (imap, stop) = (self.imap.clone(), self.stop.subscribe());
        let served = tokio::spawn(async move {
            imap.serve(theirs, &Peer::default(), stop).await;
        });
        Client {
            stream: ours,
            buffer: Vec::new(),
            served,
            tag: 0,
        }
    }

    /// The initial response for Ada.
    pub fn plain(&self) -> String {
        let ada = &self.desk.ada;
        plain(ada.address.as_str(), ada.password.expose())
    }

    /// A connection on which Ada has signed in.
    pub async fn ada(&self) -> Client {
        self.sign_in(&self.desk.ada).await
    }

    pub async fn sign_in(&self, person: &Person) -> Client {
        let mut client = self.connect().await;
        let plain = plain(person.address.as_str(), person.password.expose());
        let answer = client.say(&format!("AUTHENTICATE PLAIN {plain}")).await;
        assert!(answer.ok().contains("CAPABILITY"));
        client
    }

    /// The same, in rev2.
    pub async fn ada2(&self) -> Client {
        let mut client = self.ada().await;
        client.say("ENABLE IMAP4rev2").await.ok();
        client
    }

    pub fn stop(&self) {
        self.stop.send_replace(true);
    }

    /// Delivers a message with this subject.
    pub async fn deliver(&self, subject: &str) -> MessageId {
        let subject = format!("Subject: {subject}");
        self.desk
            .deliver(&["From: Bob <bob@example.net>", &subject], "Hello")
            .await
    }

    /// Adds `n` messages with so many long keywords that a write has room for some 60 of them.
    pub async fn add_heavy(&self, n: usize) -> Vec<MessageId> {
        let inbox = self.desk.role(Role::Inbox).await;
        let object = self.desk.upload(b"A: b\r\n\r\n".to_vec()).await;
        let keywords = (0..250).map(|n| format!("{n:0>250}").parse().unwrap());
        let keywords: BTreeSet<_> = keywords.collect();
        let (mut ids, mut changes) = (Vec::new(), Vec::new());
        for _ in 0..n {
            let mut new = NewMessage::new(object, inbox);
            new.keywords.clone_from(&keywords);
            ids.push(new.id);
            changes.push(MailChange::AddMessage(new));
        }
        self.desk.write(changes).await;
        ids
    }

    /// Delivers `n` messages, with the subjects `1`, `2` and so on.
    pub async fn deliver_many(&self, n: usize) -> Vec<MessageId> {
        let mut ids = Vec::new();
        for i in 1..=n {
            ids.push(self.deliver(&i.to_string()).await);
        }
        ids
    }
}

pub fn plain(user: &str, password: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0{password}"))
}

/// What was said in answer to one command.
#[derive(Debug)]
pub struct Answer {
    /// The untagged lines, each with its literals, without its end.
    pub lines: Vec<String>,
    /// The tagged line, without its tag.
    pub end: String,
}

impl Answer {
    /// The tagged line, which must be an `OK`.
    #[track_caller]
    pub fn ok(&self) -> &str {
        assert!(self.end.starts_with("OK"), "{self:#?}");
        &self.end
    }

    /// Checks that the tagged line begins so.
    #[track_caller]
    pub fn ends(&self, with: &str) -> &Self {
        assert!(self.end.starts_with(with), "{with}: {self:#?}");
        self
    }

    /// Checks all of the untagged lines.
    #[track_caller]
    pub fn says<T: AsRef<str>>(&self, lines: impl IntoIterator<Item = T>) -> &Self {
        let lines: Vec<_> = lines.into_iter().map(|l| l.as_ref().to_owned()).collect();
        assert_eq!(self.lines, lines, "{}", self.end);
        self
    }

    /// The lines that have `text` in them.
    pub fn with(&self, text: &str) -> Vec<&str> {
        let lines = self.lines.iter().map(String::as_str);
        lines.filter(|l| l.contains(text)).collect()
    }

    /// Checks that one line has `text` in it.
    #[track_caller]
    pub fn has(&self, text: &str) -> &Self {
        assert!(!self.with(text).is_empty(), "{text}: {self:#?}");
        self
    }

    /// Checks that no line has `text` in it.
    #[track_caller]
    pub fn lacks(&self, text: &str) -> &Self {
        assert!(self.with(text).is_empty(), "{text}: {self:#?}");
        self
    }

    /// The number after `text`, in whatever line has it.
    #[track_caller]
    pub fn number(&self, text: &str) -> u64 {
        let all = self.lines.iter().chain([&self.end]);
        let mut found = all.filter_map(|l| l.split_once(text));
        let (_, after) = found.next().unwrap_or_else(|| panic!("{text}: {self:#?}"));
        let digits = after.split(|c: char| !c.is_ascii_digit()).next().unwrap();
        digits.parse().unwrap()
    }
}

pub struct Client {
    pub stream: DuplexStream,
    buffer: Vec<u8>,
    pub served: JoinHandle<()>,
    tag: u32,
}

impl Client {
    pub async fn send(&mut self, bytes: impl AsRef<[u8]>) {
        self.stream.write_all(bytes.as_ref()).await.unwrap();
    }

    /// Reads more. Gives whether there was any.
    async fn more(&mut self) -> bool {
        let mut buffer = [0; 4096];
        let read = timeout(Duration::from_hours(2), self.stream.read(&mut buffer));
        let n = read.await.expect("an answer").unwrap_or(0);
        self.buffer.extend_from_slice(&buffer[..n]);
        n > 0
    }

    /// Whether nothing has been said that wasn't read.
    pub async fn is_quiet(&mut self) -> bool {
        let more = timeout(Duration::ZERO, self.more()).await;
        more.is_err() && self.buffer.is_empty()
    }

    /// A line with its literals, or nothing once the connection is closed.
    pub async fn bytes(&mut self) -> Option<Vec<u8>> {
        let mut from = 0;
        loop {
            let end = self.buffer[from..].windows(2).position(|w| w == b"\r\n");
            let Some(end) = end.map(|at| from + at) else {
                if !self.more().await {
                    return None;
                }
                continue;
            };
            let Some(size) = literal(&self.buffer[from..end]) else {
                let rest = self.buffer.split_off(end + 2);
                let mut line = std::mem::replace(&mut self.buffer, rest);
                line.truncate(end);
                return Some(line);
            };
            from = end + 2 + size;
            while self.buffer.len() < from {
                if !self.more().await {
                    return None;
                }
            }
        }
    }

    pub async fn line(&mut self) -> String {
        let line = self.bytes().await.expect("a line");
        String::from_utf8_lossy(&line).into_owned()
    }

    /// Everything until the line with this tag.
    pub async fn until(&mut self, tag: &str) -> Answer {
        let mut lines = Vec::new();
        loop {
            let line = self.line().await;
            match line.strip_prefix(tag).and_then(|l| l.strip_prefix(' ')) {
                Some(end) => {
                    let end = end.to_owned();
                    return Answer { lines, end };
                }
                None => lines.push(line),
            }
        }
    }

    pub fn next_tag(&mut self) -> String {
        self.tag += 1;
        format!("t{}", self.tag)
    }

    /// Sends a command under a tag of its own, and reads the answer.
    pub async fn say(&mut self, command: &str) -> Answer {
        let tag = self.next_tag();
        self.send(format!("{tag} {command}\r\n")).await;
        self.until(&tag).await
    }

    /// Everything until the connection is closed.
    pub async fn rest(&mut self) -> String {
        while self.more().await {}
        (&mut self.served).await.unwrap();
        String::from_utf8_lossy(&std::mem::take(&mut self.buffer)).into_owned()
    }
}

fn literal(line: &[u8]) -> Option<usize> {
    let inside = line.strip_suffix(b"}")?;
    let at = inside.iter().rposition(|b| *b == b'{')?;
    std::str::from_utf8(&inside[at + 1..]).ok()?.parse().ok()
}
