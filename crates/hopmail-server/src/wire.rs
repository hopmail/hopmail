//! Calls between hopmail's own processes, over one stream.
//!
//! Each side first sends eight bytes: `hopmail`'s mark, which service it speaks and that service's
//! version (ARC.5). After that come frames, little-endian:
//!
//! ```text
//! length of payload (u32) · kind (u8) · call (u64) · payload (CBOR)
//! ```
//!
//! The client numbers its calls and answers come in any order, so a call that waits for hours
//! doesn't hold up another. Every length is checked before anything is allocated for it, and how
//! much one peer can have in hand at a time is bounded: a front end is assumed hostile. That
//! counts answers it hasn't read. Room for a long one is set aside before it's made, and while
//! there's none the call waits.
//!
//! Payloads hold mail and passwords. The buffers here are zeroed; the kernel's aren't.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use hopmail_core::secret::SecretVec;
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinSet};

/// A stream both ways: a socket, or a pipe in a test.
pub trait Stream: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static> Stream for T {}

const MARK: [u8; 5] = *b"hopml";
const HEADER: usize = 13;
/// How deep a payload may nest. A filter is allowed 32 levels and a message's parts are bounded by
/// the parser; each level of either takes up to three here.
const DEPTH: usize = 256;
/// Payload bytes are budgeted in blocks of this many, and every call costs at least one.
const BLOCK: usize = 16 << 10;
/// Calls a server works on at a time for one peer.
const BLOCKS_AT_LEAST: usize = 256;
/// Calls that only wait, such as IDLE's, that one peer may have open.
const WAITS: usize = 1 << 16;
/// How long a client may take to say what it speaks. It waits longer for an answer itself: a store
/// that's still opening its volume says nothing yet.
const HELLO: Duration = Duration::from_secs(10);

const CALL: u8 = 0;
const CANCEL: u8 = 1;
const ANSWER: u8 = 2;
/// The answer is longer than it may be. The payload says how long that is.
const TOO_LARGE: u8 = 3;

/// What's spoken over a stream, and in which version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Speaks {
    /// Which service.
    pub service: u8,
    /// Its version. Any change to a request or an answer raises it.
    pub version: u16,
}

impl Speaks {
    fn hello(self) -> [u8; 8] {
        let mut b = [0; 8];
        b[..5].copy_from_slice(&MARK);
        b[5] = self.service;
        b[6..].copy_from_slice(&self.version.to_le_bytes());
        b
    }
}

/// Why a stream can't be used, or can't be used any more.
#[derive(Debug, thiserror::Error)]
pub enum WireError {
    /// It broke.
    #[error("{0}")]
    Io(#[from] io::Error),
    /// Whoever is there doesn't speak this at all.
    #[error("the other side isn't hopmail's, or speaks something else")]
    Stranger,
    /// The other side is another version of hopmail.
    #[error("the other side speaks version {theirs}, and this is {ours}: run the same hopmail")]
    Version {
        /// Our version.
        ours: u16,
        /// Theirs.
        theirs: u16,
    },
    /// The peer broke the rules above.
    #[error("the peer sent {0}")]
    Broken(&'static str),
}

/// Why a call has no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    /// The stream broke. Whether the call was done isn't known.
    #[error("the connection is lost")]
    Lost,
    /// The request or the answer is longer than this many bytes.
    #[error("longer than {0} bytes")]
    TooLarge(u64),
}

/// A value as it's sent.
pub fn encode<T: Serialize>(value: &T) -> SecretVec {
    let mut out = SecretVec::with_capacity(256);
    // Writing to memory can't fail, and everything sent is made to be serialised. What did fail
    // would be an answer cut short, which the other side refuses.
    let _ = ciborium::into_writer(value, &mut out);
    out
}

/// Reads a value, which must be all there is.
pub fn decode<T: DeserializeOwned>(mut bytes: &[u8]) -> Option<T> {
    let value = ciborium::de::from_reader_with_recursion_limit(&mut bytes, DEPTH).ok()?;
    bytes.is_empty().then_some(value)
}

struct Frame {
    kind: u8,
    call: u64,
    payload: SecretVec,
    /// Given back once the frame is written.
    _cost: Option<Cost>,
}

/// What a request costs, and the room that was set aside for its answer.
type Cost = (OwnedSemaphorePermit, Option<OwnedSemaphorePermit>);

impl Frame {
    fn empty(kind: u8, call: u64) -> Self {
        Self {
            kind,
            call,
            payload: SecretVec::default(),
            _cost: None,
        }
    }
}

async fn greet<S: Stream>(stream: &mut S, speaks: Speaks) -> Result<(), WireError> {
    stream.write_all(&speaks.hello()).await?;
    stream.flush().await?;
    let mut theirs = [0; 8];
    stream.read_exact(&mut theirs).await?;
    if theirs[..5] != MARK || theirs[5] != speaks.service {
        return Err(WireError::Stranger);
    }
    let theirs = u16::from_le_bytes([theirs[6], theirs[7]]);
    if theirs != speaks.version {
        let ours = speaks.version;
        return Err(WireError::Version { ours, theirs });
    }
    Ok(())
}

async fn write_frames<W: AsyncWrite + Unpin>(
    mut to: W,
    mut frames: mpsc::UnboundedReceiver<Frame>,
) -> io::Result<()> {
    while let Some(frame) = frames.recv().await {
        let mut header = [0; HEADER];
        let length = u32::try_from(frame.payload.len()).map_err(io::Error::other)?;
        header[..4].copy_from_slice(&length.to_le_bytes());
        header[4] = frame.kind;
        header[5..].copy_from_slice(&frame.call.to_le_bytes());
        to.write_all(&header).await?;
        to.write_all(&frame.payload).await?;
        to.flush().await?;
    }
    to.shutdown().await
}

/// The next frame's length, kind and call. `None` at a clean end.
async fn read_header<R: AsyncRead + Unpin>(
    from: &mut R,
    max: usize,
) -> Result<Option<(usize, u8, u64)>, WireError> {
    let mut header = [0; HEADER];
    if from.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    from.read_exact(&mut header[1..]).await?;
    let (length, rest) = header.split_at(4);
    let length = u32::from_le_bytes([length[0], length[1], length[2], length[3]]) as usize;
    if length > max {
        return Err(WireError::Broken("a frame that's too long"));
    }
    let mut call = [0; 8];
    call.copy_from_slice(&rest[1..]);
    Ok(Some((length, rest[0], u64::from_le_bytes(call))))
}

/// Reads a payload piece by piece, so that a length alone never makes us take memory.
async fn read_payload<R: AsyncRead + Unpin>(
    from: &mut R,
    mut left: usize,
) -> Result<SecretVec, WireError> {
    let mut piece = hopmail_core::secret::Zeroizing::new(vec![0; left.min(64 << 10)]);
    let mut payload = SecretVec::with_capacity(piece.len());
    while left > 0 {
        let now = left.min(piece.len());
        from.read_exact(&mut piece[..now]).await?;
        payload.extend_from_slice(&piece[..now]);
        left -= now;
    }
    Ok(payload)
}

/// How many blocks `length` bytes cost, out of `all`.
fn cost(length: usize, all: usize) -> u32 {
    u32::try_from(length.div_ceil(BLOCK).clamp(1, all)).unwrap_or(u32::MAX)
}

fn blocks(max: usize, at_least: usize) -> usize {
    (max.div_ceil(BLOCK) * 2)
        .max(at_least.div_ceil(BLOCK))
        .max(BLOCKS_AT_LEAST)
}

type Waiting = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<SecretVec, CallError>>>>>;

/// The side that calls. Clones share one stream, and the last one dropped closes it.
#[derive(Clone)]
pub struct Client(Arc<Calls>);

struct Calls {
    frames: mpsc::UnboundedSender<Frame>,
    waiting: Waiting,
    next: AtomicU64,
    budget: Arc<Semaphore>,
    blocks: usize,
    max: usize,
    lost: watch::Receiver<bool>,
    reader: AbortHandle,
}

impl Drop for Calls {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Takes a call back when whoever made it has gone.
struct Open<'a>(&'a Calls, u64);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        let mut waiting = lock(&self.0.waiting);
        if waiting.remove(&self.1).is_some() {
            let _ = self.0.frames.send(Frame::empty(CANCEL, self.1));
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // Nothing here panics while holding one.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Client {
    /// Greets whoever is at the other end of `stream`. No request or answer may be longer than
    /// `max` bytes.
    pub async fn connect<S: Stream>(
        mut stream: S,
        speaks: Speaks,
        max: usize,
    ) -> Result<Self, WireError> {
        greet(&mut stream, speaks).await?;
        let (mut from, to) = tokio::io::split(stream);
        let (frames, queue) = mpsc::unbounded_channel();
        let (lose, lost) = watch::channel(false);
        let waiting = Waiting::default();
        tokio::spawn(write_frames(to, queue));
        let answers = waiting.clone();
        let reader = tokio::spawn(async move {
            while let Ok(Some((length, kind, call))) = read_header(&mut from, max).await {
                let Ok(payload) = read_payload(&mut from, length).await else {
                    break;
                };
                let answer = match kind {
                    ANSWER => Ok(payload),
                    TOO_LARGE => {
                        let most = decode(&payload).unwrap_or(max as u64);
                        Err(CallError::TooLarge(most))
                    }
                    _ => break,
                };
                let asked = lock(&answers).remove(&call);
                if let Some(asked) = asked {
                    let _ = asked.send(answer);
                }
            }
            lose.send_replace(true);
            // Dropping the senders tells everyone who still waits.
            lock(&answers).clear();
        });
        let blocks = blocks(max, 0);
        Ok(Self(Arc::new(Calls {
            frames,
            waiting,
            next: AtomicU64::new(1),
            budget: Arc::new(Semaphore::new(blocks)),
            blocks,
            max,
            lost,
            reader: reader.abort_handle(),
        })))
    }

    /// Whether the stream is gone. Every call then fails.
    pub fn is_lost(&self) -> bool {
        *self.0.lost.borrow()
    }

    /// Makes a call and waits for the answer. Dropping the future takes the call back.
    pub async fn call<Q: Serialize + Sync, A: DeserializeOwned>(
        &self,
        request: &Q,
    ) -> Result<A, CallError> {
        let calls = &*self.0;
        let payload = encode(request);
        if payload.len() > calls.max {
            return Err(CallError::TooLarge(calls.max as u64));
        }
        let cost = cost(payload.len(), calls.blocks);
        let cost = calls.budget.clone().acquire_many_owned(cost).await;
        let cost = cost.map_err(|_| CallError::Lost)?;
        let id = calls.next.fetch_add(1, Ordering::Relaxed);
        let (tell, answer) = oneshot::channel();
        lock(&calls.waiting).insert(id, tell);
        let _open = Open(calls, id);
        // Asked after it's in the table: either the reader's last act clears it, or this sees it.
        if self.is_lost() {
            return Err(CallError::Lost);
        }
        let frame = Frame {
            kind: CALL,
            call: id,
            payload,
            _cost: Some((cost, None)),
        };
        calls.frames.send(frame).map_err(|_| CallError::Lost)?;
        let answer = answer.await.map_err(|_| CallError::Lost)??;
        decode(&answer).ok_or(CallError::Lost)
    }

    /// Makes a call whose answer nobody waits for.
    pub fn tell<Q: Serialize>(&self, request: &Q) {
        let frame = Frame {
            payload: encode(request),
            ..Frame::empty(CALL, self.0.next.fetch_add(1, Ordering::Relaxed))
        };
        let _ = self.0.frames.send(frame);
    }
}

/// The side that answers, for one peer.
#[async_trait]
pub trait Service: Send + Sync + 'static {
    /// What can be asked.
    type Request: DeserializeOwned + Send + 'static;

    /// Whether answering only waits for something to happen, for as long as it takes. Such a call
    /// isn't counted as work.
    fn waits(_request: &Self::Request) -> bool {
        false
    }

    /// Bytes of answers that one peer may always have unread or in the making. It's twice the
    /// longest answer if that's more.
    const ANSWERS: usize = 0;

    /// The longest that the answer to `request` may be. That much room is set aside before it's
    /// made, and a longer one isn't sent. An answer shorter than a block needs none: it's within
    /// what its request costs.
    async fn room(&self, request: &Self::Request) -> usize;

    /// Answers, with what [`encode`] makes of it.
    async fn answer(&self, request: Self::Request) -> SecretVec;
}

/// Serves one peer until it goes away, or breaks the rules. Calls still open are dropped.
pub async fn serve<T: Service, S: Stream>(
    mut stream: S,
    speaks: Speaks,
    max: usize,
    service: Arc<T>,
) -> Result<(), WireError> {
    tokio::time::timeout(HELLO, greet(&mut stream, speaks))
        .await
        .map_err(|_| WireError::Broken("no greeting"))??;
    let (mut from, to) = tokio::io::split(stream);
    let (frames, queue) = mpsc::unbounded_channel();
    let answers = blocks(max, T::ANSWERS);
    let room = Arc::new(Semaphore::new(answers));
    let blocks = blocks(max, 0);
    let budget = Arc::new(Semaphore::new(blocks));
    let waits = Arc::new(Semaphore::new(WAITS));
    let open: Arc<Mutex<HashMap<u64, AbortHandle>>> = Arc::default();
    // Dropping the set ends whatever still runs.
    let mut running = JoinSet::new();
    running.spawn(async move {
        let _ = write_frames(to, queue).await;
    });
    while let Some((length, kind, call)) = read_header(&mut from, max).await? {
        while running.try_join_next().is_some() {}
        match kind {
            CANCEL if length == 0 => {
                if let Some(task) = lock(&open).remove(&call) {
                    task.abort();
                }
                continue;
            }
            CALL => {}
            _ => return Err(WireError::Broken("a frame of no known kind")),
        }
        // Until there's room, nothing more is read: the peer waits.
        let cost = budget.clone().acquire_many_owned(cost(length, blocks));
        let Ok(mut cost) = cost.await else { break };
        let payload = read_payload(&mut from, length).await?;
        let request: T::Request =
            decode(&payload).ok_or(WireError::Broken("a request that can't be read"))?;
        drop(payload);
        let waiting = T::waits(&request);
        if waiting {
            cost = waits
                .clone()
                .try_acquire_owned()
                .map_err(|_| WireError::Broken("too many calls at once"))?;
        }
        let (service, frames, done) = (service.clone(), frames.clone(), open.clone());
        let room = room.clone();
        // Held while spawning, so the task can't look for itself before it's there.
        let mut open = lock(&open);
        if open.contains_key(&call) {
            return Err(WireError::Broken("the same call twice"));
        }
        let task = running.spawn(async move {
            let most = if waiting {
                BLOCK
            } else {
                service.room(&request).await.clamp(BLOCK, max)
            };
            // Here, not where requests are read: a call can still be taken back meanwhile.
            let mut held = None;
            if most > BLOCK {
                let Ok(set_aside) = room.acquire_many_owned(self::cost(most, answers)).await else {
                    return;
                };
                held = Some(set_aside);
            }
            let mut payload = service.answer(request).await;
            let mut kind = ANSWER;
            if payload.len() > most {
                (kind, payload) = (TOO_LARGE, encode(&(most as u64)));
            }
            if let Some(held) = &mut held {
                // What it didn't need is free again. The rest is once the peer has read it.
                let needs = self::cost(payload.len(), answers) as usize;
                drop(held.split(held.num_permits().saturating_sub(needs)));
            }
            lock(&done).remove(&call);
            let _ = frames.send(Frame {
                kind,
                call,
                payload,
                _cost: Some((cost, held)),
            });
        });
        open.insert(call, task);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    const SPEAKS: Speaks = Speaks {
        service: b'T',
        version: 1,
    };
    const MAX: usize = 1 << 20;

    #[derive(Debug, Serialize, Deserialize)]
    enum Ask {
        Echo(String),
        Make(usize),
        /// Makes that much, having said that it's little.
        Lie(usize),
        Wait,
    }

    struct Test {
        given_up: Arc<Semaphore>,
        /// Bytes of `Make` so far.
        made: AtomicU64,
    }

    impl Test {
        fn new() -> Arc<Self> {
            let given_up = Arc::new(Semaphore::new(0));
            let made = AtomicU64::new(0);
            Arc::new(Self { given_up, made })
        }
    }

    struct Gone(Arc<Semaphore>);
    impl Drop for Gone {
        fn drop(&mut self) {
            self.0.add_permits(1);
        }
    }

    #[async_trait]
    impl Service for Test {
        type Request = Ask;
        fn waits(request: &Ask) -> bool {
            matches!(request, Ask::Wait)
        }
        async fn room(&self, request: &Ask) -> usize {
            match request {
                Ask::Echo(text) => text.len() + 5,
                Ask::Make(n) => n + 5,
                Ask::Lie(_) | Ask::Wait => 0,
            }
        }
        async fn answer(&self, request: Ask) -> SecretVec {
            match request {
                Ask::Echo(text) => encode(&text),
                Ask::Make(n) | Ask::Lie(n) => {
                    self.made.fetch_add(n as u64, Ordering::Relaxed);
                    encode(&"x".repeat(n))
                }
                Ask::Wait => {
                    let _gone = Gone(self.given_up.clone());
                    std::future::pending().await
                }
            }
        }
    }

    async fn pair() -> (
        Client,
        Arc<Semaphore>,
        tokio::task::JoinHandle<Result<(), WireError>>,
    ) {
        let (ours, theirs) = tokio::io::duplex(1000);
        let test = Test::new();
        let given_up = test.given_up.clone();
        let server = tokio::spawn(serve(theirs, SPEAKS, MAX, test));
        let client = Client::connect(ours, SPEAKS, MAX).await.unwrap();
        (client, given_up, server)
    }

    #[tokio::test]
    async fn answers_while_another_call_waits() {
        let (client, given_up, server) = pair().await;
        let waiting = tokio::spawn({
            let client = client.clone();
            async move { client.call::<_, String>(&Ask::Wait).await }
        });
        for n in 0..1000 {
            let text = n.to_string();
            let answer: String = client.call(&Ask::Echo(text.clone())).await.unwrap();
            assert_eq!(answer, text);
        }
        waiting.abort();
        // Taking a call back ends it on the other side.
        given_up.acquire().await.unwrap().forget();
        drop(client);
        assert!(server.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn what_is_too_long_is_refused_and_the_rest_goes_on() {
        let (client, _, _server) = pair().await;
        let long = client.call::<_, String>(&Ask::Make(MAX)).await;
        assert_eq!(long, Err(CallError::TooLarge(MAX as u64)));
        let long = Ask::Echo("x".repeat(MAX));
        let long = client.call::<_, String>(&long).await;
        assert_eq!(long, Err(CallError::TooLarge(MAX as u64)));
        let fits = client.call::<_, String>(&Ask::Make(MAX - 5)).await;
        assert_eq!(fits.unwrap().len(), MAX - 5);
    }

    /// A front end that was taken over may ask for much and read nothing.
    #[tokio::test]
    async fn answers_nobody_reads_are_bounded() {
        const EACH: usize = MAX / 4;
        let (mut ours, theirs) = tokio::io::duplex(1 << 16);
        let test = Test::new();
        let server = tokio::spawn(serve(theirs, SPEAKS, MAX, test.clone()));
        ours.write_all(&SPEAKS.hello()).await.unwrap();
        let settle = || async {
            for _ in 0..10_000 {
                tokio::task::yield_now().await;
            }
        };
        let make = encode(&Ask::Make(EACH));
        for call in 0..100 {
            let n = u32::try_from(make.len()).unwrap();
            ours.write_all(&frame(CALL, call, n, &make)).await.unwrap();
        }
        settle().await;
        let made = test.made.load(Ordering::Relaxed);
        let most = (blocks(MAX, 0) * BLOCK) as u64;
        assert!(made > most / 2 && made <= most, "{made}");

        // What's short, and taking calls back, go on.
        let echo = encode(&Ask::Echo("x".into()));
        let n = u32::try_from(echo.len()).unwrap();
        ours.write_all(&frame(CALL, 100, n, &echo)).await.unwrap();
        for call in 50..100 {
            ours.write_all(&frame(CANCEL, call, 0, b"")).await.unwrap();
        }
        settle().await;

        // Once it reads, it gets all it still wants.
        let mut hello = [0; 8];
        ours.read_exact(&mut hello).await.unwrap();
        let mut heard = Vec::new();
        while heard.len() < 51 {
            let (length, kind, call) = read_header(&mut ours, MAX).await.unwrap().unwrap();
            read_payload(&mut ours, length).await.unwrap();
            assert_eq!(kind, ANSWER);
            heard.push(call);
        }
        heard.sort_unstable();
        let expected: Vec<u64> = (0..50).chain([100]).collect();
        assert_eq!(heard, expected);
        assert_eq!(test.made.load(Ordering::Relaxed), 50 * EACH as u64);
        drop(ours);
        let _ = server.await;
    }

    #[tokio::test]
    async fn an_answer_longer_than_its_room_is_not_sent() {
        let (client, _, _server) = pair().await;
        let long = client.call::<_, String>(&Ask::Lie(BLOCK)).await;
        assert_eq!(long, Err(CallError::TooLarge(BLOCK as u64)));
        let fits = client.call::<_, String>(&Ask::Lie(BLOCK - 5)).await;
        assert_eq!(fits.unwrap().len(), BLOCK - 5);
    }

    #[tokio::test]
    async fn a_lost_stream_fails_every_call() {
        let (client, _, server) = pair().await;
        let waiting = tokio::spawn({
            let client = client.clone();
            async move { client.call::<_, String>(&Ask::Wait).await }
        });
        let _: String = client.call(&Ask::Echo(String::new())).await.unwrap();
        server.abort();
        assert_eq!(waiting.await.unwrap(), Err(CallError::Lost));
        assert!(client.is_lost());
        let after = client.call::<_, String>(&Ask::Wait).await;
        assert_eq!(after, Err(CallError::Lost));
    }

    #[tokio::test]
    async fn another_version_or_service_is_refused() {
        for (theirs, service, version) in [(0, b'T', 2), (1, b'X', 1)] {
            let (a, b) = tokio::io::duplex(1000);
            let speaks = Speaks { service, version };
            let other = tokio::spawn(serve(b, speaks, MAX, Test::new()));
            let refused = Client::connect(a, SPEAKS, MAX).await.err().unwrap();
            let by_version = matches!(refused, WireError::Version { ours: 1, theirs: 2 });
            assert_eq!(by_version, theirs == 0, "{refused}");
            assert!(other.await.unwrap().is_err());
        }
    }

    /// Writes `bytes` after a greeting, and gives what the server made of them.
    async fn hostile(bytes: &[u8]) -> Result<(), WireError> {
        let (mut ours, theirs) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(serve(theirs, SPEAKS, MAX, Test::new()));
        ours.write_all(&SPEAKS.hello()).await.unwrap();
        ours.write_all(bytes).await.unwrap();
        ours.shutdown().await.unwrap();
        server.await.unwrap()
    }

    fn frame(kind: u8, call: u64, length: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = length.to_le_bytes().to_vec();
        out.push(kind);
        out.extend(call.to_le_bytes());
        out.extend(payload);
        out
    }

    #[tokio::test]
    async fn a_peer_that_breaks_the_rules_is_dropped() {
        let wait = encode(&Ask::Wait);
        let n = u32::try_from(wait.len()).unwrap();
        let twice = [frame(CALL, 1, n, &wait), frame(CALL, 1, n, &wait)].concat();
        let nested = vec![0x81; 100_000];
        for (bytes, what) in [
            (frame(CALL, 1, u32::MAX, b""), "too long"),
            (frame(9, 1, 0, b""), "no known kind"),
            (frame(CALL, 1, 3, b"\xff\xff\xff"), "can't be read"),
            (frame(CALL, 1, 100_000, &nested[..60_000]), "eof"),
            (twice, "the same call twice"),
        ] {
            let e = hostile(&bytes).await.unwrap_err();
            let io = matches!(e, WireError::Io(_)) && what == "eof";
            assert!(io || e.to_string().contains(what), "{e}");
        }
        assert!(decode::<Ask>(&nested).is_none(), "nested without end");
        let more = [wait.as_slice(), b"\x00"].concat();
        assert!(decode::<Ask>(&more).is_none(), "something after the end");
    }
}
