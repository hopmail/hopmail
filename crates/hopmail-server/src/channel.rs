//! Between the supervisor and each process it starts: small messages, and the sockets that go with
//! them (ARC.15).
//!
//! It's the process's stdin, a Unix socket that keeps messages apart, since `unsafe` is what it
//! would take to adopt any other descriptor number. Further sockets come over it. When either side
//! is gone the other reads the end, so no process outlives its supervisor.
//!
//! No version is spoken here: both ends are one binary, started from `/proc/self/exe`.

use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::{
    AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
    SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::Interest;
use tokio::net::UnixDatagram;

use crate::metrics::Counts;
use crate::role::Settings;
use crate::store::Access;

/// The longest message. The settings are the longest, with every peer in them.
const MAX: usize = 128 << 10;
/// How long a process waits for its settings.
const SETTINGS: Duration = Duration::from_secs(30);

/// From the supervisor. The socket that goes with a message is named beside it.
#[derive(Debug, Serialize, Deserialize)]
pub enum Down {
    /// What to do. A front end's listening socket.
    Start(Box<Settings>),
    /// To a front end: where the store is now. A stream.
    Store,
    /// To the store: a new peer. A stream.
    Peer(Access),
    /// To a parser: whom to read for. A stream.
    Read,
    /// The answer to [`Up::NeedParser`]: a stream to a process that has seen nothing yet.
    Parser,
    /// Look whether files have changed.
    Reload,
    /// Finish what's in hand and exit.
    Stop,
}

/// To the supervisor.
#[derive(Debug, Serialize, Deserialize)]
pub enum Up {
    /// The role is up.
    Ready,
    /// The role can't ever be up until a person does something. The server stops and says this.
    Refuse(String),
    /// The process is about to end, and why: for the log.
    Failed(String),
    /// Please start a parser.
    NeedParser,
    /// What was counted since last time.
    Counted(Counts),
}

/// Two ends of a channel: one to keep, one to be a process's stdin.
pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let (a, b) = rustix::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None)?;
    Ok((a, b))
}

/// Two ends of a stream, as they're handed out.
pub fn stream_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (a, b) = std::os::unix::net::UnixStream::pair()?;
    a.set_nonblocking(true)?;
    b.set_nonblocking(true)?;
    Ok((a.into(), b.into()))
}

/// A stream that came over a channel.
pub fn stream(fd: OwnedFd) -> io::Result<tokio::net::UnixStream> {
    let stream = std::os::unix::net::UnixStream::from(fd);
    stream.set_nonblocking(true)?;
    tokio::net::UnixStream::from_std(stream)
}

fn send<T: Serialize>(fd: impl AsFd, message: &T, with: Option<&OwnedFd>) -> io::Result<()> {
    let bytes = crate::wire::encode(message);
    if bytes.len() > MAX {
        return Err(io::Error::other("a message between processes is too long"));
    }
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = with.map(|fd| [fd.as_fd()]);
    if let Some(fds) = &fds {
        control.push(SendAncillaryMessage::ScmRights(fds));
    }
    let flags = SendFlags::NOSIGNAL;
    rustix::net::sendmsg(fd, &[IoSlice::new(&bytes)], &mut control, flags)?;
    Ok(())
}

/// The next message, or `None` once the other side is gone.
fn receive<T: DeserializeOwned>(fd: impl AsFd) -> io::Result<Option<(T, Option<OwnedFd>)>> {
    let mut bytes = hopmail_core::secret::Zeroizing::new(vec![0; MAX]);
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let flags = RecvFlags::CMSG_CLOEXEC;
    let got = rustix::net::recvmsg(fd, &mut [IoSliceMut::new(&mut bytes)], &mut control, flags)?;
    if got.bytes == 0 {
        return Ok(None);
    }
    let with = control.drain().find_map(|message| match message {
        RecvAncillaryMessage::ScmRights(mut fds) => fds.next(),
        _ => None,
    });
    let cut = got
        .flags
        .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC);
    let message = crate::wire::decode(&bytes[..got.bytes]).filter(|_| !cut);
    let message = message.ok_or_else(|| io::Error::other("a message that can't be read"))?;
    Ok(Some((message, with)))
}

/// This process's end, before its runtime is up.
pub struct Stdin(OwnedFd);

impl Stdin {
    /// Takes stdin over, leaving `/dev/null` there. Fails if it isn't a channel.
    pub fn take() -> io::Result<Self> {
        let stdin = rustix::stdio::stdin();
        if rustix::net::sockopt::socket_type(stdin)? != SocketType::SEQPACKET {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let fd = stdin.try_clone_to_owned()?;
        rustix::stdio::dup2_stdin(std::fs::File::open("/dev/null")?)?;
        Ok(Self(fd))
    }

    /// Waits for the settings, which come first.
    pub fn settings(&self) -> io::Result<(Box<Settings>, Option<OwnedFd>)> {
        let timeout = Timespec::try_from(SETTINGS).map_err(io::Error::other)?;
        let mut polled = [PollFd::new(&self.0, PollFlags::IN)];
        if poll(&mut polled, Some(&timeout))? == 0 {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match receive(&self.0)? {
            Some((Down::Start(settings), listener)) => Ok((settings, listener)),
            _ => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    }

    /// Goes on inside a runtime.
    pub fn channel(self) -> io::Result<Channel> {
        Channel::new(self.0)
    }
}

/// One end of a channel, inside a runtime. `UnixDatagram` is what waits for the descriptor: sending
/// and receiving are done here.
pub struct Channel(UnixDatagram);

impl Channel {
    /// Uses an end of a [`pair`].
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        UnixDatagram::from_std(fd.into()).map(Self)
    }

    /// Sends a message, and a socket with it. The other side then has its own copy of it.
    pub async fn send<T: Serialize>(&self, message: &T, with: Option<OwnedFd>) -> io::Result<()> {
        let sent = || send(&self.0, message, with.as_ref());
        self.0.async_io(Interest::WRITABLE, sent).await
    }

    /// The next message, and the socket that came with it. `None` once the other side is gone.
    /// Dropping the future loses nothing.
    pub async fn receive<T: DeserializeOwned>(&self) -> io::Result<Option<(T, Option<OwnedFd>)>> {
        let received = || match receive(&self.0) {
            // It died with a message of ours unread. That's said once, and before what it sent last,
            // which is still there to read.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => receive(&self.0),
            other => other,
        };
        self.0.async_io(Interest::READABLE, received).await
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use super::*;

    #[tokio::test]
    async fn a_socket_travels_with_its_message() {
        let (a, b) = pair().unwrap();
        let (a, b) = (Channel::new(a).unwrap(), Channel::new(b).unwrap());
        let (near, far) = stream_pair().unwrap();
        a.send(&Down::Store, Some(far)).await.unwrap();
        a.send(&Down::Stop, None).await.unwrap();

        let (message, with) = b.receive::<Down>().await.unwrap().unwrap();
        assert!(matches!(message, Down::Store));
        let mut far = stream(with.unwrap()).unwrap();
        let mut near = stream(near).unwrap();
        near.write_all(b"hi").await.unwrap();
        drop(near);
        let mut read = Vec::new();
        far.read_to_end(&mut read).await.unwrap();
        assert_eq!(read, b"hi", "and its other end is closed once dropped");

        let (message, with) = b.receive::<Down>().await.unwrap().unwrap();
        assert!(matches!(message, Down::Stop) && with.is_none());
        drop(a);
        assert!(b.receive::<Down>().await.unwrap().is_none());
    }

    /// A front end that fails at its start has the store's socket waiting for it.
    #[tokio::test]
    async fn last_words_are_heard_from_who_left_a_message_unread() {
        let (a, b) = pair().unwrap();
        let (a, b) = (Channel::new(a).unwrap(), Channel::new(b).unwrap());
        a.send(&Down::Store, None).await.unwrap();
        b.send(&Up::Ready, None).await.unwrap();
        b.send(&Up::Failed("TLS".into()), None).await.unwrap();
        drop(b);
        let (first, _) = a.receive::<Up>().await.unwrap().unwrap();
        assert!(matches!(first, Up::Ready));
        let (last, _) = a.receive::<Up>().await.unwrap().unwrap();
        assert!(matches!(last, Up::Failed(why) if why == "TLS"));
        assert!(a.receive::<Up>().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn what_is_too_long_or_senseless_is_an_error() {
        let (a, b) = pair().unwrap();
        let (a, b) = (Channel::new(a).unwrap(), Channel::new(b).unwrap());
        let long = Up::Refuse("x".repeat(MAX));
        assert!(a.send(&long, None).await.is_err());
        a.send(&"something else", None).await.unwrap();
        assert!(b.receive::<Down>().await.is_err());
    }
}
