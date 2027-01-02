//! The conversation with one peer (RFC 2033).

use std::time::Duration;

use hopmail_core::secret::{Zeroize as _, Zeroizing};
use hopmail_core::telemetry::kind;
use hopmail_model::{Address, Delivered, Error};
use smtp_proto::{Error as Wrong, MAIL_BODY_BINARYMIME, MAIL_SMTPUTF8, MailFrom, Request};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::watch;
use tokio::time::{Instant, sleep_until, timeout};

use crate::body::{Body, LineEnds};
use crate::judge::judge;
use crate::reply::Reply;
use crate::{Lmtp, Peer};

/// The longest command line, with its end: what `smtp-proto` takes, and far more than any extension
/// offered here needs.
const MAX_LINE: usize = 4096;
/// The most read at once.
const READ: usize = 16 << 10;
/// Commands that make no sense before the connection is closed.
const MAX_ERRORS: u32 = 10;
/// What may be added to `MAIL`: the parameters of the extensions offered. `RCPT` has none (INB.5).
const MAIL_PARAMETERS: [&str; 3] = ["SIZE", "BODY", "SMTPUTF8"];

/// The peer has gone, or doesn't read its answers.
struct Gone;

/// Talks to `peer` until the connection is over, or sends whoever isn't known away.
pub(crate) async fn serve<S>(
    lmtp: &Lmtp,
    mut stream: S,
    peer: Option<&Peer>,
    stop: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    let Some(peer) = peer else {
        tracing::warn!(
            kind = kind::TLS,
            "a peer isn't known by any name in its certificate"
        );
        // For now: its mail shouldn't bounce over a name mistyped here.
        let mut out = Vec::new();
        Reply::UNKNOWN_PEER.write(&mut out);
        let _ = send(&mut stream, &mut out, lmtp.settings.idle).await;
        let _ = stream.shutdown().await;
        return;
    };
    let session = Session {
        lmtp,
        peer,
        out: Vec::new(),
        greeted: false,
        envelope: None,
        errors: 0,
        closing: false,
    };
    // Whoever has gone has nothing to be told.
    let _ = session.run(&mut stream, stop).await;
    let _ = timeout(lmtp.settings.idle, stream.shutdown()).await;
}

async fn send<S>(stream: &mut S, out: &mut Vec<u8>, patience: Duration) -> Result<(), Gone>
where
    S: AsyncWrite + Unpin,
{
    if out.is_empty() {
        return Ok(());
    }
    let sent = timeout(patience, async {
        stream.write_all(out).await?;
        stream.flush().await
    });
    let sent = sent.await;
    out.clear();
    match sent {
        Ok(Ok(())) => Ok(()),
        _ => Err(Gone),
    }
}

/// A sender, and who the message is for.
struct Envelope {
    sender: Option<Address>,
    internationalized: bool,
    /// How large it said the message is.
    size: usize,
    recipients: Vec<Address>,
    /// For each `RCPT` that was taken, whom of `recipients` it named: each gets an answer.
    named: Vec<usize>,
}

/// What the next bytes are.
enum Phase {
    Command,
    /// The rest of a line that's too long.
    Skip,
    Message(Box<(Envelope, Body)>, Instant),
}

struct Session<'a> {
    lmtp: &'a Lmtp,
    peer: &'a Peer,
    out: Vec<u8>,
    greeted: bool,
    envelope: Option<Envelope>,
    errors: u32,
    closing: bool,
}

impl Session<'_> {
    async fn run<S>(mut self, stream: &mut S, mut stop: watch::Receiver<bool>) -> Result<(), Gone>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin,
    {
        let settings = &self.lmtp.settings;
        let end = Instant::now() + settings.session_time;
        let mut phase = Phase::Command;
        // Neither ever grows, so nothing is left behind.
        let mut buffer = Zeroizing::new(vec![0; READ]);
        let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE));
        let mut ends = LineEnds::new();
        let hello = format!("220 {} LMTP hopmail\r\n", settings.hostname);
        self.out.extend_from_slice(hello.as_bytes());
        loop {
            send(stream, &mut self.out, settings.idle).await?;
            if self.closing {
                return Ok(());
            }
            let (between, until) = match &phase {
                Phase::Message(_, until) => (false, *until),
                _ => (true, end),
            };
            // The time limits come before the peer, who may always have something to say.
            let read = tokio::select! {
                biased;
                _ = stop.wait_for(|stop| *stop), if between => Err(Reply::STOPPING),
                () = sleep_until(until) => Err(Reply::TOO_LONG),
                read = timeout(settings.idle, stream.read(&mut buffer)) => match read {
                    Ok(Ok(0) | Err(_)) => return Err(Gone),
                    Ok(Ok(n)) => Ok(n),
                    Err(_) => Err(Reply::IDLE),
                },
            };
            let n = match read {
                Ok(n) => n,
                Err(goodbye) => {
                    self.close(goodbye);
                    continue;
                }
            };
            let mut rest = &buffer[..n];
            while !rest.is_empty() && !self.closing {
                if let Phase::Message(message, _) = &mut phase {
                    if message.1.take(&mut rest)
                        && let Phase::Message(message, _) =
                            std::mem::replace(&mut phase, Phase::Command)
                    {
                        let (envelope, body) = *message;
                        self.message(envelope, body).await;
                    }
                    continue;
                }
                let end = rest.iter().position(|b| *b == b'\n').map(|at| at + 1);
                let (part, after) = rest.split_at(end.unwrap_or(rest.len()));
                rest = after;
                if ends.broken(part) {
                    // What follows may not be what it seems to be.
                    self.close(Reply::BARE_COMMAND);
                    break;
                }
                if line.len() + part.len() > MAX_LINE {
                    phase = Phase::Skip;
                }
                let skipped = matches!(phase, Phase::Skip);
                if !skipped {
                    line.extend_from_slice(part);
                }
                if end.is_none() {
                    continue;
                }
                phase = Phase::Command;
                if skipped {
                    self.wrong(Reply::LINE_TOO_LONG);
                } else if let Some(message) = self.command(&line).await {
                    let until = Instant::now() + settings.message_time;
                    phase = Phase::Message(Box::new(message), until);
                }
                line.zeroize();
            }
        }
    }

    fn say(&mut self, reply: Reply) {
        reply.write(&mut self.out);
    }

    fn close(&mut self, reply: Reply) {
        self.say(reply);
        self.closing = true;
    }

    /// Answers what makes no sense, a few times.
    fn wrong(&mut self, reply: Reply) {
        self.say(reply);
        self.errors += 1;
        if self.errors >= MAX_ERRORS {
            self.close(Reply::TOO_MANY_ERRORS);
        }
    }

    /// Does what a line says. Gives what to receive, if a message comes next.
    async fn command(&mut self, line: &[u8]) -> Option<(Envelope, Body)> {
        let request = match Request::parse(&mut line.iter()) {
            Ok(request) => request.into_owned(),
            Err(wrong) => {
                self.misunderstood(&wrong);
                return None;
            }
        };
        match request {
            Request::Lhlo { .. } => self.hello(),
            Request::Ehlo { .. } | Request::Helo { .. } => self.wrong(Reply::NOT_SMTP),
            Request::Mail { from } => {
                let reply = self.mail(from, line).unwrap_or_else(|refused| refused);
                self.say(reply);
            }
            Request::Rcpt { to } => {
                let reply = self.recipient(&to.address, line).await;
                self.say(reply);
            }
            Request::Data => return self.data(),
            // Its bytes come without being asked for, and would be read as commands.
            Request::Bdat { .. } | Request::Burl { .. } => self.close(Reply::NOT_OFFERED),
            Request::Rset => {
                self.envelope = None;
                self.say(Reply::OK);
            }
            Request::Noop { .. } => self.say(Reply::OK),
            Request::Vrfy { .. } => self.say(Reply::CANNOT_VERIFY),
            Request::Quit => self.close(Reply::BYE),
            _ => self.wrong(Reply::NOT_OFFERED),
        }
        None
    }

    fn misunderstood(&mut self, wrong: &Wrong) {
        let reply = match wrong {
            Wrong::UnknownCommand => Reply::UNKNOWN_COMMAND,
            Wrong::InvalidSenderAddress => Reply::BAD_SENDER,
            Wrong::InvalidRecipientAddress => Reply::BAD_RECIPIENT,
            Wrong::InvalidParameter { .. } => Reply::PARAMETER,
            Wrong::UnsupportedParameter { .. } => Reply::UNKNOWN_PARAMETER,
            Wrong::SyntaxError { syntax } if syntax.starts_with("BDAT") => {
                return self.close(Reply::NOT_OFFERED);
            }
            Wrong::SyntaxError { syntax } if syntax.starts_with("AUTH") => Reply::NOT_OFFERED,
            _ => Reply::SYNTAX,
        };
        self.wrong(reply);
    }

    fn hello(&mut self) {
        self.greeted = true;
        self.envelope = None;
        let settings = &self.lmtp.settings;
        let hello = format!(
            "250-{}\r\n250-SIZE {}\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n\
             250 ENHANCEDSTATUSCODES\r\n",
            settings.hostname, settings.max_message
        );
        self.out.extend_from_slice(hello.as_bytes());
    }

    fn mail(&mut self, from: MailFrom<String>, line: &[u8]) -> Result<Reply, Reply> {
        if !self.greeted {
            return Err(Reply::NO_LHLO);
        }
        if self.envelope.is_some() {
            return Err(Reply::NESTED_MAIL);
        }
        let (path, parameters) = path_and_parameters(line);
        let offered = |given: &&[u8]| {
            let mut all = MAIL_PARAMETERS.iter();
            all.any(|p| given.eq_ignore_ascii_case(p.as_bytes()))
        };
        if !parameters.iter().all(offered) || from.flags & MAIL_BODY_BINARYMIME != 0 {
            return Err(Reply::UNKNOWN_PARAMETER);
        }
        if from.size as u64 > self.lmtp.settings.max_message {
            return Err(Reply::TOO_BIG);
        }
        let sender = match from.address {
            address if !address.is_empty() => {
                Some(address.try_into().map_err(|_| Reply::BAD_SENDER)?)
            }
            _ if path.is_empty() => None,
            // `<postmaster>`, which is nobody's address as a sender.
            _ => return Err(Reply::BAD_SENDER),
        };
        // An edge that forgets to say so has taken the message already: note it, and don't refuse.
        let marked = from.flags & MAIL_SMTPUTF8 != 0;
        let plain = |a: &Address| a.as_str().is_ascii();
        self.envelope = Some(Envelope {
            internationalized: marked || !sender.as_ref().is_none_or(plain),
            sender,
            size: from.size,
            recipients: Vec::new(),
            named: Vec::new(),
        });
        Ok(Reply::SENDER)
    }

    /// INB.21.
    async fn recipient(&mut self, address: &str, line: &[u8]) -> Reply {
        let settings = &self.lmtp.settings;
        let Some(envelope) = &mut self.envelope else {
            return Reply::NO_MAIL;
        };
        let (path, parameters) = path_and_parameters(line);
        if !parameters.is_empty() {
            return Reply::UNKNOWN_PARAMETER;
        }
        if envelope.named.len() >= settings.max_recipients {
            return Reply::TOO_MANY_RECIPIENTS;
        }
        // The one recipient that needs no domain (RFC 5321 section 4.5.1).
        let address = match settings.domains.first() {
            Some(domain) if address.is_empty() && !path.is_empty() => {
                format!("postmaster@{domain}")
            }
            _ => address.to_owned(),
        };
        let Ok(address) = Address::try_from(address) else {
            return Reply::BAD_RECIPIENT;
        };
        match self.lmtp.delivery.recipient_exists(&address).await {
            Ok(true) => {}
            Ok(false) => return Reply::NO_SUCH_RECIPIENT,
            Err(error) => {
                tracing::warn!(kind = kind::DELIVERY, peer = %self.peer.name, %error, "the store didn't say whether a recipient exists");
                return (&error).into();
            }
        }
        envelope.internationalized |= !address.as_str().is_ascii();
        // Named twice, delivered once and answered twice.
        let key = address.lookup_key();
        let mut known = envelope.recipients.iter();
        let at = known.position(|r| r.lookup_key() == key);
        envelope.named.push(at.unwrap_or(envelope.recipients.len()));
        if at.is_none() {
            envelope.recipients.push(address);
        }
        Reply::RECIPIENT
    }

    fn data(&mut self) -> Option<(Envelope, Body)> {
        let Some(envelope) = self.envelope.take_if(|e| !e.named.is_empty()) else {
            self.say(Reply::NO_RECIPIENTS);
            return None;
        };
        let max = usize::try_from(self.lmtp.settings.max_message).unwrap_or(usize::MAX);
        match Body::new(&self.lmtp.memory, envelope.size, max, READ) {
            Ok(body) => {
                self.out
                    .extend_from_slice(b"354 End data with <CR><LF>.<CR><LF>\r\n");
                Some((envelope, body))
            }
            Err(full) => {
                self.say(full);
                None
            }
        }
    }

    /// Delivers a message that's all here, and answers for each recipient (FLO.2).
    async fn message(&mut self, envelope: Envelope, body: Body) {
        let (message, _held) = match body.finish() {
            Ok(message) => message,
            Err(refused) => {
                self.say_to_each(&envelope, refused);
                // Somewhere else the message may have ended before.
                self.closing = refused == Reply::BARE_MESSAGE;
                return;
            }
        };
        let mut mail = match judge(self.lmtp, self.peer, message).await {
            Ok(mail) => mail,
            Err(refused) => return self.say_to_each(&envelope, refused),
        };
        mail.sender = envelope.sender;
        mail.internationalized = envelope.internationalized;
        let answers = self
            .lmtp
            .delivery
            .deliver(&mail, &envelope.recipients)
            .await;
        let (mut stored, mut repeated) = (0, 0);
        for answer in &answers {
            match answer {
                Ok(Delivered { repeated: false }) => stored += 1,
                Ok(Delivered { repeated: true }) => repeated += 1,
                Err(error) => {
                    tracing::warn!(kind = kind::DELIVERY, peer = %self.peer.name, %error, "a message wasn't stored");
                }
            }
        }
        tracing::info!(
            peer = %self.peer.name,
            recipients = envelope.recipients.len(),
            stored,
            repeated,
            junk = mail.junk,
            "a message arrived"
        );
        for at in envelope.named {
            // One that the store forgot to answer isn't known to be stored.
            let answer = answers.get(at).unwrap_or(&Err(Error::Unavailable));
            self.say(match answer {
                Ok(_) => Reply::STORED,
                Err(error) => error.into(),
            });
        }
    }

    fn say_to_each(&mut self, envelope: &Envelope, reply: Reply) {
        let Reply(code, _, why) = reply;
        tracing::info!(peer = %self.peer.name, code, why, "a message was refused");
        for _ in &envelope.named {
            self.say(reply);
        }
    }
}

/// The path of a `MAIL` or `RCPT`, without its brackets, and the names of the parameters after it.
/// The parser takes the parameters of every extension there is, and doesn't say which were there.
fn path_and_parameters(line: &[u8]) -> (&[u8], Vec<&[u8]>) {
    let start = line.iter().position(|b| *b == b'<');
    let rest = &line[start.map_or(line.len(), |at| at + 1)..];
    let (mut quoted, mut escaped) = (false, false);
    let end = rest.iter().position(|b| {
        if std::mem::take(&mut escaped) {
            return false;
        }
        match b {
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b'>' => return !quoted,
            _ => {}
        }
        false
    });
    let (path, after) = rest.split_at(end.unwrap_or(rest.len()));
    let parameters = after
        .split(|b| *b == b'>' || b.is_ascii_whitespace())
        .filter_map(|p| {
            p.split(|b| *b == b'=')
                .next()
                .filter(|name| !name.is_empty())
        });
    (path, parameters.collect())
}
