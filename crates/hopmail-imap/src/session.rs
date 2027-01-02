//! The conversation with one client: signing in, and what comes after.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use hopmail_core::secret::{SecretVec, Zeroizing};
use hopmail_model::{
    Client, Commit, Credential, Error, Mail, MailChange, MailWrite, Message, MessageId, ObjectId,
    OnRefusal, Parser, Part, Protocol, Session, Written,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio::task::yield_now;
use tokio::time::{Instant, sleep, sleep_until, timeout};

use crate::Imap;
use crate::change::weight;
use crate::command::{self, Command};
use crate::conn::{Conn, Read};
use crate::grammar::{Wrong, from_base64};
use crate::memory::Share;
use crate::reply::{Done, Over, Reply, Stop, goodbye};
use crate::view::View;

/// The longest command before sign-in.
const MAX_SIGNED_OUT: usize = 8 << 10;
/// Commands in a row that make no sense before the connection is closed.
const MAX_ERRORS: u32 = 10;
/// Sign-ins refused before the connection is closed.
const MAX_REFUSED: u32 = 3;
/// How long until a store that isn't there is asked again.
const RETRY: [Duration; 2] = [Duration::from_millis(100), Duration::from_secs(1)];
/// Messages asked for at once.
pub(crate) const PAGE: usize = 500;
/// About how many bytes of them are held at once: a page is rarely more.
const HELD: usize = 256 << 10;

const SIGNED_OUT: &str = "IMAP4rev1 IMAP4rev2 LITERAL+ SASL-IR ENABLE ID AUTH=PLAIN LOGINDISABLED";
/// Only what's finished (access.md).
const SIGNED_IN: &str = "IMAP4rev1 IMAP4rev2 LITERAL+ ENABLE ID IDLE NAMESPACE UNSELECT UIDPLUS \
                         MOVE ESEARCH SEARCHRES SPECIAL-USE LIST-EXTENDED LIST-STATUS CONDSTORE \
                         QRESYNC";

/// Talks to a client until the connection is over.
pub(crate) async fn serve<S>(
    imap: &Imap,
    stream: S,
    client: &Client,
    mut stop: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    let settings = &imap.settings;
    let mut conn = Conn::new(stream, settings.sign_in_time, settings.patience);
    // All of it, whatever the client is in the middle of.
    let signed_out = signed_out(imap, &mut conn, client, &mut stop);
    let signed_out = timeout(settings.sign_in_time, signed_out).await;
    let over = match signed_out.unwrap_or(Err(Over::Bye("Too slow, bye".into()))) {
        Ok(session) => {
            conn.idle = settings.idle;
            // A session that ends stops whatever is being done (PWD.8). What was written is a
            // whole commit or none.
            tokio::select! {
                biased;
                why = session.ended() => goodbye(why),
                over = signed_in(imap, &mut conn, &*session, &mut stop) => over,
            }
        }
        Err(over) => over,
    };
    conn.close(over).await;
}

/// Waits until the client says something, or it's time to stop.
async fn next<S>(conn: &mut Conn<S>, stop: &mut watch::Receiver<bool>) -> Result<(), Over>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    tokio::select! {
        biased;
        () = stopped(stop) => Err(Over::Bye("The server is stopping, try again".into())),
        filled = conn.fill() => filled,
    }
}

/// Once whoever could say stop is gone, nobody will.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    if stop.wait_for(|stop| *stop).await.is_err() {
        std::future::pending::<()>().await;
    }
}

fn wrong(wrong: Wrong) -> Reply {
    match wrong {
        Wrong::Syntax => Reply::bad("That can't be understood"),
        Wrong::Unknown => Reply::bad("There's no such command"),
        Wrong::TooMuch => Reply::no("LIMIT", "That's more than is allowed at once"),
        Wrong::Flag => Reply::no("CANNOT", "That flag can't be kept"),
        Wrong::Charset(_) => Reply::no("BADCHARSET (UTF-8 US-ASCII)", "Use UTF-8"),
    }
}

/// Says how a command went, and gives whether the client made sense.
fn answer<S>(conn: &mut Conn<S>, tag: &str, done: Done) -> Result<bool, Over>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    let Reply { status, code, text } = match done {
        Ok(reply) | Err(Stop::Reply(reply)) => reply,
        Err(Stop::Over(over)) => return Err(over),
    };
    if code.is_empty() {
        conn.put(format_args!("{tag} {status} {text}\r\n"));
    } else {
        conn.put(format_args!("{tag} {status} [{code}] {text}\r\n"));
    }
    Ok(status != "BAD")
}

fn put_id<S>(conn: &mut Conn<S>) -> Reply
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    conn.put(format_args!("* ID (\"name\" \"hopmail\")\r\n"));
    Reply::ok("Hello")
}

fn logout<S>(conn: &mut Conn<S>, tag: &str) -> Over
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    conn.put(format_args!("* BYE Bye\r\n{tag} OK Bye\r\n"));
    Over::Gone
}

/// Until someone has signed in.
async fn signed_out<S>(
    imap: &Imap,
    conn: &mut Conn<S>,
    client: &Client,
    stop: &mut watch::Receiver<bool>,
) -> Result<Arc<dyn Session>, Over>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    let settings = &imap.settings;
    let max = settings.max_command.min(MAX_SIGNED_OUT);
    conn.put(format_args!(
        "* OK [CAPABILITY {SIGNED_OUT}] {} hopmail\r\n",
        settings.hostname
    ));
    let (mut errors, mut refused) = (0, 0);
    while errors < MAX_ERRORS && refused < MAX_REFUSED {
        next(conn, stop).await?;
        let command = match conn.command(max, max as u64).await? {
            Read::Command(command) => command,
            Read::Refused(line) => {
                conn.put(format_args!("{line}\r\n"));
                errors += 1;
                continue;
            }
            Read::Append(append, size) => {
                conn.skip(size, max, max as u64).await?;
                conn.put(format_args!("{} BAD Sign in first\r\n", append.tag));
                errors += 1;
                continue;
            }
        };
        let tag = command::tag(&command);
        let done = match command::parse(&command).map_err(wrong) {
            Err(reply) => Ok(reply),
            Ok(Command::Capability) => {
                conn.put(format_args!("* CAPABILITY {SIGNED_OUT}\r\n"));
                Ok(Reply::ok("Done"))
            }
            Ok(Command::Noop) => Ok(Reply::ok("Done")),
            Ok(Command::Id) => Ok(put_id(conn)),
            Ok(Command::Logout) => {
                let over = logout(conn, &tag);
                conn.flush().await?;
                return Err(over);
            }
            // PWD.11.
            Ok(Command::Login) => Ok(Reply::no(
                "CANNOT",
                "Use AUTHENTICATE PLAIN with an app password",
            )),
            Ok(Command::Authenticate(mechanism, response)) => {
                match authenticate(imap, conn, client, &mechanism, response).await {
                    Ok(session) => {
                        let code = format!("CAPABILITY {SIGNED_IN}");
                        answer(conn, &tag, Ok(Reply::new("OK", code, "Signed in")))?;
                        return Ok(session);
                    }
                    Err(stop) => {
                        refused += 1;
                        Err(stop)
                    }
                }
            }
            Ok(_) => Ok(Reply::bad("Sign in first")),
        };
        errors = if answer(conn, &tag, done)? {
            0
        } else {
            errors + 1
        };
    }
    Err(Over::Bye("Too many errors".into()))
}

/// PWD.11.
async fn authenticate<S>(
    imap: &Imap,
    conn: &mut Conn<S>,
    client: &Client,
    mechanism: &str,
    response: Option<Zeroizing<Vec<u8>>>,
) -> Done<Arc<dyn Session>>
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    if mechanism != "PLAIN" {
        return Err(Reply::no("CANNOT", "Only PLAIN is offered").into());
    }
    let response = if let Some(response) = response {
        response
    } else {
        conn.put(format_args!("+ \r\n"));
        let line = conn.answer(MAX_SIGNED_OUT).await?;
        if &*line == b"*" {
            return Err(Reply::bad("Never mind").into());
        }
        from_base64(&line).map_err(wrong)?
    };
    let unclear = || Reply::bad("That isn't a PLAIN response");
    let text = std::str::from_utf8(&response).map_err(|_| unclear())?;
    let mut parts = text.split('\0');
    let (Some(act_as), Some(user), Some(password), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(unclear().into());
    };
    if !act_as.is_empty() && act_as != user {
        let why = "Nobody can act for someone else";
        return Err(Reply::no("AUTHORIZATIONFAILED", why).into());
    }
    let credential = Credential::AppPassword {
        user: user.to_owned(),
        password: password.into(),
    };
    let session = imap
        .sign_in
        .sign_in(&credential, Protocol::Mail, client)
        .await;
    session.map_err(|error| match error {
        Error::Denied => Reply::no("AUTHENTICATIONFAILED", "Wrong user or app password").into(),
        other => other.into(),
    })
}

/// A connection someone has signed in on.
pub(crate) struct Signed<'a, S> {
    pub(crate) imap: &'a Imap,
    pub(crate) conn: &'a mut Conn<S>,
    /// What this account may hold in memory, on all of its connections.
    pub(crate) share: Share<'a>,
    /// Messages asked for at once: fewer while they're large.
    page: AtomicUsize,
    pub(crate) session: &'a dyn Session,
    pub(crate) mail: &'a dyn Mail,
    /// This account's only (ARC.12).
    pub(crate) parser: Arc<dyn Parser>,
    pub(crate) rev2: bool,
    pub(crate) condstore: bool,
    pub(crate) qresync: bool,
    pub(crate) view: Option<View>,
    /// `$`: UIDs in the selected mailbox, going up.
    pub(crate) saved: Vec<u32>,
    /// The structure that was read last, since clients ask for one part after another.
    pub(crate) structure: Option<(ObjectId, Arc<Part>)>,
}

/// Until the client leaves.
async fn signed_in<S>(
    imap: &Imap,
    conn: &mut Conn<S>,
    session: &dyn Session,
    stop: &mut watch::Receiver<bool>,
) -> Over
where
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    let (Ok(mail), Ok(profile)) = (session.mail(), session.profile().await) else {
        return Over::Bye("[UNAVAILABLE] There's no mail here, try again later".into());
    };
    let signed = Signed {
        imap,
        conn,
        share: imap.memory.of(profile.account),
        page: AtomicUsize::new(PAGE),
        session,
        mail,
        parser: imap.parsers.parser(),
        rev2: false,
        condstore: false,
        qresync: false,
        view: None,
        saved: Vec::new(),
        structure: None,
    };
    match signed.run(stop).await {
        Ok(()) => Over::Bye("Too many errors".into()),
        Err(over) => over,
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Signed<'_, S> {
    async fn run(mut self, stop: &mut watch::Receiver<bool>) -> Result<(), Over> {
        let settings = &self.imap.settings;
        let mut errors = 0;
        while errors < MAX_ERRORS {
            next(self.conn, stop).await?;
            let read = self
                .conn
                .command(settings.max_command, settings.max_message);
            let (tag, done) = match read.await? {
                Read::Refused(line) => {
                    self.conn.put(format_args!("{line}\r\n"));
                    continue;
                }
                Read::Append(mut append, size) => {
                    let tag = std::mem::take(&mut append.tag);
                    (tag, self.append(append, size).await)
                }
                Read::Command(command) => {
                    let tag = command::tag(&command);
                    let done = match command::parse(&command) {
                        Ok(Command::Logout) => {
                            let over = logout(self.conn, &tag);
                            self.conn.flush().await?;
                            return Err(over);
                        }
                        Ok(command) => self.run_one(&tag, command, stop).await,
                        Err(why) => {
                            if why == Wrong::Charset(true) {
                                self.saved.clear();
                            }
                            Ok(wrong(why))
                        }
                    };
                    (tag, done)
                }
            };
            errors = if answer(self.conn, &tag, done)? {
                0
            } else {
                errors + 1
            };
        }
        Ok(())
    }

    /// Does what a command says, and then tells what else has happened meanwhile.
    async fn run_one(
        &mut self,
        tag: &str,
        command: Command,
        stop: &mut watch::Receiver<bool>,
    ) -> Done {
        // Numbers mean something only while no message goes away. A client counts on that during
        // these (RFC 9051 section 7.5.1, RFC 7162 section 3.2.10.2).
        let may_expunge = match &command {
            Command::Fetch(fetch) => fetch.uid,
            Command::Store { uid, .. } => *uid,
            Command::Search { uid, search } => *uid && !search.by_number,
            _ => true,
        };
        // All these do is ask what's new.
        let only_asks = matches!(&command, Command::Noop | Command::Check);
        let done = match command {
            Command::Capability => {
                self.conn.put(format_args!("* CAPABILITY {SIGNED_IN}\r\n"));
                Ok(Reply::ok("Done"))
            }
            Command::Noop | Command::Check => Ok(Reply::ok("Done")),
            Command::Id => Ok(put_id(self.conn)),
            Command::Logout | Command::Login | Command::Authenticate(..) => {
                Ok(Reply::bad("You're signed in already"))
            }
            Command::Enable(what) => Ok(self.enable(&what)),
            Command::Namespace => {
                self.conn
                    .put(format_args!("* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n"));
                Ok(Reply::ok("Done"))
            }
            // These say by themselves what has changed.
            Command::Select {
                name,
                read_only,
                condstore,
                resync,
            } => {
                return self.select(&name, read_only, condstore, resync).await;
            }
            Command::Idle => return self.idle(stop).await,
            Command::Close => return self.close().await,
            Command::Unselect => {
                let was = self.leave();
                return Ok(if was {
                    Reply::ok("Done")
                } else {
                    Reply::bad("No mailbox is selected")
                });
            }
            Command::Create(name) => self.create(&name).await,
            Command::Delete(name) => self.delete(&name).await,
            Command::Rename(from, to) => self.rename(&from, &to).await,
            Command::Subscribe(name, yes) => self.subscribe(&name, yes).await,
            Command::List(list) => self.list(&list).await,
            Command::Status(name, items) => self.status(&name, &items).await,
            Command::Expunge(set) => return self.expunge(set.as_ref()).await,
            Command::Search { uid, search } => self.search(tag, uid, search).await,
            Command::Fetch(fetch) => self.fetch(fetch).await,
            Command::Store {
                uid,
                set,
                kind,
                silent,
                flags,
                unchanged_since,
            } => {
                let store = crate::change::Store {
                    uid,
                    set: &set,
                    kind,
                    silent,
                    flags: &flags,
                    unchanged_since,
                };
                self.store(&store).await
            }
            Command::Copy {
                uid,
                set,
                to,
                take_out,
            } => self.copy(uid, &set, &to, take_out).await,
        };
        if let Err(Stop::Over(_)) = &done {
            return done;
        }
        if only_asks {
            self.refresh(may_expunge).await?;
        } else {
            self.refresh_after(may_expunge).await?;
        }
        done
    }

    /// Tells what's new after a command was carried out. If the store can't say, that's for the next
    /// command: this one's answer stays what it is, or the client would do it again.
    pub(crate) async fn refresh_after(&mut self, may_expunge: bool) -> Result<(), Over> {
        match self.refresh(may_expunge).await {
            Err(Stop::Over(over)) => Err(over),
            _ => Ok(()),
        }
    }

    /// Takes the client's word that it understands mod-sequences.
    pub(crate) fn use_condstore(&mut self) {
        if !self.condstore {
            self.condstore = true;
            if let Some(view) = &self.view {
                let highest = view.highest();
                self.conn.put(format_args!(
                    "* OK [HIGHESTMODSEQ {highest}] From now on\r\n"
                ));
            }
        }
    }

    fn enable(&mut self, what: &[String]) -> Reply {
        let mut enabled = Vec::new();
        for name in what {
            let new = match name.as_str() {
                "CONDSTORE" if !self.condstore => {
                    self.use_condstore();
                    true
                }
                "QRESYNC" if !self.qresync => {
                    self.use_condstore();
                    self.qresync = true;
                    true
                }
                "IMAP4REV2" if !self.rev2 => {
                    self.rev2 = true;
                    true
                }
                _ => false,
            };
            if new {
                let name = if name == "IMAP4REV2" {
                    "IMAP4rev2"
                } else {
                    name
                };
                enabled.push(name);
            }
        }
        let space = if enabled.is_empty() { "" } else { " " };
        let enabled = enabled.join(" ");
        self.conn.put(format_args!("* ENABLED{space}{enabled}\r\n"));
        Reply::ok("Done")
    }

    /// Tells what happens as it happens, until the client says `DONE` (RFC 2177).
    async fn idle(&mut self, stop: &mut watch::Receiver<bool>) -> Done {
        let settings = &self.imap.settings;
        self.conn.put(format_args!("+ Idling\r\n"));
        let until = Instant::now() + settings.idle;
        let mut line = SecretVec::default();
        loop {
            self.refresh(true).await?;
            self.conn.flush().await?;
            let seen = self.view.as_ref().map(|view| view.state.commit);
            let session = self.session;
            let changed = async {
                match seen {
                    Some(seen) => session.changed(seen).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = stopped(stop) => {
                    return Err(Over::Bye("The server is stopping, try again".into()).into());
                }
                () = sleep_until(until) => {
                    return Err(Over::Bye("Idle for too long, bye".into()).into());
                }
                filled = self.conn.fill() => {
                    filled?;
                    if !self.conn.take_line(&mut line, 64)? {
                        continue;
                    }
                    let done = line.trim_ascii().eq_ignore_ascii_case(b"DONE");
                    return Ok(if done {
                        Reply::ok("Done")
                    } else {
                        Reply::bad("DONE was expected")
                    });
                }
                changed = changed => match changed {
                    Ok(_) => {}
                    // It may come back. Meanwhile nothing is missed: what has changed is asked for.
                    Err(Error::Unavailable) => sleep(RETRY[1]).await,
                    Err(error) => return Err(error.into()),
                },
                () = sleep(settings.keep_alive) => {
                    self.conn.put(format_args!("* OK Still here\r\n"));
                }
            }
        }
    }

    // What every command needs of the store.

    /// The messages with the first of these ids: as many as fit in one answer and aren't too much
    /// to hold while a slow client is told of them, and at least one.
    pub(crate) async fn messages(&self, ids: &[MessageId]) -> Result<Vec<Option<Message>>, Error> {
        let page = self.page.load(Ordering::Relaxed);
        let mut n = ids.len().min(page);
        let mut all = loop {
            match self.mail.messages(&ids[..n]).await {
                Err(Error::TooLarge { .. }) if n > 1 => n /= 2,
                answer => break answer?,
            }
        };
        let asked = all.len();
        let mut held = 0;
        let fits = all.iter().take_while(|message| {
            held += message.as_ref().map_or(0, weight);
            held <= HELD
        });
        let fits = fits.count().max(1);
        all.truncate(fits);
        // So that what's let go isn't asked for again and again.
        let page = if fits < asked {
            fits
        } else {
            page.saturating_mul(2).min(PAGE)
        };
        self.page.store(page, Ordering::Relaxed);
        // A store may answer at once, and this is called over and over.
        yield_now().await;
        Ok(all)
    }

    /// Makes changes. A store that doesn't answer is asked again under the same id (FLO.9).
    pub(crate) async fn write(
        &self,
        changes: Vec<MailChange>,
        on_refusal: OnRefusal,
    ) -> Result<Written, Error> {
        let mut write = MailWrite::new(changes);
        write.on_refusal = on_refusal;
        for wait in RETRY {
            match self.mail.write(&write).await {
                Err(Error::Unavailable) => sleep(wait).await,
                answer => return answer,
            }
        }
        self.mail.write(&write).await
    }

    /// Keeps the bytes of a message, and asks again likewise.
    pub(crate) async fn upload(&self, bytes: SecretVec) -> Result<ObjectId, Error> {
        let (id, bytes) = (hopmail_model::WriteId::random(), bytes.into());
        let objects = self.session.objects();
        for wait in RETRY {
            match objects
                .upload(id, hopmail_model::Plaintext::clone(&bytes))
                .await
            {
                Err(Error::Unavailable) => sleep(wait).await,
                answer => return Ok(answer?.id),
            }
        }
        Ok(objects.upload(id, bytes).await?.id)
    }

    /// The commit a client can come back to.
    pub(crate) fn highest(&self) -> Commit {
        let view = self.view.as_ref();
        view.map_or(Commit::ZERO, View::highest)
    }
}
