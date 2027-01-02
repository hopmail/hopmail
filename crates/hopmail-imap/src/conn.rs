//! The bytes of one connection: lines, literals, answers and time limits.

use std::fmt;
use std::io::Write as _;
use std::time::Duration;

use hopmail_core::secret::{SecretVec, Zeroizing};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::task::yield_now;
use tokio::time::{Instant, timeout, timeout_at};

use crate::command::{self, AppendTo};
use crate::reply::Over;

/// The most read at once.
const READ: usize = 16 << 10;
/// Answers are sent once there's this much of them.
const ENOUGH: usize = 64 << 10;
/// Steps of work before others have a turn: a millisecond at most.
const TURN: usize = 100_000;
/// What saying one thing counts as.
const LINE: usize = 1_000;
/// How long saying goodbye may take.
const GOODBYE: Duration = Duration::from_secs(30);

/// What the client sent.
pub(crate) enum Read {
    /// A command, whole, with its literals in it: `{n}`, a line end and the bytes. Without the line
    /// end that ends it.
    Command(SecretVec),
    /// The beginning of an `APPEND`, up to the message.
    Append(AppendTo, Size),
    /// One that isn't worth reading to its end, and why: the line to answer with.
    Refused(String),
}

/// How long a literal is.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Size {
    pub bytes: u64,
    /// Whether the client waits for a go-ahead before it sends it.
    pub waits: bool,
}

pub(crate) struct Conn<S> {
    stream: S,
    /// Never grows, so nothing is left behind.
    input: Zeroizing<Vec<u8>>,
    start: usize,
    end: usize,
    out: SecretVec,
    /// How much of `out` has been sent.
    sent: usize,
    /// Whether the client has seen, or will see, only a part of a line.
    partial: bool,
    /// How long it may say nothing between commands.
    pub idle: Duration,
    patience: Duration,
    /// When what it's sending must have arrived.
    deadline: Option<Instant>,
    /// Work done since others had a turn.
    steps: usize,
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Conn<S> {
    pub fn new(stream: S, idle: Duration, patience: Duration) -> Self {
        Self {
            stream,
            input: Zeroizing::new(vec![0; READ]),
            start: 0,
            end: 0,
            out: SecretVec::with_capacity(ENOUGH),
            sent: 0,
            partial: false,
            idle,
            patience,
            deadline: None,
            steps: 0,
        }
    }

    // Writing.

    /// Adds to what's sent next. It makes no sense in the middle of a line that isn't ended.
    pub fn put(&mut self, text: fmt::Arguments<'_>) {
        // Writing to memory doesn't fail.
        let _ = self.out.write_fmt(text);
    }

    pub fn put_bytes(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }

    /// A long line begins. Until [`end`](Self::end), nothing else can be said.
    pub fn begin(&mut self, text: fmt::Arguments<'_>) {
        self.partial = true;
        self.put(text);
    }

    pub fn end(&mut self, text: fmt::Arguments<'_>) {
        self.put(text);
        self.put_bytes(b"\r\n");
        self.partial = false;
    }

    /// Sends what there is if that's a lot. Whatever is said many times calls it each time, so it
    /// also lets other connections have a turn.
    pub async fn flush_some(&mut self) -> Result<(), Over> {
        self.worked(LINE).await;
        if self.out.len() >= ENOUGH {
            self.flush().await?;
        }
        Ok(())
    }

    /// Counts work in steps of some nanoseconds, and after enough of them lets other connections
    /// have a turn.
    pub async fn worked(&mut self, steps: usize) {
        self.steps = self.steps.saturating_add(steps);
        if self.steps >= TURN {
            self.steps = 0;
            yield_now().await;
        }
    }

    /// Sends everything to a client that takes it in time. For who holds what others wait for.
    pub async fn flush_soon(&mut self) -> Result<(), Over> {
        let patience = self.patience;
        timeout(patience, self.flush())
            .await
            .unwrap_or(Err(Over::Gone))
    }

    /// Sends everything. Dropping the future is fine: the rest is sent by the next call.
    pub async fn flush(&mut self) -> Result<(), Over> {
        while self.sent < self.out.len() {
            let sent = timeout(self.patience, self.stream.write(&self.out[self.sent..])).await;
            match sent {
                Ok(Ok(n)) if n > 0 => self.sent += n,
                _ => return Err(Over::Gone),
            }
        }
        if self.sent > 0 {
            self.out.clear();
            self.sent = 0;
            let flushed = timeout(self.patience, self.stream.flush()).await;
            return flushed.ok().and_then(Result::ok).ok_or(Over::Gone);
        }
        Ok(())
    }

    /// Says goodbye, if the client can still understand it, and closes.
    pub async fn close(mut self, over: Over) {
        let close = async {
            if let Over::Bye(text) = over
                && !self.partial
            {
                self.put(format_args!("* BYE {text}\r\n"));
                let _ = self.flush().await;
            }
            let _ = self.stream.shutdown().await;
        };
        let _ = timeout(GOODBYE, close).await;
    }

    // Reading.

    /// Waits for more input. Dropping the future loses nothing.
    pub async fn fill(&mut self) -> Result<(), Over> {
        self.flush().await?;
        if self.start < self.end {
            return Ok(());
        }
        let until = self.deadline.unwrap_or_else(|| Instant::now() + self.idle);
        match timeout_at(until, self.stream.read(&mut self.input)).await {
            Ok(Ok(n)) if n > 0 => {
                (self.start, self.end) = (0, n);
                Ok(())
            }
            Ok(_) => Err(Over::Gone),
            Err(_) => Err(Over::Bye("Too slow, bye".into())),
        }
    }

    /// Moves input to the end of `line`, up to a line end. Gives whether it's whole.
    pub fn take_line(&mut self, line: &mut SecretVec, max: usize) -> Result<bool, Over> {
        let input = &self.input[self.start..self.end];
        let end = input.iter().position(|b| *b == b'\n').map(|at| at + 1);
        let part = &input[..end.unwrap_or(input.len())];
        if line.len() + part.len() > max {
            // Where the next command would begin isn't sure: the rest may announce a literal.
            return Err(Over::Bye("[LIMIT] That line is too long".into()));
        }
        line.extend_from_slice(part);
        self.start += part.len();
        Ok(end.is_some())
    }

    async fn line(&mut self, line: &mut SecretVec, max: usize) -> Result<(), Over> {
        while !self.take_line(line, max)? {
            self.fill().await?;
        }
        Ok(())
    }

    /// Reads a line by itself: the answer to a go-ahead. Without its end.
    pub async fn answer(&mut self, max: usize) -> Result<SecretVec, Over> {
        self.deadline = Some(Instant::now() + self.patience);
        let mut line = SecretVec::default();
        self.line(&mut line, max).await?;
        self.deadline = None;
        trim(&mut line);
        Ok(line)
    }

    /// Moves the next `n` bytes to `to`, or nowhere.
    pub async fn take(&mut self, mut n: u64, mut to: Option<&mut SecretVec>) -> Result<(), Over> {
        while n > 0 {
            self.fill().await?;
            let here = self.end - self.start;
            let part = here.min(usize::try_from(n).unwrap_or(usize::MAX));
            if let Some(to) = &mut to {
                to.extend_from_slice(&self.input[self.start..self.start + part]);
            }
            self.start += part;
            n -= part as u64;
        }
        Ok(())
    }

    /// Tells the client to send the literal it announced.
    pub fn go_ahead(&mut self, size: Size) {
        if size.waits {
            self.put(format_args!("+ Ready\r\n"));
        }
    }

    /// Until when what comes next may take: as long as anything, but not past `end`.
    pub fn allow(&mut self, end: Instant) {
        self.deadline = Some(end.min(Instant::now() + self.patience));
    }

    /// The rest of a command whose last literal was read. Gives whether there was nothing.
    pub async fn nothing_more(&mut self, max: usize) -> Result<bool, Over> {
        let mut line = SecretVec::default();
        self.line(&mut line, max).await?;
        let nothing = matches!(&*line, b"\r\n" | b"\n");
        if literal(&line).is_some_and(|(_, size)| !size.waits) {
            return Err(Over::Bye("[LIMIT] One message at a time".into()));
        }
        self.deadline = None;
        Ok(nothing)
    }

    /// Passes over a command: a literal of `size` that comes next if it isn't waited for, and what
    /// follows that, more literals too. None may be longer than `most`.
    pub async fn skip(&mut self, mut size: Size, max: usize, most: u64) -> Result<(), Over> {
        // A client that waits for a go-ahead and gets a refusal begins anew.
        while !size.waits {
            if size.bytes > most {
                return Err(Over::Bye("[TOOBIG] That's more than can be taken".into()));
            }
            self.take(size.bytes, None).await?;
            let mut line = SecretVec::default();
            self.line(&mut line, max).await?;
            match literal(&line) {
                Some((_, next)) => size = next,
                None => break,
            }
        }
        self.deadline = None;
        Ok(())
    }

    /// Reads a command of at most `max` bytes. `most` is the longest literal that's passed over.
    pub async fn command(&mut self, max: usize, most: u64) -> Result<Read, Over> {
        self.deadline = Some(Instant::now() + self.patience);
        let mut command = SecretVec::default();
        loop {
            let from = command.len();
            self.line(&mut command, max).await?;
            let Some((start, size)) = literal(&command[from..]) else {
                break;
            };
            command.truncate(from + start);
            if let Some(append) = command::append(&command) {
                return Ok(Read::Append(append, size));
            }
            let refused = if command::is_login(&command) {
                // Before the password comes, where the client asks (PWD.11).
                Some("NO [CANNOT] Use AUTHENTICATE PLAIN with an app password")
            } else if size.bytes > max.saturating_sub(command.len()) as u64 {
                Some("NO [LIMIT] That's too long")
            } else {
                None
            };
            if let Some(refused) = refused {
                let answer = format!("{} {refused}", command::tag(&command));
                self.skip(size, max, most).await?;
                return Ok(Read::Refused(answer));
            }
            self.go_ahead(size);
            // One spelling for every kind of literal.
            let _ = write!(command, "{{{}}}\r\n", size.bytes);
            self.take(size.bytes, Some(&mut command)).await?;
        }
        self.deadline = None;
        trim(&mut command);
        Ok(Read::Command(command))
    }
}

fn trim(line: &mut SecretVec) {
    let end = line.strip_suffix(b"\n").unwrap_or(line);
    let end = end.strip_suffix(b"\r").unwrap_or(end).len();
    line.truncate(end);
}

/// The literal a line announces at its end, and where: `{n}`, `{n+}`, and `~` before either.
fn literal(line: &[u8]) -> Option<(usize, Size)> {
    let line = line.strip_suffix(b"\n")?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let inside = line.strip_suffix(b"}")?;
    let (inside, waits) = match inside.strip_suffix(b"+") {
        Some(inside) => (inside, false),
        None => (inside, true),
    };
    let start = inside.iter().rposition(|b| !b.is_ascii_digit())?;
    let digits = &inside[start + 1..];
    if inside[start] != b'{' || digits.is_empty() {
        return None;
    }
    // A number too large to count is refused like any other that's too large.
    let digits = std::str::from_utf8(digits).ok()?;
    let bytes = digits.parse().unwrap_or(u64::MAX);
    let binary = start.checked_sub(1).filter(|at| inside[*at] == b'~');
    Some((binary.unwrap_or(start), Size { bytes, waits }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_literal_is_announced_at_the_end_of_a_line() {
        let found = |line: &str| {
            let (at, size) = literal(line.as_bytes())?;
            Some((at, size.bytes, size.waits))
        };
        assert_eq!(found("a {5}\r\n"), Some((2, 5, true)));
        assert_eq!(found("a {5+}\n"), Some((2, 5, false)));
        assert_eq!(found("a ~{0}\r\n"), Some((2, 0, true)));
        assert_eq!(
            found("{99999999999999999999}\r\n"),
            Some((0, u64::MAX, true))
        );
        for none in [
            "a {5}",
            "a {}\r\n",
            "a {5} \r\n",
            "a 5}\r\n",
            "a \"{5}\"\r\n",
            "{-1}\r\n",
        ] {
            assert_eq!(found(none), None, "{none:?}");
        }
    }
}
