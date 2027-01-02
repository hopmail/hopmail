//! A message as it arrives: line ends checked, dots taken out, and held within a bound.

use std::sync::Arc;

use hopmail_core::secret::{SecretVec, Zeroize as _, Zeroizing};
use hopmail_model::Plaintext;
use smtp_proto::request::receiver::DataReceiver;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::reply::Reply;

/// Room made for a message at first, unless it said it's larger.
const FIRST: usize = 64 << 10;

/// Sees CR or LF without the other. Programs disagree on whether that ends a line, so a second
/// message could hide behind one.
pub(crate) struct LineEnds(u8);

impl LineEnds {
    /// At the start of a line.
    pub const fn new() -> Self {
        Self(b'\n')
    }

    /// Whether there's a bare one in `bytes`, which follow those seen before. A CR at the very end
    /// isn't known to be one yet.
    pub fn broken(&mut self, bytes: &[u8]) -> bool {
        let mut broken = false;
        for &b in bytes {
            broken |= (b == b'\n') != (self.0 == b'\r');
            self.0 = b;
        }
        broken
    }

    /// Whether the last byte seen was a CR.
    pub fn inside(&self) -> bool {
        self.0 == b'\r'
    }
}

/// The memory all messages share, in `KiB`. Two of the largest must fit, or a large one that moves
/// while it grows never would.
pub(crate) fn memory(bytes: u64, max_message: u64) -> Arc<Semaphore> {
    let largest = max_message.div_ceil(1024).max(1);
    let all = (bytes / 1024).max(largest.saturating_mul(2));
    let all = usize::try_from(all).unwrap_or(usize::MAX);
    Arc::new(Semaphore::new(all.min(Semaphore::MAX_PERMITS)))
}

/// A message's bytes, and its part of the memory.
struct Held {
    bytes: SecretVec,
    room: usize,
    permit: OwnedSemaphorePermit,
}

impl Held {
    fn new(memory: &Arc<Semaphore>, room: usize) -> Result<Self, Reply> {
        let kib = u32::try_from(room.div_ceil(1024)).map_err(|_| Reply::NO_MEMORY)?;
        let permit = memory.clone().try_acquire_many_owned(kib);
        Ok(Self {
            permit: permit.map_err(|_| Reply::NO_MEMORY)?,
            bytes: SecretVec::with_capacity(room),
            room,
        })
    }
}

/// A message while it arrives.
pub(crate) struct Body {
    receiver: DataReceiver,
    ends: LineEnds,
    /// What one read brought, without its dots.
    chunk: Zeroizing<Vec<u8>>,
    /// The message, or why it's refused. The rest of it is then read and forgotten.
    held: Result<Held, Reply>,
    max: usize,
    memory: Arc<Semaphore>,
}

impl Body {
    /// Makes room for a message of about `expected` bytes and at most `max`, which arrives in reads
    /// of at most `read` bytes.
    pub fn new(
        memory: &Arc<Semaphore>,
        expected: usize,
        max: usize,
        read: usize,
    ) -> Result<Self, Reply> {
        let held = Held::new(memory, expected.max(FIRST).min(max))?;
        let mut receiver = DataReceiver::new();
        // It knows a line's beginning only by the end of the one before, and the first line has
        // none. Without this, `.` alone wouldn't end an empty message.
        receiver.ingest(&mut b"\r\n".iter(), &mut Vec::new());
        Ok(Self {
            receiver,
            ends: LineEnds::new(),
            // Never grows: what's taken out is zeroed here only.
            chunk: Zeroizing::new(Vec::with_capacity(read + 1)),
            held: Ok(held),
            max,
            memory: memory.clone(),
        })
    }

    /// Takes what belongs to the message off the front of `bytes`. True once it's all there.
    pub fn take(&mut self, bytes: &mut &[u8]) -> bool {
        let mut rest = bytes.iter();
        let done = self.receiver.ingest(&mut rest, &mut self.chunk);
        *bytes = rest.as_slice();
        // The receiver takes back the CR of the last line when it sees the LF, which may come with
        // the next read.
        let open = !done && self.chunk.last() == Some(&b'\r');
        let chunk = &self.chunk[..self.chunk.len() - usize::from(open)];
        if self.ends.broken(chunk) {
            self.held = Err(Reply::BARE_MESSAGE);
        }
        if let Ok(held) = &mut self.held
            && let Err(why) = push(held, chunk, self.max, &self.memory)
        {
            self.held = Err(why);
        }
        self.chunk.zeroize();
        if open {
            self.chunk.push(b'\r');
        }
        done
    }

    /// The message, and its hold on the memory, to be kept for as long as the message is.
    pub fn finish(self) -> Result<(Plaintext, OwnedSemaphorePermit), Reply> {
        // The receiver ends a message at `CR LF . CR CR LF` too, and leaves a CR of it.
        if self.ends.inside() {
            return Err(Reply::BARE_MESSAGE);
        }
        self.held.map(|held| (held.bytes.into(), held.permit))
    }
}

/// Appends `chunk`, in a larger block if it has to be.
fn push(held: &mut Held, chunk: &[u8], max: usize, memory: &Arc<Semaphore>) -> Result<(), Reply> {
    let need = held.bytes.len() + chunk.len();
    if need > max {
        return Err(Reply::TOO_BIG);
    }
    if need > held.room {
        let mut larger = Held::new(memory, held.room.saturating_mul(2).max(need).min(max))?;
        larger.bytes.extend_from_slice(&held.bytes);
        *held = larger;
    }
    held.bytes.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Feeds `wire` in pieces of `size`. Gives the message and what was left.
    fn read(wire: &[u8], size: usize, max: usize) -> Option<(Result<Vec<u8>, Reply>, usize)> {
        let memory = memory(0, max as u64);
        let all = memory.available_permits();
        let mut body = Body::new(&memory, 0, max, size).unwrap();
        let mut seen = 0;
        for piece in wire.chunks(size) {
            let mut rest = piece;
            let done = body.take(&mut rest);
            seen += piece.len() - rest.len();
            if done {
                let message = body.finish().map(|(m, _permit)| m.to_vec());
                assert_eq!(memory.available_permits(), all, "it's all given back");
                return Some((message, wire.len() - seen));
            }
        }
        None
    }

    fn stuffed(message: &[u8]) -> Vec<u8> {
        let mut wire = Vec::new();
        for line in message.split_inclusive(|b| *b == b'\n') {
            if line[0] == b'.' {
                wire.push(b'.');
            }
            wire.extend_from_slice(line);
        }
        wire.extend_from_slice(b".\r\n");
        wire
    }

    #[test]
    fn takes_a_message_however_it_is_cut() {
        let message = b".first\r\n\r\n.\r\n..two\r\n\0\xff\r\n\r\n";
        let mut wire = stuffed(message);
        wire.extend_from_slice(b"QUIT\r\n");
        for size in 1..=wire.len() {
            let (read, left) = read(&wire, size, 1000).unwrap();
            assert_eq!(read.unwrap(), message, "{size}");
            assert_eq!(left, 6, "{size}");
        }
        assert_eq!(read(b".\r\n", 1, 1000), Some((Ok(vec![]), 0)));
    }

    #[test]
    fn a_bare_line_end_neither_ends_a_message_nor_passes() {
        for hidden in [
            &b"a\n.\n"[..],
            b"a\n.\r\n",
            b"a\r.\r\n",
            b"a\r.\r",
            b"a\r\n.\n",
            b"a\r\n.\r",
            b"a\nb\r\n",
            b"a\rb\r\n",
        ] {
            let mut wire = hidden.to_vec();
            wire.extend_from_slice(b"MAIL FROM:<eve@example.com>\r\n.\r\n");
            for size in 1..=wire.len() {
                let read = read(&wire, size, 1000);
                assert_eq!(
                    read,
                    Some((Err(Reply::BARE_MESSAGE), 0)),
                    "{hidden:?} {size}"
                );
            }
        }
        for size in 1..9 {
            let read = read(b"a\r\n.\r\r\n", size, 1000);
            assert_eq!(read, Some((Err(Reply::BARE_MESSAGE), 0)), "{size}");
        }
    }

    #[test]
    fn a_message_is_held_within_the_bounds() {
        let most = [b'a'; 98].into_iter().chain(*b"\r\n").collect::<Vec<_>>();
        let (fits, _) = read(&stuffed(&most), 7, 100).unwrap();
        assert_eq!(fits.unwrap(), most);
        let (over, left) = read(&stuffed(&most), 7, 99).unwrap();
        assert_eq!((over, left), (Err(Reply::TOO_BIG), 0));

        // Four messages of 1 MiB at most, and someone else holds all but 300 KiB.
        let memory = memory(4 << 20, 1 << 20);
        let others = memory.clone().try_acquire_many_owned(4096 - 300).unwrap();
        let wire = stuffed(&b"0123456789abcde\r\n".repeat(20 << 10));
        let read = || {
            let mut body = Body::new(&memory, 0, 1 << 20, 4096).unwrap();
            for mut piece in wire.chunks(4096) {
                body.take(&mut piece);
            }
            body.finish()
        };
        assert_eq!(read().err(), Some(Reply::NO_MEMORY));
        assert_eq!(memory.available_permits(), 300);
        assert!(Body::new(&memory, 1 << 20, 1 << 20, 1).is_err());
        drop(others);
        let (message, permit) = read().unwrap();
        assert_eq!(message.len(), 340 << 10);
        assert_eq!(memory.available_permits(), 4096 - 512);
        drop(permit);
        assert_eq!(memory.available_permits(), 4096);
    }

    #[test]
    fn the_largest_message_always_fits_alone() {
        let most = [b"x".repeat(299_998), b"\r\n".to_vec()].concat();
        let (read, _) = read(&stuffed(&most), 16 << 10, most.len()).unwrap();
        assert!(read.is_ok_and(|r| r == most));
    }

    proptest! {
        #[test]
        fn what_was_sent_arrives(
            lines in proptest::collection::vec("[.a]{0,4}", 0..8),
            size in 1_usize..12,
        ) {
            let message = lines.iter().flat_map(|l| [l, "\r\n"]).collect::<String>();
            let (read, left) = read(&stuffed(message.as_bytes()), size, 1000).unwrap();
            prop_assert_eq!(read.unwrap(), message.as_bytes());
            prop_assert_eq!(left, 0);
        }

        #[test]
        fn nothing_passes_that_holds_a_bare_line_end(
            wire in proptest::collection::vec(prop_oneof![Just(b'\r'), Just(b'\n'), Just(b'.'), Just(b'a')], 0..24),
            size in 1_usize..8,
        ) {
            if let Some((Ok(message), _)) = read(&wire, size, 1000) {
                let mut ends = LineEnds::new();
                prop_assert!(!ends.broken(&message) && !ends.inside());
            }
        }
    }
}
