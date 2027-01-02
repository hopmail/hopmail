//! `FETCH`. Messages go to the client piece by piece. Only reading a message's structure, or
//! undoing a part's encoding, needs all of it at once, and that waits for room.

use std::ops::Range;
use std::sync::Arc;

use hopmail_core::secret::SecretVec;
use hopmail_model::{
    ByteRange, Encoding, Error, Keyword, MailChange, MailboxId, Message, MessageId, MessageUpdate,
    ObjectId, OnRefusal, Part, PartBody, PartId, Plaintext, SetChange, Summary,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::change::finish;
use crate::command::{Fetch, Item, Piece, What};
use crate::reply::{Done, Over, Reply, Stop};
use crate::search::both;
use crate::session::{PAGE, Room, Signed, room};
use crate::structure::{self, Headers};
use crate::view::{flags, number, take};

/// The most read of an object at once.
const CHUNK: u64 = 256 << 10;
/// What's read first when only the header is wanted: one segment of a sealed object.
const FIRST: u64 = 64 << 10;
/// Messages marked as read at once, before their bodies are sent. If the connection breaks, no more
/// than these are marked without having been seen.
const MARKED: usize = 20;

/// What's given of a section.
enum Content {
    /// There's no such part.
    Nothing,
    /// These pieces of the message, one after the other, and maybe an empty line.
    Ranges(Vec<ByteRange>, bool),
    /// A part's body, to decode: what it's in, and where.
    Encoded(Box<Part>),
}

/// What's known of a message while its answer is made.
#[derive(Default)]
struct Known {
    root: Option<Arc<Part>>,
    headers: Option<Headers>,
}

/// One message to answer about.
struct Subject<'a> {
    at: usize,
    uid: u32,
    mailbox: MailboxId,
    message: &'a Message,
    summary: Option<&'a Summary>,
}

impl Item {
    fn needs_message(&self) -> bool {
        *self != Self::Uid
    }

    fn piece(&self) -> Option<&Piece> {
        match self {
            Self::Section(piece) | Self::BinarySize(piece) => Some(piece),
            _ => None,
        }
    }

    fn needs_structure(&self) -> bool {
        matches!(self, Self::Structure { .. }) || self.piece().is_some_and(|p| !p.part.is_empty())
    }

    fn needs_headers(&self) -> bool {
        let of_message = self.piece().filter(|p| p.part.is_empty());
        of_message.is_some_and(|p| p.what != What::All)
    }
}

impl<'a, S: AsyncRead + AsyncWrite + Send + Unpin> Signed<'a, S> {
    pub(crate) async fn fetch(&mut self, fetch: Fetch) -> Done {
        let Fetch {
            uid,
            set,
            mut items,
            changed_since,
            vanished,
        } = fetch;
        if vanished && !(uid && changed_since.is_some() && self.qresync) {
            return Ok(Reply::bad(
                "VANISHED needs UID FETCH, CHANGEDSINCE and QRESYNC enabled",
            ));
        }
        let mut ranges = self.resolve(&set, uid)?;
        let mut add = |item: Item| {
            if !items.contains(&item) {
                items.insert(0, item);
            }
        };
        if uid {
            add(Item::Uid);
        }
        if changed_since.is_some() {
            add(Item::ModSeq);
        }
        if items.contains(&Item::ModSeq) {
            self.use_condstore();
        }
        if let Some(since) = changed_since {
            let (places, gone) = self.changed_since(since).await?;
            if vanished {
                self.put_vanished(gone, Some(&set)).await?;
            }
            let places: Vec<Range<usize>> = places.into_iter().map(|at| at..at + 1).collect();
            ranges = both(&ranges, &places);
        }
        let marks = !self.view()?.read_only
            && items
                .iter()
                .filter_map(Item::piece)
                .any(|piece| !piece.peek);
        let mut missing = false;
        let mut unknown = false;
        let page = if marks { MARKED } else { PAGE };
        loop {
            let places = take(&mut ranges, page);
            if places.is_empty() {
                break;
            }
            let mut rest = &places[..];
            while !rest.is_empty() {
                let done = if items.iter().any(Item::needs_message) {
                    self.fetch_some(rest, &items, marks, &mut missing, &mut unknown)
                        .await?
                } else {
                    self.fetch_uids(rest).await?;
                    rest.len()
                };
                rest = &rest[done..];
            }
        }
        if unknown {
            return Ok(Reply::no(
                "UNKNOWN-CTE",
                "A part's encoding isn't known, fetch it as it is",
            ));
        }
        Ok(finish(missing, uid))
    }

    async fn fetch_uids(&mut self, places: &[usize]) -> Done<()> {
        for at in places {
            let uid = self.view()?.entries[*at].uid;
            self.conn
                .put(format_args!("* {} FETCH (UID {uid})\r\n", number(*at)));
            self.conn.flush_some().await?;
        }
        Ok(())
    }

    /// Answers about the first of these, and gives how many.
    async fn fetch_some(
        &mut self,
        places: &[usize],
        items: &[Item],
        marks: bool,
        missing: &mut bool,
        unknown: &mut bool,
    ) -> Done<usize> {
        let mailbox = self.view()?.mailbox;
        let ids = self.ids(places)?;
        let mut messages = if marks {
            self.batch(&ids, Keyword::SEEN.len() + 8).await?
        } else {
            self.messages(&ids).await?
        };
        let marked = marks && self.mark_seen(&mut messages, mailbox).await?;
        let mut summaries: Vec<Option<Summary>> = Vec::new();
        for (i, message) in messages.iter().enumerate() {
            if items.contains(&Item::Envelope) && i == summaries.len() {
                summaries.extend(self.summaries(&ids[i..messages.len()]).await?);
            }
            let Some(message) = message.as_ref().filter(|m| m.places.contains_key(&mailbox)) else {
                *missing = true;
                continue;
            };
            let subject = Subject {
                at: places[i],
                uid: self.view()?.entries[places[i]].uid,
                mailbox,
                message,
                summary: summaries.get(i).and_then(Option::as_ref),
            };
            self.fetch_one(&subject, items, marked, missing, unknown)
                .await?;
            // Each is let go once it's told.
            if let Some(summary) = summaries.get_mut(i) {
                *summary = None;
            }
        }
        Ok(messages.len().clamp(1, places.len()))
    }

    /// The summaries of the first of these: as many as fit in one answer, and at least one.
    async fn summaries(&self, ids: &[MessageId]) -> Result<Vec<Option<Summary>>, Error> {
        let mut n = ids.len();
        loop {
            match self.mail.summaries(&ids[..n]).await {
                Err(Error::TooLarge { .. }) if n > 1 => n /= 2,
                answer => return answer,
            }
        }
    }

    /// Marks these as read, since their bodies are about to be. Gives whether any wasn't.
    async fn mark_seen(
        &mut self,
        messages: &mut [Option<Message>],
        mailbox: MailboxId,
    ) -> Done<bool> {
        let unseen = messages.iter().flatten();
        let unseen = unseen.filter(|m| !m.has(Keyword::SEEN) && m.places.contains_key(&mailbox));
        let Ok(seen) = Keyword::SEEN.parse::<Keyword>() else {
            return Ok(false);
        };
        let changes = unseen.map(|m| {
            let mut update = MessageUpdate::new(m.id);
            update.keywords = SetChange::add([seen.clone()]);
            MailChange::UpdateMessage(update)
        });
        let changes: Vec<_> = changes.collect();
        if changes.is_empty() {
            return Ok(false);
        }
        let written = self.write(changes, OnRefusal::MakeTheRest).await?;
        let changed = written.answers.into_iter().filter_map(Result::ok);
        let mut changed = changed.filter_map(|answer| match answer {
            hopmail_model::Applied::Message(message) => Some(*message),
            _ => None,
        });
        // The answers come in the order of the changes.
        let mut next = changed.next();
        for message in messages.iter_mut().flatten() {
            if let Some(new) = next.take_if(|new| new.id == message.id) {
                if let Some(view) = &mut self.view {
                    view.told.insert(new.id, new.modified);
                }
                *message = new;
                next = changed.next();
            }
        }
        self.past(written.state).await?;
        Ok(true)
    }

    async fn fetch_one(
        &mut self,
        subject: &Subject<'_>,
        items: &[Item],
        marked: bool,
        missing: &mut bool,
        unknown: &mut bool,
    ) -> Done<()> {
        // What can fail or be missing is looked up before the answer begins.
        let known = match self.look_into(subject.message, items).await {
            Ok(known) => known,
            Err(Stop::Reply(reply)) if reply.code == "NONEXISTENT" => {
                *missing = true;
                return Ok(());
            }
            Err(stop) => return Err(stop),
        };
        let strange = |item: &Item| {
            let piece = item.piece().filter(|p| p.decoded && !p.part.is_empty());
            let part = piece.and_then(|p| known.root.as_ref()?.find(&PartId(p.part.clone())));
            part.is_some_and(|p| matches!(p.encoding, Encoding::Other(_)))
        };
        if items.iter().any(strange) {
            *unknown = true;
            return Ok(());
        }
        self.conn
            .begin(format_args!("* {} FETCH (", number(subject.at)));
        let mut first = true;
        for item in items {
            if !first {
                self.conn.put(format_args!(" "));
            }
            first = false;
            self.put_item(subject, item, &known).await?;
            self.conn.flush_some().await?;
        }
        if marked && !items.contains(&Item::Flags) {
            self.conn.put(format_args!(" "));
            self.put_flags_of(subject);
        }
        self.conn.end(format_args!(")"));
        Ok(self.conn.flush_some().await?)
    }

    fn put_flags_of(&mut self, subject: &Subject<'_>) {
        let message = subject.message;
        let place = message.places.get(&subject.mailbox);
        let flags = flags(&message.keywords, place.is_some_and(|p| p.deleted));
        self.conn.put(format_args!("FLAGS {flags}"));
    }

    /// Reads what the items need of a message before anything is said of it.
    async fn look_into(&mut self, message: &Message, items: &[Item]) -> Done<Known> {
        let mut known = Known::default();
        if items.iter().any(Item::needs_structure) {
            known.root = Some(self.structure_of(message).await?);
        }
        if items.iter().any(Item::needs_headers) {
            known.headers = Some(self.headers_of(message).await?);
        }
        Ok(known)
    }

    async fn headers_of(&self, message: &Message) -> Result<Headers, Error> {
        let objects = self.session.objects();
        let mut headers = Headers::default();
        let (mut start, mut len) = (0, FIRST);
        while start < message.size {
            let bytes = objects
                .read(message.object, ByteRange { start, len })
                .await?;
            if bytes.is_empty() || !headers.add(&bytes) {
                break;
            }
            start += bytes.len() as u64;
            len = CHUNK;
        }
        headers.finish();
        Ok(headers)
    }

    /// The message as the parser finds it. One that can't be read is a single text.
    async fn structure_of(&mut self, message: &Message) -> Done<Arc<Part>> {
        if let Some((object, root)) = &self.structure
            && *object == message.object
        {
            return Ok(root.clone());
        }
        // For its bytes, and about as much for what's found in them.
        let _room = room(self.imap, message.size.saturating_mul(2)).await?;
        let whole = ByteRange {
            start: 0,
            len: message.size,
        };
        let bytes = self.bytes(message.object, whole).await?;
        let root = if let Some(root) = self.parser.parse(bytes).await.root {
            root
        } else {
            let header = self.headers_of(message).await?.len();
            Part {
                id: PartId("1".into()),
                media_type: "text".into(),
                subtype: "plain".into(),
                encoding: Encoding::EightBit,
                header: ByteRange {
                    start: 0,
                    len: header,
                },
                body: ByteRange {
                    start: header,
                    len: message.size.saturating_sub(header),
                },
                ..Part::default()
            }
        };
        let root = Arc::new(root);
        self.structure = Some((message.object, root.clone()));
        Ok(root)
    }

    /// All of these bytes at once. Make [`room`] first.
    async fn bytes(&self, object: ObjectId, range: ByteRange) -> Result<Plaintext, Error> {
        let objects = self.session.objects();
        let mut all = SecretVec::with_capacity(usize::try_from(range.len).unwrap_or(0));
        let end = range.start.saturating_add(range.len);
        while range.start + (all.len() as u64) < end {
            let start = range.start + all.len() as u64;
            let len = CHUNK.min(end - start);
            let bytes = objects.read(object, ByteRange { start, len }).await?;
            if bytes.is_empty() {
                return Err(Error::Damaged);
            }
            all.extend_from_slice(&bytes);
        }
        Ok(all.into())
    }

    async fn put_item(&mut self, subject: &Subject<'_>, item: &Item, known: &Known) -> Done<()> {
        let message = subject.message;
        let mut text = SecretVec::default();
        match item {
            Item::Uid => self.conn.put(format_args!("UID {}", subject.uid)),
            Item::Flags => self.put_flags_of(subject),
            Item::InternalDate => {
                let date = structure::internal_date(message.received);
                self.conn.put(format_args!("INTERNALDATE {date}"));
            }
            Item::Size => {
                self.conn.put(format_args!("RFC822.SIZE {}", message.size));
            }
            Item::ModSeq => {
                self.conn.put(format_args!("MODSEQ ({})", message.modified));
            }
            Item::Envelope => {
                text.extend_from_slice(b"ENVELOPE ");
                let nothing = Summary::default();
                structure::envelope(&mut text, subject.summary.unwrap_or(&nothing));
            }
            Item::Structure { extended } => {
                let name = if *extended { "BODYSTRUCTURE " } else { "BODY " };
                text.extend_from_slice(name.as_bytes());
                if let Some(root) = &known.root {
                    structure::body(&mut text, root, *extended);
                }
            }
            Item::BinarySize(piece) => {
                let size = self.decoded_size(message, piece, known).await;
                let size = Self::or_gone(size)?;
                self.conn.put(format_args!("{} {size}", piece.label));
            }
            Item::Section(piece) => {
                self.conn.put(format_args!("{} ", piece.label));
                self.put_piece(message, piece, known).await?;
            }
        }
        self.conn.put_bytes(&text);
        Ok(())
    }

    /// Once an answer has begun there's no way to take it back: the client would count on the rest.
    fn or_gone<T>(got: Done<T>) -> Done<T> {
        got.map_err(|_| {
            tracing::warn!(
                kind = hopmail_core::telemetry::kind::DELIVERY,
                "a message couldn't be read to its end, so the connection is closed"
            );
            Over::Gone.into()
        })
    }

    async fn decoded_size(&self, message: &Message, piece: &Piece, known: &Known) -> Done<u64> {
        Ok(match content(message, piece, known) {
            Content::Nothing => 0,
            Content::Ranges(ranges, _) => ranges.iter().map(|r| r.len).sum(),
            Content::Encoded(part) => self.decode(message, &part).await?.0.len() as u64,
        })
    }

    /// A part's content, as it was before it was encoded, and the room it takes.
    async fn decode(&self, message: &Message, part: &Part) -> Done<(Plaintext, Room<'a>)> {
        let held = room(self.imap, part.body.len.saturating_mul(2)).await?;
        let body = self.bytes(message.object, part.body).await?;
        // Text would also be turned into UTF-8, which nobody asked for.
        let bytes = Part {
            media_type: "application".into(),
            subtype: "octet-stream".into(),
            encoding: part.encoding.clone(),
            body: part.body,
            ..Part::default()
        };
        Ok((self.parser.decode(&bytes, body).await.content, held))
    }

    async fn put_piece(&mut self, message: &Message, piece: &Piece, known: &Known) -> Done<()> {
        let (ranges, line) = match content(message, piece, known) {
            Content::Nothing => {
                self.conn.put(format_args!("NIL"));
                return Ok(());
            }
            Content::Ranges(ranges, line) => (ranges, line),
            Content::Encoded(part) => {
                let decoded = self.decode(message, &part).await;
                let (decoded, _held) = Self::or_gone(decoded)?;
                let decoded = match piece.range {
                    Some(range) => decoded.slice(range),
                    None => decoded,
                };
                // What has a NUL in it fits no other string.
                let mark = if decoded.contains(&0) { "~" } else { "" };
                self.conn
                    .put(format_args!("{mark}{{{}}}\r\n", decoded.len()));
                for chunk in decoded.chunks(64 << 10) {
                    self.conn.put_bytes(chunk);
                    self.conn.flush_some().await?;
                }
                return Ok(());
            }
        };
        let end: &[u8] = if line { b"\r\n" } else { b"" };
        let (ranges, end) = cut(ranges, end, piece.range.unwrap_or(ByteRange::WHOLE));
        let size = ranges.iter().map(|r| r.len).sum::<u64>() + end.len() as u64;
        self.conn.put(format_args!("{{{size}}}\r\n"));
        // Fields are short and near each other: what was read for one has the next ones too.
        let least = if ranges.len() > 1 { FIRST } else { 0 };
        let headers = known.headers.as_ref().map_or(&[][..], Headers::bytes);
        let (mut at, mut read) = (0, Plaintext::default());
        for range in ranges {
            let (mut start, end) = (range.start, range.start + range.len);
            while start < end {
                let wanted = |from: u64| ByteRange {
                    start: start - from,
                    len: end - start,
                };
                let mut here = &headers[wanted(0).within(headers.len())];
                if here.is_empty() && start >= at {
                    here = &read[wanted(at).within(read.len())];
                }
                if here.is_empty() {
                    let len = (end - start).clamp(least, CHUNK);
                    let objects = self.session.objects();
                    let bytes = objects.read(message.object, ByteRange { start, len }).await;
                    (at, read) = (start, Self::or_gone(bytes.map_err(Into::into))?);
                    here = &read[wanted(at).within(read.len())];
                }
                if here.is_empty() {
                    return Self::or_gone(Err(Error::Damaged.into()));
                }
                self.conn.put_bytes(here);
                start += here.len() as u64;
                self.conn.flush_some().await?;
            }
        }
        self.conn.put_bytes(end);
        Ok(())
    }
}

/// The part of `ranges`, and of `end` after them, that `wanted` counts out.
fn cut(ranges: Vec<ByteRange>, end: &[u8], wanted: ByteRange) -> (Vec<ByteRange>, &[u8]) {
    let (mut skip, mut left) = (wanted.start, wanted.len);
    let mut out = Vec::with_capacity(ranges.len());
    for range in ranges {
        let skipped = skip.min(range.len);
        skip -= skipped;
        let len = left.min(range.len - skipped);
        left -= len;
        if len > 0 {
            out.push(ByteRange {
                start: range.start + skipped,
                len,
            });
        }
    }
    let end = &end[ByteRange {
        start: skip,
        len: left,
    }
    .within(end.len())];
    (out, end)
}

/// Where a section is in the message.
fn content(message: &Message, piece: &Piece, known: &Known) -> Content {
    let wanted = |name: &[u8]| match &piece.what {
        What::Fields(names, with) => names.contains(&name.to_ascii_lowercase()) == *with,
        _ => false,
    };
    if piece.part.is_empty() {
        let all = ByteRange {
            start: 0,
            len: message.size,
        };
        let Some(headers) = &known.headers else {
            return Content::Ranges(vec![all], false);
        };
        let length = headers.len().min(message.size);
        return match &piece.what {
            What::All | What::Mime => Content::Ranges(vec![all], false),
            What::Header => Content::Ranges(vec![ByteRange { len: length, ..all }], false),
            What::Text => {
                let body = ByteRange {
                    start: length,
                    len: message.size - length,
                };
                Content::Ranges(vec![body], false)
            }
            What::Fields(..) => {
                let fields = headers.fields().filter(|(name, _)| wanted(name));
                Content::Ranges(fields.map(|(_, range)| range).collect(), true)
            }
        };
    }
    let id = PartId(piece.part.clone());
    let Some(part) = known.root.as_ref().and_then(|root| root.find(&id)) else {
        return Content::Nothing;
    };
    let nested = match &part.inside {
        PartBody::Message(nested) => Some(&nested.root),
        _ => None,
    };
    match (&piece.what, nested) {
        (What::All, _) if piece.decoded => match part.inside {
            PartBody::Leaf => Content::Encoded(Box::new(part.clone())),
            // Nothing is encoded that has parts.
            _ => Content::Ranges(vec![part.body], false),
        },
        (What::All, _) => Content::Ranges(vec![part.body], false),
        (What::Mime, _) => Content::Ranges(vec![part.header], false),
        (What::Header, Some(inner)) => Content::Ranges(vec![inner.header], false),
        (What::Text, Some(inner)) => Content::Ranges(vec![inner.body], false),
        (What::Fields(..), Some(inner)) => {
            let fields = inner.headers.iter();
            let fields = fields.filter(|h| wanted(h.name.as_bytes()));
            Content::Ranges(fields.map(|h| h.field).collect(), true)
        }
        // Only a message has a header of its own.
        (_, None) => Content::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_partial_counts_across_ranges() {
        let range = |start, len| ByteRange { start, len };
        let pieces = || vec![range(10, 5), range(100, 5)];
        let all = cut(pieces(), b"\r\n", ByteRange::WHOLE);
        assert_eq!(all, (pieces(), &b"\r\n"[..]));
        let some = cut(pieces(), b"\r\n", range(3, 4));
        assert_eq!(some, (vec![range(13, 2), range(100, 2)], &b""[..]));
        let end = cut(pieces(), b"\r\n", range(11, 9));
        assert_eq!(end, (vec![], &b"\n"[..]));
        assert_eq!(cut(pieces(), b"\r\n", range(99, 9)), (vec![], &b""[..]));
    }
}
