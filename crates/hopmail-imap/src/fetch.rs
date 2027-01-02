//! `FETCH`. Messages go to the client piece by piece. Only reading a message's structure needs all
//! of it at once, and that waits for room. What was found is let go before any body is sent, since
//! a client may take its time with that.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;

use hopmail_core::secret::SecretVec;
use hopmail_model::{
    ByteRange, Encoding, Error, Keyword, MailChange, MailboxId, Message, MessageId, MessageUpdate,
    OnRefusal, Part, PartBody, PartId, Plaintext, SetChange, Summary,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::change::finish;
use crate::command::{Fetch, Item, MAX_ITEMS, Piece, What};
use crate::memory::{self, FREE, Room};
use crate::pieces::{CHUNK, Last, Pieces};
use crate::reply::{Done, Over, Reply, Stop};
use crate::search::both;
use crate::session::{PAGE, Signed};
use crate::structure::{self, Headers};
use crate::view::{flags, number, take};

/// What's read first when only the header is wanted: one segment of a sealed object.
const FIRST: u64 = 64 << 10;
/// Messages marked as read at once, before their bodies are sent. If the connection breaks, no more
/// than these are marked without having been seen.
const MARKED: usize = 20;
/// Summaries asked for at once.
const SUMMARIES: usize = 100;
/// Steps that looking through a header takes at most, about.
const LOOK: usize = 100_000;

/// What an item gives of a section.
enum Place {
    /// There's no such part, or it isn't about a section.
    Nothing,
    /// These bytes of the message.
    Bytes(ByteRange),
    /// The header fields that were picked for it, and an empty line.
    Fields,
    /// A part's body, decoded.
    Decoded,
}

/// Header fields that are wanted, in order, and by which items: one bit for each. Those that stand
/// together and are wanted by the same ones are one.
type Picked = Vec<(ByteRange, u128)>;

// Two are added to what the client asks for.
const _: () = assert!(MAX_ITEMS + 2 <= 128);

/// What's known of a message before its answer begins, so that it can't fail then.
struct Ready<'a> {
    summary: Option<Summary>,
    root: Option<Arc<Part>>,
    /// For the two above, and what's said of them.
    held: Room<'a>,
    /// Where each item's content is.
    places: Vec<Place>,
    /// The header section, if it's short.
    header: SecretVec,
    /// By the part whose header it is.
    fields: HashMap<String, Picked>,
    /// By the part that's decoded.
    pieces: HashMap<String, Pieces>,
    last: Last,
}

/// Why nothing can be said of a message.
#[derive(Clone, Copy)]
enum Skip {
    /// It's gone.
    Missing,
    /// A part's encoding isn't known.
    Unknown,
}

/// One message to answer about.
struct Subject<'a> {
    at: usize,
    uid: u32,
    mailbox: MailboxId,
    message: &'a Message,
    /// Whether it has just been marked as read.
    marked: bool,
}

/// A `FETCH`, and what has come of it so far.
struct Job {
    items: Vec<Item>,
    /// Whether looking marks a message as read.
    marks: bool,
    missing: bool,
    unknown: bool,
    /// Summaries asked for at once: fewer while they're large.
    summaries: usize,
}

impl Job {
    /// Whether a message may turn out to be one that can't be given. Then that's found out before
    /// it's marked as read.
    fn looks_first(&self) -> bool {
        let pieces = self.items.iter().filter_map(Item::piece);
        self.marks && pieces.into_iter().any(Piece::is_decoded)
    }

    fn skip(&mut self, why: Skip) {
        match why {
            Skip::Missing => self.missing = true,
            Skip::Unknown => self.unknown = true,
        }
    }
}

impl Piece {
    fn is_decoded(&self) -> bool {
        self.decoded && !self.part.is_empty()
    }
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

    /// Whether it's made from what was found in the message, and not from its bytes.
    fn is_shown(&self) -> bool {
        matches!(self, Self::Envelope | Self::Structure { .. })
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
        let needs_message = items.iter().any(Item::needs_message);
        let mut job = Job {
            items,
            marks,
            missing: false,
            unknown: false,
            summaries: SUMMARIES,
        };
        let page = match (marks, job.looks_first()) {
            (_, true) => 1,
            (true, _) => MARKED,
            _ => PAGE,
        };
        loop {
            let places = take(&mut ranges, page);
            if places.is_empty() {
                break;
            }
            let mut rest = &places[..];
            while !rest.is_empty() {
                let done = if needs_message {
                    self.fetch_some(rest, &mut job).await?
                } else {
                    self.fetch_uids(rest).await?;
                    rest.len()
                };
                rest = &rest[done..];
            }
        }
        if job.unknown {
            return Ok(Reply::no(
                "UNKNOWN-CTE",
                "A part's encoding isn't known, fetch it as it is",
            ));
        }
        Ok(finish(job.missing, uid))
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
    async fn fetch_some(&mut self, places: &[usize], job: &mut Job) -> Done<usize> {
        let mailbox = self.view()?.mailbox;
        let ids = self.ids(places)?;
        let mut messages = self.messages(&ids).await?;
        // Those that were marked as read, until the client has been told.
        let mut marked = vec![false; messages.len()];
        if job.marks && !job.looks_first() {
            self.mark_seen(&mut messages, &mut marked, mailbox).await?;
        }
        let done = self
            .answer_some(places, &ids, &mut messages, &mut marked, job)
            .await;
        if let Err(Stop::Over(_)) = &done {
            return done.map(|()| 0);
        }
        // Nothing was said of these, but they've changed all the same.
        for ((at, message), marked) in places.iter().zip(&messages).zip(marked) {
            if let Some(message) = message.as_ref().filter(|_| marked) {
                let uid = self.view()?.entries[*at].uid;
                self.put_message_flags(*at, uid, message);
            }
        }
        done?;
        Ok(messages.len().clamp(1, places.len()))
    }

    async fn answer_some(
        &mut self,
        places: &[usize],
        ids: &[MessageId],
        messages: &mut [Option<Message>],
        marked: &mut [bool],
        job: &mut Job,
    ) -> Done<()> {
        let mailbox = self.view()?.mailbox;
        let mut summaries: Vec<Option<Summary>> = Vec::new();
        for i in 0..messages.len() {
            if job.items.contains(&Item::Envelope) && i == summaries.len() {
                let some = self.summaries(&ids[i..messages.len()], &mut job.summaries);
                summaries.extend(some.await?);
            }
            let message = messages[i].as_ref();
            let Some(message) = message.filter(|m| m.places.contains_key(&mailbox)) else {
                job.skip(Skip::Missing);
                continue;
            };
            // Each is let go once it's told.
            let summary = summaries.get_mut(i).and_then(Option::take);
            let ready = match self.look_into(message, &job.items, summary).await {
                Ok(Ok(ready)) => ready,
                Ok(Err(why)) => {
                    job.skip(why);
                    continue;
                }
                Err(Stop::Reply(reply)) if reply.code == "NONEXISTENT" => {
                    job.skip(Skip::Missing);
                    continue;
                }
                Err(stop) => return Err(stop),
            };
            if job.looks_first() {
                self.mark_seen(&mut messages[i..=i], &mut marked[i..=i], mailbox)
                    .await?;
            }
            let Some(message) = &messages[i] else {
                continue;
            };
            let subject = Subject {
                at: places[i],
                uid: self.view()?.entries[places[i]].uid,
                mailbox,
                message,
                marked: std::mem::take(&mut marked[i]),
            };
            self.give(&subject, &job.items, ready).await?;
        }
        Ok(())
    }

    /// The summaries of the first of these: as many as fit in one answer and aren't too much to
    /// hold, and at least one. `most` is how many are asked for, now and the next time.
    async fn summaries(
        &self,
        ids: &[MessageId],
        most: &mut usize,
    ) -> Result<Vec<Option<Summary>>, Error> {
        let mut n = ids.len().min(*most);
        let mut all = loop {
            match self.mail.summaries(&ids[..n]).await {
                Err(Error::TooLarge { .. }) if n > 1 => n /= 2,
                answer => break answer?,
            }
        };
        let asked = all.len();
        let mut held = 0;
        let fits = all.iter().take_while(|summary| {
            held += summary.as_ref().map_or(0, memory::of_summary);
            held <= FREE
        });
        let fits = fits.count().max(1);
        all.truncate(fits);
        *most = if fits < asked {
            fits
        } else {
            most.saturating_mul(2).min(SUMMARIES)
        };
        Ok(all)
    }

    /// Marks these as read, since their bodies are about to be, and notes which weren't.
    async fn mark_seen(
        &mut self,
        messages: &mut [Option<Message>],
        marked: &mut [bool],
        mailbox: MailboxId,
    ) -> Done<()> {
        let unseen = messages.iter().flatten();
        let unseen = unseen.filter(|m| !m.has(Keyword::SEEN) && m.places.contains_key(&mailbox));
        let Ok(seen) = Keyword::SEEN.parse::<Keyword>() else {
            return Ok(());
        };
        let changes = unseen.map(|m| {
            let mut update = MessageUpdate::new(m.id);
            update.keywords = SetChange::add([seen.clone()]);
            MailChange::UpdateMessage(update)
        });
        let changes: Vec<_> = changes.collect();
        if changes.is_empty() {
            return Ok(());
        }
        let written = self.write(changes, OnRefusal::MakeTheRest).await?;
        let changed = written.answers.into_iter().filter_map(Result::ok);
        let mut changed = changed.filter_map(|answer| match answer {
            hopmail_model::Applied::Message(message) => Some(*message),
            _ => None,
        });
        // The answers come in the order of the changes.
        let mut next = changed.next();
        for (message, marked) in messages.iter_mut().zip(marked) {
            let Some(message) = message else { continue };
            if let Some(new) = next.take_if(|new| new.id == message.id) {
                if let Some(view) = &mut self.view {
                    view.told.insert(new.id, new.modified);
                }
                *message = new;
                *marked = true;
                next = changed.next();
            }
        }
        Ok(self.past(written.state).await?)
    }

    /// Tells what was asked of a message.
    async fn give(
        &mut self,
        subject: &Subject<'_>,
        items: &[Item],
        mut ready: Ready<'a>,
    ) -> Done<()> {
        self.conn
            .begin(format_args!("* {} FETCH (", number(subject.at)));
        let mut order: Vec<usize> = (0..items.len()).collect();
        if ready.held.is_counted() {
            // What others may wait for goes first.
            order.sort_by_key(|at| !items[*at].is_shown());
        }
        for (n, at) in order.into_iter().enumerate() {
            let item = &items[at];
            if !item.is_shown() {
                self.let_go(&mut ready).await?;
            }
            if n > 0 {
                self.conn.put(format_args!(" "));
            }
            self.put_item(subject, at, item, &mut ready).await?;
            self.conn.flush_some().await?;
        }
        self.let_go(&mut ready).await?;
        if subject.marked {
            if !items.contains(&Item::Flags) {
                self.conn.put(format_args!(" "));
                self.put_flags_of(subject);
            }
            // RFC 7162 section 3.1.
            if self.condstore && !items.contains(&Item::ModSeq) {
                let modified = subject.message.modified;
                self.conn.put(format_args!(" MODSEQ ({modified})"));
            }
        }
        self.conn.end(format_args!(")"));
        Ok(self.conn.flush_some().await?)
    }

    /// Gives back the room there was for what was found in a message, once it's told.
    async fn let_go(&mut self, ready: &mut Ready<'a>) -> Result<(), Over> {
        if ready.held.is_counted() {
            self.conn.flush_soon().await?;
            (ready.summary, ready.root) = (None, None);
            ready.held.keep(0);
        }
        Ok(())
    }

    fn put_flags_of(&mut self, subject: &Subject<'_>) {
        let message = subject.message;
        let place = message.places.get(&subject.mailbox);
        let flags = flags(&message.keywords, place.is_some_and(|p| p.deleted));
        self.conn.put(format_args!("FLAGS {flags}"));
    }

    /// Reads what the items need of a message before anything is said of it.
    async fn look_into(
        &mut self,
        message: &Message,
        items: &[Item],
        summary: Option<Summary>,
    ) -> Done<Result<Ready<'a>, Skip>> {
        let needs_structure = items.iter().any(Item::needs_structure);
        let known = self.structure.as_ref().filter(|_| needs_structure);
        let known = known.filter(|(object, _)| *object == message.object);
        let mut root = known.map(|(_, root)| root.clone());

        // All the room that's needed, at once: who holds some and waits for more holds others up.
        let weight = summary.as_ref().map_or(0, memory::of_summary);
        let mut shown = memory::showing(weight);
        let parses = needs_structure && root.is_none();
        let reading = if parses {
            memory::reading(message.size)
        } else {
            0
        };
        let patience = self.imap.settings.patience;
        let room = self.share.room(shown.saturating_add(reading), patience);
        let mut held = room.await?;
        if parses {
            let part = Arc::new(self.structure_of(message).await?);
            let weight = memory::of_part(&part);
            shown = shown.saturating_add(memory::showing(weight));
            if weight <= FREE {
                self.structure = Some((message.object, part.clone()));
            }
            root = Some(part);
        }
        held.keep(shown);

        let headers = if items.iter().any(Item::needs_headers) {
            Some(self.headers_of(message).await?)
        } else {
            None
        };
        let length = headers.as_ref().map_or(0, Headers::len).min(message.size);
        let (mut places, mut pieces) = (Vec::with_capacity(items.len()), HashMap::new());
        let mut fields: HashMap<String, Picked> = HashMap::new();
        for item in items {
            let Some(piece) = item.piece() else {
                places.push(Place::Nothing);
                continue;
            };
            let part = if piece.part.is_empty() {
                None
            } else {
                let id = PartId(piece.part.clone());
                let Some(part) = root.as_ref().and_then(|root| root.find(&id)) else {
                    places.push(Place::Nothing);
                    continue;
                };
                Some(part)
            };
            let place = match part {
                Some(part) => in_part(part, piece),
                None => in_message(message.size, length, piece),
            };
            match (&place, part) {
                (Place::Fields, _) if !fields.contains_key(&piece.part) => {
                    let inside = part.map(|part| &part.inside);
                    let picked = if let Some(PartBody::Message(nested)) = inside {
                        let all = nested.root.headers.iter();
                        let all = all.map(|h| (h.name.as_bytes(), h.field));
                        pick(items, &piece.part, all)
                    } else {
                        let all = headers.iter().flat_map(Headers::fields);
                        pick(items, &piece.part, all)
                    };
                    fields.insert(piece.part.clone(), picked);
                    self.conn.worked(LOOK).await;
                }
                (Place::Decoded, Some(part)) if !pieces.contains_key(&piece.part) => {
                    if matches!(part.encoding, Encoding::Other(_)) {
                        return Ok(Err(Skip::Unknown));
                    }
                    // Once for all items that are about it, however small the ranges they ask for.
                    let found = self.pieces(message.object, part.encoding.clone(), part.body);
                    pieces.insert(piece.part.clone(), found.await?);
                }
                _ => {}
            }
            places.push(place);
        }
        let header = headers.map(Headers::into_bytes);
        // Nothing else needs it from here on.
        let root = root.filter(|_| items.iter().any(Item::is_shown));
        if root.is_none() && summary.is_none() {
            held.keep(0);
        }
        Ok(Ok(Ready {
            summary,
            root,
            held,
            places,
            header: header
                .filter(|h| h.len() as u64 <= FREE)
                .unwrap_or_default(),
            fields,
            pieces,
            last: None,
        }))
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

    /// The message as the parser finds it. One that can't be read is a single text. Make room for
    /// [`memory::reading`] it first.
    async fn structure_of(&self, message: &Message) -> Result<Part, Error> {
        let whole = ByteRange {
            start: 0,
            len: message.size,
        };
        let bytes = self.bytes(message.object, whole).await?;
        if let Some(root) = self.parser.parse(bytes).await.root {
            return Ok(root);
        }
        let header = self.headers_of(message).await?.len();
        Ok(Part {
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
        })
    }

    async fn put_item(
        &mut self,
        subject: &Subject<'_>,
        at: usize,
        item: &Item,
        ready: &mut Ready<'a>,
    ) -> Done<()> {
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
                structure::envelope(&mut text, ready.summary.as_ref().unwrap_or(&nothing));
            }
            Item::Structure { extended } => {
                let name = if *extended { "BODYSTRUCTURE " } else { "BODY " };
                text.extend_from_slice(name.as_bytes());
                if let Some(root) = &ready.root {
                    structure::body(&mut text, root, *extended);
                }
            }
            Item::BinarySize(piece) => {
                let size = match &ready.places[at] {
                    Place::Bytes(range) => range.len,
                    Place::Decoded => ready.pieces.get(&piece.part).map_or(0, |p| p.size),
                    Place::Nothing | Place::Fields => 0,
                };
                self.conn.put(format_args!("{} {size}", piece.label));
            }
            Item::Section(piece) => {
                self.conn.put(format_args!("{} ", piece.label));
                let put = self.put_piece(message, at, piece, ready).await;
                // There's no way to take back what was begun: the client would count on the rest.
                put.map_err(|stop| match stop {
                    Stop::Over(over) => over,
                    Stop::Reply(_) => {
                        tracing::warn!(
                            kind = hopmail_core::telemetry::kind::DELIVERY,
                            "a message couldn't be read to its end, so the connection is closed"
                        );
                        Over::Gone
                    }
                })?;
            }
        }
        self.conn.put_bytes(&text);
        Ok(())
    }

    async fn put_piece(
        &mut self,
        message: &Message,
        at: usize,
        piece: &Piece,
        ready: &mut Ready<'a>,
    ) -> Done<()> {
        let wanted = piece.range.unwrap_or(ByteRange::WHOLE);
        let (ranges, end) = match ready.places[at] {
            Place::Nothing => (None, &b""[..]),
            Place::Bytes(range) => (Some(vec![range]), &b""[..]),
            Place::Fields => {
                let picked = ready.fields.get(&piece.part).into_iter().flatten();
                let own = picked.filter(|(_, items)| items >> at & 1 == 1);
                (Some(own.map(|(range, _)| *range).collect()), &b"\r\n"[..])
            }
            Place::Decoded => {
                if let Some(pieces) = ready.pieces.get(&piece.part) {
                    let last = &mut ready.last;
                    return self.put_pieces(message.object, pieces, wanted, last).await;
                }
                (None, &b""[..])
            }
        };
        let Some(ranges) = ranges else {
            self.conn.put(format_args!("NIL"));
            return Ok(());
        };
        let (ranges, end) = cut(ranges, end, wanted);
        let size = ranges.iter().map(|r| r.len).sum::<u64>() + end.len() as u64;
        self.conn.put(format_args!("{{{size}}}\r\n"));
        // Fields are short and near each other: what was read for one has the next ones too.
        let least = if ranges.len() > 1 { FIRST } else { 0 };
        let headers = &ready.header[..];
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
                    let bytes = objects.read(message.object, ByteRange { start, len });
                    (at, read) = (start, bytes.await?);
                    here = &read[wanted(at).within(read.len())];
                }
                if here.is_empty() {
                    return Err(Error::Damaged.into());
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

/// Where a section is in a message of `size` bytes, of which the first `header` are its header.
fn in_message(size: u64, header: u64, piece: &Piece) -> Place {
    let (start, end) = match &piece.what {
        What::All | What::Mime => (0, size),
        What::Header => (0, header),
        What::Text => (header, size),
        What::Fields(..) => return Place::Fields,
    };
    Place::Bytes(ByteRange {
        start,
        len: end - start,
    })
}

/// Where a section of `part` is.
fn in_part(part: &Part, piece: &Piece) -> Place {
    let nested = match &part.inside {
        PartBody::Message(nested) => Some(&nested.root),
        _ => None,
    };
    match (&piece.what, nested) {
        // Nothing is encoded that has parts.
        (What::All, _) if piece.decoded && part.inside == PartBody::Leaf => Place::Decoded,
        (What::All, _) => Place::Bytes(part.body),
        (What::Mime, _) => Place::Bytes(part.header),
        (What::Header, Some(inner)) => Place::Bytes(inner.header),
        (What::Text, Some(inner)) => Place::Bytes(inner.body),
        (What::Fields(..), Some(_)) => Place::Fields,
        // Only a message has a header of its own.
        (_, None) => Place::Nothing,
    }
}

/// Finds in one pass which of a part's header `fields` each of the items wants.
fn pick<'n>(
    items: &[Item],
    part: &str,
    fields: impl Iterator<Item = (&'n [u8], ByteRange)>,
) -> Picked {
    // Who names a field, and who wants all but those it names.
    let (mut named, mut others): (HashMap<&[u8], u128>, _) = (HashMap::new(), 0_u128);
    for (at, item) in items.iter().enumerate() {
        let Some(piece) = item.piece().filter(|p| p.part == part) else {
            continue;
        };
        if let What::Fields(names, with) = &piece.what {
            let item = 1 << at;
            for name in names {
                *named.entry(name).or_default() |= item;
            }
            others |= if *with { 0 } else { item };
        }
    }
    let mut picked: Picked = Vec::new();
    for (name, range) in fields {
        let name = name.to_ascii_lowercase();
        let wanted = named.get(&name[..]).copied().unwrap_or_default() ^ others;
        match picked.last_mut() {
            _ if wanted == 0 => {}
            Some((last, by)) if *by == wanted && last.start + last.len == range.start => {
                last.len += range.len;
            }
            _ => picked.push((range, wanted)),
        }
    }
    picked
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
