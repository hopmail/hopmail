//! The selected mailbox as the client knows it: which number is which message, and what it hasn't
//! been told yet.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;
use std::ops::Range;

use hopmail_model::{
    Commit, Error, Keyword, Listing, MailChanges, Mailbox, MailboxId, Message, MessageId, Placed,
    State, Uid,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::yield_now;

use crate::command::{Resync, Set};
use crate::conn::Conn;
use crate::names::Tree;
use crate::reply::{Done, Over, Reply, Stop};
use crate::session::{PAGE, Signed};

/// Messages listed at once.
const LIST: usize = 10_000;
/// Keywords a client is told of when it selects a mailbox.
const MAX_KEYWORDS: usize = 200;

/// IMAP's names for these keywords.
const SYSTEM: [(&str, &str); 4] = [
    (Keyword::ANSWERED, "\\Answered"),
    (Keyword::FLAGGED, "\\Flagged"),
    (Keyword::DRAFT, "\\Draft"),
    (Keyword::SEEN, "\\Seen"),
];

/// A message, by its place.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Entry {
    pub uid: u32,
    pub id: MessageId,
}

pub(crate) struct View {
    pub mailbox: MailboxId,
    pub validity: u32,
    pub read_only: bool,
    /// Sequence number `n` is the entry `n - 1`. UIDs go up.
    pub entries: Vec<Entry>,
    /// Everything up to here has been looked at.
    pub state: State,
    /// Whether messages that are new may be missing, since the store couldn't say which they are.
    behind: bool,
    /// UIDs that are gone, and since when, but the client can't be told yet.
    gone: Vec<(u32, Commit)>,
    /// What the client knows already, from the answer to its own command: messages, and the
    /// commits that last changed them.
    pub told: HashMap<MessageId, Commit>,
    /// The keywords the client knows of.
    keywords: BTreeSet<Keyword>,
}

impl View {
    /// The latest commit the client has been told everything of. An expunge that waits holds it
    /// back (RFC 7162 section 3.2).
    pub fn highest(&self) -> Commit {
        let waiting = self.gone.iter().map(|(_, commit)| commit.0 - 1).min();
        waiting.map_or(self.state.commit, |c| Commit(c.min(self.state.commit.0)))
    }

    pub fn at(&self, uid: u32) -> Option<usize> {
        self.entries.binary_search_by_key(&uid, |e| e.uid).ok()
    }

    fn last_uid(&self) -> u32 {
        self.entries.last().map_or(0, |e| e.uid)
    }

    /// Which entries `set` means, in order and without repeats. Ranges stay ranges, however much
    /// they cover. A UID that isn't there means nothing; a number that isn't there is an error.
    pub fn resolve(&self, set: &Set, uid: bool, saved: &[u32]) -> Result<Vec<Range<usize>>, Reply> {
        let count = self.entries.len();
        let mut ranges: Vec<Range<usize>> = match set {
            Set::Saved => {
                // Both go up, so what one is found at is where to look for the next.
                let (mut ranges, mut next) = (Vec::<Range<usize>>::new(), 0);
                for uid in saved {
                    let is_before = |e: &Entry| e.uid < *uid;
                    if self.entries.get(next).is_some_and(is_before) {
                        next += self.entries[next..].partition_point(is_before);
                    }
                    if self.entries.get(next).is_none_or(|e| e.uid != *uid) {
                        continue;
                    }
                    match ranges.last_mut() {
                        Some(last) if last.end == next => last.end += 1,
                        _ => ranges.push(next..next + 1),
                    }
                    next += 1;
                }
                ranges
            }
            Set::Ranges(ranges) if uid => {
                let last = self.last_uid();
                let or_last = |n: u32| if n == 0 { last } else { n };
                let place = |n: u32| self.entries.partition_point(|e| e.uid < n);
                let ranges = ranges.iter().map(|&(a, b)| {
                    let (a, b) = (or_last(a), or_last(b));
                    let end = self.entries.partition_point(|e| e.uid <= a.max(b));
                    place(a.min(b))..end
                });
                ranges.collect()
            }
            // Some clients ask for `1:*` of an empty mailbox.
            Set::Ranges(_) if count == 0 => Vec::new(),
            Set::Ranges(ranges) => {
                let place = |n: u32| {
                    let n = if n == 0 { count } else { n as usize };
                    if n <= count {
                        Ok(n)
                    } else {
                        Err(Reply::bad("There's no message of that number"))
                    }
                };
                let ranges = ranges.iter().map(|&(a, b)| {
                    let (a, b) = (place(a)?, place(b)?);
                    Ok(a.min(b) - 1..a.max(b))
                });
                ranges.collect::<Result<_, Reply>>()?
            }
        };
        ranges.retain(|r| !r.is_empty());
        ranges.sort_unstable_by_key(|r| r.start);
        ranges.dedup_by(|next, last| {
            let joins = next.start <= last.end;
            if joins {
                last.end = last.end.max(next.end);
            }
            joins
        });
        Ok(ranges)
    }
}

/// The first `n` entries of `ranges`, taken out of them.
pub(crate) fn take(ranges: &mut Vec<Range<usize>>, n: usize) -> Vec<usize> {
    let mut taken = Vec::new();
    let mut done = 0;
    for range in ranges.iter_mut() {
        let end = range.end.min(range.start.saturating_add(n - taken.len()));
        taken.extend(range.start..end);
        range.start = end;
        if range.start < range.end {
            break;
        }
        done += 1;
    }
    ranges.drain(..done);
    taken
}

/// Numbers as the first and last of each row without gaps.
fn runs(numbers: impl IntoIterator<Item = u32>) -> impl Iterator<Item = (u32, u32)> {
    let mut numbers = numbers.into_iter().peekable();
    std::iter::from_fn(move || {
        let first = numbers.next()?;
        let mut last = first;
        while let Some(next) = last.checked_add(1)
            && numbers.next_if_eq(&next).is_some()
        {
            last = next;
        }
        Some((first, last))
    })
}

/// Numbers that go up, as a set: `1:3,5`.
pub(crate) fn compact(numbers: impl IntoIterator<Item = u32>) -> String {
    let mut out = String::new();
    for (a, b) in runs(numbers) {
        if !out.is_empty() {
            out.push(',');
        }
        // Writing to memory doesn't fail.
        let _ = if a == b {
            write!(out, "{a}")
        } else {
            write!(out, "{a}:{b}")
        };
    }
    out
}

/// Says a line that ends with numbers as a set, a part at a time. There's at least one.
pub(crate) async fn put_set<S: AsyncRead + AsyncWrite + Send + Unpin>(
    conn: &mut Conn<S>,
    before: &str,
    numbers: impl IntoIterator<Item = u32>,
) -> Result<(), Over> {
    conn.begin(format_args!("{before}"));
    let mut comma = "";
    for (a, b) in runs(numbers) {
        if a == b {
            conn.put(format_args!("{comma}{a}"));
        } else {
            conn.put(format_args!("{comma}{a}:{b}"));
        }
        comma = ",";
        conn.flush_some().await?;
    }
    conn.end(format_args!(""));
    Ok(())
}

/// An entry's sequence number.
pub(crate) fn number(at: usize) -> u32 {
    u32::try_from(at + 1).unwrap_or(u32::MAX)
}

/// The flags of a message, in brackets.
pub(crate) fn flags(keywords: &BTreeSet<Keyword>, deleted: bool) -> String {
    let mut out = String::from("(");
    let deleted = deleted.then_some("\\Deleted");
    for name in deleted.into_iter().chain(keywords.iter().map(flag)) {
        if out.len() > 1 {
            out.push(' ');
        }
        out.push_str(name);
    }
    out.push(')');
    out
}

fn flag(keyword: &Keyword) -> &str {
    let system = SYSTEM.iter().find(|(k, _)| *k == keyword.as_str());
    system.map_or(keyword.as_str(), |(_, flag)| flag)
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Signed<'_, S> {
    /// The selected mailbox.
    pub(crate) fn view(&self) -> Result<&View, Reply> {
        let view = self.view.as_ref();
        view.ok_or_else(|| Reply::bad("No mailbox is selected"))
    }

    /// The selected mailbox, if it may be changed.
    pub(crate) fn writable(&self) -> Result<&View, Reply> {
        let view = self.view()?;
        if view.read_only {
            return Err(Reply::no("CANNOT", "The mailbox was opened to read only"));
        }
        Ok(view)
    }

    pub(crate) fn resolve(&self, set: &Set, uid: bool) -> Result<Vec<Range<usize>>, Reply> {
        self.view()?.resolve(set, uid, &self.saved)
    }

    /// Lets go of the selected mailbox. Gives whether there was one.
    pub(crate) fn leave(&mut self) -> bool {
        self.saved = Vec::new();
        self.structure = None;
        self.view.take().is_some()
    }

    /// Some messages with UIDs after `after`: as many as fit in one answer, and at least one.
    pub(crate) async fn some(&self, mailbox: MailboxId, after: u32) -> Result<Listing, Error> {
        let mut limit = LIST;
        // A store may answer at once, and this is called over and over.
        yield_now().await;
        loop {
            let listed = self.mail.list(mailbox, Uid::new(after), limit).await;
            match listed {
                Err(Error::TooLarge { .. }) if limit > 1 => limit /= 2,
                answer => return answer,
            }
        }
    }

    /// Some of what has changed since a state.
    async fn changes(&self, since: State) -> Result<MailChanges, Error> {
        let mut limit = PAGE;
        yield_now().await;
        loop {
            match self.mail.changes(since, Some(limit)).await {
                Err(Error::TooLarge { .. }) if limit > 1 => limit /= 2,
                answer => return answer,
            }
        }
    }

    fn too_many(&self, n: usize) -> Result<(), Reply> {
        if n > self.imap.settings.max_selected {
            return Err(Reply::no("LIMIT", "There are too many messages in it"));
        }
        Ok(())
    }

    pub(crate) async fn select(
        &mut self,
        name: &[u8],
        read_only: bool,
        condstore: bool,
        resync: Option<Resync>,
    ) -> Done {
        if resync.is_some() && !self.qresync {
            return Ok(Reply::bad("Enable QRESYNC first"));
        }
        if self.leave() && (self.condstore || self.rev2) {
            self.conn
                .put(format_args!("* OK [CLOSED] The last one is closed\r\n"));
        }
        self.condstore |= condstore;
        let (mailbox, _) = self.named(name).await?;
        // Counted before any of it is kept.
        let messages = usize::try_from(mailbox.counts.messages).unwrap_or(usize::MAX);
        self.too_many(messages)?;

        let mut view = View {
            mailbox: mailbox.id,
            validity: mailbox.uid_validity.0.get(),
            read_only,
            entries: Vec::with_capacity(messages),
            // Until the first page says.
            state: self.session.state().await?,
            behind: false,
            gone: Vec::new(),
            told: HashMap::new(),
            keywords: BTreeSet::new(),
        };
        let mut unseen = None;
        loop {
            let page = self.some(view.mailbox, view.last_uid()).await?;
            self.too_many(view.entries.len() + page.messages.len())?;
            for placed in page.messages {
                if !placed.keywords.iter().any(|k| k.as_str() == Keyword::SEEN) {
                    unseen = unseen.or(Some(number(view.entries.len())));
                }
                for keyword in placed.keywords {
                    if view.keywords.len() < MAX_KEYWORDS && flag(&keyword) == keyword.as_str() {
                        view.keywords.insert(keyword);
                    }
                }
                view.entries.push(Entry {
                    uid: placed.uid.get(),
                    id: placed.message,
                });
            }
            if !page.more {
                break;
            }
        }
        let tree = self.rev2.then_some(self.tree().await?.0);
        self.put_opened(&view, &mailbox, unseen, tree.as_ref());
        self.view = Some(view);
        if let Some(resync) = resync {
            self.resync(&resync).await?;
        }
        let code = if read_only { "READ-ONLY" } else { "READ-WRITE" };
        Ok(Reply::new("OK", code, "Selected"))
    }

    fn put_opened(
        &mut self,
        view: &View,
        mailbox: &Mailbox,
        unseen: Option<u32>,
        tree: Option<&Tree>,
    ) {
        self.conn
            .put(format_args!("* {} EXISTS\r\n", view.entries.len()));
        if !self.rev2 {
            self.conn.put(format_args!("* 0 RECENT\r\n"));
        }
        self.put_flags(view);
        // It may have got more since it was looked up.
        let next = mailbox
            .next_uid
            .get()
            .max(view.last_uid().saturating_add(1));
        self.conn.put(format_args!(
            "* OK [UIDVALIDITY {}] They stay\r\n* OK [UIDNEXT {next}] Next\r\n\
             * OK [HIGHESTMODSEQ {}] Newest\r\n",
            view.validity,
            view.highest(),
        ));
        if let Some(unseen) = unseen
            && !self.rev2
        {
            self.conn
                .put(format_args!("* OK [UNSEEN {unseen}] First unread\r\n"));
        }
        if let Some(tree) = tree {
            self.put_selected(tree, mailbox);
        }
    }

    fn put_flags(&mut self, view: &View) {
        let mut all = String::from("\\Answered \\Flagged \\Deleted \\Seen \\Draft");
        for keyword in &view.keywords {
            all.push(' ');
            all.push_str(keyword.as_str());
        }
        self.conn.put(format_args!("* FLAGS ({all})\r\n"));
        if view.read_only {
            self.conn.put(format_args!(
                "* OK [PERMANENTFLAGS ()] None can be changed\r\n"
            ));
        } else {
            self.conn.put(format_args!(
                "* OK [PERMANENTFLAGS ({all} \\*)] All are kept\r\n"
            ));
        }
    }

    /// Tells a message's flags, as they are now.
    pub(crate) fn put_message_flags(&mut self, at: usize, uid: u32, message: &Message) {
        let Some(view) = &mut self.view else { return };
        let Some(place) = message.places.get(&view.mailbox) else {
            return;
        };
        let flags = flags(&message.keywords, place.deleted);
        self.conn.put(format_args!(
            "* {} FETCH (UID {uid} FLAGS {flags}",
            number(at)
        ));
        if self.condstore {
            self.conn
                .put(format_args!(" MODSEQ ({})", message.modified));
        }
        self.conn.put(format_args!(")\r\n"));
    }

    /// Tells the client what has happened in the selected mailbox since it was last told.
    pub(crate) async fn refresh(&mut self, may_expunge: bool) -> Done<()> {
        let Some(view) = &self.view else {
            return Ok(());
        };
        let mut since = view.state;
        let changed = self.session.state().await? != since;
        if changed {
            loop {
                match self.changes(since).await {
                    Ok(page) => {
                        self.note_gone(&page);
                        self.put_changed(page.messages.updated).await?;
                        self.put_changed(page.messages.created).await?;
                        since = page.state;
                        if !page.more {
                            break;
                        }
                    }
                    Err(Error::CannotCalculate) => {
                        since = self.look_again().await?;
                        break;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            if let Some(view) = &mut self.view {
                view.state = since;
                view.behind = true;
            }
        }
        if let Some(view) = &mut self.view {
            view.told = HashMap::new();
        }
        if may_expunge {
            self.put_gone().await?;
        } else if self.qresync
            && let Some(view) = &self.view
            && !view.gone.is_empty()
        {
            let highest = view.highest();
            self.conn.put(format_args!(
                "* OK [HIGHESTMODSEQ {highest}] More is to come\r\n"
            ));
        }
        if self.view.as_ref().is_some_and(|view| view.behind) {
            self.add_new().await?;
        }
        Ok(())
    }

    /// Moves on past a commit in which the client's own command did everything. It's made by then,
    /// so a store that can't say more changes nothing about the answer.
    pub(crate) async fn past(&mut self, state: State) -> Result<(), Over> {
        if let Some(view) = &mut self.view {
            if state.commit == view.state.commit {
                return Ok(());
            }
            if state.commit == view.state.commit.next() {
                view.state = state;
                view.told = HashMap::new();
                return Ok(());
            }
        }
        // Someone else did something too.
        self.refresh_after(false).await
    }

    fn note_gone(&mut self, page: &MailChanges) {
        let Some(view) = &mut self.view else { return };
        for removed in &page.removed_uids {
            let uid = removed.uid.get();
            if removed.mailbox == view.mailbox && view.at(uid).is_some() {
                view.gone.push((uid, removed.commit));
            }
        }
    }

    async fn put_changed(&mut self, mut ids: Vec<MessageId>) -> Done<()> {
        let Some(mailbox) = self.view.as_ref().map(|v| v.mailbox) else {
            return Ok(());
        };
        while !ids.is_empty() {
            let mut messages = self.messages(&ids).await?;
            ids.drain(..messages.len().max(1));
            // In the order the client has them in.
            messages.sort_by_key(|m| m.as_ref()?.places.get(&mailbox).map(|p| p.uid));
            for message in messages.into_iter().flatten() {
                self.put_if_changed(&message);
                self.conn.flush_some().await?;
            }
        }
        Ok(())
    }

    fn put_if_changed(&mut self, message: &Message) {
        let Some(view) = &self.view else { return };
        let Some(place) = message.places.get(&view.mailbox) else {
            return;
        };
        // One that's new is told of as such.
        let Some(at) = view.at(place.uid.get()) else {
            return;
        };
        if view.told.get(&message.id) != Some(&message.modified) {
            self.put_message_flags(at, place.uid.get(), message);
        }
    }

    /// What `refresh` does when the store doesn't remember what has changed: compares everything.
    async fn look_again(&mut self) -> Done<State> {
        let now = self.session.state().await?;
        let Some(view) = &self.view else {
            return Ok(now);
        };
        let (mailbox, since) = (view.mailbox, view.state.commit);
        let (mut after, mut next) = (0, 0);
        let mut gone = Vec::new();
        loop {
            let page = match self.some(mailbox, after).await {
                // Nothing is left of it.
                Err(Error::NotFound) => break,
                page => page?,
            };
            for placed in page.messages {
                after = placed.uid.get();
                let Some(view) = &self.view else { break };
                while view.entries.get(next).is_some_and(|e| e.uid < after) {
                    gone.push((view.entries[next].uid, now.commit));
                    next += 1;
                }
                let known = view.entries.get(next).is_some_and(|e| e.uid == after);
                let told = view.told.get(&placed.message) == Some(&placed.modified);
                if known {
                    if placed.modified > since && !told {
                        self.put_placed(next, &placed);
                        self.conn.flush_some().await?;
                    }
                    next += 1;
                }
            }
            if !page.more {
                break;
            }
        }
        if let Some(view) = &mut self.view {
            gone.extend(view.entries[next..].iter().map(|e| (e.uid, now.commit)));
            // Those that wait already went earlier.
            let waiting: BTreeSet<_> = view.gone.iter().map(|(uid, _)| *uid).collect();
            gone.retain(|(uid, _)| !waiting.contains(uid));
            view.gone.extend(gone);
        }
        Ok(now)
    }

    fn put_placed(&mut self, at: usize, placed: &Placed) {
        let flags = flags(&placed.keywords, placed.deleted);
        self.conn.put(format_args!(
            "* {} FETCH (UID {} FLAGS {flags}",
            number(at),
            placed.uid
        ));
        if self.condstore {
            self.conn.put(format_args!(" MODSEQ ({})", placed.modified));
        }
        self.conn.put(format_args!(")\r\n"));
    }

    /// Takes the messages that are gone out of the view, and says so.
    async fn put_gone(&mut self) -> Done<()> {
        let Some(view) = &mut self.view else {
            return Ok(());
        };
        if view.gone.is_empty() {
            return Ok(());
        }
        let mut gone: Vec<u32> = view.gone.drain(..).map(|(uid, _)| uid).collect();
        gone.sort_unstable();
        gone.dedup();
        // Both go up, so one walk along them finds them all.
        let (mut places, mut at, mut next) = (Vec::with_capacity(gone.len()), 0, 0);
        view.entries.retain(|e| {
            while gone.get(next).is_some_and(|uid| *uid < e.uid) {
                next += 1;
            }
            let stays = gone.get(next) != Some(&e.uid);
            if !stays {
                places.push(at);
            }
            at += 1;
            stays
        });
        let highest = view.highest();
        if self.qresync {
            put_set(self.conn, "* VANISHED ", gone).await?;
            self.conn
                .put(format_args!("* OK [HIGHESTMODSEQ {highest}] Newest\r\n"));
            return Ok(());
        }
        // From the end, so that the numbers of those still to come stay.
        for at in places.into_iter().rev() {
            self.conn.put(format_args!("* {} EXPUNGE\r\n", number(at)));
            self.conn.flush_some().await?;
        }
        Ok(())
    }

    /// Adds the messages that are new. UIDs only go up (ACC.3), so they all belong at the end.
    async fn add_new(&mut self) -> Done<()> {
        let Some(view) = &self.view else {
            return Ok(());
        };
        let (mailbox, before) = (view.mailbox, view.entries.len());
        // One that's gone but not told of still has the highest UID the client knows.
        let mut after = view.last_uid();
        let mut failed = None;
        loop {
            let page = match self.some(mailbox, after).await {
                Ok(page) => page,
                // The mailbox was removed. It stays selected, and empty.
                Err(Error::NotFound) => break,
                Err(error) => {
                    failed = Some(error);
                    break;
                }
            };
            let max = self.imap.settings.max_selected;
            let Some(view) = &mut self.view else { break };
            for placed in page.messages {
                after = placed.uid.get();
                if view.entries.len() < max {
                    view.entries.push(Entry {
                        uid: after,
                        id: placed.message,
                    });
                }
            }
            if !page.more {
                break;
            }
        }
        // What was added counts, even if there's more.
        if let Some(view) = &mut self.view {
            view.behind = failed.is_some();
            let count = view.entries.len();
            if count > before {
                self.conn.put(format_args!("* {count} EXISTS\r\n"));
            }
        }
        failed.map_or(Ok(()), |error| Err(Stop::from(error)))
    }

    /// Which entries have changed since a commit, in order. Costs what changed, unless the store
    /// doesn't remember: then every message is looked at. Also gives the UIDs that are gone since,
    /// or nothing if they aren't known.
    pub(crate) async fn changed_since(&self, since: u64) -> Done<(Vec<usize>, Option<Vec<u32>>)> {
        let view = self.view()?;
        let mut places = BTreeSet::new();
        let mut gone = Vec::new();
        let mut from = State {
            commit: Commit(since),
            ..view.state
        };
        loop {
            let page = match self.changes(from).await {
                Err(Error::CannotCalculate) => {
                    return Ok((self.changed_by_list(since).await?, None));
                }
                page => page?,
            };
            let removed = page.removed_uids.iter();
            let here = removed.filter(|r| r.mailbox == view.mailbox);
            gone.extend(here.map(|r| r.uid.get()));
            let mut ids = page.messages.updated;
            ids.extend(page.messages.created);
            while !ids.is_empty() {
                let messages = self.messages(&ids).await?;
                ids.drain(..messages.len().max(1));
                let here = messages.iter().flatten();
                let here = here.filter_map(|m| m.places.get(&view.mailbox));
                places.extend(here.filter_map(|p| view.at(p.uid.get())));
            }
            from = page.state;
            if !page.more {
                gone.sort_unstable();
                gone.dedup();
                return Ok((places.into_iter().collect(), Some(gone)));
            }
        }
    }

    async fn changed_by_list(&self, since: u64) -> Done<Vec<usize>> {
        let view = self.view()?;
        let (mut places, mut after) = (Vec::new(), 0);
        loop {
            let page = self.some(view.mailbox, after).await?;
            for placed in &page.messages {
                after = placed.uid.get();
                if placed.modified.0 > since {
                    places.extend(view.at(after));
                }
            }
            if !page.more {
                return Ok(places);
            }
        }
    }

    /// Tells which UIDs of those in `known` are gone, of all there ever were if it isn't known
    /// which went since the client was here (RFC 7162 section 3.2.10.1).
    pub(crate) async fn put_vanished(
        &mut self,
        gone: Option<Vec<u32>>,
        known: Option<&Set>,
    ) -> Done<()> {
        let Some(view) = &self.view else {
            return Ok(());
        };
        let last = view.last_uid();
        // Not more ranges than there are messages, or than the client named.
        let gone: Vec<(u32, u32)> = if let Some(gone) = gone {
            gone.into_iter().map(|uid| (uid, uid)).collect()
        } else {
            let mut next = 1;
            let mut between = Vec::new();
            for entry in &view.entries {
                if entry.uid > next {
                    between.push((next, entry.uid - 1));
                }
                next = entry.uid.saturating_add(1);
            }
            // Past the last one, whatever the client thinks is there isn't.
            between.push((next, u32::MAX));
            between
        };
        let mut wanted: Vec<(u32, u32)> = match known {
            None => vec![(1, u32::MAX)],
            Some(Set::Saved) => self.saved.iter().map(|uid| (*uid, *uid)).collect(),
            Some(Set::Ranges(ranges)) => {
                let last = last.max(1);
                let ranges = ranges.iter().map(|&(a, b)| match (a, b) {
                    (0, 0) => (last, last),
                    // An open end: also those that came after the last one there is, and went.
                    (0, n) | (n, 0) => (n.min(last), u32::MAX),
                    (a, b) => (a.min(b), a.max(b)),
                });
                ranges.collect()
            }
        };
        wanted.sort_unstable();
        wanted.dedup_by(|next, last| {
            let joins = next.0 <= last.1.saturating_add(1);
            if joins {
                last.1 = last.1.max(next.1);
            }
            joins
        });
        let mut wanted = wanted.into_iter().peekable();
        let mut first = true;
        let next_uid = self.next_uid().await?;
        // Both go up, so one walk along them finds what's in both.
        let mut runs: Option<(u32, u32)> = None;
        for (from, to) in gone {
            let to = to.min(next_uid.saturating_sub(1));
            while let Some(&(a, b)) = wanted.peek() {
                let both = (from.max(a), to.min(b));
                if both.0 <= both.1 {
                    runs = match runs {
                        Some((start, end)) if end + 1 == both.0 => Some((start, both.1)),
                        other => {
                            self.put_run(other, &mut first).await?;
                            Some(both)
                        }
                    };
                }
                if b > to {
                    break;
                }
                wanted.next();
            }
        }
        self.put_run(runs, &mut first).await?;
        if !first {
            self.conn.end(format_args!(""));
        }
        Ok(())
    }

    async fn put_run(&mut self, run: Option<(u32, u32)>, first: &mut bool) -> Done<()> {
        let Some((a, b)) = run else { return Ok(()) };
        if *first {
            self.conn.begin(format_args!("* VANISHED (EARLIER) "));
        } else {
            self.conn.put(format_args!(","));
        }
        *first = false;
        if a == b {
            self.conn.put(format_args!("{a}"));
        } else {
            self.conn.put(format_args!("{a}:{b}"));
        }
        self.conn.flush_some().await?;
        Ok(())
    }

    /// The UID the next message gets, or more than any the client can know.
    async fn next_uid(&self) -> Done<u32> {
        let view = self.view()?;
        let all = self.mail.mailboxes().await?.mailboxes;
        let mailbox = all.iter().find(|m| m.id == view.mailbox);
        let next = mailbox.map_or(u32::MAX, |m| m.next_uid.get());
        Ok(next.max(view.last_uid().saturating_add(1)))
    }

    /// Tells a client that was here before what has changed.
    async fn resync(&mut self, resync: &Resync) -> Done<()> {
        if self.view()?.validity != resync.validity {
            // What it knows is about another mailbox, and it has been told so.
            return Ok(());
        }
        // A commit that hasn't happened yet: the client knows what this store never said.
        let ahead = resync.since > self.view()?.state.commit.0;
        let since = if ahead { 0 } else { resync.since };
        let (places, gone) = self.changed_since(since).await?;
        self.put_vanished(gone, resync.known.as_ref()).await?;
        let view = self.view()?;
        let ids: Vec<_> = places.iter().map(|at| (*at, view.entries[*at])).collect();
        // Flags of what the client doesn't know of would say nothing to it.
        let known = match &resync.known {
            Some(known) => Some(view.resolve(known, true, &self.saved)?),
            None => None,
        };
        let is_known = |at: usize| {
            let Some(known) = &known else { return true };
            let after = known.partition_point(|r| r.end <= at);
            known.get(after).is_some_and(|r| r.contains(&at))
        };
        let ids: Vec<_> = ids.into_iter().filter(|(at, _)| is_known(*at)).collect();
        let mut rest = &ids[..];
        while !rest.is_empty() {
            let page: Vec<_> = rest.iter().take(PAGE).map(|(_, e)| e.id).collect();
            let messages = self.messages(&page).await?;
            let (now, later) = rest.split_at(messages.len().clamp(1, rest.len()));
            for ((at, entry), message) in now.iter().zip(&messages) {
                if let Some(message) = message {
                    self.put_message_flags(*at, entry.uid, message);
                    self.conn.flush_some().await?;
                }
            }
            rest = later;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hopmail_model::Incarnation;

    fn view(uids: &[u32]) -> View {
        let entry = |uid: &u32| Entry {
            uid: *uid,
            id: MessageId::from_bytes([0; 16]),
        };
        View {
            mailbox: MailboxId::from_bytes([0; 16]),
            validity: 1,
            read_only: false,
            entries: uids.iter().map(entry).collect(),
            state: State {
                incarnation: Incarnation::from_bytes([0; 16]),
                commit: Commit(9),
            },
            behind: false,
            gone: Vec::new(),
            told: HashMap::new(),
            keywords: BTreeSet::new(),
        }
    }

    #[test]
    fn a_set_means_ranges_of_entries_without_repeats() {
        let view = view(&[2, 4, 5, 9]);
        let resolve = |ranges: &[(u32, u32)], uid| {
            let set = Set::Ranges(ranges.to_vec());
            view.resolve(&set, uid, &[])
                .map(|r| r.into_iter().map(|r| (r.start, r.end)).collect::<Vec<_>>())
        };
        // However often everything is asked for, it's one range.
        let all = vec![(1, 0); 1000];
        assert_eq!(resolve(&all, false).unwrap(), [(0, 4)]);
        assert_eq!(resolve(&all, true).unwrap(), [(0, 4)]);
        assert_eq!(resolve(&[(3, 2), (1, 1)], false).unwrap(), [(0, 3)]);
        assert_eq!(resolve(&[(3, 4), (9, 9)], true).unwrap(), [(1, 2), (3, 4)]);
        // `*` is the last one, however high the other end.
        assert_eq!(resolve(&[(100, 0)], true).unwrap(), [(3, 4)]);
        assert_eq!(resolve(&[(6, 8)], true).unwrap(), []);
        assert!(resolve(&[(5, 5)], false).is_err());
        let saved = view.resolve(&Set::Saved, false, &[4, 5, 7]).unwrap();
        assert_eq!(saved, Vec::from_iter(std::iter::once(1..3)));
    }

    #[test]
    fn entries_are_taken_a_page_at_a_time() {
        let mut ranges = vec![0..3, 5..9];
        assert_eq!(take(&mut ranges, 2), [0, 1]);
        assert_eq!(take(&mut ranges, 2), [2, 5]);
        assert_eq!(take(&mut ranges, 100), [6, 7, 8]);
        assert_eq!(take(&mut ranges, 100), [0_usize; 0]);
    }

    #[test]
    fn numbers_in_a_row_are_a_range() {
        assert_eq!(compact([1, 2, 3, 5, 7, 8]), "1:3,5,7:8");
        assert_eq!(compact([3, 2, 1]), "3,2,1");
        assert_eq!(compact([u32::MAX]), u32::MAX.to_string());
        assert_eq!(compact([]), "");
    }

    #[test]
    fn an_expunge_that_waits_holds_the_highest_commit_back() {
        let mut view = view(&[1, 2]);
        assert_eq!(view.highest(), Commit(9));
        view.gone = vec![(2, Commit(8)), (1, Commit(6))];
        assert_eq!(view.highest(), Commit(5));
    }
}
