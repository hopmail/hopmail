//! Finding messages, by looking at every one of them.
//!
//! First comes what the state knows, all at one moment. What's left of the filter asks about what's
//! in the messages, and needs each one still in question to be read and parsed.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use hopmail_model::{
    AddressGroup, ByteRange, Error, Filter, Keyword, Marked, Matching, MessageId, Parsed, Parser,
    Plaintext, Query, QueryAnswer, Result, Snippet, Sort, SortKey, State, Summary, TextField, Time,
    Uid, Window,
};

use super::record::Letter;
use super::state::MailState;

/// One thing that must be found.
enum Term {
    /// These words in a row.
    Phrase(Vec<String>),
    /// A word that begins like this.
    Beginning(String),
}

/// What each text of a filter looks for, by the text.
pub(crate) struct Words(BTreeMap<String, Vec<Term>>);

fn texts<'a>(filter: &'a Filter, found: &mut Vec<&'a str>) {
    match filter {
        Filter::And(all) | Filter::Or(all) => all.iter().for_each(|f| texts(f, found)),
        Filter::Not(one) => texts(one, found),
        Filter::Text {
            text,
            matching: Matching::Words,
            ..
        } => found.push(text),
        _ => {}
    }
}

impl Words {
    /// Splits and folds every text of `filter` the way messages were (SEA.5).
    pub async fn of(filter: &Filter, parser: &dyn Parser) -> Self {
        let mut found = Vec::new();
        texts(filter, &mut found);
        let mut words = BTreeMap::new();
        for text in found {
            let mut terms = Vec::new();
            // Every other piece is inside quotes.
            for (i, piece) in text.split('"').enumerate() {
                let folded = parser.words(piece).await;
                if i % 2 == 1 {
                    terms.push(Term::Phrase(folded));
                } else {
                    terms.extend(folded.into_iter().map(|w| Term::Phrase(vec![w])));
                }
            }
            if !text.trim_end().ends_with('"')
                && let Some(Term::Phrase(last)) = terms.last_mut()
                && let [word] = &mut last[..]
            {
                let word = std::mem::take(word);
                terms.pop();
                terms.push(Term::Beginning(word));
            }
            terms.retain(|t| !matches!(t, Term::Phrase(p) if p.is_empty()));
            words.insert(text.to_owned(), terms);
        }
        Self(words)
    }
}

impl Term {
    fn is_in(&self, words: &[String]) -> bool {
        match self {
            Self::Phrase(phrase) => words.windows(phrase.len()).any(|w| w == phrase),
            Self::Beginning(start) => words.iter().any(|w| w.starts_with(start.as_str())),
        }
    }
}

/// What a list shows of a message, and what it's sorted by: small enough to keep.
pub(crate) struct Brief {
    pub summary: Summary,
    /// Its subject without `Re:` and the like.
    pub subject: String,
}

impl Brief {
    pub fn of(parsed: &Parsed) -> Self {
        Self {
            summary: parsed.summary.clone(),
            subject: parsed.thread.subject.clone(),
        }
    }

    fn sent(&self) -> Option<Time> {
        self.summary.sent.map(|d| d.at)
    }
}

/// A message, read and parsed.
pub(crate) struct Content {
    pub raw: Plaintext,
    pub parsed: Parsed,
}

/// Something to sort by. Every message has the same kind for the same key.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    Time(Time),
    Number(u64),
    Text(String),
    Uid(Option<Uid>),
    Flag(bool),
    /// Only the message itself can tell.
    Unknown,
}

/// A message that's found, or may be.
pub(crate) struct Candidate {
    pub letter: Arc<Letter>,
    /// What's still to be asked. `None` if it's found.
    rest: Option<Filter>,
    ranks: Vec<Rank>,
}

/// How much of a message has to be read to decide about it.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Needs {
    Nothing,
    Brief,
    Content,
}

/// A filter about one message, as far as the state can answer it.
enum Partly {
    Known(bool),
    Ask(Filter),
}

fn in_thread(state: &MailState, letter: &Letter, keyword: &Keyword) -> (bool, bool) {
    let thread = state.thread(letter.message.thread);
    let has = |l: &&Letter| l.message.keywords.contains(keyword);
    (thread.iter().all(has), thread.iter().any(has))
}

/// Answers all of `filter` that isn't about what's in the message.
fn ask(state: &MailState, filter: &Filter, letter: &Letter) -> Partly {
    let message = &letter.message;
    // One `settles` the whole of it, and those that are the other way drop out.
    let several = |all: &[Filter], settles: bool, join: fn(Vec<Filter>) -> Filter| {
        let mut rest = Vec::new();
        for one in all {
            match ask(state, one, letter) {
                Partly::Known(known) if known == settles => return Partly::Known(settles),
                Partly::Known(_) => {}
                Partly::Ask(one) => rest.push(one),
            }
        }
        if rest.is_empty() {
            Partly::Known(!settles)
        } else {
            Partly::Ask(join(rest))
        }
    };
    Partly::Known(match filter {
        Filter::And(all) => return several(all, false, Filter::And),
        Filter::Or(any) => return several(any, true, Filter::Or),
        Filter::Not(one) => match ask(state, one, letter) {
            Partly::Known(known) => !known,
            Partly::Ask(rest) => return Partly::Ask(Filter::Not(Box::new(rest))),
        },
        Filter::InMailbox(id) => message.places.contains_key(id),
        Filter::InMailboxOtherThan(ids) => message.places.keys().any(|m| !ids.contains(m)),
        Filter::Uids(id, uids) => {
            let place = message.places.get(id);
            place.is_some_and(|p| uids.contains(p.uid))
        }
        Filter::MarkedDeleted(id) => message.places.get(id).is_some_and(|p| p.deleted),
        Filter::Visible => message.visible(),
        Filter::Keyword(k) => message.keywords.contains(k),
        Filter::AllInThread(k) => in_thread(state, letter, k).0,
        Filter::SomeInThread(k) => in_thread(state, letter, k).1,
        Filter::ReceivedBefore(t) => message.received < *t,
        Filter::ReceivedSince(t) => message.received >= *t,
        Filter::SizeAtLeast(n) => message.size >= *n,
        Filter::SizeBelow(n) => message.size < *n,
        Filter::ChangedAfter(commit) => message.modified > *commit,
        other => return Partly::Ask(other.clone()),
    })
}

fn needs(filter: &Filter) -> Needs {
    match filter {
        Filter::And(all) | Filter::Or(all) => all.iter().map(needs).max().unwrap_or(Needs::Nothing),
        Filter::Not(one) => needs(one),
        Filter::SentBefore(_) | Filter::SentSince(_) | Filter::HasAttachment => Needs::Brief,
        _ => Needs::Content,
    }
}

/// Everything the state can say about a query, at the moment it's given.
pub(crate) fn candidates(state: &MailState, query: &Query) -> Vec<Candidate> {
    let found = state.letters().filter_map(|letter| {
        let rest = match ask(state, &query.filter, letter) {
            Partly::Known(false) => return None,
            Partly::Known(true) => None,
            Partly::Ask(rest) => Some(rest),
        };
        let message = &letter.message;
        let ranks = query.sort.iter().map(|sort| match &sort.key {
            SortKey::Received => Rank::Time(message.received),
            SortKey::Size => Rank::Number(message.size),
            SortKey::Uid(id) => Rank::Uid(message.places.get(id).map(|p| p.uid)),
            SortKey::Keyword(k) => Rank::Flag(message.keywords.contains(k)),
            SortKey::AllInThread(k) => Rank::Flag(in_thread(state, letter, k).0),
            SortKey::SomeInThread(k) => Rank::Flag(in_thread(state, letter, k).1),
            _ => Rank::Unknown,
        });
        Some(Candidate {
            ranks: ranks.collect(),
            letter: letter.clone(),
            rest,
        })
    });
    found.collect()
}

impl Candidate {
    /// What has to be read of it.
    pub fn needs(&self) -> Needs {
        let ranks = if self.ranks.contains(&Rank::Unknown) {
            Needs::Brief
        } else {
            Needs::Nothing
        };
        ranks.max(self.rest.as_ref().map_or(Needs::Nothing, needs))
    }

    /// Whether it's found, now that what it [`needs`](Self::needs) was read.
    pub fn settle(
        &mut self,
        sort: &[Sort],
        words: &Words,
        brief: &Brief,
        content: Option<&Content>,
    ) -> bool {
        let sent = || brief.sent().unwrap_or(self.letter.message.received);
        for (rank, sort) in self.ranks.iter_mut().zip(sort) {
            if *rank == Rank::Unknown {
                *rank = match &sort.key {
                    SortKey::Sent => Rank::Time(sent()),
                    SortKey::From => Rank::Text(first(&brief.summary.from)),
                    SortKey::To => Rank::Text(first(&brief.summary.to)),
                    SortKey::Subject => Rank::Text(brief.subject.clone()),
                    // One this build doesn't know.
                    _ => Rank::Flag(false),
                };
            }
        }
        let rest = self.rest.take();
        rest.is_none_or(|rest| matches(&rest, words, brief, content))
    }
}

/// The first person's name, or address if there's none.
fn first(groups: &[AddressGroup]) -> String {
    let first = groups.iter().flat_map(|g| &g.addresses).next();
    let shown = first.map(|a| a.name.as_ref().unwrap_or(&a.address));
    shown.map_or_default(|s| s.to_lowercase())
}

fn in_field(field: TextField, wanted: TextField) -> bool {
    wanted == TextField::Anywhere
        || field == wanted
        || (wanted == TextField::Body && field == TextField::FileName)
}

fn contains(text: &str, wanted: &str) -> bool {
    text.to_lowercase().contains(&wanted.to_lowercase())
}

/// Answers what [`ask`] left.
fn matches(filter: &Filter, words: &Words, brief: &Brief, content: Option<&Content>) -> bool {
    let all = |one: &Filter| matches(one, words, brief, content);
    match (filter, content) {
        (Filter::And(every), _) => every.iter().all(all),
        (Filter::Or(any), _) => any.iter().any(all),
        (Filter::Not(one), _) => !all(one),
        (Filter::SentBefore(t), _) => brief.sent().is_some_and(|sent| sent < *t),
        (Filter::SentSince(t), _) => brief.sent().is_some_and(|sent| sent >= *t),
        (Filter::HasAttachment, _) => brief.summary.has_attachment,
        (
            Filter::Text {
                field,
                text,
                matching: Matching::Words,
            },
            Some(Content { parsed, .. }),
        ) => {
            let fields = || parsed.text.iter().filter(|t| in_field(t.field, *field));
            let terms = words.0.get(text).map_or_default(Vec::as_slice);
            let found = |term: &Term| fields().any(|t| term.is_in(&t.words));
            terms.iter().all(found)
        }
        (
            Filter::Text {
                field,
                text,
                matching: Matching::Substring,
            },
            Some(Content { raw, parsed }),
        ) => {
            let mut fields = parsed.text.iter().filter(|t| in_field(t.field, *field));
            fields.any(|t| contains(&t.text, text))
                || (*field == TextField::Anywhere && {
                    let header = parsed.root.as_ref().map(|root| root.header);
                    // What can't be parsed can still be looked through.
                    let raw = raw.slice(header.unwrap_or(ByteRange::WHOLE));
                    contains(&String::from_utf8_lossy(&raw), text)
                })
        }
        (Filter::Header { name, value }, Some(Content { raw, parsed })) => {
            let mut fields = parsed.root.iter().flat_map(|root| &root.headers);
            fields.any(|h| {
                h.name.eq_ignore_ascii_case(name)
                    && contains(&String::from_utf8_lossy(&raw.slice(h.value)), value)
            })
        }
        // One this build doesn't know.
        _ => false,
    }
}

/// The part of what was found that the query asks for. `partial` if some couldn't be read.
pub(crate) fn answer(
    mut found: Vec<Candidate>,
    query: &Query,
    state: State,
    partial: bool,
) -> Result<QueryAnswer> {
    let id = |c: &Candidate| c.letter.message.id;
    found.sort_by(|a, b| {
        let mut order = Ordering::Equal;
        for (sort, (a, b)) in query.sort.iter().zip(a.ranks.iter().zip(&b.ranks)) {
            let this = a.cmp(b);
            order = order.then(if sort.descending {
                this.reverse()
            } else {
                this
            });
        }
        order.then(id(a).cmp(&id(b)))
    });
    if query.collapse_threads {
        let mut seen = BTreeSet::new();
        found.retain(|c| seen.insert(c.letter.message.thread));
    }
    let total = found.len();
    // Places are counted in i64, as JMAP does.
    let at = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let start = match query.window {
        Window::At(n) if n < 0 => at(total).saturating_add(n),
        Window::At(n) => n,
        Window::Around(anchor, offset) => {
            let anchor = found.iter().position(|c| id(c) == anchor);
            at(anchor.ok_or(Error::NotFound)?).saturating_add(offset)
        }
    };
    let start = usize::try_from(start.max(0))
        .unwrap_or(usize::MAX)
        .min(total);
    let page = found[start..]
        .iter()
        .take(query.limit.unwrap_or(usize::MAX));
    Ok(QueryAnswer {
        state,
        position: start as u64,
        messages: page.map(id).collect::<Vec<MessageId>>(),
        total: query.count.then_some(total as u64),
        partial,
    })
}

/// Marks each of `wanted` in `text`.
fn mark(text: &str, wanted: &[String]) -> Option<Marked> {
    // ASCII only, so that offsets stay the same.
    let lower = text.to_ascii_lowercase();
    let mut marks: Vec<_> = wanted
        .iter()
        .flat_map(|w| lower.match_indices(w.as_str()))
        .map(|(at, found)| (at, at + found.len()))
        .collect();
    marks.sort_unstable();
    let mut end = 0;
    marks.retain(|&(from, to)| {
        let apart = from >= end;
        end = if apart { to } else { end };
        apart
    });
    (!marks.is_empty()).then(|| Marked {
        text: text.to_owned(),
        marks,
    })
}

/// Where `filter`'s words are in a message.
pub(crate) fn snippet(parsed: &Parsed, filter: &Filter, words: &Words) -> Snippet {
    let mut wanted: Vec<String> = Vec::new();
    for term in words.0.values().flatten() {
        match term {
            Term::Phrase(words) => wanted.extend(words.iter().cloned()),
            Term::Beginning(word) => wanted.push(word.clone()),
        }
    }
    substrings(filter, &mut wanted);
    wanted.retain(|w| !w.is_empty());
    let text = |field| {
        let mut all = parsed.text.iter().filter(move |t| t.field == field);
        all.next().map_or("", |t| t.text.as_str())
    };
    Snippet {
        subject: mark(text(TextField::Subject), &wanted),
        body: mark(text(TextField::Body), &wanted),
    }
}

fn substrings(filter: &Filter, found: &mut Vec<String>) {
    match filter {
        Filter::And(all) | Filter::Or(all) => all.iter().for_each(|f| substrings(f, found)),
        Filter::Text {
            text,
            matching: Matching::Substring,
            ..
        } => found.push(text.to_ascii_lowercase()),
        _ => {}
    }
}
