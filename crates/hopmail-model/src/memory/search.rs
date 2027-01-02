//! Searching, by looking at every message.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use super::Account;
use super::mail::{MailState, Stored};
use crate::{
    AddressGroup, ByteRange, Error, Filter, Keyword, Marked, Matching, Message, Parsed, Parser,
    Plaintext, Query, QueryAnswer, Result, Snippet, SortKey, State, TextField, Window,
};

/// One thing that must be found.
pub(super) enum Term {
    /// These words in a row.
    Phrase(Vec<String>),
    /// A word that begins like this.
    Beginning(String),
}

/// What each text of a filter looks for, by the text.
pub(super) type Words = BTreeMap<String, Vec<Term>>;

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

/// Splits and folds every text of `filter` the way messages were.
pub(super) async fn words(filter: &Filter, parser: &dyn Parser) -> Words {
    let mut found = Vec::new();
    texts(filter, &mut found);
    let mut words = Words::new();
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
    words
}

fn in_field(field: TextField, wanted: TextField) -> bool {
    wanted == TextField::Anywhere
        || field == wanted
        || (wanted == TextField::Body && field == TextField::FileName)
}

impl Term {
    fn is_in(&self, words: &[String]) -> bool {
        match self {
            Self::Phrase(phrase) => words.windows(phrase.len()).any(|w| w == phrase),
            Self::Beginning(start) => words.iter().any(|w| w.starts_with(start.as_str())),
        }
    }
}

fn contains(text: &str, wanted: &str) -> bool {
    text.to_lowercase().contains(&wanted.to_lowercase())
}

struct Search<'a> {
    mail: &'a MailState,
    account: &'a Account,
    words: &'a Words,
}

impl Search<'_> {
    fn raw(&self, message: &Message) -> Plaintext {
        let object = self.account.objects.get(&message.object);
        object.map_or_default(|(_, bytes)| bytes.clone())
    }

    fn in_thread(&self, message: &Message, keyword: &Keyword) -> (bool, bool) {
        let thread = self.mail.thread(message.thread);
        let has = |m: &&Message| m.keywords.contains(keyword);
        (thread.iter().all(has), thread.iter().any(has))
    }

    fn matches(&self, filter: &Filter, stored: &Stored) -> bool {
        let (message, parsed) = (&stored.message, &*stored.parsed);
        let sent = parsed.summary.sent.map(|d| d.at);
        match filter {
            Filter::And(all) => all.iter().all(|f| self.matches(f, stored)),
            Filter::Or(any) => any.iter().any(|f| self.matches(f, stored)),
            Filter::Not(one) => !self.matches(one, stored),
            Filter::InMailbox(id) => message.places.contains_key(id),
            Filter::InMailboxOtherThan(ids) => message.places.keys().any(|m| !ids.contains(m)),
            Filter::Uids(id, uids) => {
                let place = message.places.get(id);
                place.is_some_and(|p| uids.contains(p.uid))
            }
            Filter::MarkedDeleted(id) => message.places.get(id).is_some_and(|p| p.deleted),
            Filter::Visible => message.visible(),
            Filter::Keyword(k) => message.keywords.contains(k),
            Filter::AllInThread(k) => self.in_thread(message, k).0,
            Filter::SomeInThread(k) => self.in_thread(message, k).1,
            Filter::ReceivedBefore(t) => message.received < *t,
            Filter::ReceivedSince(t) => message.received >= *t,
            Filter::SentBefore(t) => sent.is_some_and(|sent| sent < *t),
            Filter::SentSince(t) => sent.is_some_and(|sent| sent >= *t),
            Filter::SizeAtLeast(n) => message.size >= *n,
            Filter::SizeBelow(n) => message.size < *n,
            Filter::HasAttachment => parsed.summary.has_attachment,
            Filter::ChangedAfter(commit) => message.modified > *commit,
            Filter::Text {
                field,
                text,
                matching: Matching::Words,
            } => {
                let fields = || parsed.text.iter().filter(|t| in_field(t.field, *field));
                let terms = self.words.get(text).map_or_default(Vec::as_slice);
                let found = |term: &Term| fields().any(|t| term.is_in(&t.words));
                terms.iter().all(found)
            }
            Filter::Text {
                field,
                text,
                matching: Matching::Substring,
            } => {
                let mut fields = parsed.text.iter().filter(|t| in_field(t.field, *field));
                fields.any(|t| contains(&t.text, text))
                    || (*field == TextField::Anywhere && {
                        let header = parsed.root.as_ref().map(|root| root.header);
                        // What can't be parsed can still be looked through.
                        let raw = self.raw(message).slice(header.unwrap_or(ByteRange::WHOLE));
                        contains(&String::from_utf8_lossy(&raw), text)
                    })
            }
            Filter::Header { name, value } => {
                let raw = self.raw(message);
                let mut fields = parsed.root.iter().flat_map(|root| &root.headers);
                fields.any(|h| {
                    h.name.eq_ignore_ascii_case(name)
                        && contains(&String::from_utf8_lossy(&raw.slice(h.value)), value)
                })
            }
        }
    }

    fn compare(&self, key: &SortKey, a: &Stored, b: &Stored) -> Ordering {
        fn first(groups: &[AddressGroup]) -> String {
            let first = groups.iter().flat_map(|g| &g.addresses).next();
            let shown = first.map(|a| a.name.as_ref().unwrap_or(&a.address));
            shown.map_or_default(|s| s.to_lowercase())
        }
        fn by<T: Ord>(a: &Stored, b: &Stored, key: impl Fn(&Stored) -> T) -> Ordering {
            key(a).cmp(&key(b))
        }
        match key {
            SortKey::Received => by(a, b, |m| m.message.received),
            SortKey::Sent => by(a, b, |m| {
                let sent = m.parsed.summary.sent.map(|d| d.at);
                sent.unwrap_or(m.message.received)
            }),
            SortKey::Size => by(a, b, |m| m.message.size),
            SortKey::From => by(a, b, |m| first(&m.parsed.summary.from)),
            SortKey::To => by(a, b, |m| first(&m.parsed.summary.to)),
            SortKey::Subject => by(a, b, |m| m.parsed.thread.subject.clone()),
            SortKey::Uid(id) => by(a, b, |m| m.message.places.get(id).map(|p| p.uid)),
            SortKey::Keyword(k) => by(a, b, |m| m.message.keywords.contains(k)),
            SortKey::AllInThread(k) => by(a, b, |m| self.in_thread(&m.message, k).0),
            SortKey::SomeInThread(k) => by(a, b, |m| self.in_thread(&m.message, k).1),
        }
    }
}

pub(super) fn query(
    account: &Account,
    state: State,
    query: &Query,
    words: &Words,
) -> Result<QueryAnswer> {
    let search = Search {
        mail: &account.mail,
        account,
        words,
    };
    let all = account.mail.messages.values();
    let mut found: Vec<_> = all.filter(|m| search.matches(&query.filter, m)).collect();
    found.sort_by(|a, b| {
        let mut order = Ordering::Equal;
        for sort in &query.sort {
            let this = search.compare(&sort.key, a, b);
            order = order.then(if sort.descending {
                this.reverse()
            } else {
                this
            });
        }
        order.then(a.message.id.cmp(&b.message.id))
    });
    if query.collapse_threads {
        let mut seen = BTreeSet::new();
        found.retain(|m| seen.insert(m.message.thread));
    }
    let total = found.len();
    // Places are counted in i64, as JMAP does.
    let at = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let start = match query.window {
        Window::At(n) if n < 0 => at(total).saturating_add(n),
        Window::At(n) => n,
        Window::Around(id, offset) => {
            let anchor = found.iter().position(|m| m.message.id == id);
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
        messages: page.map(|m| m.message.id).collect(),
        total: query.count.then_some(total as u64),
        partial: false,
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

pub(super) fn snippet(parsed: &Parsed, filter: &Filter, words: &Words) -> Snippet {
    let mut wanted: Vec<String> = Vec::new();
    for term in words.values().flatten() {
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
