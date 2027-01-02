//! The grammar `imap-codec` lacks: sets with `$`, `SEARCH` with its result options, the extended
//! `LIST`, every `STATUS` item, and the initial response of `AUTHENTICATE`, which is a secret.
//!
//! Everything read here comes from one command, whose length is limited. What could grow out of
//! proportion to it, or cost the store more than reading it did, is counted as it's read.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hopmail_core::secret::{SecretVec, Zeroizing};
use hopmail_model::{Commit, Filter, Keyword, Matching, TextField, Time};
use time::{Date, Month};

use crate::command::Set;

/// Keys in one search, those inside others included.
pub(crate) const MAX_KEYS: usize = 256;
/// How deep keys may be nested.
const MAX_DEPTH: usize = 16;
/// Patterns in one `LIST`.
const MAX_PATTERNS: usize = 32;
/// Wildcards in one pattern.
const MAX_WILDCARDS: usize = 16;

/// An initial response, decoded.
pub(crate) type Response = Zeroizing<Vec<u8>>;

/// What's wrong with a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wrong {
    Syntax,
    /// Nobody knows this command.
    Unknown,
    /// It asks for more than is allowed.
    TooMuch,
    /// A flag that can't be kept.
    Flag,
    /// A character set that isn't known. `SAVE` was asked for, or not.
    Charset(bool),
}

/// What `STATUS` can say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StatusItem {
    Messages,
    Recent,
    UidNext,
    UidValidity,
    Unseen,
    Deleted,
    Size,
    HighestModSeq,
}

/// A `LIST` or `LSUB`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct List {
    /// It's `LSUB`.
    pub lsub: bool,
    /// Only those subscribed to.
    pub subscribed: bool,
    /// Only those with a role.
    pub special_use: bool,
    /// Those above one that's selected too.
    pub recursive: bool,
    pub reference: Vec<u8>,
    pub patterns: Vec<Vec<u8>>,
    /// Say whether they're subscribed to.
    pub say_subscribed: bool,
    /// Say what `STATUS` would of each.
    pub status: Vec<StatusItem>,
}

/// What a search gives.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Give {
    pub min: bool,
    pub max: bool,
    pub all: bool,
    pub count: bool,
    pub save: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Search {
    /// The result options, if there were any.
    pub give: Option<Give>,
    pub key: Key,
    /// Whether a key named sequence numbers.
    pub by_number: bool,
    /// Whether a key was about when something changed.
    pub by_commit: bool,
}

/// What to search for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Key {
    And(Vec<Key>),
    Or(Box<(Key, Key)>),
    Not(Box<Key>),
    /// Sequence numbers, or UIDs.
    In(Set, bool),
    /// Marked `\Deleted`.
    Deleted,
    Is(Filter),
}

pub(crate) struct Cursor<'a> {
    all: &'a [u8],
    at: usize,
    keys: usize,
    by_number: bool,
    by_commit: bool,
}

fn is_atom(b: u8) -> bool {
    b.is_ascii_graphic() && !b"(){%*\"\\]".contains(&b)
}

impl<'a> Cursor<'a> {
    pub fn new(all: &'a [u8]) -> Self {
        Self {
            all,
            at: 0,
            keys: 0,
            by_number: false,
            by_commit: false,
        }
    }

    pub fn at(&self) -> usize {
        self.at
    }

    pub fn rest(&self) -> &'a [u8] {
        &self.all[self.at..]
    }

    pub fn peek(&self) -> Option<u8> {
        self.all.get(self.at).copied()
    }

    pub fn skip(&mut self) {
        self.at += 1;
    }

    /// Everything up to a space or the end.
    pub fn until_space(&mut self) -> &'a [u8] {
        self.taken(|b| b != b' ')
    }

    fn taken(&mut self, fits: impl Fn(u8) -> bool) -> &'a [u8] {
        let rest = self.rest();
        let end = rest.iter().position(|b| !fits(*b)).unwrap_or(rest.len());
        self.at += end;
        &rest[..end]
    }

    fn eat(&mut self, b: u8) -> bool {
        let there = self.peek() == Some(b);
        self.at += usize::from(there);
        there
    }

    fn expect(&mut self, b: u8) -> Result<(), Wrong> {
        self.eat(b).then_some(()).ok_or(Wrong::Syntax)
    }

    pub fn space(&mut self) -> Result<(), Wrong> {
        self.expect(b' ')
    }

    /// Some clients leave a space at the end.
    pub fn finish(mut self) -> Result<(), Wrong> {
        self.eat(b' ');
        self.rest().is_empty().then_some(()).ok_or(Wrong::Syntax)
    }

    /// A word, in upper case.
    fn word(&mut self) -> Result<String, Wrong> {
        let word = self.taken(is_atom);
        if word.is_empty() {
            return Err(Wrong::Syntax);
        }
        Ok(String::from_utf8_lossy(word).to_ascii_uppercase())
    }

    fn number(&mut self) -> Result<u64, Wrong> {
        let digits = self.taken(|b| b.is_ascii_digit());
        let digits = std::str::from_utf8(digits).map_err(|_| Wrong::Syntax)?;
        digits.parse().map_err(|_| Wrong::Syntax)
    }

    /// A quoted string or a literal.
    pub fn string(&mut self) -> Result<SecretVec, Wrong> {
        let mut text = SecretVec::default();
        if self.eat(b'{') {
            let n = usize::try_from(self.number()?).map_err(|_| Wrong::Syntax)?;
            self.expect(b'}')?;
            self.expect(b'\r')?;
            self.expect(b'\n')?;
            text.extend_from_slice(self.rest().get(..n).ok_or(Wrong::Syntax)?);
            self.at += n;
            return Ok(text);
        }
        self.expect(b'"')?;
        loop {
            text.extend_from_slice(self.taken(|b| !b"\"\\\r\n\0".contains(&b)));
            if self.eat(b'"') {
                return Ok(text);
            }
            self.expect(b'\\')?;
            let escaped = self.peek().filter(|b| b"\"\\".contains(b));
            text.extend_from_slice(&[escaped.ok_or(Wrong::Syntax)?]);
            self.skip();
        }
    }

    fn is_string(&self) -> bool {
        matches!(self.peek(), Some(b'"' | b'{'))
    }

    pub fn astring(&mut self) -> Result<Vec<u8>, Wrong> {
        if self.is_string() {
            return Ok(self.string()?.to_vec());
        }
        let atom = self.taken(|b| is_atom(b) || b == b']');
        if atom.is_empty() {
            return Err(Wrong::Syntax);
        }
        Ok(atom.to_vec())
    }

    fn text(&mut self) -> Result<String, Wrong> {
        String::from_utf8(self.astring()?).map_err(|_| Wrong::Syntax)
    }

    /// Words in brackets, each given to `each` after it was read.
    fn words(
        &mut self,
        mut each: impl FnMut(&mut Self, &str) -> Result<(), Wrong>,
    ) -> Result<(), Wrong> {
        self.expect(b'(')?;
        if self.eat(b')') {
            return Ok(());
        }
        loop {
            let word = self.word()?;
            each(self, &word)?;
            if self.eat(b')') {
                return Ok(());
            }
            self.space()?;
        }
    }

    pub fn set(&mut self) -> Result<Set, Wrong> {
        if self.eat(b'$') {
            return Ok(Set::Saved);
        }
        let mut ranges = Vec::new();
        loop {
            let first = self.place()?;
            let last = if self.eat(b':') { self.place()? } else { first };
            ranges.push((first, last));
            if !self.eat(b',') {
                return Ok(Set::Ranges(ranges));
            }
        }
    }

    fn place(&mut self) -> Result<u32, Wrong> {
        if self.eat(b'*') {
            return Ok(0);
        }
        let n = u32::try_from(self.number()?).map_err(|_| Wrong::Syntax)?;
        if n == 0 { Err(Wrong::Syntax) } else { Ok(n) }
    }

    /// The mechanism, and the initial response. `=` is an empty one.
    pub fn authenticate(&mut self) -> Result<(String, Option<Response>), Wrong> {
        self.space()?;
        let mechanism = self.word()?;
        if !self.eat(b' ') {
            return Ok((mechanism, None));
        }
        let response = self.until_space();
        let response = if response == b"=" { b"" } else { response };
        Ok((mechanism, Some(from_base64(response)?)))
    }

    pub fn status_items(&mut self) -> Result<Vec<StatusItem>, Wrong> {
        let mut items = Vec::new();
        self.words(|_, word| {
            let item = match word {
                "MESSAGES" => StatusItem::Messages,
                "RECENT" => StatusItem::Recent,
                "UIDNEXT" => StatusItem::UidNext,
                "UIDVALIDITY" => StatusItem::UidValidity,
                "UNSEEN" => StatusItem::Unseen,
                "DELETED" => StatusItem::Deleted,
                "SIZE" => StatusItem::Size,
                "HIGHESTMODSEQ" => StatusItem::HighestModSeq,
                _ => return Err(Wrong::Syntax),
            };
            // Asked for twice, given once.
            if !items.contains(&item) {
                items.push(item);
            }
            Ok(())
        })?;
        Ok(items)
    }

    pub fn lsub(&mut self) -> Result<List, Wrong> {
        self.space()?;
        let reference = self.astring()?;
        self.space()?;
        Ok(List {
            lsub: true,
            subscribed: true,
            recursive: true,
            reference,
            patterns: vec![self.pattern()?],
            ..List::default()
        })
    }

    pub fn list(&mut self) -> Result<List, Wrong> {
        let mut list = List::default();
        self.space()?;
        if self.peek() == Some(b'(') {
            self.words(|_, word| {
                match word {
                    "SUBSCRIBED" => (list.subscribed, list.say_subscribed) = (true, true),
                    "SPECIAL-USE" => list.special_use = true,
                    "RECURSIVEMATCH" => list.recursive = true,
                    // There are none.
                    "REMOTE" => {}
                    _ => return Err(Wrong::Syntax),
                }
                Ok(())
            })?;
            if list.recursive && !list.subscribed {
                return Err(Wrong::Syntax);
            }
            self.space()?;
        }
        list.reference = self.astring()?;
        self.space()?;
        if self.eat(b'(') {
            loop {
                if list.patterns.len() == MAX_PATTERNS {
                    return Err(Wrong::TooMuch);
                }
                list.patterns.push(self.pattern()?);
                if self.eat(b')') {
                    break;
                }
                self.space()?;
            }
        } else {
            list.patterns.push(self.pattern()?);
        }
        if self.eat(b' ') {
            if self.word()? != "RETURN" {
                return Err(Wrong::Syntax);
            }
            self.space()?;
            self.words(|cursor, word| {
                match word {
                    "SUBSCRIBED" => list.say_subscribed = true,
                    // Said in any case.
                    "CHILDREN" | "SPECIAL-USE" => {}
                    "STATUS" => {
                        cursor.space()?;
                        list.status = cursor.status_items()?;
                    }
                    _ => return Err(Wrong::Syntax),
                }
                Ok(())
            })?;
        }
        Ok(list)
    }

    /// A mailbox's name with wildcards.
    fn pattern(&mut self) -> Result<Vec<u8>, Wrong> {
        let mut pattern = if self.is_string() {
            self.string()?.to_vec()
        } else {
            let pattern = self.taken(|b| is_atom(b) || b"%*]".contains(&b)).to_vec();
            if pattern.is_empty() {
                return Err(Wrong::Syntax);
            }
            pattern
        };
        // Several in a row do what one does.
        pattern.dedup_by(|a, b| a == b && *a == b'*' || *a == b'%' && *b == b'%');
        let wildcards = pattern.iter().filter(|b| b"%*".contains(b)).count();
        if wildcards > MAX_WILDCARDS {
            return Err(Wrong::TooMuch);
        }
        Ok(pattern)
    }

    pub fn search(&mut self) -> Result<Search, Wrong> {
        self.space()?;
        let mut give = None;
        if self.starts_with(b"RETURN ") {
            self.at += b"RETURN ".len();
            let mut asked = Give::default();
            self.words(|_, word| {
                match word {
                    "MIN" => asked.min = true,
                    "MAX" => asked.max = true,
                    "ALL" => asked.all = true,
                    "COUNT" => asked.count = true,
                    "SAVE" => asked.save = true,
                    _ => return Err(Wrong::Syntax),
                }
                Ok(())
            })?;
            if asked == Give::default() {
                asked.all = true;
            }
            give = Some(asked);
            self.space()?;
        }
        if self.starts_with(b"CHARSET ") {
            self.at += b"CHARSET ".len();
            let charset = self.text()?.to_ascii_uppercase();
            if !matches!(charset.as_str(), "UTF-8" | "US-ASCII" | "ASCII") {
                return Err(Wrong::Charset(give.is_some_and(|g| g.save)));
            }
            self.space()?;
        }
        let key = self.keys(MAX_DEPTH)?;
        Ok(Search {
            give,
            key,
            by_number: self.by_number,
            by_commit: self.by_commit,
        })
    }

    fn starts_with(&self, word: &[u8]) -> bool {
        let start = self.rest().get(..word.len());
        start.is_some_and(|start| start.eq_ignore_ascii_case(word))
    }

    /// Keys with spaces between them, all of which must match.
    fn keys(&mut self, deep: usize) -> Result<Key, Wrong> {
        let mut keys = vec![self.key(deep)?];
        while self.peek() == Some(b' ') && self.all.len() > self.at + 1 {
            self.skip();
            keys.push(self.key(deep)?);
        }
        Ok(match keys.len() {
            1 => keys.remove(0),
            _ => Key::And(keys),
        })
    }

    fn key(&mut self, deep: usize) -> Result<Key, Wrong> {
        self.keys += 1;
        if self.keys > MAX_KEYS || deep == 0 {
            return Err(Wrong::TooMuch);
        }
        if self.eat(b'(') {
            let keys = self.keys(deep - 1)?;
            self.expect(b')')?;
            return Ok(keys);
        }
        if matches!(self.peek(), Some(b'0'..=b'9' | b'*' | b'$')) {
            let set = self.set()?;
            self.by_number |= set != Set::Saved;
            return Ok(Key::In(set, false));
        }
        let word = self.word()?;
        let not = |key| Key::Not(Box::new(key));
        let has = |keyword: &str| {
            let keyword = keyword.parse().map_err(|_| Wrong::Syntax)?;
            Ok(Key::Is(Filter::Keyword(keyword)))
        };
        let nothing = || Key::Is(Filter::Or(Vec::new()));
        Ok(match word.as_str() {
            "ALL" => Key::Is(Filter::ALL),
            "ANSWERED" => has(Keyword::ANSWERED)?,
            "DRAFT" => has(Keyword::DRAFT)?,
            "FLAGGED" => has(Keyword::FLAGGED)?,
            "SEEN" => has(Keyword::SEEN)?,
            "UNANSWERED" => not(has(Keyword::ANSWERED)?),
            "UNDRAFT" => not(has(Keyword::DRAFT)?),
            "UNFLAGGED" => not(has(Keyword::FLAGGED)?),
            "UNSEEN" => not(has(Keyword::SEEN)?),
            "DELETED" => Key::Deleted,
            "UNDELETED" => not(Key::Deleted),
            // Nothing is ever `\Recent`.
            "NEW" | "RECENT" => nothing(),
            "OLD" => Key::Is(Filter::ALL),
            "KEYWORD" | "UNKEYWORD" => {
                self.space()?;
                let keyword = String::from_utf8_lossy(self.taken(is_atom));
                let key = has(&keyword)?;
                if word == "KEYWORD" { key } else { not(key) }
            }
            "FROM" => self.find(TextField::From)?,
            "TO" => self.find(TextField::To)?,
            "CC" => self.find(TextField::Cc)?,
            "BCC" => self.find(TextField::Bcc)?,
            "SUBJECT" => self.find(TextField::Subject)?,
            "BODY" => self.find(TextField::Body)?,
            "TEXT" => self.find(TextField::Anywhere)?,
            "HEADER" => {
                self.space()?;
                let name = self.text()?;
                self.space()?;
                let value = self.text()?;
                Key::Is(Filter::Header { name, value })
            }
            "LARGER" => {
                self.space()?;
                Key::Is(Filter::SizeAtLeast(self.number()?.saturating_add(1)))
            }
            "SMALLER" => {
                self.space()?;
                Key::Is(Filter::SizeBelow(self.number()?))
            }
            "BEFORE" => Key::Is(Filter::ReceivedBefore(self.date()?.0)),
            "SINCE" => Key::Is(Filter::ReceivedSince(self.date()?.0)),
            "ON" => {
                let (from, to) = self.date()?;
                let day = vec![Filter::ReceivedSince(from), Filter::ReceivedBefore(to)];
                Key::Is(Filter::And(day))
            }
            "SENTBEFORE" => Key::Is(Filter::SentBefore(self.date()?.0)),
            "SENTSINCE" => Key::Is(Filter::SentSince(self.date()?.0)),
            "SENTON" => {
                let (from, to) = self.date()?;
                let day = vec![Filter::SentSince(from), Filter::SentBefore(to)];
                Key::Is(Filter::And(day))
            }
            "UID" => {
                self.space()?;
                Key::In(self.set()?, true)
            }
            "NOT" => {
                self.space()?;
                not(self.key(deep - 1)?)
            }
            "OR" => {
                self.space()?;
                let one = self.key(deep - 1)?;
                self.space()?;
                Key::Or(Box::new((one, self.key(deep - 1)?)))
            }
            "MODSEQ" => {
                self.space()?;
                if self.peek() == Some(b'"') {
                    // Which flag changed, and for whom. Only the message's last change is kept.
                    self.string()?;
                    self.space()?;
                    self.word()?;
                    self.space()?;
                }
                self.by_commit = true;
                let since = Commit(self.number()?.saturating_sub(1));
                Key::Is(Filter::ChangedAfter(since))
            }
            _ => return Err(Wrong::Syntax),
        })
    }

    /// SEA.7. Every message has nothing in it somewhere.
    fn find(&mut self, field: TextField) -> Result<Key, Wrong> {
        self.space()?;
        let text = self.text()?;
        Ok(Key::Is(if text.is_empty() {
            Filter::ALL
        } else {
            Filter::Text {
                field,
                text,
                matching: Matching::Substring,
            }
        }))
    }

    /// When a day begins and ends. Days are UTC's, as the times we show are.
    fn date(&mut self) -> Result<(Time, Time), Wrong> {
        const MONTHS: [Month; 12] = [
            Month::January,
            Month::February,
            Month::March,
            Month::April,
            Month::May,
            Month::June,
            Month::July,
            Month::August,
            Month::September,
            Month::October,
            Month::November,
            Month::December,
        ];
        const DAY: i64 = 24 * 60 * 60 * 1000;
        self.space()?;
        let text = self.text()?;
        let mut parts = text.splitn(3, '-');
        let mut next = || parts.next().ok_or(Wrong::Syntax);
        let (day, month, year) = (next()?, next()?, next()?);
        let wanted = |m: &Month| m.to_string()[..3].eq_ignore_ascii_case(month);
        let month = MONTHS.into_iter().find(wanted).ok_or(Wrong::Syntax)?;
        if year.len() != 4 {
            return Err(Wrong::Syntax);
        }
        let (day, year) = (day.parse(), year.parse());
        let (Ok(day), Ok(year)) = (day, year) else {
            return Err(Wrong::Syntax);
        };
        let date = Date::from_calendar_date(year, month, day).map_err(|_| Wrong::Syntax)?;
        let start = date.midnight().assume_utc().unix_timestamp() * 1000;
        Ok((Time(start), Time(start + DAY)))
    }
}

/// Reads a SASL response.
pub(crate) fn from_base64(text: &[u8]) -> Result<Zeroizing<Vec<u8>>, Wrong> {
    // As much as it can need, so that it doesn't grow and leave a copy.
    let mut bytes = Zeroizing::new(vec![0; text.len()]);
    let n = STANDARD.decode_slice(text, &mut bytes);
    bytes.truncate(n.map_err(|_| Wrong::Syntax)?);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn search(text: &str) -> Result<Search, Wrong> {
        let text = format!(" {text}");
        let mut cursor = Cursor::new(text.as_bytes());
        let search = cursor.search()?;
        cursor.finish()?;
        Ok(search)
    }

    #[test]
    fn keys_are_counted_before_they_are_kept() {
        let many = |n| vec!["SEEN"; n].join(" ");
        assert!(search(&many(MAX_KEYS)).is_ok());
        assert_eq!(search(&many(MAX_KEYS + 1)), Err(Wrong::TooMuch));
        // Inside others too.
        let pairs = vec!["(SEEN NOT SEEN)"; MAX_KEYS / 4 + 1].join(" ");
        assert_eq!(search(&pairs), Err(Wrong::TooMuch));
    }

    #[test]
    fn keys_nest_only_so_deep() {
        for (open, close) in [("(", ")"), ("NOT ", ""), ("OR SEEN ", "")] {
            let nested = |n| format!("{}SEEN{}", open.repeat(n), close.repeat(n));
            assert!(search(&nested(MAX_DEPTH - 1)).is_ok(), "{open}");
            assert_eq!(search(&nested(MAX_DEPTH)), Err(Wrong::TooMuch), "{open}");
        }
    }

    #[test]
    fn a_date_is_a_day_in_utc() {
        let day = |s: &str| {
            let text = format!(" {s}");
            Cursor::new(text.as_bytes()).date()
        };
        let second = day("2-jan-1970").unwrap();
        assert_eq!(second, (Time(86_400_000), Time(172_800_000)));
        assert_eq!(day("\"2-Jan-1970\""), Ok(second));
        for bad in [
            "30-Feb-2000",
            "1-Foo-2000",
            "1-Jan-00",
            "1-Jan",
            "Jan-1-2000",
        ] {
            assert_eq!(day(bad), Err(Wrong::Syntax), "{bad}");
        }
    }

    #[test]
    fn a_pattern_has_few_wildcards() {
        let pattern = |s: &str| Cursor::new(s.as_bytes()).pattern();
        assert_eq!(pattern("a***%%b").unwrap(), b"a*%b");
        assert!(pattern(&"a*".repeat(MAX_WILDCARDS)).is_ok());
        let many = "a*".repeat(MAX_WILDCARDS + 1);
        assert_eq!(pattern(&many), Err(Wrong::TooMuch));
    }

    #[test]
    fn a_literal_is_as_long_as_it_says() {
        let string = |s: &str| {
            let mut cursor = Cursor::new(s.as_bytes());
            cursor.string().map(|s| s.to_vec())
        };
        assert_eq!(string("{3}\r\na\"b").unwrap(), b"a\"b");
        assert_eq!(string("\"a\\\"b\"").unwrap(), b"a\"b");
        for bad in ["{4}\r\nabc", "\"a", "\"\\a\"", "{99999999999999999999}\r\n"] {
            assert!(string(bad).is_err(), "{bad:?}");
        }
    }
}
