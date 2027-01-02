//! Mailboxes by their names: paths with `/` between the levels, as IMAP writes them.

use std::collections::HashMap;

use base64::Engine as _;
use base64::alphabet::IMAP_MUTF7;
use base64::engine::general_purpose::{GeneralPurpose, NO_PAD};
use hopmail_model::{Mailbox, MailboxId, MailboxName, Role};

/// The longest path, in bytes. What's nested deeper than fits isn't shown: one line of it can't
/// be, and every mailbox's path is made out of those above it.
pub(crate) const MAX_PATH: usize = 8 << 10;

const BASE64: GeneralPurpose = GeneralPurpose::new(&IMAP_MUTF7, NO_PAD);

/// The path in modified UTF-7 (RFC 3501 section 5.1.3), for who hasn't enabled rev2.
pub(crate) fn to_utf7(path: &str) -> String {
    fn close(wide: &mut Vec<u8>, out: &mut String) {
        if !wide.is_empty() {
            out.push('&');
            BASE64.encode_string(&*wide, out);
            out.push('-');
            wide.clear();
        }
    }
    let mut out = String::with_capacity(path.len());
    let mut wide = Vec::new();
    for c in path.chars() {
        if (' '..='~').contains(&c) {
            close(&mut wide, &mut out);
            out.push(c);
            if c == '&' {
                out.push('-');
            }
        } else {
            let mut units = [0; 2];
            for unit in c.encode_utf16(&mut units) {
                wide.extend_from_slice(&unit.to_be_bytes());
            }
        }
    }
    close(&mut wide, &mut out);
    out
}

/// Reads modified UTF-7.
fn from_utf7(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('&') {
        out.push_str(before);
        let (coded, next) = after.split_once('-')?;
        rest = next;
        if coded.is_empty() {
            out.push('&');
            continue;
        }
        let bytes = BASE64.decode(coded).ok()?;
        let (units, left) = bytes.as_chunks::<2>();
        if !left.is_empty() {
            return None;
        }
        let units = units.iter().map(|unit| u16::from_be_bytes(*unit));
        for c in char::decode_utf16(units) {
            out.push(c.ok()?);
        }
    }
    out.push_str(rest);
    Some(out)
}

/// What a client means by `name`.
pub(crate) fn read(name: &[u8], utf8: bool) -> Option<String> {
    let text = std::str::from_utf8(name).ok()?;
    if utf8 || !text.is_ascii() {
        return Some(text.to_owned());
    }
    from_utf7(text)
}

/// A name in quotes. None has a line end in it.
pub(crate) fn quoted(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 2);
    out.push('"');
    for c in name.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// The name as one level of a path.
fn level(mailbox: &Mailbox) -> &str {
    if mailbox.role == Some(Role::Inbox) {
        "INBOX"
    } else {
        mailbox.name.as_str()
    }
}

/// An account's mailboxes, as a tree.
pub(crate) struct Tree {
    boxes: Vec<Mailbox>,
    /// The mailboxes in each, in the order they're shown.
    inside: HashMap<Option<MailboxId>, Vec<usize>>,
}

impl Tree {
    pub fn new(mut boxes: Vec<Mailbox>) -> Self {
        boxes.sort_by(|a, b| (a.sort_order, &a.name).cmp(&(b.sort_order, &b.name)));
        let mut inside: HashMap<_, Vec<usize>> = HashMap::new();
        for (at, mailbox) in boxes.iter().enumerate() {
            inside.entry(mailbox.parent).or_default().push(at);
        }
        Self { boxes, inside }
    }

    pub fn get(&self, at: usize) -> &Mailbox {
        &self.boxes[at]
    }

    pub fn by_id(&self, id: MailboxId) -> Option<&Mailbox> {
        self.boxes.iter().find(|m| m.id == id)
    }

    pub fn has_children(&self, id: MailboxId) -> bool {
        self.inside.contains_key(&Some(id))
    }

    fn child(&self, parent: Option<MailboxId>, name: &str) -> Option<&Mailbox> {
        let wanted: MailboxName = name.parse().ok()?;
        let mut all = self.inside.get(&parent)?.iter().map(|at| &self.boxes[*at]);
        if parent.is_none() && name.eq_ignore_ascii_case("inbox") {
            return all.find(|m| m.role == Some(Role::Inbox));
        }
        all.find(|m| m.name == wanted)
    }

    /// The mailbox at `path`, and what's left of the path below the last one there is.
    pub fn walk<'p>(&self, path: &'p str) -> (Option<&Mailbox>, &'p str) {
        let (mut found, mut rest) = (None, path);
        while !rest.is_empty() {
            let (name, below) = rest.split_once('/').unwrap_or((rest, ""));
            match self.child(found.map(|m: &Mailbox| m.id), name) {
                Some(next) => (found, rest) = (Some(next), below),
                None => break,
            }
        }
        (found, rest)
    }

    pub fn find(&self, path: &str) -> Option<&Mailbox> {
        if path.len() > MAX_PATH || path.ends_with('/') {
            return None;
        }
        let (found, rest) = self.walk(path);
        found.filter(|_| rest.is_empty())
    }

    /// The path of a mailbox, if it isn't too long.
    pub fn path(&self, id: MailboxId) -> Option<String> {
        let (mut levels, mut length, mut next) = (Vec::new(), 0, Some(id));
        while let Some(id) = next {
            let mailbox = self.by_id(id)?;
            length += level(mailbox).len() + 1;
            if length > MAX_PATH {
                return None;
            }
            levels.push(level(mailbox));
            next = mailbox.parent;
        }
        levels.reverse();
        Some(levels.join("/"))
    }

    /// Every mailbox after the one it's in, and how deep it is.
    pub fn in_order(&self) -> Vec<(usize, usize)> {
        let mut order = Vec::with_capacity(self.boxes.len());
        let below = |id, depth| {
            let all = self.inside.get(&id).into_iter().flatten();
            all.rev().map(move |at| (*at, depth))
        };
        let mut next: Vec<_> = below(None, 0).collect();
        while let Some((at, depth)) = next.pop() {
            order.push((at, depth));
            next.extend(below(Some(self.boxes[at].id), depth + 1));
        }
        order
    }
}

/// The path of each mailbox in turn. Only one is kept at a time.
#[derive(Default)]
pub(crate) struct Paths {
    path: String,
    /// How long the path is down to each level. `None` once it's too long.
    ends: Vec<Option<usize>>,
}

impl Paths {
    /// The path of the next mailbox in [`Tree::in_order`], if it isn't too long.
    pub fn next(&mut self, mailbox: &Mailbox, depth: usize) -> Option<&str> {
        self.ends.truncate(depth);
        let above = self.ends.last().copied().unwrap_or(Some(0));
        let name = level(mailbox);
        let end = above.map(|above| above + name.len() + usize::from(depth > 0));
        let end = end.filter(|end| *end <= MAX_PATH);
        self.ends.push(end);
        self.path.truncate(above?);
        end?;
        if depth > 0 {
            self.path.push('/');
        }
        self.path.push_str(name);
        Some(&self.path)
    }
}

/// A name with wildcards: `*` is anything, `%` anything within a level.
pub(crate) struct Pattern(Vec<char>);

impl Pattern {
    pub fn new(reference: &str, pattern: &str) -> Self {
        let mut all: Vec<char> = reference.chars().chain(pattern.chars()).collect();
        // The inbox goes by its name in any case.
        let inbox = all.len() >= 5 && all[..5].iter().collect::<String>() != "INBOX";
        if inbox
            && all[..5]
                .iter()
                .collect::<String>()
                .eq_ignore_ascii_case("inbox")
            && all.get(5).is_none_or(|c| "/*%".contains(*c))
        {
            all[..5].copy_from_slice(&['I', 'N', 'B', 'O', 'X']);
        }
        Self(all)
    }

    /// Follows every way to match at once, so the time is the path's length times the wildcards.
    pub fn matches(&self, path: &str) -> bool {
        let wild = |at: usize| matches!(self.0.get(at), Some('*' | '%'));
        // Places in the pattern, each after one that matched so far.
        let mut places = Vec::new();
        let reach = |places: &mut Vec<usize>, mut at: usize| {
            // A wildcard may match nothing.
            loop {
                if !places.contains(&at) {
                    places.push(at);
                }
                if !wild(at) {
                    break;
                }
                at += 1;
            }
        };
        reach(&mut places, 0);
        for c in path.chars() {
            let mut next = Vec::with_capacity(places.len() + 1);
            for &at in &places {
                match self.0.get(at) {
                    Some('*') => reach(&mut next, at),
                    Some('%') if c != '/' => reach(&mut next, at),
                    Some(p) if *p == c && !wild(at) => reach(&mut next, at + 1),
                    _ => {}
                }
            }
            if next.is_empty() {
                return false;
            }
            places = next;
        }
        places.contains(&self.0.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modified_utf7_goes_both_ways() {
        // The second is RFC 3501's own example.
        for (path, coded) in [
            ("Work & play", "Work &- play"),
            ("~peter/mail/台北/日本語", "~peter/mail/&U,BTFw-/&ZeVnLIqe-"),
            ("Entwürfe", "Entw&APw-rfe"),
            ("😀", "&2D3eAA-"),
        ] {
            assert_eq!(to_utf7(path), coded);
            assert_eq!(from_utf7(coded).as_deref(), Some(path));
        }
        for bad in ["R&D", "&U,-", "&2D0-", "&!-"] {
            assert_eq!(from_utf7(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_pattern_matches_within_and_across_levels() {
        let matches = |pattern: &str, path: &str| Pattern::new("", pattern).matches(path);
        assert!(matches("*", "a/b/c"));
        assert!(matches("%", "a"));
        assert!(!matches("%", "a/b"));
        assert!(matches("%/%", "a/b"));
        assert!(matches("a*c", "a/b/c"));
        assert!(matches("a%b*", "ab"));
        assert!(!matches("a", "ab"));
        assert!(matches("inbox", "INBOX"));
        assert!(matches("Inbox/%", "INBOX/a"));
        assert!(!matches("inboxes", "INBOXES"));
        assert!(Pattern::new("a/", "%").matches("a/b"));
        assert!(!matches(&"*a".repeat(16), &"a/".repeat(4000)));
    }
}
