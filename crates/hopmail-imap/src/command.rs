//! What a client can ask for.
//!
//! `imap-codec` reads most commands. It never sees a set of messages, which may be `$` and is
//! counted first, nor a password: those, and what it has no grammar for, are read in
//! [`grammar`](crate::grammar).

use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::Write as _;
use std::num::NonZeroU32;

use hopmail_core::secret::{SecretVec, Zeroizing};
use hopmail_model::{ByteRange, Commit, Keyword, Time};
use imap_codec::CommandCodec;
use imap_codec::decode::Decoder as _;
use imap_codec::imap_types::command::{CommandBody, FetchModifier, SelectParameter, StoreModifier};
use imap_codec::imap_types::core::{AString, Vec1};
use imap_codec::imap_types::extensions::enable::CapabilityEnable;
use imap_codec::imap_types::fetch::{
    Macro, MacroOrMessageDataItemNames, MessageDataItemName as Name, Part, Section,
};
use imap_codec::imap_types::flag::{Flag, StoreResponse, StoreType};
use imap_codec::imap_types::mailbox::Mailbox;
use imap_codec::imap_types::sequence::{SeqOrUid, Sequence, SequenceSet};

use crate::grammar::{Cursor, List, Search, StatusItem, Wrong};

/// The longest tag.
const MAX_TAG: usize = 128;
/// Data items in one `FETCH`.
pub(crate) const MAX_ITEMS: usize = 100;
/// Flags in one `STORE` or `APPEND`. Each is kept for every message it's about.
const MAX_FLAGS: usize = 1_000;

/// A mailbox's name, as the client wrote it.
pub(crate) type RawName = Vec<u8>;

/// Which messages: sequence numbers or UIDs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Set {
    /// `$`: what the last search saved.
    Saved,
    /// Ranges, either way round. 0 is `*`.
    Ranges(Vec<(u32, u32)>),
}

/// The flags of a `STORE` or an `APPEND`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Flags {
    pub keywords: Vec<Keyword>,
    /// `\Deleted`, which belongs to the place and not the message.
    pub deleted: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoreKind {
    Replace,
    Add,
    Remove,
}

/// What a client that was here before knows.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Resync {
    pub validity: u32,
    pub since: u64,
    pub known: Option<Set>,
}

pub(crate) enum Command {
    Capability,
    Noop,
    Logout,
    Id,
    /// A mechanism, and the initial response if there was one.
    Authenticate(String, Option<Zeroizing<Vec<u8>>>),
    Login,
    Enable(Vec<String>),
    Select {
        name: RawName,
        read_only: bool,
        condstore: bool,
        resync: Option<Resync>,
    },
    Create(RawName),
    Delete(RawName),
    Rename(RawName, RawName),
    Subscribe(RawName, bool),
    List(List),
    Status(RawName, Vec<StatusItem>),
    Namespace,
    Idle,
    /// `CHECK`, which does what `NOOP` does.
    Check,
    Close,
    Unselect,
    Expunge(Option<Set>),
    Search {
        uid: bool,
        search: Search,
    },
    Fetch(Fetch),
    Store {
        uid: bool,
        set: Set,
        kind: StoreKind,
        silent: bool,
        flags: Flags,
        unchanged_since: Option<Commit>,
    },
    Copy {
        uid: bool,
        set: Set,
        to: RawName,
        take_out: bool,
    },
}

pub(crate) struct Fetch {
    pub uid: bool,
    pub set: Set,
    pub items: Vec<Item>,
    pub changed_since: Option<u64>,
    pub vanished: bool,
}

/// Something to fetch of a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Item {
    Uid,
    Flags,
    InternalDate,
    Size,
    ModSeq,
    Envelope,
    /// `BODYSTRUCTURE`, or `BODY`, which has no extensions.
    Structure {
        extended: bool,
    },
    Section(Piece),
    BinarySize(Piece),
}

/// Some of a message's bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Piece {
    /// What the answer calls it.
    pub label: String,
    /// The part's number, or nothing for the whole message.
    pub part: String,
    pub what: What,
    /// Which bytes of it.
    pub range: Option<ByteRange>,
    /// Whether the transfer encoding is undone.
    pub decoded: bool,
    /// Whether looking leaves it unread.
    pub peek: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum What {
    /// The part's body, or the whole message.
    All,
    Header,
    /// Header fields with these names in lower case, or all the others.
    Fields(HashSet<Vec<u8>>, bool),
    Text,
    Mime,
}

/// The beginning of an `APPEND`.
pub(crate) struct AppendTo {
    pub tag: String,
    pub name: RawName,
    /// `None` if one of the flags can't be kept.
    pub flags: Option<Flags>,
    pub received: Option<Time>,
}

/// The tag a command begins with, or `*` if it has none that could be repeated.
pub(crate) fn tag(command: &[u8]) -> String {
    let tag = command.split(|b| *b == b' ').next().unwrap_or_default();
    let fits = |b: &u8| b.is_ascii_graphic() && !b"(){%*\"\\+".contains(b);
    if (1..=MAX_TAG).contains(&tag.len()) && tag.iter().all(fits) {
        String::from_utf8_lossy(tag).into_owned()
    } else {
        "*".into()
    }
}

/// Whether this is a `LOGIN`, whatever it has.
pub(crate) fn is_login(command: &[u8]) -> bool {
    let verb = command.split(|b| *b == b' ').nth(1).unwrap_or_default();
    verb.eq_ignore_ascii_case(b"LOGIN")
}

/// Reads `command` as an `APPEND` whose message comes next.
pub(crate) fn append(command: &[u8]) -> Option<AppendTo> {
    let verb = command.split(|b| *b == b' ').nth(1)?;
    if !verb.eq_ignore_ascii_case(b"APPEND") {
        return None;
    }
    let tag = tag(command);
    let at = command.iter().position(|b| *b == b' ')? + 1;
    let mut whole = plain(&command[at..]).ok()?;
    // With a message in place of the one to come, it's whole.
    whole.extend_from_slice(b"{1}\r\nx");
    let body = decode(&whole).ok()?;
    match read(&body).ok()? {
        CommandBody::Append {
            mailbox,
            flags: given,
            date,
            ..
        } => Some(AppendTo {
            tag,
            name: name(mailbox),
            flags: flags(given).ok(),
            received: date.map(|d| Time(d.as_ref().timestamp_millis())),
        }),
        _ => None,
    }
}

/// `rest` as `imap-codec` takes it: what's in quotes and isn't ASCII becomes a literal.
fn plain(rest: &[u8]) -> Result<SecretVec, Wrong> {
    let mut all = SecretVec::with_capacity(rest.len() + 64);
    if rest.is_ascii() {
        all.extend_from_slice(rest);
        return Ok(all);
    }
    let mut cursor = Cursor::new(rest);
    while let Some(next) = cursor.peek() {
        if next == b'"' || next == b'{' {
            let text = cursor.string()?;
            let _ = write!(all, "{{{}}}\r\n", text.len());
            all.extend_from_slice(&text);
        } else {
            all.extend_from_slice(&[next]);
            cursor.skip();
        }
    }
    Ok(all)
}

/// A command for `imap-codec`, with a tag and an end.
fn decode(command: &[u8]) -> Result<SecretVec, Wrong> {
    let mut whole = SecretVec::with_capacity(command.len() + 4);
    whole.extend_from_slice(b"a ");
    whole.extend_from_slice(&plain(command)?);
    whole.extend_from_slice(b"\r\n");
    Ok(whole)
}

fn read(whole: &[u8]) -> Result<CommandBody<'_>, Wrong> {
    match CommandCodec::default().decode(whole) {
        Ok(([], command)) => Ok(command.body),
        _ => Err(Wrong::Syntax),
    }
}

fn name(mailbox: Mailbox<'_>) -> RawName {
    match mailbox {
        Mailbox::Inbox => b"INBOX".to_vec(),
        Mailbox::Other(other) => other.inner().as_ref().to_vec(),
    }
}

/// `\Recent` isn't the client's to set, and is passed over.
fn flags(given: Vec<Flag<'_>>) -> Result<Flags, Wrong> {
    if given.len() > MAX_FLAGS {
        return Err(Wrong::TooMuch);
    }
    let mut flags = Flags::default();
    for flag in given {
        let keyword = match &flag {
            Flag::Seen => Keyword::SEEN,
            Flag::Answered => Keyword::ANSWERED,
            Flag::Flagged => Keyword::FLAGGED,
            Flag::Draft => Keyword::DRAFT,
            Flag::Deleted => {
                flags.deleted = true;
                continue;
            }
            Flag::Extension(_) if flag.to_string().eq_ignore_ascii_case("\\Recent") => continue,
            Flag::Extension(_) => return Err(Wrong::Flag),
            Flag::Keyword(atom) => atom.as_ref(),
        };
        flags
            .keywords
            .push(keyword.parse().map_err(|_| Wrong::Flag)?);
    }
    Ok(flags)
}

fn set(given: &SequenceSet) -> Set {
    let number = |n: &SeqOrUid| match n {
        SeqOrUid::Value(n) => n.get(),
        SeqOrUid::Asterisk => 0,
    };
    let ranges = given.0.as_ref().iter().map(|s| match s {
        Sequence::Single(n) => (number(n), number(n)),
        Sequence::Range(a, b) => (number(a), number(b)),
    });
    Set::Ranges(ranges.collect())
}

/// Reads a command, without the line end that ends it.
pub(crate) fn parse(command: &[u8]) -> Result<Command, Wrong> {
    let mut cursor = Cursor::new(command);
    cursor.until_space();
    cursor.space()?;
    let start = cursor.at();
    let mut verb = cursor.until_space().to_ascii_uppercase();
    let uid = verb == b"UID";
    if uid {
        cursor.space()?;
        verb = cursor.until_space().to_ascii_uppercase();
    }
    let command = match (verb.as_slice(), uid) {
        (b"LOGIN", false) => return Ok(Command::Login),
        (b"AUTHENTICATE", false) => {
            let (mechanism, response) = cursor.authenticate()?;
            Command::Authenticate(mechanism, response)
        }
        (b"LIST", false) => Command::List(cursor.list()?),
        (b"LSUB", false) => Command::List(cursor.lsub()?),
        (b"STATUS", false) => {
            cursor.space()?;
            let name = cursor.astring()?;
            cursor.space()?;
            Command::Status(name, cursor.status_items()?)
        }
        (b"SEARCH", _) => Command::Search {
            uid,
            search: cursor.search()?,
        },
        (b"EXPUNGE", true) => {
            cursor.space()?;
            Command::Expunge(Some(cursor.set()?))
        }
        (b"FETCH" | b"STORE" | b"COPY" | b"MOVE", _) => {
            cursor.space()?;
            let set = cursor.set()?;
            // Any set will do: the real one is read.
            let mut whole = SecretVec::default();
            whole.extend_from_slice(&verb);
            whole.extend_from_slice(b" 1");
            whole.extend_from_slice(cursor.rest());
            return about_messages(uid, set, read(&decode(&whole)?)?);
        }
        (_, true) => return Err(Wrong::Unknown),
        _ => return other(read(&decode(&command[start..])?).map_err(|e| known(&verb, e))?),
    };
    cursor.finish()?;
    Ok(command)
}

/// Tells a command nobody knows from one that's written wrong.
fn known(verb: &[u8], error: Wrong) -> Wrong {
    const KNOWN: [&[u8]; 20] = [
        b"APPEND",
        b"CAPABILITY",
        b"CHECK",
        b"CLOSE",
        b"CREATE",
        b"DELETE",
        b"ENABLE",
        b"EXAMINE",
        b"EXPUNGE",
        b"ID",
        b"IDLE",
        b"LOGOUT",
        b"NAMESPACE",
        b"NOOP",
        b"RENAME",
        b"SELECT",
        b"SUBSCRIBE",
        b"UNSELECT",
        b"UNSUBSCRIBE",
        b"UID",
    ];
    if KNOWN.contains(&verb) {
        error
    } else {
        Wrong::Unknown
    }
}

fn other(body: CommandBody<'_>) -> Result<Command, Wrong> {
    Ok(match body {
        CommandBody::Capability => Command::Capability,
        CommandBody::Noop => Command::Noop,
        CommandBody::Logout => Command::Logout,
        CommandBody::Id { .. } => Command::Id,
        CommandBody::Enable { capabilities } => {
            let named = |c: &CapabilityEnable<'_>| c.to_string().to_ascii_uppercase();
            Command::Enable(capabilities.as_ref().iter().map(named).collect())
        }
        CommandBody::Select {
            mailbox,
            parameters,
        } => select(mailbox, parameters, false),
        CommandBody::Examine {
            mailbox,
            parameters,
        } => select(mailbox, parameters, true),
        CommandBody::Create { mailbox } => Command::Create(name(mailbox)),
        CommandBody::Delete { mailbox } => Command::Delete(name(mailbox)),
        CommandBody::Rename { from, to } => Command::Rename(name(from), name(to)),
        CommandBody::Subscribe { mailbox } => Command::Subscribe(name(mailbox), true),
        CommandBody::Unsubscribe { mailbox } => Command::Subscribe(name(mailbox), false),
        CommandBody::Namespace => Command::Namespace,
        CommandBody::Idle => Command::Idle,
        CommandBody::Check => Command::Check,
        CommandBody::Close => Command::Close,
        CommandBody::Unselect => Command::Unselect,
        CommandBody::Expunge => Command::Expunge(None),
        // An `APPEND` whose message isn't a literal, and what isn't offered.
        CommandBody::Append { .. } => return Err(Wrong::Syntax),
        _ => return Err(Wrong::Unknown),
    })
}

fn select(mailbox: Mailbox<'_>, parameters: Vec<SelectParameter>, read_only: bool) -> Command {
    let (mut condstore, mut resync) = (false, None);
    for parameter in parameters {
        match parameter {
            SelectParameter::CondStore => condstore = true,
            SelectParameter::QResync {
                uid_validity,
                mod_sequence_value,
                known_uids,
                // Only a hint, for a server that forgets what was removed.
                seq_match_data: _,
            } => {
                resync = Some(Resync {
                    validity: uid_validity.get(),
                    since: mod_sequence_value.get(),
                    known: known_uids.as_ref().map(set),
                });
            }
        }
    }
    Command::Select {
        name: name(mailbox),
        read_only,
        condstore,
        resync,
    }
}

fn about_messages(uid: bool, set: Set, body: CommandBody<'_>) -> Result<Command, Wrong> {
    Ok(match body {
        CommandBody::Fetch {
            macro_or_item_names,
            modifiers,
            ..
        } => {
            let names = match &macro_or_item_names {
                MacroOrMessageDataItemNames::Macro(Macro::All) => Macro::All.expand(),
                MacroOrMessageDataItemNames::Macro(Macro::Full) => Macro::Full.expand(),
                MacroOrMessageDataItemNames::Macro(_) => Macro::Fast.expand(),
                MacroOrMessageDataItemNames::MessageDataItemNames(names) => names.clone(),
            };
            if names.len() > MAX_ITEMS {
                return Err(Wrong::TooMuch);
            }
            let mut items: Vec<Item> = Vec::with_capacity(names.len());
            for name in &names {
                let item = item(name);
                // Asked for twice, given once.
                if !items.contains(&item) {
                    items.push(item);
                }
            }
            let (mut changed_since, mut vanished) = (None, false);
            for modifier in modifiers {
                match modifier {
                    FetchModifier::ChangedSince(commit) => changed_since = Some(commit.get()),
                    FetchModifier::Vanished => vanished = true,
                }
            }
            Command::Fetch(Fetch {
                uid,
                set,
                items,
                changed_since,
                vanished,
            })
        }
        CommandBody::Store {
            kind,
            response,
            flags: given,
            modifiers,
            ..
        } => {
            let since = modifiers.last().map(|m| match m {
                StoreModifier::UnchangedSince(commit) => Commit(*commit),
            });
            Command::Store {
                uid,
                set,
                kind: match kind {
                    StoreType::Replace => StoreKind::Replace,
                    StoreType::Add => StoreKind::Add,
                    StoreType::Remove => StoreKind::Remove,
                },
                silent: response == StoreResponse::Silent,
                flags: flags(given)?,
                unchanged_since: since,
            }
        }
        CommandBody::Copy { mailbox, .. } => Command::Copy {
            uid,
            set,
            to: name(mailbox),
            take_out: false,
        },
        CommandBody::Move { mailbox, .. } => Command::Copy {
            uid,
            set,
            to: name(mailbox),
            take_out: true,
        },
        _ => return Err(Wrong::Syntax),
    })
}

fn number(part: &[NonZeroU32]) -> String {
    let numbers: Vec<_> = part.iter().map(ToString::to_string).collect();
    numbers.join(".")
}

fn item(name: &Name<'_>) -> Item {
    let old = |label: &str, what, peek| {
        Item::Section(Piece {
            label: label.into(),
            part: String::new(),
            what,
            range: None,
            decoded: false,
            peek,
        })
    };
    match name {
        Name::Uid => Item::Uid,
        Name::Flags => Item::Flags,
        Name::InternalDate => Item::InternalDate,
        Name::Rfc822Size => Item::Size,
        Name::ModSeq => Item::ModSeq,
        Name::Envelope => Item::Envelope,
        Name::Body => Item::Structure { extended: false },
        Name::BodyStructure => Item::Structure { extended: true },
        Name::Rfc822 => old("RFC822", What::All, false),
        Name::Rfc822Header => old("RFC822.HEADER", What::Header, true),
        Name::Rfc822Text => old("RFC822.TEXT", What::Text, false),
        Name::BodyExt {
            section,
            partial,
            peek,
        } => {
            let (part, label, what) = section_of(section.as_ref());
            Item::Section(Piece {
                label: labelled("BODY", &label, *partial),
                part,
                what,
                range: partial.map(range),
                decoded: false,
                peek: *peek,
            })
        }
        Name::Binary {
            section,
            partial,
            peek,
        } => {
            let part = number(section);
            Item::Section(Piece {
                label: labelled("BINARY", &part, *partial),
                part,
                what: What::All,
                range: partial.map(range),
                decoded: true,
                peek: *peek,
            })
        }
        Name::BinarySize { section } => {
            let part = number(section);
            Item::BinarySize(Piece {
                label: labelled("BINARY.SIZE", &part, None),
                part,
                what: What::All,
                range: None,
                decoded: true,
                peek: true,
            })
        }
    }
}

fn range((start, len): (u32, NonZeroU32)) -> ByteRange {
    ByteRange {
        start: start.into(),
        len: len.get().into(),
    }
}

fn labelled(what: &str, section: &str, partial: Option<(u32, NonZeroU32)>) -> String {
    let origin = partial.map_or_else(String::new, |(start, _)| format!("<{start}>"));
    format!("{what}[{section}]{origin}")
}

/// The part, what the answer calls the section, and what it is.
fn section_of(section: Option<&Section<'_>>) -> (String, String, What) {
    let part = |part: Option<&Part>| part.map_or_else(String::new, |p| number(p.0.as_ref()));
    let named = |part: String, name: &str, what| {
        let dot = if part.is_empty() { "" } else { "." };
        let label = format!("{part}{dot}{name}");
        (part, label, what)
    };
    let fields = |names: &Vec1<AString<'_>>, name: &str| {
        let mut label = format!("{name} (");
        let mut all = HashSet::new();
        for field in names.as_ref() {
            let field = field.as_ref();
            // A name that couldn't be one matches nothing, and isn't repeated.
            if all.insert(field.to_ascii_lowercase()) && !field.is_empty() {
                let text = String::from_utf8_lossy(field);
                let text = text.replace(|c: char| !c.is_ascii_graphic(), "?");
                let text = text.replace(['"', '\\'], "?");
                let space = if label.ends_with('(') { "" } else { " " };
                let quote = if text.contains(['(', ')', '{', '%', '*', ']']) {
                    "\""
                } else {
                    ""
                };
                let _ = write!(label, "{space}{quote}{text}{quote}");
            }
        }
        label.push(')');
        (label, all)
    };
    match section {
        None => (String::new(), String::new(), What::All),
        Some(Section::Part(p)) => {
            let part = part(Some(p));
            (part.clone(), part, What::All)
        }
        Some(Section::Header(p)) => named(part(p.as_ref()), "HEADER", What::Header),
        Some(Section::Text(p)) => named(part(p.as_ref()), "TEXT", What::Text),
        Some(Section::Mime(p)) => named(part(Some(p)), "MIME", What::Mime),
        Some(Section::HeaderFields(p, names)) => {
            let (label, names) = fields(names, "HEADER.FIELDS");
            named(part(p.as_ref()), &label, What::Fields(names, true))
        }
        Some(Section::HeaderFieldsNot(p, names)) => {
            let (label, names) = fields(names, "HEADER.FIELDS.NOT");
            named(part(p.as_ref()), &label, What::Fields(names, false))
        }
    }
}
