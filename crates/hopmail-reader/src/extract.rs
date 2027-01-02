//! Writes what a volume holds as plain files.
//!
//! ```text
//! <account>/account.json                     its id, name and addresses, and its mailboxes
//! <account>/mail/<mailbox>/<uid>.eml         a message, the exact bytes
//! <account>/mail/<mailbox>/messages.json     when each was received, its keywords, and the rest
//! <account>/no-mailbox/                      messages in none, the same way
//! <account>/calendars/<id>.ics, contacts/<id>.vcf
//! <account>/uploads/<id>.bin                 what no message needs
//! <account>/unnamed/<id>.eml, <id>.bin       what no journal names (JRN.10), or names as another
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::key::{Key, unlock};
use crate::records::Message;
use crate::report::Report;
use crate::volume::{Account, Files, Object, Sink, walk};
use crate::{Error, Id, SERVER};

/// What was written.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Written {
    /// Accounts with a directory.
    pub accounts: u64,
    /// Messages, each counted once however many mailboxes it's in.
    pub messages: u64,
    /// Calendar objects and contacts.
    pub resources: u64,
    /// Uploads, and anything else that no message needs.
    pub uploads: u64,
    /// Objects no journal names.
    pub unnamed: u64,
}

/// Writes everything in the volume to `out`, which has to be empty or not there yet, and outside
/// the volume. The report says what couldn't be read, also where writing fails partway and ends it:
/// see [`Error::Stopped`].
pub fn extract(volume: &Path, key: &Key, out: &Path) -> Result<(Report, Written), Error> {
    let files = Files::open(volume)?;
    let mut report = Report::default();
    let Some(keys) = unlock(&files, key, &mut report) else {
        return Err(Error::Locked(report));
    };
    // From here on only the resolved path is used: what's checked is what's written to.
    let out = resolve(out).map_err(Error::Output)?;
    if inside(&out, volume)? {
        return Err(Error::Inside);
    }
    make_dir(&out).map_err(Error::Output)?;
    // And again, now that it's there.
    if inside(&out.canonicalize().map_err(Error::Output)?, volume)? {
        return Err(Error::Inside);
    }
    if std::fs::read_dir(&out)
        .map_err(Error::Output)?
        .next()
        .is_some()
    {
        return Err(Error::NotEmpty);
    }
    let mut writer = Writer {
        out,
        accounts: Names::default(),
        now: None,
        written: Written::default(),
    };
    let walked = walk(&files, &keys, &mut report, &mut writer);
    let written = writer.written;
    match walked {
        Ok(()) => Ok((report, written)),
        Err(why) => Err(Error::Stopped {
            report,
            written,
            why,
        }),
    }
}

/// Where a path leads, though its end may not be there yet: no link and no `..` is left in it.
fn resolve(path: &Path) -> io::Result<PathBuf> {
    let mut at = PathBuf::new();
    for component in std::path::absolute(path)?.components() {
        if component == Component::ParentDir {
            at.pop();
            continue;
        }
        at.push(component);
        match at.canonicalize() {
            Ok(there) => at = there,
            // Not there, unless it's a link that leads nowhere.
            Err(e) if e.kind() == ErrorKind::NotFound && !at.is_symlink() => {}
            Err(e) => return Err(e),
        }
    }
    Ok(at)
}

/// Whether a resolved path is in the volume, by whatever name or mount it gets there.
fn inside(out: &Path, volume: &Path) -> Result<bool, Error> {
    let volume = volume.metadata().map_err(Error::Volume)?;
    let volume = (volume.dev(), volume.ino());
    let mut above = out.ancestors().filter_map(|dir| dir.metadata().ok());
    Ok(above.any(|dir| (dir.dev(), dir.ino()) == volume))
}

/// Mail is private: nobody else on this machine may read what's written.
fn make_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path);
    file?.write_all(bytes)
}

fn write_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    write(path, &serde_json::to_vec_pretty(value)?)
}

/// Names already given in one directory, as a filesystem that ignores case sees them.
#[derive(Default)]
struct Names(BTreeSet<String>);

impl Names {
    /// A file name for `wanted`, which may be anything, with the id added if it's taken. That may be
    /// taken too, since a name can be chosen to look like one of these: then a number is added.
    fn give(&mut self, wanted: &str, id: &Id) -> String {
        let plain = safe(wanted);
        let mut name = plain.clone();
        let mut more = 1_u64;
        // By way of upper case, as some letters only meet there.
        while !self.0.insert(name.to_uppercase().to_lowercase()) {
            name = format!("{plain}-{}", hex::encode(id));
            if more > 1 {
                name = format!("{name}-{more}");
            }
            more += 1;
        }
        name
    }
}

/// Someone else may have chosen this name: it's one path component, and shows as what it is.
fn safe(wanted: &str) -> String {
    let hidden = |c| matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    let plain = |c: char| {
        let taken = matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|');
        if c.is_control() || hidden(c) || taken {
            '_'
        } else {
            c
        }
    };
    let mut name = String::new();
    for c in wanted.trim().chars().map(plain) {
        if name.len() + c.len_utf8() > 120 {
            break;
        }
        name.push(c);
    }
    // No hidden files, no `.` and no `..`.
    if name.is_empty() || name.starts_with('.') {
        name.insert(0, '_');
    }
    name
}

#[derive(Serialize)]
struct AccountFile {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    addresses: Vec<String>,
    mailboxes: Vec<MailboxEntry>,
}

#[derive(Serialize)]
struct MailboxEntry {
    id: String,
    name: String,
    /// Its directory in `mail/`.
    directory: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subscribed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sort_order: Option<u64>,
    uid_validity: u64,
}

#[derive(Serialize)]
struct MessageEntry {
    file: String,
    id: String,
    thread: String,
    received: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    uid: Option<u64>,
    keywords: Vec<String>,
    /// Marked `\Deleted` in this mailbox.
    deleted: bool,
    size: u64,
}

fn role(number: u64) -> &'static str {
    match number {
        1 => "inbox",
        2 => "archive",
        3 => "drafts",
        4 => "junk",
        5 => "sent",
        6 => "trash",
        _ => "unknown",
    }
}

/// In the form of RFC 3339, or as it is where that has no form for it.
fn when(time: i64) -> String {
    let nanos = i128::from(time) * 1_000_000;
    let at = OffsetDateTime::from_unix_timestamp_nanos(nanos);
    let said = at.ok().and_then(|at| at.format(&Rfc3339).ok());
    said.unwrap_or_else(|| time.to_string())
}

/// One directory of messages.
struct Folder {
    dir: PathBuf,
    names: Names,
    entries: Vec<MessageEntry>,
}

impl Folder {
    fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            names: Names::default(),
            entries: Vec::new(),
        }
    }

    fn add(
        &mut self,
        message: &Message,
        place: Option<(u64, bool)>,
        body: &[u8],
    ) -> io::Result<()> {
        let id = hex::encode(message.id);
        let wanted = place.map_or_else(|| id.clone(), |(uid, _)| uid.to_string());
        let file = format!("{}.eml", self.names.give(&wanted, &message.id));
        write(&self.dir.join(&file), body)?;
        self.entries.push(MessageEntry {
            file,
            id,
            thread: hex::encode(message.thread),
            received: when(message.received),
            uid: place.map(|(uid, _)| uid),
            keywords: message.keywords.clone(),
            deleted: place.is_some_and(|(_, deleted)| deleted),
            size: message.size,
        });
        Ok(())
    }

    fn end(mut self) -> io::Result<()> {
        self.entries.sort_by_key(|e| (e.uid, e.id.clone()));
        write_json(&self.dir.join("messages.json"), &self.entries)
    }
}

/// The account that's being written.
struct Current {
    dir: PathBuf,
    mailboxes: BTreeMap<Id, Folder>,
    none: Option<Folder>,
}

struct Writer {
    out: PathBuf,
    accounts: Names,
    now: Option<Current>,
    written: Written,
}

impl Sink for Writer {
    type Error = io::Error;

    fn account(&mut self, account: &Account) -> io::Result<()> {
        let id = hex::encode(account.id);
        let name = account.info.as_ref().map(|info| info.name.clone());
        let wanted = match &name {
            Some(name) => name,
            None if account.id == SERVER => "server",
            None => &id,
        };
        let dir = self.out.join(self.accounts.give(wanted, &account.id));
        let mut mailboxes = BTreeMap::new();
        let mut entries = Vec::new();
        let mut names = Names::default();
        for (id, mailbox) in &account.mailboxes {
            let directory = names.give(&mailbox.name, id);
            let folder = Folder::new(dir.join("mail").join(&directory));
            make_dir(&folder.dir)?;
            mailboxes.insert(*id, folder);
            entries.push(MailboxEntry {
                id: hex::encode(id),
                name: mailbox.name.clone(),
                directory,
                parent: mailbox.parent.map(hex::encode),
                role: mailbox.role.map(role),
                subscribed: mailbox.subscribed,
                sort_order: mailbox.sort_order,
                uid_validity: mailbox.uid_validity,
            });
        }
        // The server's own account is nobody's: it only gets a directory if it has an object.
        if account.id != SERVER {
            make_dir(&dir)?;
            let addresses = account.info.as_ref().map(|info| info.addresses.clone());
            let file = AccountFile {
                id,
                name,
                addresses: addresses.unwrap_or_default(),
                mailboxes: entries,
            };
            write_json(&dir.join("account.json"), &file)?;
            self.written.accounts += 1;
        }
        self.now = Some(Current {
            dir,
            mailboxes,
            none: None,
        });
        Ok(())
    }

    fn object(&mut self, account: &Account, object: &Object) -> io::Result<()> {
        let Some(now) = &mut self.now else {
            return Ok(());
        };
        let body = object.opened.body.as_slice();
        let messages = account.messages.get(&object.id).filter(|_| object.named);
        let mut written = false;
        for message in messages.into_iter().flatten() {
            // One record could be of another commitment than the file is.
            if message.commitment != object.opened.commitment {
                continue;
            }
            written = true;
            self.written.messages += 1;
            let mut placed = false;
            for (mailbox, uid, deleted) in &message.places {
                if let Some(folder) = now.mailboxes.get_mut(mailbox) {
                    folder.add(message, Some((*uid, *deleted)), body)?;
                    placed = true;
                }
            }
            if !placed {
                let folder = match &mut now.none {
                    Some(folder) => folder,
                    none => {
                        let folder = Folder::new(now.dir.join("no-mailbox"));
                        make_dir(&folder.dir)?;
                        none.insert(folder)
                    }
                };
                folder.add(message, None, body)?;
            }
        }
        if written {
            return Ok(());
        }
        let (dir, end, count) = match (object.opened.meta.kind, object.named) {
            (2, _) => ("calendars", "ics", &mut self.written.resources),
            (3, _) => ("contacts", "vcf", &mut self.written.resources),
            (_, true) => ("uploads", "bin", &mut self.written.uploads),
            (1, false) => ("unnamed", "eml", &mut self.written.unnamed),
            (_, false) => ("unnamed", "bin", &mut self.written.unnamed),
        };
        *count += 1;
        let dir = now.dir.join(dir);
        make_dir(&dir)?;
        write(&dir.join(format!("{}.{end}", hex::encode(object.id))), body)
    }

    fn end(&mut self, _: &Account) -> io::Result<()> {
        let Some(now) = self.now.take() else {
            return Ok(());
        };
        let folders = now.mailboxes.into_values().chain(now.none);
        folders.into_iter().try_for_each(Folder::end)
    }
}

#[cfg(test)]
mod tests {
    use super::{Names, safe, when};

    #[test]
    fn a_name_is_one_component_whatever_it_says() {
        for (wanted, name) in [
            ("Inbox", "Inbox"),
            ("../../etc/passwd", "_.._.._etc_passwd"),
            ("..", "_.."),
            ("", "_"),
            ("a\0b\u{202e}c", "a_b_c"),
            ("Büro / Post", "Büro _ Post"),
        ] {
            assert_eq!(safe(wanted), name);
        }
        assert!(safe(&"é".repeat(300)).len() <= 120);
    }

    #[test]
    fn two_names_that_differ_in_case_stay_apart() {
        let mut names = Names::default();
        assert_eq!(names.give("Work", &[1; 16]), "Work");
        assert_eq!(
            names.give("work", &[2; 16]),
            format!("work-{}", "02".repeat(16))
        );
    }

    #[test]
    fn a_name_that_looks_like_a_given_one_is_not_given_twice() {
        let mut names = Names::default();
        let id = [3; 16];
        let taken = format!("X-{}", hex::encode(id));
        for wanted in ["X", &taken, &format!("{taken}-2")] {
            assert_eq!(names.give(wanted, &[1; 16]), wanted);
        }
        assert_eq!(names.give("X", &id), format!("{taken}-3"));
        // Both are an S in upper case.
        assert_eq!(names.give("s", &id), "s");
        assert_ne!(names.give("\u{17f}", &id), "\u{17f}");
    }

    #[test]
    fn times_are_said_in_utc() {
        assert_eq!(when(0), "1970-01-01T00:00:00Z");
        assert_eq!(when(1_798_761_600_123), "2027-01-01T00:00:00.123Z");
        assert_eq!(when(i64::MAX), i64::MAX.to_string());
    }
}
