//! Listing, making, renaming and removing mailboxes.

use std::borrow::Cow;

use hopmail_model::{
    Contents, MailChange, Mailbox, MailboxId, MailboxName, MailboxUpdate, NewMailbox, OnRefusal,
    Role, State,
};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::grammar::{List, StatusItem};
use crate::names::{self, MAX_PATH, Paths, Pattern, Tree};
use crate::reply::{Done, Reply};
use crate::session::Signed;

/// The most levels made at once.
const MAX_LEVELS: usize = 64;
/// How many steps one `LIST` may take to match names: one for each character of a path, and each
/// place in a pattern where that could be. Ten thousand long paths with a few wildcards take a
/// tenth of it.
const MAX_STEPS: usize = 20_000_000;

fn special_use(role: Option<Role>) -> Option<&'static str> {
    Some(match role? {
        Role::Archive => "\\Archive",
        Role::Drafts => "\\Drafts",
        Role::Junk => "\\Junk",
        Role::Sent => "\\Sent",
        Role::Trash => "\\Trash",
        _ => return None,
    })
}

const NOT_A_NAME: &str = "That can't be a mailbox's name";

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Signed<'_, S> {
    /// Every mailbox, and the moment they're shown at.
    pub(crate) async fn tree(&self) -> Done<(Tree, State)> {
        let all = self.mail.mailboxes().await?;
        Ok((Tree::new(all.mailboxes), all.state))
    }

    pub(crate) fn path_of(&self, name: &[u8]) -> Done<String> {
        let path = names::read(name, self.rev2);
        Ok(path.ok_or_else(|| Reply::no("CANNOT", NOT_A_NAME))?)
    }

    /// The mailbox of this name.
    pub(crate) async fn named(&self, name: &[u8]) -> Done<(Mailbox, State)> {
        let path = self.path_of(name)?;
        let (tree, state) = self.tree().await?;
        let found = tree.find(&path).cloned();
        let missing = || Reply::no("NONEXISTENT", "There's no such mailbox");
        Ok((found.ok_or_else(missing)?, state))
    }

    /// The mailbox of this name, to put messages in.
    pub(crate) async fn target(&self, name: &[u8]) -> Done<Mailbox> {
        let path = self.path_of(name)?;
        let found = self.tree().await?.0.find(&path).cloned();
        let missing = || Reply::no("TRYCREATE", "There's no such mailbox");
        Ok(found.ok_or_else(missing)?)
    }

    fn written(&self, path: &str) -> String {
        names::quoted(&if self.rev2 {
            Cow::Borrowed(path)
        } else {
            Cow::Owned(names::to_utf7(path))
        })
    }

    pub(crate) async fn list(&mut self, list: &List) -> Done {
        if list.patterns == [b""] && !list.subscribed && !list.special_use {
            // Asks for the separator only.
            self.conn
                .put(format_args!("* LIST (\\Noselect) \"/\" \"\"\r\n"));
            return Ok(Reply::ok("Done"));
        }
        let read = |name: &[u8]| {
            if self.rev2 {
                return String::from_utf8_lossy(name).into_owned();
            }
            // Wildcards stand for themselves in both forms.
            let read = names::read(name, false);
            read.unwrap_or_else(|| String::from_utf8_lossy(name).into_owned())
        };
        let reference = read(&list.reference);
        let patterns = list.patterns.iter().map(|p| read(p));
        let patterns: Vec<_> = patterns.map(|p| Pattern::new(&reference, &p)).collect();

        let (tree, state) = self.tree().await?;
        let order = tree.in_order();
        // Whether something below each is subscribed to, found from the bottom up.
        let mut above = vec![false; order.len()];
        if list.recursive {
            let mut below: Vec<bool> = Vec::new();
            for (i, &(at, depth)) in order.iter().enumerate().rev() {
                below.resize(below.len().max(depth + 2), false);
                above[i] = std::mem::take(&mut below[depth + 1]);
                below[depth] |= above[i] || tree.get(at).subscribed;
            }
        }
        let mut paths = Paths::default();
        let mut steps = MAX_STEPS;
        for (i, &(at, depth)) in order.iter().enumerate() {
            let mailbox = tree.get(at);
            let Some(path) = paths.next(mailbox, depth) else {
                continue;
            };
            let role = special_use(mailbox.role);
            let itself =
                (!list.subscribed || mailbox.subscribed) && (!list.special_use || role.is_some());
            self.conn.worked(100).await;
            if !(itself || above[i]) || !self.matches(&patterns, path, &mut steps).await? {
                continue;
            }
            self.conn.worked(path.len()).await;
            let name = self.written(path);
            if list.lsub {
                // `%` stops at a level, but something below it is subscribed to.
                if !itself && !list.patterns[0].ends_with(b"%") {
                    continue;
                }
                let flags = if itself { "" } else { "\\Noselect" };
                self.conn
                    .put(format_args!("* LSUB ({flags}) \"/\" {name}\r\n"));
                self.conn.flush_some().await?;
                continue;
            }
            let children = above[i].then_some(" (\"CHILDINFO\" (\"SUBSCRIBED\"))");
            self.put_mailbox(
                &tree,
                mailbox,
                &name,
                list.say_subscribed,
                children.unwrap_or_default(),
            );
            if !list.status.is_empty() {
                self.put_status(mailbox, &name, &list.status, state);
            }
            self.conn.flush_some().await?;
        }
        Ok(Reply::ok("Done"))
    }

    /// Whether any of the patterns matches. `left` is how many steps the command may still take.
    async fn matches(&mut self, patterns: &[Pattern], path: &str, left: &mut usize) -> Done<bool> {
        for pattern in patterns {
            let mut places = pattern.start();
            for c in path.chars() {
                if places.is_empty() || pattern.is_sure(&places) {
                    break;
                }
                let steps = places.len() + 1;
                let Some(rest) = left.checked_sub(steps) else {
                    let why = "That takes too long, ask with simpler patterns";
                    return Err(Reply::no("LIMIT", why).into());
                };
                *left = rest;
                self.conn.worked(steps).await;
                places = pattern.step(&places, c);
            }
            if pattern.may_end(&places) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn put_mailbox(
        &mut self,
        tree: &Tree,
        mailbox: &Mailbox,
        name: &str,
        say_subscribed: bool,
        more: &str,
    ) {
        let children = if tree.has_children(mailbox.id) {
            "\\HasChildren"
        } else {
            "\\HasNoChildren"
        };
        let subscribed = if say_subscribed && mailbox.subscribed {
            " \\Subscribed"
        } else {
            ""
        };
        let (space, role) = match special_use(mailbox.role) {
            Some(role) => (" ", role),
            None => ("", ""),
        };
        self.conn.put(format_args!(
            "* LIST ({children}{subscribed}{space}{role}) \"/\" {name}{more}\r\n"
        ));
    }

    /// Says what a mailbox that was made or renamed is called, if that isn't what the client called
    /// it. It's done by then, so a store that can't say changes nothing.
    async fn put_new_name(&mut self, id: MailboxId, asked: &str) {
        if !self.rev2 {
            return;
        }
        let Ok((tree, _)) = self.tree().await else {
            return;
        };
        let Some((mailbox, path)) = tree.by_id(id).zip(tree.path(id)) else {
            return;
        };
        if path != asked {
            let more = format!(" (\"OLDNAME\" ({}))", self.written(asked));
            let name = self.written(&path);
            self.put_mailbox(&tree, mailbox, &name, true, &more);
        }
    }

    /// The `LIST` that rev2 has in the answer to `SELECT`.
    pub(crate) fn put_selected(&mut self, tree: &Tree, mailbox: &Mailbox) {
        if let Some(path) = tree.path(mailbox.id) {
            let name = self.written(&path);
            self.put_mailbox(tree, mailbox, &name, false, "");
        }
    }

    fn put_status(&mut self, mailbox: &Mailbox, name: &str, items: &[StatusItem], state: State) {
        let counts = &mailbox.counts;
        self.conn.put(format_args!("* STATUS {name} ("));
        for (i, item) in items.iter().enumerate() {
            let (word, number) = match item {
                StatusItem::Messages => ("MESSAGES", counts.messages),
                StatusItem::Recent => ("RECENT", 0),
                StatusItem::UidNext => ("UIDNEXT", mailbox.next_uid.get().into()),
                StatusItem::UidValidity => ("UIDVALIDITY", mailbox.uid_validity.0.get().into()),
                StatusItem::Unseen => ("UNSEEN", counts.unseen),
                StatusItem::Deleted => ("DELETED", counts.deleted),
                StatusItem::Size => ("SIZE", counts.size),
                StatusItem::HighestModSeq => ("HIGHESTMODSEQ", state.commit.0),
            };
            let space = if i == 0 { "" } else { " " };
            self.conn.put(format_args!("{space}{word} {number}"));
        }
        self.conn.put(format_args!(")\r\n"));
    }

    pub(crate) async fn status(&mut self, name: &[u8], items: &[StatusItem]) -> Done {
        let (mailbox, state) = self.named(name).await?;
        if items.contains(&StatusItem::HighestModSeq) {
            self.use_condstore();
        }
        // As the client wrote it, so that it knows which one this is.
        let path = self.path_of(name)?;
        let name = self.written(&path);
        self.put_status(&mailbox, &name, items, state);
        Ok(Reply::ok("Done"))
    }

    /// The changes that make the levels of `path` that aren't there but the last one, whose parent
    /// and name this gives.
    fn levels(tree: &Tree, path: &str) -> Done<(Vec<MailChange>, Option<MailboxId>, MailboxName)> {
        let cannot = |_| Reply::no("CANNOT", NOT_A_NAME);
        if path.len() > MAX_PATH || path.split('/').count() > MAX_LEVELS {
            return Err(Reply::no("LIMIT", "That name is too long").into());
        }
        let (above, rest) = tree.walk(path);
        let (upper, last) = rest.rsplit_once('/').unwrap_or(("", rest));
        if last.is_empty() {
            // All of it is there, or it's no name.
            let why = match above {
                Some(_) => Reply::no("ALREADYEXISTS", "There's a mailbox of that name"),
                None => Reply::no("CANNOT", NOT_A_NAME),
            };
            return Err(why.into());
        }
        let mut parent = above.map(|m| m.id);
        let mut changes = Vec::new();
        for name in upper.split('/').filter(|_| !upper.is_empty()) {
            let mut new = NewMailbox::new(name.parse().map_err(cannot)?);
            new.parent = parent;
            parent = Some(new.id);
            changes.push(MailChange::CreateMailbox(new));
        }
        Ok((changes, parent, last.parse().map_err(cannot)?))
    }

    pub(crate) async fn create(&mut self, name: &[u8]) -> Done {
        let (path, tree) = (self.path_of(name)?, self.tree().await?.0);
        // One at the end only says that there'll be mailboxes in it.
        let path = path.strip_suffix('/').unwrap_or(&path);
        let (mut changes, parent, name) = Self::levels(&tree, path)?;
        let mut new = NewMailbox::new(name);
        new.parent = parent;
        let id = new.id;
        changes.push(MailChange::CreateMailbox(new));
        self.make(changes).await?;
        self.put_new_name(id, path).await;
        Ok(Reply::ok("Made"))
    }

    /// Makes all of these changes or none.
    async fn make(&mut self, changes: Vec<MailChange>) -> Done<()> {
        let written = self.write(changes, OnRefusal::MakeNone).await?;
        let refused = written.answers.into_iter().filter_map(Result::err);
        // What the others were abandoned for says more.
        match refused.max_by_key(|r| *r != hopmail_model::Refusal::Abandoned) {
            Some(refusal) => Err(refusal.into()),
            None => Ok(()),
        }
    }

    pub(crate) async fn delete(&mut self, name: &[u8]) -> Done {
        let (mailbox, _) = self.named(name).await?;
        self.make(vec![MailChange::RemoveMailbox {
            mailbox: mailbox.id,
            contents: Contents::TakeOut,
            unchanged_since: None,
        }])
        .await?;
        Ok(Reply::ok("Removed"))
    }

    pub(crate) async fn rename(&mut self, from: &[u8], to: &[u8]) -> Done {
        let (mailbox, _) = self.named(from).await?;
        let (path, tree) = (self.path_of(to)?, self.tree().await?.0);
        let path = path.strip_suffix('/').unwrap_or(&path);
        let (mut changes, parent, name) = Self::levels(&tree, path)?;
        if mailbox.role == Some(Role::Inbox) {
            // Its messages move, and it stays (RFC 9051 section 6.3.6).
            let mut new = NewMailbox::new(name);
            new.parent = parent;
            let id = new.id;
            changes.push(MailChange::CreateMailbox(new));
            self.make(changes).await?;
            self.empty_into(mailbox.id, id).await?;
            return Ok(Reply::ok("Its messages were moved"));
        }
        let mut update = MailboxUpdate::new(mailbox.id);
        update.name = Some(name);
        update.parent = Some(parent);
        changes.push(MailChange::UpdateMailbox(update));
        self.make(changes).await?;
        self.put_new_name(mailbox.id, path).await;
        Ok(Reply::ok("Renamed"))
    }

    pub(crate) async fn subscribe(&mut self, name: &[u8], subscribed: bool) -> Done {
        let (mailbox, _) = self.named(name).await?;
        let mut update = MailboxUpdate::new(mailbox.id);
        update.subscribed = Some(subscribed);
        self.make(vec![MailChange::UpdateMailbox(update)]).await?;
        Ok(Reply::ok("Done"))
    }
}
