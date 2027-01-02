//! What has changed since a state (ACC.5).

use std::collections::BTreeSet;

use hopmail_model::{Commit, Error, IdChanges, MailChanges, RemovedUid, Result, State, ThreadId};

use super::state::{MailState, View as _};

/// What became of a thing between two commits, from whether it was there at each.
fn sort_in<T>(changes: &mut IdChanges<T>, id: T, was: bool, is: bool) {
    match (was, is) {
        (false, true) => changes.created.push(id),
        (true, true) => changes.updated.push(id),
        (true, false) => changes.destroyed.push(id),
        // It came and went.
        (false, false) => {}
    }
}

impl MailState {
    /// See [`Mail::changes`](hopmail_model::Mail::changes).
    pub fn changes(&self, since: State, limit: Option<usize>) -> Result<MailChanges> {
        if since.incarnation != self.incarnation
            || since.commit > self.commit
            || since.commit < self.forgotten
        {
            return Err(Error::CannotCalculate);
        }
        let limit = limit.unwrap_or(usize::MAX);
        let fits = |c: &MailChanges| {
            c.mailboxes.len() <= limit
                && c.counts.len() <= limit
                && c.messages.len() <= limit
                && c.threads.len() <= limit
        };
        let all = self.between(since.commit, self.commit);
        if fits(&all) {
            return Ok(all);
        }
        // Of the commits that touched anything, as many as fit, and one at least.
        let after = since.commit.next();
        let touched = self.touched.range(after..).map(|(c, _)| *c);
        let removed = self.removals.range((after, 0)..).map(|((c, _), _)| *c);
        let commits: BTreeSet<_> = touched.chain(removed).collect();
        let commits: Vec<_> = commits.into_iter().collect();
        let Some(first) = commits.first() else {
            return Ok(all);
        };
        let mut page = self.between(since.commit, *first);
        let (mut low, mut high) = (0, commits.len());
        while high - low > 1 {
            let middle = usize::midpoint(low, high);
            let next = self.between(since.commit, commits[middle]);
            if fits(&next) {
                (page, low) = (next, middle);
            } else {
                high = middle;
            }
        }
        Ok(page)
    }

    /// Whether the thread had a message right after commit `at`.
    fn had(&self, thread: ThreadId, at: Commit) -> bool {
        let gone = self.gone_from.get(&thread).into_iter().flatten();
        self.thread(thread).iter().any(|l| l.made <= at)
            || gone
                .into_iter()
                .any(|(made, gone)| *made <= at && *gone > at)
    }

    fn between(&self, since: Commit, to: Commit) -> MailChanges {
        let mut changes = MailChanges {
            state: State {
                commit: to,
                ..self.now()
            },
            more: to < self.commit,
            mailboxes: IdChanges::default(),
            counts: Vec::new(),
            messages: IdChanges::default(),
            threads: IdChanges::default(),
            removed_uids: Vec::new(),
        };
        if since >= to {
            return changes;
        }
        let range = since.next()..=to;
        let (mut messages, mut mailboxes) = (BTreeSet::new(), BTreeSet::new());
        let (mut threads, mut counts) = (BTreeSet::new(), BTreeSet::new());
        for (_, touched) in self.touched.range(range.clone()) {
            messages.extend(&touched.messages);
            mailboxes.extend(&touched.mailboxes);
            counts.extend(&touched.counts);
        }
        let removals = (since.next(), 0)..=(to, u32::MAX);
        for ((commit, _), removal) in self.removals.range(removals) {
            for (id, _, thread) in &removal.messages {
                messages.insert(*id);
                threads.insert(*thread);
            }
            mailboxes.extend(removal.mailboxes.iter().map(|(id, ..)| *id));
            changes
                .removed_uids
                .extend(removal.uids.iter().map(|(mailbox, uid)| RemovedUid {
                    mailbox: *mailbox,
                    uid: *uid,
                    commit: *commit,
                }));
        }
        // The commits that made and removed a thing, whichever became of it.
        let there = |made: Option<Commit>, id: [u8; 16]| match (made, self.gone.get(&id)) {
            (Some(made), _) => (made <= since, made <= to),
            (None, Some(gone)) => {
                let at = |commit| gone.made <= commit && gone.removed > commit;
                (at(since), at(to))
            }
            (None, None) => (false, false),
        };
        for id in messages {
            let made = self.letter(id).map(|l| (l.made, l.message.thread));
            let gone = self.gone.get(&id.to_bytes());
            let gone = gone.and_then(|gone| Some((gone.made, gone.thread?)));
            if let Some((commit, thread)) = made.or(gone)
                && range.contains(&commit)
            {
                threads.insert(thread);
            }
            let (was, is) = there(made.map(|(commit, _)| commit), id.to_bytes());
            sort_in(&mut changes.messages, id, was, is);
        }
        for &id in &mailboxes {
            let made = self.folder(id).map(|f| f.made);
            let (was, is) = there(made, id.to_bytes());
            sort_in(&mut changes.mailboxes, id, was, is);
        }
        for id in threads {
            let (was, is) = (self.had(id, since), self.had(id, to));
            sort_in(&mut changes.threads, id, was, is);
        }
        counts.retain(|id| !mailboxes.contains(id) && self.mailbox(*id).is_some());
        changes.counts = counts.into_iter().collect();
        changes
    }
}
