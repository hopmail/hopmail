//! `SEARCH`: the contract's search, over what the client knows of the mailbox.

use std::collections::HashMap;
use std::ops::Range;

use hopmail_model::{Commit, Filter, Query, Uid, UidSet};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::grammar::{Give, Key, Search};
use crate::reply::{Done, Reply, Stop};
use crate::session::{PAGE, Signed};
use crate::view::{View, compact, number, take};

/// How many messages one query is about. Its answer names no more than that.
const SPAN: usize = 50_000;
/// Ranges inside a search. Each is looked at for every message.
const MAX_RANGES: usize = 2_000;

/// What's in both.
pub(crate) fn both(a: &[Range<usize>], b: &[Range<usize>]) -> Vec<Range<usize>> {
    let (mut a, mut b) = (a.iter().peekable(), b.iter().peekable());
    let mut out = Vec::new();
    while let (Some(x), Some(y)) = (a.peek(), b.peek()) {
        let both = x.start.max(y.start)..x.end.min(y.end);
        if !both.is_empty() {
            out.push(both);
        }
        if x.end < y.end {
            a.next();
        } else {
            b.next();
        }
    }
    out
}

/// Turns keys into the contract's filter.
struct Plan<'a> {
    view: &'a View,
    saved: &'a [u32],
    /// How many more ranges there may be.
    room: usize,
}

impl Plan<'_> {
    fn filter(&mut self, key: Key) -> Result<Filter, Reply> {
        Ok(match key {
            Key::And(keys) => Filter::And(self.all(keys)?),
            Key::Or(pair) => Filter::Or(vec![self.filter(pair.0)?, self.filter(pair.1)?]),
            Key::Not(key) => Filter::Not(Box::new(self.filter(*key)?)),
            Key::Deleted => Filter::MarkedDeleted(self.view.mailbox),
            Key::Is(filter) => filter,
            Key::In(set, uid) => {
                let ranges = self.view.resolve(&set, uid, self.saved)?;
                self.room = self.room.checked_sub(ranges.len()).ok_or_else(|| {
                    Reply::no(
                        "LIMIT",
                        "Too many ranges inside other keys, search for fewer",
                    )
                })?;
                let uid = |at: usize| Uid::new(self.view.entries[at].uid).unwrap_or(Uid::FIRST);
                let ranges = ranges.into_iter().map(|r| (uid(r.start), uid(r.end - 1)));
                Filter::Uids(self.view.mailbox, UidSet(ranges.collect()))
            }
        })
    }

    fn all(&mut self, keys: Vec<Key>) -> Result<Vec<Filter>, Reply> {
        keys.into_iter().map(|key| self.filter(key)).collect()
    }
}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Signed<'_, S> {
    pub(crate) async fn search(&mut self, tag: &str, uid: bool, search: Search) -> Done {
        let save = search.give.is_some_and(|g| g.save);
        let done = self.search_for(tag, uid, search).await;
        if save && let Err(Stop::Reply(Reply { status: "NO", .. })) = &done {
            self.saved.clear();
        }
        done
    }

    async fn search_for(&mut self, tag: &str, uid: bool, search: Search) -> Done {
        if search.by_commit {
            self.use_condstore();
        }
        let view = self.view()?;
        let everything = std::iter::once(0..view.entries.len());
        let mut ranges: Vec<Range<usize>> = everything.collect();
        // Sets that must match in any case are looked at here: they may have any number of ranges.
        let keys = match search.key {
            Key::And(keys) => keys,
            key => vec![key],
        };
        let mut others = Vec::new();
        for key in keys {
            match key {
                Key::In(set, uid) => ranges = both(&ranges, &self.resolve(&set, uid)?),
                Key::Is(Filter::And(all)) if all.is_empty() => {}
                key => others.push(key),
            }
        }
        let mut plan = Plan {
            view,
            saved: &self.saved,
            room: MAX_RANGES,
        };
        let filter = Filter::And(plan.all(others)?);
        let (places, partial) = if filter == Filter::ALL {
            (take(&mut ranges, usize::MAX), false)
        } else {
            self.find_all(&filter, ranges).await?
        };
        self.put_found(tag, uid, search.give, search.by_commit, places)
            .await?;
        Ok(Reply::ok(if partial {
            // SEA.8.
            "Done, but some messages couldn't be searched yet"
        } else {
            "Done"
        }))
    }

    /// Those of these entries that match, in order.
    pub(crate) async fn find(
        &self,
        filter: &Filter,
        ranges: Vec<Range<usize>>,
    ) -> Done<Vec<usize>> {
        Ok(self.find_all(filter, ranges).await?.0)
    }

    /// The same, and whether some couldn't be searched yet.
    async fn find_all(
        &self,
        filter: &Filter,
        mut ranges: Vec<Range<usize>>,
    ) -> Done<(Vec<usize>, bool)> {
        let view = self.view()?;
        let (mut found, mut partial) = (Vec::new(), false);
        while let Some(start) = ranges.first().map(|r| r.start) {
            let span = std::iter::once(start..start.saturating_add(SPAN));
            let mut here = both(&ranges, &span.collect::<Vec<_>>());
            let here = take(&mut here, SPAN);
            ranges.retain(|r| r.end > start.saturating_add(SPAN));
            if let Some(first) = ranges.first_mut() {
                first.start = first.start.max(start.saturating_add(SPAN));
            }
            let ends = here.first().zip(here.last());
            let Some((first, last)) = ends else { break };
            let ends = [*first, *last].map(|at| Uid::new(view.entries[at].uid));
            let [Some(first), Some(last)] = ends else {
                break;
            };
            let within = Filter::Uids(view.mailbox, UidSet(vec![(first, last)]));
            let query = Query::new(Filter::And(vec![within, filter.clone()]));
            let answer = self.mail.query(&query).await?;
            partial |= answer.partial;
            let places: HashMap<_, _> = here.iter().map(|at| (view.entries[*at].id, *at)).collect();
            let from = found.len();
            found.extend(answer.messages.iter().filter_map(|id| places.get(id)));
            found[from..].sort_unstable();
        }
        Ok((found, partial))
    }

    async fn put_found(
        &mut self,
        tag: &str,
        uid: bool,
        give: Option<Give>,
        by_commit: bool,
        places: Vec<usize>,
    ) -> Done<()> {
        let entries = &self.view()?.entries;
        let name = |at: &usize| if uid { entries[*at].uid } else { number(*at) };
        let uids = |places: &[usize]| places.iter().map(|at| entries[*at].uid).collect();
        let ends = || {
            let mut ends = Vec::new();
            let give = give.unwrap_or_default();
            ends.extend(places.first().filter(|_| give.min));
            ends.extend(places.last().filter(|_| give.max));
            ends.dedup();
            ends
        };
        // What's left of the results when only the first or last one was asked for (RFC 9051
        // section 6.4.4.1).
        let only_ends = give.is_some_and(|g| (g.min || g.max) && !g.all && !g.count);
        let given = if only_ends { ends() } else { places.clone() };
        let saved = give.filter(|g| g.save).map(|_| uids(&given));
        let numbers: Vec<u32> = places.iter().map(name).collect();
        let highest = if by_commit && !given.is_empty() {
            Some(self.newest(&given).await?)
        } else {
            None
        };
        if let Some(saved) = saved {
            self.saved = saved;
        }
        if give.is_none() && !self.rev2 {
            self.conn.begin(format_args!("* SEARCH"));
            for number in &numbers {
                self.conn.put(format_args!(" {number}"));
                self.conn.flush_some().await?;
            }
            if let Some(commit) = highest {
                self.conn.put(format_args!(" (MODSEQ {commit})"));
            }
            self.conn.end(format_args!(""));
            return Ok(());
        }
        let all_by_default = Give {
            all: true,
            ..Give::default()
        };
        let give = give.unwrap_or(all_by_default);
        if !(give.min || give.max || give.all || give.count) {
            // Only saved.
            return Ok(());
        }
        let kind = if uid { " UID" } else { "" };
        self.conn
            .put(format_args!("* ESEARCH (TAG \"{tag}\"){kind}"));
        if let Some(first) = numbers.first().filter(|_| give.min) {
            self.conn.put(format_args!(" MIN {first}"));
        }
        if let Some(last) = numbers.last().filter(|_| give.max) {
            self.conn.put(format_args!(" MAX {last}"));
        }
        if give.count {
            self.conn.put(format_args!(" COUNT {}", numbers.len()));
        }
        if let Some(commit) = highest {
            self.conn.put(format_args!(" MODSEQ {commit}"));
        }
        if give.all && !numbers.is_empty() {
            let all = compact(numbers);
            self.conn.put(format_args!(" ALL {all}"));
        }
        self.conn.put(format_args!("\r\n"));
        Ok(())
    }

    /// The latest commit that changed any of these.
    async fn newest(&self, places: &[usize]) -> Done<Commit> {
        let mut newest = Commit(1);
        let mut rest = places;
        while !rest.is_empty() {
            let ids = self.ids(&rest[..rest.len().min(PAGE)])?;
            let messages = self.messages(&ids).await?;
            rest = &rest[messages.len().clamp(1, rest.len())..];
            let commits = messages.iter().flatten().map(|m| m.modified);
            newest = commits.fold(newest, Commit::max);
        }
        Ok(newest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_in_both_is_found_in_one_walk() {
        assert_eq!(both(&[0..5, 8..9], &[1..2, 4..10]), [1..2, 4..5, 8..9]);
        let (none, some): (Vec<Range<usize>>, _) = (Vec::new(), [0..3, 7..9]);
        assert_eq!(both(&none, &some), none);
        assert_eq!(both(&some, &[3..7, 9..10]), none);
    }
}
