//! Works through custody: delivers each message when it's due, `concurrency` at a time, and
//! deletes it once every recipient has it.
//!
//! A deferral waits `retry_interval`, doubling with each attempt up to an hour. A permanent
//! refusal or an unopenable message waits an hour each time and keeps alerting. While downstream
//! can't be reached at all, one message asks every `retry_interval`, no attempt counts, and all
//! that wait for it go out once it answers. Nothing in custody
//! is ever dropped, except what `refused_max` has no room for, and then only once the fallback
//! mailbox has a notice of it. A mail server that takes no notice either is what's broken, not
//! the message, so everything stays.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hopmail_core::telemetry::kind;
use tokio::sync::watch;
use tracing::{Instrument as _, error, info, warn};

use crate::custody::{Custody, Entry, Millis, State, now_ms};
use crate::metrics::{DrainMetrics, inc};
use crate::process::{Handled, Patience, Processor};

const HOUR_MS: i64 = 3_600_000;

/// How long until the next attempt after `attempts` deferrals.
fn backoff(base: Duration, attempts: u32) -> i64 {
    let base = i64::try_from(base.as_millis()).unwrap_or(HOUR_MS);
    base.saturating_mul(1 << attempts.saturating_sub(1).min(20))
        .min(HOUR_MS)
}

/// When custody gives up on a message that only downstream won't have.
#[derive(Clone, Copy, Debug, Default)]
pub struct Limits {
    /// `drain.refused_max`, in bytes.
    pub refused_max: Option<u64>,
    /// `drain.deferred_max`; `None` without a fallback mailbox to send it to.
    pub deferred_max: Option<Duration>,
    /// `drain.deferred_limit`.
    pub deferred_limit: Duration,
    /// `drain.deferred_room`, in bytes.
    pub deferred_room: u64,
}

/// Past `deferred_room`, this many deferrals are enough.
const ENOUGH_DEFERRALS: u32 = 3;

/// What an attempt says about downstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Contact {
    Reached,
    Unreached,
    /// It never got as far as asking.
    Unknown,
}

/// Whether downstream can be reached, as far as the attempts have shown. On the monotonic clock: the
/// wall clock may step back, and this holds up all mail.
#[derive(Debug, Default)]
struct Reach {
    /// It can't, and this is when to ask again.
    away_until: Option<Instant>,
    /// When the attempt began that found it away.
    away_since: Option<Instant>,
    /// When it last answered.
    reached: Option<Instant>,
    /// The outages that are over, from when to when.
    outages: VecDeque<(Instant, Instant)>,
    /// The message that asks for all.
    asking: Option<String>,
}

/// How long an outage is remembered. Far longer than a message waits for its turn after one.
const REMEMBERED: Duration = Duration::from_hours(24);

impl Reach {
    /// Leaves in `picked` what may go now, and says when to look again if that isn't everything.
    fn gate<T>(
        &mut self,
        picked: &mut Vec<(String, T)>,
        now: Instant,
        retry: Duration,
    ) -> Option<Instant> {
        let until = self.away_until?;
        if now < until {
            picked.clear();
            return Some(until);
        }
        picked.truncate(1);
        let (id, _) = picked.first()?;
        // The next one if this one gets no answer in time either.
        self.asking = Some(id.clone());
        self.away_until = Some(now + retry);
        self.away_until
    }

    /// Takes in what an attempt that `began` then has shown by `now`. False if it found downstream
    /// away but another was answered since it began: that's no outage, only this message's bad luck.
    fn saw(
        &mut self,
        id: &str,
        contact: Contact,
        (began, now): (Instant, Instant),
        retry: Duration,
    ) -> bool {
        let asked = self.asking.take_if(|a| a == id).is_some();
        match contact {
            Contact::Reached => {
                self.reached = Some(now);
                if self.away_until.take().is_some() {
                    info!("downstream answers again");
                }
                if let Some(since) = self.away_since.take() {
                    self.outages
                        .retain(|(_, to)| now.saturating_duration_since(*to) < REMEMBERED);
                    self.outages.push_back((since, now));
                }
            }
            Contact::Unreached if self.reached.is_some_and(|r| began < r) => return false,
            Contact::Unreached => {
                self.away_until = Some(now + retry);
                self.away_since = Some(self.away_since.map_or(began, |s| s.min(began)));
            }
            // It was the turn of one that didn't ask, so the next one's is now.
            Contact::Unknown if asked && self.away_until.is_some() => self.away_until = Some(now),
            Contact::Unknown => {}
        }
        true
    }

    /// For how much of the `last` stretch of time before `now` downstream was away. An outage before
    /// this start of the drain isn't known.
    fn away(&self, last: Duration, now: Instant) -> Duration {
        let ago = |t: Instant| now.saturating_duration_since(t).min(last);
        self.outages
            .iter()
            .copied()
            .chain(self.away_since.map(|since| (since, now)))
            .map(|(from, to)| ago(from).saturating_sub(ago(to)))
            .sum()
    }
}

/// When `e` is due. At once if it only waits for downstream: [`Reach`] says when to ask. And if its
/// last attempt lies ahead, or its next one further off than any wait: the clock stepped back since.
fn due(e: &Entry, now: Millis) -> Millis {
    if e.unreached || e.last_attempt > now || e.next_attempt > now + HOUR_MS {
        0
    } else {
        e.next_attempt
    }
}

/// How long a message was kept waiting between two attempts, without the time downstream was `away`.
/// At most an hour, the longest wait, so no more than that counts of time the drain was off.
fn waited(last_attempt: Millis, now: Millis, away: Millis) -> Millis {
    now.saturating_sub(last_attempt)
        .saturating_sub(away)
        .clamp(0, HOUR_MS)
}

/// Runs until `shutdown`; attempts in hand finish first. An error if custody can't be written any
/// more: only opening it again, in a new process, helps.
pub async fn run(
    custody: Custody,
    proc: Arc<Processor>,
    concurrency: usize,
    retry: Duration,
    limits: Limits,
    metrics: DrainMetrics,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    // The messages in hand, and which of them are retries.
    let mut inflight: HashMap<String, bool> = HashMap::new();
    // Held from the look at `refused_max` until what came of it is recorded: two messages refused at
    // once would otherwise each see the other as what fills it.
    let refusing = Arc::new(tokio::sync::Mutex::new(()));
    // Not before, for attempts custody couldn't record, and for those that alone got no answer.
    let mut hold: HashMap<String, Instant> = HashMap::new();
    let mut unwritable = None;
    let mut tasks = tokio::task::JoinSet::new();
    let mut reach = Reach::default();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let c = custody.clone();
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || c.check_suspect()).await {
            unwritable = Some(e.to_string());
            break;
        }
        let c = custody.clone();
        let rows = match tokio::task::spawn_blocking(move || c.all()).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                metrics.error(kind::SPOOL_IO);
                error!(kind = kind::SPOOL_IO, error = %e, "reading custody failed");
                Vec::new()
            }
            Err(_) => Vec::new(),
        };
        metrics.observe_custody(&rows, now_ms());
        let now = now_ms();
        let clock = Instant::now();
        let mut wait = Duration::from_secs(30);
        let mut ready = Vec::new();
        for (id, e) in rows {
            if inflight.contains_key(&id) {
                continue;
            }
            let held = hold
                .get(&id)
                .map_or(Duration::ZERO, |h| h.saturating_duration_since(clock));
            let left =
                Duration::from_millis(u64::try_from(due(&e, now) - now).unwrap_or(0)).max(held);
            if !left.is_zero() {
                wait = wait.min(left);
                continue;
            }
            ready.push((id, e));
        }
        let mut picked = pick(ready, &inflight, concurrency);
        if let Some(until) = reach.gate(&mut picked, clock, retry) {
            wait = wait.min(until.saturating_duration_since(clock));
        }
        for (id, e) in picked {
            inflight.insert(id.clone(), retried(&e));
            let span = tracing::info_span!("deliver", msg = %id, attempt = e.attempts + 1);
            let (c, p, m) = (custody.clone(), Arc::clone(&proc), metrics.clone());
            let refusing = Arc::clone(&refusing);
            let began = Instant::now();
            let since = u64::try_from(now_ms().saturating_sub(e.last_attempt)).unwrap_or(0);
            let away = reach.away(Duration::from_millis(since), began);
            let away = Millis::try_from(away.as_millis()).unwrap_or(Millis::MAX);
            tasks.spawn(
                async move {
                    let recorded =
                        attempt(&c, &p, &m, &id, (e, away), (retry, limits), &refusing).await;
                    (id, began, recorded)
                }
                .instrument(span),
            );
        }
        let wait = wait.max(Duration::from_millis(50));
        tokio::select! {
            Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                if let Ok((id, began, (recorded, contact))) = done {
                    inflight.remove(&id);
                    let now = Instant::now();
                    let told = reach.saw(&id, contact, (began, now), retry);
                    if !recorded {
                        custody.suspect();
                    }
                    if recorded && told {
                        hold.remove(&id);
                    } else {
                        hold.insert(id, now + retry);
                    }
                }
            }
            () = custody.added() => {}
            () = tokio::time::sleep(wait) => {}
            _ = shutdown.changed() => {}
        }
    }
    if !tasks.is_empty() {
        info!(in_hand = tasks.len(), "finishing deliveries in hand");
    }
    while tasks.join_next().await.is_some() {}
    unwritable.map_or(Ok(()), |e| Err(format!("custody can't be written: {e}")))
}

/// Whether it was tried before, whatever came of it.
fn retried(e: &Entry) -> bool {
    e.attempts > 0 || e.state != State::Pending
}

/// Which of the `ready` messages to start, the longest due first. Shares the places between new mail
/// and retries: retries leave one free for what comes, and new mail leaves one while a retry is due.
/// With a `concurrency` of 1 the longest due goes, of either kind.
fn pick(
    ready: Vec<(String, Entry)>,
    inflight: &HashMap<String, bool>,
    concurrency: usize,
) -> Vec<(String, Entry)> {
    let due = |e: &Entry| e.next_attempt.max(e.received_at);
    let mut ready = ready;
    ready.sort_by_key(|(_, e)| due(e));
    let mut free = concurrency.saturating_sub(inflight.len());
    if concurrency == 1 {
        ready.truncate(free);
        return ready;
    }
    let (retries, fresh): (Vec<_>, Vec<_>) = ready.into_iter().partition(|(_, e)| retried(e));
    let retries_now = inflight.values().filter(|r| **r).count();
    let fresh_now = inflight.len() - retries_now;
    let fresh_max = concurrency - usize::from(!retries.is_empty() || retries_now > 0);
    let mut picked = Vec::new();
    for (kind, room) in [
        (fresh, fresh_max.saturating_sub(fresh_now)),
        (retries, (concurrency - 1).saturating_sub(retries_now)),
    ] {
        let n = room.min(free);
        picked.extend(kind.into_iter().take(n));
        free = concurrency.saturating_sub(inflight.len() + picked.len());
    }
    picked
}

/// Whether `e` and the other messages in custody that are `like` it take more than `max` bytes.
async fn no_room(
    custody: &Custody,
    id: &str,
    e: &Entry,
    max: u64,
    like: impl Fn(&Entry) -> bool,
) -> bool {
    let c = custody.clone();
    let Ok(Ok(rows)) = tokio::task::spawn_blocking(move || c.all()).await else {
        return false;
    };
    let others: u64 = rows
        .iter()
        .filter(|(i, o)| i != id && like(o))
        .map(|(_, o)| o.size)
        .sum();
    others.saturating_add(e.size) > max
}

/// One attempt: whether custody could record what came of it, and whether downstream was reached.
/// `away` is for how long it wasn't since the last one.
async fn attempt(
    custody: &Custody,
    proc: &Processor,
    metrics: &DrainMetrics,
    id: &str,
    (mut e, away): (Entry, Millis),
    (retry, limits): (Duration, Limits),
    refusing: &tokio::sync::Mutex<()>,
) -> (bool, Contact) {
    // Recorded first: a delivery that can't be recorded afterwards isn't repeated at every start.
    let started = now_ms();
    let last_attempt = e.last_attempt;
    let attempts_before = e.attempts;
    e.attempts += 1;
    e.next_attempt = started + backoff(retry, e.attempts);
    // If the process ends in this attempt, the message is to blame until shown otherwise.
    e.unreached = false;
    if !record(custody, id, &e).await {
        return (false, Contact::Unknown);
    }
    let limit = Millis::try_from(limits.deferred_limit.as_millis()).unwrap_or(Millis::MAX);
    let out = limits.deferred_max.is_some()
        && (e.deferrals > 0 && e.deferred_ms >= limit
            || e.deferrals >= ENOUGH_DEFERRALS
                && no_room(custody, id, &e, limits.deferred_room, |o| {
                    o.state == State::Pending && o.deferrals >= ENOUGH_DEFERRALS
                })
                .await);
    let patience = Patience {
        last_attempt,
        alone_ms: &e.alone_ms,
        max_ms: limits
            .deferred_max
            .map(|m| Millis::try_from(m.as_millis()).unwrap_or(Millis::MAX)),
        out,
    };
    let mut _refusing = None;
    let handled = match custody.read(id).await {
        Ok(sealed) => {
            let handled = proc.handle(custody, id, &sealed, &patience).await;
            if matches!(handled, Handled::Refused(_)) {
                _refusing = Some(refusing.lock().await);
            }
            if let (Handled::Refused(reply), Some(max)) = (&handled, limits.refused_max)
                && no_room(custody, id, &e, max, |o| o.state == State::Refused).await
                && proc.notice(&sealed, reply).await
            {
                metrics.error(kind::DELIVERY);
                error!(
                    kind = kind::DELIVERY,
                    size = e.size,
                    "deleted a message downstream refuses in every form: refused_max is reached, and the fallback mailbox has a notice of it"
                );
                inc(&metrics.messages, &[("result", "deleted")]);
                if let Err(err) = custody.remove(id).await {
                    metrics.error(kind::SPOOL_IO);
                    error!(kind = kind::SPOOL_IO, error = %err, "couldn't delete it from custody");
                    return (false, Contact::Reached);
                }
                return (true, Contact::Reached);
            }
            handled
        }
        Err(err) => {
            metrics.error(kind::SPOOL_IO);
            error!(kind = kind::SPOOL_IO, error = %err, "reading a message in custody failed");
            Handled::Retry {
                reply: crate::deliver::Reply {
                    code: 0,
                    enhanced: "4.3.0".into(),
                    text: "custody unreadable".into(),
                },
                alone: Vec::new(),
            }
        }
    };
    let now = now_ms();
    let (label, state, next) = match &handled {
        Handled::Delivered(_) => {
            inc(&metrics.messages, &[("result", "delivered")]);
            let removed = custody.remove(id).await;
            if let Err(err) = &removed {
                metrics.error(kind::SPOOL_IO);
                error!(kind = kind::SPOOL_IO, error = %err, "delivered but couldn't delete it from custody; recipients that have it are skipped next time");
            }
            if let Some(delay) = now.checked_sub(e.received_at) {
                #[allow(clippy::cast_precision_loss)]
                metrics.custody_seconds.observe(delay as f64 / 1000.0);
            }
            return (removed.is_ok(), Contact::Reached);
        }
        Handled::Retry { reply, .. } if reply.unreached() => {
            e.attempts = attempts_before;
            ("retry", State::Pending, now + backoff(retry, 1))
        }
        Handled::Retry { .. } => ("retry", State::Pending, now + backoff(retry, e.attempts)),
        Handled::Refused(_) => ("refused", State::Refused, now + HOUR_MS),
        Handled::Unopenable(_) => ("unopenable", State::Unopenable, now + HOUR_MS),
    };
    inc(&metrics.messages, &[("result", label)]);
    if let Handled::Retry { reply, alone } = &handled {
        if reply.code >= 400 {
            // From its first `4xx` on.
            if e.deferrals > 0 {
                e.deferred_ms += waited(last_attempt, now, away);
            }
            e.deferrals += 1;
        }
        for who in alone {
            *e.alone_ms.entry(who.clone()).or_default() += waited(last_attempt, now, away);
        }
    }
    let contact = match &handled {
        Handled::Retry { reply, .. } if reply.unreached() => Contact::Unreached,
        // Custody's own trouble.
        Handled::Retry { reply, .. } if reply.code == 0 && reply.enhanced == "4.3.0" => {
            Contact::Unknown
        }
        Handled::Unopenable(_) => Contact::Unknown,
        _ => Contact::Reached,
    };
    e.unreached = contact == Contact::Unreached;
    e.last_attempt = now;
    e.state = state;
    e.next_attempt = next;
    (record(custody, id, &e).await, contact)
}

/// Writes `e`. False if custody can't be written.
async fn record(custody: &Custody, id: &str, e: &Entry) -> bool {
    let (c, id, e) = (custody.clone(), id.to_owned(), e.clone());
    let recorded = matches!(
        tokio::task::spawn_blocking(move || c.update(&id, &e)).await,
        Ok(Ok(()))
    );
    if !recorded {
        warn!(
            kind = kind::SPOOL_IO,
            "couldn't record the attempt; it'll be retried"
        );
    }
    recorded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_asks_while_downstream_is_away() {
        const RETRY: Duration = Duration::from_secs(60);
        let ready = || ["a", "b", "c"].map(|id| (id.to_owned(), ())).to_vec();
        let names = |p: &[(String, ())]| p.iter().map(|(id, ())| id.clone()).collect::<String>();
        let start = Instant::now();
        let mut reach = Reach::default();
        let pick = |reach: &mut Reach, after: u64| {
            let mut picked = ready();
            let until = reach.gate(&mut picked, start + Duration::from_secs(after), RETRY);
            (names(&picked), until.map(|u| (u - start).as_secs()))
        };
        assert_eq!(pick(&mut reach, 0), ("abc".into(), None));
        reach.saw("a", Contact::Unreached, (start, start), RETRY);
        assert_eq!(pick(&mut reach, 59), (String::new(), Some(60)), "none yet");
        assert_eq!(pick(&mut reach, 60), ("a".into(), Some(120)), "one");
        assert_eq!(pick(&mut reach, 61), (String::new(), Some(120)));
        // Another's trouble of its own changes nothing; that of the one asking passes the turn on.
        let at = start + Duration::from_secs(62);
        reach.saw("b", Contact::Unknown, (at, at), RETRY);
        assert_eq!(pick(&mut reach, 62), (String::new(), Some(120)));
        reach.saw("a", Contact::Unknown, (at, at), RETRY);
        assert_eq!(pick(&mut reach, 62), ("a".into(), Some(122)));
        reach.saw("a", Contact::Reached, (at, at), RETRY);
        assert_eq!(pick(&mut reach, 63), ("abc".into(), None));
    }

    #[test]
    fn an_attempt_older_than_the_last_answer_shows_no_outage() {
        const RETRY: Duration = Duration::from_secs(60);
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut reach = Reach::default();
        assert!(reach.saw("b", Contact::Reached, (at(1), at(2)), RETRY));
        assert!(!reach.saw("a", Contact::Unreached, (at(0), at(120)), RETRY));
        let mut all = vec![("b".to_owned(), ()), ("c".to_owned(), ())];
        assert_eq!(reach.gate(&mut all, at(120), RETRY), None);
        assert_eq!(all.len(), 2, "nothing waits for it");
        assert_eq!(
            reach.away(Duration::from_secs(120), at(120)),
            Duration::ZERO
        );
        assert!(reach.saw("c", Contact::Unreached, (at(3), at(121)), RETRY));
        assert_eq!(reach.gate(&mut all, at(121), RETRY), Some(at(181)));
    }

    #[test]
    fn only_the_part_of_an_outage_since_the_last_attempt_is_taken_off() {
        const RETRY: Duration = Duration::from_secs(60);
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut reach = Reach::default();
        let away = |r: &Reach, last, now| r.away(Duration::from_secs(last), at(now)).as_secs();
        reach.saw("a", Contact::Unreached, (at(100), at(110)), RETRY);
        reach.saw("a", Contact::Unreached, (at(170), at(180)), RETRY);
        assert_eq!(away(&reach, 200, 200), 100, "it goes on");
        reach.saw("a", Contact::Reached, (at(240), at(250)), RETRY);
        assert_eq!(away(&reach, 300, 300), 150);
        assert_eq!(away(&reach, 100, 300), 50, "the last attempt was in it");
        assert_eq!(away(&reach, 50, 300), 0, "and after it");
        reach.saw("a", Contact::Unreached, (at(400), at(400)), RETRY);
        reach.saw("a", Contact::Reached, (at(420), at(420)), RETRY);
        assert_eq!(away(&reach, 500, 500), 170, "both");
        let days = 3 * 24 * 3600;
        reach.saw("a", Contact::Unreached, (at(days), at(days)), RETRY);
        reach.saw("a", Contact::Reached, (at(days), at(days + 1)), RETRY);
        assert_eq!(reach.outages.len(), 1, "old ones are forgotten");
    }

    #[test]
    fn a_message_is_due_after_its_wait_or_at_once_if_the_clock_stepped_back() {
        const NOW: Millis = 100 * HOUR_MS;
        let entry = |last_attempt, next_attempt| Entry {
            next_attempt,
            last_attempt,
            ..Entry::default()
        };
        assert_eq!(due(&entry(NOW, NOW + 5), NOW), NOW + 5);
        assert_eq!(due(&entry(NOW, NOW + HOUR_MS), NOW), NOW + HOUR_MS);
        assert_eq!(due(&entry(NOW + 1, NOW + 5), NOW), 0, "a second back");
        assert_eq!(
            due(&entry(0, NOW + HOUR_MS + 1), NOW),
            0,
            "cut off in an attempt"
        );
        let held = Entry {
            unreached: true,
            ..entry(NOW, NOW + 5)
        };
        assert_eq!(due(&held, NOW), 0, "downstream decides");
    }

    #[test]
    fn a_wait_counts_for_an_hour_at_most() {
        assert_eq!(waited(1_000, 61_000, 0), 60_000);
        assert_eq!(waited(0, 5 * HOUR_MS, 0), HOUR_MS, "the drain was off");
        assert_eq!(waited(61_000, 1_000, 0), 0, "the clock stepped back");
        assert_eq!(waited(1_000, 61_000, 45_000), 15_000, "an outage");
        assert_eq!(waited(0, 5 * HOUR_MS, 5 * HOUR_MS - 7), 7, "a long one");
    }

    #[test]
    fn places_are_shared() {
        // The number in the name is when it was due.
        let entry = |name: &str| {
            let due = name
                .trim_start_matches(char::is_alphabetic)
                .parse()
                .unwrap_or(0);
            Entry {
                attempts: u32::from(name.starts_with("retry")),
                received_at: due,
                next_attempt: due,
                ..Entry::default()
            }
        };
        let started = |ready: &[&str], inflight: &[(&str, bool)], c| -> Vec<String> {
            let ready = ready.iter().map(|n| ((*n).to_owned(), entry(n))).collect();
            let inflight = inflight
                .iter()
                .map(|(i, r)| ((*i).to_owned(), *r))
                .collect();
            pick(ready, &inflight, c)
                .into_iter()
                .map(|(id, _)| id)
                .collect()
        };
        let both = ["retry3", "retry1", "retry2", "new5", "new4", "new6"];
        assert_eq!(started(&both, &[], 2), ["new4", "retry1"]);
        assert_eq!(started(&both, &[], 4), ["new4", "new5", "new6", "retry1"]);
        assert_eq!(started(&both, &[("x", true)], 2), ["new4"]);
        assert_eq!(started(&both, &[("x", false)], 2), ["retry1"]);
        assert_eq!(started(&both[3..], &[], 2), ["new4", "new5"]);
        assert_eq!(started(&both[..3], &[], 2), ["retry1"], "one free");
        assert_eq!(started(&both, &[("x", true), ("y", false)], 2), [""; 0]);
        assert_eq!(started(&both, &[], 1), ["retry1"]);
        assert_eq!(started(&["retry9", "new4"], &[], 1), ["new4"]);
        assert_eq!(started(&both, &[("x", true)], 1), [""; 0]);
    }

    #[test]
    fn backoff_doubles_to_an_hour() {
        let base = Duration::from_secs(60);
        assert_eq!(backoff(base, 1), 60_000);
        assert_eq!(backoff(base, 2), 120_000);
        assert_eq!(backoff(base, 4), 480_000);
        assert_eq!(backoff(base, 30), HOUR_MS);
    }
}
