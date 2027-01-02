//! How long things are kept.

use hopmail_model::Time;

const HOUR: i64 = 60 * 60 * 1000;
const DAY: i64 = 24 * HOUR;

/// An upload that nothing uses, and the answer to a write (FLO.9).
pub(crate) const UPLOAD: i64 = DAY;
/// See [`UPLOAD`].
pub(crate) const WRITE: i64 = DAY;
/// That a message was delivered (FLO.3). Longer than any edge keeps trying.
pub(crate) const DELIVERY: i64 = 30 * DAY;
/// What was removed (JRN.8).
pub(crate) const TOMBSTONE: i64 = 90 * DAY;
/// A file that something replaced (JRN.9).
pub(crate) const REPLACED: i64 = 7 * DAY;
/// Between two looks at all of this, and two records of where every account stands (JRN.11).
pub(crate) const ROUND: std::time::Duration = std::time::Duration::from_hours(1);

/// Whether `since` is `long` or more before `now`.
pub(crate) fn passed(since: Time, long: i64, now: Time) -> bool {
    now.0.saturating_sub(since.0) >= long
}
