//! An account's mail: what's remembered of it, how it changes, and finding things in it. Nothing
//! here touches the disk or waits for anything.

mod changes;
mod draft;
mod record;
pub(crate) mod search;
mod state;

pub(crate) use draft::{Draft, New};
#[cfg(test)]
pub(crate) use record::PART;
pub(crate) use record::{Change, Loose, Seen, SeenKey, Upload, thread_keys};
pub(crate) use state::MailState;
