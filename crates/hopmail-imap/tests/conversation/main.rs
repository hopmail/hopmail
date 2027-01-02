//! Scripted conversations with the IMAP front end, over in-memory pipes and against the in-memory
//! store.

#![allow(
    clippy::unwrap_used,
    reason = "a failed expectation is how a test reports"
)]

mod harness;

mod changing;
mod clients;
mod fetching;
mod limits;
mod mailboxes;
mod searching;
mod sign_in;
mod syncing;
