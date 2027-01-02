//! Scripted conversations with the IMAP front end, over in-memory pipes and against the in-memory
//! store.

mod harness;

mod changing;
mod clients;
mod fetching;
mod limits;
mod mailboxes;
mod searching;
mod sign_in;
mod syncing;
