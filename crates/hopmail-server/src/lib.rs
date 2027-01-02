//! hopmail-server: one binary, many small processes.
//!
//! See docs/architecture/processes.md. The supervisor starts a process for every role and hands it
//! its sockets; whatever reads hostile bytes holds nothing worth stealing.
//!
//! | Module | |
//! | --- | --- |
//! | [`config`] | The file, and everything wrong with it |
//! | [`supervisor`] | Starts the roles, restarts one that dies, stops them politely |
//! | [`process`] | What a process of each role does |
//! | [`channel`] | Between the two: small messages and sockets |
//! | [`wire`], [`store`], [`parsers`] | The store's contract and the parser's, between processes |
//! | [`sandbox`] | What each role may touch |
//! | [`front`], [`tls`] | Connections from outside |
//! | [`backend`] | Which store and which parser it all runs on |
//! | [`cli`], [`first_start`], [`admin`] | What a person does on the command line |

#[cfg(not(target_os = "linux"))]
compile_error!("hopmail-server needs Linux: its sandbox is Landlock and seccomp (ARC.14)");

pub mod admin;
pub mod backend;
pub mod channel;
pub mod cli;
pub mod config;
pub mod first_start;
pub mod front;
pub mod metrics;
pub mod parsers;
pub mod process;
pub mod role;
pub mod sandbox;
pub mod server;
pub mod store;
pub mod supervisor;
pub mod tls;
pub mod wire;
