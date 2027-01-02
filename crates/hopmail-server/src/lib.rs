//! hopmail-server: one binary, many small processes.
//!
//! See docs/architecture/processes.md. The supervisor starts a process for every role and hands it
//! its sockets; whatever reads hostile bytes holds nothing worth stealing.
//!
//! | Module | |
//! | --- | --- |
//! | [`config`] | The file, and everything wrong with it |
//! | [`wire`], [`store`], [`parsers`] | The store's contract and the parser's, between processes |

#[cfg(not(target_os = "linux"))]
compile_error!("hopmail-server needs Linux: its sandbox is Landlock and seccomp (ARC.14)");

pub mod config;
pub mod metrics;
pub mod parsers;
pub mod role;
pub mod store;
pub mod tls;
pub mod wire;
