//! hopmail-server: one binary, many small processes.
//!
//! See docs/architecture/processes.md. The supervisor starts every role and hands it its sockets;
//! whatever reads hostile bytes holds nothing worth stealing.

pub mod parsers;
pub mod store;
pub mod wire;
