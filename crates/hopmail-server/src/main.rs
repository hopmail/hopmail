//! The `hopmail-server` command.

use std::process::ExitCode;

#[allow(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "the command line's own output"
)]
fn main() -> ExitCode {
    eprintln!("hopmail-server: nothing is built yet");
    ExitCode::FAILURE
}
