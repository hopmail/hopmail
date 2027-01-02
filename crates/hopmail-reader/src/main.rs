//! The `hopmail-reader` command.

use std::process::ExitCode;

#[allow(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "the command line's own output"
)]
fn main() -> ExitCode {
    eprintln!("hopmail-reader: nothing is built yet");
    ExitCode::FAILURE
}
