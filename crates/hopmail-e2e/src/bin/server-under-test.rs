//! `hopmail-server`, for the tests of this crate to run. Its `main` is the real one's.

fn main() -> std::process::ExitCode {
    hopmail_server::cli::main()
}
