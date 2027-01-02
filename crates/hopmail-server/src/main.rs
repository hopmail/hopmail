//! `hopmail-server`: mail on files that outlive the software. See docs/architecture/processes.md.

fn main() -> std::process::ExitCode {
    hopmail_server::cli::main()
}
