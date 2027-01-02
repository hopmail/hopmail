//! What both binaries' command lines share: the runtime, signals, output and private files.

use std::io::Write as _;
use std::path::Path;

use crate::telemetry::kind;

/// Prints one line of command output to stdout.
pub fn out(s: &str) {
    let _ = writeln!(std::io::stdout(), "{s}");
}

/// Prints an error to stderr, prefixed with the binary's name.
pub fn err(bin: &str, s: &str) {
    let _ = writeln!(std::io::stderr(), "{bin}: {s}");
}

/// Logging verbosity from the `-v`/`-q` counts: positive is more.
#[must_use]
pub fn verbosity(verbose: u8, quiet: u8) -> i8 {
    i8::try_from(verbose).unwrap_or(i8::MAX) - i8::try_from(quiet).unwrap_or(i8::MAX)
}

/// A multi-threaded tokio runtime.
pub fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
}

/// A shutdown signal: true after the first SIGTERM/SIGINT. A second one exits at once. Call from
/// inside the runtime.
#[must_use]
pub fn signals() -> tokio::sync::watch::Receiver<bool> {
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let mut n = 0;
        loop {
            #[cfg(unix)]
            {
                let mut term = match tokio::signal::unix::signal(
                    tokio::signal::unix::SignalKind::terminate(),
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::error!(kind = kind::SIGNAL, error = %e, "can't install the SIGTERM handler");
                        return;
                    }
                };
                tokio::select! {
                    _ = term.recv() => {}
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            #[cfg(not(unix))]
            let _ = tokio::signal::ctrl_c().await;
            n += 1;
            if n > 1 {
                tracing::warn!(kind = kind::SIGNAL, "second signal: exiting now");
                std::process::exit(130);
            }
            tracing::info!("shutting down; finishing work in hand (signal again to exit now)");
            let _ = tx.send(true);
        }
    });
    rx
}

/// Sets the process umask to 077, so whatever the process creates without an explicit mode
/// (the redb databases among them) is owner-only: files 0600, directories 0700. Call first in
/// `main`, before any file is opened. Off Linux this does nothing.
pub fn owner_only_umask() {
    #[cfg(target_os = "linux")]
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
}

/// Creates `path` and any missing parents with mode 0700. A directory that already exists keeps
/// its mode.
pub fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(path)
}

/// Writes a new file only its owner can read (mode 0600), and syncs it. Fails if it exists.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    #[test]
    fn private_dirs_are_0700_down_to_the_leaf() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = dir.path().join("a/b");
        create_private_dir(&leaf).unwrap();
        assert_eq!(mode(&dir.path().join("a")), 0o700);
        assert_eq!(mode(&leaf), 0o700);
        create_private_dir(&leaf).unwrap();
    }

    /// nextest runs each test in its own process, so the umask set here stays here.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_umask_makes_anything_created_owner_only() {
        owner_only_umask();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("f"), b"x").unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        assert_eq!(mode(&dir.path().join("f")), 0o600);
        assert_eq!(mode(&dir.path().join("d")), 0o700);
    }

    /// The second signal ends the process, so this test runs itself again as the one that gets it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_second_signal_exits_at_once_and_says_so_with_its_kind() {
        const CHILD: &str = "HOPMAIL_TEST_SIGNALLED";
        if std::env::var_os(CHILD).is_some() {
            return signal_myself();
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--nocapture"])
            .arg("cli::tests::a_second_signal_exits_at_once_and_says_so_with_its_kind")
            .env(CHILD, "1")
            .env_remove("RUST_LOG")
            .output()
            .unwrap();
        let stderr = String::from_utf8(child.stderr).unwrap();
        assert_eq!(child.status.code(), Some(130), "{stderr}");
        let warning = stderr.lines().find(|l| l.contains("second signal"));
        let warning: serde_json::Value = serde_json::from_str(warning.unwrap()).unwrap();
        assert_eq!(warning["kind"], kind::SIGNAL);
    }

    /// Sends this process SIGTERM until [`signals`] has seen two. It misses those that come while
    /// it isn't listening, so two may not be enough.
    #[cfg(target_os = "linux")]
    fn signal_myself() {
        use tokio::signal::unix::{SignalKind, signal};
        let _guard = crate::telemetry::init(
            &crate::config::LogConfig::default(),
            &crate::config::TelemetryConfig::default(),
            0,
            "test",
        )
        .unwrap();
        runtime().unwrap().block_on(async {
            // From here on, SIGTERM doesn't kill the process before `signals` listens.
            let _handled = signal(SignalKind::terminate()).unwrap();
            let _rx = signals();
            for _ in 0..1000 {
                rustix::process::kill_process(
                    rustix::process::getpid(),
                    rustix::process::Signal::TERM,
                )
                .unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        });
    }
}
