//! The `hopmail-reader` command.

use std::io::{BufRead, Read, Write, stderr, stdin, stdout};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use hopmail_reader::{Error, Key, KeyText, Report, Written, extract, verify};

/// Something on the volume is damaged. What could be read was still written.
const DAMAGED: u8 = 1;
/// Nothing was done: a wrong key, or a directory that can't be used.
const FAILED: u8 = 2;
/// Writing failed partway: only some of the output is there.
const STOPPED: u8 = 3;
/// More bytes than any key has as it's written down.
const MAX_KEY: usize = 4096;

#[derive(Parser)]
#[command(
    name = "hopmail-reader",
    version,
    about = "Reads a hopmail volume, or a backup of one, with its recovery key. Never writes to it",
    after_help = "Exit status: 0 if all is well, 1 if something on the volume is damaged, 2 if nothing \
                  was done, 3 if writing failed partway and the output isn't complete"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write every message as a file, in a directory per account and mailbox. They're no longer
    /// encrypted: put them where that's fine.
    Extract {
        /// The volume's directory, or a backup's.
        volume: PathBuf,
        /// Where to write. Must be empty, or not there yet.
        out: PathBuf,
        /// A file with the recovery key or the root key. Without it, the key is asked for.
        #[arg(short, long)]
        key_file: Option<PathBuf>,
    },
    /// Check everything and report what's wrong, without writing anything.
    Verify {
        /// The volume's directory, or a backup's.
        volume: PathBuf,
        /// A file with the recovery key or the root key. Without it, the key is asked for.
        #[arg(short, long)]
        key_file: Option<PathBuf>,
        /// Use no key: check only each file's trailer.
        #[arg(long, conflicts_with = "key_file")]
        no_key: bool,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse().cmd) {
        Ok(report) if report.damaged() => ExitCode::from(DAMAGED),
        Ok(_) => ExitCode::SUCCESS,
        Err((status, why)) => {
            let _ = writeln!(stderr(), "hopmail-reader: {why}");
            ExitCode::from(status)
        }
    }
}

fn run(cmd: Cmd) -> Result<Report, (u8, String)> {
    let failed = |why| (FAILED, why);
    match cmd {
        Cmd::Extract {
            volume,
            out,
            key_file,
        } => {
            let key = key(key_file.as_deref()).map_err(failed)?;
            let (report, written) = extract(&volume, &key, &out).map_err(|e| {
                let status = match &e {
                    Error::Locked(report) => {
                        show(report);
                        FAILED
                    }
                    Error::Stopped {
                        report, written, ..
                    } => {
                        show(report);
                        count(written);
                        STOPPED
                    }
                    _ => FAILED,
                };
                (status, e.to_string())
            })?;
            show(&report);
            count(&written);
            Ok(report)
        }
        Cmd::Verify {
            volume,
            key_file,
            no_key,
        } => {
            let key = (!no_key).then(|| key(key_file.as_deref())).transpose();
            let report = verify(&volume, key.map_err(failed)?.as_ref());
            let report = report.map_err(|e| failed(e.to_string()))?;
            show(&report);
            Ok(report)
        }
    }
}

fn say(line: &str) {
    let _ = writeln!(stdout(), "{line}");
}

fn show(report: &Report) {
    for finding in &report.findings {
        say(&finding.to_string());
    }
    say(&format!(
        "{} files read, {} damaged places",
        report.files,
        report.damages().count()
    ));
}

fn count(written: &Written) {
    say(&format!(
        "{} messages in {} accounts, {} calendar objects and contacts, {} uploads, {} objects that \
         no journal names",
        written.messages, written.accounts, written.resources, written.uploads, written.unnamed
    ));
}

fn key(file: Option<&Path>) -> Result<Key, String> {
    // As large as it gets from the start, so that no part of a key is left where it grew out of.
    let mut text = KeyText::new(String::with_capacity(MAX_KEY));
    if let Some(path) = file {
        let file = std::fs::File::open(path);
        let read = file.and_then(|f| f.take(MAX_KEY as u64).read_to_string(&mut text));
        read.map_err(|e| format!("can't read {}: {e}", path.display()))?;
    } else {
        let _ = write!(stderr(), "Recovery key: ");
        let read = stdin().lock().take(MAX_KEY as u64).read_line(&mut text);
        read.map_err(|e| format!("can't read the key: {e}"))?;
    }
    Key::from_written(&text).map_err(|e| e.to_string())
}
