//! What can be checked without any key (BAK.4).

use crate::container::{HEADER, TRAILER, trailer};
use crate::journal::looks_closed;
use crate::report::Report;
use crate::volume::{Files, Name};

/// Both copies of a file that's closed.
pub fn pair(files: &Files, name: &str, report: &mut Report) {
    for path in [name.to_owned(), format!("{name}.2")] {
        closed(files, &path, report);
    }
}

fn closed(files: &Files, path: &str, report: &mut Report) -> Option<Vec<u8>> {
    let bytes = files.read(path, report)?;
    if !trailer(&bytes) {
        report.damage(path, "doesn't match its trailer");
    }
    Some(bytes)
}

/// Every object and journal of every account.
pub fn accounts(files: &Files, report: &mut Report) {
    for id in files.accounts(report) {
        let dir = format!("accounts/{}", hex::encode(id));
        for path in files.objects(&dir, report).into_values() {
            closed(files, &path, report);
        }
        let [first, second] = ["journal", "journal.2"].map(|d| format!("{dir}/{d}"));
        let mut names = files.list(&first, report);
        let both = files.is_dir(&second);
        for name in files.list(&second, report) {
            if !names.contains(&name) {
                if matches!(Name::of(&name), Name::Segment(_) | Name::Checkpoint(_)) {
                    report.damage(format!("{first}/{name}"), "is missing");
                }
                names.push(name);
            }
        }
        let segment = |name: &String| match Name::of(name) {
            Name::Segment(n) => Some(n),
            _ => None,
        };
        let newest = names.iter().filter_map(segment).max();
        for name in &names {
            let copies = [format!("{first}/{name}"), format!("{second}/{name}")];
            let there = copies.each_ref().map(|path| files.exists(path));
            match Name::of(name) {
                Name::Checkpoint(_) => {
                    for (path, there) in copies.iter().zip(there) {
                        if there {
                            closed(files, path, report);
                        }
                    }
                }
                Name::Segment(n) => {
                    let bytes =
                        [0, 1].map(|i| there[i].then(|| files.read(&copies[i], report)).flatten());
                    segments(&copies, &bytes, Some(n) == newest, report);
                }
                Name::Temporary => {
                    report.note(
                        &copies[usize::from(!there[0])],
                        "was left by a write that a crash cut",
                    );
                }
                Name::Other => {
                    report.note(&copies[usize::from(!there[0])], "isn't a journal's file");
                }
            }
            // A crash can leave the newest without its second copy, and an old one may be half
            // deleted: which, can't be told without the key.
            if both && there[0] && !there[1] {
                report.note(&copies[1], "is missing; the other copy is there");
            }
        }
    }
}

/// A segment without a trailer is open, or was cut by a crash.
fn segments(paths: &[String; 2], copies: &[Option<Vec<u8>>; 2], newest: bool, report: &mut Report) {
    let good = copies.each_ref().map(|c| c.as_deref().is_some_and(trailer));
    for (i, copy) in copies.iter().enumerate() {
        let Some(copy) = copy else {
            continue;
        };
        if good[i] {
            continue;
        }
        let path = &paths[i];
        let other = copies[1 - i].as_deref();
        let begins = |long: &[u8]| {
            let long = long.get(..long.len() - TRAILER).unwrap_or(long);
            long.starts_with(copy)
        };
        if copy.len() < HEADER {
            report.damage(path, "is shorter than any journal segment");
        } else if good[1 - i] {
            // Only the second copy, and only the newest segment, can be behind by a crash.
            if i == 1 && newest && other.is_some_and(begins) {
                report.note(path, "ends before the first copy: a write was cut");
            } else {
                report.damage(path, "has no good trailer, and the other copy has");
            }
        } else if looks_closed(copy) {
            report.damage(path, "doesn't match its trailer");
        } else {
            report.note(path, "has no trailer: it's open, or a crash cut it");
            if i == 1 && other.is_some_and(|o| o != copy && !o.starts_with(copy)) {
                let what = "differs from the first copy, which takes the key to judge";
                report.add(
                    if newest {
                        crate::Severity::Note
                    } else {
                        crate::Severity::Damage
                    },
                    path.clone(),
                    what.to_owned(),
                );
            }
        }
    }
}
