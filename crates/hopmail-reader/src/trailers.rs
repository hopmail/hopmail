//! What can be checked without any key (BAK.4).

use std::io;

use crate::container::{HEADER, MAX_FILE};
use crate::journal::last_frame;
use crate::report::{Report, Severity};
use crate::volume::{Files, Name, Stored};

/// Both copies of a file that's closed.
pub fn pair(files: &Files, name: &str, report: &mut Report) {
    for path in [name.to_owned(), format!("{name}.2")] {
        closed(files, &path, report);
    }
}

fn closed(files: &Files, path: &str, report: &mut Report) {
    let Some(file) = files.stored(path, MAX_FILE, report) else {
        return;
    };
    match file.trailer() {
        Ok(true) => {}
        Ok(false) => report.damage(path, "doesn't match its trailer"),
        Err(e) => report.damage(path, format!("can't be read: {e}")),
    }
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
                    let both = [0, 1].map(|i| {
                        if there[i] {
                            one_copy(files, &copies[i], report)
                        } else {
                            None
                        }
                    });
                    if let Err(e) = segments(&copies, &both, Some(n) == newest, report) {
                        report.damage(&copies[0], format!("can't be compared: {e}"));
                    }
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

/// One copy of a segment, and whether its trailer vouches for it.
fn one_copy(files: &Files, path: &str, report: &mut Report) -> Option<(Stored, bool)> {
    let file = files.stored(path, u64::MAX, report)?;
    match file.trailer() {
        Ok(good) => Some((file, good)),
        Err(e) => {
            report.damage(path, format!("can't be read: {e}"));
            None
        }
    }
}

/// A segment without a trailer is open, or was cut by a crash or a failed write.
fn segments(
    paths: &[String; 2],
    copies: &[Option<(Stored, bool)>; 2],
    newest: bool,
    report: &mut Report,
) -> io::Result<()> {
    for (i, copy) in copies.iter().enumerate() {
        let Some((copy, false)) = copy else {
            continue;
        };
        let path = &paths[i];
        let vouched = copies[1 - i].as_ref().filter(|(_, good)| *good);
        let other = copies[1 - i].as_ref().map(|(other, _)| other);
        let (last, looks_closed) = last_frame(copy);
        if copy.len < HEADER as u64 {
            report.damage(path, "is shorter than any journal segment");
        } else if let Some((other, _)) = vouched {
            // A tail is only written once both copies have every commit, and then to the first copy
            // first. So the second may lack some of it, and nothing else.
            let (tail, _) = last_frame(other);
            if i == 1 && copy.len >= tail && other.starts_with(copy)? {
                report.note(path, "ends before the first copy: a write was cut");
            } else {
                report.damage(path, "has no good trailer, and the other copy has");
            }
        } else if looks_closed {
            let second = other.filter(|o| i == 0 && o.len == last);
            if second.map_or(Ok(false), |o| copy.starts_with(o))? {
                report.note(path, "ends with a write that was cut, in its trailer");
            } else {
                report.damage(path, "doesn't match its trailer");
            }
        } else {
            report.note(path, "has no trailer: it's open, or a write was cut");
            let Some(first) = other.filter(|_| i == 1) else {
                continue;
            };
            let begins = first.starts_with(copy)?;
            if begins && (newest || first.len == copy.len) {
                continue;
            }
            // What both have may end in the first copy's cut write. Where the second goes another
            // way in an older segment, no write explains it.
            let (severity, what) = if begins {
                (Severity::Note, "ends before the first copy")
            } else if newest {
                (Severity::Note, "differs from the first copy")
            } else {
                (Severity::Damage, "differs from the first copy")
            };
            let what = format!("{what}, which takes the key to judge");
            report.add(severity, path.clone(), what);
        }
    }
    Ok(())
}
