//! Committed files, sound and damaged, and what comes out of them.
//!
//! `fixtures/` was written once by `writer`, which knows the storage pages and nothing else. After a
//! change to the format: `cargo test -p hopmail-reader -- --ignored`.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    reason = "a test, and its helpers aren't marked as one"
)]

mod writer;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ciborium::cbor;
use hopmail_reader::{
    Error, Fault, Finding, Key, KeyText, Place, Purpose, Report, extract, open, verify,
};
use writer::{
    ALICE, ALICE_KEY, ALICE_NEXT, CARD, EVENT, FORMAT, File, Head, INBOX, LONG, LOST, PLAIN,
    RECOVERY, ROOT, Tree, UPLOAD, base, checkpoint, id, load, mailbox, object_path, put,
    repetitive, save, volume, written,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

#[test]
#[ignore = "writes the committed files"]
fn write_the_fixtures() {
    save(&volume().0, &fixtures().join("volume"));
    save(&writer::files(), &fixtures().join("files"));
}

#[test]
fn the_committed_files_are_the_writers() {
    assert_eq!(load(&fixtures().join("volume")), volume().0);
    assert_eq!(load(&fixtures().join("files")), writer::files());
}

fn recovery() -> Key {
    Key::from_written(&written("HOPRECOVERY1", &RECOVERY)).unwrap()
}

/// What's in a volume: what came out by its path, and what was found.
fn read(tree: &Tree) -> (Tree, Report) {
    let dir = tempfile::tempdir().unwrap();
    let (volume, out) = (dir.path().join("volume"), dir.path().join("out"));
    save(tree, &volume);
    let (report, _) = extract(&volume, &recovery(), &out).unwrap();
    assert!(load(&volume) == *tree, "the volume was written to");
    (load(&out), report)
}

fn check(tree: &Tree, key: Option<&Key>) -> Report {
    let dir = tempfile::tempdir().unwrap();
    save(tree, dir.path());
    verify(dir.path(), key).unwrap()
}

fn damages(report: &Report) -> Vec<String> {
    report.damages().map(Finding::to_string).collect()
}

#[track_caller]
fn sound(report: &Report) {
    assert!(!report.damaged(), "{:#?}", damages(report));
}

#[track_caller]
fn says(report: &Report, what: &str) {
    let all: Vec<String> = report.findings.iter().map(ToString::to_string).collect();
    assert!(all.iter().any(|f| f.contains(what)), "{what}: {all:#?}");
}

/// Every message and object of the committed volume, as it comes out.
fn expected() -> Tree {
    let long = repetitive(LONG, 100_000).0;
    let named = |dir: &str, n: u8, end: &str| format!("alice/{dir}/{}.{end}", hex::encode(id(n)));
    BTreeMap::from([
        ("alice/mail/Inbox/1.eml".to_owned(), PLAIN.to_vec()),
        ("alice/mail/Inbox/2.eml".to_owned(), long.clone()),
        ("alice/mail/Work_2027/1.eml".to_owned(), long.clone()),
        (named("no-mailbox", 0x83, "eml"), long),
        (named("uploads", 4, "bin"), UPLOAD.to_vec()),
        (named("calendars", 5, "ics"), EVENT.to_vec()),
        (named("contacts", 6, "vcf"), CARD.to_vec()),
        (named("unnamed", 7, "eml"), LOST.to_vec()),
    ])
}

fn bodies(mut out: Tree) -> Tree {
    out.retain(|path, _| !path.to_ascii_lowercase().ends_with(".json"));
    out
}

#[test]
fn everything_comes_out_of_a_sound_volume() {
    let (out, report) = read(&load(&fixtures().join("volume")));
    sound(&report);
    says(&report, "1 records of kind 39 are skipped");
    says(&report, "isn't named by the journal");

    let json = |path: &str| -> serde_json::Value { serde_json::from_slice(&out[path]).unwrap() };
    let account = json("alice/account.json");
    assert_eq!(account["addresses"][0], "alice@example.org");
    assert_eq!(account["mailboxes"][0]["role"], "inbox");
    assert_eq!(account["mailboxes"][1]["name"], "Work/2027");
    assert_eq!(account["mailboxes"][1]["directory"], "Work_2027");
    let inbox = json("alice/mail/Inbox/messages.json");
    assert_eq!(inbox[0]["file"], "1.eml");
    assert_eq!(inbox[0]["received"], "2027-01-01T00:00:00.001Z");
    assert_eq!(inbox[0]["keywords"], serde_json::json!(["$seen", "blue"]));
    assert_eq!(inbox[1]["keywords"], serde_json::json!(["$flagged"]));

    assert_eq!(bodies(out), expected());
}

#[test]
fn the_root_key_opens_it_too() {
    let tree = volume().0;
    let root = Key::from_written(&written("HOPROOT1", &ROOT)).unwrap();
    sound(&check(&tree, Some(&root)));
    sound(&check(&tree, Some(&recovery())));
    sound(&check(&tree, None));
}

#[test]
fn a_wrong_key_opens_nothing() {
    let dir = tempfile::tempdir().unwrap();
    save(&volume().0, dir.path());
    let wrong = Key::Recovery(zeroize::Zeroizing::new([1; 32]));
    let out = tempfile::tempdir().unwrap();
    let refused = extract(dir.path(), &wrong, out.path());
    assert!(matches!(refused, Err(Error::Locked(_))));
    assert!(verify(dir.path(), Some(&wrong)).unwrap().damaged());
}

#[test]
fn it_writes_only_to_an_empty_directory_outside_the_volume() {
    let dir = tempfile::tempdir().unwrap();
    let tree = volume().0;
    save(&tree, dir.path());
    for inside in ["out", "accounts/../out/deep", "."] {
        let refused = extract(dir.path(), &recovery(), &dir.path().join(inside));
        assert!(matches!(refused, Err(Error::Inside)), "{inside}");
    }

    // By way of a directory that isn't there yet, and of a link.
    let beside = tempfile::tempdir().unwrap();
    let name = dir.path().file_name().unwrap();
    std::os::unix::fs::symlink(dir.path(), beside.path().join("link")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("new"), beside.path().join("nowhere")).unwrap();
    let up = Path::new("nope/../..").join(name);
    for way in [
        up.join("out"),
        up.join("no/../out"),
        "link/out".into(),
        "nope/../link/out".into(),
    ] {
        let refused = extract(dir.path(), &recovery(), &beside.path().join(&way));
        assert!(matches!(refused, Err(Error::Inside)), "{}", way.display());
    }
    let refused = extract(dir.path(), &recovery(), &beside.path().join("nowhere"));
    assert!(matches!(refused, Err(Error::Output(_))));
    assert_eq!(std::fs::read_dir(beside.path()).unwrap().count(), 2);
    // Such a path is fine where it leads elsewhere.
    extract(dir.path(), &recovery(), &beside.path().join("nope/../out")).unwrap();
    assert!(beside.path().join("out/alice").is_dir());

    let out = tempfile::tempdir().unwrap();
    std::fs::write(out.path().join("mine"), "").unwrap();
    let refused = extract(dir.path(), &recovery(), out.path());
    assert!(matches!(refused, Err(Error::NotEmpty)));
    assert_eq!(load(dir.path()), tree);
}

#[test]
fn each_damaged_file_says_what_is_wrong() {
    let place = Place {
        purpose: Purpose::Object,
        account: ALICE,
        id: Some(id(1)),
    };
    let mut files = load(&fixtures().join("files"));
    let mut open = |name: &str| {
        let file = files.remove(&format!("{name}.hop")).unwrap();
        let key = |id: &_| (*id == ALICE_KEY.0).then(|| ALICE_KEY.1.into());
        open(&file, &place, key)
    };
    let good = open("good").unwrap();
    assert_eq!((good.body.as_slice(), good.flaws.len()), (PLAIN, 0));
    let compressed = open("compressed").unwrap();
    assert!(compressed.body == repetitive(LONG, 100_000).0 && compressed.flaws.is_empty());
    assert_eq!(open("unknown-field").unwrap().meta.unknown, [99]);

    // The body is whole, so it's given, with what's wrong beside it.
    for (name, flaw) in [
        ("trailer", Fault::Trailer),
        ("padding-not-zero", Fault::Padding),
        ("padding-too-long", Fault::Padding),
    ] {
        let opened = open(name).unwrap();
        assert_eq!((opened.body.as_slice(), opened.flaws), (PLAIN, vec![flaw]));
    }

    let mut key = ALICE_KEY.0;
    key[0] ^= 1;
    for (name, fault) in [
        ("magic", Fault::Magic),
        ("version", Fault::Version(0)),
        ("suite", Fault::Suite(0)),
        ("recipients", Fault::Header("the number of recipients")),
        ("key", Fault::Key(key)),
        ("salt", Fault::Commitment),
        ("commitment", Fault::Commitment),
        ("segment", Fault::Segment(0)),
        ("empty", Fault::Short),
        ("cut-header", Fault::Short),
        ("cut", Fault::Segment(0)),
        ("cut-between-segments", Fault::Cut(0)),
        ("no-final", Fault::Cut(0)),
        ("other-id", Fault::Metadata("says it's another file")),
        (
            "other-account",
            Fault::Metadata("says it's another account's"),
        ),
        (
            "other-kind",
            Fault::Metadata("says it's another kind of file"),
        ),
        (
            "other-schema",
            Fault::Metadata("is of a schema this reader doesn't know"),
        ),
        ("generation", Fault::Metadata("isn't in the schema's form")),
        (
            "body-too-long",
            Fault::Metadata("says the body is longer than the file"),
        ),
        ("other-hash", Fault::Body),
        (
            "not-zstd",
            Fault::Compression("its frame's header is wrong"),
        ),
        (
            "bomb",
            Fault::Metadata("says the body shrank more than it may"),
        ),
    ] {
        assert_eq!(open(name).unwrap_err(), fault, "{name}");
    }
    assert!(files.is_empty(), "not read: {:?}", files.keys());
}

#[test]
fn either_copy_of_everything_is_enough() {
    let second = |path: &str| path.ends_with(".2") || path.contains("/journal.2/");
    let first = |path: &str| path.contains("/journal/") || ["keyring", "recovery"].contains(&path);
    for lost in [&first as &dyn Fn(&str) -> bool, &second] {
        let mut tree = volume().0;
        tree.retain(|path, _| !lost(path));
        let (out, report) = read(&tree);
        assert_eq!(bodies(out), expected());
        assert!(report.damaged());
        says(&report, "is missing");
    }
}

/// Where a file's bytes are words that count, not a comment.
fn counts(file: &[u8]) -> Vec<usize> {
    let mut at = 0;
    let mut out = Vec::new();
    for line in file.split_inclusive(|b| *b == b'\n') {
        if !line.starts_with(b"#") {
            out.extend(at..at + line.len());
        }
        at += line.len();
    }
    out
}

/// Only what it says in its comments can change unseen: it has no checksum.
#[test]
fn a_format_that_is_not_known_is_damage() {
    let with = |text: &[u8]| {
        let mut tree = volume().0;
        tree.insert("FORMAT".to_owned(), text.to_vec());
        let (out, report) = read(&tree);
        // Each file says its own version, so they're read all the same.
        assert_eq!(bodies(out), expected());
        for report in [
            &report,
            &check(&tree, Some(&recovery())),
            &check(&tree, None),
        ] {
            assert!(report.damages().any(|f| f.place == "FORMAT"), "{text:?}");
        }
        report
    };
    says(&with(b""), "doesn't say `hopmail-volume 1`");
    says(&with(b"hopmail-volume 1\ncontainer 1\n"), "`schema 1`");
    let newer = with(b"hopmail-volume 9\ncontainer 1\nschema 1\n");
    says(&newer, "says `hopmail-volume 9`");
    says(&with(&[FORMAT, b"index 1\n"].concat()), "says `index 1`");
    says(&with(b"\xff"), "isn't text");
    says(&with(&b"#".repeat(1 << 17)), "larger");
    for at in counts(FORMAT) {
        let mut text = FORMAT.to_vec();
        text[at] ^= 0x10;
        with(&text);
    }

    let mut tree = volume().0;
    tree.remove("FORMAT");
    says(&check(&tree, Some(&recovery())), "FORMAT: is missing");
}

/// And where there are two copies, the other one makes up for it.
#[test]
fn a_flipped_byte_is_reported_wherever_it_is() {
    let tree = volume().0;
    let keyless = |path: &str| {
        // Nothing vouches for an open segment but its key.
        !path.ends_with("3.seg") && !path.contains(&hex::encode([0; 16]))
    };
    // It has a test of its own: nothing vouches for its comments.
    for (path, file) in tree.iter().filter(|(path, _)| *path != "FORMAT") {
        let at = [5, 9, 11, 13, 20, 40, 80, 97, file.len() / 2, file.len() - 1];
        for at in at {
            let mut tree = tree.clone();
            tree.get_mut(path).unwrap()[at] ^= 0x10;
            let (out, report) = read(&tree);
            let found = report.findings.iter().any(|f| f.place == *path);
            assert!(found, "{path} at {at}: {:#?}", report.findings);
            // In the second copy's last commit, it may also be what a crash left.
            let open = path.contains("journal.2") && at >= file.len() / 2;
            assert!(report.damaged() || open, "{path} at {at}");
            if !path.contains("/objects/") {
                assert!(bodies(out) == expected(), "{path} at {at}");
            }
            if keyless(path) {
                let report = check(&tree, None);
                assert!(report.damages().any(|f| f.place == *path), "{path} at {at}");
            }
        }
    }
}

#[test]
fn a_journal_cut_in_both_copies_ends_at_its_last_whole_commit() {
    let (whole, ends) = volume();
    let path = |copy: &str| format!("{}/{copy}/3.seg", writer::dir(&ALICE));
    let messages = |out: &Tree| out.keys().filter(|p| p.contains("/mail/Inbox/")).count() - 1;
    // The head, commit 4, and the two frames of commit 5.
    for (n, end) in ends.iter().enumerate() {
        for more in [0, 1, 4, 30] {
            let cut = (end + more).min(whole[&path("journal")].len());
            let mut tree = whole.clone();
            for copy in ["journal", "journal.2"] {
                tree.get_mut(&path(copy)).unwrap().truncate(cut);
            }
            let (out, report) = read(&tree);
            assert_eq!(messages(&out), 2);
            let inbox = &out["alice/mail/Inbox/messages.json"];
            let inbox: serde_json::Value = serde_json::from_slice(inbox).unwrap();
            let seen = inbox[0]["keywords"].as_array().unwrap().len() == 2;
            assert_eq!(seen, n >= 1, "cut after frame {n} and {more}");
            let third = format!("no-mailbox/{}.eml", hex::encode(id(0x83)));
            assert_eq!(out.contains_key(&format!("alice/{third}")), n == 3);
            // Part of a commit in both copies can't come from a crash: the first is whole before
            // the second is begun.
            let whole_commits = [0, 1, 3].contains(&n) && (more == 0 || n == 3);
            assert_eq!(report.damaged(), !whole_commits, "after {n} and {more}");

            // In the second copy alone, it's what a crash leaves.
            let mut tree = whole.clone();
            tree.get_mut(&path("journal.2")).unwrap().truncate(cut);
            let (out, report) = read(&tree);
            assert_eq!(bodies(out), expected());
            assert_eq!(report.damaged(), n == 0, "second after {n} and {more}");

            // In the first alone, it's damage, and the second has everything.
            let mut tree = whole.clone();
            tree.get_mut(&path("journal")).unwrap().truncate(cut);
            let (out, report) = read(&tree);
            assert_eq!(bodies(out), expected());
            assert_eq!(report.damaged(), n != 3, "first after {n} and {more}");
        }
    }
}

/// Alice's journal alone: its files by name, the same in both copies.
fn journal(files: &[(&str, &[u8])]) -> Tree {
    let mut tree = base(1, &[0; 32]);
    // Without a position: these journals are their own.
    tree.retain(|path, _| !path.contains(&hex::encode([0; 16])));
    for (name, file) in files {
        put(&mut tree, &ALICE, name, file);
    }
    tree
}

fn mailboxes(tree: &Tree) -> (Vec<String>, Report) {
    let (out, report) = read(tree);
    let account = out.iter().find(|(path, _)| path.ends_with("account.json"));
    let account: serde_json::Value = serde_json::from_slice(account.unwrap().1).unwrap();
    let all = account["mailboxes"].as_array().unwrap().iter();
    let names = all.map(|m| m["name"].as_str().unwrap().to_owned());
    (names.collect(), report)
}

fn inbox(name: &str) -> Vec<Vec<ciborium::Value>> {
    vec![vec![mailbox(&INBOX, name, None)]]
}

/// Whether anything's wrong with Alice's journal: the server's isn't there at all.
fn of_alice(report: &Report) -> Vec<String> {
    let alice = report.damages().filter(|f| f.place.contains("c1c1"));
    alice.map(Finding::to_string).collect()
}

#[test]
fn a_commit_whose_write_failed_never_happened() {
    let one = Head::alice(1, [0; 32], 1).start().commit(&inbox("first"));
    let (chain, next) = (one.chain, one.next);
    let one = one.commit(&inbox("failed"));
    let two = Head::alice(2, chain, next).start().commit(&inbox("second"));
    let (names, report) = mailboxes(&journal(&[("1.seg", &one.bytes), ("2.seg", &two.bytes)]));
    assert_eq!(names, ["second"]);
    assert_eq!(of_alice(&report), [""; 0]);
    says(&report, "commit 2 never happened");

    // After a tail, nothing can be undone.
    let closed = one.close();
    let tree = journal(&[("1.seg", &closed.bytes), ("2.seg", &two.bytes)]);
    let (names, report) = mailboxes(&tree);
    assert_eq!(names, ["failed"]);
    assert!(of_alice(&report)[0].contains("doesn't follow commit 2"));
}

/// Alice's journal with these copies of its first segment, and what follows it in both.
fn copies(first: &[u8], second: &[u8], rest: &[(&str, &[u8])]) -> Tree {
    let mut tree = journal(rest);
    for (copy, file) in [("journal", first), ("journal.2", second)] {
        tree.insert(
            format!("{}/{copy}/1.seg", writer::dir(&ALICE)),
            file.to_vec(),
        );
    }
    tree
}

/// What's wrong with Alice's journal without a key.
fn keyless(tree: &Tree) -> Vec<String> {
    of_alice(&check(tree, None))
}

#[test]
fn only_the_chains_last_commit_may_be_in_one_copy() {
    let start = Head::alice(1, [0; 32], 1).start().commit(&inbox("first"));
    let (chain, end) = (start.chain, start.bytes.len());
    let one = start.commit(&inbox("second"));
    let whole = &one.bytes;
    let counted = Head::alice(2, one.chain, 3).start();
    let undoing = Head::alice(2, chain, 2).start();
    let state = checkpoint(&one, 1, 2, &inbox("second")[0]);

    for cut in [end, end + 1, whole.len() - 1] {
        // Nothing comes after it: a crash.
        let (names, report) = mailboxes(&copies(whole, &whole[..cut], &[]));
        assert_eq!((names, of_alice(&report)), (vec!["second".into()], vec![]));
        says(&report, "a write was cut");

        // What comes next starts with its number: its write failed.
        let tree = copies(whole, &whole[..cut], &[("2.seg", &undoing.bytes)]);
        let (names, report) = mailboxes(&tree);
        assert_eq!((names, of_alice(&report)), (vec!["first".into()], vec![]));

        // What comes next counts it, so it was in both.
        for next in [
            ("2.seg", counted.bytes.as_slice()),
            ("2.ckp", state.as_slice()),
        ] {
            let (names, report) = mailboxes(&copies(whole, &whole[..cut], &[next]));
            assert_eq!(names, ["second"]);
            let said = of_alice(&report);
            assert_eq!(said.len(), 1, "{said:?}");
            let what = format!("journal.2/1.seg: is cut short at byte {cut}; the other copy has");
            assert!(said[0].contains(&what), "{said:?}");
        }
    }
}

#[test]
fn bytes_after_the_chain_may_be_a_loss_wherever_else_their_copy_is_damaged() {
    let one = Head::alice(1, [0; 32], 1).start();
    let head = one.bytes.len();
    let one = one.commit(&inbox("first"));
    let (first, chain) = (one.bytes.len(), one.chain);
    let one = one.commit(&inbox("second"));
    let second = one.bytes.len();
    let whole = one.commit(&inbox("third")).bytes;
    let bad = |places: [usize; 2]| {
        let mut bytes = whole.clone();
        for at in places {
            bytes[at] ^= 1;
        }
        bytes
    };
    let losses = |tree: &Tree| {
        let (names, report) = mailboxes(tree);
        let mut said = of_alice(&report);
        said.retain(|f| f.contains("Commits may be lost"));
        (names, said)
    };

    // The second copy goes on, and its header is damaged too.
    let goes_on = bad([0, first + 20]);
    let (names, said) = losses(&copies(&whole[..first], &goes_on, &[]));
    assert_eq!((names, said.len()), (vec!["first".into()], 1), "{said:?}");
    let what = "journal.2/1.seg: is damaged at byte 0; the other copy is good there. It has bytes \
                after commit 1, and the second copy goes on. Commits may be lost";
    assert!(said[0].contains(what), "{said:?}");

    // The first goes on, and the second ends before the chain does.
    let damaged = bad([head + 20, second + 20]);
    let (names, said) = losses(&copies(&damaged, &whole[..first + 50], &[]));
    assert_eq!((names, said.len()), (vec!["second".into()], 1), "{said:?}");
    let what = "the other copy is good there. It has bytes after commit 2, and the second copy \
                doesn't reach that far. Commits may be lost";
    assert!(said[0].contains("journal/1.seg: is damaged"), "{said:?}");
    assert!(said[0].contains(what), "{said:?}");

    // The second ends where the chain does: a write that was cut.
    let (names, said) = losses(&copies(&damaged, &whole[..second], &[]));
    assert_eq!((names, said), (vec!["second".into()], vec![]));

    // What comes next says that the chain ended there.
    let two = Head::alice(2, chain, 2).start();
    let tree = copies(&whole[..first], &goes_on, &[("2.seg", &two.bytes)]);
    let (names, said) = losses(&tree);
    assert_eq!((names, said), (vec!["first".into()], vec![]));
}

#[test]
fn a_tail_that_was_cut_is_no_damage() {
    let one = Head::alice(1, [0; 32], 1).start().commit(&inbox("first"));
    let (chain, next, tail) = (one.chain, one.next, one.bytes.len());
    let one = one.close();
    let whole = &one.bytes;
    let two = Head::alice(2, chain, next).start();
    let after: [&[(&str, &[u8])]; 2] = [&[], &[("2.seg", &two.bytes)]];
    let trailer = whole.len() - 32;
    for rest in after {
        // The first copy's write was cut, in the tail's frame or in the trailer, and the second's
        // never begun.
        for cut in [tail + 1, trailer - 1, trailer, trailer + 1, whole.len() - 1] {
            let tree = copies(&whole[..cut], &whole[..tail], rest);
            let (names, report) = mailboxes(&tree);
            assert_eq!(names, ["first"]);
            assert_eq!(of_alice(&report), [""; 0], "first at {cut}");
            says(&report, "ends with a write that was cut, after commit 1");
            assert_eq!(keyless(&tree), [""; 0], "first at {cut}");
        }
        // The first is whole, and the second's was cut.
        for cut in [tail, tail + 1, trailer, whole.len() - 1] {
            let tree = copies(whole, &whole[..cut], rest);
            let (_, report) = mailboxes(&tree);
            assert_eq!(of_alice(&report), [""; 0], "second at {cut}");
            says(&report, "ends before the first copy: a write was cut");
            assert_eq!(keyless(&tree), [""; 0], "second at {cut}");
        }

        // Neither begins before every commit is in both copies.
        let tree = copies(whole, &whole[..tail - 1], rest);
        assert_eq!(of_alice(&mailboxes(&tree).1).len(), 1);
        assert_eq!(keyless(&tree).len(), 1);
        // The second isn't begun before the first is whole, and then neither has the rest.
        let tree = copies(&whole[..=trailer], &whole[..trailer], rest);
        let said = of_alice(&mailboxes(&tree).1);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(!said[0].contains("other copy"), "{said:?}");
    }

    // A whole copy of a closed segment that says something else was damaged later.
    let mut bad = whole.clone();
    bad[trailer + 3] ^= 1;
    let tree = copies(whole, &bad, after[1]);
    assert_eq!(of_alice(&mailboxes(&tree).1).len(), 1);
    assert_eq!(keyless(&tree).len(), 1);
}

/// A length that's damaged must not fill the memory: what's read ends where the frames do.
#[test]
fn a_segment_of_any_length_is_read_as_far_as_it_makes_sense() {
    let dir = tempfile::tempdir().unwrap();
    save(&volume().0, dir.path());
    let path = format!("{}/journal/2.seg", writer::dir(&ALICE));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(dir.path().join(&path));
    // Far more than any machine has.
    file.unwrap().set_len(1 << 42).unwrap();
    let report = verify(dir.path(), Some(&recovery())).unwrap();
    assert_eq!(
        damages(&report),
        [format!("DAMAGE: {path}: has bytes after its trailer")]
    );
}

#[test]
fn a_segment_out_of_the_chain_is_left_out() {
    let one = Head::alice(1, [0; 32], 1)
        .start()
        .commit(&inbox("first"))
        .close();
    for (head, why) in [
        (Head::alice(2, [7; 32], 2), "doesn't follow commit 1"),
        (Head::alice(2, one.chain, 3), "doesn't follow commit 1"),
        (Head::alice(3, one.chain, 2), "neither copy can be read"),
        (
            Head {
                term: 0,
                ..Head::alice(2, one.chain, 2)
            },
            "lower term or key epoch",
        ),
    ] {
        let two = head.start().commit(&inbox("second"));
        let (names, report) = mailboxes(&journal(&[("1.seg", &one.bytes), ("2.seg", &two.bytes)]));
        assert_eq!(names, ["first"], "{why}");
        assert!(
            of_alice(&report)[0].contains(why),
            "{why}: {:?}",
            of_alice(&report)
        );
    }

    // An older key can't write after a newer one.
    let newer = Head {
        key: ALICE_NEXT,
        epoch: 2,
        ..Head::alice(1, [0; 32], 1)
    };
    let one = newer.start().commit(&inbox("newer")).close();
    let two = Head::alice(2, one.chain, one.next)
        .start()
        .commit(&inbox("older"));
    let (names, report) = mailboxes(&journal(&[("1.seg", &one.bytes), ("2.seg", &two.bytes)]));
    assert_eq!(names, ["newer"]);
    assert!(of_alice(&report)[0].contains("lower term or key epoch"));
}

#[test]
fn a_missing_segment_ends_the_chain() {
    let one = Head::alice(1, [0; 32], 1)
        .start()
        .commit(&inbox("first"))
        .close();
    let two = Head::alice(2, one.chain, one.next)
        .start()
        .commit(&inbox("second"))
        .close();
    let three = Head::alice(3, two.chain, two.next)
        .start()
        .commit(&inbox("third"));
    let (names, report) = mailboxes(&journal(&[("1.seg", &one.bytes), ("3.seg", &three.bytes)]));
    assert_eq!(names, ["first"]);
    assert!(of_alice(&report)[0].contains("segment 2, before it, is missing"));

    // Without any start, what's there is better than nothing.
    let (names, report) = mailboxes(&journal(&[("2.seg", &two.bytes), ("3.seg", &three.bytes)]));
    assert_eq!(names, ["third"]);
    assert!(
        of_alice(&report)
            .iter()
            .any(|f| f.contains("where reading starts"))
    );
}

#[test]
fn the_newest_sound_checkpoint_is_where_reading_starts() {
    let one = Head::alice(1, [0; 32], 1);
    let one = Head { term: 2, ..one }
        .start()
        .commit(&inbox("first"))
        .close();
    let two = Head {
        term: 2,
        ..Head::alice(2, one.chain, one.next)
    };
    let two = two.start().commit(&inbox("second")).close();
    let good = checkpoint(&two, 2, 3, &inbox("checkpoint")[0]);
    let files =
        |ckp: &[u8]| journal(&[("1.seg", &one.bytes), ("2.seg", &two.bytes), ("2.ckp", ckp)]);
    let (names, report) = mailboxes(&files(&good));
    assert_eq!(names, ["checkpoint"]);
    assert_eq!(of_alice(&report), [""; 0]);

    // One with a lower term than what it replaced isn't newer, whatever its number says.
    let (names, report) = mailboxes(&files(&checkpoint(&two, 1, 3, &inbox("old")[0])));
    assert_eq!(names, ["second"]);
    assert!(of_alice(&report)[0].contains("passed over"));

    // Damaged in both copies: the segments are still there.
    let mut bad = good;
    bad[500] ^= 1;
    let (names, report) = mailboxes(&files(&bad));
    assert_eq!(names, ["second"]);
    assert_ne!(of_alice(&report), [] as [std::string::String; 0]);
}

#[test]
fn an_older_checkpoint_is_used_when_the_newest_cannot_be() {
    let one = Head::alice(1, [0; 32], 1).start();
    let one = one.commit(&inbox("one")).close();
    let two = Head::alice(2, one.chain, one.next).start();
    let two = two.commit(&inbox("two")).close();
    let older = checkpoint(&one, 1, 2, &inbox("older")[0]);
    let mut newer = checkpoint(&two, 1, 3, &inbox("newer")[0]);
    let three = Head::alice(3, two.chain, two.next).start();
    let read = |newer: &[u8], segments: &[(&str, &[u8])]| {
        let checkpoints = [("1.ckp", older.as_slice()), ("2.ckp", newer)];
        mailboxes(&journal(&[checkpoints.as_slice(), segments].concat()))
    };
    let (names, report) = read(&newer, &[("3.seg", &three.bytes)]);
    assert_eq!((names, of_alice(&report)), (vec!["newer".into()], vec![]));
    newer[500] ^= 1;
    let segments = [
        ("2.seg", two.bytes.as_slice()),
        ("3.seg", three.bytes.as_slice()),
    ];
    assert_eq!(read(&newer, &segments).0, ["two"]);
    assert_eq!(read(&newer, &segments[1..]).0, ["older"]);
}

#[test]
fn one_account_rolled_back_alone_shows() {
    let mut tree = volume().0;
    // Commit 3 is in segment 2, and the server's journal has seen it.
    tree.retain(|path, _| !path.ends_with("2.seg") && !path.ends_with("3.seg"));
    let report = check(&tree, Some(&recovery()));
    says(
        &report,
        "ends at commit 2, and the server's journal has seen commit 3",
    );
}

#[test]
fn a_swapped_object_is_caught_and_kept_apart() {
    let mut tree = volume().0;
    let forged = File {
        key: ALICE_NEXT,
        ..File::object(1, 1, b"Subject: Forged\r\n\r\n")
    };
    tree.insert(object_path(&ALICE, &id(1)), forged.seal());
    let (out, report) = read(&tree);
    says(&report, "the commitment is another");
    assert!(!out.contains_key("alice/mail/Inbox/1.eml"));
    let apart = format!("alice/unnamed/{}.eml", hex::encode(id(1)));
    assert_eq!(out[&apart], b"Subject: Forged\r\n\r\n");

    // And one under another's name, or gone.
    let mut tree = volume().0;
    let other = tree[&object_path(&ALICE, &id(1))].clone();
    tree.insert(object_path(&ALICE, &id(3)), other);
    tree.remove(&object_path(&ALICE, &id(2)));
    let report = check(&tree, Some(&recovery()));
    says(&report, "says it's another file");
    says(&report, "1 message(s) are lost");
}

/// Anyone who names a mailbox may pick what another one gets when its own name is taken.
#[test]
fn mailboxes_never_share_a_directory() {
    let third = [0xd9; 16];
    let boxes = vec![
        mailbox(&[0xd1; 16], "X", None),
        mailbox(&[0xd2; 16], &format!("X-{}", hex::encode(third)), None),
        mailbox(&third, "X", None),
    ];
    let one = Head::alice(1, [0; 32], 1).start().commit(&[boxes]);
    let (out, _) = read(&journal(&[("1.seg", &one.bytes)]));
    let listed = out.keys().filter(|p| p.ends_with("/messages.json"));
    assert_eq!(listed.count(), 3, "{:?}", out.keys());
}

#[test]
fn what_is_misplaced_still_comes_out() {
    let mut tree = volume().0;
    // An object on another's shelf, and a message in a mailbox that no record has.
    let object = tree.remove(&object_path(&ALICE, &id(1))).unwrap();
    let shelf = format!("{}/objects/ff/{}", writer::dir(&ALICE), hex::encode(id(1)));
    tree.insert(shelf, object);
    let (out, report) = read(&tree);
    says(&report, "isn't in the directory its id starts with");
    assert_eq!(bodies(out), expected());

    let file = File::object(1, 1, PLAIN).seal();
    let stray = writer::message(1, &file, PLAIN.len(), &[(INBOX, 1)], &[]);
    let one = Head::alice(1, [0; 32], 1).start().commit(&[vec![stray]]);
    let mut tree = journal(&[("1.seg", &one.bytes)]);
    tree.insert(object_path(&ALICE, &id(1)), file);
    let (out, report) = read(&tree);
    says(&report, "is in a mailbox that isn't there");
    let kept = out.values().filter(|body| *body == PLAIN).count();
    assert_eq!(kept, 1);
}

#[test]
fn the_newer_keyring_wins() {
    let mut tree = volume().0;
    let older = tree["keyring"].clone();
    // The newer one, in the second place, has no key of Alice's: she was erased.
    let body = {
        let root = writer::bytes(&hopmail_reader::key_id(&ROOT));
        let key = writer::bytes(&writer::SERVER_KEY.0);
        let value = writer::bytes(&writer::SERVER_KEY.1);
        let server = writer::bytes(&hopmail_reader::SERVER);
        cbor!({ 0 => root, 1 => [[key, server, 1, value, 1, writer::NOW]] }).unwrap()
    };
    let newer = File {
        purpose: 3,
        key: (hopmail_reader::key_id(&ROOT), ROOT),
        account: hopmail_reader::SERVER,
        fields: vec![(9, 2.into())],
        ..File::object(2, 16, &writer::cbor(&body))
    };
    tree.insert("keyring.2".to_owned(), newer.seal());
    let (_, report) = read(&tree);
    says(&report, "keyring: is older than the other copy");
    says(&report, "needs key");

    // Of the same generation, they can't both be right.
    let same = File {
        fields: vec![(9, 1.into())],
        ..newer
    };
    tree.insert("keyring.2".to_owned(), same.seal());
    assert!(tree["keyring"] == older);
    says(
        &check(&tree, Some(&recovery())),
        "the other copy's generation, and other contents",
    );
}

#[test]
fn the_command_says_how_it_went() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let dir = tempfile::tempdir().unwrap();
    let (at, out) = (dir.path().join("volume"), dir.path().join("out"));
    save(&volume().0, &at);
    let run = |args: &[&std::ffi::OsStr], typed: &str| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_hopmail-reader"));
        let command = command.args(args).stdin(Stdio::piped());
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // It may be gone before it reads anything.
        let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
        let done = child.wait_with_output().unwrap();
        let said = [done.stdout, done.stderr].concat();
        (done.status.code(), String::from_utf8(said).unwrap())
    };
    let typed = KeyText::new(written("HOPRECOVERY1", &RECOVERY) + "\n");
    let (extract, verify) = ("extract".as_ref(), "verify".as_ref());
    let (code, said) = run(&[extract, at.as_ref(), out.as_ref()], &typed);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("3 messages in 1 accounts"), "{said}");
    assert_eq!(bodies(load(&out)), expected());

    assert_eq!(
        run(&[verify, at.as_ref()], "HOPRECOVERY1-AAAA\n").0,
        Some(2)
    );
    assert_eq!(
        run(&[verify, at.as_ref(), "--no-key".as_ref()], "").0,
        Some(0)
    );
    std::fs::write(at.join("keyring"), b"gone").unwrap();
    let (code, said) = run(&[verify, at.as_ref()], &typed);
    assert_eq!(code, Some(1));
    assert!(
        said.contains("DAMAGE: keyring: isn't a hopmail container"),
        "{said}"
    );
}

/// The disk is full, say: what was found until then is still said, and that the output isn't whole.
#[test]
fn a_write_that_fails_partway_keeps_the_report() {
    use std::process::Command;

    let dir = tempfile::tempdir().unwrap();
    let (at, out, key) = (
        dir.path().join("volume"),
        dir.path().join("out"),
        dir.path().join("key"),
    );
    let mut tree = volume().0;
    tree.remove("keyring.2");
    save(&tree, &at);
    std::fs::write(&key, written("HOPRECOVERY1", &RECOVERY)).unwrap();
    // No file may have more than 64 KiB, and two messages do.
    let done = Command::new("bash")
        .args(["-c", "trap '' XFSZ; ulimit -f 64; exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_hopmail-reader"))
        .args([
            "extract".as_ref(),
            at.as_os_str(),
            out.as_ref(),
            "--key-file".as_ref(),
            key.as_ref(),
        ])
        .output()
        .unwrap();
    let said = String::from_utf8(done.stdout).unwrap();
    let why = String::from_utf8(done.stderr).unwrap();
    assert_eq!(done.status.code(), Some(3), "{said}{why}");
    assert!(said.contains("DAMAGE: keyring.2: is missing"), "{said}");
    assert!(said.contains("messages in 1 accounts"), "{said}");
    assert!(why.contains("the output isn't complete"), "{why}");
    assert!(out.join("alice/mail/Inbox/1.eml").is_file());
}
