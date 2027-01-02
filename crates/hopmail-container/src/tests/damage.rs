//! Every byte changed and every truncation is an error, and no wrong byte comes out (STO.3).

use super::*;
use crate::read::check_closed;

/// Tries every way to read `bytes`, a damaged copy of a file holding `body`.
fn refused(bytes: &[u8], body: &[u8], what: &str) {
    assert!(check_closed(bytes).is_err(), "{what}: the trailer matches");
    let Ok(mut reader) = open(bytes) else {
        return;
    };
    assert!(reader.body().is_err(), "{what}: the body was read");
    // A range that the damage doesn't touch may be read, but then it's right.
    for start in (0..body.len()).step_by(20_000) {
        if let Ok(part) = reader.range(start as u64, 20_000) {
            let end = body.len().min(start + 20_000);
            assert!(*part == body[start..end], "{what}: wrong bytes at {start}");
        }
    }
}

#[test]
fn every_byte_flipped_in_a_small_file() {
    for body in [noise(1000), text(3000)] {
        let good = sealed(&about(), &body);
        assert_eq!(good.len(), 4096);
        for at in 0..good.len() {
            for bit in [0x01, 0x80] {
                let mut bad = good.clone();
                bad[at] ^= bit;
                refused(&bad, &body, &format!("byte {at}"));
            }
        }
    }
}

#[test]
fn every_truncation_of_a_small_file() {
    let body = noise(1000);
    let good = sealed(&about(), &body);
    for len in 0..good.len() {
        refused(&good[..len], &body, &format!("cut to {len}"));
    }
    refused(&[&good[..], &[0]].concat(), &body, "a byte more");
}

#[test]
fn segments_lost_swapped_or_repeated() {
    const SEALED: usize = 65_536 + 16;
    for body in [noise(200_000), text(400_000)] {
        let good = sealed(&about(), &body);
        let segment = |i: usize| 96 + i * SEALED..96 + (i + 1) * SEALED;
        // With a trailer that matches, as someone who can write to the disk would leave it.
        let forged = |middle: &[&[u8]]| {
            let mut out = [&[&good[..96]], middle].concat().concat();
            let trailer = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &out);
            out.extend(trailer.as_ref());
            out
        };
        let (a, b, c) = (&good[segment(0)], &good[segment(1)], &good[segment(2)]);
        let rest = &good[segment(2).end..good.len() - 32];
        assert_eq!(forged(&[a, b, c, rest]), good);
        for (what, bad) in [
            ("the end lost", forged(&[a, b, c])),
            ("the middle lost", forged(&[a, c, rest])),
            ("swapped", forged(&[a, c, b, rest])),
            ("repeated", forged(&[a, b, b, c, rest])),
            ("only the first", forged(&[a])),
        ] {
            check_closed(&bad[..]).unwrap();
            let Ok(mut reader) = open(&bad) else { continue };
            assert!(reader.body().is_err(), "{what}");
            if what != "swapped" {
                // Its length is wrong, so not even a sound part is given.
                assert!(reader.range(0, 10).is_err(), "{what}");
            }
        }
        for at in (0..good.len()).step_by(4099) {
            let mut bad = good.clone();
            bad[at] ^= 0x10;
            refused(&bad, &body, &format!("byte {at}"));
        }
        for len in (0..good.len()).step_by(16_381) {
            refused(&good[..len], &body, &format!("cut to {len}"));
        }
    }
}

#[test]
fn unknown_headers_are_named() {
    let good = sealed(&about(), b"x");
    let message = |at: usize, value: u8| {
        let mut bad = good.clone();
        bad[at] = value;
        open(&bad).err().unwrap().to_string()
    };
    assert_eq!(message(0, 0), "not a container");
    assert_eq!(message(9, 2), "container version 2 isn't known here");
    assert_eq!(
        message(11, 2),
        "sealed to recipients (suite 2), which this build can't open"
    );
    assert_eq!(message(11, 3), "suite 3 isn't known here");
    assert_eq!(message(12, 14), "the segment size isn't known here");
    assert_eq!(message(13, 8), "the purpose isn't known here");
    assert_eq!(message(13, 6), "damaged: relayed mail without recipients");
    assert_eq!(message(15, 1), "damaged: recipients in suite 1");
}
