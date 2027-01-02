//! Splitting text into words and folding them (SEA.5).

use unicode_normalization::UnicodeNormalization as _;
use unicode_normalization::char::is_combining_mark;
use unicode_segmentation::UnicodeSegmentation as _;

use crate::limits::{MAX_TEXT, MAX_WORD};

/// Folding makes some characters longer, for a moment or for good. Only text made for it grows more
/// than this on the whole.
const MAX_FOLDED: usize = 4 * MAX_TEXT;

/// The folded words of `text` in order, at most `room`, and whether that was all of them.
pub(crate) fn split(text: &str, room: usize) -> (Vec<String>, bool) {
    let (folded, mut whole) = fold(text, MAX_FOLDED);
    let mut words = Words::default();
    for piece in folded.split_word_bounds() {
        // Unicode keeps `report_2024.pdf` and `l'amour` whole, and then nobody finds `2024`.
        for c in piece.chars() {
            words.push(c);
            if words.done.len() > room {
                break;
            }
        }
        // Unicode puts a break around each character of a language without spaces, so a run of them
        // goes on over it.
        if !words.pairs {
            words.end();
        }
        if words.done.len() > room {
            break;
        }
    }
    words.end();
    if words.done.len() > room {
        words.done.truncate(room);
        whole = false;
    }
    (words.done, whole)
}

/// Without case, accents and width. The same letters come out of any way to write them. Stops
/// at `max` bytes, and says whether that was all.
fn fold(text: &str, max: usize) -> (String, bool) {
    let mut folded = String::with_capacity(text.len());
    for c in text.nfkd().filter(|c| !is_dropped(*c)) {
        if folded.len() >= max {
            return (folded.nfc().collect(), false);
        }
        // Up and down again: `ß` is `SS`, and both forms of a small sigma have one capital. Down
        // first, because a capital `ẞ` stays what it is on the way up.
        let small = c.to_lowercase().flat_map(char::to_uppercase);
        for c in small.flat_map(char::to_lowercase) {
            match c {
                // Letters with an accent that Unicode doesn't take apart.
                'ø' => folded.push('o'),
                'ł' => folded.push('l'),
                'đ' => folded.push('d'),
                'ħ' => folded.push('h'),
                'æ' => folded.push_str("ae"),
                'œ' => folded.push_str("oe"),
                c => folded.push(c),
            }
        }
    }
    // Puts Korean syllables and Japanese voiced letters together again.
    (folded.nfc().collect(), true)
}

/// Accents, and marks a reader doesn't see. Vowel signs of Indic scripts and Japanese voicing marks
/// are combining marks too, but without them it's another word.
fn is_dropped(c: char) -> bool {
    matches!(c,
        '\u{300}'..='\u{36F}'
        | '\u{1AB0}'..='\u{1AFF}'
        | '\u{1DC0}'..='\u{1DFF}'
        | '\u{20D0}'..='\u{20FF}'
        | '\u{FE20}'..='\u{FE2F}'
        // Points and vowels that Hebrew and Arabic are mostly written without, and Arabic's
        // letter-stretcher.
        | '\u{591}'..='\u{5BD}' | '\u{5BF}' | '\u{5C1}'..='\u{5C2}' | '\u{5C4}'..='\u{5C5}' | '\u{5C7}'
        | '\u{640}' | '\u{64B}'..='\u{65F}' | '\u{670}'
        // Soft hyphen, joiners, byte order mark and variation selectors.
        | '\u{AD}' | '\u{200C}'..='\u{200F}' | '\u{2060}' | '\u{FEFF}' | '\u{FE00}'..='\u{FE0F}')
}

/// Chinese, Japanese, Thai, Lao, Burmese and Khmer. Korean has spaces.
fn is_unspaced(c: char) -> bool {
    matches!(c,
        '\u{E00}'..='\u{EFF}'
        | '\u{1000}'..='\u{109F}'
        | '\u{1780}'..='\u{17FF}'
        | '\u{3005}'..='\u{3007}'
        | '\u{3040}'..='\u{30FF}'
        | '\u{31F0}'..='\u{31FF}'
        | '\u{3400}'..='\u{4DBF}'
        | '\u{4E00}'..='\u{9FFF}'
        | '\u{F900}'..='\u{FAFF}'
        | '\u{20000}'..='\u{3FFFF}')
}

#[derive(Default)]
struct Words {
    done: Vec<String>,
    word: String,
    chars: usize,
    /// Whether `word` is from a language without spaces. It's then only the last character, and
    /// `chars` counts the whole run.
    pairs: bool,
}

impl Words {
    fn push(&mut self, c: char) {
        let is_mark = is_combining_mark(c);
        if !c.is_alphanumeric() && !is_mark {
            return self.end();
        }
        let unspaced = is_unspaced(c);
        if is_mark && !unspaced && (self.chars == 0 || self.pairs) {
            // It marks nothing, or a letter that never has one of its kind.
            return;
        }
        // A mark goes with the letter it's on, whatever script it's from. Without one it stands for
        // itself, and what follows has no part in it.
        if self.pairs != unspaced && (!is_mark || self.chars == 0) {
            self.end();
            self.pairs = unspaced;
        }
        self.chars += 1;
        if self.pairs {
            let last = self.word.chars().next();
            if let Some(last) = last {
                self.done.push(String::from_iter([last, c]));
            }
            self.word.clear();
            self.word.push(c);
        } else if self.chars <= MAX_WORD {
            self.word.push(c);
        }
    }

    fn end(&mut self) {
        // The last character of a run is in a pair already, unless it's the only one.
        let is_word = !self.pairs || self.chars == 1;
        if is_word && self.word.contains(char::is_alphanumeric) {
            self.done.push(std::mem::take(&mut self.word));
        }
        self.word.clear();
        self.chars = 0;
        self.pairs = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::MAX_WORDS;

    fn words(text: &str) -> Vec<String> {
        let (words, whole) = split(text, MAX_WORDS);
        assert!(whole);
        words
    }

    #[test]
    fn folds_case_accents_and_width() {
        for (one, other) in [
            ("CAFÉ", "cafe\u{301}"),
            ("Straße", "STRASSE"),
            ("STRAẞE", "strasse"),
            ("ＦＡＸ１２", "fax12"),
            ("ｶﾞｲﾄﾞ", "ガイド"),
            ("ΟΔΟΣ", "οδός"),
            ("İstanbul ılık", "istanbul ilik"),
            ("Søren Łódź Ærø", "soren lodz aero"),
            ("ﬁnance", "finance"),
            ("Ёлка", "елка"),
            ("co\u{ad}operate", "cooperate"),
            ("مُحَمَّد", "محمد"),
            ("한국어", "\u{1112}\u{1161}\u{11ab}국어"),
        ] {
            assert_eq!(words(one), words(other), "{one}");
        }
        assert_eq!(words("CAFÉ"), ["cafe"]);
        assert_eq!(words("Crème brûlée"), ["creme", "brulee"]);
    }

    #[test]
    fn keeps_marks_that_make_another_word() {
        assert_ne!(words("की"), words("का"));
        assert_ne!(words("がき"), words("かき"));
        assert_eq!(words("हिन्दी भाषा").len(), 2);
        // Alone, after something that isn't a letter.
        assert_eq!(words("a'\u{e34}b"), ["a", "\u{e34}", "b"]);
    }

    #[test]
    fn splits_at_spaces_and_punctuation() {
        assert_eq!(
            words("ada@example.org sent report_2024.pdf — l'amour, l’amour!"),
            [
                "ada", "example", "org", "sent", "report", "2024", "pdf", "l", "amour", "l",
                "amour"
            ]
        );
        assert_eq!(words(" \u{300} -- … 😀 "), [""; 0]);
    }

    #[test]
    fn cuts_languages_without_spaces_into_pairs() {
        assert_eq!(words("東京タワー"), ["東京", "京タ", "タワ", "ワー"]);
        assert_eq!(words("東京、京都"), ["東京", "京都"]);
        assert_eq!(words("東京 京都"), ["東京", "京都"]);
        assert_eq!(words("木"), ["木"]);
        assert_eq!(
            words("iPhone用ケース15"),
            ["iphone", "用ケ", "ケー", "ース", "15"]
        );
        assert_eq!(words("ไทย"), ["ไท", "ทย"]);
        assert_eq!(words("한국어 메일"), ["한국어", "메일"]);
    }

    /// A query for part of a run finds it, which is what the pairs are for.
    #[test]
    fn a_phrase_without_spaces_is_found() {
        let text = words("昨日東京都で会議");
        let query = words("東京都");
        assert!(text.windows(query.len()).any(|w| w == query));
    }

    #[test]
    fn cuts_a_long_word_the_same_everywhere() {
        let exact = "x".repeat(MAX_WORD);
        assert_eq!(words(&exact), std::slice::from_ref(&exact));
        assert_eq!(words(&format!("{exact}y")), std::slice::from_ref(&exact));
        assert_eq!(words(&format!("{exact}y z")), [exact, "z".into()]);
    }

    #[test]
    fn stops_at_the_room_given() {
        assert_eq!(
            split("a b c", 3),
            (vec!["a".into(), "b".into(), "c".into()], true)
        );
        assert_eq!(split("a b c", 2), (vec!["a".into(), "b".into()], false));
        assert_eq!(split("東京都", 1), (vec!["東京".into()], false));
        assert_eq!(split("", 0), (vec![], true));
        assert_eq!(split("a", 0), (vec![], false));
    }

    #[test]
    fn stops_when_folding_makes_it_too_long() {
        // One character that stands for eighteen.
        let long = "\u{FDFA}".repeat(10);
        let (all, whole) = fold(&long, 1000);
        assert!(whole && all.len() > 300);
        let (folded, whole) = fold(&long, 100);
        assert!(!whole && folded.len() < 104 && all.starts_with(&folded));
    }
}
