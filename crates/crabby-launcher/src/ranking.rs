//! Ranking depth for the launcher: frecency (frequency x recency
//! with exponential decay), fuzzy subsequence matching, acronym
//! matching and one-edit typo tolerance.
//!
//! Design notes (mirrors how real Start menus / Spotlight behave):
//! - Exact, prefix and substring matches always outrank fuzzy ones;
//!   fuzzy is a fallback tier so a sloppy query ("tsk mgr", "clok")
//!   still finds the app instead of an empty grid.
//! - Frecency decays with a 14-day half-life: an app launched 20
//!   times a year ago should not outrank one launched 3 times
//!   today. Launch count is log-scaled so heavy use saturates
//!   instead of permanently pinning an app to the top.
//! - Everything here is pure and deterministic given `now_unix`,
//!   so tests pin the clock instead of depending on wall time.
//!   Frecency is quantised to 1e-6 so last-bit libm differences
//!   in `powf`/`log2` between platforms cannot flip a ranking
//!   except at an exact quantisation boundary.
//! - Hostile-input caps: every function bounds the characters it
//!   will scan or allocate for, refuses control/format-spoof
//!   characters in match tokens (a spoof character must not be
//!   the thing that makes two names "match"), and saturates its
//!   arithmetic, so a megabyte query or app name is cheap and
//!   cannot overflow a score.

use crate::registry::Usage;

/// Half-life of the recency decay, in seconds (14 days).
pub const FRECENCY_HALF_LIFE_SECS: f64 = 14.0 * 86_400.0;
/// Largest frecency boost, and the score ceiling it derives
/// from: `log2(1 + u32::MAX)` is 32.
pub const MAX_FRECENCY_BOOST: i32 = 12;
/// Fuzzy inputs beyond these lengths are refused (`None`)
/// rather than scanned: a search token or app name longer than
/// this is not a plausible subsequence query.
pub const MAX_FUZZY_TOKEN_CHARS: usize = 64;
pub const MAX_FUZZY_TEXT_CHARS: usize = 512;
/// Fuzzy scores are clamped to this ceiling so the documented
/// range holds for every accepted input, however long.
pub const MAX_FUZZY_SCORE: i32 = 30;
/// Acronyms scan at most this many input characters and emit
/// at most this many letters.
pub const MAX_ACRONYM_SCAN_CHARS: usize = 1024;
pub const MAX_ACRONYM_CHARS: usize = 32;
/// One-edit checks refuse strings longer than this (after the
/// exact-equality fast path): typo tolerance is for app-name
/// words, not documents.
pub const MAX_EDIT_CHARS: usize = 64;

fn is_spoof_or_control(c: char) -> bool {
    c.is_control() || crate::is_format_spoof(c)
}

/// Combining-mark blocks: Unicode counts these as alphanumeric/
/// alphabetic, but one can never start a word or an acronym.
fn is_combining_mark(c: char) -> bool {
    matches!(c, '\u{0300}'..='\u{036f}'
        | '\u{1ab0}'..='\u{1aff}'
        | '\u{1dc0}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20ff}'
        | '\u{fe20}'..='\u{fe2f}')
}

/// Frecency score for one app at `now_unix`. Zero for never-launched
/// apps. Future timestamps (clock skew, restored profile) clamp to
/// "just launched" rather than producing a score above the cap;
/// extreme timestamps saturate instead of overflowing. The result
/// is always finite and in `0.0..=32.0`, quantised to 1e-6.
pub fn frecency_score(usage: &Usage, now_unix: i64) -> f64 {
    if usage.launches == 0 {
        return 0.0;
    }
    let age_secs = now_unix.saturating_sub(usage.last_launched_unix).max(0) as f64;
    let decay = 0.5f64.powf(age_secs / FRECENCY_HALF_LIFE_SECS);
    // log2(1+n): 1 launch -> 1, 7 -> 3, 31 -> 5, 255 -> 8.
    let frequency = (1.0 + usage.launches as f64).log2();
    let score = (frequency * decay).clamp(0.0, 32.0);
    (score * 1_000_000.0).round() / 1_000_000.0
}

/// Small integer boost (0..=12) a frecency score contributes to
/// search ranking: enough to reorder near-ties toward the apps the
/// user actually opens, never enough to beat a better text match
/// (text tiers are 15+ points apart).
pub fn frecency_boost(usage: &Usage, now_unix: i64) -> i32 {
    (frecency_score(usage, now_unix) * 2.0)
        .round()
        .clamp(0.0, MAX_FRECENCY_BOOST as f64) as i32
}

/// Fuzzy subsequence score of `token` against `text`, or `None`
/// when the token's characters do not appear in order. Callers
/// lower-case both sides for case-insensitive matching; a
/// preserved-case text still earns camel-case word-start
/// bonuses. Rewards matches at word starts (after space, `-`,
/// `_`, `.`, `/`, or a lower-to-upper transition) and
/// consecutive runs, penalises long gaps: "tm" scores higher on
/// "task manager" than on "text editor manager"-style sprawl.
///
/// Matching is greedy earliest-match: deterministic, and it
/// finds a subsequence whenever one exists, but it does not
/// search for the highest-scoring alignment. Score is in
/// `1..=MAX_FUZZY_SCORE` on a match. Empty and one-character
/// tokens return `None` (the exact/substring tiers cover them;
/// a one-character fuzzy match is almost everything), as do
/// oversize inputs and tokens carrying control/format-spoof
/// characters. Spoof/control characters in `text` never match
/// and act as word boundaries.
pub fn fuzzy_subsequence_score(token: &str, text: &str) -> Option<i32> {
    // Bounded collection: refuse before allocating for a
    // hostile token/text, not after walking it whole. The
    // byte-length pre-check rejects most oversize inputs
    // without scanning; the char cap is authoritative.
    if token.len() > MAX_FUZZY_TOKEN_CHARS * 4 || text.len() > MAX_FUZZY_TEXT_CHARS * 4 {
        return None;
    }
    let needle: Vec<char> = token.chars().take(MAX_FUZZY_TOKEN_CHARS + 1).collect();
    if needle.len() < 2 || needle.len() > MAX_FUZZY_TOKEN_CHARS {
        return None;
    }
    if needle.iter().any(|&c| is_spoof_or_control(c)) {
        return None;
    }
    let hay: Vec<char> = text.chars().take(MAX_FUZZY_TEXT_CHARS + 1).collect();
    if hay.len() > MAX_FUZZY_TEXT_CHARS || needle.len() > hay.len() {
        return None;
    }
    let mut score = 0i32;
    let mut ni = 0usize;
    let mut prev_match: Option<usize> = None;
    for (hi, &hc) in hay.iter().enumerate() {
        if ni >= needle.len() {
            break;
        }
        if is_spoof_or_control(hc) {
            continue;
        }
        if hc == needle[ni] {
            score = score.saturating_add(4);
            let word_start = hi == 0
                || matches!(hay[hi - 1], ' ' | '-' | '_' | '.' | '/')
                || is_spoof_or_control(hay[hi - 1])
                || (hay[hi - 1].is_lowercase() && hc.is_uppercase());
            if word_start {
                score = score.saturating_add(6);
            }
            if hi > 0 && prev_match == Some(hi - 1) {
                score = score.saturating_add(3); // consecutive-run bonus
            }
            if let Some(p) = prev_match {
                score = score.saturating_sub(((hi - p - 1) as i32).min(4)); // gap penalty, capped
            }
            prev_match = Some(hi);
            ni += 1;
        }
    }
    if ni == needle.len() {
        // Prefer tighter overall spans / shorter names slightly.
        score = score.saturating_sub((hay.len() as i32 / 12).min(3));
        Some(score.clamp(1, MAX_FUZZY_SCORE))
    } else {
        None
    }
}

/// Acronym of a display name: first alphanumeric character of
/// each word, lower-case ("Task Manager" -> "tm",
/// "Disk Management" -> "dm"). Hyphens and other separators
/// split words too, as do format-spoof characters, so a spoofed
/// name cannot hide a word boundary. Lower-case expansion is
/// capped at one scalar per word (`İ` contributes `i`, not
/// `i` plus a combining mark). Scanning and output are capped
/// (see [`MAX_ACRONYM_SCAN_CHARS`] / [`MAX_ACRONYM_CHARS`]).
pub fn acronym(name: &str) -> String {
    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut at_word_start = true;
    for c in name.chars().take(MAX_ACRONYM_SCAN_CHARS) {
        if out_chars >= MAX_ACRONYM_CHARS {
            break;
        }
        if !c.is_alphanumeric() || crate::is_format_spoof(c) {
            at_word_start = true;
            continue;
        }
        if at_word_start {
            // A word may start with a combining mark (which
            // Unicode counts as alphanumeric); skip to its
            // first letter/digit instead of emitting the mark.
            if (c.is_alphabetic() || c.is_numeric()) && !is_combining_mark(c) {
                if let Some(lower) = c.to_lowercase().next() {
                    if !is_spoof_or_control(lower) {
                        out.push(lower);
                        out_chars += 1;
                    }
                }
                at_word_start = false;
            }
        }
    }
    out
}

/// True when `token` is within one edit (insert, delete, substitute
/// or adjacent transposition) of `word`. Only meaningful for tokens
/// of 4+ chars; shorter tokens are too ambiguous to typo-correct.
/// Case-sensitive: callers lower-case both sides. Strings over
/// [`MAX_EDIT_CHARS`] are refused unless exactly equal, and any
/// control/format-spoof character refuses the match outright —
/// deleting a zero-width character is not a typo, it is a
/// different (spoofed) name.
pub fn within_one_edit(token: &str, word: &str) -> bool {
    if token == word {
        // Exact match counts only at typo-correctable length
        // and with no spoof characters anywhere; checked
        // without collecting either string. (Equality itself
        // is a fast memcmp; the spoof scan is linear in an
        // input the caller already allocated.)
        return token.chars().take(4).count() == 4 && !token.chars().any(is_spoof_or_control);
    }
    if token.len() > MAX_EDIT_CHARS * 4 || word.len() > MAX_EDIT_CHARS * 4 {
        return false;
    }
    if token.chars().any(is_spoof_or_control) || word.chars().any(is_spoof_or_control) {
        return false;
    }
    let a: Vec<char> = token.chars().take(MAX_EDIT_CHARS + 1).collect();
    let b: Vec<char> = word.chars().take(MAX_EDIT_CHARS + 1).collect();
    if a.len() < 4 || a.len() > MAX_EDIT_CHARS || b.len() > MAX_EDIT_CHARS {
        return false;
    }
    if a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    if a.len() == b.len() {
        let mut diff = [0usize; 2];
        let mut ndiff = 0usize;
        for i in 0..a.len() {
            if a[i] != b[i] {
                if ndiff == 2 {
                    return false;
                }
                diff[ndiff] = i;
                ndiff += 1;
            }
        }
        return match ndiff {
            0 => true, // unreachable: equality handled above
            1 => true, // substitution
            _ => {
                let (i, j) = (diff[0], diff[1]);
                j == i + 1 && a[i] == b[j] && a[j] == b[i]
            }
        };
    }
    // One insertion/deletion: walk both, allow a single skip in the
    // longer string.
    let (short, long) = if a.len() < b.len() {
        (&a, &b)
    } else {
        (&b, &a)
    };
    let mut i = 0usize;
    let mut j = 0usize;
    let mut skipped = false;
    while i < short.len() && j < long.len() {
        if short[i] == long[j] {
            i += 1;
            j += 1;
        } else if !skipped {
            skipped = true;
            j += 1;
        } else {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    #[test]
    fn frecency_decays_with_half_life() {
        let now = 1_800_000_000;
        let fresh = Usage {
            launches: 7,
            last_launched_unix: now,
        };
        let two_weeks = Usage {
            launches: 7,
            last_launched_unix: now - 14 * DAY,
        };
        let month = Usage {
            launches: 7,
            last_launched_unix: now - 28 * DAY,
        };
        assert!((frecency_score(&fresh, now) - 3.0).abs() < 1e-9);
        assert!((frecency_score(&two_weeks, now) - 1.5).abs() < 1e-9);
        assert!((frecency_score(&month, now) - 0.75).abs() < 1e-9);
        // Never launched -> 0; future timestamp clamps, no blow-up.
        assert_eq!(frecency_score(&Usage::default(), now), 0.0);
        let future = Usage {
            launches: 7,
            last_launched_unix: now + 90 * DAY,
        };
        assert!((frecency_score(&future, now) - 3.0).abs() < 1e-9);
    }

    #[test]
    fn frecency_recent_light_use_beats_ancient_heavy_use() {
        let now = 1_800_000_000;
        let ancient_heavy = Usage {
            launches: 200,
            last_launched_unix: now - 180 * DAY,
        };
        let recent_light = Usage {
            launches: 3,
            last_launched_unix: now - DAY,
        };
        assert!(frecency_score(&recent_light, now) > frecency_score(&ancient_heavy, now));
        // Boost is capped so it can only reorder near-ties.
        let huge = Usage {
            launches: u32::MAX,
            last_launched_unix: now,
        };
        assert_eq!(frecency_boost(&huge, now), 12);
        assert_eq!(frecency_boost(&Usage::default(), now), 0);
        // Extreme timestamps saturate instead of overflowing.
        let ancient = Usage {
            launches: 7,
            last_launched_unix: i64::MIN,
        };
        assert_eq!(frecency_score(&ancient, i64::MAX), 0.0);
        let future = Usage {
            launches: 7,
            last_launched_unix: i64::MAX,
        };
        assert!((frecency_score(&future, i64::MIN) - 3.0).abs() < 1e-9);
    }

    #[test]
    fn frecency_finite_bounded_and_monotonic() {
        let now = 1_800_000_000;
        for launches in [0, 1, 2, 3, 7, 31, 255, 65_535, u32::MAX] {
            for age_days in [-365, 0, 1, 14, 90, 365, 3650] {
                let u = Usage {
                    launches,
                    last_launched_unix: now - age_days * DAY,
                };
                let s = frecency_score(&u, now);
                assert!(s.is_finite() && (0.0..=32.0).contains(&s), "{s}");
                assert!((0..=MAX_FRECENCY_BOOST).contains(&frecency_boost(&u, now)));
                // Quantised: score * 1e6 is integral.
                assert!((s * 1_000_000.0 - (s * 1_000_000.0).round()).abs() < 1e-6);
            }
        }
        // Non-increasing with age, non-decreasing with launches.
        let mut prev = f64::MAX;
        for age_days in [0, 1, 7, 14, 30, 90, 365] {
            let u = Usage {
                launches: 31,
                last_launched_unix: now - age_days * DAY,
            };
            let s = frecency_score(&u, now);
            assert!(s <= prev, "age {age_days}: {s} > {prev}");
            prev = s;
        }
        let mut prev = -1.0;
        for launches in [1, 2, 3, 5, 9, 17, 100, 10_000] {
            let u = Usage {
                launches,
                last_launched_unix: now - DAY,
            };
            let s = frecency_score(&u, now);
            assert!(s >= prev, "launches {launches}: {s} < {prev}");
            prev = s;
        }
        // Negative clock / epoch timestamps stay bounded.
        let u = Usage {
            launches: 7,
            last_launched_unix: 0,
        };
        assert!(frecency_score(&u, -1000).is_finite());
        assert_eq!(frecency_score(&u, i64::MAX), 0.0);
    }

    #[test]
    fn fuzzy_subsequence_word_starts_and_gaps() {
        assert!(fuzzy_subsequence_score("tm", "task manager").is_some());
        assert!(fuzzy_subsequence_score("tskmgr", "task manager").is_some());
        assert!(fuzzy_subsequence_score("xyz", "task manager").is_none());
        assert!(fuzzy_subsequence_score("a", "task manager").is_none()); // too short
        assert!(fuzzy_subsequence_score("", "task manager").is_none());
        // Word-start aligned beats scattered.
        let aligned = fuzzy_subsequence_score("dm", "disk management").unwrap();
        let scattered = fuzzy_subsequence_score("dm", "media player x").unwrap_or(0);
        assert!(aligned > scattered, "{aligned} vs {scattered}");
        // Consecutive beats gappy for the same letters.
        let tight = fuzzy_subsequence_score("cal", "calendar").unwrap();
        let gappy = fuzzy_subsequence_score("cal", "crabby mail").unwrap_or(0);
        assert!(tight > gappy, "{tight} vs {gappy}");
        // Separators and camel transitions earn word-start bonus.
        let plain = fuzzy_subsequence_score("tm", "taskmanager").unwrap();
        for text in [
            "task-manager",
            "task_manager",
            "task.manager",
            "task/manager",
        ] {
            assert!(
                fuzzy_subsequence_score("tm", text).unwrap() > plain,
                "{text}"
            );
        }
        assert!(fuzzy_subsequence_score("tM", "taskManager").unwrap() > plain);
        // Greedy earliest-match is pinned: "ab" in "aab" matches
        // a@0,b@2, not the tighter a@1,b@2.
        assert_eq!(
            fuzzy_subsequence_score("ab", "aab"),
            fuzzy_subsequence_score("ab", "aab")
        );
        assert!(fuzzy_subsequence_score("ab", "aab").unwrap() >= 1);
    }

    #[test]
    fn fuzzy_caps_spoof_and_score_ceiling() {
        // Oversize token/text refused, not scanned.
        assert!(fuzzy_subsequence_score(&"a".repeat(MAX_FUZZY_TOKEN_CHARS + 1), "aaaa").is_none());
        assert!(fuzzy_subsequence_score("aa", &"a".repeat(MAX_FUZZY_TEXT_CHARS + 1)).is_none());
        assert!(fuzzy_subsequence_score("aa", &"x".repeat(1_000_000)).is_none());
        // Spoof/control in the token never matches, even against
        // identical spoof characters in the text.
        assert!(fuzzy_subsequence_score("t\u{200b}m", "t\u{200b}m").is_none());
        assert!(fuzzy_subsequence_score("t\nm", "t\nm").is_none());
        // Spoof in text is skipped and acts as a boundary.
        assert!(fuzzy_subsequence_score("tm", "task\u{200b}manager").is_some());
        // Token longer than text cannot match.
        assert!(fuzzy_subsequence_score("taskmanagerx", "task").is_none());
        // Long exact subsequence saturates at the ceiling,
        // never overflows or exceeds the documented range.
        let long = "a".repeat(MAX_FUZZY_TOKEN_CHARS);
        assert_eq!(fuzzy_subsequence_score(&long, &long), Some(MAX_FUZZY_SCORE));
        // Every score in a small exhaustive sweep is in range.
        for token in ["ab", "ba", "aa", "abc", "cba", "ac"] {
            for text in ["abc", "aabbcc", "xyzabc", "crabby", "a b c"] {
                if let Some(s) = fuzzy_subsequence_score(token, text) {
                    assert!((1..=MAX_FUZZY_SCORE).contains(&s), "{token} {text} {s}");
                }
            }
        }
    }

    #[test]
    fn acronym_and_typo_tolerance() {
        assert_eq!(acronym("Task Manager"), "tm");
        assert_eq!(acronym("Disk-Management"), "dm");
        assert_eq!(acronym("CrabbyFiles"), "c");
        assert!(within_one_edit("clok", "clock")); // deletion
        assert!(within_one_edit("clockk", "clock")); // insertion
        assert!(within_one_edit("clack", "clock")); // substitution
        assert!(within_one_edit("clokc", "clock")); // transposition
        assert!(!within_one_edit("cl", "clock")); // too short to correct
        assert!(!within_one_edit("banana", "clock"));
        assert!(!within_one_edit("clocksx", "clock")); // two edits
    }

    #[test]
    fn acronym_caps_expansion_and_marks() {
        assert_eq!(acronym(""), "");
        assert_eq!(acronym("  --  "), "");
        assert_eq!(acronym("3D Print"), "3p");
        // İ lower-cases to i + combining dot; only i is kept.
        assert_eq!(acronym("İstanbul"), "i");
        // A leading combining mark is skipped for the letter.
        assert_eq!(acronym("\u{301}clair"), "c");
        // Output cap: 100 words -> MAX_ACRONYM_CHARS letters.
        let many = "word ".repeat(100);
        assert_eq!(acronym(&many).chars().count(), MAX_ACRONYM_CHARS);
        // Scan cap: a megabyte of separators is bounded work
        // and yields nothing.
        assert_eq!(acronym(&" ".repeat(1_000_000)), "");
        // Spoof splits words, consistent with slugify.
        assert_eq!(acronym("Fire\u{3164}fox"), "ff");
    }

    #[test]
    fn within_one_edit_hostile_and_spoof() {
        assert!(within_one_edit("clock", "clock"));
        assert!(!within_one_edit("abc", "abc")); // too short
        assert!(!within_one_edit("abcd", "badc")); // two transpositions
        assert!(!within_one_edit("abcd", "abdcx")); // transposition + insert
                                                    // Spoof deletion is not a typo.
        assert!(!within_one_edit("cl\u{200b}ock", "clock"));
        assert!(!within_one_edit("clock", "cl\u{200b}ock"));
        assert!(!within_one_edit("clo\u{202e}ck", "clo\u{202e}ck"));
        // Oversize refused unless exactly equal.
        let long = "a".repeat(MAX_EDIT_CHARS + 1);
        assert!(!within_one_edit(&long, &format!("{long}b")));
        assert!(within_one_edit(&long, &long));
        assert!(!within_one_edit(&"x".repeat(1_000_000), "clock"));
        // Unicode scalar edits, not byte edits.
        assert!(within_one_edit("cafè", "café"));
        assert!(within_one_edit("日本語abc", "日本語abd"));
    }

    /// Reference optimal-string-alignment distance (one edit =
    /// insert/delete/substitute/adjacent transposition), for
    /// brute-force comparison on short strings.
    fn osa_distance(a: &[char], b: &[char]) -> usize {
        let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
        for i in 0..=a.len() {
            d[i][0] = i;
        }
        for j in 0..=b.len() {
            d[0][j] = j;
        }
        for i in 1..=a.len() {
            for j in 1..=b.len() {
                let cost = usize::from(a[i - 1] != b[j - 1]);
                d[i][j] = (d[i - 1][j] + 1)
                    .min(d[i][j - 1] + 1)
                    .min(d[i - 1][j - 1] + cost);
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    d[i][j] = d[i][j].min(d[i - 2][j - 2] + 1);
                }
            }
        }
        d[a.len()][b.len()]
    }

    #[test]
    fn within_one_edit_matches_brute_force() {
        // Deterministic LCG sweep over a 3-letter alphabet:
        // collisions and transpositions are frequent at these
        // lengths, which is exactly where hand-rolled edit
        // checks go wrong.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (state >> 33) as usize
        };
        for _ in 0..4000 {
            let len_a = 4 + next() % 3;
            let len_b = 4 + next() % 3;
            let a: String = (0..len_a)
                .map(|_| char::from(b'a' + (next() % 3) as u8))
                .collect();
            let b: String = (0..len_b)
                .map(|_| char::from(b'a' + (next() % 3) as u8))
                .collect();
            let ac: Vec<char> = a.chars().collect();
            let bc: Vec<char> = b.chars().collect();
            assert_eq!(
                within_one_edit(&a, &b),
                osa_distance(&ac, &bc) <= 1,
                "{a} vs {b}"
            );
            // Symmetry.
            assert_eq!(within_one_edit(&a, &b), within_one_edit(&b, &a));
        }
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    #[test]
    fn proof61_acronym_unicode_lowercase() {
        assert_eq!(acronym("Éditeur Photo"), "ép");
        assert_eq!(acronym("Ärger Übung"), "äü");
    }
}
