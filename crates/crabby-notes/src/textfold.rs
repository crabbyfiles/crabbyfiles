//! Bounded text helpers.
//!
//! Length caps used to scan unbounded input whole before
//! rejecting it (`text.chars().count() > cap` over a hostile
//! multi-megabyte string). [`char_count_exceeds`] keeps the
//! exact semantics while scanning at most `cap + 1` chars.

/// `text.chars().count() > cap`, scanning at most `cap + 1`
/// chars (and none when the byte length already fits).
pub(crate) fn char_count_exceeds(text: &str, cap: usize) -> bool {
    text.len() > cap && text.chars().take(cap.saturating_add(1)).count() > cap
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn char_count_exceeds_matches_naive() {
        for (text, cap) in [
            ("", 0),
            ("a", 0),
            ("a", 1),
            ("ééé", 2),
            ("ééé", 3),
            ("abcdef", 3),
        ] {
            assert_eq!(
                char_count_exceeds(text, cap),
                text.chars().count() > cap,
                "{text:?} cap {cap}"
            );
        }
        let huge = "x".repeat(1_000_000);
        assert!(char_count_exceeds(&huge, 10));
    }
}
