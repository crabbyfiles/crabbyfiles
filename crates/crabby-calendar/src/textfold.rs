//! Allocation-free case-fold matching helpers.
//!
//! Search paths used to allocate a lowercased copy of every
//! haystack field for every event (`title.to_lowercase()
//! .contains(&q)`), and length caps scanned unbounded input
//! whole before rejecting it. These helpers keep the exact
//! semantics of those expressions while avoiding the copies:
//!
//! - [`char_count_exceeds`] stops at `cap + 1` chars.
//! - [`LowercaseNeedle`] matches `haystack.to_lowercase()
//!   .contains(needle)` where `needle` is already lowercased.
//!   ASCII haystacks (the common case) stream through a KMP
//!   automaton with no allocation; non-ASCII haystacks fall
//!   back to the allocating expression, because Unicode
//!   lowercasing is context-sensitive (Greek final sigma)
//!   and a char-wise stream would not be identical.
//! - [`AsciiLowercaseNeedle`] matches `haystack
//!   .to_ascii_lowercase().contains(needle)` for an already
//!   ASCII-lowercased needle, streaming with no allocation
//!   (ASCII folding is context-free, so this is exact for
//!   every input).
//! - [`lowercase_eq`] matches `a.to_lowercase() ==
//!   b.to_lowercase()` with an ASCII fast path and the same
//!   exact fallback.

/// `text.chars().count() > cap`, scanning at most `cap + 1`
/// chars (and none when the byte length already fits).
pub(crate) fn char_count_exceeds(text: &str, cap: usize) -> bool {
    text.len() > cap && text.chars().take(cap.saturating_add(1)).count() > cap
}

/// KMP prefix function over a needle slice.
fn prefix_function<T: PartialEq>(needle: &[T]) -> Vec<usize> {
    let mut pi = vec![0usize; needle.len()];
    let mut k = 0usize;
    for i in 1..needle.len() {
        while k > 0 && needle[i] != needle[k] {
            k = pi[k - 1];
        }
        if needle[i] == needle[k] {
            k += 1;
        }
        pi[i] = k;
    }
    pi
}

/// A pre-lowercased needle for Unicode-lowercase substring
/// search (see module docs). Build once per query, reuse for
/// every haystack.
pub(crate) struct LowercaseNeedle {
    needle: String,
    chars: Vec<char>,
    pi: Vec<usize>,
}

impl LowercaseNeedle {
    /// `needle` must already be lowercased
    /// (`query.trim().to_lowercase()` at the call sites).
    pub(crate) fn new(needle: String) -> Self {
        let chars: Vec<char> = needle.chars().collect();
        let pi = prefix_function(&chars);
        Self { needle, chars, pi }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.chars.is_empty()
    }

    /// Exactly `haystack.to_lowercase().contains(&self.needle)`.
    pub(crate) fn matches(&self, haystack: &str) -> bool {
        if self.chars.is_empty() {
            return true;
        }
        if !haystack.is_ascii() {
            // Context-sensitive Unicode lowercasing (final
            // sigma): keep the allocating expression so the
            // result is bit-identical.
            return haystack.to_lowercase().contains(&self.needle);
        }
        // ASCII haystack lowercases char-wise; a non-ASCII
        // needle char simply never matches a haystack char.
        let mut k = 0usize;
        for ch in haystack.bytes().map(|b| char::from(b.to_ascii_lowercase())) {
            while k > 0 && ch != self.chars[k] {
                k = self.pi[k - 1];
            }
            if ch == self.chars[k] {
                k += 1;
                if k == self.chars.len() {
                    return true;
                }
            }
        }
        false
    }
}

/// A pre-ASCII-lowercased needle for ASCII-fold substring
/// search (see module docs).
pub(crate) struct AsciiLowercaseNeedle {
    bytes: Vec<u8>,
    pi: Vec<usize>,
}

impl AsciiLowercaseNeedle {
    /// `needle` must already be ASCII-lowercased (and trimmed
    /// by the caller where the old code trimmed).
    pub(crate) fn new(needle: &str) -> Self {
        let bytes = needle.as_bytes().to_vec();
        let pi = prefix_function(&bytes);
        Self { bytes, pi }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Exactly `haystack.to_ascii_lowercase().contains(needle)`
    /// for the needle this was built from.
    pub(crate) fn matches(&self, haystack: &str) -> bool {
        if self.bytes.is_empty() {
            return true;
        }
        let mut k = 0usize;
        for b in haystack.bytes().map(|b| b.to_ascii_lowercase()) {
            while k > 0 && b != self.bytes[k] {
                k = self.pi[k - 1];
            }
            if b == self.bytes[k] {
                k += 1;
                if k == self.bytes.len() {
                    return true;
                }
            }
        }
        false
    }
}

/// Exactly `a.to_lowercase() == b.to_lowercase()`.
pub(crate) fn lowercase_eq(a: &str, b: &str) -> bool {
    if a.is_ascii() && b.is_ascii() {
        a.eq_ignore_ascii_case(b)
    } else {
        a.to_lowercase() == b.to_lowercase()
    }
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

    #[test]
    fn lowercase_needle_matches_naive() {
        let cases: &[(&str, &str)] = &[
            ("Hello World", "hello"),
            ("Hello World", "o w"),
            ("aaaa", "aaa"),
            ("ababab", "ababx"),
            ("abc", ""),
            ("", "a"),
            ("", ""),
            // Non-ASCII haystack: exact fallback, incl. final
            // sigma ("ΟΣ".to_lowercase() == "ος", not "οσ").
            ("ΟΣ", "ος"),
            ("ΟΣ", "οσ"),
            ("ΣΟΣ", "σος"),
            ("İstanbul", "i̇"),
            ("CAFÉ", "café"),
            // ASCII haystack, non-ASCII needle: never matches.
            ("cafe", "café"),
            ("istanbul", "i̇"),
            // Overlapping partial matches (KMP fallback).
            ("aabaaab", "aaab"),
            ("mississippi", "issi"),
        ];
        for (haystack, needle) in cases {
            let prepared = LowercaseNeedle::new((*needle).to_string());
            assert_eq!(
                prepared.matches(haystack),
                haystack.to_lowercase().contains(needle),
                "{haystack:?} contains {needle:?}"
            );
            assert_eq!(prepared.is_empty(), needle.is_empty());
        }
    }

    #[test]
    fn ascii_needle_matches_naive() {
        let cases: &[(&str, &str)] = &[
            ("Hello World", "hello"),
            ("CAFÉ", "caf"),
            ("CAFÉ", "café"),
            ("aaaa", "aaa"),
            ("abc", ""),
            ("", "a"),
            ("aabaaab", "aaab"),
        ];
        for (haystack, needle) in cases {
            let prepared = AsciiLowercaseNeedle::new(needle);
            assert_eq!(
                prepared.matches(haystack),
                haystack.to_ascii_lowercase().contains(needle),
                "{haystack:?} contains {needle:?}"
            );
        }
    }

    #[test]
    fn lowercase_eq_matches_naive() {
        for (a, b) in [
            ("Work", "work"),
            ("Work", "home"),
            ("ΟΣ", "ος"),
            ("ΟΣ", "οσ"),
            ("CAFÉ", "café"),
            ("", ""),
            ("a", ""),
        ] {
            assert_eq!(
                lowercase_eq(a, b),
                a.to_lowercase() == b.to_lowercase(),
                "{a:?} vs {b:?}"
            );
        }
    }
}
