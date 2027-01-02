//! Settings complete-OS depth: Registry Editor — configuration
//! tree model.
//!
//! Crabby has no binary registry; configuration lives in plain
//! local config files. The Registry Editor equivalent is a
//! tree editor over those settings: keys are dotted paths,
//! values are typed (string / number / bool / string list),
//! system-owned subtrees are read-only, and export/import uses
//! a bounded text form. This module is the pure model: tree
//! operations, search, protected-prefix refusal, and
//! export/import. It performs no I/O — writing the config files
//! is the settings backend's job, behind confirmation for
//! sensitive keys.

pub const MAX_KEYS: usize = 4096;
pub const MAX_DEPTH: usize = 8;
pub const MAX_SEGMENT_LEN: usize = 64;
pub const MAX_VALUE_LEN: usize = 4096;
pub const MAX_LIST_ITEMS: usize = 128;
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

/// Subtrees owned by the system: visible, never editable here.
/// Editing them goes through their own settings pages so the
/// change is validated in context.
pub const PROTECTED_PREFIXES: &[&str] = &["system.", "security.", "agent.permissions"];

/// The settings wrapper's own serialized key. It must never
/// also live in the tree: export would emit two lines with
/// one key and import could not tell which owner meant it.
/// It is a leaf bool, so its whole segment-boundary subtree
/// is reserved too — a child key would plant entries under
/// the wrapper's own key.
pub const RESERVED_WRAPPER_KEY: &str = "config_editor.show_protected";

// ------------------------------------------------------------ judgement
//
// One shared judgement for every surface in this file:
// identity (protected/reserved/credential/flag keys), search,
// config import, serializer, render (display/rows), Debug and
// error echoes. There is no audit log or executor in this
// module; display/Debug/search/export are its sinks, and list
// values (the argv-shaped material) are judged item by item
// through the same detail redaction. Folding judges only: it
// can restrict a respelling, never grant one (a grant still
// needs the exact valid spelling). Judgement scans are linear
// in the input already in memory, with folded/rendered output
// capped, so invisible padding cannot shield a restrictive
// spelling and dropped material cannot bypass a bound.

const MAX_RENDER_CHARS: usize = 512;
const MAX_DEBUG_ITEMS: usize = 8;
const MAX_SCAN_ENTRIES: usize = 16_384;
const MAX_JUDGE_CHARS: usize = 16_384;
const REDACTED: &str = "[redacted]";

/// Unicode general category Cf (format) characters, by range.
/// Pinned to the Unicode version current when written; the
/// key fold also drops every unmapped character, so a newly
/// assigned mark still cannot respell a restrictive key.
fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061c}'
        | '\u{06dd}'
        | '\u{070f}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08e2}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{110bd}'
        | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d182}'
        | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}'
    )
}

/// Whole invisible/default-ignorable class: Cf, variation
/// selectors, tags (whole U+E0000..=U+E0FFF block), fillers
/// U+115F/U+1160/U+3164/U+FFA0, Braille blank U+2800, Khmer
/// inherent, grapheme joiner, unassigned Specials, and the
/// Zl/Zp separators U+2028/U+2029.
fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
            '\u{034f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2065}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}' | '\u{fffc}'
            | '\u{e0000}'..='\u{e0fff}'
        )
}

fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}' | '\u{05bf}'
        | '\u{05c1}'..='\u{05c2}' | '\u{05c4}'..='\u{05c7}'
        | '\u{0610}'..='\u{061a}' | '\u{064b}'..='\u{065f}'
        | '\u{0670}' | '\u{06d6}'..='\u{06dc}'
        | '\u{06df}'..='\u{06e4}' | '\u{06e7}'..='\u{06e8}'
        | '\u{06ea}'..='\u{06ed}' | '\u{0711}'
        | '\u{0730}'..='\u{074a}' | '\u{07a6}'..='\u{07b0}'
        | '\u{07eb}'..='\u{07f3}' | '\u{0816}'..='\u{082d}'
        | '\u{0859}'..='\u{085b}' | '\u{08d3}'..='\u{0902}'
        | '\u{0e31}' | '\u{0e34}'..='\u{0e3a}'
        | '\u{0e47}'..='\u{0e4e}' | '\u{1ab0}'..='\u{1aff}'
        | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
        | '\u{2cef}'..='\u{2cf1}' | '\u{2de0}'..='\u{2dff}'
        | '\u{302a}'..='\u{302f}' | '\u{3099}'..='\u{309a}'
        | '\u{a66f}'..='\u{a672}' | '\u{a674}'..='\u{a67d}'
        | '\u{a69e}'..='\u{a69f}' | '\u{a6f0}'..='\u{a6f1}'
        | '\u{a8e0}'..='\u{a8f1}' | '\u{a926}'..='\u{a92d}'
        | '\u{a947}'..='\u{a951}' | '\u{fb1e}'
        | '\u{fe20}'..='\u{fe2f}' | '\u{101fd}'
        | '\u{102e0}' | '\u{10376}'..='\u{1037a}'
        | '\u{10a01}'..='\u{10a0f}' | '\u{1d165}'..='\u{1d169}'
        | '\u{1d16d}'..='\u{1d172}' | '\u{1d17b}'..='\u{1d182}'
        | '\u{1d185}'..='\u{1d18b}' | '\u{1d1aa}'..='\u{1d1ad}'
        | '\u{1d242}'..='\u{1d244}' | '\u{1da00}'..='\u{1daaf}'
        | '\u{1e000}'..='\u{1e02a}' | '\u{1e130}'..='\u{1e136}'
        | '\u{e0100}'..='\u{e01ef}')
}

/// Invisible material that is legitimate inside a stored
/// string value: line/paragraph separators (data since the
/// first import tolerance), ZWJ/ZWNJ (emoji and script
/// shaping), and the text/emoji presentation selectors.
/// Everything else invisible is refused in a value, and even
/// these are percent-encoded by the serializer and stripped
/// by render/search folding, so they never reach a sink raw.
fn is_allowed_value_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200c}' | '\u{200d}' | '\u{2028}' | '\u{2029}' | '\u{fe0e}' | '\u{fe0f}'
    )
}

fn has_forbidden_value_char(text: &str) -> bool {
    text.chars().any(|c| {
        (c.is_control() && c != '\t') || (is_invisible_char(c) && !is_allowed_value_invisible(c))
    })
}

/// Fold one character to its ASCII identity letter/digit, or
/// `None` for dropped material (control/invisible/combining,
/// separators, punctuation, unmapped). Generative over the
/// regular blocks (fullwidth, circled, parenthesized,
/// regional, squared, mathematical), Cyrillic/Greek
/// confusables, accented Latin to its base, and leet
/// spellings, so a respelling judges as the key it imitates.
fn fold_key_char(c: char) -> Option<char> {
    if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
        return None;
    }
    let n = c as u32;
    let block_letter = match n {
        0xff21..=0xff3a => Some(n - 0xff21),
        0xff41..=0xff5a => Some(n - 0xff41),
        0x24b6..=0x24cf => Some(n - 0x24b6),
        0x24d0..=0x24e9 => Some(n - 0x24d0),
        0x249c..=0x24b5 => Some(n - 0x249c),
        0x1f1e6..=0x1f1ff => Some(n - 0x1f1e6),
        0x1f130..=0x1f149 => Some(n - 0x1f130),
        0x1f150..=0x1f169 => Some(n - 0x1f150),
        0x1f170..=0x1f189 => Some(n - 0x1f170),
        0x1d400..=0x1d6a3 => {
            let offset = (n - 0x1d400) % 52;
            Some(if offset < 26 { offset } else { offset - 26 })
        }
        // Circled/fullwidth digits fold to the digit, then leet.
        0x2460..=0x2468 => return leet_digit(char::from_u32(b'1' as u32 + (n - 0x2460))?),
        0x24ea => return leet_digit('0'),
        0xff10..=0xff19 => return leet_digit(char::from_u32(b'0' as u32 + (n - 0xff10))?),
        _ => None,
    };
    if let Some(offset) = block_letter {
        return char::from_u32(u32::from(b'a') + offset);
    }
    // Leet/symbol spellings of letters.
    match c {
        '@' => return Some('a'),
        '$' => return Some('s'),
        '!' | '|' => return Some('i'),
        '+' => return Some('t'),
        '0'..='9' => return leet_digit(c),
        _ => {}
    }
    if c.is_ascii_alphabetic() {
        return Some(c.to_ascii_lowercase());
    }
    let mapped = match c {
        // Cyrillic lookalikes.
        '\u{0430}' | '\u{0410}' => 'a',
        '\u{0435}' | '\u{0415}' | '\u{0451}' | '\u{0401}' | '\u{044d}' | '\u{042d}'
        | '\u{0454}' | '\u{0404}' => 'e',
        '\u{043e}' | '\u{041e}' | '\u{0444}' | '\u{0424}' | '\u{044e}' | '\u{042e}' => 'o',
        '\u{0440}' | '\u{0420}' => 'p',
        '\u{0441}' | '\u{0421}' => 'c',
        '\u{0445}' | '\u{0425}' => 'x',
        '\u{0443}' | '\u{0423}' => 'y',
        '\u{0456}' | '\u{0406}' | '\u{0458}' | '\u{0408}' | '\u{0457}' | '\u{0407}' => 'i',
        '\u{0455}' | '\u{0405}' => 's',
        '\u{04bb}' | '\u{04ba}' | '\u{043d}' | '\u{041d}' => 'h',
        '\u{043a}' | '\u{041a}' => 'k',
        '\u{043c}' | '\u{041c}' => 'm',
        '\u{0442}' | '\u{0422}' => 't',
        '\u{0432}' | '\u{0412}' | '\u{044a}' | '\u{042a}' | '\u{044b}' | '\u{042b}'
        | '\u{044c}' | '\u{042c}' => 'b',
        '\u{0433}' | '\u{0413}' | '\u{044f}' | '\u{042f}' | '\u{0491}' | '\u{0490}' => 'r',
        '\u{0434}' | '\u{0414}' => 'd',
        '\u{043b}' | '\u{041b}' | '\u{043f}' | '\u{041f}' => 'n',
        '\u{0446}' | '\u{0426}' => 'u',
        '\u{0448}' | '\u{0428}' | '\u{0449}' | '\u{0429}' => 'w',
        '\u{0431}' | '\u{0411}' => 'b',
        '\u{0436}' | '\u{0416}' => 'x',
        '\u{0438}' | '\u{0418}' | '\u{0439}' | '\u{0419}' => 'n',
        '\u{0452}' | '\u{0402}' => 'b',
        '\u{0453}' | '\u{0403}' => 'r',
        '\u{045a}' | '\u{040a}' => 'h',
        '\u{045b}' | '\u{040b}' => 'h',
        '\u{045c}' | '\u{040c}' => 'k',
        '\u{045e}' | '\u{040e}' => 'y',
        '\u{045f}' | '\u{040f}' => 'u',
        // Greek lookalikes.
        '\u{03b1}' | '\u{0391}' => 'a',
        '\u{03b2}' | '\u{0392}' => 'b',
        '\u{03b3}' | '\u{0393}' => 'r',
        '\u{03b4}' | '\u{0394}' => 'd',
        '\u{03b5}' | '\u{0395}' => 'e',
        '\u{03b6}' | '\u{0396}' => 'z',
        '\u{03b7}' | '\u{0397}' => 'n',
        '\u{03b8}' | '\u{0398}' => 'o',
        '\u{03b9}' | '\u{0399}' | '\u{03ca}' | '\u{03aa}' => 'i',
        '\u{03ba}' | '\u{039a}' => 'k',
        '\u{03bb}' | '\u{039b}' => 'l',
        '\u{03bc}' | '\u{039c}' => 'm',
        '\u{03bd}' | '\u{039d}' => 'v',
        '\u{03be}' | '\u{039e}' => 'x',
        '\u{03bf}' | '\u{039f}' => 'o',
        '\u{03c0}' | '\u{03a0}' => 'n',
        '\u{03c1}' | '\u{03a1}' => 'p',
        '\u{03c2}' | '\u{03c3}' | '\u{03a3}' | '\u{03f2}' | '\u{03f9}' => 'c',
        '\u{03c4}' | '\u{03a4}' => 't',
        '\u{03c5}' | '\u{03a5}' | '\u{03cb}' | '\u{03ab}' => 'u',
        '\u{03c6}' | '\u{03a6}' => 'o',
        '\u{03c7}' | '\u{03a7}' => 'x',
        '\u{03c8}' | '\u{03a8}' => 'y',
        '\u{03c9}' | '\u{03a9}' => 'w',
        // Accented Latin to base: Latin-1 and the regular
        // Latin Extended-A/B and Additional ranges.
        '\u{00e0}'..='\u{00e6}'
        | '\u{00c0}'..='\u{00c6}'
        | '\u{0100}'..='\u{0105}'
        | '\u{01ce}'
        | '\u{01cd}'
        | '\u{01df}'
        | '\u{01de}'
        | '\u{01e1}'
        | '\u{01e0}'
        | '\u{01fb}'
        | '\u{01fa}'
        | '\u{0201}'
        | '\u{0200}'
        | '\u{0203}'
        | '\u{0202}'
        | '\u{0227}'
        | '\u{0226}'
        | '\u{1e00}'..='\u{1e01}'
        | '\u{1ea0}'..='\u{1eb7}' => 'a',
        '\u{1e02}'..='\u{1e07}' => 'b',
        '\u{00e7}' | '\u{00c7}' | '\u{0106}'..='\u{010d}' | '\u{1e08}'..='\u{1e09}' => 'c',
        '\u{00f0}' | '\u{00d0}' | '\u{010e}'..='\u{0111}' | '\u{1e0a}'..='\u{1e13}' => 'd',
        '\u{00e8}'..='\u{00eb}'
        | '\u{00c8}'..='\u{00cb}'
        | '\u{0112}'..='\u{011b}'
        | '\u{0205}'
        | '\u{0204}'
        | '\u{0207}'
        | '\u{0206}'
        | '\u{0229}'
        | '\u{0228}'
        | '\u{1e14}'..='\u{1e1d}'
        | '\u{1eb8}'..='\u{1ec7}' => 'e',
        '\u{1e1e}'..='\u{1e1f}' => 'f',
        '\u{011c}'..='\u{0123}'
        | '\u{01e7}'
        | '\u{01e6}'
        | '\u{01f5}'
        | '\u{01f4}'
        | '\u{1e20}'..='\u{1e21}' => 'g',
        '\u{0124}'..='\u{0127}'
        | '\u{021f}'
        | '\u{021e}'
        | '\u{1e22}'..='\u{1e2b}'
        | '\u{1e96}' => 'h',
        '\u{00ec}'..='\u{00ef}'
        | '\u{00cc}'..='\u{00cf}'
        | '\u{0128}'..='\u{0131}'
        | '\u{01d0}'
        | '\u{01cf}'
        | '\u{0209}'
        | '\u{0208}'
        | '\u{020b}'
        | '\u{020a}'
        | '\u{1e2c}'..='\u{1e2f}'
        | '\u{1ec8}'..='\u{1ecb}' => 'i',
        '\u{0134}'..='\u{0135}' | '\u{01f0}' => 'j',
        '\u{0136}'..='\u{0138}' | '\u{01e9}' | '\u{01e8}' | '\u{1e30}'..='\u{1e35}' => 'k',
        '\u{0139}'..='\u{0142}' | '\u{1e36}'..='\u{1e3b}' => 'l',
        '\u{1e3c}'..='\u{1e43}' => 'm',
        '\u{00f1}'
        | '\u{00d1}'
        | '\u{0143}'..='\u{014b}'
        | '\u{01f9}'
        | '\u{01f8}'
        | '\u{0215}'
        | '\u{0214}'
        | '\u{1e44}'..='\u{1e4b}' => 'n',
        '\u{00f2}'..='\u{00f6}'
        | '\u{00d2}'..='\u{00d6}'
        | '\u{00f8}'
        | '\u{00d8}'
        | '\u{014c}'..='\u{0153}'
        | '\u{01d2}'
        | '\u{01d1}'
        | '\u{01eb}'
        | '\u{01ea}'
        | '\u{01ed}'
        | '\u{01ec}'
        | '\u{01ff}'
        | '\u{01fe}'
        | '\u{020d}'
        | '\u{020c}'
        | '\u{020f}'
        | '\u{020e}'
        | '\u{022b}'
        | '\u{022a}'
        | '\u{022d}'
        | '\u{022c}'
        | '\u{022f}'
        | '\u{022e}'
        | '\u{0231}'
        | '\u{0230}'
        | '\u{1e4c}'..='\u{1e53}'
        | '\u{1ecc}'..='\u{1ee3}' => 'o',
        '\u{1e54}'..='\u{1e57}' => 'p',
        '\u{0154}'..='\u{0159}'
        | '\u{0211}'
        | '\u{0210}'
        | '\u{0213}'
        | '\u{0212}'
        | '\u{1e58}'..='\u{1e5f}' => 'r',
        '\u{00df}'
        | '\u{015a}'..='\u{0161}'
        | '\u{0219}'
        | '\u{0218}'
        | '\u{1e60}'..='\u{1e69}'
        | '\u{1e9b}'
        | '\u{017f}' => 's',
        '\u{00fe}'
        | '\u{00de}'
        | '\u{0162}'..='\u{0167}'
        | '\u{021b}'
        | '\u{021a}'
        | '\u{1e6a}'..='\u{1e71}'
        | '\u{1e97}' => 't',
        '\u{00f9}'..='\u{00fc}'
        | '\u{00d9}'..='\u{00dc}'
        | '\u{0168}'..='\u{0173}'
        | '\u{01d4}'
        | '\u{01d3}'
        | '\u{01d6}'
        | '\u{01d5}'
        | '\u{01d8}'
        | '\u{01d7}'
        | '\u{01da}'
        | '\u{01d9}'
        | '\u{01dc}'
        | '\u{01db}'
        | '\u{0217}'
        | '\u{0216}'
        | '\u{1e72}'..='\u{1e7b}'
        | '\u{1ee4}'..='\u{1ef1}' => 'u',
        '\u{1e7c}'..='\u{1e7f}' => 'v',
        '\u{0174}'..='\u{0175}' | '\u{1e80}'..='\u{1e89}' | '\u{1e98}' => 'w',
        '\u{1e8a}'..='\u{1e8d}' => 'x',
        '\u{00fd}'
        | '\u{00ff}'
        | '\u{00dd}'
        | '\u{0176}'..='\u{0178}'
        | '\u{0233}'
        | '\u{0232}'
        | '\u{1e8e}'..='\u{1e8f}'
        | '\u{1e99}'
        | '\u{1ef2}'..='\u{1ef9}' => 'y',
        '\u{0179}'..='\u{017e}' | '\u{1e90}'..='\u{1e95}' => 'z',
        _ => return None,
    };
    Some(mapped)
}

fn leet_digit(c: char) -> Option<char> {
    Some(match c {
        '0' => 'o',
        '1' => 'i',
        '2' => 'z',
        '3' => 'e',
        '4' => 'a',
        '5' => 's',
        '6' | '9' => 'g',
        '7' => 't',
        '8' => 'b',
        _ => return None,
    })
}

/// Decode one encoded unit at the start of `s`: percent
/// (`%70`), HTML entity (`&#112;`, `&#x70;`, `&commat;` and
/// the common named forms), or backslash escape (`\u0070`,
/// `\x70`). Returns the decoded char and bytes consumed.
/// Plain text returns `None`; callers fall back to the raw
/// char. Bounded: no unit longer than 12 bytes is decoded.
fn decode_unit(s: &str) -> Option<(char, usize)> {
    let bytes = s.as_bytes();
    match bytes.first()? {
        b'%' => {
            let hex = s.get(1..3)?;
            let v = u8::from_str_radix(hex, 16).ok()?;
            Some((char::from(v), 3))
        }
        b'&' => {
            let mut window_end = s.len().min(12);
            while window_end > 0 && !s.is_char_boundary(window_end) {
                window_end -= 1;
            }
            let end = s[..window_end].find(';')?;
            let body = &s[1..end];
            let c = if let Some(hex) = body.strip_prefix("#x").or(body.strip_prefix("#X")) {
                char::from_u32(u32::from_str_radix(hex, 16).ok()?)?
            } else if let Some(dec) = body.strip_prefix('#') {
                char::from_u32(dec.parse().ok()?)?
            } else {
                match body.to_ascii_lowercase().as_str() {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "quot" => '"',
                    "apos" => '\'',
                    "commat" => '@',
                    "equals" => '=',
                    "colon" => ':',
                    "sol" => '/',
                    "percnt" => '%',
                    "semi" => ';',
                    "period" => '.',
                    "lowbar" => '_',
                    "hyphen" | "dash" => '-',
                    "plus" => '+',
                    "dollar" => '$',
                    "excl" => '!',
                    "num" => '#',
                    "quest" => '?',
                    "lpar" => '(',
                    "rpar" => ')',
                    "lsqb" => '[',
                    "rsqb" => ']',
                    "lcub" => '{',
                    "rcub" => '}',
                    "verbar" => '|',
                    "bsol" => '\\',
                    "grave" => '`',
                    "tilde" => '~',
                    "circ" => '^',
                    "ast" => '*',
                    "comma" => ',',
                    "space" => ' ',
                    _ => return None,
                }
            };
            Some((c, end + 1))
        }
        b'\\' => {
            let rest = &s[1..];
            if let Some(hex) = rest.strip_prefix('u') {
                let digits: String = hex.chars().take(4).collect();
                if digits.len() == 4 {
                    if let Ok(v) = u32::from_str_radix(&digits, 16) {
                        return char::from_u32(v).map(|c| (c, 1 + 1 + 4));
                    }
                }
                None
            } else if let Some(hex) = rest.strip_prefix('x') {
                let digits: String = hex.chars().take(2).collect();
                if digits.len() == 2 {
                    if let Ok(v) = u8::from_str_radix(&digits, 16) {
                        return Some((char::from(v), 1 + 1 + 2));
                    }
                }
                None
            } else {
                None
            }
        }
        _ => None,
    }
}

/// One judged unit of an input: the decoded char (or raw
/// char) and the original byte span it came from. Decoding
/// is applied twice so double-encoded spellings
/// (`%2570assword`, `&amp;#112;assword`) judge like the
/// plain form; the span stays the whole original unit.
fn judged_units(text: &str, max_units: usize) -> Vec<(char, usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < text.len() && out.len() < max_units {
        let rest = &text[i..];
        if let Some((c, used)) = decode_unit(rest) {
            // Second level: the decoded char plus the plain
            // text after it may re-form an encoded unit.
            let mut probe = String::new();
            probe.push(c);
            let mut probe_end = rest.len().min(used + 12);
            while probe_end > used && !rest.is_char_boundary(probe_end) {
                probe_end -= 1;
            }
            probe.push_str(&rest[used..probe_end]);
            if matches!(c, '%' | '&' | '\\') {
                if let Some((c2, used2)) = decode_unit(&probe) {
                    let extra = used2.saturating_sub(c.len_utf8());
                    out.push((c2, i, i + used + extra));
                    i += used + extra;
                    continue;
                }
            }
            out.push((c, i, i + used));
            i += used;
        } else {
            let c = rest.chars().next().unwrap_or('\0');
            out.push((c, i, i + c.len_utf8()));
            i += c.len_utf8();
        }
    }
    out
}

/// Folded segments of a key-like identity: split on dot
/// forms (the segment boundary), then on `-`/`_`/space/camel
/// humps inside a segment for credential/flag judgement.
/// Each folded segment is capped; scanning continues past
/// the cap so a separator after a flood segment is still
/// seen, and the segment count is capped with overflow
/// marked by a trailing empty segment.
fn folded_segments(text: &str) -> Vec<String> {
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    let mut overflow = false;
    for (c, _, _) in judged_units(text, MAX_JUDGE_CHARS * 4) {
        let is_dot = matches!(c, '.' | '\u{ff0e}' | '\u{fe52}' | '\u{3002}' | '\u{ff61}');
        let is_sep = matches!(c, '-' | '_' | ' ' | '\t' | '/' | '\\' | ':')
            || matches!(
                c,
                '\u{ff0d}' | '\u{fe63}' | '\u{ff3f}' | '\u{2010}'..='\u{2015}'
            );
        if is_dot || is_sep {
            if !cur.is_empty() {
                if segments.len() < 32 {
                    segments.push(std::mem::take(&mut cur));
                } else {
                    overflow = true;
                    cur.clear();
                }
            }
            prev_lower = false;
            continue;
        }
        if let Some(m) = fold_key_char(c) {
            if c.is_uppercase() && prev_lower && !cur.is_empty() {
                if segments.len() < 32 {
                    segments.push(std::mem::take(&mut cur));
                } else {
                    overflow = true;
                    cur.clear();
                }
            }
            prev_lower = c.is_lowercase() || c.is_ascii_digit();
            if cur.len() < 64 {
                cur.push(m);
            }
        }
        // Invisible/combining/unmapped material drops: it is
        // joiner padding, never a segment boundary shield.
    }
    if !cur.is_empty() {
        if segments.len() < 32 {
            segments.push(cur);
        } else {
            overflow = true;
        }
    }
    if overflow {
        segments.push(String::new());
    }
    segments
}

/// Dot-boundary segments only, folded and separator-free
/// inside (`config_editor` and `config-editor` and
/// `configeditor` all fold to one segment), for
/// protected/reserved prefix judgement.
fn folded_dot_segments(text: &str) -> Vec<String> {
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut started = false;
    for (c, _, _) in judged_units(text, MAX_JUDGE_CHARS * 4) {
        if matches!(c, '.' | '\u{ff0e}' | '\u{fe52}' | '\u{3002}' | '\u{ff61}') {
            if segments.len() < 16 {
                segments.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
            started = true;
            continue;
        }
        started = true;
        if let Some(m) = fold_key_char(c) {
            if cur.len() < 32 {
                cur.push(m);
            }
        }
    }
    if started && segments.len() < 16 {
        segments.push(cur);
    }
    segments
}

fn segments_have_prefix(segments: &[String], root: &[&str]) -> bool {
    segments.len() >= root.len() && segments.iter().zip(root.iter()).all(|(s, r)| s == r)
}

const STRONG_CREDENTIAL: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "passkey",
    "pincode",
    "otpcode",
    "authcode",
    "recoverycode",
    "secretkey",
    "accesskey",
    "privatekey",
    "apikey",
    "authkey",
    "credential",
    "credentials",
    "authorization",
    "bearer",
    "token",
    "secret",
    "mnemonic",
];
const WEAK_CREDENTIAL: &[&str] = &[
    "pass", "pin", "pwd", "auth", "otp", "mfa", "cookie", "session", "key", "basic",
];
const TOPIC_SEGMENTS: &[&str] = &[
    "policy",
    "policies",
    "rules",
    "count",
    "menu",
    "status",
    "settings",
    "guide",
    "help",
    "info",
    "page",
    "expiry",
    "timeout",
    "limit",
    "banner",
    "feature",
    "layout",
    "enabled",
    "disabled",
    "required",
    "length",
    "complexity",
    "recipe",
    "recipes",
    "through",
    "drop",
    "less",
    "type",
    "method",
    "mode",
    "provider",
    "rotation",
    "age",
    "warning",
    "prompt",
    "visibility",
    "visible",
    "hidden",
    "show",
    "hide",
];
const MATERIAL_SEGMENTS: &[&str] = &[
    "value", "id", "code", "hash", "digest", "material", "data", "text", "header", "key", "secret",
    "token", "password",
];
const BENIGN_BEARERS: &[&str] = &[
    "keyboard",
    "monkey",
    "barcode",
    "secretary",
    "secretarial",
    "tokenizer",
    "tokenize",
    "passage",
    "compass",
    "pinpoint",
    "author",
    "authority",
    "authentication",
    "passwordless",
    "stickykeys",
    "hotkey",
    "hotkeys",
    "keyring",
    "keychain",
    "keymap",
    "keypad",
];

fn segment_bases(seg: &str) -> Vec<String> {
    // Plural/digit-suffix bases, one linear chain.
    let mut out = vec![seg.to_string()];
    let mut cur = seg.to_string();
    loop {
        let no_digits = cur.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let next = if no_digits < cur.len() && no_digits >= 2 {
            cur[..no_digits].to_string()
        } else if cur.ends_with("ies") && cur.len() > 4 {
            format!("{}y", &cur[..cur.len() - 3])
        } else if cur.ends_with("es") && cur.len() > 3 {
            cur[..cur.len() - 2].to_string()
        } else if cur.ends_with('s') && !cur.ends_with("ss") && cur.len() > 3 {
            cur[..cur.len() - 1].to_string()
        } else {
            break;
        };
        if next == cur || out.len() > 8 {
            break;
        }
        cur = next;
        out.push(cur.clone());
    }
    out
}

/// Credential-key judgement, category-based over folded
/// segments. Strong stems judge in any position unless a
/// topic segment follows or a require- prefix makes it a
/// policy flag; weak stems judge as the last segment or
/// before a material segment, so benign twins (`session.
/// timeout`, `cookie.banner`, `keyboard`, `author`,
/// `tokenizer`, `secretary`, `require_password`) stay exact.
/// Glued compounds judge by strong ending/prefix
/// (`userpassword`, `secretkey`); ordinary bearers stand.
fn is_credential_key(text: &str) -> bool {
    let segments = folded_segments(text);
    if segments.is_empty() {
        return false;
    }
    // Glued across segments (`pass.word`, `api.key`).
    let joined: String = segments.concat();
    for needle in STRONG_CREDENTIAL {
        if joined == *needle {
            return true;
        }
        // Glued across segments (`account.pass_word`,
        // `api.key` spelled out) with a non-topic remainder.
        if joined.len() > needle.len() && (joined.ends_with(needle) || joined.starts_with(needle)) {
            let other = if joined.ends_with(needle) {
                &joined[..joined.len() - needle.len()]
            } else {
                &joined[needle.len()..]
            };
            // Remainder must align with whole segments, so
            // `tokenizer.enabled` (token + izer...) stands
            // while `account.pass_word` judges.
            let aligned = (1..segments.len())
                .any(|n| segments[..n].concat() == other || segments[n..].concat() == other);
            if aligned
                && !TOPIC_SEGMENTS.contains(&other)
                && other != "require"
                && other != "requires"
                && !BENIGN_BEARERS.contains(&joined.as_str())
            {
                return true;
            }
        }
    }
    for (i, seg) in segments.iter().enumerate() {
        if seg.is_empty() || BENIGN_BEARERS.contains(&seg.as_str()) {
            continue;
        }
        let next = segments.get(i + 1).map(|s| s.as_str());
        let prev = if i == 0 {
            None
        } else {
            Some(segments[i - 1].as_str())
        };
        let topic_after = next.is_some_and(|n| TOPIC_SEGMENTS.contains(&n));
        let require_before = prev.is_some_and(|p| p == "require" || p == "requires");
        for base in segment_bases(seg) {
            if STRONG_CREDENTIAL.contains(&base.as_str()) {
                if !topic_after && !require_before {
                    return true;
                }
                continue;
            }
            // Glued strong ending/prefix, require-glued flag
            // (`requirepassword`) and topic-glued forms
            // (`passwordpolicy`) excepted.
            for needle in STRONG_CREDENTIAL {
                if base.len() > needle.len() && (base.ends_with(needle) || base.starts_with(needle))
                {
                    let other = if base.ends_with(needle) {
                        &base[..base.len() - needle.len()]
                    } else {
                        &base[needle.len()..]
                    };
                    if other == "require"
                        || other == "requires"
                        || TOPIC_SEGMENTS.contains(&other)
                        || topic_after
                        || require_before
                    {
                        continue;
                    }
                    return true;
                }
            }
            if WEAK_CREDENTIAL.contains(&base.as_str()) {
                let material_after = next.is_some_and(|n| MATERIAL_SEGMENTS.contains(&n));
                if (next.is_none() || material_after) && !require_before {
                    // `session.id` is an identifier, judged
                    // credential material like the bundle.
                    return true;
                }
            }
        }
    }
    false
}

/// Boolean-flag key judgement: the last folded segment (or a
/// require/allow/show/hide head) names a toggle, so a
/// wrong-typed or duplicate value fails closed instead of
/// granting. Ordinary string keys named like a topic
/// (`ui.theme`) are untouched.
fn is_flag_key(text: &str) -> bool {
    let segments = folded_segments(text);
    let Some(last) = segments.last() else {
        return false;
    };
    if matches!(
        last.as_str(),
        "enabled"
            | "disabled"
            | "required"
            | "allowed"
            | "visible"
            | "hidden"
            | "muted"
            | "locked"
            | "readonly"
            | "protected"
    ) {
        return true;
    }
    matches!(
        segments.first().map(|s| s.as_str()),
        Some("require" | "requires" | "allow" | "show" | "hide")
    ) && segments.len() >= 2
}

/// Most-restrictive of two values for a duplicate restrictive
/// key: `Bool(false)` beats everything, then the smaller
/// number, then empty/shorter text; cross-type, bool beats
/// number beats text. Ordinary duplicates keep first-wins.
fn more_restrictive<'a>(a: &'a ConfigValue, b: &'a ConfigValue) -> &'a ConfigValue {
    fn rank(v: &ConfigValue) -> (u8, i64, usize) {
        match v {
            ConfigValue::Bool(false) => (0, 0, 0),
            ConfigValue::Bool(true) => (3, 0, 0),
            ConfigValue::Number(n) => (1, *n, 0),
            ConfigValue::Str(s) => (2, 0, s.len()),
            ConfigValue::List(items) => (2, 0, items.iter().map(|i| i.len()).sum()),
        }
    }
    if rank(b) < rank(a) {
        b
    } else {
        a
    }
}

/// Bounded, sanitized, credential-redacted render of detail
/// text. Benign in-cap text with no control/invisible
/// material and no credential assignment/bearer/basic/
/// userinfo is byte-exact, padding included. A planted
/// redacted marker or junk prefix never shields the secret
/// after it; benign neighbours of a redacted span stay exact.
/// An argv-shaped list item that is itself a credential
/// flag/marker (`--password`, `Bearer`, `api.key`) makes
/// the next item credential material, however spelled.
fn is_credential_flag_item(text: &str) -> bool {
    let segments = folded_segments(text);
    if segments.is_empty() {
        return false;
    }
    let joined = segments.concat();
    STRONG_CREDENTIAL.contains(&joined.as_str())
        || WEAK_CREDENTIAL.contains(&joined.as_str())
        || is_credential_key(text)
}

fn bounded_render(text: &str, max_chars: usize) -> String {
    let spans = credential_spans(text);
    let mut out = String::new();
    let mut chars = 0usize;
    let mut truncated = false;
    let mut span_idx = 0usize;
    let mut i = 0usize;
    while i < text.len() {
        if span_idx < spans.len() && i >= spans[span_idx].0 && i < spans[span_idx].1 {
            if chars + REDACTED.chars().count() > max_chars {
                truncated = true;
                break;
            }
            out.push_str(REDACTED);
            chars += REDACTED.chars().count();
            i = spans[span_idx].1;
            span_idx += 1;
            continue;
        }
        let c = text[i..].chars().next().unwrap_or('\0');
        if chars >= max_chars {
            truncated = true;
            break;
        }
        if c.is_control() || is_invisible_char(c) {
            // Joiner material renders as one space; tab stays.
            out.push(if c == '\t' { '\t' } else { ' ' });
        } else {
            out.push(c);
        }
        chars += 1;
        i += c.len_utf8();
    }
    if truncated || i < text.len() {
        out.push_str(&format!("...({} bytes)", text.len()));
    }
    out
}

/// Original byte spans of credential material in detail
/// text, judged on the decoded/folded stream so split,
/// leet, entity, percent and fullwidth spellings of a
/// marker judge like the plain form. Linear scan over a
/// bounded judgement window; a marker whose value runs past
/// the window still redacts to the window end.
fn credential_spans(text: &str) -> Vec<(usize, usize)> {
    // Folded stream: (folded char, orig start, orig end).
    // Separators normalize to themselves; invisible/control
    // joiners become a single space class; other unmapped
    // material becomes a generic token char.
    let mut stream: Vec<(char, usize, usize)> = Vec::new();
    for (c, start, end) in judged_units(text, MAX_JUDGE_CHARS) {
        let folded = if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
            None // joiner: dropped, so split markers judge whole
        } else if matches!(
            c,
            '=' | ':'
                | '/'
                | '@'
                | ' '
                | '"'
                | '\''
                | '`'
                | ','
                | ';'
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
                | '-'
                | '_'
                | '.'
                | '\u{ff1d}'
                | '\u{fe66}'
                | '\u{ff1a}'
                | '\u{fe55}'
                | '\u{ff0f}'
                | '\u{ff20}'
                | '\u{3000}'
                | '\u{00a0}'
        ) {
            Some(match c {
                '=' | '\u{ff1d}' | '\u{fe66}' => '=',
                ':' | '\u{ff1a}' | '\u{fe55}' => ':',
                '/' | '\u{ff0f}' => '/',
                '@' | '\u{ff20}' => '@',
                ' ' | '\u{3000}' | '\u{00a0}' => ' ',
                '"' | '\'' | '`' => '"',
                ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' => ',',
                '-' | '_' | '.' => '.',
                _ => '#',
            })
        } else if let Some(m) = fold_key_char(c) {
            Some(m)
        } else {
            Some('#')
        };
        if let Some(f) = folded {
            stream.push((f, start, end));
        }
    }
    let folded: String = stream.iter().map(|(c, _, _)| *c).collect();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let push_span = |from: usize, to: usize, spans: &mut Vec<(usize, usize)>| {
        if from < to && from < stream.len() {
            let start = stream[from].1;
            let end = stream[to.min(stream.len()) - 1].2;
            spans.push((start, end));
        }
    };

    // Assignment / flag forms: credential marker, optional
    // topic/flag chain segments, separator, value. Also
    // bearer/basic marker plus value token.
    let markers: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "passcode",
        "passkey",
        "pincode",
        "credential",
        "credentials",
        "authorization",
        "secretkey",
        "accesskey",
        "privatekey",
        "apikey",
        "authkey",
        "token",
        "secret",
        "mnemonic",
        "bearer",
        "basic",
        "pwd",
        "otp",
        "sessionid",
        "session",
        "cookie",
        "auth",
        "pass",
        "pin",
        "api.key",
        "secret.key",
        "access.key",
        "private.key",
        "auth.key",
        "pass.word",
    ];
    let bytes = folded.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let mut matched: Option<usize> = None;
        for marker in markers {
            if folded[i..].starts_with(marker) {
                // Word-boundary-ish: a glued longer word
                // (`tokenizer`, `secretary`) is a benign
                // bearer unless a separator follows the
                // whole word, handled by the value scan.
                let after = i + marker.len();
                let glued = after < bytes.len()
                    && bytes[after].is_ascii_alphabetic()
                    && !matches!(bytes[after], b'.');
                if glued {
                    // Plural marker (`passwords=...`) still
                    // judges; a longer glued word does not.
                    let plural = bytes[after] == b's'
                        && (after + 1 >= bytes.len() || !bytes[after + 1].is_ascii_alphabetic());
                    if !plural {
                        continue;
                    }
                    matched = Some(marker.len() + 1);
                    break;
                }
                matched = Some(marker.len());
                break;
            }
        }
        let Some(marker_len) = matched else {
            i += 1;
            continue;
        };
        let mut j = i + marker_len;
        let mut flag_chain = false;
        let mut chain_words = 0usize;
        // Chained segments: `.value`, `-policy`, `--flag`
        // style chains and topic words do not shield a
        // value that follows a separator.
        loop {
            let save = j;
            let mut saw_dot = false;
            while j < bytes.len() && matches!(bytes[j], b'.' | b' ' | b'"') {
                saw_dot |= bytes[j] == b'.';
                j += 1;
            }
            let word_start = j;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            let word = &folded[word_start..j];
            if word.is_empty() {
                j = save;
                break;
            }
            if TOPIC_SEGMENTS.contains(&word)
                || MATERIAL_SEGMENTS.contains(&word)
                || matches!(
                    word,
                    "of" | "the" | "a" | "is" | "auth" | "authentication" | "scheme" | "header"
                )
            {
                flag_chain |= saw_dot;
                chain_words += 1;
                continue;
            }
            // Not a chain word: it may itself be the value
            // (space-separated flag form `--password x`, or
            // a dotted topic chain `password.policy x`).
            j = if flag_chain { word_start } else { save };
            break;
        }
        // Separator run.
        let sep_start = j;
        while j < bytes.len() && matches!(bytes[j], b'=' | b':' | b' ' | b'"') {
            j += 1;
        }
        let had_separator = j > sep_start || flag_chain;
        // Space-chained topic prose (`password policy
        // hunter`, `token of appreciation`) is a benign
        // neighbour: only an assignment separator or a
        // dotted flag chain makes the next token a value.
        let marker_word = &folded[i..i + marker_len];
        let space_value =
            matches!(marker_word, "bearer" | "basic") || (i >= 2 && &folded[i - 2..i] == "..");
        if !flag_chain
            && (chain_words > 0 || !space_value)
            && !folded[sep_start..j].contains(['=', ':'])
        {
            i += marker_len;
            continue;
        }
        if !had_separator {
            i += marker_len;
            continue;
        }
        // Value: token run, extending past planted redacted
        // markers and junk so they cannot shield the secret.
        let value_start = j;
        let mut value_end = j;
        let mut extensions = 0;
        loop {
            while value_end < bytes.len() && !matches!(bytes[value_end], b' ' | b',' | b'"') {
                value_end += 1;
            }
            let token = &folded[j..value_end];
            let token_clean: String = token.chars().filter(|c| c.is_ascii_alphabetic()).collect();
            if (token_clean == "redacted" || token_clean == "redact" || token.is_empty())
                && extensions < 4
            {
                // Skip separator run and take the next token
                // as part of the same value.
                let mut k = value_end;
                while k < bytes.len() && matches!(bytes[k], b' ' | b',' | b'"' | b'=' | b':') {
                    k += 1;
                }
                if k < bytes.len() {
                    extensions += 1;
                    j = k;
                    value_end = k;
                    continue;
                }
            }
            break;
        }
        if value_end > value_start {
            // Benign topic value (`bearer policy`,
            // `token guide`) stays exact: a lone topic word
            // with no assignment separator is prose.
            let value_word = &folded[value_start..value_end];
            let assignment = folded[sep_start..value_start].contains(['=', ':']);
            if assignment || !TOPIC_SEGMENTS.contains(&value_word) {
                push_span(value_start, value_end, &mut spans);
            }
            i = value_end;
        } else {
            i += marker_len;
        }
    }

    // URL userinfo: `//user:pass@host`, folded separators
    // included. A plain email (no colon before the at-sign)
    // is a benign neighbour and stays exact.
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        if &folded[i..i + 2] == "//" {
            let auth_start = i + 2;
            let mut j = auth_start;
            while j < bytes.len() && !matches!(bytes[j], b'/' | b' ' | b',' | b'"') {
                j += 1;
            }
            let authority = &folded[auth_start..j];
            if let Some(at) = authority.rfind('@') {
                if let Some(colon) = authority[..at].find(':') {
                    push_span(auth_start + colon + 1, auth_start + at, &mut spans);
                }
            }
            i = j.max(i + 2);
        } else {
            i += 1;
        }
    }
    // Bare userinfo `user:pass@host` outside a scheme.
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'@' && i > 0 {
            let mut start = i;
            while start > 0 && !matches!(bytes[start - 1], b' ' | b',' | b'"' | b'/' | b'=') {
                start -= 1;
            }
            let userinfo = &folded[start..i];
            if let Some(colon) = userinfo.find(':') {
                if colon > 0 && colon + 1 < userinfo.len() {
                    push_span(start + colon + 1, i, &mut spans);
                }
            }
        }
        i += 1;
    }

    spans.sort();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for span in spans {
        if let Some(last) = merged.last_mut() {
            if span.0 <= last.1 {
                last.1 = last.1.max(span.1);
                continue;
            }
        }
        merged.push(span);
    }
    merged
}

/// Path stored in an error: judged and capped before any
/// clone, so a flood path cannot force an unbounded clone
/// or leak credential material through Debug/Display.
fn bounded_error_path(path: &str) -> String {
    bounded_render(path, 128)
}

fn bounded_debug_text(text: &str) -> String {
    bounded_render(text, 64)
}

/// Reserved wrapper key or a dotted descendant of it. A
/// sibling segment sharing the spelling
/// (`config_editor.show_protectedx`) stays editable, as with
/// protected prefixes.
pub fn is_reserved(path: &str) -> bool {
    // Folded judgement: case/separator/fullwidth/combining/
    // invisible/confusable/accented/circled/leet and encoded
    // respellings of the wrapper key judge reserved, so no
    // alias can plant a second owner. Exact spelling is
    // still the only grant elsewhere.
    segments_have_prefix(
        &folded_dot_segments(path),
        &["configeditor", "showprotected"],
    )
}

#[derive(Clone, PartialEq, Eq)]
pub enum ConfigValue {
    Str(String),
    Number(i64),
    Bool(bool),
    List(Vec<String>),
}

impl ConfigValue {
    pub fn kind_label(&self) -> &'static str {
        match self {
            ConfigValue::Str(_) => "String",
            ConfigValue::Number(_) => "Number",
            ConfigValue::Bool(_) => "Boolean",
            ConfigValue::List(_) => "String list",
        }
    }
    /// Render sink: bounded, invisible/control-sanitized,
    /// credential-redacted. Benign in-cap values are exact;
    /// list items (argv-shaped material) judge item by item
    /// under one aggregate budget.
    pub fn display(&self) -> String {
        match self {
            ConfigValue::Str(s) => bounded_render(s, MAX_RENDER_CHARS),
            ConfigValue::Number(n) => n.to_string(),
            ConfigValue::Bool(b) => b.to_string(),
            ConfigValue::List(items) => {
                let mut out = String::new();
                let mut budget = MAX_RENDER_CHARS;
                for (idx, item) in items.iter().take(MAX_LIST_ITEMS).enumerate() {
                    if idx > 0 {
                        if budget < 2 {
                            break;
                        }
                        out.push_str(", ");
                        budget -= 2;
                    }
                    if budget == 0 {
                        break;
                    }
                    let rendered = if idx > 0 && is_credential_flag_item(&items[idx - 1]) {
                        REDACTED.to_string()
                    } else {
                        bounded_render(item, budget)
                    };
                    budget = budget.saturating_sub(rendered.chars().count());
                    out.push_str(&rendered);
                }
                if items.len() > MAX_LIST_ITEMS {
                    out.push_str(&format!("...({} items)", items.len()));
                }
                out
            }
        }
    }
    fn to_text(&self) -> String {
        match self {
            ConfigValue::Str(s) => format!("str:{}", esc(s)),
            ConfigValue::Number(n) => format!("num:{n}"),
            ConfigValue::Bool(b) => format!("bool:{b}"),
            ConfigValue::List(items) => {
                // An empty item encodes as %00: esc() never
                // emits it (a literal "%00" item escapes to
                // "%2500", and NUL itself is a control char
                // validate_value refuses), and without a marker
                // a one-item list holding "" would export as
                // bare `list:` — the empty list's text.
                let joined: Vec<String> = items
                    .iter()
                    .map(|i| {
                        if i.is_empty() {
                            "%00".to_string()
                        } else {
                            esc(i)
                        }
                    })
                    .collect();
                format!("list:{}", joined.join("|"))
            }
        }
    }
    fn from_text(text: &str) -> Option<ConfigValue> {
        let (kind, rest) = split_kind_colon(text)?;
        // Judge before clone: a kind token is framing and
        // short; a flood token is corrupt without folding it.
        if kind.trim().len() > 32 {
            return None;
        }
        // Kind case is framing too (`Bool:True`, `STR:dark`
        // from an autocapitalizing editor): only the token
        // before the colon is folded, so a str:/list:
        // payload after it stays byte-exact. Paths are not
        // folded — they stay lowercase-only, so no
        // protected/reserved key gains an alias. The full
        // kind names the editor UI labels these with
        // (`string:`/`number:`/`boolean:`/`string list:`,
        // kind_label) are the same framing token spelled out.
        // Space before the colon (`num : 5`, `str :dark`) is
        // the same hand-edit framing as space after it and
        // around `=`: only the kind token's ends are
        // trimmed, so the internal space in `string list`
        // survives and the payload stays byte-exact. An
        // internal whitespace run in that two-word name
        // (`string  list:`, tab between the words) is the
        // same framing, so the token's whitespace runs
        // collapse to single spaces before matching. The
        // token's letters in fullwidth form (`ｓｔｒ:` from
        // CJK input, like the fullwidth `=`/`:` separators)
        // fold to ASCII the same way; paths and scalar
        // payloads keep their strict forms.
        match fold_fullwidth_letters(kind)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase()
            .as_str()
        {
            // str:/list: are exact to end of line; num:/bool:
            // have no whitespace-, `#`-, or `;`-bearing form,
            // so hand-edited space around the scalar payload
            // (`num: 5`, `bool:\ttrue`) and a
            // whitespace-separated inline comment after it
            // (`num:5 # size`, `num:5 ; size`) are framing
            // and stay tolerated there. Whitespace or bare
            // junk inside the payload still fails the
            // parse/match below.
            "str" | "string" => Some(ConfigValue::Str(unesc(rest))),
            // A leading Unicode minus U+2212 (copied from
            // rendered docs/web), a fullwidth sign
            // U+FF0D/U+FF0B, or a small-form sign
            // U+FE63/U+FE62 (typed/pasted with CJK input,
            // like the other fullwidth/small-form framing)
            // is the sign: after the trim/comment-strip the
            // payload must be an optionally signed digit
            // run, so it is unambiguous. Doubled/mixed/
            // non-leading forms, a space after the sign,
            // the en-dash, and fullwidth digits still fail.
            "num" | "number" => {
                let payload = strip_scalar_comment(rest).trim();
                if payload.len() > 32 {
                    return None;
                }
                match payload
                    .strip_prefix('\u{2212}')
                    .or_else(|| payload.strip_prefix('\u{ff0d}'))
                    .or_else(|| payload.strip_prefix('\u{fe63}'))
                    .map(|digits| format!("-{digits}"))
                    .or_else(|| {
                        payload
                            .strip_prefix('\u{ff0b}')
                            .or_else(|| payload.strip_prefix('\u{fe62}'))
                            .map(|digits| format!("+{digits}"))
                    }) {
                    Some(signed) => signed.parse().ok(),
                    None => payload.parse().ok(),
                }
                .map(ConfigValue::Number)
            }
            "bool" | "boolean" => {
                let payload = strip_scalar_comment(rest).trim();
                if payload.len() > 16 {
                    None
                } else if payload.eq_ignore_ascii_case("true") {
                    Some(ConfigValue::Bool(true))
                } else if payload.eq_ignore_ascii_case("false") {
                    Some(ConfigValue::Bool(false))
                } else {
                    None
                }
            }
            "list" | "string list" => {
                if rest.is_empty() {
                    return Some(ConfigValue::List(Vec::new()));
                }
                // %00 is the empty-item marker to_text emits;
                // legacy empty items around separators (and
                // bare `list:` above) keep their meaning. The
                // separator's fullwidth form U+FF5C and the
                // marker's fullwidth/small percent
                // (U+FF05/U+FE6A) are the same framing typed
                // with CJK input: esc() percent-encodes those
                // variant characters in item data, so a bare
                // variant here is never an own export's data
                // and folding it cannot merge/split a value
                // that round-tripped.
                let items: Vec<String> = rest
                    .split(['|', '\u{ff5c}'])
                    .take(MAX_LIST_ITEMS + 1)
                    .map(|i| {
                        if matches!(i, "%00" | "\u{ff05}00" | "\u{fe6a}00") {
                            String::new()
                        } else {
                            unesc(i)
                        }
                    })
                    .collect();
                if items.len() > MAX_LIST_ITEMS {
                    return None;
                }
                Some(ConfigValue::List(items))
            }
            _ => None,
        }
    }
}

impl std::fmt::Debug for ConfigValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigValue::Str(s) => write!(f, "Str({:?})", bounded_debug_text(s)),
            ConfigValue::Number(n) => write!(f, "Number({n})"),
            ConfigValue::Bool(b) => write!(f, "Bool({b})"),
            ConfigValue::List(items) => {
                let shown: Vec<String> = items
                    .iter()
                    .take(MAX_DEBUG_ITEMS)
                    .enumerate()
                    .map(|(idx, i)| {
                        if idx > 0 && is_credential_flag_item(&items[idx - 1]) {
                            REDACTED.to_string()
                        } else {
                            bounded_debug_text(i)
                        }
                    })
                    .collect();
                if items.len() > MAX_DEBUG_ITEMS {
                    write!(f, "List({shown:?} ...({} total))", items.len())
                } else {
                    write!(f, "List({shown:?})")
                }
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum ConfigError {
    InvalidPath(String),
    Protected(String),
    NotFound(String),
    TreeFull,
    ValueTooLong(usize),
    TextTooLong(usize),
}

impl std::fmt::Debug for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::InvalidPath(p) => {
                write!(f, "InvalidPath({:?})", bounded_debug_text(p))
            }
            ConfigError::Protected(p) => {
                write!(f, "Protected({:?})", bounded_debug_text(p))
            }
            ConfigError::NotFound(p) => {
                write!(f, "NotFound({:?})", bounded_debug_text(p))
            }
            ConfigError::TreeFull => write!(f, "TreeFull"),
            ConfigError::ValueTooLong(n) => write!(f, "ValueTooLong({n})"),
            ConfigError::TextTooLong(n) => write!(f, "TextTooLong({n})"),
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::InvalidPath(p) => {
                write!(f, "invalid key path: {p:?}", p = bounded_render(&p, 128))
            }
            ConfigError::Protected(p) => {
                write!(
                    f,
                    "key {p:?} is system-owned; edit it from its settings page",
                    p = bounded_render(&p, 128)
                )
            }
            ConfigError::NotFound(p) => {
                write!(f, "no such key: {p:?}", p = bounded_render(&p, 128))
            }
            ConfigError::TreeFull => write!(f, "configuration tree holds {MAX_KEYS} keys"),
            ConfigError::ValueTooLong(n) => write!(f, "value is {n} bytes (max {MAX_VALUE_LEN})"),
            ConfigError::TextTooLong(n) => write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})"),
        }
    }
}
impl std::error::Error for ConfigError {}

/// Dotted path of `[a-z0-9_-]` segments, depth-bounded.
pub fn valid_path(path: &str) -> bool {
    // Exact grant spelling only, judged before any clone:
    // folded aliases restrict (below) but never grant here.
    if path.is_empty() || path.len() > MAX_DEPTH * (MAX_SEGMENT_LEN + 1) {
        return false;
    }
    let mut depth = 0usize;
    for segment in path.split('.') {
        depth += 1;
        if depth > MAX_DEPTH
            || segment.is_empty()
            || segment.len() > MAX_SEGMENT_LEN
            || !segment
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_'))
        {
            return false;
        }
    }
    true
}

pub fn is_protected(path: &str) -> bool {
    // Segment boundary on the folded spelling: the exact
    // root or a dotted child, under any case/separator/
    // fullwidth/combining/invisible/confusable/accented/
    // circled/leet/encoded respelling. A sibling segment
    // that merely shares the spelling
    // (`agent.permissionsx`, `agent.permissions-extra`,
    // whose folded segment is longer than the root) is a
    // different subtree and stays editable.
    let segments = folded_dot_segments(path);
    segments_have_prefix(&segments, &["system"])
        || segments_have_prefix(&segments, &["security"])
        || segments_have_prefix(&segments, &["agent", "permissions"])
}

fn validate_value(value: &ConfigValue) -> Result<(), ConfigError> {
    // Aggregate budget judged with saturating arithmetic
    // and early exit: a forged list cannot overflow the
    // length sum or force an unbounded scan past the cap
    // by more than the first over-cap item.
    let mut len = 0usize;
    match value {
        ConfigValue::Str(s) => {
            len = s.len();
            if len > MAX_VALUE_LEN || has_forbidden_value_char(s) {
                return Err(ConfigError::ValueTooLong(len));
            }
        }
        ConfigValue::List(items) => {
            if items.len() > MAX_LIST_ITEMS {
                return Err(ConfigError::ValueTooLong(items.len()));
            }
            for item in items {
                len = len.saturating_add(item.len());
                if len > MAX_VALUE_LEN || has_forbidden_value_char(item) {
                    return Err(ConfigError::ValueTooLong(len));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// The configuration tree: flat path -> value map kept sorted
/// for display, which is all a tree editor needs to render
/// (parent keys are path prefixes).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ConfigTree {
    pub entries: Vec<(String, ConfigValue)>,
}

impl std::fmt::Debug for ConfigTree {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bounded aggregate: at most MAX_DEBUG_ITEMS entries,
        // credential-key values redacted, paths sanitized.
        let shown: Vec<String> = self
            .entries
            .iter()
            .take(MAX_DEBUG_ITEMS)
            .map(|(p, v)| {
                if is_credential_key(p) || is_protected(p) || is_reserved(p) {
                    format!("({:?}, {REDACTED})", bounded_debug_text(p))
                } else {
                    format!("({:?}, {v:?})", bounded_debug_text(p))
                }
            })
            .collect();
        if self.entries.len() > MAX_DEBUG_ITEMS {
            write!(
                f,
                "ConfigTree {{ entries: {shown:?} ...({} total) }}",
                self.entries.len()
            )
        } else {
            write!(f, "ConfigTree {{ entries: {shown:?} }}")
        }
    }
}

impl ConfigTree {
    pub fn get(&self, path: &str) -> Option<&ConfigValue> {
        // Forged duplicates: only valid copies judge, and a
        // restrictive (flag/credential/protected/reserved)
        // key reads its most restrictive copy, so a stale
        // granting copy cannot shadow the restrictive one.
        // Ordinary keys keep first-valid-wins.
        let restrictive =
            is_flag_key(path) || is_credential_key(path) || is_protected(path) || is_reserved(path);
        static FALSE_VALUE: ConfigValue = ConfigValue::Bool(false);
        let mut best: Option<&ConfigValue> = None;
        for (p, v) in self.entries.iter().take(MAX_SCAN_ENTRIES) {
            if p == path && is_flag_key(path) && !matches!(v, ConfigValue::Bool(_)) {
                return Some(&FALSE_VALUE);
            }
            if p == path && validate_value(v).is_ok() {
                match best {
                    None => best = Some(v),
                    Some(current) if restrictive => {
                        best = Some(more_restrictive(current, v));
                    }
                    Some(_) => break,
                }
            }
        }
        best
    }

    pub fn set(&mut self, path: &str, value: ConfigValue) -> Result<(), ConfigError> {
        // Validated transition, judged before any clone:
        // exact valid spelling, never a folded protected/
        // reserved/credential alias, flag keys bool-typed.
        if !valid_path(path) {
            return Err(ConfigError::InvalidPath(bounded_error_path(path)));
        }
        if is_protected(path) || is_reserved(path) || is_credential_key(path) {
            return Err(ConfigError::Protected(bounded_error_path(path)));
        }
        if is_flag_key(path) && !matches!(value, ConfigValue::Bool(_)) {
            return Err(ConfigError::InvalidPath(bounded_error_path(path)));
        }
        validate_value(&value)?;
        if self.entries.iter().any(|(p, _)| p == path) {
            // Collapse forged duplicates (proof22): a stale
            // second copy must not resurrect after remove.
            let mut first = true;
            self.entries.retain(|(p, _)| {
                if p == path {
                    let keep = first;
                    first = false;
                    keep
                } else {
                    true
                }
            });
            if let Some(slot) = self.entries.iter_mut().find(|(p, _)| p == path) {
                slot.1 = value;
            }
            return Ok(());
        }
        if self.entries.len() >= MAX_KEYS {
            return Err(ConfigError::TreeFull);
        }
        // Sorted insert without re-sorting the whole tree
        // per set; a forged unsorted tree sorts once here.
        if self.entries.windows(2).any(|w| w[0].0 > w[1].0) {
            self.entries.sort_by(|a, b| a.0.cmp(&b.0));
        }
        let pos = self
            .entries
            .binary_search_by(|(p, _)| p.as_str().cmp(path))
            .unwrap_or_else(|pos| pos);
        self.entries.insert(pos, (path.to_string(), value));
        Ok(())
    }

    /// Seed a system-owned value (backend only; the editor UI
    /// path goes through `set` and is refused for these).
    pub fn seed(&mut self, path: &str, value: ConfigValue) {
        // Seeding is for system-owned subtrees, not for
        // shadowing the wrapper's own key or planting a
        // credential value (same collisions `set` refuses).
        // Unexportable values refuse too (proof18):
        // stored-then-dropped on export was a silent vanish.
        if valid_path(path)
            && !is_reserved(path)
            && !is_credential_key(path)
            && validate_value(&value).is_ok()
        {
            if self.entries.iter().any(|(p, _)| p == path) {
                let mut first = true;
                self.entries.retain(|(p, _)| {
                    if p == path {
                        let keep = first;
                        first = false;
                        keep
                    } else {
                        true
                    }
                });
                if let Some(slot) = self.entries.iter_mut().find(|(p, _)| p == path) {
                    slot.1 = value;
                }
            } else if self.entries.len() < MAX_KEYS {
                if self.entries.windows(2).any(|w| w[0].0 > w[1].0) {
                    self.entries.sort_by(|a, b| a.0.cmp(&b.0));
                }
                let pos = self
                    .entries
                    .binary_search_by(|(p, _)| p.as_str().cmp(path))
                    .unwrap_or_else(|pos| pos);
                self.entries.insert(pos, (path.to_string(), value));
            }
        }
    }

    pub fn remove(&mut self, path: &str) -> Result<ConfigValue, ConfigError> {
        // The wrapper's own key and credential keys are
        // refused here exactly as in `set`/`seed`: they
        // never live in the tree, so a forged copy is not
        // the editor's to delete either. Folded aliases
        // judge the same; the error path is bounded.
        if is_protected(path) || is_reserved(path) || is_credential_key(path) {
            return Err(ConfigError::Protected(bounded_error_path(path)));
        }
        if !valid_path(path) {
            return Err(ConfigError::InvalidPath(bounded_error_path(path)));
        }
        match self.entries.iter().position(|(p, _)| p == path) {
            Some(i) => {
                let value = self.entries.remove(i).1;
                // Remove every copy (proof22).
                self.entries.retain(|(p, _)| p != path);
                Ok(value)
            }
            None => Err(ConfigError::NotFound(bounded_error_path(path))),
        }
    }

    /// Remove a whole subtree; returns how many keys went.
    /// Refused if any key under the prefix is protected.
    pub fn remove_subtree(&mut self, prefix: &str) -> Result<usize, ConfigError> {
        if !valid_path(prefix) {
            return Err(ConfigError::InvalidPath(bounded_error_path(prefix)));
        }
        if is_protected(prefix) || is_reserved(prefix) || is_credential_key(prefix) {
            return Err(ConfigError::Protected(bounded_error_path(prefix)));
        }
        let dotted = format!("{prefix}.");
        if self.entries.iter().any(|(p, _)| {
            (p == prefix || p.starts_with(&dotted))
                && (is_protected(p) || is_reserved(p) || is_credential_key(p))
        }) {
            return Err(ConfigError::Protected(bounded_error_path(prefix)));
        }
        let before = self.entries.len();
        self.entries
            .retain(|(p, _)| !(p == prefix || p.starts_with(&dotted)));
        Ok(before - self.entries.len())
    }

    /// Immediate child key names under `prefix` ("" = root),
    /// sorted — the tree pane's expansion step.
    pub fn children(&self, prefix: &str) -> Vec<String> {
        // Identity sink: only an exact valid prefix (or
        // root) expands, only valid entry paths contribute,
        // scan and output are aggregate-bounded, and a
        // credential child name never renders.
        if !prefix.is_empty() && !valid_path(prefix) {
            return Vec::new();
        }
        let dotted = if prefix.is_empty() {
            String::new()
        } else {
            format!("{prefix}.")
        };
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut out: Vec<String> = Vec::new();
        for (path, _) in self.entries.iter().take(MAX_SCAN_ENTRIES) {
            if out.len() >= MAX_KEYS {
                break;
            }
            if !valid_path(path)
                || is_credential_key(path)
                || is_protected(path)
                || is_reserved(path)
            {
                continue;
            }
            if let Some(rest) = path.strip_prefix(&dotted) {
                if !rest.is_empty() {
                    let child = rest.split('.').next().unwrap_or(rest);
                    if seen.insert(child) {
                        out.push(child.to_string());
                    }
                }
            }
        }
        out.sort();
        out
    }

    /// Case-insensitive substring search over paths and string
    /// values, bounded result count.
    pub fn search(&self, query: &str, limit: usize) -> Vec<String> {
        // Folded search (case/fullwidth/combining/invisible/
        // confusable/accented/circled respellings match the
        // plain spelling) under aggregate budgets: the query
        // folds with a cap judged before any clone, entry
        // scan and per-value folding are budgeted, results
        // are deduplicated valid paths, and credential or
        // protected values are never a search oracle.
        let limit = limit.min(MAX_KEYS);
        if limit == 0 {
            return Vec::new();
        }
        if query.is_empty() {
            let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
            let mut out = Vec::new();
            for (p, _) in self.entries.iter().take(MAX_SCAN_ENTRIES) {
                if out.len() >= limit {
                    break;
                }
                if valid_path(p)
                    && !is_credential_key(p)
                    && !is_protected(p)
                    && !is_reserved(p)
                    && seen.insert(p.as_str())
                {
                    out.push(p.clone());
                }
            }
            return out;
        }
        let folded_query: String = judged_units(query, 1024)
            .into_iter()
            .filter_map(|(c, _, _)| fold_key_char(c))
            .take(256)
            .collect();
        if folded_query.is_empty() {
            // Invisible/punctuation-only query matches
            // nothing, never everything.
            return Vec::new();
        }
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut out: Vec<String> = Vec::new();
        let mut budget = MAX_TEXT_BYTES;
        for (p, v) in self.entries.iter().take(MAX_SCAN_ENTRIES) {
            if out.len() >= limit || budget == 0 {
                break;
            }
            if !valid_path(p)
                || is_credential_key(p)
                || is_protected(p)
                || is_reserved(p)
                || seen.contains(p.as_str())
            {
                continue;
            }
            let path_folded: String = p.chars().filter_map(fold_key_char).collect();
            let mut matched = path_folded.contains(&folded_query);
            if !matched
                && !is_credential_key(p)
                && !is_protected(p)
                && !is_reserved(p)
                && validate_value(v).is_ok()
            {
                // Fold the value in place under the shared
                // budget; credential material inside a value
                // is redacted first, so it cannot match.
                let rendered = v.display();
                budget = budget.saturating_sub(rendered.len());
                let value_folded: String = judged_units(&rendered, 4096)
                    .into_iter()
                    .filter_map(|(c, _, _)| fold_key_char(c))
                    .collect();
                matched = value_folded.contains(&folded_query);
            }
            if matched && seen.insert(p.as_str()) {
                out.push(p.clone());
            }
        }
        out
    }

    pub fn export(&self) -> String {
        // Serializer sink: forged entries must not inject
        // lines or duplicate keys, protected/reserved/
        // credential values never persist, a restrictive
        // duplicate exports its most restrictive copy, and
        // the aggregate output is capped at the import bound
        // on whole lines so own export always reparses and
        // never grants what the effective state refuses.
        // Scan is entry- and byte-budgeted; material past
        // the budget is dropped, never exported.
        let mut order: Vec<&str> = Vec::new();
        let mut chosen: std::collections::HashMap<&str, &ConfigValue> =
            std::collections::HashMap::new();
        let mut scan_budget = MAX_TEXT_BYTES * 4;
        for (p, v) in self.entries.iter().take(MAX_SCAN_ENTRIES) {
            if scan_budget == 0 {
                break;
            }
            let value_bytes = match v {
                ConfigValue::Str(text) => text.len().min(MAX_VALUE_LEN + 1),
                ConfigValue::List(items) => items
                    .iter()
                    .take(MAX_LIST_ITEMS + 1)
                    .map(|i| i.len().min(MAX_VALUE_LEN + 1))
                    .sum::<usize>()
                    .min(MAX_VALUE_LEN + 1),
                _ => 0,
            };
            scan_budget = scan_budget.saturating_sub(p.len() + value_bytes);
            if !valid_path(p)
                || is_reserved(p)
                || is_protected(p)
                || is_credential_key(p)
                || validate_value(v).is_err()
            {
                continue;
            }
            if is_flag_key(p) && !matches!(v, ConfigValue::Bool(_)) {
                // Wrong-typed restrictive copy forces the
                // restrictive value, never grants by omission
                // beside a granting twin.
                static FALSE_VALUE: ConfigValue = ConfigValue::Bool(false);
                match chosen.get(p.as_str()) {
                    None => {
                        if order.len() < MAX_KEYS {
                            order.push(p.as_str());
                            chosen.insert(p.as_str(), &FALSE_VALUE);
                        }
                    }
                    Some(_) => {
                        chosen.insert(p.as_str(), &FALSE_VALUE);
                    }
                }
                continue;
            }
            match chosen.get(p.as_str()) {
                None => {
                    if order.len() >= MAX_KEYS {
                        continue;
                    }
                    order.push(p.as_str());
                    chosen.insert(p.as_str(), v);
                }
                Some(current) => {
                    if is_flag_key(p) {
                        let best = more_restrictive(current, v);
                        chosen.insert(p.as_str(), best);
                    }
                    // Ordinary duplicate: first valid copy
                    // wins (proof25).
                }
            }
        }
        let mut out = String::new();
        for p in order {
            let line = format!("{p}={}", chosen[p].to_text());
            let extra = line.len() + usize::from(!out.is_empty());
            if out.len() + extra > MAX_TEXT_BYTES {
                continue;
            }
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&line);
        }
        out
    }

    /// Bounded import: oversize refused whole; corrupt or
    /// protected lines skipped and counted, never applied.
    pub fn import(text: &str) -> Result<(ConfigTree, usize), ConfigError> {
        Self::import_split(text, false).map(|(tree, skipped, _)| (tree, skipped))
    }

    /// Import variant for canonical-state sync: credential-
    /// shaped lines are withheld (counted separately, never
    /// stored) instead of counting as corruption, so a
    /// hand-planted secret in state is dropped and the
    /// benign remainder still materializes. Protected,
    /// reserved, duplicate, and garbage lines still count
    /// as skipped corruption. The plain `import` read path
    /// keeps counting credential lines as skipped, so a
    /// planted materialized tree serves nothing.
    fn import_split(
        text: &str,
        withhold_credential: bool,
    ) -> Result<(ConfigTree, usize, usize), ConfigError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(ConfigError::TextTooLong(text.len()));
        }
        // One UTF-8 BOM at byte 0 is file framing (Windows
        // editors prepend it on save), not part of the first
        // key: it is not whitespace, so without this the
        // first setting alone was lost on re-import. A
        // second BOM, or one later in the text, stays a
        // corrupt counted line. Bound above still applies
        // to the text as received.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut tree = ConfigTree::default();
        let mut skipped = 0usize;
        let mut withheld = 0usize;
        // Seen-set + sort-once (chief1111): import used to
        // rescan entries for the duplicate check and
        // re-sort the whole tree on every inserted key
        // (set()), quadratic-plus in the 4096-key cap.
        // The checks below are set()'s exactly, in order;
        // only a successful insert claims the path, so a
        // corrupt first copy still lets a valid twin in.
        let mut seen_paths: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        for line in config_lines(text) {
            // Leading whitespace only: trailing whitespace is
            // part of a str:/list: value (validate_value
            // accepts it, esc emits it literally), so trimming
            // it here silently changed values at skipped == 0.
            let line = line.trim_start();
            // `;` is the other INI comment marker (GTK
            // settings.ini, systemd units): a `;` line can
            // never be data — no valid path starts with it —
            // so it is the same uncounted framing as `#`,
            // not a corrupt line. The fullwidth and
            // small-form variants of both markers
            // (U+FF03/U+FF1B, U+FE5F/U+FE54, CJK input like
            // the fullwidth/small-form `=`/`:` separators)
            // are the same framing for the same reason.
            if line.is_empty()
                || line.starts_with(['#', ';', '\u{ff03}', '\u{ff1b}', '\u{fe5f}', '\u{fe54}'])
            {
                continue;
            }
            if withhold_credential {
                if let Some((raw_path, _)) = split_key_value(line) {
                    let raw_trimmed = raw_path.trim();
                    if is_credential_key(raw_trimmed)
                        && !is_protected(raw_trimmed)
                        && !is_reserved(raw_trimmed)
                    {
                        withheld += 1;
                        continue;
                    }
                }
            }
            let ok = (|| {
                let (raw_path, value) = split_key_value(line)?;
                // Folded identity judgement on the raw path
                // side, before any clone: a case/separator/
                // fullwidth/combining/invisible/confusable/
                // accented/circled/leet/encoded respelling of
                // a protected, reserved or credential key is
                // counted corrupt, never stored under an
                // alias. Folding restricts, never grants:
                // path letters otherwise stay strict below.
                let raw_trimmed = raw_path.trim();
                if is_protected(raw_trimmed)
                    || is_reserved(raw_trimmed)
                    || is_credential_key(raw_trimmed)
                {
                    return None;
                }
                // Whitespace around `=` is framing, as with
                // the leading line whitespace above: valid
                // paths contain none, and a typed value must
                // start with its kind prefix, so trimming here
                // cannot eat str:/list: data (that starts
                // after the colon and stays exact).
                // The path's punctuation in fullwidth/small
                // form folds to ASCII before the duplicate
                // check, so it gains no alias past it.
                // Only the path side folds — a variant in
                // the str:/list: payload is data.
                if raw_trimmed.len() > MAX_DEPTH * (MAX_SEGMENT_LEN + 1) + 64 {
                    return None;
                }
                let path = fold_path_punctuation(raw_path.trim_end());
                let value = value.trim_start();
                let parsed = ConfigValue::from_text(value);
                // Duplicate keys: ordinary keys first-wins,
                // later copies counted. A restrictive flag
                // key merges most-restrictive in both
                // orders, and a wrong-typed duplicate forces
                // the restrictive value instead of granting.
                if let Some(&idx) = seen_paths.get(&path) {
                    if is_flag_key(&path) {
                        let incoming = match &parsed {
                            Some(v @ ConfigValue::Bool(_)) if validate_value(v).is_ok() => {
                                v.clone()
                            }
                            _ => ConfigValue::Bool(false),
                        };
                        let current = tree.entries[idx].1.clone();
                        tree.entries[idx].1 = more_restrictive(&current, &incoming).clone();
                    }
                    return None;
                }
                let value = parsed?;
                if !valid_path(&path)
                    || validate_value(&value).is_err()
                    || tree.entries.len() >= MAX_KEYS
                {
                    return None;
                }
                if is_flag_key(&path) && !matches!(value, ConfigValue::Bool(_)) {
                    // Wrong-typed restrictive value fails
                    // closed: the restrictive value claims
                    // the path (counted), so a later granting
                    // duplicate cannot override it either.
                    seen_paths.insert(path.clone(), tree.entries.len());
                    tree.entries.push((path, ConfigValue::Bool(false)));
                    return None;
                }
                seen_paths.insert(path.clone(), tree.entries.len());
                tree.entries.push((path, value));
                Some(())
            })();
            if ok.is_none() {
                skipped += 1;
            }
        }
        tree.entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok((tree, skipped, withheld))
    }
}

/// Split at the first of `separators`, skipping the
/// separator itself. The fullwidth forms U+FF1D (`=`) and
/// U+FF1A (`:`) and the small-form variants U+FE66/U+FE55
/// are the same framing typed/pasted with CJK input: a
/// valid path contains none of them, no kind token
/// contains any colon form, and the first separator-form
/// on the line is the framing one, so any form inside a
/// str:/list: payload (after the ASCII separator) stays
/// data. Near-misses (U+2248, U+2236) stay corrupt.
fn split_first_separator<'a>(text: &'a str, separators: &[char]) -> Option<(&'a str, &'a str)> {
    text.char_indices()
        .find(|(_, c)| separators.contains(c))
        .map(|(i, c)| (&text[..i], &text[i + c.len_utf8()..]))
}

fn split_key_value(line: &str) -> Option<(&str, &str)> {
    split_first_separator(line, &['=', '\u{ff1d}', '\u{fe66}'])
}

fn split_kind_colon(text: &str) -> Option<(&str, &str)> {
    split_first_separator(text, &[':', '\u{ff1a}', '\u{fe55}'])
}

/// Fold the path punctuation's fullwidth/small forms to
/// ASCII: segment separator U+FF0E/U+FE52 to `.`,
/// hyphen-minus U+FF0D/U+FE63 to `-`, low line U+FF3F to
/// `_` — every punctuation character a valid segment may
/// carry. Only ever applied to the path side of an import
/// line, before duplicate/protected/reserved checks: a
/// valid path contains none of the variants, so folding
/// cannot merge distinct keys or plant an alias, and path
/// letters/digits keep their strict ASCII forms.
/// Near-misses with no fullwidth/small decomposition to
/// the ASCII form (U+3002, U+2010, U+2212, U+FE4D/U+FE4F)
/// stay corrupt.
fn fold_path_punctuation(path: &str) -> String {
    path.chars()
        .map(|c| match c {
            '\u{ff0e}' | '\u{fe52}' => '.',
            '\u{ff0d}' | '\u{fe63}' => '-',
            '\u{ff3f}' => '_',
            _ => c,
        })
        .collect()
}

/// Fold fullwidth ASCII letters (U+FF21..=U+FF3A,
/// U+FF41..=U+FF5A) to ASCII. Only ever applied to the
/// kind token, which is framing and never data: paths
/// stay lowercase-ASCII-only (no protected-key alias) and
/// scalar payloads keep their strict forms (fullwidth
/// digits/`ｔｒｕｅ` stay corrupt).
fn fold_fullwidth_letters(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{ff21}'..='\u{ff3a}' => (c as u32 - 0xff21 + 'A' as u32) as u8 as char,
            '\u{ff41}'..='\u{ff5a}' => (c as u32 - 0xff41 + 'a' as u32) as u8 as char,
            _ => c,
        })
        .collect()
}

/// Lines split on \n, \r\n, or a lone \r. `str::lines()`
/// misses the lone-CR ending some editors write, which
/// collapsed the whole file into one corrupt line and lost
/// every setting. Own exports never carry a literal CR in a
/// value (esc emits %0D, and validate_value refuses the raw
/// control char), so a raw CR is always line framing. The
/// empty segment a \r\n pair yields is a blank line, which
/// import already skips uncounted. VT/FF/NEL are the same
/// framing from other editors/tools: validate_value refuses
/// them raw in a value and esc never emits them, so they
/// are never data. U+2028/U+2029 are not control chars,
/// are accepted in payloads, and stay data.
fn config_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split(['\n', '\r', '\u{b}', '\u{c}', '\u{85}'])
}

/// Drop a whitespace-separated inline `#`/`;` comment after
/// a scalar (num:/bool:/wrapper) payload. Only a marker
/// preceded by whitespace (space, tab, or the Unicode
/// whitespace rendered text carries, e.g. NBSP/em space)
/// starts the comment: a glued `num:5#note`/`num:5;note`
/// stays corrupt, and an empty payload before the comment
/// (`num: # note`) still fails its parse. The fullwidth
/// marker forms U+FF03/U+FF1B and small-form variants
/// U+FE5F/U+FE54 are the same framing (a scalar payload
/// can never contain them either). Never applied to
/// str:/list:, where all markers are data.
fn strip_scalar_comment(rest: &str) -> &str {
    let mut prev: Option<char> = None;
    for (i, c) in rest.char_indices() {
        if matches!(
            c,
            '#' | ';' | '\u{ff03}' | '\u{ff1b}' | '\u{fe5f}' | '\u{fe54}'
        ) && prev.is_some_and(|p| p.is_whitespace())
        {
            return &rest[..i];
        }
        prev = Some(c);
    }
    rest
}

fn esc(s: &str) -> String {
    // The fullwidth/small framing variants inside payload
    // data (list separator U+FF5C, escape percent
    // U+FF05/U+FE6A) percent-encode to their UTF-8
    // percent form, after the literal-`%` escape so the
    // encoding's own percents stay framing: an own export
    // then never carries a bare variant, so import may
    // fold a bare one as framing (separator/marker/escape
    // introducer) without splitting or rewriting a value
    // that round-tripped.
    s.replace('%', "%25")
        .replace('\u{2028}', "%E2%80%A8")
        .replace('\u{2029}', "%E2%80%A9")
        .replace('\u{200c}', "%E2%80%8C")
        .replace('\u{200d}', "%E2%80%8D")
        .replace('\u{fe0e}', "%EF%B8%8E")
        .replace('\u{fe0f}', "%EF%B8%8F")
        .replace('\u{ff5c}', "%EF%BD%9C")
        .replace('\u{ff05}', "%EF%BC%85")
        .replace('\u{fe6a}', "%EF%B9%AA")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('\t', "%09")
}

fn unesc(s: &str) -> String {
    // Single left-to-right pass: a decoded escape is never
    // rescanned, so `%257C` stays the literal `%7C` and an
    // encoded variant (`%EF%BC%85` for U+FF05) followed by
    // `25` in the value cannot re-form a variant escape.
    // Lowercase hex is the same escape (`%7c` for `|`):
    // esc() escapes a literal `%` to `%25`, so a literal
    // `%7c` in a value arrives as `%257c` and the lowercase
    // forms cannot be mistaken for data; `%0d`/`%0a` land
    // on the same refused control chars. The escape
    // introducer's fullwidth/small forms (U+FF05/U+FE6A,
    // CJK input like the other framing) introduce the
    // same codes; before no known code they are data and
    // stay byte-exact, as does an unknown ASCII escape.
    // Only the three UTF-8 percent sequences esc() emits
    // decode back to their variant character; any other
    // percent sequence stays literal.
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(c) = rest.chars().next() {
        if matches!(c, '%' | '\u{ff05}' | '\u{fe6a}') {
            let after = &rest[c.len_utf8()..];
            let decoded = if c == '%' {
                [
                    ("E2%80%A8", '\u{2028}'),
                    ("e2%80%a8", '\u{2028}'),
                    ("E2%80%A9", '\u{2029}'),
                    ("e2%80%a9", '\u{2029}'),
                    ("E2%80%8C", '\u{200c}'),
                    ("e2%80%8c", '\u{200c}'),
                    ("E2%80%8D", '\u{200d}'),
                    ("e2%80%8d", '\u{200d}'),
                    ("EF%B8%8E", '\u{fe0e}'),
                    ("ef%b8%8e", '\u{fe0e}'),
                    ("EF%B8%8F", '\u{fe0f}'),
                    ("ef%b8%8f", '\u{fe0f}'),
                    ("EF%BD%9C", '\u{ff5c}'),
                    ("ef%bd%9c", '\u{ff5c}'),
                    ("EF%BC%85", '\u{ff05}'),
                    ("ef%bc%85", '\u{ff05}'),
                    ("EF%B9%AA", '\u{fe6a}'),
                    ("ef%b9%aa", '\u{fe6a}'),
                ]
                .iter()
                .find_map(|(seq, ch)| after.strip_prefix(seq).map(|tail| (*ch, tail)))
            } else {
                None
            }
            .or_else(|| {
                [
                    ("09", '\t'),
                    ("0D", '\r'),
                    ("0d", '\r'),
                    ("0A", '\n'),
                    ("0a", '\n'),
                    ("7C", '|'),
                    ("7c", '|'),
                    ("25", '%'),
                ]
                .iter()
                .find_map(|(seq, ch)| after.strip_prefix(seq).map(|tail| (*ch, tail)))
            });
            if let Some((ch, tail)) = decoded {
                out.push(ch);
                rest = tail;
                continue;
            }
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// Page preferences rendered as the Registry Editor rows.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigEditorSettings {
    pub tree: ConfigTree,
    /// Show system-owned (read-only) subtrees in the tree pane.
    pub show_protected: bool,
}

impl std::fmt::Debug for ConfigEditorSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ConfigEditorSettings {{ tree: {:?}, show_protected: {} }}",
            self.tree, self.show_protected
        )
    }
}

impl Default for ConfigEditorSettings {
    fn default() -> Self {
        ConfigEditorSettings {
            tree: ConfigTree::default(),
            show_protected: true,
        }
    }
}

impl ConfigEditorSettings {
    pub fn to_text(&self) -> String {
        let mut lines = vec![format!(
            "config_editor.show_protected={}",
            self.show_protected
        )];
        let tree = self.tree.export();
        if !tree.is_empty() {
            lines.push(tree);
        }
        lines.join("\n")
    }

    /// Counted parse for the backend boundary: oversize is
    /// an error (never silently defaults), an invalid
    /// boolean is counted (never silently false), and tree
    /// corruption adds to the count.
    pub fn from_text_counted(text: &str) -> Result<(ConfigEditorSettings, usize), String> {
        // Plain counted parse keeps its fail-closed count:
        // withheld credential lines still count as dropped.
        Self::from_text_counted_withheld(text).map(|(s, skipped, withheld)| (s, skipped + withheld))
    }

    /// Counted parse that also reports credential-shaped
    /// lines withheld from the tree (see
    /// `ConfigTree::import_split`): they do not add to the
    /// corruption count, so canonical-state sync can drop a
    /// planted secret and still materialize the benign
    /// remainder, while protected/reserved/garbage lines
    /// still refuse whole via the skipped count.
    pub fn from_text_counted_withheld(
        text: &str,
    ) -> Result<(ConfigEditorSettings, usize, usize), String> {
        if text.len() > MAX_TEXT_BYTES + 4096 {
            return Err(format!(
                "config editor settings text is {} bytes (max {})",
                text.len(),
                MAX_TEXT_BYTES + 4096
            ));
        }
        // Same byte-0 BOM framing as ConfigTree::import:
        // the wrapper line is first in our own export, so
        // it is the line a BOM would otherwise eat.
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut s = ConfigEditorSettings::default();
        let mut skipped = 0usize;
        // Duplicate wrapper lines: first valid wins, later
        // copies counted (an appended line must not flip it).
        // Duplicate/wrong-typed/alias wrapper lines merge
        // most-restrictive in both orders: showing protected
        // subtrees grants only on a sole exact valid `true`
        // (punctuation framing tolerated as before); any
        // `false`, garbage, wrong kind, or folded alias
        // spelling fails closed and is counted.
        let mut seen_wrapper = false;
        let mut rest = Vec::new();
        for line in config_lines(text) {
            let split = split_key_value(line.trim());
            let wrapper = split.as_ref().is_some_and(|(k, _)| {
                folded_dot_segments(k.trim())
                    == ["configeditor".to_string(), "showprotected".to_string()]
            });
            if !wrapper {
                rest.push(line);
                continue;
            }
            let (k, v) = split.unwrap();
            let exact = fold_path_punctuation(k.trim_end()) == RESERVED_WRAPPER_KEY;
            // Same inline-comment and kind-prefix framing as
            // the scalar kinds in ConfigValue::from_text.
            let v = strip_scalar_comment(v.trim()).trim_end();
            let bool_text = match split_kind_colon(v) {
                Some((head, rest))
                    if head.trim().len() <= 32
                        && (fold_fullwidth_letters(head.trim()).eq_ignore_ascii_case("bool")
                            || fold_fullwidth_letters(head.trim())
                                .eq_ignore_ascii_case("boolean")) =>
                {
                    rest.trim()
                }
                _ => v,
            };
            let parsed = if bool_text.len() > 16 {
                None
            } else if bool_text.eq_ignore_ascii_case("true") {
                Some(true)
            } else if bool_text.eq_ignore_ascii_case("false") {
                Some(false)
            } else {
                None
            };
            match (exact, parsed, seen_wrapper) {
                (true, Some(value), false) => {
                    seen_wrapper = true;
                    s.show_protected = value;
                }
                (true, Some(value), true) => {
                    // Most-restrictive duplicate, counted.
                    s.show_protected &= value;
                    skipped += 1;
                }
                _ => {
                    seen_wrapper = true;
                    s.show_protected = false;
                    skipped += 1;
                }
            }
        }
        let (tree, tree_skipped, tree_withheld) =
            ConfigTree::import_split(&rest.join("\n"), true).map_err(|e| e.to_string())?;
        s.tree = tree;
        skipped += tree_skipped;
        Ok((s, skipped, tree_withheld))
    }

    /// Lossy convenience parse; backend uses counted.
    pub fn from_text(text: &str) -> ConfigEditorSettings {
        Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn chief0041_children_export_search_dedup_semantics() {
        let tree = ConfigTree {
            entries: vec![
                ("ui.theme".into(), ConfigValue::Str("dark".into())),
                ("ui.font".into(), ConfigValue::Str("mono".into())),
                ("ui.theme".into(), ConfigValue::Str("light".into())),
                ("audio.volume".into(), ConfigValue::Number(5)),
                ("audio.muted".into(), ConfigValue::Bool(true)),
            ],
        };
        assert_eq!(tree.children(""), vec!["audio", "ui"]);
        assert_eq!(tree.children("ui"), vec!["font", "theme"]);
        // First valid copy wins in export, as before.
        let exported = tree.export();
        assert!(exported.contains("ui.theme=str:dark"), "{exported}");
        assert!(!exported.contains("light"), "{exported}");
        assert_eq!(exported.lines().count(), 4);
        // Empty query matches all (bounded); zero limit none.
        assert_eq!(tree.search("", 2), vec!["ui.theme", "ui.font"]);
        assert!(tree.search("theme", 0).is_empty());
        assert_eq!(tree.search("DARK", 10), vec!["ui.theme"]);
    }
    #[test]
    fn chief1341_protected_prefix_segment_boundary() {
        // Exact roots and dotted children stay protected.
        for p in [
            "system",
            "system.version",
            "security",
            "security.lock",
            "agent.permissions",
            "agent.permissions.files",
        ] {
            assert!(is_protected(p), "{p} must stay protected");
        }
        // Sibling segments that merely share the spelling are
        // different subtrees, not protected ones.
        for p in [
            "systemx",
            "systemx.version",
            "security2",
            "agent.permissionsx",
            "agent.permissions2",
            "agent.permissions-extra",
            "agent.permissions_extra.files",
        ] {
            assert!(!is_protected(p), "{p} must not be protected");
        }
        // And such a sibling key is editable end to end.
        let mut tree = ConfigTree::default();
        tree.set("agent.permissionsx.theme", ConfigValue::Str("dark".into()))
            .unwrap();
        assert_eq!(
            tree.get("agent.permissionsx.theme"),
            Some(&ConfigValue::Str("dark".into()))
        );
    }

    #[test]
    fn chief1411_reserved_wrapper_key_remove_refused() {
        // `set`/`seed`/`export` all refuse the wrapper's own
        // key; removal must too, or a forged entry can be
        // deleted out from under the wrapper directly or via
        // its ancestor subtree (the protected-descendant rule
        // `remove_subtree` already applies to system keys).
        let mut tree = ConfigTree {
            entries: vec![
                (RESERVED_WRAPPER_KEY.into(), ConfigValue::Bool(false)),
                ("config_editor.note".into(), ConfigValue::Str("mine".into())),
                (
                    "config_editorx.note".into(),
                    ConfigValue::Str("sibling".into()),
                ),
            ],
        };
        assert!(matches!(
            tree.remove(RESERVED_WRAPPER_KEY),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            tree.remove_subtree(RESERVED_WRAPPER_KEY),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            tree.remove_subtree("config_editor"),
            Err(ConfigError::Protected(_))
        ));
        assert_eq!(tree.entries.len(), 3, "refused removals deleted entries");
        // Sibling segment and ordinary user keys stay removable.
        assert_eq!(tree.remove_subtree("config_editorx").unwrap(), 1);
        assert!(tree.remove("config_editor.note").is_ok());
        assert_eq!(tree.entries.len(), 1);
    }

    #[test]
    fn chief1441_reserved_wrapper_descendants_refused() {
        // The reserved wrapper key is a leaf bool owned by the
        // wrapper, so its whole segment-boundary subtree is
        // reserved exactly like a protected prefix: a child
        // key (`config_editor.show_protected.child`) must not
        // be settable/seedable/importable/exportable/removable
        // through the tree, or planted entries live under the
        // wrapper's own key and materialize for consumers.
        let child = "config_editor.show_protected.child";
        let mut tree = ConfigTree::default();
        assert!(matches!(
            tree.set(child, ConfigValue::Str("planted".into())),
            Err(ConfigError::Protected(_))
        ));
        tree.seed(child, ConfigValue::Str("planted".into()));
        assert_eq!(tree.get(child), None, "seeded reserved child stored");
        let (imported, skipped) =
            ConfigTree::import("config_editor.show_protected.child=str:planted\nui.theme=str:dark")
                .unwrap();
        assert_eq!(imported.get(child), None, "imported reserved child");
        assert_eq!(skipped, 1, "reserved child import not counted");
        assert_eq!(
            imported.get("ui.theme"),
            Some(&ConfigValue::Str("dark".into()))
        );
        // Forged copies already in the tree: export must not
        // emit them and removal must refuse, directly and via
        // the ancestor subtree.
        let mut forged = ConfigTree {
            entries: vec![
                (child.into(), ConfigValue::Str("planted".into())),
                ("config_editor.note".into(), ConfigValue::Str("mine".into())),
            ],
        };
        assert_eq!(forged.export(), "config_editor.note=str:mine");
        assert!(matches!(
            forged.remove(child),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            forged.remove_subtree("config_editor"),
            Err(ConfigError::Protected(_))
        ));
        assert_eq!(forged.entries.len(), 2, "refused removals deleted entries");
        // Sibling segments sharing the spelling stay editable,
        // as with protected prefixes (segment boundary only).
        for p in [
            "config_editor.show_protectedx",
            "config_editor.show_protected-extra.child",
            "config_editor.note",
        ] {
            tree.set(p, ConfigValue::Bool(true)).unwrap();
            assert!(tree.remove(p).is_ok(), "{p} must stay removable");
        }
    }

    #[test]
    fn chief1541_trailing_whitespace_round_trips_exactly() {
        // Trailing whitespace is part of a str:/list: value:
        // validate_value accepts it and esc() emits it
        // literally, so import must not trim it away and
        // report skipped == 0 for a silently changed value.
        let mut tree = ConfigTree::default();
        tree.set("ui.theme", ConfigValue::Str("dark ".into()))
            .unwrap();
        tree.set("ui.blank", ConfigValue::Str(" ".into())).unwrap();
        tree.set(
            "ui.recent",
            ConfigValue::List(vec!["a".into(), "b ".into()]),
        )
        .unwrap();
        tree.set("ui.nbsp", ConfigValue::Str("x\u{a0}".into()))
            .unwrap();
        let (back, skipped) = ConfigTree::import(&tree.export()).unwrap();
        assert_eq!(skipped, 0, "own export counted corrupt");
        assert_eq!(back, tree, "trailing whitespace changed on import");
        // Hand-edited text: str:/list: stay exact to end of
        // line, while num:/bool: tolerate trailing space and
        // leading-space comments stay uncounted.
        let (hand, skipped) = ConfigTree::import(
            "   # leading-space comment\n\
             ui.theme=str:dark \n\
             ui.recent=list:a|b \n\
             ui.glass=bool:true \n\
             ui.size=num:5 ",
        )
        .unwrap();
        assert_eq!(skipped, 0, "hand-edited lines counted skipped");
        assert_eq!(
            hand.get("ui.theme"),
            Some(&ConfigValue::Str("dark ".into()))
        );
        assert_eq!(
            hand.get("ui.recent"),
            Some(&ConfigValue::List(vec!["a".into(), "b ".into()]))
        );
        assert_eq!(hand.get("ui.glass"), Some(&ConfigValue::Bool(true)));
        assert_eq!(hand.get("ui.size"), Some(&ConfigValue::Number(5)));
    }

    #[test]
    fn chief1611_single_empty_list_item_round_trips() {
        // A list holding one empty string is a legal value
        // (validate_value accepts it), but it exported as
        // `list:` — the same text as the empty list — so
        // import silently returned `List([])` at skipped == 0.
        let mut tree = ConfigTree::default();
        tree.set("ui.one_empty", ConfigValue::List(vec!["".into()]))
            .unwrap();
        tree.set("ui.empty", ConfigValue::List(Vec::new())).unwrap();
        tree.set(
            "ui.mixed",
            ConfigValue::List(vec!["".into(), "a".into(), "".into()]),
        )
        .unwrap();
        // An item that merely spells the empty-item marker
        // must stay distinct from an actually empty item.
        tree.set("ui.marker", ConfigValue::List(vec!["%00".into()]))
            .unwrap();
        let (back, skipped) = ConfigTree::import(&tree.export()).unwrap();
        assert_eq!(skipped, 0, "own export counted corrupt");
        assert_eq!(back, tree, "empty list item changed on import");
        // Legacy text keeps its meaning: bare `list:` is the
        // empty list, and empty items around separators in
        // hand-written text stay empty items.
        let (hand, skipped) =
            ConfigTree::import("ui.empty=list:\nui.mixed=list:|a|\nui.marker=list:%2500").unwrap();
        assert_eq!(skipped, 0, "legacy lines counted skipped");
        assert_eq!(hand.get("ui.empty"), Some(&ConfigValue::List(Vec::new())));
        assert_eq!(
            hand.get("ui.mixed"),
            Some(&ConfigValue::List(vec!["".into(), "a".into(), "".into()]))
        );
        assert_eq!(
            hand.get("ui.marker"),
            Some(&ConfigValue::List(vec!["%00".into()]))
        );
    }

    #[test]
    fn chief1641_utf8_bom_first_line_round_trips() {
        // A UTF-8 BOM (Windows editors prepend one on save)
        // is not whitespace, so it glued itself to the first
        // key: re-importing our own export lost exactly the
        // first setting — the wrapper pref flipped back to
        // its default — while later lines imported fine.
        // settings_display already tolerates a BOM on line 1.
        let mut settings = ConfigEditorSettings {
            show_protected: false,
            ..Default::default()
        };
        settings
            .tree
            .set("ui.theme", ConfigValue::Str("dark".into()))
            .unwrap();
        let bom_text = format!("\u{feff}{}", settings.to_text());
        let (back, skipped) = ConfigEditorSettings::from_text_counted(&bom_text).unwrap();
        assert_eq!(skipped, 0, "BOM-prefixed own export counted corrupt");
        assert_eq!(back, settings, "BOM lost the wrapper pref");
        // Same for a bare tree export: first key must survive.
        let (tree, skipped) =
            ConfigTree::import(&format!("\u{feff}{}", settings.tree.export())).unwrap();
        assert_eq!(skipped, 0, "BOM-prefixed tree export counted corrupt");
        assert_eq!(tree, settings.tree, "BOM lost the first tree key");
        // Only one BOM at byte 0 is file framing: a second
        // BOM, or one after leading spaces, is still a
        // corrupt line and stays counted, never silently
        // fabricating the key behind it.
        let (tree, skipped) =
            ConfigTree::import("\u{feff}\u{feff}ui.theme=str:dark\nui.glass=bool:true").unwrap();
        assert_eq!(tree.get("ui.theme"), None, "double BOM fabricated a key");
        assert_eq!(skipped, 1);
        assert_eq!(tree.get("ui.glass"), Some(&ConfigValue::Bool(true)));
        let (tree, skipped) = ConfigTree::import(" \u{feff}ui.theme=str:dark").unwrap();
        assert_eq!(tree.get("ui.theme"), None, "mid-line BOM fabricated a key");
        assert_eq!(skipped, 1);
    }

    #[test]
    fn chief1711_lone_cr_line_endings_round_trip() {
        // str::lines() splits on \n and \r\n only, so an
        // export whose line endings an editor converted to
        // lone CR (classic Mac / some Windows tools) arrived
        // as ONE line: the wrapper value swallowed the rest
        // of the file, counted corrupt, and every setting
        // was lost while the file looked intact.
        let mut settings = ConfigEditorSettings {
            show_protected: false,
            ..Default::default()
        };
        settings
            .tree
            .set("ui.theme", ConfigValue::Str("dark ".into()))
            .unwrap();
        settings
            .tree
            .set("ui.glass", ConfigValue::Bool(true))
            .unwrap();
        let cr_text = settings.to_text().replace('\n', "\r");
        let (back, skipped) = ConfigEditorSettings::from_text_counted(&cr_text).unwrap();
        assert_eq!(skipped, 0, "CR-only own export counted corrupt");
        assert_eq!(back, settings, "CR-only endings lost settings");
        // Mixed endings in one file, trailing space before a
        // CR still part of the str: value, comment uncounted.
        let (tree, skipped) =
            ConfigTree::import("# note\rui.theme=str:dark \r\nui.glass=bool:true\nui.size=num:5\r")
                .unwrap();
        assert_eq!(skipped, 0, "mixed endings counted corrupt");
        assert_eq!(
            tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark ".into()))
        );
        assert_eq!(tree.get("ui.glass"), Some(&ConfigValue::Bool(true)));
        assert_eq!(tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        // An escaped %0D is value data, not a line ending:
        // it still decodes to a control char validate_value
        // refuses, counted, and fabricates no following key.
        let (tree, skipped) = ConfigTree::import("ui.note=str:a%0Dui.glass=bool:true").unwrap();
        assert_eq!(tree.get("ui.note"), None);
        assert_eq!(tree.get("ui.glass"), None, "escaped CR fabricated a key");
        assert_eq!(skipped, 1);
    }

    #[test]
    fn chief1741_spaces_around_equals_round_trip() {
        // Hand editors write `key = value` as readily as
        // `key=value`, and import already tolerates the
        // neighbouring framing (leading line whitespace,
        // trailing space on num:/bool:, `wrapper= false`).
        // But a space before `=` glued itself to the key:
        // the line counted corrupt and the setting was lost
        // — for the wrapper line, silently flipping back to
        // the default. Whitespace around `=` is unambiguous
        // framing: valid paths contain none, and a typed
        // value must start with its kind prefix, so str:/list:
        // data after the colon stays exact.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected = false\n\
             ui.theme = str:dark \n\
             ui.blank\t=\tstr: \n\
             ui.recent = list:a|b \n\
             ui.glass= bool:true\n\
             ui.size =num:5",
        )
        .unwrap();
        assert_eq!(skipped, 0, "spaced lines counted corrupt");
        assert!(!settings.show_protected, "wrapper pref lost to spacing");
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark ".into()))
        );
        assert_eq!(
            settings.tree.get("ui.blank"),
            Some(&ConfigValue::Str(" ".into())),
            "str: data space eaten as framing"
        );
        assert_eq!(
            settings.tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["a".into(), "b ".into()]))
        );
        assert_eq!(
            settings.tree.get("ui.glass"),
            Some(&ConfigValue::Bool(true))
        );
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        // Spacing must not become a bypass: a spaced duplicate
        // still counts (first wins), spaced protected and
        // reserved keys still refuse, and whitespace inside
        // the path stays corrupt. (Space before the kind
        // colon, pinned corrupt here originally, is
        // tolerated since chief0041.)
        let (tree, skipped) = ConfigTree::import(
            "ui.theme=str:dark\n\
             ui.theme = str:light\n\
             system.version = num:1\n\
             config_editor.show_protected.x = bool:true\n\
             ui .glass=bool:true\n\
             ui.size=num :5",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark".into())),
            "spaced duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.get("ui.glass"), None);
        assert_eq!(tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(skipped, 4);
    }

    #[test]
    fn chief1811_space_after_kind_colon_scalar_round_trip() {
        // Import already tolerates every neighbouring
        // whitespace framing: leading line whitespace,
        // whitespace around `=`, and trailing space on
        // num:/bool: (payloads with no whitespace-bearing
        // form). The one gap left is between the kind colon
        // and a scalar payload — `num: 5` / `bool:\ttrue`
        // counted corrupt and the setting was lost, while
        // the same space after `str:`/`list:` is data and
        // must stay exact.
        let (tree, skipped) = ConfigTree::import(
            "ui.size=num: 5\n\
             ui.offset=num:\t-3\n\
             ui.glass=bool: true\n\
             ui.muted=bool:\tfalse \n\
             ui.theme=str: dark\n\
             ui.recent=list: a|b",
        )
        .unwrap();
        assert_eq!(skipped, 0, "spaced scalar lines counted corrupt");
        assert_eq!(tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(tree.get("ui.offset"), Some(&ConfigValue::Number(-3)));
        assert_eq!(tree.get("ui.glass"), Some(&ConfigValue::Bool(true)));
        assert_eq!(tree.get("ui.muted"), Some(&ConfigValue::Bool(false)));
        assert_eq!(
            tree.get("ui.theme"),
            Some(&ConfigValue::Str(" dark".into())),
            "str: data space eaten as framing"
        );
        assert_eq!(
            tree.get("ui.recent"),
            Some(&ConfigValue::List(vec![" a".into(), "b".into()])),
            "list: data space eaten as framing"
        );
        // Framing tolerance must not become a bypass:
        // whitespace inside the payload, an empty payload,
        // trailing junk, a spaced duplicate, and a spaced
        // protected key all still count skipped, first wins.
        let (tree, skipped) = ConfigTree::import(
            "ui.size=num: 5\n\
             ui.size=num: 9\n\
             ui.a=num:5 5\n\
             ui.b=bool:tr ue\n\
             ui.c=num: \n\
             ui.d=bool:\t\n\
             ui.e=num: 5x\n\
             system.version=num: 1",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.size"),
            Some(&ConfigValue::Number(5)),
            "spaced duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 7);
    }

    #[test]
    fn chief1841_case_variant_kind_and_bool_round_trip() {
        // Import already tolerates every neighbouring
        // hand-edit framing (leading whitespace, whitespace
        // around `=` and after the kind colon, BOM, lone
        // CR), but the kind prefix and bool payload are
        // matched case-sensitively: an editor that
        // autocapitalizes (`Bool:True`, `STR:dark`) or a
        // hand-written `TRUE` counted corrupt and the
        // setting was lost — for the wrapper line, silently
        // flipping back to the default. Kind/bool case is
        // unambiguous framing: the str:/list: payload after
        // the colon is data and stays byte-exact, and paths
        // stay lowercase-only below.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=False\n\
             ui.theme=STR:Dark\n\
             ui.recent=List:A|b\n\
             ui.glass=Bool:True\n\
             ui.muted=BOOL:FALSE\n\
             ui.size=Num:5",
        )
        .unwrap();
        assert_eq!(skipped, 0, "case-variant lines counted corrupt");
        assert!(!settings.show_protected, "wrapper pref lost to case");
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("Dark".into())),
            "str: payload case must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["A".into(), "b".into()])),
            "list: payload case must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.glass"),
            Some(&ConfigValue::Bool(true))
        );
        assert_eq!(
            settings.tree.get("ui.muted"),
            Some(&ConfigValue::Bool(false))
        );
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        // Case tolerance must not become a bypass: a
        // case-variant duplicate still counts (first wins),
        // case-variant protected/reserved lines still
        // refuse, an uppercase path stays corrupt (paths
        // are lowercase-only, so no protected-key alias),
        // and near-miss kinds/payloads stay corrupt.
        let (tree, skipped) = ConfigTree::import(
            "ui.glass=bool:true\n\
             ui.glass=Bool:False\n\
             system.version=NUM:1\n\
             config_editor.show_protected.x=Bool:True\n\
             UI.theme=str:dark\n\
             ui.a=bool:Truex\n\
             ui.b=strue:dark\n\
             ui.c=bool:yes",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.glass"),
            Some(&ConfigValue::Bool(true)),
            "case-variant duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 7);
    }

    #[test]
    fn chief1911_lowercase_percent_escape_hex_round_trip() {
        // Case tolerance (#1143) folded the kind prefix and
        // bool payload, but the percent-escapes esc() emits
        // are still decoded uppercase-only: a hand editor or
        // other tool writing the same escape in lowercase
        // hex (`%7c` for `|`) imported as the literal text
        // `%7c` at skipped == 0 — a silently wrong value.
        // Lowercase forms are unambiguous framing: esc()
        // escapes a literal `%` to `%25`, so a literal `%7c`
        // in a value exports as `%257c` and stays distinct.
        let (tree, skipped) = ConfigTree::import(
            "ui.note=str:a%7cb%09c\n\
             ui.recent=list:x%7cy|z\n\
             ui.literal=str:%257c\n\
             ui.mixed=str:p%7Cq%7cr",
        )
        .unwrap();
        assert_eq!(skipped, 0, "lowercase-escape lines counted corrupt");
        assert_eq!(
            tree.get("ui.note"),
            Some(&ConfigValue::Str("a|b\tc".into()))
        );
        assert_eq!(
            tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["x|y".into(), "z".into()]))
        );
        assert_eq!(
            tree.get("ui.literal"),
            Some(&ConfigValue::Str("%7c".into())),
            "escaped percent must stay literal text"
        );
        assert_eq!(
            tree.get("ui.mixed"),
            Some(&ConfigValue::Str("p|q|r".into()))
        );
        // Lowercase tolerance must not become a bypass:
        // `%0d`/`%0a` decode to the same refused control
        // chars as `%0D`/`%0A` (counted, no fabricated key),
        // a lowercase-escape duplicate still counts (first
        // wins), and protected/reserved lines still refuse.
        let (tree, skipped) = ConfigTree::import(
            "ui.note=str:a%7cb\n\
             ui.note=str:c%7cd\n\
             ui.cr=str:a%0dui.glass=bool:true\n\
             ui.lf=str:a%0ab\n\
             system.version=str:a%7cb\n\
             config_editor.show_protected.x=str:a%7cb",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.note"),
            Some(&ConfigValue::Str("a|b".into())),
            "lowercase-escape duplicate overrode the first value"
        );
        assert_eq!(tree.get("ui.cr"), None);
        assert_eq!(tree.get("ui.glass"), None, "escaped CR fabricated a key");
        assert_eq!(tree.get("ui.lf"), None);
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 5);
    }

    #[test]
    fn chief2011_full_kind_name_round_trip() {
        // Case tolerance (#1143) folded the kind prefix, but
        // only the abbreviated spellings export emits
        // (`str:`/`num:`/`bool:`) are accepted. The editor UI
        // labels these kinds String / Number / Boolean
        // (kind_label), so a hand editor writing the full
        // name (`string:dark`, `boolean:true`) counted
        // corrupt and the setting was lost. The wrapper line
        // is the odd one out in our own export — every tree
        // line carries a kind prefix, it carries none — so
        // copying that format onto it (`=bool:false`)
        // counted corrupt and silently flipped the pref back
        // to its default. Full kind names are unambiguous
        // framing: the token before the colon is never data,
        // the str:/list: payload after it stays byte-exact,
        // and paths stay lowercase-only below.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=bool:false\n\
             ui.theme=string:Dark \n\
             ui.recent=list:A|b\n\
             ui.glass=boolean:True\n\
             ui.size=number:5\n\
             ui.offset=Number: -3",
        )
        .unwrap();
        assert_eq!(skipped, 0, "full-kind-name lines counted corrupt");
        assert!(!settings.show_protected, "wrapper pref lost to kind prefix");
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("Dark ".into())),
            "string: payload must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["A".into(), "b".into()]))
        );
        assert_eq!(
            settings.tree.get("ui.glass"),
            Some(&ConfigValue::Bool(true))
        );
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(
            settings.tree.get("ui.offset"),
            Some(&ConfigValue::Number(-3))
        );
        // The wrapper accepts the full kind name too, and a
        // duplicate wrapper line still counts (first wins).
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=boolean:false\n\
             config_editor.show_protected=bool:true",
        )
        .unwrap();
        assert!(!settings.show_protected, "duplicate wrapper flipped pref");
        assert_eq!(skipped, 1);
        // Full-name tolerance must not become a bypass: a
        // full-name duplicate still counts (first wins),
        // full-name protected/reserved lines still refuse,
        // and near-miss kinds stay corrupt. (A space before
        // the kind colon, pinned corrupt here originally,
        // is tolerated since chief0041.)
        let (tree, skipped) = ConfigTree::import(
            "ui.theme=string:dark\n\
             ui.theme=str:light\n\
             system.version=number:1\n\
             config_editor.show_protected.x=boolean:true\n\
             ui.a=strings:dark\n\
             ui.b=boolish:true\n\
             ui.c=string :dark",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark".into())),
            "full-name duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.get("ui.c"), Some(&ConfigValue::Str("dark".into())));
        assert_eq!(tree.entries.len(), 2);
        assert_eq!(skipped, 5);
    }

    #[test]
    fn chief2041_string_list_kind_name_round_trip() {
        // Full kind names (#1159) accepted the editor UI
        // labels String / Number / Boolean spelled out, but
        // List's label is two words (`String list`,
        // kind_label), so the same hand editor writing
        // `string list:a|b` still counted corrupt and the
        // setting was lost. The label spelled out is the
        // same unambiguous framing token before the colon:
        // it is never data, the list payload after the colon
        // stays byte-exact, and paths stay lowercase-only.
        let (tree, skipped) = ConfigTree::import(
            "ui.recent=string list:A|b \n\
             ui.spaced=String List: a|b\n\
             ui.empty=string list:\n\
             ui.one_empty=string list:%00",
        )
        .unwrap();
        assert_eq!(skipped, 0, "string-list lines counted corrupt");
        assert_eq!(
            tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["A".into(), "b ".into()])),
            "string list payload must stay exact"
        );
        assert_eq!(
            tree.get("ui.spaced"),
            Some(&ConfigValue::List(vec![" a".into(), "b".into()])),
            "string list payload space eaten as framing"
        );
        assert_eq!(tree.get("ui.empty"), Some(&ConfigValue::List(Vec::new())));
        assert_eq!(
            tree.get("ui.one_empty"),
            Some(&ConfigValue::List(vec!["".into()]))
        );
        // Full-name tolerance must not become a bypass: a
        // string-list duplicate still counts (first wins),
        // protected/reserved lines still refuse, and
        // near-miss kinds stay corrupt. (A space before the
        // kind colon, pinned corrupt here originally, is
        // tolerated since chief0041.)
        let (tree, skipped) = ConfigTree::import(
            "ui.recent=string list:a|b\n\
             ui.recent=list:c|d\n\
             system.version=string list:a\n\
             config_editor.show_protected.x=string list:a\n\
             ui.a=string lists:a\n\
             ui.b=list string:a\n\
             ui.c=string list :a",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["a".into(), "b".into()])),
            "string-list duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.get("ui.c"), Some(&ConfigValue::List(vec!["a".into()])));
        assert_eq!(tree.entries.len(), 2);
        assert_eq!(skipped, 5);
    }

    #[test]
    fn chief2111_scalar_inline_comment_round_trip() {
        // Full-line `#` comments are uncounted framing, and
        // scalar payloads already tolerate hand-edited space
        // around them because num:/bool: have no
        // whitespace-bearing form. The same hand editor
        // annotating a line inline (`num:5 # size`) still
        // counted corrupt and the setting was lost — on the
        // wrapper line, silently flipping the pref back to
        // its default. A whitespace-separated `#` after a
        // scalar payload is unambiguous framing: the payload
        // can never contain `#`, while str:/list: data after
        // the colon stays byte-exact below.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=false # keep system hidden\n\
             ui.size=num:5 # size\n\
             ui.offset=number: -3\t# offset\n\
             ui.glass=bool:true # glass on\n\
             ui.muted=boolean:False # muted\n\
             ui.theme=str:dark # not a comment\n\
             ui.recent=list:a|b # also data",
        )
        .unwrap();
        assert_eq!(skipped, 0, "inline-comment lines counted corrupt");
        assert!(!settings.show_protected, "wrapper pref lost to comment");
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(
            settings.tree.get("ui.offset"),
            Some(&ConfigValue::Number(-3))
        );
        assert_eq!(
            settings.tree.get("ui.glass"),
            Some(&ConfigValue::Bool(true))
        );
        assert_eq!(
            settings.tree.get("ui.muted"),
            Some(&ConfigValue::Bool(false))
        );
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark # not a comment".into())),
            "str: payload must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["a".into(), "b # also data".into()])),
            "list: payload must stay exact"
        );
        // The wrapper kind-prefixed form takes a comment too,
        // and a duplicate wrapper line still counts.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=bool:false # hidden\n\
             config_editor.show_protected=true # duplicate",
        )
        .unwrap();
        assert!(!settings.show_protected, "duplicate wrapper flipped pref");
        assert_eq!(skipped, 1);
        // Comment tolerance must not become a bypass: an
        // inline-comment duplicate still counts (first wins),
        // protected/reserved lines still refuse, a comment
        // fabricates no following key, and payloads that are
        // empty, glued to the `#`, or followed by bare junk
        // stay corrupt as pinned before.
        let (tree, skipped) = ConfigTree::import(
            "ui.size=num:5 # size\n\
             ui.size=num:9 # duplicate\n\
             system.version=num:1 # protected\n\
             config_editor.show_protected.x=bool:true # reserved\n\
             ui.a=num:5 # ui.glass=bool:true\n\
             ui.b=num: # empty\n\
             ui.c=num:5#glued\n\
             ui.d=bool:true#glued\n\
             ui.e=num:5 junk\n\
             ui.f=bool:tr ue # split",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.size"),
            Some(&ConfigValue::Number(5)),
            "inline-comment duplicate overrode the first value"
        );
        assert_eq!(tree.get("ui.a"), Some(&ConfigValue::Number(5)));
        assert_eq!(tree.get("ui.glass"), None, "comment fabricated a key");
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 2);
        assert_eq!(skipped, 8);
    }

    #[test]
    fn chief2211_semicolon_comment_round_trip() {
        // `#` comments are uncounted framing, full-line and
        // inline after a scalar (#1167), but the other
        // comment marker every INI-style config format in
        // this codebase also accepts (GTK settings.ini in
        // settings_personalization, systemd units in
        // foreground_producer) is not: a hand editor
        // annotating with `;` had the comment line counted
        // corrupt and an annotated scalar setting lost — on
        // the wrapper line, silently flipping the pref back
        // to its default. A `;` line can never be data (no
        // valid path starts with it) and a
        // whitespace-separated `;` after a scalar payload is
        // the same unambiguous framing as `#`: the payload
        // can never contain it, while str:/list: data after
        // the colon stays byte-exact below.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "; hand-edited export\n\
             config_editor.show_protected=false ; keep system hidden\n\
               ; sizes below\n\
             ui.size=num:5 ; size\n\
             ui.offset=number: -3\t; offset\n\
             ui.glass=bool:true ; glass on\n\
             ui.muted=boolean:False ; muted\n\
             ui.theme=str:dark ; not a comment\n\
             ui.recent=list:a|b ; also data",
        )
        .unwrap();
        assert_eq!(skipped, 0, "semicolon-comment lines counted corrupt");
        assert!(!settings.show_protected, "wrapper pref lost to comment");
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(
            settings.tree.get("ui.offset"),
            Some(&ConfigValue::Number(-3))
        );
        assert_eq!(
            settings.tree.get("ui.glass"),
            Some(&ConfigValue::Bool(true))
        );
        assert_eq!(
            settings.tree.get("ui.muted"),
            Some(&ConfigValue::Bool(false))
        );
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark ; not a comment".into())),
            "str: payload must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["a".into(), "b ; also data".into()])),
            "list: payload must stay exact"
        );
        // The wrapper kind-prefixed form takes a `;` comment
        // too, and a duplicate wrapper line still counts.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=bool:false ; hidden\n\
             config_editor.show_protected=true ; duplicate",
        )
        .unwrap();
        assert!(!settings.show_protected, "duplicate wrapper flipped pref");
        assert_eq!(skipped, 1);
        // Comment tolerance must not become a bypass: an
        // inline-`;` duplicate still counts (first wins),
        // protected/reserved lines still refuse, a comment
        // fabricates no following key, and payloads that are
        // empty, glued to the `;`, or followed by bare junk
        // stay corrupt as pinned for `#`.
        let (tree, skipped) = ConfigTree::import(
            "ui.size=num:5 ; size\n\
             ui.size=num:9 ; duplicate\n\
             system.version=num:1 ; protected\n\
             config_editor.show_protected.x=bool:true ; reserved\n\
             ui.a=num:5 ; ui.glass=bool:true\n\
             ui.b=num: ; empty\n\
             ui.c=num:5;glued\n\
             ui.d=bool:true;glued\n\
             ui.e=num:5 junk ; note\n\
             ui.f=bool:tr ue ; split",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.size"),
            Some(&ConfigValue::Number(5)),
            "inline-comment duplicate overrode the first value"
        );
        assert_eq!(tree.get("ui.a"), Some(&ConfigValue::Number(5)));
        assert_eq!(tree.get("ui.glass"), None, "comment fabricated a key");
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 2);
        assert_eq!(skipped, 8);
    }

    #[test]
    fn chief0041_space_before_kind_colon_round_trip() {
        // Import already tolerates every neighbouring
        // hand-edit framing: whitespace around `=`, space
        // after the kind colon for scalars, kind/bool case
        // variants, and the full kind names. The one gap
        // left is whitespace before the kind colon itself
        // (`num : 5`, `str :dark`): the kind token glued to
        // that space counted corrupt and the setting was
        // lost — on the wrapper line, silently flipping the
        // pref back to its default. Space before the colon
        // is the same unambiguous framing: the kind token is
        // never data, its internal space in `string list`
        // is preserved, and the str:/list: payload after the
        // colon stays byte-exact below.
        let (tree, skipped) = ConfigTree::import(
            "appearance.size=num : 5\n\
             appearance.theme=str :dark\n\
             appearance.label=str : dark\n\
             ui.flags=bool\t:false\n\
             ui.recent=string list :a|b",
        )
        .unwrap();
        assert_eq!(skipped, 0, "space-before-colon lines counted corrupt");
        assert_eq!(tree.get("appearance.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(
            tree.get("appearance.theme"),
            Some(&ConfigValue::Str("dark".into()))
        );
        assert_eq!(
            tree.get("appearance.label"),
            Some(&ConfigValue::Str(" dark".into())),
            "str payload space eaten as framing"
        );
        assert_eq!(tree.get("ui.flags"), Some(&ConfigValue::Bool(false)));
        assert_eq!(
            tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["a".into(), "b".into()]))
        );
        // The wrapper kind-prefixed form takes the space
        // too, abbreviated and full name alike, and a
        // duplicate wrapper line still counts (first wins).
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=bool :false\n\
             ui.theme=str:dark",
        )
        .unwrap();
        assert_eq!(skipped, 0, "spaced wrapper line counted corrupt");
        assert!(!settings.show_protected, "wrapper pref lost to spacing");
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark".into()))
        );
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=boolean : false\n\
             config_editor.show_protected=bool : true",
        )
        .unwrap();
        assert!(!settings.show_protected, "duplicate wrapper flipped pref");
        assert_eq!(skipped, 1);
        // Spacing must not become a bypass: a spaced
        // duplicate still counts (first wins),
        // protected/reserved lines with a spaced kind still
        // refuse, and junk kinds stay corrupt.
        let (tree, skipped) = ConfigTree::import(
            "ui.size=num :5\n\
             ui.size=num :9\n\
             system.version=num :1\n\
             config_editor.show_protected.x=bool :true\n\
             ui.a=n um:5\n\
             ui.b=numx :5",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.size"),
            Some(&ConfigValue::Number(5)),
            "spaced duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 5);
        // A junk wrapper kind still counts and fails
        // closed (wrong-typed restrictive value).
        let (settings, skipped) =
            ConfigEditorSettings::from_text_counted("config_editor.show_protected=boolx :false")
                .unwrap();
        assert!(!settings.show_protected, "junk wrapper kind granted");
        assert_eq!(skipped, 1);
    }

    #[test]
    fn chief0411_fullwidth_equals_separator_round_trip() {
        // A line typed/pasted with CJK input can carry the
        // fullwidth equals sign U+FF1D where ASCII `=` belongs:
        // no ASCII separator exists, so the setting counted
        // corrupt and was lost — on the wrapper line, silently
        // flipping the pref back to its default. A valid path
        // contains only [a-z0-9_.-], so U+FF1D is never key
        // data, and the separator is the first `=`-form on the
        // line, so one inside a str: payload stays data below.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected\u{ff1d}false\n\
             ui.size\u{ff1d}num:5\n\
             ui.theme \u{ff1d} str:dark\n\
             ui.expr\u{ff1d}str:x=y",
        )
        .unwrap();
        assert_eq!(skipped, 0, "fullwidth-equals lines counted corrupt");
        assert!(!settings.show_protected, "wrapper pref lost to fullwidth =");
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark".into()))
        );
        assert_eq!(
            settings.tree.get("ui.expr"),
            Some(&ConfigValue::Str("x=y".into())),
            "ASCII = in payload after fullwidth separator must stay exact"
        );
        // Tolerance must not become a bypass: a fullwidth
        // duplicate still counts (first wins), protected and
        // reserved lines still refuse, and the near-miss
        // almost-equal sign U+2248 stays corrupt.
        let (tree, skipped) = ConfigTree::import(
            "ui.a=str:x\u{ff1d}y\n\
             ui.size=num:5\n\
             ui.size\u{ff1d}num:9\n\
             system.version\u{ff1d}num:1\n\
             config_editor.show_protected.x\u{ff1d}bool:true\n\
             ui.b\u{2248}num:5",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.a"),
            Some(&ConfigValue::Str("x\u{ff1d}y".into())),
            "fullwidth = in payload is data, not a separator"
        );
        assert_eq!(
            tree.get("ui.size"),
            Some(&ConfigValue::Number(5)),
            "fullwidth duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 2);
        assert_eq!(skipped, 4);
    }

    #[test]
    fn chief0341_unicode_minus_number_round_trip() {
        // A negative number copied from rendered docs/web
        // carries the Unicode minus sign U+2212, which
        // i64::from_str rejects: the line counted corrupt
        // while ASCII -5 imports. After trim/comment-strip
        // the num payload must be an optionally signed digit
        // run, so a leading U+2212 is unambiguously the sign;
        // str: payloads never pass through that arm.
        let (tree, skipped) = ConfigTree::import(
            "ui.offset=num:\u{2212}5\n\
             ui.big=number: \u{2212}42\n\
             ui.comment=num:\u{2212}7 # below\n\
             ui.note=str:\u{2212}5",
        )
        .unwrap();
        assert_eq!(skipped, 0, "unicode-minus lines counted corrupt");
        assert_eq!(tree.get("ui.offset"), Some(&ConfigValue::Number(-5)));
        assert_eq!(tree.get("ui.big"), Some(&ConfigValue::Number(-42)));
        assert_eq!(tree.get("ui.comment"), Some(&ConfigValue::Number(-7)));
        assert_eq!(
            tree.get("ui.note"),
            Some(&ConfigValue::Str("\u{2212}5".into())),
            "str: payload minus must stay byte-exact"
        );
        // Narrow tolerance: doubled/non-leading U+2212, the
        // en-dash U+2013, and fullwidth digits stay corrupt;
        // duplicate/protected/reserved lines still refuse.
        let (tree, skipped) = ConfigTree::import(
            "ui.offset=num:\u{2212}5\n\
             ui.offset=num:\u{2212}9\n\
             ui.a=num:\u{2212}\u{2212}5\n\
             ui.b=num:5\u{2212}3\n\
             ui.c=num:\u{2013}5\n\
             ui.d=num:\u{ff15}\n\
             system.version=num:\u{2212}1\n\
             config_editor.show_protected.x=num:\u{2212}1",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.offset"),
            Some(&ConfigValue::Number(-5)),
            "unicode-minus duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 7);
    }

    #[test]
    fn chief0311_vt_ff_nel_line_separator_round_trip() {
        // VT/FF/NEL are line separators some editors/tools
        // write; splitting only on \n/\r collapsed the whole
        // file into one line, validate_value refused the raw
        // control char, and every setting was lost. Own
        // exports never carry literal VT/FF/NEL in a value
        // (validate_value refuses control chars except tab),
        // so a raw one is always framing. U+2028/U+2029 are
        // not control chars and stay payload data below.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=false\u{c}ui.theme=str:dark \u{b}ui.size=num:5\u{85}ui.glass=bool:true",
        )
        .unwrap();
        assert_eq!(skipped, 0, "VT/FF/NEL-separated lines counted corrupt");
        assert!(
            !settings.show_protected,
            "wrapper pref lost to FF separator"
        );
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark ".into())),
            "trailing space before VT is str: data"
        );
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(
            settings.tree.get("ui.glass"),
            Some(&ConfigValue::Bool(true))
        );
        // Separators must not become a bypass: duplicate,
        // protected, and reserved lines across VT/FF/NEL
        // still count, and U+2028 inside a str: payload
        // stays data rather than splitting the line.
        let (tree, skipped) = ConfigTree::import(
            "ui.theme=str:dark\u{c}ui.theme=str:light\u{b}system.version=num:1\u{85}config_editor.show_protected.x=bool:true\nui.note=str:a\u{2028}b",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark".into())),
            "FF-separated duplicate overrode the first value"
        );
        assert_eq!(
            tree.get("ui.note"),
            Some(&ConfigValue::Str("a\u{2028}b".into())),
            "U+2028 in payload is data, not a separator"
        );
        assert_eq!(tree.entries.len(), 2);
        assert_eq!(skipped, 3);
    }

    #[test]
    fn chief0311_string_list_internal_whitespace_round_trip() {
        // The full kind name `string list` is accepted, but
        // only with exactly one internal space: a hand editor
        // writing `string  list:` or a tab between the words
        // counted corrupt. The kind token is never data, so
        // collapsing its internal whitespace run is framing;
        // the list payload after the colon stays byte-exact.
        let (tree, skipped) = ConfigTree::import(
            "ui.a=string  list:x|y\nui.b=string\tlist:p|q\nui.c=String   List:m\nui.d=string  list : a|b ",
        )
        .unwrap();
        assert_eq!(skipped, 0, "string-list whitespace lines counted corrupt");
        assert_eq!(
            tree.get("ui.a"),
            Some(&ConfigValue::List(vec!["x".into(), "y".into()]))
        );
        assert_eq!(
            tree.get("ui.b"),
            Some(&ConfigValue::List(vec!["p".into(), "q".into()]))
        );
        assert_eq!(tree.get("ui.c"), Some(&ConfigValue::List(vec!["m".into()])));
        assert_eq!(
            tree.get("ui.d"),
            Some(&ConfigValue::List(vec![" a".into(), "b ".into()])),
            "list: payload spaces eaten as framing"
        );
        // Near-miss kinds stay corrupt, and duplicate,
        // protected, and reserved lines still refuse.
        let (tree, skipped) = ConfigTree::import(
            "ui.a=string  list:x|y\nui.a=string\tlist:z\nui.e=string lists:x\nui.f=stringlist:x\nui.g=str ing:x\nsystem.version=string  list:x\nconfig_editor.show_protected.x=string  list:x",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.a"),
            Some(&ConfigValue::List(vec!["x".into(), "y".into()])),
            "whitespace-variant duplicate overrode the first value"
        );
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 6);
    }

    #[test]
    fn chief0311_unicode_whitespace_scalar_comment_round_trip() {
        // A scalar inline comment is tolerated after a space
        // or tab, but the same comment after Unicode
        // whitespace (NBSP, em/thin space from rendered text)
        // counted corrupt — on the wrapper line, flipping the
        // pref back to its default. Glued markers stay
        // corrupt and str: payloads never strip comments.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=false\u{a0}# hidden\n\
             ui.size=num:5\u{a0}# size\n\
             ui.glass=bool:true\u{2003}; on\n\
             ui.offset=num:-3\u{2009}; below\n\
             ui.note=str:a\u{a0}#b",
        )
        .unwrap();
        assert_eq!(skipped, 0, "unicode-whitespace comment lines corrupt");
        assert!(
            !settings.show_protected,
            "wrapper pref lost to NBSP comment"
        );
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(
            settings.tree.get("ui.glass"),
            Some(&ConfigValue::Bool(true))
        );
        assert_eq!(
            settings.tree.get("ui.offset"),
            Some(&ConfigValue::Number(-3))
        );
        assert_eq!(
            settings.tree.get("ui.note"),
            Some(&ConfigValue::Str("a\u{a0}#b".into())),
            "str: payload comment marker is data"
        );
        // Glued markers stay corrupt; duplicate, protected,
        // and reserved lines with such comments still refuse.
        let (tree, skipped) = ConfigTree::import(
            "ui.size=num:5\u{a0}# size\n\
             ui.size=num:9\u{a0}# dup\n\
             ui.a=num:5#glued\n\
             ui.b=bool:true;glued\n\
             system.version=num:1\u{a0}# x\n\
             config_editor.show_protected.x=bool:true\u{2003}; x",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.size"),
            Some(&ConfigValue::Number(5)),
            "commented duplicate overrode the first value"
        );
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 5);
    }

    #[test]
    fn chief0411_fullwidth_colon_kind_separator_round_trip() {
        // The kind/payload colon has the same CJK-input
        // fullwidth form as `=`: U+FF1A. With no ASCII colon
        // before the payload the kind match failed and the
        // setting counted corrupt — on the wrapper line,
        // flipping the pref back to its default. The value
        // must start with a known kind token containing no
        // colon in either form, so the first colon-form is
        // always the framing separator and one inside a str:
        // payload stays data below.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=bool\u{ff1a}false\n\
             ui.size=num\u{ff1a}5\n\
             ui.theme=str\u{ff1a}dark\n\
             ui.expr=str\u{ff1a}x:y\n\
             ui.tags=string list\u{ff1a}a|b\n\
             ui.big=number \u{ff1a} 42",
        )
        .unwrap();
        assert_eq!(skipped, 0, "fullwidth-colon lines counted corrupt");
        assert!(!settings.show_protected, "wrapper pref lost to fullwidth :");
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark".into()))
        );
        assert_eq!(
            settings.tree.get("ui.expr"),
            Some(&ConfigValue::Str("x:y".into())),
            "ASCII : in payload after fullwidth separator must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.tags"),
            Some(&ConfigValue::List(vec!["a".into(), "b".into()]))
        );
        assert_eq!(settings.tree.get("ui.big"), Some(&ConfigValue::Number(42)));
        // Tolerance must not become a bypass: duplicate,
        // protected, and reserved lines still refuse, junk
        // kinds stay corrupt, and the near-miss ratio sign
        // U+2236 stays corrupt.
        let (tree, skipped) = ConfigTree::import(
            "ui.a=str:x\u{ff1a}y\n\
             ui.size=num:5\n\
             ui.size=num\u{ff1a}9\n\
             system.version=num\u{ff1a}1\n\
             config_editor.show_protected.x=bool\u{ff1a}true\n\
             ui.b=foo\u{ff1a}bar\n\
             ui.c=num\u{2236}5",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.a"),
            Some(&ConfigValue::Str("x\u{ff1a}y".into())),
            "fullwidth : in payload is data, not a separator"
        );
        assert_eq!(
            tree.get("ui.size"),
            Some(&ConfigValue::Number(5)),
            "fullwidth-colon duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 2);
        assert_eq!(skipped, 5);
    }

    #[test]
    fn chief0511_fullwidth_comment_marker_round_trip() {
        // The fullwidth forms of the `=`/`:` framing
        // separators (U+FF1D/U+FF1A) are tolerated, and both
        // ASCII comment markers (`#`/`;`) are uncounted
        // framing full-line and inline after a scalar, but
        // their fullwidth forms U+FF03/U+FF1B are not: a
        // line annotated with CJK input counted corrupt and
        // the setting was lost — on the wrapper line,
        // silently flipping the pref back to its default. A
        // fullwidth marker line can never be data (no valid
        // path starts with it) and a whitespace-separated
        // fullwidth marker after a scalar payload is the
        // same unambiguous framing as ASCII: the payload can
        // never contain it, while str:/list: data after the
        // colon stays byte-exact below.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "\u{ff03} hand-edited export\n\
             config_editor.show_protected=false \u{ff03} keep system hidden\n\
               \u{ff1b} sizes below\n\
             ui.size=num:5 \u{ff1b} size\n\
             ui.glass=bool:true \u{ff03} glass on\n\
             ui.theme=str:dark \u{ff03} not a comment\n\
             ui.recent=list:a|b \u{ff1b} also data",
        )
        .unwrap();
        assert_eq!(skipped, 0, "fullwidth-comment lines counted corrupt");
        assert!(
            !settings.show_protected,
            "wrapper pref lost to fullwidth comment"
        );
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(
            settings.tree.get("ui.glass"),
            Some(&ConfigValue::Bool(true))
        );
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark \u{ff03} not a comment".into())),
            "str: payload must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.recent"),
            Some(&ConfigValue::List(vec![
                "a".into(),
                "b \u{ff1b} also data".into()
            ])),
            "list: payload must stay exact"
        );
        // Tolerance must not become a bypass: a
        // fullwidth-comment duplicate still counts (first
        // wins), protected/reserved lines still refuse, a
        // comment fabricates no following key, and payloads
        // empty or glued to the marker stay corrupt as
        // pinned for the ASCII markers.
        let (tree, skipped) = ConfigTree::import(
            "ui.size=num:5 \u{ff03} size\n\
             ui.size=num:9 \u{ff1b} duplicate\n\
             system.version=num:1 \u{ff03} protected\n\
             config_editor.show_protected.x=bool:true \u{ff1b} reserved\n\
             ui.a=num:5 \u{ff03} ui.glass=bool:true\n\
             ui.b=num: \u{ff03} empty\n\
             ui.c=num:5\u{ff03}glued\n\
             ui.d=bool:true\u{ff1b}glued",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.size"),
            Some(&ConfigValue::Number(5)),
            "fullwidth-comment duplicate overrode the first value"
        );
        assert_eq!(tree.get("ui.a"), Some(&ConfigValue::Number(5)));
        assert_eq!(tree.get("ui.glass"), None, "comment fabricated a key");
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 2);
        assert_eq!(skipped, 6);
    }

    #[test]
    fn chief0511_fullwidth_kind_letters_round_trip() {
        // The kind token before the colon is framing, never
        // data: its case, full-name spelling, internal
        // whitespace, and the colon's fullwidth form are all
        // tolerated. The token's own letters in fullwidth
        // form (typed/pasted with CJK input, like the
        // fullwidth `=`/`:` separators) are not: the kind
        // match failed and the setting counted corrupt — on
        // the wrapper line, flipping the pref back to its
        // default. Folding fullwidth ASCII letters in the
        // kind token only is unambiguous: the str:/list:
        // payload after the colon stays byte-exact, and
        // paths and scalar payloads keep their strict forms
        // below.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=\u{ff42}\u{ff4f}\u{ff4f}\u{ff4c}:false\n\
             ui.theme=\u{ff53}\u{ff54}\u{ff52}:Dark \n\
             ui.recent=\u{ff4c}\u{ff49}\u{ff53}\u{ff54}:A|b\n\
             ui.tags=\u{ff53}\u{ff54}\u{ff52}\u{ff49}\u{ff4e}\u{ff47} \u{ff4c}\u{ff49}\u{ff53}\u{ff54}:x|y\n\
             ui.glass=\u{ff42}\u{ff4f}\u{ff4f}\u{ff4c}:true\n\
             ui.size=\u{ff2e}\u{ff35}\u{ff2d}:5",
        )
        .unwrap();
        assert_eq!(skipped, 0, "fullwidth-kind lines counted corrupt");
        assert!(
            !settings.show_protected,
            "wrapper pref lost to kind letters"
        );
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("Dark ".into())),
            "str: payload must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["A".into(), "b".into()]))
        );
        assert_eq!(
            settings.tree.get("ui.tags"),
            Some(&ConfigValue::List(vec!["x".into(), "y".into()]))
        );
        assert_eq!(
            settings.tree.get("ui.glass"),
            Some(&ConfigValue::Bool(true))
        );
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        // The wrapper full kind name folds too, and a
        // duplicate wrapper line still counts (first wins).
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=\u{ff42}\u{ff4f}\u{ff4f}\u{ff4c}\u{ff45}\u{ff41}\u{ff4e}:false\n\
             config_editor.show_protected=bool:true",
        )
        .unwrap();
        assert!(!settings.show_protected, "duplicate wrapper flipped pref");
        assert_eq!(skipped, 1);
        // Tolerance must not become a bypass: a
        // fullwidth-kind duplicate still counts (first
        // wins), protected/reserved lines still refuse,
        // junk fullwidth kinds stay corrupt, and fullwidth
        // forms in identity/payload positions — path
        // letters, bool payload, digits — stay corrupt as
        // pinned for uppercase paths and fullwidth digits.
        let (tree, skipped) = ConfigTree::import(
            "ui.theme=str:dark\n\
             ui.theme=\u{ff53}\u{ff54}\u{ff52}:light\n\
             system.version=\u{ff4e}\u{ff55}\u{ff4d}:1\n\
             config_editor.show_protected.x=\u{ff42}\u{ff4f}\u{ff4f}\u{ff4c}:true\n\
             ui.a=\u{ff46}\u{ff4f}\u{ff4f}:bar\n\
             ui.b=bool:\u{ff54}\u{ff52}\u{ff55}\u{ff45}\n\
             ui.c=num:\u{ff15}\n\
             \u{ff55}\u{ff49}.glass=bool:true",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark".into())),
            "fullwidth-kind duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 7);
    }

    #[test]
    fn chief0541_fullwidth_sign_number_round_trip() {
        // The fullwidth forms of the `=`/`:`/`#`/`;` framing
        // and of the kind token's letters are tolerated, and
        // the Unicode minus U+2212 is tolerated as a number's
        // sign, but the fullwidth sign forms U+FF0D/U+FF0B
        // (typed/pasted with CJK input, like the other
        // fullwidth framing) are not: `num:－5` counted
        // corrupt and the setting was lost. After the
        // trim/comment-strip the payload must be an
        // optionally signed ASCII digit run, so a leading
        // fullwidth sign is unambiguously the sign, exactly
        // as with U+2212; str:/list: payloads stay byte-exact
        // below.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=false\n\
             ui.offset=num:\u{ff0d}5\n\
             ui.big=number: \u{ff0b}42\n\
             ui.comment=num:\u{ff0d}7 # below\n\
             ui.plus=num:\u{ff0b}3 ; above\n\
             ui.note=str:\u{ff0d}5\n\
             ui.recent=list:\u{ff0b}a|\u{ff0d}b",
        )
        .unwrap();
        assert_eq!(skipped, 0, "fullwidth-sign lines counted corrupt");
        assert!(!settings.show_protected);
        assert_eq!(
            settings.tree.get("ui.offset"),
            Some(&ConfigValue::Number(-5))
        );
        assert_eq!(settings.tree.get("ui.big"), Some(&ConfigValue::Number(42)));
        assert_eq!(
            settings.tree.get("ui.comment"),
            Some(&ConfigValue::Number(-7))
        );
        assert_eq!(settings.tree.get("ui.plus"), Some(&ConfigValue::Number(3)));
        assert_eq!(
            settings.tree.get("ui.note"),
            Some(&ConfigValue::Str("\u{ff0d}5".into())),
            "str: payload must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.recent"),
            Some(&ConfigValue::List(vec![
                "\u{ff0b}a".into(),
                "\u{ff0d}b".into()
            ])),
            "list: payload must stay exact"
        );
        // Tolerance must not become a bypass: a
        // fullwidth-sign duplicate still counts (first
        // wins), protected/reserved lines still refuse, and
        // doubled/mixed/non-leading signs, a space after the
        // sign, and fullwidth digits after it stay corrupt
        // as pinned for U+2212.
        let (tree, skipped) = ConfigTree::import(
            "ui.offset=num:\u{ff0d}5\n\
             ui.offset=num:\u{ff0d}9\n\
             system.version=num:\u{ff0d}1\n\
             config_editor.show_protected.x=num:\u{ff0b}1\n\
             ui.a=num:\u{ff0d}\u{ff0d}5\n\
             ui.b=num:\u{ff0b}+5\n\
             ui.c=num:5\u{ff0d}\n\
             ui.d=num:\u{ff0d} 5\n\
             ui.e=num:\u{ff0d}\u{ff15}",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.offset"),
            Some(&ConfigValue::Number(-5)),
            "fullwidth-sign duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 8);
    }

    #[test]
    fn chief0711_small_form_framing_round_trip() {
        // The fullwidth (<wide>) forms of every framing
        // character import like their ASCII form: `=`/`:`/
        // `#`/`;` separators and comment markers, the kind
        // token's letters, and the number sign. Their
        // small-form (<small>) compatibility variants from
        // the same CJK typography block — ﹦ U+FE66, ﹕
        // U+FE55, ﹟ U+FE5F, ﹔ U+FE54, ﹣ U+FE63, ﹢ U+FE62
        // — are not: the line counted corrupt and the
        // setting was lost, on the wrapper line silently
        // flipping the pref back to its default. Each is
        // the same character in small form, never data in
        // framing position (no valid path/kind/scalar
        // contains one, and the first separator-form on
        // the line is the framing one), so the str:/list:
        // payload after the ASCII separator stays
        // byte-exact below, small forms included.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "\u{fe5f} hand-edited export\n\
             config_editor.show_protected\u{fe66}bool\u{fe55}false \u{fe5f} hidden\n\
               \u{fe54} sizes below\n\
             ui.size\u{fe66}num\u{fe55}\u{fe63}5 \u{fe54} size\n\
             ui.big=number: \u{fe62}42\n\
             ui.glass=bool:true \u{fe5f} glass on\n\
             ui.theme=str:dark \u{fe5f} not a comment\n\
             ui.recent=list:a|b \u{fe54} also data\n\
             ui.expr=str:x\u{fe66}y\u{fe55}z",
        )
        .unwrap();
        assert_eq!(skipped, 0, "small-form lines counted corrupt");
        assert!(!settings.show_protected, "wrapper pref lost to small forms");
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(-5)));
        assert_eq!(settings.tree.get("ui.big"), Some(&ConfigValue::Number(42)));
        assert_eq!(
            settings.tree.get("ui.glass"),
            Some(&ConfigValue::Bool(true))
        );
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark \u{fe5f} not a comment".into())),
            "str: payload must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.recent"),
            Some(&ConfigValue::List(vec![
                "a".into(),
                "b \u{fe54} also data".into()
            ])),
            "list: payload must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.expr"),
            Some(&ConfigValue::Str("x\u{fe66}y\u{fe55}z".into())),
            "small forms in payload are data, not separators"
        );
        // Tolerance must not become a bypass: a small-form
        // duplicate still counts (first wins), protected/
        // reserved lines still refuse, a comment fabricates
        // no following key, and glued markers, doubled/
        // non-leading signs, a space after the sign, and
        // the near-miss almost-equal/ratio signs stay
        // corrupt as pinned for the fullwidth forms.
        let (tree, skipped) = ConfigTree::import(
            "ui.size=num:\u{fe63}5\n\
             ui.size\u{fe66}num\u{fe55}9\n\
             system.version\u{fe66}num\u{fe55}1\n\
             config_editor.show_protected.x=bool\u{fe55}true\n\
             ui.a=num:5 \u{fe5f} ui.glass=bool:true\n\
             ui.b=num:5\u{fe5f}glued\n\
             ui.c=bool:true\u{fe54}glued\n\
             ui.d=num:\u{fe63}\u{fe63}5\n\
             ui.e=num:5\u{fe63}\n\
             ui.f=num:\u{fe62} 5\n\
             ui.g\u{2248}num:5\n\
             ui.h=num\u{2236}5",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.size"),
            Some(&ConfigValue::Number(-5)),
            "small-form duplicate overrode the first value"
        );
        assert_eq!(tree.get("ui.a"), Some(&ConfigValue::Number(5)));
        assert_eq!(tree.get("ui.glass"), None, "comment fabricated a key");
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 2);
        assert_eq!(skipped, 10);
    }

    #[test]
    fn chief0741_path_dot_variant_round_trip() {
        // The fullwidth/small-form variants of the `=`/`:`/
        // `#`/`;`/sign framing import like their ASCII form,
        // but the path's segment separator was missed by
        // both: `ui．theme` (fullwidth full stop U+FF0E) and
        // `ui﹒size` (small full stop U+FE52), typed/pasted
        // with CJK input like the other framing, counted
        // corrupt and the setting was lost — on the wrapper
        // line silently flipping the pref back to its
        // default. The dot is framing, never identity: a
        // valid path contains neither variant, so folding
        // only those two in the path (before the duplicate/
        // protected/reserved checks) is unambiguous, while
        // path letters stay strict as pinned and the
        // str:/list: payload after the separator stays
        // byte-exact, dot variants included.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor\u{ff0e}show_protected=false\n\
             ui\u{ff0e}theme=str:dark\u{ff0e}blue\n\
             ui\u{fe52}size=num:5\n\
             ui\u{ff0e}recent\u{fe52}list=list:a\u{fe52}b|c",
        )
        .unwrap();
        assert_eq!(skipped, 0, "path-dot-variant lines counted corrupt");
        assert!(!settings.show_protected, "wrapper pref lost to path dot");
        assert_eq!(
            settings.tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark\u{ff0e}blue".into())),
            "str: payload dot variant must stay exact"
        );
        assert_eq!(settings.tree.get("ui.size"), Some(&ConfigValue::Number(5)));
        assert_eq!(
            settings.tree.get("ui.recent.list"),
            Some(&ConfigValue::List(vec!["a\u{fe52}b".into(), "c".into()])),
            "list: payload dot variant must stay exact"
        );
        // Tolerance must not become a bypass: a dot-variant
        // duplicate still counts (first wins), protected/
        // reserved lines in dot-variant form still refuse
        // (folding happens before those checks, so no alias
        // is planted), a duplicate wrapper still counts, and
        // the ideographic full stop U+3002 — CJK sentence
        // punctuation with no decomposition to `.` — plus
        // doubled/leading/trailing variant dots stay corrupt.
        let (tree, skipped) = ConfigTree::import(
            "ui.theme=str:dark\n\
             ui\u{ff0e}theme=str:light\n\
             system\u{ff0e}version=num:1\n\
             config_editor\u{fe52}show_protected\u{ff0e}x=bool:true\n\
             ui\u{3002}glass=bool:true\n\
             ui\u{ff0e}\u{fe52}size=num:5\n\
             \u{ff0e}ui.size=num:5\n\
             ui.size\u{fe52}=num:5",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.theme"),
            Some(&ConfigValue::Str("dark".into())),
            "dot-variant duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 7);
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor\u{fe52}show_protected=false\n\
             config_editor.show_protected=true",
        )
        .unwrap();
        assert!(!settings.show_protected, "duplicate wrapper flipped pref");
        assert_eq!(skipped, 1);
    }

    #[test]
    fn chief0811_path_punctuation_variant_round_trip() {
        // The path's segment separator folds its fullwidth/
        // small forms (U+FF0E/U+FE52), but the other two
        // punctuation characters a valid segment may carry
        // were missed: the fullwidth low line U+FF3F for
        // `_` and the fullwidth/small hyphen-minus
        // U+FF0D/U+FE63 for `-` (the same pair already
        // folded as a number sign), typed/pasted with CJK
        // input like the other framing. Such a line counted
        // corrupt and the setting was lost — on the wrapper
        // line, whose own key carries two underscores,
        // silently flipping the pref back to its default.
        // A valid path contains none of the three variants,
        // so folding only them in the path (before the
        // duplicate/protected/reserved checks) is
        // unambiguous, while path letters/digits stay
        // strict as pinned and the str:/list: payload after
        // the separator stays byte-exact, variants included.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config\u{ff3f}editor.show\u{ff3f}protected=false\n\
             ui.dark\u{ff0d}mode=str:dark\u{ff0d}blue\u{ff3f}x\n\
             ui.font\u{fe63}size=num:5\n\
             ui.recent\u{ff3f}list=list:a\u{ff3f}b|c\u{ff0d}d",
        )
        .unwrap();
        assert_eq!(skipped, 0, "path-punctuation-variant lines counted corrupt");
        assert!(
            !settings.show_protected,
            "wrapper pref lost to path underscore"
        );
        assert_eq!(
            settings.tree.get("ui.dark-mode"),
            Some(&ConfigValue::Str("dark\u{ff0d}blue\u{ff3f}x".into())),
            "str: payload variants must stay exact"
        );
        assert_eq!(
            settings.tree.get("ui.font-size"),
            Some(&ConfigValue::Number(5))
        );
        assert_eq!(
            settings.tree.get("ui.recent_list"),
            Some(&ConfigValue::List(vec![
                "a\u{ff3f}b".into(),
                "c\u{ff0d}d".into()
            ])),
            "list: payload variants must stay exact"
        );
        // Tolerance must not become a bypass: a variant
        // duplicate still counts (first wins), a reserved
        // child in variant form still refuses (folding
        // happens before that check, so no alias is
        // planted), a duplicate wrapper still counts, and
        // near-misses with no fullwidth/small decomposition
        // to `-`/`_` — the typographic hyphen U+2010, the
        // minus sign U+2212 (a number sign, not a path
        // hyphen), and the dashed/wavy low lines
        // U+FE4D/U+FE4F — stay corrupt.
        let (tree, skipped) = ConfigTree::import(
            "ui.dark-mode=str:dark\n\
             ui.dark\u{ff0d}mode=str:light\n\
             config\u{ff3f}editor.show\u{ff3f}protected.x=bool:true\n\
             ui.dark\u{2010}mode2=bool:true\n\
             ui.font\u{2212}size=num:5\n\
             ui.recent\u{fe4d}list=list:a\n\
             ui.recent\u{fe4f}list2=list:a",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.dark-mode"),
            Some(&ConfigValue::Str("dark".into())),
            "variant duplicate overrode the first value"
        );
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 6);
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config\u{ff3f}editor.show\u{ff3f}protected=false\n\
             config_editor.show_protected=true",
        )
        .unwrap();
        assert!(!settings.show_protected, "duplicate wrapper flipped pref");
        assert_eq!(skipped, 1);
    }

    #[test]
    fn chief0841_list_separator_escape_percent_variant_round_trip() {
        // Every framing punctuation character now folds its
        // fullwidth/small form — `=`/`:`/`#`/`;`, the path's
        // `.`/`-`/`_`, the number sign — except the two
        // inside the payload encoding itself: the list
        // separator `|` (fullwidth U+FF5C) and the escape
        // introducer `%` (fullwidth U+FF05, small U+FE6A),
        // typed/pasted with CJK input like the other
        // framing. `list:a｜b` merged into one item and
        // `str:x％7Cy` kept the escape literal, silently
        // changing the value at skipped == 0. These two sit
        // in payload position, where the variant can also
        // be data, so folding alone would break round-trip:
        // esc() must percent-encode the variant characters
        // themselves (their UTF-8 percent form) so an own
        // export never carries a bare variant, exactly as
        // esc() escaping a literal `%` makes lowercase hex
        // unambiguous. A variant percent before no known
        // escape code is data and stays byte-exact below.
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=false\n\
             ui.recent=list:a\u{ff5c}b|c\n\
             ui.note=str:x\u{ff05}7Cy\u{ff05}25z\n\
             ui.tab=str:a\u{fe6a}09b\n\
             ui.empty=list:\u{ff05}00|a\n\
             ui.bare=str:100\u{ff05} done\u{fe6a}",
        )
        .unwrap();
        assert_eq!(
            skipped, 0,
            "variant separator/percent lines counted corrupt"
        );
        assert!(!settings.show_protected);
        assert_eq!(
            settings.tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["a".into(), "b".into(), "c".into()])),
            "fullwidth list separator merged items"
        );
        assert_eq!(
            settings.tree.get("ui.note"),
            Some(&ConfigValue::Str("x|y%z".into())),
            "fullwidth escape percent kept literal"
        );
        assert_eq!(
            settings.tree.get("ui.tab"),
            Some(&ConfigValue::Str("a\tb".into())),
            "small escape percent kept literal"
        );
        assert_eq!(
            settings.tree.get("ui.empty"),
            Some(&ConfigValue::List(vec![String::new(), "a".into()])),
            "variant empty-item marker not recognized"
        );
        assert_eq!(
            settings.tree.get("ui.bare"),
            Some(&ConfigValue::Str("100\u{ff05} done\u{fe6a}".into())),
            "bare variant percent is data, not framing"
        );
        // Own exports stay byte-exact: values literally
        // holding the variants (or the percent text esc()
        // encodes them to) survive export -> import, and
        // the export carries no bare variant to re-fold.
        let mut tree = ConfigTree::default();
        tree.set(
            "ui.note",
            ConfigValue::Str("a\u{ff5c}b\u{ff05}7C\u{fe6a}25".into()),
        )
        .unwrap();
        tree.set(
            "ui.recent",
            ConfigValue::List(vec![
                "x\u{ff5c}y".into(),
                "\u{ff05}00".into(),
                String::new(),
                "\u{fe6a}".into(),
            ]),
        )
        .unwrap();
        tree.set(
            "ui.literal",
            ConfigValue::Str("%EF%BD%9C %EF%BC%85 %EF%B9%AA".into()),
        )
        .unwrap();
        let exported = tree.export();
        assert!(
            !exported.contains(['\u{ff5c}', '\u{ff05}', '\u{fe6a}']),
            "export carries a bare variant: {exported:?}"
        );
        let (back, skipped) = ConfigTree::import(&exported).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(back.entries, tree.entries, "variant values not byte-exact");
        // Tolerance must not become a bypass: a duplicate
        // still counts (first wins), protected/reserved
        // lines still refuse, and near-misses stay data —
        // the broken bar U+00A6 has no decomposition to
        // `|`, and a variant percent before an unknown
        // code (`％41`) is not an escape.
        let (tree, skipped) = ConfigTree::import(
            "ui.recent=list:a\u{ff5c}b\n\
             ui.recent=list:c|d\n\
             system.version=list:a\u{ff5c}b\n\
             config_editor.show_protected.x=str:a\u{ff05}7Cb\n\
             ui.a=str:%41\n\
             ui.b=list:a\u{a6}b\n\
             ui.c=str:a\u{ff05}41b",
        )
        .unwrap();
        assert_eq!(
            tree.get("ui.recent"),
            Some(&ConfigValue::List(vec!["a".into(), "b".into()])),
            "duplicate overrode the first value"
        );
        assert_eq!(tree.get("system.version"), None);
        assert_eq!(
            tree.get("ui.a"),
            Some(&ConfigValue::Str("%41".into())),
            "unknown escape decoded"
        );
        assert_eq!(
            tree.get("ui.b"),
            Some(&ConfigValue::List(vec!["a\u{a6}b".into()])),
            "broken bar split the item"
        );
        assert_eq!(
            tree.get("ui.c"),
            Some(&ConfigValue::Str("a\u{ff05}41b".into())),
            "variant percent before unknown code folded"
        );
        assert_eq!(tree.entries.len(), 4);
        assert_eq!(skipped, 3);
    }

    #[test]
    fn proof8_remove_protected_subtree_empty_still_refused() {
        let mut tree = ConfigTree::default();
        assert!(matches!(
            tree.remove_subtree("security"),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            tree.remove_subtree("agent.permissions"),
            Err(ConfigError::Protected(_))
        ));
    }

    #[test]
    fn proof8_export_forged_entries_cannot_inject_or_duplicate() {
        let tree = ConfigTree {
            entries: vec![
                ("ui.theme".into(), ConfigValue::Str("dark".into())),
                ("ui.theme".into(), ConfigValue::Str("light".into())),
                ("x\nsecurity.evil".into(), ConfigValue::Str("pwned".into())),
                ("ui.note".into(), ConfigValue::Str("a\nb".into())),
            ],
        };
        let (back, skipped) = ConfigTree::import(&tree.export()).unwrap();
        assert_eq!(back.get("ui.theme"), Some(&ConfigValue::Str("dark".into())));
        assert_eq!(back.entries.len(), 1);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn proof8_import_duplicate_first_wins_and_counts() {
        let (tree, skipped) = ConfigTree::import("ui.theme=str:dark\nui.theme=str:light").unwrap();
        assert_eq!(tree.get("ui.theme"), Some(&ConfigValue::Str("dark".into())));
        assert_eq!(skipped, 1);
    }
    use super::*;

    #[test]
    fn tree_ops_children_and_search() {
        let mut tree = ConfigTree::default();
        tree.set("apps.editor.font-size", ConfigValue::Number(13))
            .unwrap();
        tree.set("apps.editor.theme", ConfigValue::Str("dark".into()))
            .unwrap();
        tree.set("apps.terminal.shell", ConfigValue::Str("/bin/sh".into()))
            .unwrap();
        assert_eq!(tree.children(""), vec!["apps"]);
        assert_eq!(tree.children("apps"), vec!["editor", "terminal"]);
        assert_eq!(
            tree.get("apps.editor.font-size"),
            Some(&ConfigValue::Number(13))
        );
        assert_eq!(tree.search("DARK", 10), vec!["apps.editor.theme"]);
        assert_eq!(tree.remove_subtree("apps.editor").unwrap(), 2);
        assert_eq!(tree.entries.len(), 1);
        assert!(matches!(
            tree.remove("apps.editor.theme"),
            Err(ConfigError::NotFound(_))
        ));
    }

    #[test]
    fn protected_and_invalid_refused() {
        let mut tree = ConfigTree::default();
        tree.seed("system.version", ConfigValue::Str("0.2.0".into()));
        assert!(matches!(
            tree.set("system.version", ConfigValue::Str("9".into())),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            tree.remove_subtree("system"),
            Err(ConfigError::Protected(_))
        ));
        assert!(matches!(
            tree.set("Bad Path!", ConfigValue::Bool(true)),
            Err(ConfigError::InvalidPath(_))
        ));
        assert!(matches!(
            tree.set("a.b.c.d.e.f.g.h.i", ConfigValue::Bool(true)),
            Err(ConfigError::InvalidPath(_))
        ));
        // The seeded value is still readable.
        assert_eq!(
            tree.get("system.version"),
            Some(&ConfigValue::Str("0.2.0".into()))
        );
    }

    #[test]
    fn export_import_round_trip_and_bounds() {
        let mut s = ConfigEditorSettings::default();
        s.tree
            .set(
                "apps.editor.recent",
                ConfigValue::List(vec!["a|b".into(), "c%d".into()]),
            )
            .unwrap();
        s.tree.set("ui.glass", ConfigValue::Bool(true)).unwrap();
        assert_eq!(ConfigEditorSettings::from_text(&s.to_text()), s);
        let (tree, skipped) = ConfigTree::import(
            "ui.glass=bool:true\nsystem.version=str:hacked\ngarbage\nui.bad=wat:1",
        )
        .unwrap();
        assert_eq!(tree.entries.len(), 1);
        assert_eq!(skipped, 3);
        assert!(ConfigTree::import(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl ConfigEditorSettings {
    /// Native Settings rows. The show-protected id matches the
    /// serialized text key; the tree itself renders as a count
    /// (values can be sensitive and stay in the editor).
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        vec![
            row_toggle(
                "config_editor.show_protected",
                "Show system subtrees",
                "Show system-owned (read-only) subtrees in the tree pane; stored preference",
                self.show_protected,
            ),
            row_info(
                "config_editor.entry_count",
                "Configuration entries",
                "Plain config tree; protected system subtrees are read-only",
                format!("{} entries", self.tree.entries.len().min(MAX_KEYS)),
            ),
            row_info(
                "config_editor.export_note",
                "Export / import",
                "Bounded export and import of the config tree",
                "Available in editor".into(),
            ),
        ]
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_key() {
        let rows = ConfigEditorSettings::default().rows();
        assert!(rows.iter().any(|r| r.id == "config_editor.show_protected"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn counted_parse_garbage_bool_and_oversize() {
        let (s, skipped) =
            ConfigEditorSettings::from_text_counted("config_editor.show_protected=banana\n")
                .unwrap();
        assert_eq!(skipped, 1);
        assert!(!s.show_protected, "garbage wrapper fails closed, counted");
        assert!(
            ConfigEditorSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 4097)).is_err()
        );
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_reserved_wrapper_key_and_duplicate_wrapper_first_wins() {
        // `config_editor.show_protected` is the settings wrapper's
        // own serialized key; storing it in the tree as well
        // makes export/import ambiguous (two owners, one line).
        let mut tree = ConfigTree::default();
        assert!(
            tree.set(
                "config_editor.show_protected",
                ConfigValue::Str("shadow".into())
            )
            .is_err(),
            "reserved wrapper key accepted into tree: {:?}",
            tree.get("config_editor.show_protected")
        );
        // Duplicate wrapper lines: first wins, later copy is
        // counted skipped instead of silently flipping the pref.
        let (s, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=false\n\
             config_editor.show_protected=true\n",
        )
        .unwrap();
        assert!(!s.show_protected, "duplicate wrapper line last-won");
        assert!(skipped >= 1, "duplicate wrapper not counted: {skipped}");
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_seeded_protected_value_round_trips_clean() {
        let mut settings = ConfigEditorSettings::default();
        settings
            .tree
            .seed("system.version", ConfigValue::Str("0.2.0".into()));
        let text = settings.to_text();
        let (back, skipped) = ConfigEditorSettings::from_text_counted(&text).unwrap();
        assert_eq!(skipped, 0, "own export counted corrupt: {text}");
        // Seeded protected values are not persisted; the
        // backend re-seeds them each load.
        assert_eq!(back.tree.get("system.version"), None);
        assert!(!text.contains("system.version"), "{text}");
    }

    #[test]
    fn proof18_seed_refuses_unexportable_value() {
        let mut tree = ConfigTree::default();
        tree.seed("ui.label", ConfigValue::Str("a\nb".into()));
        assert_eq!(tree.get("ui.label"), None, "control-char seed stored");
        tree.seed("ui.big", ConfigValue::Str("x".repeat(100_000)));
        assert_eq!(tree.get("ui.big"), None, "overlong seed stored");
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_duplicate_entries_do_not_resurrect_after_remove() {
        let mut t = ConfigTree {
            entries: vec![
                ("ui.theme".into(), ConfigValue::Str("dark".into())),
                ("ui.theme".into(), ConfigValue::Str("light".into())),
            ],
        };
        t.set("ui.theme", ConfigValue::Str("blue".into())).unwrap();
        t.remove("ui.theme").unwrap();
        assert_eq!(t.get("ui.theme"), None);
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_export_invalid_first_entry_does_not_claim_key() {
        let tree = ConfigTree {
            entries: vec![
                ("ui.theme".into(), ConfigValue::Str("a\nb".into())),
                ("ui.theme".into(), ConfigValue::Str("dark".into())),
            ],
        };
        assert_eq!(tree.export(), "ui.theme=str:dark");
        // First valid copy still wins over a later valid twin.
        let tree2 = ConfigTree {
            entries: vec![
                ("ui.theme".into(), ConfigValue::Str("dark".into())),
                ("ui.theme".into(), ConfigValue::Str("light".into())),
            ],
        };
        assert_eq!(tree2.export(), "ui.theme=str:dark");
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    #[test]
    fn chief1111_import_first_wins_sorted_and_corrupt_twin() {
        // Corrupt first copy does not claim the path; the
        // valid twin lands. Duplicates after a valid copy
        // are skipped; output sorted.
        let (tree, skipped) = ConfigTree::import(
            "z.last=str:z\nui.theme=bogus\nui.theme=str:dark\nui.theme=str:light\na.first=str:a\n",
        )
        .unwrap();
        assert_eq!(skipped, 2);
        let paths: Vec<&str> = tree.entries.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(paths, ["a.first", "ui.theme", "z.last"]);
        assert_eq!(
            tree.get("ui.theme").map(|v| v.display()),
            Some("dark".into())
        );
        // Many keys import sorted, each once.
        let mut text = String::new();
        for i in (0..3000).rev() {
            text.push_str(&format!("k{i:04}.v=str:x\n"));
        }
        let (tree, skipped) = ConfigTree::import(&text).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(tree.entries.len(), 3000);
        assert_eq!(tree.entries[0].0, "k0000.v");
        assert_eq!(tree.entries[2999].0, "k2999.v");
    }
}

#[cfg(test)]
mod bundle_hardening_tests {
    use super::*;

    #[test]
    fn folded_identity_restricts_never_grants() {
        for alias in [
            "SYSTEM.version",
            "syst\u{115f}em.version",
            "syst\u{1160}em.version",
            "syst\u{3164}em.version",
            "syst\u{ffa0}em.version",
            "syst\u{2800}em.version",
            "syst\u{e0041}em.version",
            "syst\u{fe0f}em.version",
            "syst\u{202e}em.version",
            "5ystem.version",
            "syst3m.version",
            "\u{ff53}ystem.version",
            "syst\u{e9}m.version",
            "\u{24e2}ystem.version",
            "%73ystem.version",
            "&#115;ystem.version",
            "syst\u{435}m.version",
            "security.keys",
            "agent.permissi0ns.grant",
            "agent\u{ff0e}permissions.grant",
        ] {
            assert!(is_protected(alias), "alias not protected: {alias:?}");
        }
        for alias in [
            "CONFIG_EDITOR.SHOW_PROTECTED",
            "config-editor.show-protected",
            "config\u{200b}_editor.show_protected",
            "config_editor.show_protected.child",
        ] {
            assert!(is_reserved(alias), "alias not reserved: {alias:?}");
        }
        // Benign siblings stay exact and editable.
        assert!(!is_protected("agent.permissions-extra"));
        assert!(!is_protected("systemx.version"));
        assert!(!is_reserved("config_editor.show_protectedx"));
        let mut tree = ConfigTree::default();
        tree.set("agent.permissions-extra", ConfigValue::Str("mine".into()))
            .unwrap();
        assert_eq!(
            tree.get("agent.permissions-extra").map(|v| v.display()),
            Some("mine".into())
        );
    }

    #[test]
    fn credential_keys_refused_benign_twins_exact() {
        let mut tree = ConfigTree::default();
        for key in [
            "account.password",
            "account.pass_word",
            "api.key",
            "auth.token",
            "session.id",
            "cookie.value",
            "userpassword",
            "p455w0rd.value",
            "account.%70assword",
        ] {
            assert!(
                tree.set(key, ConfigValue::Str("hunter2".into())).is_err(),
                "credential key stored: {key}"
            );
        }
        for (key, value) in [
            ("keyboard.layout", ConfigValue::Str("us".into())),
            ("session.timeout", ConfigValue::Number(30)),
            ("cookie.banner", ConfigValue::Str("shown".into())),
            ("password.policy", ConfigValue::Str("long".into())),
            ("require_password", ConfigValue::Bool(true)),
            ("tokenizer.enabled", ConfigValue::Bool(true)),
            ("secretary.name", ConfigValue::Str("ada".into())),
            ("author.name", ConfigValue::Str("ada".into())),
        ] {
            tree.set(key, value)
                .unwrap_or_else(|e| panic!("benign twin refused {key}: {e}"));
        }
        let (imported, skipped) = ConfigTree::import(
            "account.password=str:hunter2\nui.theme=str:dark\nsession.timeout=num:30\n",
        )
        .unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(imported.get("account.password"), None);
        assert_eq!(
            imported.get("ui.theme").map(|v| v.display()),
            Some("dark".into())
        );
        assert_eq!(
            imported.get("session.timeout"),
            Some(&ConfigValue::Number(30))
        );
    }

    #[test]
    fn invisible_values_refused_allowed_round_trip_encoded() {
        let mut tree = ConfigTree::default();
        for c in [
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0041}',
            '\u{00ad}',
            '\u{061c}',
            '\u{180e}',
            '\u{fff9}',
            '\u{0007}',
        ] {
            assert!(
                tree.set("ui.note", ConfigValue::Str(format!("a{c}b")))
                    .is_err(),
                "invisible value stored: {c:?}"
            );
            let (imported, skipped) = ConfigTree::import(&format!("ui.note=str:a{c}b")).unwrap();
            assert_eq!(skipped, 1, "invisible import landed: {c:?}");
            assert_eq!(imported.get("ui.note"), None);
        }
        // Legitimate joiner/separator material round-trips
        // byte-exact through the serializer, never raw.
        for c in ['\u{200d}', '\u{2028}', '\u{2029}', '\u{fe0f}'] {
            let mut tree = ConfigTree::default();
            let value = format!("a{c}b");
            tree.set("ui.note", ConfigValue::Str(value.clone()))
                .unwrap();
            let exported = tree.export();
            assert!(
                !exported.contains(c),
                "raw invisible exported: {exported:?}"
            );
            let (back, skipped) = ConfigTree::import(&exported).unwrap();
            assert_eq!(skipped, 0);
            assert_eq!(back.get("ui.note"), Some(&ConfigValue::Str(value)));
            assert!(!tree.get("ui.note").unwrap().display().contains(c));
        }
    }

    #[test]
    fn detail_redaction_generative_benign_neighbours_exact() {
        for (input, expected) in [
            ("note password=hunter2 end", "note password=[redacted] end"),
            ("pass\u{115f}word=hunter2", "pass word=[redacted]"),
            ("p455w0rd=hunter2", "p455w0rd=[redacted]"),
            ("&#112;assword=hunter2", "&#112;assword=[redacted]"),
            ("%70assword=hunter2", "%70assword=[redacted]"),
            (
                "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}hunter2",
                "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}[redacted]",
            ),
            ("Bearer abc123 rest", "Bearer [redacted] rest"),
            ("basic dXNlcg== rest", "basic [redacted] rest"),
            ("--password hunter2", "--password [redacted]"),
            ("password.policy=hunter2", "password.policy=[redacted]"),
            ("[redacted] password=hunter2", "[redacted] password=[redacted]"),
            ("password=[redacted] hunter2 end", "password=[redacted] end"),
            ("junk password=hunter2", "junk password=[redacted]"),
            (
                "https://user:hunter2@host.example/x",
                "https://user:[redacted]@host.example/x",
            ),
            ("user:hunter2@host.example", "user:[redacted]@host.example"),
            // Benign twins byte-exact.
            ("password policy guide", "password policy guide"),
            ("token of appreciation", "token of appreciation"),
            ("bearer of news", "bearer of news"),
            ("user@example.com", "user@example.com"),
            ("the secret garden", "the secret garden"),
            ("api.key=hunter2", "api.key=[redacted]"),
            ("session=abc123", "session=[redacted]"),
            ("session timeout 30", "session timeout 30"),
        ] {
            assert_eq!(
                ConfigValue::Str(input.into()).display(),
                expected,
                "input: {input:?}"
            );
        }
        // Debug sinks judge the same material.
        let debug = format!("{:?}", ConfigValue::Str("password=hunter2".into()));
        assert!(!debug.contains("hunter2"), "{debug}");
        let forged = ConfigTree {
            entries: vec![
                (
                    "account.password".into(),
                    ConfigValue::Str("hunter2".into()),
                ),
                ("ui.theme".into(), ConfigValue::Str("dark".into())),
            ],
        };
        let debug = format!("{forged:?}");
        assert!(!debug.contains("hunter2"), "{debug}");
        assert!(debug.contains("dark"), "{debug}");
        assert_eq!(forged.export(), "ui.theme=str:dark");
        assert!(forged.search("hunter2", 10).is_empty());
        assert!(forged.search("password", 10).is_empty());
        assert_eq!(forged.children("account"), Vec::<String>::new());
        // Argv-shaped list: flag item judges the next item.
        let argv = ConfigValue::List(vec![
            "--password".into(),
            "hunter2".into(),
            "--theme".into(),
            "dark".into(),
        ]);
        assert_eq!(argv.display(), "--password, [redacted], --theme, dark");
        assert!(!format!("{argv:?}").contains("hunter2"));
    }

    #[test]
    fn multibyte_entity_windows_do_not_panic() {
        let entity_flood = format!("&{}", "é".repeat(10));
        assert_eq!(decode_unit(&entity_flood), None);
        assert_eq!(
            ConfigValue::Str(entity_flood.clone()).display(),
            entity_flood
        );
        assert!(!format!("{:?}", ConfigValue::Str(entity_flood.clone())).is_empty());
        assert!(!is_protected(&entity_flood));
        assert!(!is_reserved(&entity_flood));
        assert!(!is_credential_key(&entity_flood));

        let mixed_width = format!("%70é{}", "€".repeat(10));
        let units = judged_units(&mixed_width, 32);
        assert_eq!(units.first().map(|unit| unit.0), Some('p'));
        assert_eq!(ConfigValue::Str(mixed_width.clone()).display(), mixed_width);
        assert!(!is_credential_key(&mixed_width));
    }

    #[test]
    fn duplicates_and_wrong_types_most_restrictive_both_orders() {
        for text in [
            "ui.enabled=bool:true\nui.enabled=bool:false\n",
            "ui.enabled=bool:false\nui.enabled=bool:true\n",
            "ui.enabled=str:yes\nui.enabled=bool:true\n",
            "ui.enabled=bool:true\nui.enabled=str:yes\n",
        ] {
            let (tree, skipped) = ConfigTree::import(text).unwrap();
            assert_eq!(
                tree.get("ui.enabled"),
                Some(&ConfigValue::Bool(false)),
                "{text}"
            );
            assert!(skipped >= 1, "{text}");
        }
        // Ordinary duplicates keep first-wins.
        let (tree, _) = ConfigTree::import("ui.theme=str:dark\nui.theme=str:light\n").unwrap();
        assert_eq!(
            tree.get("ui.theme").map(|v| v.display()),
            Some("dark".into())
        );
        // Wrapper: both orders, garbage, and alias fail closed.
        for text in [
            "config_editor.show_protected=true\nconfig_editor.show_protected=false\n",
            "config_editor.show_protected=false\nconfig_editor.show_protected=true\n",
            "config_editor.show_protected=banana\nconfig_editor.show_protected=true\n",
            "config_editor.show_protected=true\nconfig_editor.show_protected=banana\n",
            "CONFIG_EDITOR.SHOW_PROTECTED=true\n",
            "config_editor.show_protected=str:true\n",
        ] {
            let (settings, skipped) = ConfigEditorSettings::from_text_counted(text).unwrap();
            assert!(!settings.show_protected, "{text}");
            assert!(skipped >= 1, "{text}");
        }
        let (settings, skipped) = ConfigEditorSettings::from_text_counted(
            "config_editor.show_protected=true\nui.theme=str:dark\n",
        )
        .unwrap();
        assert!(settings.show_protected);
        assert_eq!(skipped, 0);
        // Forged flag duplicates read/export most-restrictive.
        let forged = ConfigTree {
            entries: vec![
                ("ui.enabled".into(), ConfigValue::Bool(true)),
                ("ui.enabled".into(), ConfigValue::Bool(false)),
            ],
        };
        assert_eq!(forged.get("ui.enabled"), Some(&ConfigValue::Bool(false)));
        assert_eq!(forged.export(), "ui.enabled=bool:false");
    }

    #[test]
    fn bounded_render_debug_export_search_and_errors() {
        // Cap-straddling value: at cap stored, past cap refused.
        let mut tree = ConfigTree::default();
        tree.set("ui.big", ConfigValue::Str("x".repeat(MAX_VALUE_LEN)))
            .unwrap();
        assert!(tree
            .set("ui.big", ConfigValue::Str("x".repeat(MAX_VALUE_LEN + 1)))
            .is_err());
        let display = ConfigValue::Str("x".repeat(100_000)).display();
        assert!(display.len() < 600, "{}", display.len());
        assert!(display.contains("100000 bytes"), "{display}");
        let debug = format!("{:?}", ConfigValue::List(vec!["y".repeat(10_000); 100]));
        assert!(debug.len() < 1_000, "{}", debug.len());
        // Aggregate export cap reparses clean, whole lines only.
        let mut big = ConfigTree::default();
        for i in 0..100 {
            big.set(&format!("k{i:03}.v"), ConfigValue::Str("z".repeat(4_000)))
                .unwrap();
        }
        let exported = big.export();
        assert!(exported.len() <= MAX_TEXT_BYTES, "{}", exported.len());
        let (back, skipped) = ConfigTree::import(&exported).unwrap();
        assert_eq!(skipped, 0);
        assert!(!back.entries.is_empty());
        // Flood query and invisible query match nothing;
        // folded benign query still matches.
        let mut tree = ConfigTree::default();
        tree.set("ui.theme", ConfigValue::Str("dark".into()))
            .unwrap();
        assert!(tree.search(&"a".repeat(100_000), 10).is_empty());
        assert!(tree.search("\u{200b}\u{115f}", 10).is_empty());
        assert_eq!(
            tree.search("\u{ff44}\u{ff41}\u{ff52}\u{ff4b}", 10),
            ["ui.theme"]
        );
        assert_eq!(tree.search("dark\u{200b}", 10), ["ui.theme"]);
        // Error paths are bounded before clone/echo.
        let err = tree
            .set(&"x".repeat(100_000), ConfigValue::Bool(true))
            .unwrap_err();
        assert!(format!("{err:?}").len() < 300);
        assert!(format!("{err}").len() < 300);
        // Children: invalid prefix expands nothing.
        assert!(tree.children("ui\u{200b}").is_empty());
        assert_eq!(tree.children(""), ["ui"]);
        assert_eq!(tree.children("ui"), ["theme"]);
    }
}
