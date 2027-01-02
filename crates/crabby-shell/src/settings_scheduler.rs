//! Settings complete-OS depth: Task Scheduler model.
//!
//! The classic `taskschd.msc` surface as a pure model: named
//! tasks, each a program + fixed argv (never a shell string),
//! a trigger (daily / weekly / monthly / interval / at logon /
//! at boot), an enabled flag, and a missed-run policy. The
//! model computes next-run times with its own civil-date math
//! (proleptic Gregorian, local naive time — timezone/DST
//! application is the integrator's job and is stated as such),
//! decides which tasks are due, and serializes to bounded text.
//! Nothing here executes anything: a due task is a *plan* the
//! integrator runs through the normal confirmation path.

pub const MAX_TASKS: usize = 256;
pub const MAX_ARGS: usize = 32;
pub const MAX_ARG_LEN: usize = 512;
pub const MAX_TEXT_BYTES: usize = 128 * 1024;

/// Owed verification, named in every bundle report:
/// real-hardware scheduler smoke on Windows/macOS/Linux
/// (trigger firing, logon/boot events, missed-run catch-up,
/// timezone/DST application by the integrator).
/// Owner: chief/hardware. Not claimed done; this module is
/// an offline model and executes nothing.
pub const TESTING_BACKLOG_OWED: &str = "real-hardware scheduler smoke \
    Windows/macOS/Linux owner chief/hardware not claimed done; \
    full shell suite uncontended owed";

/// Longest task name, in bytes: 80 chars at 4 bytes each.
/// Judged by length before any scan or clone, so a flood
/// name is refused in O(1) instead of walked.
const MAX_NAME_BYTES: usize = 80 * 4;
const MAX_PROGRAM_BYTES: usize = 512;
/// Credential judgement window: rendering never emits more
/// than a bounded head, so judging a bounded prefix (with
/// the marker-before-value structure inside it) is enough
/// to keep secrets out of every render/Debug/audit sink.
const MAX_JUDGED_BYTES: usize = 8 * 1024;
/// Joiner sentinel in judgement copies: separates words
/// for marker judgement but is removed before authority
/// judgement, so a joiner inside userinfo cannot shield
/// the secret after it. Never emitted.
const JOINER_SENTINEL: char = '\u{f0009}';

/// Unicode general category Cf (format) characters, by
/// range. Pinned to the Unicode version current when
/// written; on a Unicode bump, re-check the
/// Cf/default-ignorable ranges for newly assigned points.
pub fn is_format_char(c: char) -> bool {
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
/// selectors, the whole Tags block, alphanumeric fillers,
/// Braille blank, Khmer inherent, grapheme joiner,
/// unassigned Specials, and Zl/Zp separators. This is the
/// one shared judgement for identity, config, serializer,
/// render, Debug, audit, and executor surfaces here.
pub fn is_invisible_char(c: char) -> bool {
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
            | '\u{fff0}'..='\u{fff8}'
            | '\u{fffc}'
            | '\u{e0000}'..='\u{e0fff}'
        )
}

/// Combining marks: dropped in judgement copies so an
/// accented spelling of a marker judges like its base,
/// while a benign accented name stays valid and exact.
fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036f}'
        | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}' | '\u{05bf}' | '\u{05c1}'..='\u{05c2}'
        | '\u{05c4}'..='\u{05c7}'
        | '\u{0610}'..='\u{061a}' | '\u{064b}'..='\u{065f}'
        | '\u{0670}' | '\u{06d6}'..='\u{06dc}'
        | '\u{0e31}' | '\u{0e34}'..='\u{0e3a}' | '\u{0e47}'..='\u{0e4e}'
        | '\u{1ab0}'..='\u{1aff}'
        | '\u{1dc0}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20f0}'
        | '\u{fe20}'..='\u{fe2f}'
    )
}

/// Joiner material in a judgement copy: control, invisible,
/// and non-space whitespace separate words but never
/// terminate an authority, so a joiner inside userinfo or
/// a marker cannot shield what follows it.
fn is_joiner_char(c: char) -> bool {
    c.is_control() || is_invisible_char(c) || (c.is_whitespace() && c != ' ')
}

fn has_forbidden_text_char(text: &str) -> bool {
    text.chars().any(|c| c.is_control() || is_invisible_char(c))
}

/// Fold one character for judgement: fullwidth, circled /
/// parenthesized / squared / mathematical letter blocks by
/// formula, accented Latin to its base, and the common
/// Cyrillic/Greek lookalikes. Returns `None` for material
/// with no folded letter (punctuation is kept by callers
/// that need separators; see `judgement_copy`).
fn fold_judgement_char(c: char) -> Option<char> {
    if is_combining_mark(c) {
        return None;
    }
    let n = c as u32;
    let block = match n {
        0xff21..=0xff3a => Some(n - 0xff21),
        0xff41..=0xff5a => Some(n - 0xff41),
        0x24b6..=0x24cf => Some(n - 0x24b6),
        0x24d0..=0x24e9 => Some(n - 0x24d0),
        0x249c..=0x24b5 => Some(n - 0x249c),
        0x1f130..=0x1f149 => Some(n - 0x1f130),
        0x1f150..=0x1f169 => Some(n - 0x1f150),
        0x1f170..=0x1f189 => Some(n - 0x1f170),
        // Mathematical alphanumerics: capital then small
        // blocks of 26, thirteen styles (reserved holes
        // fold too; folding is restrictive only).
        0x1d400..=0x1d6a3 => {
            let offset = (n - 0x1d400) % 52;
            Some(if offset < 26 { offset } else { offset - 26 })
        }
        _ => None,
    };
    if let Some(offset) = block {
        return char::from_u32(u32::from(b'a') + offset);
    }
    // Fullwidth digits/punctuation fold to ASCII twins.
    let c = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(n - 0xfee0).unwrap_or(c),
        '\u{3000}' => ' ',
        _ => c,
    };
    if c.is_ascii() {
        return Some(c.to_ascii_lowercase());
    }
    let mapped = match c {
        // Cyrillic lookalikes.
        '\u{0430}' | '\u{0410}' => 'a',
        '\u{0435}' | '\u{0415}' | '\u{0451}' | '\u{0401}' => 'e',
        '\u{043e}' | '\u{041e}' => 'o',
        '\u{0440}' | '\u{0420}' => 'p',
        '\u{0441}' | '\u{0421}' => 'c',
        '\u{0445}' | '\u{0425}' => 'x',
        '\u{0443}' | '\u{0423}' => 'y',
        '\u{0456}' | '\u{0406}' | '\u{0458}' | '\u{0408}' => 'i',
        '\u{0455}' | '\u{0405}' => 's',
        '\u{04bb}' | '\u{04ba}' => 'h',
        '\u{043a}' | '\u{041a}' => 'k',
        '\u{043c}' | '\u{041c}' => 'm',
        '\u{0442}' | '\u{0422}' => 't',
        '\u{0432}' | '\u{0412}' => 'b',
        '\u{0433}' | '\u{0413}' => 'r',
        '\u{0434}' | '\u{0414}' => 'd',
        '\u{0437}' | '\u{0417}' => '3',
        '\u{043b}' | '\u{041b}' | '\u{043f}' | '\u{041f}' => 'n',
        '\u{0446}' | '\u{0426}' => 'u',
        '\u{0447}' | '\u{0427}' => '4',
        '\u{0448}' | '\u{0428}' | '\u{0449}' | '\u{0429}' => 'w',
        // Greek lookalikes.
        '\u{03b1}' | '\u{0391}' => 'a',
        '\u{03b2}' | '\u{0392}' => 'b',
        '\u{03b5}' | '\u{0395}' => 'e',
        '\u{03b9}' | '\u{0399}' => 'i',
        '\u{03ba}' | '\u{039a}' => 'k',
        '\u{03bc}' | '\u{039c}' => 'm',
        '\u{03bd}' | '\u{039d}' => 'v',
        '\u{03bf}' | '\u{039f}' | '\u{03b8}' | '\u{0398}' => 'o',
        '\u{03c1}' | '\u{03a1}' => 'p',
        '\u{03c4}' | '\u{03a4}' => 't',
        '\u{03c5}' | '\u{03a5}' => 'u',
        '\u{03c7}' | '\u{03a7}' => 'x',
        '\u{03c9}' | '\u{03a9}' => 'w',
        // Accented Latin-1 / Extended-A to base letters.
        '\u{00e0}'..='\u{00e6}' | '\u{00c0}'..='\u{00c6}' | '\u{0100}'..='\u{0105}' => 'a',
        '\u{00e7}' | '\u{00c7}' | '\u{0106}'..='\u{010d}' => 'c',
        '\u{00f0}' | '\u{00d0}' | '\u{010e}'..='\u{0111}' => 'd',
        '\u{00e8}'..='\u{00eb}' | '\u{00c8}'..='\u{00cb}' | '\u{0112}'..='\u{011b}' => 'e',
        '\u{011c}'..='\u{0123}' => 'g',
        '\u{0124}'..='\u{0127}' => 'h',
        '\u{00ec}'..='\u{00ef}' | '\u{00cc}'..='\u{00cf}' | '\u{0128}'..='\u{0131}' => 'i',
        '\u{0134}'..='\u{0135}' => 'j',
        '\u{0136}'..='\u{0138}' => 'k',
        '\u{0139}'..='\u{0142}' => 'l',
        '\u{00f1}' | '\u{00d1}' | '\u{0143}'..='\u{014b}' => 'n',
        '\u{00f2}'..='\u{00f6}'
        | '\u{00d2}'..='\u{00d6}'
        | '\u{00f8}'
        | '\u{00d8}'
        | '\u{014c}'..='\u{0153}' => 'o',
        '\u{0154}'..='\u{0159}' => 'r',
        '\u{00df}' | '\u{015a}'..='\u{0161}' | '\u{017f}' => 's',
        '\u{00fe}' | '\u{00de}' | '\u{0162}'..='\u{0167}' => 't',
        '\u{00f9}'..='\u{00fc}' | '\u{00d9}'..='\u{00dc}' | '\u{0168}'..='\u{0173}' => 'u',
        '\u{0174}'..='\u{0175}' => 'w',
        '\u{00fd}' | '\u{00ff}' | '\u{00dd}' | '\u{0176}'..='\u{0178}' => 'y',
        '\u{0179}'..='\u{017e}' => 'z',
        _ => return None,
    };
    Some(mapped)
}

/// Decode one layer of percent / HTML-entity / backslash
/// escapes in a judgement copy. Invalid escapes stay
/// literal; decoding is applied iteratively (bounded) by
/// the caller so chained encodings judge alike.
fn decode_escape_layer(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let rest = &text[i..];
        let c = rest.chars().next().unwrap_or('\0');
        // Percent escape: %XX with hex digits.
        if c == '%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            let hex = &text[i + 1..i + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte as char);
                i += 3;
                continue;
            }
        }
        // HTML entity: &#123; &#x7b; and the named
        // separators an assignment can hide behind.
        if c == '&' {
            let mut window_end = rest.len().min(12);
            while window_end > 0 && !rest.is_char_boundary(window_end) {
                window_end -= 1;
            }
            if let Some(semi) = rest[..window_end].find(';') {
                let body = &rest[1..semi];
                let decoded = if let Some(num) = body.strip_prefix('#') {
                    let value = if let Some(hex) =
                        num.strip_prefix('x').or_else(|| num.strip_prefix('X'))
                    {
                        u32::from_str_radix(hex, 16).ok()
                    } else {
                        num.parse::<u32>().ok()
                    };
                    value.and_then(char::from_u32)
                } else {
                    match body.to_ascii_lowercase().as_str() {
                        "equals" => Some('='),
                        "colon" => Some(':'),
                        "sol" => Some('/'),
                        "bsol" => Some('\\'),
                        "commat" => Some('@'),
                        "semi" => Some(';'),
                        "amp" => Some('&'),
                        "quot" => Some('"'),
                        "apos" => Some('\''),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "percnt" => Some('%'),
                        "num" => Some('#'),
                        "dollar" => Some('$'),
                        "excl" => Some('!'),
                        "ast" => Some('*'),
                        "plus" => Some('+'),
                        "hyphen" | "dash" => Some('-'),
                        "lowbar" => Some('_'),
                        "period" => Some('.'),
                        "quest" => Some('?'),
                        "grave" => Some('`'),
                        "tilde" => Some('~'),
                        "verbar" => Some('|'),
                        "lpar" => Some('('),
                        "rpar" => Some(')'),
                        "lsqb" => Some('['),
                        "rsqb" => Some(']'),
                        "lcub" => Some('{'),
                        "rcub" => Some('}'),
                        "nbsp" => Some(' '),
                        _ => None,
                    }
                };
                if let Some(decoded) = decoded {
                    out.push(decoded);
                    i += semi + 1;
                    continue;
                }
            }
        }
        // Backslash escapes: \uXXXX, \xXX, and \c for a
        // separator c (a slash spelling judges as a slash).
        if c == '\\' && i + 1 < bytes.len() {
            let next = rest[1..].chars().next().unwrap_or('\0');
            let hex_len = match next {
                'u' => Some(4),
                'x' => Some(2),
                _ => None,
            };
            if let Some(hex_len) = hex_len {
                let end = i + 2 + hex_len;
                if end <= bytes.len() && text[i + 2..end].chars().all(|h| h.is_ascii_hexdigit()) {
                    if let Some(decoded) = u32::from_str_radix(&text[i + 2..end], 16)
                        .ok()
                        .and_then(char::from_u32)
                    {
                        out.push(decoded);
                        i = end;
                        continue;
                    }
                }
            }
            if !next.is_ascii_alphanumeric() {
                out.push(next);
                i += 1 + next.len_utf8();
                continue;
            }
        }
        out.push(c);
        i += c.len_utf8();
    }
    out
}

/// Normalized judgement copy of a bounded prefix: escapes
/// decoded iteratively, camelCase split, joiners become
/// spaces, combining marks drop, letters fold. The result
/// is only ever judged, never emitted.
fn judgement_copy(text: &str) -> String {
    let mut prefix_end = text.len().min(MAX_JUDGED_BYTES);
    while prefix_end > 0 && !text.is_char_boundary(prefix_end) {
        prefix_end -= 1;
    }
    let mut current = text[..prefix_end].to_string();
    for _ in 0..4 {
        let decoded = decode_escape_layer(&current);
        if decoded == current {
            break;
        }
        current = decoded;
    }
    let mut out = String::with_capacity(current.len());
    let mut prev_lower = false;
    for c in current.chars() {
        if is_joiner_char(c) {
            out.push(JOINER_SENTINEL);
            prev_lower = false;
            continue;
        }
        if is_combining_mark(c) {
            continue;
        }
        // Camel split before lowercasing: `apiKey` and
        // `accessToken` judge as their word pairs.
        if c.is_ascii_uppercase() && prev_lower {
            out.push(' ');
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        match fold_judgement_char(c) {
            Some(folded) => out.push(folded),
            // Unmapped letters become a separator, never a
            // letter a marker could hide inside; unmapped
            // punctuation likewise separates.
            None => out.push(' '),
        }
    }
    out
}

/// Credential stems. A word judges credential when it is a
/// stem, a stem with a modifier glued on either side
/// (`user_password`, `password_hash`, `apikey`), or a
/// stem with a digit tail (`password1`). Benign bearers
/// (`secretary`, `tokenizer`, `passage`, `author`,
/// `keyboard`, ...) are excluded whole-word first.
const CREDENTIAL_STEMS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "masterkey",
    "secretkey",
    "sshkey",
    "credential",
    "credentials",
    "authorization",
    "auth",
    "bearer",
    "basic",
    "session",
    "cookie",
    "otp",
    "mfa",
    "pin",
    "pass",
    "key",
    "seedphrase",
    "oauth",
    "jwt",
];

const BENIGN_BEARERS: &[&str] = &[
    "secretary",
    "tokenizer",
    "tokenize",
    "passage",
    "passenger",
    "author",
    "authentic",
    "pinpoint",
    "compass",
    "monkey",
    "keyboard",
    "barcode",
    "catchphrase",
    "passover",
    "bypass",
    "sessional",
    "cookbook",
    "keynote",
    "keystone",
    "authorship",
];

/// Modifiers that may glue onto a stem without making the
/// word benign prose.
const STEM_MODIFIERS: &[&str] = &[
    "user", "client", "access", "api", "private", "master", "session", "auth", "bearer", "basic",
    "hash", "value", "id", "key", "code", "phrase", "word", "name", "header", "field", "input",
    "text", "data", "info", "x",
];

/// Leet-fold a judgement word: digits and the symbols
/// that stand for letters. Two spellings are tried by the
/// caller (leet letters, digits dropped as separators).
fn leet_fold(word: &str) -> String {
    word.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '8' => 'b',
            '$' => 's',
            '@' => 'a',
            '!' => 'i',
            _ => c,
        })
        .collect()
}

fn word_is_credential_marker(word: &str) -> bool {
    // Try the word as spelled, leet-folded, and with
    // digits dropped (a digit splitting the stem).
    let spellings = [
        word.to_string(),
        leet_fold(word),
        word.chars().filter(|c| !c.is_ascii_digit()).collect(),
        leet_fold(word)
            .chars()
            .filter(|c| !c.is_ascii_digit())
            .collect(),
    ];
    spellings.iter().any(|spelling| {
        if BENIGN_BEARERS.contains(&spelling.as_str()) {
            return false;
        }
        CREDENTIAL_STEMS.iter().any(|stem| {
            if spelling == stem {
                return true;
            }
            // Glued modifier on either side, or a digit
            // tail already folded/dropped above leaves the
            // bare stem; a short numeric tail is handled
            // by the digit-dropped spelling.
            if let Some(rest) = spelling.strip_prefix(stem) {
                if STEM_MODIFIERS.contains(&rest) {
                    return true;
                }
            }
            if let Some(rest) = spelling.strip_suffix(stem) {
                if STEM_MODIFIERS.contains(&rest) {
                    return true;
                }
            }
            false
        })
    })
}

/// Benign topic pairs for the whitespace form only:
/// `password policy`, `token count`, `basic settings`
/// stay exact, while `password=policy` still redacts.
fn benign_topic(marker: &str, next: &str) -> bool {
    // Prose topic nouns after any marker stay exact in
    // the whitespace form (`password reset`, `token
    // sale`, `basic training`); assignment still redacts.
    if matches!(
        next,
        "policy"
            | "policies"
            | "manager"
            | "reset"
            | "recovery"
            | "help"
            | "settings"
            | "setting"
            | "options"
            | "option"
            | "page"
            | "screen"
            | "dialog"
            | "prompt"
            | "field"
            | "input"
            | "required"
            | "require"
            | "change"
            | "changed"
            | "expired"
            | "expiry"
            | "length"
            | "strength"
            | "protection"
            | "protected"
            | "count"
            | "counts"
            | "limit"
            | "type"
            | "method"
            | "methods"
            | "timeout"
            | "timeouts"
            | "banner"
            | "recipe"
            | "recipes"
            | "layout"
            | "board"
            | "feature"
            | "features"
            | "ring"
            | "through"
            | "rate"
            | "fail"
            | "drop"
            | "santa"
            | "garden"
            | "sale"
            | "training"
            | "bonds"
            | "info"
            | "information"
            | "status"
            | "check"
            | "test"
            | "update"
            | "verification"
            | "jar"
            | "dough"
            | "notes"
            | "note"
    ) {
        return true;
    }
    let marker = leet_fold(marker);
    matches!(
        (marker.as_str(), next),
        (
            "password",
            "policy" | "policies" | "required" | "require" | "manager"
        ) | ("token", "count" | "counts" | "limit" | "type")
            | ("auth", "method" | "methods" | "type")
            | ("session", "timeout" | "timeouts" | "count")
            | ("cookie", "banner" | "recipe" | "recipes" | "policy")
            | ("basic", "settings" | "setting" | "info" | "information")
            | ("key", "layout" | "board" | "feature" | "features" | "ring")
            | ("pass", "through" | "rate" | "fail")
            | ("pin", "drop" | "board")
            | ("secret", "santa" | "garden" | "recipe")
            | ("credential", "manager" | "policy")
            | ("require", "password")
    )
}

/// Does this text carry credential material: a credential
/// assignment (glued, spaced, split across words,
/// separator-split, leet/encoded/fullwidth spelled), a
/// chained flag/topic (`--token value`, `bearer value`),
/// or URL userinfo under any authority spelling? A
/// planted `[redacted]` marker or junk run between marker
/// and value is no shield: the value after it still
/// judges. Benign bearers and topic twins stay clean.
fn text_has_credential(text: &str) -> bool {
    let judged = judgement_copy(text);
    if authority_has_userinfo(&judged) {
        return true;
    }
    // Credential material by shape alone: a JWT (three
    // base64url segments, header segment opening `eyj`)
    // and a private-key block header redact even with no
    // marker word beside them.
    if judged.contains("begin private key")
        || judged.contains("begin rsa private")
        || judged.contains("begin openssh private")
        || judged.contains("begin ec private")
        || judged.contains("begin pgp private")
    {
        return true;
    }
    // Judged on the raw bounded prefix as well: camel
    // splitting would break the base64url segments.
    let mut raw_end = text.len().min(MAX_JUDGED_BYTES);
    while raw_end > 0 && !text.is_char_boundary(raw_end) {
        raw_end -= 1;
    }
    let jwt_token = |token: &str| {
        let segments: Vec<&str> = token.split('.').collect();
        segments.len() == 3
            && (segments[0].starts_with("eyJ") || segments[0].starts_with("eyj"))
            && segments.iter().all(|seg| seg.len() >= 8)
    };
    let split_token = |c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if text[..raw_end].split(split_token).any(jwt_token) || judged.split(split_token).any(jwt_token)
    {
        return true;
    }
    // Word spans over the judgement copy. `$`, `@`, `!`
    // count as word material (leet letters) when they sit
    // inside a word; elsewhere they separate.
    let chars: Vec<(usize, char)> = judged.char_indices().collect();
    let is_word_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '$' | '@' | '!');
    let mut words: Vec<(usize, usize, String)> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if !is_word_char(chars[i].1) {
            i += 1;
            continue;
        }
        let start = chars[i].0;
        let mut end = start;
        let mut word = String::new();
        while i < chars.len() && is_word_char(chars[i].1) {
            word.push(chars[i].1);
            end = chars[i].0 + chars[i].1.len_utf8();
            i += 1;
        }
        // Trim leet symbols at the edges: they were
        // separators there (`token!`, `@token`).
        let trimmed = word.trim_matches(['$', '@', '!']).to_string();
        if !trimmed.is_empty() {
            words.push((start, end, trimmed));
        }
    }
    for start_word in 0..words.len() {
        // Split markers: consecutive words joining into a
        // stem (`pass word`, `t o k e n`, `api key`).
        let mut joined = String::new();
        for end_word in start_word..words.len().min(start_word + 10) {
            joined.push_str(&words[end_word].2);
            if joined.len() > 24 {
                break;
            }
            if !word_is_credential_marker(&joined) {
                continue;
            }
            let marker_end = words[end_word].1;
            let after = &judged[marker_end..];
            // Separator run after the marker: whitespace,
            // punctuation, quotes, junk markers. An `=` or
            // `:` in the run makes it an assignment; the
            // value is whatever material follows the run
            // (planted `[redacted]`/junk words inside the
            // run do not shield a later value).
            let mut sep_has_assign = false;
            let mut sep_symbol_value = false;
            let mut pos = 0usize;
            let after_chars: Vec<char> = after.chars().collect();
            while pos < after_chars.len() {
                let c = after_chars[pos];
                if c == '=' || c == ':' {
                    sep_has_assign = true;
                    pos += 1;
                } else if !c.is_ascii_alphanumeric() {
                    // Symbol material after an assignment
                    // is a value (`token=!@#`), unless it
                    // is only masking/junk (`token=***`,
                    // `token=[redacted]` brackets).
                    if sep_has_assign
                        && !c.is_whitespace()
                        && c != JOINER_SENTINEL
                        && !matches!(
                            c,
                            '*' | '.'
                                | '-'
                                | '_'
                                | '['
                                | ']'
                                | '('
                                | ')'
                                | '{'
                                | '}'
                                | '"'
                                | '\''
                                | '<'
                                | '>'
                                | ';'
                                | ','
                        )
                    {
                        sep_symbol_value = true;
                    }
                    pos += 1;
                } else {
                    break;
                }
            }
            let value_word = words.get(end_word + 1);
            // Skip planted redaction markers / junk words
            // between marker and value.
            let mut value_index = end_word + 1;
            while let Some((_, _, w)) = words.get(value_index) {
                if matches!(
                    w.as_str(),
                    "redacted" | "masked" | "hidden" | "xxx" | "xxxx"
                ) {
                    value_index += 1;
                } else {
                    break;
                }
            }
            let value = words.get(value_index);
            if sep_has_assign {
                // `token=` with nothing after, or only a
                // planted marker, carries no secret.
                if value.is_some() || sep_symbol_value {
                    return true;
                }
                continue;
            }
            // Flag form: `--token value`, `-token value`,
            // `/token value` (separator before the marker
            // is a flag dash/slash run).
            let before = &judged[..words[start_word].0];
            let flag_form = before.ends_with('-') || before.ends_with('/');
            let Some((_, _, value_text)) = value else {
                continue;
            };
            if benign_topic(&joined, value_text) {
                continue;
            }
            // Chained marker: `bearer token <value>`,
            // `auth token <value>` — the next marker is
            // not the value; judge what follows it.
            if word_is_credential_marker(value_text) {
                if words.get(value_index + 1).is_some() {
                    return true;
                }
                continue;
            }
            if flag_form {
                return true;
            }
            // Topic form: strong markers only, and the
            // value must look like material, not prose:
            // length, a digit, or a following word that
            // makes it a passphrase after a strong marker.
            let folded_marker = leet_fold(&joined);
            let strong = [
                "password",
                "passwd",
                "passphrase",
                "pwd",
                "secret",
                "token",
                "apikey",
                "accesskey",
                "privatekey",
                "credential",
                "credentials",
                "authorization",
                "seedphrase",
                "oauth",
                "jwt",
            ]
            .iter()
            .any(|stem| {
                folded_marker == *stem
                    || folded_marker
                        .strip_prefix(stem)
                        .is_some_and(|rest| STEM_MODIFIERS.contains(&rest))
                    || folded_marker
                        .strip_suffix(stem)
                        .is_some_and(|rest| STEM_MODIFIERS.contains(&rest))
            });
            let value_has_digit = value_text.chars().any(|c| c.is_ascii_digit());
            if matches!(folded_marker.as_str(), "bearer" | "basic") {
                // `basic settings` / `bearer bonds` are
                // prose; a shaped value (long or digit-
                // bearing) is credential material.
                if value_text.len() >= 8 || value_has_digit {
                    return true;
                }
                continue;
            }
            if strong && (value_text.len() >= 3 || value_has_digit) {
                return true;
            }
            // Weak stems in topic position redact only a
            // digit-bearing value (`otp 123456`, `pin 1234`,
            // `session abc123`); prose stays exact.
            if value_has_digit && value_text.len() >= 4 {
                return true;
            }
            let _ = value_word;
        }
    }
    false
}

/// URL userinfo under any authority: a slash run (or a
/// scheme colon with one slash) introducing an authority
/// whose last `@` has material before it, plus the bare
/// `user:pass@host` form. Joiners already became spaces
/// in the judgement copy, and an authority never ends at
/// comma/semicolon/closing brackets, which are valid
/// inside userinfo.
fn authority_has_userinfo(judged: &str) -> bool {
    let normalized: String = judged
        .chars()
        .filter(|c| *c != JOINER_SENTINEL)
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();
    let mut rest = normalized.as_str();
    while let Some(pos) = rest.find('/') {
        let run = rest[pos..].len() - rest[pos..].trim_start_matches('/').len();
        let before = &rest[..pos];
        let boundary = before.is_empty()
            || before.ends_with(':')
            || before.ends_with(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '(' | '[' | '{' | '=' | '<')
            });
        let after = &rest[pos + run..];
        if boundary {
            let authority = after
                .split(['/', '?', '#', ' ', '\t', '"', '<', '>'])
                .next()
                .unwrap_or("");
            if authority.rfind('@').is_some_and(|at| at > 0) {
                return true;
            }
        }
        rest = after;
    }
    // Bare userinfo token: `user:pass@host` with a dotted
    // host, so a time or ratio before an `@` in prose is
    // not enough on its own.
    for token in normalized.split_whitespace() {
        if let Some(at) = token.rfind('@') {
            let (userinfo, host) = token.split_at(at);
            let host = &host[1..];
            if userinfo.contains(':')
                && !userinfo.starts_with(':')
                && !userinfo.ends_with(':')
                && host.contains('.')
                && host
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric())
            {
                return true;
            }
        }
    }
    false
}

/// Bounded render for rows, errors, and Debug: credential
/// material redacts whole, benign in-cap clean text is
/// byte-exact, and overflow keeps a sanitized head plus
/// the true byte length (never a hash of raw material).
fn bounded_render(text: &str, max_chars: usize) -> String {
    if text_has_credential(text) {
        return "[redacted]".to_string();
    }
    if text.len() <= max_chars.saturating_mul(4)
        && !has_forbidden_text_char(text)
        && text.chars().take(max_chars + 1).count() <= max_chars
    {
        return text.to_string();
    }
    let head: String = text
        .chars()
        .take(max_chars.saturating_mul(4).saturating_add(64))
        .filter(|c| !c.is_control() && !is_invisible_char(*c))
        .take(max_chars)
        .collect();
    format!("{head}...({} bytes)", text.len())
}

// ------------------------------------------------------------ civil time

/// Naive local date-time, minute resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DateTime {
    pub year: i32,
    pub month: u32, // 1..=12
    pub day: u32,   // 1..=31
    pub hour: u32,  // 0..=23
    pub min: u32,   // 0..=59
}

/// Days from civil date (Howard Hinnant's algorithm), epoch
/// 1970-01-01 = 0.
pub fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    // i64 throughout with saturating ops: extreme years
    // (i32::MIN with m <= 2) must not overflow-panic in debug
    // or wrap in release.
    let y = i64::from(y) - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from((m % 12 + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.saturating_mul(146097)
        .saturating_add(doe)
        .saturating_sub(719468)
}

pub fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z.saturating_add(719468);
    let era = if z >= 0 { z } else { z.saturating_sub(146096) } / 146097;
    let doe = z.saturating_sub(era.saturating_mul(146097));
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1).clamp(1, 31) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 }.clamp(1, 12) as u32;
    let year = y
        .saturating_add(if m <= 2 { 1 } else { 0 })
        .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
    (year, m, d)
}

pub fn is_leap(year: i32) -> bool {
    foundation::time::days_in_month(i64::from(year), 2) == 29
}

pub fn days_in_month(year: i32, month: u32) -> u32 {
    foundation::time::days_in_month(i64::from(year), month)
}

/// Weekday 0 = Sunday .. 6 = Saturday. 1970-01-01 was Thursday.
pub fn weekday_of_days(days: i64) -> u32 {
    days.saturating_add(4).rem_euclid(7) as u32
}

impl DateTime {
    pub fn new(year: i32, month: u32, day: u32, hour: u32, min: u32) -> Option<DateTime> {
        if !(1..=12).contains(&month)
            || day < 1
            || day > days_in_month(year, month)
            || hour > 23
            || min > 59
        {
            return None;
        }
        Some(DateTime {
            year,
            month,
            day,
            hour,
            min,
        })
    }

    /// Struct-literal dates can bypass `new`; consumers that
    /// schedule from a date must check it is a real one.
    pub fn is_valid(self) -> bool {
        DateTime::new(self.year, self.month, self.day, self.hour, self.min) == Some(self)
    }

    pub fn to_minutes(self) -> i64 {
        days_from_civil(self.year, self.month, self.day)
            .saturating_mul(1440)
            .saturating_add(i64::from(self.hour).saturating_mul(60))
            .saturating_add(i64::from(self.min))
    }

    pub fn from_minutes(minutes: i64) -> DateTime {
        let days = minutes.div_euclid(1440);
        let rem = minutes.rem_euclid(1440);
        let (year, month, day) = civil_from_days(days);
        DateTime {
            year,
            month,
            day,
            hour: (rem / 60) as u32,
            min: (rem % 60) as u32,
        }
    }

    pub fn add_minutes(self, delta: i64) -> DateTime {
        DateTime::from_minutes(self.to_minutes().saturating_add(delta))
    }

    pub fn weekday(self) -> u32 {
        weekday_of_days(days_from_civil(self.year, self.month, self.day))
    }

    fn at(self, hour: u32, min: u32) -> DateTime {
        DateTime { hour, min, ..self }
    }

    fn add_days(self, days: i64) -> DateTime {
        DateTime::from_minutes(self.to_minutes().saturating_add(days.saturating_mul(1440)))
    }
}

impl std::fmt::Display for DateTime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.min
        )
    }
}

// ------------------------------------------------------------ triggers

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trigger {
    Daily {
        hour: u32,
        min: u32,
    },
    /// Bitmask of weekdays, bit 0 = Sunday.
    Weekly {
        days: u8,
        hour: u32,
        min: u32,
    },
    /// Day-of-month, clamped to the month's last day.
    Monthly {
        day: u32,
        hour: u32,
        min: u32,
    },
    /// Every `minutes` from `anchor` (anchor itself is a run).
    Interval {
        minutes: u32,
        anchor: DateTime,
    },
    AtLogon,
    AtBoot,
}

impl Trigger {
    pub fn validate(&self) -> Result<(), SchedulerError> {
        let bad_time = |h: u32, m: u32| h > 23 || m > 59;
        match *self {
            Trigger::Daily { hour, min } if bad_time(hour, min) => Err(
                SchedulerError::InvalidTrigger("daily time out of range".into()),
            ),
            Trigger::Weekly { days, hour, min } => {
                if days == 0 || days & !0x7f != 0 {
                    Err(SchedulerError::InvalidTrigger(
                        "weekly trigger needs at least one weekday".into(),
                    ))
                } else if bad_time(hour, min) {
                    Err(SchedulerError::InvalidTrigger(
                        "weekly time out of range".into(),
                    ))
                } else {
                    Ok(())
                }
            }
            Trigger::Monthly { day, hour, min } => {
                if !(1..=31).contains(&day) {
                    Err(SchedulerError::InvalidTrigger(
                        "monthly day must be 1..=31".into(),
                    ))
                } else if bad_time(hour, min) {
                    Err(SchedulerError::InvalidTrigger(
                        "monthly time out of range".into(),
                    ))
                } else {
                    Ok(())
                }
            }
            Trigger::Interval { minutes, anchor } => {
                // Anchor must round-trip through the text
                // form (years 1..=9999), not saturate into
                // a different instant on reload.
                if !anchor.is_valid() || !(1..=9999).contains(&anchor.year) {
                    Err(SchedulerError::InvalidTrigger(
                        "interval anchor is not a real date".into(),
                    ))
                } else if minutes == 0 || minutes > 60 * 24 * 366 {
                    Err(SchedulerError::InvalidTrigger(
                        "interval must be 1 minute to 1 year".into(),
                    ))
                } else {
                    Ok(())
                }
            }
            _ => Ok(()),
        }
    }

    pub fn describe(&self) -> String {
        match *self {
            Trigger::Daily { hour, min } => format!("Daily at {hour:02}:{min:02}"),
            Trigger::Weekly { days, hour, min } => {
                const NAMES: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
                let list: Vec<&str> = (0..7)
                    .filter(|d| days & (1 << d) != 0)
                    .map(|d| NAMES[d])
                    .collect();
                format!("Weekly {} at {hour:02}:{min:02}", list.join(", "))
            }
            Trigger::Monthly { day, hour, min } => {
                format!("Monthly on day {day} at {hour:02}:{min:02}")
            }
            Trigger::Interval { minutes, anchor } => {
                format!("Every {minutes} min from {anchor}")
            }
            Trigger::AtLogon => "At logon".into(),
            Trigger::AtBoot => "At boot".into(),
        }
    }

    /// First run strictly after `after`. `None` for event
    /// triggers (logon/boot), which have no clock schedule.
    pub fn next_run(&self, after: DateTime) -> Option<DateTime> {
        // A struct-literal trigger can bypass validate()
        // (Interval{minutes:0} would divide by zero below);
        // an invalid trigger simply has no next run.
        if self.validate().is_err() || !after.is_valid() {
            return None;
        }
        match *self {
            Trigger::Daily { hour, min } => {
                let today = after.at(hour, min);
                Some(if today > after {
                    today
                } else {
                    today.add_days(1)
                })
            }
            Trigger::Weekly { days, hour, min } => {
                for offset in 0..8 {
                    let cand = after.add_days(offset).at(hour, min);
                    if cand > after && days & (1 << cand.weekday()) != 0 {
                        return Some(cand);
                    }
                }
                None // unreachable for a validated mask
            }
            Trigger::Monthly { day, hour, min } => {
                let (mut y, mut m) = (after.year, after.month);
                for _ in 0..14 {
                    let clamped = day.min(days_in_month(y, m));
                    let cand = DateTime {
                        year: y,
                        month: m,
                        day: clamped,
                        hour,
                        min,
                    };
                    if cand > after {
                        return Some(cand);
                    }
                    m += 1;
                    if m > 12 {
                        m = 1;
                        y = y.checked_add(1)?;
                    }
                }
                None
            }
            Trigger::Interval { minutes, anchor } => {
                let step = i64::from(minutes);
                if step <= 0 {
                    return None;
                }
                let diff = after.to_minutes().saturating_sub(anchor.to_minutes());
                let k = if diff < 0 {
                    0
                } else {
                    (diff / step).saturating_add(1)
                };
                Some(anchor.add_minutes(k.saturating_mul(step)))
            }
            Trigger::AtLogon | Trigger::AtBoot => None,
        }
    }

    /// Most recent scheduled run at or before `now`, if any —
    /// the basis for missed-run detection.
    pub fn previous_run(&self, now: DateTime) -> Option<DateTime> {
        // Step back from just after `now` by searching forward
        // from a bounded lookback window per trigger kind.
        let lookback_min: i64 = match *self {
            Trigger::Daily { .. } => 2 * 1440,
            Trigger::Weekly { .. } => 8 * 1440,
            Trigger::Monthly { .. } => 62 * 1440,
            Trigger::Interval { minutes, .. } => minutes as i64 + 1,
            Trigger::AtLogon | Trigger::AtBoot => return None,
        };
        if self.validate().is_err() || !now.is_valid() {
            return None;
        }
        let mut cursor = now.add_minutes(-lookback_min);
        let mut last = None;
        // Bounded search: lookback/step already bounds this,
        // but never loop unboundedly on a hostile trigger.
        for _ in 0..10_000 {
            let Some(next) = self.next_run(cursor) else {
                break;
            };
            if next > now {
                break;
            }
            last = Some(next);
            cursor = next;
        }
        last
    }
}

// ------------------------------------------------------------ tasks

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissedPolicy {
    /// A run missed while the machine was off is dropped.
    Skip,
    /// Run once as soon as possible after a missed slot.
    RunOnce,
}

impl MissedPolicy {
    pub fn slug(self) -> &'static str {
        match self {
            MissedPolicy::Skip => "skip",
            MissedPolicy::RunOnce => "run-once",
        }
    }
    pub fn from_slug(s: &str) -> Option<MissedPolicy> {
        match s {
            "skip" => Some(MissedPolicy::Skip),
            "run-once" => Some(MissedPolicy::RunOnce),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Task {
    pub id: String,
    pub name: String,
    /// Bare program name or absolute path; never a shell string.
    pub program: String,
    pub args: Vec<String>,
    pub trigger: Trigger,
    pub enabled: bool,
    pub missed: MissedPolicy,
    pub last_run: Option<DateTime>,
    pub last_result: Option<i32>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum SchedulerError {
    InvalidId(String),
    InvalidName,
    InvalidProgram(String),
    TooManyArgs,
    ArgTooLong,
    InvalidTrigger(String),
    DuplicateId(String),
    NotFound(String),
    Full,
}

impl std::fmt::Display for SchedulerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SchedulerError::InvalidId(id) => {
                write!(f, "invalid task id: {id:?}", id = bounded_render(&id, 32))
            }
            SchedulerError::InvalidName => write!(f, "task name must be 1..=80 visible chars"),
            SchedulerError::InvalidProgram(p) => {
                write!(f, "invalid program: {p:?}", p = bounded_render(&p, 32))
            }
            SchedulerError::TooManyArgs => write!(f, "at most {MAX_ARGS} arguments"),
            SchedulerError::ArgTooLong => write!(f, "argument over {MAX_ARG_LEN} bytes"),
            SchedulerError::InvalidTrigger(why) => write!(f, "invalid trigger: {why}"),
            SchedulerError::DuplicateId(id) => write!(
                f,
                "task id already exists: {id:?}",
                id = bounded_render(&id, 32)
            ),
            SchedulerError::NotFound(id) => {
                write!(f, "no task with id {id:?}", id = bounded_render(&id, 32))
            }
            SchedulerError::Full => write!(
                f,
                "scheduler full (at most {MAX_TASKS} tasks within the text budget)"
            ),
        }
    }
}
impl std::error::Error for SchedulerError {}

pub fn valid_task_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !id.starts_with('-')
        && !id.ends_with('-')
}

/// Program must be a bare name or absolute path with no
/// shell metacharacters or whitespace — argv is passed
/// directly. Identity is refused, never sanitized: an
/// invisible/confusable spelling is a different program
/// and does not validate as its visible twin. Components
/// are alphanumeric plus `-._+`; `.`/`..`/empty
/// components, a trailing slash, and a leading dash in
/// the basename all refuse, so `/`, `/.`, and `/usr/bin/`
/// are not programs.
pub fn valid_program(program: &str) -> bool {
    // Length judged before any scan.
    if program.is_empty() || program.len() > MAX_PROGRAM_BYTES {
        return false;
    }
    if program.starts_with("//") || program.ends_with('/') {
        return false;
    }
    // Bare name or absolute path only: a relative path
    // (`./evil`, `bin/evil`) resolves against whatever cwd
    // the integrator happens to have.
    let body = match program.strip_prefix('/') {
        Some(rest) => rest,
        None => {
            if program.contains('/') {
                return false;
            }
            program
        }
    };
    if body.is_empty() {
        return false;
    }
    let mut components = body.split('/').peekable();
    while let Some(component) = components.next() {
        if component.is_empty() || component == "." || component == ".." {
            return false;
        }
        if !component.chars().all(|c| {
            (c.is_alphanumeric() && !is_invisible_char(c)) || matches!(c, '-' | '.' | '_' | '+')
        }) {
            return false;
        }
        if components.peek().is_none() {
            // Basename: visible alphanumeric material, and
            // never a leading dash (reads as an option to
            // anything that re-parses argv).
            if component.starts_with('-')
                || !component
                    .chars()
                    .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
            {
                return false;
            }
        }
    }
    true
}

impl Task {
    pub fn validate(&self) -> Result<(), SchedulerError> {
        // Every field is length-judged before it is scanned
        // or cloned into an error: a flood identity is
        // refused in O(1) and never echoed whole.
        if !valid_task_id(&self.id) {
            return Err(SchedulerError::InvalidId(bounded_render(&self.id, 32)));
        }
        // Name identity: 1..=80 visible chars with at
        // least one visible alphanumeric. Invisible-only,
        // punctuation-only, control, and non-space
        // whitespace spellings refuse; they are never
        // sanitized into a different valid name.
        if self.name.len() > MAX_NAME_BYTES
            || self.name.chars().count() > 80
            || !self
                .name
                .chars()
                .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
            || self
                .name
                .chars()
                .any(|c| c.is_control() || is_invisible_char(c) || (c.is_whitespace() && c != ' '))
        {
            return Err(SchedulerError::InvalidName);
        }
        if !valid_program(&self.program) {
            return Err(SchedulerError::InvalidProgram(bounded_render(
                &self.program,
                32,
            )));
        }
        if self.args.len() > MAX_ARGS {
            return Err(SchedulerError::TooManyArgs);
        }
        // Executor argv judged element by element: length
        // first, then control/invisible material. Shell
        // metacharacters stay legal argv (never a shell
        // string); credential-shaped args stay legal too
        // and are redacted at render/Debug, not refused.
        if self.args.iter().any(|a| {
            a.len() > MAX_ARG_LEN || a.chars().any(|c| c.is_control() || is_invisible_char(c))
        }) {
            return Err(SchedulerError::ArgTooLong);
        }
        // A recorded run must be a real, serializer-
        // representable instant; an impossible or
        // saturating last_run would suppress due slots or
        // round-trip as a different time.
        if let Some(last_run) = self.last_run {
            if !last_run.is_valid() || !(1..=9999).contains(&last_run.year) {
                return Err(SchedulerError::InvalidTrigger(
                    "last run is not a real date".into(),
                ));
            }
        }
        self.trigger.validate()
    }

    pub fn next_run(&self, after: DateTime) -> Option<DateTime> {
        if self.enabled {
            self.trigger.next_run(after)
        } else {
            None
        }
    }
}

/// Why a task is due at `now`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DueReason {
    /// A scheduled slot passed since the last recorded run and
    /// the policy is to catch up once.
    MissedSlot { slot: DateTime },
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Scheduler {
    pub tasks: Vec<Task>,
    /// Master switch; off = nothing is due.
    pub enabled: bool,
}

/// Serialized size of one task, judged from lengths
/// first: a forged task over any field cap counts as
/// over budget without walking it, and in-cap fields are
/// measured at their exact escaped length plus line
/// overhead, so the aggregate budget neither under- nor
/// over-counts a legitimate scheduler.
fn task_text_bytes(task: &Task) -> usize {
    if task.id.len() > 64
        || task.name.len() > MAX_NAME_BYTES
        || task.program.len() > MAX_PROGRAM_BYTES
        || task.args.len() > MAX_ARGS
        || task.args.iter().any(|a| a.len() > MAX_ARG_LEN)
    {
        return MAX_TEXT_BYTES + 1;
    }
    fn esc_len(text: &str) -> usize {
        text.chars()
            .map(|c| {
                if c == '%'
                    || c == '='
                    || c.is_whitespace()
                    || c.is_control()
                    || is_invisible_char(c)
                {
                    c.len_utf8() * 3
                } else {
                    c.len_utf8()
                }
            })
            .sum()
    }
    // One line per field present, each repeating
    // `task.<id>.` plus a field name, `=`, and newline.
    let lines = 5
        + task.args.len()
        + usize::from(task.last_run.is_some())
        + usize::from(task.last_result.is_some());
    let mut total = lines
        .saturating_mul(task.id.len().saturating_add(24))
        .saturating_add(esc_len(&task.name))
        .saturating_add(esc_len(&task.program))
        .saturating_add(128);
    for arg in &task.args {
        total = total.saturating_add(esc_len(arg));
    }
    total
}

impl Scheduler {
    pub fn add(&mut self, task: Task) -> Result<(), SchedulerError> {
        task.validate()?;
        // Capacity judged before the duplicate scan, so a
        // forged over-cap list is refused without walking
        // it; the aggregate text budget is judged the same
        // way, so `to_text` of an added scheduler always
        // fits `MAX_TEXT_BYTES` and reparses whole.
        if self.tasks.len() >= MAX_TASKS {
            return Err(SchedulerError::Full);
        }
        if self.tasks.iter().any(|t| t.id == task.id) {
            return Err(SchedulerError::DuplicateId(task.id.clone()));
        }
        let mut total = 32usize.saturating_add(task_text_bytes(&task));
        for existing in &self.tasks {
            total = total.saturating_add(task_text_bytes(existing));
            if total > MAX_TEXT_BYTES {
                return Err(SchedulerError::Full);
            }
        }
        if total > MAX_TEXT_BYTES {
            return Err(SchedulerError::Full);
        }
        self.tasks.push(task);
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Result<Task, SchedulerError> {
        // Identity judged before any scan or clone: a
        // flood id is refused by length, never echoed.
        if !valid_task_id(id) {
            return Err(SchedulerError::NotFound(bounded_render(id, 32)));
        }
        match self.tasks.iter().position(|t| t.id == id) {
            Some(i) => {
                let removed = self.tasks.remove(i);
                // Consume forged duplicate twins too (proof23):
                // the enabled twin must not resurrect as due.
                self.tasks.retain(|t| t.id != id);
                Ok(removed)
            }
            None => Err(SchedulerError::NotFound(bounded_render(id, 32))),
        }
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<(), SchedulerError> {
        if !valid_task_id(id) {
            return Err(SchedulerError::NotFound(bounded_render(id, 32)));
        }
        // All copies (proof23): a forged twin must not keep
        // the old enabled state.
        let mut found = false;
        for t in self.tasks.iter_mut().filter(|t| t.id == id) {
            t.enabled = enabled;
            found = true;
        }
        if found {
            Ok(())
        } else {
            Err(SchedulerError::NotFound(bounded_render(id, 32)))
        }
    }

    /// Record a completed run (integrator reports the result).
    pub fn record_run(
        &mut self,
        id: &str,
        when: DateTime,
        result: i32,
    ) -> Result<(), SchedulerError> {
        // An impossible time is not a run (proof20): it
        // suppressed due slots lexicographically and
        // round-tripped as a different real time.
        if !valid_task_id(id) {
            return Err(SchedulerError::NotFound(bounded_render(id, 32)));
        }
        if !when.is_valid() || !(1..=9999).contains(&when.year) {
            return Err(SchedulerError::InvalidTrigger(format!(
                "invalid run time {when:?}"
            )));
        }
        let mut found = false;
        for t in self.tasks.iter_mut().filter(|t| t.id == id) {
            t.last_run = Some(when);
            t.last_result = Some(result);
            found = true;
        }
        if found {
            Ok(())
        } else {
            Err(SchedulerError::NotFound(bounded_render(id, 32)))
        }
    }

    /// Tasks whose most recent slot is after their last recorded
    /// run and whose policy catches up. `Skip` tasks are never
    /// due this way — their next slot is in the future by
    /// construction. Event triggers are due via
    /// [`Self::event_tasks`] instead.
    pub fn due_tasks(&self, now: DateTime) -> Vec<(&Task, DueReason)> {
        if !self.enabled {
            return Vec::new();
        }
        // Forged task lists bypass add(): invalid tasks are
        // never due, and a duplicate id's later copy cannot
        // shadow the first (e.g. re-enable a disabled task).
        // Hash set (chief1111): forged task lists bypass
        // the add() cap, so the Vec scan was quadratic.
        // Insert timing unchanged: an invalid first copy
        // still claims the id.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        self.tasks
            .iter()
            .filter(|t| {
                let first = seen.insert(t.id.as_str());
                first && t.validate().is_ok()
            })
            .filter(|t| t.enabled && t.missed == MissedPolicy::RunOnce)
            .filter_map(|t| {
                let slot = t.trigger.previous_run(now)?;
                // A future last_run is poison, not proof of a
                // run: it must not suppress due slots forever.
                let already_ran = t
                    .last_run
                    .map(|lr| lr.is_valid() && lr >= slot && lr <= now)
                    .unwrap_or(false);
                if already_ran {
                    None
                } else {
                    Some((t, DueReason::MissedSlot { slot }))
                }
            })
            // Aggregate budget: a forged list cannot make
            // the due plan larger than a legitimate one.
            .take(MAX_TASKS)
            .collect()
    }

    pub fn event_tasks(&self, trigger: Trigger) -> Vec<&Task> {
        if !self.enabled {
            return Vec::new();
        }
        // Hash set (chief1111): forged task lists bypass
        // the add() cap, so the Vec scan was quadratic.
        // Insert timing unchanged: an invalid first copy
        // still claims the id.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        self.tasks
            .iter()
            .filter(|t| {
                let first = seen.insert(t.id.as_str());
                first && t.validate().is_ok()
            })
            .filter(|t| t.enabled && t.trigger == trigger)
            .take(MAX_TASKS)
            .collect()
    }

    /// Soonest upcoming run across enabled clock tasks.
    pub fn next_upcoming(&self, after: DateTime) -> Option<(&Task, DateTime)> {
        if !self.enabled {
            return None;
        }
        // Hash set (chief1111): forged task lists bypass
        // the add() cap, so the Vec scan was quadratic.
        // Insert timing unchanged: an invalid first copy
        // still claims the id.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        self.tasks
            .iter()
            .filter(|t| {
                let first = seen.insert(t.id.as_str());
                first && t.validate().is_ok()
            })
            .filter_map(|t| t.next_run(after).map(|when| (t, when)))
            .min_by_key(|(_, when)| when.to_minutes())
    }

    // -------------------------------------------------- text form

    pub fn to_text(&self) -> String {
        let mut lines = vec![format!("scheduler.enabled={}", self.enabled)];
        // Forged lists must not inject lines or duplicate
        // ids into the file: write only valid tasks, first
        // copy of an id wins, capped like add(). The
        // aggregate text budget also caps the output: a
        // forged list of maximum-size tasks stops before
        // `MAX_TEXT_BYTES` with an honest truncation
        // marker the parser counts as dropped, never a
        // mid-line cut that reparses as different tasks.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut budget = MAX_TEXT_BYTES.saturating_sub(64);
        let mut written = 0usize;
        let mut omitted = 0usize;
        for t in self.tasks.iter().filter(|t| {
            let first = seen.insert(t.id.as_str());
            first && t.validate().is_ok()
        }) {
            if written >= MAX_TASKS || task_text_bytes(t) > budget {
                omitted += 1;
                continue;
            }
            budget -= task_text_bytes(t);
            written += 1;
            lines.push(format!("task.{}.name={}", t.id, esc(&t.name)));
            lines.push(format!("task.{}.program={}", t.id, esc(&t.program)));
            for (i, a) in t.args.iter().enumerate() {
                lines.push(format!("task.{}.arg{i}={}", t.id, esc(a)));
            }
            lines.push(format!(
                "task.{}.trigger={}",
                t.id,
                trigger_to_text(t.trigger)
            ));
            lines.push(format!("task.{}.enabled={}", t.id, t.enabled));
            lines.push(format!("task.{}.missed={}", t.id, t.missed.slug()));
            if let Some(lr) = t.last_run {
                lines.push(format!("task.{}.last_run={}", t.id, lr.to_minutes()));
            }
            if let Some(rc) = t.last_result {
                lines.push(format!("task.{}.last_result={rc}", t.id));
            }
        }
        if omitted > 0 {
            lines.push(format!("# scheduler.truncated={omitted}"));
        }
        lines.join("\n")
    }

    /// Bounded parse; corrupt/invalid tasks are dropped and
    /// counted, never half-applied. Oversize text sets
    /// `oversize` (and counts as dropped) instead of silently
    /// yielding an empty, enabled scheduler.
    pub fn from_text(text: &str) -> ParsedScheduler {
        // Master switch defaults OFF when absent (proof18):
        // to_text always writes it, so a missing line is a
        // deleted/corrupt field, not consent to run tasks.
        let mut sched = Scheduler {
            tasks: Vec::new(),
            enabled: false,
        };
        let mut dropped = 0usize;
        if text.len() > MAX_TEXT_BYTES {
            return ParsedScheduler {
                scheduler: sched,
                dropped: 1,
                oversize: true,
            };
        }
        // Group fields by task id, preserving first-seen order.
        let mut master_values: Vec<Option<bool>> = Vec::new();
        // Folded restrictive directives (see
        // `folded_restrictive_directive`): a folded key
        // spelling can only restrict, never grant.
        let mut folded_master_off = false;
        let mut folded_off: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut folded_skip: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut folded_drop: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut order: Vec<String> = Vec::new();
        // Indexed grouping: the order scan per line and the
        // per-task field rescan were fields x tasks within
        // the parse budget. First-seen id order, first field
        // per name, and dropped counts are unchanged.
        let mut order_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut fields: Vec<(String, String, String)> = Vec::new();
        let mut field_count = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('#') {
                // The serializer's truncation marker is a
                // counted omission, not a silent comment.
                if line.starts_with("# scheduler.truncated=") {
                    dropped += 1;
                }
                continue;
            }
            match folded_restrictive_directive(line) {
                Some(RestrictiveDirective::MasterOff) => folded_master_off = true,
                Some(RestrictiveDirective::TaskOff(id)) => {
                    folded_off.insert(id);
                }
                Some(RestrictiveDirective::TaskSkip(id)) => {
                    folded_skip.insert(id);
                }
                Some(RestrictiveDirective::TaskDrop(id)) => {
                    folded_drop.insert(id);
                }
                None => {}
            }
            let Some((key, value)) = line.split_once('=') else {
                dropped += 1;
                continue;
            };
            if key == "scheduler.enabled" {
                // Duplicates resolve most-restrictive in
                // both orders, and a wrong-typed occurrence
                // fails closed: the master switch is on
                // only when every occurrence is exactly
                // `true`. Garbage is counted, never guessed.
                if !master_values.is_empty() {
                    dropped += 1;
                }
                match parse_bool(value.trim()) {
                    Some(b) => master_values.push(Some(b)),
                    None => {
                        dropped += 1;
                        master_values.push(None);
                    }
                }
                continue;
            }
            let Some(rest) = key.strip_prefix("task.") else {
                dropped += 1;
                continue;
            };
            let Some((id, field)) = rest.split_once('.') else {
                dropped += 1;
                continue;
            };
            // Parse budget: grouping is per-id scans, so cap
            // distinct ids and total fields well above any
            // legitimate file (256 tasks x 39 fields) instead
            // of letting 128 KiB of tiny lines go quadratic.
            if field_count >= 16_384 {
                dropped += 1;
                continue;
            }
            if !order_seen.contains(id) {
                if order.len() >= MAX_TASKS * 2 {
                    dropped += 1;
                    continue;
                }
                order_seen.insert(id.to_string());
                order.push(id.to_string());
            }
            field_count += 1;
            fields.push((id.to_string(), field.to_string(), unesc(value)));
        }
        let mut by_id: std::collections::HashMap<String, Vec<(String, String)>> =
            std::collections::HashMap::new();
        for (id, field, value) in fields {
            by_id.entry(id).or_default().push((field, value));
        }
        for id in order {
            let task_fields: &[(String, String)] =
                by_id.get(&id).map(|v| v.as_slice()).unwrap_or(&[]);
            let get = |field: &str| {
                task_fields
                    .iter()
                    .find(|(f, _)| f == field)
                    .map(|(_, v)| v.clone())
            };
            let get_all = |field: &str| -> Vec<String> {
                task_fields
                    .iter()
                    .filter(|(f, _)| f == field)
                    .map(|(_, v)| v.clone())
                    .collect()
            };
            // Unknown or duplicated fields for this task are
            // corrupt lines, counted rather than ignored.
            let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
            let mut bad_arg_field = false;
            for (f, _) in task_fields {
                let known = matches!(
                    f.as_str(),
                    "name"
                        | "program"
                        | "trigger"
                        | "enabled"
                        | "missed"
                        | "last_run"
                        | "last_result"
                ) || f.strip_prefix("arg").is_some_and(|n| {
                    // Canonical arg{n} only (proof18):
                    // arg01/arg+1 were "known" but never
                    // assembled, silently changing argv.
                    n.parse::<usize>()
                        .is_ok_and(|v| v < MAX_ARGS && n == v.to_string())
                });
                if !known || seen.contains(f.as_str()) {
                    dropped += 1;
                }
                // Arg-shaped but non-canonical: the argv in
                // the file is not the argv we would run, so
                // the whole task drops (proof18).
                if f.starts_with("arg") && !known {
                    bad_arg_field = true;
                }
                seen.insert(f.as_str());
            }
            // Args must be contiguous arg0..argN; a gap means
            // the argv in the file is not the argv recorded.
            let mut args = Vec::new();
            let mut arg_gap = false;
            for i in 0..MAX_ARGS {
                match get(&format!("arg{i}")) {
                    Some(a) => {
                        if arg_gap {
                            break;
                        }
                        args.push(a);
                    }
                    None => arg_gap = true,
                }
            }
            let has_orphan_arg = (args.len()..MAX_ARGS).any(|i| get(&format!("arg{i}")).is_some());
            let task = (|| {
                if has_orphan_arg || bad_arg_field {
                    return None;
                }
                Some(Task {
                    id: id.clone(),
                    name: get("name")?,
                    program: get("program")?,
                    args,
                    trigger: trigger_from_text(&get("trigger")?)?,
                    // Present-but-garbage enabled/missed/
                    // last_run/last_result drops the task
                    // (counted) instead of guessing a default
                    // that could enable or misreport it.
                    // Missing enabled drops the task
                    // (proof18): deleting the line must not
                    // re-enable a disabled task.
                    // Duplicates most-restrictive both
                    // orders: enabled only when every
                    // occurrence is exactly `true`, missed
                    // `skip` if any occurrence says so, and
                    // a wrong-typed occurrence of either
                    // drops the task fail-closed.
                    enabled: {
                        let values = get_all("enabled");
                        if values.is_empty() {
                            return None;
                        }
                        let mut all_true = true;
                        for v in &values {
                            match parse_bool(v) {
                                Some(true) => {}
                                Some(false) => all_true = false,
                                None => return None,
                            }
                        }
                        all_true
                    },
                    missed: {
                        let values = get_all("missed");
                        let mut policy = if values.is_empty() {
                            MissedPolicy::Skip
                        } else {
                            MissedPolicy::RunOnce
                        };
                        for v in &values {
                            match MissedPolicy::from_slug(v) {
                                Some(MissedPolicy::Skip) => policy = MissedPolicy::Skip,
                                Some(MissedPolicy::RunOnce) => {}
                                None => return None,
                            }
                        }
                        policy
                    },
                    last_run: match get("last_run") {
                        Some(v) => Some(minutes_to_datetime(parse_canonical_i64(&v)?)?),
                        None => None,
                    },
                    last_result: match get("last_result") {
                        Some(v) => Some(parse_canonical_i32(&v)?),
                        None => None,
                    },
                })
            })();
            match task {
                Some(t) => {
                    if sched.add(t).is_err() {
                        dropped += 1;
                    }
                }
                None => dropped += 1,
            }
        }
        sched.enabled = !master_values.is_empty()
            && master_values.iter().all(|v| *v == Some(true))
            && !folded_master_off;
        // Folded directives restrict only: disable, skip,
        // or drop the named task; they never create or
        // enable one. Drop wins over off/skip.
        for task in sched.tasks.iter_mut() {
            if folded_off.contains(&task.id) {
                task.enabled = false;
            }
            if folded_skip.contains(&task.id) {
                task.missed = MissedPolicy::Skip;
            }
        }
        if !folded_drop.is_empty() {
            let before = sched.tasks.len();
            sched.tasks.retain(|t| !folded_drop.contains(&t.id));
            dropped += before - sched.tasks.len();
        }
        ParsedScheduler {
            scheduler: sched,
            dropped,
            oversize: false,
        }
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    foundation::text::parse_bool(s)
}

/// Canonical decimal only: `+7`, `007`, and ` 7` are not
/// spellings the serializer writes and do not parse as
/// the same field on reload.
fn parse_canonical_i64(s: &str) -> Option<i64> {
    let value = s.parse::<i64>().ok()?;
    (s == value.to_string()).then_some(value)
}

fn parse_canonical_i32(s: &str) -> Option<i32> {
    let value = s.parse::<i32>().ok()?;
    (s == value.to_string()).then_some(value)
}

/// A restrictive directive spelled with a folded key:
/// case, fullwidth, percent/entity/backslash encoding,
/// invisible joiners, separator variants (`/`, `_`, `-`,
/// space, `:` for `=`), and folded values (`FALSE`,
/// `no`, `0`, fullwidth) all judge alike. Folded keys
/// restrict-never-grant: a folded `true`/`run-once` is
/// ignored (and counted as an unknown line by the
/// caller), a folded `false`/`skip` restricts, and a
/// wrong-typed folded value fails closed.
enum RestrictiveDirective {
    MasterOff,
    TaskOff(String),
    TaskSkip(String),
    TaskDrop(String),
}

fn folded_restrictive_directive(line: &str) -> Option<RestrictiveDirective> {
    // Judged on the normalized copy, bounded like every
    // other judgement; the raw line is never rewritten
    // into a granting key.
    let judged = judgement_copy(line);
    let judged: String = judged.chars().filter(|c| *c != JOINER_SENTINEL).collect();
    let judged = judged.trim();
    // Split key from value at the first assignment
    // separator run (`=`, `:`, or whitespace).
    let sep_at = judged.find(|c: char| c == '=' || c == ':' || c.is_whitespace())?;
    let (key, rest) = judged.split_at(sep_at);
    let value = rest.trim_start_matches(|c: char| {
        c == '=' || c == ':' || c.is_whitespace() || matches!(c, '"' | '\'' | '[' | ']')
    });
    let value = value
        .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ']' | ';' | ','))
        .next()
        .unwrap_or("");
    let bool_value = match value {
        "true" | "yes" | "on" | "1" | "enabled" => Some(true),
        "false" | "no" | "off" | "0" | "disabled" => Some(false),
        _ => None,
    };
    // Master switch, any separator spelling.
    let key_dotted: String = key
        .chars()
        .map(|c| if matches!(c, '/' | '_' | '-') { '.' } else { c })
        .collect();
    if key_dotted == "scheduler.enabled" {
        return match bool_value {
            Some(true) => None,
            _ => Some(RestrictiveDirective::MasterOff),
        };
    }
    // Task field: `task<sep><id><sep>enabled|missed`. The
    // id keeps its own dashes; only the field suffix and
    // the `task` prefix separators fold.
    let after_task = key
        .strip_prefix("task")
        .and_then(|rest| rest.strip_prefix(['.', '/', '_', '-']))?;
    for field in ["enabled", "missed"] {
        for sep in ['.', '/', '_', '-'] {
            let suffix = format!("{sep}{field}");
            if let Some(id) = after_task.strip_suffix(&suffix) {
                if id.is_empty() || id.len() > 64 {
                    return None;
                }
                let id = id.to_string();
                return match field {
                    "enabled" => match bool_value {
                        Some(true) => None,
                        Some(false) => Some(RestrictiveDirective::TaskOff(id)),
                        None => Some(RestrictiveDirective::TaskDrop(id)),
                    },
                    _ => match value {
                        "skip" => Some(RestrictiveDirective::TaskSkip(id)),
                        "run-once" | "runonce" | "run_once" => None,
                        _ => Some(RestrictiveDirective::TaskDrop(id)),
                    },
                };
            }
        }
    }
    None
}

/// Minutes-since-epoch must land in a sane civil range
/// (years 1..=9999) so it round-trips through `to_minutes`
/// instead of saturating into a different instant.
fn minutes_to_datetime(minutes: i64) -> Option<DateTime> {
    const MIN_MINUTES: i64 = -719_162 * 1440; // 0001-01-01
    const MAX_MINUTES: i64 = 2_932_897 * 1440; // 10000-01-01
    if !(MIN_MINUTES..MAX_MINUTES).contains(&minutes) {
        return None;
    }
    Some(DateTime::from_minutes(minutes))
}

#[derive(Clone, PartialEq, Eq)]
pub struct ParsedScheduler {
    pub scheduler: Scheduler,
    pub dropped: usize,
    /// Text exceeded `MAX_TEXT_BYTES` and was refused whole.
    pub oversize: bool,
}

fn trigger_to_text(t: Trigger) -> String {
    match t {
        Trigger::Daily { hour, min } => format!("daily:{hour:02}:{min:02}"),
        Trigger::Weekly { days, hour, min } => format!("weekly:{days}:{hour:02}:{min:02}"),
        Trigger::Monthly { day, hour, min } => format!("monthly:{day}:{hour:02}:{min:02}"),
        Trigger::Interval { minutes, anchor } => {
            format!("interval:{minutes}:{}", anchor.to_minutes())
        }
        Trigger::AtLogon => "logon".into(),
        Trigger::AtBoot => "boot".into(),
    }
}

fn trigger_from_text(s: &str) -> Option<Trigger> {
    let parts: Vec<&str> = s.split(':').collect();
    // Canonical numbers: plain decimal, or the serializer's
    // two-digit hour/minute. `+9`, `009`, and spaced
    // spellings are not the recorded trigger.
    let num = |i: usize| {
        let token = parts.get(i)?;
        let value = token.parse::<u32>().ok()?;
        let canonical = *token == value.to_string()
            || (token.len() == 2 && token.starts_with('0') && value < 10);
        canonical.then_some(value)
    };
    // Exact arity: trailing fields are not our format and
    // must not be silently ignored (`logon:evil`).
    let t = match (parts.first().copied()?, parts.len()) {
        ("daily", 3) => Trigger::Daily {
            hour: num(1)?,
            min: num(2)?,
        },
        ("weekly", 4) => Trigger::Weekly {
            days: u8::try_from(num(1)?).ok()?,
            hour: num(2)?,
            min: num(3)?,
        },
        ("monthly", 4) => Trigger::Monthly {
            day: num(1)?,
            hour: num(2)?,
            min: num(3)?,
        },
        ("interval", 3) => Trigger::Interval {
            minutes: num(1)?,
            anchor: minutes_to_datetime(parse_canonical_i64(parts.get(2)?)?)?,
        },
        ("logon", 1) => Trigger::AtLogon,
        ("boot", 1) => Trigger::AtBoot,
        _ => return None,
    };
    t.validate().ok()?;
    Some(t)
}

/// Serializer escape: `%`, `=`, and every whitespace /
/// control / invisible character percent-encodes its
/// UTF-8 bytes, so no value can inject a line, split a
/// field, or mutate under the parser's line trim
/// (trailing-space and trailing-NBSP argv included).
/// Everything else, benign Unicode included, stays exact.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '%' || c == '=' || c.is_whitespace() || c.is_control() || is_invisible_char(c) {
            let mut buf = [0u8; 4];
            for byte in c.encode_utf8(&mut buf).as_bytes() {
                out.push_str(&format!("%{byte:02X}"));
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Single-pass percent decode. Invalid escapes stay
/// literal, and a decode that is not valid UTF-8 keeps
/// the original text, so a hostile value is never
/// lossy-mutated into a different valid one. Decoding
/// once means a literal `%0A` argv (escaped `%250A`)
/// round-trips as itself, never as a newline.
fn unesc(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_hexdigit()
            && bytes[i + 2].is_ascii_hexdigit()
        {
            if let Ok(byte) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(byte);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Page preferences + the task list, rendered as Scheduler rows.
#[derive(Clone, PartialEq, Eq)]
pub struct SchedulerSettings {
    pub scheduler: Scheduler,
}

impl Default for SchedulerSettings {
    fn default() -> Self {
        SchedulerSettings {
            scheduler: Scheduler {
                tasks: Vec::new(),
                enabled: true,
            },
        }
    }
}

impl SchedulerSettings {
    pub fn to_text(&self) -> String {
        self.scheduler.to_text()
    }
    /// Counted parse for the backend boundary: oversize is
    /// an error, corrupt lines/tasks are counted.
    pub fn from_text_counted(text: &str) -> Result<(SchedulerSettings, usize), String> {
        let parsed = Scheduler::from_text(text);
        if parsed.oversize {
            return Err(format!(
                "scheduler settings text is {} bytes (max {MAX_TEXT_BYTES})",
                text.len()
            ));
        }
        Ok((
            SchedulerSettings {
                scheduler: parsed.scheduler,
            },
            parsed.dropped,
        ))
    }

    /// Lossy convenience parse; backend uses counted.
    pub fn from_text(text: &str) -> SchedulerSettings {
        SchedulerSettings {
            scheduler: Scheduler::from_text(text).scheduler,
        }
    }
}

// ------------------------------------------------------------ bounded Debug

/// Debug is an audit sink: every text field renders
/// bounded and credential-redacted, judged over the
/// joined name/program/argv so a marker split across
/// fields or argv elements (`--token` + value, `pass` +
/// `word=...`) still redacts. Benign tasks stay readable.
impl std::fmt::Debug for Task {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut joined = String::new();
        for part in std::iter::once(&self.name)
            .chain(std::iter::once(&self.program))
            .chain(self.args.iter())
        {
            if joined.len() >= MAX_JUDGED_BYTES {
                break;
            }
            if !joined.is_empty() {
                joined.push(' ');
            }
            let take = (MAX_JUDGED_BYTES - joined.len()).min(part.len());
            let mut end = take;
            while end > 0 && !part.is_char_boundary(end) {
                end -= 1;
            }
            joined.push_str(&part[..end]);
        }
        let credential = text_has_credential(&joined);
        let render = |text: &str, max: usize| {
            if credential {
                "[redacted]".to_string()
            } else {
                bounded_render(text, max)
            }
        };
        let args: Vec<String> = if credential {
            vec![format!("[redacted; {} args]", self.args.len())]
        } else {
            let mut shown: Vec<String> = self
                .args
                .iter()
                .take(8)
                .map(|a| bounded_render(a, 48))
                .collect();
            if self.args.len() > 8 {
                shown.push(format!("...({} total)", self.args.len()));
            }
            shown
        };
        f.debug_struct("Task")
            .field("id", &bounded_render(&self.id, 32))
            .field("name", &render(&self.name, 48))
            .field("program", &render(&self.program, 64))
            .field("args", &args)
            .field("trigger", &self.trigger)
            .field("enabled", &self.enabled)
            .field("missed", &self.missed)
            .field("last_run", &self.last_run)
            .field("last_result", &self.last_result)
            .finish()
    }
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut shown: Vec<String> = self
            .tasks
            .iter()
            .take(8)
            .map(|t| format!("{t:?}"))
            .collect();
        if self.tasks.len() > 8 {
            shown.push(format!("...({} total)", self.tasks.len()));
        }
        f.debug_struct("Scheduler")
            .field("tasks", &shown)
            .field("enabled", &self.enabled)
            .finish()
    }
}

impl std::fmt::Debug for SchedulerSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SchedulerSettings")
            .field("scheduler", &self.scheduler)
            .finish()
    }
}

impl std::fmt::Debug for ParsedScheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedScheduler")
            .field("scheduler", &self.scheduler)
            .field("dropped", &self.dropped)
            .field("oversize", &self.oversize)
            .finish()
    }
}

impl std::fmt::Debug for SchedulerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Same bounded, redacted judgement as Display: a
        // forged error payload cannot flood or leak.
        write!(f, "{self}")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn proof8_duplicate_enabled_line_cannot_reenable() {
        let text = "scheduler.enabled=false\nscheduler.enabled=true\n";
        let parsed = Scheduler::from_text(text);
        assert!(!parsed.scheduler.enabled);
        assert!(parsed.dropped >= 1);
    }

    #[test]
    fn proof8_trigger_extra_fields_refused() {
        for bad in [
            "daily:9:00:extra",
            "logon:evil",
            "weekly:2:9:00:9",
            "interval:60:0:1",
        ] {
            assert_eq!(trigger_from_text(bad), None, "{bad}");
        }
        assert!(trigger_from_text("daily:9:00").is_some());
    }

    #[test]
    fn proof8_forged_tasks_never_due_and_duplicates_shadow_nothing() {
        let now = dt(2026, 12, 18, 10, 0);
        let mut bad = task(
            "bad",
            Trigger::Daily { hour: 9, min: 0 },
            MissedPolicy::RunOnce,
        );
        bad.program = "evil;rm".into();
        let mut disabled = task("dup", Trigger::AtLogon, MissedPolicy::RunOnce);
        disabled.enabled = false;
        let shadow = task("dup", Trigger::AtLogon, MissedPolicy::RunOnce);
        let sched = Scheduler {
            tasks: vec![bad, disabled, shadow],
            enabled: true,
        };
        assert!(sched.due_tasks(now).is_empty());
        assert!(sched.event_tasks(Trigger::AtLogon).is_empty());
        assert!(sched.next_upcoming(now).is_none());
    }

    #[test]
    fn proof8_future_last_run_does_not_suppress_due() {
        let now = dt(2026, 12, 18, 10, 0);
        let mut t = task(
            "job",
            Trigger::Daily { hour: 9, min: 0 },
            MissedPolicy::RunOnce,
        );
        t.last_run = Some(dt(2030, 1, 1, 0, 0));
        let sched = Scheduler {
            tasks: vec![t],
            enabled: true,
        };
        assert_eq!(sched.due_tasks(now).len(), 1);
    }

    #[test]
    fn proof8_invalid_anchor_and_invalid_after_have_no_next_run() {
        let anchor = DateTime {
            year: 2026,
            month: 13,
            day: 40,
            hour: 99,
            min: 99,
        };
        let iv = Trigger::Interval {
            minutes: 60,
            anchor,
        };
        assert!(iv.validate().is_err());
        assert_eq!(iv.next_run(dt(2026, 12, 18, 10, 0)), None);
        let bad_after = DateTime {
            year: 2026,
            month: 2,
            day: 30,
            hour: 0,
            min: 0,
        };
        assert_eq!(Trigger::Daily { hour: 9, min: 0 }.next_run(bad_after), None);
        assert_eq!(
            Trigger::Daily { hour: 9, min: 0 }.previous_run(bad_after),
            None
        );
    }

    #[test]
    fn proof8_to_text_forged_task_cannot_inject() {
        let mut evil = task("ok", Trigger::AtLogon, MissedPolicy::Skip);
        evil.id = "x.name=pwned\ntask.y".into();
        let good = task("good", Trigger::AtLogon, MissedPolicy::Skip);
        let dup = task(
            "good",
            Trigger::Daily { hour: 1, min: 0 },
            MissedPolicy::Skip,
        );
        let sched = Scheduler {
            tasks: vec![evil, good, dup],
            enabled: true,
        };
        let parsed = Scheduler::from_text(&sched.to_text());
        assert_eq!(parsed.scheduler.tasks.len(), 1);
        assert_eq!(parsed.scheduler.tasks[0].id, "good");
        assert_eq!(parsed.scheduler.tasks[0].trigger, Trigger::AtLogon);
    }

    #[test]
    fn proof8_program_and_name_spoof_refused() {
        assert!(!valid_program("./evil"));
        assert!(!valid_program("bin/evil"));
        assert!(!valid_program("-rf"));
        assert!(valid_program("crabby-backup"));
        assert!(valid_program("/usr/bin/crabby-backup"));
        let mut t = task("job", Trigger::AtLogon, MissedPolicy::Skip);
        t.name = "Backup\u{202e}evil".into();
        assert!(t.validate().is_err());
    }
    use super::*;

    fn dt(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> DateTime {
        DateTime::new(y, mo, d, h, mi).unwrap()
    }

    #[test]
    fn civil_math_round_trips_and_weekdays() {
        for (y, m, d) in [(1970, 1, 1), (2026, 12, 18), (2024, 2, 29), (1900, 3, 1)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(dt(1970, 1, 1, 0, 0).weekday(), 4); // Thursday
        assert_eq!(dt(2026, 12, 18, 9, 0).weekday(), 5); // Friday
        assert_eq!(
            DateTime::from_minutes(dt(2026, 12, 18, 9, 30).to_minutes()),
            dt(2026, 12, 18, 9, 30)
        );
        assert!(DateTime::new(2026, 2, 29, 0, 0).is_none());
        assert!(DateTime::new(2024, 2, 29, 0, 0).is_some());
    }

    #[test]
    fn next_run_daily_weekly_monthly_interval() {
        let fri = dt(2026, 12, 18, 10, 0);
        assert_eq!(
            Trigger::Daily { hour: 9, min: 0 }.next_run(fri),
            Some(dt(2026, 12, 19, 9, 0))
        );
        // Mon+Wed mask: next after Friday is Monday 2026-12-21.
        let mw = Trigger::Weekly {
            days: (1 << 1) | (1 << 3),
            hour: 8,
            min: 30,
        };
        assert_eq!(mw.next_run(fri), Some(dt(2026, 12, 21, 8, 30)));
        // Monthly day 31 clamps to Feb 28 in 2027.
        let m31 = Trigger::Monthly {
            day: 31,
            hour: 0,
            min: 0,
        };
        assert_eq!(
            m31.next_run(dt(2027, 2, 1, 0, 0)),
            Some(dt(2027, 2, 28, 0, 0))
        );
        let iv = Trigger::Interval {
            minutes: 90,
            anchor: dt(2026, 12, 18, 9, 0),
        };
        assert_eq!(
            iv.next_run(dt(2026, 12, 18, 9, 0)),
            Some(dt(2026, 12, 18, 10, 30))
        );
        assert_eq!(
            iv.next_run(dt(2026, 12, 18, 8, 0)),
            Some(dt(2026, 12, 18, 9, 0))
        );
        assert_eq!(Trigger::AtLogon.next_run(fri), None);
    }

    fn task(id: &str, trigger: Trigger, missed: MissedPolicy) -> Task {
        Task {
            id: id.into(),
            name: format!("Task {id}"),
            program: "crabby-backup".into(),
            args: vec!["--quiet".into()],
            trigger,
            enabled: true,
            missed,
            last_run: None,
            last_result: None,
        }
    }

    #[test]
    fn validation_and_due_policy() {
        let mut s = Scheduler {
            tasks: Vec::new(),
            enabled: true,
        };
        let mut bad = task("Bad Id", Trigger::AtLogon, MissedPolicy::Skip);
        assert!(s.add(bad.clone()).is_err());
        bad.id = "ok".into();
        bad.program = "rm -rf /".into();
        assert!(matches!(s.add(bad), Err(SchedulerError::InvalidProgram(_))));

        s.add(task(
            "nightly",
            Trigger::Daily { hour: 2, min: 0 },
            MissedPolicy::RunOnce,
        ))
        .unwrap();
        s.add(task(
            "skipped",
            Trigger::Daily { hour: 2, min: 0 },
            MissedPolicy::Skip,
        ))
        .unwrap();
        let now = dt(2026, 12, 18, 9, 0);
        let due = s.due_tasks(now);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0.id, "nightly");
        // After recording the run it is no longer due.
        s.record_run("nightly", now, 0).unwrap();
        assert!(s.due_tasks(now).is_empty());
        // Master switch off: nothing due, nothing upcoming.
        s.enabled = false;
        assert!(s.next_upcoming(now).is_none());
    }

    #[test]
    fn text_round_trip_and_corrupt_drop() {
        let mut s = Scheduler {
            tasks: Vec::new(),
            enabled: true,
        };
        s.add(task(
            "weekly-backup",
            Trigger::Weekly {
                days: 1 << 1,
                hour: 3,
                min: 15,
            },
            MissedPolicy::RunOnce,
        ))
        .unwrap();
        s.add(task("on-logon", Trigger::AtLogon, MissedPolicy::Skip))
            .unwrap();
        let parsed = Scheduler::from_text(&s.to_text());
        assert_eq!(parsed.scheduler, s);
        assert_eq!(parsed.dropped, 0);
        let messy = Scheduler::from_text(
            "scheduler.enabled=true\ntask.broken.name=X\nnonsense\ntask.also-broken.program=evil;cmd\ntask.also-broken.name=Y\ntask.also-broken.trigger=daily:01:00\n",
        );
        assert_eq!(messy.scheduler.tasks.len(), 0);
        assert!(messy.dropped >= 3);
    }
}

// ------------------------------------------------------------ native rows

impl SchedulerSettings {
    /// Native Settings rows. The master-switch id matches the
    /// serialized text key; tasks render as info rows (running
    /// one is a confirmation-gated integrator action, never a
    /// row toggle).
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        // Render is an audit sink: only valid first-copy
        // tasks render (a forged twin or invalid task
        // cannot shadow or inject), name/program render
        // bounded and credential-redacted judged over the
        // pair, and the scan itself is aggregate-capped
        // with the truncation stated in the count.
        const MAX_ROW_SCAN: usize = 8192;
        let scanned = &self.scheduler.tasks[..self.scheduler.tasks.len().min(MAX_ROW_SCAN)];
        let truncated = self.scheduler.tasks.len() > MAX_ROW_SCAN;
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let valid: Vec<&Task> = scanned
            .iter()
            .filter(|t| {
                let first = t.id.len() <= 64 && seen.insert(t.id.as_str());
                first && t.validate().is_ok()
            })
            .collect();
        let enabled = valid.iter().filter(|t| t.enabled).count();
        let mut rows = vec![
            row_toggle(
                "scheduler.enabled",
                "Task Scheduler",
                "Master switch; off means nothing is due. Stored preference until the scheduler backend applies it",
                self.scheduler.enabled,
            ),
            row_info(
                "scheduler.task_count",
                "Scheduled tasks",
                "Tasks are plans (program + fixed arguments, never a shell string)",
                if truncated {
                    format!("{}+ total, {enabled} enabled (bounded scan)", valid.len())
                } else {
                    format!("{} total, {enabled} enabled", valid.len())
                },
            ),
        ];
        for task in valid.iter().take(32) {
            let joined = format!("{} {}", task.name, task.program);
            let credential = text_has_credential(&joined);
            let label = if credential {
                "[redacted]".to_string()
            } else {
                bounded_render(&task.name, 80)
            };
            let program = if credential {
                "[redacted]".to_string()
            } else {
                bounded_render(&task.program, 96)
            };
            rows.push(row_info(
                &format!("scheduler.task.{}", task.id),
                &label,
                &format!("{} — {}", program, task.trigger.describe()),
                if task.enabled {
                    "Enabled".into()
                } else {
                    "Disabled".into()
                },
            ));
        }
        rows
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_master_switch_key() {
        let rows = SchedulerSettings::default().rows();
        assert!(rows.iter().any(|r| r.id == "scheduler.enabled"));
        assert!(rows.iter().any(|r| r.id == "scheduler.task_count"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn interval_zero_and_invalid_triggers_have_no_next_run() {
        let anchor = DateTime::new(2026, 12, 18, 9, 0).unwrap();
        let zero = Trigger::Interval { minutes: 0, anchor };
        assert_eq!(zero.next_run(anchor), None);
        assert_eq!(zero.previous_run(anchor), None);
        assert_eq!(Trigger::Daily { hour: 99, min: 0 }.next_run(anchor), None);
        assert_eq!(
            Trigger::Monthly {
                day: 0,
                hour: 1,
                min: 0
            }
            .next_run(anchor),
            None
        );
    }

    #[test]
    fn civil_helpers_saturate_at_extremes() {
        // Must not panic/wrap in debug or release.
        let _ = days_from_civil(i32::MIN, 1, 1);
        let _ = days_from_civil(i32::MAX, 12, 31);
        let (y, m, d) = civil_from_days(i64::MAX);
        assert!((1..=12).contains(&m) && (1..=31).contains(&d) && y == i32::MAX);
        let (y, m, d) = civil_from_days(i64::MIN);
        assert!((1..=12).contains(&m) && (1..=31).contains(&d) && y == i32::MIN);
        let _ = weekday_of_days(i64::MAX);
        let dt = DateTime::from_minutes(i64::MAX);
        let _ = dt.to_minutes();
        let _ = dt.add_minutes(i64::MAX);
        let _ = DateTime::from_minutes(i64::MIN).add_minutes(i64::MIN);
    }

    #[test]
    fn counted_parse_garbage_bool_oversize_and_bad_task_fields() {
        let (s, skipped) =
            SchedulerSettings::from_text_counted("scheduler.enabled=banana\n").unwrap();
        assert_eq!(skipped, 1);
        assert!(
            !s.scheduler.enabled,
            "garbage master switch fails closed, counted"
        );
        assert!(SchedulerSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
        // Garbage task enabled drops the task instead of
        // guessing enabled=true.
        let text = "scheduler.enabled=true\n\
                    task.a.name=A\ntask.a.program=/bin/true\n\
                    task.a.trigger=daily:09:00\ntask.a.enabled=banana\n";
        let (s, skipped) = SchedulerSettings::from_text_counted(text).unwrap();
        assert!(s.scheduler.tasks.is_empty());
        assert!(skipped >= 1);
        // Arg gap drops the task.
        let text = "task.a.name=A\ntask.a.program=/bin/true\n\
                    task.a.trigger=daily:09:00\ntask.a.arg1=orphan\n";
        let (s, skipped) = SchedulerSettings::from_text_counted(text).unwrap();
        assert!(s.scheduler.tasks.is_empty());
        assert!(skipped >= 1);
        // Extreme last_run drops the task.
        let text = format!(
            "task.a.name=A\ntask.a.program=/bin/true\n\
             task.a.trigger=daily:09:00\ntask.a.last_run={}\n",
            i64::MAX
        );
        let (s, _) = SchedulerSettings::from_text_counted(&text).unwrap();
        assert!(s.scheduler.tasks.is_empty());
    }
}

#[cfg(test)]
mod proof18_tests {
    use super::*;

    #[test]
    fn proof18_noncanonical_arg_field_drops_task_counted() {
        // arg01/arg+1 are known-shaped but never assembled:
        // the task must not run with a silently different argv.
        for field in ["arg01", "arg+1", "arg00"] {
            let text = format!(
                "scheduler.enabled=true\ntask.a.name=A\ntask.a.program=/bin/true\n\
                 task.a.trigger=daily:09:00\ntask.a.enabled=true\ntask.a.{field}=x\n"
            );
            let parsed = Scheduler::from_text(&text);
            assert!(
                parsed.scheduler.tasks.is_empty(),
                "{field}: {:?}",
                parsed.scheduler.tasks
            );
            assert!(parsed.dropped >= 1, "{field} dropped={}", parsed.dropped);
        }
    }

    #[test]
    fn proof18_missing_enabled_never_reenables() {
        // to_text always writes both enabled fields; deleting
        // one must not resurrect a disabled task/scheduler.
        let text = "scheduler.enabled=true\ntask.a.name=A\ntask.a.program=/bin/true\n\
                    task.a.trigger=daily:09:00\n";
        let parsed = Scheduler::from_text(text);
        assert!(
            parsed.scheduler.tasks.is_empty(),
            "{:?}",
            parsed.scheduler.tasks
        );
        assert!(parsed.dropped >= 1);
        let text = "task.a.name=A\ntask.a.program=/bin/true\n\
                    task.a.trigger=daily:09:00\ntask.a.enabled=true\n";
        let parsed = Scheduler::from_text(text);
        assert!(
            !parsed.scheduler.enabled,
            "missing master switch defaulted on"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    #[test]
    fn proof20_scheduler_record_run_invalid_time_refused() {
        let mut sched = Scheduler {
            tasks: vec![Task {
                id: "job".into(),
                name: "Job".into(),
                program: "crabby-backup".into(),
                args: vec![],
                trigger: Trigger::Daily { hour: 9, min: 0 },
                enabled: true,
                missed: MissedPolicy::RunOnce,
                last_run: None,
                last_result: None,
            }],
            enabled: true,
        };
        let bad = DateTime {
            year: 2026,
            month: 12,
            day: 18,
            hour: 9,
            min: 60,
        };
        assert!(
            sched.record_run("job", bad, 0).is_err(),
            "impossible run time accepted"
        );
        let now = DateTime::new(2026, 12, 18, 10, 0).unwrap();
        assert_eq!(
            sched.due_tasks(now).len(),
            1,
            "invalid last_run suppressed due task"
        );
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    fn mk(id: &str, enabled: bool) -> Task {
        Task {
            id: id.into(),
            name: format!("Task {id}"),
            program: "crabby-backup".into(),
            args: vec![],
            trigger: Trigger::Daily { hour: 2, min: 0 },
            enabled,
            missed: MissedPolicy::RunOnce,
            last_run: None,
            last_result: None,
        }
    }
    #[test]
    fn proof23_remove_consumes_forged_duplicate_twin() {
        let now = DateTime::new(2026, 12, 18, 9, 0).unwrap();
        let mut s = Scheduler {
            tasks: vec![mk("x", false), mk("x", true)],
            enabled: true,
        };
        assert!(s.due_tasks(now).is_empty());
        s.remove("x").unwrap();
        assert!(
            s.due_tasks(now).is_empty(),
            "enabled twin resurrected after remove"
        );
        assert!(s.tasks.iter().all(|t| t.id != "x"));
        let mut s = Scheduler {
            tasks: vec![mk("x", true), mk("x", true)],
            enabled: true,
        };
        s.set_enabled("x", false).unwrap();
        assert!(
            s.due_tasks(now).is_empty(),
            "set_enabled touched only first twin"
        );
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_argv_trailing_space_roundtrips_identically() {
        let mut s = Scheduler {
            tasks: Vec::new(),
            enabled: true,
        };
        s.add(Task {
            id: "backup".into(),
            name: "Backup ".into(),
            program: "crabby-backup".into(),
            args: vec!["foo ".into(), " ".into(), "a b".into()],
            trigger: Trigger::AtLogon,
            enabled: true,
            missed: MissedPolicy::Skip,
            last_run: None,
            last_result: None,
        })
        .unwrap();
        let parsed = Scheduler::from_text(&s.to_text());
        assert_eq!(parsed.dropped, 0, "round-trip counted drops");
        assert_eq!(parsed.scheduler.tasks.len(), 1);
        assert_eq!(
            parsed.scheduler.tasks[0].args,
            vec!["foo ".to_string(), " ".to_string(), "a b".to_string()],
            "argv silently mutated by export/reload"
        );
        assert_eq!(parsed.scheduler.tasks[0].name, "Backup ");
    }
}

#[cfg(test)]
mod chief1011_tests {
    use super::*;

    #[test]
    fn chief1011_grouped_fields_first_wins_and_dropped_counts() {
        // Interleaved tasks group by id in first-seen order;
        // duplicate fields count as dropped and the first
        // value wins; unknown fields count too.
        let mut text = String::from("scheduler.enabled=true\n");
        for i in 0..200 {
            text.push_str(&format!(
                "task.t{i}.name=T{i}\ntask.t{i}.program=/bin/true\n"
            ));
        }
        for i in 0..200 {
            text.push_str(&format!(
                "task.t{i}.trigger=daily:09:00\ntask.t{i}.enabled=true\ntask.t{i}.name=Evil\ntask.t{i}.bogus=x\n"
            ));
        }
        let parsed = Scheduler::from_text(&text);
        assert_eq!(parsed.scheduler.tasks.len(), 200);
        assert_eq!(parsed.scheduler.tasks[0].name, "T0");
        assert_eq!(parsed.scheduler.tasks[199].name, "T199");
        assert_eq!(parsed.dropped, 400);
        assert!(!parsed.oversize);
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    fn task(id: &str, enabled: bool) -> Task {
        Task {
            id: id.into(),
            name: id.into(),
            program: "true".into(),
            args: Vec::new(),
            trigger: Trigger::Daily { hour: 9, min: 0 },
            enabled,
            missed: MissedPolicy::Skip,
            last_run: None,
            last_result: None,
        }
    }

    #[test]
    fn chief1111_forged_duplicate_tasks_first_wins() {
        // Disabled first copy claims the id: an enabled
        // duplicate later cannot shadow it, at scale.
        let mut tasks = vec![task("a", false)];
        for _ in 0..5000 {
            tasks.push(task("a", true));
        }
        tasks.push(task("b", true));
        let scheduler = Scheduler {
            tasks,
            enabled: true,
        };
        let text = scheduler.to_text();
        assert_eq!(text.matches("task.a.name=").count(), 1);
        assert!(text.contains("task.a.enabled=false"));
        assert_eq!(text.matches("task.b.name=").count(), 1);
    }
}

/// Additive scheduler digest, diff, and upcoming-run
/// planners.
///
/// These planners only read a [`Scheduler`]; they never run
/// anything and never echo a task name, program, or
/// argument. Output is counts, trigger-kind tokens, valid
/// task ids, and run times only, so a forged task list
/// carrying secret-like arguments or control-laden names
/// cannot leak or inject into a log or announcement
/// surface through this module. The task slice is
/// truncated to [`scheduler_digest_planners::MAX_SCANNED_TASKS`]
/// entries before it is scanned, every text field is
/// length-judged before validation can walk it, the first
/// copy of an id claims it (matching the due/upcoming
/// judgement), and membership is hash-based, so hostile
/// input cannot force quadratic work or an unbounded scan.
pub mod scheduler_digest_planners {
    use std::collections::{HashMap, HashSet};

    use super::{
        DateTime, MissedPolicy, Scheduler, Task, Trigger, MAX_ARGS, MAX_ARG_LEN, MAX_TASKS,
    };

    /// Most tasks scanned from any one list.
    pub const MAX_SCANNED_TASKS: usize = MAX_TASKS;
    /// Longest name judged before a task counts as invalid
    /// without validation walking it (80 visible chars at
    /// most 4 bytes each, plus slack).
    pub const MAX_JUDGED_NAME_BYTES: usize = 512;
    /// Most ids kept in any one diff sample list.
    pub const MAX_DIFF_IDS: usize = 32;
    /// Most upcoming runs ever planned.
    pub const MAX_UPCOMING_RUNS: usize = 32;
    /// Most announcement lines ever planned.
    pub const MAX_ANNOUNCEMENT_LINES: usize = 8;

    fn capped(tasks: &[Task]) -> &[Task] {
        &tasks[..tasks.len().min(MAX_SCANNED_TASKS)]
    }

    /// Cheap shape gate before `Task::validate`: every
    /// length is O(1), so a flood name/program/argument is
    /// refused by length alone and validation never walks
    /// it. Argument count is judged before any argument.
    fn shape_plausible(task: &Task) -> bool {
        task.id.len() <= 64
            && task.name.len() <= MAX_JUDGED_NAME_BYTES
            && task.program.len() <= 512
            && task.args.len() <= MAX_ARGS
            && task.args.iter().all(|arg| arg.len() <= MAX_ARG_LEN)
    }

    fn trigger_token(trigger: Trigger) -> &'static str {
        match trigger {
            Trigger::Daily { .. } => "daily",
            Trigger::Weekly { .. } => "weekly",
            Trigger::Monthly { .. } => "monthly",
            Trigger::Interval { .. } => "interval",
            Trigger::AtLogon => "logon",
            Trigger::AtBoot => "boot",
        }
    }

    const TRIGGER_TOKENS: [&str; 6] = ["daily", "weekly", "monthly", "interval", "logon", "boot"];

    /// Valid first-copy tasks, in list order. An invalid or
    /// implausible first copy still claims its id, so a
    /// later enabled twin cannot shadow it.
    fn valid_first_tasks(scheduler: &Scheduler) -> Vec<&Task> {
        let mut seen: HashSet<&str> = HashSet::new();
        capped(&scheduler.tasks)
            .iter()
            .filter(|task| {
                let first = task.id.len() <= 64 && seen.insert(task.id.as_str());
                first && shape_plausible(task) && task.validate().is_ok()
            })
            .collect()
    }

    /// Counts-only digest of one scheduler at `now`.
    /// `truncated` records that the list exceeded the scan
    /// cap, so the counts are a bounded prefix rather than
    /// the whole forged input. Due judgement mirrors
    /// `due_tasks`: master switch on, task enabled, policy
    /// catches up, and no valid recorded run covers the
    /// most recent slot.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct SchedulerDigest {
        pub scanned: usize,
        pub valid: usize,
        pub enabled: usize,
        pub disabled: usize,
        pub invalid: usize,
        pub duplicates: usize,
        pub due: usize,
        pub event_tasks: usize,
        pub failed_last_runs: usize,
        pub trigger_counts: [usize; 6],
        pub master_enabled: bool,
        pub truncated: bool,
    }

    impl SchedulerDigest {
        /// Count for one trigger-kind token, 0 for unknown.
        pub fn trigger_count(&self, token: &str) -> usize {
            TRIGGER_TOKENS
                .iter()
                .position(|known| *known == token)
                .map(|index| self.trigger_counts[index])
                .unwrap_or(0)
        }

        /// One counts-only line; no task text is echoed.
        pub fn summary_line(&self) -> String {
            format!(
                "scheduler scanned={} valid={} enabled={} disabled={} \
                 invalid={} duplicates={} due={} event={} \
                 failed-last={} master={} truncated={}",
                self.scanned,
                self.valid,
                self.enabled,
                self.disabled,
                self.invalid,
                self.duplicates,
                self.due,
                self.event_tasks,
                self.failed_last_runs,
                u8::from(self.master_enabled),
                u8::from(self.truncated),
            )
        }
    }

    /// Digest a scheduler under the caps above.
    pub fn digest_scheduler(scheduler: &Scheduler, now: DateTime) -> SchedulerDigest {
        let tasks = capped(&scheduler.tasks);
        let mut seen: HashSet<&str> = HashSet::new();
        let mut digest = SchedulerDigest {
            scanned: tasks.len(),
            master_enabled: scheduler.enabled,
            truncated: scheduler.tasks.len() > MAX_SCANNED_TASKS,
            ..SchedulerDigest::default()
        };
        for task in tasks {
            if task.id.len() > 64 || !seen.insert(task.id.as_str()) {
                if task.id.len() <= 64 {
                    digest.duplicates += 1;
                } else {
                    digest.invalid += 1;
                }
                continue;
            }
            if !shape_plausible(task) || task.validate().is_err() {
                digest.invalid += 1;
                continue;
            }
            digest.valid += 1;
            if task.enabled {
                digest.enabled += 1;
            } else {
                digest.disabled += 1;
            }
            if let Some(index) = TRIGGER_TOKENS
                .iter()
                .position(|token| *token == trigger_token(task.trigger))
            {
                digest.trigger_counts[index] += 1;
            }
            if matches!(task.trigger, Trigger::AtLogon | Trigger::AtBoot) {
                if task.enabled {
                    digest.event_tasks += 1;
                }
            }
            if task.last_result.is_some_and(|code| code != 0) {
                digest.failed_last_runs += 1;
            }
            if scheduler.enabled
                && task.enabled
                && task.missed == MissedPolicy::RunOnce
                && now.is_valid()
            {
                if let Some(slot) = task.trigger.previous_run(now) {
                    let already_ran = task
                        .last_run
                        .is_some_and(|run| run.is_valid() && run >= slot && run <= now);
                    if !already_ran {
                        digest.due += 1;
                    }
                }
            }
        }
        digest
    }

    /// One planned upcoming run: valid id, trigger token,
    /// and time only.
    #[derive(Clone, PartialEq, Eq)]
    pub struct UpcomingRun {
        pub id: String,
        pub trigger: &'static str,
        pub when: DateTime,
    }

    /// Plan the soonest upcoming clock runs after `after`,
    /// soonest first with id as the tiebreak. The limit is
    /// capped before any list is materialized; event
    /// triggers have no clock run and never appear. A
    /// disabled master switch plans nothing.
    pub fn plan_upcoming(scheduler: &Scheduler, after: DateTime, limit: usize) -> Vec<UpcomingRun> {
        if !scheduler.enabled || !after.is_valid() {
            return Vec::new();
        }
        let limit = limit.min(MAX_UPCOMING_RUNS);
        let mut runs: Vec<UpcomingRun> = valid_first_tasks(scheduler)
            .into_iter()
            .filter_map(|task| {
                task.next_run(after).map(|when| UpcomingRun {
                    id: task.id.clone(),
                    trigger: trigger_token(task.trigger),
                    when,
                })
            })
            .collect();
        runs.sort_by(|a, b| {
            a.when
                .to_minutes()
                .cmp(&b.when.to_minutes())
                .then_with(|| a.id.cmp(&b.id))
        });
        runs.truncate(limit);
        runs
    }

    /// Debug is an audit sink even for planner output: a
    /// forged id renders bounded and redacted.
    impl std::fmt::Debug for UpcomingRun {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("UpcomingRun")
                .field("id", &super::bounded_render(&self.id, 32))
                .field("trigger", &self.trigger)
                .field("when", &self.when)
                .finish()
        }
    }

    impl std::fmt::Debug for SchedulerDiff {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let render_ids = |ids: &[String]| -> Vec<String> {
                let mut shown: Vec<String> = ids
                    .iter()
                    .take(8)
                    .map(|id| super::bounded_render(id, 32))
                    .collect();
                if ids.len() > 8 {
                    shown.push(format!("...({} total)", ids.len()));
                }
                shown
            };
            f.debug_struct("SchedulerDiff")
                .field("added", &render_ids(&self.added))
                .field("removed", &render_ids(&self.removed))
                .field("changed", &render_ids(&self.changed))
                .field("added_total", &self.added_total)
                .field("removed_total", &self.removed_total)
                .field("changed_total", &self.changed_total)
                .field("unchanged", &self.unchanged)
                .field("master_changed", &self.master_changed)
                .finish()
        }
    }

    /// Valid-task diff of two schedulers. Sample lists hold
    /// valid ids only, sorted and capped; the totals are
    /// exact within the scan caps. A task counts as changed
    /// when its enabled flag, trigger, missed policy,
    /// program, or arguments differ — last-run bookkeeping
    /// alone is not a plan change. Invalid and duplicate
    /// copies take no part, matching the digest.
    #[derive(Clone, Default, PartialEq, Eq)]
    pub struct SchedulerDiff {
        pub added: Vec<String>,
        pub removed: Vec<String>,
        pub changed: Vec<String>,
        pub added_total: usize,
        pub removed_total: usize,
        pub changed_total: usize,
        pub unchanged: usize,
        pub master_changed: bool,
    }

    impl SchedulerDiff {
        pub fn is_empty(&self) -> bool {
            self.added_total == 0
                && self.removed_total == 0
                && self.changed_total == 0
                && !self.master_changed
        }
    }

    fn sample(ids: &mut Vec<&str>) -> Vec<String> {
        ids.sort_unstable();
        ids.iter()
            .take(MAX_DIFF_IDS)
            .map(|id| (*id).to_string())
            .collect()
    }

    fn plan_changed(before: &Task, after: &Task) -> bool {
        before.enabled != after.enabled
            || before.trigger != after.trigger
            || before.missed != after.missed
            || before.program != after.program
            || before.args != after.args
    }

    /// Diff the valid first-copy tasks of two schedulers.
    pub fn diff_schedulers(before: &Scheduler, after: &Scheduler) -> SchedulerDiff {
        let before_map: HashMap<&str, &Task> = valid_first_tasks(before)
            .into_iter()
            .map(|task| (task.id.as_str(), task))
            .collect();
        let after_map: HashMap<&str, &Task> = valid_first_tasks(after)
            .into_iter()
            .map(|task| (task.id.as_str(), task))
            .collect();
        let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
        let mut unchanged = 0usize;
        for (id, task) in &after_map {
            match before_map.get(id) {
                None => added.push(*id),
                Some(old) if plan_changed(old, task) => changed.push(*id),
                Some(_) => unchanged += 1,
            }
        }
        for id in before_map.keys() {
            if !after_map.contains_key(id) {
                removed.push(*id);
            }
        }
        SchedulerDiff {
            added_total: added.len(),
            removed_total: removed.len(),
            changed_total: changed.len(),
            added: sample(&mut added),
            removed: sample(&mut removed),
            changed: sample(&mut changed),
            unchanged,
            master_changed: before.enabled != after.enabled,
        }
    }

    /// Bounded announcement lines for a digest: the summary
    /// plus one line per condition a reviewer should see.
    /// Counts and fixed labels only.
    pub fn announcement_lines(digest: &SchedulerDigest) -> Vec<String> {
        let mut lines = vec![digest.summary_line()];
        if !digest.master_enabled && digest.enabled > 0 {
            lines.push(format!(
                "master switch is off; {} enabled tasks will not run",
                digest.enabled
            ));
        }
        if digest.due > 0 {
            lines.push(format!("{} tasks are due to catch up", digest.due));
        }
        if digest.failed_last_runs > 0 {
            lines.push(format!(
                "{} tasks last finished with a failure",
                digest.failed_last_runs
            ));
        }
        if digest.invalid > 0 || digest.duplicates > 0 {
            lines.push(format!(
                "{} invalid and {} duplicate tasks were ignored",
                digest.invalid, digest.duplicates
            ));
        }
        if digest.truncated {
            lines.push("counts cover a bounded prefix of the input".into());
        }
        lines.truncate(MAX_ANNOUNCEMENT_LINES);
        lines
    }

    #[cfg(test)]
    mod tests {
        use super::super::{DateTime, MissedPolicy, Scheduler, Task, Trigger};
        use super::*;

        fn task(id: &str, trigger: Trigger, enabled: bool) -> Task {
            Task {
                id: id.into(),
                name: format!("Task {id}"),
                program: "crabby-backup".into(),
                args: vec!["--quiet".into()],
                trigger,
                enabled,
                missed: MissedPolicy::RunOnce,
                last_run: None,
                last_result: None,
            }
        }

        #[test]
        fn digest_counts_due_event_and_trigger_kinds() {
            let now = DateTime::new(2026, 12, 18, 10, 0).unwrap();
            let mut failed = task("failed", Trigger::Daily { hour: 2, min: 0 }, true);
            failed.last_run = Some(DateTime::new(2026, 12, 18, 2, 0).unwrap());
            failed.last_result = Some(3);
            let scheduler = Scheduler {
                tasks: vec![
                    task("backup", Trigger::Daily { hour: 9, min: 0 }, true),
                    task("logon", Trigger::AtLogon, true),
                    task("off", Trigger::Daily { hour: 9, min: 0 }, false),
                    task("backup", Trigger::Daily { hour: 9, min: 0 }, true),
                    failed,
                ],
                enabled: true,
            };
            let digest = digest_scheduler(&scheduler, now);
            assert_eq!(digest.scanned, 5);
            assert_eq!(digest.valid, 4);
            assert_eq!(digest.enabled, 3);
            assert_eq!(digest.disabled, 1);
            assert_eq!(digest.duplicates, 1);
            assert_eq!(digest.due, 1, "only the missed backup is due");
            assert_eq!(digest.event_tasks, 1);
            assert_eq!(digest.failed_last_runs, 1);
            assert_eq!(digest.trigger_count("daily"), 3);
            assert_eq!(digest.trigger_count("logon"), 1);
            assert_eq!(digest.trigger_count("bogus"), 0);
            assert!(!digest.truncated);
            let lines = announcement_lines(&digest);
            assert!(lines.len() <= MAX_ANNOUNCEMENT_LINES);
            assert!(!format!("{lines:?}").contains("crabby-backup"));
        }

        #[test]
        fn upcoming_and_diff_plan_only_valid_first_copies() {
            let after = DateTime::new(2026, 12, 18, 10, 0).unwrap();
            let before = Scheduler {
                tasks: vec![
                    task("later", Trigger::Daily { hour: 18, min: 0 }, true),
                    task("soon", Trigger::Daily { hour: 11, min: 0 }, true),
                    task("gone", Trigger::Daily { hour: 12, min: 0 }, true),
                    task("logon", Trigger::AtLogon, true),
                ],
                enabled: true,
            };
            let runs = plan_upcoming(&before, after, usize::MAX);
            assert_eq!(
                runs.iter().map(|run| run.id.as_str()).collect::<Vec<_>>(),
                vec!["soon", "gone", "later"],
                "event tasks never plan a clock run"
            );
            assert_eq!(runs[0].trigger, "daily");
            assert_eq!(plan_upcoming(&before, after, 2).len(), 2);
            let mut changed_soon = task("soon", Trigger::Daily { hour: 11, min: 30 }, true);
            changed_soon.last_run = Some(after);
            let after_sched = Scheduler {
                tasks: vec![
                    task("later", Trigger::Daily { hour: 18, min: 0 }, true),
                    changed_soon,
                    task("new", Trigger::AtBoot, true),
                    task("logon", Trigger::AtLogon, true),
                ],
                enabled: false,
            };
            let diff = diff_schedulers(&before, &after_sched);
            assert_eq!(diff.added, vec!["new".to_string()]);
            assert_eq!(diff.removed, vec!["gone".to_string()]);
            assert_eq!(diff.changed, vec!["soon".to_string()]);
            assert_eq!(diff.unchanged, 2);
            assert!(diff.master_changed && !diff.is_empty());
            assert!(plan_upcoming(&after_sched, after, 8).is_empty());
            assert!(diff_schedulers(&before, &before).is_empty());
        }

        #[test]
        fn flood_forged_tasks_are_capped_and_never_echoed() {
            let now = DateTime::new(2026, 12, 18, 10, 0).unwrap();
            let mut secret = task("secret", Trigger::Daily { hour: 9, min: 0 }, true);
            secret.args = vec![format!("token={}", "x".repeat(100_000))];
            let mut flood_name = task("flood", Trigger::Daily { hour: 9, min: 0 }, true);
            flood_name.name = "n".repeat(100_000);
            let mut tasks = vec![
                task("good", Trigger::Daily { hour: 9, min: 0 }, true),
                secret,
                flood_name,
            ];
            for _ in 0..20_000 {
                tasks.push(task("good", Trigger::Daily { hour: 9, min: 0 }, true));
            }
            let scheduler = Scheduler {
                tasks,
                enabled: true,
            };
            let digest = digest_scheduler(&scheduler, now);
            assert_eq!(digest.scanned, MAX_SCANNED_TASKS);
            assert!(digest.truncated);
            assert_eq!(digest.valid, 1);
            assert_eq!(digest.invalid, 2);
            assert_eq!(digest.duplicates, MAX_SCANNED_TASKS - 3);
            let summary = digest.summary_line();
            assert!(summary.len() < 200, "{summary}");
            assert!(!summary.contains("token"));
            assert!(!format!("{:?}", announcement_lines(&digest)).contains("token"));
            assert_eq!(plan_upcoming(&scheduler, now, usize::MAX).len(), 1);
        }
    }
}

#[cfg(test)]
mod bundle_tests {
    use super::*;

    fn mk(id: &str) -> Task {
        Task {
            id: id.into(),
            name: format!("Task {id}"),
            program: "crabby-backup".into(),
            args: vec!["--quiet".into()],
            trigger: Trigger::Daily { hour: 9, min: 0 },
            enabled: true,
            missed: MissedPolicy::RunOnce,
            last_run: None,
            last_result: None,
        }
    }

    fn task_text(enabled: &str, missed: &str) -> String {
        format!(
            "scheduler.enabled=true\ntask.a.name=A\ntask.a.program=/bin/true\n\
             task.a.trigger=daily:09:00\ntask.a.enabled={enabled}\ntask.a.missed={missed}\n"
        )
    }

    #[test]
    fn bundle_invisible_class_complete_and_identity_refused() {
        // Whole Cf/default-ignorable class, range ends
        // included, in every identity/executor field.
        for bad in [
            '\u{00ad}',
            '\u{0600}',
            '\u{0605}',
            '\u{061c}',
            '\u{06dd}',
            '\u{070f}',
            '\u{0890}',
            '\u{0891}',
            '\u{08e2}',
            '\u{180b}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{202a}',
            '\u{202e}',
            '\u{2028}',
            '\u{2029}',
            '\u{2060}',
            '\u{2065}',
            '\u{206f}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{fff0}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{034f}',
            '\u{110bd}',
            '\u{13430}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{e0100}',
        ] {
            assert!(is_invisible_char(bad), "U+{:04X}", bad as u32);
            let mut t = mk("a");
            t.name = format!("Back{bad}up");
            assert!(t.validate().is_err(), "name U+{:04X}", bad as u32);
            let mut t = mk("a");
            t.program = format!("/usr/bin/tru{bad}e");
            assert!(t.validate().is_err(), "program U+{:04X}", bad as u32);
            let mut t = mk("a");
            t.args = vec![format!("--qui{bad}et")];
            assert!(t.validate().is_err(), "arg U+{:04X}", bad as u32);
        }
        assert!(!is_invisible_char('a'));
        // Punctuation-only / whitespace-spoof names and
        // non-program programs refuse, never sanitize.
        for name in ["!!!", "   ", "Backup\u{a0}Now", "\u{3000}"] {
            let mut t = mk("a");
            t.name = name.into();
            assert!(t.validate().is_err(), "{name:?}");
        }
        for program in [
            "/",
            "/.",
            "/usr/bin/",
            "a=b",
            "token=secret",
            "-rf",
            "/-rf",
            "..",
            "a..b/x",
        ] {
            assert!(!valid_program(program), "{program}");
        }
        for program in [
            "crabby-backup",
            "/usr/bin/true",
            "/usr/bin/g++",
            "café-tool",
        ] {
            assert!(valid_program(program), "{program}");
        }
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("not claimed done"));
    }

    #[test]
    fn bundle_duplicates_most_restrictive_both_orders() {
        for text in [
            "scheduler.enabled=true\nscheduler.enabled=false\n",
            "scheduler.enabled=false\nscheduler.enabled=true\n",
            "scheduler.enabled=true\nscheduler.enabled=banana\n",
            "scheduler.enabled=banana\nscheduler.enabled=true\n",
        ] {
            assert!(!Scheduler::from_text(text).scheduler.enabled, "{text:?}");
        }
        assert!(
            Scheduler::from_text("scheduler.enabled=true\nscheduler.enabled=true\n")
                .scheduler
                .enabled
        );
        // Task enabled: false wins both orders, garbage drops.
        for (first, second) in [("true", "false"), ("false", "true")] {
            let text = format!("{}task.a.enabled={second}\n", task_text(first, "skip"));
            let parsed = Scheduler::from_text(&text);
            assert_eq!(parsed.scheduler.tasks.len(), 1, "{text}");
            assert!(!parsed.scheduler.tasks[0].enabled, "{text}");
        }
        let text = format!("{}task.a.enabled=banana\n", task_text("true", "skip"));
        assert!(Scheduler::from_text(&text).scheduler.tasks.is_empty());
        // Missed: skip wins both orders, identical
        // run-once stays, garbage drops.
        for (first, second) in [("run-once", "skip"), ("skip", "run-once")] {
            let text = format!("{}task.a.missed={second}\n", task_text("true", first));
            let parsed = Scheduler::from_text(&text);
            assert_eq!(
                parsed.scheduler.tasks[0].missed,
                MissedPolicy::Skip,
                "{text}"
            );
        }
        let text = format!("{}task.a.missed=run-once\n", task_text("true", "run-once"));
        assert_eq!(
            Scheduler::from_text(&text).scheduler.tasks[0].missed,
            MissedPolicy::RunOnce
        );
        let text = format!("{}task.a.missed=banana\n", task_text("true", "run-once"));
        assert!(Scheduler::from_text(&text).scheduler.tasks.is_empty());
    }

    #[test]
    fn bundle_folded_keys_restrict_never_grant() {
        // Folded grant alone never enables.
        for grant in [
            "SCHEDULER.ENABLED=true\n",
            "scheduler.enabled=TRUE\n",
            "ｓｃｈｅｄｕｌｅｒ．ｅｎａｂｌｅｄ＝ｔｒｕｅ\n",
        ] {
            assert!(!Scheduler::from_text(grant).scheduler.enabled, "{grant:?}");
        }
        // Folded restriction beats an exact grant, however
        // spelled; wrong-typed folded values fail closed.
        for restrict in [
            "SCHEDULER.ENABLED=false",
            "scheduler/enabled=false",
            "scheduler_enabled=off",
            "scheduler.enabled:false",
            "scheduler.enabled false",
            "scheduler.enabled=FALSE",
            "scheduler.enabled=no",
            "scheduler.enabled=0",
            "scheduler%2Eenabled=false",
            "scheduler&#46;enabled=false",
            "sched\u{200b}uler.enabled=false",
            "ｓｃｈｅｄｕｌｅｒ．ｅｎａｂｌｅｄ＝ｆａｌｓｅ",
            "\\u0073cheduler.enabled=false",
            "SCHEDULER.ENABLED=banana",
        ] {
            let text = format!("scheduler.enabled=true\n{restrict}\n");
            assert!(!Scheduler::from_text(&text).scheduler.enabled, "{restrict}");
        }
        // Task level: folded false disables, folded true
        // never re-enables, folded garbage drops, folded
        // skip restricts missed, folded run-once grants
        // nothing.
        let text = format!("{}task.a.ENABLED=false\n", task_text("true", "run-once"));
        assert!(!Scheduler::from_text(&text).scheduler.tasks[0].enabled);
        let text = format!("{}task.A.enabled=false\n", task_text("true", "run-once"));
        assert!(!Scheduler::from_text(&text).scheduler.tasks[0].enabled);
        let text = format!("{}task.a.ENABLED=true\n", task_text("false", "skip"));
        assert!(!Scheduler::from_text(&text).scheduler.tasks[0].enabled);
        let text = format!("{}task.a.ENABLED=banana\n", task_text("true", "skip"));
        assert!(Scheduler::from_text(&text).scheduler.tasks.is_empty());
        let text = format!("{}task.a.MISSED=skip\n", task_text("true", "run-once"));
        assert_eq!(
            Scheduler::from_text(&text).scheduler.tasks[0].missed,
            MissedPolicy::Skip
        );
        let text = format!("{}task.a.MISSED=run-once\n", task_text("true", "skip"));
        assert_eq!(
            Scheduler::from_text(&text).scheduler.tasks[0].missed,
            MissedPolicy::Skip
        );
        // Folded enabled with no exact line: task drops.
        let text = "scheduler.enabled=true\ntask.a.name=A\ntask.a.program=/bin/true\n\
                    task.a.trigger=daily:09:00\ntask.a.ENABLED=true\n";
        assert!(Scheduler::from_text(text).scheduler.tasks.is_empty());
    }

    #[test]
    fn bundle_credential_redaction_generative_benign_exact() {
        let secret = "hunter2secret";
        let arg_sets: Vec<Vec<String>> = vec![
            vec!["--token".into(), secret.into()],
            vec![format!("token={secret}")],
            vec![format!("t0ken={secret}")],
            vec![format!("p4ssw0rd={secret}")],
            vec![format!("pass word={secret}")],
            vec![format!("p a s s w o r d = {secret}")],
            vec!["pass".into(), format!("word={secret}")],
            vec![format!("ｔｏｋｅｎ＝{secret}")],
            vec![format!("%74oken%3D{secret}")],
            vec![format!("%2574oken%253D{secret}")],
            vec![format!("&#116;oken&equals;{secret}")],
            vec![format!("tok\u{200b}en={secret}")],
            vec![format!("Authorization: Bearer {secret}")],
            vec![format!("bearer token {secret}")],
            vec![format!("basic {secret}")],
            vec![format!("https://user:{secret}@host.example/path")],
            vec![format!("https://user:\u{200b}{secret}@host.example/")],
            vec![format!("ftp://{secret}@host.example/")],
            vec![format!("//user:{secret}@host.example/")],
            vec![format!("user:{secret}@host.example")],
            vec![format!("[redacted] token={secret}")],
            vec![format!("token=[redacted] {secret}")],
            vec![format!("token=*** {secret}")],
            vec!["--api-key".into(), secret.into()],
            vec![format!("apiKey={secret}")],
            vec![format!("client_secret={secret}")],
            vec!["token=!@#$%".into()],
            vec![format!(
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.{secret}signature"
            )],
            vec!["-----BEGIN PRIVATE KEY-----".into()],
        ];
        for args in arg_sets {
            let mut t = mk("a");
            t.args = args;
            let debug = format!("{t:?}");
            assert!(!debug.contains(secret), "{debug}");
            assert!(debug.contains("[redacted]"), "{debug}");
        }
        // Rows and errors are audit sinks too.
        let mut t = mk("a");
        t.name = format!("Token {secret}");
        let settings = SchedulerSettings {
            scheduler: Scheduler {
                tasks: vec![t],
                enabled: true,
            },
        };
        let rows = settings.rows();
        assert!(!format!("{rows:?}").contains(secret));
        let mut t = mk("a");
        t.program = format!("token={secret}");
        let err = t.validate().unwrap_err();
        assert!(!format!("{err}").contains(secret), "{err}");
        assert!(!format!("{err:?}").contains(secret), "{err:?}");
        // Benign twins stay byte-exact.
        let mut t = mk("a");
        t.name = "Password Policy".into();
        t.args = vec![
            "token count".into(),
            "secretary=alice".into(),
            "user@example.com".into(),
            "https://example.com/path".into(),
        ];
        let debug = format!("{t:?}");
        assert!(debug.contains("Password Policy"), "{debug}");
        assert!(debug.contains("token count"), "{debug}");
        assert!(debug.contains("secretary=alice"), "{debug}");
        assert!(debug.contains("user@example.com"), "{debug}");
        let settings = SchedulerSettings {
            scheduler: Scheduler {
                tasks: vec![t],
                enabled: true,
            },
        };
        assert!(settings.rows().iter().any(|r| r.label == "Password Policy"));
        let mut t = mk("a");
        t.name = "Basic Settings".into();
        assert!(format!("{t:?}").contains("Basic Settings"));
    }

    #[test]
    fn bundle_bounded_debug_validate_and_transitions() {
        let mut t = mk("a");
        t.name = "n".repeat(100_000);
        assert!(t.validate().is_err());
        assert!(format!("{t:?}").len() < 1000);
        let mut t = mk("a");
        t.args = vec!["x".repeat(100_000)];
        assert!(t.validate().is_err());
        assert!(format!("{t:?}").len() < 1000);
        let sched = Scheduler {
            tasks: (0..100).map(|i| mk(&format!("t{i}"))).collect(),
            enabled: true,
        };
        assert!(format!("{sched:?}").len() < 4000);
        // Flood identity transitions refuse bounded.
        let mut sched = Scheduler {
            tasks: vec![mk("a")],
            enabled: true,
        };
        let flood = "x".repeat(100_000);
        assert!(format!("{:?}", sched.remove(&flood).unwrap_err()).len() < 200);
        assert!(sched.set_enabled(&flood, false).is_err());
        assert!(sched
            .record_run(&flood, DateTime::new(2026, 1, 1, 0, 0).unwrap(), 0)
            .is_err());
        // Representable-range transitions and validation.
        assert!(sched
            .record_run(
                "a",
                DateTime {
                    year: 10000,
                    month: 1,
                    day: 1,
                    hour: 0,
                    min: 0
                },
                0
            )
            .is_err());
        let mut t = mk("a");
        t.last_run = Some(DateTime {
            year: 2026,
            month: 2,
            day: 30,
            hour: 0,
            min: 0,
        });
        assert!(t.validate().is_err());
        let anchor = DateTime {
            year: 10000,
            month: 1,
            day: 1,
            hour: 0,
            min: 0,
        };
        assert!(Trigger::Interval {
            minutes: 60,
            anchor
        }
        .validate()
        .is_err());
        // Due/event aggregate caps on a forged list.
        let forged = Scheduler {
            tasks: (0..300).map(|i| mk(&format!("t{i}"))).collect(),
            enabled: true,
        };
        let now = DateTime::new(2026, 12, 18, 10, 0).unwrap();
        assert_eq!(forged.due_tasks(now).len(), MAX_TASKS);
        let mut forged_event = forged.clone();
        for t in &mut forged_event.tasks {
            t.trigger = Trigger::AtLogon;
        }
        assert_eq!(forged_event.event_tasks(Trigger::AtLogon).len(), MAX_TASKS);
    }

    #[test]
    fn bundle_serializer_budget_and_exact_round_trip() {
        // Exact argv round-trip: trailing NBSP, literal
        // percent spellings, spaces, equals, benign Unicode.
        let mut s = Scheduler {
            tasks: Vec::new(),
            enabled: true,
        };
        let mut t = mk("a");
        t.name = "Café Backup".into();
        t.args = vec![
            "foo\u{a0}".into(),
            "%0A".into(),
            "%3D".into(),
            "a b=c".into(),
            "%".into(),
        ];
        s.add(t).unwrap();
        let parsed = Scheduler::from_text(&s.to_text());
        assert_eq!(parsed.dropped, 0);
        assert_eq!(parsed.scheduler, s);
        // Aggregate budget: add refuses before the text
        // budget is exceeded, and what was added reparses
        // whole.
        let big = |id: &str| {
            let mut t = mk(id);
            t.args = vec!["a".repeat(MAX_ARG_LEN); MAX_ARGS];
            t
        };
        let mut s = Scheduler {
            tasks: Vec::new(),
            enabled: true,
        };
        let mut added = 0;
        while s.add(big(&format!("t{added}"))).is_ok() {
            added += 1;
            assert!(added < MAX_TASKS);
        }
        assert!(added >= 1 && added < 32, "added={added}");
        assert!(s.to_text().len() <= MAX_TEXT_BYTES);
        let parsed = Scheduler::from_text(&s.to_text());
        assert_eq!(parsed.dropped, 0);
        assert_eq!(parsed.scheduler.tasks.len(), added);
        // Forged over-budget list: bounded output, honest
        // truncation marker counted on reparse.
        let forged = Scheduler {
            tasks: (0..20).map(|i| big(&format!("t{i}"))).collect(),
            enabled: true,
        };
        let text = forged.to_text();
        assert!(text.len() <= MAX_TEXT_BYTES, "{}", text.len());
        assert!(text.contains("# scheduler.truncated="));
        let parsed = Scheduler::from_text(&text);
        assert!(parsed.dropped >= 1);
        assert!(!parsed.scheduler.tasks.is_empty());
        // Canonical numbers only.
        assert_eq!(trigger_from_text("daily:+9:00"), None);
        assert_eq!(trigger_from_text("daily:009:00"), None);
        assert!(trigger_from_text("daily:9:00").is_some());
        let text = format!("{}task.a.last_run=+123\n", task_text("true", "skip"));
        assert!(Scheduler::from_text(&text).scheduler.tasks.is_empty());
        let text = format!("{}task.a.last_result=007\n", task_text("true", "skip"));
        assert!(Scheduler::from_text(&text).scheduler.tasks.is_empty());
    }
}
