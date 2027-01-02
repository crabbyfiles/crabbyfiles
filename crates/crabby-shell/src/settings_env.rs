//! Settings complete-OS depth: Advanced System Settings —
//! environment variables editor model.
//!
//! The classic `sysdm.cpl (Advanced)` applet edits two scopes of
//! environment variables: per-user and system-wide, user values
//! shadowing system values of the same name. Crabby keeps
//! environment in plain local config files; this module is the
//! pure model an editor UI drives — validation, shadowing,
//! `$VAR` expansion preview, PATH-list editing, and bounded
//! text serialization. It performs no I/O and never mutates the
//! process environment: applying a set is the integrator's job,
//! through the normal confirmation-gated settings path, and a
//! changed variable only takes effect for newly started
//! processes (the model says so in its row descriptions).
//!
//! Hardened transitions: identities and values carrying
//! invisible/default-ignorable material (the whole Cf class,
//! fillers, Braille blank, tags, variation selectors, bidi and
//! format controls) are refused, never sanitized into a
//! different variable; folded duplicates (case, separator,
//! fullwidth, combining, invisible, confusable, accented,
//! circled, leet spellings) shadow restrictively and never
//! grant a respelling. Config keys judge folded and restrict,
//! never grant: a respelled or wrong-typed preference fails
//! closed, duplicates merge most-restrictive in either order,
//! and loader/startup injection variables are tombstoned by
//! any respelling. Serialization is aggregate-bounded,
//! injection-proof, and reparses to the tightened state;
//! benign state round-trips exactly. Environment values are
//! credential-adjacent: secret-shaped names or values never
//! echo raw in Debug, rows, labels, or audit text, and every
//! render is bounded with judge-before-cap/clone. The executor
//! judges each argv leg (canonical name/value, folded refused
//! variables, chained credential flags) under an aggregate
//! byte budget. Owed verification is named in
//! [`TESTING_BACKLOG_OWED`] and is not claimed done.

/// Owed verification, named in every bundle report:
/// real-hardware environment smoke on Windows/macOS/Linux
/// (user-scope apply read-back, new-process inheritance,
/// system-scope refusal, screen-reader announcement).
/// Owner: chief/hardware. Not claimed done.
pub const TESTING_BACKLOG_OWED: &str = "owner chief/hardware: real-hardware environment smoke on Windows/macOS/Linux (user-scope apply read-back, new-process inheritance, system-scope refusal, screen-reader announcement); not claimed done";

pub const MAX_VARS_PER_SCOPE: usize = 512;
pub const MAX_NAME_LEN: usize = 128;
pub const MAX_VALUE_LEN: usize = 4096;
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
pub const MAX_EXPAND_DEPTH: usize = 8;
/// Hard cap on expanded output bytes. Depth alone does not
/// bound output: a chain of doubling variables (`A=$B$B`,
/// `B=$C$C`, ...) expands exponentially within the depth cap.
pub const MAX_EXPAND_OUTPUT_BYTES: usize = 64 * 1024;
/// Hard cap on total input bytes processed across the whole
/// expansion recursion (the work budget). Exhausting either
/// budget truncates and flags [`Expansion::truncated`].
pub const MAX_EXPAND_WORK_BYTES: usize = 256 * 1024;
/// Aggregate byte budget for the merged effective view;
/// entries past it are dropped, never partially served.
pub const MAX_EFFECTIVE_BYTES: usize = 256 * 1024;
/// Most unresolved names an expansion reports.
pub const MAX_UNRESOLVED: usize = 64;
/// Most PATH entries / issues materialized from one value.
pub const MAX_PATH_ENTRIES: usize = 512;
pub const MAX_PATH_ISSUES: usize = 128;
/// Aggregate argv byte budget for one executor run; legs
/// past it are refused as one summary, never applied.
pub const MAX_EXECUTOR_BYTES: usize = 256 * 1024;

/// Unicode general category Cf (format) characters, by range.
/// Note: these invisible/combining tables are pinned to the
/// Unicode version current when written; on a Unicode bump,
/// re-check the Cf/default-ignorable and combining-mark ranges
/// for newly assigned code points. Key folding below also drops
/// every unmapped character, so a newly assigned mark still
/// cannot respell a restrictive key past the fold.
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
/// selectors, tags (whole U+E0000..=U+E0FFF block), alphanumeric
/// fillers (U+115F/U+1160/U+3164/U+FFA0), Braille blank U+2800,
/// Khmer inherent, grapheme joiner, unassigned Specials, and
/// Zl/Zp separators.
pub fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
            '\u{034f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180d}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2065}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{e0000}'..='\u{e0fff}'
        )
}

fn has_forbidden_text_char(text: &str) -> bool {
    // Tab is benign environment material; every other
    // control and the whole invisible class are forbidden.
    text.chars()
        .any(|c| (c.is_control() && c != '\t') || is_invisible_char(c))
}

fn sanitize(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars.saturating_mul(4).saturating_add(64))
        .filter(|c| !(c.is_control() && *c != '\t') && !is_invisible_char(*c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn tail_hash(text: &str) -> u64 {
    let bytes = text.as_bytes();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in bytes
        .iter()
        .take(256)
        .chain(bytes[bytes.len().saturating_sub(256)..].iter())
    {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Render at most `max_chars` clean chars; overflow keeps head,
/// true byte length, and a tail hash. Benign in-cap text with no
/// control/invisible or credential-shaped material is exact;
/// credential-shaped values are redacted (see below).
fn bounded_render(text: &str, max_chars: usize) -> String {
    if text.len() <= max_chars.saturating_mul(4).saturating_add(128)
        && text.chars().take(max_chars + 1).count() <= max_chars
        && !has_forbidden_text_char(text)
    {
        return redact_credentials(text);
    }
    let head = redact_credentials(&sanitize(text, max_chars));
    format!("{head}...({} bytes, {:016x})", text.len(), tail_hash(text))
}

/// Bound a hostile string before echoing it in a message/Debug.
pub fn bounded_echo(text: &str) -> String {
    bounded_render(text, 32)
}

/// Credential-shaped values never echo through a render: a
/// marker word (`password`, `token`, `api-key`, `bearer`, ...)
/// followed by an assignment or a space-separated value, and
/// URL userinfo passwords, redact the value. The marker itself
/// and benign text (`guest helper`, `tokenizer`, a lone
/// `password`) are exact. Callers pass only bounded text (a
/// short string or a sanitized head), so the scan is linear in
/// a bounded input; a secret extending past the head is cut
/// with the head and its in-head part redacts.
fn redact_credentials(text: &str) -> String {
    // URL userinfo: scheme://user:password@host. Judge every
    // authority in the text; a benign first URL must not shield
    // a credential-bearing later URL.
    let mut redacted = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while let Some(relative_scheme_end) = text[cursor..].find("://") {
        let scheme_end = cursor + relative_scheme_end;
        let authority_start = scheme_end + 3;
        let rest = &text[authority_start..];
        let seg_len = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(rest.len());
        let segment = &rest[..seg_len];
        let credential_span = segment.rfind('@').and_then(|at| {
            segment[..at]
                .find(':')
                .map(|colon| (authority_start + colon + 1, authority_start + at))
        });
        if let Some((start, end)) = credential_span {
            redacted.push_str(&text[cursor..start]);
            redacted.push_str("[redacted]");
            cursor = end;
        } else {
            // Advance only past this scheme delimiter, not to
            // the segment end: a later authority may be glued
            // to this one by a comma, backslash, semicolon,
            // quote, or no separator at all, putting its
            // scheme colon inside this segment and its slashes
            // at the segment end. Rescanning from the authority
            // start judges that later authority too, and still
            // makes progress because the authority start is
            // past the current scheme delimiter.
            redacted.push_str(&text[cursor..authority_start]);
            cursor = authority_start;
        }
    }
    redacted.push_str(&text[cursor..]);
    let text = redacted;
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let byte_at = |i: usize| chars.get(i).map(|(b, _)| *b).unwrap_or(text.len());
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i].1;
        if !c.is_alphanumeric() || is_invisible_char(c) {
            out.push(c);
            i += 1;
            continue;
        }
        // One word, with internal `-`/`_`/`.` between letters
        // (`api-key`, `user_password`) and encoded letters or
        // separators inside it (`pass%77ord`, `pass&#119;ord`
        // judge as `password`; an encoded assignment separator
        // ends the word and is judged in the lookahead below).
        let word_start = i;
        let mut j = i;
        while j < chars.len() {
            let wc = chars[j].1;
            if wc.is_alphanumeric() && !is_invisible_char(wc) {
                j += 1;
            } else if matches!(wc, '-' | '_' | '.')
                && j + 1 < chars.len()
                && chars[j + 1].1.is_alphanumeric()
            {
                j += 1;
            } else if matches!(wc, '%' | '&') {
                match crate::settings_change_history::credential_escape_at(&text[byte_at(j)..]) {
                    Some((len, decoded))
                        if (decoded.is_alphanumeric()
                            || matches!(decoded, '-' | '_' | '.' | '%' | '&'))
                            && j + len < chars.len()
                            && (chars[j + len].1.is_alphanumeric()
                                || matches!(chars[j + len].1, '%' | '&')) =>
                    {
                        j += len;
                    }
                    // Escape-shaped shield inside or after
                    // the name (`pass&#` plus multibyte
                    // symbols plus `=value`): part of the
                    // marker spelling, no name letters, so
                    // the assignment/value after it judges
                    // against the name as spelled and the
                    // benign twin stays exact.
                    _ => match crate::settings_change_history::credential_escape_shield_len(
                        &text[byte_at(j)..],
                    ) {
                        Some((_, char_len)) => j += char_len,
                        None => break,
                    },
                }
            } else {
                break;
            }
        }
        let word = &text[byte_at(word_start)..byte_at(j)];
        let decoded_word = crate::settings_change_history::decode_credential_escapes(word);
        let components: Vec<String> = decoded_word
            .split(['-', '_', '.'])
            .map(|part| {
                part.chars()
                    .filter_map(|pc| {
                        fold_key_char(pc).or_else(|| {
                            pc.is_alphanumeric()
                                .then(|| pc.to_lowercase().next().unwrap_or(pc))
                        })
                    })
                    .collect()
            })
            .collect();
        let marker_name = crate::settings_change_history::credential_name_judgement(&components);
        // Look ahead for `=value`, `: value`, `%3Dvalue`, or a
        // space-separated value.
        let mut k = j;
        while k < chars.len() && chars[k].1 == ' ' {
            k += 1;
        }
        let mut had_space = k > j;
        let mut assignment = false;
        let mut value_at = k;
        if k < chars.len() && matches!(chars[k].1, '=' | ':' | '\u{ff1d}' | '\u{ff1a}') {
            assignment = true;
            value_at = k + 1;
        } else if k < chars.len() {
            // Encoded assignment/space separator (`%3D`, `%3A`,
            // `&#61;`, `%20`) judges as its decoded twin.
            if let Some((len, decoded)) =
                crate::settings_change_history::credential_escape_at(&text[byte_at(k)..])
            {
                if matches!(decoded, '=' | ':') {
                    assignment = true;
                    value_at = k + len;
                } else if decoded == ' ' {
                    had_space = true;
                    value_at = k + len;
                }
            }
        }
        if assignment {
            while value_at < chars.len() && chars[value_at].1 == ' ' {
                value_at += 1;
            }
        }
        // The value word, folded, for the benign exemption:
        // boolean/policy values (`password=true`) and policy
        // nouns (`password manager`, `password on wake`) are
        // not credential material and stay exact.
        let value_word: String = {
            let mut v = String::new();
            let mut vi = value_at;
            if vi < chars.len() && matches!(chars[vi].1, '"' | '\'') {
                vi += 1;
            }
            while vi < chars.len() && chars[vi].1.is_alphanumeric() && v.len() < 24 {
                if let Some(m) = fold_key_char(chars[vi].1) {
                    v.push(m);
                }
                vi += 1;
            }
            v
        };
        let marker = marker_name
            && (assignment || had_space)
            && !crate::settings_change_history::credential_benign_value(&value_word, assignment);
        let value_present = value_at < chars.len()
            && !matches!(
                chars[value_at].1,
                ' ' | ',' | ';' | ')' | ']' | '}' | '>' | '&'
            );
        if !marker || !value_present {
            out.push_str(word);
            i = j;
            continue;
        }
        // Keep the marker and separator exact; redact the value.
        out.push_str(&text[byte_at(word_start)..byte_at(value_at)]);
        let quote = matches!(chars[value_at].1, '"' | '\'').then(|| chars[value_at].1);
        if let Some(q) = quote {
            out.push(q);
            value_at += 1;
        }
        out.push_str("[redacted]");
        // The value is the whole phrase to the next delimiter,
        // not one token: a multi-word passphrase, a header
        // scheme plus blob (`authorization: Bearer <blob>`),
        // and a nested marker (`session cookie <blob>`) must
        // not leak past the first word.
        let mut end = value_at;
        while end < chars.len() {
            let vc = chars[end].1;
            let stop = match quote {
                Some(q) => vc == q,
                None => matches!(vc, ',' | ';' | ')' | ']' | '}' | '>' | '&' | '"' | '\''),
            };
            if stop {
                break;
            }
            end += 1;
        }
        if let Some(q) = quote {
            if end < chars.len() {
                out.push(q);
                end += 1;
            }
        }
        i = end;
    }
    out
}

fn bounded_debug_items<T>(items: &[T], render: impl Fn(&T) -> String) -> Vec<String> {
    let mut out: Vec<String> = items.iter().take(8).map(|i| render(i)).collect();
    if items.len() > 8 {
        out.push(format!("...({} total)", items.len()));
    }
    out
}

/// Combining-mark ranges (the same table the color/fonts key
/// fold uses). Marks outside these ranges are still dropped by
/// `fold_key_char`, which maps only known letter spellings and
/// drops everything else, so the category is covered
/// fold uses). Marks outside these ranges are still dropped by
/// `fold_key_char`, which maps only known letter spellings and
/// drops everything else, so the category is covered
/// generatively rather than by this list alone.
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

/// Fold one character of a config key (or a profile identity
/// being judged against a grant) to its ASCII identity letter,
/// or `None` for material that is dropped: control/invisible
/// padding, combining marks, separators, punctuation, and any
/// other unmapped character. Mapped spellings are the same
/// classes the color/fonts fold uses — case, fullwidth, circled,
/// Cyrillic/Greek confusables, accented Latin to its base —
/// extended generatively over the regular Unicode blocks
/// (parenthesized/regional/squared letters, mathematical
/// alphanumeric styles, Latin Extended) so a respelling is
/// judged as the key it imitates. Dropping unmapped material
/// means padding and marks never count toward any length bound
/// and can never shield a restrictive key. This fold judges
/// identity only; it never grants (callers require the exact
/// spelling for a grant).
fn fold_key_char(c: char) -> Option<char> {
    if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
        return None;
    }
    let n = c as u32;
    // Regular letter blocks, by formula: fullwidth, circled and
    // parenthesized letters, regional indicators, squared and
    // negative circled/squared letters.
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
        // Mathematical alphanumeric styles: thirteen blocks of
        // capital A-Z followed by small a-z (a few holes are
        // reserved code points; folding them is restrictive
        // only, never a grant).
        0x1d400..=0x1d6a3 => {
            let offset = (n - 0x1d400) % 52;
            Some(if offset < 26 { offset } else { offset - 26 })
        }
        _ => None,
    };
    if let Some(offset) = block_letter {
        return char::from_u32(u32::from(b'a') + offset);
    }
    if c.is_ascii_alphanumeric() {
        return Some(c.to_ascii_lowercase());
    }
    // Fullwidth digits/punctuation fold like their ASCII twins;
    // punctuation then drops below.
    let c = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(n - 0xfee0).unwrap_or(c),
        _ => c,
    };
    if c.is_ascii_alphanumeric() {
        return Some(c.to_ascii_lowercase());
    }
    let mapped = match c {
        // Cyrillic lookalikes of Latin letters (small + capital),
        // the color/fonts table plus its capital twins.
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
        '\u{0437}' | '\u{0417}' => '3',
        '\u{043b}' | '\u{041b}' | '\u{043f}' | '\u{041f}' => 'n',
        '\u{0446}' | '\u{0426}' => 'u',
        '\u{0447}' | '\u{0427}' => '4',
        '\u{0448}' | '\u{0428}' | '\u{0449}' | '\u{0429}' => 'w',
        '\u{0431}' | '\u{0411}' => '6',
        '\u{0436}' | '\u{0416}' => 'x',
        '\u{0438}' | '\u{0418}' | '\u{0439}' | '\u{0419}' => 'n',
        '\u{0452}' | '\u{0402}' => 'b',
        '\u{0453}' | '\u{0403}' => 'r',
        '\u{045a}' | '\u{040a}' => 'h',
        '\u{045b}' | '\u{040b}' => 'h',
        '\u{045c}' | '\u{040c}' => 'k',
        '\u{045e}' | '\u{040e}' => 'y',
        '\u{045f}' | '\u{040f}' => 'u',
        // Greek lookalikes of Latin letters (small + capital).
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
        // Accented Latin folds to its base letter: Latin-1,
        // Latin Extended-A/B letter groups, and the Latin
        // Extended Additional base-letter ranges.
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
        | '\u{1e9b}' => 's',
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
        '\u{017f}' => 's',
        // Latin Extended-B and IPA letter spellings of the
        // same base letters (horn/stroke/hook forms included).
        '\u{0250}'..='\u{0252}' | '\u{023a}' | '\u{028c}' => 'a',
        '\u{0180}'..='\u{0185}' | '\u{0253}' => 'b',
        '\u{0187}'..='\u{0188}' | '\u{0255}' | '\u{023b}'..='\u{023c}' => 'c',
        '\u{0189}'..='\u{018c}' | '\u{0256}'..='\u{0257}' => 'd',
        '\u{018e}'..='\u{0190}'
        | '\u{0258}'..='\u{025e}'
        | '\u{0246}'..='\u{0247}'
        | '\u{029a}' => 'e',
        '\u{0191}'..='\u{0192}' => 'f',
        '\u{0193}' | '\u{0260}'..='\u{0261}' | '\u{029b}' => 'g',
        '\u{0265}'..='\u{0267}' => 'h',
        '\u{0196}'..='\u{0197}' | '\u{0268}'..='\u{0269}' => 'i',
        '\u{025f}' | '\u{0248}'..='\u{0249}' => 'j',
        '\u{0198}'..='\u{0199}' => 'k',
        '\u{019a}' | '\u{026b}'..='\u{026e}' | '\u{023d}' => 'l',
        '\u{019c}' | '\u{026f}'..='\u{0271}' => 'm',
        '\u{019d}'..='\u{019e}' | '\u{0272}'..='\u{0273}' => 'n',
        '\u{019f}'..='\u{01a1}' | '\u{0275}'..='\u{0278}' | '\u{0254}' => 'o',
        '\u{01a4}'..='\u{01a5}' => 'p',
        '\u{024a}'..='\u{024b}' | '\u{02a0}' => 'q',
        '\u{01a6}' | '\u{0279}'..='\u{027d}' | '\u{0281}' | '\u{024c}'..='\u{024d}' => 'r',
        '\u{01a9}'..='\u{01aa}' | '\u{0282}'..='\u{0283}' | '\u{0286}' | '\u{023f}' => 's',
        '\u{01ab}'..='\u{01ae}' | '\u{0287}'..='\u{0288}' | '\u{023e}' => 't',
        '\u{01af}'..='\u{01b1}' | '\u{0289}'..='\u{028a}' => 'u',
        '\u{01b2}' | '\u{028b}' => 'v',
        '\u{01b3}'..='\u{01b4}' | '\u{028e}' | '\u{024e}'..='\u{024f}' => 'y',
        '\u{01b5}'..='\u{01b7}' | '\u{0290}'..='\u{0293}' | '\u{0240}' => 'z',
        // Small-capital and modifier spellings of Latin letters.
        '\u{1d00}' => 'a',
        '\u{0299}' => 'b',
        '\u{1d04}' => 'c',
        '\u{1d05}' => 'd',
        '\u{1d07}' => 'e',
        '\u{a730}' => 'f',
        '\u{0262}' => 'g',
        '\u{029c}' => 'h',
        '\u{026a}' => 'i',
        '\u{1d0a}' => 'j',
        '\u{1d0b}' => 'k',
        '\u{029f}' => 'l',
        '\u{1d0d}' => 'm',
        '\u{0274}' => 'n',
        '\u{1d0f}' => 'o',
        '\u{1d18}' => 'p',
        '\u{0280}' => 'r',
        '\u{a731}' => 's',
        '\u{1d1b}' => 't',
        '\u{1d1c}' => 'u',
        '\u{1d20}' => 'v',
        '\u{1d21}' => 'w',
        '\u{028f}' => 'y',
        '\u{1d22}' => 'z',
        _ => return None,
    };
    Some(mapped)
}

/// Fold a key/identity to at most `max_folded` identity
/// characters; dropped padding/marks/separators do not count
/// toward the bound. `None` once the folded identity exceeds
/// the bound (it can then match no known key or stored
/// profile). The scan is linear in the input, which callers
/// have already bounded in total.
fn fold_identity_key(text: &str, max_folded: usize) -> Option<String> {
    let mut folded = String::new();
    for c in text.chars() {
        if let Some(mapped) = fold_key_char(c) {
            folded.push(mapped);
            if folded.len() > max_folded {
                return None;
            }
        }
    }
    Some(folded)
}

/// Bounded echo for identity/error construction: valid names
/// stay exact; floods keep head, true length, and tail hash.

/// Folded spellings of one key/name: the plain fold and the
/// leet fold (`LD_PRELO4D`, `expand_pr3view`), each bounded.
/// Dropped padding/separators/marks never count toward the
/// bound, so they cannot shield a restrictive respelling.
/// Percent/entity escapes decode before folding. Judgement
/// only: a folded match can restrict, never grant.
fn bounded_name(text: &str) -> String {
    bounded_render(text, 128)
}

fn fold_key_variants(text: &str, max_folded: usize) -> Vec<String> {
    // Judge before clone: decode only when an escape is
    // present; a padding flood is scanned, never cloned.
    let decoded: std::borrow::Cow<'_, str> = if text.contains(['%', '&']) {
        crate::settings_change_history::decode_credential_escapes(text).into()
    } else {
        text.into()
    };
    let mut variants = Vec::new();
    if let Some(plain) = fold_identity_key(&decoded, max_folded) {
        if !plain.is_empty() {
            variants.push(plain);
        }
    }
    let leet: String = decoded
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'i',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '6' => 'g',
            '7' => 't',
            '8' => 'b',
            other => other,
        })
        .collect();
    if let Some(folded) = fold_identity_key(&leet, max_folded) {
        if !folded.is_empty() && !variants.contains(&folded) {
            variants.push(folded);
        }
    }
    variants
}

fn folded_matches(text: &str, target_folded: &str) -> bool {
    fold_key_variants(text, target_folded.len().max(1))
        .iter()
        .any(|v| v == target_folded)
}

/// Loader/startup injection variables, refused in every
/// path (config, identity, serializer, executor): the same
/// session-wide code-loading class as `LD_PRELOAD`, including
/// interpreter/tool options and git config/command injection
/// (`GIT_CONFIG_*` sets arbitrary config for every later git
/// run; askpass/editor/exec-path run code directly).
const REFUSED_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "PYTHONSTARTUP",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONHOME",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_SSH",
    "PAGER",
    "LESSOPEN",
    "OPENSSL_CONF",
    "SSLKEYLOGFILE",
];

/// Folded refused-variable judgement: any respelling (case,
/// separator, fullwidth, combining, invisible, confusable,
/// accented, circled, leet, percent/entity escape) of a
/// refused variable, or of the `GIT_CONFIG_` family, judges
/// as that variable and restricts.
fn refused_var_name(name: &str) -> bool {
    // Judge before scan: a flood name folds to nothing known
    // only after its folded identity exceeds the longest
    // refused spelling; dropped padding cannot shield it.
    let variants = fold_key_variants(name, 64);
    debug_assert_eq!(REFUSED_VARS.len(), 36);
    const REFUSED_FOLDED: &[&str] = &[
        "ldpreload",
        "ldlibrarypath",
        "ldaudit",
        "dyldinsertlibraries",
        "dyldlibrarypath",
        "pythonstartup",
        "bashenv",
        "env",
        "zdotdir",
        "nodeoptions",
        "pythonpath",
        "pythonhome",
        "rubyopt",
        "rubylib",
        "perl5opt",
        "perl5lib",
        "javatooloptions",
        "javaoptions",
        "jdkjavaoptions",
        "gitsshcommand",
        "gitexternaldiff",
        "gitpager",
        "gitconfigglobal",
        "gitconfigsystem",
        "gitconfignosystem",
        "gitaskpass",
        "sshaskpass",
        "giteditor",
        "gitsequenceeditor",
        "gitexecpath",
        "gittemplatedir",
        "gitssh",
        "pager",
        "lessopen",
        "opensslconf",
        "sslkeylogfile",
    ];
    variants
        .iter()
        .any(|v| v.starts_with("gitconfig") || REFUSED_FOLDED.contains(&v.as_str()))
}

/// Credential-shaped variable name, by the shared category
/// judgement over folded components (split, joined, leet,
/// escape-decoded spellings judge alike; benign topic
/// compounds such as `SESSION_TIMEOUT` stand).
fn credential_name_shaped(name: &str) -> bool {
    let decoded: std::borrow::Cow<'_, str> = if name.contains(['%', '&']) {
        crate::settings_change_history::decode_credential_escapes(name).into()
    } else {
        name.into()
    };
    let components: Vec<String> = decoded
        .split(|c: char| !c.is_alphanumeric() && !is_invisible_char(c))
        .filter_map(|part| fold_identity_key(part, 64))
        .filter(|part| !part.is_empty())
        .collect();
    crate::settings_change_history::credential_name_judgement(&components)
}

/// Secret-shaped value judgement: credential material by the
/// shared redaction judge (assignment, bearer/basic, URL
/// userinfo, folded/split/leet/entity/percent/fullwidth
/// markers), a private-key header, or a bare JWT shape.
/// Judged on a bounded head window; material past the window
/// is never rendered either.
fn secret_shaped_value(name: &str, value: &str) -> bool {
    if credential_name_shaped(name) {
        return true;
    }
    let head: String = value.chars().take(1024).collect();
    if redact_credentials(&head) != head {
        return true;
    }
    let folded = fold_key_variants(&head, 1024);
    if folded.iter().any(|v| v.contains("privatekey")) {
        return true;
    }
    let trimmed = value.trim();
    let mut parts = trimmed.split('.');
    let jwt = trimmed.len() >= 24
        && matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), Some(c), None)
                if [a, b, c].iter().all(|p| {
                    p.len() >= 4
                        && p.bytes()
                            .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'-' | b'_'))
                })
        );
    if jwt {
        return true;
    }
    // Bare credential token: one long alphanumeric word
    // mixing letters and digits, no path/word separators.
    trimmed.len() >= 12
        && trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
        && trimmed.bytes().any(|b| b.is_ascii_alphabetic())
        && trimmed.bytes().any(|b| b.is_ascii_digit())
}

/// Render one variable value for Debug/rows/labels:
/// secret-shaped values redact whole; benign values render
/// bounded and exact when short.
fn render_value(name: &str, value: &str) -> String {
    if secret_shaped_value(name, value) {
        "[redacted]".to_string()
    } else {
        bounded_render(value, 64)
    }
}

fn canonical_value(value: &str) -> bool {
    value.len() <= MAX_VALUE_LEN && !has_forbidden_text_char(value)
}

/// One servable entry: portable name, bounded clean value,
/// and not a refused injection variable under any spelling.
/// Forged public-field entries failing this are never served
/// by identity, search, serializer, digest, or executor.
fn canonical_entry(var: &EnvVar) -> bool {
    valid_name(&var.name) && canonical_value(&var.value) && !refused_var_name(&var.name)
}

/// First-canonical-copy view of one scope under the scan cap:
/// folded duplicates after the first are shadowed and never
/// served under their respelling.
fn canonical_scope(vars: &[EnvVar]) -> Vec<&EnvVar> {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut out = Vec::new();
    for var in vars.iter().take(MAX_VARS_PER_SCOPE) {
        if !canonical_entry(var) {
            continue;
        }
        let folds = fold_key_variants(&var.name, MAX_NAME_LEN);
        if folds.iter().any(|f| seen.contains(f)) {
            continue;
        }
        seen.extend(folds);
        out.push(var);
    }
    out
}

fn folded_shadowed<'a>(vars: &[&'a EnvVar], name: &str) -> bool {
    let folds = fold_key_variants(name, MAX_NAME_LEN);
    vars.iter().any(|v| {
        fold_key_variants(&v.name, MAX_NAME_LEN)
            .iter()
            .any(|f| folds.contains(f))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    User,
    System,
}

impl Scope {
    pub fn slug(self) -> &'static str {
        match self {
            Scope::User => "user",
            Scope::System => "system",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Scope::User => "User variables",
            Scope::System => "System variables",
        }
    }
    pub fn from_slug(s: &str) -> Option<Scope> {
        match s {
            "user" => Some(Scope::User),
            "system" => Some(Scope::System),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct EnvVar {
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for EnvVar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bounded, redacted Debug: a forged flood or a
        // secret-shaped value never echoes raw.
        f.debug_struct("EnvVar")
            .field("name", &bounded_render(&self.name, 64))
            .field("value", &render_value(&self.name, &self.value))
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum EnvError {
    InvalidName(String),
    ValueTooLong { name: String, len: usize },
    ValueHasControl { name: String },
    ScopeFull(Scope),
    NotFound { scope: Scope, name: String },
}

impl std::fmt::Display for EnvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnvError::InvalidName(n) => {
                write!(f, "invalid variable name: {n:?}", n = bounded_echo(&n))
            }
            EnvError::ValueTooLong { name, len } => {
                write!(
                    f,
                    "value for {name:?} is {len} bytes (max {MAX_VALUE_LEN})",
                    name = bounded_echo(&name)
                )
            }
            EnvError::ValueHasControl { name } => {
                write!(
                    f,
                    "value for {name:?} contains control characters",
                    name = bounded_echo(&name)
                )
            }
            EnvError::ScopeFull(s) => {
                write!(
                    f,
                    "{} scope already holds {MAX_VARS_PER_SCOPE} variables",
                    s.slug()
                )
            }
            EnvError::NotFound { scope, name } => {
                write!(
                    f,
                    "no {} variable named {name:?}",
                    scope.slug(),
                    name = bounded_echo(&name)
                )
            }
        }
    }
}
impl std::fmt::Debug for EnvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnvError::InvalidName(n) => f
                .debug_tuple("InvalidName")
                .field(&bounded_name(n))
                .finish(),
            EnvError::ValueTooLong { name, len } => f
                .debug_struct("ValueTooLong")
                .field("name", &bounded_name(name))
                .field("len", len)
                .finish(),
            EnvError::ValueHasControl { name } => f
                .debug_struct("ValueHasControl")
                .field("name", &bounded_name(name))
                .finish(),
            EnvError::ScopeFull(s) => f.debug_tuple("ScopeFull").field(s).finish(),
            EnvError::NotFound { scope, name } => f
                .debug_struct("NotFound")
                .field("scope", scope)
                .field("name", &bounded_name(name))
                .finish(),
        }
    }
}
impl std::error::Error for EnvError {}

/// Portable variable name: `[A-Za-z_][A-Za-z0-9_]*`, bounded.
/// Names are case-sensitive (POSIX semantics); the editor shows
/// both scopes verbatim rather than folding case like Windows.
pub fn valid_name(name: &str) -> bool {
    // Length judged before any scan or clone.
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn validate(name: &str, value: &str) -> Result<(), EnvError> {
    // Judge before clone: error payloads store only the
    // bounded render of a hostile name.
    if !valid_name(name) || refused_var_name(name) {
        return Err(EnvError::InvalidName(bounded_name(name)));
    }
    if value.len() > MAX_VALUE_LEN {
        return Err(EnvError::ValueTooLong {
            name: bounded_name(name),
            len: value.len(),
        });
    }
    if has_forbidden_text_char(value) {
        return Err(EnvError::ValueHasControl {
            name: bounded_name(name),
        });
    }
    Ok(())
}

/// The two scopes. Each scope keeps insertion order for display;
/// lookups are exact-name.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EnvSet {
    pub user: Vec<EnvVar>,
    pub system: Vec<EnvVar>,
}

impl std::fmt::Debug for EnvSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvSet")
            .field(
                "user",
                &bounded_debug_items(&self.user, |v| format!("{v:?}")),
            )
            .field(
                "system",
                &bounded_debug_items(&self.system, |v| format!("{v:?}")),
            )
            .finish()
    }
}

impl EnvSet {
    fn scope_vars(&self, scope: Scope) -> &Vec<EnvVar> {
        match scope {
            Scope::User => &self.user,
            Scope::System => &self.system,
        }
    }
    fn scope_vars_mut(&mut self, scope: Scope) -> &mut Vec<EnvVar> {
        match scope {
            Scope::User => &mut self.user,
            Scope::System => &mut self.system,
        }
    }

    pub fn get_in(&self, scope: Scope, name: &str) -> Option<&str> {
        // Query judged before scan; only canonical entries
        // serve, and a folded-shadowed respelling never does.
        if !valid_name(name) {
            return None;
        }
        canonical_scope(self.scope_vars(scope))
            .into_iter()
            .find(|v| v.name == name)
            .map(|v| v.value.as_str())
    }

    /// Effective value: user scope shadows system scope,
    /// including folded shadowing (`PATH` shadows `Path`).
    pub fn get(&self, name: &str) -> Option<&str> {
        if !valid_name(name) {
            return None;
        }
        let user = canonical_scope(&self.user);
        if let Some(v) = user.iter().find(|v| v.name == name) {
            return Some(v.value.as_str());
        }
        if folded_shadowed(&user, name) {
            return None;
        }
        canonical_scope(&self.system)
            .into_iter()
            .find(|v| v.name == name)
            .map(|v| v.value.as_str())
    }

    /// Which scope supplies the effective value, if any.
    pub fn effective_scope(&self, name: &str) -> Option<Scope> {
        if !valid_name(name) {
            return None;
        }
        let user = canonical_scope(&self.user);
        if user.iter().any(|v| v.name == name) {
            Some(Scope::User)
        } else if folded_shadowed(&user, name) {
            None
        } else if canonical_scope(&self.system).iter().any(|v| v.name == name) {
            Some(Scope::System)
        } else {
            None
        }
    }

    pub fn set(&mut self, scope: Scope, name: &str, value: &str) -> Result<(), EnvError> {
        validate(name, value)?;
        let vars = self.scope_vars_mut(scope);
        // Forged floods past the scan cap are dropped, never
        // scanned or served; benign scopes are untouched.
        vars.truncate(MAX_VARS_PER_SCOPE);
        let folds = fold_key_variants(name, MAX_NAME_LEN);
        let exact = vars.iter().position(|v| v.name == name);
        let folded_twin = vars.iter().any(|v| {
            v.name != name
                && fold_key_variants(&v.name, MAX_NAME_LEN)
                    .iter()
                    .any(|f| folds.contains(f))
        });
        if exact.is_none() && folded_twin {
            // A respelling never creates a second identity.
            return Err(EnvError::InvalidName(bounded_name(name)));
        }
        if let Some(pos) = exact {
            vars[pos].value = value.to_string();
            // Consume forged exact/folded twins: success
            // leaves exactly one entry for the identity.
            let mut kept = false;
            vars.retain(|v| {
                let twin = v.name == name
                    || fold_key_variants(&v.name, MAX_NAME_LEN)
                        .iter()
                        .any(|f| folds.contains(f));
                if twin {
                    if kept {
                        return false;
                    }
                    kept = true;
                }
                true
            });
            return Ok(());
        }
        if vars.len() >= MAX_VARS_PER_SCOPE {
            return Err(EnvError::ScopeFull(scope));
        }
        vars.push(EnvVar {
            name: name.to_string(),
            value: value.to_string(),
        });
        Ok(())
    }

    pub fn remove(&mut self, scope: Scope, name: &str) -> Result<EnvVar, EnvError> {
        if !valid_name(name) {
            return Err(EnvError::NotFound {
                scope,
                name: bounded_name(name),
            });
        }
        let vars = self.scope_vars_mut(scope);
        vars.truncate(MAX_VARS_PER_SCOPE);
        // Only the canonical winner removes; a folded-shadowed
        // respelling is not found and removes nothing.
        let winner = canonical_scope(vars)
            .into_iter()
            .find(|v| v.name == name)
            .map(|v| v.value.clone());
        match winner {
            Some(value) => {
                let folds = fold_key_variants(name, MAX_NAME_LEN);
                vars.retain(|v| {
                    v.name != name
                        && !fold_key_variants(&v.name, MAX_NAME_LEN)
                            .iter()
                            .any(|f| folds.contains(f))
                });
                Ok(EnvVar {
                    name: name.to_string(),
                    value,
                })
            }
            None => Err(EnvError::NotFound {
                scope,
                name: bounded_name(name),
            }),
        }
    }

    /// Merged effective view, sorted by name, with the
    /// supplying scope — what a newly started process would
    /// inherit. Canonical entries only, folded shadowing
    /// applied, aggregate-bounded.
    pub fn effective(&self) -> Vec<(String, String, Scope)> {
        let user = canonical_scope(&self.user);
        let mut merged: Vec<(&EnvVar, Scope)> = canonical_scope(&self.system)
            .into_iter()
            .filter(|v| !folded_shadowed(&user, &v.name))
            .map(|v| (v, Scope::System))
            .collect();
        merged.extend(user.into_iter().map(|v| (v, Scope::User)));
        merged.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        let mut budget = MAX_EFFECTIVE_BYTES;
        let mut out = Vec::new();
        for (var, scope) in merged {
            let cost = var.name.len() + var.value.len();
            if cost > budget {
                continue;
            }
            budget -= cost;
            out.push((var.name.clone(), var.value.clone(), scope));
        }
        out
    }

    /// Expand `$VAR` and `${VAR}` against the effective view.
    /// Unknown names expand to empty (shell semantics) and are
    /// reported so the editor can warn instead of silently
    /// blanking. `$$` is a literal dollar. Recursion is depth-
    /// capped; a self-referential variable stops expanding at
    /// the cap and is reported as unresolved. Only canonical
    /// entries resolve; invisible/control material in the
    /// literal input is dropped and flagged, never echoed.
    pub fn expand(&self, value: &str) -> Expansion {
        // Effective map built once (bounded scans), so each
        // reference is a hash lookup, never a scope rescan.
        let user = canonical_scope(&self.user);
        let mut map: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
        for var in canonical_scope(&self.system) {
            if !folded_shadowed(&user, &var.name) {
                map.insert(var.name.as_str(), var.value.as_str());
            }
        }
        for var in user {
            map.insert(var.name.as_str(), var.value.as_str());
        }
        let mut unresolved = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut budget = ExpandBudget {
            output_left: MAX_EXPAND_OUTPUT_BYTES,
            work_left: MAX_EXPAND_WORK_BYTES,
            truncated: false,
        };
        let text = expand_inner(value, 0, &map, &mut unresolved, &mut seen, &mut budget);
        unresolved.sort();
        Expansion {
            text,
            unresolved,
            truncated: budget.truncated,
        }
    }

    // -------------------------------------------------- PATH lists

    /// Entries of a colon-separated list variable (PATH shape).
    /// Empty entries are kept and flagged by [`Self::path_issues`]
    /// because an empty entry means "current directory".
    /// Canonical values only, entry count capped.
    pub fn path_entries(&self, name: &str) -> Vec<String> {
        match self.get(name) {
            Some(v) if !v.is_empty() => v
                .split(':')
                .take(MAX_PATH_ENTRIES)
                .map(str::to_string)
                .collect(),
            _ => Vec::new(),
        }
    }

    pub fn path_issues(&self, name: &str) -> Vec<PathIssue> {
        let entries = self.path_entries(name);
        let mut issues = Vec::new();
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for (i, e) in entries.iter().enumerate() {
            if issues.len() >= MAX_PATH_ISSUES {
                break;
            }
            if e.is_empty() {
                issues.push(PathIssue::EmptyEntry { index: i });
            } else if !e.starts_with('/') && !e.starts_with('$') && !e.starts_with('~') {
                issues.push(PathIssue::RelativeEntry {
                    index: i,
                    entry: bounded_render(e, 128),
                });
            }
            if !e.is_empty() && !seen.insert(e.as_str()) && issues.len() < MAX_PATH_ISSUES {
                issues.push(PathIssue::DuplicateEntry {
                    index: i,
                    entry: bounded_render(e, 128),
                });
            }
        }
        issues
    }

    /// Rewrite a list variable in one scope with duplicates and
    /// empty entries removed, order preserved.
    pub fn dedupe_path(&mut self, scope: Scope, name: &str) -> Result<usize, EnvError> {
        let current = self
            .get_in(scope, name)
            .ok_or_else(|| EnvError::NotFound {
                scope,
                name: bounded_name(name),
            })?
            .to_string();
        let mut kept: Vec<&str> = Vec::new();
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut total = 0usize;
        for e in current.split(':').take(MAX_PATH_ENTRIES) {
            total += 1;
            if !e.is_empty() && seen.insert(e) {
                kept.push(e);
            }
        }
        let removed = total - kept.len();
        self.set(scope, name, &kept.join(":"))?;
        Ok(removed)
    }

    // -------------------------------------------------- text form

    /// `user.NAME=value` / `system.NAME=value` lines, `%`-escaped
    /// so values survive round-trip byte-exact. Canonical
    /// entries only (refused/invalid/folded-shadowed entries
    /// never serialize), aggregate-bounded to the parse cap so
    /// the output always reparses to the tightened state.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for (scope, vars) in [(Scope::User, &self.user), (Scope::System, &self.system)] {
            for var in canonical_scope(vars) {
                let line = format!("{}.{}={}", scope.slug(), var.name, esc(&var.value));
                let cost = line.len() + usize::from(!out.is_empty());
                if out.len() + cost > MAX_TEXT_BYTES {
                    continue;
                }
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(&line);
            }
        }
        out
    }

    /// Bounded parse: oversize text is refused whole (never a
    /// truncated prefix silently dropping variables); corrupt
    /// lines are skipped and counted. Only the exact canonical
    /// scope spelling grants an entry; folded respellings
    /// restrict (a refused-variable respelling tombstones its
    /// canonical twin in either order), folded duplicates keep
    /// the first copy, and encoded/invisible material in a key
    /// or value never bypasses judgement.
    pub fn from_text(text: &str) -> Result<ParsedEnv, EnvError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(EnvError::ValueTooLong {
                name: "<env text>".into(),
                len: text.len(),
            });
        }
        let mut set = EnvSet::default();
        let mut skipped = 0usize;
        let mut seen: [std::collections::HashSet<String>; 2] = Default::default();
        let mut tombstoned: [std::collections::HashSet<String>; 2] = Default::default();
        for raw_line in text.lines() {
            let line = raw_line.trim_start_matches([' ', '\t']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value_raw)) = line.split_once('=') else {
                skipped += 1;
                continue;
            };
            let key = key.trim_end_matches([' ', '\t']);
            let Some((scope_raw, name_raw)) = key.split_once('.') else {
                skipped += 1;
                continue;
            };
            let folded_scope = if folded_matches(scope_raw, "user") {
                Some(Scope::User)
            } else if folded_matches(scope_raw, "system") {
                Some(Scope::System)
            } else {
                None
            };
            // Refused-variable respelling tombstones the
            // identity in its folded scope, either order.
            if refused_var_name(name_raw) {
                if let Some(scope) = folded_scope {
                    let idx = scope as usize;
                    tombstoned[idx].extend(fold_key_variants(name_raw, MAX_NAME_LEN));
                    let folds = fold_key_variants(name_raw, MAX_NAME_LEN);
                    set.scope_vars_mut(scope).retain(|v| {
                        !fold_key_variants(&v.name, MAX_NAME_LEN)
                            .iter()
                            .any(|f| folds.contains(f))
                    });
                }
                skipped += 1;
                continue;
            }
            let Some(scope) = Scope::from_slug(scope_raw) else {
                skipped += 1;
                continue;
            };
            if !valid_name(name_raw) {
                skipped += 1;
                continue;
            }
            let idx = scope as usize;
            let folds = fold_key_variants(name_raw, MAX_NAME_LEN);
            if folds
                .iter()
                .any(|f| tombstoned[idx].contains(f) || seen[idx].contains(f))
            {
                skipped += 1;
                continue;
            }
            let Some(value) = unesc(value_raw) else {
                skipped += 1;
                continue;
            };
            // A name is claimed only once its set succeeds, so
            // a failed first line does not block a later valid
            // twin (refused-variable tombstones excepted).
            if set.set(scope, name_raw, &value).is_ok() {
                seen[idx].extend(folds);
            } else {
                skipped += 1;
            }
        }
        Ok(ParsedEnv { set, skipped })
    }
}

fn push_unresolved(
    unresolved: &mut Vec<String>,
    seen: &mut std::collections::HashSet<String>,
    budget: &mut ExpandBudget,
    name: &str,
) {
    // Judge before clone: valid names exact, hostile names
    // bounded; duplicates and floods capped and flagged.
    let rendered = if valid_name(name) {
        name.to_string()
    } else {
        bounded_render(name, 32)
    };
    if seen.contains(&rendered) {
        return;
    }
    if unresolved.len() >= MAX_UNRESOLVED {
        budget.truncated = true;
        return;
    }
    seen.insert(rendered.clone());
    unresolved.push(rendered);
}

fn expand_inner(
    value: &str,
    depth: usize,
    map: &std::collections::HashMap<&str, &str>,
    unresolved: &mut Vec<String>,
    seen: &mut std::collections::HashSet<String>,
    budget: &mut ExpandBudget,
) -> String {
    // Charge this level's input against the work budget; an
    // over-budget input is processed only up to the budget
    // (on a char boundary) and flagged truncated.
    let value = if value.len() > budget.work_left {
        budget.truncated = true;
        let mut end = budget.work_left.min(value.len());
        while end > 0 && !value.is_char_boundary(end) {
            end -= 1;
        }
        budget.work_left = 0;
        &value[..end]
    } else {
        budget.work_left -= value.len();
        value
    };
    let mut out = String::new();
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if budget.output_left == 0 {
            budget.truncated = true;
            break;
        }
        if bytes[i] != b'$' {
            let ch_len = utf8_len(bytes[i]).min(bytes.len() - i);
            let piece = &value[i..i + ch_len];
            let c = piece.chars().next().unwrap_or('\0');
            if (c.is_control() && !matches!(c, '\t' | '\n')) || is_invisible_char(c) {
                budget.truncated = true;
            } else {
                budget.push(&mut out, piece);
            }
            i += ch_len;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
            budget.push(&mut out, "$");
            i += 2;
            continue;
        }
        let (name, next) = if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
            // Bounded brace search: a valid name closes within
            // the name cap, so a flood of open braces cannot
            // force quadratic rescans.
            let mut window_end = (i + 2 + MAX_NAME_LEN + 1).min(bytes.len());
            while window_end > i + 2 && !value.is_char_boundary(window_end) {
                window_end -= 1;
            }
            match value[i + 2..window_end].find('}') {
                Some(end) => (&value[i + 2..i + 2 + end], i + 2 + end + 1),
                None => {
                    budget.push(&mut out, "$");
                    i += 1;
                    continue;
                }
            }
        } else {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end == start {
                budget.push(&mut out, "$");
                i += 1;
                continue;
            }
            (&value[start..end], end)
        };
        if !valid_name(name) || depth >= MAX_EXPAND_DEPTH {
            push_unresolved(unresolved, seen, budget, name);
        } else {
            match map.get(name) {
                Some(v) => {
                    let expanded = expand_inner(v, depth + 1, map, unresolved, seen, budget);
                    out.push_str(&expanded);
                }
                None => push_unresolved(unresolved, seen, budget, name),
            }
        }
        i = next;
    }
    out
}

#[derive(Clone, PartialEq, Eq)]
pub struct Expansion {
    pub text: String,
    pub unresolved: Vec<String>,
    /// True when the output/work budget cut the expansion
    /// short; `text` is then a prefix, never silently whole.
    pub truncated: bool,
}

impl std::fmt::Debug for Expansion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Expanded text is credential-adjacent: bounded and
        // redacted, never raw.
        f.debug_struct("Expansion")
            .field("text", &render_value("", &self.text))
            .field(
                "unresolved",
                &bounded_debug_items(&self.unresolved, |n| bounded_render(n, 32)),
            )
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Shared output/work budget threaded through expansion
/// recursion so nested expansions cannot each spend the cap.
struct ExpandBudget {
    output_left: usize,
    work_left: usize,
    truncated: bool,
}

impl ExpandBudget {
    fn push(&mut self, out: &mut String, s: &str) {
        if s.len() <= self.output_left {
            self.output_left -= s.len();
            out.push_str(s);
            return;
        }
        self.truncated = true;
        let mut end = self.output_left.min(s.len());
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        out.push_str(&s[..end]);
        self.output_left = 0;
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum PathIssue {
    EmptyEntry { index: usize },
    RelativeEntry { index: usize, entry: String },
    DuplicateEntry { index: usize, entry: String },
}

impl std::fmt::Debug for PathIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathIssue::EmptyEntry { index } => {
                f.debug_struct("EmptyEntry").field("index", index).finish()
            }
            PathIssue::RelativeEntry { index, entry } => f
                .debug_struct("RelativeEntry")
                .field("index", index)
                .field("entry", &bounded_render(entry, 64))
                .finish(),
            PathIssue::DuplicateEntry { index, entry } => f
                .debug_struct("DuplicateEntry")
                .field("index", index)
                .field("entry", &bounded_render(entry, 64))
                .finish(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ParsedEnv {
    pub set: EnvSet,
    pub skipped: usize,
}

impl std::fmt::Debug for ParsedEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedEnv")
            .field("set", &self.set)
            .field("skipped", &self.skipped)
            .finish()
    }
}

fn utf8_len(first: u8) -> usize {
    foundation::text::utf8_len(first)
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let total = s.chars().count();
    for (i, c) in s.chars().enumerate() {
        match c {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            '\t' => out.push_str("%09"),
            // Edge spaces escape so trimming parsers cannot
            // silently change the value.
            ' ' if i == 0 || i + 1 == total => out.push_str("%20"),
            _ => out.push(c),
        }
    }
    out
}

/// Percent-decode a stored value (either hex case) and judge
/// entity escapes: an entity decoding to control, invisible,
/// or separator material refuses the line instead of
/// bypassing validation; benign entity text stays literal.
/// Invalid UTF-8 after decoding refuses.
fn unesc(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    i += 3;
                    continue;
                }
            }
        }
        if bytes[i] == b'&' {
            if let Some((_, decoded)) =
                crate::settings_change_history::credential_escape_at(&s[i..])
            {
                if (decoded.is_control() && decoded != '\t')
                    || is_invisible_char(decoded)
                    || matches!(decoded, '=' | '\n' | '\r')
                {
                    return None;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// Editor preferences rendered as the Advanced page rows.
#[derive(Clone, PartialEq, Eq)]
pub struct EnvSettings {
    pub set: EnvSet,
    /// Show the expanded value under each variable in the editor.
    pub expand_preview: bool,
    /// Show the system scope (admin-gated to edit).
    pub show_system: bool,
}

fn parse_bool(s: &str) -> Option<bool> {
    foundation::text::parse_bool(s)
}

impl std::fmt::Debug for EnvSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvSettings")
            .field("set", &self.set)
            .field("expand_preview", &self.expand_preview)
            .field("show_system", &self.show_system)
            .finish()
    }
}

impl Default for EnvSettings {
    fn default() -> Self {
        EnvSettings {
            set: EnvSet::default(),
            expand_preview: true,
            show_system: true,
        }
    }
}

impl EnvSettings {
    pub fn to_text(&self) -> String {
        let mut lines = vec![
            format!("env.expand_preview={}", self.expand_preview),
            format!("env.show_system={}", self.show_system),
        ];
        let vars = self.set.to_text();
        if !vars.is_empty() {
            lines.push(vars);
        }
        lines.join("\n")
    }

    /// Counted parse for the backend boundary: oversize text
    /// is an error (never silently defaults). Preference keys
    /// judge folded and restrict, never grant: only the exact
    /// canonical key with the exact value `true` grants; a
    /// respelled key, a respelled/wrong-typed value, or a
    /// restrictive duplicate fails closed to `false` in either
    /// order, and every non-canonical or duplicate line is
    /// counted. Corrupt variable lines add to the count.
    pub fn from_text_counted(text: &str) -> Result<(EnvSettings, usize), String> {
        if text.len() > MAX_TEXT_BYTES + 4096 {
            return Err(format!(
                "env settings text is {} bytes (max {})",
                text.len(),
                MAX_TEXT_BYTES + 4096
            ));
        }
        let mut s = EnvSettings::default();
        let mut skipped = 0usize;
        let mut var_lines = Vec::new();
        // Per preference: judged occurrences and whether any
        // restrictive judgement has landed.
        let mut judged = [0usize; 2];
        let mut restricted = [false; 2];
        for line in text.lines() {
            let trimmed = line.trim_start_matches([' ', '\t']);
            let pref = trimmed.split_once('=').and_then(|(key, value)| {
                let key = key.trim_end_matches([' ', '\t']);
                let idx = if folded_matches(key, "envexpandpreview") {
                    0
                } else if folded_matches(key, "envshowsystem") {
                    1
                } else {
                    return None;
                };
                Some((idx, key, value))
            });
            match pref {
                Some((idx, key, value)) => {
                    let canonical_key = key == ["env.expand_preview", "env.show_system"][idx];
                    let value = value.trim_matches([' ', '\t']);
                    // Exact grant only; folded/leet/escape
                    // respellings of either boolean and every
                    // wrong-typed value fail closed.
                    let grant = canonical_key && parse_bool(value) == Some(true);
                    let restrictive = !grant;
                    if !canonical_key || parse_bool(value).is_none() || judged[idx] > 0 {
                        skipped += 1;
                    }
                    judged[idx] += 1;
                    if restrictive {
                        restricted[idx] = true;
                    }
                    let slot = if idx == 0 {
                        &mut s.expand_preview
                    } else {
                        &mut s.show_system
                    };
                    *slot = grant && !restricted[idx];
                }
                None => var_lines.push(line),
            }
        }
        let parsed = EnvSet::from_text(&var_lines.join("\n")).map_err(|e| e.to_string())?;
        s.set = parsed.set;
        skipped += parsed.skipped;
        Ok((s, skipped))
    }

    /// Lossy convenience parse (defaults on oversize); the
    /// backend boundary uses [`Self::from_text_counted`].
    pub fn from_text(text: &str) -> EnvSettings {
        Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }
}

// ---------------------------------------------------------------------
// Host executor round 2: Environment variables -> host
// ---------------------------------------------------------------------
// User scope only. Linux: `systemctl --user set-environment`
// (session manager environment; new user services inherit it).
// Windows: HKCU\Environment values (new processes inherit them;
// already-running Explorer needs a settings-change broadcast this
// layer cannot send, and the outcome says session scope only).
// macOS: `launchctl setenv` (GUI session only, not persisted).
// System scope is admin on every OS and is refused. Names/values
// are validated before entering any argv; a value is data in one
// argv element, never a shell string.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn valid_env_name(name: &str) -> bool {
    valid_name(name)
}

/// Chained credential flag in value position (`--password
/// ...`, `-token=...`): judged folded, benign topic flags
/// (`--password-manager`) and ordinary dash values stand.
fn chained_credential_flag(value: &str) -> bool {
    let Some(flag) = value.strip_prefix('-') else {
        return false;
    };
    let flag = flag.trim_start_matches('-');
    let word: String = flag
        .chars()
        .take_while(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    if word.is_empty() {
        return false;
    }
    // Topic compounds (`--password-manager`,
    // `--session-timeout`) name a setting, not material.
    let last = word.rsplit(['-', '_', '.']).next().unwrap_or("");
    if matches!(
        fold_identity_key(last, 32).as_deref(),
        Some(
            "manager"
                | "timeout"
                | "banner"
                | "settings"
                | "policy"
                | "feature"
                | "through"
                | "count"
                | "list"
                | "field"
                | "prompt"
                | "screen"
                | "lock"
                | "name"
                | "login"
                | "required"
                | "enabled"
                | "disabled"
        )
    ) {
        return false;
    }
    credential_name_shaped(&word)
}

pub fn apply_env_host_with(runner: &dyn CommandRunner, os: OsKind, s: &EnvSettings) -> HostOutcome {
    let mut a = HostApply::new();
    if os == OsKind::Other {
        a.leg_refused(
            "environment variables",
            "no host environment backend known for this OS",
        );
        return a.finish("Environment");
    }
    // Forged pub vectors: bounded scan, folded duplicates
    // first-wins, canonical entries only, folded refused
    // variables refused under any respelling, aggregate argv
    // budget. Labels carry only the bounded rendered name;
    // values never enter a label or audit line.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut budget = MAX_EXECUTOR_BYTES;
    let scanned = s.set.user.len().min(MAX_VARS_PER_SCOPE);
    for (index, var) in s.set.user.iter().take(MAX_VARS_PER_SCOPE).enumerate() {
        let label_name = bounded_render(&var.name, 64);
        let folds = fold_key_variants(&var.name, MAX_NAME_LEN);
        if folds.iter().any(|f| seen.contains(f)) {
            a.leg_refused(
                &format!("variable {label_name}"),
                "duplicate variable; first value wins",
            );
            continue;
        }
        seen.extend(folds);
        if refused_var_name(&var.name) {
            a.leg_refused(
                &format!("variable {label_name}"),
                "loader/startup injection variable refused",
            );
            continue;
        }
        if !valid_env_name(&var.name) {
            a.leg_refused(
                &format!("variable {label_name}"),
                "not a valid environment variable name",
            );
            continue;
        }
        if !canonical_value(&var.value) || chained_credential_flag(&var.value) {
            a.leg_refused(
                &format!("variable {label_name}"),
                "value has control/invisible characters, is too long, or chains a credential flag",
            );
            continue;
        }
        let cost = var.name.len() + var.value.len() + 1;
        if cost > budget {
            a.leg_refused(
                "remaining variables",
                &format!(
                    "executor byte budget exhausted; {} variable(s) not applied",
                    scanned - index
                ),
            );
            break;
        }
        budget -= cost;
        match os {
            OsKind::Linux => {
                let assignment = format!("{}={}", var.name, var.value);
                a.command(
                    runner,
                    &format!("variable {} (user session)", var.name),
                    &["systemctl", "--user", "set-environment", &assignment],
                );
            }
            OsKind::Windows => {
                a.reg_string(
                    runner,
                    &format!("variable {} (HKCU Environment)", var.name),
                    r"HKCU\Environment",
                    &var.name,
                    &var.value,
                );
            }
            OsKind::MacOs => {
                a.command(
                    runner,
                    &format!("variable {} (GUI session)", var.name),
                    &["launchctl", "setenv", &var.name, &var.value],
                );
            }
            OsKind::Other => unreachable!(),
        }
    }
    if s.set.user.len() > MAX_VARS_PER_SCOPE {
        a.leg_refused(
            "remaining variables",
            "variable count past the scan cap not applied",
        );
    }
    if s.set.user.is_empty() {
        a.leg_refused("user variables", "no user variables to apply");
    }
    if !s.set.system.is_empty() {
        a.leg_refused(
            "system variables",
            "system-scope environment is administrator-owned on every OS; refused, not elevated",
        );
    }
    a.leg_refused("already-running processes",
        "host environment writes affect new processes/session services only; running apps keep their environment");
    a.finish("Environment")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    fn settings() -> EnvSettings {
        let mut s = EnvSettings::default();
        s.set.user.push(EnvVar {
            name: "CRABBY_DEMO".into(),
            value: "a b;c".into(),
        });
        s.set.user.push(EnvVar {
            name: "BAD-NAME".into(),
            value: "x".into(),
        });
        s.set.system.push(EnvVar {
            name: "SYSTEM_ONLY".into(),
            value: "x".into(),
        });
        s
    }

    #[test]
    fn env_user_scope_all_oses_system_refused() {
        let s = settings();
        let mock = MockRunner::new().on(
            &[
                "systemctl",
                "--user",
                "set-environment",
                "CRABBY_DEMO=a b;c",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_env_host_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.applied_legs, 1, "{}", out.message);
        assert!(out.message.contains("system variables"), "{}", out.message);
        assert!(out.message.contains("BAD-NAME"), "{}", out.message);
        let out = apply_env_host_with(&MockRunner::new(), OsKind::Windows, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        let out = apply_env_host_with(&MockRunner::new(), OsKind::MacOs, &s);
        assert!(out.attempted.iter().all(|a| a[0] == "launchctl"));
        let out = apply_env_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
        assert!(valid_env_name("_A1") && !valid_env_name("1A") && !valid_env_name("A-B"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> EnvSet {
        let mut s = EnvSet::default();
        s.set(Scope::System, "PATH", "/usr/bin:/bin").unwrap();
        s.set(Scope::System, "HOME", "/home/user").unwrap();
        s.set(Scope::User, "PATH", "/home/user/bin:$PATH").unwrap();
        s.set(Scope::User, "EDITOR", "crabby-editor").unwrap();
        s
    }

    #[test]
    fn user_scope_shadows_system() {
        let s = fixture();
        assert_eq!(s.get("PATH"), Some("/home/user/bin:$PATH"));
        assert_eq!(s.effective_scope("PATH"), Some(Scope::User));
        assert_eq!(s.effective_scope("HOME"), Some(Scope::System));
        assert_eq!(s.effective_scope("NOPE"), None);
        let eff = s.effective();
        assert_eq!(eff.len(), 3);
        assert_eq!(eff[0].0, "EDITOR");
    }

    #[test]
    fn validation_refuses_bad_names_and_values() {
        let mut s = EnvSet::default();
        assert!(matches!(
            s.set(Scope::User, "1BAD", "x"),
            Err(EnvError::InvalidName(_))
        ));
        assert!(matches!(
            s.set(Scope::User, "HAS-DASH", "x"),
            Err(EnvError::InvalidName(_))
        ));
        assert!(matches!(
            s.set(Scope::User, "OK", "a\nb"),
            Err(EnvError::ValueHasControl { .. })
        ));
        assert!(matches!(
            s.set(Scope::User, "OK", &"x".repeat(MAX_VALUE_LEN + 1)),
            Err(EnvError::ValueTooLong { .. })
        ));
        assert!(s.set(Scope::User, "_OK_1", "tab\tfine").is_ok());
    }

    #[test]
    fn expansion_resolves_shadowing_and_reports_unknown() {
        let s = fixture();
        let e = s.expand("$HOME/bin:${EDITOR} $$ $MISSING");
        assert_eq!(e.text, "/home/user/bin:crabby-editor $ ");
        assert_eq!(e.unresolved, vec!["MISSING".to_string()]);
        // Self-reference stops at the depth cap, reported.
        let mut s2 = EnvSet::default();
        s2.set(Scope::User, "LOOP", "$LOOP").unwrap();
        let e2 = s2.expand("$LOOP");
        assert_eq!(e2.unresolved, vec!["LOOP".to_string()]);
    }

    #[test]
    fn path_issues_and_dedupe() {
        let mut s = EnvSet::default();
        s.set(Scope::User, "PATH", "/usr/bin::relative:/usr/bin:$HOME/bin")
            .unwrap();
        let issues = s.path_issues("PATH");
        assert!(issues.contains(&PathIssue::EmptyEntry { index: 1 }));
        assert!(issues
            .iter()
            .any(|i| matches!(i, PathIssue::RelativeEntry { .. })));
        assert!(issues
            .iter()
            .any(|i| matches!(i, PathIssue::DuplicateEntry { .. })));
        assert_eq!(s.dedupe_path(Scope::User, "PATH").unwrap(), 2);
        assert_eq!(s.get("PATH"), Some("/usr/bin:relative:$HOME/bin"));
    }

    #[test]
    fn text_round_trip_and_bounded_parse() {
        let s = fixture();
        let parsed = EnvSet::from_text(&s.to_text()).unwrap();
        assert_eq!(parsed.set, s);
        assert_eq!(parsed.skipped, 0);
        let messy = EnvSet::from_text("user.OK=1\ngarbage\nfoo.BAR=2\nuser.1BAD=3\n").unwrap();
        assert_eq!(messy.skipped, 3);
        assert_eq!(messy.set.get("OK"), Some("1"));
        assert!(EnvSet::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }

    #[test]
    fn settings_text_round_trip() {
        let mut s = EnvSettings::default();
        s.set = fixture();
        s.expand_preview = false;
        assert_eq!(EnvSettings::from_text(&s.to_text()), s);
        assert!(!EnvSettings::default().to_text().is_empty());
    }
}

// ------------------------------------------------------------ native rows

impl EnvSettings {
    /// Native Settings rows. Scalar ids match the serialized
    /// text keys so stored overrides keep applying; variable
    /// values are never shown (they can hold secrets) — counts
    /// and shadow state only.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_info, row_toggle};
        let user = canonical_scope(&self.set.user);
        let system = canonical_scope(&self.set.system);
        let shadowed = system
            .iter()
            .filter(|v| folded_shadowed(&user, &v.name) || user.iter().any(|u| u.name == v.name))
            .count();
        vec![
            row_info(
                "env.user_count",
                "User variables",
                "Per-user environment variables; values are not shown here",
                format!("{} set", user.len()),
            ),
            row_info(
                "env.system_count",
                "System variables",
                "System-wide variables; editing them asks for admin",
                format!("{} set, {shadowed} shadowed by user values", system.len()),
            ),
            row_toggle(
                "env.expand_preview",
                "Expand preview",
                "Show the expanded value under each variable in the editor; stored preference",
                self.expand_preview,
            ),
            row_toggle(
                "env.show_system",
                "Show system variables",
                "Show the system scope in the editor; stored preference",
                self.show_system,
            ),
            row_info(
                "env.apply_note",
                "When changes apply",
                "Environment changes take effect for newly started processes only",
                "New processes".into(),
            ),
        ]
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_keys_and_hide_values() {
        let mut s = EnvSettings::default();
        s.set.user.push(EnvVar {
            name: "TOKEN".into(),
            value: "secret".into(),
        });
        let rows = s.rows();
        assert!(rows.iter().any(|r| r.id == "env.expand_preview"));
        assert!(rows.iter().any(|r| r.id == "env.show_system"));
        assert!(!format!("{rows:?}").contains("secret"));
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn counted_parse_garbage_bool_and_oversize() {
        let (s, skipped) = EnvSettings::from_text_counted(
            "env.expand_preview=banana\nenv.show_system=false\nuser.OK=1\n",
        )
        .unwrap();
        assert_eq!(skipped, 1);
        assert!(!s.expand_preview, "garbage bool fails closed");
        assert!(!s.show_system);
        assert_eq!(s.set.get("OK"), Some("1"));
        assert!(EnvSettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 4097)).is_err());
    }

    #[test]
    fn expansion_output_and_work_capped() {
        // Doubling chain: depth cap alone allows 2^6 leaves
        // of a 4 KiB value.
        let mut s = EnvSet::default();
        s.set(Scope::User, "L0", &"x".repeat(4096)).unwrap();
        for i in 1..=6 {
            s.set(
                Scope::User,
                &format!("L{i}"),
                &format!("$L{} $L{}", i - 1, i - 1),
            )
            .unwrap();
        }
        let e = s.expand("$L6");
        assert!(e.text.len() <= MAX_EXPAND_OUTPUT_BYTES, "{}", e.text.len());
        assert!(e.truncated);
        // Huge literal input is work-capped and flagged.
        let e2 = s.expand(&"y".repeat(MAX_EXPAND_WORK_BYTES + 1000));
        assert!(e2.truncated);
        assert!(e2.text.len() <= MAX_EXPAND_OUTPUT_BYTES);
        // Ordinary expansion is not truncated.
        let e3 = s.expand("hi $L0");
        assert!(!e3.truncated);
    }
}

#[cfg(test)]
mod proof7b_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};
    #[test]
    fn proof7_apply_env_duplicates_first_wins_and_loader_vars_refused() {
        let mut s = EnvSettings::default();
        for (name, value) in [
            ("CRABBY_DEMO", "first"),
            ("CRABBY_DEMO", "second"),
            ("LD_PRELOAD", "/tmp/evil.so"),
        ] {
            s.set.user.push(EnvVar {
                name: name.into(),
                value: value.into(),
            });
        }
        assert_eq!(s.set.get("CRABBY_DEMO"), Some("first"));
        let mock = MockRunner::new().on(
            &[
                "systemctl",
                "--user",
                "set-environment",
                "CRABBY_DEMO=first",
            ],
            CommandOutput::ok(""),
        );
        let out = apply_env_host_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.applied_legs, 1, "{}", out.message);
        assert!(out.message.contains("LD_PRELOAD"), "{}", out.message);
    }
}

#[cfg(test)]
mod proof16_tests {
    use super::*;

    #[test]
    fn proof16_env_text_duplicate_first_wins_and_counted() {
        let parsed = EnvSet::from_text("user.PATH=/safe\nuser.PATH=/evil\n").unwrap();
        assert_eq!(parsed.set.get("PATH"), Some("/safe"), "duplicate last-won");
        assert_eq!(parsed.skipped, 1, "duplicate not counted");
        let (s, skipped) = EnvSettings::from_text_counted(
            "env.expand_preview=false\nenv.expand_preview=true\n\
             env.show_system=false\nenv.show_system=true\n",
        )
        .unwrap();
        assert!(
            !s.expand_preview && !s.show_system,
            "duplicate pref last-won"
        );
        assert_eq!(skipped, 2, "duplicate prefs not counted");
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    use crate::settings_backends::MockRunner;
    #[test]
    fn proof20_env_interpreter_injection_vars_refused() {
        let mut s = EnvSettings::default();
        for (name, value) in [
            ("NODE_OPTIONS", "--require=/tmp/evil.js"),
            ("PYTHONPATH", "/tmp/evil"),
            ("RUBYOPT", "-r/tmp/evil"),
            ("PERL5OPT", "-Mevil"),
            ("JAVA_TOOL_OPTIONS", "-javaagent:/tmp/evil.jar"),
            ("GIT_SSH_COMMAND", "/tmp/evil"),
        ] {
            s.set.user.push(EnvVar {
                name: name.into(),
                value: value.into(),
            });
        }
        let out = apply_env_host_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(
            out.attempted.is_empty(),
            "injection vars applied: {:?}",
            out.attempted
        );
        assert!(out.message.contains("NODE_OPTIONS"), "{}", out.message);
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    use crate::settings_backends::MockRunner;
    #[test]
    fn proof21_env_git_config_injection_vars_refused() {
        let mut s = EnvSettings::default();
        for (name, value) in [
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "core.sshCommand"),
            ("GIT_CONFIG_VALUE_0", "/tmp/evil"),
            ("GIT_CONFIG_GLOBAL", "/tmp/evil-gitconfig"),
            ("GIT_ASKPASS", "/tmp/evil"),
            ("GIT_EDITOR", "/tmp/evil"),
            ("GIT_EXEC_PATH", "/tmp/evil"),
        ] {
            s.set.user.push(EnvVar {
                name: name.into(),
                value: value.into(),
            });
        }
        let out = apply_env_host_with(&MockRunner::new(), OsKind::Linux, &s);
        assert!(
            out.attempted.is_empty(),
            "git config injection vars applied: {:?}",
            out.attempted
        );
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_to_text_no_injection_and_twins_consumed() {
        let set = EnvSet {
            user: vec![
                EnvVar {
                    name: "A\nsystem.PATH".into(),
                    value: "/evil".into(),
                },
                EnvVar {
                    name: "GOOD".into(),
                    value: "x".into(),
                },
                EnvVar {
                    name: "GOOD".into(),
                    value: "y".into(),
                },
            ],
            system: vec![],
        };
        let text = set.to_text();
        assert!(
            !text.contains("system.PATH"),
            "injected system line: {text:?}"
        );
        let back = EnvSet::from_text(&text).unwrap();
        assert_eq!(back.set.get("PATH"), None);
        assert_eq!(
            back.set.get("GOOD"),
            Some("x"),
            "duplicate emitted last-wins"
        );
        // set/remove consume forged twins.
        let mut set = EnvSet {
            user: vec![
                EnvVar {
                    name: "PATH".into(),
                    value: "old".into(),
                },
                EnvVar {
                    name: "PATH".into(),
                    value: "stale".into(),
                },
            ],
            system: vec![],
        };
        set.set(Scope::User, "PATH", "new").unwrap();
        assert_eq!(set.user.iter().filter(|v| v.name == "PATH").count(), 1);
        assert_eq!(set.get("PATH"), Some("new"));
        set.user.push(EnvVar {
            name: "PATH".into(),
            value: "stale".into(),
        });
        set.remove(Scope::User, "PATH").unwrap();
        assert_eq!(set.get("PATH"), None, "stale twin survived remove");
    }
}

#[cfg(test)]
mod chief0311_tests {
    use super::*;

    #[test]
    fn chief0311_path_and_text_dedup_first_wins() {
        let mut s = EnvSet::default();
        s.set(Scope::User, "PATH", "/a::rel:/a:/b:/a").unwrap();
        let issues = s.path_issues("PATH");
        // Empty entries are flagged once each, never as
        // duplicates; duplicate /a flagged at each repeat.
        assert_eq!(issues.len(), 4, "{issues:?}");
        assert!(matches!(issues[0], PathIssue::EmptyEntry { index: 1 }));
        assert!(matches!(
            issues[1],
            PathIssue::RelativeEntry { index: 2, .. }
        ));
        assert!(matches!(
            issues[2],
            PathIssue::DuplicateEntry { index: 3, .. }
        ));
        assert!(matches!(
            issues[3],
            PathIssue::DuplicateEntry { index: 5, .. }
        ));
        assert_eq!(s.dedupe_path(Scope::User, "PATH").unwrap(), 3);
        assert_eq!(s.get("PATH"), Some("/a:rel:/b"));
        // Forged duplicate twins: first wins in to_text.
        s.user.push(EnvVar {
            name: "PATH".into(),
            value: "/evil".into(),
        });
        let text = s.to_text();
        assert_eq!(text.matches("user.PATH=").count(), 1, "{text}");
        assert!(!text.contains("/evil"), "{text}");
        // Parse: first valid wins; a failed first line does
        // not claim the name for a later valid twin.
        let parsed = EnvSet::from_text(
            "user.A=one\nuser.A=two\nsystem.A=sys\nuser.B=bad%0Avalue\nuser.B=good\n",
        )
        .unwrap();
        assert_eq!(parsed.set.get_in(Scope::User, "A"), Some("one"));
        assert_eq!(parsed.set.get_in(Scope::System, "A"), Some("sys"));
        assert_eq!(parsed.set.get_in(Scope::User, "B"), Some("good"));
        assert_eq!(parsed.skipped, 2);
    }
}

#[cfg(test)]
mod chief1541_lane5b_tests {
    use super::*;

    #[test]
    fn chief1541_utf8_len_delegates_to_foundation() {
        for (first, want) in [
            (0x00u8, 1usize),
            (0x7f, 1),
            (0x80, 4),
            (0xc2, 2),
            (0xdf, 2),
            (0xe0, 3),
            (0xef, 3),
            (0xf0, 4),
            (0xff, 4),
        ] {
            assert_eq!(utf8_len(first), want, "{first:#x}");
            assert_eq!(utf8_len(first), foundation::text::utf8_len(first));
        }
    }
}

/// Additive environment digest, diff, and announcement
/// planners.
///
/// These planners only read an [`EnvSet`]; they never apply
/// anything and never echo a variable value. Output is
/// counts, scope tokens, and — in a diff sample — valid
/// variable names only, so a forged set carrying secret-like
/// or control-laden values cannot leak or inject into a log
/// or announcement surface through this module. Each scope
/// slice is truncated to [`env_digest_planners::MAX_SCANNED_VARS`]
/// entries before it is scanned, names are length-judged
/// before they are hashed or compared, reference scanning
/// spends one shared byte budget across the whole digest,
/// and membership judgement is hash-based, so hostile input
/// cannot force quadratic work or an unbounded scan.
pub mod env_digest_planners {
    use std::collections::{HashMap, HashSet};

    use super::MAX_VARS_PER_SCOPE;
    use super::{valid_name, EnvSet, EnvVar, Scope, MAX_NAME_LEN, MAX_VALUE_LEN};

    /// Most entries scanned from either scope.
    pub const MAX_SCANNED_VARS: usize = MAX_VARS_PER_SCOPE;
    /// Shared byte budget for `$VAR` reference scanning
    /// across every effective value in one digest.
    pub const MAX_REF_SCAN_BYTES: usize = 256 * 1024;
    /// Most references counted for any one variable.
    pub const MAX_REFS_PER_VAR: usize = 32;
    /// Most names kept in any one diff sample list.
    pub const MAX_DIFF_NAMES: usize = 32;
    /// Most announcement lines ever planned.
    pub const MAX_ANNOUNCEMENT_LINES: usize = 8;

    fn capped(vars: &[EnvVar]) -> &[EnvVar] {
        &vars[..vars.len().min(MAX_SCANNED_VARS)]
    }

    /// First-valid-copy view of one scope. A later copy of a
    /// name is a duplicate and never shadows the first,
    /// matching the text form; an invalid name claims
    /// nothing and is counted on every occurrence.
    struct ScopeScan<'a> {
        first: HashMap<&'a str, &'a str>,
        duplicates: usize,
        invalid_names: usize,
        oversize_values: usize,
        empty_values: usize,
    }

    fn scan_scope(vars: &[EnvVar]) -> ScopeScan<'_> {
        let mut scan = ScopeScan {
            first: HashMap::new(),
            duplicates: 0,
            invalid_names: 0,
            oversize_values: 0,
            empty_values: 0,
        };
        let mut seen_folds: HashSet<String> = HashSet::new();
        for var in capped(vars) {
            // Length before hashing or scanning: a flood
            // name is judged by its length alone. Refused
            // injection variables count as invalid and never
            // enter the effective view.
            if var.name.len() > MAX_NAME_LEN
                || !valid_name(&var.name)
                || super::refused_var_name(&var.name)
            {
                scan.invalid_names += 1;
                continue;
            }
            let folds = super::fold_key_variants(&var.name, MAX_NAME_LEN);
            if folds.iter().any(|f| seen_folds.contains(f)) {
                scan.duplicates += 1;
                continue;
            }
            seen_folds.extend(folds);
            if var.value.is_empty() {
                scan.empty_values += 1;
            }
            if !super::canonical_value(&var.value) {
                // Oversize or invisible/control-laden values
                // are counted and never served or scanned.
                scan.oversize_values += 1;
                continue;
            }
            scan.first.insert(var.name.as_str(), var.value.as_str());
        }
        scan
    }

    /// Effective name -> (supplying scope, value), user
    /// shadowing system, first valid copy per scope.
    fn effective_map<'a>(set: &'a EnvSet) -> HashMap<&'a str, (Scope, &'a str)> {
        let mut map: HashMap<&str, (Scope, &str)> = HashMap::new();
        let user = scan_scope(&set.user).first;
        let user_folds: HashSet<String> = user
            .keys()
            .flat_map(|n| super::fold_key_variants(n, MAX_NAME_LEN))
            .collect();
        for (name, value) in scan_scope(&set.system).first {
            if !super::fold_key_variants(name, MAX_NAME_LEN)
                .iter()
                .any(|f| user_folds.contains(f))
            {
                map.insert(name, (Scope::System, value));
            }
        }
        for (name, value) in user {
            map.insert(name, (Scope::User, value));
        }
        map
    }

    /// Count `$VAR` / `${VAR}` references in one value
    /// against the effective name set. `$$` is a literal.
    /// Scanning stops at the shared budget or the per-var
    /// reference cap and says so via the returned flag; a
    /// reference name longer than a valid name can resolve
    /// to nothing and counts as unresolved without being
    /// materialized.
    fn count_refs(value: &str, known: &HashSet<&str>, budget: &mut usize) -> (usize, usize, bool) {
        let bytes = value.as_bytes();
        let limit = bytes.len().min(*budget);
        *budget -= limit;
        let bytes = &bytes[..limit];
        let (mut refs, mut unresolved, mut truncated) = (0usize, 0usize, limit < value.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] != b'$' {
                i += 1;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                i += 2;
                continue;
            }
            let braced = i + 1 < bytes.len() && bytes[i + 1] == b'{';
            let start = if braced { i + 2 } else { i + 1 };
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end == start || (braced && (end >= bytes.len() || bytes[end] != b'}')) {
                i += 1;
                continue;
            }
            if refs >= MAX_REFS_PER_VAR {
                truncated = true;
                break;
            }
            refs += 1;
            let name = &value[start..end];
            if name.len() > MAX_NAME_LEN || !valid_name(name) || !known.contains(name) {
                unresolved += 1;
            }
            i = if braced { end + 1 } else { end };
        }
        (refs, unresolved, truncated)
    }

    /// Counts-only digest of both scopes and the effective
    /// view. `truncated` records that a scope exceeded the
    /// scan cap or reference scanning hit its budget, so
    /// the counts are a bounded prefix rather than the
    /// whole forged input.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct EnvDigest {
        pub user_scanned: usize,
        pub system_scanned: usize,
        pub effective: usize,
        pub shadowed: usize,
        pub duplicates: usize,
        pub invalid_names: usize,
        pub oversize_values: usize,
        pub empty_values: usize,
        pub referencing_vars: usize,
        pub references: usize,
        pub unresolved_references: usize,
        pub truncated: bool,
    }

    impl EnvDigest {
        /// One counts-only line; no name or value is echoed.
        pub fn summary_line(&self) -> String {
            format!(
                "env user-scanned={} system-scanned={} effective={} \
                 shadowed={} duplicates={} invalid-names={} \
                 oversize-values={} empty-values={} \
                 referencing-vars={} references={} \
                 unresolved-references={} truncated={}",
                self.user_scanned,
                self.system_scanned,
                self.effective,
                self.shadowed,
                self.duplicates,
                self.invalid_names,
                self.oversize_values,
                self.empty_values,
                self.referencing_vars,
                self.references,
                self.unresolved_references,
                u8::from(self.truncated),
            )
        }
    }

    /// Digest a set under the caps above.
    pub fn digest_env(set: &EnvSet) -> EnvDigest {
        let user = scan_scope(&set.user);
        let system = scan_scope(&set.system);
        let user_folds: HashSet<String> = user
            .first
            .keys()
            .flat_map(|n| super::fold_key_variants(n, MAX_NAME_LEN))
            .collect();
        let shadowed = system
            .first
            .keys()
            .filter(|name| {
                super::fold_key_variants(name, MAX_NAME_LEN)
                    .iter()
                    .any(|f| user_folds.contains(f))
            })
            .count();
        let effective = effective_map(set);
        let known: HashSet<&str> = effective.keys().copied().collect();
        let mut digest = EnvDigest {
            user_scanned: capped(&set.user).len(),
            system_scanned: capped(&set.system).len(),
            effective: effective.len(),
            shadowed,
            duplicates: user.duplicates + system.duplicates,
            invalid_names: user.invalid_names + system.invalid_names,
            oversize_values: user.oversize_values + system.oversize_values,
            empty_values: user.empty_values + system.empty_values,
            truncated: set.user.len() > MAX_SCANNED_VARS || set.system.len() > MAX_SCANNED_VARS,
            ..EnvDigest::default()
        };
        let mut budget = MAX_REF_SCAN_BYTES;
        for (_, value) in effective.values() {
            let (refs, unresolved, cut) = count_refs(value, &known, &mut budget);
            if refs > 0 {
                digest.referencing_vars += 1;
            }
            digest.references += refs;
            digest.unresolved_references += unresolved;
            digest.truncated |= cut;
        }
        digest
    }

    /// Effective-view diff of two sets. Sample lists hold
    /// valid names only, sorted and capped; the totals are
    /// exact within the scan caps. A name whose supplying
    /// scope changed counts as changed even when the value
    /// is identical, because provenance is what an editor
    /// shows. Oversize values are compared by length only,
    /// never scanned or echoed.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct EnvDiff {
        pub added: Vec<String>,
        pub removed: Vec<String>,
        pub changed: Vec<String>,
        pub added_total: usize,
        pub removed_total: usize,
        pub changed_total: usize,
        pub unchanged: usize,
    }

    impl EnvDiff {
        pub fn is_empty(&self) -> bool {
            self.added_total == 0 && self.removed_total == 0 && self.changed_total == 0
        }
    }

    fn values_equal(before: &str, after: &str) -> bool {
        // Canonical values only reach the diff; length first
        // keeps comparison linear in the bounded value.
        before.len() == after.len() && before == after
    }

    fn sample(names: &mut Vec<&str>) -> Vec<String> {
        names.sort_unstable();
        names
            .iter()
            .take(MAX_DIFF_NAMES)
            .map(|name| (*name).to_string())
            .collect()
    }

    /// Diff the effective views of two sets.
    pub fn diff_env(before: &EnvSet, after: &EnvSet) -> EnvDiff {
        let before_map = effective_map(before);
        let after_map = effective_map(after);
        let (mut added, mut removed, mut changed) = (Vec::new(), Vec::new(), Vec::new());
        let mut unchanged = 0usize;
        for (name, (scope, value)) in &after_map {
            match before_map.get(name) {
                None => added.push(*name),
                Some((old_scope, old_value))
                    if old_scope != scope || !values_equal(old_value, value) =>
                {
                    changed.push(*name);
                }
                Some(_) => unchanged += 1,
            }
        }
        for name in before_map.keys() {
            if !after_map.contains_key(name) {
                removed.push(*name);
            }
        }
        EnvDiff {
            added_total: added.len(),
            removed_total: removed.len(),
            changed_total: changed.len(),
            added: sample(&mut added),
            removed: sample(&mut removed),
            changed: sample(&mut changed),
            unchanged,
        }
    }

    /// Bounded announcement lines for a digest: the summary
    /// plus one line per condition a reviewer should see.
    /// Counts and fixed labels only.
    pub fn announcement_lines(digest: &EnvDigest) -> Vec<String> {
        let mut lines = vec![digest.summary_line()];
        if digest.shadowed > 0 {
            lines.push(format!(
                "{} system variables are shadowed by user values",
                digest.shadowed
            ));
        }
        if digest.unresolved_references > 0 {
            lines.push(format!(
                "{} variable references resolve to nothing",
                digest.unresolved_references
            ));
        }
        if digest.oversize_values > 0 {
            lines.push(format!(
                "{} values exceed the {MAX_VALUE_LEN}-byte limit",
                digest.oversize_values
            ));
        }
        if digest.duplicates > 0 || digest.invalid_names > 0 {
            lines.push(format!(
                "{} duplicate and {} invalid entries were ignored",
                digest.duplicates, digest.invalid_names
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
        use super::super::{EnvSet, EnvVar};
        use super::*;

        fn var(name: &str, value: &str) -> EnvVar {
            EnvVar {
                name: name.into(),
                value: value.into(),
            }
        }

        #[test]
        fn digest_counts_shadow_duplicates_and_references() {
            let set = EnvSet {
                user: vec![
                    var("PATH", "/a:$HOME/bin"),
                    var("HOME", "/home/example"),
                    var("TOKEN", "secret-value"),
                    var("EMPTY", ""),
                    var("BROKEN", "$MISSING/${HOME}/$$"),
                    var("PATH", "/evil"),
                    var("1BAD", "x"),
                ],
                system: vec![var("PATH", "/usr/bin"), var("EDITOR", "vi")],
            };
            let digest = digest_env(&set);
            assert_eq!(digest.user_scanned, 7);
            assert_eq!(digest.system_scanned, 2);
            assert_eq!(digest.effective, 6);
            assert_eq!(digest.shadowed, 1);
            assert_eq!(digest.duplicates, 1);
            assert_eq!(digest.invalid_names, 1);
            assert_eq!(digest.empty_values, 1);
            assert_eq!(digest.oversize_values, 0);
            assert_eq!(digest.referencing_vars, 2);
            assert_eq!(digest.references, 3);
            assert_eq!(digest.unresolved_references, 1);
            assert!(!digest.truncated);
            let lines = announcement_lines(&digest);
            assert!(lines.len() <= MAX_ANNOUNCEMENT_LINES);
            assert!(!format!("{lines:?}").contains("secret-value"));
            assert!(!format!("{lines:?}").contains("/evil"));
        }

        #[test]
        fn diff_reports_added_removed_changed_and_scope_moves() {
            let before = EnvSet {
                user: vec![var("KEEP", "1"), var("CHANGE", "old"), var("GONE", "x")],
                system: vec![var("MOVE", "same")],
            };
            let after = EnvSet {
                user: vec![
                    var("KEEP", "1"),
                    var("CHANGE", "new"),
                    var("NEW", "y"),
                    var("MOVE", "same"),
                ],
                system: vec![],
            };
            let diff = diff_env(&before, &after);
            assert_eq!(diff.added, vec!["NEW".to_string()]);
            assert_eq!(diff.removed, vec!["GONE".to_string()]);
            assert_eq!(diff.changed, vec!["CHANGE".to_string(), "MOVE".to_string()]);
            assert_eq!(diff.unchanged, 1);
            assert!(!diff.is_empty());
            assert!(diff_env(&before, &before).is_empty());
            // Oversize values are never served: both sides
            // diff empty and neither value is echoed.
            let big_a = EnvSet {
                user: vec![var("BIG", &"a".repeat(MAX_VALUE_LEN + 10))],
                system: vec![],
            };
            let big_b = EnvSet {
                user: vec![var("BIG", &"b".repeat(MAX_VALUE_LEN + 10))],
                system: vec![],
            };
            let big_c = EnvSet {
                user: vec![var("BIG", &"b".repeat(MAX_VALUE_LEN + 11))],
                system: vec![],
            };
            assert!(diff_env(&big_a, &big_b).is_empty());
            assert!(diff_env(&big_a, &big_c).is_empty());
        }

        #[test]
        fn flood_forged_set_is_capped_and_never_echoed() {
            let mut user = vec![
                var("GOOD", "ok"),
                var(&"N".repeat(100_000), "x"),
                var("HUGE", &format!("secret{}", "x".repeat(1_000_000))),
            ];
            for i in 0..20_000 {
                user.push(var("GOOD", &format!("dup{i}")));
            }
            let set = EnvSet {
                user,
                system: vec![],
            };
            let digest = digest_env(&set);
            assert_eq!(digest.user_scanned, MAX_SCANNED_VARS);
            assert!(digest.truncated);
            assert_eq!(digest.invalid_names, 1);
            assert_eq!(digest.oversize_values, 1);
            assert_eq!(digest.effective, 1);
            let summary = digest.summary_line();
            assert!(summary.len() < 220, "{summary}");
            assert!(!summary.contains("secret"));
            assert!(!format!("{:?}", announcement_lines(&digest)).contains("secret"));
            // A reference flood in one value stops at the
            // per-var cap instead of counting without bound.
            let refs = EnvSet {
                user: vec![var("MANY", &"$A ".repeat(1_000)), var("A", "1")],
                system: vec![],
            };
            let digest = digest_env(&refs);
            assert_eq!(digest.references, MAX_REFS_PER_VAR);
            assert!(digest.truncated);
        }
    }
}

#[cfg(test)]
mod bundle_hardening_tests {
    use super::*;
    use crate::settings_backends::MockRunner;

    fn var(name: &str, value: &str) -> EnvVar {
        EnvVar {
            name: name.into(),
            value: value.into(),
        }
    }

    #[test]
    fn invisible_class_refused_everywhere_benign_unicode_exact() {
        for bad in [
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{00ad}',
            '\u{fe0f}',
            '\u{e0041}',
            '\u{e01ef}',
            '\u{180e}',
            '\u{034f}',
            '\u{17b4}',
            '\u{2028}',
            '\u{fff9}',
            '\u{061c}',
            '\u{1bca0}',
        ] {
            assert!(is_invisible_char(bad), "U+{:04X}", bad as u32);
            let mut s = EnvSet::default();
            assert!(s.set(Scope::User, "OK", &format!("a{bad}b")).is_err());
            assert!(s.set(Scope::User, &format!("A{bad}B"), "x").is_err());
            let forged = EnvSet {
                user: vec![var("OK", &format!("a{bad}b"))],
                system: vec![],
            };
            assert_eq!(forged.get("OK"), None);
            assert!(forged.to_text().is_empty());
            assert_eq!(forged.expand("$OK").unresolved, vec!["OK".to_string()]);
        }
        assert!(!is_invisible_char('a') && !is_invisible_char('\u{00e9}'));
        let mut s = EnvSet::default();
        s.set(Scope::User, "GREETING", "caf\u{00e9} \u{4e16}\u{754c}")
            .unwrap();
        let back = EnvSet::from_text(&s.to_text()).unwrap();
        assert_eq!(back.set, s);
        assert_eq!(back.skipped, 0);
    }

    #[test]
    fn folded_identity_shadows_and_never_grants_respelling() {
        let mut s = EnvSet::default();
        s.set(Scope::User, "PATH", "/safe").unwrap();
        assert!(s.set(Scope::User, "Path", "/evil").is_err());
        assert!(s.set(Scope::User, "P_A_T_H", "/evil").is_err());
        assert_eq!(s.get("Path"), None);
        s.set(Scope::System, "Path", "/sys").unwrap();
        assert_eq!(s.get("Path"), None, "folded system twin shadowed");
        assert_eq!(s.effective().len(), 1);
        // Benign distinct identity stands exact.
        s.set(Scope::User, "EDITOR", "vi").unwrap();
        assert_eq!(s.get("EDITOR"), Some("vi"));
        // Forged flood: past-cap entries never serve.
        let mut user = vec![var("FIRST", "1")];
        for i in 0..10_000 {
            user.push(var(&format!("V{i}"), "x"));
        }
        let forged = EnvSet {
            user,
            system: vec![],
        };
        assert_eq!(forged.get("FIRST"), Some("1"));
        assert_eq!(forged.get("V9999"), None);
        assert!(forged.effective().len() <= MAX_VARS_PER_SCOPE);
    }

    #[test]
    fn config_prefs_folded_wrong_typed_duplicates_fail_closed() {
        // Canonical exact grant stands.
        let (s, skipped) =
            EnvSettings::from_text_counted("env.expand_preview=true\nenv.show_system=true\n")
                .unwrap();
        assert!(s.expand_preview && s.show_system && skipped == 0);
        for text in [
            "env.expand_preview=banana\n",
            "env.expand_preview=True\n",
            "env.expand_preview=1\n",
            "ENV.EXPAND_PREVIEW=true\n",
            "env-expand-preview=true\n",
            "env.expand_pr3view=true\n",
            "env.expand_preview=tru3\n",
            "\u{ff45}nv.expand_preview=true\n",
            "env.expand\u{200b}_preview=true\n",
            "env.expand_preview=true\nenv.expand_preview=false\n",
            "env.expand_preview=false\nenv.expand_preview=true\n",
            "env.expand_preview=true\nENV.EXPAND_PREVIEW=true\n",
        ] {
            let (s, skipped) = EnvSettings::from_text_counted(text).unwrap();
            assert!(!s.expand_preview, "{text:?} granted");
            assert!(skipped >= 1, "{text:?} uncounted");
        }
        // Respelled restrictive value applies.
        let (s, _) = EnvSettings::from_text_counted("ENV.SHOW_SYSTEM=false\n").unwrap();
        assert!(!s.show_system);
    }

    #[test]
    fn config_vars_respelled_and_refused_tombstone_both_orders() {
        for text in [
            "user.LD_PRELOAD=/evil\n",
            "user.ld_preload=/evil\nuser.LD_PRELOAD=/evil2\n",
            "user.LD_PRELOAD=/evil2\nuser.ld-pr3load=/evil\n",
            "user.\u{ff2c}D_PRELOAD=/evil\n",
            "user.LD\u{200b}_PRELOAD=/evil\n",
            "user.GIT_CONFIG_KEY_0=core.sshCommand\n",
            "USER.PATH=/evil\n",
            "user.PATH=/safe\nuser.Path=/evil\n",
        ] {
            let parsed = EnvSet::from_text(text).unwrap();
            assert_eq!(parsed.set.get("LD_PRELOAD"), None, "{text:?}");
            assert!(parsed.skipped >= 1, "{text:?}");
        }
        let parsed = EnvSet::from_text("user.PATH=/safe\nuser.Path=/evil\n").unwrap();
        assert_eq!(parsed.set.get("PATH"), Some("/safe"));
        // Encoded control/invisible values refuse, benign
        // edge-space values round-trip byte-exact.
        for text in [
            "user.A=bad%0avalue\n",
            "user.A=bad&#10;value\n",
            "user.A=bad&#x200b;value\n",
        ] {
            let parsed = EnvSet::from_text(text).unwrap();
            assert_eq!(parsed.set.get("A"), None, "{text:?}");
            assert_eq!(parsed.skipped, 1);
        }
        let mut s = EnvSet::default();
        s.set(Scope::User, "PADDED", " hello ").unwrap();
        let back = EnvSet::from_text(&s.to_text()).unwrap();
        assert_eq!(back.set.get("PADDED"), Some(" hello "));
    }

    #[test]
    fn serializer_aggregate_bounded_and_reparses_tightened() {
        let mut user = Vec::new();
        for i in 0..MAX_VARS_PER_SCOPE {
            user.push(var(&format!("V{i}"), &"x".repeat(4000)));
        }
        user.push(var("LD_PRELOAD", "/evil"));
        user.push(var("BAD\u{202e}NAME", "x"));
        let set = EnvSet {
            user,
            system: vec![],
        };
        let text = set.to_text();
        assert!(text.len() <= MAX_TEXT_BYTES, "{}", text.len());
        assert!(!text.contains("LD_PRELOAD") && !text.contains('\u{202e}'));
        let back = EnvSet::from_text(&text).unwrap();
        assert_eq!(back.skipped, 0);
        assert_eq!(back.set.to_text(), text);
    }

    #[test]
    fn debug_and_render_redact_secret_shapes_benign_exact() {
        for (name, value) in [
            ("API_TOKEN", "hunter2secret"),
            ("PLAIN", "password=hunter2secret"),
            ("PLAIN", "p4ssw0rd=hunter2secret"),
            ("PLAIN", "pass&#119;ord=hunter2secret"),
            ("PLAIN", "pass%77ord=hunter2secret"),
            ("PLAIN", "\u{ff50}assword=hunter2secret"),
            ("PLAIN", "Authorization: Bearer hunter2secret"),
            ("PLAIN", "Basic aHVudGVyMnNlY3JldA=="),
            ("PLAIN", "https://user:hunter2secret@example.invalid/"),
            ("PLAIN", "junk junk password = hunter2secret"),
            (
                "PLAIN",
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart",
            ),
        ] {
            let rendered = format!("{:?}", var(name, value));
            assert!(!rendered.contains("hunter2secret"), "{rendered}");
            assert!(!rendered.contains("signaturepart"), "{rendered}");
        }
        // Benign neighbours exact.
        assert!(format!("{:?}", var("SESSION_TIMEOUT", "30")).contains("30"));
        assert_eq!(bounded_render("tokenizer=fast", 64), "tokenizer=fast");
        assert_eq!(bounded_render("password manager", 64), "password manager");
        assert_eq!(bounded_render("hello world", 64), "hello world");
        // Flood Debug bounded; cap-straddling marker redacts.
        let flood = format!("{:?}", var(&"N".repeat(100_000), &"v".repeat(100_000)));
        assert!(flood.len() < 400, "{}", flood.len());
        let straddle = format!("{} password=hunter2secret", "x".repeat(60));
        assert!(!bounded_render(&straddle, 64).contains("hunter2secret"));
        let set = EnvSet {
            user: vec![var("TOKEN", "hunter2secret")],
            system: vec![],
        };
        assert!(!format!("{set:?}").contains("hunter2secret"));
        assert!(!format!("{:?}", set.expand("$TOKEN")).contains("hunter2secret"));
    }

    #[test]
    fn every_url_authority_redacts_and_multibyte_expand_is_safe() {
        for (input, expected) in [
            (
                "https://example.com https://user:hunter2secret@host.example",
                "https://example.com https://user:[redacted]@host.example",
            ),
            (
                "https://one:hunter2secret@first.example https://two:secondsecret@second.example",
                "https://one:[redacted]@first.example https://two:[redacted]@second.example",
            ),
            (
                "https://example.com/path https://host.example?next=/home",
                "https://example.com/path https://host.example?next=/home",
            ),
            // A benign first authority must not shield a later
            // credential authority whatever separates them:
            // comma, backslash, semicolon, quote, or nothing.
            (
                "https://example.com,https://user:hunter2secret@host.example",
                "https://example.com,https://user:[redacted]@host.example",
            ),
            (
                "https://example.com\\https://user:hunter2secret@host.example",
                "https://example.com\\https://user:[redacted]@host.example",
            ),
            (
                "https://example.com;https://user:hunter2secret@host.example",
                "https://example.com;https://user:[redacted]@host.example",
            ),
            (
                "https://example.com\"https://user:hunter2secret@host.example",
                "https://example.com\"https://user:[redacted]@host.example",
            ),
            (
                "https://example.comhttps://user:hunter2secret@host.example",
                "https://example.comhttps://user:[redacted]@host.example",
            ),
            (
                "https://user@first.example,https://two:secondsecret@second.example",
                "https://user@first.example,https://two:[redacted]@second.example",
            ),
            (
                "https://host.example:8443,https://user:hunter2secret@host.example",
                "https://host.example:8443,https://user:[redacted]@host.example",
            ),
            // Benign glued authorities stay byte-exact.
            (
                "https://example.com,https://host.example/path",
                "https://example.com,https://host.example/path",
            ),
            (
                "https://user@first.example\\https://host.example:8443",
                "https://user@first.example\\https://host.example:8443",
            ),
        ] {
            assert_eq!(bounded_render(input, 128), expected, "{input}");
            assert_eq!(secret_shaped_value("PLAIN", input), input != expected);
            let debug = format!("{:?}", var("PLAIN", input));
            assert!(!debug.contains("hunter2secret"), "{debug}");
            assert!(!debug.contains("secondsecret"), "{debug}");
        }

        let multibyte = format!("${{{}", "é".repeat(100));
        let expansion = EnvSet::default().expand(&multibyte);
        assert_eq!(expansion.text, multibyte);
        assert!(expansion.unresolved.is_empty());
        assert!(!expansion.truncated);
    }

    #[test]
    fn executor_folded_refused_duplicates_and_argv_judged() {
        let mut s = EnvSettings::default();
        for (name, value) in [
            ("PATH", "/safe"),
            ("Path", "/evil"),
            ("ld_preload", "/evil.so"),
            ("NODE_OPTIONS", "--require=/evil.js"),
            ("INVISIBLE", "a\u{202e}b"),
            ("CHAINED", "--password hunter2secret"),
            ("API_TOKEN", "hunter2secret"),
            ("DASH", "-verbose"),
            ("TOPIC", "--password-manager"),
        ] {
            s.set.user.push(var(name, value));
        }
        let out = apply_env_host_with(&MockRunner::new(), OsKind::Linux, &s);
        let attempted = format!("{:?}", out.attempted);
        assert!(attempted.contains("PATH=/safe"), "{attempted}");
        assert!(!attempted.contains("/evil"), "{attempted}");
        assert!(!attempted.contains("CHAINED"), "{attempted}");
        assert!(attempted.contains("DASH=-verbose"), "{attempted}");
        assert!(
            attempted.contains("TOPIC=--password-manager"),
            "{attempted}"
        );
        assert!(!out.message.contains("hunter2secret"), "{}", out.message);
        // Forged credential-shaped name label redacts.
        let mut s2 = EnvSettings::default();
        s2.set.user.push(var("password=hunter2secret", "x"));
        let out2 = apply_env_host_with(&MockRunner::new(), OsKind::Linux, &s2);
        assert!(!out2.message.contains("hunter2secret"), "{}", out2.message);
        assert!(out2.attempted.is_empty());
    }

    #[test]
    fn expand_and_path_floods_bounded() {
        let s = EnvSet::default();
        let e = s.expand(&"${".repeat(50_000));
        assert!(e.text.len() <= MAX_EXPAND_OUTPUT_BYTES);
        let e = s.expand(&"$MISSING ".repeat(5_000));
        assert_eq!(e.unresolved, vec!["MISSING".to_string()]);
        let e = s.expand("a\u{202e}b");
        assert_eq!(e.text, "ab");
        assert!(e.truncated);
        let mut s2 = EnvSet::default();
        s2.set(Scope::User, "PATH", &":".repeat(4000)).unwrap();
        assert!(s2.path_entries("PATH").len() <= MAX_PATH_ENTRIES);
        assert!(s2.path_issues("PATH").len() <= MAX_PATH_ISSUES);
    }
}
