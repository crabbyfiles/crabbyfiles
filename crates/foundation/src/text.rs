//! Shared line-field escaping for own-format stores.
//!
//! One owner for the tab-separated field escape pair the
//! Calendar and Notes persist stores share byte-for-byte, so
//! the on-disk vocabulary cannot drift between copies.

/// Escape a field for a tab-separated line format: backslash,
/// tab, newline, and carriage return become `\\`, `\t`,
/// `\n`, and `\r`; every other character passes through.
pub fn escape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// Same field escape as [`escape_field`], spelled as the
/// verbatim replace chain several stores already use, so
/// migrating those copies preserves their performance
/// characteristics exactly. Backslash is escaped first so
/// the backslashes the later replacements introduce are not
/// themselves re-escaped.
pub fn escape_field_replace_chain(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// Inverse of [`escape_field`]. Unknown escapes are refused
/// with a `bad escape` error rather than silently kept, so a
/// corrupted or hand-edited store fails closed.
pub fn unescape_field(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                other => return Err(format!("bad escape \\{:?}", other)),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Escape a field for a pipe-separated line format: `%`,
/// `|`, newline, and carriage return become `%25`, `%7C`,
/// `%0A`, and `%0D`; every other character passes through.
/// Percent is escaped first so an existing `%7C` in the raw
/// field cannot be mistaken for an escaped pipe.
pub fn escape_pipe_field(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Escape a field for a pipe-and-comma-separated line format:
/// `%`, `|`, `,`, newline, and carriage return become `%25`,
/// `%7C`, `%2C`, `%0A`, and `%0D`; every other character
/// passes through. Percent is escaped first so an existing
/// `%7C` in the raw field cannot be mistaken for an escaped
/// pipe.
pub fn escape_pipe_comma_field(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Escape a field for a colon-and-equals-separated line format:
/// `%`, `:`, `=`, and newline become `%25`, `%3A`, `%3D`, and
/// `%0A`; every other character passes through. Percent is
/// escaped first so an existing `%3A` in the raw field cannot
/// be mistaken for an escaped colon.
pub fn escape_colon_equals_field(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace('=', "%3D")
        .replace('\n', "%0A")
}

/// Escape a field for a tab-separated line format: `%`, tab,
/// newline, and carriage return become `%25`, `%09`, `%0A`,
/// and `%0D`; every other character passes through. Percent
/// is escaped first so an existing `%09` in the raw field
/// cannot be mistaken for an escaped tab.
pub fn escape_percent_field(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Last line of command output for an error message, trimmed;
/// `"no output"` when the text is empty or whitespace only,
/// exactly as the local copies behaved.
pub fn last_line_or_no_output(text: &str) -> String {
    text.trim()
        .lines()
        .last()
        .unwrap_or("no output")
        .trim()
        .to_string()
}

/// Lowercase hex encoding, two digits per byte.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Value of one hex digit byte, either case; `None` otherwise.
pub fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Whether `s` is exactly 64 hex digits, either case: the
/// spelling of a SHA-256 digest in hex.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Hex decoding for test fixtures: two digits per byte, panicking
/// on malformed input exactly as the local test helpers did.
pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Strict boolean spelling: only `true` / `false`.
pub fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Loose unsigned field: surrounding whitespace is trimmed and
/// any spelling `u64` parsing accepts (`+7`, `007`) is taken.
/// The error quotes the original, untrimmed text.
pub fn parse_u64_field(text: &str, what: &str) -> Result<u64, String> {
    text.trim()
        .parse()
        .map_err(|_| format!("{what} wants a number, got {text:?}"))
}

/// Canonical unsigned field after trimming: no sign, no leading
/// zeros -- `+7`/`007` are not shapes the writers emit and must
/// not alias the same value. The error quotes the trimmed text.
pub fn parse_trimmed_canonical_u64_field(text: &str, what: &str) -> Result<u64, String> {
    let text = text.trim();
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(format!("{what} wants a number, got {text:?}"));
    }
    text.parse()
        .map_err(|_| format!("{what} wants a number, got {text:?}"))
}

/// Canonical signed field after trimming: optional `-`, no
/// leading zeros and no `-0` -- second spellings of one value
/// are refused. The error quotes the trimmed text.
pub fn parse_trimmed_canonical_i64_field(text: &str, what: &str) -> Result<i64, String> {
    let text = text.trim();
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || text == "-0"
    {
        return Err(format!("{what} wants a whole number, got {text:?}"));
    }
    text.parse()
        .map_err(|_| format!("{what} wants a whole number, got {text:?}"))
}

/// Exact canonical unsigned field, no trimming: the only
/// spelling the writers emit. Refuses `+1`, `001` and padded
/// forms, which are second spellings of one recorded value.
pub fn parse_canonical_u64_field(text: &str, what: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .ok()
        .filter(|value| value.to_string() == text)
        .ok_or_else(|| format!("{what} wants a canonical number, got {text:?}"))
}

/// Canonical signed value, exact spelling, no trimming:
/// optional `-`, no leading zeros and no `-0`.
pub fn canonical_i64_option(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical signed value, exact spelling, no trimming:
/// optional `-`, no leading zeros and no `-0`.
pub fn canonical_i32_option(s: &str) -> Option<i32> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical unsigned value, exact spelling, no trimming:
/// no sign and no leading zeros.
pub fn canonical_u64_option(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical unsigned value, exact spelling, no trimming:
/// no sign and no leading zeros.
pub fn canonical_u32_option(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical unsigned value, exact spelling, no trimming:
/// no sign and no leading zeros.
pub fn canonical_usize_option(text: &str) -> Option<usize> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

/// Canonical unsigned value, exact spelling, no trimming,
/// with the recorded 20-digit length guard kept: no sign
/// and no leading zeros.
pub fn canonical_u64_len20_option(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Refuse a field value outside its allowed vocabulary.
pub fn one_of_field(value: &str, allowed: &[&str], what: &str) -> Result<(), String> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{what} {value:?} wants one of {}; refusing",
            allowed.join("|")
        ))
    }
}

/// Refuse a field value over its recorded maximum.
pub fn bounded_field(value: u64, max: u64, what: &str) -> Result<(), String> {
    if value > max {
        Err(format!("{what} {value} over {max}; refusing"))
    } else {
        Ok(())
    }
}

/// Parse a yes/no field: only the exact spellings the writers
/// emit are accepted.
pub fn yes_no_field(value: &str, what: &str) -> Result<bool, String> {
    match value {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(format!("{what} {value:?} wants yes|no; refusing")),
    }
}

/// Whether a character is in the canonical invisible/format
/// set the office label guards refuse.
pub fn is_format_char(c: char) -> bool {
    // Canonical invisible/format set (incl. noncharacters):
    // a recorded label must not visually impersonate another
    // or hide credential material from review.
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{13430}'..='\u{1343f}'
            | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
}

/// Canonical recorded-text guard the office record models
/// share: refuse empty/padded, over-long, control/format,
/// credential-shaped, and URL-credential text, verbatim.
pub fn valid_record_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    // Canonical invisible/format set (incl. noncharacters):
    // a recorded identity must not visually impersonate
    // another or hide credential material from review.
    let format = |c: char| {
        (c as u32 & 0xffff) >= 0xfffe
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}'
                | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
    };
    if text.chars().any(|c| {
        c.is_control() || c == '|' || c == ';' || format(c) || (c.is_whitespace() && c != ' ')
    }) {
        return Err(format!("{what} holds control or format characters"));
    }
    // Credential scan on a normalized copy: fullwidth ASCII
    // folded, lowercased, whitespace removed, so
    // "password = x" and fullwidth spellings cannot slip a
    // secret into a recorded model past the plain patterns.
    let lower: String = text
        .chars()
        .map(|c| {
            let u = c as u32;
            if (0xff01..=0xff5e).contains(&u) {
                char::from_u32(u - 0xfee0).unwrap_or(c)
            } else {
                c
            }
        })
        .collect::<String>()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for marker in [
        "password=",
        "password:",
        "passwd=",
        "passwd:",
        "pwd=",
        "pwd:",
        "token=",
        "token:",
        "secret=",
        "secret:",
        "api_key=",
        "api_key:",
        "apikey=",
        "apikey:",
        "api-key=",
        "api-key:",
        "access_token",
        "refresh_token",
        "client_secret",
        "authorization:",
        "cookie:",
        "privatekey",
        "private_key",
        "-----begin",
        "bearer",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL credentials, with or without a scheme: an authority
    // carrying '@' (or an encoded separator) before the path.
    for marker in ["://", "//"] {
        if let Some(pos) = lower.find(marker) {
            let authority = lower[pos + marker.len()..].split('/').next().unwrap_or("");
            if authority.contains('@') || authority.contains("%40") {
                return Err(format!(
                    "{what} carries URL credentials; refusing to store secrets"
                ));
            }
        }
    }
    Ok(())
}

/// Short-parameter recorded-text guard variant the office
/// formula/text models share: same refusals as
/// [`valid_record_text`], with its separator and
/// URL-credential error wording preserved verbatim.
pub fn valid_record_text_short(t: &str, w: &str, m: usize) -> Result<(), String> {
    if t.trim().is_empty() || t.trim() != t {
        return Err(format!("{w} is empty or padded"));
    }
    if t.chars().count() > m {
        return Err(format!("{w} over {m} chars; refusing"));
    }
    // Canonical invisible/format set (incl. noncharacters):
    // a recorded identity must not visually impersonate
    // another or hide credential material from review.
    let format = |c: char| {
        (c as u32 & 0xffff) >= 0xfffe
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}'
                | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
    };
    if t.chars().any(|c| {
        c.is_control() || c == '|' || c == ';' || format(c) || (c.is_whitespace() && c != ' ')
    }) {
        return Err(format!("{w} holds control or separator characters"));
    }
    // Credential scan on a normalized copy: fullwidth ASCII
    // folded, lowercased, whitespace removed, so
    // "password = x" and fullwidth spellings cannot slip a
    // secret into a recorded model past the plain patterns.
    let l: String = t
        .chars()
        .map(|c| {
            let u = c as u32;
            if (0xff01..=0xff5e).contains(&u) {
                char::from_u32(u - 0xfee0).unwrap_or(c)
            } else {
                c
            }
        })
        .collect::<String>()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for x in [
        "password=",
        "password:",
        "passwd=",
        "passwd:",
        "pwd=",
        "pwd:",
        "token=",
        "token:",
        "secret=",
        "secret:",
        "api_key=",
        "api_key:",
        "apikey=",
        "apikey:",
        "api-key=",
        "api-key:",
        "access_token",
        "refresh_token",
        "client_secret",
        "authorization:",
        "cookie:",
        "privatekey",
        "private_key",
        "-----begin",
        "bearer",
    ] {
        if l.contains(x) {
            return Err(format!(
                "{w} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL credentials, with or without a scheme: an authority
    // carrying '@' (or an encoded separator) before the path.
    for marker in ["://", "//"] {
        if let Some(p) = l.find(marker) {
            let a = l[p + marker.len()..].split('/').next().unwrap_or("");
            if a.contains('@') || a.contains("%40") {
                return Err(format!("{w} carries URL credentials; refusing"));
            }
        }
    }
    Ok(())
}

/// Store recorded-text guard variant the store record models
/// share: refuse empty/padded, over-long, control/format/
/// separator, credential-shaped, and URL-credential text,
/// with its plain-lowercase marker scan preserved verbatim.
pub fn valid_store_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || is_format_char(c) || c == '|' || c == ';')
    {
        return Err(format!("{what} holds control or separator characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in [
        "password=",
        "password:",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "private key",
        "bearer ",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL userinfo (scheme://user:pass@host) is credential-shaped.
    if let Some(pos) = lower.find("://") {
        let rest = &lower[pos + 3..];
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return Err(format!(
                "{what} carries URL credentials; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

/// Short store recorded-text guard variant the remaining store
/// record models share: refuse empty/padded, over-long, and
/// control/format/separator text, with its five-marker scan and
/// marker-naming refusal preserved verbatim (no URL check).
pub fn valid_store_text_short(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || is_format_char(c) || c == '|' || c == ';')
    {
        return Err(format!("{what} holds control or separator characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    Ok(())
}

/// RFC 5545 folding at 75 octets, UTF-8 boundary safe.
pub fn fold_line(line: &str, out: &mut String) {
    let mut rest = line;
    let mut first = true;
    loop {
        let budget = if first { 75 } else { 74 };
        if rest.len() <= budget {
            if !first {
                out.push(' ');
            }
            out.push_str(rest);
            out.push_str("\r\n");
            return;
        }
        let mut cut = budget;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if !first {
            out.push(' ');
        }
        out.push_str(&rest[..cut]);
        out.push_str("\r\n");
        rest = &rest[cut..];
        first = false;
    }
}

/// UTF-8 sequence length implied by a leading byte.
pub fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

/// Strip control characters, cap at `max` chars, and trim.
pub fn clean_line(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Advance `pos` past JSON whitespace (space, tab, LF, CR).
pub fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r') {
        pos += 1;
    }
    pos
}

/// Append `s` to `out` as a quoted, escaped JSON string.
pub fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Return `s` as a quoted, escaped JSON string.
pub fn json_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Percent-encode `s` for a URL, leaving unreserved bytes as-is.
pub fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `Some(value)` when `value` is finite, `None` otherwise: the
/// finite-or-None guard computed results pass through so an
/// overflow to infinity or NaN is refused, never returned.
pub fn finite_or_none(value: f64) -> Option<f64> {
    if value.is_finite() {
        Some(value)
    } else {
        None
    }
}

/// Whether every value in `values` is finite (vacuously true when empty).
pub fn all_finite(values: &[f64]) -> bool {
    values.iter().all(|v| v.is_finite())
}

/// Whether `value` is finite and inside `[lo, hi]`.
pub fn finite_in(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

/// Whether `value` is finite and inside `[f64::MIN_POSITIVE, hi]`.
pub fn positive(value: f64, hi: f64) -> bool {
    finite_in(value, f64::MIN_POSITIVE, hi)
}

/// Whether `value` is finite and inside `[0.0, hi]`.
pub fn nonnegative(value: f64, hi: f64) -> bool {
    finite_in(value, 0.0, hi)
}

/// Pad `buf` with zero bytes until its length is a multiple of `align`.
pub fn pad_align(buf: &mut Vec<u8>, align: usize) {
    while buf.len() % align != 0 {
        buf.push(0);
    }
}

/// `"on"` when `b` is true, `"off"` otherwise.
pub fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

/// `"true"` when `b` is true, `"false"` otherwise.
pub fn bool_str(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

/// Owned `String` copies of `parts`, in order.
pub fn argv_strings(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Fetch parameter `index`, substituting `default` for a
/// missing or empty slot.
pub fn param_or(params: &[Option<u32>], index: usize, default: u32) -> u32 {
    params.get(index).copied().flatten().unwrap_or(default)
}

/// Clamp finite `v` into `[lo, hi]`; non-finite values yield `fallback`.
pub fn finite_clamp(v: f32, lo: f32, hi: f32, fallback: f32) -> f32 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        fallback
    }
}

/// Encode `s` as NUL-terminated UTF-16.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// First offset of `needle` in `haystack`, if present. An empty needle
/// panics, as in the copies this replaces (`windows(0)`).
pub fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Format `cents` as `<currency> <units>.<two-digit cents>`.
pub fn money(cents: u64, currency: &str) -> String {
    format!("{currency} {}.{:02}", cents / 100, cents % 100)
}

/// True for a canonical unsigned integer spelling: non-empty,
/// ASCII digits only, no leading zero unless the value is `0`.
pub fn plain_uint(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}

/// Reject a flag or field given more than once.
pub fn reject_duplicate(seen: bool, name: &str) -> Result<(), String> {
    if seen {
        Err(format!("{name} given more than once"))
    } else {
        Ok(())
    }
}

/// Split a packed ARGB pixel into its (alpha, red, green, blue) bytes.
pub fn argb_channels(color: u32) -> (u8, u8, u8, u8) {
    (
        (color >> 24) as u8,
        (color >> 16) as u8,
        (color >> 8) as u8,
        color as u8,
    )
}

/// True for a D-Bus object path of 2..=255 bytes: leading `/`, no
/// trailing `/`, and every element non-empty ASCII alphanumeric/`_`.
/// The root path `/` itself is excluded.
pub fn valid_object_path(path: &str) -> bool {
    path.len() > 1
        && path.len() <= 255
        && path.starts_with('/')
        && !path.ends_with('/')
        && path[1..]
            .split('/')
            .all(|el| !el.is_empty() && el.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}

/// True for a word character: alphanumeric (Unicode) or `_`.
pub fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Clamp `offset` into `text` and back to a char boundary.
pub fn clamp_boundary(text: &str, offset: usize) -> usize {
    let mut at = offset.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// Longest prefix of `s` within `max` bytes, on a char boundary.
pub fn truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Owned form of [`truncate_bytes`], spelled as the verbatim
/// copies several callers already use.
pub fn truncate_bytes_string(s: &str, cap: usize) -> String {
    if s.len() <= cap {
        return s.to_string();
    }
    let mut end = cap;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Join lines without exceeding `max_bytes`; whole lines are
/// dropped rather than cut mid-line, and joining stops at the
/// first line that would exceed the bound.
pub fn bounded_join(lines: Vec<String>, max_bytes: usize) -> String {
    let mut out = String::new();
    for line in lines {
        let extra = if out.is_empty() {
            line.len()
        } else {
            line.len() + 1
        };
        if out.len() + extra > max_bytes {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        all_finite, argb_channels, argv_strings, bool_str, bounded_field, bounded_join,
        canonical_i32_option, canonical_i64_option, canonical_u32_option,
        canonical_u64_len20_option, canonical_u64_option, canonical_usize_option, clamp_boundary,
        clean_line, escape_colon_equals_field, escape_field, escape_field_replace_chain,
        escape_percent_field, escape_pipe_comma_field, escape_pipe_field, find_bytes, finite_clamp,
        finite_in, finite_or_none, fold_line, hex_encode, hex_val, is_format_char, is_sha256_hex,
        is_word_char, json_quote, last_line_or_no_output, money, nonnegative, on_off, one_of_field,
        pad_align, param_or, parse_bool, parse_canonical_u64_field,
        parse_trimmed_canonical_i64_field, parse_trimmed_canonical_u64_field, parse_u64_field,
        plain_uint, positive, reject_duplicate, skip_ws, truncate_bytes, truncate_bytes_string,
        unescape_field, unhex, url_encode, utf8_len, valid_object_path, valid_record_text,
        valid_record_text_short, valid_store_text, valid_store_text_short, wide, write_json_string,
        yes_no_field,
    };

    #[test]
    fn round_trips_structural_characters() {
        for raw in ["plain", "a\tb", "a\nb", "a\rb", "a\\b", "\\t\\n", ""] {
            assert_eq!(unescape_field(&escape_field(raw)).unwrap(), raw);
        }
        assert_eq!(escape_field("a\tb\nc"), "a\\tb\\nc");
    }

    #[test]
    fn escape_field_replace_chain_matches_escape_field() {
        for raw in ["plain", "a\tb", "a\nb", "a\rb", "a\\b", "\\t\\n", ""] {
            assert_eq!(escape_field_replace_chain(raw), escape_field(raw));
            assert_eq!(
                unescape_field(&escape_field_replace_chain(raw)).unwrap(),
                raw
            );
        }
        assert_eq!(escape_field_replace_chain("a\tb\nc"), "a\\tb\\nc");
    }

    #[test]
    fn json_quote_and_write_json_string_escape() {
        for raw in ["plain", "a\"b", "a\\b", "a\nb\rc\td", "\u{1}\u{1f}", ""] {
            let mut out = String::from("x=");
            write_json_string(&mut out, raw);
            assert_eq!(out, format!("x={}", json_quote(raw)));
        }
        assert_eq!(json_quote(""), "\"\"");
        assert_eq!(json_quote("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        assert_eq!(json_quote("\u{1}"), "\"\\u0001\"");
        // DEL and non-ASCII pass through unescaped.
        assert_eq!(json_quote("\u{7f}é"), "\"\u{7f}é\"");
    }

    #[test]
    fn url_encode_percent_encodes_reserved_bytes() {
        assert_eq!(url_encode(""), "");
        assert_eq!(url_encode("Az09-_.~"), "Az09-_.~");
        assert_eq!(url_encode("a b+c/d%e=f&g"), "a%20b%2Bc%2Fd%25e%3Df%26g");
        assert_eq!(url_encode("\u{0}\n"), "%00%0A");
        // Non-ASCII encodes per UTF-8 byte, uppercase hex.
        assert_eq!(url_encode("é"), "%C3%A9");
    }

    #[test]
    fn escape_pipe_field_structural_characters() {
        assert_eq!(escape_pipe_field("plain"), "plain");
        assert_eq!(escape_pipe_field("a|b"), "a%7Cb");
        assert_eq!(escape_pipe_field("100%"), "100%25");
        assert_eq!(escape_pipe_field("a\nb\rc"), "a%0Ab%0Dc");
        // Percent first: a literal escape spelling stays literal.
        assert_eq!(escape_pipe_field("%7C"), "%257C");
        // Comma and tab are not structural in this format.
        assert_eq!(escape_pipe_field("a,b\tc"), "a,b\tc");
        assert_eq!(escape_pipe_field(""), "");
    }

    #[test]
    fn escape_pipe_comma_field_structural_characters() {
        assert_eq!(escape_pipe_comma_field("plain"), "plain");
        assert_eq!(escape_pipe_comma_field("a|b,c"), "a%7Cb%2Cc");
        assert_eq!(escape_pipe_comma_field("100%"), "100%25");
        assert_eq!(escape_pipe_comma_field("a\nb\rc"), "a%0Ab%0Dc");
        // Percent first: a literal escape spelling stays literal.
        assert_eq!(escape_pipe_comma_field("%2C"), "%252C");
        // Tab is not structural in this format.
        assert_eq!(escape_pipe_comma_field("a\tb"), "a\tb");
        assert_eq!(escape_pipe_comma_field(""), "");
    }

    #[test]
    fn hex_encode_lowercase() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn unhex_decodes_pairs() {
        assert_eq!(unhex(""), Vec::<u8>::new());
        assert_eq!(unhex("00abFF"), vec![0x00, 0xab, 0xff]);
    }

    #[test]
    fn parse_bool_strict() {
        assert_eq!(parse_bool("true"), Some(true));
        assert_eq!(parse_bool("false"), Some(false));
        assert_eq!(parse_bool("True"), None);
        assert_eq!(parse_bool("1"), None);
        assert_eq!(parse_bool(""), None);
    }

    #[test]
    fn parse_u64_field_loose_spelling() {
        assert_eq!(parse_u64_field("7", "count"), Ok(7));
        assert_eq!(parse_u64_field(" 7 ", "count"), Ok(7));
        assert_eq!(parse_u64_field("+7", "count"), Ok(7));
        assert_eq!(parse_u64_field("007", "count"), Ok(7));
        // Error quotes the original, untrimmed text.
        assert_eq!(
            parse_u64_field(" x ", "count"),
            Err("count wants a number, got \" x \"".to_string())
        );
        assert!(parse_u64_field("", "count").is_err());
        assert!(parse_u64_field("-1", "count").is_err());
        assert!(parse_u64_field("18446744073709551616", "count").is_err());
    }

    #[test]
    fn parse_trimmed_canonical_u64_field_canonical_digits() {
        assert_eq!(parse_trimmed_canonical_u64_field("7", "count"), Ok(7));
        assert_eq!(parse_trimmed_canonical_u64_field(" 7 ", "count"), Ok(7));
        assert_eq!(parse_trimmed_canonical_u64_field("0", "count"), Ok(0));
        // Error quotes the trimmed text.
        assert_eq!(
            parse_trimmed_canonical_u64_field(" +7 ", "count"),
            Err("count wants a number, got \"+7\"".to_string())
        );
        assert!(parse_trimmed_canonical_u64_field("007", "count").is_err());
        assert!(parse_trimmed_canonical_u64_field("", "count").is_err());
        assert!(parse_trimmed_canonical_u64_field("18446744073709551616", "count").is_err());
    }

    #[test]
    fn parse_trimmed_canonical_i64_field_canonical_digits() {
        assert_eq!(parse_trimmed_canonical_i64_field("7", "count"), Ok(7));
        assert_eq!(parse_trimmed_canonical_i64_field(" -7 ", "count"), Ok(-7));
        assert_eq!(parse_trimmed_canonical_i64_field("0", "count"), Ok(0));
        // Error quotes the trimmed text.
        assert_eq!(
            parse_trimmed_canonical_i64_field(" -0 ", "count"),
            Err("count wants a whole number, got \"-0\"".to_string())
        );
        assert!(parse_trimmed_canonical_i64_field("+7", "count").is_err());
        assert!(parse_trimmed_canonical_i64_field("007", "count").is_err());
        assert!(parse_trimmed_canonical_i64_field("-007", "count").is_err());
        assert!(parse_trimmed_canonical_i64_field("-", "count").is_err());
        assert!(parse_trimmed_canonical_i64_field("", "count").is_err());
        assert!(parse_trimmed_canonical_i64_field("9223372036854775808", "count").is_err());
    }

    #[test]
    fn parse_canonical_u64_field_exact_spelling() {
        assert_eq!(parse_canonical_u64_field("7", "count"), Ok(7));
        assert_eq!(parse_canonical_u64_field("0", "count"), Ok(0));
        assert_eq!(
            parse_canonical_u64_field(" 7", "count"),
            Err("count wants a canonical number, got \" 7\"".to_string())
        );
        assert!(parse_canonical_u64_field("+7", "count").is_err());
        assert!(parse_canonical_u64_field("007", "count").is_err());
        assert!(parse_canonical_u64_field("", "count").is_err());
        assert!(parse_canonical_u64_field("18446744073709551616", "count").is_err());
    }

    #[test]
    fn canonical_option_exact_spelling() {
        assert_eq!(canonical_i64_option("0"), Some(0));
        assert_eq!(canonical_i64_option("-7"), Some(-7));
        assert_eq!(canonical_i64_option("-9223372036854775808"), Some(i64::MIN));
        for bad in [
            "",
            "-",
            "-0",
            "007",
            "-007",
            "+7",
            " 7",
            "7 ",
            "9223372036854775808",
        ] {
            assert_eq!(canonical_i64_option(bad), None, "{bad:?}");
        }
        assert_eq!(canonical_i32_option("-2147483648"), Some(i32::MIN));
        assert_eq!(canonical_i32_option("2147483648"), None);
        assert_eq!(canonical_i32_option("-0"), None);
        assert_eq!(canonical_u64_option("18446744073709551615"), Some(u64::MAX));
        for bad in ["", "-1", "+1", "001", " 1", "18446744073709551616"] {
            assert_eq!(canonical_u64_option(bad), None, "{bad:?}");
        }
        assert_eq!(canonical_u32_option("4294967295"), Some(u32::MAX));
        assert_eq!(canonical_u32_option("4294967296"), None);
        assert_eq!(canonical_usize_option("7"), Some(7));
        assert_eq!(canonical_usize_option("007"), None);
        assert_eq!(canonical_usize_option("-1"), None);
        // The len20 variant keeps its length guard on top of
        // the same canonical spelling rules.
        assert_eq!(
            canonical_u64_len20_option("18446744073709551615"),
            Some(u64::MAX)
        );
        assert_eq!(canonical_u64_len20_option("100000000000000000000"), None);
        assert_eq!(canonical_u64_len20_option("007"), None);
    }

    #[test]
    fn one_of_and_bounded_field_errors() {
        assert_eq!(one_of_field("yes", &["yes", "no"], "flag"), Ok(()));
        assert_eq!(
            one_of_field("maybe", &["yes", "no"], "flag"),
            Err("flag \"maybe\" wants one of yes|no; refusing".to_string())
        );
        assert_eq!(bounded_field(5, 5, "count"), Ok(()));
        assert_eq!(
            bounded_field(6, 5, "count"),
            Err("count 6 over 5; refusing".to_string())
        );
    }

    #[test]
    fn yes_no_field_exact_spelling() {
        assert_eq!(yes_no_field("yes", "flag"), Ok(true));
        assert_eq!(yes_no_field("no", "flag"), Ok(false));
        assert_eq!(
            yes_no_field("maybe", "flag"),
            Err("flag \"maybe\" wants yes|no; refusing".to_string())
        );
        assert!(yes_no_field("Yes", "flag").is_err());
        assert!(yes_no_field(" yes", "flag").is_err());
        assert!(yes_no_field("", "flag").is_err());
    }

    #[test]
    fn is_format_char_canonical_set() {
        for c in [
            '\u{00ad}',
            '\u{200b}',
            '\u{202e}',
            '\u{2060}',
            '\u{feff}',
            '\u{fffe}',
            '\u{1fffe}',
            '\u{e0001}',
        ] {
            assert!(is_format_char(c), "{c:?}");
        }
        for c in ['a', ' ', '\u{00a0}', '\u{200a}', '\u{2027}'] {
            assert!(!is_format_char(c), "{c:?}");
        }
        assert!(is_format_char('\u{2065}'));
        assert!(is_format_char('\u{fe0f}'));
    }

    #[test]
    fn valid_record_text_canonical_guard() {
        assert_eq!(valid_record_text("plain label", "label", 32), Ok(()));
        assert_eq!(
            valid_record_text(" padded", "label", 32),
            Err("label is empty or padded".to_string())
        );
        assert_eq!(
            valid_record_text("", "label", 32),
            Err("label is empty or padded".to_string())
        );
        assert_eq!(
            valid_record_text("toolong", "label", 3),
            Err("label over 3 chars; refusing".to_string())
        );
        for bad in ["a|b", "a;b", "a\tb", "a\u{200b}b", "a\u{fffe}b"] {
            assert_eq!(
                valid_record_text(bad, "label", 32),
                Err("label holds control or format characters".to_string()),
                "{bad:?}"
            );
        }
        for bad in [
            "password = x",
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}x",
            "Bearer abc",
        ] {
            assert_eq!(
                valid_record_text(bad, "label", 64),
                Err(
                    "label carries credential-shaped material; refusing to store secrets"
                        .to_string()
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            valid_record_text("https://user@host/path", "label", 64),
            Err("label carries URL credentials; refusing to store secrets".to_string())
        );
        assert_eq!(
            valid_record_text("//user%40host/path", "label", 64),
            Err("label carries URL credentials; refusing to store secrets".to_string())
        );
    }

    #[test]
    fn valid_record_text_short_separator_guard() {
        assert_eq!(valid_record_text_short("plain label", "label", 32), Ok(()));
        assert_eq!(
            valid_record_text_short(" padded", "label", 32),
            Err("label is empty or padded".to_string())
        );
        assert_eq!(
            valid_record_text_short("toolong", "label", 3),
            Err("label over 3 chars; refusing".to_string())
        );
        for bad in ["a|b", "a;b", "a\tb", "a\u{200b}b", "a\u{fffe}b"] {
            assert_eq!(
                valid_record_text_short(bad, "label", 32),
                Err("label holds control or separator characters".to_string()),
                "{bad:?}"
            );
        }
        for bad in [
            "password = x",
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}x",
            "Bearer abc",
        ] {
            assert_eq!(
                valid_record_text_short(bad, "label", 64),
                Err(
                    "label carries credential-shaped material; refusing to store secrets"
                        .to_string()
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            valid_record_text_short("https://user@host/path", "label", 64),
            Err("label carries URL credentials; refusing".to_string())
        );
        assert_eq!(
            valid_record_text_short("//user%40host/path", "label", 64),
            Err("label carries URL credentials; refusing".to_string())
        );
    }

    #[test]
    fn valid_store_text_separator_guard() {
        assert_eq!(valid_store_text("plain label", "label", 32), Ok(()));
        assert_eq!(
            valid_store_text(" padded", "label", 32),
            Err("label is empty or padded".to_string())
        );
        assert_eq!(
            valid_store_text("toolong", "label", 3),
            Err("label over 3 chars; refusing".to_string())
        );
        for bad in ["a|b", "a;b", "a\tb", "a\u{200b}b", "a\u{fffe}b"] {
            assert_eq!(
                valid_store_text(bad, "label", 32),
                Err("label holds control or separator characters".to_string()),
                "{bad:?}"
            );
        }
        for bad in ["password=x", "Bearer abc", "a private key"] {
            assert_eq!(
                valid_store_text(bad, "label", 64),
                Err(
                    "label carries credential-shaped material; refusing to store secrets"
                        .to_string()
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            valid_store_text("https://user@host/path", "label", 64),
            Err("label carries URL credentials; refusing to store secrets".to_string())
        );
        assert_eq!(valid_store_text("https://host/path", "label", 64), Ok(()));
    }

    #[test]
    fn valid_store_text_short_separator_guard() {
        assert_eq!(valid_store_text_short("plain label", "label", 32), Ok(()));
        assert_eq!(
            valid_store_text_short(" padded", "label", 32),
            Err("label is empty or padded".to_string())
        );
        assert_eq!(
            valid_store_text_short("toolong", "label", 3),
            Err("label over 3 chars; refusing".to_string())
        );
        for bad in ["a|b", "a;b", "a\tb", "a\u{200b}b", "a\u{fffe}b"] {
            assert_eq!(
                valid_store_text_short(bad, "label", 32),
                Err("label holds control or separator characters".to_string()),
                "{bad:?}"
            );
        }
        // Marker-naming refusal, five markers only.
        assert_eq!(
            valid_store_text_short("Token=x", "label", 64),
            Err("label carries token= material; refusing to store secrets".to_string())
        );
        assert_eq!(
            valid_store_text_short("a private key", "label", 64),
            Err("label carries private key material; refusing to store secrets".to_string())
        );
        // No URL-credential check and no bearer/apikey/password: markers.
        assert_eq!(
            valid_store_text_short("https://user@host/path", "label", 64),
            Ok(())
        );
        assert_eq!(valid_store_text_short("Bearer abc", "label", 64), Ok(()));
    }

    #[test]
    fn fold_line_folds_at_75_octets_utf8_safe() {
        let mut out = String::new();
        fold_line("short", &mut out);
        assert_eq!(out, "short\r\n");
        let exact = "a".repeat(75);
        out.clear();
        fold_line(&exact, &mut out);
        assert_eq!(out, format!("{exact}\r\n"));
        let long = "a".repeat(76);
        out.clear();
        fold_line(&long, &mut out);
        assert_eq!(out, format!("{}\r\n a\r\n", "a".repeat(75)));
        // Multi-byte char straddling the budget moves whole to the
        // continuation line.
        let wide = format!("{}\u{e9}", "a".repeat(74));
        out.clear();
        fold_line(&wide, &mut out);
        assert_eq!(out, format!("{}\r\n \u{e9}\r\n", "a".repeat(74)));
    }

    #[test]
    fn unknown_escape_is_refused() {
        assert!(unescape_field("bad \\q").is_err());
        assert!(unescape_field("trailing \\").is_err());
    }

    #[test]
    fn utf8_len_leading_byte_classes() {
        assert_eq!(utf8_len(0x00), 1);
        assert_eq!(utf8_len(0x7f), 1);
        assert_eq!(utf8_len(0xc2), 2);
        assert_eq!(utf8_len(0xdf), 2);
        assert_eq!(utf8_len(0xe0), 3);
        assert_eq!(utf8_len(0xef), 3);
        assert_eq!(utf8_len(0xf0), 4);
        assert_eq!(utf8_len(0xff), 4);
        // Continuation/invalid leads fall through to 4, as in the copies.
        assert_eq!(utf8_len(0x80), 4);
    }

    #[test]
    fn clean_line_strips_controls_caps_and_trims() {
        assert_eq!(clean_line("  a\tb\nc\u{7}  ", 64), "abc");
        assert_eq!(clean_line("abcdef", 3), "abc");
        // Cap counts chars after control filtering, before trim.
        assert_eq!(clean_line("  ab", 3), "a");
        assert_eq!(clean_line("", 64), "");
        assert_eq!(clean_line("abc", 0), "");
    }

    #[test]
    fn skip_ws_advances_past_json_whitespace_only() {
        assert_eq!(skip_ws(b" \t\n\rx", 0), 4);
        assert_eq!(skip_ws(b"ab", 0), 0);
        assert_eq!(skip_ws(b"a  b", 1), 3);
        assert_eq!(skip_ws(b"   ", 0), 3);
        assert_eq!(skip_ws(b"", 0), 0);
        // Other control bytes are not whitespace here.
        assert_eq!(skip_ws(b"\x0b\x0c x", 0), 0);
    }

    #[test]
    fn finite_in_pins_bounds_and_rejects_non_finite() {
        assert!(finite_in(0.0, 0.0, 1.0));
        assert!(finite_in(1.0, 0.0, 1.0));
        assert!(finite_in(0.5, 0.0, 1.0));
        assert!(!finite_in(-0.5, 0.0, 1.0));
        assert!(!finite_in(1.5, 0.0, 1.0));
        assert!(!finite_in(f64::NAN, 0.0, 1.0));
        assert!(!finite_in(f64::INFINITY, 0.0, 1.0));
        assert!(!finite_in(f64::NEG_INFINITY, 0.0, 1.0));
        // Empty range admits nothing, as in the copies this replaces.
        assert!(!finite_in(0.5, 1.0, 0.0));
    }

    #[test]
    fn positive_and_nonnegative_pin_lower_bounds() {
        assert!(positive(f64::MIN_POSITIVE, 1.0));
        assert!(positive(1.0, 1.0));
        // Subnormals below MIN_POSITIVE are rejected, as in the copies.
        assert!(!positive(f64::MIN_POSITIVE / 2.0, 1.0));
        assert!(!positive(0.0, 1.0));
        assert!(!positive(-0.0, 1.0));
        assert!(!positive(1.5, 1.0));
        assert!(!positive(f64::NAN, 1.0));
        assert!(!positive(f64::INFINITY, 1.0));
        assert!(nonnegative(0.0, 1.0));
        assert!(nonnegative(-0.0, 1.0));
        assert!(nonnegative(f64::MIN_POSITIVE / 2.0, 1.0));
        assert!(nonnegative(1.0, 1.0));
        assert!(!nonnegative(-0.5, 1.0));
        assert!(!nonnegative(1.5, 1.0));
        assert!(!nonnegative(f64::NAN, 1.0));
        assert!(!nonnegative(f64::INFINITY, 1.0));
    }

    #[test]
    fn finite_or_none_passes_finite_and_refuses_non_finite() {
        assert_eq!(finite_or_none(0.0), Some(0.0));
        assert_eq!(finite_or_none(-0.0), Some(-0.0));
        assert_eq!(
            finite_or_none(f64::MIN_POSITIVE / 2.0),
            Some(f64::MIN_POSITIVE / 2.0)
        );
        assert_eq!(finite_or_none(f64::MAX), Some(f64::MAX));
        assert_eq!(finite_or_none(f64::NAN), None);
        assert_eq!(finite_or_none(f64::INFINITY), None);
        assert_eq!(finite_or_none(f64::NEG_INFINITY), None);
    }

    #[test]
    fn all_finite_and_bool_str_pin_copies() {
        assert!(all_finite(&[]));
        assert!(all_finite(&[0.0, -0.0, f64::MAX, f64::MIN]));
        assert!(!all_finite(&[1.0, f64::NAN]));
        assert!(!all_finite(&[f64::INFINITY]));
        assert!(!all_finite(&[1.0, f64::NEG_INFINITY]));
        assert_eq!(bool_str(true), "true");
        assert_eq!(bool_str(false), "false");
    }

    #[test]
    fn finite_clamp_clamps_finite_and_falls_back_otherwise() {
        assert_eq!(finite_clamp(0.5, 0.0, 1.0, 0.25), 0.5);
        assert_eq!(finite_clamp(-1.0, 0.0, 1.0, 0.25), 0.0);
        assert_eq!(finite_clamp(2.0, 0.0, 1.0, 0.25), 1.0);
        assert_eq!(finite_clamp(f32::NAN, 0.0, 1.0, 0.25), 0.25);
        assert_eq!(finite_clamp(f32::INFINITY, 0.0, 1.0, 0.25), 0.25);
        assert_eq!(finite_clamp(f32::NEG_INFINITY, 0.0, 1.0, 0.25), 0.25);
    }

    #[test]
    fn wide_encodes_utf16_with_nul_terminator() {
        assert_eq!(wide(""), vec![0]);
        assert_eq!(wide("ab"), vec![0x61, 0x62, 0]);
        // Non-BMP input becomes a surrogate pair before the terminator.
        assert_eq!(wide("\u{1f980}"), vec![0xd83e, 0xdd80, 0]);
    }

    #[test]
    fn find_bytes_first_offset_or_none() {
        assert_eq!(find_bytes(b"abcabc", b"bc"), Some(1));
        assert_eq!(find_bytes(b"abc", b"abc"), Some(0));
        assert_eq!(find_bytes(b"abc", b"d"), None);
        assert_eq!(find_bytes(b"ab", b"abc"), None);
        assert_eq!(find_bytes(b"", b"a"), None);
    }

    #[test]
    #[should_panic]
    fn find_bytes_empty_needle_panics() {
        let _ = find_bytes(b"abc", b"");
    }

    #[test]
    fn money_formats_units_and_two_digit_cents() {
        assert_eq!(money(0, "USD"), "USD 0.00");
        assert_eq!(money(5, "USD"), "USD 0.05");
        assert_eq!(money(100, "EUR"), "EUR 1.00");
        assert_eq!(money(123_456, "USD"), "USD 1234.56");
    }

    #[test]
    fn reject_duplicate_rejects_seen_only() {
        assert_eq!(reject_duplicate(false, "--flag"), Ok(()));
        assert_eq!(
            reject_duplicate(true, "--flag"),
            Err("--flag given more than once".to_string())
        );
    }

    #[test]
    fn argb_channels_splits_bytes_high_to_low() {
        assert_eq!(argb_channels(0x1122_3344), (0x11, 0x22, 0x33, 0x44));
        assert_eq!(argb_channels(0), (0, 0, 0, 0));
        assert_eq!(argb_channels(u32::MAX), (255, 255, 255, 255));
    }

    #[test]
    fn valid_object_path_pins_legacy_bounds() {
        for ok in ["/a", "/org/freedesktop/DBus", "/a_1/B2"] {
            assert!(valid_object_path(ok), "{ok}");
        }
        assert!(valid_object_path(&format!("/{}", "a".repeat(254))));
        for bad in ["", "/", "a", "/a/", "//a", "/a//b", "/a-b", "/a.b", "/é"] {
            assert!(!valid_object_path(bad), "{bad}");
        }
        assert!(!valid_object_path(&format!("/{}", "a".repeat(255))));
    }

    #[test]
    fn is_word_char_pins_unicode_alphanumeric_and_underscore() {
        for ok in ['a', 'Z', '0', '_', 'é', 'ß'] {
            assert!(is_word_char(ok), "{ok}");
        }
        for bad in [' ', '-', '.', '/', '\n', '\u{300}'] {
            assert!(!is_word_char(bad), "{bad:?}");
        }
    }

    #[test]
    fn clamp_and_truncate_bytes_pin_char_boundaries() {
        // "aé" is 3 bytes: a=0, é=1..3.
        assert_eq!(clamp_boundary("aé", 0), 0);
        assert_eq!(clamp_boundary("aé", 1), 1);
        assert_eq!(clamp_boundary("aé", 2), 1);
        assert_eq!(clamp_boundary("aé", 3), 3);
        assert_eq!(clamp_boundary("aé", usize::MAX), 3);
        assert_eq!(clamp_boundary("", 5), 0);
        assert_eq!(truncate_bytes("aé", 0), "");
        assert_eq!(truncate_bytes("aé", 1), "a");
        assert_eq!(truncate_bytes("aé", 2), "a");
        assert_eq!(truncate_bytes("aé", 3), "aé");
        assert_eq!(truncate_bytes("aé", usize::MAX), "aé");
        assert_eq!(truncate_bytes_string("aé", 0), "");
        assert_eq!(truncate_bytes_string("aé", 2), "a");
        assert_eq!(truncate_bytes_string("aé", 3), "aé");
        assert_eq!(truncate_bytes_string("", 0), "");
    }

    #[test]
    fn hex_val_pins_digit_ranges_and_rejects_others() {
        assert_eq!(hex_val(b'0'), Some(0));
        assert_eq!(hex_val(b'9'), Some(9));
        assert_eq!(hex_val(b'a'), Some(10));
        assert_eq!(hex_val(b'f'), Some(15));
        assert_eq!(hex_val(b'A'), Some(10));
        assert_eq!(hex_val(b'F'), Some(15));
        for bad in [b'g', b'G', b'/', b':', b' ', 0, 255] {
            assert_eq!(hex_val(bad), None, "{bad}");
        }
    }

    #[test]
    fn pad_align_pads_to_alignment_with_zeros() {
        let mut buf = vec![1, 2, 3];
        pad_align(&mut buf, 4);
        assert_eq!(buf, vec![1, 2, 3, 0]);
        pad_align(&mut buf, 4);
        assert_eq!(buf, vec![1, 2, 3, 0]);
        pad_align(&mut buf, 8);
        assert_eq!(buf, vec![1, 2, 3, 0, 0, 0, 0, 0]);
        let mut empty: Vec<u8> = Vec::new();
        pad_align(&mut empty, 8);
        assert!(empty.is_empty());
        let mut one = vec![9];
        pad_align(&mut one, 1);
        assert_eq!(one, vec![9]);
    }

    #[test]
    fn on_off_pins_both_labels() {
        assert_eq!(on_off(true), "on");
        assert_eq!(on_off(false), "off");
    }

    #[test]
    fn escape_colon_equals_field_pins_percent_first() {
        assert_eq!(escape_colon_equals_field(""), "");
        assert_eq!(escape_colon_equals_field("plain"), "plain");
        assert_eq!(escape_colon_equals_field("a:b=c"), "a%3Ab%3Dc");
        assert_eq!(escape_colon_equals_field("100%"), "100%25");
        assert_eq!(escape_colon_equals_field("%3A"), "%253A");
        assert_eq!(escape_colon_equals_field("a\nb"), "a%0Ab");
        assert_eq!(escape_colon_equals_field("a\tb\rc"), "a\tb\rc");
    }

    #[test]
    fn escape_percent_field_pins_percent_first() {
        assert_eq!(escape_percent_field(""), "");
        assert_eq!(escape_percent_field("plain"), "plain");
        assert_eq!(escape_percent_field("a\tb\nc\rd"), "a%09b%0Ac%0Dd");
        assert_eq!(escape_percent_field("100%"), "100%25");
        assert_eq!(escape_percent_field("%09"), "%2509");
        assert_eq!(escape_percent_field("a:b=c|d,e"), "a:b=c|d,e");
    }

    #[test]
    fn last_line_or_no_output_pins_trim_and_fallback() {
        assert_eq!(last_line_or_no_output(""), "no output");
        assert_eq!(last_line_or_no_output("  \n\t \n"), "no output");
        assert_eq!(last_line_or_no_output("only"), "only");
        assert_eq!(last_line_or_no_output("first\n  last  \n"), "last");
        assert_eq!(last_line_or_no_output("first\r\nsecond\r\n"), "second");
        assert_eq!(
            last_line_or_no_output("\n\n  spaced line \n\n"),
            "spaced line"
        );
    }

    #[test]
    fn bounded_join_drops_whole_lines_past_the_bound() {
        let lines = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(bounded_join(lines(&[]), 8), "");
        assert_eq!(bounded_join(lines(&["ab", "cd"]), 5), "ab\ncd");
        assert_eq!(bounded_join(lines(&["ab", "cd"]), 4), "ab");
        assert_eq!(bounded_join(lines(&["abcdef", "x"]), 5), "");
        assert_eq!(bounded_join(lines(&["ab", "cdef", "x"]), 5), "ab");
        assert_eq!(bounded_join(lines(&["", "ab"]), 2), "ab");
    }

    #[test]
    fn plain_uint_accepts_only_canonical_digits() {
        for ok in ["0", "1", "9", "10", "123456"] {
            assert!(plain_uint(ok), "{ok}");
        }
        for bad in ["", "00", "01", "-1", "+1", "1.0", " 1", "1 ", "1a", "é"] {
            assert!(!plain_uint(bad), "{bad}");
        }
    }

    #[test]
    fn is_sha256_hex_pins_length_and_hex_digits() {
        assert!(is_sha256_hex(&"0".repeat(64)));
        assert!(is_sha256_hex(&"aF".repeat(32)));
        assert!(!is_sha256_hex(&"0".repeat(63)));
        assert!(!is_sha256_hex(&"0".repeat(65)));
        assert!(!is_sha256_hex(&format!("{}g", "0".repeat(63))));
        assert!(!is_sha256_hex(""));
    }

    #[test]
    fn argv_strings_copies_parts_in_order() {
        assert_eq!(argv_strings(&[]), Vec::<String>::new());
        assert_eq!(argv_strings(&["only"]), ["only"]);
        assert_eq!(
            argv_strings(&["gsettings", "set", "", "a b", "é"]),
            ["gsettings", "set", "", "a b", "é"]
        );
    }

    #[test]
    fn param_or_substitutes_default_for_missing_or_empty() {
        let params = [Some(3), None, Some(0)];
        assert_eq!(param_or(&params, 0, 9), 3);
        assert_eq!(param_or(&params, 1, 9), 9);
        assert_eq!(param_or(&params, 2, 9), 0);
        assert_eq!(param_or(&params, 3, 9), 9);
        assert_eq!(param_or(&[], 0, 9), 9);
    }
}
