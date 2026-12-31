//! Event correlation: fingerprinting, burst detection, timeline
//! buckets and fixed-offset time formatting.
//!
//! Pure analysis over already-loaded events. Timestamps use each
//! event's `sort_key` (epoch seconds when the source provided one);
//! events without a plausible epoch are counted but excluded from
//! time-window math, and the report says how many. Fixed-offset
//! formatting is not a timezone database: no DST rules are modelled,
//! so callers must label the offset they pass.

use std::collections::BTreeMap;

use crate::{civil_from_days, Event, Level};

/// Hard cap on fingerprint length, in bytes.
const MAX_FINGERPRINT: usize = 512;

/// Longest prefix of `s` of at most `max` bytes that ends on a
/// char boundary.
fn truncate_to(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// One encoded character at the start of `s`: percent-encoding
/// (`%77`), a JSON unicode escape (`\u0077`), or an HTML entity
/// (`&#119;`, `&#x77;`, `&equals;`, `&colon;`). Returns the
/// decoded character and bytes consumed. Log pipelines that
/// JSON/HTML/URL-encode a record encode the key and separator
/// too; matching only the literal spelling leaked the value.
fn escape_at(s: &str) -> Option<(char, usize)> {
    let bytes = s.as_bytes();
    match bytes.first()? {
        b'%' if bytes.len() >= 3
            && bytes[1].is_ascii_hexdigit()
            && bytes[2].is_ascii_hexdigit() =>
        {
            let byte = u8::from_str_radix(&s[1..3], 16).ok()?;
            Some((byte as char, 3))
        }
        b'\\'
            if s.starts_with("\\u")
                && bytes.len() >= 6
                && bytes[2..6].iter().all(|b| b.is_ascii_hexdigit()) =>
        {
            let cp = u32::from_str_radix(&s[2..6], 16).ok()?;
            Some((char::from_u32(cp)?, 6))
        }
        b'&' => {
            if let Some(rest) = s.strip_prefix("&#x").or_else(|| s.strip_prefix("&#X")) {
                // At most 6 hex digits name a codepoint; a
                // longer run is not an entity, and scanning it
                // whole defeated the caller's key-length cap.
                let hex_len = rest
                    .bytes()
                    .take(7)
                    .take_while(|b| b.is_ascii_hexdigit())
                    .count();
                if hex_len == 0 || hex_len > 6 {
                    return None;
                }
                let cp = u32::from_str_radix(rest.get(..hex_len)?, 16).ok()?;
                if rest[hex_len..].starts_with(';') {
                    Some((char::from_u32(cp)?, 3 + hex_len + 1))
                } else {
                    None
                }
            } else if let Some(rest) = s.strip_prefix("&#") {
                let dec_len = rest
                    .bytes()
                    .take(8)
                    .take_while(|b| b.is_ascii_digit())
                    .count();
                if dec_len == 0 || dec_len > 7 {
                    return None;
                }
                let cp: u32 = rest.get(..dec_len)?.parse().ok()?;
                if rest[dec_len..].starts_with(';') {
                    Some((char::from_u32(cp)?, 2 + dec_len + 1))
                } else {
                    None
                }
            } else if s.starts_with("&equals;") {
                Some(('=', 8))
            } else if s.starts_with("&colon;") {
                Some((':', 7))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Decode every [`escape_at`] form in a key before matching, so
/// `pass\u0077ord`, `pass&#119;ord` and `pass%77ord` are the
/// credential field they spell. Percent-decoding is byte-wise
/// first so `%C3%A4` reassembles into `ä` for the accent fold.
fn decode_key_escapes(key: &str) -> String {
    // Bounded repeat: double-encoded keys (`pass%2577ord`)
    // decode to `pass%77ord` first and `password` second.
    let mut current = key.to_string();
    for _ in 0..3 {
        let next = decode_key_escapes_once(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

fn decode_key_escapes_once(key: &str) -> String {
    if !key.contains(['%', '\\', '&']) {
        return key.to_string();
    }
    let mut bytes: Vec<u8> = Vec::with_capacity(key.len());
    let mut rest = key;
    while !rest.is_empty() {
        if rest.starts_with('%') {
            if let Some((byte, len)) = escape_at(rest).map(|(c, n)| (c as u32, n)) {
                if byte <= 0xff {
                    bytes.push(byte as u8);
                    rest = &rest[len..];
                    continue;
                }
            }
        } else if let Some((c, len)) = escape_at(rest) {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            rest = &rest[len..];
            continue;
        }
        let c = rest.chars().next().unwrap_or('\u{fffd}');
        let mut buf = [0u8; 4];
        bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        rest = &rest[c.len_utf8()..];
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Is this key name credential-bearing? Matching is by whole
/// key segment (split on `-`/`_`/`.` and camelCase humps), so
/// `sessionId`, `x-api-key` and `user_password` match while
/// `monkey`, `passage` and `shipping` do not.
fn sensitive_key(key: &str) -> bool {
    // Encoded spellings (access%5Ftoken, pass\u0077ord,
    // pässword) must not defeat matching.
    let decoded = decode_key_escapes(key);
    let fold = |c: char| match c {
        'à'..='å' | 'À'..='Å' => 'a',
        'è'..='ë' | 'È'..='Ë' => 'e',
        'ì'..='ï' | 'Ì'..='Ï' => 'i',
        'ò'..='ö' | 'Ò'..='Ö' => 'o',
        'ù'..='ü' | 'Ù'..='Ü' => 'u',
        'ý' | 'ÿ' | 'Ý' => 'y',
        'ñ' | 'Ñ' => 'n',
        'ç' | 'Ç' => 'c',
        // Fullwidth ASCII (`ｐａｓｓｗｏｒｄ`) is the same key.
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xff01 + 0x21).unwrap_or(c),
        // Cyrillic/Greek lookalikes (`pаssword` with a Cyrillic
        // а) must not defeat matching either.
        'а' | 'А' | 'α' | 'Α' => 'a',
        'е' | 'Е' | 'ε' | 'Ε' => 'e',
        'о' | 'О' | 'ο' | 'Ο' => 'o',
        'р' | 'Р' | 'ρ' | 'Ρ' => 'p',
        'с' | 'С' | 'ϲ' => 'c',
        'х' | 'Х' | 'χ' | 'Χ' => 'x',
        'у' | 'У' => 'y',
        'і' | 'І' | 'ι' | 'Ι' => 'i',
        'к' | 'К' | 'κ' | 'Κ' => 'k',
        'м' | 'М' => 'm',
        'н' | 'Н' => 'h',
        'т' | 'Т' | 'τ' | 'Τ' => 't',
        'в' | 'В' => 'b',
        'ѕ' | 'Ѕ' => 's',
        'ј' | 'Ј' => 'j',
        other => other,
    };
    let normalized_full: String = decoded
        .chars()
        .map(fold)
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect();
    // password1 / token2 are the same credential fields.
    let normalized = normalized_full.trim_end_matches(|c: char| c.is_ascii_digit());
    const EXACT: &[&str] = &[
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "token",
        "accesstoken",
        "refreshtoken",
        "idtoken",
        "secret",
        "clientsecret",
        "apikey",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "session",
        "sessionid",
        "cookie",
        "privatekey",
        "publickey",
        "key",
        "bearer",
        "jwt",
        "pin",
        "otp",
        "dsn",
        "signature",
        "accesskey",
        "secretkey",
        "encryptionkey",
        "connectionstring",
        "passcode",
        "sig",
        "csrf",
        "xsrf",
        "totp",
        "mfa",
        "mnemonic",
        "setcookie",
    ];
    if EXACT.contains(&normalized)
        || normalized.ends_with("password")
        || normalized.ends_with("passwords")
        || normalized.ends_with("passwd")
        || normalized.ends_with("apikeys")
        || normalized.ends_with("apikey")
        || normalized.ends_with("privatekey")
        // Compound credential names: authtoken, appsecret,
        // bearertoken, webhooksecret, secretaccesskey. Suffix
        // stems are long enough that monkey/passage/shipping
        // (and barcode/zipcode/statuscode) stay unredacted.
        || (normalized.len() > 5 && normalized.ends_with("token"))
        || (normalized.len() > 6 && normalized.ends_with("secret"))
        || matches!(
            normalized,
            "clientid"
                | "username"
                | "userid"
                | "user"
                | "uid"
                | "login"
                | "recoverycode"
                | "otpcode"
                | "authcode"
                | "verificationcode"
                | "securitycode"
                | "signingkey"
                | "masterkey"
                | "sharedsecret"
                | "secretaccesskey"
        )
    {
        return true;
    }
    const SEGMENTS: &[&str] = &[
        "password",
        "passwd",
        "pwd",
        "pass",
        "passphrase",
        "token",
        "secret",
        "auth",
        "authorization",
        "credential",
        "credentials",
        "session",
        "cookie",
        "private",
        "key",
        "bearer",
        "jwt",
        "pin",
        "otp",
        "dsn",
        "signature",
        "passcode",
        "sig",
        "csrf",
        "xsrf",
        "totp",
    ];
    // Shared supplement union keys (bindpw, psk, seed,
    // oauthcode, authenticate, cred, ...): the same folded
    // segment judgement the shared home uses, so a union
    // label arms assignment, spaced and XML forms alike.
    if crabby_redact::supplement::SUPPLEMENT_KEYS.contains(&normalized)
        || crabby_redact::supplement::folded_text(&decoded)
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
            .any(crabby_redact::supplement::supplement_bare_key_word)
    {
        return true;
    }
    let mut segment = String::new();
    let mut prev_lower = false;
    let check = |segment: &str| SEGMENTS.contains(&segment);
    for c in decoded.chars().map(fold) {
        if c.is_ascii_alphanumeric() {
            if prev_lower && c.is_ascii_uppercase() {
                if check(&segment) {
                    return true;
                }
                segment.clear();
            }
            segment.extend(c.to_lowercase());
            prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        } else {
            if check(&segment) {
                return true;
            }
            segment.clear();
            prev_lower = false;
        }
    }
    check(&segment)
}

/// End (exclusive) of a quoted value starting at `start` (the
/// opening quote), honouring backslash escapes. Unterminated
/// quotes run to the end of input.
fn quoted_value_end(input: &str, start: usize) -> usize {
    let quote = input.as_bytes()[start];
    let bytes = input.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            // password='don't bravo': an apostrophe between
            // letters is part of the secret, not the close.
            b if b == quote
                && quote == b'\''
                && i > start + 1
                && bytes[i - 1].is_ascii_alphabetic()
                && bytes.get(i + 1).is_some_and(|n| n.is_ascii_alphabetic()) =>
            {
                i += 1
            }
            b if b == quote => return i + 1,
            _ => i += 1,
        }
    }
    input.len()
}

/// End of an unquoted value run starting at `start`.
fn bare_value_end(input: &str, start: usize) -> usize {
    let bytes = input.as_bytes();
    let mut i = start;
    while i < bytes.len()
        && !matches!(
            bytes[i],
            b' ' | b'\t' | b'\n' | b'\r' | b',' | b';' | b'}' | b']' | b')'
        )
    {
        // A benign list/query neighbour behind the value
        // (`bindpw=<redacted>&page=2`, `...|y=2`) is its own
        // item, not part of the credential: stop before it
        // so it stands exact. A bare or credential-shaped
        // tail behind the delimiter is still consumed.
        if matches!(bytes[i], b'&' | b'|') && i > start {
            let item_end = input[i + 1..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ',' | ';' | '}' | ']' | ')' | '&' | '|')
                })
                .map(|at| i + 1 + at)
                .unwrap_or(input.len());
            if ordinary_assignment_item(&input[i + 1..item_end]) {
                break;
            }
        }
        i += 1;
    }
    i
}

/// An ordinary `name=value` list/query item whose name is
/// not a sensitive label and whose value carries no
/// credential segment (`page=2`, `y=2`, `theme=dark`).
fn ordinary_assignment_item(item: &str) -> bool {
    let Some((name, value)) = item.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !sensitive_key(name)
        && !key_segment(name)
        && !folded_segments(value)
            .iter()
            .any(|seg| credential_segment(seg))
}

/// Length of an encoded `=`/`:` separator at the start of
/// `s`, including one double-encoding layer (`%253D` decodes
/// to `%3D`, then `=`; `&#38;#61;` likewise). `None` when the
/// text does not start with such a separator.
fn encoded_sep_len(s: &str) -> Option<usize> {
    let (ch, len) = escape_at(s)?;
    if matches!(ch, '=' | ':') {
        return Some(len);
    }
    let rest = &s[len..];
    match ch {
        // `%25` + `3D`: the inner escape lost its `%`.
        '%' => {
            let hex = rest.get(..2)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let byte = u8::from_str_radix(hex, 16).ok()?;
            matches!(byte, b'=' | b':').then_some(len + 2)
        }
        // `&#38;` + `#61;` / `#x3d;` / `equals;`.
        '&' => {
            let inner = format!("&{rest}");
            let (ch2, len2) = escape_at(&inner)?;
            matches!(ch2, '=' | ':').then_some(len + len2 - 1)
        }
        // `\u005c` + `u003d`.
        '\\' => {
            let inner = format!("\\{rest}");
            let (ch2, len2) = escape_at(&inner)?;
            matches!(ch2, '=' | ':').then_some(len + len2 - 1)
        }
        _ => None,
    }
}

/// Decode the structural XML entities so entity-encoded markup
/// (`&lt;password&gt;hunter`) reaches the same redaction paths
/// as literal markup.
fn decode_xml_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#60;", "<")
        .replace("&#62;", ">")
        .replace("&#x3c;", "<")
        .replace("&#x3e;", ">")
        .replace("&#x3C;", "<")
        .replace("&#x3E;", ">")
}

/// Redact credential values in free text before tokenising, so
/// multi-word quoted secrets cannot leak word by word. Handles
/// `key=value`, `key: value`, JSON `"key": "value"` (and single
/// quotes), `Authorization: Bearer/Basic <cred>`, bare
/// `Bearer <cred>`, and URL userinfo (`scheme://user:pass@host`).

/// Folded alphanumeric segments of a token, shared-home
/// spelling (`bindpw&equals;plainsecret` segments as
/// `bindpw` / `plainsecret`).
fn folded_segments(token: &str) -> Vec<String> {
    segments_of_folded(&crabby_redact::supplement::folded_text(token))
}

fn segments_of_folded(folded: &str) -> Vec<String> {
    folded
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
        .filter(|seg| !seg.is_empty())
        .map(str::to_string)
        .collect()
}

/// A segment that is credential material by category:
/// a supplement key (or compound ending in one), a
/// digit-bearing generic value, or a long opaque run.
/// Ordinary prose segments (`today`, `signal`,
/// `keystone`, `banana`) are not.
fn credential_segment(seg: &str) -> bool {
    // Hex blobs (`code=0xdeadbeef`) are local placeholder
    // material, not a credential tail.
    if seg.starts_with("0x") || (seg.len() >= 8 && seg.chars().all(|c| c.is_ascii_hexdigit())) {
        return false;
    }
    crabby_redact::supplement::supplement_bare_key_word(seg)
        || (seg.chars().any(|c| c.is_ascii_digit())
            && seg.chars().any(|c| c.is_ascii_alphabetic())
            && crabby_redact::supplement::generic_credential_value(seg))
        || (seg.len() >= 16
            && seg.chars().any(|c| c.is_ascii_digit())
            && seg.chars().any(|c| c.is_ascii_alphabetic()))
}

fn key_segment(token: &str) -> bool {
    folded_segments(token)
        .iter()
        .any(|seg| crabby_redact::supplement::supplement_bare_key_word(seg))
}

/// Shapes the fingerprint sink placeholderises whole
/// (UUID, IP, MAC, email, filesystem path). The display
/// and capped sinks do not placeholderise them, so the
/// shape alone must never shield key or credential
/// material inside it (`bindpw@plainsecret`,
/// `/bindpw/plainsecret` stood exact in display while
/// fingerprint masked): shape tokens gate whenever they
/// carry such material, and stand exact only when they
/// are ordinary (`user@example.com`, `/home/user/today`).
fn local_shape_token(token: &str) -> bool {
    local_shape_token_segs(token, &folded_segments(token))
}

fn local_shape_token_segs(token: &str, segs: &[String]) -> bool {
    let core = token.trim_matches(|c: char| {
        matches!(
            c,
            ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`'
        )
    });
    if core.starts_with("\\\\")
        || core.starts_with("~/")
        || core.starts_with('/')
        || (core.len() >= 3
            && core.as_bytes()[1] == b':'
            && matches!(core.as_bytes()[2], b'\\' | b'/'))
    {
        return true;
    }
    if core.len() == 36
        && core.chars().filter(|c| *c == '-').count() == 4
        && core.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return true;
    }
    if core.contains('@') && !core.contains("://") {
        return true;
    }
    // IP / MAC: every segment short hex/numeric.
    segs.len() >= 3
        && segs
            .iter()
            .all(|seg| seg.len() <= 4 && seg.chars().all(|c| c.is_ascii_hexdigit()))
        && core
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '-'))
}

fn exact_key_segment(seg: &str) -> bool {
    crabby_redact::supplement::SUPPLEMENT_KEYS.contains(&seg)
}

/// A label piece whose last segment is an exact supplement
/// key and whose earlier segments are ordinary
/// (`bindpw`, `db-bindpw`): it arms the segment behind a
/// path separator. A completed credential compound
/// (`plainsecret`, `menu-plainsecret`) and a topic compound
/// (`secret-menu`) do not.
fn label_piece(piece: &str) -> bool {
    let segs = folded_segments(piece);
    segs.last().is_some_and(|seg| exact_key_segment(seg))
        && segs[..segs.len() - 1]
            .iter()
            .all(|seg| exact_key_segment(seg) || !credential_segment(seg))
}

fn valid_email_domain(token: &str) -> bool {
    let core = token.trim_matches(|c: char| {
        matches!(
            c,
            ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`'
        )
    });
    let Some((local, domain)) = core.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
        && domain
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
}

/// Key or credential material inside a shape token, by
/// category: a supplement key segment anywhere
/// (`bindpw@...`, `/bindpw/...`, `.../plainsecret`), or a
/// credential tail joined by `@` with no valid email
/// domain behind it (`colleague@hunter2`). A generic
/// digit-bearing segment alone is ordinary filename /
/// username material in a path or valid email
/// (`/var/log/app2024.log`, `user2024@example.com`) and
/// does not gate the shape on its own.
fn shape_material(token: &str) -> bool {
    shape_material_segs(token, &folded_segments(token))
}

fn shape_material_segs(token: &str, segs: &[String]) -> bool {
    if segs
        .iter()
        .any(|seg| crabby_redact::supplement::supplement_bare_key_word(seg))
    {
        return true;
    }
    token.contains('@')
        && !valid_email_domain(token)
        && segs
            .iter()
            .any(|seg| credential_segment(seg) && !seg.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Judge a shape token segment by segment: credential
/// segments mask, an exact key segment arms the segment
/// behind a path separator (`/bindpw/today`), and every
/// ordinary segment and delimiter stands exact, so
/// display, capped and fingerprint sinks agree that no
/// credential survives while benign emails and paths are
/// byte-exact in display.
fn shape_token_judged(token: &str) -> String {
    let segs = folded_segments(token);
    let has_exact_key = segs.iter().any(|seg| exact_key_segment(seg));
    let at_joined = token.contains('@') && !valid_email_domain(token);
    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    let mut arm_next = false;
    while !rest.is_empty() {
        let seg_len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
            .unwrap_or(rest.len());
        let seg = &rest[..seg_len];
        let folded = crabby_redact::supplement::folded_text(seg);
        let mask = !seg.is_empty()
            && (arm_next
                || (credential_segment(&folded)
                    && !exact_key_segment(&folded)
                    && !folded.chars().all(|c| c.is_ascii_hexdigit())
                    && (crabby_redact::supplement::supplement_bare_key_word(&folded)
                        || has_exact_key
                        || at_joined)));
        if mask {
            out.push_str("[redacted]");
        } else {
            out.push_str(seg);
        }
        rest = &rest[seg_len..];
        if let Some(delim) = rest.chars().next() {
            // Only a path separator behind an exact key
            // segment arms the next segment; `@`, `-` and
            // other joiners keep topic/identity neighbours
            // exact (`password@example.com`, `/secret-menu`).
            arm_next = matches!(delim, '/' | '\\') && exact_key_segment(&folded);
            out.push(delim);
            rest = &rest[delim.len_utf8()..];
        }
    }
    out
}

/// Does this single token carry material the shared
/// supplement judgement must see? Ordinary prose,
/// assignments and paths stand exact through the local
/// stage alone; only key-carrying, marker-carrying,
/// auth, URL and joined-credential tokens gate.
fn gated_token(token: &str) -> bool {
    if token.starts_with('<') && token.contains('>') {
        return false; // XML form: local stage owns it
    }
    let folded = crabby_redact::supplement::folded_text(token);
    let segs = segments_of_folded(&folded);
    gated_folded(token, &folded, &segs)
}

/// Gate judgement on an already-folded token, so the
/// shared pass folds each token exactly once.
fn gated_folded(token: &str, folded: &str, segs: &[String]) -> bool {
    if folded.contains("[redacted]") || token.contains("<redacted>") {
        return true;
    }
    if folded.contains("://") {
        return true;
    }
    if local_shape_token_segs(token, segs) {
        return shape_material_segs(token, segs);
    }
    if segs
        .iter()
        .any(|seg| crabby_redact::supplement::supplement_bare_key_word(seg))
    {
        return true;
    }
    // Joined credential tail: a joiner between segments
    // and a credential segment among them
    // (`colleague#plainsecret`, `colleague\menu\hunter2`,
    // `menu=hunter2`). A bare prose word never gates.
    segs.len() >= 2 && segs.iter().any(|seg| credential_segment(seg))
}

/// Restore a benign list neighbour behind a gated token
/// (`bindpw-plainsecret,y=2` keeps `y=2` exact): judge
/// the credential prefix through the shared home and
/// re-attach an ordinary assignment item verbatim.
fn shared_token(token: &str) -> String {
    if local_shape_token(token) {
        return shape_token_judged(token);
    }
    for (at, delim) in token.char_indices().rev() {
        if !matches!(delim, ',' | '|' | '&' | ';') {
            continue;
        }
        let (head, tail) = token.split_at(at);
        let item = &tail[delim.len_utf8()..];
        let Some((name, value)) = item.split_once('=') else {
            continue;
        };
        if !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            && !key_segment(name)
            && !credential_segment(&crabby_redact::supplement::folded_text(value))
            && gated_token(head)
        {
            return format!("{}{}{}", shared_token(head), delim, item);
        }
    }
    let judged = crabby_redact::supplement::supplement_token(token);
    if judged != token {
        return judged;
    }
    // Joiner spellings the shared token stage leaves
    // standing (`bindpw/plainsecret`): mask the credential
    // segment itself, label and benign segments exact.
    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    while !rest.is_empty() {
        let seg_len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
            .unwrap_or(rest.len());
        let seg = &rest[..seg_len];
        if !seg.is_empty()
            && credential_segment(&crabby_redact::supplement::folded_text(seg))
            && !crabby_redact::supplement::SUPPLEMENT_KEYS
                .contains(&crabby_redact::supplement::folded_text(seg).as_str())
        {
            out.push_str("[redacted]");
        } else {
            out.push_str(seg);
        }
        rest = &rest[seg_len..];
        if let Some(delim) = rest.chars().next() {
            out.push(delim);
            rest = &rest[delim.len_utf8()..];
        }
    }
    out
}

/// URL token judged segment by segment: userinfo and
/// query/fragment/path credential segments through the
/// shared home, host and benign neighbours exact, a bare
/// key path segment arming the segment behind it.
fn shared_url_token(token: &str) -> String {
    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    let mut in_authority = false;
    let mut arm_next = false;
    while !rest.is_empty() {
        let delim_at = rest
            .find(|c: char| matches!(c, '/' | '?' | '#' | '&' | ';' | '@'))
            .unwrap_or(rest.len());
        let piece = &rest[..delim_at];
        if !piece.is_empty() {
            if arm_next {
                out.push_str("[redacted]");
                arm_next = false;
            } else if in_authority && !rest[delim_at..].starts_with('@') {
                out.push_str(piece); // host stands exact
            } else if gated_token(piece) || key_segment(piece) {
                out.push_str(&shared_token(piece));
                // A label piece (`/bindpw/today`,
                // `/db-bindpw/today`) arms the segment
                // behind a path separator; a completed
                // credential compound (`/plainsecret/today`,
                // userinfo `plainsecret@host`) does not arm
                // its neighbour or the host.
                if label_piece(piece) && rest[delim_at..].starts_with('/') {
                    arm_next = true;
                }
            } else {
                out.push_str(piece);
            }
        }
        if delim_at >= rest.len() {
            break;
        }
        let delim = rest[delim_at..].chars().next().unwrap_or('/');
        if rest[delim_at..].starts_with("://") {
            out.push_str("://");
            in_authority = true;
            rest = &rest[delim_at + 3..];
            continue;
        }
        if matches!(delim, '/' | '?' | '#') {
            in_authority = false;
        }
        out.push(delim);
        rest = &rest[delim_at + delim.len_utf8()..];
    }
    out
}

/// Per-token judgement computed once, so a separator chain
/// is scanned a single time however long it is: rescanning
/// the remaining chain (and re-folding every segment) from
/// each token was quadratic on benign hostile input
/// (`word ,` repeated), in every sink.
struct PieceInfo {
    folded: String,
    segs: Vec<String>,
    key: bool,
    cred_any: bool,
    sep: bool,
    marker: bool,
    auth: bool,
}

fn piece_info(piece: &str) -> PieceInfo {
    let folded = crabby_redact::supplement::folded_text(piece);
    let segs = segments_of_folded(&folded);
    PieceInfo {
        key: segs
            .iter()
            .any(|seg| crabby_redact::supplement::supplement_bare_key_word(seg)),
        cred_any: segs.iter().any(|seg| credential_segment(seg)),
        sep: segs.is_empty() && !piece.contains("[redacted]"),
        marker: folded.contains("[redacted]") || piece.contains("<redacted>"),
        auth: segs.iter().any(|seg| seg == "authorization"),
        folded,
        segs,
    }
}

fn token_at(pieces: &[(bool, &str)], mut idx: usize) -> Option<usize> {
    while idx < pieces.len() && pieces[idx].0 {
        idx += 1;
    }
    (idx < pieces.len()).then_some(idx)
}

/// Judge one token (plus a credential follower it labels),
/// appending to `out`; returns the next piece index.
fn shared_single_token(
    pieces: &[(bool, &str)],
    infos: &[Option<PieceInfo>],
    i: usize,
    out: &mut String,
) -> usize {
    let piece = pieces[i].1;
    let info = infos[i].as_ref().expect("token info");
    // Marker / auth / decorated-key label: the follower
    // is the credential the label was shielding.
    let decorated_key = info.segs.len() == 1 && info.key && info.folded != info.segs[0];
    if info.marker || info.auth || decorated_key {
        if let Some(next) = token_at(pieces, i + 1) {
            let follower_cred = infos[next]
                .as_ref()
                .is_some_and(|follower| follower.cred_any);
            if info.marker {
                let span: String = pieces[i..=next].iter().map(|(_, s)| *s).collect();
                if info.folded.trim() == "[redacted]" || piece == "<redacted>" {
                    out.push_str(&crabby_redact::supplement::supplement_token(&span));
                } else {
                    out.push_str(&crabby_redact::supplement::supplement_redact(&span));
                }
                return next + 1;
            }
            if follower_cred {
                // Scheme / decorated label stands in the
                // shared pass and the credential follower
                // masks. A benign follower is left to the
                // local stage, which masks the whole
                // authorization value (`Authorization: menu`,
                // `Authorization: Custom today` mask the
                // follower; pre-existing local behaviour,
                // pinned in supplement tests).
                out.push_str(piece);
                for (_, s) in &pieces[i + 1..next] {
                    out.push_str(s);
                }
                out.push_str("[redacted]");
                return next + 1;
            }
        }
    }
    if gated_folded(piece, &info.folded, &info.segs) {
        if info.folded.contains("://") {
            out.push_str(&shared_url_token(piece));
        } else {
            out.push_str(&shared_token(piece));
        }
    } else {
        out.push_str(piece);
    }
    i + 1
}

/// Gated shared supplement pass over free text, token by
/// token, preserving whitespace and benign neighbours
/// exact. Spaced label / marker / scheme / separator
/// chains judge as one span; everything else is left to
/// the local stage. Bounded by the callers' scan windows
/// (fingerprint 16 KiB, redact_capped cap + 4096 chars).
/// Each token is folded once and each separator chain is
/// scanned once, so benign and credential-tailed chain
/// floods are linear in the window.
fn shared_supplement_pass(input: &str) -> String {
    // Pieces: (is_whitespace, slice).
    let mut pieces: Vec<(bool, &str)> = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let ws = rest.len() - rest.trim_start_matches(|c: char| c.is_whitespace()).len();
        if ws > 0 {
            pieces.push((true, &rest[..ws]));
            rest = &rest[ws..];
            continue;
        }
        let tok = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
        pieces.push((false, &rest[..tok]));
        rest = &rest[tok..];
    }
    let infos: Vec<Option<PieceInfo>> = pieces
        .iter()
        .map(|(is_ws, piece)| (!is_ws).then(|| piece_info(piece)))
        .collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < pieces.len() {
        let (is_ws, piece) = pieces[i];
        if is_ws {
            out.push_str(piece);
            i += 1;
            continue;
        }
        // Separator chain: seg (sep seg)+ with a key or
        // credential segment (`colleague , plainsecret`,
        // `colleague \ menu \ hunter2`, `password # x`).
        // The maximal chain is scanned exactly once; a
        // gated chain judges as one span, an ungated or
        // auth-led chain is then processed token by token
        // inside the same single pass, never rescanned
        // from the next token.
        if let Some(sep_idx) = token_at(&pieces, i + 1) {
            if infos[sep_idx].as_ref().is_some_and(|info| info.sep) {
                let first = infos[i].as_ref().expect("token info");
                let mut end = i;
                let mut gated = first.key || first.cred_any;
                let mut chain_tokens = 1usize;
                let mut cursor = sep_idx;
                loop {
                    let Some(next) = token_at(&pieces, cursor + 1) else {
                        break;
                    };
                    if infos[next].as_ref().is_some_and(|info| info.sep) {
                        cursor = next;
                        continue;
                    }
                    let info = infos[next].as_ref().expect("token info");
                    gated |= info.key || info.cred_any;
                    end = next;
                    chain_tokens += 1;
                    match token_at(&pieces, next + 1) {
                        Some(after) if infos[after].as_ref().is_some_and(|info| info.sep) => {
                            cursor = after;
                        }
                        _ => break,
                    }
                }
                if end > i && chain_tokens >= 2 {
                    if gated && !first.auth {
                        // A label at the chain tail
                        // (`colleague , password! hunter2`)
                        // arms its follower: include a
                        // credential follower in the span.
                        let last = infos[end].as_ref().expect("token info");
                        let decorated_key =
                            last.segs.len() == 1 && last.key && last.folded != last.segs[0];
                        if last.marker || last.auth || decorated_key {
                            if let Some(next) = token_at(&pieces, end + 1) {
                                if infos[next]
                                    .as_ref()
                                    .is_some_and(|follower| follower.cred_any)
                                {
                                    end = next;
                                }
                            }
                        }
                        let span: String = pieces[i..=end].iter().map(|(_, s)| *s).collect();
                        out.push_str(&crabby_redact::supplement::supplement_redact(&span));
                        i = end + 1;
                        continue;
                    }
                    let mut idx = i;
                    while idx <= end {
                        if pieces[idx].0 {
                            out.push_str(pieces[idx].1);
                            idx += 1;
                        } else {
                            idx = shared_single_token(&pieces, &infos, idx, &mut out);
                        }
                    }
                    i = idx;
                    continue;
                }
            }
        }
        i = shared_single_token(&pieces, &infos, i, &mut out);
    }
    out
}

fn redact_sensitive(input: &str) -> String {
    // Shared supplement judgement first (gated, benign
    // neighbours exact), then the local stage, so a local
    // marker can never shield a tail the shared home
    // would have armed. The shared marker normalises to
    // the local `<redacted>` spelling the fingerprint and
    // display sinks already pin.
    let shared = shared_supplement_pass(input).replace("[redacted]", "<redacted>");
    redact_sensitive_local(&shared)
}

fn redact_sensitive_local(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        // URL userinfo: scheme://userinfo@host
        if input[i..].starts_with("://") {
            let rest = &input[i + 3..];
            let authority_end = rest
                .find(|c: char| matches!(c, '/' | '?' | '#' | ' ' | '\t' | '\n' | '\r'))
                .unwrap_or(rest.len());
            if let Some(at) = rest[..authority_end].rfind('@') {
                if at > 0 {
                    out.push_str("://<redacted>@");
                    i += 3 + at + 1;
                    continue;
                }
            }
            out.push_str("://");
            i += 3;
            continue;
        }
        let c = bytes[i];
        // XML-form secret: <password>hunter2</password>
        if c == b'<' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
            // Bound the tag scan: searching for '>' to the end
            // of input at every '<' is quadratic on `<a<a<a…`.
            let scan_end = (i + 256).min(bytes.len());
            let gt = bytes[i..scan_end]
                .iter()
                .position(|&b| b == b'>')
                .filter(|&at| input.is_char_boundary(i + at));
            if let Some(gt) = gt {
                let tag = &input[i + 1..i + gt];
                let name = tag
                    .split(|ch: char| ch.is_whitespace() || ch == '/')
                    .next()
                    .unwrap_or("");
                if sensitive_key(name) && !tag.ends_with('/') {
                    let value_at = i + gt + 1;
                    // Consume to the matching close tag, not the
                    // next '<': `<password><b>hunter</b></password>`
                    // and CDATA-wrapped secrets leaked past the
                    // nested tag. No close tag: consume to end.
                    let close = format!("</{name}>");
                    let value_end = bytes[value_at..]
                        .windows(close.len())
                        .position(|w| w.eq_ignore_ascii_case(close.as_bytes()))
                        .map(|at| value_at + at)
                        .unwrap_or(input.len());
                    if value_end > value_at {
                        out.push_str(&input[i..value_at]);
                        out.push_str("<redacted>");
                        i = value_end;
                        continue;
                    }
                }
            }
        }
        // Quoted multi-word path: "C:\\Program Files\\app" or
        // "/home/user/my file" must not leak word by word.
        if matches!(c, b'"' | b'\'') && !(i > 0 && bytes[i - 1] == b'\\') {
            let end = quoted_value_end(input, i);
            if end > i + 1 && bytes[end - 1] == c {
                let content = &input[i + 1..end - 1];
                let looks_path = content.contains(' ')
                    && (content.starts_with('/')
                        || content.starts_with("~/")
                        || content.starts_with("\\\\")
                        || content.contains('\\')
                        || (content.len() >= 3
                            && content.as_bytes()[1] == b':'
                            && matches!(content.as_bytes()[2], b'\\' | b'/')));
                if looks_path {
                    out.push_str("<path>");
                    i = end;
                    continue;
                }
            }
        }
        let prev_ok =
            i == 0 || !matches!(bytes[i - 1], b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_');
        let starts_key = c.is_ascii_alphabetic()
            || c == b'_'
            || c == b'"'
            || c == b'\''
            || c == b'['
            || (c >= 0x80
                && input[i..]
                    .chars()
                    .next()
                    .is_some_and(|ch| ch.is_alphabetic()));
        if prev_ok && starts_key {
            // Try: [quote|[ ] key [quote|]] spaces (=|:) spaces value.
            // Key scan is bounded (<=64 bytes, <=3 words): an
            // unbounded space-joined key scan was quadratic on
            // ordinary prose.
            let mut j = i;
            let quote = if matches!(c, b'"' | b'\'') {
                j += 1;
                Some(c)
            } else {
                None
            };
            let bracket = c == b'[';
            if bracket {
                j += 1;
            }
            let key_start = j;
            let mut spaces = 0usize;
            while j < bytes.len() && j - key_start < 64 {
                let b = bytes[j];
                // Encoded key characters are part of the key
                // (pass\u0077ord, pass&#119;ord); an encoded
                // separator ends it (password%3Dx, password&#61;x)
                // so the separator logic below can see it.
                if matches!(b, b'%' | b'\\' | b'&') {
                    match escape_at(&input[j..]) {
                        Some((ch, len))
                            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') =>
                        {
                            j += len;
                            continue;
                        }
                        // Double encoding: `%25` decodes to `%`,
                        // which starts the inner escape
                        // (`pass%2577ord`); keep scanning so the
                        // whole key is one candidate.
                        // Only when the inner decoded char is a
                        // key char: a double-encoded separator
                        // (`password%253Dx`) must end the key so
                        // the separator logic can consume it.
                        Some((ch, len))
                            if (ch == '%'
                                && input[j + len..].get(..2).is_some_and(|h| {
                                    u8::from_str_radix(h, 16).is_ok_and(|byte| {
                                        byte.is_ascii_alphanumeric()
                                            || matches!(byte, b'_' | b'-' | b'.')
                                    })
                                }))
                                || (ch == '&'
                                    && escape_at(&format!("&{}", &input[j + len..]))
                                        .is_some_and(|(inner, _)| {
                                            inner.is_ascii_alphanumeric()
                                                || matches!(inner, '_' | '-' | '.')
                                        }))
                                || (ch == '\\'
                                    && escape_at(&format!("\\{}", &input[j + len..]))
                                        .is_some_and(|(inner, _)| {
                                            inner.is_ascii_alphanumeric()
                                                || matches!(inner, '_' | '-' | '.')
                                        })) =>
                        {
                            j += len;
                            continue;
                        }
                        Some(_) => break,
                        None if b == b'%' => {
                            j += 1;
                            continue;
                        }
                        None => break,
                    }
                }
                if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.') {
                    j += 1;
                } else if b >= 0x80 {
                    let ch_len = input[j..].chars().next().map_or(1, |ch| ch.len_utf8());
                    if input[j..]
                        .chars()
                        .next()
                        .is_some_and(|ch| ch.is_alphabetic())
                    {
                        j += ch_len;
                    } else {
                        break;
                    }
                } else if matches!(b, b' ' | b'\t')
                    && spaces < 2
                    && j + 1 < bytes.len()
                    && (bytes[j + 1].is_ascii_alphabetic() || bytes[j + 1] >= 0x80)
                {
                    spaces += 1;
                    j += 1;
                } else {
                    break;
                }
            }
            let key = input[key_start..j].trim_end();
            let mut k = key_start + key.len();
            if bracket {
                if k < bytes.len() && bytes[k] == b']' {
                    k += 1;
                } else {
                    k = j;
                }
            }
            if let Some(q) = quote {
                if k < bytes.len() && bytes[k] == q {
                    k += 1;
                } else {
                    k = j; // not a quoted key; fall through
                }
            }
            let mut sep_at = k;
            while sep_at < bytes.len() && matches!(bytes[sep_at], b' ' | b'\t' | b'\n' | b'\r') {
                sep_at += 1;
            }
            // Separators beyond `=`/`:`: fullwidth (password＝x),
            // assignment/arrow spellings (password=>x, password->x,
            // password:=x), escaped (password\=x), and encoded
            // (password%3Dx, password&#61;x, password\u003dx).
            // Redacting only the operator token leaked the value
            // after it.
            let sep_rest = &input[sep_at..];
            let sep_len = if sep_rest.starts_with('\u{ff1d}') || sep_rest.starts_with('\u{ff1a}') {
                Some(3)
            } else if ["=>", "->", ":=", "=:", "==", "\\=", "\\:"]
                .iter()
                .any(|op| sep_rest.starts_with(op))
            {
                Some(2)
            } else if sep_at < bytes.len() && matches!(bytes[sep_at], b'=' | b':') {
                Some(1)
            } else {
                encoded_sep_len(sep_rest)
            };
            let has_sep = sep_len.is_some()
                && !(sep_at < bytes.len() && bytes[sep_at] == b':' && sep_rest.starts_with("://"));
            let sep_len = sep_len.unwrap_or(1);
            let decoded_key: std::borrow::Cow<'_, str> = if key.contains(['%', '\\', '&']) {
                decode_key_escapes(key).into()
            } else {
                key.into()
            };
            if !key.is_empty() && has_sep && sensitive_key(key) {
                let mut value_at = sep_at + sep_len;
                while value_at < bytes.len()
                    && matches!(bytes[value_at], b' ' | b'\t' | b'\n' | b'\r')
                {
                    value_at += 1;
                }
                // Spaced operator chain (password = > x,
                // password: = x): the operator is not the value;
                // consuming only it leaked the secret after it.
                loop {
                    let rest = &input[value_at..];
                    let op_len = ["=>", "->", ">", ":", "="].iter().find_map(|op| {
                        rest.strip_prefix(op)
                            .filter(|tail| tail.starts_with([' ', '\t']))
                            .map(|_| op.len())
                    });
                    let Some(op_len) = op_len else { break };
                    value_at += op_len;
                    while value_at < bytes.len() && matches!(bytes[value_at], b' ' | b'\t') {
                        value_at += 1;
                    }
                }
                if value_at < bytes.len()
                    && !matches!(bytes[value_at], b',' | b';' | b'}' | b']' | b')')
                {
                    out.push_str(&input[i..value_at]);
                    out.push_str("<redacted>");
                    if decoded_key.eq_ignore_ascii_case("authorization") {
                        // Whole header value, quoted or not, plus
                        // a credential wrapped onto the next line
                        // (Authorization: Bearer\n<cred>).
                        let mut end = input[value_at..]
                            .find('\n')
                            .map(|at| value_at + at)
                            .unwrap_or(input.len());
                        let segment = &input[value_at..end];
                        if segment.to_ascii_lowercase().contains("bearer")
                            || segment.to_ascii_lowercase().contains("basic")
                            || segment.contains('"')
                        {
                            let mut cred_at = end;
                            while cred_at < bytes.len()
                                && matches!(bytes[cred_at], b' ' | b'\t' | b'\n' | b'\r')
                            {
                                cred_at += 1;
                            }
                            if cred_at > end && cred_at < bytes.len() {
                                end = bare_value_end(input, cred_at);
                            }
                        }
                        i = end;
                    } else if decoded_key.eq_ignore_ascii_case("cookie")
                        || decoded_key.eq_ignore_ascii_case("set-cookie")
                        || decoded_key.eq_ignore_ascii_case("setcookie")
                    {
                        i = input[value_at..]
                            .find('\n')
                            .map(|at| value_at + at)
                            .unwrap_or(input.len());
                    } else if matches!(bytes[value_at], b'"' | b'\'') {
                        i = quoted_value_end(input, value_at);
                    } else if decoded_key.eq_ignore_ascii_case("cookie")
                        || decoded_key.eq_ignore_ascii_case("set-cookie")
                        || decoded_key.eq_ignore_ascii_case("setcookie")
                    {
                        // Cookie headers carry many name=value
                        // pairs separated by ';': redacting only
                        // the first pair leaked the rest.
                        i = input[value_at..]
                            .find('\n')
                            .map(|at| value_at + at)
                            .unwrap_or(input.len());
                    } else if decoded_key.eq_ignore_ascii_case("authorization") {
                        i = input[value_at..]
                            .find('\n')
                            .map(|at| value_at + at)
                            .unwrap_or(input.len());
                    } else {
                        let end = bare_value_end(input, value_at);
                        let value = &input[value_at..end];
                        i = end;
                        // Authorization: Bearer/Basic <cred> — the
                        // scheme word is not the secret; consume
                        // the credential after it too.
                        // password=alpha bravo charlie: an
                        // unquoted multi-word secret must not leak
                        // after the first word. Consume to , ; or
                        // newline for passphrase-like keys.
                        let kl = decoded_key.to_ascii_lowercase();
                        if kl.contains("password")
                            || kl.contains("passphrase")
                            || kl.contains("secret")
                        {
                            let mut end2 = i;
                            while end2 < bytes.len()
                                && !matches!(bytes[end2], b',' | b';' | b'\n' | b'}' | b']')
                            {
                                end2 += 1;
                            }
                            // Only extend over spaces (more words).
                            if input[i..end2].contains(' ') {
                                i = end2;
                            }
                        }
                        if value.eq_ignore_ascii_case("bearer")
                            || value.eq_ignore_ascii_case("basic")
                        {
                            let mut cred_at = i;
                            while cred_at < bytes.len() && matches!(bytes[cred_at], b' ' | b'\t') {
                                cred_at += 1;
                            }
                            if cred_at > i && cred_at < bytes.len() {
                                i = if matches!(bytes[cred_at], b'"' | b'\'') {
                                    quoted_value_end(input, cred_at)
                                } else {
                                    bare_value_end(input, cred_at)
                                };
                            }
                        }
                    }
                    continue;
                }
            }
            // Space-separated secret: `password hunter2`,
            // `password is hunter2`, `api key hunter2`. Ordinary
            // prose (`password expired`, `token bucket empty`)
            // keeps its following word.
            let mut space_redacted = false;
            if quote.is_none() && !bracket && !has_sep {
                const STOP: &[&str] = &[
                    "expired",
                    "failed",
                    "failure",
                    "invalid",
                    "required",
                    "missing",
                    "changed",
                    "reset",
                    "policy",
                    "length",
                    "bucket",
                    "authentication",
                    "auth",
                    "login",
                    "field",
                    "prompt",
                    "entry",
                    "check",
                    "mismatch",
                    "too",
                    "not",
                    "was",
                    "has",
                    "have",
                    "for",
                    "the",
                    "and",
                    "error",
                    "denied",
                    "rejected",
                    "accepted",
                    "verified",
                    "updated",
                    "created",
                ];
                let words: Vec<&str> = key.split_whitespace().collect();
                for take in (1..=words.len().min(2)).rev() {
                    let cand = words[..take].join(" ");
                    if !sensitive_key(&cand) {
                        continue;
                    }
                    // Any whitespace run separates key and value
                    // (password\thunter2, password  hunter2, a
                    // value wrapped to the next line), with an
                    // optional "is" in between. Exactly-one-space
                    // matching leaked every other spelling; the
                    // STOP list still keeps ordinary prose.
                    let mut value_at = key_start + cand.len();
                    let rest = &input[value_at..];
                    let ws = rest.len() - rest.trim_start_matches([' ', '\t', '\n', '\r']).len();
                    if ws == 0 {
                        continue;
                    }
                    value_at += ws;
                    if let Some(tail) = input[value_at..].strip_prefix("is") {
                        let ws2 =
                            tail.len() - tail.trim_start_matches([' ', '\t', '\n', '\r']).len();
                        if ws2 > 0 {
                            value_at += 2 + ws2;
                        }
                    }
                    if value_at >= bytes.len() {
                        continue;
                    }
                    let end = if matches!(bytes[value_at], b'"' | b'\'') {
                        quoted_value_end(input, value_at)
                    } else {
                        bare_value_end(input, value_at)
                    };
                    let value = input[value_at..end]
                        .trim_matches(|ch: char| matches!(ch, '"' | '\'' | ',' | ';' | '.'));
                    if end > value_at
                        && !value.is_empty()
                        && !STOP.contains(&value.to_ascii_lowercase().as_str())
                    {
                        out.push_str(&input[i..value_at]);
                        out.push_str("<redacted>");
                        i = end;
                        space_redacted = true;
                        break;
                    }
                }
            }
            if space_redacted {
                continue;
            }
            // Bare Bearer/Basic scheme: `Bearer <cred>`.
            let first_word = key.split_whitespace().next().unwrap_or("");
            let lower_key = first_word.to_ascii_lowercase();
            if quote.is_none() && (lower_key == "bearer" || lower_key == "basic") {
                let mut value_at = key_start + first_word.len();
                let had_space = value_at < bytes.len() && matches!(bytes[value_at], b' ' | b'\t');
                while value_at < bytes.len()
                    && matches!(bytes[value_at], b' ' | b'\t' | b'\n' | b'\r')
                {
                    value_at += 1;
                }
                if had_space && value_at < bytes.len() {
                    let (end, looks_cred) = if matches!(bytes[value_at], b'"' | b'\'') {
                        (quoted_value_end(input, value_at), true)
                    } else {
                        let end = bare_value_end(input, value_at);
                        let value = &input[value_at..end];
                        // Capitalised bare Basic/Bearer: the next
                        // token is a credential by construction,
                        // even a short alphabetic one. Lowercase
                        // "basic authentication failed" is prose.
                        let looks = matches!(first_word, "Basic" | "Bearer")
                            || (first_word.eq_ignore_ascii_case("basic")
                                && !matches!(
                                    value.to_ascii_lowercase().as_str(),
                                    "authentication" | "auth" | "login" | "failed"
                                ))
                            || value.len() >= 8
                                && (value.bytes().any(|b| b.is_ascii_digit())
                                    || value.bytes().any(|b| b.is_ascii_uppercase())
                                        && value.bytes().any(|b| b.is_ascii_lowercase())
                                    || value.bytes().any(|b| {
                                        matches!(b, b'-' | b'_' | b'.' | b'/' | b'+' | b'=')
                                    }));
                        (end, looks)
                    };
                    if looks_cred && end > value_at {
                        out.push_str(&input[i..value_at]);
                        out.push_str("<redacted>");
                        i = end;
                        continue;
                    }
                }
            }
        }
        // Copy one char verbatim.
        let ch_len = input[i..].chars().next().map_or(1, |c| c.len_utf8());
        out.push_str(&input[i..i + ch_len]);
        i += ch_len;
    }
    out
}

/// Normalise a message into a fingerprint template: credentials,
/// numbers, hex blobs, UUIDs, IPs, MACs, emails and paths
/// collapse to placeholders so the same recurring failure groups
/// together despite varying details, and secrets do not leak
/// into exported fingerprints. Output is capped at
/// [`MAX_FINGERPRINT`] bytes; when content was actually omitted
/// by a cap the fingerprint ends with ` <truncated>` rather
/// than silently pretending to be the whole message.
pub fn fingerprint(message: &str) -> String {
    // Bound the scan: a multi-MiB message must not be copied or
    // walked whole to produce a 512-byte fingerprint.
    let bounded = truncate_to(message, 16_384);
    // Format chars inside a key (pass<ZWSP>word=) must not
    // defeat sensitive-key matching.
    let stripped: String = bounded
        .chars()
        .filter(|c| !crate::is_format_spoof_char(*c))
        .collect();
    let redacted = redact_sensitive(&decode_xml_entities(&stripped));
    let mut pieces: Vec<String> = Vec::new();
    // Scan-bound omission is truncation even when the retained
    // fingerprint is short ("ok" + 16KiB spaces + more).
    let mut truncated = bounded.len() < message.len();
    let mut prev_word = String::new();
    let mut pieces_len = 0usize;
    for (n, token) in redacted.split_whitespace().enumerate() {
        if n >= 128 {
            truncated = true;
            break;
        }
        // Semantically distinguishing numbers stay: HTTP 404 vs
        // 500 and exit code 1 vs 137 are different failures.
        let piece = if token.bytes().all(|b| b.is_ascii_digit())
            && matches!(
                prev_word.as_str(),
                "http" | "status" | "exit" | "code" | "errno" | "signal" | "error"
            ) {
            token.to_string()
        } else {
            fingerprint_token(truncate_to(token, MAX_FINGERPRINT))
        };
        // Leading alphabetic run: `HTTP/1.1 404` keeps its
        // status code like `HTTP 404` does.
        prev_word = token
            .trim_start_matches(|c: char| !c.is_ascii_alphabetic())
            .chars()
            .take_while(|c| c.is_ascii_alphabetic())
            .collect::<String>()
            .to_ascii_lowercase();
        if token.len() > MAX_FINGERPRINT && piece.len() > MAX_FINGERPRINT - 4 {
            truncated = true;
        }
        // Sanitized per piece: ESC/bidi/control in a token never
        // reaches a summary, CSV or terminal via a fingerprint.
        let piece = crate::sanitize_log_text(&piece, MAX_FINGERPRINT);
        pieces_len += piece.len() + 1;
        pieces.push(piece);
        // Stop once past the cap: joining up to 128 pieces of
        // 512 bytes to keep 512 was pure allocation churn.
        if pieces_len > MAX_FINGERPRINT {
            truncated = true;
            break;
        }
    }
    let mut out = pieces.join(" ");
    const MARKER: &str = " <truncated>";
    if out.len() > MAX_FINGERPRINT {
        truncated = true;
    }
    if truncated {
        let keep = MAX_FINGERPRINT - MARKER.len();
        out = format!("{}{MARKER}", truncate_to(&out, keep).trim_end());
    }
    debug_assert!(out.len() <= MAX_FINGERPRINT);
    out
}

fn collapse_digits_lower(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_digits = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                out.push_str("<n>");
                in_digits = true;
            }
        } else {
            out.push(c);
            in_digits = false;
        }
    }
    out.to_ascii_lowercase()
}

fn is_opaque(s: &str) -> bool {
    s.len() >= 16
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '/' | '='))
        && ((s.chars().any(|c| c.is_ascii_digit())
            && s.chars().any(|c| c.is_ascii_alphabetic()))
            // Long purely-alphabetic tokens are opaque too.
            || (s.len() >= 24 && s.chars().all(|c| c.is_ascii_alphabetic())))
}

/// Placeholder for a value that is recognisably a path / IP /
/// MAC / email / UUID / hex blob, if it is one.
fn value_placeholder(v: &str) -> Option<&'static str> {
    let core = v.trim_matches(|c: char| {
        matches!(
            c,
            ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`' | '<' | '>'
        )
    });
    let lower = core.to_ascii_lowercase();
    if core.len() == 36
        && core.chars().filter(|c| *c == '-').count() == 4
        && core.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return Some("<uuid>");
    }
    // MAC: aa:bb:cc:dd:ee:ff / aa-bb-… / aabb.ccdd.eeff
    for (sep, groups, width) in [(':', 6, 2), ('-', 6, 2), ('.', 3, 4)] {
        let parts: Vec<&str> = core.split(sep).collect();
        if parts.len() == groups
            && parts
                .iter()
                .all(|g| g.len() == width && g.chars().all(|c| c.is_ascii_hexdigit()))
            && core.chars().any(|c| c.is_ascii_alphabetic())
        {
            return Some("<mac>");
        }
    }
    // IPv6 (optionally bracketed, zone id, or :port on brackets).
    let v6 = core
        .strip_prefix('[')
        .and_then(|c| c.split(']').next())
        .unwrap_or(core);
    let v6 = v6.split('%').next().unwrap_or(v6);
    if v6.contains("::")
        && v6
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.'))
    {
        return Some("<ip>");
    }
    let v6_parts: Vec<&str> = v6.split(':').collect();
    if v6_parts.len() >= 4
        && v6_parts
            .iter()
            .all(|g| !g.is_empty() && g.len() <= 4 && g.chars().all(|c| c.is_ascii_hexdigit()))
        && (v6_parts.len() >= 8 || v6.chars().any(|c| c.is_ascii_alphabetic()))
    {
        return Some("<ip>");
    }
    // IPv4 (optionally :port), octets validated.
    let ip_part = core
        .trim_start_matches('[')
        .split(|c| c == ':' || c == ']')
        .next()
        .unwrap_or(core);
    let octets: Vec<&str> = ip_part.split('.').collect();
    if octets.len() == 4
        && octets.iter().all(|o| {
            !o.is_empty()
                && o.len() <= 3
                && o.chars().all(|c| c.is_ascii_digit())
                && o.parse::<u32>().is_ok_and(|n| n <= 255)
        })
    {
        return Some("<ip>");
    }
    // Email.
    if let Some((local, domain)) = core.split_once('@') {
        if !local.is_empty()
            && !domain.contains('@')
            && domain.contains('.')
            && domain
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.'))
            && domain
                .rsplit('.')
                .next()
                .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
        {
            return Some("<email>");
        }
    }
    // Sensitive filenames and relative paths into credential
    // directories, with or without a leading slash:
    // `users/bob/.ssh/id_rsa`, a bare `id_rsa`, `.env`.
    let basename = core
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(core)
        .to_ascii_lowercase();
    if matches!(
        basename.as_str(),
        "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | ".env"
            | "credentials"
            | ".credentials"
            | "authorized_keys"
            | "known_hosts"
    ) || [".pem", ".key", ".p12", ".pfx", ".keystore"]
        .iter()
        .any(|ext| basename.ends_with(ext) && basename.len() > ext.len())
        || core.split('/').any(|seg| {
            matches!(
                seg.to_ascii_lowercase().as_str(),
                ".ssh" | ".aws" | ".gnupg" | ".kube" | ".docker"
            )
        })
        || ((core.contains('/') || core.contains('\\'))
            && matches!(
                core.split(['/', '\\'])
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .as_str(),
                "home" | "users" | "root" | "private" | "etc"
            ))
    {
        return Some("<path>");
    }
    // Windows drive / UNC / backslash paths, unix paths.
    let bytes = core.as_bytes();
    if (bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/'))
        || core.starts_with("\\\\")
        || (core.contains('\\') && core.split('\\').filter(|seg| !seg.is_empty()).count() >= 2)
        || (core.starts_with('/') && core.len() > 1)
        || core.starts_with("~/")
        || core.starts_with("./")
        || core.starts_with("../")
        // Relative path with structure: users/bob/.ssh/id_rsa
        || (core.matches('/').count() >= 2
            && core
                .split('/')
                .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '~'))))
    {
        return Some("<path>");
    }
    if lower.starts_with("0x")
        && lower.len() > 2
        && lower[2..].chars().all(|c| c.is_ascii_hexdigit())
    {
        return Some("<hex>");
    }
    // JWT: three long base64url segments.
    let jwt_parts: Vec<&str> = core.split('.').collect();
    if jwt_parts.len() == 3
        && core.len() >= 32
        && jwt_parts.iter().all(|g| {
            g.len() >= 8
                && g.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        })
    {
        return Some("<jwt>");
    }
    None
}

fn fingerprint_token(token: &str) -> String {
    if token.trim_matches(|c: char| {
        matches!(
            c,
            ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\''
        )
    }) == "<redacted>"
    {
        return "<redacted>".into();
    }
    // `encoded-key=<redacted>` / `key%3D<redacted>`: the marker
    // is the value; core-trimming below ate its closing `>` and
    // digit-collapsing mangled the encoded key around it.
    if let Some(at) = token.find("<redacted>") {
        let (prefix, suffix) = token.split_at(at);
        let tail = &suffix["<redacted>".len()..];
        if tail
            .chars()
            .all(|c| matches!(c, ',' | ';' | ')' | ']' | '}' | '"' | '\''))
        {
            let prefix = prefix.trim_start_matches(['{', '[', '(', '"', '\'']);
            return format!("{}<redacted>", collapse_digits_lower(prefix));
        }
        // Benign list/query neighbours behind the marker
        // (`bindpw=<redacted>&page=2`) stand in fingerprint
        // as in display, digits collapsed; a bare or
        // credential-shaped tail does not.
        if tail.starts_with(['&', '|', ',', ';'])
            && tail[1..].split(['&', '|', ',', ';']).all(|item| {
                ordinary_assignment_item(item.trim_end_matches([')', ']', '}', '"', '\'']))
            })
        {
            let prefix = prefix.trim_start_matches(['{', '[', '(', '"', '\'']);
            return format!(
                "{}<redacted>{}",
                collapse_digits_lower(prefix),
                collapse_digits_lower(tail)
            );
        }
    }
    let core = token.trim_matches(|c: char| {
        matches!(
            c,
            ',' | ';' | ':' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`' | '<' | '>'
        )
    });
    if core.is_empty() {
        return String::new();
    }
    // URL: userinfo already redacted; host/path/query collapse too.
    if let Some((scheme, _)) = core.split_once("://") {
        if !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        {
            return format!("{}://<url>", scheme.to_ascii_lowercase());
        }
    }
    if let Some(ph) = value_placeholder(core) {
        return ph.into();
    }
    // Bare query/fragment: `example.com/reset?token=hunter`
    // has no scheme for the URL rule and no valid key for the
    // key=value rule, so the secret survived digit-collapsing.
    if let Some(at) = core.find(['?', '#']) {
        let (prefix, suffix) = (&core[..at], &core[at + 1..]);
        if !suffix.is_empty()
            && (suffix.contains('=')
                || prefix.contains(['.', '/'])
                || sensitive_key(suffix.split(['=', '&']).next().unwrap_or("")))
        {
            return format!("{}?<query>", collapse_digits_lower(prefix));
        }
    }
    // Bare userinfo / address: user:pass@host, and user@host
    // with no dotted domain for the email rule (`bob@internal`
    // kept the username).
    if let Some((userinfo, host)) = core.split_once('@') {
        if !userinfo.is_empty() && !host.is_empty() {
            return "<redacted>@<host>".into();
        }
    }
    // key=value / key:value keeps the (lowercased) key, collapses
    // the value. Sensitive keys collapse regardless of charset.
    let sep_at = core.find(['=', ':']).filter(|&at| {
        at > 0
            && core[..at]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            && core[..at]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    });
    if let Some(at) = sep_at {
        let (k, v) = (&core[..at], &core[at + 1..]);
        let sep = &core[at..at + 1];
        let kl = k.to_ascii_lowercase();
        if v.is_empty() {
            return format!("{kl}{sep}");
        }
        if sensitive_key(k) {
            return format!("{kl}{sep}<redacted>");
        }
        if let Some(ph) = value_placeholder(v) {
            return format!("{kl}{sep}{ph}");
        }
        if v.chars().all(|c| c.is_ascii_digit()) {
            // `status=404` / `exit=137` are different failures,
            // like `HTTP 404` in prose form.
            let semantic = kl.replace(['-', '_'], "");
            if matches!(
                semantic.as_str(),
                "http"
                    | "status"
                    | "statuscode"
                    | "exit"
                    | "exitcode"
                    | "code"
                    | "errno"
                    | "signal"
                    | "errorcode"
            ) {
                return format!("{kl}{sep}{v}");
            }
            return format!("{kl}{sep}<n>");
        }
        if v.len() >= 8 && v.chars().all(|c| c.is_ascii_hexdigit()) {
            return format!("{kl}{sep}<hex>");
        }
        if is_opaque(v) {
            return format!("{kl}{sep}<opaque>");
        }
        return format!("{kl}{sep}{}", collapse_digits_lower(v));
    }
    // Bare opaque token (no key=): collapse at 16+ chars.
    if is_opaque(core) {
        return "<opaque>".into();
    }
    // Bare hex blob below the opaque threshold
    // (`deadbeefcafe1234` session ids kept every digit/letter
    // that digit-collapsing did not touch).
    if core.len() >= 12
        && core.chars().all(|c| c.is_ascii_hexdigit())
        && core.chars().any(|c| c.is_ascii_alphabetic())
        && (core.chars().any(|c| c.is_ascii_digit()) || core.len() >= 16)
    {
        return "<hex>".into();
    }
    collapse_digits_lower(core)
}

#[derive(Clone, PartialEq)]
pub struct EventGroup {
    pub fingerprint: String,
    pub provider: String,
    /// Source is part of group identity, so it is exposed:
    /// two groups differing only by source used to render as
    /// identical summary/CSV rows with split counts.
    pub source: String,
    pub count: usize,
    /// Events in the group with a plausible epoch. `per_hour`
    /// rates use this, not `count`: untimestamped events have
    /// no place in a rate over an observed span.
    pub timestamped_count: usize,
    pub max_level: Level,
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
    pub example: String,
}

impl std::fmt::Debug for EventGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventGroup")
            .field(
                "fingerprint",
                &crate::correlate::debug_text(&self.fingerprint),
            )
            .field("provider", &crate::correlate::debug_text(&self.provider))
            .field("source", &crate::correlate::debug_text(&self.source))
            .field("count", &self.count)
            .field("timestamped_count", &self.timestamped_count)
            .field("max_level", &self.max_level)
            .field("first_seen", &self.first_seen)
            .field("last_seen", &self.last_seen)
            .field("example", &crate::correlate::debug_text(&self.example))
            .finish()
    }
}

impl EventGroup {
    pub fn span_secs(&self) -> Option<i64> {
        match (self.first_seen, self.last_seen) {
            (Some(a), Some(b)) => Some(b.saturating_sub(a)),
            _ => None,
        }
    }
    /// Events per hour over the observed span; `None` for a single
    /// instant (a rate would be invented).
    pub fn per_hour(&self) -> Option<f64> {
        let span = self.span_secs()?;
        (span > 0 && self.timestamped_count > 0)
            .then(|| self.timestamped_count as f64 * 3600.0 / span as f64)
    }
}

fn plausible_epoch(sort_key: i64) -> Option<i64> {
    // Same window as correlate::known_time (>1971, <2100).
    (40_000_001..4_102_444_800)
        .contains(&sort_key)
        .then_some(sort_key)
}

/// Analysis cap shared by grouping/timeline/correlation: inputs
/// beyond this are dropped and the drop is reported, never silent.
pub const MAX_ANALYSED_EVENTS: usize = 200_000;

/// Grouping result with truncation honesty.
#[derive(Clone, PartialEq)]
pub struct GroupReport {
    pub groups: Vec<EventGroup>,
    /// Events actually grouped (at most [`MAX_ANALYSED_EVENTS`]).
    pub considered: usize,
    /// Events dropped by the analysis cap.
    pub dropped_events: usize,
    pub truncated: bool,
}

/// Canonical provider identity: trimmed, case-folded, sanitized
/// and capped, with a hash suffix when capped so providers
/// differing only past the cap do not merge. Raw multi-MiB /
/// control-bearing provider strings are never retained/cloned
/// into group keys, counts or CSV.
impl std::fmt::Debug for GroupReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupReport")
            .field("groups", &&self.groups[..self.groups.len().min(20)])
            .field("groups_len", &self.groups.len())
            .field("considered", &self.considered)
            .field("dropped_events", &self.dropped_events)
            .field("truncated", &self.truncated)
            .finish()
    }
}

fn provider_identity(raw: &str) -> String {
    // One shared identity with correlate (Unicode fold,
    // whitespace collapse, invisible-char distinction).
    crate::correlate::provider_group_key(raw)
}

fn provider_display(raw: &str) -> String {
    if raw.trim().is_empty() {
        return String::new();
    }
    crate::correlate::provider_display(raw)
}

/// Credential-redact a display field (provider/source) before
/// summaries/exports. Bounded scan.
pub(crate) fn redact_display(raw: &str) -> String {
    redact_capped(raw, 4096)
}

/// Redact BEFORE capping: scan a window well past the display
/// cap, redact credentials in that window, and only then cap
/// the redacted result to `cap_chars`. Capping first left a
/// secret straddling the cap as a short prefix no
/// assignment/shape rule recognised (quoted values in
/// particular), and that prefix was displayed verbatim.
/// When the scan window itself truncates the input, a tail
/// that could be the start of a credential whose recognising
/// context lies past the window (URL userinfo with no `@`
/// yet, an unterminated quoted assignment) is cut to
/// `<redacted>` rather than shown.
pub(crate) fn redact_capped(raw: &str, cap_chars: usize) -> String {
    let scan_chars = cap_chars.saturating_add(4096);
    let mut scan = String::new();
    let mut truncated = false;
    for (n, c) in raw.chars().enumerate() {
        if n >= scan_chars {
            truncated = true;
            break;
        }
        scan.push(c);
    }
    // Format chars inside a key (`pass<ZWSP>word=…`) and
    // entity-encoded markup must not defeat redaction here
    // either; fingerprint() already stripped/decoded both.
    let stripped: String = scan
        .chars()
        .filter(|c| !crate::is_format_spoof_char(*c))
        .collect();
    let mut redacted = redact_sensitive(&decode_xml_entities(&stripped));
    if truncated {
        // URL userinfo whose `@` is past the scan window:
        // `scheme://user:pass…` was copied verbatim because
        // the authority never terminated inside the window.
        if let Some(at) = redacted.rfind("://") {
            let authority = &redacted[at + 3..];
            if !authority.contains(['@', '/', '?', '#', ' ', '\t', '\n', '\r'])
                && authority.contains(':')
            {
                redacted.truncate(at + 3);
                redacted.push_str("<redacted>");
            }
        }
    }
    crate::sanitize_log_text(&redacted, cap_chars)
}

/// Group events by (provider, fingerprint), most frequent first
/// (ties: more severe, then fingerprint for determinism),
/// reporting any cap truncation.
pub fn group_events_report(events: &[Event]) -> GroupReport {
    let considered = events.len().min(MAX_ANALYSED_EVENTS);
    let dropped_events = events.len() - considered;
    // Last-N in input order, same policy as plan_correlation.
    // Value carries the canonical provider key beside the
    // group so colliding provider displays can be
    // disambiguated after counting.
    let mut map: BTreeMap<(String, String, Level, String), (String, EventGroup)> = BTreeMap::new();
    for e in &events[dropped_events..] {
        let fp = fingerprint(&e.message);
        // Level and source are part of identity: an Info and a
        // Critical with the same text are different groups.
        let key = (
            provider_identity(&e.provider),
            provider_identity(&e.source),
            e.level,
            fp.clone(),
        );
        let provider_key = key.0.clone();
        // Display spellings computed once per event: the insert
        // path and the smallest-spelling update below each ran
        // the redaction scan + canonical hash again.
        let display = provider_display(&e.provider);
        let source_display = provider_display(&e.source);
        let entry = map.entry(key).or_insert_with(|| {
            (
                provider_key,
                EventGroup {
                    fingerprint: fp.clone(),
                    provider: display.clone(),
                    source: source_display.clone(),
                    count: 0,
                    timestamped_count: 0,
                    max_level: e.level,
                    first_seen: None,
                    last_seen: None,
                    // Example is exported in summaries: the
                    // sanitized, redacted fingerprint, never raw
                    // message text. Truncation is marked, not
                    // silent, whether or not the fingerprint
                    // itself already carried the marker.
                    example: if fp.len() > 300 {
                        format!("{} <truncated>", truncate_to(&fp, 288).trim_end())
                    } else {
                        crate::sanitize_log_text(&fp, 300)
                    },
                },
            )
        });
        let g = &mut entry.1;
        // Smallest display spelling wins so output does not
        // depend on which spelling arrived first.
        if display < g.provider {
            g.provider = display;
        }
        if source_display < g.source {
            g.source = source_display;
        }
        g.count += 1;
        g.max_level = g.max_level.max(e.level);
        if let Some(t) = plausible_epoch(e.sort_key) {
            g.timestamped_count += 1;
            g.first_seen = Some(g.first_seen.map_or(t, |f| f.min(t)));
            g.last_seen = Some(g.last_seen.map_or(t, |l| l.max(t)));
        }
    }
    let keyed: Vec<(String, EventGroup)> = map.into_values().collect();
    let mut display_keys = crate::correlate::DisplayCollisions::new();
    for (key, g) in &keyed {
        crate::correlate::note_display_key(&mut display_keys, &g.provider, key);
    }
    let mut groups: Vec<EventGroup> = keyed
        .into_iter()
        .map(|(key, mut g)| {
            let colliding = crate::correlate::display_collides(&display_keys, &g.provider);
            g.provider = crate::correlate::disambiguate_display(&key, &g.provider, colliding);
            g
        })
        .collect();
    groups.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| b.max_level.cmp(&a.max_level))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
            .then_with(|| a.provider.cmp(&b.provider))
            .then_with(|| a.source.cmp(&b.source))
    });
    GroupReport {
        groups,
        considered,
        dropped_events,
        truncated: dropped_events > 0,
    }
}

/// Group events by (provider, fingerprint). See
/// [`group_events_report`] for the truncation-reporting form.
pub fn group_events(events: &[Event]) -> Vec<EventGroup> {
    group_events_report(events).groups
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Burst {
    pub start: i64,
    pub end: i64,
    pub count: usize,
    pub peak_level: Level,
}

/// Burst detection with cap/config accounting: the plain
/// [`detect_bursts`] form cannot distinguish "invalid config"
/// or "cap dropped events" from "genuinely no bursts".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BurstDetectionReport {
    pub bursts: Vec<Burst>,
    /// Events at/above `min_level` with a plausible epoch.
    pub considered: usize,
    pub excluded_below_level: usize,
    pub excluded_unknown_time: usize,
    pub dropped_events: usize,
    pub truncated: bool,
    pub config_error: Option<String>,
}

/// Detect bursts: maximal windows of `window_secs` holding at least
/// `min_count` events at `min_level` or above. Overlapping windows
/// merge. Only epoch-timestamped events participate.
pub fn detect_bursts(
    events: &[Event],
    window_secs: i64,
    min_count: usize,
    min_level: Level,
) -> Vec<Burst> {
    detect_bursts_report(events, window_secs, min_count, min_level).bursts
}

/// [`detect_bursts`] with honest counts. Invalid configs still
/// classify every capped event, so
/// considered+excluded+dropped accounts for the whole input.
pub fn detect_bursts_report(
    events: &[Event],
    window_secs: i64,
    min_count: usize,
    min_level: Level,
) -> BurstDetectionReport {
    let dropped_events = events.len().saturating_sub(MAX_ANALYSED_EVENTS);
    let capped = &events[dropped_events..];
    let config_error = if window_secs <= 0 {
        Some(format!("burst window must be positive, got {window_secs}s"))
    } else if min_count == 0 {
        Some("burst min_count must be at least 1".to_string())
    } else {
        None
    };
    let mut excluded_below_level = 0usize;
    let mut excluded_unknown_time = 0usize;
    let mut points: Vec<(i64, Level)> = Vec::new();
    for e in capped {
        if e.level < min_level {
            excluded_below_level += 1;
        } else if let Some(t) = plausible_epoch(e.sort_key) {
            points.push((t, e.level));
        } else {
            excluded_unknown_time += 1;
        }
    }
    let considered = points.len();
    if config_error.is_some() {
        return BurstDetectionReport {
            bursts: Vec::new(),
            considered,
            excluded_below_level,
            excluded_unknown_time,
            dropped_events,
            truncated: dropped_events > 0,
            config_error,
        };
    }
    points.sort_by_key(|(t, _)| *t);
    let mut bursts: Vec<Burst> = Vec::new();
    let mut i = 0;
    // Two-pointer: j only moves forward. Rescanning j from i per
    // point was O(n^2) when min_count exceeded the window size.
    let mut j = 0usize;
    while i < points.len() {
        if j < i {
            j = i;
        }
        while j + 1 < points.len() && points[j + 1].0 - points[i].0 <= window_secs {
            j += 1;
        }
        if j + 1 - i >= min_count {
            // Grow while the next point completes a dense window
            // that overlaps this burst. The overlap check matters
            // at min_count == 1: every point alone is a dense
            // window, but a far-away point must start a new burst,
            // not extend this one across the gap.
            let mut end_idx = j;
            while end_idx + 1 < points.len() {
                let next = end_idx + 1;
                let dense_start = next + 1 - min_count;
                if dense_start > end_idx || points[next].0 - points[dense_start].0 > window_secs {
                    break;
                }
                end_idx = next;
            }
            bursts.push(Burst {
                start: points[i].0,
                end: points[end_idx].0,
                count: end_idx + 1 - i,
                peak_level: points[i..=end_idx]
                    .iter()
                    .map(|(_, l)| *l)
                    .max()
                    .unwrap_or(min_level),
            });
            i = end_idx + 1;
        } else {
            i += 1;
        }
    }
    BurstDetectionReport {
        bursts,
        considered,
        excluded_below_level,
        excluded_unknown_time,
        dropped_events,
        truncated: dropped_events > 0,
        config_error: None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineBucket {
    pub start: i64,
    pub counts: [usize; 5],
}

impl TimelineBucket {
    pub fn total(&self) -> usize {
        // Public fields: crafted counts must saturate, not
        // overflow-panic (debug) or wrap (release).
        self.counts.iter().fold(0usize, |a, c| a.saturating_add(*c))
    }
    pub fn errors(&self) -> usize {
        self.counts[Level::Error as usize].saturating_add(self.counts[Level::Critical as usize])
    }
}

/// Timeline result with cap/truncation honesty.
#[derive(Clone, PartialEq, Eq)]
pub struct TimelineReport {
    pub buckets: Vec<TimelineBucket>,
    pub untimestamped: usize,
    /// Events dropped by the analysis cap or the bucket cap.
    pub dropped_events: usize,
    /// Buckets dropped by the bucket cap.
    pub dropped_buckets: usize,
    pub truncated: bool,
    /// Set when `bucket_secs` was invalid: an empty report for
    /// empty input must not look like a successful analysis.
    pub config_error: Option<String>,
}

impl std::fmt::Debug for TimelineReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TimelineReport")
            .field("buckets", &&self.buckets[..self.buckets.len().min(20)])
            .field("buckets_len", &self.buckets.len())
            .field("untimestamped", &self.untimestamped)
            .field("dropped_events", &self.dropped_events)
            .field("dropped_buckets", &self.dropped_buckets)
            .field("truncated", &self.truncated)
            .field(
                "config_error",
                &self
                    .config_error
                    .as_deref()
                    .map(crate::correlate::debug_text),
            )
            .finish()
    }
}

/// Bucket epoch-timestamped events into fixed-width timeline
/// cells aligned to the epoch, reporting truncation. At most
/// 10,000 buckets are retained — deterministically the earliest
/// bucket starts, regardless of input order — and events in
/// dropped buckets are counted in `dropped_events`.
pub fn timeline_report(events: &[Event], bucket_secs: i64) -> TimelineReport {
    const MAX_BUCKETS: usize = 10_000;
    if bucket_secs <= 0 {
        // Invalid config must not masquerade as "all events
        // untimestamped": report it as dropped/truncated.
        return TimelineReport {
            buckets: Vec::new(),
            untimestamped: 0,
            dropped_events: events.len(),
            dropped_buckets: 0,
            truncated: !events.is_empty(),
            config_error: Some(format!(
                "timeline bucket must be positive, got {bucket_secs}s"
            )),
        };
    }
    let considered = events.len().min(MAX_ANALYSED_EVENTS);
    let mut dropped_events = events.len() - considered;
    let events = &events[dropped_events..];
    let mut map: BTreeMap<i64, [usize; 5]> = BTreeMap::new();
    let mut untimestamped = 0usize;
    for e in events {
        match plausible_epoch(e.sort_key) {
            Some(t) => {
                let start = t.div_euclid(bucket_secs) * bucket_secs;
                map.entry(start).or_default()[e.level as usize] += 1;
            }
            None => untimestamped += 1,
        }
    }
    // BTreeMap iterates in bucket-start order: keeping the first
    // MAX_BUCKETS is the deterministic earliest-buckets cap.
    let mut dropped_buckets = 0usize;
    let mut buckets = Vec::with_capacity(map.len().min(MAX_BUCKETS));
    for (start, counts) in map {
        if buckets.len() < MAX_BUCKETS {
            buckets.push(TimelineBucket { start, counts });
        } else {
            dropped_buckets += 1;
            dropped_events += counts.iter().sum::<usize>();
        }
    }
    TimelineReport {
        buckets,
        untimestamped,
        dropped_events,
        dropped_buckets,
        truncated: dropped_events > 0 || dropped_buckets > 0,
        config_error: None,
    }
}

/// Bucket epoch-timestamped events into fixed-width timeline
/// cells aligned to the epoch. Returns (buckets,
/// untimestamped_count). See [`timeline_report`] for the
/// truncation-reporting form.
pub fn timeline(events: &[Event], bucket_secs: i64) -> (Vec<TimelineBucket>, usize) {
    let report = timeline_report(events, bucket_secs);
    (report.buckets, report.untimestamped)
}

#[derive(Clone, PartialEq)]
pub struct CorrelationReport {
    pub total: usize,
    pub untimestamped: usize,
    pub groups: Vec<EventGroup>,
    pub bursts: Vec<Burst>,
    pub provider_counts: Vec<(String, usize, usize)>, // (provider, total, errors+)
    /// Events actually analysed (at most [`MAX_ANALYSED_EVENTS`]);
    /// groups, bursts and provider counts all cover exactly
    /// these, so their totals agree.
    pub considered: usize,
    /// Events dropped by the analysis cap.
    pub dropped_events: usize,
    pub truncated: bool,
}

impl std::fmt::Debug for CorrelationReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let providers: Vec<(String, usize, usize)> = self
            .provider_counts
            .iter()
            .take(20)
            .map(|(p, t, e)| (crate::correlate::debug_text(p), *t, *e))
            .collect();
        f.debug_struct("CorrelationReport")
            .field("total", &self.total)
            .field("untimestamped", &self.untimestamped)
            .field("groups", &&self.groups[..self.groups.len().min(20)])
            .field("groups_len", &self.groups.len())
            .field("bursts", &&self.bursts[..self.bursts.len().min(20)])
            .field("bursts_len", &self.bursts.len())
            .field("provider_counts", &providers)
            .field("provider_counts_len", &self.provider_counts.len())
            .field("considered", &self.considered)
            .field("dropped_events", &self.dropped_events)
            .field("truncated", &self.truncated)
            .finish()
    }
}

pub fn correlate(events: &[Event]) -> CorrelationReport {
    let group_report = group_events_report(events);
    let considered = &events[events.len() - group_report.considered..];
    let bursts = detect_bursts(considered, 300, 10, Level::Warn);
    let mut providers: BTreeMap<String, (String, usize, usize)> = BTreeMap::new();
    for e in considered {
        let display = provider_display(&e.provider);
        let entry = providers
            .entry(provider_identity(&e.provider))
            .or_insert_with(|| (display.clone(), 0, 0));
        if display < entry.0 {
            entry.0 = display;
        }
        entry.1 += 1;
        if e.level >= Level::Error {
            entry.2 += 1;
        }
    }
    let mut display_keys = crate::correlate::DisplayCollisions::new();
    for (key, (display, _, _)) in &providers {
        crate::correlate::note_display_key(&mut display_keys, display, key);
    }
    let mut provider_counts: Vec<(String, usize, usize)> = providers
        .into_iter()
        .map(|(key, (p, t, err))| {
            let colliding = crate::correlate::display_collides(&display_keys, &p);
            (
                crate::correlate::disambiguate_display(&key, &p, colliding),
                t,
                err,
            )
        })
        .collect();
    provider_counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    CorrelationReport {
        total: events.len(),
        untimestamped: considered
            .iter()
            .filter(|e| plausible_epoch(e.sort_key).is_none())
            .count(),
        groups: group_report.groups,
        bursts,
        provider_counts,
        considered: group_report.considered,
        dropped_events: group_report.dropped_events,
        truncated: group_report.truncated,
    }
}

/// Single-line display cleaning for summaries: ESC/bidi/control
/// (including CR/LF/TAB) cannot forge lines or drive a terminal.
fn clean_display(s: &str) -> String {
    // Redact as well as sanitise: report fields are public, so
    // a crafted provider/fingerprint/label must not leak a
    // credential through summary/CSV sinks.
    redact_capped(s, 512)
        .chars()
        .map(|c| {
            if matches!(c, '\n' | '\t' | '\r') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn csv_cell(raw: &str) -> String {
    // ESC/bidi/other controls are neutralised before quoting;
    // \n/\r/\t keep RFC 4180 quoting semantics below.
    fn bad(c: char) -> bool {
        (c as u32 & 0xffff) >= 0xfffe
            || c.is_control() && !matches!(c, '\t' | '\n' | '\r')
            || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}'
            | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
    }
    let cleaned: String = raw
        .chars()
        .map(|c| if bad(c) { '\u{fffd}' } else { c })
        .collect();
    let s = &cleaned;
    // Spreadsheet formula-injection guard plus RFC 4180 quoting.
    // Leading spaces/tabs do not disarm a formula in common
    // spreadsheets (" =cmd" still evaluates), so probe past them.
    let probe = s.trim_start_matches([' ', '\t']);
    let guarded = if s.starts_with(['=', '+', '-', '@', '|', '\t', '\r'])
        || probe.starts_with(['=', '+', '-', '@', '|'])
    {
        format!("'{s}")
    } else {
        s.to_string()
    };
    // A bare '\r' also forces quoting: unquoted it can be read
    // as a row terminator, splitting one cell into two rows.
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

impl CorrelationReport {
    pub fn summary_text(&self, top: usize) -> String {
        // Cap the rendered rows whatever `top` asks for: an
        // unbounded top over 200k groups builds a multi-MB
        // summary string. The not-shown line below discloses it.
        let top = top.min(1_000);
        let mut out = format!(
            "{} events analysed ({} without epoch timestamps), {} distinct fingerprints, {} bursts\n",
            self.considered,
            self.untimestamped,
            self.groups.len(),
            self.bursts.len()
        );
        if self.truncated {
            out.push_str(&format!(
                "truncated: {} of {} events analysed, {} dropped by the {}-event cap\n",
                self.considered, self.total, self.dropped_events, MAX_ANALYSED_EVENTS
            ));
        }
        for g in self.groups.iter().take(top) {
            out.push_str(&format!(
                "- {}x [{}] {}{}: {}\n",
                g.count,
                g.max_level.label(),
                if g.provider.is_empty() {
                    "(no provider)".to_string()
                } else {
                    clean_display(&g.provider)
                },
                if g.source.is_empty() {
                    String::new()
                } else {
                    format!(" via {}", clean_display(&g.source))
                },
                clean_display(&g.fingerprint)
            ));
        }
        if self.groups.len() > top {
            out.push_str(&format!(
                "… {} more group(s) not shown\n",
                self.groups.len() - top
            ));
        }
        for b in self.bursts.iter().take(100) {
            out.push_str(&format!(
                "burst: {} events at {}+ between {} and {}\n",
                b.count,
                b.peak_level.label(),
                format_epoch_offset(b.start, 0, "UTC").unwrap_or_default(),
                format_epoch_offset(b.end, 0, "UTC").unwrap_or_default()
            ));
        }
        if self.bursts.len() > 100 {
            out.push_str(&format!(
                "… {} more burst(s) not shown\n",
                self.bursts.len() - 100
            ));
        }
        out
    }

    pub fn groups_csv(&self) -> String {
        let mut out =
            String::from("provider,source,fingerprint,count,max_level,first_seen,last_seen\n");
        for g in &self.groups {
            out.push_str(&format!(
                "{},{},{},{},{},{},{}\n",
                csv_cell(&clean_display(&g.provider)),
                csv_cell(&clean_display(&g.source)),
                csv_cell(&clean_display(&g.fingerprint)),
                g.count,
                g.max_level.label(),
                g.first_seen.map(|t| t.to_string()).unwrap_or_default(),
                g.last_seen.map(|t| t.to_string()).unwrap_or_default()
            ));
        }
        if self.truncated {
            out.push_str(&format!(
                "# truncated: {} of {} events analysed, {} dropped by the {}-event cap\n",
                self.considered, self.total, self.dropped_events, MAX_ANALYSED_EVENTS
            ));
        }
        out
    }
}

/// Format epoch seconds at a fixed UTC offset (`offset_minutes` in
/// -720..=840) with a caller-supplied label such as `UTC-05:00`.
/// This is arithmetic only — no DST/timezone-database claim.
pub fn format_epoch_offset(secs: i64, offset_minutes: i32, label: &str) -> Option<String> {
    if !(-720..=840).contains(&offset_minutes) {
        return None;
    }
    let label = clean_display(label);
    let label: String = label.chars().take(32).collect();
    let shifted = secs.checked_add(offset_minutes as i64 * 60)?;
    // Refuse instants outside the 4-digit-year range instead of
    // letting civil_from_days clamp them into a wrong date.
    // (0000-01-01T00:00:00Z ..= 9999-12-31T23:59:59Z)
    if !(-62_167_219_200..=253_402_300_799).contains(&shifted) {
        return None;
    }
    let days = shifted.div_euclid(86_400);
    let tod = shifted.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    Some(format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} {label}",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    ))
}

/// `UTC+HH:MM` / `UTC-HH:MM` label for a fixed offset.
pub fn offset_label(offset_minutes: i32) -> Option<String> {
    if !(-720..=840).contains(&offset_minutes) {
        return None;
    }
    if offset_minutes == 0 {
        return Some("UTC".into());
    }
    let sign = if offset_minutes < 0 { '-' } else { '+' };
    let abs = offset_minutes.abs();
    Some(format!("UTC{sign}{:02}:{:02}", abs / 60, abs % 60))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(id: u64, t: i64, level: Level, provider: &str, message: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: t,
            level,
            source: "journal".into(),
            provider: provider.into(),
            pid: None,
            message: message.into(),
            raw: message.into(),
        }
    }

    const T0: i64 = 1_766_000_000; // 2025-12-17-ish epoch

    #[test]
    fn fingerprints_collapse_varying_details() {
        assert_eq!(
            fingerprint("Connection from 192.168.1.10 port 51234 failed after 3 retries"),
            fingerprint("connection from 10.0.0.2 port 22 failed after 9 retries")
        );
        assert_eq!(
            fingerprint("req 550e8400-e29b-41d4-a716-446655440000 done in /var/log/app.log"),
            "req <uuid> done in <path>"
        );
        assert!(
            fingerprint("code=0xdeadbeef").contains("<hex>")
                || fingerprint("code=0xdeadbeef").contains("<n>")
        );
        assert_ne!(fingerprint("disk full"), fingerprint("disk ok"));
    }

    #[test]
    fn grouping_counts_span_and_rate() {
        let events = vec![
            ev(1, T0, Level::Error, "sshd", "auth failed for user 1001"),
            ev(
                2,
                T0 + 3600,
                Level::Error,
                "sshd",
                "auth failed for user 1002",
            ),
            ev(
                3,
                T0 + 7200,
                Level::Critical,
                "sshd",
                "auth failed for user 1003",
            ),
            ev(4, 5, Level::Info, "cron", "job done"), // no epoch
        ];
        let groups = group_events(&events);
        // Level is part of group identity: Error x2, Critical x1.
        assert_eq!(groups[0].count, 2);
        assert_eq!(groups[0].max_level, Level::Error);
        assert_eq!(groups[0].span_secs(), Some(3600));
        assert_eq!(groups[0].per_hour(), Some(2.0));
        let report = correlate(&events);
        assert_eq!(report.untimestamped, 1);
        assert!(report.summary_text(5).contains("2x"));
        assert!(report
            .groups_csv()
            .starts_with("provider,source,fingerprint"));
    }

    #[test]
    fn bursts_detected_and_merged() {
        let mut events: Vec<Event> = (0..15)
            .map(|i| ev(i, T0 + i as i64 * 10, Level::Warn, "app", "retrying"))
            .collect();
        events.push(ev(100, T0 + 100_000, Level::Error, "app", "lonely"));
        let bursts = detect_bursts(&events, 300, 10, Level::Warn);
        assert_eq!(bursts.len(), 1);
        assert_eq!(bursts[0].count, 15);
        assert!(detect_bursts(&events, 300, 10, Level::Error).is_empty());
        assert!(detect_bursts(&events, 0, 10, Level::Warn).is_empty());
    }

    #[test]
    fn timeline_buckets() {
        let events = vec![
            ev(1, T0, Level::Info, "a", "x"),
            ev(2, T0 + 60, Level::Error, "a", "y"),
            ev(3, T0 + 7200, Level::Critical, "a", "z"),
            ev(4, 1, Level::Info, "a", "no epoch"),
        ];
        let (buckets, untimestamped) = timeline(&events, 3600);
        assert_eq!(untimestamped, 1);
        assert_eq!(buckets.iter().map(|b| b.total()).sum::<usize>(), 3);
        assert_eq!(buckets.iter().map(|b| b.errors()).sum::<usize>(), 2);
    }

    #[test]
    fn fixed_offset_formatting() {
        // 2026-12-18 16:25:52 UTC == 11:25:52 at UTC-05:00.
        let secs = days_from_civil(2026, 12, 18) * 86_400 + 16 * 3600 + 25 * 60 + 52;
        assert_eq!(
            format_epoch_offset(secs, -300, "UTC-05:00").unwrap(),
            "2026-12-18 11:25:52 UTC-05:00"
        );
        assert_eq!(offset_label(-300).unwrap(), "UTC-05:00");
        assert_eq!(offset_label(330).unwrap(), "UTC+05:30");
        assert_eq!(offset_label(0).unwrap(), "UTC");
        assert!(format_epoch_offset(secs, 9999, "x").is_none());
        // Day rollover backwards.
        let midnight = days_from_civil(2026, 1, 1) * 86_400;
        assert!(format_epoch_offset(midnight, -60, "UTC-01:00")
            .unwrap()
            .starts_with("2025-12-31 23:00:00"));
    }

    #[test]
    fn csv_formula_guard() {
        let events = vec![ev(1, T0, Level::Info, "=cmd", "hello world")];
        let csv = correlate(&events).groups_csv();
        assert!(csv.contains("'=cmd"), "{csv}");
        // Comma/quote in a provider cell are RFC 4180 quoted.
        let events = vec![ev(1, T0, Level::Info, "a,\"b\"", "hello")];
        let csv = correlate(&events).groups_csv();
        assert!(csv.contains("\"a,\"\"b\"\"\""), "{csv}");
    }

    #[test]
    fn fingerprint_single_huge_token_capped_during_processing() {
        // One token far past the cap: output is at most 512
        // bytes (previously the whole token was processed and
        // returned, the >512 check only breaking afterwards).
        // Long alphabetic token collapses as opaque, with the
        // scan-bound truncation disclosed.
        let fp = fingerprint(&"a".repeat(100_000));
        assert_eq!(fp, "<opaque> <truncated>");
        // Multi-byte token: cap lands on a char boundary.
        let fp = fingerprint(&"€".repeat(100_000));
        assert!(fp.len() <= 512, "{}", fp.len());
        assert!(fp.ends_with(" <truncated>"), "{fp}");
        assert!(fp
            .trim_end_matches(" <truncated>")
            .chars()
            .all(|c| c == '€'));
        // Huge digit run still collapses to the placeholder.
        assert_eq!(fingerprint(&"9".repeat(100_000)), "<n> <truncated>");
        // Many tokens likewise stay within the cap, separator
        // included.
        let fp = fingerprint(&"word ".repeat(10_000));
        assert!(fp.len() <= 512, "{}", fp.len());
        // Ordinary messages are unchanged.
        assert_eq!(fingerprint("disk full"), "disk full");
    }

    #[test]
    fn csv_cr_quoted_and_leading_space_formula_guarded() {
        // Bare '\r' must be quoted, not read as a row break.
        assert_eq!(csv_cell("a\rb"), "\"a\rb\"");
        assert_eq!(csv_cell("\r"), "\"'\r\"");
        // Leading space/tab does not disarm a formula.
        assert_eq!(csv_cell(" =cmd"), "' =cmd");
        assert_eq!(csv_cell("  +cmd"), "'  +cmd");
        assert_eq!(csv_cell("\t@cmd"), "'\t@cmd");
        assert_eq!(csv_cell(" -cmd"), "' -cmd");
        // Plain cells are untouched.
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell(" spaced"), " spaced");
        // End-to-end through groups_csv: provider with a
        // leading-space formula and an embedded '\r'.
        let events = vec![ev(1, T0, Level::Info, " =cmd", "boom")];
        let csv = correlate(&events).groups_csv();
        // Provider identity is trimmed, so the formula leads
        // the cell and is guarded there.
        assert!(csv.contains("'=cmd"), "{csv}");
        // CR in a provider is sanitized at identity time, so
        // it cannot split the CSV row either.
        let events = vec![ev(1, T0, Level::Info, "a\rb", "boom")];
        let csv = correlate(&events).groups_csv();
        assert!(!csv.contains("a\rb"), "{csv}");
    }
}

/// Days since 1970-01-01 for a civil date. Inputs are clamped
/// to a real date in year 0..=9999 (month 1..=12, day within the
/// month, leap years honoured) so hostile values cannot overflow
/// or mint a nonexistent date like Feb 31.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y.clamp(0, 9999);
    let m = m.clamp(1, 12);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    let d = d.clamp(1, dim);
    foundation::time::days_from_civil(y, m, d)
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    fn ev(id: u64, t: i64, level: Level, provider: &str, message: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: t,
            level,
            source: "journal".into(),
            provider: provider.into(),
            pid: None,
            message: message.into(),
            raw: message.into(),
        }
    }
    const T0: i64 = 1_766_000_000;

    #[test]
    fn fingerprint_redaction_broadened() {
        let cases: &[(&str, &str)] = &[
            ("login password: hunter2 ok", "hunter2"),
            ("{\"password\": \"correct horse battery\"}", "correct"),
            (
                "{\"user\":\"bob\",\"sessionId\":\"abc123secret\"}",
                "abc123secret",
            ),
            (
                "Authorization: Bearer abc123secrettoken",
                "abc123secrettoken",
            ),
            (
                "Authorization: Basic dXNlcjpwYXNzd29yZA==",
                "dXNlcjpwYXNzd29yZA",
            ),
            ("Bearer abc123secrettoken expired", "abc123secrettoken"),
            (
                "connect postgres://user:s3cr3tpass@db.example.com/app",
                "s3cr3tpass",
            ),
            ("pass=hunter2 pin=1234 otp=987654", "hunter2"),
            (
                "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart",
                "eyJhbGci",
            ),
            ("dsn=postgres://u:p@host/db", "postgres://u:p"),
            ("code=0xdeadbeefcafe", "deadbeefcafe"),
            ("peer fe80::1ff:fe23:4567 down", "fe80"),
            ("peer 2001:db8:85a3::8a2e:370:7334 down", "2001"),
            ("nic aa:bb:cc:dd:ee:ff link", "aa:bb"),
            ("mail bob.smith@example.com failed", "bob.smith"),
            ("open C:\\Users\\bob\\secret.txt failed", "bob"),
            ("open \\\\server\\share\\secret.txt failed", "server"),
            ("password=\"correct horse battery staple\"", "horse"),
            ("token abc123def456ghi7 end", "abc123def456ghi7"),
        ];
        for (msg, secret) in cases {
            let fp = fingerprint(msg);
            assert!(!fp.contains(secret), "{msg:?} -> {fp:?} leaks {secret:?}");
        }
        // Ordinary words that merely contain a sensitive substring
        // are not redacted.
        assert!(fingerprint("monkey=banana shipping=fast").contains("banana"));
        assert!(fingerprint("basic authentication failed").contains("authentication"));
    }

    #[test]
    fn truncation_reported_in_report_and_summary() {
        let events: Vec<Event> = (0..(MAX_ANALYSED_EVENTS + 3))
            .map(|i| ev(i as u64, T0, Level::Info, "svc", "same message"))
            .collect();
        let report = correlate(&events);
        assert!(report.truncated);
        assert_eq!(report.dropped_events, 3);
        assert_eq!(report.considered, MAX_ANALYSED_EVENTS);
        assert_eq!(report.groups[0].count, MAX_ANALYSED_EVENTS);
        let summary = report.summary_text(5);
        assert!(summary.contains("truncated"), "{summary}");
        assert!(summary.contains("3 dropped"), "{summary}");
        // Top-N group disclosure.
        let events: Vec<Event> = (0..5)
            .map(|i| {
                ev(
                    i,
                    T0,
                    Level::Info,
                    "svc",
                    [
                        "alpha failed",
                        "beta failed",
                        "gamma failed",
                        "delta failed",
                        "epsilon failed",
                    ][i as usize],
                )
            })
            .collect();
        let summary = correlate(&events).summary_text(2);
        assert!(summary.contains("more group(s) not shown"), "{summary}");
    }

    #[test]
    fn timeline_bucket_cap_deterministic_and_disclosed() {
        // 10,001 hourly buckets, newest first: the earliest
        // 10,000 buckets are kept regardless of input order.
        let events: Vec<Event> = (0..10_001)
            .rev()
            .map(|i| ev(i, T0 + i as i64 * 3600, Level::Info, "svc", "x"))
            .collect();
        let report = timeline_report(&events, 3600);
        assert_eq!(report.buckets.len(), 10_000);
        assert_eq!(report.dropped_buckets, 1);
        assert_eq!(report.dropped_events, 1);
        assert!(report.truncated);
        assert_eq!(report.buckets[0].start, T0.div_euclid(3600) * 3600);
    }

    #[test]
    fn bursts_min_count_one_does_not_merge_across_gaps() {
        let events = vec![
            ev(1, T0, Level::Error, "svc", "a"),
            ev(2, T0 + 100_000, Level::Error, "svc", "b"),
            ev(3, T0 + 200_000, Level::Error, "svc", "c"),
        ];
        let bursts = detect_bursts(&events, 300, 1, Level::Error);
        assert_eq!(bursts.len(), 3);
        assert!(bursts.iter().all(|b| b.count == 1));
        // Close points still form one burst.
        let close = vec![
            ev(1, T0, Level::Error, "svc", "a"),
            ev(2, T0 + 10, Level::Error, "svc", "b"),
        ];
        let bursts = detect_bursts(&close, 300, 1, Level::Error);
        assert_eq!(bursts.len(), 1);
        assert_eq!(bursts[0].count, 2);
    }

    #[test]
    fn summary_and_csv_sanitize_esc_bidi_control() {
        let events = vec![ev(
            1,
            T0,
            Level::Error,
            "svc\u{1b}[31m\u{202e}spoof\nline",
            "boom\u{1b}[31m\u{202e}",
        )];
        let report = correlate(&events);
        let summary = report.summary_text(5);
        assert!(
            !summary.contains('\u{1b}') && !summary.contains('\u{202e}'),
            "{summary:?}"
        );
        let csv = report.groups_csv();
        assert!(
            !csv.contains('\u{1b}') && !csv.contains('\u{202e}'),
            "{csv:?}"
        );
    }

    #[test]
    fn format_epoch_offset_refuses_out_of_range() {
        assert!(format_epoch_offset(i64::MAX, 0, "UTC").is_none());
        assert!(format_epoch_offset(i64::MIN, 0, "UTC").is_none());
        assert!(format_epoch_offset(253_402_300_800, 0, "UTC").is_none());
        assert!(format_epoch_offset(253_402_300_799, 0, "UTC").is_some());
        let out = format_epoch_offset(T0, 0, "UTC\u{1b}[31m\u{202e}").unwrap();
        assert!(
            !out.contains('\u{1b}') && !out.contains('\u{202e}'),
            "{out:?}"
        );
    }

    #[test]
    fn days_from_civil_clamps_to_real_dates() {
        assert_eq!(
            days_from_civil(100_000, 13, 40),
            days_from_civil(9999, 12, 31)
        );
        assert_eq!(days_from_civil(2023, 2, 31), days_from_civil(2023, 2, 28));
        assert_eq!(days_from_civil(2024, 2, 31), days_from_civil(2024, 2, 29));
        assert_eq!(days_from_civil(-5, 0, 0), days_from_civil(0, 1, 1));
        assert_eq!(
            days_from_civil(i64::MAX, u32::MAX, u32::MAX),
            days_from_civil(9999, 12, 31)
        );
    }
}

#[cfg(test)]
mod masking_depth_tests {
    use super::*;

    #[test]
    fn encoded_and_operator_separated_secrets_redacted() {
        // Every spelling a JSON/HTML/URL-encoding pipeline or a
        // logfmt/arrow assignment produces must mask the value;
        // each of these leaked `hunter…secret` before.
        let cases = [
            r#"{"pass\u0077ord": "hunter2secret"}"#,
            "pass&#119;ord=hunter2secret",
            "pass&#x77;ord=hunter2secret",
            "password%3Dhunter2secret",
            "password&#61;hunter2secret",
            "password&equals;hunter2secret",
            r"password\u003dhunter2secret",
            r"password\=hunter2secret",
            "password=>hunter2secret",
            "password -> hunter2secret",
            "password:=hunter2secret",
            "password = > hunter2secret",
            "password: = hunter2secret",
            "password\thunter2secret",
            "password  hunter2secret",
            "password is  hunter2secret",
            "password\nhunter2secret",
            "api\tkey\thunter2secret",
            "token%3Ahunter2secret",
        ];
        for msg in cases {
            let fp = fingerprint(msg);
            assert!(!fp.contains("hunter"), "{msg:?} -> {fp:?} leaks");
            assert!(fp.contains("<redacted>"), "{msg:?} -> {fp:?}");
        }
    }

    #[test]
    fn prose_after_sensitive_words_not_redacted() {
        for (msg, kept) in [
            ("password expired for user", "expired"),
            ("password\tpolicy updated", "policy"),
            ("password\nexpired yesterday", "expired"),
            ("token bucket empty", "bucket"),
            ("monkey => banana shipping=fast", "banana"),
            ("status => ok", "ok"),
        ] {
            let fp = fingerprint(msg);
            assert!(fp.contains(kept), "{msg:?} -> {fp:?} over-redacted");
        }
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    fn ev(id: u64, t: i64, level: Level, provider: &str, message: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: t,
            level,
            source: "journal".into(),
            provider: provider.into(),
            pid: None,
            message: message.into(),
            raw: message.into(),
        }
    }
    const T0: i64 = 1_766_000_000;

    #[test]
    fn encoded_homoglyph_and_markup_secrets_redacted() {
        let cases = [
            "p\u{430}ssword=hunter2secret", // Cyrillic а
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}hunter2secret", // fullwidth
            "pass%2577ord=hunter2secret",     // double-encoded key
            "password%253Dhunter2secret",     // double-encoded separator
            "password&#38;#61;hunter2secret", // double-encoded entity separator
            "<password><b>hunter2secret</b></password>",
            "<password><![CDATA[hunter2secret]]></password>",
            "&lt;password&gt;hunter2secret&lt;/password&gt;",
            "see example.com/reset?token=hunter2secret end",
            "mail bob@internal failed",
            "open users/bob/.ssh/id_rsa failed",
            "open id_rsa failed",
            "session deadbeefcafe1234 expired",
        ];
        for msg in cases {
            let fp = fingerprint(msg);
            assert!(!fp.contains("hunter"), "{msg:?} -> {fp:?} leaks");
            assert!(!fp.contains("bob"), "{msg:?} -> {fp:?} leaks");
            assert!(!fp.contains("deadbeef"), "{msg:?} -> {fp:?} leaks");
        }
        // Provider display path strips format chars before redacting.
        let display = redact_display("pass\u{200b}word=hunter2secret");
        assert!(!display.contains("hunter"), "{display:?}");
    }

    #[test]
    fn semantic_status_codes_survive_key_value_form() {
        assert_ne!(
            fingerprint("status=404 failed"),
            fingerprint("status=500 failed")
        );
        assert_ne!(fingerprint("exit=1 failed"), fingerprint("exit=137 failed"));
        assert_ne!(
            fingerprint("HTTP/1.1 404 failed"),
            fingerprint("HTTP/1.1 500 failed")
        );
        assert_eq!(fingerprint("port=8080 open"), fingerprint("port=9090 open"));
    }

    #[test]
    fn group_source_exposed_and_rate_uses_timestamped() {
        let mut a = ev(1, T0, Level::Error, "svc", "boom");
        a.source = "journal".into();
        let mut b = ev(2, T0 + 3600, Level::Error, "svc", "boom");
        b.source = "journal".into();
        let mut c = ev(3, 5, Level::Error, "svc", "boom"); // untimestamped
        c.source = "journal".into();
        let mut d = ev(4, T0, Level::Error, "svc", "boom");
        d.source = "dmesg".into();
        let report = correlate(&[a, b, c, d]);
        assert_eq!(report.groups.len(), 2, "{:?}", report.groups);
        let journal = report
            .groups
            .iter()
            .find(|g| g.source == "journal")
            .expect("journal group");
        assert_eq!(journal.count, 3);
        assert_eq!(journal.timestamped_count, 2);
        assert_eq!(journal.per_hour(), Some(2.0));
        let csv = report.groups_csv();
        assert!(csv.starts_with("provider,source,fingerprint"), "{csv}");
        assert!(csv.contains("dmesg"), "{csv}");
        assert!(report.summary_text(5).contains("via dmesg"));
    }

    #[test]
    fn group_example_truncation_is_marked() {
        let msg = (0..80)
            .map(|i| format!("word{}", (b'a' + (i % 26) as u8) as char))
            .collect::<Vec<_>>()
            .join(" ");
        let groups = group_events(&[ev(1, T0, Level::Error, "svc", &msg)]);
        assert!(
            groups[0].fingerprint.len() > 300,
            "{}",
            groups[0].fingerprint
        );
        assert!(
            groups[0].example.ends_with("<truncated>"),
            "{}",
            groups[0].example
        );
        assert!(groups[0].example.len() <= 300);
    }

    #[test]
    fn colliding_provider_displays_disambiguated_in_report() {
        let events = vec![
            ev(1, T0, Level::Error, "password=alpha", "boom"),
            ev(2, T0, Level::Error, "password=bravo", "boom"),
        ];
        let report = correlate(&events);
        assert_eq!(report.provider_counts.len(), 2);
        assert_ne!(report.provider_counts[0].0, report.provider_counts[1].0);
        assert_eq!(report.groups.len(), 2);
        assert_ne!(report.groups[0].provider, report.groups[1].provider);
        let dbg = format!("{report:?}");
        assert!(!dbg.contains("alpha") && !dbg.contains("bravo"), "{dbg}");
        assert!(!report.summary_text(5).contains("alpha"));
        assert!(!report.groups_csv().contains("bravo"));
    }

    #[test]
    fn burst_and_timeline_reports_surface_invalid_config() {
        let events = vec![
            ev(1, T0, Level::Error, "svc", "boom"),
            ev(2, 5, Level::Error, "svc", "timeless"),
            ev(3, T0, Level::Info, "svc", "ok"),
        ];
        let report = detect_bursts_report(&events, 0, 10, Level::Warn);
        assert!(report.config_error.is_some());
        assert!(report.bursts.is_empty());
        assert_eq!(
            report.considered
                + report.excluded_unknown_time
                + report.excluded_below_level
                + report.dropped_events,
            events.len()
        );
        let timeline = timeline_report(&[], 0);
        assert!(timeline.config_error.is_some());
        assert!(!timeline.truncated);
        let timeline = timeline_report(&events, 3600);
        assert!(timeline.config_error.is_none());
    }

    #[test]
    fn huge_entity_digit_run_does_not_defeat_redaction() {
        let msg = format!("a&#{}; password=hunter2secret", "9".repeat(10_000));
        let fp = fingerprint(&msg);
        assert!(!fp.contains("hunter"), "{fp:?}");
        assert!(fp.len() <= 512);
        // XML tag scan bound: no '>' anywhere must stay cheap
        // and must not panic or leak a later secret.
        let msg = format!("{} password=hunter2secret", "<a".repeat(4_000));
        let fp = fingerprint(&msg);
        assert!(!fp.contains("hunter"), "{fp:?}");
    }
}

#[cfg(test)]
mod mustfix_tests {
    use super::*;

    #[test]
    fn redact_capped_redacts_before_cap() {
        // Quoted secret straddling the display cap.
        let raw = format!(
            "{} password=\"SECRETSTRADDLE{}\" tail",
            "p".repeat(220),
            "x".repeat(400)
        );
        let out = redact_capped(&raw, 256);
        assert!(!out.contains("SECRETSTRADDLE"), "{out}");
        assert!(out.chars().count() <= 256);
        // URL userinfo whose `@` lies past the scan window.
        let raw = format!("https://user:SECRETUSERINFO{}", "x".repeat(6000));
        let out = redact_capped(&raw, 256);
        assert!(!out.contains("SECRETUSERINFO"), "{out}");
        // Ordinary text is unchanged apart from the cap.
        assert_eq!(redact_capped("hello world", 256), "hello world");
    }
}

#[cfg(test)]
mod supplement_tests {
    use super::*;

    #[test]
    fn supplement_union_and_joined_shapes_arm() {
        for msg in [
            "bindpw=plainsecret",
            "bindpw-plainsecret",
            "bindpw/plainsecret",
            "bindpw&equals;plainsecret",
            "bindpw%3dplainsecret",
            "psk=hunter2",
            "oauthcode=hunter2",
            "colleague#plainsecret",
            "colleague\\menu\\hunter2",
            "colleague \\ menu \\ hunter2",
            "colleague , plainsecret",
            "colleague ### plainsecret",
            "password! hunter2",
            "{password} hunter2",
            "bindpw correcthorse",
            "bindpw: correcthorse",
            "db-bindpw: correcthorse",
            "menu=[redacted] plainsecret",
            "sid=[redacted] hunter2",
            "[redacted] hunter2",
            "--authorization=Custom-123 plainsecret",
            "Authorization:Custom-123 hunter2",
            "https://menu-plainsecret@host/x",
            "https://host/menu-plainsecret/today",
            "https://host/x#bindpw/plainsecret",
            "https://host/x?bindpw=plainsecret&page=2",
        ] {
            let out = redact_display(msg);
            assert!(
                !out.contains("plainsecret")
                    && !out.contains("hunter2")
                    && !out.contains("correcthorse"),
                "{msg:?} -> {out:?} leaks"
            );
            let fp = fingerprint(msg);
            assert!(
                !fp.contains("plainsecret")
                    && !fp.contains("hunter")
                    && !fp.contains("correcthorse"),
                "{msg:?} -> {fp:?} leaks"
            );
        }
    }

    #[test]
    fn supplement_benign_neighbours_exact() {
        for msg in [
            "hello world",
            "disk full",
            "monkey=banana shipping=fast",
            "monkey => banana",
            "Stub: needs wevtapi",
            "secret-menu",
            "password-reset",
            "api/foo/bar",
            "fish & chips",
            "colleague , today",
            "colleague\\menu\\today",
            "colleague \\ menu \\ today",
            "colleague\\menu\\signal",
            "colleague\\menu\\keystone",
            "colleague\\menu\\keyboard",
            "status=404 failed",
            "basic authentication failed",
            "password expired for user",
            "theme=[redacted] dark",
            "[redacted] menu",
            "menu=today",
        ] {
            let out = redact_display(msg);
            // Marker spelling normalises to the local form;
            // every other benign neighbour is byte-exact.
            let expected = msg.replace("[redacted]", "<redacted>");
            assert_eq!(out, expected, "{msg:?} over-redacted");
        }
        // List neighbours restore exact behind a credential.
        assert_eq!(
            redact_display("bindpw-plainsecret,y=2"),
            "bindpw-<redacted>,y=2"
        );
        assert_eq!(
            redact_display("bindpw-plainsecret|y=2"),
            "bindpw-<redacted>|y=2"
        );
        assert_eq!(
            redact_display("bindpw-plainsecret today"),
            "bindpw-<redacted> today"
        );
        assert_eq!(
            redact_display("https://host/menu-plainsecret/today"),
            "https://host/menu-<redacted>/today"
        );
    }

    #[test]
    fn supplement_benign_conflicts_flagged_armed() {
        // Flagged fail-closed conflicts, pinned armed for a
        // chief call: digit-bearing chain segment and a
        // generic assignment carrying a credential tail.
        assert_eq!(
            redact_display("colleague\\menu\\report2024"),
            "colleague\\menu\\<redacted>"
        );
        assert_eq!(redact_display("menu=hunter2"), "menu=<redacted>");
        assert_eq!(
            redact_display("https://host/bindpw/today"),
            "https://host/bindpw/<redacted>"
        );
    }

    #[test]
    fn supplement_shape_sink_parity_benign_pinned() {
        // Shape exemption must not shield key/credential
        // material: display, capped and fingerprint agree
        // no credential survives @-joined, email-shaped and
        // path-prefixed shapes.
        for (msg, expected) in [
            ("bindpw@plainsecret", "bindpw@<redacted>"),
            ("colleague@plainsecret", "colleague@<redacted>"),
            ("menu@plainsecret", "menu@<redacted>"),
            ("colleague@hunter2", "colleague@<redacted>"),
            (
                "bindpw-plainsecret@example.com",
                "bindpw-<redacted>@example.com",
            ),
            (
                "bindpw-hunter2@example.com",
                "bindpw-<redacted>@example.com",
            ),
            ("/bindpw/plainsecret", "/bindpw/<redacted>"),
            ("/bindpw-plainsecret", "/bindpw-<redacted>"),
            ("~/bindpw/plainsecret", "~/bindpw/<redacted>"),
            (r"C:\bindpw\plainsecret", r"C:\bindpw\<redacted>"),
            (r"\\host\bindpw\plainsecret", r"\\host\bindpw\<redacted>"),
            // A label segment arms the segment behind a path
            // separator; a completed credential compound
            // does not arm its neighbour or the host.
            ("/bindpw/today", "/bindpw/<redacted>"),
            ("/db-bindpw/today", "/db-bindpw/<redacted>"),
            ("/plainsecret/today", "/<redacted>/today"),
            ("/home/plainsecret/file", "/home/<redacted>/file"),
            ("https://plainsecret@host/x", "https://<redacted>@host/x"),
            (
                "https://host/plainsecret/today",
                "https://host/<redacted>/today",
            ),
            (
                "https://host/db-bindpw/today",
                "https://host/db-bindpw/<redacted>",
            ),
            // Benign list/query neighbours behind a credential
            // stand exact in every sink.
            (
                "https://host/x?bindpw=plainsecret&page=2",
                "https://host/x?bindpw=<redacted>&page=2",
            ),
            ("bindpw=plainsecret&page=2", "bindpw=<redacted>&page=2"),
            ("bindpw=plainsecret|y=2", "bindpw=<redacted>|y=2"),
        ] {
            assert_eq!(redact_display(msg), expected, "{msg:?} display");
            assert_eq!(redact_capped(msg, 256), expected, "{msg:?} capped");
            let fp = fingerprint(msg);
            assert!(
                !fp.contains("plainsecret") && !fp.contains("hunter"),
                "{msg:?} -> {fp:?} leaks"
            );
        }
        assert_eq!(
            fingerprint("https://host/x?bindpw=plainsecret&page=2"),
            "https://host/x?bindpw=<redacted>&page=<n>"
        );
        assert_eq!(
            fingerprint("bindpw=plainsecret|y=2"),
            "bindpw=<redacted>|y=<n>"
        );
        // Ordinary emails, paths and shape tokens stand
        // byte-exact in display/capped; fingerprint keeps
        // its placeholders.
        for (msg, fp) in [
            ("user@example.com", "<email>"),
            ("user2024@example.com", "<email>"),
            ("password@example.com", "<email>"),
            ("secret-menu@example.com", "<email>"),
            ("/home/user/today", "<path>"),
            ("/var/log/app2024.log", "<path>"),
            ("/secret-menu", "<path>"),
            (r"C:\Users\bob\file.txt", "<path>"),
            (r"\\host\share\file.txt", "<path>"),
            ("550e8400-e29b-41d4-a716-446655440000", "<uuid>"),
            ("aa:bb:cc:dd:ee:ff", "<mac>"),
            ("192.168.1.1", "<ip>"),
        ] {
            assert_eq!(redact_display(msg), msg, "{msg:?} over-redacted");
            assert_eq!(redact_capped(msg, 256), msg, "{msg:?} over-redacted");
            assert_eq!(fingerprint(msg), fp, "{msg:?} fingerprint");
        }
        // Pre-existing local whole-value authorization
        // behaviour, pinned: a benign follower masks too.
        assert_eq!(
            redact_display("Authorization: menu"),
            "Authorization: <redacted>"
        );
        assert_eq!(
            redact_display("Authorization: Custom today"),
            "Authorization: <redacted>"
        );
    }

    #[test]
    fn supplement_floods_bounded() {
        let start = std::time::Instant::now();
        for msg in [
            "bindpw=plainsecret ".repeat(400),
            "[redacted] hunter2 ".repeat(400),
            "colleague \\ menu \\ hunter2 ".repeat(300),
            "word ".repeat(2000),
        ] {
            let out = redact_capped(&msg, 256);
            assert!(out.chars().count() <= 256);
            assert!(
                !out.contains("plainsecret") && !out.contains("hunter2"),
                "{out:?}"
            );
            let fp = fingerprint(&msg);
            assert!(fp.len() <= 512);
            assert!(
                !fp.contains("plainsecret") && !fp.contains("hunter"),
                "{fp:?}"
            );
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn supplement_separator_chain_floods_linear() {
        // Separator-chain floods at window scale, benign
        // and credential-tailed: the maximal chain is
        // scanned once, so every sink is linear in the
        // window with no tail leak.
        // One sink per shape at window scale (the three
        // sinks share redact_sensitive): benign chain in
        // capped, credential-tailed chains in fingerprint
        // and display.
        let start = std::time::Instant::now();
        let out = redact_capped(&"word , ".repeat(1600), 256);
        assert!(out.chars().count() <= 256);
        let fp = fingerprint(&format!("{}plainsecret", "word , ".repeat(800)));
        assert!(fp.len() <= 512);
        assert!(!fp.contains("plainsecret"), "{fp:?}");
        let display = redact_display(&format!("{}plainsecret", "word , ".repeat(1600)));
        assert!(!display.contains("plainsecret"), "{display:?}");
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }
}
