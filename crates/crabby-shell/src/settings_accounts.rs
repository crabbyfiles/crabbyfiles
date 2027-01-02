//! Crabby Settings > Accounts: pure model, no rendering, no new deps.
//!
//! Sections: Your info, Sign-in options, Family & other users,
//! Sync, Email & accounts, and Agent access (actions, permissions,
//! audit). The shell renders [`rows`] generically and routes
//! interactions through [`apply`], like `settings.rs` does.
//!
//! Honesty rules (same as `settings.rs`):
//! - Real readouts say where they came from: the current user and
//!   other human accounts are read from `/etc/passwd`, administrator
//!   membership from `/etc/group`, and the effective uid from
//!   `/proc/self/status`. All read-only.
//! - `/etc/shadow` is never read, and this module has no field that
//!   could hold a password, PIN, token, or biometric template.
//!   The backend executor at the bottom runs `passwd` in a
//!   terminal, fprintd enrollment, Howdy face enrollment, and
//!   profile-picture copy; PIN, account creation/removal, cloud
//!   sync, and email sign-in still refuse explicitly.
//! - Preferences that are only stored (auto-login, require sign-in
//!   on wake) say "stored" until a display manager / logind backend
//!   applies them.
//!
//! Persistence is a plain `key=value` text form ([`AccountsSettings::
//! to_text`] / [`AccountsSettings::parse`]) so this file stays
//! self-contained pure std; the shell may map it onto the foundation
//! Config TOML subset when wiring it in. Unknown keys are ignored
//! and credential-shaped keys (`password`, `token`, ...) are
//! deliberately dropped, never stored.

use std::collections::BTreeSet;
use std::fmt;

// ---------- sections ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Section {
    YourInfo,
    SignInOptions,
    FamilyOtherUsers,
    Sync,
    EmailAccounts,
    AgentAccess,
}

impl Section {
    pub const ALL: [Section; 6] = [
        Section::YourInfo,
        Section::SignInOptions,
        Section::FamilyOtherUsers,
        Section::Sync,
        Section::EmailAccounts,
        Section::AgentAccess,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Section::YourInfo => "Your info",
            Section::SignInOptions => "Sign-in options",
            Section::FamilyOtherUsers => "Family & other users",
            Section::Sync => "Sync",
            Section::EmailAccounts => "Email & accounts",
            Section::AgentAccess => "Agent access",
        }
    }
    pub fn from_name(name: &str) -> Option<Section> {
        if name.len() > 64 {
            return None;
        }
        Section::ALL
            .iter()
            .copied()
            .find(|s| s.label().eq_ignore_ascii_case(name.trim()))
    }
}

// ---------- validation plumbing ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Severity {
    /// Config must not be applied as-is.
    Error,
    /// Config applies, but part of it is inert or risky.
    Warning,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ValidationIssue {
    pub severity: Severity,
    /// Dotted field path, e.g. `agent.audit.enabled`.
    pub field: &'static str,
    pub message: String,
}

impl ValidationIssue {
    fn error(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            field,
            message: message.into(),
        }
    }
    fn warning(field: &'static str, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            field,
            message: message.into(),
        }
    }
}

/// True when no issue is an [`Severity::Error`] (warnings may remain).
pub fn is_valid(issues: &[ValidationIssue]) -> bool {
    !issues.iter().any(|i| i.severity == Severity::Error)
}

/// An action Crabby honestly cannot perform yet. Returned instead of
/// faking success; `guidance` tells the user the real route today.
#[derive(Clone, PartialEq, Eq)]
pub struct StubError {
    pub action: &'static str,
    pub guidance: String,
}

impl fmt::Display for StubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} is not available in Crabby yet. {}",
            self.action, self.guidance
        )
    }
}
impl std::error::Error for StubError {}

fn stub(action: &'static str, guidance: &str) -> StubError {
    StubError {
        action,
        guidance: guidance.to_string(),
    }
}

/// Owed verification, named in every bundle report: real-hardware
/// accounts smoke on Windows/macOS/Linux (sign-in options, wake
/// lock, fingerprint/face enrollment, profile picture, other
/// users). Owner: chief/hardware. Not claimed done.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware accounts smoke on Windows/macOS/Linux; owner chief/hardware";
pub const MAX_VALIDATION_ISSUES: usize = 64;
pub const MAX_FAMILY_MEMBERS: usize = 64;
const MAX_CONFIG_LINES: usize = 65_536;
const MAX_CONFIG_LINE_BYTES: usize = 8192;
const MAX_CONFIG_EXCESS_SCAN_BYTES: usize = 256 * 1024;

/// Unicode general category Cf (format) characters, by range.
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
/// fillers, Braille blank, Khmer inherent, grapheme joiner,
/// unassigned Specials, and Zl/Zp separators.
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
    text.chars().any(|c| c.is_control() || is_invisible_char(c))
}

/// Bound a hostile string before echoing it: 32 chars verbatim
/// (invisible/control escaped) plus true byte length. Judged
/// from a bounded prefix only.
pub fn bounded_echo(text: &str) -> String {
    let mut chars = text.chars();
    let mut head = String::new();
    for c in chars.by_ref().take(32) {
        if c.is_control() || is_invisible_char(c) {
            head.push_str(&format!("\\u{{{:04x}}}", c as u32));
        } else {
            head.push(c);
        }
    }
    if chars.next().is_none() {
        head
    } else {
        format!("{head}...(>32 chars, {} bytes)", text.len())
    }
}

/// Render at most `max_chars` clean chars; overflow keeps head,
/// true length, and a tail hash so distinct floods stay distinct
/// without unbounded output. Benign in-cap text is exact.
fn bounded_render(text: &str, max_chars: usize) -> String {
    let clean = sanitize(text, max_chars);
    if text.len() <= max_chars.saturating_mul(4).saturating_add(128)
        && text.chars().take(max_chars + 1).count() <= max_chars
        && clean == text.trim()
    {
        return clean;
    }
    // Hash only bounded head/tail material plus length.
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in text.bytes().take(256).chain(
        text.as_bytes()[text.len().saturating_sub(256)..]
            .iter()
            .copied(),
    ) {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{clean}...({} bytes, {hash:016x})", text.len())
}

/// Redact credential material in audit/executor detail as one
/// judgement class: credential-key assignments (glued, spaced,
/// split across words, or whitespace-joined), bearer/basic
/// markers, and URL userinfo (scheme or scheme-relative).
/// Judged on the already-bounded sanitized prefix, after
/// bounded percent/entity decoding of joiners (see
/// `bounded_detail`), so encoded shapes judge like their
/// literal twins. A key is credential material by segment
/// identity, not by merely starting with a needle, so benign
/// secretary/tokenizer/pinpoint/author/authentic/passage
/// assignments and password-policy prose stay exact. The
/// credential-key class is one judgement: segment-exact short
/// keys (pass, pin, pwd, auth, otp, mfa, 2fa, key) plus
/// compound endings (passcode, passkey, secretkey, accesskey,
/// authcode, recoverycode, cookie, session, userpwd, oauth,
/// verification/reset/backup code, seed phrase, ssh/gpg/
/// encryption/signing/master key, keystore/keypair, and any
/// glued compound ending in a long needle or in key/code/
/// phrase over a credential stem). Plural and digit-suffixed
/// spellings (passwords, tokens, pwd2) judge like their base.
/// Ordinary key/code/phrase bearers (monkey, hockey, barcode,
/// zipcode, catchphrase, keyboard) stand. In a multi-
/// segment label a weak/context segment (cookie, session,
/// pass, otp, auth, pin, pwd) judges only as the last
/// segment or before a material segment (cookie-value,
/// session-id), so benign cookie-recipe/session-count/
/// otp-policy/pass-through labels stay exact; a strong
/// segment judges unless a topic segment follows
/// (password-policy). Authorization is a needle in its own
/// right, with a following bearer/basic marker left for the
/// marker judgement so the scheme word stays visible. An
/// assignment value runs to the end of the detail or a real
/// delimiter (comma, semicolon, bracket, next assignment
/// field, or marker), whatever its word shapes: a digit or
/// punctuation mark inside a later passphrase word does not
/// end the secret, and a plain tail after an assignment
/// (token = abc def ghi) is eaten whole, pinned as the
/// accepted fail-closed boundary.
fn redact_detail(text: &str) -> String {
    const NEEDLES: [&str; 30] = [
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
        "cookie",
        "session",
        "token",
        "secret",
        "pass",
        "pin",
        "pwd",
        "auth",
        // otp is judged segment-exact / compound-ending
        // below like the other short keys.
        "otp",
        "mnemonic",
        "mfa",
        "2fa",
        "key",
    ];
    const WEAK: [&str; 8] = [
        "pass", "cookie", "session", "otp", "pin", "pwd", "auth", "key",
    ];
    const TOPIC: [&str; 16] = [
        "policy", "policies", "rules", "count", "menu", "status", "settings", "recipe", "recipes",
        "guide", "help", "info", "page", "expiry", "timeout", "limit",
    ];
    const MATERIAL: [&str; 20] = [
        "hash", "value", "key", "code", "token", "secret", "id", "data", "field", "header",
        "digest", "salt", "cookie", "session", "entry", "material", "store", "pair", "ring",
        "file",
    ];
    fn folded(token: &str) -> String {
        token
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect()
    }
    // Plural/digit-suffixed spelling judges like its base
    // (passwords, cookies, tokens, pwd2, otp2); the base is
    // only a judgement form, never an output rewrite.
    fn base_form(k: &str) -> &str {
        let no_digits = k.trim_end_matches(|c: char| c.is_ascii_digit());
        let base = if no_digits.len() < k.len() {
            no_digits
        } else {
            k
        };
        if base.ends_with('s') && !base.ends_with("ss") {
            &base[..base.len() - 1]
        } else {
            base
        }
    }
    fn credential_folded(k: &str) -> bool {
        fn core(k: &str) -> bool {
            NEEDLES.iter().any(|needle| {
                k == *needle
                    // Glued compound ending in a long needle
                    // (userpassword, authtoken, mycookie,
                    // usersession); short pin/pass only by
                    // exact segment so hairpin/spin/compass
                    // stand.
                    || (needle.len() >= 5 && k.len() > needle.len() && k.ends_with(needle))
            })
                // Short compound endings with no common
                // benign bearer: userpwd, myotp, oauth,
                // usermfa, my2fa.
                || ["pwd", "otp", "auth", "mfa", "2fa"]
                    .iter()
                    .any(|ending| k.len() > ending.len() && k.ends_with(ending))
                // Glued needle plus material suffix
                // (sessionid, tokenhash, authheader,
                // cookievalue, keystore, keypair); a topic
                // or ordinary suffix stands (sessioncount,
                // cookierecipe, secretary, tokenizer,
                // keyboard, keynote).
                || NEEDLES.iter().any(|needle| {
                    k.strip_prefix(needle).is_some_and(|rest| {
                        MATERIAL.contains(&rest) || NEEDLES.contains(&rest)
                    })
                })
                // Compound key/code/phrase endings over a
                // credential stem judge as one class
                // (sshkey, encryptionkey, masterkey,
                // verificationcode, resetcode, backupcode,
                // seedphrase), not by enumerating stems.
                // Ordinary bearers of those endings stand:
                // monkey/hockey/donkey/turkey/whiskey/
                // turnkey, barcode/zipcode/postcode/
                // areacode/countrycode/sourcecode,
                // catchphrase.
                || k.strip_suffix("key").is_some_and(|stem| {
                    stem.len() >= 2
                        && !matches!(
                            stem,
                            "mon" | "hoc" | "don" | "tur" | "whis" | "turn" | "low"
                        )
                })
                || k.strip_suffix("code").is_some_and(|stem| {
                    stem.len() >= 3
                        && !matches!(
                            stem,
                            "bar"
                                | "zip"
                                | "post"
                                | "area"
                                | "country"
                                | "source"
                                | "dress"
                                | "html"
                                | "uni"
                                | "morse"
                        )
                })
                || k.strip_suffix("phrase")
                    .is_some_and(|stem| {
                        stem.len() >= 3 && !matches!(stem, "catch" | "para")
                    })
        }
        core(k) || {
            let base = base_form(k);
            base != k && core(base)
        }
    }
    fn weak_segment(seg: &str) -> bool {
        WEAK.contains(&seg) || WEAK.contains(&base_form(seg))
    }
    fn credential_key(token: &str) -> bool {
        // Segment identity: split on non-alphanumerics and
        // camel humps; any exact segment, or the joined
        // segments, may be the needle (api_key, apiKey,
        // pass-word). A single ordinary segment that merely
        // starts with a needle (secretary, tokenizer,
        // pinpoint, passwordpolicy) is benign.
        let mut segments: Vec<String> = Vec::new();
        let mut cur = String::new();
        let mut prev_lower = false;
        for c in token.chars() {
            if c.is_ascii_alphanumeric() {
                if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
                    segments.push(std::mem::take(&mut cur));
                }
                prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
                cur.push(c.to_ascii_lowercase());
            } else {
                if !cur.is_empty() {
                    segments.push(std::mem::take(&mut cur));
                }
                prev_lower = false;
            }
        }
        if !cur.is_empty() {
            segments.push(cur);
        }
        if credential_folded(&segments.concat()) {
            return true;
        }
        if segments.len() <= 1 {
            return segments.first().is_some_and(|seg| credential_folded(seg));
        }
        // Multi-segment label: a needle as the last segment
        // judges (user-password, session-cookie); a strong
        // needle judges unless a topic segment follows
        // (password-hash, not password-policy); a weak/
        // context needle judges only before a material
        // segment (cookie-value, session-id, not
        // cookie-recipe, session-count, pass-through).
        segments.iter().enumerate().any(|(i, seg)| {
            if !credential_folded(seg) {
                return false;
            }
            match segments.get(i + 1) {
                None => true,
                Some(next) if TOPIC.contains(&next.as_str()) => false,
                Some(next) if weak_segment(seg) => {
                    MATERIAL.contains(&next.as_str()) || credential_folded(next)
                }
                Some(_) => true,
            }
        })
    }
    fn word_end(text: &str) -> usize {
        text.find(|c: char| {
            c.is_whitespace() || matches!(c, '=' | ':' | ',' | ';' | ')' | ']' | '}' | '+')
        })
        .unwrap_or(text.len())
    }
    fn quoted_end(value: &str) -> Option<usize> {
        let quote = value.chars().next()?;
        if !matches!(quote, '"' | '\'') {
            return None;
        }
        // Redact through the unescaped closing quote; an
        // escaped quote does not end the value.
        let mut escaped = false;
        for (i, c) in value.char_indices().skip(1) {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == quote {
                return Some(i + c.len_utf8());
            }
        }
        Some(value.len())
    }
    fn value_end(value: &str) -> usize {
        quoted_end(value).unwrap_or_else(|| {
            value
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}'))
                .unwrap_or(value.len())
        })
    }
    // Assignment-value extent: the value runs to the end of
    // the detail or a real delimiter, whatever its word
    // shapes. A digit or punctuation mark inside a later
    // passphrase word does not end the secret (password =
    // correct horse2 battery, password = correct horse
    // battery!), and a plain tail is eaten whole (token =
    // abc def ghi, pinned accepted boundary). Extension
    // stops only at a comma/semicolon/bracket delimiter, a
    // following assignment field (word glued to '=' or
    // ':'), a following credential key, or a bearer/basic
    // marker, so multi-field detail (password=hunter2
    // token: abc) keeps its later fields judged on their
    // own.
    fn passphrase_end(value: &str, first_end: usize) -> usize {
        let mut end = first_end;
        loop {
            let tail = &value[end..];
            let gap_len = tail.len() - tail.trim_start_matches([' ', '\t']).len();
            if gap_len == 0 || end + gap_len >= value.len() {
                return end;
            }
            let next = &value[end + gap_len..];
            let next_end = value_end(next);
            let next_word = &next[..next_end];
            if next_word.is_empty()
                || matches!(folded(next_word).as_str(), "bearer" | "basic")
                || credential_key(next_word)
                || next[next_end..].starts_with(|c: char| matches!(c, '=' | ':'))
            {
                return end;
            }
            end += gap_len + next_end;
        }
    }
    // Userinfo authority at the start of `rest` after a
    // scheme or scheme-relative marker: returns the byte
    // range of the userinfo to replace.
    fn userinfo_range(rest: &str) -> Option<(usize, usize)> {
        let authority_start = if let Some(pos) = rest.find("://") {
            if pos > word_end(rest) {
                return None;
            }
            pos + 3
        } else if rest.starts_with("//") {
            2
        } else {
            return None;
        };
        let after = &rest[authority_start..];
        // Authority ends at the first path/query/fragment
        // marker or prose delimiter; userinfo runs to the
        // last '@' inside it, so a password containing '@'
        // (user:p@ss@host) cannot leak its tail.
        let authority_end = after
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(after.len());
        let at = after[..authority_end].rfind('@')?;
        if at == 0 {
            return None;
        }
        Some((authority_start, authority_start + at))
    }

    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some((start, end)) = userinfo_range(rest) {
            out.push_str(&rest[..start]);
            out.push_str("[redacted]");
            rest = &rest[end..];
            continue;
        }
        // Candidate key: one word, or up to three words whose
        // joined folding is a credential key (pass word,
        // api key, private key, auth key split across
        // tokens). A bearer/basic marker never joins (Basic
        // password is marker plus value, not a split key),
        // and a following word that is itself a credential
        // key is judged on its own, never swallowed into
        // the joined key.
        let first_end = word_end(rest);
        let first = &rest[..first_end];
        let mut key_end = first_end;
        let mut is_key = credential_key(first);
        let marker = matches!(folded(first).as_str(), "bearer" | "basic");
        if !marker {
            let mut joined = folded(first);
            let mut cursor = first_end;
            for _ in 0..2 {
                let gap = &rest[cursor..];
                let gap_len = gap.len() - gap.trim_start().len();
                if gap_len == 0 || cursor + gap_len >= rest.len() {
                    break;
                }
                let next = &rest[cursor + gap_len..];
                let next_end = word_end(next);
                // A material word that completes a compound
                // key joins it (auth key, api key, master
                // key) even though bare key now judges on
                // its own; any other credential word is
                // judged on its own, never swallowed.
                let candidate = format!("{joined}{}", folded(&next[..next_end]));
                if next_end == 0
                    || (credential_key(&next[..next_end])
                        && !(MATERIAL.contains(&folded(&next[..next_end]).as_str())
                            && credential_folded(&candidate)))
                {
                    break;
                }
                joined.push_str(&folded(&next[..next_end]));
                cursor += gap_len + next_end;
                // Split-word joining is stem-judged, so two
                // benign words that merely glue into a
                // key/code/phrase ending (banana hockey)
                // never become a key: the joined form must
                // be an exact needle, start from a needle,
                // or be a credential stem plus key/code/
                // phrase (verification code, seed phrase,
                // master key, factor code).
                let stem_join = matches!(
                    folded(&next[..next_end]).as_str(),
                    "key" | "code" | "phrase"
                ) && matches!(
                    folded(first).as_str(),
                    "api"
                        | "private"
                        | "public"
                        | "verification"
                        | "seed"
                        | "reset"
                        | "backup"
                        | "master"
                        | "ssh"
                        | "gpg"
                        | "encryption"
                        | "signing"
                        | "recovery"
                        | "security"
                        | "login"
                        | "confirmation"
                        | "factor"
                        | "host"
                        | "device"
                        | "license"
                        | "product"
                        | "activation"
                );
                if credential_folded(&joined)
                    && (!is_key || NEEDLES.contains(&joined.as_str()))
                    && (NEEDLES.contains(&joined.as_str())
                        || credential_folded(&folded(first))
                        || stem_join)
                {
                    key_end = cursor;
                    is_key = true;
                    break;
                }
                if joined.len() > 32 {
                    break;
                }
            }
        }
        if (is_key || marker) && key_end < rest.len() {
            let after_key = &rest[key_end..];
            // Separator shapes: glued =/:, spaced =/:,
            // form-encoded '+', or whitespace alone before
            // the value.
            let sep_len = after_key.len()
                - after_key
                    .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '=' | ':' | '+'))
                    .len();
            let has_assignment_sep = after_key[..sep_len].chars().any(|c| matches!(c, '=' | ':'));
            let value = &after_key[sep_len..];
            if sep_len > 0 && !value.is_empty() {
                // Whitespace-joined prose guard: a credential
                // word followed by a topic/status phrase is
                // prose, not a value (password policy
                // updated, password changed today, token
                // count = 3, cookie recipe updated, session
                // count = 3, otp policy updated, basic
                // settings, basic credentials are stored).
                // A topic word alone after the key/marker is
                // the same prose shape. Assignment separators
                // and quoted values always redact; a basic
                // marker redacts its value however short or
                // plain (Basic abc123, Basic password) unless
                // the same prose guard judges it a topic
                // phrase, and a bearer marker always redacts.
                // An authorization key whose value opens with
                // a bearer/basic marker leaves the marker for
                // its own judgement (Authorization: Basic
                // [redacted]).
                let v_end = value_end(value);
                let v_word = &value[..v_end];
                let after_value = value[v_end..].trim_start();
                let scheme_marker = is_key
                    && matches!(folded(v_word).as_str(), "bearer" | "basic")
                    && quoted_end(value).is_none();
                let after_word_end = word_end(after_value);
                let first_folded = folded(first);
                // Weak context / plural key plus an alphabetic
                // phrase is prose (cookie banner shown, pin
                // drop location, key feature list, tokens
                // expire soon, passwords are hashed); its
                // whitespace credential value must be
                // credential-shaped, assignment always
                // redacts. Pinned boundary, not hidden.
                let weak_context = is_key
                    && key_end == first_end
                    && (matches!(
                        base_form(&first_folded),
                        "cookie" | "session" | "otp" | "auth" | "pin" | "key"
                    ) || (first_folded.ends_with('s')
                        && credential_folded(base_form(&first_folded))));
                let prose = scheme_marker
                    || (!has_assignment_sep
                        && folded(first) != "bearer"
                        && quoted_end(value).is_none()
                        && v_word.chars().all(|c| c.is_ascii_alphabetic())
                        && !after_value.starts_with(|c: char| matches!(c, ',' | ';'))
                        && (TOPIC.contains(&folded(v_word).as_str())
                            || (!after_value.is_empty()
                                && (folded(v_word).ends_with("ed")
                                    || after_value
                                        .starts_with(|c: char| matches!(c, '=' | ':'))
                                    // Credential noun plus copula
                                    // is prose about credentials,
                                    // not a value (basic
                                    // credentials are stored).
                                    || (credential_key(v_word)
                                        && matches!(
                                            folded(&after_value[..after_word_end])
                                                .as_str(),
                                            "are" | "is" | "was" | "were" | "have"
                                                | "has" | "been"
                                        ))
                                    // Copula plus participle is
                                    // prose (token is stored);
                                    // copula plus a plain word
                                    // still redacts.
                                    || (matches!(
                                        folded(v_word).as_str(),
                                        "are" | "is" | "was" | "were" | "have" | "has"
                                            | "been"
                                    ) && folded(&after_value[..after_word_end])
                                        .ends_with("ed"))
                                    || (weak_context
                                        && !MATERIAL.contains(&folded(v_word).as_str())
                                        && !credential_key(v_word))))));
                if prose && credential_key(v_word) {
                    // Prose about credentials (basic
                    // credentials are stored): copy the
                    // credential noun through so it is not
                    // re-judged as a key over the copula.
                    out.push_str(&rest[..key_end + sep_len + v_end]);
                    rest = &value[v_end..];
                    continue;
                }
                if !prose {
                    // Credential-key values may be multi-word
                    // passphrases; marker values are one word.
                    let extent = if is_key && quoted_end(value).is_none() {
                        passphrase_end(value, v_end)
                    } else {
                        v_end
                    };
                    out.push_str(&rest[..key_end + sep_len]);
                    out.push_str("[redacted]");
                    rest = &value[extent..];
                    continue;
                }
            }
        }
        // Copy one word plus its separator.
        let advance = if first_end == 0 {
            rest.chars().next().map(char::len_utf8).unwrap_or(0)
        } else {
            first_end
                + rest[first_end..]
                    .chars()
                    .next()
                    .map(char::len_utf8)
                    .unwrap_or(0)
        };
        out.push_str(&rest[..advance]);
        rest = &rest[advance..];
    }
    out
}

/// Decode percent/entity joiners before credential
/// judgement, bounded: at most three passes over the
/// already-bounded prefix, each pass no longer than its
/// input, so double-encoded shapes (password%253Dhunter2)
/// judge like their literal twins and floods stay linear.
/// Percent escapes, numeric entities (decimal/hex, with or
/// without the closing semicolon), common named separator
/// entities, and backslash u/x escapes decode when they
/// spell printable ASCII. A malformed escape in credential
/// position fails closed: it becomes an assignment
/// separator, so password%zzhunter2 and password&#zz;hunter2
/// redact instead of copying through; malformed escapes
/// elsewhere (100% sure) stay exact. Fullwidth compatibility
/// separators fold to their ASCII twins before judgement, so
/// password with a fullwidth equals/colon redacts like the
/// ASCII spelling; fullwidth letters stay as written.
fn decode_encoded_joiners(text: &str) -> String {
    fn printable(code: u32) -> Option<char> {
        char::from_u32(code).filter(|c| matches!(c, ' '..='~' | '\t'))
    }
    fn hex_val(bytes: &[u8]) -> Option<u32> {
        let mut value: u32 = 0;
        for b in bytes {
            value = value * 16 + char::from(*b).to_digit(16)?;
        }
        Some(value)
    }
    fn named_entity(name: &str) -> Option<char> {
        match name.to_ascii_lowercase().as_str() {
            "equals" => Some('='),
            "colon" => Some(':'),
            "tab" | "nbsp" => Some(' '),
            "newline" => Some(' '),
            "sol" => Some('/'),
            "commat" => Some('@'),
            "semi" => Some(';'),
            "comma" => Some(','),
            "hyphen" | "dash" => Some('-'),
            "lowbar" => Some('_'),
            "period" => Some('.'),
            "plus" => Some('+'),
            "percnt" => Some('%'),
            "amp" => Some('&'),
            "num" => Some('#'),
            _ => None,
        }
    }
    // One decoding pass; also reports whether anything
    // changed so iteration stops at a fixed point.
    fn pass(text: &str) -> (String, bool) {
        let bytes = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut changed = false;
        let mut i = 0;
        while i < bytes.len() {
            let rest = &text[i..];
            // Fullwidth compatibility separator folds to its
            // ASCII twin (equals, colon, plus, comma,
            // semicolon, brackets, hyphen, underscore, dot,
            // percent, ampersand, ideographic space).
            if let Some(c) = rest.chars().next() {
                let folded = match c {
                    '\u{ff1d}' => Some('='),
                    '\u{ff1a}' => Some(':'),
                    '\u{ff0b}' => Some('+'),
                    '\u{ff0c}' => Some(','),
                    '\u{ff1b}' => Some(';'),
                    '\u{ff08}' => Some('('),
                    '\u{ff09}' => Some(')'),
                    '\u{ff3b}' => Some('['),
                    '\u{ff3d}' => Some(']'),
                    '\u{ff5b}' => Some('{'),
                    '\u{ff5d}' => Some('}'),
                    '\u{ff0d}' => Some('-'),
                    '\u{ff3f}' => Some('_'),
                    '\u{ff0e}' => Some('.'),
                    '\u{ff05}' => Some('%'),
                    '\u{ff06}' => Some('&'),
                    '\u{3000}' => Some(' '),
                    _ => None,
                };
                if let Some(folded) = folded {
                    out.push(folded);
                    i += c.len_utf8();
                    changed = true;
                    continue;
                }
            }
            // Percent escape.
            if rest.starts_with('%') {
                if i + 3 <= bytes.len() {
                    if let Some(c) = hex_val(&bytes[i + 1..i + 3]).and_then(printable) {
                        out.push(c);
                        i += 3;
                        changed = true;
                        continue;
                    }
                }
                out.push('%');
                i += 1;
                continue;
            }
            // Numeric / named entity.
            if rest.starts_with("&#") {
                let body = &rest[2..];
                let (digits, radix) = if let Some(hex) = body.strip_prefix(['x', 'X']) {
                    (
                        hex.chars()
                            .take_while(|c| c.is_ascii_hexdigit())
                            .collect::<String>(),
                        16,
                    )
                } else {
                    (
                        body.chars()
                            .take_while(|c| c.is_ascii_digit())
                            .collect::<String>(),
                        10,
                    )
                };
                if !digits.is_empty() && digits.len() <= 6 {
                    if let Some(c) = u32::from_str_radix(&digits, radix).ok().and_then(printable) {
                        let mut consumed = 2 + digits.len() + usize::from(radix == 16);
                        if rest[consumed..].starts_with(';') {
                            consumed += 1;
                        }
                        out.push(c);
                        i += consumed;
                        changed = true;
                        continue;
                    }
                }
                out.push('&');
                i += 1;
                continue;
            }
            if rest.starts_with('&') {
                let name: String = rest[1..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphabetic())
                    .collect();
                if !name.is_empty() && rest[1 + name.len()..].starts_with(';') {
                    if let Some(c) = named_entity(&name) {
                        out.push(c);
                        i += 1 + name.len() + 1;
                        changed = true;
                        continue;
                    }
                }
                out.push('&');
                i += 1;
                continue;
            }
            // Backslash u/x escape.
            if rest.starts_with("\\u") || rest.starts_with("\\x") {
                let width = if rest.starts_with("\\u") { 4 } else { 2 };
                if i + 2 + width <= bytes.len() {
                    if let Some(c) = hex_val(&bytes[i + 2..i + 2 + width]).and_then(printable) {
                        out.push(c);
                        i += 2 + width;
                        changed = true;
                        continue;
                    }
                }
                out.push('\\');
                i += 1;
                continue;
            }
            let c = rest.chars().next().unwrap_or('\0');
            out.push(c);
            i += c.len_utf8();
        }
        (out, changed)
    }
    let mut current = text.to_string();
    for _ in 0..3 {
        let (next, changed) = pass(&current);
        current = next;
        if !changed {
            break;
        }
    }
    // Malformed escapes left in credential position fail
    // closed as assignment separators. Judged on the word
    // immediately before the escape marker.
    let mut out = String::with_capacity(current.len());
    let mut rest = current.as_str();
    while !rest.is_empty() {
        let marker = rest.find(['%', '&']);
        let Some(pos) = marker else {
            out.push_str(rest);
            break;
        };
        let before = &rest[..pos];
        // Advance past the separator char itself, however
        // wide it is: a multibyte char immediately before a
        // malformed escape must not land inside that char.
        let word_start = before
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .map(|(p, c)| p + c.len_utf8())
            .unwrap_or(0);
        let word = &before[word_start..];
        // Probe the word as a key through the same
        // judgement the detail sink applies.
        let credential_position = !word.is_empty()
            && redact_detail(&format!("{word} hunter2")) != format!("{word} hunter2");
        out.push_str(before);
        if credential_position {
            out.push('=');
            // Skip the marker, any entity scaffolding, the
            // malformed escape body, and a trailing
            // semicolon, so no delimiter inside the escape
            // can strand the value after it
            // (password%3;hunter2, password&#zz;hunter2).
            let tail = &rest[pos..];
            let scaffold = if tail.starts_with("&#x") || tail.starts_with("&#X") {
                3
            } else if tail.starts_with("&#") {
                2
            } else {
                1
            };
            let body_len = tail[scaffold..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric())
                .map(char::len_utf8)
                .sum::<usize>();
            let mut skip = scaffold + body_len;
            if tail[skip..].starts_with(';') {
                skip += 1;
            }
            rest = &tail[skip..];
        } else {
            let c = rest[pos..].chars().next().unwrap_or('%');
            out.push(c);
            rest = &rest[pos + c.len_utf8()..];
        }
    }
    out
}

fn bounded_detail(text: &str, max_chars: usize) -> String {
    // Control/invisible material becomes a separator before
    // sanitizing, so tab-joined or filler-joined credential
    // shapes judge like their spaced twins instead of being
    // glued into one token. Only a bounded prefix is read.
    let separated: String = text
        .chars()
        .take(max_chars.saturating_mul(4).saturating_add(64))
        .map(|c| {
            if c.is_control() || is_invisible_char(c) {
                ' '
            } else {
                c
            }
        })
        .collect();
    let clean = sanitize(&separated, max_chars * 2);
    let decoded = decode_encoded_joiners(&clean);
    let redacted = redact_detail(&decoded);
    redacted.chars().take(max_chars).collect()
}

/// Redact one argv for Debug: credential material inside an
/// argument, and the argument(s) following a credential key
/// or bearer/basic marker, never echo. Key-only judgement
/// runs on the decoded form, so encoded key/marker args
/// (--pass%77ord, --password%zz, --bear%65r) consume their
/// following element like their literal twins, while benign
/// encoded args (--pass%61ge, hello) stay verbatim and
/// consume nothing. A key-only credential arg (--password,
/// --pass, --otp, --cookie, password) redacts the following
/// element whatever its shape, dash-leading included
/// (["password", "-hunter2"]), then every following plain
/// element as one multi-word passphrase (["password",
/// "correct", "horse"] redacts both words), stopping at a
/// later flag or assignment element, which is then judged
/// on its own; that extent is the pinned fail-closed
/// boundary. A marker-only arg (Basic, Bearer) redacts
/// exactly the following element. A space-containing key
/// arg carries its value inside the same element (password
/// hunter2, pass hunter2) and does not consume the
/// following benign element.
fn bounded_argv(argv: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    // Following elements to redact: one for a marker,
    // passphrase extent for a credential key. The first
    // passphrase element is the value position and redacts
    // whatever its shape; later plain elements continue it.
    let mut redact_one = false;
    let mut redact_passphrase = false;
    let mut passphrase_started = false;
    for arg in argv.iter().take(8) {
        if redact_one {
            out.push("[redacted]".to_string());
            redact_one = false;
            continue;
        }
        if redact_passphrase {
            if !passphrase_started {
                out.push("[redacted]".to_string());
                passphrase_started = true;
                continue;
            }
            let plain = !arg.starts_with('-') && !arg.contains(['=', ':']);
            if plain {
                out.push("[redacted]".to_string());
                continue;
            }
            redact_passphrase = false;
            passphrase_started = false;
        }
        let detail = bounded_detail(arg, 128);
        // Judge key-only shape on the decoded, separator-
        // folded form, bounded like the detail sink.
        let separated: String = arg
            .chars()
            .take(576)
            .map(|c| {
                if c.is_control() || is_invisible_char(c) {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        let judged = decode_encoded_joiners(&sanitize(&separated, 256));
        let trimmed = judged.trim().trim_start_matches('-');
        let key = trimmed
            .split(|c: char| matches!(c, '=' | ':' | '+' | ' ' | '\t'))
            .next()
            .unwrap_or("");
        let folded_key: String = key
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let marker = matches!(folded_key.as_str(), "bearer" | "basic");
        // Key-only shape: nothing after the key but trailing
        // separators. A value inside the same element,
        // spaced or assigned, is judged in place by the
        // detail sink and consumes nothing.
        let after_key = &trimmed[key.len()..];
        let key_only = after_key
            .chars()
            .all(|c| matches!(c, '=' | ':' | '+' | '-' | '_' | '.'));
        let credential =
            !key.is_empty() && redact_detail(&format!("{key} hunter2")) != format!("{key} hunter2");
        if key_only && (marker || credential) {
            if marker {
                redact_one = true;
            } else {
                redact_passphrase = true;
                passphrase_started = false;
            }
            out.push(detail);
        } else if detail.contains("[redacted]")
            || arg.chars().count() > 128
            || arg.chars().any(|c| c.is_control() || is_invisible_char(c))
        {
            out.push(detail);
        } else {
            // Benign arg verbatim, encoded spelling included.
            out.push(arg.trim().to_string());
        }
    }
    out
}

fn sanitize(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars.saturating_mul(4).saturating_add(64))
        .filter(|c| !c.is_control() && !is_invisible_char(*c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

// ---------- /etc/passwd + /etc/group readout (read-only, safe) ----------

/// One `/etc/passwd` line. Note what is absent: the password field
/// (field 2, normally `x`) is parsed past and never stored.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    /// GECOS field, first comma-separated part (full name), sanitized.
    pub full_name: String,
    pub home: String,
    pub shell: String,
}

impl PasswdEntry {
    /// Human login account: regular uid range and a real shell.
    /// Mirrors the filter in `settings.rs::parse_passwd`.
    pub fn is_human(&self) -> bool {
        // Absolute home + absolute real shell (proof36): a
        // relative shell, a nologin lookalike, or no home is
        // not a human login account.
        if self.shell.len() > 256 || self.home.len() > 512 {
            return false;
        }
        let shell_base = self.shell.rsplit('/').next().unwrap_or("");
        (1000..60000).contains(&self.uid)
            && self.home.starts_with('/')
            && self.shell.starts_with('/')
            && !matches!(
                shell_base,
                "" | "nologin" | "false" | "true" | "halt" | "shutdown" | "sync"
            )
            && !shell_base.starts_with("nologin")
    }
}

/// Parse `/etc/passwd` text. Malformed lines are skipped, never a
/// panic; at most 4096 entries are kept so a hostile/huge file
/// cannot balloon memory. Sorted by uid, duplicate names keep first.
pub fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
    fn canonical_id(v: &str) -> Option<u32> {
        if v.is_empty()
            || v.len() > 10
            || !v.bytes().all(|b| b.is_ascii_digit())
            || (v.len() > 1 && v.starts_with('0'))
        {
            return None;
        }
        v.parse().ok()
    }
    // Numeric denotation of a uid field, strtoul-style as
    // the system passwd parsers read it: leading C
    // whitespace (the full isspace set — space, tab,
    // newline, vertical tab, form feed, carriage return;
    // Rust's is_ascii_whitespace omits vertical tab), an
    // optional sign, decimal digits (leading zeros
    // included), trailing C whitespace. The magnitude
    // accumulates in u64 (unsigned long) and saturates on
    // overflow: strtoul returns ULONG_MAX whatever the
    // sign, it does not wrap modulo 2^32 for arbitrarily
    // long digit strings. Within that bound the sign is
    // applied modulo 2^64 and the result truncated to
    // uid_t (modulo 2^32), so `4294968296` and
    // `-4294966296` both denote 1000 while a saturating
    // spelling denotes 4294967295. Identity evidence is
    // judged by this denotation, so a second name for a
    // kept uid cannot hide behind a non-canonical spelling
    // (`01000`, `+1000`, ` 1000`, `1000 `); canonical
    // spelling above is still required for a row to be
    // kept. No allocation, one linear scan of the
    // already-materialised field.
    fn denoted_id(v: &str) -> Option<u32> {
        fn is_c_space(b: u8) -> bool {
            matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
        }
        let bytes = v.as_bytes();
        let mut i = 0;
        while i < bytes.len() && is_c_space(bytes[i]) {
            i += 1;
        }
        let negative = match bytes.get(i) {
            Some(b'+') => {
                i += 1;
                false
            }
            Some(b'-') => {
                i += 1;
                true
            }
            _ => false,
        };
        let digits_start = i;
        let mut value: u64 = 0;
        let mut overflow = false;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            if !overflow {
                match value
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(bytes[i] - b'0')))
                {
                    Some(v) => value = v,
                    None => overflow = true,
                }
            }
            i += 1;
        }
        if i == digits_start {
            return None;
        }
        while i < bytes.len() && is_c_space(bytes[i]) {
            i += 1;
        }
        if i != bytes.len() {
            return None;
        }
        if overflow {
            // strtoul saturation: ULONG_MAX regardless of
            // sign, truncated to uid_t.
            return Some(u32::MAX);
        }
        let value = if negative {
            value.wrapping_neg()
        } else {
            value
        };
        Some(value as u32)
    }
    // Indexed live set with tombstones: every line used to
    // scan `out` for its name and uid (and retain-scan on a
    // poison), so a hostile file cycling entries under the
    // 4096 cap was lines x cap. Semantics unchanged: the cap
    // counts live entries, a poisoned entry's name is freed
    // (it left `out`), and its uid stays poisoned.
    let mut out: Vec<Option<PasswdEntry>> = Vec::new();
    let mut live = 0usize;
    let mut live_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut live_uid_slot: std::collections::HashMap<u32, usize> = std::collections::HashMap::new();
    // Two names sharing one uid is ambiguous identity
    // (proof36): both rows are poisoned, never first-wins.
    let mut poisoned_uids: std::collections::HashSet<u32> = std::collections::HashSet::new();
    // Identity evidence from rows that cannot be kept (over
    // the line-length cap, malformed tail fields): name/uid
    // still count, so a later distinct-name row for the same
    // uid is poisoned instead of silently winning, and an
    // earlier live row is poisoned by such a row (Remy
    // #2433). Capped like the live set; past the cap the uid
    // is poisoned outright (fail closed), so evidence
    // retention stays bounded.
    let mut evidence: std::collections::HashMap<u32, String> = std::collections::HashMap::new();
    // Bound lines that may add entries (65,536 rows is far
    // past any real passwd and matches parse_admin_members),
    // and seal additions once the live cap is reached. Rows
    // past either bound are still scanned cheaply for
    // duplicate-uid evidence against the live set (name/uid/
    // gid are fields 1/3/4, before any gecos flood, and
    // nothing is allocated for a non-matching row): a bound
    // must not shield a second name for a kept uid and
    // present the first as unambiguous (Remy #2433). The
    // scan is linear in the already-materialised text and
    // stops once no live entry remains to poison.
    let mut sealed = false;
    for (idx, line) in text.lines().enumerate() {
        if idx >= 65_536 || live >= 4096 {
            sealed = true;
        }
        if sealed && live == 0 {
            break;
        }
        // Fields are pulled from the iterator, not collected:
        // a line of millions of colons must not allocate a
        // Vec per row. Only the identity fields are read
        // until a row is known addable.
        let mut fields = line.split(':');
        let (Some(name), Some(_passwd), Some(uid_s)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let gid_s = fields.next();
        // Evidence by denotation, keeping by canonical
        // spelling (Remy #2449): a non-canonical spelling
        // still claims the uid it denotes.
        let canonical_uid = canonical_id(uid_s);
        let Some(uid) = denoted_id(uid_s) else {
            continue;
        };
        if poisoned_uids.contains(&uid) {
            continue;
        }
        // Judge the name/uid pair as identity evidence
        // before gid canonicalisation and name-validity /
        // live-name gating (Remy #2449): a second name for
        // a kept uid poisons it whatever shielded the
        // claiming row (bad or missing gid, whitespace or
        // over-long name, name already live under another
        // uid). Same name + same uid is the same identity
        // and keeps the first row.
        if let Some(&slot) = live_uid_slot.get(&uid) {
            let same = out[slot].as_ref().map(|e| e.name == name).unwrap_or(false);
            if !same {
                live_uid_slot.remove(&uid);
                poisoned_uids.insert(uid);
                evidence.remove(&uid);
                if let Some(entry) = out[slot].take() {
                    live_names.remove(&entry.name);
                    live -= 1;
                }
            }
            continue;
        }
        if let Some(seen) = evidence.get(&uid) {
            if seen != name {
                poisoned_uids.insert(uid);
                evidence.remove(&uid);
                continue;
            }
            // Same name as the unkept evidence row: this row
            // may still be kept on its own merits below.
        }
        if name.len() > 64 {
            // Over the name cap the claiming name is not
            // retained as evidence; poison the uid outright
            // (fail closed, bounded retention).
            poisoned_uids.insert(uid);
            evidence.remove(&uid);
            continue;
        }
        if canonical_uid.is_none() {
            // Non-canonical uid spelling: the row denotes
            // this uid as evidence (judged above) but can
            // never itself be kept. Record bounded evidence
            // so a later distinct-name canonical row for the
            // same uid is poisoned instead of winning.
            if !sealed {
                if evidence.len() >= 4096 && !evidence.contains_key(&uid) {
                    poisoned_uids.insert(uid);
                } else {
                    evidence.entry(uid).or_insert_with(|| name.to_string());
                }
            }
            continue;
        }
        let gid = gid_s.and_then(canonical_id);
        if name.is_empty()
            || name
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || is_invisible_char(c))
            || live_names.contains(name)
            || gid.is_none()
        {
            // Unkept row (invalid/duplicate-live name, bad
            // or missing gid): its name/uid still count as
            // identity evidence, bounded like the tail-
            // malformed path below.
            if !sealed {
                if evidence.len() >= 4096 && !evidence.contains_key(&uid) {
                    poisoned_uids.insert(uid);
                } else {
                    evidence.entry(uid).or_insert_with(|| name.to_string());
                }
            }
            continue;
        }
        let gid = gid.expect("checked above");
        // Addable only within the bounds and the line-length
        // cap: every kept field is capped below (name 64,
        // home 512, shell 256, gecos display 128 chars), so
        // a longer row can only be malformed or carry a
        // gecos no display can use whole. Such a row is not
        // kept, but its identity evidence above still
        // counts.
        let tail: Option<[&str; 3]> = if !sealed && line.len() <= 4096 {
            match (fields.next(), fields.next(), fields.next(), fields.next()) {
                (Some(e), Some(g), Some(h), None) => Some([e, g, h]),
                _ => None,
            }
        } else {
            None
        };
        let Some([gecos, home, shell]) = tail.filter(|[_, home, shell]| {
            home.len() <= 512
                && shell.len() <= 256
                && !has_forbidden_text_char(home)
                && !shell
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || is_invisible_char(c))
        }) else {
            if !sealed {
                // Future rows may still be added, so remember
                // this identity (bounded; overflow poisons).
                if evidence.len() >= 4096 && !evidence.contains_key(&uid) {
                    poisoned_uids.insert(uid);
                } else {
                    evidence.entry(uid).or_insert_with(|| name.to_string());
                }
            }
            continue;
        };
        // Periodic tombstone compaction (chief1111, Remy
        // #2356 note): poison cycles left one dead slot per
        // poisoned entry, so `out` grew with the hostile
        // file even though live entries stay under the cap.
        // Compacting when dead slots dominate bounds it by
        // ~2x the live cap; live order, the name set, and
        // poisoned uids are untouched, only slot indices
        // are rebuilt.
        if out.len() >= 8192 && live * 2 < out.len() {
            out.retain(|e| e.is_some());
            live_uid_slot.clear();
            for (slot, entry) in out.iter().enumerate() {
                if let Some(entry) = entry {
                    live_uid_slot.insert(entry.uid, slot);
                }
            }
        }
        evidence.remove(&uid);
        live_names.insert(name.to_string());
        live_uid_slot.insert(uid, out.len());
        live += 1;
        out.push(Some(PasswdEntry {
            name: name.to_string(),
            uid,
            gid,
            full_name: sanitize(gecos.split(',').next().unwrap_or(""), 128),
            home: home.to_string(),
            shell: shell.to_string(),
        }));
    }
    let mut out: Vec<PasswdEntry> = out.into_iter().flatten().collect();
    out.sort_by_key(|e| e.uid);
    out
}

/// Members of the administrator groups (`sudo`, `wheel`, `admin`)
/// from `/etc/group` text: `name:passwd:gid:member,member`.
pub fn parse_admin_members(group_text: &str) -> BTreeSet<String> {
    // Exact rows only, and a duplicated admin group is
    // ambiguous: its members are not unioned (fail closed).
    let mut by_group: Vec<(&str, Vec<String>)> = Vec::new();
    // Set, not Vec: a hostile group file pushes one poison
    // marker per duplicate/bad-gid admin line (chief1111).
    let mut poisoned: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (idx, line) in group_text.lines().enumerate() {
        if idx >= 65_536 {
            // Past the scan bound no group is added, but a
            // second row for an already-kept admin group is
            // still ambiguity evidence and poisons it: the
            // bound must not shield a duplicate group (same
            // shape as parse_passwd, Remy #2433 note). Prefix
            // check only, nothing allocated; a malformed
            // tail past the bound fails closed.
            if by_group.iter().all(|(g, _)| poisoned.contains(g)) {
                break;
            }
            for group in ["sudo", "wheel", "admin"] {
                if line.len() > group.len()
                    && line.starts_with(group)
                    && line.as_bytes()[group.len()] == b':'
                    && by_group.iter().any(|(g, _)| *g == group)
                {
                    poisoned.insert(group);
                }
            }
            continue;
        }
        // Iterator fields, not a collect (chief1541): a
        // colon-flood line must not allocate per row. No line
        // length skip here: a member flood is capped below
        // (4,096 kept), and skipping the whole row would
        // also drop the legitimate members at its head.
        // Admin-group name check before the field-count
        // match (Remy #2449): a duplicated admin group
        // shielded by a malformed tail within the bound
        // (extra or missing fields) is still ambiguity
        // evidence and poisons the group, mirroring the
        // past-bound prefix path. Recording the poison
        // also stops a later well-formed row resurrecting
        // a group whose first row was malformed.
        let admin_group = ["sudo", "wheel", "admin"].into_iter().find(|group| {
            line.len() > group.len()
                && line.starts_with(group)
                && line.as_bytes()[group.len()] == b':'
        });
        let mut fields = line.split(':');
        let f: [&str; 4] = match (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) {
            (Some(a), Some(b), Some(c), Some(d), None) => [a, b, c, d],
            _ => {
                if let Some(group) = admin_group {
                    poisoned.insert(group);
                }
                continue;
            }
        };
        if !matches!(f[0], "sudo" | "wheel" | "admin") {
            continue;
        }
        if f[2].is_empty()
            || f[2].len() > 10
            || !f[2].bytes().all(|b| b.is_ascii_digit())
            || (f[2].len() > 1 && f[2].starts_with('0'))
        {
            poisoned.insert(f[0]);
            continue;
        }
        if by_group.iter().any(|(g, _)| *g == f[0]) {
            poisoned.insert(f[0]);
            continue;
        }
        // Cap members kept (chief1541): one admin line naming
        // millions of members otherwise materialises them all
        // into the set. 4,096 is far past a real admin group;
        // past it the row is a flood, and members beyond the
        // cap simply do not gain admin display.
        let members: Vec<String> = f[3]
            .split(',')
            .filter(|m| {
                !m.is_empty()
                    && m.len() <= 64
                    && !m
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace() || is_invisible_char(c))
            })
            .take(4096)
            .map(|m| m.to_string())
            .collect();
        by_group.push((f[0], members));
    }
    let mut out = BTreeSet::new();
    for (group, members) in by_group {
        if !poisoned.contains(group) {
            out.extend(members);
        }
    }
    out
}

/// Effective uid from `/proc/self/status` text (`Uid:\treal eff ...`).
/// Pure-std alternative to `getuid(2)`; no libc dependency.
pub fn parse_effective_uid(status_text: &str) -> Option<u32> {
    // Exactly one Uid row with exactly four canonical ids:
    // a duplicate row is ambiguous, never first/last-wins.
    let mut found: Option<u32> = None;
    // /proc/self/status is ~50 short lines; bound the scan
    // and pull fields from the iterator so a hostile text
    // cannot make this collect or scan without limit
    // (chief1541). A Uid row past the bound is not found,
    // which fails closed like a missing row; and if the
    // bound is exhausted with lines remaining after a Uid
    // row was found, a duplicate could be shielded past
    // the bound, so that also fails closed (Remy #2433).
    let mut lines = status_text.lines();
    for line in lines.by_ref().take(4096) {
        let Some(rest) = line.strip_prefix("Uid:") else {
            continue;
        };
        if found.is_some() {
            return None;
        }
        let mut it = rest.split_whitespace();
        let fields: [&str; 4] = match (it.next(), it.next(), it.next(), it.next(), it.next()) {
            (Some(a), Some(b), Some(c), Some(d), None) => [a, b, c, d],
            _ => return None,
        };
        if !fields.iter().all(|v| {
            !v.is_empty()
                && v.len() <= 10
                && v.bytes().all(|b| b.is_ascii_digit())
                && !(v.len() > 1 && v.starts_with('0'))
        }) {
            return None;
        }
        found = fields[1].parse().ok();
        if found.is_none() {
            return None;
        }
    }
    if found.is_some() && lines.next().is_some() {
        return None;
    }
    found
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccountType {
    Administrator,
    Standard,
}

impl AccountType {
    pub fn label(self) -> &'static str {
        match self {
            AccountType::Administrator => "Administrator",
            AccountType::Standard => "Standard user",
        }
    }
}

/// The signed-in user's profile, as read from the system. Display
/// name falls back to the username when GECOS is empty.
#[derive(Clone, PartialEq, Eq)]
pub struct UserProfile {
    pub username: String,
    pub display_name: String,
    pub uid: u32,
    pub account_type: AccountType,
    pub home: String,
    pub shell: String,
}

impl UserProfile {
    pub fn from_entry(entry: &PasswdEntry, admins: &BTreeSet<String>) -> Self {
        // Forged entries render bounded; admin membership is
        // judged only for a plausible username, never by
        // comparing a flood against the set.
        let username = bounded_render(&entry.name, 64);
        Self {
            display_name: if entry.full_name.is_empty() {
                username.clone()
            } else {
                bounded_render(&entry.full_name, 128)
            },
            username,
            uid: entry.uid,
            account_type: if entry.name.len() <= 64 && admins.contains(&entry.name) {
                AccountType::Administrator
            } else {
                AccountType::Standard
            },
            home: bounded_render(&entry.home, 512),
            shell: bounded_render(&entry.shell, 256),
        }
    }

    /// Avatar placeholder initials (no photo support yet): first
    /// letters of the first two display-name words, uppercased.
    pub fn avatar_initials(&self) -> String {
        let mut initials: String = self
            .display_name
            .chars()
            .take(256)
            .collect::<String>()
            .split_whitespace()
            .take(2)
            .filter_map(|w| {
                w.chars()
                    .find(|c| c.is_alphanumeric() && !is_invisible_char(*c))
            })
            .flat_map(|c| c.to_uppercase())
            .take(4)
            .collect();
        if initials.is_empty() {
            initials.push('?');
        }
        initials
    }
}

/// Resolve the current user from already-read inputs (pure, so it is
/// unit-testable). Priority: effective uid (authoritative), then
/// `$USER` name match, then `$HOME` match. `None` when nothing
/// matches a human account; the UI then says "unknown" rather than
/// guessing. Root (uid 0) resolves too, flagged Administrator, so a
/// root session is shown honestly instead of as a missing user.
pub fn resolve_current_user(
    entries: &[PasswdEntry],
    admins: &BTreeSet<String>,
    effective_uid: Option<u32>,
    user_env: Option<&str>,
    home_env: Option<&str>,
) -> Option<UserProfile> {
    if entries.len() > 4096 {
        return None;
    }
    // Effective uid is authoritative (proof36): when it is
    // present, env values never nominate a different (admin
    // or root) identity, matched or not.
    let entry = if let Some(uid) = effective_uid {
        entries.iter().find(|e| e.uid == uid)?
    } else {
        let by_name = user_env
            .filter(|u| u.len() <= 192)
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .and_then(|u| entries.iter().find(|e| e.name == u));
        let by_home = home_env
            .filter(|h| h.len() <= 640)
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .and_then(|h| entries.iter().find(|e| e.home == h));
        // Disagreeing USER/HOME is ambiguous, and env alone
        // only ever resolves a human account (never root or
        // a system account).
        let entry = match (by_name, by_home) {
            (Some(a), Some(b)) if a.name != b.name => return None,
            (Some(a), _) => a,
            (None, Some(b)) => b,
            (None, None) => return None,
        };
        if !entry.is_human() {
            return None;
        }
        entry
    };
    let mut profile = UserProfile::from_entry(entry, admins);
    if entry.uid == 0 {
        profile.account_type = AccountType::Administrator;
    }
    Some(profile)
}

/// Another human account on this machine (Family & other users).
#[derive(Clone, PartialEq, Eq)]
pub struct OtherUser {
    pub username: String,
    pub display_name: String,
    pub uid: u32,
    pub account_type: AccountType,
    /// True when listed under Family (a stored Crabby preference;
    /// Linux has no family concept, so this is purely organizational).
    pub family_member: bool,
}

pub fn other_users(
    entries: &[PasswdEntry],
    admins: &BTreeSet<String>,
    current_username: Option<&str>,
    family: &BTreeSet<String>,
) -> Vec<OtherUser> {
    entries
        .iter()
        .take(4096)
        .filter(|e| e.is_human() && Some(e.name.as_str()) != current_username)
        .map(|e| {
            let p = UserProfile::from_entry(e, admins);
            OtherUser {
                family_member: e.name.len() <= 64 && family.contains(&e.name),
                username: p.username,
                display_name: p.display_name,
                uid: p.uid,
                account_type: p.account_type,
            }
        })
        .collect()
}

/// Live snapshot for the Accounts page. `load` performs only
/// read-only file reads; missing files yield empty/`None`, never an
/// error that could block Settings from opening.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AccountsSnapshot {
    pub current: Option<UserProfile>,
    pub others: Vec<OtherUser>,
}

impl AccountsSnapshot {
    pub fn load(family: &BTreeSet<String>) -> Self {
        let entries = parse_passwd(
            &crate::read_text_capped(std::path::Path::new("/etc/passwd"), 16 * 1024 * 1024)
                .unwrap_or_default(),
        );
        let admins = parse_admin_members(
            &crate::read_text_capped(std::path::Path::new("/etc/group"), 16 * 1024 * 1024)
                .unwrap_or_default(),
        );
        let euid = crate::read_text_capped(std::path::Path::new("/proc/self/status"), 64 * 1024)
            .and_then(|t| parse_effective_uid(&t));
        let user_env = std::env::var("USER").ok();
        let home_env = std::env::var("HOME").ok();
        Self::from_parts(
            &entries,
            &admins,
            euid,
            user_env.as_deref(),
            home_env.as_deref(),
            family,
        )
    }

    pub fn from_parts(
        entries: &[PasswdEntry],
        admins: &BTreeSet<String>,
        effective_uid: Option<u32>,
        user_env: Option<&str>,
        home_env: Option<&str>,
        family: &BTreeSet<String>,
    ) -> Self {
        let current = resolve_current_user(entries, admins, effective_uid, user_env, home_env);
        let others = other_users(
            entries,
            admins,
            current.as_ref().map(|c| c.username.as_str()),
            family,
        );
        Self { current, others }
    }
}

// ---------- username / new-account proposal validation ----------

const RESERVED_USERNAMES: [&str; 8] = [
    "root", "daemon", "bin", "sys", "nobody", "admin", "crabby", "system",
];

/// POSIX-ish username: 1-32 chars, starts with a lowercase letter or
/// `_`, then lowercase letters, digits, `_`, `-`; no trailing `-`.
pub fn validate_username(name: &str) -> Result<(), String> {
    // Exact identity only, judged from length first: padded
    // or overlong spellings are refused, never trimmed into
    // a different valid username.
    if name.len() > 32 {
        return Err("Username must be 1-32 characters".into());
    }
    if name.is_empty() {
        return Err("Username must be 1-32 characters".into());
    }
    if RESERVED_USERNAMES.contains(&name) {
        return Err(format!("'{}' is reserved", bounded_echo(name)));
    }
    let mut chars = name.chars();
    let first = chars.next().unwrap_or(' ');
    if !(first.is_ascii_lowercase() || first == '_') {
        return Err("Username must start with a lowercase letter or _".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err("Username may only contain a-z, 0-9, _ and -".into());
    }
    if name.ends_with('-') {
        return Err("Username must not end with -".into());
    }
    Ok(())
}

/// A proposed new account, validated before the (stubbed) creation
/// step so the UI can give real feedback today.
#[derive(Clone, PartialEq, Eq)]
pub struct NewAccountProposal {
    pub username: String,
    pub display_name: String,
    pub account_type: AccountType,
    pub family_member: bool,
}

impl NewAccountProposal {
    pub fn validate(&self, existing: &[PasswdEntry]) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        if existing.len() > 4096 {
            issues.push(ValidationIssue::error(
                "family.new.username",
                "Too many existing accounts to judge safely",
            ));
        } else if self.username.len() > 160 || self.username.trim() != self.username {
            issues.push(ValidationIssue::error(
                "family.new.username",
                "Username must not have surrounding spaces",
            ));
        } else if let Err(msg) = validate_username(&self.username) {
            issues.push(ValidationIssue::error("family.new.username", msg));
        } else if existing
            .iter()
            .take(4096)
            .any(|e| e.name.len() <= 64 && e.name == self.username.trim())
        {
            issues.push(ValidationIssue::error(
                "family.new.username",
                format!(
                    "'{}' already exists on this machine",
                    bounded_echo(self.username.trim())
                ),
            ));
        }
        let display = sanitize(&self.display_name, 128);
        if display.is_empty()
            || !display
                .chars()
                .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
        {
            issues.push(ValidationIssue::error(
                "family.new.display_name",
                "Display name must not be empty",
            ));
        }
        issues
    }

    /// Account creation needs privileged tooling (`useradd` via an
    /// admin prompt) that Crabby does not drive yet. Validates
    /// first, then honestly refuses; never creates anything.
    pub fn create(&self, existing: &[PasswdEntry]) -> Result<(), String> {
        let issues = self.validate(existing);
        if !is_valid(&issues) {
            return Err(issues
                .iter()
                .map(|i| i.message.clone())
                .collect::<Vec<_>>()
                .join("; "));
        }
        Err(stub(
            "Adding an account",
            "Use your distro's user tool (e.g. `sudo useradd -m <name>`) for now; \
             the new account will appear here automatically.",
        )
        .to_string())
    }
}

/// Removing/changing another account is likewise not driven by
/// Crabby yet; these exist so the UI has one honest call site.
pub fn remove_other_user(_username: &str) -> Result<(), StubError> {
    Err(stub(
        "Removing an account",
        "Use your distro's user tool (e.g. `sudo userdel <name>`) for now.",
    ))
}
pub fn change_account_type(_username: &str, _to: AccountType) -> Result<(), StubError> {
    Err(stub(
        "Changing account type",
        "Administrator rights come from the sudo/wheel group; change membership \
         with your distro's user tool (e.g. `sudo usermod -aG sudo <name>`).",
    ))
}

// ---------- sign-in options (model; executor below) ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SignInMethod {
    Password,
    Pin,
    Fingerprint,
    Face,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignInStatus {
    /// Works today, but managed by the OS, not stored by Crabby.
    ManagedBySystem(&'static str),
    /// Not implemented; `reason` is shown verbatim in the UI.
    Unavailable(&'static str),
}

impl SignInMethod {
    pub const ALL: [SignInMethod; 4] = [
        SignInMethod::Password,
        SignInMethod::Pin,
        SignInMethod::Fingerprint,
        SignInMethod::Face,
    ];
    pub fn label(self) -> &'static str {
        match self {
            SignInMethod::Password => "Password",
            SignInMethod::Pin => "PIN",
            SignInMethod::Fingerprint => "Fingerprint",
            SignInMethod::Face => "Face recognition",
        }
    }
    pub fn status(self) -> SignInStatus {
        match self {
            SignInMethod::Password => SignInStatus::ManagedBySystem(
                "Set by your system account (PAM). Crabby never sees or stores it.",
            ),
            SignInMethod::Pin => SignInStatus::Unavailable(
                "PIN sign-in needs display-manager/PAM integration Crabby does not have yet.",
            ),
            SignInMethod::Fingerprint => SignInStatus::ManagedBySystem(
                "Enrolls through fprintd when present; templates stay in fprintd, never in Crabby.",
            ),
            SignInMethod::Face => SignInStatus::ManagedBySystem(
                "Enrolls through Howdy when present (needs admin + camera); models stay in Howdy.",
            ),
        }
    }
    /// Model-only refusal: this entry point has no command
    /// runner, so it cannot enroll anything and says where the
    /// real executor lives (`configure_signin_with`, wired from
    /// the settings registry: passwd terminal, fprintd-enroll,
    /// Howdy). None of these accept or store a secret. PIN has
    /// no backend anywhere and says so.
    pub fn configure(self) -> Result<(), StubError> {
        match self {
            SignInMethod::Password => Err(stub(
                "Changing your password here",
                "Run `passwd` in a terminal; Crabby never handles your password.",
            )),
            SignInMethod::Pin => Err(stub(
                "Setting a PIN",
                "PIN sign-in is not implemented; your password remains the sign-in method.",
            )),
            SignInMethod::Fingerprint => Err(stub(
                "Fingerprint enrollment from this page model",
                "Use the sign-in row action: it enrolls through fprintd when present; templates stay in fprintd, never in Crabby.",
            )),
            SignInMethod::Face => Err(stub(
                "Face enrollment from this page model",
                "Use the sign-in row action: it enrolls through Howdy when present (needs admin + camera); models stay in Howdy.",
            )),
        }
    }
}

/// Stored sign-in preferences. Both are preferences only until a
/// display manager / logind backend applies them (labeled "stored").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignInSettings {
    pub auto_login: bool,
    pub require_signin_on_wake: bool,
    /// Preferred PIN length if/when PIN sign-in lands. Stored only;
    /// no PIN exists. Validated to 4..=8.
    pub pin_length_pref: u8,
}

impl Default for SignInSettings {
    fn default() -> Self {
        Self {
            auto_login: false,
            require_signin_on_wake: true,
            pin_length_pref: 6,
        }
    }
}

impl SignInSettings {
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        if !(4..=8).contains(&self.pin_length_pref) {
            issues.push(ValidationIssue::error(
                "signin.pin_length_pref",
                "Preferred PIN length must be 4-8 digits",
            ));
        }
        if self.auto_login && self.require_signin_on_wake {
            issues.push(ValidationIssue::warning(
                "signin.auto_login",
                "Automatic login signs you in at boot, so requiring sign-in on wake \
                 only protects sleep/resume, not a fresh boot",
            ));
        }
        if self.auto_login {
            issues.push(ValidationIssue::warning(
                "signin.auto_login",
                "Automatic login is stored only; no display manager applies it yet, \
                 and it would let anyone with the machine into this account",
            ));
        }
        issues
    }
}

// ---------- sync (no service exists yet) ----------

/// There is no Crabby account or sync service, so sync cannot be
/// enabled. Sub-preferences may be stored for a future service, but
/// turning the master switch on is a validation error, not a fake
/// "syncing" state. Password sync is locked off permanently in this
/// model: Crabby holds no credentials to sync.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncSettings {
    pub enabled: bool,
    pub sync_theme: bool,
    pub sync_wallpaper: bool,
    pub sync_settings: bool,
}

impl SyncSettings {
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        if self.enabled {
            issues.push(ValidationIssue::error(
                "sync.enabled",
                "Sync is not available: there is no Crabby account or sync service yet, \
                 so nothing leaves this machine",
            ));
        } else if self.sync_theme || self.sync_wallpaper || self.sync_settings {
            issues.push(ValidationIssue::warning(
                "sync",
                "Sync preferences are stored only and inert until a sync service exists",
            ));
        }
        issues
    }
}

// ---------- email & accounts (placeholders, no credentials) ----------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EmailProvider {
    GenericImap,
    Gmail,
    Outlook,
    Other,
}

impl EmailProvider {
    pub fn label(self) -> &'static str {
        match self {
            EmailProvider::GenericImap => "IMAP",
            EmailProvider::Gmail => "Gmail",
            EmailProvider::Outlook => "Outlook",
            EmailProvider::Other => "Other",
        }
    }
    pub fn from_name(name: &str) -> Option<Self> {
        if name.len() > 64 {
            return None;
        }
        let name = name.trim();
        if name.eq_ignore_ascii_case("imap")
            || name.eq_ignore_ascii_case("generic")
            || name.eq_ignore_ascii_case("genericimap")
        {
            Some(EmailProvider::GenericImap)
        } else if name.eq_ignore_ascii_case("gmail") {
            Some(EmailProvider::Gmail)
        } else if name.eq_ignore_ascii_case("outlook") {
            Some(EmailProvider::Outlook)
        } else if name.eq_ignore_ascii_case("other") {
            Some(EmailProvider::Other)
        } else {
            None
        }
    }
}

/// A placeholder for an email account the user intends to connect.
/// By design there is no password/token field: connecting is not
/// implemented, and when it is, credentials must go through the
/// provider's OAuth flow or the system keyring, never this config.
#[derive(Clone, PartialEq, Eq)]
pub struct EmailAccount {
    pub label: String,
    pub address: String,
    pub provider: EmailProvider,
    /// Always `false` today; only a real provider sign-in may set it.
    pub connected: bool,
}

pub const MAX_EMAIL_ACCOUNTS: usize = 10;

/// Basic address shape check (one `@`, dotted domain, no spaces or
/// control chars). Not a deliverability check; nothing is sent.
pub fn validate_email_address(address: &str) -> Result<(), String> {
    if address.len() > 254 + 128 {
        return Err("Email address must be 1-254 characters".into());
    }
    let address = address.trim();
    if address.is_empty() || address.chars().count() > 254 {
        return Err("Email address must be 1-254 characters".into());
    }
    if address.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Email address must not contain spaces".into());
    }
    // The export format joins accounts with ';' and fields with
    // '|' (proof26): a delimiter in the address is accepted here
    // then silently destroyed on reload. None are valid unquoted
    // local-part characters anyway.
    if address.chars().any(|c| matches!(c, '|' | ';' | '=' | ',')) {
        return Err("Email address must not contain | ; = or ,".into());
    }
    let mut parts = address.split('@');
    let (local, domain) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if parts.next().is_some() || local.is_empty() || domain.is_empty() {
        return Err("Email address must look like name@example.com".into());
    }
    if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
        return Err("Email domain must contain a dot, e.g. example.com".into());
    }
    // Label shape (proof36): no spoof chars, no empty or
    // hyphen-edged labels, no leading/trailing/double dots
    // in the local part.
    if address.chars().any(is_invisible_char)
        || !local.chars().any(|c| c.is_ascii_alphanumeric())
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    {
        return Err("Email address must look like name@example.com".into());
    }
    Ok(())
}

impl EmailAccount {
    pub fn new(label: &str, address: &str, provider: EmailProvider) -> Result<Self, String> {
        let label = sanitize(label, 64);
        if label.is_empty() {
            return Err("Account label must not be empty".into());
        }
        validate_email_address(address)?;
        Ok(Self {
            label,
            address: address.trim().to_ascii_lowercase(),
            provider,
            connected: false,
        })
    }

    /// Connecting needs provider OAuth / IMAP sign-in that Crabby
    /// does not implement; it never asks for a password here.
    pub fn connect(&self) -> Result<(), StubError> {
        Err(stub(
            "Connecting an email account",
            "Email sign-in is not implemented. Crabby does not collect email \
             passwords; this entry is a placeholder only.",
        ))
    }
}

// ---------- agent actions, permissions, audit ----------

/// Things an on-device agent may ask to do on the user's behalf.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum AgentAction {
    OpenApps,
    ReadFiles,
    WriteFiles,
    DeleteFiles,
    RunCommands,
    NetworkAccess,
    ChangeSettings,
    SendMessages,
    SpendMoney,
}

impl AgentAction {
    pub const ALL: [AgentAction; 9] = [
        AgentAction::OpenApps,
        AgentAction::ReadFiles,
        AgentAction::WriteFiles,
        AgentAction::DeleteFiles,
        AgentAction::RunCommands,
        AgentAction::NetworkAccess,
        AgentAction::ChangeSettings,
        AgentAction::SendMessages,
        AgentAction::SpendMoney,
    ];
    pub fn label(self) -> &'static str {
        match self {
            AgentAction::OpenApps => "Open apps",
            AgentAction::ReadFiles => "Read files",
            AgentAction::WriteFiles => "Write files",
            AgentAction::DeleteFiles => "Delete files",
            AgentAction::RunCommands => "Run commands",
            AgentAction::NetworkAccess => "Network access",
            AgentAction::ChangeSettings => "Change settings",
            AgentAction::SendMessages => "Send messages",
            AgentAction::SpendMoney => "Spend money",
        }
    }
    /// Stable config key, e.g. `run_commands`.
    pub fn key(self) -> &'static str {
        match self {
            AgentAction::OpenApps => "open_apps",
            AgentAction::ReadFiles => "read_files",
            AgentAction::WriteFiles => "write_files",
            AgentAction::DeleteFiles => "delete_files",
            AgentAction::RunCommands => "run_commands",
            AgentAction::NetworkAccess => "network_access",
            AgentAction::ChangeSettings => "change_settings",
            AgentAction::SendMessages => "send_messages",
            AgentAction::SpendMoney => "spend_money",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        if key.len() > 64 {
            return None;
        }
        AgentAction::ALL
            .iter()
            .copied()
            .find(|a| a.key() == key.trim())
    }
    /// Actions that must always ask first, however the config is
    /// set: irreversible, outward-facing, or spending. Validation
    /// rejects configs that try to pre-allow them, and [`decide`]
    /// enforces it again at decision time (defense in depth).
    pub fn always_confirm(self) -> bool {
        matches!(
            self,
            AgentAction::DeleteFiles
                | AgentAction::RunCommands
                | AgentAction::SendMessages
                | AgentAction::SpendMoney
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PermissionLevel {
    /// Agent may not act at all.
    Off,
    /// Ask the user before every action (default).
    AskEveryTime,
    /// Pre-allowed actions run; anything else asks.
    AllowListed,
}

impl PermissionLevel {
    pub fn label(self) -> &'static str {
        match self {
            PermissionLevel::Off => "Off",
            PermissionLevel::AskEveryTime => "Ask every time",
            PermissionLevel::AllowListed => "Allow listed actions",
        }
    }
    pub fn key(self) -> &'static str {
        match self {
            PermissionLevel::Off => "off",
            PermissionLevel::AskEveryTime => "ask",
            PermissionLevel::AllowListed => "allow_listed",
        }
    }
    pub fn from_key(key: &str) -> Option<Self> {
        if key.len() > 64 {
            return None;
        }
        match key.trim() {
            "off" => Some(PermissionLevel::Off),
            "ask" => Some(PermissionLevel::AskEveryTime),
            "allow_listed" => Some(PermissionLevel::AllowListed),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditSettings {
    pub enabled: bool,
    /// Days to keep audit entries, 1..=365.
    pub retention_days: u32,
    /// Hard cap on stored entries, 100..=100_000.
    pub max_entries: usize,
    /// Also log denied/asked actions, not just performed ones.
    pub log_denied: bool,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 90,
            max_entries: 10_000,
            log_denied: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSettings {
    pub enabled: bool,
    pub level: PermissionLevel,
    /// Actions pre-allowed under [`PermissionLevel::AllowListed`].
    /// Must never contain an `always_confirm` action.
    pub allowed: BTreeSet<AgentAction>,
    pub audit: AuditSettings,
}

impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            level: PermissionLevel::AskEveryTime,
            allowed: BTreeSet::new(),
            audit: AuditSettings::default(),
        }
    }
}

impl AgentSettings {
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        for action in &self.allowed {
            if action.always_confirm() {
                issues.push(ValidationIssue::error(
                    "agent.allowed",
                    format!(
                        "'{}' can never be pre-allowed; it always needs your confirmation",
                        action.label()
                    ),
                ));
            }
        }
        if self.enabled && self.level == PermissionLevel::Off {
            issues.push(ValidationIssue::error(
                "agent.level",
                "Agent is enabled but permission level is Off; pick Ask or Allow listed, \
                 or disable the agent",
            ));
        }
        if self.enabled && !self.audit.enabled {
            issues.push(ValidationIssue::error(
                "agent.audit.enabled",
                "Audit logging must stay on while the agent is enabled, so every \
                 action it takes is recorded",
            ));
        }
        if !(1..=365).contains(&self.audit.retention_days) {
            issues.push(ValidationIssue::error(
                "agent.audit.retention_days",
                "Audit retention must be 1-365 days",
            ));
        }
        if !(100..=100_000).contains(&self.audit.max_entries) {
            issues.push(ValidationIssue::error(
                "agent.audit.max_entries",
                "Audit log cap must be 100-100000 entries",
            ));
        }
        if !self.enabled && !self.allowed.is_empty() {
            issues.push(ValidationIssue::warning(
                "agent.allowed",
                "Pre-allowed actions are inert while the agent is disabled",
            ));
        }
        if self.level == PermissionLevel::AllowListed && self.allowed.is_empty() {
            issues.push(ValidationIssue::warning(
                "agent.allowed",
                "Allow-listed mode with an empty list behaves like Ask every time",
            ));
        }
        issues
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Allow,
    AskUser,
    Deny,
}

/// Pure permission decision for one requested action. Sensitive
/// actions ask even if a (invalid) config pre-allowed them.
pub fn decide(settings: &AgentSettings, action: AgentAction) -> Decision {
    if !settings.enabled || settings.level == PermissionLevel::Off {
        return Decision::Deny;
    }
    // Audit must stay on while the agent is enabled
    // (proof36): enforce at decision time, not only in
    // validate(), so a forged config cannot act unaudited.
    if !settings.audit.enabled {
        return Decision::Deny;
    }
    if action.always_confirm() {
        return Decision::AskUser;
    }
    match settings.level {
        PermissionLevel::AskEveryTime => Decision::AskUser,
        PermissionLevel::AllowListed => {
            if settings.allowed.contains(&action) {
                Decision::Allow
            } else {
                Decision::AskUser
            }
        }
        PermissionLevel::Off => Decision::Deny,
    }
}

/// One audit record. `detail` is sanitized, credential-redacted,
/// and capped on insert; Debug redacts forged detail alike.
#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub unix_secs: i64,
    pub action: AgentAction,
    pub decision: Decision,
    pub detail: String,
}

/// In-memory audit log model (newest last). Persistence is the
/// shell's job; this type enforces the cap and retention rules so
/// they are testable without touching disk.
#[derive(Clone)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    pub max_entries: usize,
}

impl AuditLog {
    pub fn new(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_entries: max_entries.clamp(1, 100_000),
        }
    }

    /// Record a decision. Denied/asked entries are skipped when
    /// `log_denied` is off. Returns whether the entry was stored.
    pub fn record(
        &mut self,
        unix_secs: i64,
        action: AgentAction,
        decision: Decision,
        detail: &str,
        log_denied: bool,
    ) -> bool {
        if decision != Decision::Allow && !log_denied {
            return false;
        }
        self.entries.push(AuditEntry {
            unix_secs,
            action,
            decision,
            detail: bounded_detail(detail, 200),
        });
        // Cap: drop oldest first. A forged cap stays honest
        // (proof36): 0 still stores the newest entry rather
        // than reporting stored while dropping, and a huge
        // cap is bounded.
        let cap = self.max_entries.clamp(1, 100_000);
        if self.entries.len() > cap {
            let excess = self.entries.len() - cap;
            self.entries.drain(..excess);
        }
        true
    }

    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    /// Drop entries older than the retention window. Returns count
    /// removed. Future-dated entries are kept (clock skew is not a
    /// reason to destroy the record).
    pub fn prune(&mut self, now_unix: i64, retention_days: u32) -> usize {
        let cutoff = now_unix.saturating_sub(i64::from(retention_days) * 86_400);
        let before = self.entries.len();
        self.entries.retain(|e| e.unix_secs >= cutoff);
        before - self.entries.len()
    }

    pub fn count_for(&self, action: AgentAction, decision: Decision) -> usize {
        self.entries
            .iter()
            .filter(|e| e.action == action && e.decision == decision)
            .count()
    }
}

// ---------- aggregate settings + text persistence ----------

#[derive(Clone, Default, PartialEq, Eq)]
pub struct AccountsSettings {
    pub sign_in: SignInSettings,
    pub sync: SyncSettings,
    /// Usernames organized under Family (organizational only).
    pub family: BTreeSet<String>,
    pub email_accounts: Vec<EmailAccount>,
    pub agent: AgentSettings,
}

impl AccountsSettings {
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = self.sign_in.validate();
        issues.extend(self.sync.validate());
        issues.extend(self.agent.validate());
        if self.email_accounts.len() > MAX_EMAIL_ACCOUNTS {
            issues.push(ValidationIssue::error(
                "email.accounts",
                format!("At most {MAX_EMAIL_ACCOUNTS} email accounts"),
            ));
        }
        // Judge only cap+1 entries: an over-cap forged list is
        // already an error and must not make validation scan or
        // echo the whole flood. Messages are bounded echoes.
        let mut seen = BTreeSet::new();
        for account in self.email_accounts.iter().take(MAX_EMAIL_ACCOUNTS) {
            if let Err(msg) = validate_email_address(&account.address) {
                issues.push(ValidationIssue::error("email.accounts", msg));
            } else if !seen.insert(account.address.trim().to_ascii_lowercase()) {
                issues.push(ValidationIssue::error(
                    "email.accounts",
                    format!(
                        "Duplicate email account '{}'",
                        bounded_echo(&account.address)
                    ),
                ));
            }
            if account.label.len() > 256
                || account.label != sanitize(&account.label, 64)
                || account.label.is_empty()
                || account.label.chars().any(|c| matches!(c, '|' | ';' | '='))
            {
                issues.push(ValidationIssue::error(
                    "email.accounts",
                    "Account label must be clean single-line text",
                ));
            }
            if account.connected {
                issues.push(ValidationIssue::error(
                    "email.accounts",
                    format!(
                        "'{}' is marked connected, but email sign-in is not implemented",
                        bounded_echo(&account.address)
                    ),
                ));
            }
            if issues.len() >= MAX_VALIDATION_ISSUES {
                return issues;
            }
        }
        if self.family.len() > MAX_FAMILY_MEMBERS {
            issues.push(ValidationIssue::error(
                "family.members",
                format!("At most {MAX_FAMILY_MEMBERS} family members"),
            ));
        }
        for name in self.family.iter().take(MAX_FAMILY_MEMBERS) {
            if validate_username(name).is_err() {
                issues.push(ValidationIssue::error(
                    "family.members",
                    format!("'{}' is not a valid username", bounded_echo(name)),
                ));
            }
            if issues.len() >= MAX_VALIDATION_ISSUES {
                break;
            }
        }
        issues.truncate(MAX_VALIDATION_ISSUES);
        issues
    }

    /// Add an email placeholder, enforcing cap, duplicates
    /// and the same validity `EmailAccount::new` requires
    /// (proof23: a directly-constructed invalid account must
    /// not enter through the add path).
    pub fn add_email_account(&mut self, mut account: EmailAccount) -> Result<(), String> {
        if self.email_accounts.len() >= MAX_EMAIL_ACCOUNTS {
            return Err(format!("At most {MAX_EMAIL_ACCOUNTS} email accounts"));
        }
        validate_email_address(&account.address)?;
        if account.connected {
            return Err(
                "Email sign-in is not implemented; accounts cannot be marked connected".into(),
            );
        }
        if account.label.len() > 256
            || account.label != sanitize(&account.label, 64)
            || account.label.is_empty()
            || account.label.chars().any(|c| matches!(c, '|' | ';' | '='))
        {
            return Err("Account label must be clean single-line text".into());
        }
        if self
            .email_accounts
            .iter()
            .take(MAX_EMAIL_ACCOUNTS)
            .any(|a| {
                a.address.len() <= 254 + 128
                    && a.address
                        .trim()
                        .eq_ignore_ascii_case(account.address.trim())
            })
        {
            return Err(format!(
                "'{}' is already listed",
                bounded_echo(&account.address)
            ));
        }
        account.address = account.address.trim().to_ascii_lowercase();
        self.email_accounts.push(account);
        Ok(())
    }

    /// Serialize to `key=value` lines. Contains no secrets by
    /// construction: there is no secret field to serialize.
    pub fn to_text(&self) -> String {
        let allowed = self
            .agent
            .allowed
            .iter()
            .filter(|a| !a.always_confirm())
            .map(|a| a.key())
            .collect::<Vec<_>>()
            .join(",");
        // Forged pub fields must not inject store lines
        // (proof23): emit only entries parse would accept —
        // valid usernames, and email accounts with a clean
        // label and valid address, deduped and capped.
        let family = self
            .family
            .iter()
            .take(4096)
            .filter(|n| validate_username(n).is_ok())
            .take(MAX_FAMILY_MEMBERS)
            .cloned()
            .collect::<Vec<_>>()
            .join(",");
        // Hash set + fold-once insert (chief0211): the Vec
        // contains rescanned per account and folded the
        // address twice. Insert still happens only for
        // accounts passing every earlier check, in order,
        // and take() below still stops the scan at the cap.
        let mut seen_email: std::collections::HashSet<String> = std::collections::HashSet::new();
        let email = self
            .email_accounts
            .iter()
            .take(4096)
            .filter(|a| {
                !a.connected
                    && validate_email_address(&a.address).is_ok()
                    && a.label.len() <= 256
                    && a.label == sanitize(&a.label, 64)
                    && !a.label.is_empty()
                    && !a.label.chars().any(|c| matches!(c, '|' | ';' | '='))
                    && seen_email.insert(a.address.trim().to_ascii_lowercase())
            })
            .take(MAX_EMAIL_ACCOUNTS)
            .map(|a| format!("{}|{}|{}", a.label, a.address.trim(), a.provider.label()))
            .collect::<Vec<_>>()
            .join(";");
        format!(
            "# Crabby Accounts settings (no credentials are stored here)\n\
             signin.auto_login={}\n\
             signin.require_signin_on_wake={}\n\
             signin.pin_length_pref={}\n\
             sync.enabled={}\n\
             sync.theme={}\n\
             sync.wallpaper={}\n\
             sync.settings={}\n\
             family.members={family}\n\
             email.accounts={email}\n\
             agent.enabled={}\n\
             agent.level={}\n\
             agent.allowed={allowed}\n\
             agent.audit.enabled={}\n\
             agent.audit.retention_days={}\n\
             agent.audit.max_entries={}\n\
             agent.audit.log_denied={}\n",
            self.sign_in.auto_login,
            self.sign_in.require_signin_on_wake,
            self.sign_in.pin_length_pref.clamp(4, 8),
            // Impossible states downgrade on serialize like
            // connected email accounts: sync has no service,
            // and audit cannot be off while the agent is on.
            false,
            self.sync.sync_theme,
            self.sync.sync_wallpaper,
            self.sync.sync_settings,
            self.agent.enabled,
            self.agent.level.key(),
            self.agent.audit.enabled || self.agent.enabled,
            self.agent.audit.retention_days.clamp(1, 365),
            self.agent.audit.max_entries.clamp(100, 100_000),
            self.agent.audit.log_denied,
        )
    }

    /// Parse the text form. Unknown keys ignored; credential-shaped
    /// keys (`*password*`, `*token*`, `*secret*`, `*pin_value*`) are
    /// dropped on purpose. Invalid values fall back to defaults or
    /// clamp; a corrupt file can never produce an unsafe config
    /// (e.g. `sync.enabled=true` still fails validation, and
    /// pre-allowing `spend_money` is dropped, not honored).
    pub fn parse(text: &str) -> Self {
        let mut s = AccountsSettings::default();
        if text.len() > 768 * 1024 {
            // Total-input bound judged before line scanning;
            // defaults are already the restrictive posture.
            return s;
        }
        // Canonical folded identity: case, separators,
        // invisible/combining material, and fullwidth spelling
        // judge alike, so a variant spelling cannot shield or
        // duplicate a restrictive key. First value wins.
        fn canonical_key(key: &str) -> Option<&'static str> {
            let mut folded = String::new();
            for c in key.chars() {
                let c = match c {
                    '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
                    _ => c,
                };
                if is_invisible_char(c)
                    || matches!(c, '\u{0300}'..='\u{036f}')
                    || matches!(c, '.' | '_' | '-' | '/' | ' ' | '\t')
                {
                    continue;
                }
                if !c.is_ascii_alphanumeric() {
                    return None;
                }
                folded.push(c.to_ascii_lowercase());
                if folded.len() > 32 {
                    return None;
                }
            }
            match folded.as_str() {
                "signinautologin" => Some("signin.auto_login"),
                "signinrequiresigninonwake" => Some("signin.require_signin_on_wake"),
                "signinpinlengthpref" => Some("signin.pin_length_pref"),
                "syncenabled" => Some("sync.enabled"),
                "synctheme" => Some("sync.theme"),
                "syncwallpaper" => Some("sync.wallpaper"),
                "syncsettings" => Some("sync.settings"),
                "familymembers" => Some("family.members"),
                "emailaccounts" => Some("email.accounts"),
                "agentenabled" => Some("agent.enabled"),
                "agentlevel" => Some("agent.level"),
                "agentallowed" => Some("agent.allowed"),
                "agentauditenabled" => Some("agent.audit.enabled"),
                "agentauditretentiondays" => Some("agent.audit.retention_days"),
                "agentauditmaxentries" => Some("agent.audit.max_entries"),
                "agentauditlogdenied" => Some("agent.audit.log_denied"),
                _ => None,
            }
        }
        fn restrictive(s: &mut AccountsSettings) {
            // Whole-state reset: family, email, allowed
            // actions, and every scalar return to the
            // restrictive default, so a flood cannot leave
            // permissive state parsed before it standing.
            *s = AccountsSettings::default();
        }
        fn restrictive_field(s: &mut AccountsSettings, k: &str) {
            match k {
                "signin.auto_login" => s.sign_in.auto_login = false,
                "signin.require_signin_on_wake" => s.sign_in.require_signin_on_wake = true,
                "signin.pin_length_pref" => s.sign_in.pin_length_pref = 6,
                "sync.enabled" | "sync.theme" | "sync.wallpaper" | "sync.settings" => {
                    s.sync.enabled = false;
                    s.sync.sync_theme = false;
                    s.sync.sync_wallpaper = false;
                    s.sync.sync_settings = false;
                }
                "family.members" => s.family.clear(),
                "email.accounts" => s.email_accounts.clear(),
                "agent.enabled" => s.agent.enabled = false,
                "agent.level" => s.agent.level = PermissionLevel::AskEveryTime,
                "agent.allowed" => s.agent.allowed.clear(),
                "agent.audit.enabled" => s.agent.audit.enabled = true,
                "agent.audit.retention_days" => s.agent.audit.retention_days = 90,
                "agent.audit.max_entries" => s.agent.audit.max_entries = 10_000,
                "agent.audit.log_denied" => s.agent.audit.log_denied = true,
                _ => {}
            }
        }
        let mut seen: std::collections::HashSet<&'static str> = std::collections::HashSet::new();
        // Aggregate scan budget judged from byte lengths before
        // trimming/folding: unknown or dropped-material floods
        // cannot multiply per-line work, and exhaustion fails
        // closed so floods cannot shield a later restrictive key.
        let mut excess_budget = MAX_CONFIG_EXCESS_SCAN_BYTES;
        for (idx, line) in text.lines().enumerate() {
            if idx >= MAX_CONFIG_LINES {
                restrictive(&mut s);
                break;
            }
            let excess = line.len().saturating_sub(128);
            if excess > excess_budget {
                restrictive(&mut s);
                break;
            }
            excess_budget -= excess;
            if line.len() > MAX_CONFIG_LINE_BYTES {
                continue;
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let raw_key = k.trim();
            let Some(k) = canonical_key(raw_key) else {
                continue;
            };
            if !seen.insert(k) {
                continue;
            }
            if raw_key != k {
                // Canonicalisation judges identity only: a
                // variant spelling occupies the seen slot and
                // forces the restrictive value; only the
                // exact key may set a permissive value, and a
                // later exact line cannot flip it back.
                restrictive_field(&mut s, k);
                continue;
            }
            let v = v.trim();
            let bool_of = |v: &str| match v {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
            macro_rules! set_bool {
                ($field:expr, $restrictive:expr) => {
                    $field = bool_of(v).unwrap_or($restrictive)
                };
            }
            match k {
                "signin.auto_login" => set_bool!(s.sign_in.auto_login, false),
                "signin.require_signin_on_wake" => {
                    set_bool!(s.sign_in.require_signin_on_wake, true)
                }
                "signin.pin_length_pref" => {
                    s.sign_in.pin_length_pref = v.parse::<u8>().map(|n| n.clamp(4, 8)).unwrap_or(6)
                }
                // No sync service exists: exact true
                // downgrades on parse, never persists.
                "sync.enabled" => s.sync.enabled = false,
                "sync.theme" => set_bool!(s.sync.sync_theme, false),
                "sync.wallpaper" => set_bool!(s.sync.sync_wallpaper, false),
                "sync.settings" => set_bool!(s.sync.sync_settings, false),
                "family.members" => {
                    // Exact identities only: dropped-material
                    // or padded spellings are refused, never
                    // sanitized into a valid username.
                    s.family = v
                        .split(',')
                        .take(4096)
                        .filter(|n| validate_username(n).is_ok())
                        .map(str::to_string)
                        .take(MAX_FAMILY_MEMBERS)
                        .collect();
                }
                "email.accounts" => {
                    let mut seen_email = std::collections::HashSet::new();
                    s.email_accounts = v
                        .split(';')
                        .take(4096)
                        .filter_map(|item| {
                            let mut f = item.split('|');
                            let label = f.next()?;
                            let address = f.next()?;
                            let provider = EmailProvider::from_name(f.next().unwrap_or(""))
                                .unwrap_or(EmailProvider::Other);
                            if f.next().is_some() {
                                return None;
                            }
                            let account = EmailAccount::new(label, address, provider).ok()?;
                            seen_email
                                .insert(account.address.clone())
                                .then_some(account)
                        })
                        .take(MAX_EMAIL_ACCOUNTS)
                        .collect();
                }
                "agent.enabled" => set_bool!(s.agent.enabled, false),
                "agent.level" => {
                    s.agent.level =
                        PermissionLevel::from_key(v).unwrap_or(PermissionLevel::AskEveryTime)
                }
                "agent.allowed" => {
                    s.agent.allowed = v
                        .split(',')
                        .take(4096)
                        .filter_map(AgentAction::from_key)
                        .filter(|a| !a.always_confirm())
                        .collect();
                }
                "agent.audit.enabled" => set_bool!(s.agent.audit.enabled, true),
                "agent.audit.retention_days" => {
                    s.agent.audit.retention_days =
                        v.parse::<u32>().map(|n| n.clamp(1, 365)).unwrap_or(90)
                }
                "agent.audit.max_entries" => {
                    s.agent.audit.max_entries = v
                        .parse::<usize>()
                        .map(|n| n.clamp(100, 100_000))
                        .unwrap_or(10_000)
                }
                "agent.audit.log_denied" => set_bool!(s.agent.audit.log_denied, true),
                _ => {}
            }
        }
        if s.agent.enabled {
            s.agent.audit.enabled = true;
        }
        s.sync.enabled = false;
        s
    }
}

// ---------- bounded Debug for string-bearing types ----------
// Forged pub fields must not produce unbounded log output, and
// audit detail is redacted in Debug as on insert.
impl fmt::Debug for ValidationIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidationIssue")
            .field("severity", &self.severity)
            .field("field", &self.field)
            .field("message", &bounded_echo(&self.message))
            .finish()
    }
}
impl fmt::Debug for StubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StubError")
            .field("action", &self.action)
            .field("guidance", &bounded_echo(&self.guidance))
            .finish()
    }
}
impl fmt::Debug for PasswdEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswdEntry")
            .field("name", &bounded_echo(&self.name))
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("full_name", &bounded_echo(&self.full_name))
            .field("home", &bounded_echo(&self.home))
            .field("shell", &bounded_echo(&self.shell))
            .finish()
    }
}
impl fmt::Debug for UserProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserProfile")
            .field("username", &bounded_echo(&self.username))
            .field("display_name", &bounded_echo(&self.display_name))
            .field("uid", &self.uid)
            .field("account_type", &self.account_type)
            .field("home", &bounded_echo(&self.home))
            .field("shell", &bounded_echo(&self.shell))
            .finish()
    }
}
impl fmt::Debug for OtherUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtherUser")
            .field("username", &bounded_echo(&self.username))
            .field("display_name", &bounded_echo(&self.display_name))
            .field("uid", &self.uid)
            .field("account_type", &self.account_type)
            .field("family_member", &self.family_member)
            .finish()
    }
}
impl fmt::Debug for AccountsSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountsSnapshot")
            .field("current", &self.current)
            .field("others_len", &self.others.len())
            .field(
                "others_head",
                &self.others.iter().take(8).collect::<Vec<_>>(),
            )
            .finish()
    }
}
impl fmt::Debug for NewAccountProposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewAccountProposal")
            .field("username", &bounded_echo(&self.username))
            .field("display_name", &bounded_echo(&self.display_name))
            .field("account_type", &self.account_type)
            .field("family_member", &self.family_member)
            .finish()
    }
}
impl fmt::Debug for EmailAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailAccount")
            .field("label", &bounded_echo(&self.label))
            .field("address", &bounded_echo(&self.address))
            .field("provider", &self.provider)
            .field("connected", &self.connected)
            .finish()
    }
}
impl fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditEntry")
            .field("unix_secs", &self.unix_secs)
            .field("action", &self.action)
            .field("decision", &self.decision)
            .field("detail", &bounded_detail(&self.detail, 200))
            .finish()
    }
}
impl fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuditLog")
            .field("entries_len", &self.entries.len())
            .field(
                "entries_head",
                &self.entries.iter().take(8).collect::<Vec<_>>(),
            )
            .field("max_entries", &self.max_entries)
            .finish()
    }
}
impl fmt::Debug for AccountsSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountsSettings")
            .field("sign_in", &self.sign_in)
            .field("sync", &self.sync)
            .field("family_len", &self.family.len())
            .field(
                "family_head",
                &self
                    .family
                    .iter()
                    .take(8)
                    .map(|n| bounded_echo(n))
                    .collect::<Vec<_>>(),
            )
            .field("email_accounts_len", &self.email_accounts.len())
            .field(
                "email_accounts_head",
                &self.email_accounts.iter().take(8).collect::<Vec<_>>(),
            )
            .field("agent", &self.agent)
            .finish()
    }
}
impl fmt::Debug for AccountRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountRow")
            .field("id", &self.id)
            .field("section", &self.section)
            .field("label", &bounded_echo(&self.label))
            .field("desc", &bounded_echo(&self.desc))
            .field("kind", &self.kind)
            .finish()
    }
}
impl fmt::Debug for AccountRowKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AccountRowKind::Info(v) => f.debug_tuple("Info").field(&bounded_echo(v)).finish(),
            AccountRowKind::Toggle { on, locked } => f
                .debug_struct("Toggle")
                .field("on", on)
                .field("locked", locked)
                .finish(),
            AccountRowKind::Action { enabled } => {
                f.debug_struct("Action").field("enabled", enabled).finish()
            }
        }
    }
}
impl fmt::Debug for ExecOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecOutcome")
            .field("status", &self.status)
            .field("message", &bounded_detail(&self.message, 256))
            .field("attempted_len", &self.attempted.len())
            .field(
                "attempted_head",
                &self
                    .attempted
                    .iter()
                    .take(8)
                    .map(|argv| bounded_argv(argv))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

// ---------- row model the shell renders ----------

#[derive(Clone, PartialEq, Eq)]
pub enum AccountRowKind {
    Info(String),
    Toggle {
        on: bool,
        locked: bool,
    },
    /// Button-like row; `enabled=false` renders disabled with the
    /// description explaining why (honest stub).
    Action {
        enabled: bool,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub struct AccountRow {
    pub id: &'static str,
    pub section: Section,
    pub label: String,
    pub desc: String,
    pub kind: AccountRowKind,
}

fn info(id: &'static str, section: Section, label: &str, desc: &str, value: String) -> AccountRow {
    AccountRow {
        id,
        section,
        label: bounded_render(label, 128),
        desc: bounded_render(desc, 256),
        kind: AccountRowKind::Info(bounded_render(&value, 512)),
    }
}
fn toggle(
    id: &'static str,
    section: Section,
    label: &str,
    desc: &str,
    on: bool,
    locked: bool,
) -> AccountRow {
    AccountRow {
        id,
        section,
        label: bounded_render(label, 128),
        desc: bounded_render(desc, 256),
        kind: AccountRowKind::Toggle { on, locked },
    }
}
fn action(
    id: &'static str,
    section: Section,
    label: &str,
    desc: &str,
    enabled: bool,
) -> AccountRow {
    AccountRow {
        id,
        section,
        label: bounded_render(label, 128),
        desc: bounded_render(desc, 256),
        kind: AccountRowKind::Action { enabled },
    }
}

pub fn rows(settings: &AccountsSettings, snap: &AccountsSnapshot) -> Vec<AccountRow> {
    let mut v = Vec::new();

    // Your info
    match &snap.current {
        Some(me) => {
            v.push(info(
                "accounts.your_info.profile",
                Section::YourInfo,
                &me.display_name,
                &format!(
                    "{} · {} · uid {} (from /etc/passwd)",
                    bounded_render(&me.username, 64),
                    me.account_type.label(),
                    me.uid
                ),
                me.avatar_initials(),
            ));
            v.push(info(
                "accounts.your_info.home",
                Section::YourInfo,
                "Home folder",
                "Account home directory",
                bounded_render(&me.home, 512),
            ));
            v.push(info(
                "accounts.your_info.shell",
                Section::YourInfo,
                "Shell",
                "Login shell from /etc/passwd",
                bounded_render(&me.shell, 256),
            ));
        }
        None => v.push(info(
            "accounts.your_info.profile",
            Section::YourInfo,
            "Signed in as",
            "No matching human account in /etc/passwd",
            "Unknown".into(),
        )),
    }
    v.push(action(
        "accounts.your_info.picture",
        Section::YourInfo,
        "Profile picture",
        "Copies a PNG/JPEG you choose to ~/.face (display-manager picture)",
        true,
    ));

    // Sign-in options
    for method in SignInMethod::ALL {
        let (desc, enabled) = match method.status() {
            SignInStatus::ManagedBySystem(d) => (d.to_string(), true),
            SignInStatus::Unavailable(d) => (d.to_string(), false),
        };
        let id = match method {
            SignInMethod::Password => "accounts.signin.password",
            SignInMethod::Pin => "accounts.signin.pin",
            SignInMethod::Fingerprint => "accounts.signin.fingerprint",
            SignInMethod::Face => "accounts.signin.face",
        };
        v.push(action(
            id,
            Section::SignInOptions,
            method.label(),
            &desc,
            enabled,
        ));
    }
    v.push(toggle(
        "accounts.signin.require_on_wake",
        Section::SignInOptions,
        "Require sign-in on wake",
        "Stored; logind/display-manager wiring pending",
        settings.sign_in.require_signin_on_wake,
        false,
    ));
    v.push(toggle(
        "accounts.signin.auto_login",
        Section::SignInOptions,
        "Automatic login",
        "Stored; display-manager wiring pending",
        settings.sign_in.auto_login,
        false,
    ));

    // Family & other users
    // Cap scan and join: a forged snapshot must not make rows
    // clone/join an unbounded user list.
    let mut family: Vec<&OtherUser> = Vec::new();
    let mut others: Vec<&OtherUser> = Vec::new();
    for user in snap.others.iter().take(4096) {
        let bucket = if user.family_member {
            &mut family
        } else {
            &mut others
        };
        if bucket.len() < MAX_FAMILY_MEMBERS {
            bucket.push(user);
        }
    }
    let truncated =
        snap.others.len() > 4096 || family.len() + others.len() < snap.others.len().min(4096);
    let names = |users: &[&OtherUser]| {
        if users.is_empty() {
            "None".to_string()
        } else {
            let mut joined = users
                .iter()
                .map(|u| {
                    format!(
                        "{} ({})",
                        bounded_render(&u.display_name, 128),
                        u.account_type.label()
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            if truncated {
                joined.push_str(", ... (truncated)");
            }
            joined
        }
    };
    v.push(info(
        "accounts.family.members",
        Section::FamilyOtherUsers,
        "Family",
        "Organized here only; Linux accounts are unchanged",
        names(&family),
    ));
    v.push(info(
        "accounts.family.others",
        Section::FamilyOtherUsers,
        "Other users",
        "Human accounts in /etc/passwd",
        names(&others),
    ));
    v.push(action(
        "accounts.family.add",
        Section::FamilyOtherUsers,
        "Add account",
        "Not available yet; use your distro's user tool",
        false,
    ));

    // Sync
    v.push(toggle(
        "accounts.sync.enabled",
        Section::Sync,
        "Sync settings",
        "No Crabby account or sync service yet; nothing leaves this machine",
        false,
        true,
    ));
    v.push(toggle(
        "accounts.sync.theme",
        Section::Sync,
        "Sync theme",
        "Stored preference; inert until sync exists",
        settings.sync.sync_theme,
        false,
    ));
    v.push(toggle(
        "accounts.sync.wallpaper",
        Section::Sync,
        "Sync wallpaper",
        "Stored preference; inert until sync exists",
        settings.sync.sync_wallpaper,
        false,
    ));
    v.push(toggle(
        "accounts.sync.passwords",
        Section::Sync,
        "Sync passwords",
        "Crabby holds no credentials, so there is nothing to sync",
        false,
        true,
    ));

    // Email & accounts
    if settings.email_accounts.is_empty() {
        v.push(info(
            "accounts.email.list",
            Section::EmailAccounts,
            "Email accounts",
            "No accounts listed",
            "None".into(),
        ));
    } else {
        for account in settings.email_accounts.iter().take(MAX_EMAIL_ACCOUNTS) {
            v.push(info(
                "accounts.email.list",
                Section::EmailAccounts,
                &account.label,
                &format!("{} · placeholder, not connected", account.provider.label()),
                bounded_render(&account.address, 512),
            ));
        }
        if settings.email_accounts.len() > MAX_EMAIL_ACCOUNTS {
            v.push(info(
                "accounts.email.list",
                Section::EmailAccounts,
                "Email accounts",
                "Additional accounts are over the cap and not shown",
                format!(
                    "{} more (truncated)",
                    settings.email_accounts.len() - MAX_EMAIL_ACCOUNTS
                ),
            ));
        }
    }
    v.push(action(
        "accounts.email.add",
        Section::EmailAccounts,
        "Add email account",
        "Placeholder only; Crabby does not collect email passwords",
        true,
    ));

    // Agent access
    v.push(toggle(
        "accounts.agent.enabled",
        Section::AgentAccess,
        "Allow agent to act",
        "Off by default; every action is audit-logged when on",
        settings.agent.enabled,
        false,
    ));
    v.push(info(
        "accounts.agent.level",
        Section::AgentAccess,
        "Permission level",
        "Sensitive actions always ask first",
        settings.agent.level.label().into(),
    ));
    v.push(info(
        "accounts.agent.allowed",
        Section::AgentAccess,
        "Pre-allowed actions",
        "Delete, commands, messages and spending can never be pre-allowed",
        if settings.agent.allowed.is_empty() {
            "None".into()
        } else {
            settings
                .agent
                .allowed
                .iter()
                .map(|a| a.label())
                .collect::<Vec<_>>()
                .join(", ")
        },
    ));
    v.push(toggle(
        "accounts.agent.audit",
        Section::AgentAccess,
        "Audit log",
        "Required while the agent is enabled",
        settings.agent.audit.enabled || settings.agent.enabled,
        settings.agent.enabled,
    ));
    v.push(info(
        "accounts.agent.audit_retention",
        Section::AgentAccess,
        "Audit retention",
        "Older entries are pruned",
        format!(
            "{} days, up to {} entries",
            settings.agent.audit.retention_days, settings.agent.audit.max_entries
        ),
    ));
    v
}

/// Apply one toggle/action interaction. Returns a status line for
/// the shell. Locked rows and stubs explain themselves and change
/// nothing; stored preferences say "stored".
pub fn apply(settings: &mut AccountsSettings, id: &str) -> String {
    // Impossible forged states normalize on any interaction:
    // sync has no service, audit stays on while agent is on.
    settings.sync.enabled = false;
    if settings.agent.enabled {
        settings.agent.audit.enabled = true;
    }
    match id {
        "accounts.signin.require_on_wake" => {
            settings.sign_in.require_signin_on_wake = !settings.sign_in.require_signin_on_wake;
            format!(
                "Require sign-in on wake {} (stored)",
                on_off(settings.sign_in.require_signin_on_wake)
            )
        }
        "accounts.signin.auto_login" => {
            settings.sign_in.auto_login = !settings.sign_in.auto_login;
            format!(
                "Automatic login {} (stored)",
                on_off(settings.sign_in.auto_login)
            )
        }
        "accounts.signin.password" => SignInMethod::Password
            .configure()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default(),
        "accounts.signin.pin" => SignInMethod::Pin
            .configure()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default(),
        "accounts.signin.fingerprint" => SignInMethod::Fingerprint
            .configure()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default(),
        "accounts.signin.face" => SignInMethod::Face
            .configure()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default(),
        "accounts.family.add" => stub(
            "Adding an account",
            "Use your distro's user tool (e.g. `sudo useradd -m <name>`) for now.",
        )
        .to_string(),
        "accounts.sync.enabled" => {
            "Sync is not available: there is no Crabby account or sync service yet".into()
        }
        "accounts.sync.theme" => {
            settings.sync.sync_theme = !settings.sync.sync_theme;
            format!(
                "Sync theme {} (stored, inert)",
                on_off(settings.sync.sync_theme)
            )
        }
        "accounts.sync.wallpaper" => {
            settings.sync.sync_wallpaper = !settings.sync.sync_wallpaper;
            format!(
                "Sync wallpaper {} (stored, inert)",
                on_off(settings.sync.sync_wallpaper)
            )
        }
        "accounts.sync.passwords" => {
            "Crabby holds no credentials, so there is nothing to sync".into()
        }
        "accounts.email.add" => {
            "Email sign-in is not implemented; entries are placeholders and no \
             password is ever collected here"
                .into()
        }
        "accounts.agent.enabled" => {
            settings.agent.enabled = !settings.agent.enabled;
            if settings.agent.enabled {
                // Enabling the agent forces audit on (validation rule).
                settings.agent.audit.enabled = true;
                if settings.agent.level == PermissionLevel::Off {
                    settings.agent.level = PermissionLevel::AskEveryTime;
                }
                "Agent enabled; audit log on, sensitive actions always ask".into()
            } else {
                "Agent disabled".into()
            }
        }
        "accounts.agent.audit" => {
            if settings.agent.enabled {
                "Audit log must stay on while the agent is enabled".into()
            } else {
                settings.agent.audit.enabled = !settings.agent.audit.enabled;
                format!("Audit log {}", on_off(settings.agent.audit.enabled))
            }
        }
        _ => String::new(),
    }
}

fn on_off(b: bool) -> &'static str {
    foundation::text::on_off(b)
}

// ---------------------------------------------------------------------
// Real backend executor. The model entry points above still
// refuse without a runner; this section is the backend:
// password status via `passwd -S` and change via a terminal
// running `passwd` (Crabby never sees the password), fingerprint
// enrollment/status via fprintd, face enrollment via Howdy when
// present (its privilege failure is reported, never sudo'd),
// profile picture copied to ~/.face after magic-byte validation.
// PIN sign-in and account creation refuse honestly: there is no
// PAM PIN module to configure and useradd needs admin.
// ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecStatus {
    Applied,
    Spawned,
    Unavailable,
    Failed,
    Refused,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ExecOutcome {
    pub status: ExecStatus,
    pub message: String,
    pub attempted: Vec<Vec<String>>,
}

impl ExecOutcome {
    fn new(status: ExecStatus, message: String, attempted: Vec<Vec<String>>) -> Self {
        Self {
            status,
            message,
            attempted,
        }
    }
    pub fn applied(&self) -> bool {
        matches!(self.status, ExecStatus::Applied | ExecStatus::Spawned)
    }
}

pub const ACCOUNTS_BACKEND_PROGRAMS: &[&str] = &[
    "passwd",
    "fprintd-list",
    "fprintd-enroll",
    "fprintd-delete",
    "howdy",
];

type Runner<'a> = &'a dyn crate::settings_backends::CommandRunner;

fn run_argv(
    runner: Runner<'_>,
    attempted: &mut Vec<Vec<String>>,
    argv: &[&str],
) -> Result<crate::settings_backends::CommandOutput, String> {
    debug_assert!(ACCOUNTS_BACKEND_PROGRAMS.contains(&argv[0]));
    let owned: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    attempted.push(owned.clone());
    runner.run(&owned)
}

pub fn valid_username_strict(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

/// Parse `passwd -S <user>`: `user P 01/01/2026 0 99999 7 -1`
/// (P = password set, L = locked, NP = no password).
fn bounded_last_line(text: &str) -> String {
    // Align the tail slice to a char boundary: a multibyte
    // flood must not panic on backend output.
    let mut start = text.len().saturating_sub(4096);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    let tail = &text[start..];
    let tail = tail
        .char_indices()
        .find(|(_, c)| !c.is_control() || *c == '\n')
        .map(|(i, _)| &tail[i..])
        .unwrap_or(tail);
    bounded_detail(tail.trim().lines().last().unwrap_or(""), 256)
}

pub fn parse_passwd_status(stdout: &str) -> Option<&'static str> {
    // Complete shape only (proof31): a truncated line or a
    // garbage username is not a definite status. Every
    // trailing field must also be canonical (proof32):
    // a real MM/DD/YYYY date and integer age fields.
    if stdout.len() > 512 {
        return None;
    }
    let f: Vec<&str> = stdout.split_whitespace().take(8).collect();
    if f.len() != 7 || !valid_username_strict(f[0]) {
        return None;
    }
    let date: Vec<&str> = f[2].split('/').collect();
    let canonical_int = |s: &str, min: i64| {
        s.len() <= 10
            && s.parse::<i64>()
                .is_ok_and(|n| n >= min && n.to_string() == s)
    };
    let date_ok = date.len() == 3
        && date[0].len() == 2
        && date[1].len() == 2
        && date[2].len() == 4
        && date.iter().all(|d| d.bytes().all(|b| b.is_ascii_digit()))
        && date[0].parse::<u32>().is_ok_and(|m| (1..=12).contains(&m))
        && date[1].parse::<u32>().is_ok_and(|d| (1..=31).contains(&d));
    if !date_ok
        || !canonical_int(f[3], 0)
        || !canonical_int(f[4], 0)
        || !canonical_int(f[5], 0)
        || !canonical_int(f[6], -1)
    {
        return None;
    }
    match f[1] {
        "P" => Some("password set (PAM)"),
        "L" => Some("password locked"),
        "NP" => Some("no password set"),
        _ => None,
    }
}

/// Parse `fprintd-list <user>` enrolled finger lines.
pub fn parse_fprintd_list(stdout: &str) -> Vec<String> {
    if stdout.len() > 64 * 1024 {
        return Vec::new();
    }
    // Canonical finger identifiers only (proof31): the
    // "has no fingers enrolled" sentence is not a finger.
    const FINGERS: [&str; 10] = [
        "left-thumb",
        "left-index-finger",
        "left-middle-finger",
        "left-ring-finger",
        "left-little-finger",
        "right-thumb",
        "right-index-finger",
        "right-middle-finger",
        "right-ring-finger",
        "right-little-finger",
    ];
    let mut out: Vec<String> = Vec::new();
    for line in stdout.lines().take(4096) {
        if line.len() > 256 {
            continue;
        }
        let t = line.trim().trim_start_matches('-').trim();
        let Some(finger) = t.rsplit(':').next().map(str::trim) else {
            continue;
        };
        if FINGERS.contains(&finger) && !out.iter().any(|f| f == finger) {
            out.push(finger.to_string());
            if out.len() >= FINGERS.len() {
                break;
            }
        }
    }
    out
}

/// Live sign-in status lines for the Accounts page, probed from
/// the real tools. Absent tools say so.
pub fn probe_signin_with(
    runner: Runner<'_>,
    dirs: &[std::path::PathBuf],
    username: &str,
) -> Vec<(SignInMethod, String)> {
    let mut attempted = Vec::new();
    let mut out = Vec::new();
    let password = if valid_username_strict(username) {
        match run_argv(runner, &mut attempted, &["passwd", "-S", username]) {
            // The status must name the probed user
            // (proof32): another account's line is not
            // this user's password state.
            Ok(o)
                if o.success
                    && o.stdout.len() <= 512
                    && o.stdout.split_whitespace().next() == Some(username) =>
            {
                parse_passwd_status(&o.stdout)
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "managed by PAM (status unreadable)".into())
            }
            Ok(o) if o.success => "managed by PAM (status unreadable)".into(),
            _ => "managed by PAM (passwd status unavailable)".into(),
        }
    } else {
        "managed by PAM".into()
    };
    out.push((SignInMethod::Password, password));
    out.push((
        SignInMethod::Pin,
        "not available: no PAM PIN module to configure".into(),
    ));
    let fingerprint = if !crate::settings_backends::tool_in_dirs("fprintd-list", dirs) {
        "fprintd not installed".to_string()
    } else if valid_username_strict(username) {
        match run_argv(runner, &mut attempted, &["fprintd-list", username]) {
            Ok(o) if o.success => {
                let fingers = parse_fprintd_list(&o.stdout);
                if fingers.is_empty() {
                    "fprintd present; no fingers enrolled".into()
                } else {
                    format!("enrolled: {}", fingers.join(", "))
                }
            }
            Ok(o) => format!(
                "fprintd present; status failed: {}",
                bounded_last_line(&o.stderr)
            ),
            Err(e) => format!("fprintd unavailable: {}", bounded_detail(&e, 256)),
        }
    } else {
        "fprintd present".into()
    };
    out.push((SignInMethod::Fingerprint, fingerprint));
    out.push((
        SignInMethod::Face,
        if crate::settings_backends::tool_in_dirs("howdy", dirs) {
            "Howdy present; enrollment needs admin".into()
        } else {
            "Howdy not installed".into()
        },
    ));
    out
}

const TERMINALS: &[&str] = &[
    "gnome-terminal",
    "konsole",
    "xfce4-terminal",
    "alacritty",
    "kitty",
    "foot",
    "xterm",
];

/// Configure a sign-in method through the real backend.
/// Password opens a terminal running `passwd` (spawned, pid in
/// the message; Crabby never handles the secret). Fingerprint
/// runs `fprintd-enroll` (caller gives it a generous timeout and
/// the user touches the reader). Face runs `howdy add`, which
/// will honestly fail without admin. PIN refuses.
pub fn configure_signin_with(
    method: SignInMethod,
    runner: Runner<'_>,
    dirs: &[std::path::PathBuf],
    username: &str,
) -> ExecOutcome {
    let mut attempted = Vec::new();
    match method {
        SignInMethod::Pin => ExecOutcome::new(
            ExecStatus::Refused,
            "PIN sign-in has no PAM module to configure here; your password remains the sign-in method".into(),
            attempted,
        ),
        SignInMethod::Password => {
            let Some(term) = TERMINALS
                .iter()
                .find(|t| crate::settings_backends::tool_in_dirs(t, dirs))
            else {
                return ExecOutcome::new(
                    ExecStatus::Unavailable,
                    "no terminal emulator found to run passwd; run `passwd` in a terminal yourself".into(),
                    attempted,
                );
            };
            let argv: Vec<String> = match *term {
                "gnome-terminal" => vec![term.to_string(), "--".into(), "passwd".into()],
                _ => vec![term.to_string(), "-e".into(), "passwd".into()],
            };
            attempted.push(argv.clone());
            match std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(child) => ExecOutcome::new(
                    ExecStatus::Spawned,
                    format!(
                        "Opened {term} running passwd (pid {}); Crabby never sees your password",
                        child.id()
                    ),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!(
                        "{term} could not start: {}; run `passwd` yourself",
                        bounded_detail(&e.to_string(), 256)
                    ),
                    attempted,
                ),
            }
        }
        SignInMethod::Fingerprint => {
            if !valid_username_strict(username) {
                return ExecOutcome::new(
                    ExecStatus::Refused,
                    "username failed validation; enrollment not started".into(),
                    attempted,
                );
            }
            match run_argv(runner, &mut attempted, &["fprintd-enroll", username]) {
                Ok(o)
                    if o.success
                        && o.stdout.len() <= 64 * 1024
                        && o.stdout.contains("enroll-completed") =>
                {
                    ExecOutcome::new(
                        ExecStatus::Applied,
                        format!("Fingerprint enrolled for {username} (fprintd)"),
                        attempted,
                    )
                }
                Ok(o) if o.success => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!(
                        "fprintd-enroll finished without enroll-completed: {}",
                        bounded_last_line(&o.stdout)
                    ),
                    attempted,
                ),
                Ok(o) => ExecOutcome::new(
                    ExecStatus::Failed,
                    format!(
                        "fingerprint enrollment failed: {}",
                        {
                            let err = bounded_last_line(&o.stderr);
                            if err.is_empty() {
                                bounded_last_line(&o.stdout)
                            } else {
                                err
                            }
                        }
                    ),
                    attempted,
                ),
                Err(e) => ExecOutcome::new(
                    ExecStatus::Unavailable,
                    format!(
                        "fprintd-enroll unavailable: {}; nothing enrolled",
                        bounded_detail(&e, 256)
                    ),
                    attempted,
                ),
            }
        }
        SignInMethod::Face => match run_argv(runner, &mut attempted, &["howdy", "add"]) {
            Ok(o) if o.success => ExecOutcome::new(
                ExecStatus::Applied,
                "Face model added via Howdy".into(),
                attempted,
            ),
            Ok(o) => ExecOutcome::new(
                ExecStatus::Failed,
                format!(
                    "Howdy enrollment failed (it needs admin and a camera): {}",
                    {
                            let err = bounded_last_line(&o.stderr);
                            if err.is_empty() {
                                bounded_last_line(&o.stdout)
                            } else {
                                err
                            }
                        }
                ),
                attempted,
            ),
            Err(e) => ExecOutcome::new(
                ExecStatus::Unavailable,
                format!("Howdy unavailable: {}; nothing enrolled", bounded_detail(&e, 256)),
                attempted,
            ),
        },
    }
}

/// Set the profile picture: validate PNG/JPEG magic + size cap,
/// copy to `~/.face` and `~/.face.icon` (what display managers
/// and AccountsService read), verify the copy.
pub fn set_profile_picture(home: &std::path::Path, source: &std::path::Path) -> ExecOutcome {
    // Bounded above the 8 MiB refusal below so oversize images
    // still get that message rather than a read failure.
    let bytes = match crate::core::read_bytes_bounded(source, 16 * 1024 * 1024, true) {
        Some(b) => b,
        None => {
            return ExecOutcome::new(
                ExecStatus::Unavailable,
                format!(
                    "could not read {}",
                    bounded_render(&source.to_string_lossy(), 256)
                ),
                Vec::new(),
            )
        }
    };
    if bytes.len() > 8 * 1024 * 1024 {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "profile picture over 8 MiB; choose a smaller image".into(),
            Vec::new(),
        );
    }
    let is_png = bytes.starts_with(&[0x89, b'P', b'N', b'G']);
    let is_jpeg = bytes.starts_with(&[0xFF, 0xD8, 0xFF]);
    if !is_png && !is_jpeg {
        return ExecOutcome::new(
            ExecStatus::Refused,
            "profile picture must be PNG or JPEG (magic bytes checked); nothing copied".into(),
            Vec::new(),
        );
    }
    for name in [".face", ".face.icon"] {
        let dest = home.join(name);
        if let Err(e) = std::fs::write(&dest, &bytes) {
            return ExecOutcome::new(
                ExecStatus::Failed,
                format!(
                    "could not write {}: {}",
                    bounded_render(&dest.to_string_lossy(), 256),
                    bounded_detail(&e.to_string(), 256)
                ),
                Vec::new(),
            );
        }
        match crate::core::read_bytes_bounded(&dest, 8 * 1024 * 1024, true) {
            Some(back) if back == bytes => {}
            _ => {
                return ExecOutcome::new(
                    ExecStatus::Failed,
                    format!(
                        "profile picture read-back disagrees at {}",
                        bounded_render(&dest.to_string_lossy(), 256)
                    ),
                    Vec::new(),
                )
            }
        }
    }
    ExecOutcome::new(
        ExecStatus::Applied,
        format!(
            "Profile picture set from {} ({} bytes, ~/.face + ~/.face.icon)",
            bounded_render(&source.to_string_lossy(), 256),
            bytes.len()
        ),
        Vec::new(),
    )
}

// ---------------------------------------------------------------------
// Host executor round 2: Accounts settings -> host
// ---------------------------------------------------------------------
// Sign-in probing/configuration and profile pictures already have
// executors. This applies the stored page remainder and is mostly
// honest refusal: auto-login is a display-manager/admin change,
// PIN length has no PIN behind it, sync has no service, and email
// accounts are app data. The one real host leg is require-sign-in
// on wake (GNOME screensaver lock / macOS askForPassword /
// Windows wake sign-in value).

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

pub fn apply_accounts_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    s: &AccountsSettings,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            a.gsettings_bool(
                runner,
                "require sign-in on wake",
                "org.gnome.desktop.screensaver",
                "lock-enabled",
                s.sign_in.require_signin_on_wake,
            );
            a.gsettings_bool(
                runner,
                "lock on suspend",
                "org.gnome.desktop.screensaver",
                "ubuntu-lock-on-suspend",
                s.sign_in.require_signin_on_wake,
            );
        }
        OsKind::Windows => {
            a.reg_dword(
                runner,
                "require sign-in on wake",
                r"HKCU\Control Panel\Desktop",
                "DelayLockInterval",
                if s.sign_in.require_signin_on_wake {
                    0
                } else {
                    0xffff_ffff
                },
            );
        }
        OsKind::MacOs => {
            a.defaults_bool(
                runner,
                "require password after sleep/screensaver",
                "com.apple.screensaver",
                "askForPassword",
                s.sign_in.require_signin_on_wake,
            );
            a.defaults(
                runner,
                "password delay after sleep/screensaver",
                "com.apple.screensaver",
                "askForPasswordDelay",
                "-int",
                if s.sign_in.require_signin_on_wake {
                    "0"
                } else {
                    "86400"
                },
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "accounts settings",
                "no host accounts backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        if s.sign_in.auto_login {
            a.leg_refused(
                "automatic login",
                "auto-login is a display-manager/admin configuration; refused, not sudo'd",
            );
        }
        a.leg_refused(
            "PIN length preference",
            "stored only; no PIN sign-in exists to apply it to",
        );
        if s.sync.enabled {
            a.leg_refused(
                "settings/theme/wallpaper sync",
                "no sync service exists; preferences are inert until one does",
            );
        }
        if !s.email_accounts.is_empty() {
            a.leg_refused(
                "email accounts",
                "mail account data belongs to Crabby Mail, not a host accounts setting",
            );
        }
        if !s.family.is_empty() {
            a.leg_refused("family grouping",
                "organizational only in Crabby; family policy is enforced by the family gate, not a host account change");
        }
        a.leg_refused(
            "other users and account type",
            "creating/removing/retyping users is an admin action; refused, not sudo'd",
        );
    }
    a.finish("Accounts")
}

// ---------------------------------------------------------------------
// Scope digests: bounded change / snapshot planning (counts only)
// ---------------------------------------------------------------------

/// Length-gated string-change judgement: strings compare
/// only when both fit `cap` bytes; an overlong side counts
/// as changed without being scanned or hashed, so forged
/// labels / addresses cost O(1) to judge and are never
/// echoed into a digest.
fn scope_str_changed(a: &str, b: &str, cap: usize) -> bool {
    if a.len() > cap || b.len() > cap {
        return true;
    }
    a != b
}

fn scope_bump(count: &mut usize, changed: bool) {
    if changed {
        *count = count.saturating_add(1);
    }
}

/// Scan cap for digest identity judgement over snapshot
/// other-user lists (counts only, deterministic prefix).
pub const MAX_SCOPE_SNAPSHOT_SCAN: usize = 512;

/// Counts-only digest of what differs between two accounts
/// configurations, for apply planning. Never carries
/// usernames, labels, or addresses: per-section
/// changed-field counts plus bounded family / email
/// add-remove-modify counts. Identity strings are judged
/// only inside explicit byte gates (family 64, email
/// address 382) and scan caps; overlong entries are
/// counted as unjudged, never compared.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountsChangeDigest {
    pub sign_in_changed: usize,
    pub sync_changed: usize,
    pub agent_changed: usize,
    pub family_added: usize,
    pub family_removed: usize,
    pub family_unjudged: usize,
    pub email_added: usize,
    pub email_removed: usize,
    pub email_modified: usize,
    pub email_unjudged: usize,
    pub duplicate_email: usize,
    pub total_changed: usize,
    pub any_changed: bool,
    pub scan_truncated: bool,
}

impl AccountsSettings {
    /// Bounded change digest from `self` (current) to
    /// `other` (proposed). Email identity is the
    /// case-insensitive address inside the length gate,
    /// first occurrence wins on duplicates.
    pub fn change_digest(&self, other: &AccountsSettings) -> AccountsChangeDigest {
        let mut d = AccountsChangeDigest::default();
        for changed in [
            self.sign_in.auto_login != other.sign_in.auto_login,
            self.sign_in.require_signin_on_wake != other.sign_in.require_signin_on_wake,
            self.sign_in.pin_length_pref != other.sign_in.pin_length_pref,
        ] {
            scope_bump(&mut d.sign_in_changed, changed);
        }
        for changed in [
            self.sync.enabled != other.sync.enabled,
            self.sync.sync_theme != other.sync.sync_theme,
            self.sync.sync_wallpaper != other.sync.sync_wallpaper,
            self.sync.sync_settings != other.sync.sync_settings,
        ] {
            scope_bump(&mut d.sync_changed, changed);
        }
        for changed in [
            self.agent.enabled != other.agent.enabled,
            self.agent.level != other.agent.level,
            self.agent.audit != other.agent.audit,
        ] {
            scope_bump(&mut d.agent_changed, changed);
        }
        // Pre-allowed action set difference (enum identity,
        // bounded by the action vocabulary).
        let agent_actions_changed = AgentAction::ALL
            .iter()
            .filter(|action| {
                self.agent.allowed.contains(action) != other.agent.allowed.contains(action)
            })
            .count();
        d.agent_changed = d.agent_changed.saturating_add(agent_actions_changed);
        d.scan_truncated = self.family.len() > MAX_FAMILY_MEMBERS
            || other.family.len() > MAX_FAMILY_MEMBERS
            || self.email_accounts.len() > MAX_EMAIL_ACCOUNTS
            || other.email_accounts.len() > MAX_EMAIL_ACCOUNTS;
        // Family: gate before any set membership comparison.
        fn family_set<'a>(names: &'a BTreeSet<String>, unjudged: &mut usize) -> BTreeSet<&'a str> {
            let mut set = BTreeSet::new();
            for name in names.iter().take(MAX_FAMILY_MEMBERS) {
                if name.len() > 64 {
                    *unjudged = unjudged.saturating_add(1);
                } else {
                    set.insert(name.as_str());
                }
            }
            set
        }
        let mine = family_set(&self.family, &mut d.family_unjudged);
        let theirs = family_set(&other.family, &mut d.family_unjudged);
        d.family_added = theirs.difference(&mine).count();
        d.family_removed = mine.difference(&theirs).count();
        // Email placeholders: address identity only inside
        // the 382-byte gate, folded after gating.
        fn email_map<'a>(
            accounts: &'a [EmailAccount],
            unjudged: &mut usize,
            duplicates: &mut usize,
        ) -> std::collections::HashMap<String, &'a EmailAccount> {
            let mut map: std::collections::HashMap<String, &EmailAccount> =
                std::collections::HashMap::new();
            for account in accounts.iter().take(MAX_EMAIL_ACCOUNTS) {
                if account.address.len() > 254 + 128 {
                    *unjudged = unjudged.saturating_add(1);
                    continue;
                }
                let key = account.address.trim().to_ascii_lowercase();
                if map.contains_key(&key) {
                    *duplicates = duplicates.saturating_add(1);
                } else {
                    map.insert(key, account);
                }
            }
            map
        }
        let mine = email_map(
            &self.email_accounts,
            &mut d.email_unjudged,
            &mut d.duplicate_email,
        );
        let theirs = email_map(
            &other.email_accounts,
            &mut d.email_unjudged,
            &mut d.duplicate_email,
        );
        for (key, account) in &theirs {
            match mine.get(key) {
                None => d.email_added = d.email_added.saturating_add(1),
                Some(old) => {
                    if old.provider != account.provider
                        || old.connected != account.connected
                        || scope_str_changed(&old.label, &account.label, 256)
                    {
                        d.email_modified = d.email_modified.saturating_add(1);
                    }
                }
            }
        }
        for key in mine.keys() {
            if !theirs.contains_key(key) {
                d.email_removed = d.email_removed.saturating_add(1);
            }
        }
        d.total_changed = d
            .sign_in_changed
            .saturating_add(d.sync_changed)
            .saturating_add(d.agent_changed)
            .saturating_add(d.family_added)
            .saturating_add(d.family_removed)
            .saturating_add(d.email_added)
            .saturating_add(d.email_removed)
            .saturating_add(d.email_modified);
        d.any_changed = d.total_changed > 0;
        d
    }
}

/// Counts-only digest of an accounts snapshot: presence
/// and account-type tallies without any username, display
/// name, home, or shell. Duplicate username judgement is
/// length-gated (64 bytes) inside the
/// [`MAX_SCOPE_SNAPSHOT_SCAN`] prefix; overlong names are
/// counted, never compared.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountsSnapshotDigest {
    pub current_present: bool,
    pub current_is_administrator: bool,
    pub current_is_root: bool,
    pub others_total: usize,
    pub others_administrators: usize,
    pub others_standard: usize,
    pub family_members: usize,
    pub duplicate_usernames: usize,
    pub duplicate_uids: usize,
    pub overlong_usernames: usize,
    pub scan_truncated: bool,
}

impl AccountsSnapshot {
    /// Bounded counts-only snapshot digest. Deterministic:
    /// the first [`MAX_SCOPE_SNAPSHOT_SCAN`] other users
    /// in stored order are judged.
    pub fn digest(&self) -> AccountsSnapshotDigest {
        let mut d = AccountsSnapshotDigest {
            current_present: self.current.is_some(),
            others_total: self.others.len(),
            scan_truncated: self.others.len() > MAX_SCOPE_SNAPSHOT_SCAN,
            ..AccountsSnapshotDigest::default()
        };
        if let Some(current) = &self.current {
            d.current_is_administrator = current.account_type == AccountType::Administrator;
            d.current_is_root = current.uid == 0;
        }
        let mut usernames: BTreeSet<&str> = BTreeSet::new();
        let mut uids: BTreeSet<u32> = BTreeSet::new();
        for other in self.others.iter().take(MAX_SCOPE_SNAPSHOT_SCAN) {
            match other.account_type {
                AccountType::Administrator => {
                    d.others_administrators = d.others_administrators.saturating_add(1)
                }
                AccountType::Standard => d.others_standard = d.others_standard.saturating_add(1),
            }
            if other.family_member {
                d.family_members = d.family_members.saturating_add(1);
            }
            if other.username.len() > 64 {
                d.overlong_usernames = d.overlong_usernames.saturating_add(1);
            } else if !usernames.insert(other.username.as_str()) {
                d.duplicate_usernames = d.duplicate_usernames.saturating_add(1);
            }
            if !uids.insert(other.uid) {
                d.duplicate_uids = d.duplicate_uids.saturating_add(1);
            }
        }
        d
    }
}

#[cfg(test)]
mod scope_digest_tests {
    use super::*;

    fn email(label: &str, address: &str) -> EmailAccount {
        EmailAccount {
            label: label.into(),
            address: address.into(),
            provider: EmailProvider::GenericImap,
            connected: false,
        }
    }

    #[test]
    fn change_digest_identical_is_quiet_and_counts_sections() {
        let a = AccountsSettings::default();
        assert!(!a.change_digest(&a.clone()).any_changed);
        let mut b = a.clone();
        b.sign_in.auto_login = true;
        b.sync.sync_theme = true;
        b.agent.enabled = true;
        b.agent.allowed.insert(AgentAction::OpenApps);
        let d = a.change_digest(&b);
        assert_eq!(d.sign_in_changed, 1);
        assert_eq!(d.sync_changed, 1);
        assert_eq!(d.agent_changed, 2);
        assert_eq!(d.total_changed, 4);
    }

    #[test]
    fn change_digest_family_and_email_add_remove_modify() {
        let mut a = AccountsSettings::default();
        a.family = ["alice".to_string(), "bob".to_string()]
            .into_iter()
            .collect();
        a.email_accounts = vec![
            email("Home", "alice@example.com"),
            email("Work", "bob@example.com"),
        ];
        let mut b = a.clone();
        b.family.remove("bob");
        b.family.insert("carol".into());
        b.email_accounts = vec![
            email("Home renamed", "ALICE@example.com"),
            email("Home again", "alice@example.com"),
            email("New", "carol@example.com"),
        ];
        let d = a.change_digest(&b);
        assert_eq!(d.family_added, 1);
        assert_eq!(d.family_removed, 1);
        assert_eq!(d.email_added, 1);
        assert_eq!(d.email_removed, 1);
        assert_eq!(d.email_modified, 1);
        assert_eq!(d.duplicate_email, 1);
        assert!(!format!("{d:?}").contains("alice"));
    }

    #[test]
    fn change_digest_forged_overlong_never_compared() {
        let mut a = AccountsSettings::default();
        a.family.insert("f".repeat(100_000));
        a.email_accounts = vec![email("x", &format!("{}@example.com", "e".repeat(100_000)))];
        let b = a.clone();
        let d = a.change_digest(&b);
        assert_eq!(d.family_unjudged, 2);
        assert_eq!(d.email_unjudged, 2);
        assert_eq!(d.family_added + d.family_removed, 0);
        assert_eq!(d.email_added + d.email_removed + d.email_modified, 0);
        // Multibyte labels stay safe and count as modified
        // only through the gated comparison.
        let mut c = AccountsSettings::default();
        c.email_accounts = vec![email(&"\u{1f600}".repeat(1_000), "a@example.com")];
        let mut e = AccountsSettings::default();
        e.email_accounts = vec![email("plain", "a@example.com")];
        assert_eq!(c.change_digest(&e).email_modified, 1);
    }

    #[test]
    fn snapshot_digest_counts_without_names() {
        let empty = AccountsSnapshot::default().digest();
        assert!(!empty.current_present);
        assert_eq!(empty.others_total, 0);
        let other = |username: &str, uid: u32, admin: bool, family: bool| OtherUser {
            username: username.into(),
            display_name: "Display".into(),
            uid,
            account_type: if admin {
                AccountType::Administrator
            } else {
                AccountType::Standard
            },
            family_member: family,
        };
        let snap = AccountsSnapshot {
            current: Some(UserProfile {
                username: "root".into(),
                display_name: "Root".into(),
                uid: 0,
                account_type: AccountType::Administrator,
                home: "/root".into(),
                shell: "/bin/sh".into(),
            }),
            others: vec![
                other("alice", 1000, true, true),
                other("alice", 1000, false, false),
                other(&"z".repeat(10_000), 1001, false, true),
            ],
        };
        let d = snap.digest();
        assert!(d.current_present && d.current_is_administrator && d.current_is_root);
        assert_eq!(d.others_total, 3);
        assert_eq!(d.others_administrators, 1);
        assert_eq!(d.others_standard, 2);
        assert_eq!(d.family_members, 2);
        assert_eq!(d.duplicate_usernames, 1);
        assert_eq!(d.duplicate_uids, 1);
        assert_eq!(d.overlong_usernames, 1);
        assert!(!format!("{d:?}").contains("alice"));
    }

    #[test]
    fn snapshot_digest_truncates_forged_flood() {
        let snap = AccountsSnapshot {
            current: None,
            others: (0..MAX_SCOPE_SNAPSHOT_SCAN + 10)
                .map(|i| OtherUser {
                    username: format!("user{i}"),
                    display_name: String::new(),
                    uid: 1000 + i as u32,
                    account_type: AccountType::Standard,
                    family_member: false,
                })
                .collect(),
        };
        let d = snap.digest();
        assert!(d.scan_truncated);
        assert_eq!(d.others_total, MAX_SCOPE_SNAPSHOT_SCAN + 10);
        assert_eq!(d.others_standard, MAX_SCOPE_SNAPSHOT_SCAN);
    }
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn accounts_wake_signin_legs_and_refusals() {
        let mut s = AccountsSettings::default();
        s.sign_in.auto_login = true;
        s.sync.enabled = true;
        let probe = apply_accounts_host_with(&MockRunner::new(), OsKind::Linux, &s);
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        let out = apply_accounts_host_with(&mock, OsKind::Linux, &s);
        assert_eq!(out.applied_legs, 2, "{}", out.message);
        assert!(out.message.contains("automatic login"), "{}", out.message);
        assert!(out.message.contains("sync"), "{}", out.message);
        for os in [OsKind::Windows, OsKind::MacOs] {
            let out = apply_accounts_host_with(&MockRunner::new(), os, &s);
            assert!(!out.attempted.is_empty(), "{os:?}");
        }
        let out = apply_accounts_host_with(&MockRunner::new(), OsKind::Other, &s);
        assert_eq!(out.status, HostStatus::Refused);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
roshan:x:1000:1000:Roshan Kumar Singh,Room 1:/home/roshan:/bin/bash
family:x:1001:1001::/home/family:/bin/zsh
svc:x:999:999::/home/svc:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
broken line without fields
baduid:x:abc:1000::/home/bad:/bin/bash
roshan:x:1002:1000:Duplicate:/home/dupe:/bin/bash
";
    const GROUP: &str = "\
root:x:0:
sudo:x:27:roshan
wheel:x:10:family
users:x:100:roshan,family
";

    #[test]
    fn passwd_parse_filters_and_sanitizes() {
        let entries = parse_passwd(PASSWD);
        // root, daemon, roshan, family, svc, nobody (broken/baduid/
        // duplicate dropped).
        assert_eq!(entries.len(), 6);
        let roshan = entries.iter().find(|e| e.name == "roshan").unwrap();
        assert_eq!(roshan.uid, 1000); // first wins over duplicate
        assert_eq!(roshan.full_name, "Roshan Kumar Singh"); // GECOS room dropped
        assert!(roshan.is_human());
        assert!(!entries.iter().find(|e| e.name == "svc").unwrap().is_human());
        assert!(!entries
            .iter()
            .find(|e| e.name == "nobody")
            .unwrap()
            .is_human());
        assert!(!entries
            .iter()
            .find(|e| e.name == "root")
            .unwrap()
            .is_human());
        // Control characters in GECOS never reach the UI.
        let evil = parse_passwd("eve:x:1000:1000:Eve\u{1b}[31m:/home/eve:/bin/bash\n");
        assert!(!evil[0].full_name.contains('\u{1b}'));
        assert!(parse_passwd("").is_empty());
        assert!(parse_passwd("::::::\n").is_empty());
    }

    #[test]
    fn current_user_resolution_priority() {
        let entries = parse_passwd(PASSWD);
        let admins = parse_admin_members(GROUP);
        assert!(admins.contains("roshan") && admins.contains("family"));
        assert!(!admins.contains("root")); // only sudo/wheel/admin count
                                           // Effective uid beats a stale $USER.
        let me = resolve_current_user(&entries, &admins, Some(1000), Some("family"), None).unwrap();
        assert_eq!(me.username, "roshan");
        assert_eq!(me.display_name, "Roshan Kumar Singh");
        assert_eq!(me.account_type, AccountType::Administrator);
        assert_eq!(me.avatar_initials(), "RK");
        // Fallbacks: $USER, then $HOME, then None.
        let me = resolve_current_user(&entries, &admins, None, Some("family"), None).unwrap();
        assert_eq!(me.display_name, "family"); // empty GECOS -> username
        let me = resolve_current_user(&entries, &admins, None, None, Some("/home/roshan")).unwrap();
        assert_eq!(me.username, "roshan");
        assert!(resolve_current_user(&entries, &admins, Some(4242), Some("ghost"), None).is_none());
        // Root session is shown honestly, as Administrator.
        let me = resolve_current_user(&entries, &admins, Some(0), None, None).unwrap();
        assert_eq!(
            (me.username.as_str(), me.account_type),
            ("root", AccountType::Administrator)
        );
        // Effective uid parsing from /proc/self/status shape.
        assert_eq!(
            parse_effective_uid("Name:\tcrabby\nUid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        assert_eq!(parse_effective_uid("Name:\tcrabby\n"), None);
    }

    #[test]
    fn snapshot_others_and_family() {
        let entries = parse_passwd(PASSWD);
        let admins = parse_admin_members(GROUP);
        let family: BTreeSet<String> = ["family".to_string()].into_iter().collect();
        let snap = AccountsSnapshot::from_parts(&entries, &admins, Some(1000), None, None, &family);
        assert_eq!(snap.current.unwrap().username, "roshan");
        assert_eq!(snap.others.len(), 1);
        assert_eq!(snap.others[0].username, "family");
        assert!(snap.others[0].family_member);
        assert_eq!(snap.others[0].account_type, AccountType::Administrator);
    }

    #[test]
    fn username_and_proposal_validation() {
        assert!(validate_username("roshan").is_ok());
        assert!(validate_username("a_b-1").is_ok());
        for bad in ["", "Root", "root", "1abc", "a b", "a-", "-a", "a.b"] {
            assert!(validate_username(bad).is_err(), "{bad:?} should fail");
        }
        let entries = parse_passwd(PASSWD);
        let ok = NewAccountProposal {
            username: "newuser".into(),
            display_name: "New User".into(),
            account_type: AccountType::Standard,
            family_member: true,
        };
        assert!(is_valid(&ok.validate(&entries)));
        // Valid proposal still cannot be created by Crabby yet.
        assert!(ok.create(&entries).unwrap_err().contains("not available"));
        let dupe = NewAccountProposal {
            username: "roshan".into(),
            ..ok.clone()
        };
        assert!(!is_valid(&dupe.validate(&entries)));
        assert!(remove_other_user("family").is_err());
        assert!(change_account_type("family", AccountType::Administrator).is_err());
    }

    #[test]
    fn signin_stubs_are_honest() {
        for method in SignInMethod::ALL {
            let err = method.configure().unwrap_err();
            assert!(err.to_string().contains("not available"), "{method:?}");
        }
        assert!(matches!(
            SignInMethod::Password.status(),
            SignInStatus::ManagedBySystem(_)
        ));
        // PIN has no backend; fingerprint/face are managed by
        // fprintd/Howdy through the executor.
        assert!(matches!(
            SignInMethod::Pin.status(),
            SignInStatus::Unavailable(_)
        ));
        for method in [SignInMethod::Fingerprint, SignInMethod::Face] {
            assert!(matches!(method.status(), SignInStatus::ManagedBySystem(_)));
        }
        let mut s = SignInSettings::default();
        assert!(is_valid(&s.validate()));
        s.pin_length_pref = 3;
        assert!(!is_valid(&s.validate()));
        s.pin_length_pref = 6;
        s.auto_login = true;
        // Auto-login is a warning (stored, risky), not an error.
        let issues = s.validate();
        assert!(is_valid(&issues) && issues.len() >= 2);
    }

    #[test]
    fn sync_cannot_be_enabled() {
        let mut sync = SyncSettings::default();
        assert!(sync.validate().is_empty());
        sync.sync_theme = true;
        let issues = sync.validate();
        assert!(is_valid(&issues) && issues.len() == 1); // inert warning
        sync.enabled = true;
        assert!(!is_valid(&sync.validate()));
    }

    #[test]
    fn email_placeholders_hold_no_credentials() {
        let account =
            EmailAccount::new("Personal", "Roshan@Example.COM", EmailProvider::Gmail).unwrap();
        assert_eq!(account.address, "roshan@example.com");
        assert!(!account.connected);
        assert!(account.connect().is_err());
        for bad in [
            "",
            "nope",
            "a@b",
            "a b@c.com",
            "a@@c.com",
            "@c.com",
            "a@.com",
        ] {
            assert!(validate_email_address(bad).is_err(), "{bad:?}");
        }
        let mut s = AccountsSettings::default();
        s.add_email_account(account.clone()).unwrap();
        assert!(s.add_email_account(account).is_err()); // duplicate
                                                        // A hand-forged "connected" placeholder fails validation.
        s.email_accounts[0].connected = true;
        assert!(!is_valid(&s.validate()));
    }

    #[test]
    fn agent_validation_rules() {
        let mut agent = AgentSettings::default();
        assert!(is_valid(&agent.validate()));
        // Sensitive actions can never be pre-allowed.
        for action in [
            AgentAction::DeleteFiles,
            AgentAction::RunCommands,
            AgentAction::SendMessages,
            AgentAction::SpendMoney,
        ] {
            agent.allowed.insert(action);
            assert!(!is_valid(&agent.validate()), "{action:?}");
            agent.allowed.clear();
        }
        agent.allowed.insert(AgentAction::ReadFiles);
        assert!(is_valid(&agent.validate())); // inert warning only
                                              // Enabled agent requires audit on and a real level.
        agent.enabled = true;
        agent.audit.enabled = false;
        assert!(!is_valid(&agent.validate()));
        agent.audit.enabled = true;
        agent.level = PermissionLevel::Off;
        assert!(!is_valid(&agent.validate()));
        agent.level = PermissionLevel::AllowListed;
        assert!(is_valid(&agent.validate()));
        // Bounds.
        agent.audit.retention_days = 0;
        assert!(!is_valid(&agent.validate()));
        agent.audit.retention_days = 366;
        assert!(!is_valid(&agent.validate()));
        agent.audit.retention_days = 90;
        agent.audit.max_entries = 99;
        assert!(!is_valid(&agent.validate()));
    }

    #[test]
    fn agent_decision_matrix() {
        let mut agent = AgentSettings::default();
        // Disabled: everything denied.
        assert_eq!(decide(&agent, AgentAction::ReadFiles), Decision::Deny);
        agent.enabled = true;
        // Ask-every-time: everything asks.
        for action in AgentAction::ALL {
            assert_eq!(decide(&agent, action), Decision::AskUser, "{action:?}");
        }
        // Allow-listed: listed benign action allowed, unlisted asks,
        // sensitive asks even if a bad config listed it.
        agent.level = PermissionLevel::AllowListed;
        agent.allowed.insert(AgentAction::ReadFiles);
        agent.allowed.insert(AgentAction::SpendMoney); // invalid config
        assert_eq!(decide(&agent, AgentAction::ReadFiles), Decision::Allow);
        assert_eq!(decide(&agent, AgentAction::WriteFiles), Decision::AskUser);
        assert_eq!(decide(&agent, AgentAction::SpendMoney), Decision::AskUser);
        assert_eq!(decide(&agent, AgentAction::RunCommands), Decision::AskUser);
        agent.level = PermissionLevel::Off;
        assert_eq!(decide(&agent, AgentAction::ReadFiles), Decision::Deny);
    }

    #[test]
    fn audit_log_cap_prune_and_hygiene() {
        let mut log = AuditLog::new(3);
        for i in 0..5 {
            assert!(log.record(i, AgentAction::ReadFiles, Decision::Allow, "ok", true));
        }
        assert_eq!(log.entries().len(), 3);
        assert_eq!(log.entries()[0].unix_secs, 2); // oldest dropped
                                                   // Denied entries skipped when log_denied is off.
        assert!(!log.record(9, AgentAction::SpendMoney, Decision::Deny, "no", false));
        assert!(log.record(9, AgentAction::SpendMoney, Decision::Deny, "no", true));
        assert_eq!(log.count_for(AgentAction::SpendMoney, Decision::Deny), 1);
        // Detail is sanitized and capped.
        log.record(
            10,
            AgentAction::OpenApps,
            Decision::Allow,
            &"x".repeat(500),
            true,
        );
        assert_eq!(log.entries().last().unwrap().detail.chars().count(), 200);
        // Retention prune keeps recent and future-dated entries.
        let mut log = AuditLog::new(100);
        log.record(0, AgentAction::ReadFiles, Decision::Allow, "old", true);
        log.record(
            90 * 86_400,
            AgentAction::ReadFiles,
            Decision::Allow,
            "new",
            true,
        );
        assert_eq!(log.prune(90 * 86_400, 30), 1);
        assert_eq!(log.entries()[0].detail, "new");
    }

    #[test]
    fn config_round_trip_and_hostile_input() {
        let mut s = AccountsSettings::default();
        s.sign_in.auto_login = true;
        s.sync.sync_theme = true;
        s.family.insert("family".into());
        s.add_email_account(
            EmailAccount::new("Personal", "roshan@example.com", EmailProvider::Gmail).unwrap(),
        )
        .unwrap();
        s.agent.enabled = true;
        s.agent.level = PermissionLevel::AllowListed;
        s.agent.allowed.insert(AgentAction::ReadFiles);
        let text = s.to_text();
        assert_eq!(AccountsSettings::parse(&text), s);
        assert!(is_valid(&AccountsSettings::parse(&text).validate()));
        // Hostile/corrupt file: credentials dropped, sensitive
        // pre-allow dropped, numbers clamped, junk ignored.
        let hostile = "\
email.password=hunter2
agent.token=abc123
agent.allowed=read_files,spend_money,run_commands,bogus
signin.pin_length_pref=99
agent.audit.retention_days=99999
agent.level=nonsense
family.members=family,Root,ok_user
email.accounts=Bad|not-an-email|Gmail;Good|good@example.com|IMAP
sync.enabled=true
";
        let parsed = AccountsSettings::parse(hostile);
        assert_eq!(
            parsed.agent.allowed,
            [AgentAction::ReadFiles].into_iter().collect()
        );
        assert_eq!(parsed.sign_in.pin_length_pref, 8);
        assert_eq!(parsed.agent.audit.retention_days, 365);
        assert_eq!(parsed.agent.level, PermissionLevel::AskEveryTime);
        assert_eq!(parsed.family.len(), 2);
        assert_eq!(parsed.email_accounts.len(), 1);
        assert!(!parsed.email_accounts[0].connected);
        // sync.enabled=true downgrades on parse: no service.
        assert!(!parsed.sync.enabled);
        assert!(!parsed.to_text().contains("sync.enabled=true"));
        assert!(!parsed.to_text().contains("hunter2"));
        assert_eq!(
            AccountsSettings::parse("garbage\n===\n"),
            AccountsSettings::default()
        );
    }

    #[test]
    fn rows_cover_sections_and_apply_is_honest() {
        let entries = parse_passwd(PASSWD);
        let admins = parse_admin_members(GROUP);
        let family: BTreeSet<String> = ["family".to_string()].into_iter().collect();
        let snap = AccountsSnapshot::from_parts(&entries, &admins, Some(1000), None, None, &family);
        let mut s = AccountsSettings {
            family,
            ..Default::default()
        };
        let all = rows(&s, &snap);
        for section in Section::ALL {
            assert!(
                all.iter().any(|r| r.section == section),
                "no rows for {}",
                section.label()
            );
            assert_eq!(Section::from_name(section.label()), Some(section));
        }
        // Sync master + password sync are locked off.
        for id in ["accounts.sync.enabled", "accounts.sync.passwords"] {
            let row = all.iter().find(|r| r.id == id).unwrap();
            assert_eq!(
                row.kind,
                AccountRowKind::Toggle {
                    on: false,
                    locked: true
                }
            );
        }
        // Applying locked/stub rows changes nothing, explains itself.
        let before = s.clone();
        assert!(apply(&mut s, "accounts.sync.enabled").contains("not available"));
        assert!(apply(&mut s, "accounts.signin.pin").contains("not available"));
        assert!(apply(&mut s, "accounts.family.add").contains("not available"));
        assert_eq!(s, before);
        // Stored preferences toggle and say so.
        assert!(apply(&mut s, "accounts.signin.auto_login").contains("stored"));
        assert!(s.sign_in.auto_login);
        // Enabling the agent forces audit on; audit then locks.
        s.agent.audit.enabled = false;
        apply(&mut s, "accounts.agent.enabled");
        assert!(s.agent.enabled && s.agent.audit.enabled);
        assert!(apply(&mut s, "accounts.agent.audit").contains("must stay on"));
        assert!(s.agent.audit.enabled);
        assert!(is_valid(&s.validate()));
        // Unknown id is a no-op.
        assert_eq!(apply(&mut s, "accounts.nope"), "");
    }
}

#[cfg(test)]
mod executor_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn probe_and_configure_signin() {
        assert_eq!(
            parse_passwd_status("ros P 01/01/2026 0 99999 7 -1"),
            Some("password set (PAM)")
        );
        assert_eq!(
            parse_passwd_status("ros L 01/01/2026 0 99999 7 -1"),
            Some("password locked")
        );
        assert_eq!(
            parse_fprintd_list("found 1 devices\nDevice at /net/reactivated/Fprint/Device/0\nFingerprints for user ros on Synaptics:\n - #0: right-index-finger\n"),
            vec!["right-index-finger".to_string()]
        );
        let runner = MockRunner::new().on(
            &["passwd", "-S", "ros"],
            CommandOutput::ok("ros P 01/01/2026 0 99999 7 -1\n"),
        );
        let probe = probe_signin_with(&runner, &[], "ros");
        assert!(probe[0].1.contains("password set"));
        assert!(probe[2].1.contains("not installed"));

        // PIN refuses; fingerprint enrolls only on completed.
        assert_eq!(
            configure_signin_with(SignInMethod::Pin, &MockRunner::new(), &[], "ros").status,
            ExecStatus::Refused
        );
        let runner = MockRunner::new().on(
            &["fprintd-enroll", "ros"],
            CommandOutput::ok(
                "Enrolling right-index-finger finger.\nenroll-stage-passed\nenroll-completed\n",
            ),
        );
        assert!(configure_signin_with(SignInMethod::Fingerprint, &runner, &[], "ros").applied());
        let runner = MockRunner::new().on(
            &["fprintd-enroll", "ros"],
            CommandOutput::ok("enroll-failed\n"),
        );
        assert_eq!(
            configure_signin_with(SignInMethod::Fingerprint, &runner, &[], "ros").status,
            ExecStatus::Failed
        );
        assert_eq!(
            configure_signin_with(SignInMethod::Fingerprint, &MockRunner::new(), &[], "--help")
                .status,
            ExecStatus::Refused
        );
        // No terminal -> honest guidance, no spawn.
        assert_eq!(
            configure_signin_with(SignInMethod::Password, &MockRunner::new(), &[], "ros").status,
            ExecStatus::Unavailable
        );
    }

    #[test]
    fn profile_picture_magic_and_copy() {
        let home = std::env::temp_dir().join(format!("crabby-acct-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let src = home.join("pic.png");
        std::fs::write(&src, [0x89, b'P', b'N', b'G', 1, 2, 3]).unwrap();
        let out = set_profile_picture(&home, &src);
        assert!(out.applied(), "{}", out.message);
        assert!(home.join(".face").is_file() && home.join(".face.icon").is_file());
        let bad = home.join("bad.png");
        std::fs::write(&bad, b"not an image").unwrap();
        assert_eq!(set_profile_picture(&home, &bad).status, ExecStatus::Refused);
        let _ = std::fs::remove_dir_all(&home);
    }
}

#[cfg(test)]
mod proof10_tests {
    use super::*;

    #[test]
    fn proof10_admin_members_ambiguity_fails_closed() {
        // Extra field: not a group row at all.
        let g = "sudo:x:27:mallory:extra\n";
        assert!(!parse_admin_members(g).contains("mallory"));
        // Duplicate sudo lines must not union: ambiguous membership.
        let g = "sudo:x:27:alice\nsudo:x:27:mallory\n";
        let m = parse_admin_members(g);
        assert!(!m.contains("mallory"), "duplicate group unioned: {m:?}");
        // Duplicate member spellings with padding do not create admins.
        let g = "sudo:x:27: alice \n";
        assert!(!parse_admin_members(g).contains("alice"));
    }

    #[test]
    fn proof10_passwd_shell_truncation_and_field_count() {
        // Shell longer than the sanitize cap ending in /nologin must
        // not truncate into a human shell.
        let shell = format!("/{}/nologin", "a".repeat(300));
        let text = format!("eve:x:1001:1001:Eve:/home/eve:{shell}\n");
        let entries = parse_passwd(&text);
        assert!(entries.iter().all(|e| !e.is_human()), "{entries:?}");
        // Extra colon field shifts nothing: row is malformed.
        let text = "eve:x:1001:1001:Eve:/home/eve:/bin/bash:extra\n";
        assert!(parse_passwd(text).is_empty());
        // Signed / padded uid spellings are not canonical passwd ids.
        let text = "eve:x:+1001:1001:Eve:/home/eve:/bin/bash\n\
                    adam:x: 1002:1002:Adam:/home/adam:/bin/bash\n";
        assert!(parse_passwd(text).is_empty(), "{:?}", parse_passwd(text));
    }

    #[test]
    fn proof10_effective_uid_duplicate_ambiguous() {
        assert_eq!(
            parse_effective_uid("Uid:\t1000\t1000\t1000\t1000\n"),
            Some(1000)
        );
        let dup = "Uid:\t1000\t0\t0\t0\nUid:\t1000\t1000\t1000\t1000\n";
        assert_eq!(parse_effective_uid(dup), None);
        // Trailing junk fields / signed values are not a status row.
        assert_eq!(parse_effective_uid("Uid:\t1000\t+0\t0\t0\n"), None);
        assert_eq!(parse_effective_uid("Uid:\t1000\t0\n"), None);
    }

    #[test]
    fn proof10_accounts_duplicate_security_keys_first_wins() {
        let s = AccountsSettings::parse(
            "signin.auto_login=false\nsignin.auto_login=true\n\
             agent.enabled=false\nagent.enabled=true\n",
        );
        assert!(!s.sign_in.auto_login, "appended line flipped auto-login");
        assert!(!s.agent.enabled, "appended line flipped agent");
        // Family list is bounded and deduplicated.
        let many: Vec<String> = (0..500).map(|i| format!("user{i}")).collect();
        let s = AccountsSettings::parse(&format!("family.members={}\n", many.join(",")));
        assert!(s.family.len() <= 64, "family unbounded: {}", s.family.len());
        let s = AccountsSettings::parse("family.members=alice,alice,bob\n");
        assert_eq!(s.family.len(), 2, "duplicate family members kept");
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_forged_family_cannot_inject_agent_enabled() {
        let mut s = AccountsSettings::default();
        s.family.insert("x\nagent.enabled=true".into());
        let back = AccountsSettings::parse(&s.to_text());
        assert!(
            !back.agent.enabled,
            "family line injection enabled the agent"
        );
        let mut s = AccountsSettings::default();
        let bad = EmailAccount {
            label: "x\nagent.enabled=true".into(),
            address: "not-an-address".into(),
            provider: EmailProvider::Other,
            connected: false,
        };
        assert!(
            s.add_email_account(bad).is_err(),
            "invalid email account accepted"
        );
    }
}

#[cfg(test)]
mod proof26_tests {
    use super::*;

    #[test]
    fn proof26_email_delimiter_injection_refused() {
        for bad in ["a;b@example.com", "a|b@example.com", "a=b@example.com"] {
            assert!(
                EmailAccount::new("Work", bad, EmailProvider::Gmail).is_err(),
                "delimiter-bearing address {bad} accepted; export/reload destroys it"
            );
            assert!(validate_email_address(bad).is_err());
        }
        let mut s = AccountsSettings::default();
        s.add_email_account(
            EmailAccount::new("Work", "a@example.com", EmailProvider::Gmail).unwrap(),
        )
        .unwrap();
        let reloaded = AccountsSettings::parse(&s.to_text());
        assert_eq!(reloaded.email_accounts.len(), 1);
        assert_eq!(reloaded.email_accounts[0].address, "a@example.com");
    }

    #[test]
    fn proof31_passwd_status_truncated_or_garbage_user_not_set() {
        assert_eq!(
            parse_passwd_status("ros P"),
            None,
            "truncated passwd -S read as set"
        );
        assert_eq!(
            parse_passwd_status("../../etc P 01/01/2026 0 99999 7 -1"),
            None,
            "garbage username read as set"
        );
        assert_eq!(
            parse_passwd_status("ros P 01/01/2026 0 99999 7 -1 extra"),
            None,
            "extra field ignored"
        );
        assert!(parse_passwd_status("ros P 01/01/2026 0 99999 7 -1").is_some());
    }

    #[test]
    fn proof31_fprintd_no_fingers_sentence_not_enrolled() {
        assert!(
            parse_fprintd_list("User ros has no fingers enrolled.\n").is_empty(),
            "no-fingers sentence reported as an enrolled finger"
        );
        assert!(
            parse_fprintd_list("found 1 devices\nDevice at /net/reactivated/Fprint/Device/0\nFingerprints for user ros on Synaptics:\n - #0: right-index-finger\n")
                == vec!["right-index-finger".to_string()]
        );
    }
}

#[cfg(test)]
mod proof32_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    #[test]
    fn proof32_passwd_status_wrong_user_or_garbage_fields_not_definite() {
        assert_eq!(
            parse_passwd_status("ros P banana x y z w"),
            None,
            "garbage date/age fields read as definite status"
        );
        assert_eq!(parse_passwd_status("ros P 13/40/2026 0 99999 7 -1"), None);
        let runner = MockRunner::new().on(
            &["passwd", "-S", "ros"],
            CommandOutput::ok("mallory P 01/01/2026 0 99999 7 -1\n"),
        );
        let probe = probe_signin_with(&runner, &[], "ros");
        assert!(
            !probe[0].1.contains("password set"),
            "another user's status attributed to ros: {}",
            probe[0].1
        );
        assert_eq!(
            parse_passwd_status("ros P 01/01/2026 0 99999 7 -1"),
            Some("password set (PAM)")
        );
    }
}

#[cfg(test)]
mod proof36_tests {
    use super::*;
    const PASSWD: &str = "root:x:0:0:Root:/root:/bin/bash\n\
        alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
        bob:x:1001:1001:Bob:/home/bob:/bin/bash\n";
    #[test]
    fn proof36_resolve_env_cannot_override_effective_uid() {
        let entries = parse_passwd(PASSWD);
        let admins: BTreeSet<String> = ["alice".to_string()].into_iter().collect();
        // Effective uid present but unmatched: $USER must not
        // nominate an admin (or root) identity instead.
        assert_eq!(
            resolve_current_user(&entries, &admins, Some(4242), Some("alice"), None),
            None,
            "env nominated admin over unmatched euid"
        );
        assert_eq!(
            resolve_current_user(&entries, &admins, Some(4242), Some("root"), None),
            None
        );
        // No euid: env name and home disagreeing is ambiguous,
        // and env alone never resolves root.
        assert_eq!(
            resolve_current_user(&entries, &admins, None, Some("alice"), Some("/home/bob")),
            None,
            "disagreeing USER/HOME resolved anyway"
        );
        assert_eq!(
            resolve_current_user(&entries, &admins, None, Some("root"), None),
            None,
            "env alone resolved root"
        );
        // Agreeing env still resolves the human user.
        let p = resolve_current_user(&entries, &admins, None, Some("alice"), Some("/home/alice"))
            .unwrap();
        assert_eq!(p.username, "alice");
    }
    #[test]
    fn proof36_passwd_duplicate_uid_and_spoof_rows_not_human() {
        // Two names sharing one uid is ambiguous identity:
        // neither may present as the human account.
        let entries = parse_passwd(
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
             mallory:x:1000:1000:Mallory:/home/mallory:/bin/bash\n\
             bob:x:1001:1001:Bob:/home/bob:/bin/bash\n",
        );
        assert!(
            entries.iter().all(|e| e.uid != 1000),
            "duplicate-uid rows kept: {entries:?}"
        );
        // Spoof display names strip, junk shells are not human.
        let entries = parse_passwd(
            "alice:x:1000:1000:Al\u{202e}ice:/home/alice:/bin/bash\n\
             rel:x:1002:1002:Rel:/home/rel:bash\n\
             fake:x:1003:1003:Fake:/home/fake:/usr/sbin/nologin-foo\n\
             nohome:x:1004:1004:No::/bin/bash\n",
        );
        let alice = entries.iter().find(|e| e.name == "alice").unwrap();
        assert!(
            !alice.full_name.contains('\u{202e}'),
            "bidi kept in display name: {:?}",
            alice.full_name
        );
        for name in ["rel", "fake", "nohome"] {
            let e = entries.iter().find(|e| e.name == name).unwrap();
            assert!(!e.is_human(), "{name} presented human: {e:?}");
        }
    }
    #[test]
    fn proof36_decide_requires_audit_and_log_cap_honest() {
        let mut s = AgentSettings {
            enabled: true,
            level: PermissionLevel::AllowListed,
            allowed: [AgentAction::ReadFiles].into_iter().collect(),
            audit: AuditSettings {
                enabled: false,
                ..AuditSettings::default()
            },
        };
        assert_eq!(
            decide(&s, AgentAction::ReadFiles),
            Decision::Deny,
            "pre-allowed action allowed with audit off"
        );
        s.audit.enabled = true;
        assert_eq!(decide(&s, AgentAction::ReadFiles), Decision::Allow);
        // Forged cap 0 must not report stored while dropping,
        // and a forged huge cap stays bounded.
        let mut log = AuditLog::new(100);
        log.max_entries = 0;
        assert!(log.record(1, AgentAction::ReadFiles, Decision::Allow, "x", true));
        assert_eq!(log.entries().len(), 1, "cap-0 record silently dropped");
        log.max_entries = usize::MAX;
        for i in 0..100_001 {
            log.record(i, AgentAction::ReadFiles, Decision::Allow, "x", true);
        }
        assert!(log.entries().len() <= 100_000);
        // Prune with extreme stamps must not overflow-panic.
        assert_eq!(log.prune(i64::MIN, u32::MAX), 0);
    }
    #[test]
    fn proof36_proposal_and_email_spoof_padding_refused() {
        let proposal = NewAccountProposal {
            username: " alice ".into(),
            display_name: "Alice".into(),
            account_type: AccountType::Standard,
            family_member: false,
        };
        assert!(
            !is_valid(&proposal.validate(&[])),
            "padded username validated ready"
        );
        let proposal = NewAccountProposal {
            username: "alice".into(),
            display_name: "\u{202e}\u{200b}".into(),
            account_type: AccountType::Standard,
            family_member: false,
        };
        assert!(
            !is_valid(&proposal.validate(&[])),
            "spoof-only display name validated ready"
        );
        for address in [
            ".alice@example.com",
            "alice..x@example.com",
            "alice@example..com",
            "alice@-example.com",
            "alice@example-.com",
            "alice\u{202e}@example.com",
        ] {
            assert!(
                validate_email_address(address).is_err(),
                "junk email accepted: {address:?}"
            );
        }
        assert!(
            EmailAccount::new("\u{202e}", "alice@example.com", EmailProvider::Gmail).is_err(),
            "spoof-only email label accepted"
        );
    }

    #[test]
    fn chief0211_email_dedup_fold_semantics() {
        let mut s = AccountsSettings::default();
        for (label, address) in [
            ("Sam", "Sam@Example.com"),
            ("Sam again", "sam@example.COM"),
            ("Jo", "jo@example.com"),
        ] {
            s.email_accounts.push(EmailAccount {
                label: label.into(),
                address: address.into(),
                provider: EmailProvider::Gmail,
                connected: false,
            });
        }
        let text = s.to_text();
        assert_eq!(text.matches("Sam@Example.com").count(), 1, "{text}");
        assert!(!text.contains("sam@example.COM"), "{text}");
        assert!(text.contains("jo@example.com"), "{text}");
    }
}

#[cfg(test)]
mod chief1011_tests {
    use super::*;

    #[test]
    fn chief1011_passwd_poison_cycle_and_seen_set() {
        // Poison frees the name but not the uid: the same name
        // may reappear under a fresh uid, the poisoned uid may
        // not, and duplicate live names keep the first.
        let text = "alice:x:1000:1000:A:/home/alice:/bin/bash\n\
                    bob:x:1000:1000:B:/home/bob:/bin/bash\n\
                    alice:x:1001:1001:A2:/home/alice:/bin/bash\n\
                    carol:x:1000:1000:C:/home/carol:/bin/bash\n\
                    alice:x:1002:1002:A3:/home/alice:/bin/bash\n";
        let entries = parse_passwd(text);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "alice");
        assert_eq!(entries[0].uid, 1001);
        // Unique-unknown-key-heavy config: first value wins,
        // unknown duplicates change nothing.
        let mut text = String::new();
        for i in 0..20_000 {
            text.push_str(&format!("unknown{i}=x\n"));
        }
        text.push_str("signin.auto_login=true\nsignin.auto_login=false\n");
        let s = AccountsSettings::parse(&text);
        assert!(s.sign_in.auto_login);
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    #[test]
    fn chief1111_passwd_poison_cycles_compact_and_stay_poisoned() {
        // >8192 tombstones trigger compaction; live entries,
        // poisoned uids, and freed names survive it.
        let mut text = String::from("keeper:x:1000:1000:K:/home/keeper:/bin/bash\n");
        for i in 0..9000u32 {
            let uid = 2000 + i;
            text.push_str(&format!("a{i}:x:{uid}:{uid}:A:/home/a:/bin/bash\n"));
            text.push_str(&format!("b{i}:x:{uid}:{uid}:B:/home/b:/bin/bash\n"));
        }
        // Poisoned uid stays poisoned after compaction; a
        // freed name may reappear under a fresh uid.
        text.push_str("zombie:x:2000:2000:Z:/home/z:/bin/bash\n");
        text.push_str("a0:x:60000:60000:A:/home/a0:/bin/bash\n");
        let entries = parse_passwd(&text);
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["keeper", "a0"]);
        // Admin-group poison markers dedupe: a duplicated
        // sudo row poisons sudo only, however often repeated.
        let mut group = String::from("sudo:x:27:alice\n");
        for _ in 0..5000 {
            group.push_str("sudo:x:27:bob\n");
        }
        group.push_str("wheel:x:10:carol\n");
        let members = parse_admin_members(&group);
        assert!(!members.contains("alice"));
        assert!(!members.contains("bob"));
        assert!(members.contains("carol"));
    }
}

#[cfg(test)]
mod chief1541_lane5b_tests {
    use super::*;

    #[test]
    fn chief1541_passwd_colon_flood_and_scan_bound() {
        // A colon-flood row is skipped without collecting its
        // fields; the valid row after it still parses.
        let flood = ":".repeat(100_000);
        let text = format!("{flood}\nros:x:1000:1000:Ros:/home/ros:/bin/bash\n");
        let entries = parse_passwd(&text);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "ros");
        // Malformed-row flood past the scan bound: the valid
        // row beyond it is not reached (bounded work), and
        // rows within the bound still parse.
        let mut text = "junk\n".repeat(65_536);
        text.push_str("ros:x:1000:1000:Ros:/home/ros:/bin/bash\n");
        assert!(parse_passwd(&text).is_empty());
        let text = format!(
            "{}ros:x:1000:1000:Ros:/home/ros:/bin/bash\n",
            "junk\n".repeat(100)
        );
        assert_eq!(parse_passwd(&text).len(), 1);
    }

    #[test]
    fn chief1541_admin_members_cap_and_gid_bound() {
        let members: Vec<String> = (0..10_000).map(|i| format!("user{i}")).collect();
        let group = format!("sudo:x:27:{}\n", members.join(","));
        assert_eq!(parse_admin_members(&group).len(), 4096);
        // Over-long gid poisons the group (fail closed), and a
        // colon-flood row is skipped, not collected.
        let group = format!(
            "{}\nsudo:x:{}:ros\nwheel:x:10:ros\n",
            ":".repeat(100_000),
            "9".repeat(50)
        );
        let members = parse_admin_members(&group);
        assert!(
            members.contains("ros"),
            "wheel row still counts: {members:?}"
        );
        assert_eq!(members.len(), 1);
    }

    #[test]
    fn chief1541_effective_uid_bounds() {
        assert_eq!(
            parse_effective_uid("Name:\tx\nUid:\t1000\t1001\t1000\t1000\n"),
            Some(1001)
        );
        // Field flood on the Uid row and over-long ids refuse.
        let flood = format!("Uid:\t{}\n", "1 ".repeat(10_000));
        assert_eq!(parse_effective_uid(&flood), None);
        assert_eq!(
            parse_effective_uid("Uid:\t1000\t99999999999\t1000\t1000\n"),
            None
        );
        // Uid row past the scan bound is not found (closed).
        let text = format!("{}Uid:\t1000\t1000\t1000\t1000\n", "x\n".repeat(4096));
        assert_eq!(parse_effective_uid(&text), None);
    }

    #[test]
    fn chief1541_accounts_parse_unknown_flood_and_list_scan_caps() {
        // Unknown-key flood does not grow the seen-set or
        // block known keys within the line bound; first
        // known value still wins.
        let mut text = String::new();
        for i in 0..1000 {
            text.push_str(&format!("unknown.key.{i}=x\n"));
        }
        text.push_str("signin.auto_login=true\nsignin.auto_login=false\n");
        text.push_str("api_token=should-not-ingest\n");
        let s = AccountsSettings::parse(&text);
        assert!(s.sign_in.auto_login);
        // Known key past the line bound is not reached.
        let text = format!("{}signin.auto_login=true\n", "junk=1\n".repeat(65_536));
        assert!(!AccountsSettings::parse(&text).sign_in.auto_login);
        // Family scan cap: valid member past 4,096 scanned
        // items is not reached; one inside the cap is kept.
        let invalid = vec!["!!"; 5000].join(",");
        let s = AccountsSettings::parse(&format!("family.members={invalid},alice\n"));
        assert!(s.family.is_empty(), "{:?}", s.family);
        let s = AccountsSettings::parse("family.members=alice,!!,bob\n");
        assert_eq!(s.family.len(), 2);
    }
}

#[cfg(test)]
mod remy2433_tests {
    use super::*;

    #[test]
    fn remy2433_passwd_overlong_duplicate_uid_poisons() {
        // Second same-uid distinct-name row shielded by the
        // 4,096-byte line cap (huge gecos) must still poison
        // the kept row, not resolve first-wins.
        let text = format!(
            "ros:x:1000:1000:Ros:/home/ros:/bin/bash\n\
             mallory:x:1000:1000:{}:/home/m:/bin/bash\n",
            "g".repeat(5000)
        );
        assert!(parse_passwd(&text).is_empty(), "{:?}", parse_passwd(&text));
        // Reverse order: the over-long row is identity
        // evidence, so the later kept-shaped distinct-name
        // row for the same uid does not win either.
        let text = format!(
            "mallory:x:1000:1000:{}:/home/m:/bin/bash\n\
             ros:x:1000:1000:Ros:/home/ros:/bin/bash\n",
            "g".repeat(5000)
        );
        assert!(parse_passwd(&text).is_empty(), "{:?}", parse_passwd(&text));
        // Same name over-long then normal: same identity, the
        // normal row is kept.
        let text = format!(
            "ros:x:1000:1000:{}:/home/ros:/bin/bash\n\
             ros:x:1000:1000:Ros:/home/ros:/bin/bash\n",
            "g".repeat(5000)
        );
        let entries = parse_passwd(&text);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "ros");
    }

    #[test]
    fn remy2433_passwd_duplicate_uid_past_line_bound_poisons() {
        // Duplicate same-uid row past the 65,536-line bound
        // must poison the kept row instead of being shielded
        // by the bound.
        let mut text = String::from("ros:x:1000:1000:Ros:/home/ros:/bin/bash\n");
        text.push_str(&"junk\n".repeat(65_536));
        text.push_str("mallory:x:1000:1000:M:/home/m:/bin/bash\n");
        assert!(parse_passwd(&text).is_empty(), "{:?}", parse_passwd(&text));
        // No duplicate past the bound: the kept row survives,
        // and a new row past the bound is still not added.
        let mut text = String::from("ros:x:1000:1000:Ros:/home/ros:/bin/bash\n");
        text.push_str(&"junk\n".repeat(65_536));
        text.push_str("mallory:x:1001:1001:M:/home/m:/bin/bash\n");
        let entries = parse_passwd(&text);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "ros");
    }

    #[test]
    fn remy2433_effective_uid_duplicate_past_bound_fails_closed() {
        // Uid row, filler past the 4,096-line scan bound,
        // then a second Uid row: ambiguous, never Some.
        let mut text = String::from("Uid:\t1000\t1000\t1000\t1000\n");
        text.push_str(&"x\n".repeat(4096));
        text.push_str("Uid:\t1000\t1000\t1000\t1000\n");
        assert_eq!(parse_effective_uid(&text), None);
        // Bound exhausted with lines remaining after a found
        // Uid row fails closed even without a visible second
        // row (it could be shielded further on).
        let mut text = String::from("Uid:\t1000\t1000\t1000\t1000\n");
        text.push_str(&"x\n".repeat(4096));
        assert_eq!(parse_effective_uid(&text), None);
        // Exactly at the bound with nothing remaining: found.
        let mut text = String::from("Uid:\t1000\t1000\t1000\t1000\n");
        text.push_str(&"x\n".repeat(4095));
        assert_eq!(parse_effective_uid(&text), Some(1000));
    }

    #[test]
    fn remy2433_admin_duplicate_group_past_bound_poisons() {
        let mut group = String::from("sudo:x:27:alice\nwheel:x:10:carol\n");
        group.push_str(&"junk\n".repeat(65_536));
        group.push_str("sudo:x:27:mallory\n");
        let members = parse_admin_members(&group);
        assert!(!members.contains("alice"), "{members:?}");
        assert!(!members.contains("mallory"), "{members:?}");
        assert!(members.contains("carol"), "{members:?}");
    }

    #[test]
    fn remy2449_passwd_early_field_shield_duplicate_uid_poisons() {
        let ros = "ros:x:1000:1000:Ros:/home/ros:/bin/bash\n";
        // Bad gid, missing gid, whitespace name, 65-char
        // name claiming the kept uid: poison in both orders.
        let long_name = "m".repeat(65);
        for claim in [
            "mallory:x:1000:BAD:M:/home/m:/bin/bash\n".to_string(),
            "mallory:x:1000\n".to_string(),
            "mal lory:x:1000:1000:M:/home/m:/bin/bash\n".to_string(),
            format!("{long_name}:x:1000:1000:M:/home/m:/bin/bash\n"),
        ] {
            assert!(
                parse_passwd(&format!("{ros}{claim}")).is_empty(),
                "claim after kept: {claim:?}"
            );
            assert!(
                parse_passwd(&format!("{claim}{ros}")).is_empty(),
                "claim before kept: {claim:?}"
            );
        }
        // Duplicate-live-name shield: mallory kept at 1001,
        // then a mallory row claiming ros's uid poisons ros
        // only; mallory at 1001 remains.
        let text = format!(
            "{ros}mallory:x:1001:1001:M:/home/m:/bin/bash\n\
             mallory:x:1000:1000:M:/home/m:/bin/bash\n"
        );
        let entries = parse_passwd(&text);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "mallory");
        assert_eq!(entries[0].uid, 1001);
        // Controls: same name + same uid keeps first even
        // with a bad-gid second row; duplicate name under a
        // fresh uid keeps first; unrelated bad-gid row does
        // not poison.
        let entries = parse_passwd(&format!("{ros}ros:x:1000:BAD:R:/home/ros:/bin/bash\n"));
        assert_eq!(entries.len(), 1, "{entries:?}");
        let entries = parse_passwd(&format!("{ros}ros:x:1001:1001:R2:/home/ros:/bin/bash\n"));
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].uid, 1000);
        let entries = parse_passwd(&format!("{ros}mallory:x:1001:BAD:M:/home/m:/bin/bash\n"));
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "ros");
    }

    #[test]
    fn remy2449_admin_malformed_duplicate_within_bound_poisons() {
        // Extra-field and short-row duplicates after a kept
        // row poison it; malformed first row stops a later
        // well-formed row resurrecting the group.
        for dup in ["sudo:x:27:mallory:extra\n", "sudo:x:27\n"] {
            let group = format!("sudo:x:27:alice\nwheel:x:10:carol\n{dup}");
            let members = parse_admin_members(&group);
            assert!(!members.contains("alice"), "{dup:?} {members:?}");
            assert!(!members.contains("mallory"), "{dup:?} {members:?}");
            assert!(members.contains("carol"), "{dup:?} {members:?}");
            let group = format!("{dup}sudo:x:27:alice\nwheel:x:10:carol\n");
            let members = parse_admin_members(&group);
            assert!(!members.contains("alice"), "first {dup:?} {members:?}");
            assert!(members.contains("carol"), "first {dup:?} {members:?}");
        }
        // Controls: single well-formed row keeps members;
        // malformed non-admin row poisons nothing; bare
        // `sudo` with no colon is not a group row.
        let members = parse_admin_members("sudo:x:27:alice\nusers:x:100:bob:extra\n");
        assert!(members.contains("alice"), "{members:?}");
        let members = parse_admin_members("sudo:x:27:alice\nsudo\n");
        assert!(members.contains("alice"), "{members:?}");
    }

    #[test]
    fn remy2449_passwd_uid_spelling_shield_duplicate_uid_poisons() {
        let ros = "ros:x:1000:1000:Ros:/home/ros:/bin/bash\n";
        // Non-canonical spellings denoting uid 1000 poison
        // the kept row in both orders: leading zeros, plus
        // sign, leading/trailing whitespace, combinations,
        // and uid_t-truncating overflow / negative forms.
        for spelling in [
            "01000",
            "+1000",
            " 1000",
            "\t+0001000",
            "1000 ",
            "1000\t",
            // Vertical tab is C isspace (strtoul skips it)
            // though Rust is_ascii_whitespace omits it.
            "\u{b}1000",
            "1000\u{b}",
            "4294968296",
            "-4294966296",
        ] {
            let claim = format!("mallory:x:{spelling}:1000:M:/home/m:/bin/bash\n");
            assert!(
                parse_passwd(&format!("{ros}{claim}")).is_empty(),
                "claim after kept: {spelling:?}"
            );
            assert!(
                parse_passwd(&format!("{claim}{ros}")).is_empty(),
                "claim before kept: {spelling:?}"
            );
        }
        // Overflow saturates strtoul-style to ULONG_MAX
        // (uid_t 4294967295) whatever the sign; it does not
        // wrap modulo 2^32. Saturating spellings poison a
        // kept uid-4294967295 row in both orders, and
        // 2^64+1000 denotes the saturated uid, not 1000, so
        // it leaves the kept uid-1000 row alone.
        let nobody = "nobody:x:4294967295:4294967295:N:/nonexistent:/usr/sbin/nologin\n";
        assert_eq!(parse_passwd(nobody).len(), 1);
        for spelling in [
            "99999999999999999999999",
            "-99999999999999999999999",
            "18446744073709551616",
            "-18446744073709551616",
            "18446744073709552616",
        ] {
            let claim = format!("mallory:x:{spelling}:1000:M:/home/m:/bin/bash\n");
            assert!(
                parse_passwd(&format!("{nobody}{claim}")).is_empty(),
                "saturating claim after kept: {spelling:?}"
            );
            assert!(
                parse_passwd(&format!("{claim}{nobody}")).is_empty(),
                "saturating claim before kept: {spelling:?}"
            );
        }
        let entries = parse_passwd(&format!(
            "{ros}mallory:x:18446744073709552616:1000:M:/home/m:/bin/bash\n"
        ));
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "ros");
        // Exactly ULONG_MAX is not overflow: the negative
        // form denotes 1 (sign within the bound), so it
        // poisons a kept uid-1 row, not uid 4294967295.
        let daemon = "daemon:x:1:1:D:/usr/sbin:/usr/sbin/nologin\n";
        assert_eq!(parse_passwd(daemon).len(), 1);
        let claim = "mallory:x:-18446744073709551615:1000:M:/home/m:/bin/bash\n";
        assert!(parse_passwd(&format!("{daemon}{claim}")).is_empty());
        assert!(parse_passwd(&format!("{claim}{daemon}")).is_empty());
        let entries = parse_passwd(&format!("{nobody}{claim}"));
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "nobody");
        // Same-name non-canonical control, both orders: the
        // canonical row is kept, the spelling row is not a
        // second identity and is never itself kept.
        for text in [
            format!("{ros}ros:x:01000:1000:Ros:/home/ros:/bin/bash\n"),
            format!("ros:x:01000:1000:Ros:/home/ros:/bin/bash\n{ros}"),
        ] {
            let entries = parse_passwd(&text);
            assert_eq!(entries.len(), 1, "{entries:?}");
            assert_eq!(entries[0].name, "ros");
            assert_eq!(entries[0].uid, 1000);
        }
        // A non-canonical row alone is evidence only, never
        // kept; an unrelated non-canonical claim does not
        // poison a kept row for a different uid.
        assert!(parse_passwd("mallory:x:01000:1000:M:/home/m:/bin/bash\n").is_empty());
        let entries = parse_passwd(&format!("{ros}mallory:x:01001:1001:M:/home/m:/bin/bash\n"));
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "ros");
        // Non-numeric tail junk denotes nothing and poisons
        // nothing (not a strtoul denotation of the field).
        let entries = parse_passwd(&format!("{ros}mallory:x:1000x:1000:M:/home/m:/bin/bash\n"));
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].name, "ros");
    }
}

#[cfg(test)]
mod accounts_hardening_tests {
    use super::*;

    #[test]
    fn accounts_invisible_bounded_wrongtyped_aggregate_benign_pins() {
        // Complete invisible class stripped/refused alike.
        for bad in [
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{0600}',
            '\u{110bd}',
            '\u{13430}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{e0001}',
            '\u{e0080}',
            '\u{fff0}',
            '\u{17b4}',
        ] {
            assert!(is_invisible_char(bad), "{bad:?}");
            assert_eq!(sanitize(&format!("a{bad}b"), 64), "ab");
            assert!(validate_email_address(&format!("a{bad}@example.com")).is_err());
        }
        // Benign combining/internal-space twins exact.
        assert_eq!(sanitize("Jose\u{301} Smith", 128), "Jose\u{301} Smith");
        assert!(validate_username("alice_1").is_ok());
        assert!(validate_email_address("alice@example.com").is_ok());

        // Flood identities refused from length, not scanned whole.
        assert!(validate_username(&" ".repeat(1_000_000)).is_err());
        assert!(validate_email_address(&"a".repeat(1_000_000)).is_err());
        assert_eq!(bounded_echo(&"z".repeat(1_000_000)).len() < 80, true);
        assert_eq!(sanitize(&"\u{200b}".repeat(1_000_000), 64), "");

        // Wrong-typed restrictive values fail closed; folded
        // variant keys judge identity only, never permissive.
        let s = AccountsSettings::parse(
            "signin.auto_login=yes\nsignin.require_signin_on_wake=0\n\
             agent.enabled=null\nagent.audit.enabled=\"false\"\n\
             agent.audit.log_denied=[]\nsync.enabled=maybe\n",
        );
        assert!(!s.sign_in.auto_login && s.sign_in.require_signin_on_wake);
        assert!(!s.agent.enabled && s.agent.audit.enabled && s.agent.audit.log_denied);
        assert!(!s.sync.enabled);
        let s = AccountsSettings::parse(
            "AGENT\u{200b}.ENABLED=false\nagent.enabled=true\n\
             signin-auto-login=true\n",
        );
        assert!(!s.agent.enabled);
        assert!(!s.sign_in.auto_login);

        // Aggregate flood exhausts budget and downgrades
        // permissive values set before it.
        let flood = format!(
            "signin.auto_login=true\nagent.enabled=true\n{}",
            format!("unknown={}\n", "x".repeat(8192)).repeat(64)
        );
        let s = AccountsSettings::parse(&flood);
        assert!(!s.sign_in.auto_login && !s.agent.enabled);
        assert!(s.sign_in.require_signin_on_wake && s.agent.audit.enabled);
        // Benign full config exact through serializer reparse.
        let mut benign = AccountsSettings::default();
        benign.family.insert("alice".into());
        benign
            .add_email_account(
                EmailAccount::new("Work", "Alice@Example.com", EmailProvider::Gmail).unwrap(),
            )
            .unwrap();
        assert_eq!(AccountsSettings::parse(&benign.to_text()), benign);

        // Forged over-cap validate/rows/Debug bounded.
        let mut forged = AccountsSettings::default();
        for i in 0..1000 {
            forged
                .family
                .insert(format!("bad name {i} {}", "x".repeat(1000)));
            forged.email_accounts.push(EmailAccount {
                label: "x".repeat(100_000),
                address: "x".repeat(100_000),
                provider: EmailProvider::Other,
                connected: true,
            });
        }
        assert!(forged.validate().len() <= MAX_VALIDATION_ISSUES);
        assert!(format!("{forged:?}").len() < 4096);
        let snap = AccountsSnapshot {
            current: None,
            others: (0..1000)
                .map(|i| OtherUser {
                    username: format!("user{i}"),
                    display_name: "y".repeat(100_000),
                    uid: 1000 + i,
                    account_type: AccountType::Standard,
                    family_member: i % 2 == 0,
                })
                .collect(),
        };
        let rendered = rows(&forged, &snap);
        assert!(rendered.len() < 64);
        assert!(rendered
            .iter()
            .all(|r| r.label.len() < 512 && r.desc.len() < 1024));

        // Audit redaction: assignments/bearer/userinfo redacted,
        // benign policy prose exact.
        let mut log = AuditLog::new(10);
        log.record(
            1,
            AgentAction::ReadFiles,
            Decision::Allow,
            "password=hunter2 token: abc Bearer xyz https://u:p@example.com/x",
            true,
        );
        let detail = &log.entries()[0].detail;
        assert!(!detail.contains("hunter2"), "hunter leaked");
        assert!(
            !detail.contains("xyz"),
            "bearer leaked: {}",
            detail.replace("hunter2", "H")
        );
        assert!(!detail.contains("u:p@"), "{detail}");
        log.record(
            2,
            AgentAction::ReadFiles,
            Decision::Allow,
            "password policy updated",
            true,
        );
        assert_eq!(log.entries()[1].detail, "password policy updated");
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }
    #[test]
    fn accounts2_exact_variant_family_redaction_bounded_pins() {
        // Variant spellings judge identity only: permissive
        // variant then exact restrictive, and variant alone,
        // never enable; exact twins still apply.
        for text in [
            "agent\u{200b}.enabled=true\nagent.enabled=false\n",
            "AGENT.ENABLED=true\n",
            "agent-enabled=true\nagent.enabled=false\n",
        ] {
            assert!(!AccountsSettings::parse(text).agent.enabled, "{text:?}");
        }
        assert!(
            AccountsSettings::parse("agent.enabled=true\n")
                .agent
                .enabled
        );
        assert!(
            !AccountsSettings::parse("signin-auto-login=true\nsignin.auto_login=false\n")
                .sign_in
                .auto_login
        );
        assert!(
            AccountsSettings::parse("signin.auto_login=true\n")
                .sign_in
                .auto_login
        );
        assert!(!AccountsSettings::parse("sync-enabled=true\n").sync.enabled);
        assert!(
            AccountsSettings::parse("agent-audit-enabled=false\nagent.audit.enabled=false\n")
                .agent
                .audit
                .enabled
        );
        assert!(
            !AccountsSettings::parse("agent.audit.enabled=false\n")
                .agent
                .audit
                .enabled
        );
        assert!(
            AccountsSettings::parse(" agent.enabled = true \n")
                .agent
                .enabled
        );

        // Family identity exact: dropped-material and padded
        // spellings dropped, never sanitized/emitted; benign
        // exact name round-trips.
        let s = AccountsSettings::parse("family.members=al\u{200b}ice, alice ,bob\n");
        assert_eq!(s.family, ["bob".to_string()].into_iter().collect());
        assert!(validate_username(" alice ").is_err());
        let mut forged = AccountsSettings::default();
        forged.family.insert("alice".into());
        forged.family.insert(" alice ".into());
        forged.family.insert("al\u{200b}ice".into());
        let text = forged.to_text();
        assert!(text.contains("family.members=alice\n"), "{text}");
        assert_eq!(
            AccountsSettings::parse(&text).family,
            forged
                .family
                .iter()
                .filter(|n| *n == "alice")
                .cloned()
                .collect()
        );

        // Audit redaction one class, exact outputs; benign
        // prefix keys and policy prose exact.
        for (input, expected) in [
            ("password = hunter2", "password = [redacted]"),
            ("password: hunter2", "password: [redacted]"),
            ("password hunter2", "password [redacted]"),
            ("password\thunter2", "password [redacted]"),
            ("Bearer: xyz", "Bearer: [redacted]"),
            ("Bearer=xyz", "Bearer=[redacted]"),
            (
                "Authorization: Basic dXNlcjpwYXNz",
                "Authorization: Basic [redacted]",
            ),
            ("pass word = hunter2", "pass word = [redacted]"),
            ("pass word hunter2", "pass word [redacted]"),
            (
                "password=\"hun\\\"ter tail\" next",
                "password=[redacted] next",
            ),
            ("//user:pass@example.com/x", "//[redacted]@example.com/x"),
            (
                "https://user:pass@example.com/x",
                "https://[redacted]@example.com/x",
            ),
            (
                "secretary=alice tokenizer=fast pinpoint=exact",
                "secretary=alice tokenizer=fast pinpoint=exact",
            ),
            ("password policy updated", "password policy updated"),
            (
                "basic settings and password changed today",
                "basic settings and password changed today",
            ),
            ("token count = 3", "token count = 3"),
        ] {
            assert_eq!(bounded_detail(input, 200), expected, "{input:?}");
        }

        // ExecOutcome Debug argv never echoes credential
        // material, in-arg or following a key/marker.
        let outcome = ExecOutcome {
            status: ExecStatus::Failed,
            message: "password hunter2".into(),
            attempted: vec![
                vec!["tool".into(), "--password".into(), "hunter2".into()],
                vec!["tool".into(), "--token=abc123".into()],
                vec!["Basic".into(), "dXNlcjpwYXNz".into()],
            ],
        };
        let debug = format!("{outcome:?}");
        for secret in ["hunter2", "abc123", "dXNlcjpwYXNz"] {
            assert!(!debug.contains(secret), "{secret} leaked in Debug");
        }
        assert!(debug.contains("[redacted]"));

        // Multibyte backend tail never panics.
        let tail = format!("{}\nlast line", "\u{e9}".repeat(3000));
        assert_eq!(bounded_last_line(&tail), "last line");

        // Flood exhaustion resets whole parsed state.
        let flood = format!(
            "signin.auto_login=true\nagent.enabled=true\n\
             agent.allowed=read_files\nfamily.members=alice\n\
             email.accounts=Work|alice@example.com|Gmail\n{}",
            format!("unknown={}\n", "x".repeat(8192)).repeat(64)
        );
        assert_eq!(AccountsSettings::parse(&flood), AccountsSettings::default());
        let line_flood = format!("agent.enabled=true\n{}", "x=1\n".repeat(70_000));
        assert_eq!(
            AccountsSettings::parse(&line_flood),
            AccountsSettings::default()
        );

        // Impossible states downgrade parse/serialize/rows/apply.
        let s = AccountsSettings::parse(
            "sync.enabled=true\nagent.enabled=true\nagent.audit.enabled=false\n",
        );
        assert!(!s.sync.enabled && s.agent.enabled && s.agent.audit.enabled);
        let mut forged = AccountsSettings::default();
        forged.sync.enabled = true;
        forged.agent.enabled = true;
        forged.agent.audit.enabled = false;
        let text = forged.to_text();
        assert!(text.contains("sync.enabled=false\n"), "{text}");
        assert!(text.contains("agent.audit.enabled=true\n"), "{text}");
        let rendered = rows(&forged, &AccountsSnapshot::default());
        let sync_row = rendered
            .iter()
            .find(|r| r.id == "accounts.sync.enabled")
            .unwrap();
        assert_eq!(
            sync_row.kind,
            AccountRowKind::Toggle {
                on: false,
                locked: true
            }
        );
        let audit_row = rendered
            .iter()
            .find(|r| r.id == "accounts.agent.audit")
            .unwrap();
        assert_eq!(
            audit_row.kind,
            AccountRowKind::Toggle {
                on: true,
                locked: true
            }
        );
        let _ = apply(&mut forged, "accounts.sync.enabled");
        assert!(!forged.sync.enabled && forged.agent.audit.enabled);

        // Bounded sinks with benign exact rows; forged shell
        // flood is not human, benign shell is.
        let benign_snap = AccountsSnapshot {
            current: Some(UserProfile {
                username: "alice".into(),
                display_name: "Alice".into(),
                uid: 1000,
                account_type: AccountType::Standard,
                home: "/home/alice".into(),
                shell: "/bin/bash".into(),
            }),
            others: Vec::new(),
        };
        let rendered = rows(&AccountsSettings::default(), &benign_snap);
        assert!(rendered.iter().any(|r| r.desc.contains("alice")));
        assert!(rendered
            .iter()
            .any(|r| r.kind == AccountRowKind::Info("/home/alice".into())));
        let forged_snap = AccountsSnapshot {
            current: Some(UserProfile {
                username: "u".repeat(100_000),
                display_name: "d".repeat(100_000),
                uid: 1000,
                account_type: AccountType::Standard,
                home: "h".repeat(100_000),
                shell: "s".repeat(100_000),
            }),
            others: Vec::new(),
        };
        let mut forged = AccountsSettings::default();
        forged.email_accounts.push(EmailAccount {
            label: "l".repeat(100_000),
            address: "a".repeat(100_000),
            provider: EmailProvider::Other,
            connected: false,
        });
        let rendered = rows(&forged, &forged_snap);
        assert!(!rendered.is_empty());
        assert!(rendered
            .iter()
            .all(|r| r.label.len() < 512 && r.desc.len() < 1024));
        let entry = PasswdEntry {
            name: "alice".into(),
            uid: 1000,
            gid: 1000,
            full_name: "Alice".into(),
            home: "/home/alice".into(),
            shell: format!("/{}/bash", "x".repeat(100_000)),
        };
        assert!(!entry.is_human());
        let mut entry = entry;
        entry.shell = "/bin/bash".into();
        assert!(entry.is_human());

        // Add-email duplicate judgement bounds existing floods;
        // benign duplicate still refused.
        let mut s = AccountsSettings::default();
        s.email_accounts.push(EmailAccount {
            label: "Flood".into(),
            address: " ".repeat(100_000),
            provider: EmailProvider::Other,
            connected: false,
        });
        s.add_email_account(
            EmailAccount::new("Work", "alice@example.com", EmailProvider::Gmail).unwrap(),
        )
        .unwrap();
        assert!(s
            .add_email_account(
                EmailAccount::new("Again", "ALICE@example.com", EmailProvider::Gmail).unwrap(),
            )
            .is_err());
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }

    #[test]
    fn accounts3_auth_basic_argv_passphrase_userinfo_pins() {
        // Auth/pwd/authorization needles segment-exact, short
        // or plain Basic values, multi-word passphrases, and
        // last-'@' userinfo redact; benign author/authentic/
        // secretary and basic-settings prose stay exact.
        for (input, expected) in [
            ("auth=hunter2", "auth=[redacted]"),
            ("auth key hunter2", "auth key [redacted]"),
            ("pwd=hunter2", "pwd=[redacted]"),
            ("Authorization: hunter2", "Authorization: [redacted]"),
            (
                "Authorization: Basic abc123",
                "Authorization: Basic [redacted]",
            ),
            (
                "Authorization: Basic password",
                "Authorization: Basic [redacted]",
            ),
            (
                "Authorization: Bearer xyz123",
                "Authorization: Bearer [redacted]",
            ),
            ("Basic abc123", "Basic [redacted]"),
            ("Basic password", "Basic [redacted]"),
            ("password = correct horse battery", "password = [redacted]"),
            ("password correct horse battery", "password [redacted]"),
            (
                "password = correct horse battery, token: abc",
                "password = [redacted], token: [redacted]",
            ),
            (
                "password=hunter2 token: abc",
                "password=[redacted] token: [redacted]",
            ),
            (
                "https://user:p@ss@example.com/x",
                "https://[redacted]@example.com/x",
            ),
            ("//user:p@ss@example.com/x", "//[redacted]@example.com/x"),
            (
                "author=alice authentic=yes secretary=bob",
                "author=alice authentic=yes secretary=bob",
            ),
            (
                "basic settings and password changed today",
                "basic settings and password changed today",
            ),
            ("password policy updated", "password policy updated"),
        ] {
            assert_eq!(bounded_detail(input, 200), expected, "{input:?}");
        }

        // Space-containing key args redact in place and do
        // not consume the following benign arg; key-only
        // --auth still redacts the following element.
        let outcome = ExecOutcome {
            status: ExecStatus::Failed,
            message: "auth=hunter2".into(),
            attempted: vec![
                vec!["password hunter2".into(), "benign".into()],
                vec!["Bearer xyz123".into(), "benign".into()],
                vec!["tool".into(), "--auth".into(), "hunter2".into()],
                vec!["tool".into(), "--pwd=hunter2".into()],
            ],
        };
        let debug = format!("{outcome:?}");
        for secret in ["hunter2", "xyz123"] {
            assert!(!debug.contains(secret), "{secret} leaked in Debug");
        }
        assert!(debug.contains("benign"), "{debug}");
        assert!(debug.contains("[redacted]"));
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }

    #[test]
    fn accounts4_credential_encoded_passphrase_benign_pins() {
        // Credential-key class one judgement: segment-exact
        // short keys plus compound endings redact in the
        // detail sink; benign passage/cookie-recipe/session
        // count/otp policy twins stay exact.
        for (input, expected) in [
            ("pass=hunter2", "pass=[redacted]"),
            ("passcode=1234", "passcode=[redacted]"),
            ("cookie=value123", "cookie=[redacted]"),
            ("session=hunter2", "session=[redacted]"),
            ("otp=123456", "otp=[redacted]"),
            ("passkey=hunter2", "passkey=[redacted]"),
            ("secretkey=hunter2", "secretkey=[redacted]"),
            ("accesskey=hunter2", "accesskey=[redacted]"),
            ("authcode=123456", "authcode=[redacted]"),
            ("recoverycode=value123", "recoverycode=[redacted]"),
            ("userpwd=hunter2", "userpwd=[redacted]"),
            ("pass hunter2", "pass [redacted]"),
            ("cookie-value=value123", "cookie-value=[redacted]"),
            ("session-id=hunter2", "session-id=[redacted]"),
            ("sessionid=hunter2", "sessionid=[redacted]"),
            ("tokenhash=abc123", "tokenhash=[redacted]"),
            ("authheader=hunter2", "authheader=[redacted]"),
            ("sessioncount=3", "sessioncount=3"),
            ("cookierecipe=chocolate", "cookierecipe=chocolate"),
            ("passage=west", "passage=west"),
            ("cookie recipe updated", "cookie recipe updated"),
            ("cookie-recipe updated", "cookie-recipe updated"),
            ("session count = 3", "session count = 3"),
            ("session-count=3", "session-count=3"),
            ("otp policy updated", "otp policy updated"),
            ("otp-policy=strict", "otp-policy=strict"),
            ("pass-through=enabled", "pass-through=enabled"),
            // Encoded separators/keys judge like literal
            // twins; malformed escapes in credential
            // position fail closed, elsewhere exact.
            ("password%3Dhunter2", "password=[redacted]"),
            ("password%20hunter2", "password [redacted]"),
            ("password%253Dhunter2", "password=[redacted]"),
            ("pass%77ord=hunter2", "password=[redacted]"),
            ("password&#61;hunter2", "password=[redacted]"),
            ("password&#x3d;hunter2", "password=[redacted]"),
            ("password%zzhunter2", "password="),
            ("password%3;hunter2", "password=[redacted]"),
            ("password&#zz;hunter2", "password=[redacted]"),
            ("100% sure", "100% sure"),
            // Passphrase extent to end/delimiter whatever
            // the word shapes; plain tail eaten whole is
            // the pinned accepted boundary; next field and
            // comma stops keep later fields judged.
            ("password = correct horse2 battery", "password = [redacted]"),
            ("password = correct horse battery!", "password = [redacted]"),
            ("token = abc def ghi", "token = [redacted]"),
            (
                "password=hunter2 token: abc",
                "password=[redacted] token: [redacted]",
            ),
            (
                "password = correct horse battery, token: abc",
                "password = [redacted], token: [redacted]",
            ),
            // Basic prose judged, not value-shape exempted:
            // topic/copula prose exact, plain values redact.
            (
                "basic credentials are stored",
                "basic credentials are stored",
            ),
            ("basic settings", "basic settings"),
            ("Basic abc123", "Basic [redacted]"),
            ("Basic password", "Basic [redacted]"),
        ] {
            assert_eq!(bounded_detail(input, 200), expected, "{input:?}");
        }

        // Argv sink agrees: short/compound key-only args
        // redact following elements, multi-element
        // passphrase words all redact until a flag, and a
        // space-containing pass arg redacts in place
        // without consuming the following benign element.
        let outcome = ExecOutcome {
            status: ExecStatus::Failed,
            message: "pass=hunter2".into(),
            attempted: vec![
                vec!["tool".into(), "--pass".into(), "hunter2".into()],
                vec!["tool".into(), "--otp".into(), "123456".into()],
                vec!["tool".into(), "--cookie".into(), "value123".into()],
                vec!["pass hunter2".into(), "benign".into()],
                vec![
                    "password".into(),
                    "correct".into(),
                    "horse".into(),
                    "--verbose".into(),
                ],
                vec!["tool".into(), "--session=hunter2".into()],
            ],
        };
        let debug = format!("{outcome:?}");
        for secret in ["hunter2", "123456", "value123", "correct", "horse"] {
            assert!(!debug.contains(secret), "{secret} leaked in Debug");
        }
        assert!(debug.contains("benign"), "{debug}");
        assert!(debug.contains("--verbose"), "{debug}");
        assert!(debug.contains("[redacted]"));
        // Backlog owed, owner chief/hardware; shell suite
        // and real-hardware smoke not claimed done.
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }

    #[test]
    fn accounts5_panic_encoded_argv_neighbours_fullwidth_pins() {
        // Panic first: a multibyte char immediately before a
        // malformed escape must not crash; benign stays
        // exact, the credential shape redacts.
        for (input, expected) in [
            ("\u{e9}%zz", "\u{e9}%zz"),
            ("\u{e9}&zz", "\u{e9}&zz"),
            ("password=\u{e9}%zz", "password=[redacted]"),
            ("password \u{e9}%zz tail", "password [redacted]"),
            // Plural/digit-suffixed neighbours judge like
            // their base; benign prose twins stay exact.
            ("passwords=hunter2", "passwords=[redacted]"),
            ("secrets=hunter2", "secrets=[redacted]"),
            ("tokens=abc123", "tokens=[redacted]"),
            ("cookies=value123", "cookies=[redacted]"),
            ("sessions=hunter2", "sessions=[redacted]"),
            ("auths=hunter2", "auths=[redacted]"),
            ("pwd2=hunter2", "pwd2=[redacted]"),
            ("pass2=hunter2", "pass2=[redacted]"),
            ("otp2=123456", "otp2=[redacted]"),
            ("passwords are hashed", "passwords are hashed"),
            ("tokens expire soon", "tokens expire soon"),
            ("session timeout = 30", "session timeout = 30"),
            // Code/phrase compounds and short factor keys.
            ("verificationcode=123456", "verificationcode=[redacted]"),
            ("resetcode=123456", "resetcode=[redacted]"),
            ("backupcode=value123", "backupcode=[redacted]"),
            ("seedphrase=correct horse", "seedphrase=[redacted]"),
            ("mnemonic=correct horse", "mnemonic=[redacted]"),
            ("mfa=123456", "mfa=[redacted]"),
            ("2fa=123456", "2fa=[redacted]"),
            ("verification code 123456", "verification code [redacted]"),
            ("seed phrase correct horse", "seed phrase [redacted]"),
            // Key compounds and bare key; ordinary bearers
            // of key/code/phrase endings stand exact.
            ("sshkey=hunter2", "sshkey=[redacted]"),
            ("gpgkey=hunter2", "gpgkey=[redacted]"),
            ("encryptionkey=hunter2", "encryptionkey=[redacted]"),
            ("signingkey=hunter2", "signingkey=[redacted]"),
            ("masterkey=hunter2", "masterkey=[redacted]"),
            ("keystore=hunter2", "keystore=[redacted]"),
            ("keypair=hunter2", "keypair=[redacted]"),
            ("key=hunter2", "key=[redacted]"),
            ("key hunter2", "key [redacted]"),
            ("master key hunter2", "master key [redacted]"),
            ("key feature list", "key feature list"),
            (
                "monkey=banana hockey=ice barcode=123",
                "monkey=banana hockey=ice barcode=123",
            ),
            (
                "zipcode=12345 catchphrase=hello keyboard=us",
                "zipcode=12345 catchphrase=hello keyboard=us",
            ),
            // Weak-context alphabetic phrase is prose,
            // pinned boundary; credential-shaped values
            // still redact.
            ("cookie banner shown", "cookie banner shown"),
            ("pin drop location", "pin drop location"),
            ("cookie value123", "cookie [redacted]"),
            ("pin 1234", "pin [redacted]"),
            // Fullwidth compatibility separators judge like
            // their ASCII twins.
            ("password\u{ff1d}hunter2", "password=[redacted]"),
            ("password\u{ff1a}hunter2", "password:[redacted]"),
            ("token\u{ff1d}abc123", "token=[redacted]"),
            ("author\u{ff1d}alice", "author=alice"),
        ] {
            assert_eq!(bounded_detail(input, 200), expected, "{input:?}");
        }

        // Encoded key-only argv args consume the following
        // element like literal twins; benign encoded args
        // stay verbatim and consume nothing; a dash-leading
        // first passphrase element redacts, a later flag
        // stands.
        let argv =
            |items: &[&str]| bounded_argv(&items.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(
            argv(&["--pass%77ord", "hunter2"]),
            ["--password", "[redacted]"]
        );
        assert_eq!(
            argv(&["--password%zz", "hunter2"]),
            ["--password=", "[redacted]"]
        );
        assert_eq!(argv(&["--otp%zz", "123456"]), ["--otp=", "[redacted]"]);
        assert_eq!(argv(&["pass%77ord", "hunter2"]), ["password", "[redacted]"]);
        assert_eq!(
            argv(&["--bear%65r", "abc123", "benign"]),
            ["--bearer", "[redacted]", "benign"]
        );
        assert_eq!(
            argv(&["--pass%61ge", "west", "hello"]),
            ["--pass%61ge", "west", "hello"]
        );
        assert_eq!(
            argv(&["password", "-hunter2", "--verbose"]),
            ["password", "[redacted]", "--verbose"]
        );
        assert_eq!(
            argv(&["--passwords", "hunter2"]),
            ["--passwords", "[redacted]"]
        );
        assert_eq!(argv(&["--key", "hunter2"]), ["--key", "[redacted]"]);
        assert_eq!(argv(&["--mfa", "123456"]), ["--mfa", "[redacted]"]);
        assert_eq!(argv(&["--2fa", "123456"]), ["--2fa", "[redacted]"]);
        assert_eq!(argv(&["--sshkey", "hunter2"]), ["--sshkey", "[redacted]"]);
        assert_eq!(
            argv(&["--monkey", "banana", "hello"]),
            ["--monkey", "banana", "hello"]
        );
        assert_eq!(argv(&["\u{e9}%zz", "hello"]), ["\u{e9}%zz", "hello"]);
        // Backlog owed, owner chief/hardware; full shell
        // suite and real-hardware smoke not claimed done.
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
    }
}
