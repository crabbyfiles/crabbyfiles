//! Shell-depth model for the greeter: an accessibility /
//! focus-order tree, display-text sanitisation for hostile
//! readout data, and validation diagnostics.
//!
//! The greeter renders names that come from files other people
//! can influence (`/etc/passwd` GECOS fields, session
//! `.desktop` `Name=` lines). Those strings must never carry
//! terminal escapes, bidi overrides or unbounded length into
//! the window, a screen reader, or the agent snapshot, so every
//! externally-sourced label passes through
//! [`sanitize_redacted`] (sanitise wide, redact secrets,
//! then cap) before it is announced. Secret-shape redaction
//! itself is the shared `crabby_redact` foundation engine;
//! this module keeps only the stronger shell display
//! sanitiser, the deliberate-identity display rule, and
//! announcement identity stripping as consumer wrappers
//! around it — no local redactor fork.
//!
//! SECURITY: the tree is a read-only description only. The
//! credential node reports "empty" / "entered", never the exact
//! entry length, and no node offers a login, credential, user
//! switch or power action to an agent — the tree is a read-only
//! description of what the person at the keyboard sees.

use crate::model::{
    valid_identity, AccessibilitySettings, EntryFeedback, GreeterController, GreeterPhase,
    LocalePicker, PowerMenu, PowerPhase,
};

/// Longest label announced for any single greeter element.
pub const MAX_LABEL_CHARS: usize = 80;

/// Readout-size bounds matching discovery's caps
/// (`MAX_PASSWD_USERS` / `MAX_SESSIONS`): the tree and
/// diagnostics refuse to build unbounded node lists or run
/// quadratic duplicate scans over a hostile readout that
/// bypassed discovery.
const MAX_TREE_USERS: usize = 512;
const MAX_TREE_SESSIONS: usize = 128;

/// Hard caps for diagnostics scans: duplicate/label checks
/// cover the whole plausible readout (well past the tree
/// caps) but short-circuit beyond this, reporting
/// `diagnostics-truncated` instead of walking a hostile
/// unbounded readout.
const MAX_DIAGNOSE_USERS: usize = 8192;
const MAX_DIAGNOSE_SESSIONS: usize = 2048;

/// Hard cap on nodes `next_focus`/`initial_focus` scan.
const MAX_FOCUS_NODES: usize = 8192;

/// Hard bound on how much input the sanitiser will scan.
/// Labels are capped at `max_chars`, but without a scan bound
/// a hostile string of stripped/whitespace characters would
/// be walked in full looking for real text.
const MAX_SANITIZE_SCAN_CHARS: usize = 8192;

/// Strip control characters, bidi overrides/isolates and
/// zero-width characters, collapse whitespace runs to one
/// space, and cap the result at `max_chars` characters
/// (with an ellipsis when truncated). Pure and total: any
/// input, however hostile, yields a safe single-line label.
pub fn sanitize_display_text(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut chars = 0usize;
    let mut pending_space = false;
    let mut combining_run = 0usize;
    let mut iter = text.chars();
    for _ in 0..MAX_SANITIZE_SCAN_CHARS {
        let Some(c) = iter.next() else { break };
        let hostile = c.is_control()
            || crabby_auth::is_format_spoof(c)
            || matches!(
                c,
                // Bidi embedding/override/isolate controls and
                // directional marks: classic name-spoofing kit.
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}' | '\u{200F}' | '\u{061C}'
                    // Zero-width space/joiners and BOM.
                    | '\u{200B}'..='\u{200D}'
                    | '\u{FEFF}'
                    // Word joiner, soft hyphen, combining grapheme
                    // joiner, Mongolian vowel separator, variation
                    // selectors, tag characters, object replacement
                    // and Hangul fillers: all invisible spoofing kit.
                    | '\u{2060}' | '\u{00AD}' | '\u{034F}' | '\u{180B}'..='\u{180F}'
                    | '\u{1D17B}'..='\u{1D182}' | '\u{13430}'..='\u{1343F}'
                    | '\u{17B4}' | '\u{17B5}'
                    | '\u{FE00}'..='\u{FE0F}'
                    | '\u{E0100}'..='\u{E01EF}'
                    | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}'
                    | '\u{FFF0}'..='\u{FFF8}'
                    | '\u{E0000}'..='\u{E0FFF}'
                    | '\u{FFFC}' | '\u{115F}' | '\u{1160}'
                    | '\u{3164}' | '\u{FFA0}'
                    // Invisible operators, deprecated format
                    // controls, braille blank, interlinear
                    // annotation anchors.
                    | '\u{2061}'..='\u{2065}' | '\u{206A}'..='\u{206F}'
                    | '\u{2800}' | '\u{FFF9}'..='\u{FFFB}'
                    // Remaining Unicode Cf format characters:
                    // Arabic number signs / end-of-ayah, Syriac
                    // abbreviation mark, Arabic pound/piastre
                    // marks, prepending format controls.
                    | '\u{0600}'..='\u{0605}' | '\u{06DD}' | '\u{070F}'
                    | '\u{0890}' | '\u{0891}' | '\u{08E2}'
                    | '\u{110BD}' | '\u{110CD}'
            );
        if c.is_whitespace() || matches!(c, '\u{2028}' | '\u{2029}') {
            // Line/paragraph separators separate words; they
            // must not glue two words into a different label.
            pending_space = !out.is_empty();
            combining_run = 0;
            continue;
        }
        if hostile {
            continue;
        }
        // Private-use codepoints render as missing/invisible
        // glyphs here: a label made of them is a spoof, not
        // a name.
        if matches!(
            c,
            '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{FFFFD}' | '\u{100000}'..='\u{10FFFD}'
        ) {
            continue;
        }
        // Combining marks need a base and a sane stack: a
        // leading mark attaches to whatever precedes the
        // label in the UI, and a long stack (zalgo) paints
        // outside its row. Two stacked marks (e.g. Vietnamese
        // tone + vowel) stay.
        if matches!(
            c,
            '\u{0300}'..='\u{036F}'
                | '\u{1AB0}'..='\u{1AFF}'
                | '\u{1DC0}'..='\u{1DFF}'
                | '\u{20D0}'..='\u{20FF}'
                | '\u{FE20}'..='\u{FE2F}'
        ) {
            combining_run += 1;
            if out.is_empty() || pending_space || combining_run > 2 {
                continue;
            }
        } else {
            combining_run = 0;
        }
        if pending_space {
            if chars >= max_chars {
                // Truncation through a space is still
                // truncation (proof23): mark it.
                if max_chars > 0 {
                    out.pop();
                    out.push('\u{2026}');
                }
                return out;
            }
            out.push(' ');
            chars += 1;
            pending_space = false;
        }
        if chars >= max_chars {
            // Truncated: mark it, but stay within the cap.
            if max_chars > 0 {
                out.pop();
                out.push('…');
            }
            return out;
        }
        out.push(c);
        chars += 1;
    }
    // Scan-cap truncation: input remained unscanned, so the
    // label may be incomplete — mark it with an ellipsis
    // rather than presenting a prefix as the whole label.
    // An empty result stays empty (nothing was recovered).
    if iter.next().is_some() && !out.is_empty() && max_chars > 0 {
        if chars >= max_chars {
            out.pop();
        }
        out.push('…');
    }
    out
}

// ---------- secret redaction before cap (foundation) ----------
//
// The secret-shape engine itself lives in the shared
// `crabby_redact` foundation crate; this module is only a
// consumer wrapper. What stays local is what the foundation
// deliberately does not own: the stronger shell display
// sanitiser above (auth format-spoof set, combining-stack
// cap, private-use stripping), the deliberate-identity
// display rule below, and announcement identity stripping
// further down. The one consumer key is `code`: the
// foundation treats bare `code` as an explicit-only status
// word (`code=200` survives there), but on a greeter a bare
// `code 123456` is a one-time code naming itself, so login
// promotes it to a full secret key. That also means
// `code=200` redacts here, unlike in the foundation corpus:
// on this surface a numeric code value is never shown.

/// Wide-scan cap for a display cap: 8x, bounded, so a secret
/// straddling the cap is recognised whole and text after a
/// long secret is judged before redaction shrinks it into
/// view. Capping first leaked the prefix of a straddling
/// secret (its key separator or userinfo `@` sat past the
/// cap).
fn wide_cap(max_chars: usize) -> usize {
    max_chars
        .saturating_mul(8)
        .clamp(512, 2048)
        .max(max_chars.min(2048))
}

/// Sanitise wide, redact secrets, *then* cap: the single
/// pipeline for tree labels, announcements, status/render
/// text and retained free text. The cap only ever cuts
/// already-redacted text, and renderer fit/wrap after this
/// can only narrow it further.
///
/// Pipeline: shell-sanitise wide (the stronger local
/// sanitiser, so combining stacks / private-use / format
/// spoofs are gone before matching), redact with the
/// foundation engine plus consumer `code`/`username`/`userid` keys, then run
/// the foundation's own `sanitize_redacted` over the result
/// for its wide-boundary/shrinkage guard and the cap, and
/// finally shell-sanitise again at the cap. The last pass
/// is defence in depth: the foundation output inherits the
/// shell-clean wide text plus the ASCII `[redacted]` marker,
/// so it cannot reintroduce what the shell stripped, and
/// re-sanitising at the same cap preserves a trailing
/// ellipsis and idempotence — but the invariant "output
/// passes the shell sanitiser" then holds by construction,
/// not by inheritance.
pub fn sanitize_redacted(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut wide = sanitize_display_text(text, wide_cap(max_chars));
    let truncated = wide.ends_with('\u{2026}');
    let mut first =
        crabby_redact::Redactor::with_extra_keys(&["code", "username", "userid"]).redact(&wide);
    crate::model::wipe_string(&mut wide);
    let mut capped = crabby_redact::sanitize_redacted(&first, max_chars);
    crate::model::wipe_string(&mut first);
    // Keep truncation honest if redaction consumed the wide
    // scan's ellipsis as part of a secret value: mark it
    // within the cap rather than presenting a prefix as the
    // whole label.
    if truncated && !capped.ends_with('\u{2026}') {
        if capped.chars().count() < max_chars {
            capped.push('\u{2026}');
        } else {
            capped.pop();
            capped.push('\u{2026}');
        }
    }
    let mut guarded = consume_marker_tails(&capped);
    crate::model::wipe_string(&mut capped);
    let out = sanitize_display_text(&guarded, max_chars);
    crate::model::wipe_string(&mut guarded);
    out
}

/// Consumer guard for a foundation gap: a planted marker
/// in credential position can shield its tail
/// (`Authorization: Bearer [redacted] hunter2x` came back
/// as `Authorization: [redacted]] hunter2x`). A marker is
/// never trusted here either: a glued suffix or a
/// following bare token after `[redacted]` is consumed
/// (fail closed; a benign tail word is over-redacted).
/// Structural tails (`[redacted] (2)`, `[redacted], retry`
/// after punctuation) are left standing. Idempotent.
fn consume_marker_tails(text: &str) -> String {
    const MARKER: &str = "[redacted]";
    if !text.contains(MARKER) {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(MARKER) {
        out.push_str(&rest[..pos + MARKER.len()]);
        rest = &rest[pos + MARKER.len()..];
        // Glued suffix / stray closing bracket from the
        // foundation's marker handling.
        if rest.starts_with(']') {
            rest = &rest[1..];
        }
        let trimmed = rest.trim_start_matches(' ');
        let spaces = rest.len() - trimmed.len();
        if trimmed.starts_with(|c: char| c.is_alphanumeric()) {
            let end = trimmed
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}'))
                .unwrap_or(trimmed.len());
            out.push_str(&rest[..spaces]);
            out.push_str(MARKER);
            rest = &trimmed[end..];
        }
    }
    out.push_str(rest);
    out
}

/// Whether a shell-sanitised single token is exactly an
/// identity the greeter deliberately shows the person at
/// the keyboard: a bare email address or a home-directory
/// path, with no secret shape riding along. Anything with
/// a separator that could carry a credential
/// (`alice:hunter2x@example.com`, `alice;hunter2x@…`,
/// `/home/alice/password=…`) is not deliberate identity and
/// falls through to full redaction. The foundation has no
/// identity toggle — it always redacts these shapes — so
/// this exact-shape check is the consumer's preservation
/// rule, and it is deliberately narrower than "contains an
/// `@` or starts with `/home/`".
fn is_deliberate_identity(wide: &str) -> bool {
    if wide.is_empty() || wide.contains(' ') || wide.ends_with('\u{2026}') {
        return false;
    }
    is_email_identity(wide) || is_home_path_identity(wide)
}

fn is_email_identity(wide: &str) -> bool {
    // Exactly one `@`, no colon/slash/separators anywhere:
    // the charset checks below are what enforce that.
    let mut parts = wide.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    if local.is_empty()
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
    {
        return false;
    }
    // Dotted domain: at least two labels, the last an
    // alphabetic TLD of two or more characters.
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_alphanumeric() || c == '-')
        })
        && labels
            .last()
            .is_some_and(|tld| tld.chars().count() >= 2 && tld.chars().all(|c| c.is_alphabetic()))
}

fn is_home_path_identity(wide: &str) -> bool {
    // No query/assignment/fragment separators and no secret
    // markers anywhere in the path: `/home/alice/Documents`
    // is an identity, `/home/alice/.ssh/id_rsa` and
    // `/home/alice/token.txt` are not shown.
    if wide.contains(['=', '?', ';', '&', '#', '@']) {
        return false;
    }
    let lower = wide.to_ascii_lowercase();
    if [
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "credential",
        "apikey",
        "api-key",
        "private",
        ".ssh",
        "id_rsa",
        "id_ed25519",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return false;
    }
    // Unix home prefixes; the account segment must be a
    // plain name and every following segment plain too (no
    // `.`/`..` traversal, no separator tricks).
    for prefix in ["/home/", "/var/home/", "/users/"] {
        if let Some(rest) = strip_prefix_ignore_ascii_case(wide, prefix) {
            return is_plain_path(rest, '/');
        }
    }
    // Windows home: `C:\Users\<name>\...` (either slash).
    let bytes = wide.as_bytes();
    if bytes.len() > 9
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
        && bytes[3..8].eq_ignore_ascii_case(b"users")
        && matches!(bytes[8], b'\\' | b'/')
    {
        // Normalise separators so one plain-path check
        // covers both spellings.
        let rest: String = wide[9..]
            .chars()
            .map(|c| if c == '\\' { '/' } else { c })
            .collect();
        return is_plain_path(&rest, '/');
    }
    false
}

fn strip_prefix_ignore_ascii_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &text[prefix.len()..])
}

/// `name[/segment...]` where every segment is a plain
/// identity/path component: non-empty, not `.`/`..`, and
/// only alphanumerics plus `.`, `_`, `-`, `+`, `~`. The
/// first segment is the account name, so it must also not
/// start with `.` (a hidden directory is not an account).
fn is_plain_path(rest: &str, sep: char) -> bool {
    let mut segments = rest.split(sep);
    let Some(account) = segments.next() else {
        return false;
    };
    if account.is_empty()
        || account.starts_with('.')
        || !account
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
    {
        return false;
    }
    segments.all(|segment| {
        !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '~'))
    })
}

/// Like [`sanitize_redacted`], but a deliberate identity
/// (bare `user@domain` or home path, exactly shaped — see
/// [`is_deliberate_identity`]) the greeter shows the person
/// at the keyboard is preserved; secret shapes (userinfo
/// passwords, key values, schemes) still redact. For the
/// username/session-id half of a locally rendered row only
/// — never for tree/agent/log text. An identity too long
/// for the wide scan is not proven exact, so it redacts
/// rather than showing an unproven prefix.
pub fn sanitize_identity_display(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut wide = sanitize_display_text(text, wide_cap(max_chars));
    if is_deliberate_identity(&wide) {
        let out = sanitize_display_text(&wide, max_chars);
        crate::model::wipe_string(&mut wide);
        return out;
    }
    crate::model::wipe_string(&mut wide);
    sanitize_redacted(text, max_chars)
}

/// True when `text` is already a safe single-line label of at
/// most `max_chars` characters (diagnostics use this to flag
/// readout data that had to be sanitised).
pub fn is_clean_label(text: &str, max_chars: usize) -> bool {
    // Bounded scan: counting an unbounded hostile label in
    // full would defeat the sanitiser's scan cap.
    text.chars().take(max_chars.saturating_add(1)).count() <= max_chars
        && sanitize_redacted(text, max_chars) == text
}

// ---------- accessibility / focus-order tree ----------

/// Role of a greeter element, mirroring the semantics a screen
/// reader would announce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessRole {
    Status,
    Radio,
    TextField,
    Button,
    Switch,
    Stepper,
}

impl AccessRole {
    pub fn label(self) -> &'static str {
        match self {
            AccessRole::Status => "status",
            AccessRole::Radio => "radio button",
            AccessRole::TextField => "password field",
            AccessRole::Button => "button",
            AccessRole::Switch => "switch",
            AccessRole::Stepper => "stepper",
        }
    }
}

/// One node of the greeter accessibility tree, in focus order.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessNode {
    /// Stable id ("user:0", "session:1", "credential", ...).
    /// Indexes, never usernames, so ids leak nothing.
    pub id: String,
    pub role: AccessRole,
    pub label: String,
    pub value: String,
    pub detail: String,
    pub enabled: bool,
    /// Status text is announced but does not take focus.
    pub focusable: bool,
}

/// Debug re-redacts every text field: fields are public,
/// so a hand-built node must not leak a secret or identity
/// into a log line through a derived Debug.
impl std::fmt::Debug for AccessNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessNode")
            .field("id", &sanitize_redacted(&self.id, MAX_LABEL_CHARS))
            .field("role", &self.role)
            .field("label", &sanitize_redacted(&self.label, MAX_LABEL_CHARS))
            .field("value", &sanitize_redacted(&self.value, MAX_LABEL_CHARS))
            .field(
                "detail",
                &sanitize_redacted(&self.detail, MAX_LABEL_CHARS * 2),
            )
            .field("enabled", &self.enabled)
            .field("focusable", &self.focusable)
            .finish()
    }
}

impl AccessNode {
    /// Full announcement a screen reader would speak.
    /// Fields are public, so each component is sanitised
    /// and secret-redacted (before its cap) here too: a
    /// hand-built node must not smuggle control/bidi
    /// characters or a credential into a screen reader.
    pub fn announcement(&self) -> String {
        let label = sanitize_redacted(&self.label, MAX_LABEL_CHARS);
        let value = sanitize_redacted(&self.value, MAX_LABEL_CHARS);
        let detail = sanitize_redacted(&self.detail, MAX_LABEL_CHARS * 2);
        let label = if label.is_empty() {
            "Unlabelled".to_string()
        } else {
            label
        };
        let mut out = if value.is_empty() {
            format!("{label}, {}", self.role.label())
        } else {
            format!("{label}, {}, {value}", self.role.label())
        };
        if !detail.is_empty() {
            out.push_str(". ");
            out.push_str(&detail);
        }
        if !self.enabled {
            out.push_str(". Unavailable");
        }
        out
    }
}

/// Build a node from borrowed text: labels are sanitised
/// wide, secret-redacted, and only then capped, directly
/// from `&str`, never cloned unbounded first. Redacting
/// here (not only in the agent facade, which receives the
/// already-capped node) is what keeps a secret straddling
/// the label/detail cap from leaking its prefix.
fn node(
    id: String,
    role: AccessRole,
    label: &str,
    value: &str,
    detail: &str,
    enabled: bool,
    focusable: bool,
) -> AccessNode {
    AccessNode {
        id,
        role,
        label: sanitize_redacted(label, MAX_LABEL_CHARS),
        value: sanitize_redacted(value, MAX_LABEL_CHARS),
        detail: sanitize_redacted(detail, MAX_LABEL_CHARS * 2),
        enabled,
        focusable,
    }
}

/// Duplicate label with index suffix that survives the
/// label cap (login5): sanitise the base to
/// `MAX_LABEL_CHARS - suffix_len` so node()'s re-sanitise
/// cannot truncate the distinguishing suffix away.
fn disambiguated_label(clean: &str, index: usize) -> String {
    disambiguated_label_number(clean, index.saturating_add(1))
}

fn disambiguated_label_number(clean: &str, number: usize) -> String {
    let suffix = format!(" ({number})");
    // `clean` is already redacted; narrowing it to make
    // room for the suffix only cuts redacted text.
    let base = sanitize_display_text(clean, MAX_LABEL_CHARS.saturating_sub(suffix.len()));
    format!("{base}{suffix}")
}

/// Disambiguated label that also avoids colliding with a
/// literal label already in the tree ("Alice", "Alice",
/// "Alice (1)" must not announce two "Alice (1)" radios).
fn unique_disambiguated_label(
    clean: &str,
    index: usize,
    taken: &std::collections::HashSet<String>,
) -> String {
    let mut candidate = disambiguated_label(clean, index);
    // The append-chain reaches a fixed point at the label cap,
    // so a taken set containing every chain label (literal
    // display names) exhausted the old bounded retry and
    // returned a duplicate. After the chain, vary the number:
    // taken is finite, so a fresh suffix always exists.
    for attempt in 0..taken.len() + 32 {
        if !taken.contains(&candidate) {
            break;
        }
        candidate = if attempt < 16 {
            disambiguated_label(&candidate, index)
        } else {
            disambiguated_label_number(clean, index.saturating_add(attempt + 1))
        };
    }
    candidate
}

/// Accessibility tree for the greeter in visual (and therefore
/// focus) order: status, user radios, session radios,
/// credential field, sign-in, language/keyboard steppers,
/// accessibility switches, then either the power buttons or,
/// while a power confirmation is pending, the confirmation
/// dialog nodes. The confirmation is modal: while it is live
/// (deadline-bearing, unexpired) every background node is
/// disabled and non-focusable, so focus cannot wander behind
/// the dialog. Disabled nodes otherwise stay focusable so
/// their reason can be discovered. Readout lists are capped;
/// a selected user/session beyond the cap is still included,
/// and a truncation node says how much was not shown.
/// Preview vs greetd labelling follows
/// `controller.secure_entry_enabled()`: secure entry means
/// the real greetd/PAM path, not the preview.
/// Replace exact identity tokens (username / session id)
/// in announcement text, bounded by non-identity
/// characters, before the node cap is applied: capping
/// first could leave a partial identity standing or cut
/// the redaction in half.
fn replace_identity_token(text: &str, identity: &str, replacement: &str) -> String {
    if identity.is_empty() {
        return text.to_string();
    }
    let identity_char =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@' | '$');
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(identity) {
        let before_ok = rest[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !identity_char(c));
        let after = &rest[pos + identity.len()..];
        // A sentence period ("Signing in as alice2. Enter")
        // is a boundary; a dot continuing an identity
        // ("alice2.example") is not.
        let mut after_chars = after.chars();
        let after_ok = match after_chars.next() {
            None => true,
            Some('.') => after_chars.next().is_none_or(|c| c.is_whitespace()),
            Some(c) => !identity_char(c),
        };
        if before_ok && after_ok {
            out.push_str(&rest[..pos]);
            out.push_str(replacement);
            rest = after;
        } else {
            let step = pos + identity.len();
            out.push_str(&rest[..step]);
            rest = &rest[step..];
        }
    }
    out.push_str(rest);
    out
}

/// Replace an identity that was itself truncated by the
/// wide scan: the announcement can only contain a prefix
/// of it, followed by more identity characters (or the
/// scan ellipsis). Exact-token replacement would refuse
/// that fragment (the following character continues the
/// identity) and leak the prefix inside the node cap, so
/// the prefix plus its whole identity-character run goes.
fn replace_identity_fragment(text: &str, identity_prefix: &str, replacement: &str) -> String {
    if identity_prefix.is_empty() {
        return text.to_string();
    }
    let identity_char =
        |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '@' | '$');
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(identity_prefix) {
        let before_ok = rest[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !identity_char(c));
        if before_ok {
            out.push_str(&rest[..pos]);
            out.push_str(replacement);
            let after = &rest[pos + identity_prefix.len()..];
            let run = after
                .char_indices()
                .find(|(_, c)| !identity_char(*c))
                .map(|(i, _)| i)
                .unwrap_or(after.len());
            rest = &after[run..];
        } else {
            let step = pos + identity_prefix.len();
            out.push_str(&rest[..step]);
            rest = &rest[step..];
        }
    }
    out.push_str(rest);
    out
}

/// Announcement text for the agent tree, with every known
/// username/session id redacted before any cap — not just
/// the selected ones: an announcement naming a *different*
/// account ("previous attempt for bob7 failed", a PAM
/// prompt for the wrong user) leaked that username while
/// only the current identity was stripped. The scan is
/// wide (2048) for both the text and the identities:
/// capping either at 64 first (the old order) left a
/// longer identity unmatched and standing in the tree,
/// whole or as a cap-straddling prefix. Work is bounded:
/// at most the tree's user/session caps plus the selected
/// entry when it sits beyond them, matching what the tree
/// itself will show.
fn redacted_announcement(text: &str, controller: &GreeterController) -> String {
    // "Signing in as Alice (alice2). ..." -> drop "(alice2)";
    // "Session: GNOME (Wayland, gnome)." -> drop the final
    // parenthetical (kind + session id). The identity
    // parenthetical is the LAST one (login7): a crafted
    // display name like "Alice (x). y" must not make the
    // redaction strip its own parenthetical and leave the
    // real username/session id standing.
    // Wide-sanitised first: a forged unbounded announcement
    // is never cloned whole, and identity matching below
    // sees well past the node detail cap.
    let mut wide = sanitize_display_text(text, 2048);
    let mut redacted = wide.clone();
    let mut stripped = None;
    for prefix in ["Signing in as ", "Session: "] {
        if let Some(rest) = wide.strip_prefix(prefix) {
            if let Some(open) = rest.rfind(" (") {
                if let Some(close) = rest[open..].find(").") {
                    stripped = Some(format!(
                        "{prefix}{}{}",
                        &rest[..open],
                        &rest[open + close + 1..]
                    ));
                    break;
                }
            }
        }
    }
    if let Some(stripped) = stripped {
        crate::model::wipe_string(&mut redacted);
        redacted = stripped;
    }
    crate::model::wipe_string(&mut wide);
    // Empty/oversized display-name fallback shapes name the
    // identity directly ("Signing in as alice2. ...",
    // "Session: gnome-secret (Wayland)."): the parenthetical
    // strip above leaves the identity standing, so replace
    // every known username/session id wherever it appears
    // as a token (including a PAM prompt naming a
    // non-selected, wrong account), all before node()'s
    // cap. The selected identity keeps its "selected …"
    // wording; any other known identity becomes plain
    // "user"/"session" — the tree must not confirm which
    // other account was named.
    let mut identities: Vec<(&str, &'static str)> = Vec::new();
    let user_bound = controller.users.len().min(MAX_TREE_USERS);
    for (index, user) in controller.users[..user_bound].iter().enumerate() {
        identities.push((
            user.username.as_str(),
            if index == controller.selected_user {
                "selected user"
            } else {
                "user"
            },
        ));
    }
    if controller.selected_user >= MAX_TREE_USERS {
        if let Some(user) = controller.users.get(controller.selected_user) {
            identities.push((user.username.as_str(), "selected user"));
        }
    }
    let session_bound = controller.sessions.len().min(MAX_TREE_SESSIONS);
    for (index, session) in controller.sessions[..session_bound].iter().enumerate() {
        identities.push((
            session.id.as_str(),
            if index == controller.selected_session {
                "selected session"
            } else {
                "session"
            },
        ));
    }
    if controller.selected_session >= MAX_TREE_SESSIONS {
        if let Some(session) = controller.sessions.get(controller.selected_session) {
            identities.push((session.id.as_str(), "selected session"));
        }
    }
    // Longest first, so a longer identity is stripped whole
    // before a shorter one that prefixes it can fragment
    // the match; duplicates collapse to one pass.
    identities.sort_by(|a, b| {
        b.0.len()
            .cmp(&a.0.len())
            .then_with(|| a.0.cmp(b.0))
            .then_with(|| b.1.len().cmp(&a.1.len()))
    });
    identities.dedup();
    for (identity, replacement) in identities {
        let mut clean = sanitize_display_text(identity, 2048);
        if clean.is_empty() {
            continue;
        }
        let next = match clean.strip_suffix('\u{2026}') {
            // Identity longer than the wide scan: only a
            // fragment can appear in the wide text.
            Some(prefix) => replace_identity_fragment(&redacted, prefix, replacement),
            None => replace_identity_token(&redacted, &clean, replacement),
        };
        crate::model::wipe_string(&mut clean);
        crate::model::wipe_string(&mut redacted);
        redacted = next;
    }
    redacted
}

pub fn accessibility_tree(
    controller: &GreeterController,
    locale: &LocalePicker,
    a11y: &AccessibilitySettings,
    power: &PowerMenu,
    now_unix: i64,
) -> Vec<AccessNode> {
    let feedback = controller.feedback(now_unix);
    let blocked = controller.signin_blocked_reason(now_unix);
    let locked_out = matches!(feedback, EntryFeedback::LockedOut { .. });
    let signed_in = controller.phase == GreeterPhase::SignedInDemo;
    let secure = controller.secure_entry_enabled();
    // An expired or deadline-less confirmation is not a live
    // modal (proof20): confirm_at would refuse it, so the
    // tree shows the idle power buttons, matching
    // snapshot/diagnostics (proof17).
    let modal = power.confirmation_pending(now_unix);
    // The planned-power and signed-in dialogs are modal in
    // the binary too: background nodes must not stay
    // enabled/focusable behind them, and their own button
    // (OK / Back to greeter) must exist in the tree.
    let planned = matches!(power.phase, PowerPhase::PlannedNotExecuted(_));
    let bg = !modal && !planned && !signed_in;
    let mut nodes = vec![node(
        "status:greeter".into(),
        AccessRole::Status,
        "Sign in",
        if signed_in && !secure {
            "Preview only: does not log you in"
        } else if locked_out {
            "Too many attempts"
        } else if secure {
            "Waiting for a credential (greetd)"
        } else {
            "Waiting for a credential"
        },
        // Agent tree must not leak username via announcement
        // duplicate-label parenthetical (login6).
        &redacted_announcement(&controller.announcement, controller),
        bg,
        false,
    )];
    // Duplicate/empty sanitised labels get an index suffix
    // so radio nodes stay distinguishable (index, never
    // username, to keep agent privacy).
    let mut user_label_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for user in controller.users.iter().take(MAX_TREE_USERS) {
        *user_label_counts
            .entry(sanitize_redacted(&user.display_name, MAX_LABEL_CHARS))
            .or_default() += 1;
    }
    // Selected beyond-cap entry is shown too (login5): it
    // must join duplicate counts or it can collide with a
    // shown label unsuffixed.
    if controller.selected_user >= MAX_TREE_USERS {
        if let Some(user) = controller.users.get(controller.selected_user) {
            *user_label_counts
                .entry(sanitize_redacted(&user.display_name, MAX_LABEL_CHARS))
                .or_default() += 1;
        }
    }
    let user_labels_taken: std::collections::HashSet<String> =
        user_label_counts.keys().cloned().collect();
    let user_node = |i: usize, user: &crate::model::LoginUser| {
        let clean = sanitize_redacted(&user.display_name, MAX_LABEL_CHARS);
        let label = if clean.is_empty() {
            let fallback = format!("User {}", i + 1);
            if user_labels_taken.contains(&fallback) {
                unique_disambiguated_label(&fallback, i, &user_labels_taken)
            } else {
                fallback
            }
        } else if user_label_counts.get(&clean).copied().unwrap_or(0) > 1 {
            unique_disambiguated_label(&clean, i, &user_labels_taken)
        } else {
            clean
        };
        node(
            format!("user:{i}"),
            AccessRole::Radio,
            &label,
            if i == controller.selected_user {
                "selected"
            } else {
                "not selected"
            },
            if user.sample { "Sample user" } else { "" },
            bg,
            bg,
        )
    };
    let users_shown = controller.users.len().min(MAX_TREE_USERS);
    for (i, user) in controller.users.iter().take(users_shown).enumerate() {
        nodes.push(user_node(i, user));
    }
    if controller.selected_user >= users_shown {
        if let Some(user) = controller.users.get(controller.selected_user) {
            nodes.push(user_node(controller.selected_user, user));
        }
    }
    if controller.users.len() > users_shown {
        nodes.push(node(
            "users:truncated".into(),
            AccessRole::Status,
            "More users not shown",
            &format!(
                "showing {} of {} users{}",
                users_shown
                    + usize::from(
                        controller.selected_user >= users_shown
                            && controller.selected_user < controller.users.len()
                    ),
                controller.users.len(),
                if controller.selected_user >= users_shown
                    && controller.selected_user < controller.users.len()
                {
                    ", selected user included"
                } else {
                    ""
                }
            ),
            "",
            bg,
            false,
        ));
    }
    let mut session_label_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for session in controller.sessions.iter().take(MAX_TREE_SESSIONS) {
        *session_label_counts
            .entry(sanitize_redacted(&session.name, MAX_LABEL_CHARS))
            .or_default() += 1;
    }
    if controller.selected_session >= MAX_TREE_SESSIONS {
        if let Some(session) = controller.sessions.get(controller.selected_session) {
            *session_label_counts
                .entry(sanitize_redacted(&session.name, MAX_LABEL_CHARS))
                .or_default() += 1;
        }
    }
    let session_labels_taken: std::collections::HashSet<String> =
        session_label_counts.keys().cloned().collect();
    let session_node = |i: usize, session: &crate::model::DesktopSession| {
        let clean = sanitize_redacted(&session.name, MAX_LABEL_CHARS);
        let label = if clean.is_empty() {
            let fallback = format!("Session {}", i + 1);
            if session_labels_taken.contains(&fallback) {
                unique_disambiguated_label(&fallback, i, &session_labels_taken)
            } else {
                fallback
            }
        } else if session_label_counts.get(&clean).copied().unwrap_or(0) > 1 {
            unique_disambiguated_label(&clean, i, &session_labels_taken)
        } else {
            clean
        };
        node(
            format!("session:{i}"),
            AccessRole::Radio,
            &label,
            if i == controller.selected_session {
                "selected"
            } else {
                "not selected"
            },
            &format!(
                "{}{}",
                session.kind.label(),
                if session.is_sample() {
                    ", sample session"
                } else {
                    ""
                }
            ),
            bg,
            bg,
        )
    };
    let sessions_shown = controller.sessions.len().min(MAX_TREE_SESSIONS);
    for (i, session) in controller.sessions.iter().take(sessions_shown).enumerate() {
        nodes.push(session_node(i, session));
    }
    if controller.selected_session >= sessions_shown {
        if let Some(session) = controller.sessions.get(controller.selected_session) {
            nodes.push(session_node(controller.selected_session, session));
        }
    }
    if controller.sessions.len() > sessions_shown {
        nodes.push(node(
            "sessions:truncated".into(),
            AccessRole::Status,
            "More sessions not shown",
            &format!(
                "showing {} of {} sessions{}",
                sessions_shown
                    + usize::from(
                        controller.selected_session >= sessions_shown
                            && controller.selected_session < controller.sessions.len()
                    ),
                controller.sessions.len(),
                if controller.selected_session >= sessions_shown
                    && controller.selected_session < controller.sessions.len()
                {
                    ", selected session included"
                } else {
                    ""
                }
            ),
            "",
            bg,
            false,
        ));
    }
    // Never the exact entry length: "entered" is all an
    // announcement (or an agent reading the tree) may learn.
    let credential_detail = match feedback {
        EntryFeedback::Ready => String::new(),
        EntryFeedback::WrongEntry {
            attempts_before_lockout,
            ..
        } => format!(
            "Last entry was incorrect. {attempts_before_lockout} attempt(s) before throttling"
        ),
        EntryFeedback::LockedOut { remaining_secs } => {
            format!("Locked out. Try again in {remaining_secs} seconds")
        }
    };
    nodes.push(node(
        "credential".into(),
        AccessRole::TextField,
        &format!("{} entry", controller.entry.kind().label()),
        if controller.entry_present() {
            "entered"
        } else {
            "empty"
        },
        &credential_detail,
        bg && blocked.is_none(),
        bg,
    ));
    nodes.push(node(
        "sign-in".into(),
        AccessRole::Button,
        "Sign in",
        if signed_in && !secure {
            "already signed in (demo)"
        } else if signed_in {
            // Secure mode has no demo sign-in (login5).
            "sign-in unavailable in this state"
        } else if let Some(reason) = blocked {
            reason
        } else if secure || controller.entry.is_submittable() {
            // In greetd mode Sign in with an empty entry is
            // how the PAM prompt is requested; announcing it
            // disabled/"enter a credential first" is false.
            "ready"
        } else {
            "enter a credential first"
        },
        if secure {
            "greetd mode: PAM verifies the credential"
        } else {
            "Preview only: does not log you in"
        },
        bg && blocked.is_none() && (secure || controller.entry.is_submittable()),
        bg,
    ));
    nodes.push(node(
        "locale".into(),
        AccessRole::Stepper,
        "Language",
        locale.locale().name,
        locale.locale().code,
        bg,
        bg,
    ));
    nodes.push(node(
        "keyboard".into(),
        AccessRole::Stepper,
        "Keyboard",
        locale.keyboard().name,
        locale.keyboard().code,
        bg,
        bg,
    ));
    for (id, label, on) in [
        ("a11y:large-text", "Large text", a11y.large_text),
        ("a11y:high-contrast", "High contrast", a11y.high_contrast),
        ("a11y:reduce-motion", "Reduce motion", a11y.reduce_motion),
        ("a11y:announcements", "Announcements", a11y.announcements),
        ("a11y:screen-reader", "Screen reader", a11y.screen_reader),
        (
            "a11y:on-screen-keyboard",
            "On-screen keyboard",
            a11y.on_screen_keyboard,
        ),
        ("a11y:magnifier", "Magnifier", a11y.magnifier),
    ] {
        nodes.push(node(
            id.into(),
            AccessRole::Switch,
            label,
            if on { "on" } else { "off" },
            "",
            bg,
            bg,
        ));
    }
    let phase = if modal {
        power.phase
    } else {
        match power.phase {
            PowerPhase::Confirming(_) => PowerPhase::Idle,
            other => other,
        }
    };
    match phase {
        PowerPhase::Confirming(action) => {
            // Modal confirmation replaces the power buttons;
            // background nodes above are disabled/non-focusable.
            // Cancel precedes confirm in focus order (as it
            // does visually), so stepping from nowhere lands
            // on the safe choice, never on confirm.
            let detail = power.warning_at(now_unix).unwrap_or_else(|| {
                if secure {
                    format!(
                        "greetd mode: confirming asks logind to {}",
                        action.label().to_lowercase()
                    )
                } else {
                    "Preview only: confirming records a plan and executes nothing".into()
                }
            });
            nodes.push(node(
                "power:cancel".into(),
                AccessRole::Button,
                "Cancel",
                "",
                "",
                true,
                true,
            ));
            nodes.push(node(
                "power:confirm".into(),
                AccessRole::Button,
                action.confirm_label(),
                "confirmation required",
                &detail,
                true,
                true,
            ));
        }
        PowerPhase::PlannedNotExecuted(action) => {
            nodes.push(node(
                "status:power-plan".into(),
                AccessRole::Status,
                action.label(),
                "planned, not executed",
                if secure {
                    "greetd mode: execution is the binary's logind call, not the model"
                } else {
                    "Preview only: no power action was executed"
                },
                true,
                false,
            ));
            nodes.push(node(
                "power:ok".into(),
                AccessRole::Button,
                "OK",
                "",
                "Dismiss the planned-power dialog",
                true,
                true,
            ));
        }
        PowerPhase::Idle if signed_in => {
            nodes.push(node(
                "signout".into(),
                AccessRole::Button,
                "Back to greeter",
                "",
                "Preview only: does not log you in",
                true,
                true,
            ));
        }
        PowerPhase::Idle => {
            for (id, label) in [
                ("power:sleep", "Sleep"),
                ("power:restart", "Restart"),
                ("power:shut-down", "Shut down"),
            ] {
                nodes.push(node(
                    id.into(),
                    AccessRole::Button,
                    label,
                    "opens confirmation",
                    "",
                    bg,
                    bg,
                ));
            }
        }
    }
    nodes
}

/// Where keyboard focus should land when the greeter appears
/// or its state changes under the user: the power dialog's
/// cancel button while confirming (the safe choice), else the
/// credential field, else the first focusable node.
pub fn initial_focus(nodes: &[AccessNode]) -> Option<String> {
    let nodes = &nodes[..nodes.len().min(MAX_FOCUS_NODES)];
    // A live power confirmation whose cancel node fell past
    // the scan cap must never default focus to confirm (or
    // anywhere): refuse rather than guess.
    let has_confirm = nodes.iter().any(|n| n.id == "power:confirm" && n.focusable);
    if has_confirm {
        // Modal dialog up: only a usable cancel may take
        // initial focus (login7). A focusable-but-disabled
        // or wrong-role cancel must not let the fallback
        // scan land on power:confirm (Enter = shutdown).
        return match nodes.iter().find(|n| n.id == "power:cancel") {
            Some(first) if first.focusable && first.enabled && first.role == AccessRole::Button => {
                Some("power:cancel".to_string())
            }
            _ => None,
        };
    }
    // A planned-power / signed-in modal marker means the
    // background is not a valid initial target either.
    for wanted in ["power:ok", "signout"] {
        if let Some(first) = nodes.iter().find(|n| n.id == wanted) {
            return if first.focusable && first.enabled && first.role == AccessRole::Button {
                Some(wanted.to_string())
            } else {
                None
            };
        }
    }
    for wanted in ["power:cancel", "credential"] {
        // Bind to first occurrence, expected role and
        // enabled state (login5): a later duplicate or a
        // disabled cancel node must not claim initial focus.
        if let Some(first) = nodes.iter().find(|n| n.id == wanted) {
            let role_ok = match wanted {
                "power:cancel" => first.role == AccessRole::Button,
                _ => first.role == AccessRole::TextField,
            };
            if first.focusable && role_ok && (wanted != "power:cancel" || first.enabled) {
                return Some(wanted.to_string());
            }
        }
    }
    // Empty/duplicate ids are never a focus target, matching
    // next_focus.
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    nodes
        .iter()
        .filter(|n| n.focusable && !n.id.is_empty() && n.id != "power:confirm")
        .find(|n| seen.insert(n.id.as_str()))
        .map(|n| n.id.clone())
}

/// Next focusable node id after `current`, wrapping at both
/// ends. An unknown or non-focusable `current` starts from the
/// first (or last, moving backwards) focusable node. `None`
/// when nothing is focusable. The scan is capped and
/// duplicate detection is a hash set, so a hostile node list
/// cannot make focus movement quadratic or unbounded.
pub fn next_focus(nodes: &[AccessNode], current: Option<&str>, forward: bool) -> Option<String> {
    // Duplicate ids collapse to their first occurrence and
    // empty ids are never a target (proof15, mirroring
    // crabby-lock): stepping from "a" must reach the next
    // distinct node, not land on the second "a" and trap
    // keyboard focus.
    let mut seen: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(nodes.len().min(MAX_FOCUS_NODES));
    let mut focusable: Vec<&AccessNode> = nodes
        .iter()
        .take(MAX_FOCUS_NODES)
        .filter(|n| n.focusable && !n.id.is_empty())
        .filter(|n| seen.insert(n.id.as_str()))
        .collect();
    // Modal containment: while a dialog marker is focusable,
    // focus cycles only within that dialog, even if a
    // forged/stale list also marks background nodes
    // focusable behind it.
    if focusable.iter().any(|n| n.id == "power:confirm") {
        focusable.retain(|n| matches!(n.id.as_str(), "power:cancel" | "power:confirm"));
    } else if focusable.iter().any(|n| n.id == "power:ok") {
        focusable.retain(|n| n.id == "power:ok");
    } else if focusable.iter().any(|n| n.id == "signout") {
        focusable.retain(|n| n.id == "signout");
    }
    if focusable.is_empty() {
        return None;
    }
    let pos = current.and_then(|id| focusable.iter().position(|n| n.id == id));
    // Stepping from nowhere must never land on power:confirm
    // (Enter = shutdown): prefer the modal's safe button.
    let safe_start = ["power:cancel", "power:ok", "signout"]
        .iter()
        .find_map(|wanted| focusable.iter().position(|n| n.id == *wanted))
        .or_else(|| focusable.iter().position(|n| n.id != "power:confirm"));
    let idx = match (pos, forward) {
        (Some(i), true) => (i + 1) % focusable.len(),
        (Some(0), false) => focusable.len() - 1,
        (Some(i), false) => i - 1,
        (None, true) => safe_start.unwrap_or(0),
        (None, false) => {
            if focusable.iter().any(|n| n.id == "power:confirm") {
                safe_start.unwrap_or(focusable.len() - 1)
            } else {
                focusable.len() - 1
            }
        }
    };
    Some(focusable[idx].id.clone())
}

// ---------- validation diagnostics ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

impl DiagnosticSeverity {
    pub fn label(self) -> &'static str {
        match self {
            DiagnosticSeverity::Error => "error",
            DiagnosticSeverity::Warning => "warning",
            DiagnosticSeverity::Info => "info",
        }
    }
}

/// One validation finding. `code` is stable for tests/agents;
/// `message` is human text and contains no usernames, uids,
/// shells or session exec lines.
#[derive(Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: DiagnosticSeverity,
    pub code: &'static str,
    pub message: String,
}

/// Debug re-redacts the message (public field, hand-built
/// diagnostics included); severity/code are static shapes.
impl std::fmt::Debug for Diagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Diagnostic")
            .field("severity", &self.severity)
            .field("code", &self.code)
            .field("message", &sanitize_redacted(&self.message, 256))
            .finish()
    }
}

fn diag(severity: DiagnosticSeverity, code: &'static str, message: String) -> Diagnostic {
    Diagnostic {
        severity,
        code,
        message,
    }
}

/// Validate greeter state the way a shell health check would:
/// selection bounds, duplicate readout entries, sample-data
/// use, unsanitised labels, lockout and pending power
/// confirmation. Read-only; never mutates the controller.
/// Scans cover the readout well past the tree caps but
/// short-circuit at a hard cap (`diagnostics-truncated`)
/// rather than walking a hostile unbounded readout.
pub fn diagnose(
    controller: &GreeterController,
    locale: &LocalePicker,
    power: &PowerMenu,
    now_unix: i64,
) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    if controller.users.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-users",
            "No login users are available to select".into(),
        ));
    } else if controller.selected_user >= controller.users.len() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "selected-user-out-of-range",
            "Selected user index is out of range".into(),
        ));
    }
    if controller.sessions.is_empty() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "no-sessions",
            "No desktop sessions are available to select".into(),
        ));
    } else if controller.selected_session >= controller.sessions.len() {
        out.push(diag(
            DiagnosticSeverity::Error,
            "selected-session-out-of-range",
            "Selected session index is out of range".into(),
        ));
    }
    // Duplicate/label scans run over the whole plausible
    // readout (proof19/proof21: stopping at the tree cap
    // diagnosed faults past it as clean) but stop at the
    // hard diagnose caps.
    let users = &controller.users[..controller.users.len().min(MAX_DIAGNOSE_USERS)];
    let sessions = &controller.sessions[..controller.sessions.len().min(MAX_DIAGNOSE_SESSIONS)];
    if controller.users.len() > MAX_DIAGNOSE_USERS
        || controller.sessions.len() > MAX_DIAGNOSE_SESSIONS
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "diagnostics-truncated",
            "Readout exceeds the diagnostics scan cap; checks past the cap were skipped".into(),
        ));
    }
    let mut seen_users: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut seen_uids: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for user in users {
        if user.username.len() <= 256 && !seen_users.insert(user.username.as_str()) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-username",
                "User readout contains a duplicate username".into(),
            ));
            break;
        }
    }
    for user in users {
        if !seen_uids.insert(user.uid) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-uid",
                "User readout contains two accounts with the same uid".into(),
            ));
            break;
        }
    }
    if users.iter().any(|u| !valid_identity(&u.username)) {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "invalid-username",
            "User readout contains an empty or control/format-character username".into(),
        ));
    }
    let mut seen_sessions: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for session in sessions {
        if session.id.len() <= 256 && !seen_sessions.insert(session.id.as_str()) {
            out.push(diag(
                DiagnosticSeverity::Warning,
                "duplicate-session-id",
                "Session readout contains a duplicate session id".into(),
            ));
            break;
        }
    }
    if sessions.iter().any(|s| !valid_identity(&s.id)) {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "invalid-session-id",
            "Session readout contains an empty or control/format-character session id".into(),
        ));
    }
    if users.iter().any(|u| u.sample) {
        out.push(diag(
            DiagnosticSeverity::Info,
            "sample-users",
            "Sample users are in use, not a real account readout".into(),
        ));
    }
    if sessions.iter().any(|s| s.is_sample()) {
        out.push(diag(
            DiagnosticSeverity::Info,
            "sample-sessions",
            "Sample sessions are in use, not discovered desktop files".into(),
        ));
    }
    if controller.users.len() > MAX_TREE_USERS {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "too-many-users",
            "User readout exceeds the greeter tree cap".into(),
        ));
    }
    if controller.sessions.len() > MAX_TREE_SESSIONS {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "too-many-sessions",
            "Session readout exceeds the greeter tree cap".into(),
        ));
    }
    if users
        .iter()
        .any(|u| !is_clean_label(&u.display_name, MAX_LABEL_CHARS))
        || sessions
            .iter()
            .any(|s| !is_clean_label(&s.name, MAX_LABEL_CHARS))
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "unsanitised-label",
            "A user or session label needed sanitising before display".into(),
        ));
    }
    // Post-sanitisation label identity: two distinct raw
    // labels that sanitise to the same announced text (or to
    // nothing) are indistinguishable on the greeter and to a
    // screen reader, however clean each raw string looked.
    let mut seen_labels: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut empty_label = false;
    let mut duplicate_label = false;
    for user in users {
        let label = sanitize_redacted(&user.display_name, MAX_LABEL_CHARS);
        if label.is_empty() {
            empty_label = true;
        } else if !seen_labels.insert(label) {
            duplicate_label = true;
        }
        if empty_label && duplicate_label {
            break;
        }
    }
    if empty_label {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "empty-display-label",
            "A user display name is empty after sanitising".into(),
        ));
    }
    if duplicate_label {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "duplicate-display-label",
            "Two user display names are identical after sanitising".into(),
        ));
    }
    let mut seen_labels: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut empty_label = false;
    let mut duplicate_label = false;
    for session in sessions {
        let label = sanitize_redacted(&session.name, MAX_LABEL_CHARS);
        if label.is_empty() {
            empty_label = true;
        } else if !seen_labels.insert(label) {
            duplicate_label = true;
        }
        if empty_label && duplicate_label {
            break;
        }
    }
    if empty_label {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "empty-session-label",
            "A session name is empty after sanitising".into(),
        ));
    }
    if duplicate_label {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "duplicate-session-label",
            "Two session names are identical after sanitising".into(),
        ));
    }
    if locale.locale >= crate::model::LOCALES.len()
        || locale.keyboard >= crate::model::KEYBOARDS.len()
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "locale-index-out-of-range",
            // Matches LocalePicker: a forged index falls back
            // to the default (and cycles from there), it is
            // never clamped onto an unrelated real locale.
            "Locale/keyboard index is out of range and falls back to the default".into(),
        ));
    }
    // The selected target itself would refuse sign-in:
    // that is an error, not a warning, so is_healthy cannot
    // be true for a greeter that refuses every sign-in.
    // (Lockout/family are transient and reported below.)
    if let Some(reason) = controller.signin_blocked_reason(now_unix) {
        if !reason.starts_with("locked out")
            && !reason.starts_with("family limits")
            // Normal/transient states are not unhealthy
            // (login7): signed-in demo, and a stale/desynced
            // entry the user fixes by retyping.
            && reason != "already signed in (demo)"
            && !reason.starts_with("credential")
            && controller.current_user().is_some()
            && controller.current_session().is_some()
        {
            out.push(diag(
                DiagnosticSeverity::Error,
                "selected-target-blocked",
                format!("Selected user/session cannot sign in: {reason}"),
            ));
        }
    }
    match controller.feedback(now_unix) {
        EntryFeedback::LockedOut { remaining_secs } => out.push(diag(
            DiagnosticSeverity::Warning,
            "lockout-active",
            format!("Selected user is locked out for {remaining_secs} more seconds"),
        )),
        EntryFeedback::WrongEntry { failures, .. } => out.push(diag(
            DiagnosticSeverity::Info,
            "recent-failures",
            format!("Selected user has {failures} consecutive failed attempt(s)"),
        )),
        EntryFeedback::Ready => {}
    }
    // A credential sitting in the field behind a modal
    // dialog (or after demo sign-in) is residue the binary
    // wipes on those transitions; flag a state that has it.
    if controller.entry_present()
        && (controller.phase == GreeterPhase::SignedInDemo
            || matches!(
                power.phase,
                PowerPhase::Confirming(_) | PowerPhase::PlannedNotExecuted(_)
            ))
    {
        out.push(diag(
            DiagnosticSeverity::Warning,
            "entry-present-while-modal",
            "A credential entry is present behind a modal dialog".into(),
        ));
    }
    if power.confirmation_pending(now_unix) {
        out.push(diag(
            DiagnosticSeverity::Info,
            "power-confirmation-pending",
            if controller.secure_entry_enabled() {
                "A power action is awaiting confirmation (greetd mode: confirming asks logind)"
                    .into()
            } else {
                "A power action is awaiting confirmation (plan only, never executed)".into()
            },
        ));
    }
    out
}

/// True when no error-severity diagnostic is present.
pub fn is_healthy(diagnostics: &[Diagnostic]) -> bool {
    !diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error)
}

#[cfg(test)]
mod tests {

    #[test]
    fn proof8_spoof_blocks_not_clean_labels() {
        for c in ['\u{180b}', '\u{fff9}', '\u{1bca0}', '\u{1d173}', '\u{206a}'] {
            assert!(!is_clean_label(&format!("a{c}b"), 80), "{c:?}");
        }
    }
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    fn controller() -> GreeterController {
        GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into())
    }

    #[test]
    fn sanitize_strips_hostile_label_characters() {
        assert_eq!(
            sanitize_display_text("  Roshan\tKumar\n", 80),
            "Roshan Kumar"
        );
        assert_eq!(
            sanitize_display_text("a\u{202E}b\u{200B}c\u{1B}[31m", 80),
            "abc[31m"
        );
        assert_eq!(sanitize_display_text("\u{FEFF}\u{2066}x\u{2069}", 80), "x");
        let long = "x".repeat(200);
        let capped = sanitize_display_text(&long, 10);
        assert_eq!(capped.chars().count(), 10);
        assert!(capped.ends_with('…'));
        assert_eq!(sanitize_display_text("anything", 0), "");
        assert!(is_clean_label("Crabby Shell", 80));
        assert!(!is_clean_label("a\u{202E}b", 80));
        assert!(!is_clean_label("two  spaces", 80));
    }

    #[test]
    fn sanitize_scan_is_bounded_and_format_chars_stripped() {
        // Invisible format characters beyond the classic bidi
        // set must not survive into a label.
        assert_eq!(
            sanitize_display_text("a\u{2060}b\u{00ad}c\u{180e}d\u{fe0f}e\u{e0041}f", 80),
            "abcdef"
        );
        // Scanning stops at a fixed bound: a hostile prefix of
        // stripped characters cannot make the sanitiser walk
        // an unbounded string looking for real text.
        let hostile = format!("{}x", "\u{202e}".repeat(100_000));
        assert_eq!(sanitize_display_text(&hostile, 80), "");
        let hostile = format!("{}x", " ".repeat(100_000));
        assert_eq!(sanitize_display_text(&hostile, 80), "");
    }

    #[test]
    fn tree_and_diagnostics_bound_hostile_readout_size() {
        let users: Vec<crate::model::LoginUser> = (0..5000)
            .map(|i| {
                crate::model::LoginUser::new(
                    format!("user{i}"),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let sessions: Vec<crate::model::DesktopSession> = (0..5000)
            .map(|i| {
                crate::model::DesktopSession::sample(
                    &format!("s{i}"),
                    &format!("Session {i}"),
                    crate::model::SessionKind::Wayland,
                )
            })
            .collect();
        let c = GreeterController::new(users, sessions, "s".into(), "s".into());
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert!(tree.len() < 800, "tree bounded: {}", tree.len());
    }

    #[test]
    fn tree_order_focus_and_credential_privacy() {
        let mut c = controller();
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert_eq!(nodes[0].id, "status:greeter");
        assert!(!nodes[0].focusable);
        let credential = nodes.iter().find(|n| n.id == "credential").unwrap();
        assert_eq!(credential.value, "entered");
        // Exact entry length never appears in the tree.
        assert!(!format!("{nodes:?}").contains("6 characters"));
        assert_eq!(initial_focus(&nodes).as_deref(), Some("credential"));
        // Focus walks focusable nodes only and wraps.
        let first = next_focus(&nodes, None, true).unwrap();
        assert_eq!(first, "user:0");
        let last = next_focus(&nodes, Some(&first), false).unwrap();
        assert_eq!(last, "power:shut-down");
        assert_eq!(next_focus(&nodes, Some(&last), true).unwrap(), first);
        assert_eq!(next_focus(&[], None, true), None);
        // Sign-in enabled only with a submittable entry.
        let sign_in = nodes.iter().find(|n| n.id == "sign-in").unwrap();
        assert!(sign_in.enabled);
        c.entry.clear();
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert!(!nodes.iter().find(|n| n.id == "sign-in").unwrap().enabled);
    }

    #[test]
    fn power_confirmation_is_modal_in_tree() {
        let c = controller();
        let mut power = PowerMenu::default();
        power.other_sessions = 2;
        power.request_at(PowerAction::ShutDown, 1_000);
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &power,
            1_000,
        );
        assert!(nodes.iter().any(|n| n.id == "power:confirm"));
        assert!(!nodes.iter().any(|n| n.id == "power:sleep"));
        let confirm = nodes.iter().find(|n| n.id == "power:confirm").unwrap();
        assert!(confirm.detail.contains("2 other"));
        // Safe default focus is Cancel, not the destructive button.
        assert_eq!(initial_focus(&nodes).as_deref(), Some("power:cancel"));
        assert!(confirm.announcement().contains("Shut down now"));
    }

    #[test]
    fn diagnostics_flag_broken_and_sample_state() {
        let mut c = controller();
        let diags = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 1_000);
        assert!(is_healthy(&diags));
        assert!(diags.iter().any(|d| d.code == "sample-users"));
        c.selected_user = 99;
        c.users.push(c.users[0].clone());
        let diags = diagnose(
            &c,
            &LocalePicker {
                locale: 99,
                keyboard: 0,
            },
            &PowerMenu::default(),
            1_000,
        );
        assert!(!is_healthy(&diags));
        for code in [
            "selected-user-out-of-range",
            "duplicate-username",
            "duplicate-uid",
            "locale-index-out-of-range",
        ] {
            assert!(diags.iter().any(|d| d.code == code), "missing {code}");
        }
        let empty = GreeterController::new(vec![], vec![], "s".into(), "s".into());
        let diags = diagnose(
            &empty,
            &LocalePicker::default(),
            &PowerMenu::default(),
            1_000,
        );
        assert!(diags.iter().any(|d| d.code == "no-users"));
        assert!(diags.iter().any(|d| d.code == "no-sessions"));
        // Diagnostics never carry account identifiers.
        assert!(!format!("{diags:?}").contains("roshan"));
    }
}

#[cfg(test)]
mod proof57_tests {
    use super::*;
    #[test]
    fn proof57_sanitize_invisible_operators() {
        assert_eq!(
            sanitize_display_text("a\u{2061}b\u{2064}c\u{2800}d\u{fff9}e\u{206a}f", 80),
            "abcdef"
        );
        assert!(!is_clean_label("a\u{2800}b", 80));
    }
    #[test]
    fn proof93_sanitize_extended_format_set() {
        assert_eq!(
            sanitize_display_text("a\u{180b}b\u{1bca0}c\u{1d173}d\u{e0000}e", 80),
            "abcde"
        );
        assert!(!is_clean_label("a\u{180c}b", 80));
    }
}

#[cfg(test)]
mod proof6_tests {
    use super::*;
    #[test]
    fn proof6_invisible_operators_are_stripped() {
        assert_eq!(
            sanitize_display_text("Ros\u{2061}han\u{206a}\u{2064}", 64),
            "Roshan"
        );
        assert!(!is_clean_label("Ros\u{2061}han", 64));
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;
    fn node(id: &str) -> AccessNode {
        AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        }
    }
    #[test]
    fn proof15_next_focus_skips_duplicate_and_empty_ids() {
        // Duplicate ids are one focus target: forward from
        // "a" must reach "b", not land on "a" again and trap
        // keyboard focus. Empty ids are never a target.
        let dup = [node("a"), node("a"), node("b")];
        assert_eq!(next_focus(&dup, Some("a"), true).as_deref(), Some("b"));
        let empty_mid = [node("a"), node(""), node("b")];
        assert_eq!(
            next_focus(&empty_mid, Some("a"), true).as_deref(),
            Some("b")
        );
        let empty_first = [node(""), node("b")];
        assert_eq!(next_focus(&empty_first, None, true).as_deref(), Some("b"));
        let empty_back = [node("b"), node(""), node("a")];
        assert_eq!(
            next_focus(&empty_back, Some("a"), false).as_deref(),
            Some("b")
        );
    }
}

#[cfg(test)]
mod proof19_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};

    #[test]
    fn proof19_diagnose_duplicate_beyond_tree_cap_is_reported() {
        // Duplicate checks stopped at the tree cap, so a
        // duplicate username past it diagnosed clean.
        let mut users: Vec<LoginUser> = (0..600)
            .map(|i| {
                LoginUser::new(
                    format!("user{i}"),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        users.push(LoginUser::new(
            "user0",
            "User Zero Again",
            9999,
            "/bin/bash",
            "",
            false,
        ));
        let controller =
            GreeterController::new(users, sample_sessions(), "test".into(), "test".into());
        let diags = diagnose(
            &controller,
            &LocalePicker::default(),
            &PowerMenu::default(),
            0,
        );
        assert!(
            diags.iter().any(|d| d.code == "duplicate-username"),
            "duplicate past cap not reported: {diags:?}"
        );
    }
}

#[cfg(test)]
mod proof20_tests {
    use super::*;
    use crate::model::{
        sample_sessions, sample_users, AccessibilitySettings, LocalePicker, PowerAction, PowerMenu,
    };
    #[test]
    fn proof20_expired_power_confirmation_not_modal_in_tree() {
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::ShutDown, 0);
        let controller =
            GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into());
        let nodes = accessibility_tree(
            &controller,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &power,
            1_000,
        );
        assert!(
            !nodes.iter().any(|n| n.id == "power:confirm"),
            "expired confirmation still modal"
        );
        assert!(nodes.iter().any(|n| n.id == "power:shut-down"));
    }
}

#[cfg(test)]
mod proof21_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};
    #[test]
    fn proof21_diagnose_unsanitised_label_past_tree_cap_flagged() {
        let mut users: Vec<LoginUser> = (0..600)
            .map(|i| {
                LoginUser::new(
                    format!("u{i}"),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        users[599].display_name = "Evil\u{202e}Name".into();
        let c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        let diags = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 1_000);
        assert!(
            diags
                .iter()
                .any(|d| d.code == "unsanitised-label" || d.code == "too-many-users"),
            "hostile label past the 512 cap diagnosed clean: {diags:?}"
        );
    }
}

#[cfg(test)]
mod proof22_tests {
    use super::*;
    #[test]
    fn proof22_tag_and_format_holes_are_not_clean_labels() {
        for c in ['\u{e0000}', '\u{2065}', '\u{fff0}', '\u{e0080}'] {
            let label = format!("a{c}b");
            assert!(!is_clean_label(&label, 80), "U+{:04X} clean", c as u32);
            assert_eq!(sanitize_display_text(&label, 80), "ab");
        }
    }
}

#[cfg(test)]
mod proof23_tests {
    use super::*;
    #[test]
    fn proof23_sanitise_truncation_through_space_is_marked() {
        assert_eq!(sanitize_display_text("ab c", 2), "a\u{2026}");
    }
}

#[cfg(test)]
mod login3_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, DesktopSession, LoginUser, PowerAction};

    fn controller() -> GreeterController {
        GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into())
    }

    #[test]
    fn sanitiser_strips_remaining_cf_and_marks_scan_truncation() {
        for c in [
            '\u{600}',
            '\u{605}',
            '\u{6dd}',
            '\u{70f}',
            '\u{890}',
            '\u{891}',
            '\u{8e2}',
            '\u{110bd}',
            '\u{110cd}',
            '\u{e0080}',
            '\u{e0fff}',
        ] {
            assert_eq!(
                sanitize_display_text(&format!("a{c}b"), 80),
                "ab",
                "U+{:04X} survived sanitising",
                c as u32
            );
            assert!(!is_clean_label(&format!("a{c}b"), 80));
        }
        // Scan-cap truncation of recovered text is marked.
        let long = format!("abc{}", " ".repeat(100_000));
        assert_eq!(sanitize_display_text(&long, 80), "abc\u{2026}");
        let long = format!("abc{}", "\u{202e}".repeat(100_000));
        assert_eq!(sanitize_display_text(&long, 80), "abc\u{2026}");
        // Nothing recovered: still empty, no bare ellipsis.
        assert_eq!(sanitize_display_text(&" ".repeat(100_000), 80), "");
        // is_clean_label is a bounded scan.
        assert!(!is_clean_label(&"x".repeat(1_000_000), 80));
        assert!(is_clean_label("Crabby Shell", 80));
    }

    #[test]
    fn modal_confirmation_disables_background_nodes() {
        let c = controller();
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::ShutDown, 1_000);
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &power,
            1_000,
        );
        for n in &nodes {
            if n.id.starts_with("power:") {
                assert!(n.enabled && n.focusable, "{} not live", n.id);
            } else {
                assert!(!n.enabled && !n.focusable, "background {} live", n.id);
            }
        }
        assert_eq!(initial_focus(&nodes).as_deref(), Some("power:cancel"));
        // Expired / deadline-less confirmations are not modal.
        for power in [
            {
                let mut p = PowerMenu::default();
                p.request_at(PowerAction::ShutDown, 0);
                p
            },
            {
                let mut p = PowerMenu::default();
                p.request(PowerAction::ShutDown);
                p
            },
        ] {
            let nodes = accessibility_tree(
                &c,
                &LocalePicker::default(),
                &AccessibilitySettings::default(),
                &power,
                1_000,
            );
            assert!(!nodes.iter().any(|n| n.id == "power:confirm"));
            assert!(
                nodes
                    .iter()
                    .find(|n| n.id == "credential")
                    .unwrap()
                    .focusable
            );
        }
    }

    #[test]
    fn selected_beyond_cap_included_with_truncation_node() {
        let users: Vec<LoginUser> = (0..600)
            .map(|i| {
                LoginUser::new(
                    format!("user{i}"),
                    format!("User {i}"),
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let sessions: Vec<DesktopSession> = (0..200)
            .map(|i| {
                DesktopSession::sample(
                    &format!("s{i}"),
                    &format!("Session {i}"),
                    crate::model::SessionKind::Wayland,
                )
            })
            .collect();
        let mut c = GreeterController::new(users, sessions, "s".into(), "s".into());
        c.selected_user = 599;
        c.selected_session = 199;
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        let sel_user = nodes.iter().find(|n| n.id == "user:599").unwrap();
        assert_eq!(sel_user.value, "selected");
        assert_eq!(sel_user.label, "User 599");
        let sel_session = nodes.iter().find(|n| n.id == "session:199").unwrap();
        assert_eq!(sel_session.value, "selected");
        assert!(nodes.iter().any(|n| n.id == "users:truncated"));
        assert!(nodes.iter().any(|n| n.id == "sessions:truncated"));
        assert!(nodes.len() < 800, "tree bounded: {}", nodes.len());
    }

    #[test]
    fn diagnose_post_sanitisation_labels_and_hard_cap() {
        let users = vec![
            LoginUser::new("a", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("b", "Alice\u{202e}", 1001, "/bin/bash", "", false),
            LoginUser::new("c", "\u{200b} \u{202e}", 1002, "/bin/bash", "", false),
            LoginUser::new("d\u{200b}", "Dave", 1003, "/bin/bash", "", false),
        ];
        let sessions = vec![
            DesktopSession::sample("s1", "GNOME", crate::model::SessionKind::Wayland),
            DesktopSession::sample("s2", "GNOME\u{2060}", crate::model::SessionKind::Wayland),
            DesktopSession::sample("s3", "", crate::model::SessionKind::Wayland),
        ];
        let c = GreeterController::new(users, sessions, "s".into(), "s".into());
        let diags = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 0);
        for code in [
            "duplicate-display-label",
            "empty-display-label",
            "duplicate-session-label",
            "empty-session-label",
            "invalid-username",
        ] {
            assert!(
                diags.iter().any(|d| d.code == code),
                "missing {code}: {diags:?}"
            );
        }
        // Past the hard cap the scan short-circuits and says so.
        let users: Vec<LoginUser> = (0..(MAX_DIAGNOSE_USERS + 100))
            .map(|i| {
                LoginUser::new(
                    format!("u{i}"),
                    format!("User {i}"),
                    i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        let c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        let diags = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 0);
        assert!(diags.iter().any(|d| d.code == "diagnostics-truncated"));
        assert!(diags.iter().any(|d| d.code == "too-many-users"));
    }

    #[test]
    fn announcement_sanitises_forged_node_and_preview_labelling() {
        let forged = AccessNode {
            id: "x".into(),
            role: AccessRole::Button,
            label: "Evil\u{202e}\u{1b}[31m".into(),
            value: "a\u{200b}b".into(),
            detail: "line1\nline2".into(),
            enabled: true,
            focusable: true,
        };
        let ann = forged.announcement();
        assert!(!ann.contains('\u{202e}') && !ann.contains('\u{1b}') && !ann.contains('\n'));
        // Preview vs greetd sign-in labelling.
        let mut c = controller();
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            0,
        );
        assert!(nodes
            .iter()
            .find(|n| n.id == "sign-in")
            .unwrap()
            .detail
            .contains("Preview only"));
        c.enable_secure_entry();
        let nodes = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            0,
        );
        let detail = &nodes.iter().find(|n| n.id == "sign-in").unwrap().detail;
        assert!(detail.contains("greetd"), "{detail}");
        assert!(!detail.contains("Preview only"));
    }

    #[test]
    fn locale_diagnose_wording_matches_fallback() {
        let c = controller();
        let diags = diagnose(
            &c,
            &LocalePicker {
                locale: 99,
                keyboard: 0,
            },
            &PowerMenu::default(),
            0,
        );
        let d = diags
            .iter()
            .find(|d| d.code == "locale-index-out-of-range")
            .unwrap();
        assert!(
            d.message.contains("falls back to the default"),
            "{}",
            d.message
        );
        assert!(!d.message.contains("clamped"));
    }

    #[test]
    fn login4_sanitiser_strips_format_spoof() {
        for c in ['\u{fdd0}', '\u{fffe}', '\u{13441}'] {
            let s = format!("a{c}b");
            assert_eq!(sanitize_display_text(&s, 32), "ab");
            assert!(!is_clean_label(&s, 32));
        }
    }
}

#[cfg(test)]
mod login5_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, SessionKind};

    #[test]
    fn login5_duplicate_long_labels_keep_suffix() {
        let name = "A".repeat(80);
        let users = vec![
            LoginUser::new("alice", name.clone(), 1000, "/bin/bash", "", false),
            LoginUser::new("bob", name, 1001, "/bin/bash", "", false),
        ];
        let controller = GreeterController::new(users, vec![], "s".into(), "s".into());
        let nodes = accessibility_tree(
            &controller,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            0,
        );
        let labels: Vec<&str> = nodes
            .iter()
            .filter(|n| n.id.starts_with("user:"))
            .map(|n| n.label.as_str())
            .collect();
        assert_eq!(labels.len(), 2);
        assert_ne!(labels[0], labels[1], "{labels:?}");
        assert!(labels[0].ends_with("(1)") && labels[1].ends_with("(2)"));
    }

    #[test]
    fn login5_selected_beyond_cap_duplicate_suffixed() {
        let mut users: Vec<LoginUser> = (0..600)
            .map(|i| {
                LoginUser::new(
                    format!("user{i}"),
                    if i == 0 || i == 599 {
                        "Same".into()
                    } else {
                        format!("User {i}")
                    },
                    1000 + i as u32,
                    "/bin/bash",
                    "",
                    false,
                )
            })
            .collect();
        users[599].display_name = "Same".into();
        let mut controller = GreeterController::new(
            users,
            vec![DesktopSession::sample("s", "S", SessionKind::Wayland)],
            "s".into(),
            "s".into(),
        );
        controller.selected_user = 599;
        let nodes = accessibility_tree(
            &controller,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            0,
        );
        let same: Vec<&str> = nodes
            .iter()
            .filter(|n| n.label.starts_with("Same"))
            .map(|n| n.label.as_str())
            .collect();
        assert_eq!(same.len(), 2, "{same:?}");
        assert_ne!(same[0], same[1]);
    }
}

#[cfg(test)]
mod login6_tests {
    use super::*;
    use crate::model::{sample_sessions, LoginUser};
    #[test]
    fn login6_tree_announcement_no_username() {
        let users = vec![
            LoginUser::new("alice2", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("alice3", "Alice", 1001, "/bin/bash", "", false),
        ];
        let mut c = GreeterController::new(users, sample_sessions(), "s".into(), "s".into());
        c.select_user(0);
        assert!(
            c.announcement.contains("alice2"),
            "local announcement disambiguates"
        );
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(
            !format!("{tree:?}").contains("alice2"),
            "agent tree leaked username"
        );
    }
}

#[cfg(test)]
mod login7_tests {
    use super::*;
    use crate::model::{sample_sessions, DesktopSession, LoginUser, SessionKind};
    #[test]
    fn login7_tree_announcement_crafted_names() {
        let users = vec![
            LoginUser::new("alice2", "Alice (x). y", 1000, "/bin/bash", "", false),
            LoginUser::new("alice3", "Alice (x). y", 1001, "/bin/bash", "", false),
        ];
        let sessions = vec![
            DesktopSession::sample("gnome-secret-id", "GNOME", SessionKind::Wayland),
            DesktopSession::sample("gnome-other-id", "GNOME", SessionKind::Wayland),
        ];
        let mut c = GreeterController::new(users, sessions, "s".into(), "s".into());
        c.select_user(0);
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(
            !format!("{tree:?}").contains("alice2"),
            "crafted display name leaked username"
        );
        c.select_session(0);
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(
            !format!("{tree:?}").contains("gnome-secret-id"),
            "session announcement leaked session id"
        );
    }
    #[test]
    fn login7_initial_focus_never_power_confirm() {
        let mk = |id: &str, enabled: bool| AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled,
            focusable: true,
        };
        assert_eq!(
            initial_focus(&[mk("power:confirm", true), mk("power:cancel", false)]),
            None
        );
        assert_eq!(
            initial_focus(&[mk("power:confirm", true), mk("power:cancel", true)]),
            Some("power:cancel".to_string())
        );
    }
    #[test]
    fn login7_signed_in_demo_is_healthy() {
        let mut c = GreeterController::new(
            crate::model::sample_users(),
            sample_sessions(),
            "s".into(),
            "s".into(),
        );
        c.phase = crate::model::GreeterPhase::SignedInDemo;
        let d = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 100);
        assert!(
            !d.iter().any(|x| x.code == "selected-target-blocked"),
            "{d:?}"
        );
    }
}

#[cfg(test)]
mod login8_tests {
    use super::*;
    use crate::model::{sample_sessions, sample_users, PowerAction};

    fn controller() -> GreeterController {
        GreeterController::new(sample_users(), sample_sessions(), "s".into(), "s".into())
    }
    fn tree(c: &GreeterController, power: &PowerMenu) -> Vec<AccessNode> {
        accessibility_tree(
            c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            power,
            1_000,
        )
    }

    #[test]
    fn login8_sanitiser_caps_and_spoof_kit() {
        assert_eq!(sanitize_display_text("abc", 0), "");
        assert_eq!(sanitize_display_text("\u{E000}\u{F8FF}ab", 80), "ab");
        assert!(!is_clean_label("\u{E000}ab", 80));
        // Leading combining mark has no base; stacked marks cap at two.
        assert_eq!(sanitize_display_text("\u{0301}ab", 80), "ab");
        assert_eq!(
            sanitize_display_text("a\u{0301}\u{0302}\u{0303}\u{0304}b", 80),
            "a\u{0301}\u{0302}b"
        );
        // Line separator separates, never glues.
        assert_eq!(sanitize_display_text("a\u{2028}b", 80), "a b");
    }

    #[test]
    fn login8_announcement_empty_parts() {
        let n = AccessNode {
            id: "x".into(),
            role: AccessRole::Button,
            label: String::new(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        };
        assert_eq!(n.announcement(), "Unlabelled, button");
    }

    #[test]
    fn login8_planned_and_signed_in_are_modal_in_tree() {
        let c = controller();
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::ShutDown, 1_000);
        assert!(power.confirm_at(1_000).is_some());
        let nodes = tree(&c, &power);
        assert!(nodes.iter().any(|n| n.id == "power:ok" && n.focusable));
        assert!(nodes
            .iter()
            .filter(|n| n.id.starts_with("user:"))
            .all(|n| !n.enabled && !n.focusable));
        assert_eq!(initial_focus(&nodes).as_deref(), Some("power:ok"));

        let mut c = controller();
        c.phase = GreeterPhase::SignedInDemo;
        let nodes = tree(&c, &PowerMenu::default());
        assert!(nodes.iter().any(|n| n.id == "signout" && n.focusable));
        assert!(!nodes.iter().any(|n| n.id == "power:sleep"));
        assert!(nodes
            .iter()
            .filter(|n| n.id.starts_with("session:"))
            .all(|n| !n.enabled && !n.focusable));
        assert_eq!(initial_focus(&nodes).as_deref(), Some("signout"));
    }

    #[test]
    fn login8_focus_from_nowhere_never_confirms_power() {
        let c = controller();
        let mut power = PowerMenu::default();
        power.request_at(PowerAction::ShutDown, 1_000);
        let nodes = tree(&c, &power);
        let cancel = nodes.iter().position(|n| n.id == "power:cancel").unwrap();
        let confirm = nodes.iter().position(|n| n.id == "power:confirm").unwrap();
        assert!(cancel < confirm, "cancel must precede confirm");
        assert_eq!(
            next_focus(&nodes, None, true).as_deref(),
            Some("power:cancel")
        );
        assert_eq!(
            next_focus(&nodes, None, false).as_deref(),
            Some("power:cancel")
        );
        // Even a forged confirm-first list starts safe.
        let mk = |id: &str| AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        };
        let forged = [mk("power:confirm"), mk("power:cancel")];
        assert_eq!(
            next_focus(&forged, None, true).as_deref(),
            Some("power:cancel")
        );
        assert_eq!(
            next_focus(&forged, None, false).as_deref(),
            Some("power:cancel")
        );
    }

    #[test]
    fn login8_greetd_sign_in_ready_with_empty_entry() {
        // Real (non-sample) readout: Sign in with an empty
        // entry requests the PAM prompt, so the node is
        // ready/enabled, not "enter a credential first".
        let users = vec![crate::model::LoginUser::new(
            "alice",
            "Alice",
            1000,
            "/bin/bash",
            "",
            false,
        )];
        let sessions = vec![crate::model::DesktopSession {
            id: "gnome".into(),
            name: "GNOME".into(),
            kind: crate::model::SessionKind::Wayland,
            exec: "gnome-session".into(),
            source: "/usr/share/wayland-sessions/gnome.desktop".into(),
        }];
        let mut c = GreeterController::new(users, sessions, "s".into(), "s".into());
        c.enable_secure_entry();
        let nodes = tree(&c, &PowerMenu::default());
        let sign_in = nodes.iter().find(|n| n.id == "sign-in").unwrap();
        assert_eq!(sign_in.value, "ready");
        assert!(sign_in.enabled);
    }

    #[test]
    fn login8_diagnose_entry_behind_modal() {
        let mut c = controller();
        for ch in "secret".chars() {
            c.entry.push(ch);
        }
        c.phase = GreeterPhase::SignedInDemo;
        let d = diagnose(&c, &LocalePicker::default(), &PowerMenu::default(), 1_000);
        assert!(
            d.iter().any(|x| x.code == "entry-present-while-modal"),
            "{d:?}"
        );
    }
}

#[cfg(test)]
mod login9_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, SessionKind};

    #[test]
    fn login9_tree_announcement_fallback_identity_redacted() {
        // Empty display name: the local announcement falls
        // back to the username; the agent tree must not.
        let users = vec![LoginUser::new("alice2", "", 1000, "/bin/bash", "", false)];
        let sessions = vec![DesktopSession::sample(
            "gnome-secret-id",
            "",
            SessionKind::Wayland,
        )];
        let mut c = GreeterController::new(users, sessions, "s".into(), "s".into());
        c.select_user(0);
        assert!(c.announcement.contains("alice2"), "{}", c.announcement);
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(
            !format!("{tree:?}").contains("alice2"),
            "fallback username leaked: {tree:?}"
        );
        // Empty session name: fallback is the session id.
        c.select_session(0);
        assert!(
            c.announcement.contains("gnome-secret-id"),
            "{}",
            c.announcement
        );
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(
            !format!("{tree:?}").contains("gnome-secret-id"),
            "fallback session id leaked: {tree:?}"
        );
        // A PAM-style prompt naming the user is redacted
        // before the node cap, token-exact.
        c.announcement = "Password for alice2:".into();
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        assert!(!format!("{tree:?}").contains("alice2"), "{tree:?}");
        assert_eq!(
            replace_identity_token("alice2x alice2", "alice2", "selected user"),
            "alice2x selected user"
        );
    }

    #[test]
    fn login9_disambiguated_labels_do_not_collide_with_literals() {
        let users = vec![
            LoginUser::new("a", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("b", "Alice", 1001, "/bin/bash", "", false),
            LoginUser::new("c", "Alice (1)", 1002, "/bin/bash", "", false),
            LoginUser::new("d", "", 1003, "/bin/bash", "", false),
            LoginUser::new("e", "User 4", 1004, "/bin/bash", "", false),
        ];
        let c = GreeterController::new(users, vec![], "s".into(), "s".into());
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        let labels: Vec<&str> = tree
            .iter()
            .filter(|n| n.id.starts_with("user:"))
            .map(|n| n.label.as_str())
            .collect();
        let unique: std::collections::HashSet<&str> = labels.iter().copied().collect();
        assert_eq!(labels.len(), unique.len(), "duplicate labels: {labels:?}");
    }

    #[test]
    fn login9_next_focus_modal_containment() {
        let mk = |id: &str| AccessNode {
            id: id.into(),
            role: AccessRole::Button,
            label: id.into(),
            value: String::new(),
            detail: String::new(),
            enabled: true,
            focusable: true,
        };
        // Forged/stale list: background focusable behind a
        // live power confirmation. Focus cycles only within
        // the dialog.
        let nodes = [
            mk("user:0"),
            mk("power:cancel"),
            mk("power:confirm"),
            mk("sign-in"),
        ];
        assert_eq!(
            next_focus(&nodes, Some("power:confirm"), true).as_deref(),
            Some("power:cancel")
        );
        assert_eq!(
            next_focus(&nodes, Some("power:cancel"), false).as_deref(),
            Some("power:confirm")
        );
        assert_eq!(
            next_focus(&nodes, Some("user:0"), true).as_deref(),
            Some("power:cancel")
        );
        // Planned-power / signed-in modals contain focus too.
        let nodes = [mk("user:0"), mk("power:ok"), mk("sign-in")];
        assert_eq!(
            next_focus(&nodes, Some("power:ok"), true).as_deref(),
            Some("power:ok")
        );
        let nodes = [mk("user:0"), mk("signout"), mk("sign-in")];
        assert_eq!(
            next_focus(&nodes, Some("signout"), false).as_deref(),
            Some("signout")
        );
    }
}

#[cfg(test)]
mod login_residual_shell_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, PowerMenu, SessionKind};

    #[test]
    fn residual_grammar_userinfo_and_keys() {
        for (input, secret) in [
            ("myPassword=hunter2x", "hunter2x"),
            ("passwordHash=hunter2x", "hunter2x"),
            ("authToken=hunter2x", "hunter2x"),
            ("apiKey=hunter2x", "hunter2x"),
            ("clientSecret=hunter2x", "hunter2x"),
            ("sessionKey=hunter2x", "hunter2x"),
            ("accessKey=hunter2x", "hunter2x"),
            ("csrf=hunter2x", "hunter2x"),
            ("signature=hunter2x", "hunter2x"),
            ("session=abc123def456; theme=dark", "abc123def456"),
            ("PHPSESSID=abc123def456", "abc123def456"),
            ("connect.sid=abc123def456", "abc123def456"),
            ("password%253Dhunter2x", "hunter2x"),
            ("pass%2577ord=hunter2x", "hunter2x"),
            ("password&#61;hunter2x", "hunter2x"),
            ("pass&#119;ord=hunter2x", "hunter2x"),
            ("password&equals;hunter2x", "hunter2x"),
            ("pass\\u0077ord=hunter2x", "hunter2x"),
            ("password\\u003dhunter2x", "hunter2x"),
            ("p\u{430}ssword=hunter2x", "hunter2x"),
            ("p\u{e4}ssword=hunter2x", "hunter2x"),
            (
                "https\u{ff1a}\u{ff0f}\u{ff0f}alice\u{ff1a}hunter2x\u{ff20}example.com",
                "hunter2x",
            ),
            ("alice%3Ahunter2x%40example.com", "alice"),
            ("alice%40example.com", "alice"),
            ("alice\u{ff20}example.com", "alice"),
            ("alice+tag@example.com", "alice"),
            ("alice;hunter2x@example.com", "alice"),
            ("alice|hunter2x@example.com", "alice"),
            ("alice=hunter2x@example.com", "alice"),
            ("https://alice:hunter2x@x@example.com/path", "hunter2x"),
            ("//alice:hunter2x@example.com", "hunter2x"),
            ("Token abc123def456", "abc123def456"),
            ("Negotiate abc123def456", "abc123def456"),
            ("NTLM abc123def456", "abc123def456"),
            ("Bearer=hunter2x", "hunter2x"),
            (
                "Digest: username=\"alicex\", response=\"deadbeefx\"",
                "alicex",
            ),
            (
                "WWW-Authenticate: Basic realm=\"hunterrealmx\"",
                "hunterrealmx",
            ),
            ("ssh-rsa AAAAB3hunterblobx", "AAAAB3hunterblobx"),
            ("passphrase: correct horsebattery staple", "horsebattery"),
            ("password: hunter2x secondwordx", "secondwordx"),
            ("Bearer [redacted] hunter2x", "hunter2x"),
            ("Password hunter2x", "hunter2x"),
            ("password is hunter2x", "hunter2x"),
            ("pass phrase: correct horsebattery", "horsebattery"),
            ("user name = alicex", "alicex"),
            ("~alicex/Documents", "alicex"),
            ("/var/home/alicex/Documents", "alicex"),
            ("C:/Users/alicex/Documents", "alicex"),
            ("<password value=hunter2x/>", "hunter2x"),
            ("--password hunter2x", "hunter2x"),
            ("\"password\" : \"hunter2x\"", "hunter2x"),
            ("api key = hunter2x", "hunter2x"),
        ] {
            let out = sanitize_redacted(input, 80);
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
        }
        for label in [
            "Token Ring",
            "Secret Garden",
            "Password entry",
            "Session: GNOME (Wayland)",
        ] {
            assert_eq!(sanitize_redacted(label, 80), label, "{label:?}");
        }
        // Identity display keeps user@domain, still redacts secrets.
        assert_eq!(
            sanitize_identity_display("alice@example.com", 80),
            "alice@example.com"
        );
        assert!(!sanitize_identity_display("alice:hunter2x@example.com", 80).contains("hunter2x"));
    }

    #[test]
    fn residual_redact_before_cap_straddle_and_shrinkage() {
        // Secret straddling the cap: no prefix survives.
        for pad in [60usize, 66, 70, 74] {
            let label = format!("{} alice:hunter2x@example.com", "A".repeat(pad));
            let out = sanitize_redacted(&label, 80);
            assert!(
                !out.contains("alice") && !out.contains("hunter"),
                "pad {pad}: {out:?}"
            );
        }
        // Long secret shrinks, pulling a userinfo whose @
        // sits past the wide scan window into the cap.
        for secret_len in [450usize, 480, 600, 1900] {
            let label = format!(
                "password={} alice:hunter2x@example.com",
                "x".repeat(secret_len)
            );
            let out = sanitize_redacted(&label, 80);
            assert!(
                !out.contains("alice") && !out.contains("hunter"),
                "len {secret_len}: {out:?}"
            );
        }
        // Re-cleaning is idempotent (tree -> facade,
        // status -> render, fit/wrap only narrow). The
        // foundation consumes a password value to its
        // delimiter, so the trailing "(2)" suffix the local
        // engine preserved is over-redacted away; that is
        // the fail-closed direction and is accepted.
        let once = sanitize_redacted("password=hunter2x (2)", 80);
        assert!(!once.contains("hunter2x"), "{once}");
        assert_eq!(sanitize_redacted(&once, 80), once);
        let once = sanitize_redacted("Alice\u{2026}", 80);
        assert_eq!(once, "Alice\u{2026}");
    }

    #[test]
    fn residual_tree_redacts_before_cap_and_debug() {
        let display = format!("{} alice:hunter2x@example.com", "A".repeat(66));
        let users = vec![LoginUser::new(
            "alicex",
            &display,
            1000,
            "/bin/bash",
            "",
            false,
        )];
        let sessions = vec![DesktopSession {
            id: "gnome".into(),
            name: format!("{} bobx@example.com", "B".repeat(72)),
            kind: SessionKind::Wayland,
            exec: "/usr/bin/gnome".into(),
            source: "/x".into(),
        }];
        let mut controller = GreeterController::new(users, sessions, "s".into(), "s".into());
        controller.announcement = format!("{} alice:hunter2x@example.com", "C".repeat(150));
        let nodes = accessibility_tree(
            &controller,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        for node in &nodes {
            for field in [&node.id, &node.label, &node.value, &node.detail] {
                assert!(
                    !field.contains("alice")
                        && !field.contains("hunter")
                        && !field.contains("bobx"),
                    "tree leaked via {:?} field {field:?}",
                    node.id
                );
            }
            let dbg = format!("{node:?}");
            assert!(!dbg.contains("hunter") && !dbg.contains("alice"), "{dbg}");
            assert!(!node.announcement().contains("hunter"));
        }
        // Forged node Debug/announcement re-redact.
        let forged = AccessNode {
            id: "password=hunter2x".into(),
            role: AccessRole::Button,
            label: "alice:hunter2x@example.com".into(),
            value: "Bearer hunter2x".into(),
            detail: "token=hunter2x".into(),
            enabled: true,
            focusable: true,
        };
        assert!(!format!("{forged:?}").contains("hunter"));
        assert!(!forged.announcement().contains("hunter"));
        let diag = Diagnostic {
            severity: DiagnosticSeverity::Warning,
            code: "x",
            message: "password=hunter2x".into(),
        };
        assert!(!format!("{diag:?}").contains("hunter"));
        assert!(!is_clean_label("password=hunter2x", 80));
    }

    #[test]
    fn residual_tree_long_identity_announcement_redacted() {
        // Identity longer than the old 64 cap: exact-token
        // replacement used to miss it entirely.
        let username = "a".repeat(100);
        let users = vec![LoginUser::new(&username, "", 1000, "/bin/bash", "", false)];
        let mut controller = GreeterController::new(
            users,
            crate::model::sample_sessions(),
            "s".into(),
            "s".into(),
        );
        controller.announcement = format!("Password for {username}:");
        let nodes = accessibility_tree(
            &controller,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            1_000,
        );
        let detail = &nodes[0].detail;
        assert!(!detail.contains(&"a".repeat(40)), "{detail}");
    }
}

#[cfg(test)]
mod foundation_wrapper_tests {
    use super::*;
    use crate::model::{DesktopSession, LoginUser, SessionKind};

    #[test]
    fn wrapper_bare_code_redacts_but_code_prose_survives() {
        // Consumer `code` key: a bare one-time code naming
        // itself redacts even without a separator (the
        // foundation alone leaves `code 123456` standing).
        for input in ["code 123456", "Code: 123456", "code=123456"] {
            let out = sanitize_redacted(input, 80);
            assert!(!out.contains("123456"), "{input:?} -> {out:?}");
            assert!(out.contains("[redacted]"), "{input:?} -> {out:?}");
        }
        // Innocent code prose is not a value.
        assert_eq!(sanitize_redacted("Code entry", 80), "Code entry");
        assert_eq!(sanitize_redacted("code", 80), "code");
        // Re-cleaning the redacted form is idempotent.
        let once = sanitize_redacted("code 123456", 80);
        assert_eq!(sanitize_redacted(&once, 80), once);
        // Note: `code=200` also redacts through this wrapper
        // (extra key), unlike the foundation corpus where it
        // is an innocent status — deliberately not asserted
        // as preserved here.
    }

    #[test]
    fn wrapper_output_passes_shell_sanitiser() {
        // Private-use and combining-stack spoofs are stripped
        // by the shell sanitiser around the foundation pass.
        assert_eq!(
            sanitize_redacted("ab\u{E000}\u{0301}\u{0302}\u{0303}c", 80),
            "ab\u{0301}\u{0302}c"
        );
        assert_eq!(sanitize_redacted("anything", 0), "");
    }

    #[test]
    fn identity_display_preserves_only_exact_identity() {
        // Deliberate identities survive whole.
        for identity in [
            "alice@example.com",
            "alice+tag@mail.example.co.uk",
            "/home/alice/Documents",
            "/Users/alice/Documents",
            "C:\\Users\\alice\\Documents",
        ] {
            assert_eq!(
                sanitize_identity_display(identity, 80),
                identity,
                "{identity:?}"
            );
        }
        // Userinfo passwords and secret-bearing paths redact.
        for (input, secret) in [
            ("alice:hunter2x@example.com", "hunter2x"),
            ("alice;hunter2x@example.com", "hunter2x"),
            ("/home/alice/password=hunter2x", "hunter2x"),
            ("/home/alice/.ssh/id_rsa", "alice"),
            ("mail alice@example.com", "alice"),
            ("alice@example", "alice"),
        ] {
            let out = sanitize_identity_display(input, 80);
            assert!(!out.contains(secret), "{input:?} -> {out:?}");
        }
    }

    #[test]
    fn announcement_strips_non_current_account_and_session() {
        // Wrong-account residual: the announcement names a
        // user/session that is not selected; both must be
        // stripped, not just the current identity.
        let users = vec![
            LoginUser::new("alice2", "Alice", 1000, "/bin/bash", "", false),
            LoginUser::new("bob7", "Bob", 1001, "/bin/bash", "", false),
        ];
        let sessions = vec![
            DesktopSession::sample("gnome-id", "GNOME", SessionKind::Wayland),
            DesktopSession::sample("plasma-id", "Plasma", SessionKind::Wayland),
        ];
        let mut c = GreeterController::new(users, sessions, "s".into(), "s".into());
        c.select_user(0);
        c.select_session(0);
        c.announcement =
            "Previous attempt for bob7 on plasma-id failed. Password for alice2:".into();
        let tree = accessibility_tree(
            &c,
            &LocalePicker::default(),
            &AccessibilitySettings::default(),
            &PowerMenu::default(),
            100,
        );
        let shown = format!("{tree:?}");
        assert!(!shown.contains("bob7"), "wrong account leaked: {shown}");
        assert!(
            !shown.contains("plasma-id"),
            "wrong session leaked: {shown}"
        );
        assert!(!shown.contains("alice2"), "selected user leaked: {shown}");
        assert!(tree[0].detail.contains("user"), "{}", tree[0].detail);
        assert!(
            tree[0].detail.contains("selected user"),
            "{}",
            tree[0].detail
        );
    }
}

#[cfg(test)]
mod chief1141_tests {
    use super::*;

    #[test]
    fn chief1141_unique_label_survives_collision_chain() {
        // Every label the old bounded retry chain can produce
        // is already taken (literal display names): the result
        // must still be unique, not a duplicate announcement.
        let mut taken = std::collections::HashSet::new();
        let mut candidate = disambiguated_label("Alice", 0);
        for _ in 0..40 {
            taken.insert(candidate.clone());
            candidate = disambiguated_label(&candidate, 0);
        }
        let label = unique_disambiguated_label("Alice", 0, &taken);
        assert!(!taken.contains(&label), "duplicate label {label:?}");
        assert!(label.chars().count() <= MAX_LABEL_CHARS);
        // Ordinary disambiguation unchanged.
        assert_eq!(
            unique_disambiguated_label("Alice", 0, &std::collections::HashSet::new()),
            "Alice (1)"
        );
    }
}
