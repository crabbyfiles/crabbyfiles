//! Settings complete-OS depth: Group Policy Editor — local
//! policy model.
//!
//! The classic `gpedit.msc` edits administrative-template
//! policies in two scopes: Computer Configuration and User
//! Configuration, each policy Not Configured / Enabled /
//! Disabled (some carrying a value). Computer scope wins over
//! user scope for the same policy. This module is the pure
//! model an editor page drives: a small honest catalog of
//! policies Crabby actually honours, per-scope state, effective
//! resolution with the winning scope named, and bounded text
//! serialization. It performs no I/O: applying policy is the
//! settings backend's job, and policies Crabby does not honour
//! are not listed as if they worked. There is no audit log,
//! executor, argv, or credential surface in this module; the
//! only place a forged value or id could be echoed (label,
//! error, Debug, rows, serialization, digest) renders catalog
//! values exactly and everything else as a length-and-hash
//! placeholder, so credential material in any spelling —
//! assignment, bearer/basic, userinfo, split, leet, entity,
//! percent, or fullwidth — is never echoed.
//!
//! Honest bounded transitions: policy ids are exact catalog
//! identities, refused when respelled, never sanitized into a
//! catalog id. Only an exact canonical config line
//! (`policy.<scope>.<id>=<value>`) can set a permissive state.
//! Any other line that recognizably names a catalog policy —
//! folded key spelling (case, separator, fullwidth, circled,
//! combining, invisible/default-ignorable, confusable,
//! accented, leet, percent- or entity-encoded), wrong-typed
//! value, missing value, or a chained second assignment —
//! tombstones that policy to its most-restrictive state and
//! is counted in the skipped total, so recognition restricts
//! and never grants, and consumers still see the text as
//! corrupt. Duplicate lines and duplicate forged entries
//! merge most-restrictive in either order. A configured
//! forged entry whose state `set` would have refused likewise
//! reads as the most-restrictive state rather than vanishing
//! into Not Configured. Serialization emits only catalog ids
//! with valid (tightened) states, is bounded by the catalog,
//! and reparses with zero skipped lines to the tightened
//! state; benign state round-trips exactly.
//!
//! Owed verification is named in [`TESTING_BACKLOG_OWED`] and
//! is not claimed done.

/// Owed verification, named in every bundle report:
/// real-hardware group-policy smoke on Windows/macOS/Linux
/// (computer-over-user precedence read-back, lock timeout and
/// sign-in-on-wake enforcement, agent-access gating,
/// screen-reader announcement). Owner: chief/hardware. Not
/// claimed done.
pub const TESTING_BACKLOG_OWED: &str = "owner chief/hardware: real-hardware group-policy smoke on Windows/macOS/Linux (computer-over-user precedence read-back, lock timeout and sign-in-on-wake enforcement, agent-access gating, screen-reader announcement); not claimed done";

pub const MAX_TEXT_BYTES: usize = 64 * 1024;
pub const MAX_VALUE_LEN: usize = 512;
/// Longest numeric policy value judged by parsing. Catalog
/// ranges are tiny; a longer digit string is refused from its
/// length alone, before any parse or clone.
const MAX_NUMBER_LEN: usize = 19;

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
/// selectors, tags (whole U+E0000..=U+E0FFF block),
/// alphanumeric fillers (U+115F/U+1160/U+3164/U+FFA0),
/// Braille blank U+2800, Khmer inherent, grapheme joiner,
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

fn tail_hash(text: &str) -> u64 {
    // Hash only bounded head/tail material; the true length
    // rides in the rendered placeholder, so distinct floods
    // stay distinct without scanning or cloning them whole.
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

/// Length-and-hash placeholder for material that must never
/// be echoed: no character of the input survives, whatever
/// spelling or splitting it arrived in.
fn redacted(text: &str) -> String {
    format!("({} bytes, {:016x})", text.len(), tail_hash(text))
}

/// Store at most a bounded copy in an error: short material
/// stands (the caller supplied it), a flood is judged from
/// its length and stored only as its placeholder, never
/// cloned whole.
fn bounded_store(text: &str) -> String {
    if text.len() <= 128 && !has_forbidden_text_char(text) {
        text.to_string()
    } else {
        redacted(text)
    }
}

/// One folded config character, or `None` for a scan drop:
/// invisible/control material, combining marks, and every
/// separator / punctuation spelling. Non-Latin alphanumerics
/// are kept (lowercased) so folded identities in other
/// scripts do not all collapse to empty.
fn fold_config_char(c: char) -> Option<char> {
    if c.is_control() || is_invisible_char(c) {
        return None;
    }
    // Combining marks: a mark on a visible base folds to the
    // base; a combining-only spelling folds to nothing.
    if matches!(c,
        '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}' | '\u{0610}'..='\u{061a}'
        | '\u{064b}'..='\u{065f}' | '\u{0670}'
        | '\u{06d6}'..='\u{06dc}' | '\u{0e31}'
        | '\u{0e34}'..='\u{0e3a}' | '\u{0e47}'..='\u{0e4e}'
        | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
    {
        return None;
    }
    let mapped = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{24b6}'..='\u{24cf}' => char::from_u32(c as u32 - 0x24b6 + u32::from(b'a')).unwrap_or(c),
        '\u{24d0}'..='\u{24e9}' => char::from_u32(c as u32 - 0x24d0 + u32::from(b'a')).unwrap_or(c),
        // Cyrillic / Greek lookalikes of Latin letters.
        '\u{0430}' | '\u{03b1}' => 'a',
        '\u{0435}' | '\u{03b5}' => 'e',
        '\u{043e}' | '\u{03bf}' => 'o',
        '\u{0440}' | '\u{03c1}' => 'p',
        '\u{0441}' => 'c',
        '\u{0445}' | '\u{03c7}' => 'x',
        '\u{0443}' => 'y',
        '\u{0456}' | '\u{0458}' => 'i',
        '\u{0455}' => 's',
        '\u{04bb}' => 'h',
        '\u{043a}' => 'k',
        '\u{043c}' => 'm',
        '\u{043d}' => 'h',
        '\u{0442}' => 't',
        '\u{0432}' => 'b',
        '\u{0433}' => 'r',
        '\u{0434}' => 'd',
        '\u{0437}' => '3',
        '\u{043b}' => 'n',
        '\u{043f}' => 'n',
        '\u{0444}' => 'o',
        '\u{0446}' => 'u',
        '\u{0447}' => '4',
        '\u{0448}' => 'w',
        '\u{0449}' => 'w',
        '\u{044a}' => 'b',
        '\u{044b}' => 'b',
        '\u{044c}' => 'b',
        '\u{044d}' => 'e',
        '\u{044e}' => 'o',
        '\u{044f}' => 'r',
        '\u{0410}' => 'a',
        '\u{0412}' => 'b',
        '\u{0415}' => 'e',
        '\u{041a}' => 'k',
        '\u{041c}' => 'm',
        '\u{041d}' => 'h',
        '\u{041e}' => 'o',
        '\u{0420}' => 'p',
        '\u{0421}' => 'c',
        '\u{0422}' => 't',
        '\u{0425}' => 'x',
        // Accented Latin folds to its base letter.
        '\u{00e0}'..='\u{00e5}' | '\u{00c0}'..='\u{00c5}' => 'a',
        '\u{00e8}'..='\u{00eb}' | '\u{00c8}'..='\u{00cb}' => 'e',
        '\u{00ec}'..='\u{00ef}' | '\u{00cc}'..='\u{00cf}' => 'i',
        '\u{00f2}'..='\u{00f6}' | '\u{00d2}'..='\u{00d6}' => 'o',
        '\u{00f9}'..='\u{00fc}' | '\u{00d9}'..='\u{00dc}' => 'u',
        '\u{00fd}' | '\u{00ff}' | '\u{00dd}' => 'y',
        '\u{00f1}' | '\u{00d1}' => 'n',
        '\u{00e7}' | '\u{00c7}' => 'c',
        _ => c,
    };
    if mapped.is_ascii_alphanumeric() {
        Some(mapped.to_ascii_lowercase())
    } else if mapped.is_alphanumeric() && !is_invisible_char(mapped) {
        mapped.to_lowercase().next()
    } else {
        None
    }
}

/// Leet/symbol respellings of letters, for target recognition
/// only. Catalog ids and scopes contain no digits, so folding
/// digits to letters here cannot merge two catalog targets.
fn fold_leet_char(c: char) -> Option<char> {
    match c {
        '0' => Some('o'),
        '1' | '!' | '|' => Some('i'),
        '3' => Some('e'),
        '4' | '@' => Some('a'),
        '5' | '$' => Some('s'),
        '7' | '+' => Some('t'),
        '8' => Some('b'),
        _ => fold_config_char(c),
    }
}

/// One pass of percent- and entity-decoding. Decoded material
/// is only ever folded for target recognition; it is never
/// stored or echoed. Output is no longer than the input.
fn decode_escapes_once(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '%'
            && i + 2 < chars.len()
            && chars[i + 1].is_ascii_hexdigit()
            && chars[i + 2].is_ascii_hexdigit()
        {
            let hex: String = chars[i + 1..i + 3].iter().collect();
            if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                if byte.is_ascii() {
                    out.push(byte as char);
                }
                i += 3;
                continue;
            }
        }
        if c == '&' {
            // Entity body is short; a longer run to ';' is
            // not an entity and stands as ordinary material.
            let end = (i + 1..chars.len().min(i + 13)).find(|&j| chars[j] == ';');
            if let Some(end) = end {
                let body: String = chars[i + 1..end].iter().collect();
                let decoded = if let Some(num) = body.strip_prefix('#') {
                    let parsed = if let Some(hex) =
                        num.strip_prefix('x').or_else(|| num.strip_prefix('X'))
                    {
                        u32::from_str_radix(hex, 16).ok()
                    } else {
                        num.parse::<u32>().ok()
                    };
                    parsed.and_then(char::from_u32)
                } else {
                    // Named entities: separators fold away
                    // anyway; an accented-letter entity folds
                    // to its base letter, which is the body's
                    // first letter generatively.
                    match body.as_str() {
                        "period" | "equals" | "colon" | "semi" | "amp" | "lt" | "gt" | "quot"
                        | "apos" | "nbsp" | "sol" | "bsol" | "commat" => Some('.'),
                        _ => body.chars().next().filter(|c| c.is_ascii_alphabetic()),
                    }
                };
                if let Some(decoded) = decoded {
                    out.push(decoded);
                    i = end + 1;
                    continue;
                }
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Fold a whole config line for target recognition: repeated
/// escape decoding (double-encoding cannot shield a target),
/// then leet/confusable folding with every separator,
/// invisible, and combining drop removed. Bounded by the
/// aggregate text cap at the parse entry; padding anywhere in
/// the line cannot shield a named policy from judgement.
fn fold_line(line: &str) -> String {
    let mut decoded = line.to_string();
    for _ in 0..4 {
        let next = decode_escapes_once(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    decoded.chars().filter_map(fold_leet_char).collect()
}

fn fold_id(id: &str) -> String {
    id.chars().filter_map(fold_config_char).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyScope {
    Computer,
    User,
}

impl PolicyScope {
    pub fn slug(self) -> &'static str {
        match self {
            PolicyScope::Computer => "computer",
            PolicyScope::User => "user",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            PolicyScope::Computer => "Computer Configuration",
            PolicyScope::User => "User Configuration",
        }
    }
    pub fn from_slug(s: &str) -> Option<PolicyScope> {
        match s {
            "computer" => Some(PolicyScope::Computer),
            "user" => Some(PolicyScope::User),
            _ => None,
        }
    }
    fn slot(self) -> usize {
        match self {
            PolicyScope::Computer => 0,
            PolicyScope::User => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyKind {
    /// Enabled / Disabled only.
    Toggle,
    /// Enabled carries one of a fixed choice list, ordered
    /// most-restrictive first.
    Choice(&'static [&'static str]),
    /// Enabled carries a bounded integer in range.
    Number { min: i64, max: i64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyDef {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    pub kind: PolicyKind,
    /// What Enabled does, in user-visible words.
    pub enabled_effect: &'static str,
}

/// Policies Crabby honours today. Deliberately small and real:
/// every entry maps to a settings backend behaviour, unlike a
/// copied Windows template list that would mostly be inert.
pub const POLICY_CATALOG: &[PolicyDef] = &[
    PolicyDef {
        id: "agent.access",
        title: "Allow agent access to settings",
        category: "Agent",
        kind: PolicyKind::Toggle,
        enabled_effect: "The agent-native API may read and (with confirmation) change settings",
    },
    PolicyDef {
        id: "agent.confirm-sensitive",
        title: "Require confirmation for sensitive agent actions",
        category: "Agent",
        kind: PolicyKind::Toggle,
        enabled_effect: "Sensitive typed actions always need host confirmation",
    },
    PolicyDef {
        id: "privacy.telemetry",
        title: "Allow diagnostic data collection",
        category: "Privacy",
        kind: PolicyKind::Toggle,
        enabled_effect: "Diagnostics may be collected (Crabby ships none by default)",
    },
    PolicyDef {
        id: "privacy.location",
        title: "Allow location access",
        category: "Privacy",
        kind: PolicyKind::Choice(&["off", "apps-only", "system-wide"]),
        enabled_effect: "Location is shared at the chosen level",
    },
    PolicyDef {
        id: "update.channel",
        title: "Update channel",
        category: "Update",
        kind: PolicyKind::Choice(&["stable", "preview"]),
        enabled_effect: "Updates come from the chosen channel",
    },
    PolicyDef {
        id: "update.active-hours",
        title: "Active hours length (restart protection)",
        category: "Update",
        kind: PolicyKind::Number { min: 1, max: 18 },
        enabled_effect: "Restarts are deferred during this many active hours",
    },
    PolicyDef {
        id: "security.lock-timeout",
        title: "Lock screen after inactivity (minutes)",
        category: "Security",
        kind: PolicyKind::Number { min: 1, max: 240 },
        enabled_effect: "The session locks after this many idle minutes",
    },
    PolicyDef {
        id: "security.require-signin-wake",
        title: "Require sign-in on wake",
        category: "Security",
        kind: PolicyKind::Toggle,
        enabled_effect: "Waking from sleep requires authentication",
    },
    PolicyDef {
        id: "apps.install-unknown",
        title: "Allow installing apps from unknown sources",
        category: "Apps",
        kind: PolicyKind::Toggle,
        enabled_effect: "Sideloaded packages may be installed after a warning",
    },
    PolicyDef {
        id: "network.metered-default",
        title: "Treat new networks as metered",
        category: "Network",
        kind: PolicyKind::Toggle,
        enabled_effect: "Background data is limited on newly joined networks",
    },
];

pub fn policy_def(id: &str) -> Option<&'static PolicyDef> {
    POLICY_CATALOG.iter().find(|d| d.id == id)
}

fn catalog_index(id: &str) -> Option<usize> {
    POLICY_CATALOG.iter().position(|d| d.id == id)
}

/// Whether a value is one the catalog itself can carry: a
/// choice word, or a short in-range number. Only such values
/// are ever echoed; anything else renders as a placeholder.
fn is_catalog_value(value: &str) -> bool {
    POLICY_CATALOG.iter().any(|def| match def.kind {
        PolicyKind::Choice(choices) => choices.contains(&value),
        PolicyKind::Number { min, max } => {
            value.len() <= MAX_NUMBER_LEN
                && value.parse::<i64>().is_ok_and(|n| (min..=max).contains(&n))
        }
        PolicyKind::Toggle => false,
    })
}

fn echo_value(value: &str) -> String {
    if is_catalog_value(value) {
        value.to_string()
    } else {
        redacted(value)
    }
}

fn echo_id(id: &str) -> String {
    if policy_def(id).is_some() {
        id.to_string()
    } else {
        redacted(id)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum PolicyState {
    NotConfigured,
    Enabled(Option<String>),
    Disabled,
}

impl std::fmt::Debug for PolicyState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyState::NotConfigured => write!(f, "NotConfigured"),
            PolicyState::Enabled(None) => write!(f, "Enabled(None)"),
            PolicyState::Enabled(Some(v)) => {
                write!(f, "Enabled(Some({:?}))", echo_value(v))
            }
            PolicyState::Disabled => write!(f, "Disabled"),
        }
    }
}

impl PolicyState {
    pub fn label(&self) -> String {
        match self {
            PolicyState::NotConfigured => "Not Configured".into(),
            PolicyState::Enabled(None) => "Enabled".into(),
            PolicyState::Enabled(Some(v)) => format!("Enabled ({})", echo_value(v)),
            PolicyState::Disabled => "Disabled".into(),
        }
    }
    pub fn is_configured(&self) -> bool {
        !matches!(self, PolicyState::NotConfigured)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum PolicyError {
    UnknownPolicy(String),
    ValueRequired(String),
    ValueNotAllowed { id: String, value: String },
    ValueOutOfRange { id: String, value: i64 },
    TextTooLong(usize),
}

impl std::fmt::Debug for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::UnknownPolicy(id) => {
                write!(f, "UnknownPolicy({:?})", echo_id(id))
            }
            PolicyError::ValueRequired(id) => {
                write!(f, "ValueRequired({:?})", echo_id(id))
            }
            PolicyError::ValueNotAllowed { id, value } => write!(
                f,
                "ValueNotAllowed {{ id: {:?}, value: {:?} }}",
                echo_id(id),
                echo_value(value)
            ),
            PolicyError::ValueOutOfRange { id, value } => write!(
                f,
                "ValueOutOfRange {{ id: {:?}, value: {value} }}",
                echo_id(id)
            ),
            PolicyError::TextTooLong(n) => write!(f, "TextTooLong({n})"),
        }
    }
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PolicyError::UnknownPolicy(id) => {
                write!(f, "unknown policy: {:?}", echo_id(id))
            }
            PolicyError::ValueRequired(id) => {
                write!(f, "policy {:?} needs a value when enabled", echo_id(id))
            }
            PolicyError::ValueNotAllowed { id, value } => write!(
                f,
                "value {:?} is not allowed for policy {:?}",
                echo_value(value),
                echo_id(id)
            ),
            PolicyError::ValueOutOfRange { id, value } => {
                write!(
                    f,
                    "value {value} is out of range for policy {:?}",
                    echo_id(id)
                )
            }
            PolicyError::TextTooLong(n) => {
                write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})")
            }
        }
    }
}
impl std::error::Error for PolicyError {}

fn not_allowed(def: &PolicyDef, value: &str) -> PolicyError {
    PolicyError::ValueNotAllowed {
        id: def.id.into(),
        value: bounded_store(value),
    }
}

/// Validate a state for a catalog policy. Judgement is
/// ordered so hostile material is refused from its length
/// before any scan, parse, or clone: an over-long value is
/// never scanned for forbidden characters, parsed as a
/// number, or cloned into the error.
fn validate(def: &PolicyDef, state: &PolicyState) -> Result<(), PolicyError> {
    let PolicyState::Enabled(value) = state else {
        return Ok(());
    };
    if let Some(v) = value {
        if v.len() > MAX_VALUE_LEN {
            return Err(not_allowed(def, v));
        }
        if has_forbidden_text_char(v) {
            return Err(not_allowed(def, v));
        }
    }
    match def.kind {
        PolicyKind::Toggle => {
            if let Some(v) = value {
                return Err(not_allowed(def, v));
            }
        }
        PolicyKind::Choice(choices) => match value {
            None => return Err(PolicyError::ValueRequired(def.id.into())),
            Some(v) if !choices.contains(&v.as_str()) => {
                return Err(not_allowed(def, v));
            }
            _ => {}
        },
        PolicyKind::Number { min, max } => match value {
            None => return Err(PolicyError::ValueRequired(def.id.into())),
            Some(v) => {
                if v.len() > MAX_NUMBER_LEN {
                    return Err(not_allowed(def, v));
                }
                let n: i64 = v.parse().map_err(|_| not_allowed(def, v))?;
                if n < min || n > max {
                    return Err(PolicyError::ValueOutOfRange {
                        id: def.id.into(),
                        value: n,
                    });
                }
            }
        },
    }
    Ok(())
}

/// Toggle policies where Enabled is the restrictive side
/// (require-style); every other toggle loosens when enabled
/// (allow-style).
fn enabled_is_restrictive(def: &PolicyDef) -> bool {
    matches!(
        def.id,
        "agent.confirm-sensitive" | "security.require-signin-wake" | "network.metered-default"
    )
}

/// The most-restrictive configured state for a policy: the
/// tombstone a wrong-typed, respelled, or forged-invalid
/// entry tightens to instead of vanishing.
fn most_restrictive_state(def: &PolicyDef) -> PolicyState {
    match def.kind {
        PolicyKind::Toggle => {
            if enabled_is_restrictive(def) {
                PolicyState::Enabled(None)
            } else {
                PolicyState::Disabled
            }
        }
        PolicyKind::Choice(choices) => PolicyState::Enabled(choices.first().map(|c| c.to_string())),
        PolicyKind::Number { min, max } => {
            // Active hours protect longer when larger; every
            // other catalog number restricts when smaller.
            let n = if def.id == "update.active-hours" {
                max
            } else {
                min
            };
            PolicyState::Enabled(Some(n.to_string()))
        }
    }
}

/// Looseness rank of a state for a policy (higher = looser),
/// mirroring the shell's agent-write gate: require-style
/// toggles tighten when enabled, allow-style when disabled,
/// choices rank by catalog order (most-restrictive first),
/// lock timeout ranks by minutes with no timeout loosest,
/// and active hours rank inversely. Not Configured sits
/// between the restrictive and permissive sides.
fn looseness(def: &PolicyDef, state: &PolicyState) -> i64 {
    match state {
        PolicyState::NotConfigured => {
            if def.id == "security.lock-timeout" {
                i64::MAX / 2
            } else {
                1
            }
        }
        PolicyState::Disabled => {
            if enabled_is_restrictive(def) {
                2
            } else if def.id == "security.lock-timeout" {
                i64::MAX / 2
            } else {
                0
            }
        }
        PolicyState::Enabled(value) => match def.kind {
            PolicyKind::Toggle => {
                if enabled_is_restrictive(def) {
                    0
                } else {
                    2
                }
            }
            PolicyKind::Choice(choices) => value
                .as_deref()
                .and_then(|v| choices.iter().position(|c| *c == v))
                .map(|idx| if idx == 0 { 0 } else { idx as i64 + 1 })
                .unwrap_or(2),
            PolicyKind::Number { .. } => {
                let n = value
                    .as_deref()
                    .filter(|v| v.len() <= MAX_NUMBER_LEN)
                    .and_then(|v| v.parse::<i64>().ok());
                match (def.id, n) {
                    ("update.active-hours", Some(n)) => -n,
                    ("update.active-hours", None) => 0,
                    (_, Some(n)) => n,
                    (_, None) => i64::MAX / 2,
                }
            }
        },
    }
}

/// Merge rank: looseness first, then a deterministic
/// tie-break preferring the most-restrictive tombstone form
/// (so Enabled(off) beats Disabled at equal looseness).
fn merge_rank(def: &PolicyDef, state: &PolicyState) -> (i64, u8) {
    let tie = if *state == most_restrictive_state(def) {
        0
    } else if state.is_configured() {
        1
    } else {
        2
    };
    (looseness(def, state), tie)
}

/// The state a configured entry actually contributes: itself
/// when valid, the most-restrictive tombstone when `set`
/// would have refused it. `None` for Not Configured.
fn candidate_state(def: &PolicyDef, state: &PolicyState) -> Option<PolicyState> {
    if !state.is_configured() {
        return None;
    }
    if validate(def, state).is_ok() {
        Some(state.clone())
    } else {
        Some(most_restrictive_state(def))
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct PolicySet {
    /// (scope, policy id, state) in insertion order; only
    /// configured policies are stored by `set`. The field is
    /// public, so forged entries are judged on every read:
    /// unknown ids never take effect, invalid configured
    /// states tighten to most-restrictive, and duplicates
    /// merge most-restrictive in either order.
    pub entries: Vec<(PolicyScope, String, PolicyState)>,
}

impl std::fmt::Debug for PolicySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bounded items, catalog ids only: a forged flood or
        // a secret split across entries cannot ride Debug.
        let mut items: Vec<String> = self
            .entries
            .iter()
            .take(8)
            .map(|(scope, id, state)| format!("({scope:?}, {:?}, {state:?})", echo_id(id)))
            .collect();
        if self.entries.len() > 8 {
            items.push(format!("...({} total)", self.entries.len()));
        }
        write!(f, "PolicySet {{ entries: [{}] }}", items.join(", "))
    }
}

/// Resolved configured state per scope and catalog policy,
/// from one linear scan of the entry list. Per-entry work is
/// bounded (id equality is length-first, validation refuses
/// by length before scanning or parsing, and only a winning
/// candidate — a catalog choice or short number — is ever
/// cloned), so a forged flood costs linear time in the list
/// the caller already materialized and junk planted before a
/// restrictive entry cannot shield it.
fn resolved_states(set: &PolicySet) -> [[Option<PolicyState>; POLICY_CATALOG.len()]; 2] {
    let mut states: [[Option<PolicyState>; POLICY_CATALOG.len()]; 2] =
        std::array::from_fn(|_| std::array::from_fn(|_| None));
    for (scope, id, state) in &set.entries {
        if !state.is_configured() {
            continue;
        }
        let Some(index) = catalog_index(id) else {
            continue;
        };
        let def = &POLICY_CATALOG[index];
        let candidate = candidate_state(def, state);
        let Some(candidate) = candidate else {
            continue;
        };
        let cell = &mut states[scope.slot()][index];
        let wins = match cell {
            None => true,
            Some(current) => merge_rank(def, &candidate) < merge_rank(def, current),
        };
        if wins {
            *cell = Some(candidate);
        }
    }
    states
}

impl PolicySet {
    pub fn get(&self, scope: PolicyScope, id: &str) -> PolicyState {
        // Exact catalog identity only: a respelled id is
        // refused (reads Not Configured), never sanitized
        // into the catalog policy it resembles.
        let Some(def) = policy_def(id) else {
            return PolicyState::NotConfigured;
        };
        let mut best: Option<PolicyState> = None;
        for (entry_scope, entry_id, state) in &self.entries {
            if *entry_scope != scope || entry_id != id || !state.is_configured() {
                continue;
            }
            let Some(candidate) = candidate_state(def, state) else {
                continue;
            };
            let wins = match &best {
                None => true,
                Some(current) => merge_rank(def, &candidate) < merge_rank(def, current),
            };
            if wins {
                best = Some(candidate);
            }
        }
        best.unwrap_or(PolicyState::NotConfigured)
    }

    /// Validated transition: the id and state are judged
    /// before anything mutates, so a refused write leaves
    /// the set untouched. A successful write first compacts
    /// any forged entry list to the tightened states `get`
    /// honours (at most two entries per catalog policy),
    /// preserving every restriction, then applies.
    pub fn set(
        &mut self,
        scope: PolicyScope,
        id: &str,
        state: PolicyState,
    ) -> Result<(), PolicyError> {
        let def = policy_def(id).ok_or_else(|| PolicyError::UnknownPolicy(bounded_store(id)))?;
        validate(def, &state)?;
        let resolved = resolved_states(self);
        let mut entries: Vec<(PolicyScope, String, PolicyState)> = Vec::new();
        for (slot, entry_scope) in [PolicyScope::Computer, PolicyScope::User]
            .into_iter()
            .enumerate()
        {
            for (index, def) in POLICY_CATALOG.iter().enumerate() {
                if entry_scope == scope && def.id == id {
                    continue;
                }
                if let Some(current) = &resolved[slot][index] {
                    entries.push((entry_scope, def.id.to_string(), current.clone()));
                }
            }
        }
        if state.is_configured() {
            entries.push((scope, id.to_string(), state));
        }
        self.entries = entries;
        Ok(())
    }

    /// Effective state: a configured Computer policy wins over
    /// the User scope, matching Group Policy precedence. The
    /// winning scope is returned so the UI can say why.
    pub fn effective(&self, id: &str) -> (PolicyState, Option<PolicyScope>) {
        let computer = self.get(PolicyScope::Computer, id);
        if computer.is_configured() {
            return (computer, Some(PolicyScope::Computer));
        }
        let user = self.get(PolicyScope::User, id);
        if user.is_configured() {
            return (user, Some(PolicyScope::User));
        }
        (PolicyState::NotConfigured, None)
    }

    /// Policies configured in both scopes with different
    /// tightened states — the user-scope entry is shadowed
    /// and worth surfacing.
    pub fn shadowed(&self) -> Vec<String> {
        let states = resolved_states(self);
        let mut out = Vec::new();
        for (index, def) in POLICY_CATALOG.iter().enumerate() {
            if let (Some(computer), Some(user)) = (&states[0][index], &states[1][index]) {
                if computer != user {
                    out.push(def.id.to_string());
                }
            }
        }
        out
    }

    pub fn configured_count(&self, scope: PolicyScope) -> usize {
        // Count what `get` would honour, not raw (possibly
        // forged or duplicated) entries.
        resolved_states(self)[scope.slot()]
            .iter()
            .filter(|state| state.is_some())
            .count()
    }

    /// Bounded, injection-proof serialization: only catalog
    /// ids with tightened valid states are emitted, at most
    /// one line per scope and policy, sorted. A forged value
    /// carrying a newline or a second assignment cannot mint
    /// a policy line, and the output reparses with zero
    /// skipped lines to the tightened state.
    pub fn to_text(&self) -> String {
        let states = resolved_states(self);
        let mut lines: Vec<String> = Vec::new();
        for (slot, scope) in [PolicyScope::Computer, PolicyScope::User]
            .into_iter()
            .enumerate()
        {
            for (index, def) in POLICY_CATALOG.iter().enumerate() {
                if let Some(state) = &states[slot][index] {
                    let value = match state {
                        PolicyState::Enabled(Some(v)) => format!("enabled:{v}"),
                        PolicyState::Enabled(None) => "enabled".into(),
                        PolicyState::Disabled => "disabled".into(),
                        PolicyState::NotConfigured => continue,
                    };
                    lines.push(format!("policy.{}.{}={value}", scope.slug(), def.id));
                }
            }
        }
        lines.sort();
        lines.join("\n")
    }

    pub fn from_text(text: &str) -> Result<(PolicySet, usize), PolicyError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(PolicyError::TextTooLong(text.len()));
        }
        let mut set = PolicySet::default();
        let mut skipped = 0usize;
        for line in text.lines() {
            parse_policy_line(&mut set, line, &mut skipped);
        }
        Ok((set, skipped))
    }

    /// Merge a parsed state into the set, most-restrictive
    /// against any existing entry for the pair. Returns
    /// whether the pair was already present (a duplicate).
    /// Parsed sets hold at most two entries per catalog
    /// policy, so the scan is catalog-bounded.
    fn merge_parsed(&mut self, scope: PolicyScope, def: &PolicyDef, state: PolicyState) -> bool {
        if let Some((_, _, current)) = self
            .entries
            .iter_mut()
            .find(|(s, id, _)| *s == scope && id == def.id)
        {
            if merge_rank(def, &state) < merge_rank(def, current) {
                *current = state;
            }
            true
        } else {
            self.entries.push((scope, def.id.to_string(), state));
            false
        }
    }
}

/// Exact canonical line: `policy.<scope>.<id>=<value>` with a
/// value `validate` accepts. This is the only line shape
/// that can set a permissive state.
fn parse_canonical_line(line: &str) -> Option<(PolicyScope, &'static PolicyDef, PolicyState)> {
    let (key, value) = line.split_once('=')?;
    let rest = key.strip_prefix("policy.")?;
    let (scope, id) = rest.split_once('.')?;
    let scope = PolicyScope::from_slug(scope)?;
    // Policy ids contain a dot themselves; `id` is
    // everything after the scope segment.
    let def = policy_def(id)?;
    let state = match value {
        "disabled" => PolicyState::Disabled,
        "enabled" => PolicyState::Enabled(None),
        _ => {
            let payload = value.strip_prefix("enabled:")?;
            // Judge by length before cloning the payload.
            if payload.len() > MAX_VALUE_LEN {
                return None;
            }
            PolicyState::Enabled(Some(payload.to_string()))
        }
    };
    validate(def, &state).ok()?;
    Some((scope, def, state))
}

/// Policies a non-canonical line recognizably names, by
/// folded spelling anywhere in the line (so a chained second
/// assignment is judged too). A scope-named target restricts
/// that scope; a scope-less target restricts both, since
/// either could be the one a later clear would reveal.
fn folded_targets(line: &str) -> Vec<(Option<PolicyScope>, &'static PolicyDef)> {
    let folded = fold_line(line);
    let mut targets = Vec::new();
    for def in POLICY_CATALOG {
        let id = fold_id(def.id);
        let mut scoped = false;
        for scope in [PolicyScope::Computer, PolicyScope::User] {
            let slug = scope.slug();
            if folded.contains(&format!("policy{slug}{id}"))
                || folded.contains(&format!("{slug}{id}"))
            {
                targets.push((Some(scope), def));
                scoped = true;
            }
        }
        if !scoped && (folded.contains(&format!("policy{id}")) || folded.contains(&id)) {
            targets.push((None, def));
        }
    }
    targets
}

/// Parse one config line. Canonical lines apply (duplicates
/// merge most-restrictive and count as skipped); every other
/// line that names a catalog policy tombstones it to
/// most-restrictive and counts as skipped, whatever value it
/// carries — a respelled or wrong-typed grant never grants,
/// and a respelled restriction still restricts. Lines naming
/// no catalog policy count as skipped. Blank lines and exact
/// `#` comments are the only lines ignored uncounted.
fn parse_policy_line(set: &mut PolicySet, raw_line: &str, skipped: &mut usize) {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with('#') {
        return;
    }
    if let Some((scope, def, state)) = parse_canonical_line(line) {
        if set.merge_parsed(scope, def, state) {
            *skipped = skipped.saturating_add(1);
        }
        return;
    }
    let targets = folded_targets(line);
    for (scope, def) in &targets {
        let tombstone = most_restrictive_state(def);
        match scope {
            Some(scope) => {
                set.merge_parsed(*scope, def, tombstone);
            }
            None => {
                set.merge_parsed(PolicyScope::Computer, def, tombstone.clone());
                set.merge_parsed(PolicyScope::User, def, tombstone);
            }
        }
    }
    *skipped = skipped.saturating_add(1);
}

/// Page preferences rendered as the Group Policy rows.
#[derive(Clone, PartialEq, Eq)]
pub struct PolicySettings {
    pub set: PolicySet,
    /// Scope the editor opens on.
    pub open_scope: PolicyScope,
}

impl std::fmt::Debug for PolicySettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PolicySettings {{ set: {:?}, open_scope: {:?} }}",
            self.set, self.open_scope
        )
    }
}

impl Default for PolicySettings {
    fn default() -> Self {
        PolicySettings {
            set: PolicySet::default(),
            open_scope: PolicyScope::Computer,
        }
    }
}

impl PolicySettings {
    pub fn to_text(&self) -> String {
        let mut lines = vec![format!("policy.open_scope={}", self.open_scope.slug())];
        let set = self.set.to_text();
        if !set.is_empty() {
            lines.push(set);
        }
        lines.join("\n")
    }

    /// Counted parse for the backend boundary: oversize is
    /// an error (never silently an empty, unconfigured set),
    /// a garbage or respelled scope is counted, duplicate
    /// scope lines keep the first and count, and corrupt or
    /// respelled policy lines tombstone their policy and add
    /// to the count so gates can fail closed.
    pub fn from_text_counted(text: &str) -> Result<(PolicySettings, usize), String> {
        if text.len() > MAX_TEXT_BYTES + 4096 {
            return Err(format!(
                "policy settings text is {} bytes (max {})",
                text.len(),
                MAX_TEXT_BYTES + 4096
            ));
        }
        let mut s = PolicySettings::default();
        let mut skipped = 0usize;
        let mut seen_open_scope = false;
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(("policy.open_scope", value)) = line.split_once('=') {
                match PolicyScope::from_slug(value.trim()) {
                    Some(scope) if !seen_open_scope => {
                        seen_open_scope = true;
                        s.open_scope = scope;
                    }
                    _ => skipped = skipped.saturating_add(1),
                }
                continue;
            }
            let before = skipped;
            parse_policy_line(&mut s.set, line, &mut skipped);
            if skipped == before && fold_line(line).contains("policyopenscope") {
                // Respelled open-scope key with no policy
                // target: counted, never applied. (A line
                // that also named a policy was already
                // counted once by the policy parse.)
                skipped = skipped.saturating_add(1);
            }
        }
        Ok((s, skipped))
    }

    /// Lossy convenience parse; backend uses counted. Even
    /// lossy, respelled or corrupt policy lines tombstone
    /// rather than dropping into unconfigured defaults, and
    /// oversize reads as the default set only here.
    pub fn from_text(text: &str) -> PolicySettings {
        Self::from_text_counted(text)
            .map(|(s, _)| s)
            .unwrap_or_default()
    }
}

// ------------------------------------------------------------ native rows

impl PolicySettings {
    /// Native Settings rows. The open-scope id matches the
    /// serialized text key; configured policies render as info
    /// rows with computer-over-user precedence stated. Rows
    /// come from the catalog via the resolved states, so a
    /// forged entry cannot mint a row, smuggle text into a
    /// row, or flood the row list past the catalog bound.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_choice, row_info};
        let states = resolved_states(&self.set);
        let configured = states
            .iter()
            .flat_map(|scope| scope.iter())
            .filter(|state| state.is_some())
            .count();
        let mut rows = vec![
            row_choice(
                "policy.open_scope",
                "Editor opens on",
                "Which scope the policy editor shows first; stored preference",
                &[("computer", "Computer"), ("user", "User")],
                self.open_scope.slug(),
            ),
            row_info(
                "policy.configured_count",
                "Configured policies",
                "Only policies Crabby actually honours are offered; computer scope wins over user scope",
                format!("{configured} configured"),
            ),
        ];
        for (slot, scope) in [PolicyScope::Computer, PolicyScope::User]
            .into_iter()
            .enumerate()
        {
            for (index, def) in POLICY_CATALOG.iter().enumerate() {
                if states[slot][index].is_some() {
                    rows.push(row_info(
                        &format!("policy.entry.{}.{}", scope.slug(), def.id),
                        def.id,
                        scope.label(),
                        "Configured".into(),
                    ));
                }
            }
        }
        rows
    }
}

/// Most forged entries the bounded digest and change counts
/// inspect. The catalog is small, so a valid set needs at
/// most two entries per catalog policy; anything beyond this
/// cap is reported as truncated instead of scanned. The
/// digest is a counts-only summary: `get`/`effective` remain
/// the authority and scan the whole list linearly, so a
/// restrictive entry past the digest window still governs
/// even when the digest reports truncation.
pub const MAX_SCANNED_POLICY_ENTRIES: usize = 64;

/// Counts-only digest of a policy set, computed over a
/// bounded prefix of its entries with the same tightening
/// `get` honours (duplicates merge most-restrictive, invalid
/// configured entries tombstone). Policy values are never
/// copied into the digest, so it is safe to log or announce.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyBoundedDigest {
    pub entries: usize,
    pub scanned_entries: usize,
    pub truncated: bool,
    pub computer_configured: usize,
    pub user_configured: usize,
    pub enabled: usize,
    pub disabled: usize,
    /// Catalog policies configured in both scopes with
    /// different tightened states, among scanned entries.
    pub shadowed: usize,
    /// Scanned entries that are unknown or not configured,
    /// and so never take effect.
    pub ineffective_entries: usize,
    /// Scanned entries repeating an earlier configured
    /// scope-and-policy pair.
    pub duplicate_entries: usize,
}

impl PolicyBoundedDigest {
    /// Fixed-label, counts-only announcement. No policy id
    /// or value from the set can appear in it.
    pub fn announcement(&self) -> String {
        format!(
            "Group policy: {} computer policies and {} user policies \
             configured; {} shadowed.",
            self.computer_configured, self.user_configured, self.shadowed,
        )
    }
}

/// Signed count changes between two policy sets, derived
/// from their bounded scans. Counts only: no ids or values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyChangeCounts {
    pub computer_configured_delta: i64,
    pub user_configured_delta: i64,
    /// Catalog policies whose effective state differs.
    pub effective_changed: usize,
    /// Catalog policies that gained an effective state.
    pub became_configured: usize,
    /// Catalog policies that lost their effective state.
    pub became_unconfigured: usize,
    /// Catalog policies whose winning scope differs.
    pub winner_scope_changed: usize,
}

impl PolicyChangeCounts {
    pub fn is_unchanged(&self) -> bool {
        *self == PolicyChangeCounts::default()
    }
}

/// Tightened state per catalog policy, per scope, from the
/// capped entry prefix, duplicates merged most-restrictive.
/// Index-aligned with `POLICY_CATALOG`; the outer array is
/// `[computer, user]`.
fn capped_policy_states(set: &PolicySet) -> [[Option<PolicyState>; POLICY_CATALOG.len()]; 2] {
    let mut states: [[Option<PolicyState>; POLICY_CATALOG.len()]; 2] =
        std::array::from_fn(|_| std::array::from_fn(|_| None));
    for (scope, id, state) in set.entries.iter().take(MAX_SCANNED_POLICY_ENTRIES) {
        if !state.is_configured() {
            continue;
        }
        let Some(index) = catalog_index(id) else {
            continue;
        };
        let def = &POLICY_CATALOG[index];
        let Some(candidate) = candidate_state(def, state) else {
            continue;
        };
        let cell = &mut states[scope.slot()][index];
        let wins = match cell {
            None => true,
            Some(current) => merge_rank(def, &candidate) < merge_rank(def, current),
        };
        if wins {
            *cell = Some(candidate);
        }
    }
    states
}

fn capped_effective(
    states: &[[Option<PolicyState>; POLICY_CATALOG.len()]; 2],
    index: usize,
) -> (Option<&PolicyState>, Option<PolicyScope>) {
    if let Some(state) = &states[0][index] {
        return (Some(state), Some(PolicyScope::Computer));
    }
    if let Some(state) = &states[1][index] {
        return (Some(state), Some(PolicyScope::User));
    }
    (None, None)
}

impl PolicySet {
    /// Bounded digest: at most `MAX_SCANNED_POLICY_ENTRIES`
    /// entries are inspected, however long the forged entry
    /// list is.
    pub fn bounded_digest(&self) -> PolicyBoundedDigest {
        let states = capped_policy_states(self);
        let mut digest = PolicyBoundedDigest {
            entries: self.entries.len(),
            scanned_entries: self.entries.len().min(MAX_SCANNED_POLICY_ENTRIES),
            truncated: self.entries.len() > MAX_SCANNED_POLICY_ENTRIES,
            ..PolicyBoundedDigest::default()
        };
        for (slot, scope_states) in states.iter().enumerate() {
            for state in scope_states.iter().flatten() {
                if slot == 0 {
                    digest.computer_configured += 1;
                } else {
                    digest.user_configured += 1;
                }
                match state {
                    PolicyState::Enabled(_) => digest.enabled += 1,
                    PolicyState::Disabled => digest.disabled += 1,
                    PolicyState::NotConfigured => {}
                }
            }
        }
        for index in 0..POLICY_CATALOG.len() {
            if let (Some(computer), Some(user)) = (&states[0][index], &states[1][index]) {
                if computer != user {
                    digest.shadowed += 1;
                }
            }
        }
        let mut seen: Vec<(PolicyScope, usize)> = Vec::new();
        for (scope, id, state) in self.entries.iter().take(MAX_SCANNED_POLICY_ENTRIES) {
            let effective_index = if state.is_configured() {
                catalog_index(id)
            } else {
                None
            };
            match effective_index {
                Some(index) if seen.contains(&(*scope, index)) => {
                    digest.duplicate_entries += 1;
                }
                Some(index) => seen.push((*scope, index)),
                None => digest.ineffective_entries += 1,
            }
        }
        digest
    }

    /// Count changes from `self` to `other`, via each set's
    /// bounded scan. Deterministic and total for empty or
    /// oversized forged entry lists.
    pub fn change_counts(&self, other: &PolicySet) -> PolicyChangeCounts {
        let before_states = capped_policy_states(self);
        let after_states = capped_policy_states(other);
        let count = |states: &[[Option<PolicyState>; POLICY_CATALOG.len()]; 2], slot: usize| {
            states[slot].iter().flatten().count()
        };
        let delta = |before: usize, after: usize| {
            let before = i64::try_from(before).unwrap_or(i64::MAX);
            let after = i64::try_from(after).unwrap_or(i64::MAX);
            after.saturating_sub(before)
        };
        let mut change = PolicyChangeCounts {
            computer_configured_delta: delta(count(&before_states, 0), count(&after_states, 0)),
            user_configured_delta: delta(count(&before_states, 1), count(&after_states, 1)),
            ..PolicyChangeCounts::default()
        };
        for index in 0..POLICY_CATALOG.len() {
            let (before, before_scope) = capped_effective(&before_states, index);
            let (after, after_scope) = capped_effective(&after_states, index);
            if before != after {
                change.effective_changed += 1;
            }
            match (before, after) {
                (None, Some(_)) => change.became_configured += 1,
                (Some(_), None) => change.became_unconfigured += 1,
                _ => {}
            }
            if before_scope != after_scope {
                change.winner_scope_changed += 1;
            }
        }
        change
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computer_scope_wins_and_shadowing_reported() {
        let mut set = PolicySet::default();
        set.set(
            PolicyScope::User,
            "privacy.telemetry",
            PolicyState::Enabled(None),
        )
        .unwrap();
        let (state, scope) = set.effective("privacy.telemetry");
        assert_eq!(state, PolicyState::Enabled(None));
        assert_eq!(scope, Some(PolicyScope::User));
        set.set(
            PolicyScope::Computer,
            "privacy.telemetry",
            PolicyState::Disabled,
        )
        .unwrap();
        let (state, scope) = set.effective("privacy.telemetry");
        assert_eq!(state, PolicyState::Disabled);
        assert_eq!(scope, Some(PolicyScope::Computer));
        assert_eq!(set.shadowed(), vec!["privacy.telemetry".to_string()]);
        // Clearing computer scope un-shadows the user entry.
        set.set(
            PolicyScope::Computer,
            "privacy.telemetry",
            PolicyState::NotConfigured,
        )
        .unwrap();
        assert!(set.shadowed().is_empty());
        assert_eq!(set.configured_count(PolicyScope::Computer), 0);
    }

    #[test]
    fn value_validation_per_kind() {
        let mut set = PolicySet::default();
        assert!(matches!(
            set.set(PolicyScope::User, "nope", PolicyState::Disabled),
            Err(PolicyError::UnknownPolicy(_))
        ));
        assert!(matches!(
            set.set(
                PolicyScope::User,
                "update.channel",
                PolicyState::Enabled(None)
            ),
            Err(PolicyError::ValueRequired(_))
        ));
        assert!(matches!(
            set.set(
                PolicyScope::User,
                "update.channel",
                PolicyState::Enabled(Some("nightly".into()))
            ),
            Err(PolicyError::ValueNotAllowed { .. })
        ));
        assert!(matches!(
            set.set(
                PolicyScope::User,
                "security.lock-timeout",
                PolicyState::Enabled(Some("9999".into()))
            ),
            Err(PolicyError::ValueOutOfRange { .. })
        ));
        assert!(matches!(
            set.set(
                PolicyScope::User,
                "agent.access",
                PolicyState::Enabled(Some("yes".into()))
            ),
            Err(PolicyError::ValueNotAllowed { .. })
        ));
        set.set(
            PolicyScope::User,
            "update.channel",
            PolicyState::Enabled(Some("preview".into())),
        )
        .unwrap();
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut s = PolicySettings::default();
        s.set
            .set(
                PolicyScope::Computer,
                "security.lock-timeout",
                PolicyState::Enabled(Some("15".into())),
            )
            .unwrap();
        s.set
            .set(PolicyScope::User, "agent.access", PolicyState::Disabled)
            .unwrap();
        assert_eq!(PolicySettings::from_text(&s.to_text()), s);
        let (set, skipped) = PolicySet::from_text(
            "policy.user.agent.access=disabled\npolicy.user.bogus=disabled\ngarbage",
        )
        .unwrap();
        assert_eq!(set.entries.len(), 1);
        assert_eq!(skipped, 2);
        assert!(PolicySet::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }

    #[test]
    fn rows_keep_text_key() {
        let rows = PolicySettings::default().rows();
        assert!(rows.iter().any(|r| r.id == "policy.open_scope"));
    }

    #[test]
    fn counted_parse_corrupt_lines_and_oversize() {
        // Wrong-typed value for a known policy tombstones it
        // most-restrictive and still counts as corrupt.
        let (s, skipped) = PolicySettings::from_text_counted(
            "policy.open_scope=banana\npolicy.computer.agent.access=banana\n",
        )
        .unwrap();
        assert_eq!(skipped, 2);
        assert_eq!(s.set.effective("agent.access").0, PolicyState::Disabled);
        assert!(PolicySettings::from_text_counted(&"x".repeat(MAX_TEXT_BYTES + 4097)).is_err());
        // A valid disabled policy parses clean.
        let (s, skipped) =
            PolicySettings::from_text_counted("policy.computer.agent.access=disabled\n").unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(s.set.effective("agent.access").0, PolicyState::Disabled);
    }

    #[test]
    fn duplicate_policy_lines_merge_most_restrictive_both_orders() {
        for text in [
            "policy.computer.agent.access=disabled\npolicy.computer.agent.access=enabled\n",
            "policy.computer.agent.access=enabled\npolicy.computer.agent.access=disabled\n",
        ] {
            let (set, skipped) = PolicySet::from_text(text).unwrap();
            assert!(skipped >= 1, "duplicate must count, got {skipped}");
            assert_eq!(
                set.effective("agent.access").0,
                PolicyState::Disabled,
                "most-restrictive duplicate must stand: {text}"
            );
        }
        // Require-style: Enabled is the restrictive side.
        for text in [
            "policy.computer.agent.confirm-sensitive=enabled\npolicy.computer.agent.confirm-sensitive=disabled\n",
            "policy.computer.agent.confirm-sensitive=disabled\npolicy.computer.agent.confirm-sensitive=enabled\n",
        ] {
            let (set, skipped) = PolicySet::from_text(text).unwrap();
            assert!(skipped >= 1);
            assert_eq!(
                set.effective("agent.confirm-sensitive").0,
                PolicyState::Enabled(None)
            );
        }
        // Choice and number duplicates merge by looseness.
        let (set, _) = PolicySet::from_text(
            "policy.user.privacy.location=enabled:system-wide\npolicy.user.privacy.location=enabled:apps-only\n",
        )
        .unwrap();
        assert_eq!(
            set.effective("privacy.location").0,
            PolicyState::Enabled(Some("apps-only".into()))
        );
        let (set, _) = PolicySet::from_text(
            "policy.user.security.lock-timeout=enabled:240\npolicy.user.security.lock-timeout=enabled:5\n",
        )
        .unwrap();
        assert_eq!(
            set.effective("security.lock-timeout").0,
            PolicyState::Enabled(Some("5".into()))
        );
        let (set, _) = PolicySet::from_text(
            "policy.user.update.active-hours=enabled:1\npolicy.user.update.active-hours=enabled:18\n",
        )
        .unwrap();
        assert_eq!(
            set.effective("update.active-hours").0,
            PolicyState::Enabled(Some("18".into()))
        );
        let (settings, skipped) = PolicySettings::from_text_counted(
            "policy.open_scope=user\npolicy.open_scope=computer\n",
        )
        .unwrap();
        assert!(skipped >= 1);
        assert_eq!(settings.open_scope, PolicyScope::User);
    }

    #[test]
    fn forged_entries_cannot_inject_policy_lines() {
        let mut set = PolicySet::default();
        set.entries.push((
            PolicyScope::Computer,
            "agent.access".into(),
            PolicyState::Enabled(Some("x\npolicy.computer.agent.access=enabled".into())),
        ));
        // The invalid configured entry tightens to Disabled,
        // and serialization carries only that tightened line.
        assert_eq!(set.effective("agent.access").0, PolicyState::Disabled);
        assert_eq!(set.to_text(), "policy.computer.agent.access=disabled");
        let (reloaded, skipped) = PolicySet::from_text(&set.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(reloaded.effective("agent.access").0, PolicyState::Disabled);
    }
}

#[cfg(test)]
mod digest_tests {
    use super::*;

    #[test]
    fn bounded_digest_empty_and_counts_only() {
        let empty = PolicySet::default();
        assert_eq!(empty.bounded_digest(), PolicyBoundedDigest::default());
        assert!(empty.change_counts(&empty).is_unchanged());

        let mut set = PolicySet::default();
        set.set(
            PolicyScope::Computer,
            "privacy.location",
            PolicyState::Enabled(Some("apps-only".into())),
        )
        .unwrap();
        set.set(PolicyScope::User, "privacy.location", PolicyState::Disabled)
            .unwrap();
        let digest = set.bounded_digest();
        assert_eq!(digest.computer_configured, 1);
        assert_eq!(digest.user_configured, 1);
        assert_eq!(digest.enabled, 1);
        assert_eq!(digest.disabled, 1);
        assert_eq!(digest.shadowed, 1);
        assert!(!digest.announcement().contains("apps-only"));
        assert!(!format!("{digest:?}").contains("apps-only"));
    }

    #[test]
    fn bounded_digest_caps_oversized_forged_entries() {
        let mut set = PolicySet::default();
        for _ in 0..(MAX_SCANNED_POLICY_ENTRIES + 10) {
            set.entries.push((
                PolicyScope::Computer,
                "agent.access".into(),
                PolicyState::Enabled(Some("secret-value-xyz".into())),
            ));
        }
        set.entries.push((
            PolicyScope::User,
            "unknown.policy".into(),
            PolicyState::Disabled,
        ));
        let digest = set.bounded_digest();
        assert_eq!(digest.entries, MAX_SCANNED_POLICY_ENTRIES + 11);
        assert_eq!(digest.scanned_entries, MAX_SCANNED_POLICY_ENTRIES);
        assert!(digest.truncated);
        // Invalid configured entries tombstone to Disabled;
        // repeats inside the window are duplicates.
        assert_eq!(digest.computer_configured, 1);
        assert_eq!(digest.disabled, 1);
        assert_eq!(digest.duplicate_entries, MAX_SCANNED_POLICY_ENTRIES - 1);
        assert_eq!(digest.ineffective_entries, 0);
        assert!(!format!("{digest:?}").contains("secret"));

        let mut duplicates = PolicySet::default();
        for _ in 0..5 {
            duplicates.entries.push((
                PolicyScope::User,
                "privacy.telemetry".into(),
                PolicyState::Disabled,
            ));
        }
        let digest = duplicates.bounded_digest();
        assert_eq!(digest.user_configured, 1);
        assert_eq!(digest.duplicate_entries, 4);
    }

    #[test]
    fn change_counts_tracks_effective_and_winner_changes() {
        let mut before = PolicySet::default();
        before
            .set(
                PolicyScope::User,
                "privacy.telemetry",
                PolicyState::Enabled(None),
            )
            .unwrap();
        let mut after = PolicySet::default();
        after
            .set(
                PolicyScope::Computer,
                "privacy.telemetry",
                PolicyState::Disabled,
            )
            .unwrap();
        after
            .set(
                PolicyScope::User,
                "update.channel",
                PolicyState::Enabled(Some("preview".into())),
            )
            .unwrap();
        let change = before.change_counts(&after);
        assert_eq!(change.computer_configured_delta, 1);
        assert_eq!(change.user_configured_delta, 0);
        assert_eq!(change.effective_changed, 2);
        assert_eq!(change.became_configured, 1);
        assert_eq!(change.became_unconfigured, 0);
        assert_eq!(change.winner_scope_changed, 2);
        assert_eq!(after.change_counts(&before).became_unconfigured, 1);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn catalog_invariants_and_backlog() {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("real-hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("Windows/macOS/Linux"));
        assert!(TESTING_BACKLOG_OWED.contains("not claimed done"));
        let mut folded_ids = Vec::new();
        for def in POLICY_CATALOG {
            assert!(!folded_ids.contains(&fold_id(def.id)), "folded id clash");
            folded_ids.push(fold_id(def.id));
            // The tombstone is valid and no valid state is
            // looser-ranked below it.
            let tombstone = most_restrictive_state(def);
            assert!(validate(def, &tombstone).is_ok(), "{}", def.id);
            for state in [
                PolicyState::NotConfigured,
                PolicyState::Disabled,
                PolicyState::Enabled(None),
            ] {
                assert!(
                    looseness(def, &tombstone) <= looseness(def, &state),
                    "{} tombstone not most restrictive vs {state:?}",
                    def.id
                );
            }
            match def.kind {
                PolicyKind::Choice(choices) => {
                    assert!(!choices.is_empty());
                    for (i, choice) in choices.iter().enumerate() {
                        assert!(!choices[..i].contains(choice));
                        let state = PolicyState::Enabled(Some(choice.to_string()));
                        assert!(validate(def, &state).is_ok());
                        assert!(looseness(def, &tombstone) <= looseness(def, &state));
                    }
                }
                PolicyKind::Number { min, max } => {
                    assert!(min <= max);
                    for n in [min, max] {
                        let state = PolicyState::Enabled(Some(n.to_string()));
                        assert!(validate(def, &state).is_ok());
                        assert!(looseness(def, &tombstone) <= looseness(def, &state));
                    }
                }
                PolicyKind::Toggle => {}
            }
        }
    }

    #[test]
    fn benign_catalog_states_round_trip_exactly() {
        for def in POLICY_CATALOG {
            let states: Vec<PolicyState> = match def.kind {
                PolicyKind::Toggle => {
                    vec![PolicyState::Enabled(None), PolicyState::Disabled]
                }
                PolicyKind::Choice(choices) => choices
                    .iter()
                    .map(|c| PolicyState::Enabled(Some(c.to_string())))
                    .chain([PolicyState::Disabled])
                    .collect(),
                PolicyKind::Number { min, max } => vec![
                    PolicyState::Enabled(Some(min.to_string())),
                    PolicyState::Enabled(Some(max.to_string())),
                    PolicyState::Disabled,
                ],
            };
            for state in states {
                let mut settings = PolicySettings::default();
                settings.open_scope = PolicyScope::User;
                settings
                    .set
                    .set(PolicyScope::Computer, def.id, state.clone())
                    .unwrap();
                let text = settings.to_text();
                let (reloaded, skipped) = PolicySettings::from_text_counted(&text).unwrap();
                assert_eq!(skipped, 0, "{text}");
                assert_eq!(reloaded, settings, "{text}");
                // Benign labels are exact.
                if let PolicyState::Enabled(Some(v)) = &state {
                    assert_eq!(state.label(), format!("Enabled ({v})"));
                }
            }
        }
    }

    #[test]
    fn folded_keys_restrict_never_grant() {
        // Every respelling of a granting line tombstones the
        // allow-style policy to Disabled and counts corrupt;
        // every respelling of a restrictive line also lands
        // Disabled. Recognition never grants.
        let grant_spellings = [
            "POLICY.COMPUTER.AGENT.ACCESS=enabled",
            "policy . computer . agent . access = enabled",
            "policy/computer/agent/access:enabled",
            "ｐｏｌｉｃｙ．ｃｏｍｐｕｔｅｒ．ａｇｅｎｔ．ａｃｃｅｓｓ＝ｅｎａｂｌｅｄ",
            "policy.computer.agent\u{200b}.access=enabled",
            "policy.computer.a\u{0301}gent.access=enabled",
            "policy.computer.ⓐgent.access=enabled",
            "policy.computer.\u{0430}gent.access=enabled",
            "policy.computer.4gent.4ccess=enabled",
            "%70olicy.computer.agent.access=enabled",
            "%2570olicy.computer.agent.access=enabled",
            "&#112;olicy.computer.agent.access=enabled",
            "&#x70;olicy.computer.agent.access=enabled",
            "policycomputeragentaccess=enabled",
            "computer.agent.access=enabled",
            "agent.access=enabled",
            "policy.computer.agent.access",
            "policy.computer.agent.access=true",
            "policy.computer.agent.access=on",
            "policy.computer.agent.access=1",
            "policy.computer.agent.access=enabled:yes",
            "policy.computer.agent.access=banana",
        ];
        for line in grant_spellings {
            let (set, skipped) = PolicySet::from_text(line).unwrap();
            assert_eq!(skipped, 1, "{line}");
            assert_eq!(
                set.effective("agent.access").0,
                PolicyState::Disabled,
                "respelled grant must tombstone: {line}"
            );
        }
        // Scope-less recognition restricts both scopes, so a
        // later clear of one cannot reveal a grant.
        let (set, _) = PolicySet::from_text("agent.access=enabled").unwrap();
        assert_eq!(
            set.get(PolicyScope::Computer, "agent.access"),
            PolicyState::Disabled
        );
        assert_eq!(
            set.get(PolicyScope::User, "agent.access"),
            PolicyState::Disabled
        );
        // Require-style: a respelled Disabled tombstones to
        // Enabled, the restrictive side.
        for line in [
            "POLICY.COMPUTER.AGENT.CONFIRM-SENSITIVE=disabled",
            "policy.computer.agent.confirm-sensitive=false",
            "policy.computer.agent.confirm-sensitive=off",
            "policy.computer.agent.confirm-sensitive=0",
        ] {
            let (set, skipped) = PolicySet::from_text(line).unwrap();
            assert_eq!(skipped, 1, "{line}");
            assert_eq!(
                set.effective("agent.confirm-sensitive").0,
                PolicyState::Enabled(None),
                "{line}"
            );
        }
        // Choice/number wrong-typed or respelled grants
        // tombstone to the most-restrictive value.
        for (line, id, expected) in [
            (
                "policy.user.privacy.location=enabled: system-wide",
                "privacy.location",
                PolicyState::Enabled(Some("off".into())),
            ),
            (
                "policy.user.privacy.location=enabled",
                "privacy.location",
                PolicyState::Enabled(Some("off".into())),
            ),
            (
                "policy.user.update.channel=enabled:nightly",
                "update.channel",
                PolicyState::Enabled(Some("stable".into())),
            ),
            (
                "policy.user.security.lock-timeout=enabled:9999",
                "security.lock-timeout",
                PolicyState::Enabled(Some("1".into())),
            ),
            (
                "policy.user.security.lock-timeout=enabled:banana",
                "security.lock-timeout",
                PolicyState::Enabled(Some("1".into())),
            ),
            (
                "policy.user.update.active-hours=enabled",
                "update.active-hours",
                PolicyState::Enabled(Some("18".into())),
            ),
        ] {
            let (set, skipped) = PolicySet::from_text(line).unwrap();
            assert_eq!(skipped, 1, "{line}");
            assert_eq!(set.effective(id).0, expected, "{line}");
        }
        // A canonical grant followed by a respelled line
        // still ends restricted, and vice versa.
        for text in [
            "policy.computer.agent.access=enabled\nPOLICY.COMPUTER.AGENT.ACCESS=enabled\n",
            "POLICY.COMPUTER.AGENT.ACCESS=enabled\npolicy.computer.agent.access=enabled\n",
        ] {
            let (set, skipped) = PolicySet::from_text(text).unwrap();
            assert!(skipped >= 1, "{text}");
            assert_eq!(set.effective("agent.access").0, PolicyState::Disabled);
        }
        // Chained second assignment on one line is judged.
        let (set, skipped) = PolicySet::from_text(
            "policy.computer.privacy.telemetry=enabled;policy.computer.agent.access=enabled",
        )
        .unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(set.effective("agent.access").0, PolicyState::Disabled);
        assert_eq!(set.effective("privacy.telemetry").0, PolicyState::Disabled);
        // Respelled open-scope is counted, never applied.
        let (settings, skipped) =
            PolicySettings::from_text_counted("POLICY.OPEN_SCOPE=user\n").unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(settings.open_scope, PolicyScope::Computer);
    }

    #[test]
    fn identity_refusal_and_validated_transitions() {
        let mut set = PolicySet::default();
        set.set(PolicyScope::User, "agent.access", PolicyState::Disabled)
            .unwrap();
        let before = set.clone();
        // Respelled identities are refused, never sanitized
        // into the catalog id, and leave the set untouched.
        for id in [
            "AGENT.ACCESS",
            "agent . access",
            "agent\u{200b}.access",
            "4gent.access",
            "",
            "\u{3164}",
        ] {
            assert!(
                matches!(
                    set.set(PolicyScope::User, id, PolicyState::Enabled(None)),
                    Err(PolicyError::UnknownPolicy(_))
                ),
                "{id:?}"
            );
            assert_eq!(set, before);
            assert_eq!(set.get(PolicyScope::User, id), PolicyState::NotConfigured);
        }
        // Invalid states are refused before mutation,
        // including invisible-material values.
        for state in [
            PolicyState::Enabled(Some("yes".into())),
            PolicyState::Enabled(Some("\u{200b}".into())),
            PolicyState::Enabled(Some("x".repeat(MAX_VALUE_LEN + 1))),
        ] {
            assert!(set.set(PolicyScope::User, "agent.access", state).is_err());
            assert_eq!(set, before);
        }
        // A successful write compacts forged duplicates to
        // the tightened state and preserves restrictions.
        set.entries.push((
            PolicyScope::Computer,
            "privacy.telemetry".into(),
            PolicyState::Enabled(None),
        ));
        set.entries.push((
            PolicyScope::Computer,
            "privacy.telemetry".into(),
            PolicyState::Disabled,
        ));
        set.entries.push((
            PolicyScope::Computer,
            "unknown.policy".into(),
            PolicyState::Enabled(None),
        ));
        set.set(PolicyScope::User, "update.channel", PolicyState::Disabled)
            .unwrap();
        assert!(set.entries.len() <= POLICY_CATALOG.len() * 2);
        assert_eq!(set.effective("privacy.telemetry").0, PolicyState::Disabled);
        assert_eq!(set.effective("agent.access").0, PolicyState::Disabled);
    }

    #[test]
    fn forged_duplicates_merge_most_restrictive_both_orders() {
        for entries in [
            vec![PolicyState::Enabled(None), PolicyState::Disabled],
            vec![PolicyState::Disabled, PolicyState::Enabled(None)],
            // Invalid configured entry tombstones over a grant.
            vec![
                PolicyState::Enabled(None),
                PolicyState::Enabled(Some("junk".into())),
            ],
        ] {
            let mut set = PolicySet::default();
            for state in entries {
                set.entries
                    .push((PolicyScope::Computer, "agent.access".into(), state));
            }
            assert_eq!(set.effective("agent.access").0, PolicyState::Disabled);
            assert_eq!(set.to_text(), "policy.computer.agent.access=disabled");
        }
    }

    #[test]
    fn credential_material_never_echoed() {
        // Every authority spelling: assignment, bearer/basic,
        // userinfo, split, leet, entity, percent, fullwidth,
        // planted marker/junk around the secret. No render
        // surface may carry any of it.
        let secrets = [
            "password=hunter2secret",
            "Bearer hunter2secret",
            "Basic aHVudGVyMnNlY3JldA==",
            "https://user:hunter2secret@example.invalid/",
            "hunter2 secret",
            "p4ssw0rd=hunter2secret",
            "password&#61;hunter2secret",
            "password%3Dhunter2secret",
            "ｐａｓｓｗｏｒｄ＝hunter2secret",
            "[redacted] hunter2secret",
            "junkjunk hunter2secret junkjunk",
            "hunter2secret",
        ];
        for secret in secrets {
            let state = PolicyState::Enabled(Some(secret.into()));
            assert!(!state.label().contains("hunter"), "{secret}");
            assert!(!format!("{state:?}").contains("hunter"), "{secret}");
            let mut set = PolicySet::default();
            set.entries
                .push((PolicyScope::Computer, secret.into(), state.clone()));
            set.entries
                .push((PolicyScope::Computer, "agent.access".into(), state));
            let settings = PolicySettings {
                set: set.clone(),
                open_scope: PolicyScope::Computer,
            };
            let rows = settings.rows();
            let rendered = format!(
                "{set:?} {settings:?} {} {:?} {:?}",
                set.to_text(),
                set.bounded_digest().announcement(),
                rows.iter()
                    .map(|r| format!("{} {} {}", r.id, r.label, r.desc))
                    .collect::<Vec<_>>()
            );
            assert!(!rendered.contains("hunter"), "{secret}: {rendered}");
            assert!(!rendered.contains("secret"), "{secret}: {rendered}");
            // Errors store bounded and render redacted.
            let mut fresh = PolicySet::default();
            let err = fresh
                .set(
                    PolicyScope::User,
                    "update.channel",
                    PolicyState::Enabled(Some(secret.into())),
                )
                .unwrap_err();
            assert!(!format!("{err} {err:?}").contains("hunter"), "{secret}");
            let err = fresh
                .set(PolicyScope::User, secret, PolicyState::Disabled)
                .unwrap_err();
            assert!(!format!("{err} {err:?}").contains("hunter"), "{secret}");
        }
        // Split across two forged entries: neither half rides
        // Debug, rows, or serialization.
        let mut set = PolicySet::default();
        set.entries.push((
            PolicyScope::Computer,
            "hunter2".into(),
            PolicyState::Enabled(Some("secret".into())),
        ));
        set.entries.push((
            PolicyScope::User,
            "secret".into(),
            PolicyState::Enabled(Some("hunter2".into())),
        ));
        let rendered = format!("{set:?} {}", set.to_text());
        assert!(!rendered.contains("hunter"), "{rendered}");
        assert!(!rendered.contains("secret"), "{rendered}");
    }

    #[test]
    fn bounded_render_debug_and_floods() {
        let flood = "x".repeat(200_000);
        let state = PolicyState::Enabled(Some(flood.clone()));
        assert!(state.label().len() < 80);
        assert!(format!("{state:?}").len() < 80);
        // Error construction judges by length: the stored
        // value is a placeholder, not a flood clone.
        let mut set = PolicySet::default();
        let err = set
            .set(
                PolicyScope::User,
                "security.lock-timeout",
                PolicyState::Enabled(Some("9".repeat(200_000))),
            )
            .unwrap_err();
        match &err {
            PolicyError::ValueNotAllowed { value, .. } => {
                assert!(value.len() < 80, "stored flood clone: {}", value.len());
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(format!("{err} {err:?}").len() < 200);
        let err = set
            .set(PolicyScope::User, &flood, PolicyState::Disabled)
            .unwrap_err();
        assert!(format!("{err} {err:?}").len() < 200);
        // Forged entry flood: junk cannot shield the
        // restrictive entry at the end, output stays
        // catalog-bounded, Debug stays bounded.
        let mut forged = PolicySet::default();
        for i in 0..20_000 {
            forged.entries.push((
                PolicyScope::Computer,
                format!("unknown.{i}"),
                PolicyState::Enabled(Some("junk".into())),
            ));
        }
        forged.entries.push((
            PolicyScope::Computer,
            "agent.access".into(),
            PolicyState::Enabled(None),
        ));
        forged.entries.push((
            PolicyScope::Computer,
            "agent.access".into(),
            PolicyState::Disabled,
        ));
        assert_eq!(forged.effective("agent.access").0, PolicyState::Disabled);
        assert_eq!(forged.to_text(), "policy.computer.agent.access=disabled");
        assert!(format!("{forged:?}").len() < 900);
        let settings = PolicySettings {
            set: forged,
            open_scope: PolicyScope::Computer,
        };
        assert!(settings.rows().len() <= POLICY_CATALOG.len() * 2 + 2);
        // Invisible padding cannot shield a folded target,
        // and aggregate text caps hold.
        let padded = format!(
            "{}{}",
            "\u{200b}".repeat(10_000),
            "POLICY.COMPUTER.AGENT.ACCESS=enabled"
        );
        let (parsed, skipped) = PolicySet::from_text(&padded).unwrap();
        assert_eq!(skipped, 1);
        assert_eq!(parsed.effective("agent.access").0, PolicyState::Disabled);
        let many = "policy.computer.agent.access=enabled\n".repeat(5_000);
        assert!(PolicySet::from_text(&many).is_err());
        assert!(PolicySettings::from_text_counted(&many).is_err());
        // Duplicate flood inside the cap merges and counts.
        let dup = "policy.computer.agent.access=enabled\n".repeat(100)
            + "policy.computer.agent.access=disabled\n";
        let (parsed, skipped) = PolicySet::from_text(&dup).unwrap();
        assert_eq!(skipped, 100);
        assert_eq!(parsed.effective("agent.access").0, PolicyState::Disabled);
        assert_eq!(parsed.entries.len(), 1);
    }

    #[test]
    fn serializer_reparses_tightened_forged_state() {
        let mut set = PolicySet::default();
        // One forged entry per catalog policy, all invalid
        // configured states, plus unknown and duplicate junk.
        for def in POLICY_CATALOG {
            set.entries.push((
                PolicyScope::Computer,
                def.id.into(),
                PolicyState::Enabled(Some("not-a-value\npolicy.user.agent.access=enabled".into())),
            ));
            set.entries.push((
                PolicyScope::User,
                def.id.into(),
                PolicyState::Enabled(Some("also-not-a-value".into())),
            ));
        }
        set.entries.push((
            PolicyScope::Computer,
            "unknown.policy".into(),
            PolicyState::Enabled(None),
        ));
        let text = set.to_text();
        assert!(text.len() <= MAX_TEXT_BYTES);
        assert_eq!(text.lines().count(), POLICY_CATALOG.len() * 2);
        let (reloaded, skipped) = PolicySet::from_text(&text).unwrap();
        assert_eq!(skipped, 0, "{text}");
        for def in POLICY_CATALOG {
            assert_eq!(
                reloaded.effective(def.id).0,
                most_restrictive_state(def),
                "{}",
                def.id
            );
            assert_eq!(reloaded.to_text(), text);
        }
        // Settings serialization reparses clean too.
        let settings = PolicySettings {
            set,
            open_scope: PolicyScope::User,
        };
        let (reloaded, skipped) = PolicySettings::from_text_counted(&settings.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(reloaded.open_scope, PolicyScope::User);
    }
}
