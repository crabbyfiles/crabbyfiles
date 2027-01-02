//! Settings Leap-11: versioned settings bundle (v2) with
//! per-page inclusion, conflict/merge policy, dry-run migration
//! planning, rollback snapshots, and profile migration.
//!
//! What already existed: `settings_bundle` exports/imports the
//! whole settings document as a v1 text file (merge-only, no page
//! selection, no conflict policy, no rollback) and
//! `settings_profiles` imports one named profile at a time.
//! `notification_center_model` already groups/snoozes/coalesces.
//! This module is the missing migration layer above those:
//!
//! - **Bundle v2**: deterministic text format with a header,
//!   declared pages, typed entries grouped by Settings page,
//!   explicit deletion tombstones, embedded named profiles, and
//!   an FNV-1a integrity checksum (corruption detection only; it
//!   is not a signature and proves nothing about the sender).
//! - **Per-page inclusion** on both export and import, so a user
//!   can move only Display + Personalization to a new machine.
//! - **Conflict/merge policy**: prefer incoming, prefer current
//!   (fill gaps only), or fail on conflict, with per-page
//!   overrides and optional replace-page semantics (keys absent
//!   from the bundle are deleted) gated behind an explicit
//!   allow-deletions flag.
//! - **Dry-run plan first**: `plan_import` never mutates; the
//!   plan lists every set/delete/skip with old and new values,
//!   conflicts, refusals and per-page counts. `apply_plan`
//!   refuses a blocked plan and returns a rollback snapshot of
//!   exactly the touched keys; `rollback` restores them
//!   (including re-adding deleted and removing added keys).
//! - **Profile migration**: bundle profiles planned against an
//!   existing `ProfileStore` with skip/replace/merge/rename
//!   conflict policies.
//! - **Version migration**: v1 whole-document exports convert to
//!   v2; future versions and downgrades are refused honestly.
//!
//! Hostile-input rules (bundles are untrusted files): hard caps
//! on bytes/lines/line length/entries/profiles/keys, strict
//! percent-unescaping, page-spoofing entries refused (an entry's
//! declared page must match the page its key belongs to and must
//! be declared in the bundle), duplicate keys with differing
//! values refused, sensitive keys (see
//! `settings_bundle::is_sensitive_key`) refused for set, delete
//! and profile values alike, known core keys semantically
//! validated through the existing `settings_bundle` import
//! validation, and profile names rejected when path-shaped
//! (`../`, separators, drive/reserved names) so a profile name
//! can never become a filesystem path downstream.
//!
//! Pure Rust, no new dependencies, no telemetry, no emojis. The
//! integrator owns file dialogs and writing the resulting
//! `Config` through the normal settings path.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use foundation::{Config, ConfigValue};

use crate::settings_bundle::{self, is_sensitive_key};
use crate::settings_profiles::{ProfileStore, SettingsProfile, MAX_KEYS_PER_PROFILE, MAX_PROFILES};

pub const BUNDLE_HEADER: &str = "# Crabby Settings bundle v2";
pub const BUNDLE_VERSION: u32 = 2;
pub const MIN_SUPPORTED_VERSION: u32 = 1;
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;
pub const MAX_BUNDLE_LINES: usize = 20_000;
pub const MAX_LINE_BYTES: usize = 8 * 1024;
pub const MAX_BUNDLE_ENTRIES: usize = 4096;
pub const MAX_BUNDLE_PROFILES: usize = MAX_PROFILES;
pub const MAX_PROFILE_NAME_CHARS: usize = 48;
pub const MAX_SOURCE_CHARS: usize = 64;

/// Aggregate caps for hand-built plans/snapshots/profile
/// bundles, which never passed the parser's byte/line caps.
const MAX_PLAN_ACTIONS: usize = MAX_BUNDLE_LINES;
const MAX_SNAPSHOT_KEYS: usize = 16_384;
const MAX_RENDER_ITEMS: usize = 256;
const MAX_DEBUG_ITEMS: usize = 8;

/// The one echo judgement for this file: bounded (32 chars),
/// invisible/control-sanitized, and credential-redacted by
/// the shared generative judgement in `settings_bundle`
/// (folded/split/leet/entity/percent/fullwidth key or marker,
/// assignment/bearer/basic/userinfo; a planted marker or junk
/// does not shield, benign twins stay byte-exact). The raw
/// core echo must never render a value, key, name, reason or
/// warning from this module.
fn echo(text: &str) -> String {
    settings_bundle::bounded_echo(text)
}

fn is_forbidden_char(c: char) -> bool {
    c.is_control() || settings_bundle::is_invisible_char(c)
}

/// Credential-shaped text judgement agreeing with the
/// display/echo judgement: URL userinfo, a credential
/// assignment, or a bearer/basic marker value, however
/// spelled. Judged by length before any clone; over budget
/// fails closed. Benign twins (`passage=west`, `password
/// policy`, `session timeout`) judge clean.
fn credential_shaped_text(text: &str) -> bool {
    if text.len() > 16 * 1024 {
        return true;
    }
    settings_bundle::config_value_has_url_credentials(&ConfigValue::String(text.to_string()))
}

/// Bounded identity input for `from_id` lookups: judged by
/// length before any clone, ASCII padding only, and only
/// ASCII slug characters. Invisible/fullwidth/confusable
/// respellings restrict (no match), never sanitize into the
/// identity they imitate.
fn bounded_id(id: &str) -> Option<String> {
    if id.len() > 64 {
        return None;
    }
    let trimmed = id.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase().replace('_', "-"))
}

/// Folded config-key identity for duplicate judgement:
/// separator spellings (`-`/`_`) collide, so two spellings
/// of one key can never both migrate in either order.
/// Keys reaching here already passed `validate_key`
/// (canonical lower-case ASCII), so this stays linear and
/// allocation-bounded by the 256-byte key cap.
fn folded_key(key: &str) -> String {
    key.chars()
        .map(|c| if c == '-' { '_' } else { c })
        .collect()
}

/// Canonical integer spelling only: what the serializer
/// writes (`007`, `+7`, `-0` are not repaired into a value).
fn canonical_i64(text: &str) -> Option<i64> {
    if text.len() > 20 {
        return None;
    }
    let value: i64 = text.parse().ok()?;
    (value.to_string() == text).then_some(value)
}

fn canonical_u32(text: &str) -> Option<u32> {
    if text.len() > 10 {
        return None;
    }
    let value: u32 = text.parse().ok()?;
    (value.to_string() == text).then_some(value)
}

/// Bounded Debug item list: at most `MAX_DEBUG_ITEMS`
/// rendered items plus a total count, so a forged flood
/// struct never renders unbounded.
fn debug_items<T>(items: &[T], render: impl Fn(&T) -> String) -> Vec<String> {
    let mut out: Vec<String> = items.iter().take(MAX_DEBUG_ITEMS).map(render).collect();
    if items.len() > MAX_DEBUG_ITEMS {
        out.push(format!("...({} total)", items.len()));
    }
    out
}

// ------------------------------------------------------------------ pages

/// A Settings page a bundle entry belongs to. The first sixteen
/// mirror `settings::Category`; the rest cover key families the
/// category list does not own (notifications, appearance density,
/// extension overrides, and anything unrecognised).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SettingsPage {
    Display,
    Sound,
    Network,
    Power,
    Storage,
    Bluetooth,
    Printers,
    DefaultApps,
    Startup,
    Personalization,
    Gaming,
    Accounts,
    TimeLanguage,
    Update,
    Privacy,
    Accessibility,
    Notifications,
    Appearance,
    Extensions,
    Other,
}

impl SettingsPage {
    pub const ALL: [SettingsPage; 20] = [
        SettingsPage::Display,
        SettingsPage::Sound,
        SettingsPage::Network,
        SettingsPage::Power,
        SettingsPage::Storage,
        SettingsPage::Bluetooth,
        SettingsPage::Printers,
        SettingsPage::DefaultApps,
        SettingsPage::Startup,
        SettingsPage::Personalization,
        SettingsPage::Gaming,
        SettingsPage::Accounts,
        SettingsPage::TimeLanguage,
        SettingsPage::Update,
        SettingsPage::Privacy,
        SettingsPage::Accessibility,
        SettingsPage::Notifications,
        SettingsPage::Appearance,
        SettingsPage::Extensions,
        SettingsPage::Other,
    ];

    pub fn id(self) -> &'static str {
        match self {
            SettingsPage::Display => "display",
            SettingsPage::Sound => "sound",
            SettingsPage::Network => "network",
            SettingsPage::Power => "power",
            SettingsPage::Storage => "storage",
            SettingsPage::Bluetooth => "bluetooth",
            SettingsPage::Printers => "printers",
            SettingsPage::DefaultApps => "default-apps",
            SettingsPage::Startup => "startup",
            SettingsPage::Personalization => "personalization",
            SettingsPage::Gaming => "gaming",
            SettingsPage::Accounts => "accounts",
            SettingsPage::TimeLanguage => "time-language",
            SettingsPage::Update => "update",
            SettingsPage::Privacy => "privacy",
            SettingsPage::Accessibility => "accessibility",
            SettingsPage::Notifications => "notifications",
            SettingsPage::Appearance => "appearance",
            SettingsPage::Extensions => "extensions",
            SettingsPage::Other => "other",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SettingsPage::Display => "Display",
            SettingsPage::Sound => "Sound",
            SettingsPage::Network => "Network",
            SettingsPage::Power => "Power",
            SettingsPage::Storage => "Storage",
            SettingsPage::Bluetooth => "Bluetooth",
            SettingsPage::Printers => "Printers",
            SettingsPage::DefaultApps => "Default Apps",
            SettingsPage::Startup => "Startup",
            SettingsPage::Personalization => "Personalization",
            SettingsPage::Gaming => "Gaming",
            SettingsPage::Accounts => "Accounts",
            SettingsPage::TimeLanguage => "Time & Language",
            SettingsPage::Update => "Update",
            SettingsPage::Privacy => "Privacy",
            SettingsPage::Accessibility => "Accessibility",
            SettingsPage::Notifications => "Notifications",
            SettingsPage::Appearance => "Appearance",
            SettingsPage::Extensions => "Extensions",
            SettingsPage::Other => "Other",
        }
    }

    pub fn from_id(id: &str) -> Option<SettingsPage> {
        let norm = bounded_id(id)?;
        SettingsPage::ALL
            .iter()
            .copied()
            .find(|p| p.id() == norm)
            .or(match norm.as_str() {
                "users" | "user" => Some(SettingsPage::Accounts),
                "apps" | "defaults" => Some(SettingsPage::DefaultApps),
                "time" | "language" | "region" => Some(SettingsPage::TimeLanguage),
                "updates" | "system-update" => Some(SettingsPage::Update),
                "ext" => Some(SettingsPage::Extensions),
                _ => None,
            })
    }

    /// The page owning a settings key, by its first segment.
    pub fn for_key(key: &str) -> SettingsPage {
        match key.split('.').next().unwrap_or("") {
            "display" => SettingsPage::Display,
            "sound" => SettingsPage::Sound,
            "network" => SettingsPage::Network,
            "power" => SettingsPage::Power,
            "storage" => SettingsPage::Storage,
            "bluetooth" => SettingsPage::Bluetooth,
            "printers" => SettingsPage::Printers,
            "default_apps" => SettingsPage::DefaultApps,
            "startup" => SettingsPage::Startup,
            "personalization" => SettingsPage::Personalization,
            "gaming" => SettingsPage::Gaming,
            "accounts" => SettingsPage::Accounts,
            "time" => SettingsPage::TimeLanguage,
            "update" => SettingsPage::Update,
            "privacy" => SettingsPage::Privacy,
            "accessibility" => SettingsPage::Accessibility,
            "notifications" => SettingsPage::Notifications,
            "appearance" => SettingsPage::Appearance,
            "ext" => SettingsPage::Extensions,
            _ => SettingsPage::Other,
        }
    }

    /// Keys on the Other page are not owned by any known page;
    /// they migrate as-is but are flagged in plans.
    pub fn is_known_key(key: &str) -> bool {
        SettingsPage::for_key(key) != SettingsPage::Other
    }
}

// ------------------------------------------------------------ text codec

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_LINE_BYTES));
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            _ => out.push(c),
        }
    }
    out
}

/// Strict unescape: a `%` not followed by two hex digits of a
/// known escape is an error, never a silent pass-through.
fn unesc(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len().min(MAX_LINE_BYTES));
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = s.get(i + 1..i + 3)?;
            let decoded = match hex {
                "25" => '%',
                "09" => '\t',
                "0A" | "0a" => '\n',
                "0D" | "0d" => '\r',
                _ => return None,
            };
            out.push(decoded);
            i += 3;
        } else {
            let ch_len = s[i..].chars().next()?.len_utf8();
            out.push_str(&s[i..i + ch_len]);
            i += ch_len;
        }
    }
    Some(out)
}

/// FNV-1a 64-bit. Integrity/corruption detection only.
fn checksum_hex(body: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in body.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn with_checksum(body: String) -> String {
    let sum = checksum_hex(&body);
    format!("{body}checksum\t{sum}\n")
}

/// Split off and verify a trailing checksum line. Returns the
/// body and whether a checksum was present.
fn strip_checksum(text: &str) -> Result<(&str, bool), String> {
    let Some(pos) = text.rfind("\nchecksum\t") else {
        return Ok((text, false));
    };
    let body = &text[..pos + 1];
    // Canonical spelling only (proof25): lower-case hex and
    // exactly one trailing newline, no padding.
    let claimed = text[pos + "\nchecksum\t".len()..]
        .strip_suffix('\n')
        .unwrap_or("");
    if claimed.len() != 16
        || !claimed
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        return Err("malformed bundle checksum".into());
    }
    if checksum_hex(body) != claimed {
        return Err(
            "bundle checksum mismatch: the file is corrupt or was modified after export".into(),
        );
    }
    Ok((body, true))
}

// ----------------------------------------------------------- value codec

fn esc_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_LINE_BYTES));
    for c in s.chars() {
        match c {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            ',' => out.push_str("%2C"),
            '[' => out.push_str("%5B"),
            ']' => out.push_str("%5D"),
            _ => out.push(c),
        }
    }
    out
}

/// Typed value encoding: `s<text>`, `i<int>`, `b<true|false>`,
/// `f<float>`, `a[<item>,...]`. Tables are not leaf values and
/// are never encoded.
pub fn encode_value(value: &ConfigValue) -> Option<String> {
    // Aggregate budget judged before cloning/escaping: the
    // encoding must fit one bundle line (what the decoder
    // accepts), so a wide/deep forged array or a flood
    // string refuses instead of materialising megabytes.
    let mut budget = MAX_LINE_BYTES;
    encode_value_depth(value, 0, &mut budget)
}

fn encode_value_depth(value: &ConfigValue, depth: usize, budget: &mut usize) -> Option<String> {
    // Bounded nesting (proof25), matching the decoder: a
    // forged deeply-nested value must not recurse unbounded.
    if depth > 4 || *budget == 0 {
        return None;
    }
    let encoded = match value {
        ConfigValue::String(s) => {
            // Judge before escaping/cloning: over-budget,
            // control (tab/LF/CR aside, which escape) or
            // invisible/default-ignorable material never
            // enters a serialized line raw.
            if s.len() > *budget
                || s.chars().any(|c| {
                    settings_bundle::is_invisible_char(c)
                        || (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                })
            {
                return None;
            }
            format!("s{}", esc_value(s))
        }
        ConfigValue::Integer(i) => format!("i{i}"),
        ConfigValue::Bool(b) => format!("b{b}"),
        ConfigValue::Float(f) => {
            if !f.is_finite() {
                return None;
            }
            format!("f{f:?}")
        }
        ConfigValue::Array(items) => {
            if items.len() > 1024 || items.len() > *budget {
                return None;
            }
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(encode_value_depth(item, depth + 1, budget)?);
            }
            format!("a[{}]", parts.join(","))
        }
        ConfigValue::Table(_) => return None,
    };
    if encoded.len() > *budget {
        return None;
    }
    *budget -= encoded.len();
    Some(encoded)
}

struct ValueParser {
    chars: Vec<char>,
    pos: usize,
}

impl ValueParser {
    fn parse(&mut self, depth: usize) -> Option<ConfigValue> {
        if depth > 4 {
            return None;
        }
        let tag = *self.chars.get(self.pos)?;
        self.pos += 1;
        match tag {
            's' => {
                let start = self.pos;
                while self.pos < self.chars.len()
                    && self.chars[self.pos] != ','
                    && self.chars[self.pos] != ']'
                {
                    self.pos += 1;
                }
                let raw: String = self.chars[start..self.pos].iter().collect();
                Some(ConfigValue::String(unesc_value(&raw)?))
            }
            'i' => {
                let raw = self.take_scalar()?;
                raw.parse::<i64>().ok().map(ConfigValue::Integer)
            }
            'b' => match self.take_scalar()?.as_str() {
                "true" => Some(ConfigValue::Bool(true)),
                "false" => Some(ConfigValue::Bool(false)),
                _ => None,
            },
            'f' => {
                let v: f64 = self.take_scalar()?.parse().ok()?;
                v.is_finite().then_some(ConfigValue::Float(v))
            }
            'a' => {
                if self.chars.get(self.pos) != Some(&'[') {
                    return None;
                }
                self.pos += 1;
                let mut items = Vec::new();
                if self.chars.get(self.pos) == Some(&']') {
                    self.pos += 1;
                    return Some(ConfigValue::Array(items));
                }
                loop {
                    if items.len() >= 1024 {
                        return None;
                    }
                    items.push(self.parse(depth + 1)?);
                    match self.chars.get(self.pos) {
                        Some(',') => self.pos += 1,
                        Some(']') => {
                            self.pos += 1;
                            return Some(ConfigValue::Array(items));
                        }
                        _ => return None,
                    }
                }
            }
            _ => None,
        }
    }

    fn take_scalar(&mut self) -> Option<String> {
        let start = self.pos;
        while self.pos < self.chars.len()
            && self.chars[self.pos] != ','
            && self.chars[self.pos] != ']'
        {
            self.pos += 1;
        }
        if start == self.pos {
            return None;
        }
        Some(self.chars[start..self.pos].iter().collect())
    }
}

fn unesc_value(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len().min(MAX_LINE_BYTES));
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let decoded = match s.get(i + 1..i + 3)? {
                "25" => '%',
                "09" => '\t',
                "0A" | "0a" => '\n',
                "0D" | "0d" => '\r',
                "2C" | "2c" => ',',
                "5B" | "5b" => '[',
                "5D" | "5d" => ']',
                _ => return None,
            };
            out.push(decoded);
            i += 3;
        } else {
            let ch_len = s[i..].chars().next()?.len_utf8();
            out.push_str(&s[i..i + ch_len]);
            i += ch_len;
        }
    }
    Some(out)
}

pub fn decode_value(text: &str) -> Option<ConfigValue> {
    if text.len() > MAX_LINE_BYTES {
        return None;
    }
    let mut parser = ValueParser {
        chars: text.chars().collect(),
        pos: 0,
    };
    let value = parser.parse(0)?;
    if parser.pos != parser.chars.len() {
        return None;
    }
    // Canonical spelling only (proof25): signed/leading-zero
    // numbers, loose floats and lower-case escapes are not
    // what the encoder writes and must not be repaired.
    (encode_value(&value).as_deref() == Some(text)).then_some(value)
}

pub fn value_type_name(value: &ConfigValue) -> &'static str {
    match value {
        ConfigValue::String(_) => "string",
        ConfigValue::Integer(_) => "integer",
        ConfigValue::Float(_) => "float",
        ConfigValue::Bool(_) => "boolean",
        ConfigValue::Array(_) => "array",
        ConfigValue::Table(_) => "table",
    }
}

/// Short human display of a value for plans/summaries.
///
/// A string value is rendered through the shared bounded,
/// credential-redacting echo, never raw: a credential-shaped
/// value (assignment, bearer/basic marker, URL userinfo,
/// however spelled) redacts even when it sits under a benign
/// key or in a hand-built plan, a marker past the render cap
/// cannot let a secret fragment inside the cap render exact,
/// and invisible/control material is sanitized. Benign short
/// values (`dark`, `passage=west`, `password policy`) render
/// byte-exact. Arrays/tables render as counts only, so a
/// credential leaf inside one never renders at all; the
/// recursive credential judgement and this display agree.
pub fn display_value(value: &ConfigValue) -> String {
    match value {
        ConfigValue::String(s) => echo(s),
        ConfigValue::Integer(i) => i.to_string(),
        ConfigValue::Float(f) => format!("{f:?}"),
        ConfigValue::Bool(b) => b.to_string(),
        ConfigValue::Array(items) => format!("[{} item(s)]", items.len()),
        ConfigValue::Table(_) => "{table}".into(),
    }
}

/// Display of a value in the context of its key: a sensitive
/// (folded-judged) key's value never renders, whatever its
/// shape, so a hand-built plan/snapshot touching one cannot
/// echo the secret through a summary row.
fn display_keyed_value(key: &str, value: &ConfigValue) -> String {
    if is_sensitive_key(key) {
        settings_bundle::REDACTED.to_string()
    } else {
        display_value(value)
    }
}

// ------------------------------------------------------------- validation

pub fn validate_key(key: &str) -> Result<(), String> {
    // Judged by length before any scan; canonical spelling
    // only (lower-case ASCII segments), so a case/separator/
    // fullwidth/invisible respelling restricts instead of
    // becoming a second identity for the same setting.
    if key.is_empty()
        || key.len() > 256
        || key.split('.').any(|seg| {
            seg.is_empty()
                || seg.starts_with(['_', '-'])
                || seg.ends_with(['_', '-'])
                || seg.contains("__")
                || seg.contains("--")
                || seg.contains("_-")
                || seg.contains("-_")
        })
        || !key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!("invalid settings key {key:?}", key = echo(key)));
    }
    Ok(())
}

fn validate_value_shape(key: &str, value: &ConfigValue, depth: usize) -> Result<(), String> {
    // Aggregate node/character budget across the whole
    // value, so dropped/excess material cannot bypass the
    // per-string cap through a wide or nested array.
    let mut budget = 8192usize;
    validate_value_shape_budget(key, value, depth, &mut budget)
}

fn validate_value_shape_budget(
    key: &str,
    value: &ConfigValue,
    depth: usize,
    budget: &mut usize,
) -> Result<(), String> {
    if *budget == 0 {
        return Err(format!(
            "value for {key:?} exceeds aggregate limits",
            key = echo(key)
        ));
    }
    *budget -= 1;
    match value {
        ConfigValue::String(s) => {
            // One bounded pass: length judged on a capped
            // prefix, invisible/default-ignorable/Cf and
            // control material (tab aside) refused, never
            // sanitized into a different value.
            let mut chars = 0usize;
            for c in s.chars() {
                chars += 1;
                if chars > settings_bundle::MAX_VALUE_CHARS || chars > *budget {
                    return Err(format!("value for {key:?} is too long", key = echo(key)));
                }
                if settings_bundle::is_invisible_char(c) || (c.is_control() && c != '\t') {
                    return Err(format!(
                        "value for {key:?} contains invisible or control characters",
                        key = echo(key)
                    ));
                }
            }
            *budget -= chars;
            Ok(())
        }
        ConfigValue::Float(f) if !f.is_finite() => {
            Err(format!("value for {key:?} is not finite", key = echo(key)))
        }
        ConfigValue::Array(items) => {
            if depth > 4 || items.len() > 1024 || items.len() > *budget {
                return Err(format!(
                    "value for {key:?} is nested or long beyond limits",
                    key = echo(key)
                ));
            }
            items
                .iter()
                .try_for_each(|v| validate_value_shape_budget(key, v, depth + 1, budget))
        }
        ConfigValue::Table(_) => Err(format!(
            "value for {key:?} is a table, not a setting",
            key = echo(key)
        )),
        _ => Ok(()),
    }
}

/// Semantic validation of one entry, reusing the existing v1
/// import validator (known core keys must carry a type/value
/// `Settings` accepts; unknown keys pass structurally).
/// Restrictive judgement is type-independent: a sensitive
/// (folded) key or a credential-shaped value refuses
/// whatever type carries it, wrong-typed included.
fn validate_entry_semantics(key: &str, value: &ConfigValue) -> Result<(), String> {
    validate_key(key)?;
    if is_sensitive_key(key) {
        return Err(format!(
            "{key:?}: sensitive keys never migrate",
            key = echo(key)
        ));
    }
    validate_value_shape(key, value, 0)?;
    if settings_bundle::config_value_has_url_credentials(value) {
        return Err(format!(
            "{key:?}: credential-bearing values never migrate",
            key = echo(key)
        ));
    }
    let mut probe = Config::new();
    probe.set(key, value.clone());
    let preview = settings_bundle::import_preview(&Config::new(), &probe.serialize())
        .map_err(|e| format!("{key:?}: {}", echo(&e.to_string()), key = echo(key)))?;
    // import_preview reports sensitive / credentialed-URL
    // entries as refused, not as an error; treating Ok as
    // valid let a proxy URL with credentials migrate.
    if preview.refused.iter().any(|k| k == key) {
        return Err(format!(
            "{key:?}: sensitive or credential-bearing values never migrate",
            key = echo(key)
        ));
    }
    Ok(())
}

/// Folded profile-name identity for duplicate/impersonation
/// judgement: case, accents/combining marks, fullwidth and
/// circled spellings, leet digits/symbols and separator
/// runs all fold to one identity, so a respelling collides
/// with (and is refused beside) the name it imitates.
/// Bounded: names reaching here passed the 48-char cap, and
/// overlong input folds to a marker that matches nothing.
fn folded_profile_name(name: &str) -> String {
    folded_profile_name_mode(name, true)
}

fn folded_profile_name_mode(name: &str, leet_digits: bool) -> String {
    if name.len() > 256 {
        return format!("\u{1}overlong{}", name.len());
    }
    let folded = settings_bundle::fold(name);
    let mut out = String::new();
    for c in folded.chars() {
        let c = match c {
            '\u{ff21}'..='\u{ff3a}' => char::from_u32(c as u32 - 0xff21 + u32::from(b'a')),
            '\u{ff41}'..='\u{ff5a}' => char::from_u32(c as u32 - 0xff41 + u32::from(b'a')),
            '\u{ff10}'..='\u{ff19}' => char::from_u32(c as u32 - 0xff10 + u32::from(b'0')),
            '\u{24b6}'..='\u{24cf}' => char::from_u32(c as u32 - 0x24b6 + u32::from(b'a')),
            '\u{24d0}'..='\u{24e9}' => char::from_u32(c as u32 - 0x24d0 + u32::from(b'a')),
            '\u{2460}'..='\u{2468}' => char::from_u32(c as u32 - 0x2460 + u32::from(b'1')),
            '\u{24ea}' => Some('0'),
            '0' if leet_digits => Some('o'),
            '1' if leet_digits => Some('l'),
            '3' if leet_digits => Some('e'),
            '4' if leet_digits => Some('a'),
            '5' if leet_digits => Some('s'),
            '7' if leet_digits => Some('t'),
            '@' => Some('a'),
            '$' => Some('s'),
            other => Some(other),
        };
        if let Some(c) = c {
            if c.is_ascii_alphanumeric() {
                out.push(c);
            } else if !out.is_empty() && !out.ends_with('-') {
                out.push('-');
            }
        }
    }
    out.trim_matches('-').to_string()
}

/// A profile name must be a display name, never a path. Rejects
/// separators, parent references, leading dots/dashes, trailing
/// dots/spaces, the complete invisible/default-ignorable/Cf
/// class (fillers, Braille blank, tags, variation selectors,
/// bidi/format controls), non-space whitespace, credential-
/// shaped spellings, and Windows reserved device names under
/// folded judgement, so no downstream code can turn it into a
/// traversal or an impersonation.
pub fn validate_profile_name(name: &str) -> Result<String, String> {
    // Length before scan/clone: a flood name refuses on size.
    if name.len() > MAX_PROFILE_NAME_CHARS * 4 {
        return Err(format!(
            "profile name must be 1-{MAX_PROFILE_NAME_CHARS} characters"
        ));
    }
    if name.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n')) != name
        || name.chars().take(MAX_PROFILE_NAME_CHARS + 1).count() > MAX_PROFILE_NAME_CHARS
        || name.is_empty()
    {
        return Err(format!(
            "profile name must be 1-{MAX_PROFILE_NAME_CHARS} characters with no padding"
        ));
    }
    if name
        .chars()
        .any(|c| is_forbidden_char(c) || (c.is_whitespace() && c != ' '))
        || name.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        || name.contains("..")
        || name.starts_with(['.', '-'])
        || name.ends_with(['.', ' '])
        || credential_shaped_text(name)
    {
        return Err(format!(
            "profile name {name:?} is path-shaped or unsafe",
            name = echo(name)
        ));
    }
    let stem = name.split('.').next().unwrap_or("");
    let folded_stem = folded_profile_name_mode(stem, false).to_ascii_uppercase();
    if matches!(
        folded_stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(format!(
            "profile name {name:?} is a reserved device name",
            name = echo(name)
        ));
    }
    if !name
        .chars()
        .any(|c| c.is_alphanumeric() && !settings_bundle::is_invisible_char(c))
    {
        return Err("profile name needs at least one letter or digit".into());
    }
    Ok(name.to_string())
}

fn profile_slug(name: &str) -> String {
    // Bounded before clone: an overlong lookup spelling
    // matches no stored profile instead of folding into one.
    if name.len() > 256 {
        return format!("\u{1}overlong{}", name.len());
    }
    name.to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

fn validate_source_label(source: &str) -> Result<String, String> {
    // Length before scan/clone; ASCII padding only, so a
    // non-breaking/invisible pad cannot launder the label.
    if source.len() > MAX_SOURCE_CHARS * 4 {
        return Err(format!(
            "source label must be at most {MAX_SOURCE_CHARS} printable characters"
        ));
    }
    let source = source.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
    if source.chars().take(MAX_SOURCE_CHARS + 1).count() > MAX_SOURCE_CHARS
        || source
            .chars()
            .any(|c| is_forbidden_char(c) || (c.is_whitespace() && c != ' '))
        || credential_shaped_text(source)
    {
        return Err(format!(
            "source label must be at most {MAX_SOURCE_CHARS} printable characters"
        ));
    }
    Ok(source.to_string())
}

// ---------------------------------------------------------------- bundle

#[derive(Clone, PartialEq)]
pub struct BundleEntry {
    pub key: String,
    pub page: SettingsPage,
    pub value: ConfigValue,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BundleProfile {
    pub name: String,
    pub values: BTreeMap<String, String>,
    pub updated_unix: i64,
}

#[derive(Clone, PartialEq)]
pub struct SettingsBundle {
    pub version: u32,
    pub created_unix: i64,
    pub source: String,
    pub pages: BTreeSet<SettingsPage>,
    pub entries: Vec<BundleEntry>,
    /// Keys the bundle asks to delete on import (applied only
    /// when the import plan allows deletions).
    pub tombstones: Vec<String>,
    pub profiles: Vec<BundleProfile>,
    pub has_checksum: bool,
}

impl SettingsBundle {
    pub fn entries_for_page(&self, page: SettingsPage) -> usize {
        self.entries.iter().filter(|e| e.page == page).count()
    }

    pub fn summary(&self) -> String {
        format!(
            "bundle v{}: {} setting(s) across {} page(s), {} deletion(s), {} profile(s){}",
            self.version,
            self.entries.len(),
            self.pages.len(),
            self.tombstones.len(),
            self.profiles.len(),
            if self.has_checksum {
                ", checksum verified"
            } else {
                ", no checksum"
            },
        )
    }
}

/// One refused item from a hostile or stale bundle. Refusals are
/// reported, never silently dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Refusal {
    pub subject: String,
    pub reason: String,
}

#[derive(Clone, PartialEq)]
pub struct ParsedBundle {
    pub bundle: SettingsBundle,
    pub refused: Vec<Refusal>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct ExportOptions {
    /// `None` = every page present in the document.
    pub pages: Option<BTreeSet<SettingsPage>>,
    pub include_profiles: bool,
    /// `None` = all profiles; otherwise only these names/ids.
    pub profile_names: Option<Vec<String>>,
    /// Keys to carry as deletion tombstones.
    pub tombstones: Vec<String>,
    pub created_unix: i64,
    pub source: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ExportReport {
    pub text: String,
    pub included_entries: usize,
    /// Sensitive keys present in the document but excluded.
    pub excluded_sensitive: usize,
    pub included_profiles: usize,
    pub pages: Vec<SettingsPage>,
}

impl ExportReport {
    pub fn summary(&self) -> String {
        format!(
            "exported {} setting(s) on {} page(s), {} profile(s); {} sensitive key(s) excluded",
            self.included_entries,
            self.pages.len(),
            self.included_profiles,
            self.excluded_sensitive,
        )
    }
}

/// Serialize a v2 bundle. Sensitive values never leave: they are
/// excluded and counted, exactly as v1 redaction refused them.
pub fn export_bundle(
    cfg: &Config,
    profiles: Option<&ProfileStore>,
    options: &ExportOptions,
) -> Result<ExportReport, String> {
    if let Some(pages) = &options.pages {
        if pages.is_empty() {
            return Err("no pages selected for export".into());
        }
    }
    // Aggregate option budgets judged before any scan/clone,
    // so dropped/excess material cannot bypass the caps.
    if options.tombstones.len() > MAX_BUNDLE_LINES {
        return Err(format!(
            "too many deletion tombstones (max {MAX_BUNDLE_LINES})"
        ));
    }
    if options
        .profile_names
        .as_ref()
        .is_some_and(|names| names.len() > MAX_BUNDLE_PROFILES)
    {
        return Err(format!(
            "too many profiles requested (max {MAX_BUNDLE_PROFILES})"
        ));
    }
    if options.created_unix < 0 {
        return Err("bundle creation time must not be negative".into());
    }
    let source = validate_source_label(&options.source)?;
    let mut entries: Vec<BundleEntry> = Vec::new();
    let mut excluded_sensitive = 0usize;
    let mut pages_present: BTreeSet<SettingsPage> = BTreeSet::new();
    let mut folded_entries: BTreeSet<String> = BTreeSet::new();
    for (key, value) in cfg.flatten() {
        let page = SettingsPage::for_key(&key);
        if let Some(selected) = &options.pages {
            if !selected.contains(&page) {
                continue;
            }
        }
        // Sensitive/credential-shaped material is excluded
        // and counted, whatever type carries it; the folded
        // key judgement restricts, never grants.
        if is_sensitive_key(&key) || settings_bundle::config_value_has_url_credentials(&value) {
            excluded_sensitive += 1;
            continue;
        }
        if entries.len() >= MAX_BUNDLE_ENTRIES {
            return Err(format!(
                "too many settings to export (max {MAX_BUNDLE_ENTRIES})"
            ));
        }
        validate_entry_semantics(&key, &value)
            .map_err(|e| format!("cannot export invalid current setting: {e}"))?;
        if !folded_entries.insert(folded_key(&key)) {
            return Err(format!(
                "{key:?} duplicates another exported key under folded judgement",
                key = echo(&key)
            ));
        }
        pages_present.insert(page);
        entries.push(BundleEntry { key, page, value });
    }
    // Declared pages: the selection if given (so replace-page
    // import knows a page was intentionally empty), else pages
    // actually present plus tombstone pages.
    let mut declared: BTreeSet<SettingsPage> = match &options.pages {
        Some(selected) => selected.clone(),
        None => pages_present.clone(),
    };
    let mut tombstones: Vec<String> = Vec::new();
    // Membership sets: rescanning entries and the tombstone
    // Vec per key is quadratic on a hostile options list.
    let mut tombstone_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    for key in &options.tombstones {
        validate_key(key)?;
        if is_sensitive_key(key) {
            return Err(format!(
                "{key:?} is sensitive and cannot be a deletion tombstone",
                key = echo(key)
            ));
        }
        let folded = folded_key(key);
        if folded_entries.contains(&folded) {
            return Err(format!(
                "{key:?} is both exported and tombstoned",
                key = echo(key)
            ));
        }
        if tombstone_keys.insert(folded) {
            declared.insert(SettingsPage::for_key(key));
            tombstones.push(key.clone());
        }
        // Exact/folded duplicate tombstones dedupe to the
        // first spelling; the deletion itself is unchanged.
    }
    tombstones.sort();

    let mut bundle_profiles: Vec<BundleProfile> = Vec::new();
    if options.include_profiles {
        let store = profiles.ok_or("profiles requested but no profile store supplied")?;
        let wanted: Option<BTreeSet<String>> = options
            .profile_names
            .as_ref()
            .map(|names| names.iter().map(|n| profile_slug(n)).collect());
        if let Some(names) = &options.profile_names {
            for name in names {
                if store.get(name).is_none() {
                    return Err(format!("no profile named {name:?}", name = echo(name)));
                }
            }
        }
        let mut folded_names: BTreeSet<String> = BTreeSet::new();
        for profile in store.profiles().iter().take(MAX_BUNDLE_PROFILES) {
            if let Some(wanted) = &wanted {
                if !wanted.contains(&profile.id()) {
                    continue;
                }
            }
            let name = validate_profile_name(&profile.name)?;
            if !folded_names.insert(folded_profile_name(&name)) {
                return Err(format!(
                    "profile {name:?} duplicates another exported profile under folded judgement",
                    name = echo(&name)
                ));
            }
            if profile.updated_unix < 0 {
                return Err(format!(
                    "profile {name:?} has a negative update time",
                    name = echo(&name)
                ));
            }
            if profile.values.len() > MAX_KEYS_PER_PROFILE {
                return Err(format!(
                    "profile {name:?} has too many values to export",
                    name = echo(&name)
                ));
            }
            let mut values: BTreeMap<String, String> = BTreeMap::new();
            let mut folded_values: BTreeSet<String> = BTreeSet::new();
            for (key, value) in &profile.values {
                // Sensitive keys and credential-shaped values
                // (assignment/bearer/basic/userinfo, not only
                // URL userinfo) never leave in a profile.
                if is_sensitive_key(key) || credential_shaped_text(value) {
                    excluded_sensitive += 1;
                    continue;
                }
                validate_key(key)?;
                crate::settings_profiles::validate_entry(key, value)?;
                if !folded_values.insert(folded_key(key)) {
                    return Err(format!(
                        "profile {name:?} duplicates {key:?} under folded judgement",
                        name = echo(&name),
                        key = echo(key)
                    ));
                }
                values.insert(key.clone(), value.clone());
            }
            bundle_profiles.push(BundleProfile {
                name,
                values,
                updated_unix: profile.updated_unix,
            });
        }
    }

    // Serializer: bounded aggregate bytes/lines, each line
    // within the parser's line cap, judged before appending
    // so the emitted bundle always reparses.
    let mut body = String::new();
    let mut line_count = 0usize;
    let mut push_line = |body: &mut String, line: String| -> Result<(), String> {
        line_count += 1;
        if line_count > MAX_BUNDLE_LINES
            || line.len() > MAX_LINE_BYTES
            || body.len() + line.len() + 32 > MAX_BUNDLE_BYTES
        {
            return Err("exported bundle would exceed size limits".into());
        }
        body.push_str(&line);
        body.push('\n');
        Ok(())
    };
    push_line(&mut body, BUNDLE_HEADER.to_string())?;
    push_line(&mut body, format!("meta\tversion\t{BUNDLE_VERSION}"))?;
    push_line(
        &mut body,
        format!("meta\tcreated\t{}", options.created_unix),
    )?;
    if !source.is_empty() {
        push_line(&mut body, format!("meta\tsource\t{}", esc(&source)))?;
    }
    push_line(
        &mut body,
        "# Sensitive keys are excluded and refused on import.".to_string(),
    )?;
    for page in &declared {
        push_line(&mut body, format!("page\t{}", page.id()))?;
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    for entry in &entries {
        let encoded = encode_value(&entry.value)
            .ok_or_else(|| format!("cannot encode value for {:?}", echo(&entry.key)))?;
        push_line(
            &mut body,
            format!(
                "entry\t{}\t{}\t{}",
                entry.page.id(),
                esc(&entry.key),
                encoded
            ),
        )?;
    }
    for key in &tombstones {
        push_line(
            &mut body,
            format!("delete\t{}\t{}", SettingsPage::for_key(key).id(), esc(key)),
        )?;
    }
    for profile in &bundle_profiles {
        push_line(
            &mut body,
            format!("profile\t{}\t{}", esc(&profile.name), profile.updated_unix),
        )?;
        for (key, value) in &profile.values {
            push_line(
                &mut body,
                format!(
                    "pvalue\t{}\t{}\t{}",
                    esc(&profile.name),
                    esc(key),
                    esc(value)
                ),
            )?;
        }
    }
    let included_entries = entries.len();
    let included_profiles = bundle_profiles.len();
    let text = with_checksum(body);
    // Reparsing proof: the serializer never grants what the
    // parser/effective state refuses. Anything the parser
    // would refuse or drop makes the export fail honestly
    // instead of emitting a bundle that imports differently.
    let reparsed = parse_bundle(&text)
        .map_err(|e| format!("exported bundle does not reparse: {}", echo(&e)))?;
    let reparsed_profile_values: usize = reparsed
        .bundle
        .profiles
        .iter()
        .map(|p| p.values.len())
        .sum();
    let exported_profile_values: usize = bundle_profiles.iter().map(|p| p.values.len()).sum();
    if !reparsed.refused.is_empty()
        || reparsed.bundle.entries.len() != included_entries
        || reparsed.bundle.tombstones.len() != tombstones.len()
        || reparsed.bundle.profiles.len() != included_profiles
        || reparsed_profile_values != exported_profile_values
    {
        return Err("exported bundle does not reparse to the same contents".into());
    }
    Ok(ExportReport {
        text,
        included_entries,
        excluded_sensitive,
        included_profiles,
        pages: declared.into_iter().collect(),
    })
}

/// Detect the bundle/export version from its header line.
pub fn detect_version(text: &str) -> Result<u32, String> {
    if text.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "bundle too large: {} bytes (max {MAX_BUNDLE_BYTES})",
            text.len()
        ));
    }
    // ASCII padding only: an invisible/non-breaking pad does
    // not launder a header into the canonical identity, and
    // the version spelling is canonical (`v02` is not v2).
    let first = text
        .lines()
        .next()
        .unwrap_or("")
        .trim_matches(|c| matches!(c, ' ' | '\t' | '\r'));
    if first == BUNDLE_HEADER {
        return Ok(BUNDLE_VERSION);
    }
    if first == settings_bundle::EXPORT_HEADER {
        return Ok(1);
    }
    if let Some(rest) = first.strip_prefix("# Crabby Settings bundle v") {
        if let Some(v) = canonical_u32(rest) {
            return Ok(v);
        }
    }
    if let Some(rest) = first.strip_prefix("# Crabby Settings export v") {
        if let Some(v) = canonical_u32(rest) {
            return Ok(v);
        }
    }
    Err("not a Crabby settings bundle (missing header)".into())
}

/// Parse and validate a v2 bundle. Structural damage (oversize,
/// bad header, future version, checksum mismatch) is a hard
/// error; individual hostile/stale items are refused and
/// reported while the rest of the bundle stays usable.
/// Ambiguous duplicates (differing values, set-vs-delete,
/// folded-key collisions) are most-restrictive in either
/// order: neither spelling applies.
pub fn parse_bundle(text: &str) -> Result<ParsedBundle, String> {
    let version = detect_version(text)?;
    if version > BUNDLE_VERSION {
        return Err(format!(
            "bundle version {version} is newer than this build supports (v{BUNDLE_VERSION}); update Crabby first"
        ));
    }
    if version != BUNDLE_VERSION {
        return Err(format!(
            "bundle version {version} needs conversion first (see convert_v1_to_v2)"
        ));
    }
    let (body, has_checksum) = strip_checksum(text)?;
    let mut warnings: Vec<String> = Vec::new();
    let mut refused: Vec<Refusal> = Vec::new();
    // Aggregate refusal/warning budget: a hostile bundle
    // cannot flood the report past a bounded count (the
    // input itself is byte/line capped, so this stays
    // linear either way).
    let refuse = |refused: &mut Vec<Refusal>, subject: &str, reason: String| {
        if refused.len() < 1024 {
            refused.push(Refusal {
                subject: echo(subject),
                reason,
            });
        }
    };
    let warn = |warnings: &mut Vec<String>, message: String| {
        if warnings.len() < 1024 {
            warnings.push(message);
        }
    };
    if !has_checksum {
        warn(
            &mut warnings,
            "bundle has no checksum; integrity not verified".into(),
        );
    }
    let mut pages: BTreeSet<SettingsPage> = BTreeSet::new();
    let mut entries: Vec<BundleEntry> = Vec::new();
    // Folded key -> exact key, for duplicate/clash judgement.
    let mut entry_folded: BTreeMap<String, (String, ConfigValue)> = BTreeMap::new();
    // Ambiguous entries/tombstones are marked, not removed
    // in place: a retain per clash is quadratic on a hostile
    // bundle. One filter pass at the end drops them all.
    let mut removed_entries: BTreeSet<String> = BTreeSet::new();
    let mut removed_tombstones: BTreeSet<String> = BTreeSet::new();
    let mut tombstones: Vec<String> = Vec::new();
    let mut tombstone_folded: BTreeMap<String, String> = BTreeMap::new();
    let mut ambiguous: BTreeSet<String> = BTreeSet::new();
    // Folded keys whose entry was refused on semantics:
    // a later differing spelling is still an ambiguous
    // duplicate, so neither order lets one spelling win.
    let mut refused_folded: BTreeMap<String, ConfigValue> = BTreeMap::new();
    let mut profiles: Vec<BundleProfile> = Vec::new();
    let mut profile_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut profile_slugs: BTreeSet<String> = BTreeSet::new();
    let mut profile_folded_names: BTreeSet<String> = BTreeSet::new();
    // Per-profile folded value-key -> exact key, plus the
    // folded keys made ambiguous by differing duplicates.
    let mut profile_value_folded: Vec<BTreeMap<String, String>> = Vec::new();
    let mut profile_value_ambiguous: Vec<BTreeSet<String>> = Vec::new();
    let mut profile_value_refused: Vec<BTreeMap<String, String>> = Vec::new();
    let mut created_unix: i64 = 0;
    let mut seen_created = false;
    let mut source = String::new();
    let mut seen_source = false;
    let mut meta_version: Option<u32> = None;

    let mut line_count = 0usize;
    for raw_line in body.lines() {
        line_count += 1;
        if line_count > MAX_BUNDLE_LINES {
            return Err(format!(
                "bundle has too many lines (max {MAX_BUNDLE_LINES})"
            ));
        }
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(format!(
                "bundle line {line_count} exceeds {MAX_LINE_BYTES} bytes"
            ));
        }
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["meta", "version", v] => {
                let parsed = canonical_u32(v);
                if parsed != Some(BUNDLE_VERSION) {
                    return Err(format!(
                        "bundle meta version {v:?} does not match header v{BUNDLE_VERSION}",
                        v = echo(v)
                    ));
                }
                if meta_version.is_some() {
                    warn(
                        &mut warnings,
                        "duplicate bundle meta version ignored".into(),
                    );
                }
                meta_version = parsed;
            }
            ["meta", "created", v] => {
                // First wins: an appended duplicate meta line
                // must not rewrite bundle provenance.
                if seen_created {
                    warn(
                        &mut warnings,
                        "duplicate bundle meta created ignored".into(),
                    );
                } else {
                    seen_created = true;
                    match canonical_i64(v) {
                        Some(created) if created >= 0 => created_unix = created,
                        _ => warn(
                            &mut warnings,
                            "bundle creation time was invalid and ignored".into(),
                        ),
                    }
                }
            }
            ["meta", "source", v] => {
                if seen_source {
                    warn(&mut warnings, "duplicate bundle meta source ignored".into());
                } else {
                    seen_source = true;
                    match unesc(v).and_then(|s| validate_source_label(&s).ok()) {
                        Some(s) => source = s,
                        None => warn(
                            &mut warnings,
                            "bundle source label was invalid and ignored".into(),
                        ),
                    }
                }
            }
            ["meta", other, ..] => {
                warn(
                    &mut warnings,
                    format!(
                        "unknown bundle meta field {other:?} ignored",
                        other = echo(other)
                    ),
                );
            }
            ["page", id] => match SettingsPage::from_id(id) {
                Some(page) => {
                    pages.insert(page);
                }
                None => warn(
                    &mut warnings,
                    format!("unknown page {id:?} ignored", id = echo(id)),
                ),
            },
            ["entry", page_id, raw_key, raw_value] => {
                let Some(key) = unesc(raw_key) else {
                    refuse(&mut refused, raw_key, "key has invalid escaping".into());
                    continue;
                };
                if is_sensitive_key(&key) {
                    refuse(&mut refused, &key, "sensitive keys never migrate".into());
                    continue;
                }
                if let Err(reason) = validate_key(&key) {
                    refuse(&mut refused, &key, reason);
                    continue;
                }
                let Some(page) = SettingsPage::from_id(page_id) else {
                    refuse(
                        &mut refused,
                        &key,
                        format!("unknown page {page_id:?}", page_id = echo(page_id)),
                    );
                    continue;
                };
                if !pages.contains(&page) {
                    refuse(
                        &mut refused,
                        &key,
                        format!("page {} was not declared in the bundle", page.id()),
                    );
                    continue;
                }
                if SettingsPage::for_key(&key) != page {
                    refuse(
                        &mut refused,
                        &key,
                        format!(
                            "entry claims page {} but the key belongs to {}",
                            page.id(),
                            SettingsPage::for_key(&key).id()
                        ),
                    );
                    continue;
                }
                let Some(value) = decode_value(raw_value) else {
                    refuse(&mut refused, &key, "value encoding is invalid".into());
                    continue;
                };
                let folded = folded_key(&key);
                if let Some(refused_value) = refused_folded.get(&folded) {
                    if *refused_value != value {
                        ambiguous.insert(folded.clone());
                        refuse(
                            &mut refused,
                            &key,
                            "duplicate entry with a different value; neither applies".into(),
                        );
                        continue;
                    }
                }
                if ambiguous.contains(&folded) {
                    refuse(
                        &mut refused,
                        &key,
                        "key was made ambiguous by an earlier duplicate".into(),
                    );
                    continue;
                }
                if let Some(exact) = tombstone_folded.remove(&folded) {
                    removed_tombstones.insert(exact);
                    ambiguous.insert(folded);
                    refuse(
                        &mut refused,
                        &key,
                        "key is both set and deleted by the bundle; neither applies".into(),
                    );
                    continue;
                }
                if let Some((exact, existing_value)) = entry_folded.get(&folded).cloned() {
                    if exact == key && existing_value == value {
                        warn(
                            &mut warnings,
                            format!("duplicate entry for {key:?} ignored", key = echo(&key)),
                        );
                    } else {
                        removed_entries.insert(exact);
                        entry_folded.remove(&folded);
                        ambiguous.insert(folded);
                        refuse(
                            &mut refused,
                            &key,
                            "duplicate entry with a different value; neither applies".into(),
                        );
                    }
                    continue;
                }
                if let Err(reason) = validate_entry_semantics(&key, &value) {
                    refused_folded.insert(folded, value);
                    refuse(&mut refused, &key, reason);
                    continue;
                }
                if entries.len() >= MAX_BUNDLE_ENTRIES {
                    return Err(format!(
                        "bundle has too many entries (max {MAX_BUNDLE_ENTRIES})"
                    ));
                }
                entry_folded.insert(folded, (key.clone(), value.clone()));
                entries.push(BundleEntry { key, page, value });
            }
            ["delete", page_id, raw_key] => {
                let Some(key) = unesc(raw_key) else {
                    refuse(&mut refused, raw_key, "key has invalid escaping".into());
                    continue;
                };
                if is_sensitive_key(&key) {
                    refuse(
                        &mut refused,
                        &key,
                        "sensitive keys cannot be deleted by a bundle".into(),
                    );
                    continue;
                }
                if let Err(reason) = validate_key(&key) {
                    refuse(&mut refused, &key, reason);
                    continue;
                }
                let Some(page) = SettingsPage::from_id(page_id) else {
                    refuse(
                        &mut refused,
                        &key,
                        format!("unknown page {page_id:?}", page_id = echo(page_id)),
                    );
                    continue;
                };
                if !pages.contains(&page) || SettingsPage::for_key(&key) != page {
                    refuse(
                        &mut refused,
                        &key,
                        "deletion page is undeclared or does not own the key".into(),
                    );
                    continue;
                }
                let folded = folded_key(&key);
                if ambiguous.contains(&folded) {
                    refuse(
                        &mut refused,
                        &key,
                        "key was made ambiguous by an earlier duplicate".into(),
                    );
                    continue;
                }
                if let Some((exact, _)) = entry_folded.remove(&folded) {
                    removed_entries.insert(exact);
                    ambiguous.insert(folded);
                    refuse(
                        &mut refused,
                        &key,
                        "key is both set and deleted by the bundle; neither applies".into(),
                    );
                    continue;
                }
                if tombstone_folded.contains_key(&folded) {
                    continue;
                }
                tombstone_folded.insert(folded, key.clone());
                tombstones.push(key);
            }
            ["profile", raw_name, updated] => {
                let Some(raw_name) = unesc(raw_name) else {
                    refuse(
                        &mut refused,
                        raw_name,
                        "profile name has invalid escaping".into(),
                    );
                    continue;
                };
                let name = match validate_profile_name(&raw_name) {
                    Ok(name) => name,
                    Err(reason) => {
                        refuse(&mut refused, &raw_name, reason);
                        continue;
                    }
                };
                let Some(updated_unix) = canonical_i64(updated).filter(|v| *v >= 0) else {
                    refuse(
                        &mut refused,
                        &name,
                        "profile update time is not canonical".into(),
                    );
                    continue;
                };
                if !profile_slugs.insert(profile_slug(&name))
                    || !profile_folded_names.insert(folded_profile_name(&name))
                {
                    refuse(
                        &mut refused,
                        &name,
                        "duplicate profile in bundle (names collide after normalisation)".into(),
                    );
                    continue;
                }
                if profiles.len() >= MAX_BUNDLE_PROFILES {
                    return Err(format!(
                        "bundle has too many profiles (max {MAX_BUNDLE_PROFILES})"
                    ));
                }
                profile_index.insert(name.clone(), profiles.len());
                profiles.push(BundleProfile {
                    name,
                    values: BTreeMap::new(),
                    updated_unix,
                });
                profile_value_folded.push(BTreeMap::new());
                profile_value_ambiguous.push(BTreeSet::new());
                profile_value_refused.push(BTreeMap::new());
            }
            ["pvalue", raw_name, raw_key, raw_value] => {
                let (Some(name), Some(key), Some(value)) =
                    (unesc(raw_name), unesc(raw_key), unesc(raw_value))
                else {
                    refuse(
                        &mut refused,
                        raw_key,
                        "profile value has invalid escaping".into(),
                    );
                    continue;
                };
                // Exact name only: a slug-colliding spelling
                // ("My Profile!") must not attribute values
                // to a different profile declaration.
                let Some(&index) = profile_index.get(&name) else {
                    refuse(
                        &mut refused,
                        &key,
                        format!(
                            "profile value for undeclared profile {name:?}",
                            name = echo(&name)
                        ),
                    );
                    continue;
                };
                if is_sensitive_key(&key) {
                    refuse(&mut refused, &key, "sensitive keys never migrate".into());
                    continue;
                }
                if let Err(reason) = validate_key(&key) {
                    refuse(&mut refused, &key, reason);
                    continue;
                }
                let folded = folded_key(&key);
                if let Some(refused_value) = profile_value_refused[index].get(&folded) {
                    if *refused_value != value {
                        profile_value_ambiguous[index].insert(folded.clone());
                        refuse(
                            &mut refused,
                            &key,
                            "duplicate profile value with different content; neither applies"
                                .into(),
                        );
                        continue;
                    }
                }
                if profile_value_ambiguous[index].contains(&folded) {
                    refuse(
                        &mut refused,
                        &key,
                        "profile key was made ambiguous by an earlier duplicate".into(),
                    );
                    continue;
                }
                if let Some(exact) = profile_value_folded[index].get(&folded).cloned() {
                    if exact == key && profiles[index].values.get(&key) == Some(&value) {
                        continue;
                    }
                    profiles[index].values.remove(&exact);
                    profile_value_folded[index].remove(&folded);
                    profile_value_ambiguous[index].insert(folded);
                    refuse(
                        &mut refused,
                        &key,
                        "duplicate profile value with different content; neither applies".into(),
                    );
                    continue;
                }
                if credential_shaped_text(&value) {
                    profile_value_refused[index].insert(folded, value);
                    refuse(
                        &mut refused,
                        &key,
                        "credential-bearing profile values never migrate".into(),
                    );
                    continue;
                }
                if let Err(reason) = crate::settings_profiles::validate_entry(&key, &value) {
                    profile_value_refused[index].insert(folded, value);
                    refuse(&mut refused, &key, reason);
                    continue;
                }
                if profiles[index].values.len() >= MAX_KEYS_PER_PROFILE {
                    refuse(&mut refused, &key, "profile key limit reached".into());
                    continue;
                }
                profile_value_folded[index].insert(folded, key.clone());
                profiles[index].values.insert(key, value);
            }
            [kind, ..] => {
                warn(
                    &mut warnings,
                    format!(
                        "unknown bundle line kind {kind:?} ignored",
                        kind = echo(kind)
                    ),
                );
            }
            [] => {}
        }
    }
    if meta_version.is_none() {
        warn(
            &mut warnings,
            "bundle has no meta version line; header version trusted".into(),
        );
    }
    entries.retain(|e| !removed_entries.contains(&e.key));
    tombstones.retain(|k| !removed_tombstones.contains(k));
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    tombstones.sort();
    Ok(ParsedBundle {
        bundle: SettingsBundle {
            version: BUNDLE_VERSION,
            created_unix,
            source,
            pages,
            entries,
            tombstones,
            profiles,
            has_checksum,
        },
        refused,
        warnings,
    })
}

// ------------------------------------------------------- migration plan

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MergePolicy {
    /// Incoming value wins on conflict (classic import).
    PreferIncoming,
    /// Current value wins; the bundle only fills missing keys.
    PreferCurrent,
    /// Any conflict blocks the whole import until resolved.
    FailOnConflict,
}

impl MergePolicy {
    pub fn id(self) -> &'static str {
        match self {
            MergePolicy::PreferIncoming => "prefer-incoming",
            MergePolicy::PreferCurrent => "prefer-current",
            MergePolicy::FailOnConflict => "fail-on-conflict",
        }
    }
    pub fn from_id(id: &str) -> Option<MergePolicy> {
        match bounded_id(id)?.as_str() {
            "prefer-incoming" | "incoming" | "overwrite" => Some(MergePolicy::PreferIncoming),
            "prefer-current" | "current" | "fill-gaps" => Some(MergePolicy::PreferCurrent),
            "fail-on-conflict" | "fail" | "strict" => Some(MergePolicy::FailOnConflict),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanOptions {
    pub policy: Option<MergePolicy>,
    pub page_policies: BTreeMap<SettingsPage, MergePolicy>,
    /// Pages where current keys absent from the bundle are
    /// planned for deletion (still gated by `allow_deletions`).
    pub replace_pages: BTreeSet<SettingsPage>,
    /// Tombstones and replace-page deletions only take effect
    /// when this is set; otherwise they plan as skips.
    pub allow_deletions: bool,
    /// Import-side page filter; `None` = every declared page.
    pub include_pages: Option<BTreeSet<SettingsPage>>,
}

impl PlanOptions {
    pub fn new(policy: MergePolicy) -> Self {
        Self {
            policy: Some(policy),
            ..Self::default()
        }
    }
    fn policy_for(&self, page: SettingsPage) -> MergePolicy {
        self.page_policies
            .get(&page)
            .copied()
            .or(self.policy)
            .unwrap_or(MergePolicy::PreferIncoming)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    Set,
    Delete,
    Skip,
}

#[derive(Clone, PartialEq)]
pub struct PlanAction {
    pub key: String,
    pub page: SettingsPage,
    pub kind: ActionKind,
    pub old: Option<ConfigValue>,
    pub new: Option<ConfigValue>,
    pub reason: String,
}

#[derive(Clone, PartialEq)]
pub struct Conflict {
    pub key: String,
    pub page: SettingsPage,
    pub current: ConfigValue,
    pub incoming: ConfigValue,
    /// True when the value *type* changes, not just the value.
    pub type_change: bool,
    pub resolution: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageSummary {
    pub set: usize,
    pub delete: usize,
    pub skip: usize,
    pub unchanged: usize,
    pub conflicts: usize,
}

#[derive(Clone, PartialEq)]
pub struct MigrationPlan {
    pub actions: Vec<PlanAction>,
    pub conflicts: Vec<Conflict>,
    pub refused: Vec<Refusal>,
    pub warnings: Vec<String>,
    pub unchanged: usize,
    pub per_page: BTreeMap<SettingsPage, PageSummary>,
    /// Fail-on-conflict found conflicts: apply must refuse.
    pub blocked: bool,
    /// Deletions or conflicts present: the UI must confirm.
    pub requires_confirmation: bool,
}

impl MigrationPlan {
    pub fn sets(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| a.kind == ActionKind::Set)
            .count()
    }
    pub fn deletes(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| a.kind == ActionKind::Delete)
            .count()
    }
    pub fn skips(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| a.kind == ActionKind::Skip)
            .count()
    }
    pub fn is_noop(&self) -> bool {
        self.sets() == 0 && self.deletes() == 0
    }

    pub fn summary(&self) -> String {
        format!(
            "{} to set, {} to delete, {} skipped, {} unchanged, {} conflict(s), {} refused{}",
            self.sets(),
            self.deletes(),
            self.skips(),
            self.unchanged,
            self.conflicts.len(),
            self.refused.len(),
            if self.blocked { " (blocked)" } else { "" },
        )
    }

    /// Plain-text dry-run diff for the Settings UI / agent.
    /// Every untrusted field renders through the bounded
    /// credential-redacting echo (keys, reasons, warnings,
    /// refusal subjects), values through the keyed display
    /// (a sensitive key's value never renders), and the
    /// aggregate row count is capped with an honest omitted
    /// count, so a forged plan cannot flood or leak through
    /// this audit sink.
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = vec![format!("Import plan: {}", self.summary())];
        for (page, s) in &self.per_page {
            lines.push(format!(
                "{}: {} set, {} delete, {} skip, {} unchanged, {} conflict(s)",
                page.label(),
                s.set,
                s.delete,
                s.skip,
                s.unchanged,
                s.conflicts
            ));
        }
        let total = self.actions.len() + self.refused.len() + self.warnings.len();
        let mut rendered = 0usize;
        for action in self.actions.iter().take(MAX_RENDER_ITEMS) {
            rendered += 1;
            let key = echo(&action.key);
            let line = match action.kind {
                ActionKind::Set => format!(
                    "set {}: {} -> {}",
                    key,
                    action
                        .old
                        .as_ref()
                        .map(|v| display_keyed_value(&action.key, v))
                        .unwrap_or_else(|| "(unset)".into()),
                    action
                        .new
                        .as_ref()
                        .map(|v| display_keyed_value(&action.key, v))
                        .unwrap_or_default()
                ),
                ActionKind::Delete => format!(
                    "delete {} (was {})",
                    key,
                    action
                        .old
                        .as_ref()
                        .map(|v| display_keyed_value(&action.key, v))
                        .unwrap_or_default()
                ),
                ActionKind::Skip => format!("skip {}: {}", key, echo(&action.reason)),
            };
            lines.push(line);
        }
        for refusal in self
            .refused
            .iter()
            .take(MAX_RENDER_ITEMS.saturating_sub(rendered))
        {
            rendered += 1;
            lines.push(format!(
                "refused {:?}: {}",
                echo(&refusal.subject),
                echo(&refusal.reason)
            ));
        }
        for warning in self
            .warnings
            .iter()
            .take(MAX_RENDER_ITEMS.saturating_sub(rendered))
        {
            rendered += 1;
            lines.push(format!("warning: {}", echo(warning)));
        }
        if total > rendered {
            lines.push(format!("...({} more row(s) omitted)", total - rendered));
        }
        lines
    }
}

/// Dry-run: plan importing `parsed` into `current` without
/// mutating anything. The bundle is revalidated here, not
/// trusted from the parser: a hand-built bundle with a
/// sensitive/invalid/credential-shaped entry, a page spoof,
/// or ambiguous folded duplicates plans as refused/blocked,
/// never as a set/delete the executor would have to catch.
pub fn plan_import(
    current: &Config,
    parsed: &ParsedBundle,
    options: &PlanOptions,
) -> MigrationPlan {
    let bundle = &parsed.bundle;
    let mut plan = MigrationPlan {
        actions: Vec::new(),
        conflicts: Vec::new(),
        refused: parsed.refused.iter().take(1024).cloned().collect(),
        warnings: parsed.warnings.iter().take(1024).cloned().collect(),
        unchanged: 0,
        per_page: BTreeMap::new(),
        blocked: false,
        requires_confirmation: false,
    };
    if parsed.refused.len() > 1024 || parsed.warnings.len() > 1024 {
        plan.blocked = true;
        plan.warnings
            .push("bundle report exceeded aggregate limits; import blocked".into());
    }
    if bundle.entries.len() > MAX_BUNDLE_ENTRIES
        || bundle.tombstones.len() > MAX_BUNDLE_LINES
        || bundle.version != BUNDLE_VERSION
    {
        plan.blocked = true;
        plan.warnings
            .push("bundle exceeds aggregate limits or version; import blocked".into());
    }
    let page_included = |page: SettingsPage| match &options.include_pages {
        Some(selected) => selected.contains(&page),
        None => true,
    };
    let mut bundle_folded: BTreeMap<String, ConfigValue> = BTreeMap::new();
    let mut ambiguous: BTreeSet<String> = BTreeSet::new();

    for entry in bundle.entries.iter().take(MAX_BUNDLE_ENTRIES) {
        if plan.actions.len() >= MAX_PLAN_ACTIONS {
            plan.blocked = true;
            break;
        }
        // Validated transition: page ownership, key shape,
        // sensitive/credential judgement and semantics all
        // rechecked before the value is cloned into a plan.
        let invalid = if SettingsPage::for_key(&entry.key) != entry.page
            || !bundle.pages.contains(&entry.page)
        {
            Some("entry page is undeclared or does not own the key".to_string())
        } else {
            validate_entry_semantics(&entry.key, &entry.value).err()
        };
        if let Some(reason) = invalid {
            if plan.refused.len() < 1024 {
                plan.refused.push(Refusal {
                    subject: echo(&entry.key),
                    reason,
                });
            }
            continue;
        }
        let folded = folded_key(&entry.key);
        if ambiguous.contains(&folded) {
            plan.blocked = true;
            continue;
        }
        if let Some(existing) = bundle_folded.get(&folded) {
            if *existing != entry.value {
                ambiguous.insert(folded);
                plan.blocked = true;
                if plan.refused.len() < 1024 {
                    plan.refused.push(Refusal {
                        subject: echo(&entry.key),
                        reason: "duplicate entry with a different value; import blocked".into(),
                    });
                }
            }
            continue;
        }
        bundle_folded.insert(folded, entry.value.clone());
        let summary = plan.per_page.entry(entry.page).or_default();
        if !page_included(entry.page) {
            summary.skip += 1;
            plan.actions.push(PlanAction {
                key: entry.key.clone(),
                page: entry.page,
                kind: ActionKind::Skip,
                old: current.get(&entry.key).cloned(),
                new: Some(entry.value.clone()),
                reason: "page not selected for import".into(),
            });
            continue;
        }
        if !SettingsPage::is_known_key(&entry.key) && plan.warnings.len() < 1024 {
            plan.warnings.push(format!(
                "{:?} is not owned by a known Settings page; kept as-is",
                echo(&entry.key)
            ));
        }
        let existing = current.get(&entry.key).cloned();
        match &existing {
            Some(old) if *old == entry.value => {
                summary.unchanged += 1;
                plan.unchanged += 1;
            }
            Some(old) => {
                let type_change = value_type_name(old) != value_type_name(&entry.value);
                let policy = options.policy_for(entry.page);
                let (kind, resolution) = match policy {
                    MergePolicy::PreferIncoming => (
                        ActionKind::Set,
                        if type_change {
                            "incoming wins (type changes)".to_string()
                        } else {
                            "incoming wins".to_string()
                        },
                    ),
                    MergePolicy::PreferCurrent => {
                        (ActionKind::Skip, "current value kept".to_string())
                    }
                    MergePolicy::FailOnConflict => {
                        plan.blocked = true;
                        (ActionKind::Skip, "blocked: unresolved conflict".to_string())
                    }
                };
                summary.conflicts += 1;
                match kind {
                    ActionKind::Set => summary.set += 1,
                    _ => summary.skip += 1,
                }
                plan.conflicts.push(Conflict {
                    key: entry.key.clone(),
                    page: entry.page,
                    current: old.clone(),
                    incoming: entry.value.clone(),
                    type_change,
                    resolution: resolution.clone(),
                });
                plan.actions.push(PlanAction {
                    key: entry.key.clone(),
                    page: entry.page,
                    kind,
                    old: existing,
                    new: Some(entry.value.clone()),
                    reason: resolution,
                });
            }
            None => {
                summary.set += 1;
                plan.actions.push(PlanAction {
                    key: entry.key.clone(),
                    page: entry.page,
                    kind: ActionKind::Set,
                    old: None,
                    new: Some(entry.value.clone()),
                    reason: "new setting".into(),
                });
            }
        }
    }

    // Tombstones, revalidated the same way.
    let mut tombstone_folded: BTreeSet<String> = BTreeSet::new();
    for key in bundle.tombstones.iter().take(MAX_BUNDLE_LINES) {
        if plan.actions.len() >= MAX_PLAN_ACTIONS {
            plan.blocked = true;
            break;
        }
        let page = SettingsPage::for_key(key);
        if is_sensitive_key(key) || validate_key(key).is_err() || !bundle.pages.contains(&page) {
            if plan.refused.len() < 1024 {
                plan.refused.push(Refusal {
                    subject: echo(key),
                    reason: "tombstone is sensitive, invalid, or on an undeclared page".into(),
                });
            }
            continue;
        }
        let folded = folded_key(key);
        if bundle_folded.contains_key(&folded) || ambiguous.contains(&folded) {
            plan.blocked = true;
            if plan.refused.len() < 1024 {
                plan.refused.push(Refusal {
                    subject: echo(key),
                    reason: "key is both set and deleted by the bundle; import blocked".into(),
                });
            }
            continue;
        }
        if !tombstone_folded.insert(folded) {
            continue;
        }
        let summary = plan.per_page.entry(page).or_default();
        let existing = current.get(key).cloned();
        if !page_included(page) {
            summary.skip += 1;
            plan.actions.push(PlanAction {
                key: key.clone(),
                page,
                kind: ActionKind::Skip,
                old: existing,
                new: None,
                reason: "page not selected for import".into(),
            });
        } else if existing.is_none() {
            summary.unchanged += 1;
            plan.unchanged += 1;
        } else if options.allow_deletions {
            summary.delete += 1;
            plan.actions.push(PlanAction {
                key: key.clone(),
                page,
                kind: ActionKind::Delete,
                old: existing,
                new: None,
                reason: "bundle tombstone".into(),
            });
        } else {
            summary.skip += 1;
            plan.actions.push(PlanAction {
                key: key.clone(),
                page,
                kind: ActionKind::Skip,
                old: existing,
                new: None,
                reason: "deletions not allowed for this import".into(),
            });
        }
    }

    // Replace-page semantics: current keys on a replaced page
    // that the bundle does not carry are deleted (sensitive
    // keys are never touched, even here). The current
    // document is flattened once, not once per page.
    if !options.replace_pages.is_empty() {
        let flat = current.flatten();
        if flat.len() > MAX_PLAN_ACTIONS {
            plan.blocked = true;
            plan.warnings.push(
                "current document exceeds aggregate limits; replace-page import blocked".into(),
            );
        } else {
            let flat_folded: Vec<String> = flat.iter().map(|(k, _)| folded_key(k)).collect();
            for page in &options.replace_pages {
                if !bundle.pages.contains(page) {
                    if plan.warnings.len() < 1024 {
                        plan.warnings.push(format!(
                            "replace requested for {} but the bundle does not declare that page; ignored",
                            page.label()
                        ));
                    }
                    continue;
                }
                if !page_included(*page) {
                    continue;
                }
                for ((key, value), folded) in flat.iter().zip(&flat_folded) {
                    if plan.actions.len() >= MAX_PLAN_ACTIONS {
                        plan.blocked = true;
                        break;
                    }
                    if SettingsPage::for_key(key) != *page
                        || bundle_folded.contains_key(folded)
                        || tombstone_folded.contains(folded)
                    {
                        continue;
                    }
                    if is_sensitive_key(key) || validate_key(key).is_err() {
                        if plan.warnings.len() < 1024 {
                            plan.warnings.push(format!(
                                "{key:?} is sensitive or invalid and survives replace-page import",
                                key = echo(key)
                            ));
                        }
                        continue;
                    }
                    let summary = plan.per_page.entry(*page).or_default();
                    if options.allow_deletions {
                        summary.delete += 1;
                        plan.actions.push(PlanAction {
                            key: key.clone(),
                            page: *page,
                            kind: ActionKind::Delete,
                            old: Some(value.clone()),
                            new: None,
                            reason: "absent from bundle on a replaced page".into(),
                        });
                    } else {
                        summary.skip += 1;
                        plan.actions.push(PlanAction {
                            key: key.clone(),
                            page: *page,
                            kind: ActionKind::Skip,
                            old: Some(value.clone()),
                            new: None,
                            reason: "replace-page deletion not allowed for this import".into(),
                        });
                    }
                }
            }
        }
    }

    plan.actions.sort_by(|a, b| a.key.cmp(&b.key));
    plan.conflicts.sort_by(|a, b| a.key.cmp(&b.key));
    plan.requires_confirmation = plan.deletes() > 0 || !plan.conflicts.is_empty();
    plan
}

// -------------------------------------------------------------- rollback

/// Prior state of exactly the keys an import touched, so the
/// import can be undone precisely. Serialisable with the same
/// hardening as a bundle; sensitive keys can never be inside
/// because a plan never touches them.
#[derive(Clone, PartialEq)]
pub struct RollbackSnapshot {
    pub created_unix: i64,
    pub label: String,
    /// key -> prior value (`None` = key was absent).
    pub prior: Vec<(String, Option<ConfigValue>)>,
}

impl RollbackSnapshot {
    pub fn summary(&self) -> String {
        format!(
            "rollback snapshot ({} key(s), taken at {})",
            self.prior.len(),
            self.created_unix
        )
    }

    pub fn serialize(&self) -> String {
        // Bounded, injection-resistant, and never granting
        // what deserialize/effective state refuses: sensitive,
        // credential-shaped, invalid, duplicate/folded,
        // unencodable or over-budget material is withheld
        // (deserialize then refuses the token loudly instead
        // of undoing only part of the import), and the
        // withheld marker itself never echoes a raw
        // credential-shaped key or label.
        let mut body = String::from("# Crabby Settings rollback v1\n");
        let mut withheld_any = false;
        if self.created_unix < 0 {
            withheld_any = true;
            body.push_str("meta\tcreated\t0\n");
        } else {
            body.push_str(&format!("meta\tcreated\t{}\n", self.created_unix));
        }
        if !self.label.is_empty() {
            match validate_source_label(&self.label) {
                Ok(label) if label == self.label => {
                    body.push_str(&format!("meta\tlabel\t{}\n", esc(&label)));
                }
                _ => withheld_any = true,
            }
        }
        if self.prior.len() > MAX_SNAPSHOT_KEYS {
            withheld_any = true;
        }
        // Sort references, never clone the prior values; a
        // forged flood snapshot costs a bounded scan.
        let mut prior: Vec<&(String, Option<ConfigValue>)> =
            self.prior.iter().take(MAX_SNAPSHOT_KEYS).collect();
        prior.sort_by(|a, b| a.0.cmp(&b.0));
        let mut seen_folded: BTreeSet<String> = BTreeSet::new();
        for (key, value) in prior {
            let key_ok = validate_key(key).is_ok() && !is_sensitive_key(key);
            let duplicate = key_ok && !seen_folded.insert(folded_key(key));
            let value_ok = value
                .as_ref()
                .is_none_or(|v| validate_entry_semantics(key, v).is_ok());
            let line = if !key_ok || duplicate || !value_ok {
                withheld_any = true;
                // Identity keys may be named; anything else
                // (assignment-shaped, invalid, flood) is a
                // placeholder so the marker cannot leak.
                if key_ok && !credential_shaped_text(key) {
                    format!("withheld\t{}\n", esc(key))
                } else {
                    "withheld\twithheld\n".to_string()
                }
            } else {
                match value {
                    Some(value) => match encode_value(value) {
                        Some(encoded) => format!("prior\t{}\t{}\n", esc(key), encoded),
                        None => {
                            withheld_any = true;
                            format!("withheld\t{}\n", esc(key))
                        }
                    },
                    None => format!("absent\t{}\n", esc(key)),
                }
            };
            if body.len() + line.len() + 64 > MAX_BUNDLE_BYTES {
                withheld_any = true;
                break;
            }
            body.push_str(&line);
        }
        if withheld_any && !body.contains("\nwithheld\t") {
            body.push_str("withheld\twithheld\n");
        }
        with_checksum(body)
    }

    pub fn deserialize(text: &str) -> Result<RollbackSnapshot, String> {
        if text.len() > MAX_BUNDLE_BYTES {
            return Err("rollback snapshot too large".into());
        }
        let first = text
            .lines()
            .next()
            .unwrap_or("")
            .trim_matches(|c| matches!(c, ' ' | '\t' | '\r'));
        if first != "# Crabby Settings rollback v1" {
            return Err("not a Crabby settings rollback snapshot".into());
        }
        let (body, has_checksum) = strip_checksum(text)?;
        if !has_checksum {
            return Err("rollback snapshot has no checksum; refusing to trust it".into());
        }
        let mut snapshot = RollbackSnapshot {
            created_unix: 0,
            label: String::new(),
            prior: Vec::new(),
        };
        let mut seen_folded: BTreeSet<String> = BTreeSet::new();
        let mut seen_created = false;
        let mut seen_label = false;
        for (index, raw_line) in body.lines().enumerate() {
            if index >= MAX_BUNDLE_LINES || raw_line.len() > MAX_LINE_BYTES {
                return Err("rollback snapshot exceeds size limits".into());
            }
            let line = raw_line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.as_slice() {
                ["meta", "created", v] => {
                    if seen_created {
                        return Err("rollback snapshot repeats meta created".into());
                    }
                    seen_created = true;
                    snapshot.created_unix = canonical_i64(v)
                        .filter(|created| *created >= 0)
                        .ok_or("rollback snapshot creation time is not canonical")?;
                }
                ["meta", "label", v] => {
                    if seen_label {
                        return Err("rollback snapshot repeats meta label".into());
                    }
                    seen_label = true;
                    snapshot.label = unesc(v)
                        .and_then(|s| validate_source_label(&s).ok())
                        .ok_or("rollback snapshot label is invalid")?;
                }
                ["withheld", raw_key] => {
                    let key = unesc(raw_key).unwrap_or_else(|| raw_key.to_string());
                    return Err(format!(
                        "rollback snapshot withholds {key:?} (sensitive or unencodable); refusing a partial undo token",
                        key = echo(&key)
                    ));
                }
                ["prior", raw_key, raw_value] => {
                    if snapshot.prior.len() >= MAX_SNAPSHOT_KEYS {
                        return Err("rollback snapshot has too many keys".into());
                    }
                    let key = unesc(raw_key).ok_or("snapshot key has invalid escaping")?;
                    if is_sensitive_key(&key) {
                        return Err(format!(
                            "snapshot contains sensitive key {key:?}",
                            key = echo(&key)
                        ));
                    }
                    validate_key(&key)?;
                    if !seen_folded.insert(folded_key(&key)) {
                        return Err(format!("snapshot repeats key {key:?}", key = echo(&key)));
                    }
                    let value = decode_value(raw_value).ok_or_else(|| {
                        format!("snapshot value for {key:?} is invalid", key = echo(&key))
                    })?;
                    // Semantic gate: a snapshot must not
                    // restore a value import would refuse
                    // (out-of-range core value, credential
                    // shape) just because it parses.
                    validate_entry_semantics(&key, &value)?;
                    snapshot.prior.push((key, Some(value)));
                }
                ["absent", raw_key] => {
                    if snapshot.prior.len() >= MAX_SNAPSHOT_KEYS {
                        return Err("rollback snapshot has too many keys".into());
                    }
                    let key = unesc(raw_key).ok_or("snapshot key has invalid escaping")?;
                    if is_sensitive_key(&key) {
                        return Err(format!(
                            "snapshot contains sensitive key {key:?}",
                            key = echo(&key)
                        ));
                    }
                    validate_key(&key)?;
                    if !seen_folded.insert(folded_key(&key)) {
                        return Err(format!("snapshot repeats key {key:?}", key = echo(&key)));
                    }
                    snapshot.prior.push((key, None));
                }
                _ => {
                    return Err(format!("unknown snapshot line: {}", echo(line)));
                }
            }
        }
        snapshot.prior.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(snapshot)
    }
}

/// Apply a dry-run plan. Blocked plans and hand-built plans
/// touching sensitive/invalid keys, spoofing a page,
/// repeating a folded key, carrying a credential-shaped
/// value, or stale against the current document are refused
/// before anything changes; the input document is never
/// mutated. This is the executor sink: every action is
/// judged as an argv element would be, before it runs.
pub fn apply_plan(
    current: &Config,
    plan: &MigrationPlan,
    now_unix: i64,
    label: &str,
) -> Result<(Config, RollbackSnapshot), String> {
    if plan.blocked {
        return Err(format!(
            "import blocked by {} unresolved conflict(s); resolve them or choose another merge policy",
            plan.conflicts.len()
        ));
    }
    if plan.actions.len() > MAX_PLAN_ACTIONS {
        return Err(format!(
            "plan has too many actions (max {MAX_PLAN_ACTIONS})"
        ));
    }
    if now_unix < 0 {
        return Err("snapshot time must not be negative".into());
    }
    let mut planned_folded: BTreeSet<String> = BTreeSet::new();
    for action in &plan.actions {
        if action.kind == ActionKind::Skip {
            continue;
        }
        if is_sensitive_key(&action.key) {
            return Err(format!(
                "plan touches sensitive key {:?}",
                echo(&action.key)
            ));
        }
        validate_key(&action.key)?;
        if SettingsPage::for_key(&action.key) != action.page {
            return Err(format!(
                "plan action for {:?} claims the wrong page",
                echo(&action.key)
            ));
        }
        // Contradictory duplicate actions must not resolve
        // last-wins (folded spellings included), and a Set
        // with no value (or a Delete carrying one) is not an
        // honest action to count, snapshot, or report.
        if !planned_folded.insert(folded_key(&action.key)) {
            return Err(format!("plan repeats key {:?}", echo(&action.key)));
        }
        match (action.kind, &action.new) {
            (ActionKind::Set, Some(value)) => {
                validate_entry_semantics(&action.key, value)?;
            }
            (ActionKind::Set, None) => {
                return Err(format!("plan sets {:?} with no value", echo(&action.key)));
            }
            (ActionKind::Delete, Some(_)) => {
                return Err(format!(
                    "plan deletes {:?} but carries a value",
                    echo(&action.key)
                ));
            }
            _ => {}
        }
        // Stale-plan judgement: the value the plan was made
        // against must still be the current value, so an
        // intervening change is never silently clobbered.
        if action.old.as_ref() != current.get(&action.key) {
            return Err(format!(
                "plan is stale for {:?}: the current value changed since planning",
                echo(&action.key)
            ));
        }
    }
    let mut out = current.clone();
    let mut prior: Vec<(String, Option<ConfigValue>)> = Vec::new();
    for action in &plan.actions {
        if action.kind == ActionKind::Skip {
            continue;
        }
        prior.push((action.key.clone(), current.get(&action.key).cloned()));
        match action.kind {
            ActionKind::Set => {
                if let Some(value) = &action.new {
                    out.set(&action.key, value.clone());
                }
            }
            ActionKind::Delete => {
                out.remove(&action.key);
            }
            ActionKind::Skip => {}
        }
    }
    prior.sort_by(|a, b| a.0.cmp(&b.0));
    Ok((
        out,
        RollbackSnapshot {
            created_unix: now_unix,
            label: validate_source_label(label).unwrap_or_default(),
            prior,
        },
    ))
}

/// Undo an import: restore every touched key to its prior state
/// (re-adding deleted keys, removing added ones). Keys the
/// import never touched are left exactly as they are now.
/// A hand-built snapshot is revalidated whole before any
/// key is restored.
pub fn rollback(current: &Config, snapshot: &RollbackSnapshot) -> Result<Config, String> {
    if snapshot.prior.len() > MAX_SNAPSHOT_KEYS {
        return Err(format!(
            "snapshot has too many keys (max {MAX_SNAPSHOT_KEYS})"
        ));
    }
    let mut seen_folded: BTreeSet<String> = BTreeSet::new();
    for (key, prior) in &snapshot.prior {
        if is_sensitive_key(key) {
            return Err(format!(
                "snapshot touches sensitive key {key:?}",
                key = echo(key)
            ));
        }
        validate_key(key)?;
        if !seen_folded.insert(folded_key(key)) {
            return Err(format!("snapshot repeats key {key:?}", key = echo(key)));
        }
        if let Some(value) = prior {
            validate_entry_semantics(key, value)?;
        }
    }
    let mut out = current.clone();
    for (key, prior) in &snapshot.prior {
        match prior {
            Some(value) => out.set(key, value.clone()),
            None => {
                out.remove(key);
            }
        }
    }
    Ok(out)
}

// ------------------------------------------------------ profile migration

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileConflictPolicy {
    SkipExisting,
    ReplaceExisting,
    /// Existing keys survive; incoming keys overlay per key.
    MergeValues,
    /// Import under a deterministic "Name (2)" style rename.
    RenameIncoming,
}

impl ProfileConflictPolicy {
    pub fn id(self) -> &'static str {
        match self {
            ProfileConflictPolicy::SkipExisting => "skip-existing",
            ProfileConflictPolicy::ReplaceExisting => "replace-existing",
            ProfileConflictPolicy::MergeValues => "merge-values",
            ProfileConflictPolicy::RenameIncoming => "rename-incoming",
        }
    }
    pub fn from_id(id: &str) -> Option<ProfileConflictPolicy> {
        match bounded_id(id)?.as_str() {
            "skip-existing" | "skip" => Some(ProfileConflictPolicy::SkipExisting),
            "replace-existing" | "replace" => Some(ProfileConflictPolicy::ReplaceExisting),
            "merge-values" | "merge" => Some(ProfileConflictPolicy::MergeValues),
            "rename-incoming" | "rename" => Some(ProfileConflictPolicy::RenameIncoming),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProfileActionKind {
    Create,
    Replace,
    Merge,
    RenameCreate,
    Skip,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProfileAction {
    pub incoming_name: String,
    pub final_name: String,
    pub kind: ProfileActionKind,
    pub keys: usize,
    pub reason: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ProfileMigrationPlan {
    pub actions: Vec<ProfileAction>,
    pub refused: Vec<Refusal>,
}

impl ProfileMigrationPlan {
    pub fn summary(&self) -> String {
        let count =
            |kind: ProfileActionKind| self.actions.iter().filter(|a| a.kind == kind).count();
        format!(
            "{} create, {} replace, {} merge, {} renamed, {} skipped, {} refused",
            count(ProfileActionKind::Create),
            count(ProfileActionKind::Replace),
            count(ProfileActionKind::Merge),
            count(ProfileActionKind::RenameCreate),
            count(ProfileActionKind::Skip),
            self.refused.len(),
        )
    }
}

fn renamed_candidate(
    base: &str,
    taken: &BTreeSet<String>,
    taken_folded: &BTreeSet<String>,
) -> Option<String> {
    for n in 2..=99 {
        let suffix = format!(" ({n})");
        let keep = MAX_PROFILE_NAME_CHARS - suffix.chars().count();
        let stem: String = base.chars().take(keep).collect();
        let candidate = format!("{}{}", stem.trim_end(), suffix);
        if validate_profile_name(&candidate).is_ok()
            && !taken.contains(&profile_slug(&candidate))
            && !taken_folded.contains(&folded_profile_name(&candidate))
        {
            return Some(candidate);
        }
    }
    None
}

/// Whole-profile judgement for hand-built bundles: name,
/// timestamp, aggregate key count, and every key/value
/// (canonical key, sensitive/credential shape, profile
/// entry rules, folded duplicates) rechecked before the
/// profile is planned or captured.
fn validate_bundle_profile(profile: &BundleProfile) -> Result<(), String> {
    validate_profile_name(&profile.name)?;
    if profile.updated_unix < 0 {
        return Err("profile update time must not be negative".into());
    }
    if profile.values.len() > MAX_KEYS_PER_PROFILE {
        return Err(format!(
            "profile has too many values (max {MAX_KEYS_PER_PROFILE})"
        ));
    }
    let mut folded: BTreeSet<String> = BTreeSet::new();
    for (key, value) in &profile.values {
        if is_sensitive_key(key) {
            return Err(format!(
                "{key:?} is sensitive and cannot live in a profile",
                key = echo(key)
            ));
        }
        validate_key(key)?;
        if credential_shaped_text(value) {
            return Err(format!(
                "{key:?} carries credential-shaped material",
                key = echo(key)
            ));
        }
        crate::settings_profiles::validate_entry(key, value)?;
        if !folded.insert(folded_key(key)) {
            return Err(format!(
                "{key:?} duplicates another profile key under folded judgement",
                key = echo(key)
            ));
        }
    }
    Ok(())
}

/// Dry-run profile migration against the existing store.
/// Hand-built bundles are revalidated; folded-name
/// collisions with an existing profile never replace or
/// merge into it under a respelled identity.
pub fn plan_profile_migration(
    existing: &ProfileStore,
    parsed: &ParsedBundle,
    policy: ProfileConflictPolicy,
) -> ProfileMigrationPlan {
    let mut plan = ProfileMigrationPlan {
        actions: Vec::new(),
        refused: parsed
            .refused
            .iter()
            .filter(|r| r.reason.contains("profile"))
            .take(1024)
            .cloned()
            .collect(),
    };
    let mut taken: BTreeSet<String> = existing
        .profiles()
        .iter()
        .take(MAX_PROFILES)
        .map(SettingsProfile::id)
        .collect();
    let mut taken_folded: BTreeSet<String> = existing
        .profiles()
        .iter()
        .take(MAX_PROFILES)
        .map(|p| folded_profile_name(&p.name))
        .collect();
    let mut planned_new = 0usize;
    for profile in parsed.bundle.profiles.iter().take(MAX_BUNDLE_PROFILES) {
        let keys = profile.values.len().min(MAX_KEYS_PER_PROFILE);
        if let Err(reason) = validate_bundle_profile(profile) {
            if plan.refused.len() < 1024 {
                plan.refused.push(Refusal {
                    subject: echo(&profile.name),
                    reason,
                });
            }
            plan.actions.push(ProfileAction {
                incoming_name: echo(&profile.name),
                final_name: echo(&profile.name),
                kind: ProfileActionKind::Skip,
                keys,
                reason: "profile failed validation".into(),
            });
            continue;
        }
        let slug = profile_slug(&profile.name);
        let folded = folded_profile_name(&profile.name);
        let exact_exists = taken.contains(&slug);
        let folded_exists = taken_folded.contains(&folded);
        let room = existing.len() + planned_new < MAX_PROFILES;
        let action = if !exact_exists && !folded_exists {
            if room {
                planned_new += 1;
                taken.insert(slug);
                taken_folded.insert(folded);
                ProfileAction {
                    incoming_name: profile.name.clone(),
                    final_name: profile.name.clone(),
                    kind: ProfileActionKind::Create,
                    keys,
                    reason: "new profile".into(),
                }
            } else {
                ProfileAction {
                    incoming_name: profile.name.clone(),
                    final_name: profile.name.clone(),
                    kind: ProfileActionKind::Skip,
                    keys,
                    reason: format!("profile limit ({MAX_PROFILES}) reached"),
                }
            }
        } else if folded_exists && !exact_exists && policy != ProfileConflictPolicy::RenameIncoming
        {
            ProfileAction {
                incoming_name: profile.name.clone(),
                final_name: profile.name.clone(),
                kind: ProfileActionKind::Skip,
                keys,
                reason: "a profile with a folded-equivalent name already exists".into(),
            }
        } else {
            match policy {
                ProfileConflictPolicy::SkipExisting => ProfileAction {
                    incoming_name: profile.name.clone(),
                    final_name: profile.name.clone(),
                    kind: ProfileActionKind::Skip,
                    keys,
                    reason: "a profile with this name already exists".into(),
                },
                ProfileConflictPolicy::ReplaceExisting => ProfileAction {
                    incoming_name: profile.name.clone(),
                    final_name: profile.name.clone(),
                    kind: ProfileActionKind::Replace,
                    keys,
                    reason: "existing profile will be replaced".into(),
                },
                ProfileConflictPolicy::MergeValues => ProfileAction {
                    incoming_name: profile.name.clone(),
                    final_name: profile.name.clone(),
                    kind: ProfileActionKind::Merge,
                    keys,
                    reason: "values merge per key, incoming wins".into(),
                },
                ProfileConflictPolicy::RenameIncoming => {
                    match renamed_candidate(&profile.name, &taken, &taken_folded) {
                        Some(candidate) if room => {
                            planned_new += 1;
                            taken.insert(profile_slug(&candidate));
                            taken_folded.insert(folded_profile_name(&candidate));
                            ProfileAction {
                                incoming_name: profile.name.clone(),
                                final_name: candidate,
                                kind: ProfileActionKind::RenameCreate,
                                keys,
                                reason: "name taken; imported under a new name".into(),
                            }
                        }
                        _ => ProfileAction {
                            incoming_name: profile.name.clone(),
                            final_name: profile.name.clone(),
                            kind: ProfileActionKind::Skip,
                            keys,
                            reason: "no free rename available".into(),
                        },
                    }
                }
            }
        };
        plan.actions.push(action);
    }
    if parsed.bundle.profiles.len() > MAX_BUNDLE_PROFILES && plan.refused.len() < 1024 {
        plan.refused.push(Refusal {
            subject: "profiles".into(),
            reason: format!("bundle has too many profiles (max {MAX_BUNDLE_PROFILES})"),
        });
    }
    plan
}

/// Apply a profile migration plan through the store's own
/// validated capture path. The whole plan is judged before
/// anything is captured (executor sink): action/profile
/// consistency, existence for replace/merge, absence for
/// create/rename, folded duplicates, and every incoming
/// value. Returns per-profile outcome lines, rendered
/// through the bounded redacting echo.
pub fn apply_profile_migration(
    store: &mut ProfileStore,
    parsed: &ParsedBundle,
    plan: &ProfileMigrationPlan,
    now_unix: i64,
) -> Result<Vec<String>, String> {
    if now_unix < 0 {
        return Err("profile capture time must not be negative".into());
    }
    if plan.actions.len() > MAX_BUNDLE_PROFILES
        || parsed.bundle.profiles.len() > MAX_BUNDLE_PROFILES
    {
        return Err(format!(
            "profile plan exceeds aggregate limits (max {MAX_BUNDLE_PROFILES})"
        ));
    }
    let incoming_by_name: BTreeMap<&str, &BundleProfile> = parsed
        .bundle
        .profiles
        .iter()
        .map(|p| (p.name.as_str(), p))
        .collect();
    if incoming_by_name.len() != parsed.bundle.profiles.len() {
        return Err("bundle repeats a profile name".into());
    }
    // Prevalidation pass: no capture happens until every
    // action is judged, so a hostile tail cannot leave a
    // half-applied migration behind.
    let mut final_folded: BTreeSet<String> = BTreeSet::new();
    for action in &plan.actions {
        let Some(incoming) = incoming_by_name.get(action.incoming_name.as_str()) else {
            return Err(format!(
                "plan refers to profile {:?} which is not in the bundle",
                echo(&action.incoming_name)
            ));
        };
        validate_bundle_profile(incoming)?;
        validate_profile_name(&action.final_name)?;
        if action.kind == ProfileActionKind::Skip {
            continue;
        }
        if !final_folded.insert(folded_profile_name(&action.final_name)) {
            return Err(format!(
                "plan repeats final profile {:?}",
                echo(&action.final_name)
            ));
        }
        let exists = store.get(&action.final_name).is_some();
        match action.kind {
            ProfileActionKind::Create | ProfileActionKind::RenameCreate => {
                if exists {
                    return Err(format!(
                        "plan creates profile {:?} which already exists",
                        echo(&action.final_name)
                    ));
                }
                if action.kind == ProfileActionKind::Create
                    && action.final_name != action.incoming_name
                {
                    return Err("create action renames the profile".into());
                }
                if action.kind == ProfileActionKind::RenameCreate
                    && action.final_name == action.incoming_name
                {
                    return Err("rename action keeps the taken name".into());
                }
            }
            ProfileActionKind::Replace | ProfileActionKind::Merge => {
                if !exists {
                    return Err(format!(
                        "plan replaces/merges profile {:?} which does not exist",
                        echo(&action.final_name)
                    ));
                }
                if action.final_name != action.incoming_name {
                    return Err("replace/merge action renames the profile".into());
                }
            }
            ProfileActionKind::Skip => {}
        }
        if action.kind == ProfileActionKind::Merge {
            let existing_keys = store
                .get(&action.final_name)
                .map(|p| p.values.len())
                .unwrap_or(0);
            if existing_keys + incoming.values.len() > MAX_KEYS_PER_PROFILE * 2 {
                return Err("merged profile exceeds aggregate limits".into());
            }
            if let Some(existing) = store.get(&action.final_name) {
                validate_bundle_profile(&BundleProfile {
                    name: existing.name.clone(),
                    values: existing.values.clone(),
                    updated_unix: existing.updated_unix.max(0),
                })?;
            }
        }
    }
    let mut outcomes = Vec::new();
    for action in &plan.actions {
        let incoming = incoming_by_name[action.incoming_name.as_str()];
        match action.kind {
            ProfileActionKind::Skip => {
                outcomes.push(format!(
                    "skipped {}: {}",
                    echo(&action.incoming_name),
                    echo(&action.reason)
                ));
            }
            ProfileActionKind::Create
            | ProfileActionKind::Replace
            | ProfileActionKind::RenameCreate => {
                let refused = store.capture(&action.final_name, &incoming.values, now_unix)?;
                outcomes.push(format!(
                    "imported {} as {}{}",
                    echo(&action.incoming_name),
                    echo(&action.final_name),
                    if refused.is_empty() {
                        String::new()
                    } else {
                        format!(" ({} value(s) refused)", refused.len())
                    }
                ));
            }
            ProfileActionKind::Merge => {
                let mut merged = store
                    .get(&action.final_name)
                    .map(|p| p.values.clone())
                    .unwrap_or_default();
                for (key, value) in &incoming.values {
                    merged.insert(key.clone(), value.clone());
                }
                let refused = store.capture(&action.final_name, &merged, now_unix)?;
                outcomes.push(format!(
                    "merged {} into {}{}",
                    echo(&action.incoming_name),
                    echo(&action.final_name),
                    if refused.is_empty() {
                        String::new()
                    } else {
                        format!(" ({} value(s) refused)", refused.len())
                    }
                ));
            }
        }
    }
    Ok(outcomes)
}

// ------------------------------------------------------- version migration

/// Human-readable migration steps between bundle versions, or
/// an honest refusal for downgrades/future versions.
pub fn migration_steps(from: u32, to: u32) -> Result<Vec<String>, String> {
    if from < MIN_SUPPORTED_VERSION {
        return Err(format!("bundle version {from} is not a known format"));
    }
    if to > BUNDLE_VERSION || from > BUNDLE_VERSION {
        return Err(format!(
            "this build supports bundles up to v{BUNDLE_VERSION}; update Crabby first"
        ));
    }
    if to < from {
        return Err(
            "downgrading a settings bundle is not supported; export again from the older build"
                .into(),
        );
    }
    let mut steps = Vec::new();
    let mut v = from;
    while v < to {
        steps.push(match v {
            1 => "v1 whole-document export -> v2 bundle: group keys by page, type every value, drop sensitive keys, add checksum".to_string(),
            _ => format!("v{v} -> v{}: no changes required", v + 1),
        });
        v += 1;
    }
    if steps.is_empty() {
        steps.push(format!("already at bundle v{to}; no migration needed"));
    }
    Ok(steps)
}

/// Convert a v1 whole-document export into a v2 bundle, with
/// the same page selection and sensitive-key exclusion as a
/// native v2 export.
pub fn convert_v1_to_v2(text: &str, options: &ExportOptions) -> Result<ExportReport, String> {
    let version = detect_version(text)?;
    if version != 1 {
        return Err(format!("expected a v1 export to convert, found v{version}"));
    }
    // Validate through the v1 importer first (bounds, key shape,
    // known-core semantics); sensitive keys come back refused.
    settings_bundle::import_preview(&Config::new(), text)?;
    let cfg =
        Config::parse(text).map_err(|e| format!("invalid v1 export: {}", echo(&e.to_string())))?;
    export_bundle(&cfg, None, options)
}

// ------------------------------------------------- bounded Debug
//
// Manual Debug for every struct carrying untrusted text or
// values: forged pub fields (flood names/keys/values,
// credential-shaped strings) never render unbounded or
// unredacted, and benign fields render as before. Derived
// Debug on these types was a raw-display sink.

impl fmt::Debug for BundleEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BundleEntry")
            .field("key", &echo(&self.key))
            .field("page", &self.page)
            .field("value", &display_keyed_value(&self.key, &self.value))
            .finish()
    }
}

impl fmt::Debug for BundleProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let items: Vec<String> = self
            .values
            .iter()
            .take(MAX_DEBUG_ITEMS)
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    echo(k),
                    if is_sensitive_key(k) {
                        settings_bundle::REDACTED.to_string()
                    } else {
                        echo(v)
                    }
                )
            })
            .collect();
        let mut values = items;
        if self.values.len() > MAX_DEBUG_ITEMS {
            values.push(format!("...({} total)", self.values.len()));
        }
        f.debug_struct("BundleProfile")
            .field("name", &echo(&self.name))
            .field("values", &values)
            .field("updated_unix", &self.updated_unix)
            .finish()
    }
}

impl fmt::Debug for SettingsBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsBundle")
            .field("version", &self.version)
            .field("created_unix", &self.created_unix)
            .field("source", &echo(&self.source))
            .field("pages", &self.pages)
            .field("entries", &debug_items(&self.entries, |e| format!("{e:?}")))
            .field("tombstones", &debug_items(&self.tombstones, |k| echo(k)))
            .field(
                "profiles",
                &debug_items(&self.profiles, |p| format!("{p:?}")),
            )
            .field("has_checksum", &self.has_checksum)
            .finish()
    }
}

impl fmt::Debug for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Refusal")
            .field("subject", &echo(&self.subject))
            .field("reason", &echo(&self.reason))
            .finish()
    }
}

impl fmt::Debug for ParsedBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedBundle")
            .field("bundle", &self.bundle)
            .field("refused", &debug_items(&self.refused, |r| format!("{r:?}")))
            .field("warnings", &debug_items(&self.warnings, |w| echo(w)))
            .finish()
    }
}

impl fmt::Debug for ExportOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportOptions")
            .field("pages", &self.pages)
            .field("include_profiles", &self.include_profiles)
            .field(
                "profile_names",
                &self
                    .profile_names
                    .as_ref()
                    .map(|names| debug_items(names, |n| echo(n))),
            )
            .field("tombstones", &debug_items(&self.tombstones, |k| echo(k)))
            .field("created_unix", &self.created_unix)
            .field("source", &echo(&self.source))
            .finish()
    }
}

impl fmt::Debug for ExportReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The bundle text itself never renders in Debug: it
        // is a document, not a row, and a forged report could
        // carry anything. Length plus bounded head only.
        f.debug_struct("ExportReport")
            .field("text_bytes", &self.text.len())
            .field("text_head", &echo(&self.text))
            .field("included_entries", &self.included_entries)
            .field("excluded_sensitive", &self.excluded_sensitive)
            .field("included_profiles", &self.included_profiles)
            .field("pages", &self.pages)
            .finish()
    }
}

impl fmt::Debug for PlanAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlanAction")
            .field("key", &echo(&self.key))
            .field("page", &self.page)
            .field("kind", &self.kind)
            .field(
                "old",
                &self.old.as_ref().map(|v| display_keyed_value(&self.key, v)),
            )
            .field(
                "new",
                &self.new.as_ref().map(|v| display_keyed_value(&self.key, v)),
            )
            .field("reason", &echo(&self.reason))
            .finish()
    }
}

impl fmt::Debug for Conflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conflict")
            .field("key", &echo(&self.key))
            .field("page", &self.page)
            .field("current", &display_keyed_value(&self.key, &self.current))
            .field("incoming", &display_keyed_value(&self.key, &self.incoming))
            .field("type_change", &self.type_change)
            .field("resolution", &echo(&self.resolution))
            .finish()
    }
}

impl fmt::Debug for MigrationPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigrationPlan")
            .field("actions", &debug_items(&self.actions, |a| format!("{a:?}")))
            .field(
                "conflicts",
                &debug_items(&self.conflicts, |c| format!("{c:?}")),
            )
            .field("refused", &debug_items(&self.refused, |r| format!("{r:?}")))
            .field("warnings", &debug_items(&self.warnings, |w| echo(w)))
            .field("unchanged", &self.unchanged)
            .field("per_page", &self.per_page)
            .field("blocked", &self.blocked)
            .field("requires_confirmation", &self.requires_confirmation)
            .finish()
    }
}

impl fmt::Debug for RollbackSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let items: Vec<String> = self
            .prior
            .iter()
            .take(MAX_DEBUG_ITEMS)
            .map(|(k, v)| {
                format!(
                    "{}={}",
                    echo(k),
                    v.as_ref()
                        .map(|v| display_keyed_value(k, v))
                        .unwrap_or_else(|| "(absent)".to_string())
                )
            })
            .collect();
        let mut prior = items;
        if self.prior.len() > MAX_DEBUG_ITEMS {
            prior.push(format!("...({} total)", self.prior.len()));
        }
        f.debug_struct("RollbackSnapshot")
            .field("created_unix", &self.created_unix)
            .field("label", &echo(&self.label))
            .field("prior", &prior)
            .finish()
    }
}

impl fmt::Debug for ProfileAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileAction")
            .field("incoming_name", &echo(&self.incoming_name))
            .field("final_name", &echo(&self.final_name))
            .field("kind", &self.kind)
            .field("keys", &self.keys)
            .field("reason", &echo(&self.reason))
            .finish()
    }
}

impl fmt::Debug for ProfileMigrationPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProfileMigrationPlan")
            .field("actions", &debug_items(&self.actions, |a| format!("{a:?}")))
            .field("refused", &debug_items(&self.refused, |r| format!("{r:?}")))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(pairs: &[(&str, ConfigValue)]) -> Config {
        let mut c = Config::new();
        for (k, v) in pairs {
            c.set(k, v.clone());
        }
        c
    }

    fn sample() -> Config {
        cfg(&[
            ("display.brightness_pct", ConfigValue::Integer(70)),
            ("display.night_light", ConfigValue::Bool(true)),
            ("personalization.theme", ConfigValue::String("dark".into())),
            ("sound.volume_pct", ConfigValue::Integer(40)),
            ("privacy.location", ConfigValue::Bool(true)),
            ("ext.keyboard.repeat_ms", ConfigValue::Integer(300)),
        ])
    }

    fn export(c: &Config) -> String {
        export_bundle(
            c,
            None,
            &ExportOptions {
                created_unix: 1_700_000_000,
                source: "test".into(),
                ..ExportOptions::default()
            },
        )
        .unwrap()
        .text
    }

    fn store_with(name: &str, pairs: &[(&str, &str)]) -> ProfileStore {
        let mut store = ProfileStore::new();
        let values: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        store.capture(name, &values, 1).unwrap();
        store
    }

    #[test]
    fn roundtrip_excludes_sensitive_and_verifies_checksum() {
        let text = export(&sample());
        assert!(!text.contains("privacy.location"));
        let parsed = parse_bundle(&text).unwrap();
        assert!(parsed.bundle.has_checksum);
        assert_eq!(parsed.bundle.entries.len(), 5);
        assert!(parsed.refused.is_empty());
        let plan = plan_import(
            &Config::new(),
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        assert_eq!(plan.sets(), 5);
        let (out, snapshot) = apply_plan(&Config::new(), &plan, 2, "test").unwrap();
        assert_eq!(
            out.get("display.brightness_pct"),
            Some(&ConfigValue::Integer(70))
        );
        assert_eq!(snapshot.prior.len(), 5);
    }

    #[test]
    fn per_page_export_and_import_selection() {
        let options = ExportOptions {
            pages: Some(BTreeSet::from([SettingsPage::Display])),
            ..ExportOptions::default()
        };
        let report = export_bundle(&sample(), None, &options).unwrap();
        assert_eq!(report.included_entries, 2);
        assert_eq!(report.pages, vec![SettingsPage::Display]);
        let parsed = parse_bundle(&report.text).unwrap();
        // Import-side filter can narrow further.
        let mut plan_options = PlanOptions::new(MergePolicy::PreferIncoming);
        plan_options.include_pages = Some(BTreeSet::from([SettingsPage::Sound]));
        let plan = plan_import(&Config::new(), &parsed, &plan_options);
        assert_eq!(plan.sets(), 0);
        assert_eq!(plan.skips(), 2);
        // Empty page selection is an error, not an empty bundle.
        let bad = ExportOptions {
            pages: Some(BTreeSet::new()),
            ..ExportOptions::default()
        };
        assert!(export_bundle(&sample(), None, &bad).is_err());
    }

    #[test]
    fn checksum_tamper_and_missing_checksum() {
        let text = export(&sample());
        let tampered = text.replace("i70", "i71");
        assert!(parse_bundle(&tampered)
            .unwrap_err()
            .contains("checksum mismatch"));
        let unsigned = text
            .lines()
            .filter(|l| !l.starts_with("checksum\t"))
            .collect::<Vec<_>>()
            .join("\n");
        let parsed = parse_bundle(&unsigned).unwrap();
        assert!(!parsed.bundle.has_checksum);
        assert!(parsed.warnings.iter().any(|w| w.contains("no checksum")));
    }

    #[test]
    fn hostile_bundles_are_bounded() {
        let huge = format!("{BUNDLE_HEADER}\n{}", "x".repeat(MAX_BUNDLE_BYTES));
        assert!(parse_bundle(&huge).unwrap_err().contains("too large"));
        let long_line = format!("{BUNDLE_HEADER}\n{}\n", "y".repeat(MAX_LINE_BYTES + 1));
        assert!(parse_bundle(&long_line).unwrap_err().contains("exceeds"));
        assert!(parse_bundle("not a bundle").is_err());
        assert!(parse_bundle("# Crabby Settings bundle v99\n")
            .unwrap_err()
            .contains("newer than this build"));
        assert!(parse_bundle(settings_bundle::EXPORT_HEADER)
            .unwrap_err()
            .contains("conversion"));
    }

    #[test]
    fn page_spoofing_undeclared_and_sensitive_entries_refused() {
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\npage\tdisplay\n\
             entry\tsound\tdisplay.brightness_pct\ti50\n\
             entry\tdisplay\tsound.volume_pct\ti50\n\
             entry\tprivacy\tprivacy.location\tbtrue\n\
             page\tprivacy\n\
             entry\tprivacy\tprivacy.location\tbtrue\n\
             entry\tdisplay\tdisplay.brightness_pct\ti55\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert_eq!(parsed.bundle.entries.len(), 1);
        assert_eq!(parsed.refused.len(), 4);
        assert!(parsed
            .refused
            .iter()
            .any(|r| r.reason.contains("sensitive")));
    }

    #[test]
    fn duplicate_and_invalid_entries_refused() {
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\npage\tdisplay\npage\tpersonalization\n\
             entry\tdisplay\tdisplay.brightness_pct\ti50\n\
             entry\tdisplay\tdisplay.brightness_pct\ti50\n\
             entry\tdisplay\tdisplay.brightness_pct\ti60\n\
             entry\tdisplay\tdisplay.brightness_pct\tsbright\n\
             entry\tpersonalization\tpersonalization.theme\tsevil\n\
             entry\tdisplay\t../etc.passwd\tsx\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        // Most-restrictive duplicates: the differing
        // duplicate makes the key ambiguous, so neither
        // spelling applies in either order.
        assert_eq!(parsed.bundle.entries.len(), 0);
        // duplicate-different, type mismatch, bad theme, bad key.
        assert_eq!(parsed.refused.len(), 4);
        assert!(parsed.warnings.iter().any(|w| w.contains("duplicate")));
    }

    #[test]
    fn unknown_page_and_meta_warn_not_fail() {
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\nmeta\tfuture_field\tx\npage\ttelepathy\npage\tdisplay\nentry\tdisplay\tdisplay.night_light\tbtrue\nmystery\tline\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert_eq!(parsed.bundle.entries.len(), 1);
        assert_eq!(parsed.warnings.len(), 3);
    }

    #[test]
    fn merge_policies_and_per_page_override() {
        let current = sample();
        let incoming = cfg(&[
            ("display.brightness_pct", ConfigValue::Integer(10)),
            ("sound.volume_pct", ConfigValue::Integer(90)),
            ("gaming.game_mode", ConfigValue::Bool(true)),
        ]);
        let parsed = parse_bundle(&export(&incoming)).unwrap();

        let plan = plan_import(
            &current,
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        assert_eq!(plan.conflicts.len(), 2);
        assert_eq!(plan.sets(), 3);
        assert!(plan.requires_confirmation);

        let plan = plan_import(
            &current,
            &parsed,
            &PlanOptions::new(MergePolicy::PreferCurrent),
        );
        assert_eq!(plan.sets(), 1); // only the new key
        assert_eq!(plan.skips(), 2);

        let plan = plan_import(
            &current,
            &parsed,
            &PlanOptions::new(MergePolicy::FailOnConflict),
        );
        assert!(plan.blocked);
        assert!(apply_plan(&current, &plan, 0, "").is_err());

        // Per-page override: Display strict, rest incoming.
        let mut options = PlanOptions::new(MergePolicy::PreferIncoming);
        options
            .page_policies
            .insert(SettingsPage::Display, MergePolicy::PreferCurrent);
        let plan = plan_import(&current, &parsed, &options);
        assert_eq!(plan.sets(), 2);
        assert_eq!(plan.per_page[&SettingsPage::Display].skip, 1);
    }

    #[test]
    fn type_change_conflict_is_flagged() {
        let current = cfg(&[("ext.custom.level", ConfigValue::Integer(3))]);
        let incoming = cfg(&[("ext.custom.level", ConfigValue::String("high".into()))]);
        let parsed = parse_bundle(&export(&incoming)).unwrap();
        let plan = plan_import(
            &current,
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        assert_eq!(plan.conflicts.len(), 1);
        assert!(plan.conflicts[0].type_change);
        assert!(plan.conflicts[0].resolution.contains("type"));
    }

    #[test]
    fn tombstones_and_replace_page_need_deletion_opt_in() {
        let current = sample();
        let options = ExportOptions {
            pages: Some(BTreeSet::from([SettingsPage::Display])),
            tombstones: vec!["sound.volume_pct".into()],
            ..ExportOptions::default()
        };
        let only_display = cfg(&[("display.brightness_pct", ConfigValue::Integer(70))]);
        let text = export_bundle(&only_display, None, &options).unwrap().text;
        let parsed = parse_bundle(&text).unwrap();

        let mut plan_options = PlanOptions::new(MergePolicy::PreferIncoming);
        plan_options.replace_pages = BTreeSet::from([SettingsPage::Display]);
        let plan = plan_import(&current, &parsed, &plan_options);
        assert_eq!(plan.deletes(), 0);
        assert!(plan.skips() >= 2); // night_light + tombstone

        plan_options.allow_deletions = true;
        let plan = plan_import(&current, &parsed, &plan_options);
        assert_eq!(plan.deletes(), 2);
        let (out, snapshot) = apply_plan(&current, &plan, 5, "replace").unwrap();
        assert!(out.get("display.night_light").is_none());
        assert!(out.get("sound.volume_pct").is_none());
        // Sensitive keys survive even replace-page imports.
        assert_eq!(out.get("privacy.location"), Some(&ConfigValue::Bool(true)));
        let restored = rollback(&out, &snapshot).unwrap();
        assert_eq!(restored.flatten(), current.flatten());
    }

    #[test]
    fn rollback_restores_added_changed_and_deleted_exactly() {
        let current = sample();
        let incoming = cfg(&[
            ("display.brightness_pct", ConfigValue::Integer(5)),
            ("gaming.game_mode", ConfigValue::Bool(true)),
        ]);
        let parsed = parse_bundle(&export(&incoming)).unwrap();
        let plan = plan_import(
            &current,
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        let (out, snapshot) = apply_plan(&current, &plan, 9, "import").unwrap();
        assert_ne!(out.flatten(), current.flatten());
        // Snapshot survives serialisation; tampering is refused.
        let text = snapshot.serialize();
        let loaded = RollbackSnapshot::deserialize(&text).unwrap();
        assert_eq!(loaded, snapshot);
        assert!(RollbackSnapshot::deserialize(&text.replace("i70", "i71")).is_err());
        let restored = rollback(&out, &loaded).unwrap();
        assert_eq!(restored.flatten(), current.flatten());
        // Keys changed after the import but untouched by it stay.
        let mut later = out.clone();
        later.set("sound.volume_pct", ConfigValue::Integer(1));
        let restored = rollback(&later, &loaded).unwrap();
        assert_eq!(
            restored.get("sound.volume_pct"),
            Some(&ConfigValue::Integer(1))
        );
    }

    #[test]
    fn hand_built_plan_cannot_touch_sensitive_keys() {
        let plan = MigrationPlan {
            actions: vec![PlanAction {
                key: "privacy.location".into(),
                page: SettingsPage::Privacy,
                kind: ActionKind::Set,
                old: None,
                new: Some(ConfigValue::Bool(true)),
                reason: "hostile".into(),
            }],
            conflicts: Vec::new(),
            refused: Vec::new(),
            warnings: Vec::new(),
            unchanged: 0,
            per_page: BTreeMap::new(),
            blocked: false,
            requires_confirmation: false,
        };
        assert!(apply_plan(&Config::new(), &plan, 0, "").is_err());
    }

    #[test]
    fn profile_names_reject_traversal_and_reserved() {
        for bad in [
            "../etc",
            "..\\windows",
            "a/b",
            "a\\b",
            ".hidden",
            "-flag",
            "trailing.",
            "CON",
            "nul.txt",
            "com1",
            "  padded  ",
            "",
            "!!!",
        ] {
            assert!(validate_profile_name(bad).is_err(), "{bad:?} must refuse");
        }
        assert!(validate_profile_name("Low vision evening").is_ok());
        assert!(validate_profile_name("Work (2)").is_ok());
    }

    #[test]
    fn bundle_profiles_roundtrip_and_hostile_profiles_refused() {
        let store = store_with("Work", &[("display.brightness_pct", "80")]);
        let options = ExportOptions {
            include_profiles: true,
            ..ExportOptions::default()
        };
        let report = export_bundle(&sample(), Some(&store), &options).unwrap();
        assert_eq!(report.included_profiles, 1);
        let parsed = parse_bundle(&report.text).unwrap();
        assert_eq!(parsed.bundle.profiles[0].name, "Work");
        assert_eq!(
            parsed.bundle.profiles[0].values["display.brightness_pct"],
            "80"
        );

        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\n\
             profile\t../../etc\t1\n\
             profile\tWork\t1\n\
             profile\twork!\t1\n\
             pvalue\tWork\tprivacy.location\ttrue\n\
             pvalue\tGhost\tdisplay.brightness_pct\t50\n\
             pvalue\tWork\tdisplay.brightness_pct\t60\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert_eq!(parsed.bundle.profiles.len(), 1);
        assert_eq!(parsed.bundle.profiles[0].values.len(), 1);
        assert_eq!(parsed.refused.len(), 4);
    }

    #[test]
    fn profile_migration_policies() {
        let mut existing = store_with(
            "Work",
            &[("display.brightness_pct", "80"), ("sound.volume_pct", "10")],
        );
        let incoming_store = store_with(
            "Work",
            &[
                ("display.brightness_pct", "30"),
                ("gaming.game_mode", "true"),
            ],
        );
        let options = ExportOptions {
            include_profiles: true,
            ..ExportOptions::default()
        };
        let text = export_bundle(&Config::new(), Some(&incoming_store), &options)
            .unwrap()
            .text;
        let parsed = parse_bundle(&text).unwrap();

        let plan = plan_profile_migration(&existing, &parsed, ProfileConflictPolicy::SkipExisting);
        assert_eq!(plan.actions[0].kind, ProfileActionKind::Skip);

        let plan = plan_profile_migration(&existing, &parsed, ProfileConflictPolicy::MergeValues);
        apply_profile_migration(&mut existing, &parsed, &plan, 3).unwrap();
        let merged = existing.get("Work").unwrap();
        assert_eq!(merged.values["display.brightness_pct"], "30");
        assert_eq!(merged.values["sound.volume_pct"], "10");
        assert_eq!(merged.values["gaming.game_mode"], "true");

        let plan =
            plan_profile_migration(&existing, &parsed, ProfileConflictPolicy::RenameIncoming);
        assert_eq!(plan.actions[0].final_name, "Work (2)");
        apply_profile_migration(&mut existing, &parsed, &plan, 4).unwrap();
        assert!(existing.get("Work (2)").is_some());

        let plan =
            plan_profile_migration(&existing, &parsed, ProfileConflictPolicy::ReplaceExisting);
        apply_profile_migration(&mut existing, &parsed, &plan, 5).unwrap();
        assert!(!existing
            .get("Work")
            .unwrap()
            .values
            .contains_key("sound.volume_pct"));
    }

    #[test]
    fn v1_conversion_and_version_steps() {
        let v1 = settings_bundle::export_text(&sample());
        assert_eq!(detect_version(&v1).unwrap(), 1);
        let report = convert_v1_to_v2(&v1, &ExportOptions::default()).unwrap();
        let parsed = parse_bundle(&report.text).unwrap();
        assert_eq!(parsed.bundle.entries.len(), 5);
        assert!(convert_v1_to_v2(&report.text, &ExportOptions::default()).is_err());
        assert!(migration_steps(1, 2).unwrap()[0].contains("v1"));
        assert!(migration_steps(2, 1).is_err());
        assert!(migration_steps(2, 99).is_err());
        assert!(migration_steps(2, 2).unwrap()[0].contains("no migration"));
    }

    #[test]
    fn value_codec_roundtrips_hostile_strings_and_arrays() {
        let values = [
            ConfigValue::String("a,b[c]\td\ne%f".into()),
            ConfigValue::Integer(-42),
            ConfigValue::Float(1.5),
            ConfigValue::Bool(false),
            ConfigValue::Array(vec![
                ConfigValue::String("x,y".into()),
                ConfigValue::Array(vec![ConfigValue::Integer(1)]),
                ConfigValue::Bool(true),
            ]),
            ConfigValue::Array(Vec::new()),
        ];
        for value in &values {
            let encoded = encode_value(value).unwrap();
            assert!(!encoded.contains('\t') && !encoded.contains('\n'));
            assert_eq!(decode_value(&encoded).as_ref(), Some(value));
        }
        for bad in [
            "", "x1", "i12x", "bmaybe", "finf", "fNaN", "a[", "s%zz", "s%2",
        ] {
            assert!(decode_value(bad).is_none(), "{bad:?} must refuse");
        }
        // Deep nesting is refused, not recursed into.
        let deep = format!("{}i1{}", "a[".repeat(20), "]".repeat(20));
        assert!(decode_value(&deep).is_none());
    }

    #[test]
    fn unknown_keys_warn_and_dry_run_summary_renders() {
        let incoming = cfg(&[("mystery.deep.value", ConfigValue::Integer(1))]);
        let parsed = parse_bundle(&export(&incoming)).unwrap();
        let plan = plan_import(
            &Config::new(),
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        assert!(plan
            .warnings
            .iter()
            .any(|w| w.contains("mystery.deep.value")));
        let lines = plan.summary_lines();
        assert!(lines[0].contains("1 to set"));
        assert!(lines.iter().any(|l| l.contains("set mystery.deep.value")));
        assert!(!plan.is_noop());
        let noop = plan_import(
            &incoming,
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        assert!(noop.is_noop());
        assert_eq!(noop.unchanged, 1);
    }

    #[test]
    fn page_catalog_ids_roundtrip() {
        for page in SettingsPage::ALL {
            assert_eq!(SettingsPage::from_id(page.id()), Some(page));
        }
        assert_eq!(SettingsPage::from_id("users"), Some(SettingsPage::Accounts));
        assert_eq!(SettingsPage::from_id("telepathy"), None);
        assert_eq!(
            SettingsPage::for_key("default_apps.browser"),
            SettingsPage::DefaultApps
        );
        assert_eq!(
            MergePolicy::from_id("strict"),
            Some(MergePolicy::FailOnConflict)
        );
        assert_eq!(MergePolicy::from_id("yolo"), None);
    }

    #[test]
    fn proof4_url_credentials_never_migrate() {
        // Non-sensitive key, credential-bearing value: export
        // excludes it and a crafted bundle entry is refused.
        let c = cfg(&[(
            "network.proxy",
            ConfigValue::String("http://user:pass@host:8080".into()),
        )]);
        let report = export_bundle(&c, None, &ExportOptions::default()).unwrap();
        assert!(!report.text.contains("pass@host"), "{}", report.text);
        assert_eq!(report.included_entries, 0);
        assert_eq!(report.excluded_sensitive, 1);
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\npage\tnetwork\n\
             entry\tnetwork\tnetwork.proxy\tshttp://user:pass@host:8080\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert!(parsed.bundle.entries.is_empty());
        assert_eq!(parsed.refused.len(), 1);
        // Profile values likewise.
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\nprofile\tWork\t1\n\
             pvalue\tWork\tnetwork.proxy\thttp://user:pass@host:8080\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert!(parsed.bundle.profiles[0].values.is_empty());
        assert_eq!(parsed.refused.len(), 1);
    }

    #[test]
    fn proof4_pvalue_must_name_profile_exactly() {
        // Slug-colliding spelling must not attribute values
        // to a different profile declaration.
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\nprofile\tMy Profile\t1\n\
             pvalue\tMy Profile!\tpersonalization.theme\tdark\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert!(parsed.bundle.profiles[0].values.is_empty());
        assert_eq!(parsed.refused.len(), 1);
    }

    #[test]
    fn proof4_apply_plan_refuses_duplicate_and_empty_actions() {
        let action = |kind, new| PlanAction {
            key: "personalization.theme".into(),
            page: SettingsPage::Personalization,
            kind,
            old: None,
            new,
            reason: "test".into(),
        };
        let plan = |actions| MigrationPlan {
            actions,
            conflicts: Vec::new(),
            refused: Vec::new(),
            warnings: Vec::new(),
            unchanged: 0,
            per_page: BTreeMap::new(),
            blocked: false,
            requires_confirmation: false,
        };
        // Contradictory duplicate actions: last-wins is not
        // an honest apply.
        let dup = plan(vec![
            action(ActionKind::Set, Some(ConfigValue::String("dark".into()))),
            action(ActionKind::Delete, None),
        ]);
        assert!(apply_plan(&Config::new(), &dup, 1, "t").is_err());
        // A Set with no value changes nothing but would be
        // counted and snapshotted as touched.
        let empty = plan(vec![action(ActionKind::Set, None)]);
        assert!(apply_plan(&Config::new(), &empty, 1, "t").is_err());
        let delete_with_value = plan(vec![action(
            ActionKind::Delete,
            Some(ConfigValue::String("dark".into())),
        )]);
        assert!(apply_plan(&Config::new(), &delete_with_value, 1, "t").is_err());
    }

    #[test]
    fn proof4_rollback_refuses_duplicate_and_invalid_prior() {
        let dup = RollbackSnapshot {
            created_unix: 1,
            label: String::new(),
            prior: vec![
                (
                    "personalization.theme".into(),
                    Some(ConfigValue::String("dark".into())),
                ),
                (
                    "personalization.theme".into(),
                    Some(ConfigValue::String("light".into())),
                ),
            ],
        };
        assert!(rollback(&Config::new(), &dup).is_err());
        let invalid = RollbackSnapshot {
            created_unix: 1,
            label: String::new(),
            prior: vec![(
                "display.brightness_pct".into(),
                Some(ConfigValue::Integer(99_999)),
            )],
        };
        assert!(rollback(&Config::new(), &invalid).is_err());
        let creds = RollbackSnapshot {
            created_unix: 1,
            label: String::new(),
            prior: vec![(
                "network.proxy".into(),
                Some(ConfigValue::String("http://user:pass@host".into())),
            )],
        };
        assert!(rollback(&Config::new(), &creds).is_err());
    }

    #[test]
    fn proof4_snapshot_serialize_never_leaks_or_silently_drops() {
        let snap = RollbackSnapshot {
            created_unix: 1,
            label: String::new(),
            prior: vec![
                (
                    "account.password".into(),
                    Some(ConfigValue::String("hunter2".into())),
                ),
                (
                    "network.proxy".into(),
                    Some(ConfigValue::String("http://user:pass@host".into())),
                ),
            ],
        };
        let text = snap.serialize();
        assert!(
            !text.contains("hunter2") && !text.contains("pass@host"),
            "{text}"
        );
        // Withheld entries make the persisted token refuse
        // loudly on load instead of undoing only part.
        assert!(RollbackSnapshot::deserialize(&text).is_err());
    }

    #[test]
    fn proof4_snapshot_unknown_multibyte_line_no_panic() {
        let body = format!(
            "# Crabby Settings rollback v1\n{}\n",
            format!("{}{}", "x".repeat(59), "\u{00e9}".repeat(10))
        );
        let text = with_checksum(body);
        assert!(RollbackSnapshot::deserialize(&text).is_err());
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_value_codec_canonical_and_bounded() {
        for bad in [
            "i+7", "i007", "i-0", "f+1.5", "f.5", "f1.", "f1", "s%0a", "s\ta",
        ] {
            assert_eq!(decode_value(bad), None, "{bad:?}");
        }
        assert_eq!(decode_value("i-7"), Some(ConfigValue::Integer(-7)));
        assert_eq!(decode_value("f1.5"), Some(ConfigValue::Float(1.5)));
        // Deeply nested forged value: encode refuses instead of recursing.
        let mut deep = ConfigValue::Integer(1);
        for _ in 0..64 {
            deep = ConfigValue::Array(vec![deep]);
        }
        assert_eq!(encode_value(&deep), None);
        let shallow = ConfigValue::Array(vec![ConfigValue::Array(vec![ConfigValue::Integer(1)])]);
        assert!(encode_value(&shallow).is_some());
        // Checksum spelling is canonical lower-case, no trailing padding.
        let text = with_checksum("body\n".to_string());
        let upper = text
            .to_uppercase()
            .replace("BODY", "body")
            .replace("CHECKSUM", "checksum");
        assert!(strip_checksum(&upper).is_err(), "{upper:?}");
        assert!(strip_checksum(&format!("{} \n", text.trim_end())).is_err());
        // Profile names: bidi / NBSP spoofing refused.
        assert!(validate_profile_name("a\u{202e}b").is_err());
        assert!(validate_profile_name("a\u{a0}b").is_err());
        assert!(validate_profile_name("Work").is_ok());
    }
}

#[cfg(test)]
mod chief0641_tests {
    use super::*;

    #[test]
    fn chief0641_many_tombstones_dedupe_sorted() {
        // Uncapped tombstone list with duplicates, reverse
        // order: export/parse keep the sorted unique list.
        let mut tombstones: Vec<String> = Vec::new();
        for i in (0..5_000).rev() {
            // `item{i}`, not `k{i}`: some numbered k-keys
            // leet-spell credential material (`k3135` reads
            // as `keys`) and are rightly refused as
            // tombstones by sensitive-key judgement.
            tombstones.push(format!("display.item{i}"));
            tombstones.push(format!("display.item{i}"));
        }
        let options = ExportOptions {
            pages: Some(BTreeSet::from([SettingsPage::Display])),
            tombstones,
            ..ExportOptions::default()
        };
        let cfg = {
            let mut c = Config::new();
            c.set("display.brightness_pct", ConfigValue::Integer(70));
            c
        };
        let text = export_bundle(&cfg, None, &options).unwrap().text;
        let parsed = parse_bundle(&text).unwrap();
        assert_eq!(parsed.bundle.tombstones.len(), 5_000);
        let mut sorted = parsed.bundle.tombstones.clone();
        sorted.sort();
        assert_eq!(parsed.bundle.tombstones, sorted);
        assert!(parsed
            .bundle
            .tombstones
            .contains(&"display.item4999".to_string()));
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn text_value(s: &str) -> ConfigValue {
        ConfigValue::String(s.to_string())
    }

    #[test]
    fn display_never_echoes_credential_shapes_raw() {
        // The known raw-display residual: every credential
        // shape redacts in display, and the contains/shape
        // judgement agrees with the display judgement.
        for shape in [
            "password=hunter2zz",
            "pass word = hunter2zz",
            "pa$$word=hunter2zz",
            "p@ssw0rd: hunter2zz",
            "pass%77ord=hunter2zz",
            "pass&#119;ord=hunter2zz",
            "ｐａｓｓｗｏｒｄ＝hunter2zz",
            "Bearer hunter2zz",
            "b3arer hunter2zz",
            "Basic hunter2zz",
            "https://user:hunter2zz@host.example/path",
            "https://hunter2zz@host.example/",
            "note [redacted] password=hunter2zz",
            "junk junk token=hunter2zz",
            "--password hunter2zz",
            "api-key: hunter2zz",
        ] {
            let shown = display_value(&text_value(shape));
            assert!(!shown.contains("hunter2zz"), "{shape} -> {shown}");
            assert!(credential_shaped_text(shape), "{shape}");
        }
        // Cap-straddling: marker/secret across the render cap.
        let padded = format!("{} password=hunter2zz", "x".repeat(20));
        assert!(!display_value(&text_value(&padded)).contains("hunter2zz"));
        let long_token = format!("https://{}@host.example/", "hunter2zz".repeat(200));
        let shown = display_value(&text_value(&long_token));
        assert!(!shown.contains("hunter2zz"), "{shown}");
        assert!(shown.chars().count() < 120, "{shown}");
        // Benign twins render byte-exact.
        for benign in [
            "dark",
            "passage=west",
            "password policy",
            "session timeout",
            "cookie banner",
            "keyboard",
            "author",
            "tokenizer",
            "secretary",
            "account.password",
            "west",
        ] {
            assert_eq!(display_value(&text_value(benign)), benign, "{benign}");
            assert!(!credential_shaped_text(benign), "{benign}");
        }
        // Benign neighbour beside a secret stays visible.
        let shown = display_value(&text_value("west password=hunter2zz"));
        assert!(shown.contains("west"), "{shown}");
        assert!(!shown.contains("hunter2zz"), "{shown}");
    }

    #[test]
    fn debug_and_summary_sinks_never_render_raw() {
        let plan = MigrationPlan {
            actions: vec![
                PlanAction {
                    key: "privacy.location".into(),
                    page: SettingsPage::Privacy,
                    kind: ActionKind::Set,
                    old: None,
                    new: Some(text_value("hunter2zz")),
                    reason: "password=hunter2zz".into(),
                },
                PlanAction {
                    key: "note.text".into(),
                    page: SettingsPage::Other,
                    kind: ActionKind::Set,
                    old: Some(text_value("west")),
                    new: Some(text_value("east password=hunter2zz")),
                    reason: "test".into(),
                },
            ],
            conflicts: vec![Conflict {
                key: "note.text".into(),
                page: SettingsPage::Other,
                current: text_value("west"),
                incoming: text_value("token=hunter2zz"),
                type_change: false,
                resolution: "Bearer hunter2zz".into(),
            }],
            refused: vec![Refusal {
                subject: "password=hunter2zz".into(),
                reason: "token=hunter2zz".into(),
            }],
            warnings: vec!["password=hunter2zz".into()],
            unchanged: 0,
            per_page: BTreeMap::new(),
            blocked: false,
            requires_confirmation: false,
        };
        let lines = plan.summary_lines().join("\n");
        assert!(!lines.contains("hunter2zz"), "{lines}");
        assert!(lines.contains("west"), "{lines}");
        let debug = format!("{plan:?}");
        assert!(!debug.contains("hunter2zz"), "{debug}");
        let entry = BundleEntry {
            key: "note.text".into(),
            page: SettingsPage::Other,
            value: text_value("password=hunter2zz"),
        };
        assert!(!format!("{entry:?}").contains("hunter2zz"));
        let profile = BundleProfile {
            name: "password=hunter2zz".into(),
            values: BTreeMap::from([("note.text".into(), "token=hunter2zz".into())]),
            updated_unix: 1,
        };
        assert!(!format!("{profile:?}").contains("hunter2zz"));
        let snapshot = RollbackSnapshot {
            created_unix: 1,
            label: "password=hunter2zz".into(),
            prior: vec![("note.text".into(), Some(text_value("token=hunter2zz")))],
        };
        assert!(!format!("{snapshot:?}").contains("hunter2zz"));
        let serialized = snapshot.serialize();
        assert!(!serialized.contains("hunter2zz"), "{serialized}");
        assert!(RollbackSnapshot::deserialize(&serialized).is_err());
        let report = ExportReport {
            text: "password=hunter2zz".into(),
            included_entries: 0,
            excluded_sensitive: 0,
            included_profiles: 0,
            pages: Vec::new(),
        };
        assert!(!format!("{report:?}").contains("hunter2zz"));
    }

    #[test]
    fn invisible_and_folded_identity_judgement() {
        for filler in [
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{2800}',
            '\u{200b}',
            '\u{202e}',
            '\u{2060}',
            '\u{fe0f}',
            '\u{e0041}',
            '\u{00ad}',
            '\u{061c}',
            '\u{180e}',
            '\u{034f}',
            '\u{17b4}',
            '\u{2028}',
            '\u{fff9}',
        ] {
            let name = format!("Wo{filler}rk");
            assert!(validate_profile_name(&name).is_err(), "{name:?}");
            assert_eq!(SettingsPage::from_id(&format!("disp{filler}lay")), None);
            assert!(validate_key(&format!("display.bright{filler}ness")).is_err());
            assert!(validate_source_label(&format!("a{filler}b")).is_err());
        }
        assert_eq!(
            SettingsPage::from_id("display"),
            Some(SettingsPage::Display)
        );
        assert_eq!(
            SettingsPage::from_id(" Display "),
            Some(SettingsPage::Display)
        );
        assert_eq!(SettingsPage::from_id("\u{a0}display"), None);
        assert_eq!(SettingsPage::from_id("ｄisplay"), None);
        assert_eq!(
            MergePolicy::from_id("strict"),
            Some(MergePolicy::FailOnConflict)
        );
        assert_eq!(MergePolicy::from_id("str\u{200b}ict"), None);
        assert!(validate_key("display.brightness_pct").is_ok());
        assert!(validate_key("Display.brightness_pct").is_err());
        assert!(validate_key("ｄisplay.brightness").is_err());
        assert!(validate_profile_name("Work").is_ok());
        assert!(validate_profile_name("ＣＯＮ").is_err());
        assert!(validate_profile_name("cön").is_err());
        assert!(validate_profile_name("password=hunter2zz").is_err());
        assert!(validate_source_label("password policy").is_ok());
        assert!(validate_source_label("password=hunter2zz").is_err());
    }

    #[test]
    fn folded_duplicates_most_restrictive_both_orders() {
        let entry_a = "entry\tdisplay\tdisplay.brightness_pct\ti50\n";
        let entry_b = "entry\tdisplay\tdisplay.brightness-pct\ti60\n";
        let delete_a = "delete\tdisplay\tdisplay.brightness_pct\n";
        for lines in [
            format!("{entry_a}{entry_b}"),
            format!("{entry_b}{entry_a}"),
            format!("{entry_a}{delete_a}"),
            format!("{delete_a}{entry_a}"),
        ] {
            let body = format!("{BUNDLE_HEADER}\nmeta\tversion\t2\npage\tdisplay\n{lines}");
            let parsed = parse_bundle(&with_checksum(body)).unwrap();
            assert!(parsed.bundle.entries.is_empty(), "{lines}");
            assert!(parsed.bundle.tombstones.is_empty(), "{lines}");
            assert!(!parsed.refused.is_empty(), "{lines}");
        }
        // Exact duplicate with the same value stays a warning.
        let body = format!("{BUNDLE_HEADER}\nmeta\tversion\t2\npage\tdisplay\n{entry_a}{entry_a}");
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert_eq!(parsed.bundle.entries.len(), 1);
        // Profile value duplicates, differing: neither applies.
        let body = format!(
            "{BUNDLE_HEADER}\nmeta\tversion\t2\nprofile\tWork\t1\n\
             pvalue\tWork\tdisplay.brightness_pct\t50\n\
             pvalue\tWork\tdisplay.brightness-pct\t60\n"
        );
        let parsed = parse_bundle(&with_checksum(body)).unwrap();
        assert!(parsed.bundle.profiles[0].values.is_empty());
    }

    #[test]
    fn restrictive_config_wrong_typed_and_credential_values() {
        // Wrong-typed restrictive values fail closed.
        for (page, key, value) in [
            ("privacy", "privacy.location", "sfalse"),
            ("privacy", "privacy.location", "i0"),
            ("other", "note.text", "spassword=hunter2zz"),
            ("other", "note.text", "a[stoken=hunter2zz]"),
            ("network", "network.proxy", "sBearer hunter2zz"),
        ] {
            let body = format!(
                "{BUNDLE_HEADER}\nmeta\tversion\t2\npage\t{page}\nentry\t{page}\t{key}\t{value}\n"
            );
            let parsed = parse_bundle(&with_checksum(body)).unwrap();
            assert!(parsed.bundle.entries.is_empty(), "{key} {value}");
            assert_eq!(parsed.refused.len(), 1, "{key} {value}");
        }
        // Export excludes credential-shaped values under
        // benign keys and inside profiles; benign twins stay.
        let mut cfg = Config::new();
        cfg.set("note.text", text_value("password=hunter2zz"));
        cfg.set("note.passage", text_value("passage=west"));
        let report = export_bundle(&cfg, None, &ExportOptions::default()).unwrap();
        assert!(!report.text.contains("hunter2zz"), "{}", report.text);
        assert!(report.text.contains("passage=west"), "{}", report.text);
        assert_eq!(report.excluded_sensitive, 1);
        let mut store = ProfileStore::new();
        store
            .capture(
                "Work",
                &BTreeMap::from([
                    ("note.text".to_string(), "token=hunter2zz".to_string()),
                    ("note.passage".to_string(), "passage=west".to_string()),
                ]),
                1,
            )
            .unwrap();
        let options = ExportOptions {
            include_profiles: true,
            ..ExportOptions::default()
        };
        let report = export_bundle(&Config::new(), Some(&store), &options).unwrap();
        assert!(!report.text.contains("hunter2zz"), "{}", report.text);
        assert!(report.text.contains("passage=west"), "{}", report.text);
    }

    #[test]
    fn serializer_bounded_and_reparsing() {
        assert_eq!(encode_value(&text_value(&"x".repeat(100_000))), None);
        let wide = ConfigValue::Array((0..1024).map(|_| text_value(&"x".repeat(64))).collect());
        assert_eq!(encode_value(&wide), None);
        assert_eq!(encode_value(&text_value("a\u{202e}b")), None);
        assert_eq!(decode_value("sa\u{202e}b"), None);
        assert_eq!(decode_value("sa\u{1b}b"), None);
        // Aggregate export size refuses instead of emitting
        // a bundle the parser would reject.
        let mut cfg = Config::new();
        for i in 0..300 {
            cfg.set(&format!("note.item{i}"), text_value(&"x".repeat(4000)));
        }
        assert!(export_bundle(&cfg, None, &ExportOptions::default()).is_err());
        // Benign export reparses to the same contents.
        let mut cfg = Config::new();
        cfg.set("display.brightness_pct", ConfigValue::Integer(70));
        cfg.set("note.passage", text_value("passage=west"));
        let report = export_bundle(&cfg, None, &ExportOptions::default()).unwrap();
        let parsed = parse_bundle(&report.text).unwrap();
        assert_eq!(parsed.bundle.entries.len(), 2);
        assert!(parsed.refused.is_empty());
    }

    #[test]
    fn validated_transitions_refuse_hand_built_hostile_plans() {
        // Hand-built bundle with a sensitive entry plans refused.
        let parsed = ParsedBundle {
            bundle: SettingsBundle {
                version: BUNDLE_VERSION,
                created_unix: 0,
                source: String::new(),
                pages: BTreeSet::from([SettingsPage::Privacy]),
                entries: vec![BundleEntry {
                    key: "privacy.location".into(),
                    page: SettingsPage::Privacy,
                    value: ConfigValue::Bool(true),
                }],
                tombstones: Vec::new(),
                profiles: Vec::new(),
                has_checksum: false,
            },
            refused: Vec::new(),
            warnings: Vec::new(),
        };
        let plan = plan_import(
            &Config::new(),
            &parsed,
            &PlanOptions::new(MergePolicy::PreferIncoming),
        );
        assert_eq!(plan.sets(), 0);
        assert_eq!(plan.refused.len(), 1);
        // Stale plan, page spoof, folded duplicate actions.
        let action = |key: &str, page: SettingsPage, old: Option<ConfigValue>| PlanAction {
            key: key.into(),
            page,
            kind: ActionKind::Set,
            old,
            new: Some(ConfigValue::Integer(50)),
            reason: "test".into(),
        };
        let plan_of = |actions: Vec<PlanAction>| MigrationPlan {
            actions,
            conflicts: Vec::new(),
            refused: Vec::new(),
            warnings: Vec::new(),
            unchanged: 0,
            per_page: BTreeMap::new(),
            blocked: false,
            requires_confirmation: false,
        };
        let mut current = Config::new();
        current.set("display.brightness_pct", ConfigValue::Integer(70));
        let stale = plan_of(vec![action(
            "display.brightness_pct",
            SettingsPage::Display,
            Some(ConfigValue::Integer(10)),
        )]);
        assert!(apply_plan(&current, &stale, 1, "t").is_err());
        let spoof = plan_of(vec![action(
            "display.brightness_pct",
            SettingsPage::Sound,
            Some(ConfigValue::Integer(70)),
        )]);
        assert!(apply_plan(&current, &spoof, 1, "t").is_err());
        let folded_dup = plan_of(vec![
            action(
                "display.brightness_pct",
                SettingsPage::Display,
                Some(ConfigValue::Integer(70)),
            ),
            action("display.brightness-pct", SettingsPage::Display, None),
        ]);
        assert!(apply_plan(&current, &folded_dup, 1, "t").is_err());
        // Profile create over an existing profile refuses
        // before capturing anything.
        let mut store = ProfileStore::new();
        store
            .capture(
                "Work",
                &BTreeMap::from([("display.brightness_pct".to_string(), "80".to_string())]),
                1,
            )
            .unwrap();
        let parsed = ParsedBundle {
            bundle: SettingsBundle {
                version: BUNDLE_VERSION,
                created_unix: 0,
                source: String::new(),
                pages: BTreeSet::new(),
                entries: Vec::new(),
                tombstones: Vec::new(),
                profiles: vec![BundleProfile {
                    name: "Work".into(),
                    values: BTreeMap::from([("display.brightness_pct".into(), "30".into())]),
                    updated_unix: 1,
                }],
                has_checksum: false,
            },
            refused: Vec::new(),
            warnings: Vec::new(),
        };
        let plan = ProfileMigrationPlan {
            actions: vec![ProfileAction {
                incoming_name: "Work".into(),
                final_name: "Work".into(),
                kind: ProfileActionKind::Create,
                keys: 1,
                reason: "test".into(),
            }],
            refused: Vec::new(),
        };
        assert!(apply_profile_migration(&mut store, &parsed, &plan, 2).is_err());
        assert_eq!(
            store.get("Work").unwrap().values["display.brightness_pct"],
            "80"
        );
        // Folded-name collision plans as skip, never replace.
        let mut parsed2 = parsed.clone();
        parsed2.bundle.profiles[0].name = "W0rk".into();
        let plan = plan_profile_migration(&store, &parsed2, ProfileConflictPolicy::ReplaceExisting);
        assert_eq!(plan.actions[0].kind, ProfileActionKind::Skip);
    }

    #[test]
    fn flood_renders_are_bounded() {
        let plan = MigrationPlan {
            actions: (0..5000)
                .map(|i| PlanAction {
                    key: format!("note.item{i}"),
                    page: SettingsPage::Other,
                    kind: ActionKind::Skip,
                    old: None,
                    new: None,
                    reason: "password=hunter2zz".into(),
                })
                .collect(),
            conflicts: Vec::new(),
            refused: Vec::new(),
            warnings: Vec::new(),
            unchanged: 0,
            per_page: BTreeMap::new(),
            blocked: false,
            requires_confirmation: false,
        };
        let lines = plan.summary_lines();
        assert!(lines.len() <= MAX_RENDER_ITEMS + 2, "{}", lines.len());
        assert!(lines.iter().any(|l| l.contains("omitted")));
        assert!(!lines.join("\n").contains("hunter2zz"));
        let debug = format!("{plan:?}");
        assert!(debug.len() < 8192, "{}", debug.len());
        let shown = display_value(&text_value(&"x".repeat(100_000)));
        assert!(shown.chars().count() < 120, "{shown}");
    }
}
