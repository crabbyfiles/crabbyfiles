//! Round-2 live consumers for the applet file backends.
//!
//! Round 1 (`settings_applet_backends`) persisted each applet
//! module's canonical state and synced the three modules with
//! an obvious external consumer (env, fonts, scheduler). This
//! module wires consumers for the rest where one can honestly
//! exist offline:
//!
//! * **Config Editor** materializes the non-protected tree to
//!   `<config home>/crabby/config-tree.txt` (the module's own
//!   export format) and `load_config_value` reads it back, so
//!   other Crabby components consume plain config values
//!   without depending on the editor model. Protected
//!   (`system.`/`security.`/`agent.permissions`), reserved,
//!   and credential-shaped entries are never materialized —
//!   they belong to their own pages or to no plain consumer.
//! * **Power Plans** writes the active plan's effective
//!   timeouts to `<config home>/crabby/power-plan.txt`;
//!   `effective_timeouts_now` is the read side for an idle
//!   watcher. Lid/button/processor settings need a privileged
//!   helper and are reported not-applied, never faked.
//! * **Explorer Options** is consumed through
//!   `explorer_view_defaults`, which merges the option toggles
//!   with per-folder view memory for the shell's file views.
//!   Corrupt explorer state reads as the restrictive posture,
//!   never the permissive defaults.
//! * **Character Map** syncs a non-empty copy buffer to a
//!   0600 clipboard seam file (`clipboard-copy.txt`) that a
//!   clipboard bridge can pick up; the system clipboard itself
//!   is not driven from here and the report says so. Clearing
//!   the buffer removes the seam file.
//! * **Policy** is consumed through `policy_gate` /
//!   `agent_access_allowed`: effective state (computer scope
//!   wins) read from backend state. Wiring the agent facade
//!   to consult it is owed (agent crate), and is not claimed.
//! * **Family** is consumed through `family_decision` /
//!   `family_launch_decision`: bedtime, remaining screen
//!   time, blocked-category, and allowed-apps checks for
//!   login/lock/launch, reading backend state. Empty
//!   allowed-apps list is documented *unrestricted*; a
//!   non-empty list is an exact-match allowlist. Corrupt
//!   family/policy state fails closed (blocked/denied),
//!   never "no profile"/"unconfigured".
//! * **Troubleshooting** runs real host probes on sync
//!   (settings dir writable, applet state parseable, network
//!   interfaces present, audio devices present, clock sane)
//!   and writes a bounded probe report beside the state file.
//!   Probes observe only; no fix is executed.
//!
//! Modules with no honest offline consumer (Remote,
//! Phone/Modem, Storage Spaces, Optimize, Color) stay
//! state-only; `sync_consumers` adds an explicit note for each
//! so the apply status never implies more than happened.
//! Speech/Explorer Options/Advanced(env) additionally run
//! their round-2 host executors on confirmed write and
//! clear/reset resync (see
//! `settings_applet_backends::applet_host_outcome`). The
//! nine non-applet pages with round-2 host executors
//! (accounts, devices, display, gaming, notifications,
//! personalization, power, sound, system_update) have no
//! backend state file to sync here; their models are
//! reconstructed from persisted overrides and dispatched by
//! `settings_applet_backends::non_applet_host_outcome`,
//! with corrupt overrides refusing the page before any host
//! command runs.

use std::path::{Path, PathBuf};

use crate::settings_applet_backends::{
    load_state, read_bounded_regular, remove_regular, write_atomic_0600, BackendRoots, StateLoad,
    SyncReport,
};

use crate::{
    settings_charmap, settings_config_editor, settings_explorer_options, settings_family,
    settings_policy, settings_power_plans,
};

fn crabby_dir(roots: &BackendRoots) -> PathBuf {
    roots.config_home.join("crabby")
}

// ------------------------------------------------------------ shared judgement
//
// Consumer boundaries judge identities, labels, and config
// keys folded (case, separators, fullwidth/circled forms,
// combining marks, invisible/default-ignorable material, and
// common confusables), but folding only ever restricts: a
// respelling never grants a policy, a profile, or a config
// value the exact spelling would not. Rendered strings that
// reach Debug/error/report/file sinks are bounded, escaped,
// and credential-redacted; benign in-cap text stays exact.

/// Largest canonical state text this module will judge. The
/// backend state-file cap is the same bound; every model
/// parser below is stricter.
const MAX_CANONICAL_BYTES: usize = 1024 * 1024;
/// Identity arguments (child, category, app, policy id) past
/// this many bytes are unjudgeable floods, not identities:
/// gates fail closed on them instead of scanning padding.
const MAX_IDENTITY_BYTES: usize = 8192;

fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}' | '\u{0610}'..='\u{061a}'
        | '\u{064b}'..='\u{065f}' | '\u{0670}'
        | '\u{06d6}'..='\u{06dc}' | '\u{0e31}'
        | '\u{0e34}'..='\u{0e3a}' | '\u{0e47}'..='\u{0e4e}'
        | '\u{1ab0}'..='\u{1aff}' | '\u{1dc0}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20ff}' | '\u{fe20}'..='\u{fe2f}')
}

fn is_forbidden_render_char(c: char) -> bool {
    c.is_control() || settings_family::is_invisible_char(c)
}

/// One folded identity character, or `None` for material
/// that drops out of the judgement (invisible, combining,
/// control, separators, and other punctuation).
fn fold_identity_char(c: char) -> Option<char> {
    if is_forbidden_render_char(c) || is_combining_mark(c) {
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
        '\u{04bb}' | '\u{043d}' => 'h',
        '\u{043a}' => 'k',
        '\u{043c}' => 'm',
        '\u{0442}' => 't',
        '\u{0432}' => 'b',
        '\u{0433}' => 'r',
        '\u{0434}' => 'd',
        '\u{0437}' => '3',
        '\u{043b}' | '\u{043f}' => 'n',
        '\u{0444}' => 'o',
        '\u{0446}' => 'u',
        '\u{0447}' => '4',
        '\u{0448}' | '\u{0449}' => 'w',
        '\u{044a}'..='\u{044c}' => 'b',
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
    } else if mapped.is_alphanumeric() && !settings_family::is_invisible_char(mapped) {
        mapped.to_lowercase().next()
    } else {
        None
    }
}

/// Folded identity with a cap on the folded output only.
/// Callers bound the raw input first (see
/// `MAX_IDENTITY_BYTES`), so invisible padding is scanned
/// linearly within that budget and never counts toward the
/// output cap that would shield a respelling.
fn fold_identity(text: &str, max_out: usize) -> Option<String> {
    let mut out = String::new();
    for c in text.chars() {
        if let Some(mapped) = fold_identity_char(c) {
            if out.len() >= max_out {
                return None;
            }
            out.push(mapped);
        }
    }
    Some(out)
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

/// Words of a rendered label for credential judgement.
/// Invisible/combining/control material inside a word does
/// not split it, so `pass<ZWSP>word` judges as `password`;
/// fullwidth letters fold. Each word carries its byte span
/// in the original text.
fn render_words(text: &str) -> Vec<(String, usize, usize)> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut start = 0usize;
    let mut end = 0usize;
    // Bounded scan: rendered sinks show at most a bounded
    // head, so a credential key past this prefix is never
    // echoed either; scanning a flood whole would only
    // serve the flood.
    for (i, c) in text.char_indices().take_while(|(i, _)| *i < 8192) {
        let folded = match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            _ => c,
        };
        if folded.is_ascii_alphanumeric() {
            if current.is_empty() {
                start = i;
            }
            if current.len() < 128 {
                current.push(folded.to_ascii_lowercase());
            }
            end = i + c.len_utf8();
        } else if is_forbidden_render_char(c) || is_combining_mark(c) {
            // Skipped inside a word; a leading run starts none.
            if !current.is_empty() {
                end = i + c.len_utf8();
            }
        } else if !current.is_empty() {
            words.push((std::mem::take(&mut current), start, end));
        }
        if words.len() > 64 {
            break;
        }
    }
    if !current.is_empty() {
        words.push((current, start, end));
    }
    words
}

fn word_base(word: &str) -> &str {
    let no_digits = word.trim_end_matches(|c: char| c.is_ascii_digit());
    let base = if no_digits.len() < word.len() && !no_digits.is_empty() {
        no_digits
    } else {
        word
    };
    if base.ends_with('s') && !base.ends_with("ss") && base.len() > 1 {
        &base[..base.len() - 1]
    } else {
        base
    }
}

const CREDENTIAL_STRONG: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "passkey",
    "pincode",
    "otpcode",
    "authcode",
    "recoverycode",
    "credential",
    "authorization",
    "secret",
    "token",
    "mnemonic",
    "apikey",
    "secretkey",
    "accesskey",
    "privatekey",
    "keystore",
    "keypair",
    "oauth",
    "sessionid",
    "bearer",
];
const CREDENTIAL_WEAK: &[&str] = &[
    "pass", "cookie", "session", "otp", "pin", "pwd", "auth", "key", "mfa", "psk", "totp",
];
const CREDENTIAL_TOPIC: &[&str] = &[
    "policy", "policie", "rule", "count", "menu", "status", "setting", "recipe", "guide", "help",
    "info", "page", "expiry", "timeout", "limit", "length", "required", "enabled", "visible",
    "name", "layout", "theme", "flavour", "flavor",
];
const CREDENTIAL_MATERIAL: &[&str] = &[
    "code", "value", "data", "hash", "id", "token", "secret", "key", "phrase", "entry", "field",
    "header", "salt", "digest", "material",
];
const CREDENTIAL_BENIGN_WORDS: &[&str] = &[
    "secretary",
    "tokenizer",
    "tokenize",
    "tokenization",
    "monkey",
    "keyboard",
    "author",
    "passage",
    "barcode",
    "catchphrase",
    "hockey",
    "zipcode",
];

fn is_strong_credential_word(word: &str) -> bool {
    let base = word_base(word);
    if CREDENTIAL_BENIGN_WORDS.contains(&base) {
        return false;
    }
    CREDENTIAL_STRONG.contains(&base)
        || CREDENTIAL_STRONG
            .iter()
            .any(|needle| base.len() > needle.len() && base.ends_with(needle))
}

/// Redact a credential assignment in rendered text, keeping
/// the label. Benign labels (`password policy`, `token
/// count`, `secretary`, `session name`, `key layout`) stay
/// exact; a credential key followed by a value word (or an
/// `=`/`:` assignment for weak keys) loses everything after
/// the key, so a multi-word secret cannot leak its tail.
fn redact_credentials(text: &str) -> String {
    let words = render_words(text);
    for (idx, (word, _, end)) in words.iter().enumerate() {
        let Some((next, next_start, _)) = words.get(idx + 1) else {
            continue;
        };
        let next_base = word_base(next);
        if CREDENTIAL_TOPIC.contains(&next_base) {
            continue;
        }
        let separator = &text[*end..*next_start];
        let assignment = separator.contains('=') || separator.contains(':');
        let strong = is_strong_credential_word(word);
        let weak = CREDENTIAL_WEAK.contains(&word_base(word))
            && (assignment || CREDENTIAL_MATERIAL.contains(&next_base));
        if strong || weak {
            let joiner = if separator.contains('=') {
                "="
            } else if separator.contains(':') {
                ":"
            } else {
                " "
            };
            return format!("{}{joiner}[redacted]", &text[..*end]);
        }
    }
    text.to_string()
}

/// Bounded rendering for Debug/error/report sinks. Benign
/// in-cap text is exact; control/invisible material is
/// escaped, credential assignments are redacted, and
/// overflow keeps a bounded head plus the true byte length
/// and a tail hash. Judged from a bounded prefix.
fn bounded_render(text: &str, max_chars: usize) -> String {
    let redacted = redact_credentials(text);
    let clean = !redacted
        .chars()
        .take(max_chars + 1)
        .any(|c| is_forbidden_render_char(c));
    if clean && redacted.chars().take(max_chars + 1).count() <= max_chars {
        return redacted;
    }
    let head_chars = (max_chars / 2).max(8);
    let mut head = String::new();
    let mut shown = 0usize;
    for c in redacted.chars() {
        if shown >= head_chars {
            break;
        }
        if is_forbidden_render_char(c) {
            head.push_str(&format!("\\u{{{:04x}}}", c as u32));
        } else {
            head.push(c);
        }
        shown += 1;
    }
    format!("{head}…({} bytes, {:016x})", text.len(), tail_hash(text))
}

/// One-line label for a generated file: benign text exact,
/// anything that could break the line format or spoof a
/// reader (control, invisible/bidi, `=`) becomes a space,
/// credential assignments redact, and the result is bounded.
fn clean_label(text: &str, max_chars: usize) -> String {
    let redacted = redact_credentials(text);
    let mut out = String::new();
    for c in redacted.chars().take(max_chars) {
        if is_forbidden_render_char(c) || c == '=' {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    let out = out.trim().to_string();
    if out.is_empty() {
        "unnamed".to_string()
    } else {
        out
    }
}

// ------------------------------------------------------------ config editor

pub fn config_tree_file(roots: &BackendRoots) -> PathBuf {
    crabby_dir(roots).join("config-tree.txt")
}

/// Whether a config entry is credential material that must
/// never materialize for plain-config consumers or be served
/// back from the materialized tree. Judged folded: separator
/// spellings (`api-key`, `api_key`, `pass-word`, `p-a-s-s…`),
/// plurals, and digit suffixes judge like the plain key, so
/// respelling only restricts. Benign exact keys stay exact:
/// a bool carries no secret, topic keys (`password_policy`,
/// `token_count`, `key_layout`, `session_name`,
/// `cookie_recipe`, `secretary.name`) are preferences about
/// credentials rather than credential material, and a number
/// is only secret-shaped under a code/PIN-style key.
fn credential_config_entry(path: &str, value: &settings_config_editor::ConfigValue) -> bool {
    use settings_config_editor::ConfigValue;
    if matches!(value, ConfigValue::Bool(_)) {
        return false;
    }
    // valid_path bounds the path before this is judged, so
    // the word scan is bounded too.
    let words: Vec<&str> = path
        .split(['.', '-', '_'])
        .filter(|w| !w.is_empty())
        .collect();
    let bases: Vec<&str> = words.iter().map(|w| word_base(w)).collect();
    let last = bases.last().copied().unwrap_or_default();
    let topic_suffix = CREDENTIAL_TOPIC.contains(&last)
        && matches!(
            last,
            "policy"
                | "policie"
                | "rule"
                | "count"
                | "status"
                | "setting"
                | "expiry"
                | "timeout"
                | "limit"
                | "length"
                | "required"
                | "enabled"
                | "visible"
        );
    if topic_suffix {
        return false;
    }
    // Weak/topic pairings that are plain preferences:
    // `key_layout`, `session_name`, `cookie_recipe`,
    // `auth_theme`, `secretary.name`.
    if CREDENTIAL_TOPIC.contains(&last) && !bases.iter().any(|w| is_strong_credential_word(w)) {
        return false;
    }
    if matches!(value, ConfigValue::Number(_)) {
        return bases.iter().any(|w| {
            matches!(
                *w,
                "pin" | "pwd" | "otp" | "totp" | "passcode" | "pincode" | "authcode" | "otpcode"
            )
        }) || (last == "code"
            && bases
                .iter()
                .any(|w| matches!(*w, "auth" | "otp" | "pin" | "recovery")))
            || CREDENTIAL_STRONG.contains(&last);
    }
    // String/list material under a strong key, a glued
    // compound (`mytoken`, `passwordfield`), or a needle
    // split across separators (`pass-word`, `api-key`).
    // Benign words are removed from the folded form first so
    // `secretary`/`tokenizer` cannot trip the needle scan,
    // while a real credential word beside them still does.
    let mut folded: String = words.concat();
    // A public key is publishable material, not a secret.
    folded = folded.replace("publickey", "");
    for benign in CREDENTIAL_BENIGN_WORDS {
        folded = folded.replace(benign, "");
    }
    if CREDENTIAL_STRONG
        .iter()
        .any(|needle| folded.contains(needle))
    {
        return true;
    }
    // Weak keys are material when they end the path
    // (`wifi.key`, `shell.session`), name material
    // (`auth.code`, `key.value`), or are code/PIN-style
    // anywhere (`accounts.pin`, `wifi.psk`).
    for (idx, word) in bases.iter().enumerate() {
        if !CREDENTIAL_WEAK.contains(word) {
            continue;
        }
        if matches!(*word, "pin" | "pwd" | "otp" | "totp" | "psk" | "mfa") {
            return true;
        }
        if *word == "key" && idx > 0 && bases[idx - 1] == "public" {
            continue;
        }
        match bases.get(idx + 1) {
            None => return true,
            Some(next) if CREDENTIAL_MATERIAL.contains(next) => return true,
            _ => {}
        }
    }
    false
}

fn sync_config_editor(
    roots: &BackendRoots,
    canonical: &str,
    report: &mut SyncReport,
) -> Result<(), String> {
    // Counted parse: partially corrupt canonical text refuses
    // whole instead of materializing the understood subset
    // over the previous tree. Protected/reserved lines count
    // as skipped in the model parser, so they refuse here
    // too; credential-shaped lines are withheld by the
    // parser (counted separately, never stored), which is
    // what removes a previously materialized secret on the
    // next sync while the benign remainder materializes.
    let (settings, skipped, credential_withheld) =
        settings_config_editor::ConfigEditorSettings::from_text_counted_withheld(canonical)
            .map_err(|e| bounded_render(&e, 160))?;
    if skipped > 0 {
        return Err(format!(
            "config editor state is partially corrupt ({skipped} dropped line(s)); \
             materialized config tree not written"
        ));
    }
    let mut tree = settings_config_editor::ConfigTree::default();
    let mut withheld = credential_withheld;
    for (path, value) in &settings.tree.entries {
        if settings_config_editor::is_protected(path)
            || settings_config_editor::is_reserved(path)
            || credential_config_entry(path, value)
        {
            withheld += 1;
            continue;
        }
        // Entries came through the model parser; set() re-checks
        // path/value rules so a hand-edited state file cannot
        // smuggle an invalid entry into the materialized file.
        if tree.set(path, value.clone()).is_err() {
            withheld += 1;
        }
    }
    let export = tree.export();
    // Serializer judgement: the export must reparse cleanly
    // to exactly the entries being materialized, with no
    // protected/reserved/credential entry reappearing, and
    // stay inside the model text bound.
    if export.len() > settings_config_editor::MAX_TEXT_BYTES {
        return Err("materialized config tree exceeds the config text bound; not written".into());
    }
    let (reparsed, reparsed_skipped) = settings_config_editor::ConfigTree::import(&export)
        .map_err(|e| bounded_render(&e.to_string(), 160))?;
    if reparsed_skipped > 0
        || reparsed.entries.len() != tree.entries.len()
        || reparsed.entries.iter().any(|(path, value)| {
            settings_config_editor::is_protected(path)
                || settings_config_editor::is_reserved(path)
                || credential_config_entry(path, value)
        })
    {
        return Err("materialized config tree did not reparse cleanly; not written".into());
    }
    let path = config_tree_file(roots);
    let mut out = String::from(
        "# Generated by CrabbyFiles Settings (Config Editor).\n\
         # Plain config values other Crabby components may read.\n",
    );
    if !export.is_empty() {
        out.push_str(&export);
        out.push('\n');
    }
    write_atomic_0600(&path, &out)?;
    report.external.push(path);
    report.notes.push(format!(
        "{} config value(s) materialized for consumers",
        tree.entries.len()
    ));
    if withheld > 0 {
        report.notes.push(format!(
            "{withheld} protected/credential/invalid entr{} not materialized",
            if withheld == 1 { "y" } else { "ies" }
        ));
    }
    Ok(())
}

/// Read one materialized config value. Missing/corrupt file or
/// absent key reads as `None`; protected, reserved, and
/// credential-shaped paths are never served from here even if
/// a planted file contains them. A partially corrupt tree —
/// a duplicate key in either order, a wrong-typed twin, a
/// protected/reserved line beside a benign one, or any
/// credential entry anywhere in the file — serves nothing:
/// the understood subset of a planted file is not a grant.
pub fn load_config_value(
    roots: &BackendRoots,
    path: &str,
) -> Option<settings_config_editor::ConfigValue> {
    if !settings_config_editor::valid_path(path)
        || settings_config_editor::is_protected(path)
        || settings_config_editor::is_reserved(path)
    {
        return None;
    }
    let text = read_bounded_regular(&config_tree_file(roots)).ok()??;
    let (tree, skipped) = settings_config_editor::ConfigTree::import(&text).ok()?;
    if skipped > 0
        || tree.entries.iter().any(|(entry_path, value)| {
            settings_config_editor::is_protected(entry_path)
                || settings_config_editor::is_reserved(entry_path)
                || credential_config_entry(entry_path, value)
        })
    {
        return None;
    }
    tree.get(path).cloned()
}

// ------------------------------------------------------------ power plans

pub fn power_plan_file(roots: &BackendRoots) -> PathBuf {
    crabby_dir(roots).join("power-plan.txt")
}

fn timeout_line(name: &str, mins: u32) -> String {
    format!("{name}={mins}\n")
}

fn sync_power_plans(
    roots: &BackendRoots,
    canonical: &str,
    report: &mut SyncReport,
) -> Result<(), String> {
    // Counted parse: partially corrupt canonical text refuses
    // whole instead of syncing the understood subset over the
    // previous plan file. Errors render through Display,
    // whose identity echoes are bounded, never derived Debug.
    let (set, skipped) = settings_power_plans::PowerPlanSet::from_text(canonical)
        .map_err(|e| bounded_render(&e.to_string(), 160))?;
    if skipped > 0 {
        return Err(format!(
            "power plan state is partially corrupt ({skipped} dropped line(s)); \
             synced plan file not written"
        ));
    }
    let Some(plan) = set.active() else {
        return Err("power plan state has no active plan; synced plan file not written".into());
    };
    plan.validate()
        .map_err(|e| bounded_render(&e.to_string(), 160))?;
    // No raw-field fallback: if the validated effective
    // timeouts cannot be produced, nothing is synced.
    let (Some(ac), Some(dc)) = (
        set.effective_timeouts(settings_power_plans::PowerSource::Ac),
        set.effective_timeouts(settings_power_plans::PowerSource::Battery),
    ) else {
        return Err("active power plan did not validate; synced plan file not written".into());
    };
    // Plan id/name are model-validated, but the model name
    // rule still admits invisible/bidi material; the synced
    // label is cleaned and credential-redacted anyway.
    let mut out = String::from(
        "# Generated by CrabbyFiles Settings (Power Plans).\n\
         # Timeouts in minutes; 0 means never. Read by the shell idle watcher.\n",
    );
    out.push_str(&format!("plan.id={}\n", clean_label(&plan.id, 64)));
    out.push_str(&format!("plan.name={}\n", clean_label(&plan.name, 64)));
    out.push_str(&timeout_line("ac.display_mins", ac.display_mins));
    out.push_str(&timeout_line("ac.sleep_mins", ac.sleep_mins));
    out.push_str(&timeout_line("ac.hibernate_mins", ac.hibernate_mins));
    out.push_str(&timeout_line("dc.display_mins", dc.display_mins));
    out.push_str(&timeout_line("dc.sleep_mins", dc.sleep_mins));
    out.push_str(&timeout_line("dc.hibernate_mins", dc.hibernate_mins));
    // Serializer judgement: the synced text must reparse
    // under the strict reader to the same timeouts.
    if parse_synced_power(&out, true) != Some(ac) || parse_synced_power(&out, false) != Some(dc) {
        return Err("synced power plan did not reparse cleanly; not written".into());
    }
    let path = power_plan_file(roots);
    write_atomic_0600(&path, &out)?;
    report.external.push(path);
    report.notes.push(
        "active plan timeouts synced for the idle watcher; lid/button/processor \
         settings need a privileged helper and are not applied"
            .into(),
    );
    Ok(())
}

fn timeouts_of(
    plan: &settings_power_plans::PowerPlan,
    on_ac: bool,
) -> settings_power_plans::EffectiveTimeouts {
    if on_ac {
        settings_power_plans::EffectiveTimeouts {
            display_mins: plan.display_timeout_ac_mins,
            sleep_mins: plan.sleep_timeout_ac_mins,
            hibernate_mins: plan.hibernate_timeout_ac_mins,
        }
    } else {
        settings_power_plans::EffectiveTimeouts {
            display_mins: plan.display_timeout_dc_mins,
            sleep_mins: plan.sleep_timeout_dc_mins,
            hibernate_mins: plan.hibernate_timeout_dc_mins,
        }
    }
}

/// Strict judgement of the synced plan file. The writer emits
/// two comment lines and eight keys; a reader-side file may
/// omit `plan.name` (older seeds do) but every line present
/// must be a known key exactly once with a canonical value,
/// each power source present must be complete, timeout
/// relationships must satisfy the model rule (sleep not
/// before display, hibernate not before sleep, 0 = never),
/// and the whole file stays inside a small aggregate bound.
/// Garbage, duplicates in either order, respelled keys, and
/// wrong-typed values invalidate the file whole rather than
/// adopting the understood subset.
fn parse_synced_power(text: &str, on_ac: bool) -> Option<settings_power_plans::EffectiveTimeouts> {
    if text.len() > 8192 {
        return None;
    }
    const KEYS: [&str; 8] = [
        "plan.id",
        "plan.name",
        "ac.display_mins",
        "ac.sleep_mins",
        "ac.hibernate_mins",
        "dc.display_mins",
        "dc.sleep_mins",
        "dc.hibernate_mins",
    ];
    let mut seen: Vec<&str> = Vec::new();
    let mut values: Vec<(&str, &str)> = Vec::new();
    let mut lines = 0usize;
    for raw_line in text.lines() {
        lines += 1;
        if lines > 64 {
            return None;
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() || line.starts_with('#') {
            if line.chars().any(is_forbidden_render_char) {
                return None;
            }
            continue;
        }
        let (key, value) = line.split_once('=')?;
        if !KEYS.contains(&key) || seen.contains(&key) {
            return None;
        }
        seen.push(key);
        values.push((key, value));
    }
    let get = |key: &str| values.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    if let Some(id) = get("plan.id") {
        if id.is_empty()
            || id.len() > 64
            || !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
    }
    if let Some(name) = get("plan.name") {
        if name.is_empty()
            || name.len() > 64
            || name
                .chars()
                .any(|c| is_forbidden_render_char(c) || c == '=')
            || redact_credentials(name) != name
        {
            return None;
        }
    }
    let parse_source = |prefix: &str| -> Option<Option<settings_power_plans::EffectiveTimeouts>> {
        let mut parsed = [None; 3];
        for (idx, field) in ["display_mins", "sleep_mins", "hibernate_mins"]
            .iter()
            .enumerate()
        {
            let key = format!("{prefix}.{field}");
            if let Some(v) = get(&key) {
                if v.is_empty()
                    || !v.bytes().all(|b| b.is_ascii_digit())
                    || (v.len() > 1 && v.starts_with('0'))
                {
                    return None;
                }
                parsed[idx] = Some(
                    v.parse::<u32>()
                        .ok()
                        .filter(|mins| *mins <= settings_power_plans::MAX_TIMEOUT_MINS)?,
                );
            }
        }
        match parsed {
            [None, None, None] => Some(None),
            [Some(display_mins), Some(sleep_mins), Some(hibernate_mins)] => {
                if display_mins != 0 && sleep_mins != 0 && sleep_mins < display_mins {
                    return None;
                }
                if sleep_mins != 0 && hibernate_mins != 0 && hibernate_mins < sleep_mins {
                    return None;
                }
                Some(Some(settings_power_plans::EffectiveTimeouts {
                    display_mins,
                    sleep_mins,
                    hibernate_mins,
                }))
            }
            // A partial source is corrupt, whichever source
            // was asked for.
            _ => None,
        }
    };
    let ac = parse_source("ac")?;
    let dc = parse_source("dc")?;
    if on_ac {
        ac
    } else {
        dc
    }
}

/// Effective timeouts for the current power source, from the
/// synced plan file. Falls back to clean backend state, then
/// to the Balanced defaults when nothing was ever configured,
/// so an idle watcher always gets an answer. Corrupt synced
/// or backend state instead falls back to the restrictive
/// Power Saver timeouts: damage must not grant a longer
/// unlocked display than the saver posture allows.
pub fn effective_timeouts_now(
    roots: &BackendRoots,
    on_ac: bool,
) -> settings_power_plans::EffectiveTimeouts {
    let mut corrupt = false;
    match read_bounded_regular(&power_plan_file(roots)) {
        Ok(Some(text)) => {
            if let Some(timeouts) = parse_synced_power(&text, on_ac) {
                return timeouts;
            }
            corrupt = true;
        }
        Ok(None) => {}
        Err(_) => corrupt = true,
    }
    match load_state(roots, "power_plans") {
        StateLoad::Missing => {}
        StateLoad::Present {
            canonical,
            skipped: 0,
        } => {
            let source = if on_ac {
                settings_power_plans::PowerSource::Ac
            } else {
                settings_power_plans::PowerSource::Battery
            };
            if let Ok((set, 0)) = settings_power_plans::PowerPlanSet::from_text(&canonical) {
                if let Some(t) = set.effective_timeouts(source) {
                    return t;
                }
            }
            corrupt = true;
        }
        StateLoad::Present { .. } | StateLoad::Corrupt(_) => corrupt = true,
    }
    if corrupt {
        timeouts_of(&settings_power_plans::PowerPlan::power_saver(), on_ac)
    } else {
        timeouts_of(&settings_power_plans::PowerPlan::default(), on_ac)
    }
}

// ------------------------------------------------------------ explorer options

/// What a shell file view should use for one folder: option
/// toggles merged with remembered per-folder view memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplorerViewDefaults {
    pub show_hidden_files: bool,
    pub show_file_extensions: bool,
    pub hide_protected_system_files: bool,
    pub single_click_open: bool,
    pub show_nav_pane: bool,
    pub show_preview_pane: bool,
    pub show_details_pane: bool,
    pub search_include_subfolders: bool,
    pub search_system_files: bool,
    pub view_mode: settings_explorer_options::FolderViewMode,
    pub sort_key: settings_explorer_options::SortKey,
    pub ascending: bool,
    /// True when view_mode/sort came from folder memory rather
    /// than the global defaults.
    pub remembered: bool,
}

pub fn explorer_view_defaults(roots: &BackendRoots, folder: &str) -> ExplorerViewDefaults {
    // Missing state is the documented defaults; corrupt or
    // partially corrupt state is the model's restrictive
    // posture with no folder memory. Collapsing corrupt into
    // defaults would grant the permissive toggles (navigation
    // pane, subfolder search) on damaged state.
    let restrictive = || settings_explorer_options::ExplorerSettings {
        options: settings_explorer_options::ExplorerOptions::restrictive(),
        folder_views: settings_explorer_options::FolderViewMemory::default(),
    };
    let settings = match load_state(roots, "explorer_options") {
        StateLoad::Missing => settings_explorer_options::ExplorerSettings::default(),
        StateLoad::Present {
            canonical,
            skipped: 0,
        } => match settings_explorer_options::ExplorerSettings::from_text(&canonical) {
            Ok((settings, 0)) if settings.validate().is_ok() => settings,
            _ => restrictive(),
        },
        StateLoad::Present { .. } | StateLoad::Corrupt(_) => restrictive(),
    };
    let o = &settings.options;
    let remembered = settings.folder_views.recall(folder);
    ExplorerViewDefaults {
        show_hidden_files: o.show_hidden_files,
        show_file_extensions: o.show_file_extensions,
        hide_protected_system_files: o.hide_protected_system_files,
        single_click_open: o.single_click_open,
        show_nav_pane: o.show_nav_pane,
        show_preview_pane: o.show_preview_pane,
        show_details_pane: o.show_details_pane,
        search_include_subfolders: o.search_include_subfolders,
        search_system_files: o.search_system_files,
        view_mode: remembered
            .map(|e| e.view_mode)
            .unwrap_or(settings_explorer_options::FolderViewMode::Details),
        sort_key: remembered
            .map(|e| e.sort_key)
            .unwrap_or(settings_explorer_options::SortKey::Name),
        ascending: remembered.map(|e| e.ascending).unwrap_or(true),
        remembered: remembered.is_some(),
    }
}

// ------------------------------------------------------------ charmap

pub fn clipboard_seam_file(roots: &BackendRoots) -> PathBuf {
    crabby_dir(roots).join("clipboard-copy.txt")
}

fn sync_charmap(
    roots: &BackendRoots,
    canonical: &str,
    report: &mut SyncReport,
) -> Result<(), String> {
    // Counted parse: canonical text must be fully understood;
    // a partially corrupt buffer never reaches the seam.
    let (settings, skipped) = settings_charmap::CharmapSettings::from_text_counted(canonical)
        .map_err(|e| bounded_render(&e, 160))?;
    if skipped > 0 {
        return Err(format!(
            "charmap state is partially corrupt ({skipped} dropped line(s)/token(s)); \
             clipboard seam not written"
        ));
    }
    // Seam judgement: the parser caps the buffer, and no
    // control character may ride the clipboard seam into a
    // paste target. Benign picked characters stay exact.
    if settings.copy_buffer.chars().count() > settings_charmap::MAX_COPY_LEN
        || settings.copy_buffer.chars().any(|c| c.is_control())
    {
        return Err(
            "charmap copy buffer is over the copy bound or carries control characters; \
             clipboard seam not written"
                .into(),
        );
    }
    let path = clipboard_seam_file(roots);
    if settings.copy_buffer.is_empty() {
        if remove_regular(&path)? {
            report.external.push(path);
            report
                .notes
                .push("copy buffer cleared; clipboard seam removed".into());
        }
        return Ok(());
    }
    write_atomic_0600(&path, &settings.copy_buffer)?;
    report.external.push(path);
    report.notes.push(
        "copy buffer written to the clipboard seam file; the system clipboard \
         is not driven from Settings"
            .into(),
    );
    Ok(())
}

// ------------------------------------------------------------ policy

#[derive(Clone, PartialEq, Eq)]
pub enum PolicyGate {
    /// Policy enabled; carries the choice/number value if any.
    Allowed(Option<String>),
    /// Policy explicitly disabled.
    Denied,
    /// Not configured in either scope, or unknown policy id.
    Unconfigured,
}

impl std::fmt::Debug for PolicyGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bounded, credential-redacted Debug: a forged
        // Allowed value must not echo a flood or a secret
        // into logs. Benign values render exactly as derived.
        match self {
            PolicyGate::Allowed(value) => f
                .debug_tuple("Allowed")
                .field(&value.as_ref().map(|v| bounded_render(v, 64)))
                .finish(),
            PolicyGate::Denied => write!(f, "Denied"),
            PolicyGate::Unconfigured => write!(f, "Unconfigured"),
        }
    }
}

pub fn policy_gate(roots: &BackendRoots, id: &str) -> PolicyGate {
    if id.len() > MAX_IDENTITY_BYTES {
        return PolicyGate::Denied;
    }
    if settings_policy::policy_def(id).is_none() {
        // A folded respelling of a known policy (case,
        // separator, fullwidth, invisible, confusable) is
        // judged as that policy for restriction only: it
        // denies rather than reading Unconfigured, which
        // agent access treats as allowed. It never grants
        // the Enabled state the exact spelling would carry.
        let folded = fold_identity(id, 64);
        let respelled_known = folded.as_deref().is_some_and(|folded| {
            !folded.is_empty()
                && settings_policy::POLICY_CATALOG
                    .iter()
                    .any(|def| fold_identity(def.id, 64).as_deref() == Some(folded))
        });
        return if respelled_known {
            PolicyGate::Denied
        } else {
            PolicyGate::Unconfigured
        };
    }
    // Fail closed: a corrupt or partially-corrupt policy
    // file is Denied, never Unconfigured (which agent access
    // reads as allowed). Only a genuinely missing file is
    // unconfigured.
    let text = match load_state(roots, "policy") {
        StateLoad::Missing => return PolicyGate::Unconfigured,
        StateLoad::Present {
            canonical,
            skipped: 0,
        } => canonical,
        StateLoad::Present { .. } | StateLoad::Corrupt(_) => return PolicyGate::Denied,
    };
    // Counted reparse: canonical text that no longer parses
    // cleanly denies instead of defaulting to unconfigured.
    let Ok((settings, 0)) = settings_policy::PolicySettings::from_text_counted(&text) else {
        return PolicyGate::Denied;
    };
    match settings.set.effective(id).0 {
        settings_policy::PolicyState::Enabled(v) => PolicyGate::Allowed(v),
        settings_policy::PolicyState::Disabled => PolicyGate::Denied,
        settings_policy::PolicyState::NotConfigured => PolicyGate::Unconfigured,
    }
}

/// `agent.access` gate: an explicit Disabled denies, and so
/// does corrupt policy state (fail closed); only a missing/
/// unconfigured policy keeps today's confirmation-gated
/// behaviour.
pub fn agent_access_allowed(roots: &BackendRoots) -> bool {
    policy_gate(roots, "agent.access") != PolicyGate::Denied
}

// ------------------------------------------------------------ family

#[derive(Clone, PartialEq, Eq)]
pub enum FamilyDecision {
    /// No such child profile; family controls do not apply.
    NoProfile,
    Allowed {
        remaining_mins: Option<u32>,
    },
    Bedtime,
    ScreenTimeExhausted,
    CategoryBlocked(String),
}

/// Full launch decision, including the cases the legacy
/// [`FamilyDecision`] enum cannot express. New consumers
/// should use this (via [`family_launch_decision`]) so a
/// corrupt state file and an app-allowlist refusal are
/// distinguishable from bedtime/screen-time blocks.
#[derive(Clone, PartialEq, Eq)]
pub enum FamilyLaunchDecision {
    NoProfile,
    Allowed {
        remaining_mins: Option<u32>,
    },
    Bedtime,
    ScreenTimeExhausted,
    CategoryBlocked(String),
    /// Non-empty allowed-apps list and `app` is not on it.
    AppNotAllowed(String),
    /// Family state exists but is corrupt/partially corrupt;
    /// fail closed with the reason.
    CorruptState(String),
}

impl std::fmt::Debug for FamilyDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bounded, credential-redacted Debug, exact for
        // benign decisions as the derived form was.
        match self {
            FamilyDecision::NoProfile => write!(f, "NoProfile"),
            FamilyDecision::Allowed { remaining_mins } => f
                .debug_struct("Allowed")
                .field("remaining_mins", remaining_mins)
                .finish(),
            FamilyDecision::Bedtime => write!(f, "Bedtime"),
            FamilyDecision::ScreenTimeExhausted => write!(f, "ScreenTimeExhausted"),
            FamilyDecision::CategoryBlocked(cat) => f
                .debug_tuple("CategoryBlocked")
                .field(&bounded_render(cat, 64))
                .finish(),
        }
    }
}

impl std::fmt::Debug for FamilyLaunchDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FamilyLaunchDecision::NoProfile => write!(f, "NoProfile"),
            FamilyLaunchDecision::Allowed { remaining_mins } => f
                .debug_struct("Allowed")
                .field("remaining_mins", remaining_mins)
                .finish(),
            FamilyLaunchDecision::Bedtime => write!(f, "Bedtime"),
            FamilyLaunchDecision::ScreenTimeExhausted => {
                write!(f, "ScreenTimeExhausted")
            }
            FamilyLaunchDecision::CategoryBlocked(cat) => f
                .debug_tuple("CategoryBlocked")
                .field(&bounded_render(cat, 64))
                .finish(),
            FamilyLaunchDecision::AppNotAllowed(app) => f
                .debug_tuple("AppNotAllowed")
                .field(&bounded_render(app, 64))
                .finish(),
            FamilyLaunchDecision::CorruptState(reason) => f
                .debug_tuple("CorruptState")
                .field(&bounded_render(reason, 160))
                .finish(),
        }
    }
}

fn family_decision_inner(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    used_mins: u32,
    category: Option<&str>,
    app: Option<&str>,
) -> FamilyLaunchDecision {
    // Fail closed: corrupt family state must never become
    // NoProfile/unrestricted. Only a missing file means no
    // family controls were ever configured.
    let text = match load_state(roots, "family") {
        StateLoad::Missing => return FamilyLaunchDecision::NoProfile,
        StateLoad::Present {
            canonical,
            skipped: 0,
        } => canonical,
        StateLoad::Present { skipped, .. } => {
            return FamilyLaunchDecision::CorruptState(format!(
                "family state partially corrupt ({skipped} line(s) dropped by the parser)"
            ));
        }
        StateLoad::Corrupt(reason) => {
            return FamilyLaunchDecision::CorruptState(bounded_render(&reason, 160));
        }
    };
    let Ok((settings, 0)) = settings_family::FamilySettings::from_text(&text) else {
        return FamilyLaunchDecision::CorruptState("family state did not parse cleanly".into());
    };
    let Some(profile) = settings.child(child) else {
        // A respelled identity (invisible padding, fullwidth,
        // confusable, accented, separator variant) of a
        // configured child is that child for restriction
        // only: blocked, never NoProfile/unrestricted. Case
        // variants already match in the model lookup above.
        // An identity flood past the budget is unjudgeable
        // and likewise blocked while any profile exists.
        if child.len() > MAX_IDENTITY_BYTES {
            if !settings.children.is_empty() {
                return FamilyLaunchDecision::CorruptState(
                    "child identity exceeds the identity bound; refusing".into(),
                );
            }
            return FamilyLaunchDecision::NoProfile;
        }
        let folded = fold_identity(child, 128);
        let respelled = folded.as_deref().is_some_and(|folded| {
            !folded.is_empty()
                && settings
                    .children
                    .iter()
                    .take(settings_family::MAX_CHILDREN)
                    .any(|c| fold_identity(&c.name, 128).as_deref() == Some(folded))
        });
        return if respelled {
            FamilyLaunchDecision::CorruptState("child identity respelling refused; refusing".into())
        } else {
            FamilyLaunchDecision::NoProfile
        };
    };
    // An out-of-range hour is a broken clock, not a daytime
    // grant: bedtime judgement cannot run, so block.
    if hour > 23 {
        return FamilyLaunchDecision::CorruptState(format!(
            "invalid hour {hour} (0..=23); refusing"
        ));
    }
    if profile.is_within_bedtime(hour) {
        return FamilyLaunchDecision::Bedtime;
    }
    let remaining = profile.remaining_minutes(used_mins);
    if remaining == Some(0) {
        return FamilyLaunchDecision::ScreenTimeExhausted;
    }
    if let Some(cat) = category {
        // Category identity past the budget is unjudgeable;
        // it blocks rather than scanning padding or echoing
        // a flood. The carried label is bounded/redacted,
        // exact for benign categories.
        if cat.len() > MAX_IDENTITY_BYTES || profile.is_category_blocked(cat) {
            return FamilyLaunchDecision::CategoryBlocked(bounded_render(cat, 64));
        }
    }
    // Allowed-apps enforcement: a non-empty list is an
    // exact-match allowlist; empty is documented
    // unrestricted (see ChildProfile::is_app_allowed).
    if let Some(app) = app {
        if app.len() > MAX_IDENTITY_BYTES || !profile.is_app_allowed(app) {
            return FamilyLaunchDecision::AppNotAllowed(bounded_render(app, 64));
        }
    }
    FamilyLaunchDecision::Allowed {
        remaining_mins: remaining,
    }
}

/// Launch decision for one child launching `app` at `hour`
/// with backend-supplied `used_mins` today and an optional
/// app category. Bedtime wins over screen time; both win
/// over category and allowed-apps checks. Corrupt family
/// state fails closed as [`FamilyLaunchDecision::CorruptState`].
///
/// Wiring note: the current login/session consumers
/// (`family_usage::family_decision_now`, `family_gate`,
/// `family_session`) pass only a category, no app identity,
/// so allowed-apps enforcement reaches them only once they
/// thread the launched app through to this API.
pub fn family_launch_decision(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    used_mins: u32,
    category: Option<&str>,
    app: &str,
) -> FamilyLaunchDecision {
    family_decision_inner(roots, child, hour, used_mins, category, Some(app))
}

/// Login/lock decision for one child at `hour` (0..=23) with
/// backend-supplied `used_mins` today and an optional app
/// category being launched. Bedtime wins over screen time;
/// both win over category checks.
///
/// Fail-closed compatibility mapping: this legacy enum has
/// no corrupt-state variant (external consumers match it
/// exhaustively), so corrupt family state maps to
/// `Bedtime` — blocked, never `NoProfile`/unrestricted.
/// Use [`family_launch_decision`] for the explicit reason
/// and for allowed-apps enforcement.
pub fn family_decision(
    roots: &BackendRoots,
    child: &str,
    hour: u8,
    used_mins: u32,
    category: Option<&str>,
) -> FamilyDecision {
    match family_decision_inner(roots, child, hour, used_mins, category, None) {
        FamilyLaunchDecision::NoProfile => FamilyDecision::NoProfile,
        FamilyLaunchDecision::Allowed { remaining_mins } => {
            FamilyDecision::Allowed { remaining_mins }
        }
        FamilyLaunchDecision::Bedtime | FamilyLaunchDecision::CorruptState(_) => {
            FamilyDecision::Bedtime
        }
        FamilyLaunchDecision::ScreenTimeExhausted => FamilyDecision::ScreenTimeExhausted,
        FamilyLaunchDecision::CategoryBlocked(cat) => FamilyDecision::CategoryBlocked(cat),
        // Unreachable without an app argument; blocked if
        // that ever changes.
        FamilyLaunchDecision::AppNotAllowed(app) => FamilyDecision::CategoryBlocked(app),
    }
}

// ------------------------------------------------------------ troubleshoot probes

#[derive(Clone, PartialEq, Eq)]
pub struct ProbeResult {
    pub id: &'static str,
    pub ok: bool,
    pub detail: String,
}

impl std::fmt::Debug for ProbeResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Bounded, credential-redacted Debug, exact for
        // benign probe rows as the derived form was.
        f.debug_struct("ProbeResult")
            .field("id", &self.id)
            .field("ok", &self.ok)
            .field("detail", &bounded_render(&self.detail, 256))
            .finish()
    }
}

/// Injectable probe roots so tests use fixture trees.
#[derive(Clone)]
pub struct ProbeRoots {
    pub net_dir: PathBuf,
    pub asound_dir: PathBuf,
}

impl std::fmt::Debug for ProbeRoots {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeRoots")
            .field(
                "net_dir",
                &bounded_render(&crate::core::bounded_path_echo(&self.net_dir), 160),
            )
            .field(
                "asound_dir",
                &bounded_render(&crate::core::bounded_path_echo(&self.asound_dir), 160),
            )
            .finish()
    }
}

impl Default for ProbeRoots {
    fn default() -> Self {
        ProbeRoots {
            net_dir: PathBuf::from("/sys/class/net"),
            asound_dir: PathBuf::from("/proc/asound"),
        }
    }
}

/// Matching entry names in a probe directory, or `None`
/// when the directory is missing, symlinked, or not a plain
/// directory (a planted link must not enumerate a victim
/// directory into the probe report). The scan has an
/// aggregate budget, matching is judged before the result
/// cap so a flood of non-matching names cannot hide a real
/// interface/card, and every returned name is a bounded,
/// sanitized, credential-redacted label.
fn probe_dir_names(dir: &Path, matches: impl Fn(&str) -> bool) -> Option<Vec<String>> {
    let md = std::fs::symlink_metadata(dir).ok()?;
    if !md.is_dir() || md.file_type().is_symlink() {
        return None;
    }
    let mut names = Vec::new();
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.take(4096) {
        let Ok(entry) = entry else {
            continue;
        };
        let raw = entry.file_name().to_string_lossy().into_owned();
        if matches(&raw) && names.len() < 64 {
            names.push(clean_label(&raw, 64));
        }
    }
    names.sort();
    names.dedup();
    Some(names)
}

/// Observe-only host probes for the troubleshooting flows.
/// Every probe is bounded and read-only; a missing subsystem
/// reports not-ok with the reason, never an invented pass.
/// Every detail is bounded, escaped, and credential-redacted
/// before it reaches a render/report sink.
pub fn run_probes(roots: &BackendRoots, probe: &ProbeRoots) -> Vec<ProbeResult> {
    let mut out = Vec::new();
    // Settings state dir exists and is a plain directory.
    let state_ok = std::fs::symlink_metadata(&roots.state_dir)
        .map(|md| md.is_dir() && !md.file_type().is_symlink())
        .unwrap_or(false);
    let detail = if state_ok {
        format!(
            "{:?} is a plain directory",
            crate::core::bounded_path_echo(&roots.state_dir)
        )
    } else {
        format!(
            "{:?} missing or not a plain directory",
            crate::core::bounded_path_echo(&roots.state_dir)
        )
    };
    out.push(ProbeResult {
        id: "settings-state-dir",
        ok: state_ok,
        detail: bounded_render(&detail, 256),
    });
    // Every applet state file present parses through its model.
    let mut bad: Vec<&str> = Vec::new();
    let mut present = 0usize;
    for module in crate::settings_applet_backends::APPLET_BACKEND_MODULES {
        match load_state(roots, module) {
            StateLoad::Missing => {}
            StateLoad::Present { skipped: 0, .. } => present += 1,
            // Corrupt or partially corrupt counts as present
            // and unparseable, never as absent.
            StateLoad::Present { .. } | StateLoad::Corrupt(_) => {
                present += 1;
                bad.push(module);
            }
        }
    }
    out.push(ProbeResult {
        id: "applet-state-parse",
        ok: bad.is_empty(),
        detail: bounded_render(
            &if bad.is_empty() {
                format!("{present} applet state file(s) parse")
            } else {
                format!("unparseable applet state: {}", bad.join(", "))
            },
            256,
        ),
    });
    // Network interfaces (excluding loopback).
    let ifaces = probe_dir_names(&probe.net_dir, |n| n != "lo");
    out.push(ProbeResult {
        id: "network-interfaces",
        ok: ifaces.as_ref().is_some_and(|names| !names.is_empty()),
        detail: bounded_render(
            &match &ifaces {
                None => "network interface directory missing or not a plain directory".into(),
                Some(names) if names.is_empty() => "no non-loopback network interface found".into(),
                Some(names) => format!("interfaces: {}", names.join(", ")),
            },
            256,
        ),
    });
    // Audio: ALSA card entries under /proc/asound.
    let cards = probe_dir_names(&probe.asound_dir, |n| n.starts_with("card"));
    out.push(ProbeResult {
        id: "audio-devices",
        ok: cards.as_ref().is_some_and(|names| !names.is_empty()),
        detail: bounded_render(
            &match &cards {
                None => "audio device directory missing or not a plain directory".into(),
                Some(names) if names.is_empty() => "no ALSA sound card found".into(),
                Some(names) => format!("sound cards: {}", names.join(", ")),
            },
            256,
        ),
    });
    // Clock sanity: system time after 2020-01-01.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    out.push(ProbeResult {
        id: "clock-sane",
        ok: now > 1_577_836_800,
        detail: format!("unix time {now}"),
    });
    out
}

pub fn probe_report_file(roots: &BackendRoots) -> PathBuf {
    roots.state_dir.join("troubleshoot-probes.txt")
}

fn sync_troubleshoot(roots: &BackendRoots, report: &mut SyncReport) -> Result<(), String> {
    let probes = run_probes(roots, &ProbeRoots::default());
    let mut out = String::from(
        "# Generated by CrabbyFiles Settings (Troubleshooting probes).\n\
         # Observe-only; no fix was executed.\n",
    );
    for p in &probes {
        // One bounded, escaped, redacted line per probe: a
        // hostile detail cannot forge a probe row or carry
        // terminal escapes into the report file.
        out.push_str(&format!(
            "{}={} {}\n",
            p.id,
            if p.ok { "ok" } else { "problem" },
            bounded_render(&p.detail, 256)
        ));
    }
    if out.len() > 4096 || out.lines().count() != probes.len() + 2 {
        return Err("probe report exceeded its bound; not written".into());
    }
    let path = probe_report_file(roots);
    write_atomic_0600(&path, &out)?;
    report.external.push(path);
    let problems = probes.iter().filter(|p| !p.ok).count();
    report.notes.push(format!(
        "{} host probe(s) run, {} problem(s) found; no fix executed",
        probes.len(),
        problems
    ));
    Ok(())
}

// ------------------------------------------------------------ dispatch

/// Round-2 consumer sync, called from `sync_module` after the
/// state file is persisted. Modules without an honest offline
/// consumer get an explicit state-only note. An unknown or
/// respelled module name is refused, never a silent success
/// a caller could report as synced; the applet modules whose
/// consumer sync lives in the backend dispatch itself
/// (advanced/fonts/scheduler/color) are likewise refused
/// here rather than no-oped.
pub fn sync_consumers(
    roots: &BackendRoots,
    module: &str,
    canonical: &str,
    report: &mut SyncReport,
) -> Result<(), String> {
    if canonical.len() > MAX_CANONICAL_BYTES {
        return Err(format!(
            "canonical state for {:?} exceeds {MAX_CANONICAL_BYTES} bytes; refusing",
            bounded_render(module, 64)
        ));
    }
    match module {
        "config_editor" => sync_config_editor(roots, canonical, report),
        "power_plans" => sync_power_plans(roots, canonical, report),
        "charmap" => sync_charmap(roots, canonical, report),
        "troubleshooting" => sync_troubleshoot(roots, report),
        "explorer_options" => {
            report.notes.push(
                "consumed by shell file views via explorer_view_defaults; host file-manager \
                 preferences applied by the round-2 executor on confirmed write/clear"
                    .into(),
            );
            Ok(())
        }
        "policy" => {
            report
                .notes
                .push("consumed via policy_gate; agent-facade wiring still owed".into());
            Ok(())
        }
        "family" => {
            report
                .notes
                .push("consumed via family_decision for login/lock; usage tracking owed".into());
            Ok(())
        }
        "remote" => {
            report
                .notes
                .push("remote host not enabled; state only (plan/session validation in settings_applet_probes; no host service driven)".into());
            Ok(())
        }
        "speech" => {
            report.notes.push(
                "no recognition engine (voice inventory/calibration plan in \
                 settings_applet_probes); platform screen-reader switch applied by the \
                 round-2 executor on confirmed write/clear"
                    .into(),
            );
            Ok(())
        }
        "phone_modem" => {
            report
                .notes
                .push("modem not enumerated or driven; state only (inventory parser/dial plan in settings_applet_probes)".into());
            Ok(())
        }
        "storage_spaces" => {
            report
                .notes
                .push("pool not created (needs privileged helper); state only (pool plan in settings_applet_plans)".into());
            Ok(())
        }
        "optimize" => {
            report
                .notes
                .push("trim/defrag not run (needs privileged helper); state only (eligibility plan in settings_applet_plans)".into());
            Ok(())
        }
        // Shell-next17 surfaces: state only here; the surface
        // outcome says which host backend leg is still owed.
        "sound" => {
            report.notes.push(
                "sound prefs stored; PulseAudio/PipeWire host leg applies volume/mute/spatial, mic privacy enforcement is the portal/backend leg"
                    .into(),
            );
            Ok(())
        }
        "power" => {
            report.notes.push(
                "power prefs stored; profile/timeout/button host legs (power-profiles-daemon, logind) not driven from here, nothing sleeps or shuts down"
                    .into(),
            );
            Ok(())
        }
        "notifications" => {
            report.notes.push(
                "notification/focus prefs stored; delivery decision is the shared model, daemon enforcement leg still owed"
                    .into(),
            );
            Ok(())
        }
        "devices" => {
            report.notes.push(
                "device prefs stored; no pairing/connecting/printing/scanning is performed, inventory is sysfs read-only"
                    .into(),
            );
            Ok(())
        }
        // Shell-next18 surfaces: state only here; the surface
        // outcome says which host backend leg is still owed.
        "update" => {
            report.notes.push(
                "update/recovery prefs stored; package-manager/update backend leg not driven from here, nothing is checked, installed, restarted or reset"
                    .into(),
            );
            Ok(())
        }
        "apps" => {
            report.notes.push(
                "apps/defaults records stored; default-apps registry/xdg-mime host leg not driven from here, nothing is installed or uninstalled"
                    .into(),
            );
            Ok(())
        }
        "display" => {
            report.notes.push(
                "display/graphics prefs stored; compositor/display host leg not driven from here, nothing is reconfigured"
                    .into(),
            );
            Ok(())
        }
        "accounts" => {
            report.notes.push(
                "accounts/sign-in prefs stored; accountsservice/logind host leg not driven from here, no account or credential is changed"
                    .into(),
            );
            Ok(())
        }
        // Shell-next19 surfaces: state only here; the surface
        // outcome says which host backend leg is still owed.
        "personalization" => {
            report.notes.push(
                "personalization prefs stored; compositor/theming host leg not driven from here, nothing is repainted"
                    .into(),
            );
            Ok(())
        }
        "network" => {
            report.notes.push(
                "network prefs stored; NetworkManager/wpa_supplicant host leg not driven from here, nothing is connected or broadcast and no password is stored"
                    .into(),
            );
            Ok(())
        }
        "time_language" => {
            report.notes.push(
                "time/language prefs stored; timedate/locale/keyboard host legs not driven from here, the clock and layouts are unchanged"
                    .into(),
            );
            Ok(())
        }
        "privacy_security" => {
            report.notes.push(
                "privacy prefs stored; privacy-portal enforcement host leg not driven from here, no permission is enforced and no telemetry is collected"
                    .into(),
            );
            Ok(())
        }
        // Shell-next20 surfaces: state only here; the surface
        // outcome says which host backend leg is still owed.
        "gaming" => {
            report.notes.push(
                "gaming prefs stored; game-mode/overlay/capture/controller host legs not driven from here, nothing is launched or recorded"
                    .into(),
            );
            Ok(())
        }
        "accessibility" => {
            report.notes.push(
                "accessibility prefs stored; magnifier/filter/narrator/caption host legs not driven from here, nothing is magnified, filtered or spoken"
                    .into(),
            );
            Ok(())
        }
        "multitasking" => {
            report.notes.push(
                "multitasking prefs stored; compositor snap/tiling/desktop host leg not driven from here, no window is moved"
                    .into(),
            );
            Ok(())
        }
        "input" => {
            report.notes.push(
                "input prefs stored; libinput/compositor input host leg not driven from here, no device is reconfigured"
                    .into(),
            );
            Ok(())
        }
        // Shell-next21 grouped surfaces: state only here; the
        // surface outcome names the owed host leg. Cleanup,
        // remote and casting never execute from settings.
        "storage" => {
            report.notes.push(
                "storage prefs stored; cleanup is preview only and nothing was deleted, trimmed or pooled"
                    .into(),
            );
            Ok(())
        }
        "fonts_text"
        | "colour_effects"
        | "speech_typing"
        | "remote_casting"
        | "storage_maintenance"
        | "advanced_system" => {
            report.notes.push(
                "grouped surface prefs stored; host legs not driven from here, nothing was installed, spoken, connected, cast or deleted"
                    .into(),
            );
            Ok(())
        }
        "advanced" | "fonts" | "scheduler" | "color" => Err(format!(
            "{module:?} consumer sync is handled by the applet backend dispatch, \
             not here; refusing a silent no-op"
        )),
        _ if crate::settings_applet_backends::SURFACE_BACKEND_MODULES.contains(&module) => {
            report.notes.push(
                "surface prefs stored; no consumer sync in this module and no host \
                 leg driven from here"
                    .into(),
            );
            Ok(())
        }
        _ => Err(format!(
            "unknown module {:?}; no consumer sync performed",
            bounded_render(module, 64)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings_applet_backends::sync_module;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-appletcons-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    fn seed(roots: &BackendRoots, module: &str, text: &str) {
        std::fs::create_dir_all(&roots.state_dir).unwrap();
        std::fs::write(
            crate::settings_applet_backends::state_file(roots, module),
            text,
        )
        .unwrap();
    }

    #[test]
    fn config_editor_materializes_non_protected_and_reads_back() {
        let r = roots("config");
        let mut s = settings_config_editor::ConfigEditorSettings::default();
        s.tree
            .set(
                "shell.accent",
                settings_config_editor::ConfigValue::Str("teal".into()),
            )
            .unwrap();
        s.tree.seed(
            "system.hostname",
            settings_config_editor::ConfigValue::Str("secret-host".into()),
        );
        // Seeded protected values are not persisted
        // (proof18): export excludes them, so our own state
        // syncs clean and the protected value never leaks.
        assert!(!s.to_text().contains("secret-host"));
        seed(&r, "config_editor", &s.to_text());
        // A hand-planted protected entry in the state file
        // is still a line the parser drops: sync refuses to
        // overwrite partially-corrupt state.
        seed(
            &r,
            "config_editor",
            "config_editor.show_protected=true\nsystem.hostname=str:secret-host\n",
        );
        let err = sync_module(&r, "config_editor", &[]).expect_err("protected entry refuses");
        assert!(err.contains("refusing to overwrite"), "{err}");
        assert!(!config_tree_file(&r).exists());
        // After explicit reset, clean state syncs and
        // materializes non-protected values only.
        crate::settings_applet_backends::reset_module_state(&r, "config_editor").unwrap();
        let mut clean = settings_config_editor::ConfigEditorSettings::default();
        clean
            .tree
            .set(
                "shell.accent",
                settings_config_editor::ConfigValue::Str("teal".into()),
            )
            .unwrap();
        seed(&r, "config_editor", &clean.to_text());
        let report = sync_module(&r, "config_editor", &[]).expect("sync");
        let text = std::fs::read_to_string(config_tree_file(&r)).unwrap();
        assert!(text.contains("shell.accent"), "{text}");
        assert!(!text.contains("secret-host"), "{text}");
        let _ = &report;
        assert_eq!(
            load_config_value(&r, "shell.accent"),
            Some(settings_config_editor::ConfigValue::Str("teal".into()))
        );
        assert_eq!(load_config_value(&r, "system.hostname"), None);
        assert_eq!(load_config_value(&r, "shell.missing"), None);
    }

    #[test]
    fn power_plans_sync_and_timeout_readback() {
        let r = roots("power");
        let mut set = settings_power_plans::PowerPlanSet::default();
        set.set_active("performance").unwrap();
        seed(&r, "power_plans", &set.to_text());
        let report = sync_module(&r, "power_plans", &[]).expect("sync");
        assert!(report.notes.iter().any(|n| n.contains("not applied")));
        let text = std::fs::read_to_string(power_plan_file(&r)).unwrap();
        assert!(text.contains("plan.id=performance"), "{text}");
        let ac = effective_timeouts_now(&r, true);
        let perf = settings_power_plans::PowerPlan::performance();
        assert_eq!(ac.display_mins, perf.display_timeout_ac_mins);
        // Corrupt plan file falls back to backend state.
        std::fs::write(power_plan_file(&r), "garbage\n").unwrap();
        assert_eq!(effective_timeouts_now(&r, true), ac);
        // No state at all falls back to Balanced defaults.
        let r2 = roots("power2");
        assert_eq!(
            effective_timeouts_now(&r2, false).sleep_mins,
            settings_power_plans::PowerPlan::default().sleep_timeout_dc_mins
        );
    }

    #[test]
    fn explorer_defaults_merge_toggles_and_folder_memory() {
        let r = roots("explorer");
        let mut s = settings_explorer_options::ExplorerSettings::default();
        s.options.show_hidden_files = true;
        s.folder_views
            .remember(
                "/home/user/Pictures",
                settings_explorer_options::FolderViewMode::Icons,
                settings_explorer_options::SortKey::DateModified,
                false,
            )
            .unwrap();
        seed(&r, "explorer_options", &s.to_text());
        let d = explorer_view_defaults(&r, "/home/user/Pictures");
        assert!(d.show_hidden_files);
        assert!(d.remembered);
        assert_eq!(
            d.view_mode,
            settings_explorer_options::FolderViewMode::Icons
        );
        assert!(!d.ascending);
        let other = explorer_view_defaults(&r, "/home/user");
        assert!(!other.remembered);
        assert!(other.show_hidden_files);
    }

    #[test]
    fn charmap_copy_seam_written_and_cleared() {
        let r = roots("charmap");
        let mut s = settings_charmap::CharmapSettings::default();
        s.pick('Ω').unwrap();
        seed(&r, "charmap", &s.to_text());
        let report = sync_module(&r, "charmap", &[]).expect("sync");
        assert_eq!(
            std::fs::read_to_string(clipboard_seam_file(&r)).unwrap(),
            "Ω"
        );
        assert!(report.notes.iter().any(|n| n.contains("system clipboard")));
        seed(
            &r,
            "charmap",
            &settings_charmap::CharmapSettings::default().to_text(),
        );
        sync_module(&r, "charmap", &[]).expect("sync2");
        assert!(!clipboard_seam_file(&r).exists());
    }

    #[test]
    fn policy_gate_computer_scope_wins_and_agent_gate() {
        let r = roots("policy");
        assert_eq!(policy_gate(&r, "agent.access"), PolicyGate::Unconfigured);
        assert!(agent_access_allowed(&r));
        let mut s = settings_policy::PolicySettings::default();
        s.set
            .set(
                settings_policy::PolicyScope::User,
                "agent.access",
                settings_policy::PolicyState::Enabled(None),
            )
            .unwrap();
        s.set
            .set(
                settings_policy::PolicyScope::Computer,
                "agent.access",
                settings_policy::PolicyState::Disabled,
            )
            .unwrap();
        seed(&r, "policy", &s.to_text());
        assert_eq!(policy_gate(&r, "agent.access"), PolicyGate::Denied);
        assert!(!agent_access_allowed(&r));
        assert_eq!(policy_gate(&r, "no.such.policy"), PolicyGate::Unconfigured);
    }

    #[test]
    fn family_decision_bedtime_screen_time_category() {
        let r = roots("family");
        assert_eq!(
            family_decision(&r, "Kid", 12, 0, None),
            FamilyDecision::NoProfile
        );
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.screen_time_daily_limit_mins = Some(60);
        kid.bedtime = Some(settings_family::BedtimeWindow::new(20, 7).unwrap());
        kid.blocked_categories = vec!["games".into()];
        s.add_child(kid).unwrap();
        seed(&r, "family", &s.to_text());
        assert_eq!(
            family_decision(&r, "Kid", 21, 0, None),
            FamilyDecision::Bedtime
        );
        assert_eq!(
            family_decision(&r, "Kid", 12, 60, None),
            FamilyDecision::ScreenTimeExhausted
        );
        assert_eq!(
            family_decision(&r, "Kid", 12, 10, Some("games")),
            FamilyDecision::CategoryBlocked("games".into())
        );
        assert_eq!(
            family_decision(&r, "Kid", 12, 10, Some("school")),
            FamilyDecision::Allowed {
                remaining_mins: Some(50)
            }
        );
    }

    #[test]
    fn probes_observe_fixture_trees_and_report_written() {
        let r = roots("probes");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let base = r.state_dir.parent().unwrap().to_path_buf();
        let net = base.join("net");
        let asound = base.join("asound");
        std::fs::create_dir_all(net.join("lo")).unwrap();
        std::fs::create_dir_all(net.join("eth0")).unwrap();
        std::fs::create_dir_all(asound.join("card0")).unwrap();
        let probes = run_probes(
            &r,
            &ProbeRoots {
                net_dir: net,
                asound_dir: asound,
            },
        );
        assert!(probes.iter().all(|p| p.ok), "{probes:?}");
        // Empty fixture: network/audio report problems honestly.
        let empty = base.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        let probes = run_probes(
            &r,
            &ProbeRoots {
                net_dir: empty.clone(),
                asound_dir: empty,
            },
        );
        assert!(probes.iter().any(|p| p.id == "network-interfaces" && !p.ok));
        assert!(probes.iter().any(|p| p.id == "audio-devices" && !p.ok));
        // Sync writes the report beside the state file.
        let report = sync_module(&r, "troubleshooting", &[]).expect("sync");
        assert!(probe_report_file(&r).exists());
        assert!(report.notes.iter().any(|n| n.contains("no fix executed")));
    }

    #[test]
    fn state_only_modules_say_so() {
        let r = roots("stateonly");
        for module in ["remote", "phone_modem", "storage_spaces", "optimize"] {
            let report = sync_module(&r, module, &[]).expect("sync");
            assert!(
                report.notes.iter().any(|n| n.contains("state only")),
                "{module}: {:?}",
                report.notes
            );
            assert!(report.external.is_empty(), "{module}");
        }
        // Speech is no longer state-only: its note names the
        // round-2 host executor leg and the missing engine.
        let report = sync_module(&r, "speech", &[]).expect("sync speech");
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("no recognition engine") && n.contains("round-2 executor")),
            "{:?}",
            report.notes
        );
        assert!(report.external.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_consumer_target_refused_victim_intact() {
        let r = roots("symlink");
        std::fs::create_dir_all(crabby_dir(&r)).unwrap();
        let victim = r.config_home.join("victim.txt");
        std::fs::write(&victim, "keep me").unwrap();
        std::os::unix::fs::symlink(&victim, config_tree_file(&r)).unwrap();
        assert!(sync_module(&r, "config_editor", &[]).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;
    use crate::settings_applet_backends::sync_module;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-appletcons-int-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    fn seed(r: &BackendRoots, module: &str, text: &str) {
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(crate::settings_applet_backends::state_file(r, module), text).unwrap();
    }

    #[test]
    fn corrupt_policy_fails_closed_missing_unconfigured() {
        let r = roots("polcorrupt");
        assert_eq!(policy_gate(&r, "agent.access"), PolicyGate::Unconfigured);
        assert!(agent_access_allowed(&r));
        seed(&r, "policy", "policy.computer.agent.access=banana\n");
        assert_eq!(policy_gate(&r, "agent.access"), PolicyGate::Denied);
        assert!(!agent_access_allowed(&r));
        // Oversize policy file also denies.
        seed(&r, "policy", &"x".repeat(200_000));
        assert_eq!(policy_gate(&r, "agent.access"), PolicyGate::Denied);
        assert!(!agent_access_allowed(&r));
    }

    #[test]
    fn corrupt_family_fails_closed_missing_no_profile() {
        let r = roots("famcorrupt");
        assert_eq!(
            family_decision(&r, "Kid", 12, 0, None),
            FamilyDecision::NoProfile
        );
        seed(
            &r,
            "family",
            "family.child=Kid:under-13:60:20-7:true:true::games\ngarbage\n",
        );
        // Partially corrupt: blocked, never NoProfile.
        assert_eq!(
            family_decision(&r, "Kid", 12, 0, None),
            FamilyDecision::Bedtime
        );
        assert!(matches!(
            family_launch_decision(&r, "Kid", 12, 0, None, "Paint"),
            FamilyLaunchDecision::CorruptState(_)
        ));
        seed(&r, "family", &"x".repeat(300_000));
        assert_eq!(
            family_decision(&r, "Kid", 12, 0, None),
            FamilyDecision::Bedtime
        );
    }

    #[test]
    fn allowed_apps_enforced_on_launch() {
        let r = roots("apps");
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.allowed_apps = vec!["Paint".into()];
        s.add_child(kid).unwrap();
        seed(&r, "family", &s.to_text());
        assert!(matches!(
            family_launch_decision(&r, "Kid", 12, 0, None, "Paint"),
            FamilyLaunchDecision::Allowed { .. }
        ));
        assert_eq!(
            family_launch_decision(&r, "Kid", 12, 0, None, "Browser"),
            FamilyLaunchDecision::AppNotAllowed("Browser".into())
        );
        // Empty list = unrestricted.
        let mut s2 = settings_family::FamilySettings::default();
        s2.add_child(
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Teen).unwrap(),
        )
        .unwrap();
        seed(&r, "family", &s2.to_text());
        assert!(matches!(
            family_launch_decision(&r, "Kid", 12, 0, None, "Browser"),
            FamilyLaunchDecision::Allowed { .. }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn clipboard_seam_removal_refuses_symlinked_parent() {
        let r = roots("clip");
        let victim_dir = r.config_home.join("victim");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::write(victim_dir.join("clipboard-copy.txt"), "keep").unwrap();
        std::fs::create_dir_all(&r.config_home).unwrap();
        std::os::unix::fs::symlink(&victim_dir, crabby_dir(&r)).unwrap();
        // Empty copy buffer -> seam removal attempt must
        // refuse through the symlinked parent, victim intact.
        assert!(sync_module(&r, "charmap", &[]).is_err());
        assert_eq!(
            std::fs::read_to_string(victim_dir.join("clipboard-copy.txt")).unwrap(),
            "keep"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fontconfig_removal_refuses_symlinked_parent() {
        let r = roots("fontlink");
        let victim_dir = r.config_home.join("victim");
        std::fs::create_dir_all(&victim_dir).unwrap();
        std::fs::write(victim_dir.join("50-crabby-hidden.conf"), "keep").unwrap();
        let conf_d = r.config_home.join("fontconfig/conf.d");
        std::fs::create_dir_all(conf_d.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim_dir, &conf_d).unwrap();
        // No hidden fonts -> removal attempt refuses.
        assert!(sync_module(&r, "fonts", &[]).is_err());
        assert_eq!(
            std::fs::read_to_string(victim_dir.join("50-crabby-hidden.conf")).unwrap(),
            "keep"
        );
    }
}

#[cfg(test)]
mod proof15_tests {
    use super::*;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-appletcons-proof15-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    fn seed_synced(roots: &BackendRoots, text: &str) {
        let path = power_plan_file(roots);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn proof15_synced_power_timeout_garbage_not_adopted() {
        // The synced plan file is only ever written with bounded
        // canonical timeouts; absurd, duplicated, or non-canonical
        // values in it must not be adopted by the idle watcher.
        let r = roots("huge");
        seed_synced(
            &r,
            "ac.display_mins=15\nac.sleep_mins=4294967295\nac.hibernate_mins=0\n",
        );
        assert_ne!(
            effective_timeouts_now(&r, true).sleep_mins,
            4294967295,
            "absurd synced sleep timeout adopted"
        );
        let r = roots("duplicate");
        seed_synced(
            &r,
            "ac.display_mins=15\nac.sleep_mins=4294967295\nac.sleep_mins=30\n\
             ac.hibernate_mins=0\n",
        );
        assert_ne!(
            effective_timeouts_now(&r, true).sleep_mins,
            4294967295,
            "duplicated synced sleep timeout adopted"
        );
        let r = roots("noncanonical");
        seed_synced(
            &r,
            "ac.display_mins=11\nac.sleep_mins=+30\nac.hibernate_mins=12\n",
        );
        let got = effective_timeouts_now(&r, true);
        assert_ne!(
            (got.display_mins, got.sleep_mins, got.hibernate_mins),
            (11, 30, 12),
            "non-canonical synced timeouts adopted"
        );
    }
}

#[cfg(test)]
mod path_echo_pin_tests {
    use super::*;
    use std::path::PathBuf;

    fn hostile_path() -> PathBuf {
        PathBuf::from(format!("/tmp/\n\u{1b}{}", "x".repeat(100_000)))
    }

    fn assert_bounded_row(row: &str) {
        assert!(row.len() < 600, "row grew to {} bytes", row.len());
        assert!(row.contains('…'), "missing truncation marker: {row}");
        assert!(!row.contains('\u{1b}'), "raw ESC in row: {row:?}");
        assert!(!row.contains('\n'), "raw LF in row: {row:?}");
    }

    #[test]
    fn probe_detail_bounds_hostile_state_dir() {
        let roots = BackendRoots {
            state_dir: hostile_path(),
            config_home: hostile_path(),
        };
        let probes = run_probes(&roots, &ProbeRoots::default());
        assert_bounded_row(&probes[0].detail);
        let roots = BackendRoots {
            state_dir: PathBuf::from("/tmp"),
            config_home: PathBuf::from("/tmp"),
        };
        let probes = run_probes(&roots, &ProbeRoots::default());
        assert_eq!(probes[0].detail, "\"/tmp\" is a plain directory");
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use settings_config_editor::ConfigValue;

    fn roots(tag: &str) -> BackendRoots {
        let base = std::env::temp_dir().join(format!(
            "crabby-appletcons-hard-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        BackendRoots {
            state_dir: base.join("applets"),
            config_home: base.join("config"),
        }
    }

    fn seed(r: &BackendRoots, module: &str, text: &str) {
        std::fs::create_dir_all(&r.state_dir).unwrap();
        std::fs::write(crate::settings_applet_backends::state_file(r, module), text).unwrap();
    }

    fn report() -> SyncReport {
        SyncReport::default()
    }

    #[test]
    fn credential_config_keys_withheld_benign_exact() {
        for path in [
            "mail.password",
            "shell.api-key",
            "shell.api_key",
            "shell.pass-word",
            "shell.p-a-s-s-w-o-r-d",
            "shell.auth_token",
            "shell.session_id",
            "wifi.psk",
            "shell.key",
            "shell.password_hint",
            "shell.token2",
            "shell.passwords",
        ] {
            assert!(
                credential_config_entry(path, &ConfigValue::Str("hunter2".into())),
                "{path} materialized"
            );
        }
        assert!(credential_config_entry(
            "accounts.pin",
            &ConfigValue::Number(1234)
        ));
        for (path, value) in [
            ("shell.accent", ConfigValue::Str("teal".into())),
            ("ui.password_policy", ConfigValue::Str("strong".into())),
            ("ui.token_count", ConfigValue::Number(3)),
            ("shell.key_layout", ConfigValue::Str("us".into())),
            ("shell.session_name", ConfigValue::Str("work".into())),
            ("shell.cookie_recipe", ConfigValue::Str("oat".into())),
            ("secretary.name", ConfigValue::Str("Ada".into())),
            ("shell.tokenizer", ConfigValue::Str("word".into())),
            ("shell.public_key", ConfigValue::Str("ssh-rsa AAAA".into())),
            ("auth.required", ConfigValue::Bool(true)),
            ("ui.password_hint_visible", ConfigValue::Bool(false)),
        ] {
            assert!(
                !credential_config_entry(path, &value),
                "{path} benign entry withheld"
            );
        }
        // End to end: the secret never reaches the tree file
        // or the read side; the benign value does.
        let r = roots("credconfig");
        let canonical = "config_editor.show_protected=true\n\
             shell.accent=str:teal\nmail.password=str:hunter2\nshell.api-key=str:sk-live\n";
        sync_consumers(&r, "config_editor", canonical, &mut report()).unwrap();
        let text = std::fs::read_to_string(config_tree_file(&r)).unwrap();
        assert!(text.contains("shell.accent"), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains("sk-live"), "{text}");
        assert_eq!(
            load_config_value(&r, "shell.accent"),
            Some(ConfigValue::Str("teal".into()))
        );
        assert_eq!(load_config_value(&r, "mail.password"), None);
        // Withholding is credential-only: garbage beside a
        // credential line still refuses whole, and the
        // previously materialized benign tree stays intact.
        let corrupt = "shell.accent=str:red\nmail.password=str:x\ngarbage line\n";
        assert!(sync_consumers(&r, "config_editor", corrupt, &mut report()).is_err());
        assert_eq!(
            load_config_value(&r, "shell.accent"),
            Some(ConfigValue::Str("teal".into()))
        );
    }

    #[test]
    fn planted_config_tree_partial_or_duplicate_serves_nothing() {
        let r = roots("plantedconfig");
        std::fs::create_dir_all(crabby_dir(&r)).unwrap();
        for planted in [
            // Duplicate in either order.
            "shell.accent=str:teal\nshell.accent=str:red\n",
            "shell.accent=str:red\nshell.accent=str:teal\n",
            // Wrong-typed twin in either order.
            "shell.accent=str:teal\nshell.accent=num:banana\n",
            "shell.accent=num:banana\nshell.accent=str:teal\n",
            // Protected/reserved/credential beside benign.
            "shell.accent=str:teal\nsystem.hostname=str:secret-host\n",
            "shell.accent=str:teal\nconfig_editor.show_protected=bool:false\n",
            "shell.accent=str:teal\nmail.password=str:hunter2\n",
            // Garbage beside benign.
            "shell.accent=str:teal\ngarbage\n",
        ] {
            std::fs::write(config_tree_file(&r), planted).unwrap();
            assert_eq!(
                load_config_value(&r, "shell.accent"),
                None,
                "planted tree served: {planted:?}"
            );
        }
        // Clean benign tree still serves exactly.
        std::fs::write(config_tree_file(&r), "shell.accent=str:teal\n").unwrap();
        assert_eq!(
            load_config_value(&r, "shell.accent"),
            Some(ConfigValue::Str("teal".into()))
        );
    }

    #[test]
    fn corrupt_canonical_refuses_without_overwriting_consumers() {
        let r = roots("corruptcanonical");
        std::fs::create_dir_all(crabby_dir(&r)).unwrap();
        std::fs::write(config_tree_file(&r), "shell.accent=str:teal\n").unwrap();
        let err = sync_consumers(
            &r,
            "config_editor",
            "config_editor.show_protected=true\nshell.accent=str:red\ngarbage\n",
            &mut report(),
        )
        .expect_err("partial config canonical refused");
        assert!(err.contains("partially corrupt"), "{err}");
        assert_eq!(
            std::fs::read_to_string(config_tree_file(&r)).unwrap(),
            "shell.accent=str:teal\n"
        );
        std::fs::write(power_plan_file(&r), "plan.id=balanced\n").unwrap();
        let set = settings_power_plans::PowerPlanSet::default();
        let err = sync_consumers(
            &r,
            "power_plans",
            &format!("{}\ngarbage\n", set.to_text()),
            &mut report(),
        )
        .expect_err("partial power canonical refused");
        assert!(err.contains("partially corrupt"), "{err}");
        assert_eq!(
            std::fs::read_to_string(power_plan_file(&r)).unwrap(),
            "plan.id=balanced\n"
        );
    }

    #[test]
    fn synced_power_strict_and_corrupt_fallback_restrictive() {
        let r = roots("powerstrict");
        // Missing everything: Balanced defaults, exact.
        assert_eq!(
            effective_timeouts_now(&r, true).display_mins,
            settings_power_plans::PowerPlan::default().display_timeout_ac_mins
        );
        std::fs::create_dir_all(crabby_dir(&r)).unwrap();
        for planted in [
            // Unknown key beside valid timeouts.
            "ac.display_mins=7\nac.sleep_mins=0\nac.hibernate_mins=0\nextra=1\n",
            // Respelled key beside valid timeouts.
            "ac.display_mins=7\nac.sleep_mins=0\nac.hibernate_mins=0\nac.sleep_mins\u{200b}=1\n",
            // Relationship violation: sleep before display.
            "ac.display_mins=30\nac.sleep_mins=5\nac.hibernate_mins=0\n",
            // Partial other source.
            "ac.display_mins=7\nac.sleep_mins=0\nac.hibernate_mins=0\ndc.display_mins=2\n",
            // Duplicate in either order.
            "ac.display_mins=7\nac.display_mins=9\nac.sleep_mins=0\nac.hibernate_mins=0\n",
            "ac.display_mins=9\nac.display_mins=7\nac.sleep_mins=0\nac.hibernate_mins=0\n",
        ] {
            std::fs::write(power_plan_file(&r), planted).unwrap();
            let got = effective_timeouts_now(&r, true);
            assert_eq!(
                got,
                timeouts_of(&settings_power_plans::PowerPlan::power_saver(), true),
                "planted synced plan adopted or not restrictive: {planted:?}"
            );
        }
        // Corrupt backend state alone is restrictive too.
        let r2 = roots("powercorrupt");
        seed(&r2, "power_plans", "garbage\n");
        assert_eq!(
            effective_timeouts_now(&r2, false),
            timeouts_of(&settings_power_plans::PowerPlan::power_saver(), false)
        );
        // Benign seeded synced file (no plan.name) exact.
        std::fs::write(
            power_plan_file(&r),
            "plan.id=test\nac.display_mins=7\nac.sleep_mins=0\nac.hibernate_mins=0\n\
             dc.display_mins=2\ndc.sleep_mins=3\ndc.hibernate_mins=0\n",
        )
        .unwrap();
        assert_eq!(effective_timeouts_now(&r, true).display_mins, 7);
        assert_eq!(effective_timeouts_now(&r, false).sleep_mins, 3);
    }

    #[test]
    fn power_plan_label_invisible_and_credential_sanitized() {
        let r = roots("powerlabel");
        let mut set = settings_power_plans::PowerPlanSet::default();
        let mut plan = settings_power_plans::PowerPlan::default();
        plan.id = "desk".into();
        plan.name = "Desk\u{202e}password hunter2".into();
        plan.kind = settings_power_plans::PowerPlanKind::Custom;
        plan.builtin = false;
        set.plans.push(plan);
        set.set_active("desk").unwrap();
        sync_consumers(&r, "power_plans", &set.to_text(), &mut report()).unwrap();
        let text = std::fs::read_to_string(power_plan_file(&r)).unwrap();
        assert!(!text.contains('\u{202e}'), "{text:?}");
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("[redacted]"), "{text}");
    }

    #[test]
    fn explorer_corrupt_restrictive_missing_default() {
        let r = roots("explorercorrupt");
        let missing = explorer_view_defaults(&r, "/home/user");
        assert!(missing.show_nav_pane);
        assert!(missing.search_include_subfolders);
        seed(&r, "explorer_options", "garbage\n");
        let corrupt = explorer_view_defaults(&r, "/home/user");
        assert!(!corrupt.show_hidden_files);
        assert!(corrupt.show_file_extensions);
        assert!(corrupt.hide_protected_system_files);
        assert!(!corrupt.show_nav_pane);
        assert!(!corrupt.search_include_subfolders);
        assert!(!corrupt.search_system_files);
        assert!(!corrupt.remembered);
    }

    #[test]
    fn policy_respelled_id_denies_exact_benign() {
        let r = roots("policyfold");
        let mut s = settings_policy::PolicySettings::default();
        s.set
            .set(
                settings_policy::PolicyScope::Computer,
                "agent.access",
                settings_policy::PolicyState::Enabled(None),
            )
            .unwrap();
        seed(&r, "policy", &s.to_text());
        assert_eq!(policy_gate(&r, "agent.access"), PolicyGate::Allowed(None));
        for respelled in [
            "Agent.Access",
            "agent-access",
            "agent_access",
            "agentaccess",
            "agent.access\u{200b}",
            "ａｇｅｎｔ．ａｃｃｅｓｓ",
            "agent.аccess",
        ] {
            assert_eq!(
                policy_gate(&r, respelled),
                PolicyGate::Denied,
                "{respelled:?} granted or unconfigured"
            );
        }
        assert_eq!(policy_gate(&r, "no.such.policy"), PolicyGate::Unconfigured);
        assert_eq!(
            policy_gate(&r, &"x".repeat(MAX_IDENTITY_BYTES + 1)),
            PolicyGate::Denied
        );
    }

    #[test]
    fn family_invalid_hour_respelled_child_and_bounded_echoes() {
        let r = roots("familyhard");
        let mut s = settings_family::FamilySettings::default();
        let mut kid =
            settings_family::ChildProfile::new("Kid", settings_family::AgeBand::Under13).unwrap();
        kid.bedtime = Some(settings_family::BedtimeWindow::new(20, 7).unwrap());
        kid.blocked_categories = vec!["games".into()];
        kid.allowed_apps = vec!["Paint".into()];
        s.add_child(kid).unwrap();
        seed(&r, "family", &s.to_text());
        // Benign exact decisions.
        assert!(matches!(
            family_launch_decision(&r, "Kid", 12, 0, None, "Paint"),
            FamilyLaunchDecision::Allowed { .. }
        ));
        assert_eq!(
            family_launch_decision(&r, "Kid", 12, 0, Some("games"), "Paint"),
            FamilyLaunchDecision::CategoryBlocked("games".into())
        );
        // Invalid hour blocks instead of bypassing bedtime.
        assert!(matches!(
            family_launch_decision(&r, "Kid", 24, 0, None, "Paint"),
            FamilyLaunchDecision::CorruptState(_)
        ));
        assert_eq!(
            family_decision(&r, "Kid", 255, 0, None),
            FamilyDecision::Bedtime
        );
        // Respelled child identity blocks, never NoProfile.
        for respelled in ["Kid\u{200b}", " Kid ", "Ｋｉｄ", "Kïd", "K-i-d"] {
            assert!(
                matches!(
                    family_launch_decision(&r, respelled, 12, 0, None, "Paint"),
                    FamilyLaunchDecision::CorruptState(_)
                ),
                "{respelled:?} read as no profile"
            );
        }
        assert_eq!(
            family_launch_decision(&r, "Adult", 12, 0, None, "Paint"),
            FamilyLaunchDecision::NoProfile
        );
        // Hostile category/app labels echo bounded/redacted.
        let hostile = format!("games\n\u{1b}password=hunter2{}", "x".repeat(10_000));
        let decision = family_launch_decision(&r, "Kid", 12, 0, Some(&hostile), "Paint");
        let rendered = format!("{decision:?}");
        assert!(rendered.len() < 300, "{rendered}");
        assert!(!rendered.contains("hunter2"), "{rendered}");
        assert!(!rendered.contains('\u{1b}'), "{rendered:?}");
        let decision =
            family_launch_decision(&r, "Kid", 12, 0, None, &"y".repeat(MAX_IDENTITY_BYTES + 1));
        assert!(matches!(decision, FamilyLaunchDecision::AppNotAllowed(_)));
        assert!(format!("{decision:?}").len() < 300);
    }

    #[test]
    fn probes_hostile_names_bounded_and_symlink_refused() {
        let r = roots("probehard");
        std::fs::create_dir_all(&r.state_dir).unwrap();
        let base = r.state_dir.parent().unwrap().to_path_buf();
        let net = base.join("net");
        let asound = base.join("asound");
        std::fs::create_dir_all(&net).unwrap();
        std::fs::create_dir_all(&asound).unwrap();
        // A flood of non-matching audio entries must not hide
        // the card; hostile interface names stay bounded.
        for i in 0..200 {
            std::fs::create_dir_all(asound.join(format!("pcm{i}"))).unwrap();
        }
        std::fs::create_dir_all(asound.join("card0")).unwrap();
        std::fs::create_dir_all(net.join("password=hunter2")).unwrap();
        std::fs::create_dir_all(net.join(format!("eth{}", "x".repeat(200)))).unwrap();
        let probes = run_probes(
            &r,
            &ProbeRoots {
                net_dir: net.clone(),
                asound_dir: asound.clone(),
            },
        );
        let audio = probes.iter().find(|p| p.id == "audio-devices").unwrap();
        assert!(audio.ok, "{audio:?}");
        let network = probes
            .iter()
            .find(|p| p.id == "network-interfaces")
            .unwrap();
        assert!(network.ok, "{network:?}");
        assert!(!network.detail.contains("hunter2"), "{}", network.detail);
        assert!(network.detail.len() < 400, "{}", network.detail);
        assert!(!network.detail.contains('\n'));
        #[cfg(unix)]
        {
            let link = base.join("net-link");
            std::os::unix::fs::symlink(&net, &link).unwrap();
            let probes = run_probes(
                &r,
                &ProbeRoots {
                    net_dir: link,
                    asound_dir: asound,
                },
            );
            let network = probes
                .iter()
                .find(|p| p.id == "network-interfaces")
                .unwrap();
            assert!(!network.ok, "{network:?}");
            assert!(network.detail.contains("not a plain directory"));
        }
    }

    #[test]
    fn dispatch_unknown_respelled_and_backend_owned_refused() {
        let r = roots("dispatch");
        for module in [
            "bogus",
            "Policy",
            "policy\u{200b}",
            "config-editor",
            "advanced",
        ] {
            let err = sync_consumers(&r, module, "", &mut report())
                .expect_err("unknown/backend-owned module refused");
            assert!(err.len() < 300, "{err}");
        }
        let err = sync_consumers(&r, &"x".repeat(100_000), "", &mut report())
            .expect_err("flood module refused");
        assert!(err.len() < 300, "{err}");
        // A known surface module still syncs with an honest note.
        let mut rep = report();
        sync_consumers(&r, "widgets_board", "", &mut rep).unwrap();
        assert!(rep.notes.iter().any(|n| n.contains("no consumer sync")));
        // Oversize canonical refuses before any consumer runs.
        assert!(sync_consumers(
            &r,
            "policy",
            &"x".repeat(MAX_CANONICAL_BYTES + 1),
            &mut report()
        )
        .is_err());
    }

    #[test]
    fn render_redaction_benign_exact_and_debug_bounded() {
        for benign in [
            "password policy",
            "token count",
            "secret recipe",
            "session name",
            "key layout",
            "cookie recipe",
            "secretary Ada",
            "tokenizer settings",
            "High performance",
            "games",
        ] {
            assert_eq!(bounded_render(benign, 64), benign);
        }
        for hostile in [
            "password=hunter2",
            "password hunter2",
            "pass\u{200b}word=hunter2",
            "ｐａｓｓｗｏｒｄ=hunter2",
            "auth code 123456",
            "Bearer abc.def.ghi",
            "api-key: sk-live",
        ] {
            let rendered = bounded_render(hostile, 64);
            assert!(!rendered.contains("hunter2"), "{rendered}");
            assert!(!rendered.contains("123456"), "{rendered}");
            assert!(!rendered.contains("sk-live"), "{rendered}");
            assert!(rendered.contains("[redacted]"), "{rendered}");
        }
        // Forged enum payloads render bounded in Debug.
        let forged = PolicyGate::Allowed(Some(format!("password=hunter2{}", "x".repeat(10_000))));
        let rendered = format!("{forged:?}");
        assert!(
            rendered.len() < 300 && !rendered.contains("hunter2"),
            "{rendered}"
        );
        assert_eq!(
            format!("{:?}", PolicyGate::Allowed(Some("stable".into()))),
            "Allowed(Some(\"stable\"))"
        );
        assert_eq!(
            format!("{:?}", FamilyDecision::CategoryBlocked("games".into())),
            "CategoryBlocked(\"games\")"
        );
    }
}
