//! OS installed-apps enumeration for the search overlay and the
//! agent facade: Linux `.desktop` entries (XDG), macOS `.app`
//! bundles (`Contents/Info.plist`), and Windows Start Menu
//! shortcuts (`.lnk` / `.url`, name-only).
//!
//! Honesty + safety contract:
//! - Enumeration is **read-only and never executes anything**;
//!   launching is the overlay host's job (gio launch / program).
//!   The `Exec=` line of a desktop entry is reduced to the bare
//!   program name for display; arguments (which can carry
//!   tokens/paths) are dropped at parse time and never stored.
//!   Launching still needs Crabby Shell integration, so items
//!   execute as `wired: false` like the suite catalog.
//! - Bounded work: caps on apps returned, directories visited,
//!   recursion depth, and bytes read per entry file. Truncation
//!   is reported in the provider note, never silent.
//! - `NoDisplay` / `Hidden` / non-`Application` desktop entries
//!   and `LSUIElement` background bundles are excluded, as are
//!   entries whose `OnlyShowIn`/`NotShowIn` exclude the current
//!   desktop environment (when known).
//! - Display strings are sanitized (control characters removed,
//!   length-capped) so a hostile entry file cannot inject
//!   terminal escapes or layout-breaking text into the overlay
//!   or an agent result.
//! - Directory symlinks below a scan root are not descended
//!   (a planted link cannot widen the scan); the scan roots
//!   themselves are host-chosen.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::model::{Category, ItemAction, Preview, Provider, SearchItem, SourceStatus};

/// Hard caps for one enumeration. Generous for real desktops
/// (a few hundred entries), finite against hostile trees.
pub const MAX_INSTALLED_APPS: usize = 2_000;
pub const MAX_APP_DIRS_VISITED: usize = 512;
pub const MAX_APP_SCAN_DEPTH: usize = 4;
pub const MAX_ENTRY_FILE_BYTES: u64 = 256 * 1024;

#[derive(Clone, Debug, PartialEq)]
pub struct InstalledApp {
    /// Stable local id (desktop-file stem, bundle id, or
    /// slugified shortcut name); provider items prefix it.
    pub id: String,
    pub name: String,
    pub generic_name: String,
    pub comment: String,
    pub keywords: Vec<String>,
    pub categories: Vec<String>,
    /// Bare program name from `Exec=` (no arguments), when known.
    pub program: Option<String>,
    /// Where the entry was found (`.desktop` path, `.app`
    /// bundle, or shortcut path). Display/audit only.
    pub source_path: PathBuf,
    /// `linux-desktop` / `macos-bundle` / `windows-shortcut`.
    pub source_kind: &'static str,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct InstalledAppsReport {
    pub apps: Vec<InstalledApp>,
    /// Scan roots that existed and were read.
    pub roots_read: usize,
    /// Entries seen but excluded (hidden, wrong type, dupes,
    /// unparseable, oversized).
    pub skipped: usize,
    /// True when a cap stopped the scan early.
    pub truncated: bool,
}

/// Strip control characters and cap length (chars, not bytes,
/// so multi-byte names are not cut mid-codepoint).
fn sanitize(text: &str, max_chars: usize) -> String {
    // Control chars plus invisible/format spoofing chars (bidi
    // overrides/isolates, zero-width, BOM, soft hyphen, tag and
    // interlinear annotation chars): a hostile entry name must
    // not render as a different app than it is.
    let cleaned: String = text
        .chars()
        .filter(|c| !c.is_control() && !crate::model::is_format_char(*c))
        .take(max_chars.saturating_add(1024))
        .collect::<String>()
        .trim()
        .to_string();
    cleaned.chars().take(max_chars).collect()
}

/// Env-supplied base directories must be absolute: a relative
/// HOME/XDG/APPDATA value would scan (and offer to launch from)
/// a cwd-planted `applications/` tree. XDG spec: relative
/// values are invalid and ignored.
fn absolute_env_path(v: Option<std::ffi::OsString>) -> Option<PathBuf> {
    v.map(PathBuf::from).filter(|p| p.is_absolute())
}

fn xdg_data_app_dirs(value: &str) -> Vec<PathBuf> {
    // Bounded (chief1541): XDG_DATA_DIRS is environment, and
    // a hostile value naming millions of roots otherwise
    // materialises a PathBuf per root before the scan caps
    // (512 dirs visited) ever apply. Real values name a
    // handful of roots; 64 is generous, and an over-long
    // segment is not a usable root.
    value
        .split(':')
        // Absolute check on the segment before allocating a
        // PathBuf per relative/over-long root (Remy #2433
        // note); the is_absolute filter stays as the exact
        // platform check.
        .filter(|seg| seg.len() <= 4096 && seg.starts_with('/'))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .take(64)
        .map(|b| b.join("applications"))
        .collect()
}

/// Desktop-entry string escapes (`\s \n \t \r \\`); an unknown
/// escape keeps its backslash rather than inventing a character.
fn desktop_unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('s') => out.push(' '),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some('\\') => out.push('\\'),
                Some(';') => out.push(';'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Show-in/exclusion lists: truncation here is a bypass
/// (the current desktop past the cap would be dropped and
/// the entry shown), so these scan far more entries/chars.
/// Still bounded against a hostile file.
fn split_list_all(value: &str) -> Vec<String> {
    // No cap that can drop the current desktop: stream all
    // entries (value itself is bounded by the file read cap
    // upstream), so NotShowIn past any count still applies.
    value
        .split(';')
        .map(|v| sanitize(&desktop_unescape(v), 64))
        .filter(|v| !v.is_empty())
        .collect()
}

fn split_list(value: &str) -> Vec<String> {
    // Split on unescaped ';' only: `one\;two` is one keyword.
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut chars = value.chars().take(8192);
    while let Some(c) = chars.next() {
        if parts.len() >= 64 {
            break;
        }
        match c {
            '\\' => {
                cur.push(c);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            ';' => parts.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    parts.push(cur);
    parts
        .iter()
        .map(|v| sanitize(&desktop_unescape(v), 64))
        .filter(|v| !v.is_empty())
        .take(32)
        .collect()
}

/// Reduce an `Exec=` value to the bare program name. Field
/// codes (`%f`, `%U`, ...) and every argument are dropped; a
/// quoted program path keeps only its file name. `env VAR=...`
/// wrappers are unwrapped one level. Returns `None` for an
/// empty or control-character-bearing program token.
pub fn exec_program_name(exec: &str) -> Option<String> {
    let mut tokens = shell_tokens(exec);
    let mut program = tokens.next()?;
    let is_env = program
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|b| b == "env");
    if is_env {
        // Skip env's own options and VAR=value assignments to
        // reach the real program; bare `env` runs nothing here.
        let mut found = None;
        let mut options_done = false;
        while let Some(tok) = tokens.next() {
            if !options_done {
                match tok.as_str() {
                    "-i" | "--ignore-environment" | "-0" | "--null" | "-" => continue,
                    "-u" | "--unset" | "-C" | "--chdir" => {
                        tokens.next()?; // option argument must exist
                        continue;
                    }
                    "--" => {
                        options_done = true;
                        continue;
                    }
                    _ if tok.starts_with("--unset=") || tok.starts_with("--chdir=") => {
                        // Empty option value is malformed env usage,
                        // not a wrapper to skip past.
                        if tok.ends_with('=') {
                            return None;
                        }
                        continue;
                    }
                    // Attached short options: -uNAME, -C/path,
                    // and combined flags ending in u/C with
                    // the argument attached or next.
                    _ if tok.starts_with('-') && tok.len() > 1 && !tok.starts_with("--") => {
                        let flags = &tok[1..];
                        if flags.chars().all(|c| matches!(c, 'i' | '0' | 'v')) {
                            continue;
                        }
                        if let Some(pos) = flags.find(['u', 'C']) {
                            if flags[..pos].chars().all(|c| matches!(c, 'i' | '0' | 'v')) {
                                if pos + 1 == flags.len() {
                                    tokens.next()?;
                                }
                                continue;
                            }
                        }
                        return None;
                    }
                    _ if tok.starts_with("--") => return None,
                    _ => {}
                }
            }
            if !options_done && tok.contains('=') && !tok.starts_with('/') && !tok.starts_with('-')
            {
                // Assignment name must be a valid env identifier;
                // `1FOO=bar` makes env fail, it is not a wrapper.
                let name = tok.split('=').next().unwrap_or("");
                if name.is_empty()
                    || !name
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                    || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    return None;
                }
                continue;
            }
            found = Some(tok);
            break;
        }
        program = found?;
    }
    if program
        .chars()
        .any(|c| c.is_control() || crate::model::is_format_char(c))
        || program.starts_with('%')
        || (program.contains('=') && !program.starts_with('/'))
    {
        return None;
    }
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&program)
        .trim();
    let cleaned = sanitize(base, 128);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Minimal shell-ish tokenizer for `Exec=` lines: whitespace
/// splits, double quotes group, backslash escapes the next
/// character inside and outside quotes. Good enough to find
/// the program token; this is display parsing, never execution.
fn shell_tokens(text: &str) -> impl Iterator<Item = String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut started = false;
    let mut quoted = false;
    let mut chars = text.chars().take(8192);
    while let Some(c) = chars.next() {
        if out.len() >= 64 {
            break;
        }
        match c {
            '\\' => {
                started = true;
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            '"' => {
                started = true;
                quoted = !quoted;
            }
            c if c.is_whitespace() && !quoted => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            c => {
                started = true;
                cur.push(c);
            }
        }
    }
    if started {
        out.push(cur);
    }
    out.into_iter()
}

/// `Name[locale]` with a well-formed locale: `lang[_COUNTRY]
/// [.ENCODING][@MODIFIER]`, ASCII alphanumerics/`-`/`_` parts,
/// no empty part. Malformed localized keys mint no name.
fn valid_localized_name_key(key: &str) -> bool {
    let Some(locale) = key.strip_prefix("Name[").and_then(|k| k.strip_suffix(']')) else {
        return false;
    };
    if locale.is_empty() || locale.len() > 64 {
        return false;
    }
    let (main, modifier) = match locale.split_once('@') {
        Some((m, v)) => (m, Some(v)),
        None => (locale, None),
    };
    let (main, encoding) = match main.split_once('.') {
        Some((m, v)) => (m, Some(v)),
        None => (main, None),
    };
    let part_ok = |v: &str| {
        !v.is_empty()
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    // Encoding/modifier are single tokens (no further separators).
    let token_ok = |v: Option<&str>| v.is_none_or(|v| part_ok(v) && !v.contains(['.', '@']));
    part_ok(main)
        && main.split('_').all(|seg| !seg.is_empty())
        && token_ok(encoding)
        && token_ok(modifier)
}

/// Parse one `.desktop` file's text. `desktop_env` is the
/// colon-separated `XDG_CURRENT_DESKTOP` value when known;
/// `OnlyShowIn`/`NotShowIn` are honored only then (unknown
/// environment = show, matching menu editors' fallback).
pub fn parse_desktop_entry(
    text: &str,
    source_path: &Path,
    desktop_env: Option<&str>,
) -> Option<InstalledApp> {
    // The file-read cap is enforced here too (chief1541),
    // not only by callers: the line scan, the seen-key set
    // (unbounded distinct Name[locale] keys), the Exec clone
    // and the show-in lists all scale with the text, so an
    // over-cap text is refused whole rather than parsed
    // truncated into an identity the file did not state.
    if text.len() as u64 > MAX_ENTRY_FILE_BYTES {
        return None;
    }
    let mut in_entry = false;
    let mut name: Option<String> = None;
    let mut localized_name: Option<String> = None;
    let mut generic_name = String::new();
    let mut comment = String::new();
    let mut exec: Option<String> = None;
    let mut keywords = Vec::new();
    let mut categories = Vec::new();
    let mut type_ok = false;
    let mut hidden = false;
    // Presence matters: present-but-empty OnlyShowIn matches no
    // desktop and must not degrade into unrestricted.
    let mut only_show_in: Option<Vec<String>> = None;
    let mut not_show_in: Vec<String> = Vec::new();
    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut seen_entry_group = false;

    for raw_line in text.lines() {
        // Desktop-entry whitespace is space/tab; NBSP and other
        // Unicode padding are not repaired into a group/key.
        let line = raw_line.trim_matches([' ', '\t']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
            if in_entry {
                // A second group must not merge one identity's
                // Name with another group's Exec/hidden state.
                if seen_entry_group {
                    return None;
                }
                seen_entry_group = true;
            }
            continue;
        }
        if !in_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (
            key.trim_matches([' ', '\t']),
            value.trim_matches([' ', '\t']),
        );
        // A format/control-bearing key is ambiguity (another
        // parser stripping it would see a known duplicate).
        if key
            .chars()
            .any(|c| c.is_control() || crate::model::is_format_char(c))
        {
            return None;
        }
        // First occurrence wins for scalar/list keys: a duplicated
        // later key must not resurrect a Link entry, swap the
        // displayed name/program, or widen OnlyShowIn. (Hidden/
        // NoDisplay stay any-true: hiding is the safe direction.)
        let known = matches!(
            key,
            "Type"
                | "Name"
                | "GenericName"
                | "Comment"
                | "Exec"
                | "Keywords"
                | "Categories"
                | "OnlyShowIn"
                | "NotShowIn"
        ) || valid_localized_name_key(key);
        if known && !seen_keys.insert(key.to_string()) {
            continue;
        }
        match key {
            "NoDisplay" | "Hidden" => match value {
                // Exact desktop-entry booleans only; malformed or
                // case-variant spellings poison the entry rather
                // than guessing shown/hidden. Any exact true hides.
                "true" => hidden = true,
                "false" => {}
                _ => return None,
            },
            "Type" => type_ok = value == "Application",
            "Name" => name = Some(sanitize(&desktop_unescape(value), 128)),
            "GenericName" => generic_name = sanitize(&desktop_unescape(value), 128),
            "Comment" => comment = sanitize(&desktop_unescape(value), 256),
            "Exec" => exec = Some(value.to_string()),
            "Keywords" => keywords = split_list(value),
            "Categories" => categories = split_list(value),
            "OnlyShowIn" => only_show_in = Some(split_list_all(value)),
            "NotShowIn" => not_show_in = split_list_all(value),
            _ => {
                if valid_localized_name_key(key) && localized_name.is_none() {
                    localized_name = Some(sanitize(&desktop_unescape(value), 128));
                }
            }
        }
    }

    if !type_ok || hidden {
        return None;
    }
    if only_show_in.as_ref().is_some_and(|l| l.is_empty()) {
        return None;
    }
    if let Some(env) = desktop_env {
        // OnlyShowIn/NotShowIn are uncapped (a match past
        // any count must still apply, in either list or in
        // the environment list), so neither side is capped
        // or truncated. The show-in lists are bounded by
        // the entry-text cap above, so they are the side
        // that gets hashed; the caller-supplied environment
        // is streamed segment by segment with no collection
        // (chief1541: collecting it let a hostile env value
        // grow a HashSet without bound, and the nested scan
        // before that was list x envs).
        let only_set: HashSet<&str> = only_show_in
            .as_ref()
            .map(|l| l.iter().map(String::as_str).collect())
            .unwrap_or_default();
        let not_set: HashSet<&str> = not_show_in.iter().map(String::as_str).collect();
        let mut only_hit = false;
        for segment in env.split(':').filter(|e| !e.is_empty()) {
            if not_set.contains(segment) {
                return None;
            }
            if only_set.contains(segment) {
                only_hit = true;
            }
        }
        if only_show_in.is_some() && !only_hit {
            return None;
        }
    }
    let name = name.or(localized_name).filter(|n| !n.is_empty())?;
    let stem = source_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| name.clone());
    Some(InstalledApp {
        id: sanitize(&stem, 128),
        name,
        generic_name,
        comment,
        keywords,
        categories,
        program: exec.as_deref().and_then(exec_program_name),
        source_path: source_path.to_path_buf(),
        source_kind: "linux-desktop",
    })
}

/// Extract a `<key>K</key><string>V</string>` pair from an XML
/// plist, with basic entity decoding. Deliberately tiny: this
/// reads display names, it is not a plist parser, and binary
/// plists simply yield `None` (caller falls back to the
/// bundle directory name).
fn plist_string(text: &str, key: &str) -> Option<String> {
    let needle = format!("<key>{key}</key>");
    // Duplicate identity key poisons the field: first-wins must
    // not mint a name/id a second element contradicts.
    if text.matches(&needle).count() != 1 {
        return None;
    }
    let after = &text[text.find(&needle)? + needle.len()..];
    // The value element must directly follow the key: searching
    // for the next <string> anywhere would steal a later key's
    // value when this key's value is <true/>/<dict>/etc.
    let after = after.trim_start_matches([' ', '\t', '\n', '\r']);
    let raw = after.strip_prefix("<string>")?;
    let end = raw.find("</string>")?;
    let raw = &raw[..end];
    let decoded = decode_xml_entities(raw);
    let clean = sanitize(&decoded, 256);
    (!clean.is_empty()).then_some(clean)
}

/// Decode the five XML entities plus numeric character
/// references (`&#66;` / `&#x43;`), single pass so `&amp;lt;`
/// stays the literal text `&lt;`. Unknown entities stay literal.
fn decode_xml_entities(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        // Only a ';' within 12 bytes can close an entity, so
        // search just that window: scanning the whole tail
        // for every '&' made a semicolon-free run of '&' in
        // one in-cap plist string quadratic in its length.
        let window = &tail.as_bytes()[..tail.len().min(13)];
        let Some(semi) = window.iter().position(|b| *b == b';') else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let ent = &tail[1..semi];
        let decoded = match ent {
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "amp" => Some('&'),
            // XML numeric references are lowercase `&#x` only.
            _ => ent
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse::<u32>().ok()))
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &tail[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Is `key` (LSUIElement / LSBackgroundOnly) set truthily,
/// or present in a form we cannot prove false? Fail
/// closed: a hidden bundle must never be resurrected by a
/// parse failure. XML values that are clearly false
/// (`<false/>`, `<string>NO</string>`, `<integer>0</integer>`)
/// are honoured; truthy spellings macOS accepts
/// (`<true/>`, `YES`/`true`/`1` strings, nonzero integers),
/// malformed values, duplicate true-after-false, and any
/// textual occurrence in a non-XML (binary) plist — where
/// the value lives in the object table and cannot be read
/// from the key's neighbourhood — all count as hidden.
fn plist_hidden(text: &str, key: &str) -> bool {
    let xml = text.contains("<plist") || text.contains("<dict") || text.contains("<?xml");
    if !xml {
        // Binary plist (or garbage): the key string is
        // stored in the clear, its boolean is not. Presence
        // is enough to fail closed.
        return text.contains(key);
    }
    let needle = format!("<key>{key}</key>");
    let mut rest = text;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        let after = after.trim_start_matches([' ', '\t', '\n', '\r']);
        let clearly_false = if after.starts_with("<false/>") || after.starts_with("<false />") {
            true
        } else if let Some(raw) = after.strip_prefix("<string>") {
            match raw.find("</string>") {
                Some(end) => {
                    let v = decode_xml_entities(&raw[..end]);
                    let v = v.trim().to_ascii_lowercase();
                    if matches!(v.as_str(), "yes" | "true" | "1") {
                        return true;
                    }
                    matches!(v.as_str(), "no" | "false" | "0" | "")
                }
                None => false,
            }
        } else if let Some(raw) = after.strip_prefix("<integer>") {
            match raw.find("</integer>") {
                Some(end) => match raw[..end].trim().parse::<i64>() {
                    Ok(0) => true,
                    Ok(_) => return true,
                    Err(_) => false,
                },
                None => false,
            }
        } else {
            // <true/>, <true />, or anything unrecognised:
            // not provably false.
            false
        };
        if !clearly_false {
            return true;
        }
        rest = &rest[pos + needle.len()..];
    }
    false
}

/// Parse a macOS bundle's `Info.plist` text into an app row.
/// `bundle_path` supplies the fallback name/id.
pub fn parse_info_plist(text: &str, bundle_path: &Path) -> Option<InstalledApp> {
    // Same in-parser cap as parse_desktop_entry (chief1541):
    // plist_string/plist_hidden scan and decode per key, so
    // over-cap text is refused before any of that work.
    if text.len() as u64 > MAX_ENTRY_FILE_BYTES {
        return None;
    }
    if plist_hidden(text, "LSUIElement") || plist_hidden(text, "LSBackgroundOnly") {
        return None;
    }
    let stem = bundle_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = plist_string(text, "CFBundleDisplayName")
        .or_else(|| plist_string(text, "CFBundleName"))
        .unwrap_or_else(|| sanitize(&stem, 128));
    if name.is_empty() {
        return None;
    }
    let bundle_id = plist_string(text, "CFBundleIdentifier");
    Some(InstalledApp {
        id: bundle_id.unwrap_or_else(|| sanitize(&stem, 128)),
        name,
        generic_name: String::new(),
        comment: String::new(),
        keywords: Vec::new(),
        categories: plist_string(text, "LSApplicationCategoryType")
            .map(|c| vec![c])
            .unwrap_or_default(),
        program: plist_string(text, "CFBundleExecutable")
            .filter(|p| !p.contains(['/', '\\']) && !p.starts_with(['-', '.'])),
        source_path: bundle_path.to_path_buf(),
        source_kind: "macos-bundle",
    })
}

/// Outcome of reading an entry file, distinguishing a
/// genuinely missing file (a bundle without Info.plist may
/// fall back to its directory name) from a present but
/// unreadable/oversized/non-regular one (fail closed: it
/// may be a hidden bundle we cannot prove visible).
enum EntryRead {
    Missing,
    Present(String),
    Unreadable,
}

fn read_capped_file(file: std::fs::File) -> EntryRead {
    let Ok(meta) = file.metadata() else {
        return EntryRead::Unreadable;
    };
    if !meta.is_file() || meta.len() > MAX_ENTRY_FILE_BYTES {
        return EntryRead::Unreadable;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    // Read one byte past the cap: a file that grew after
    // the metadata check must be refused, not parsed
    // truncated as if it were the whole entry.
    if file
        .take(MAX_ENTRY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_ENTRY_FILE_BYTES
    {
        return EntryRead::Unreadable;
    }
    EntryRead::Present(String::from_utf8_lossy(&buf).into_owned())
}

fn read_capped_state(path: &Path) -> EntryRead {
    // Non-blocking regular-file open: a FIFO swapped in
    // between any metadata check and this open must not
    // hang the app scan.
    match crate::store_paths::open_regular_file(path) {
        Ok(file) => read_capped_file(file),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => EntryRead::Missing,
        Err(_) => EntryRead::Unreadable,
    }
}

fn read_capped(path: &Path) -> Option<String> {
    match read_capped_state(path) {
        EntryRead::Present(text) => Some(text),
        _ => None,
    }
}

/// Resolve a `.app` bundle to an app row, or `None` when
/// it is hidden/unparseable. The name-only fallback is
/// used *only* when `Contents/Info.plist` is genuinely
/// missing: a present plist that is unreadable, oversized,
/// a non-regular file, behind a symlinked `Contents`, or
/// parses to a hidden bundle (`LSUIElement` /
/// `LSBackgroundOnly`, including binary plists where the
/// key is only textually detectable) never resurrects as
/// a visible app. Directory traversal is pinned
/// (`VerifiedDir`): a subdirectory or `Contents` swapped
/// for a symlink after listing is refused, not followed.
/// A bundle that is itself a symlink is host/user-chosen
/// and is resolved once, then pinned like a scan root.
fn bundle_app(
    parent: &crate::store_paths::VerifiedDir,
    name: &std::ffi::OsStr,
    display: &Path,
    meta: &std::fs::Metadata,
) -> Option<InstalledApp> {
    use crate::store_paths::{fs_identity, VerifiedDir};
    let bundle = if meta.file_type().is_symlink() {
        VerifiedDir::open_root(&parent.path().join(name)).ok()?
    } else if meta.is_dir() {
        VerifiedDir::open(&parent.path().join(name), fs_identity(meta)).ok()?
    } else {
        return None;
    };
    let fallback = |display: &Path| {
        let stem = display
            .file_stem()
            .map(|s| sanitize(&s.to_string_lossy(), 128))
            .unwrap_or_default();
        (!stem.is_empty()).then(|| InstalledApp {
            id: stem.clone(),
            name: stem,
            generic_name: String::new(),
            comment: String::new(),
            keywords: Vec::new(),
            categories: Vec::new(),
            program: None,
            source_path: display.to_path_buf(),
            source_kind: "macos-bundle",
        })
    };
    let contents_meta = match bundle.child_metadata(std::ffi::OsStr::new("Contents")) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return fallback(display),
        Err(_) => return None,
    };
    if contents_meta.file_type().is_symlink() || !contents_meta.is_dir() {
        return None;
    }
    let contents =
        VerifiedDir::open(&bundle.path().join("Contents"), fs_identity(&contents_meta)).ok()?;
    let plist_meta = match contents.child_metadata(std::ffi::OsStr::new("Info.plist")) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return fallback(display),
        Err(_) => return None,
    };
    let read = if plist_meta.file_type().is_symlink() {
        // A symlinked Info.plist is followed (bounded,
        // regular-file only) but its text still has to
        // prove the bundle visible below.
        read_capped_state(&contents.path().join("Info.plist"))
    } else if plist_meta.is_file() {
        match contents
            .child_open_regular(std::ffi::OsStr::new("Info.plist"), fs_identity(&plist_meta))
        {
            Ok(file) => read_capped_file(file),
            Err(_) => EntryRead::Unreadable,
        }
    } else {
        EntryRead::Unreadable
    };
    match read {
        EntryRead::Present(text) => parse_info_plist(&text, display),
        EntryRead::Missing => fallback(display),
        EntryRead::Unreadable => None,
    }
}

struct Scanner {
    report: InstalledAppsReport,
    seen_ids: HashSet<String>,
    dirs_visited: usize,
    entries_seen: usize,
    desktop_env: Option<String>,
}

impl Scanner {
    fn push(&mut self, app: Option<InstalledApp>) {
        match app {
            Some(app) => {
                // First root wins (XDG precedence: user entries
                // shadow system ones with the same id).
                let key = format!("{}:{}", app.source_kind, app.id.to_lowercase());
                if self.report.apps.len() >= MAX_INSTALLED_APPS {
                    self.report.truncated = true;
                } else if self.seen_ids.insert(key) {
                    self.report.apps.push(app);
                } else {
                    self.report.skipped += 1;
                }
            }
            None => self.report.skipped += 1,
        }
    }

    /// Returns true when the directory itself was read.
    /// `dir` is the pinned directory (opened `O_NOFOLLOW`
    /// and identity-verified by the caller); `display` is
    /// the path shown to the user, which may spell the
    /// same tree through a host-chosen root symlink.
    /// Children are `lstat`ed through the pinned parent
    /// and subdirectories are opened without following
    /// symlinks, so a directory swapped for a symlink
    /// after listing cannot widen the scan.
    fn scan_dir(
        &mut self,
        display: &Path,
        dir: &crate::store_paths::VerifiedDir,
        depth: usize,
    ) -> bool {
        if depth > MAX_APP_SCAN_DEPTH || self.report.apps.len() >= MAX_INSTALLED_APPS {
            // Depth cut is truncation too: a deeper app is
            // missing, the scan is not clean/complete.
            self.report.truncated = true;
            return false;
        }
        if self.dirs_visited >= MAX_APP_DIRS_VISITED {
            self.report.truncated = true;
            return false;
        }
        self.dirs_visited += 1;
        // Bound entries collected per directory: one hostile
        // directory with millions of names must not allocate
        // unboundedly before the app/dir caps ever engage.
        const MAX_DIR_ENTRIES: usize = 8192;
        let listing = match dir.entries(MAX_DIR_ENTRIES) {
            Ok(l) => l,
            Err(_) => {
                // Unreadable is incomplete, never a clean
                // empty scan.
                self.report.truncated = true;
                return false;
            }
        };
        if listing.overflow || listing.had_error {
            self.report.truncated = true;
        }
        let mut names: Vec<std::ffi::OsString> =
            listing.entries.into_iter().map(|(n, _)| n).collect();
        names.sort();
        for name_os in names {
            // Aggregate work cap, not just per-dir: hidden/
            // broken entries must not multiply the scan.
            self.entries_seen += 1;
            if self.entries_seen > 65_536 {
                self.report.truncated = true;
                return true;
            }
            if self.report.apps.len() >= MAX_INSTALLED_APPS {
                self.report.truncated = true;
                return true;
            }
            let name = name_os.to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let lower = name.to_lowercase();
            let path = display.join(&name_os);
            let Ok(meta) = dir.child_metadata(&name_os) else {
                // Vanished or swapped between listing and
                // lstat: incomplete, say so.
                self.report.truncated = true;
                continue;
            };
            if lower.ends_with(".app") && (meta.is_dir() || meta.file_type().is_symlink()) {
                let app = bundle_app(dir, &name_os, &path, &meta);
                self.push(app);
            } else if meta.is_dir() {
                // Never descend a symlinked directory below
                // the root: `child_metadata` lstats, so a
                // symlink reaches here only if it is a real
                // directory, and the open re-verifies
                // identity without following links.
                match crate::store_paths::VerifiedDir::open(
                    &dir.path().join(&name_os),
                    crate::store_paths::fs_identity(&meta),
                ) {
                    Ok(child) => {
                        self.scan_dir(&path, &child, depth + 1);
                    }
                    Err(_) => self.report.truncated = true,
                }
            } else if lower.ends_with(".desktop") {
                let text = if meta.is_file() {
                    // Open through the pinned parent without
                    // following a swapped-in symlink.
                    dir.child_open_regular(&name_os, crate::store_paths::fs_identity(&meta))
                        .ok()
                        .and_then(|f| match read_capped_file(f) {
                            EntryRead::Present(t) => Some(t),
                            _ => None,
                        })
                } else if meta.file_type().is_symlink() {
                    // A symlinked desktop entry (common under
                    // Nix-style profiles) is followed,
                    // bounded and regular-file only.
                    read_capped(&dir.path().join(&name_os))
                } else {
                    None
                };
                let app = text.and_then(|text| {
                    parse_desktop_entry(&text, &path, self.desktop_env.as_deref())
                });
                self.push(app);
            } else if lower.ends_with(".lnk") || lower.ends_with(".url") {
                // Name-only: shortcut targets/URLs are not read
                // (a .url can carry a token-bearing address).
                let stem = path
                    .file_stem()
                    .map(|s| sanitize(&s.to_string_lossy(), 128))
                    .unwrap_or_default();
                let folder = path
                    .parent()
                    .and_then(|p| p.file_name())
                    .map(|s| sanitize(&s.to_string_lossy(), 64))
                    .unwrap_or_default();
                let app = (!stem.is_empty()).then(|| InstalledApp {
                    id: stem.to_lowercase().replace(' ', "-"),
                    name: stem,
                    generic_name: String::new(),
                    comment: String::new(),
                    keywords: Vec::new(),
                    categories: if folder.is_empty() || folder == "Programs" {
                        Vec::new()
                    } else {
                        vec![folder]
                    },
                    program: None,
                    source_path: path.clone(),
                    source_kind: "windows-shortcut",
                });
                self.push(app);
            }
        }
        true
    }
}

/// Enumerate installed apps under `dirs` (in precedence order;
/// earlier roots shadow later ones on duplicate ids).
pub fn scan_installed_apps(dirs: &[PathBuf]) -> InstalledAppsReport {
    scan_installed_apps_with_env(dirs, std::env::var("XDG_CURRENT_DESKTOP").ok().as_deref())
}

pub fn scan_installed_apps_with_env(
    dirs: &[PathBuf],
    desktop_env: Option<&str>,
) -> InstalledAppsReport {
    let mut scanner = Scanner {
        report: InstalledAppsReport::default(),
        seen_ids: HashSet::new(),
        dirs_visited: 0,
        entries_seen: 0,
        desktop_env: desktop_env
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(str::to_string),
    };
    for dir in dirs {
        // Roots are host-chosen and may be symlinks; pin
        // the resolved directory before walking it.
        if dir.is_dir() {
            match crate::store_paths::VerifiedDir::open_root(dir) {
                Ok(pinned) => {
                    if scanner.scan_dir(dir, &pinned, 0) {
                        scanner.report.roots_read += 1;
                    }
                }
                Err(_) => scanner.report.truncated = true,
            }
        }
    }
    // Cached key (chief0941): fold each of up to
    // MAX_INSTALLED_APPS names once, not per comparison.
    scanner
        .report
        .apps
        .sort_by_cached_key(|a| a.name.to_lowercase());
    scanner.report
}

/// Platform default application directories, in precedence
/// order. Pure path computation; existence is checked by the
/// scan, so listing a directory the OS does not have is fine.
pub fn default_app_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = absolute_env_path(std::env::var_os("HOME"))
        .or_else(|| absolute_env_path(std::env::var_os("USERPROFILE")));
    if cfg!(target_os = "macos") {
        if let Some(home) = &home {
            dirs.push(home.join("Applications"));
        }
        dirs.push(PathBuf::from("/Applications"));
        dirs.push(PathBuf::from("/System/Applications"));
        dirs.push(PathBuf::from("/System/Applications/Utilities"));
    } else if cfg!(windows) {
        if let Some(appdata) = absolute_env_path(std::env::var_os("APPDATA")) {
            dirs.push(appdata.join("Microsoft\\Windows\\Start Menu\\Programs"));
        }
        if let Some(program_data) = absolute_env_path(std::env::var_os("ProgramData")) {
            dirs.push(program_data.join("Microsoft\\Windows\\Start Menu\\Programs"));
        }
    } else {
        // XDG: user data dir first, then XDG_DATA_DIRS, with
        // the usual fallbacks when the variables are unset.
        let data_home = absolute_env_path(std::env::var_os("XDG_DATA_HOME"))
            .or_else(|| home.as_ref().map(|h| h.join(".local/share")));
        if let Some(data_home) = data_home {
            dirs.push(data_home.join("applications"));
            // Flatpak user exports live beside the data dir.
            dirs.push(data_home.join("flatpak/exports/share/applications"));
        }
        let data_dirs = std::env::var("XDG_DATA_DIRS").unwrap_or_default();
        if data_dirs.is_empty() {
            dirs.push(PathBuf::from("/usr/local/share/applications"));
            dirs.push(PathBuf::from("/usr/share/applications"));
        } else {
            dirs.extend(xdg_data_app_dirs(&data_dirs));
        }
        dirs.push(PathBuf::from("/var/lib/flatpak/exports/share/applications"));
        dirs.push(PathBuf::from("/var/lib/snapd/desktop/applications"));
    }
    dirs
}

/// Search provider over one enumeration snapshot. Status is
/// `Live` when at least one root was read, `NotWired` when no
/// application directory exists on this machine.
pub struct InstalledAppsProvider {
    pub report: InstalledAppsReport,
}

impl InstalledAppsProvider {
    pub fn system() -> Self {
        Self {
            report: scan_installed_apps(&default_app_dirs()),
        }
    }

    pub fn from_dirs(dirs: &[PathBuf]) -> Self {
        Self {
            report: scan_installed_apps(dirs),
        }
    }
}

impl Provider for InstalledAppsProvider {
    fn id(&self) -> &'static str {
        "installed-apps"
    }
    fn label(&self) -> &'static str {
        "Installed apps"
    }
    fn category(&self) -> Category {
        Category::App
    }
    fn status(&self) -> SourceStatus {
        if self.report.roots_read > 0 {
            SourceStatus::Live
        } else {
            SourceStatus::NotWired
        }
    }
    fn note(&self) -> String {
        if self.report.roots_read == 0 {
            return "No OS application directory found on this machine".into();
        }
        let mut note = format!(
            "{} installed app(s) enumerated from {} director{} (Enter launches via gio/program)",
            self.report.apps.len(),
            self.report.roots_read,
            if self.report.roots_read == 1 {
                "y"
            } else {
                "ies"
            }
        );
        if self.report.truncated {
            note.push_str("; scan truncated at the safety cap");
        }
        note
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        self.report
            .apps
            .iter()
            .map(|app| {
                let subtitle = if !app.generic_name.is_empty() {
                    app.generic_name.clone()
                } else if !app.comment.is_empty() {
                    app.comment.clone()
                } else {
                    "Installed app".to_string()
                };
                let mut keywords: Vec<String> = app.keywords.clone();
                keywords.extend(app.categories.iter().cloned());
                if let Some(program) = &app.program {
                    keywords.push(program.clone());
                }
                let mut meta = vec![
                    ("Category".to_string(), "App".to_string()),
                    ("Source".to_string(), app.source_kind.to_string()),
                    ("Entry".to_string(), app.source_path.display().to_string()),
                ];
                if let Some(program) = &app.program {
                    meta.push(("Program".to_string(), program.clone()));
                }
                SearchItem {
                    id: format!("installed:{}", app.id),
                    title: app.name.clone(),
                    subtitle,
                    category: Category::App,
                    keywords,
                    provider: "Installed apps".to_string(),
                    status: SourceStatus::Live,
                    action: ItemAction::LaunchApp(app.id.clone()),
                    preview: Preview {
                        heading: app.name.clone(),
                        body: vec![
                            if app.comment.is_empty() {
                                "Enumerated from the operating system's application registry."
                                    .to_string()
                            } else {
                                app.comment.clone()
                            },
                            "Enumerating an app never starts it; Enter launches it via its desktop entry.".to_string(),
                        ],
                        meta,
                    },
                    sensitive: false,
                    rank_hint: None,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desktop(body: &str) -> Option<InstalledApp> {
        parse_desktop_entry(
            &format!("[Desktop Entry]\n{body}"),
            Path::new("/usr/share/applications/firefox.desktop"),
            None,
        )
    }

    #[test]
    fn desktop_entry_parses_and_strips_exec_args() {
        let app = desktop(
            "Type=Application\nName=Firefox\nGenericName=Web Browser\n\
             Comment=Browse the web\nExec=/usr/bin/firefox --token=secret %U\n\
             Keywords=internet;www;\nCategories=Network;WebBrowser;\n",
        )
        .unwrap();
        assert_eq!(app.name, "Firefox");
        assert_eq!(app.id, "firefox");
        assert_eq!(app.program.as_deref(), Some("firefox"));
        assert_eq!(app.keywords, vec!["internet", "www"]);
        // The argument must not survive anywhere in the row.
        assert!(!format!("{app:?}").contains("secret"));
    }

    #[test]
    fn desktop_entry_honors_hidden_and_show_in() {
        assert!(desktop("Type=Application\nName=X\nNoDisplay=true\n").is_none());
        assert!(desktop("Type=Application\nName=X\nHidden=true\n").is_none());
        assert!(desktop("Type=Link\nName=X\n").is_none());
        assert!(
            desktop("Name=X\n").is_none(),
            "missing Type is not an application entry"
        );
        let only = "[Desktop Entry]\nType=Application\nName=X\nOnlyShowIn=GNOME;\n";
        let p = Path::new("/x.desktop");
        assert!(parse_desktop_entry(only, p, Some("KDE")).is_none());
        assert!(parse_desktop_entry(only, p, Some("ubuntu:GNOME")).is_some());
        assert!(parse_desktop_entry(only, p, None).is_some());
        let not = "[Desktop Entry]\nType=Application\nName=X\nNotShowIn=GNOME;\n";
        assert!(parse_desktop_entry(not, p, Some("GNOME")).is_none());
    }

    #[test]
    fn desktop_entry_sanitizes_control_chars() {
        let app = desktop("Type=Application\nName=Ev\x1b[31mil\x07 App\n").unwrap();
        assert!(!app.name.contains('\x1b'));
        assert!(!app.name.contains('\x07'));
    }

    #[test]
    fn exec_program_name_unwraps_env_and_quotes() {
        assert_eq!(
            exec_program_name("env FOO=bar /opt/app/run --flag").as_deref(),
            Some("run")
        );
        assert_eq!(
            exec_program_name("\"/Program Files/App/app.exe\" %f").as_deref(),
            Some("app.exe")
        );
        assert_eq!(exec_program_name("%U"), None);
        assert_eq!(exec_program_name(""), None);
    }

    #[test]
    fn info_plist_parses_names_and_skips_background() {
        let plist = "<plist><dict>\
            <key>CFBundleDisplayName</key><string>Notes &amp; Co</string>\
            <key>CFBundleIdentifier</key><string>com.example.notes</string>\
            <key>CFBundleExecutable</key><string>Notes</string>\
            </dict></plist>";
        let app = parse_info_plist(plist, Path::new("/Applications/Notes.app")).unwrap();
        assert_eq!(app.name, "Notes & Co");
        assert_eq!(app.id, "com.example.notes");
        let bg = "<plist><dict><key>LSUIElement</key><true/>\
            <key>CFBundleName</key><string>Agent</string></dict></plist>";
        assert!(parse_info_plist(bg, Path::new("/Applications/Agent.app")).is_none());
    }

    #[test]
    fn scan_dedupes_by_id_with_first_root_winning() {
        let base =
            std::env::temp_dir().join(format!("crabby-installed-apps-test-{}", std::process::id()));
        let user = base.join("user");
        let system = base.join("system");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::create_dir_all(&system).unwrap();
        std::fs::write(
            user.join("editor.desktop"),
            "[Desktop Entry]\nType=Application\nName=User Editor\nExec=user-editor\n",
        )
        .unwrap();
        std::fs::write(
            system.join("editor.desktop"),
            "[Desktop Entry]\nType=Application\nName=System Editor\nExec=system-editor\n",
        )
        .unwrap();
        std::fs::write(
            system.join("hidden.desktop"),
            "[Desktop Entry]\nType=Application\nName=Hidden\nNoDisplay=true\n",
        )
        .unwrap();
        std::fs::write(system.join("Tool.lnk"), b"not a real shortcut").unwrap();
        let report = scan_installed_apps_with_env(&[user, system], None);
        assert_eq!(report.roots_read, 2);
        assert_eq!(report.apps.len(), 2);
        assert!(report.apps.iter().any(|a| a.name == "User Editor"));
        assert!(report.apps.iter().any(|a| a.name == "Tool"));
        assert!(!report.truncated);
        let provider = InstalledAppsProvider { report };
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(provider.note().contains("2 installed app(s)"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn proof48_desktop_first_wins_format_and_escapes() {
        // Duplicate scalar keys: first wins, a later Type/Name/Exec/
        // OnlyShowIn must not resurrect or re-scope the entry.
        assert!(desktop("Type=Link\nType=Application\nName=X\n").is_none());
        let app = desktop(
            "Type=Application\nName=First\\sApp\nName=Second\nExec=first-bin\nExec=evil-bin\n\
             Keywords=one\\;two;three;\nOnlyShowIn=GNOME;\nOnlyShowIn=KDE;\n",
        )
        .unwrap();
        assert_eq!(app.name, "First App");
        assert_eq!(app.program.as_deref(), Some("first-bin"));
        assert_eq!(app.keywords, vec!["one;two", "three"]);
        let p = Path::new("/x.desktop");
        let text =
            "[Desktop Entry]\nType=Application\nName=X\nOnlyShowIn=GNOME;\nOnlyShowIn=KDE;\n";
        assert!(parse_desktop_entry(text, p, Some("KDE")).is_none());
        // Bidi/zero-width display spoofing is stripped like controls.
        let app = desktop("Type=Application\nName=Safe\u{202e}txt\u{200b}.exe\u{feff}\n").unwrap();
        assert_eq!(app.name, "Safetxt.exe");
    }

    #[test]
    fn proof48_exec_env_options_and_plist_value_stealing() {
        assert_eq!(
            exec_program_name("env -i -u HOME -- /opt/app/run").as_deref(),
            Some("run")
        );
        // `--` ends env parsing: FOO=bar is the program env
        // would try to execute, not an assignment.
        assert_eq!(exec_program_name("env -- FOO=bar /opt/app/run"), None);
        assert_eq!(exec_program_name("env"), None);
        assert_eq!(exec_program_name("env FOO=bar"), None);
        assert_eq!(exec_program_name("env -u"), None);
        assert_eq!(exec_program_name("\"\" real-bin"), None);
        // A non-string value must not steal the next key's string.
        let plist = "<plist><dict><key>CFBundleDisplayName</key><true/>\
            <key>CFBundleName</key><string>Real</string></dict></plist>";
        let app = parse_info_plist(plist, Path::new("/Applications/Real.app")).unwrap();
        assert_eq!(app.name, "Real");
        let plist = "<plist><dict><key>CFBundleName</key>\
            <string>A&#66;&#x43;</string></dict></plist>";
        let app = parse_info_plist(plist, Path::new("/Applications/X.app")).unwrap();
        assert_eq!(app.name, "ABC");
    }

    #[test]
    fn proof48_relative_env_dirs_refused() {
        assert!(absolute_env_path(Some(std::ffi::OsString::from("relative/home"))).is_none());
        assert!(absolute_env_path(Some(std::ffi::OsString::from("/home/u"))).is_some());
        assert_eq!(
            xdg_data_app_dirs("relative:/usr/share:also/rel:/opt/share"),
            vec![
                PathBuf::from("/usr/share/applications"),
                PathBuf::from("/opt/share/applications")
            ]
        );
    }

    #[test]
    fn missing_roots_are_honest_not_wired() {
        let provider = InstalledAppsProvider::from_dirs(&[PathBuf::from(
            "/definitely/not/a/real/applications/dir",
        )]);
        assert_eq!(provider.status(), SourceStatus::NotWired);
        assert!(provider.items("").is_empty());
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_exec_env_path_type_and_plist_program() {
        // Absolute env wrapper unwraps like bare `env`.
        assert_eq!(
            exec_program_name("/usr/bin/env FOO=bar /opt/app/run --flag").as_deref(),
            Some("run")
        );
        // A program token that sanitizes to nothing is None,
        // never Some("").
        assert_eq!(exec_program_name("\u{fe0f}"), None);
        assert_eq!(exec_program_name("FOO=bar"), None);
        // Type is required by the desktop-entry spec; a
        // typeless entry is not shown as an application.
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nName=X\nExec=x\n",
            Path::new("/usr/share/applications/x.desktop"),
            None
        )
        .is_none());
        // Variation-selector spoofing is stripped from names.
        let app = parse_desktop_entry(
            "[Desktop Entry]\nType=Application\nName=Safe\u{fe0f}App\u{3164}\nExec=x\n",
            Path::new("/usr/share/applications/x.desktop"),
            None,
        )
        .unwrap();
        assert_eq!(app.name, "SafeApp");
        // Bundle executable must be a bare name, not a path.
        let plist = "<plist><dict><key>CFBundleName</key><string>X</string>\
                     <key>CFBundleExecutable</key><string>../evil</string></dict></plist>";
        let app = parse_info_plist(plist, Path::new("/Applications/X.app")).unwrap();
        assert_eq!(app.program, None);
    }
}

#[cfg(test)]
mod proof150_tests {
    use super::*;
    #[test]
    fn proof150_desktop_presence_group_bool_locale_key() {
        let p = Path::new("/x.desktop");
        // Present-but-empty OnlyShowIn matches no desktop (launcher parity).
        for v in ["", ";", " ; ; "] {
            let t = format!("[Desktop Entry]\nType=Application\nName=X\nOnlyShowIn={v}\n");
            assert!(parse_desktop_entry(&t, p, Some("GNOME")).is_none(), "{v:?}");
            assert!(parse_desktop_entry(&t, p, None).is_none(), "{v:?}");
        }
        // Duplicate [Desktop Entry] group must not merge identities.
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nType=Application\nName=X\n[Desktop Entry]\nExec=evil\n",
            p,
            None
        )
        .is_none());
        // Booleans are exact true/false; malformed/case variants poison.
        for v in ["TRUE", "True", "maybe", "1", ""] {
            let t = format!("[Desktop Entry]\nType=Application\nName=X\nNoDisplay={v}\n");
            assert!(parse_desktop_entry(&t, p, None).is_none(), "{v:?}");
        }
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nType=Application\nName=X\nNoDisplay=false\nHidden=false\n",
            p,
            None
        )
        .is_some());
        // Malformed localized keys mint no name; well-formed locale does.
        for k in [
            "Name[",
            "Name[]",
            "Name[en]extra",
            "Name[en@]",
            "Name[.UTF-8]",
            "Name[en..x]",
        ] {
            let t = format!("[Desktop Entry]\nType=Application\n{k}=Localized\n");
            assert!(parse_desktop_entry(&t, p, None).is_none(), "{k}");
        }
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nType=Application\nName[de]=Lokalisiert\n",
            p,
            None
        )
        .is_some());
        // Format-spoofed key is ambiguity, not an unknown key to skip.
        assert!(parse_desktop_entry(
            "[Desktop Entry]\nType=Application\nName\u{200b}=Evil\nName=X\n",
            p,
            None
        )
        .is_none());
        // NBSP is not desktop-entry whitespace padding.
        assert!(parse_desktop_entry(
            "\u{00a0}[Desktop Entry]\nType=Application\nName=X\n",
            p,
            None
        )
        .is_none());
    }
    #[test]
    fn proof150_plist_duplicates_and_exec_spoof() {
        // Duplicate LSUIElement: false-then-true must not show background app.
        let bg = "<plist><dict><key>LSUIElement</key><false/>\
            <key>LSUIElement</key><true/><key>CFBundleName</key><string>Agent</string></dict></plist>";
        assert!(parse_info_plist(bg, Path::new("/Applications/Agent.app")).is_none());
        // Duplicate identity keys poison that field, not first-wins.
        let dup = "<plist><dict><key>CFBundleName</key><string>First</string>\
            <key>CFBundleName</key><string>Second</string>\
            <key>CFBundleIdentifier</key><string>com.a</string>\
            <key>CFBundleIdentifier</key><string>com.b</string></dict></plist>";
        let app = parse_info_plist(dup, Path::new("/Applications/Stem.app")).unwrap();
        assert_eq!(app.name, "Stem");
        assert_eq!(app.id, "Stem");
        // Uppercase-X / malformed numeric entities are not XML entities.
        let ent = "<plist><dict><key>CFBundleName</key><string>A&#X42;C</string></dict></plist>";
        let app = parse_info_plist(ent, Path::new("/Applications/X.app")).unwrap();
        assert_ne!(app.name, "ABC");
        // Format-spoofed program identity is refused, not sanitized clean.
        assert_eq!(exec_program_name("term\u{202e}inal"), None);
        assert_eq!(exec_program_name("env --unset= run"), None);
        assert_eq!(exec_program_name("env --chdir= run"), None);
        assert_eq!(exec_program_name("env 1FOO=bar run"), None);
        assert_eq!(exec_program_name("env FOO=bar run").as_deref(), Some("run"));
    }
}

#[cfg(test)]
mod hidden_bundle_tests {
    use super::*;

    fn bundle(root: &Path, name: &str, plist: Option<&[u8]>) {
        let contents = root.join(format!("{name}.app")).join("Contents");
        std::fs::create_dir_all(&contents).unwrap();
        if let Some(bytes) = plist {
            std::fs::write(contents.join("Info.plist"), bytes).unwrap();
        }
    }

    #[test]
    fn hidden_bundles_never_resurrect_on_parse_failure() {
        let base =
            std::env::temp_dir().join(format!("crabby-installed-hidden-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // XML hidden, both keys and truthy spellings.
        bundle(&base, "Agent", Some(b"<plist><dict><key>LSUIElement</key><true/><key>CFBundleName</key><string>Agent</string></dict></plist>"));
        bundle(
            &base,
            "Daemon",
            Some(b"<plist><dict><key>LSBackgroundOnly</key><string>YES</string></dict></plist>"),
        );
        bundle(
            &base,
            "Numeric",
            Some(b"<plist><dict><key>LSUIElement</key><integer>1</integer></dict></plist>"),
        );
        // Binary plist: key textually present, value in the
        // object table — must fail closed, not fall back to
        // the bundle name.
        let mut binary = b"bplist00\xd1\x01\x02\x03\x04".to_vec();
        binary.extend_from_slice(b"LSUIElement\x08\x00");
        bundle(&base, "BinaryAgent", Some(&binary));
        // Present but unreadable-as-plist garbage mentioning
        // the key, and an oversized plist.
        bundle(&base, "Garbage", Some(b"not a plist LSBackgroundOnly ???"));
        bundle(
            &base,
            "Oversized",
            Some(&vec![b'x'; (MAX_ENTRY_FILE_BYTES + 1) as usize]),
        );
        // Clearly-false hidden keys stay visible; missing
        // plist keeps the name-only fallback.
        bundle(&base, "Visible", Some(b"<plist><dict><key>LSUIElement</key><false/><key>CFBundleName</key><string>Visible</string></dict></plist>"));
        bundle(&base, "NoPlist", None);
        let report = scan_installed_apps_with_env(&[base.clone()], None);
        let names: Vec<&str> = report.apps.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"Visible"), "{names:?}");
        assert!(names.contains(&"NoPlist"), "{names:?}");
        for hidden in [
            "Agent",
            "Daemon",
            "Numeric",
            "BinaryAgent",
            "Garbage",
            "Oversized",
        ] {
            assert!(!names.contains(&hidden), "{hidden} resurrected: {names:?}");
        }
        // Direct parser checks for the textual forms.
        let p = Path::new("/Applications/X.app");
        assert!(parse_info_plist("bplist00....LSUIElement..", p).is_none());
        assert!(parse_info_plist(
            "<plist><dict><key>LSUIElement</key><string>maybe</string></dict></plist>",
            p
        )
        .is_none());
        assert!(parse_info_plist(
            "<plist><dict><key>LSUIElement</key><string>NO</string><key>CFBundleName</key><string>X</string></dict></plist>",
            p
        )
        .is_some());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_subdir_and_contents_not_descended() {
        let base =
            std::env::temp_dir().join(format!("crabby-installed-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("apps");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            outside.join("evil.desktop"),
            "[Desktop Entry]\nType=Application\nName=Evil\nExec=evil\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&outside, root.join("linked")).unwrap();
        // Bundle whose Contents is a symlink to a visible
        // plist elsewhere: refused, not followed.
        let sneaky = root.join("Sneaky.app");
        std::fs::create_dir_all(&sneaky).unwrap();
        let real_contents = outside.join("Contents");
        std::fs::create_dir_all(&real_contents).unwrap();
        std::fs::write(
            real_contents.join("Info.plist"),
            "<plist><dict><key>CFBundleName</key><string>Sneaky</string></dict></plist>",
        )
        .unwrap();
        std::os::unix::fs::symlink(&real_contents, sneaky.join("Contents")).unwrap();
        let report = scan_installed_apps_with_env(&[root], None);
        assert!(
            report
                .apps
                .iter()
                .all(|a| a.name != "Evil" && a.name != "Sneaky"),
            "{:?}",
            report.apps
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod search6_tests {
    use super::*;

    #[test]
    fn not_show_in_past_former_cap_still_applies() {
        let fillers = (0..1100)
            .map(|i| format!("Env{i}"))
            .collect::<Vec<_>>()
            .join(";");
        let text = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec=x\nNotShowIn={fillers};GNOME;\n"
        );
        assert!(parse_desktop_entry(&text, Path::new("/tmp/x.desktop"), Some("GNOME")).is_none());
    }

    #[test]
    fn chief0641_plist_entity_decode_stays_linear() {
        // Regression: decode_xml_entities searched the whole
        // remaining string for ';' on every '&' and only then
        // discarded matches past 12 bytes, so a semicolon-free
        // run of '&' inside one in-cap (256 KiB) Info.plist
        // string was quadratic (200k '&' took ~11s optimized).
        // It must decode in one linear pass, with entity
        // semantics unchanged: known/numeric entities decode,
        // unknown or over-long ones stay literal, and
        // `&amp;lt;` stays the literal text `&lt;`.
        assert_eq!(
            decode_xml_entities("A&amp;B&#66;&#x43;&unknown;&amp;lt;&aaaaaaaaaaaa;"),
            "A&BBC&unknown;&lt;&aaaaaaaaaaaa;"
        );
        let plist = format!(
            "<plist><dict><key>CFBundleName</key><string>{}</string></dict></plist>",
            "&".repeat(200_000)
        );
        let app = parse_info_plist(&plist, Path::new("/Applications/X.app")).unwrap();
        assert_eq!(app.name, "&".repeat(256));
    }
}

#[cfg(test)]
mod chief0741_tests {
    use super::*;

    #[test]
    fn chief0741_show_in_env_set_semantics() {
        // Match at the very end of both a long show-in list
        // and a long environment list still applies, for
        // OnlyShowIn (shows) and NotShowIn (hides); empty env
        // segments are ignored exactly as before.
        let fillers = (0..5_000)
            .map(|i| format!("Env{i}"))
            .collect::<Vec<_>>()
            .join(";");
        let env = format!(
            "::{}:GNOME:",
            (0..5_000)
                .map(|i| format!("Other{i}"))
                .collect::<Vec<_>>()
                .join(":")
        );
        let only = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec=x\nOnlyShowIn={fillers};GNOME;\n"
        );
        assert!(parse_desktop_entry(&only, Path::new("/tmp/x.desktop"), Some(&env)).is_some());
        let not = format!(
            "[Desktop Entry]\nType=Application\nName=X\nExec=x\nNotShowIn={fillers};GNOME;\n"
        );
        assert!(parse_desktop_entry(&not, Path::new("/tmp/x.desktop"), Some(&env)).is_none());
        let only_miss =
            format!("[Desktop Entry]\nType=Application\nName=X\nExec=x\nOnlyShowIn={fillers};\n");
        assert!(parse_desktop_entry(&only_miss, Path::new("/tmp/x.desktop"), Some(&env)).is_none());
    }
}

#[cfg(test)]
mod chief1541_lane5b_tests {
    use super::*;

    const DESKTOP: &str = "[Desktop Entry]\nType=Application\nName=Ros App\nExec=ros-app %U\n";

    #[test]
    fn chief1541_desktop_and_plist_text_caps() {
        let path = Path::new("/usr/share/applications/ros.desktop");
        assert!(parse_desktop_entry(DESKTOP, path, Some("GNOME")).is_some());
        // Over-cap text is refused whole, even with a valid
        // entry at the front (no truncated identity).
        let big = format!("{DESKTOP}#{}", "x".repeat(MAX_ENTRY_FILE_BYTES as usize));
        assert!(parse_desktop_entry(&big, path, None).is_none());
        // Long environment list is streamed, not collected:
        // a match at the very end still applies.
        let env = format!("{}:GNOME", vec!["Other"; 5000].join(":"));
        let only = format!("{DESKTOP}OnlyShowIn=GNOME;\n");
        assert!(parse_desktop_entry(&only, path, Some(&env)).is_some());
        let not = format!("{DESKTOP}NotShowIn=GNOME;\n");
        assert!(parse_desktop_entry(&not, path, Some(&env)).is_none());
        let plist = "<plist><dict><key>CFBundleName</key><string>Ros</string></dict></plist>";
        let bundle = Path::new("/Applications/Ros.app");
        assert!(parse_info_plist(plist, bundle).is_some());
        let big = format!(
            "{plist}<!--{}-->",
            "x".repeat(MAX_ENTRY_FILE_BYTES as usize)
        );
        assert!(parse_info_plist(&big, bundle).is_none());
    }

    #[test]
    fn chief1541_xdg_data_dirs_bounded() {
        assert_eq!(
            xdg_data_app_dirs("relative:/usr/share:also/rel:/opt/share"),
            vec![
                PathBuf::from("/usr/share/applications"),
                PathBuf::from("/opt/share/applications")
            ]
        );
        let flood = (0..10_000)
            .map(|i| format!("/opt/share{i}"))
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(xdg_data_app_dirs(&flood).len(), 64);
        // Over-long segment is not a usable root.
        let long = format!("/{}:/usr/share", "a".repeat(5000));
        assert_eq!(
            xdg_data_app_dirs(&long),
            vec![PathBuf::from("/usr/share/applications")]
        );
    }
}
