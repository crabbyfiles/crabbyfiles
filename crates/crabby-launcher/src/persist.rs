//! Launcher preferences: Start-menu style, pinned order and
//! usage history, in a strict line-oriented store with guarded
//! atomic save (bounded no-follow load; unpredictable
//! create-new 0600 temp, fsync, rename, directory fsync;
//! symlinked or other-writable ancestors refused; on Unix the
//! store must be owner-only, single-link and owned by the
//! effective user, and an existing foreign/malformed file is
//! never replaced), following the login/lock +
//! notifications/widgets patterns. App ids are validated
//! (bounded, no whitespace/control/comma/path separator) on
//! both load and serialize so an id can never inject extra
//! store records. Without `openat`/`renameat` (no libc dep) a
//! same-user racer who can already write the parent directory
//! can still swap entries between the final identity recheck
//! and the rename; the checks here close the other-user and
//! planted-symlink/hardlink routes, not that residual race.
//!
//! Format (one record per line, `#` comments allowed):
//! ```text
//! crabby-launcher 1
//! style windows|linux|crabby
//! pin <app-id>
//! usage <app-id> <launches> <last-launched-unix>
//! group\t<escaped name>\t<app-id,app-id,...>   (pin groups)
//! ```
//! Unknown lines are ignored on load (forward compatibility);
//! a bad header is an error.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::registry::{Registry, Usage};
use crate::start::StartLayout;

pub const MAX_STORE_BYTES: usize = 1024 * 1024;
pub const MAX_PINS: usize = 512;
pub const MAX_USAGE_ROWS: usize = 2048;
pub const MAX_ID_CHARS: usize = 256;
const MAX_STORE_LINES: usize = 8192;
/// Plausible last-launched ceiling (2100-01-01 UTC). A spliced
/// far-future stamp would pin an app at the top of Recent /
/// frecency forever; a negative stamp is not a launch time the
/// writer can produce from a sane clock.
const MAX_LAST_LAUNCHED_UNIX: i64 = 4_102_444_800;
/// Scan caps for hand-built values: serialize/apply stop
/// after this many rows even if every row is invalid or a
/// duplicate, so a hostile in-memory value cannot make the
/// writer walk an unbounded vec looking for valid rows.
const MAX_PIN_SCAN: usize = MAX_PINS * 4;
const MAX_USAGE_SCAN: usize = MAX_USAGE_ROWS * 4;

fn valid_usage(u: Usage) -> bool {
    (0..=MAX_LAST_LAUNCHED_UNIX).contains(&u.last_launched_unix)
}

/// An app id that is safe to write as one whitespace-delimited
/// field (and inside a comma-joined pin-group line): bounded,
/// no whitespace, control, comma, path separator, or
/// bidi-override characters, and never a dot/flag lookalike
/// (`.`/`..`/`-x`) that a later consumer could mistake for a
/// path or an option.
pub fn clean_app_id(id: &str) -> Option<String> {
    let ok = !id.is_empty()
        && id != "."
        && id != ".."
        && !id.starts_with('-')
        && id.chars().take(MAX_ID_CHARS + 1).count() <= MAX_ID_CHARS
        && !id.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, ',' | '/' | '\\')
                || crate::is_format_spoof(c)
        });
    ok.then(|| id.to_string())
}

/// Canonical decimal as `serialize` writes it: no sign on
/// unsigned, no `+`, no leading zeros, no `-0`.
fn canon_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

fn canon_i64(s: &str) -> Option<i64> {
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

fn cleaned_layout(layout: &StartLayout) -> StartLayout {
    let mut out = StartLayout::new();
    let mut seen_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    // ASCII-folded group names: eq_ignore_ascii_case
    // membership without rescanning accepted groups.
    let mut seen_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    for group in layout.groups.iter().take(crate::start::MAX_PIN_GROUPS * 4) {
        if out.groups.len() >= crate::start::MAX_PIN_GROUPS {
            break;
        }
        let name = group.name.trim_matches(' ');
        if name.is_empty()
            || name
                .chars()
                .take(crate::start::MAX_GROUP_NAME_CHARS + 1)
                .count()
                > crate::start::MAX_GROUP_NAME_CHARS
            || name.chars().any(|c| {
                c.is_control() || (c.is_whitespace() && c != ' ') || crate::is_format_spoof(c)
            })
            // Fold once: insert's return is the duplicate check
            // (only reached for a bounded, valid name).
            || !seen_names.insert(name.to_ascii_lowercase())
        {
            continue;
        }
        let mut app_ids = Vec::new();
        for id in group.app_ids.iter().take(MAX_PIN_SCAN) {
            if seen_ids.len() >= MAX_PINS {
                break;
            }
            if let Some(id) = clean_app_id(id) {
                if seen_ids.insert(id.clone()) {
                    app_ids.push(id);
                }
            }
        }
        out.groups.push(crate::start::PinGroup {
            name: name.to_string(),
            app_ids,
        });
    }
    out
}

/// Customizable Start-menu presentation. The default follows
/// the host OS convention (Windows style on Windows, Linux
/// style elsewhere); the Crabby crab style is always available
/// as an explicit choice. The Start button glyph follows the
/// style: four panes, app grid, or the crab mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartStyle {
    Windows,
    Linux,
    Crabby,
}

impl StartStyle {
    pub const ALL: [StartStyle; 3] = [StartStyle::Windows, StartStyle::Linux, StartStyle::Crabby];

    pub fn label(self) -> &'static str {
        match self {
            StartStyle::Windows => "Windows",
            StartStyle::Linux => "Linux",
            StartStyle::Crabby => "Crabby",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            StartStyle::Windows => "windows",
            StartStyle::Linux => "linux",
            StartStyle::Crabby => "crabby",
        }
    }

    pub fn from_slug(s: &str) -> Option<StartStyle> {
        match s {
            "windows" => Some(StartStyle::Windows),
            "linux" => Some(StartStyle::Linux),
            "crabby" => Some(StartStyle::Crabby),
            _ => None,
        }
    }

    /// Host-convention default: Windows style on Windows, Linux
    /// style on Linux and other Unix. Crabby is opt-in.
    pub fn host_default() -> StartStyle {
        if cfg!(target_os = "windows") {
            StartStyle::Windows
        } else {
            StartStyle::Linux
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            StartStyle::Windows => "Pinned tiles with Recommended and All apps",
            StartStyle::Linux => "Category sidebar with an app grid",
            StartStyle::Crabby => "Crab header with pinned, frequent and all apps",
        }
    }
}

/// Persisted launcher state.
#[derive(Clone, Debug, PartialEq)]
pub struct LauncherPrefs {
    pub style: StartStyle,
    pub pinned: Vec<String>,
    pub usage: Vec<(String, Usage)>,
    /// Start pin groups (folders); pruned against `pinned`
    /// on apply so stale groups cannot resurrect unpinned apps.
    pub layout: StartLayout,
}

impl Default for LauncherPrefs {
    fn default() -> Self {
        Self {
            style: StartStyle::host_default(),
            pinned: Vec::new(),
            usage: Vec::new(),
            layout: StartLayout::new(),
        }
    }
}

impl LauncherPrefs {
    /// Snapshot prefs from a live registry (no pin groups;
    /// callers holding a layout must use
    /// [`LauncherPrefs::from_registry_with_layout`] or the
    /// loaded groups would be erased on the next save).
    pub fn from_registry(style: StartStyle, reg: &Registry) -> Self {
        Self::from_registry_with_layout(style, reg, StartLayout::new())
    }

    /// Snapshot prefs including the pin-group layout, so a
    /// loaded layout round-trips through save unchanged.
    pub fn from_registry_with_layout(
        style: StartStyle,
        reg: &Registry,
        layout: StartLayout,
    ) -> Self {
        Self {
            style,
            pinned: reg.pinned.iter().take(MAX_PIN_SCAN).cloned().collect(),
            usage: reg
                .usage
                .iter()
                .take(MAX_USAGE_SCAN)
                .map(|(id, u)| (id.clone(), *u))
                .collect(),
            layout,
        }
    }

    /// Apply to a registry. Pinned/usage ids that no longer
    /// resolve are kept in the prefs file but skipped here, so
    /// reinstalling an app restores its pin.
    pub fn apply_to(&self, reg: &mut Registry) {
        // The saved set replaces the registry's, including when
        // it is empty: a profile with every app unpinned must
        // not resurrect the default pins on load. Duplicate
        // rows collapse, unresolved ids are skipped (they stay
        // in the prefs value for a future reinstall).
        // Known-id set once: per-row `reg.get` plus the
        // pinned-membership scan were rows x apps / rows^2.
        let known: std::collections::HashSet<&str> =
            reg.apps.iter().map(|a| a.id.as_str()).collect();
        let mut pinned: Vec<String> = Vec::new();
        let mut pinned_seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for id in self.pinned.iter().take(MAX_PIN_SCAN) {
            if pinned.len() >= MAX_PINS {
                break;
            }
            if clean_app_id(id).is_some()
                && known.contains(id.as_str())
                && pinned_seen.insert(id.as_str())
            {
                pinned.push(id.clone());
            }
        }
        reg.pinned = pinned;
        reg.usage.clear();
        for (id, u) in self.usage.iter().take(MAX_USAGE_SCAN) {
            if reg.usage.len() >= MAX_USAGE_ROWS {
                break;
            }
            // First row wins, as on deserialize: an appended
            // duplicate must not inflate a launch count.
            if clean_app_id(id).is_some()
                && valid_usage(*u)
                && known.contains(id.as_str())
                && !reg.usage.contains_key(id)
            {
                reg.usage.insert(id.clone(), *u);
            }
        }
    }

    pub fn serialize(&self) -> String {
        let mut out = String::from("crabby-launcher 1\n");
        out.push_str(&format!("style {}\n", self.style.slug()));
        let mut written_pins: std::collections::HashSet<String> = std::collections::HashSet::new();
        for id in self.pinned.iter().take(MAX_PIN_SCAN) {
            if written_pins.len() >= MAX_PINS {
                break;
            }
            if let Some(id) = clean_app_id(id) {
                if written_pins.insert(id.clone()) {
                    out.push_str(&format!("pin {id}\n"));
                }
            }
        }
        let mut written_usage: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (id, u) in self.usage.iter().take(MAX_USAGE_SCAN) {
            if written_usage.len() >= MAX_USAGE_ROWS {
                break;
            }
            if let Some(id) = clean_app_id(id).filter(|_| valid_usage(*u)) {
                if written_usage.insert(id.clone()) {
                    out.push_str(&format!(
                        "usage {id} {} {}\n",
                        u.launches, u.last_launched_unix
                    ));
                }
            }
        }
        out.push_str(&cleaned_layout(&self.layout).serialize_lines());
        out
    }

    pub fn deserialize(text: &str) -> Result<LauncherPrefs, String> {
        if text.len() > MAX_STORE_BYTES {
            return Err(format!(
                "launcher store too large ({} bytes, limit {MAX_STORE_BYTES})",
                text.len()
            ));
        }
        // The writer emits the header as the very first line
        // and ends every record with LF. A leading blank/comment
        // or a missing final LF is a truncated or foreign file,
        // never repaired into a store (a later save would then
        // launder it). split('\n'), not lines(): lines()
        // silently strips a trailing CR, repairing CRLF into
        // the writer grammar (proof155).
        if !text.starts_with("crabby-launcher 1\n") || !text.ends_with('\n') {
            return Err(
                "not a crabby-launcher store (header must be the first line, LF-terminated)".into(),
            );
        }
        let mut prefs = LauncherPrefs::default();
        let mut saw_style = false;
        // Membership sets maintained alongside the vecs:
        // per-record rescans of pins/usage/group ids were
        // quadratic in the store size. A set gains an entry
        // exactly when the corresponding vec does.
        let mut pin_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut usage_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut group_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut group_names: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut line_count = 0usize;
        let mut segments = text.split('\n').peekable();
        while let Some(raw) = segments.next() {
            line_count += 1;
            if line_count > MAX_STORE_LINES {
                return Err(format!(
                    "launcher store too many lines (limit {MAX_STORE_LINES})"
                ));
            }
            if line_count == 1 {
                continue; // header, proven above
            }
            if raw.is_empty() {
                // Only the final split artifact after the
                // trailing LF may be empty; interior blank
                // lines are not writer grammar.
                if segments.peek().is_none() {
                    continue;
                }
                return Err("launcher store has a blank line; refusing".into());
            }
            // `#` comments at column 0 only; records are
            // single-ASCII-space fields with no indent/padding.
            // Unicode/tab/doubled separators are a second
            // spelling, never repaired into a record (proof137).
            if raw.starts_with('#') {
                continue;
            }
            if raw.starts_with("group\t") {
                if let Some(mut group) = StartLayout::parse_line(raw) {
                    let mut kept: Vec<String> = Vec::new();
                    let mut kept_seen: std::collections::HashSet<String> =
                        std::collections::HashSet::new();
                    for id in &group.app_ids {
                        if group_ids.len() + kept.len() >= MAX_PINS {
                            break;
                        }
                        if let Some(id) = clean_app_id(id) {
                            if !group_ids.contains(&id) && kept_seen.insert(id.clone()) {
                                kept.push(id);
                            }
                        }
                    }
                    group.app_ids = kept;
                    // Fold once: insert's return is the
                    // duplicate-name check, and short-circuit
                    // keeps a full layout from claiming the name.
                    if prefs.layout.groups.len() < crate::start::MAX_PIN_GROUPS
                        && group_names.insert(group.name.to_ascii_lowercase())
                    {
                        group_ids.extend(group.app_ids.iter().cloned());
                        prefs.layout.groups.push(group);
                    }
                }
                continue;
            }
            // Bounded field scan: retain only the first four
            // fields, but count and validate every field, so a
            // megabyte of spaces cannot force a megabyte Vec.
            let mut parts: [&str; 4] = ["", "", "", ""];
            let mut field_count = 0usize;
            let mut has_empty = false;
            for field in raw.split(' ') {
                if field.is_empty() {
                    has_empty = true;
                }
                if field_count < parts.len() {
                    parts[field_count] = field;
                }
                field_count += 1;
            }
            if has_empty {
                continue; // doubled/leading/trailing space
            }
            match parts[0] {
                "crabby-launcher" => {
                    return Err("duplicate launcher store header".into());
                }
                // Known records: exact field count, canonical
                // numbers; anything else is ignored, never
                // partially applied.
                "style" if field_count == 2 => {
                    // First style record wins; a spliced second
                    // style must not silently override it.
                    if !saw_style {
                        saw_style = true;
                        // Exact slug only in the store: CLI
                        // aliases/case (win/LINUX/crab) are a
                        // second spelling the writer never
                        // emits (proof155).
                        prefs.style = match parts[1] {
                            "windows" => StartStyle::Windows,
                            "linux" => StartStyle::Linux,
                            "crabby" => StartStyle::Crabby,
                            _ => prefs.style,
                        };
                    }
                }
                "pin" if field_count == 2 => {
                    if let Some(id) = clean_app_id(parts[1]) {
                        if prefs.pinned.len() < MAX_PINS && pin_seen.insert(id.clone()) {
                            prefs.pinned.push(id);
                        }
                    }
                }
                "usage" if field_count == 4 => {
                    if let (Some(id), Some(launches), Some(last)) = (
                        clean_app_id(parts[1]),
                        canon_u32(parts[2]),
                        canon_i64(parts[3]),
                    ) {
                        let usage = Usage {
                            launches,
                            last_launched_unix: last,
                        };
                        // First row wins (style/pin/group
                        // parity): an appended duplicate must
                        // not inflate a launch count, and an
                        // out-of-range stamp is dropped.
                        if valid_usage(usage)
                            && prefs.usage.len() < MAX_USAGE_ROWS
                            && usage_seen.insert(id.clone())
                        {
                            prefs.usage.push((id, usage));
                        }
                    }
                }
                // Unknown record: ignore for forward compatibility.
                _ => {}
            }
        }
        Ok(prefs)
    }
}

/// Where prefs live when no `--store`/env is given:
/// `$XDG_CONFIG_HOME/crabby/launcher.txt` or
/// `~/.config/crabby/launcher.txt` on Linux, Application
/// Support on macOS, `%APPDATA%\Crabby\` on Windows. Absolute
/// bases only; `None` when no usable base is known.
pub fn default_store_path() -> Option<PathBuf> {
    default_store_path_from(
        std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        std::env::var_os("HOME").map(PathBuf::from),
        std::env::var_os("APPDATA").map(PathBuf::from),
        std::env::consts::OS,
    )
}

/// Pure core of [`default_store_path`] (widgets pattern).
pub fn default_store_path_from(
    xdg_config_home: Option<PathBuf>,
    home: Option<PathBuf>,
    appdata: Option<PathBuf>,
    os: &str,
) -> Option<PathBuf> {
    let usable = |p: &PathBuf| {
        // Exact UTF-8 only: a lossy repair would point at a
        // different directory than the environment named, and
        // control/format-spoof bytes would spoof every later
        // status line that prints the path. Dot components
        // would let the base escape itself (`/home/u/../../etc`).
        let Some(text) = p.to_str() else {
            return false;
        };
        if text.is_empty()
            || text.len() > 4096
            || text
                .chars()
                .any(|c| c.is_control() || crate::is_format_spoof(c))
            || text
                .split(['/', '\\'])
                .any(|part| part == "." || part == "..")
        {
            return false;
        }
        if os == "windows" {
            // Local drive paths only: a UNC base would put the
            // prefs store on a network share.
            let b = text.as_bytes();
            b.len() >= 3
                && b[0].is_ascii_alphabetic()
                && b[1] == b':'
                && (b[2] == b'\\' || b[2] == b'/')
        } else {
            text.starts_with('/') && !text.starts_with("//")
        }
    };
    let dir = match os {
        "windows" => appdata.filter(|p| usable(p))?.join("Crabby"),
        "macos" => home
            .filter(|p| usable(p))?
            .join("Library/Application Support/Crabby"),
        _ => match xdg_config_home.filter(|p| usable(p)) {
            Some(x) => x.join("crabby"),
            None => home.filter(|p| usable(p))?.join(".config/crabby"),
        },
    };
    Some(dir.join("launcher.txt"))
}

/// Effective uid on Unix (no libc crate; the symbol is in the
/// system C library every Unix target already links).
#[cfg(unix)]
fn euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid takes no arguments and cannot fail.
    unsafe { geteuid() }
}

fn parent_of(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn validate_store_path(path: &Path) -> Result<(), String> {
    if path.as_os_str().is_empty() || path.as_os_str().len() > 4096 || path.file_name().is_none() {
        return Err(format!(
            "launcher store path {} is empty, over-long, or has no file name; refusing",
            path.display()
        ));
    }
    Ok(())
}

/// Unix identity of a directory/file for swap rechecks.
/// Non-Unix has no portable dev/ino in std, so identity is a
/// constant there and only appearance/disappearance is caught.
type Identity = (u64, u64);

fn identity_of(meta: &std::fs::Metadata) -> Identity {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        (meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        (0, 0)
    }
}

/// Every ancestor of the store must be a plain directory that
/// other users cannot write (sticky directories such as /tmp
/// excepted: non-owners cannot replace entries there), and
/// the immediate parent must belong to the effective user
/// unless it is such a sticky directory. A symlinked or
/// other-writable ancestor lets another user redirect or
/// replace the whole subtree the file checks inspected; the
/// one exemption is the macOS `/tmp`/`/var`/`/etc` ->
/// `private/...` system link. Returns the immediate parent's
/// identity when it exists, for pre-rename rechecks.
/// `allow_missing` (save) stops at the first missing
/// component, which must be a plain name tail the caller is
/// about to create owner-only.
fn check_ancestors(parent: &Path, allow_missing: bool) -> Result<Option<Identity>, String> {
    let mut components: Vec<std::path::Component<'_>> = Vec::new();
    if !parent.is_absolute() {
        components.push(std::path::Component::CurDir);
    }
    components.extend(parent.components());
    let mut cur = PathBuf::new();
    let mut identity = None;
    for (i, comp) in components.iter().enumerate() {
        cur.push(comp.as_os_str());
        let last = i + 1 == components.len();
        let md = match std::fs::symlink_metadata(&cur) {
            Ok(md) => md,
            Err(e) if allow_missing && e.kind() == std::io::ErrorKind::NotFound => {
                if components[i..]
                    .iter()
                    .all(|c| matches!(c, std::path::Component::Normal(_)))
                {
                    return Ok(None);
                }
                return Err(format!(
                    "store directory {} has a missing dot component; refusing",
                    parent.display()
                ));
            }
            Err(e) => {
                return Err(format!(
                    "could not stat store directory {}: {e}",
                    cur.display()
                ));
            }
        };
        let md = if md.file_type().is_symlink() {
            let exempt = matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc"))
                && std::fs::read_link(&cur)
                    .map(|t| {
                        matches!(
                            t.to_str(),
                            Some("private/tmp" | "private/var" | "private/etc")
                        )
                    })
                    .unwrap_or(false);
            if !exempt {
                return Err(format!(
                    "store directory component is a symlink: {}",
                    cur.display()
                ));
            }
            std::fs::metadata(&cur)
                .map_err(|e| format!("could not stat store directory {}: {e}", cur.display()))?
        } else {
            md
        };
        if !md.is_dir() {
            return Err(format!(
                "store directory component is not a directory: {}",
                cur.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let mode = md.mode();
            let sticky = mode & 0o1000 != 0;
            if mode & 0o022 != 0 && !sticky {
                return Err(format!(
                    "store directory {} is group/world-writable; refusing",
                    cur.display()
                ));
            }
            if last && md.uid() != euid() && !sticky {
                return Err(format!(
                    "store directory {} is not owned by the current user; refusing",
                    cur.display()
                ));
            }
        }
        if last {
            identity = Some(identity_of(&md));
        }
    }
    Ok(identity)
}

/// On Unix the store file itself must be owner-only,
/// single-link and owned by the effective user: the writer
/// publishes 0600, so group/world access is either a plant or
/// a leak of the usage history, and a hard link aliases a
/// file some other name also controls.
fn check_file_meta(meta: &std::fs::Metadata, path: &Path) -> Result<(), String> {
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.uid() != euid() {
            return Err(format!(
                "launcher store {} is not owned by the current user; refusing",
                path.display()
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(format!(
                "launcher store {} is not owner-only (mode {:o}); refusing",
                path.display(),
                meta.mode() & 0o777
            ));
        }
        if meta.nlink() != 1 {
            return Err(format!(
                "launcher store {} has {} hard links; refusing",
                path.display(),
                meta.nlink()
            ));
        }
    }
    Ok(())
}

/// Identity of an existing destination, refusing anything
/// that is not a plain owner-only regular file. `None` when
/// the destination does not exist yet.
fn dest_identity(path: &Path) -> Result<Option<Identity>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_symlink() {
                return Err(format!(
                    "launcher store {} is a symlink; refusing to replace it",
                    path.display()
                ));
            }
            check_file_meta(&md, path)?;
            Ok(Some(identity_of(&md)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("could not stat {}: {e}", path.display())),
    }
}

/// Bounded, guarded read: trusted ancestors, no-follow /
/// non-blocking open, regular owner-only files only, cap
/// checked from metadata before allocating and again via
/// `take(cap + 1)`, ancestor identity rechecked after open.
fn read_bounded(path: &Path) -> Result<Vec<u8>, String> {
    validate_store_path(path)?;
    let parent_id = check_ancestors(parent_of(path), false)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = 0o400000 | 0o4000; // O_NOFOLLOW | O_NONBLOCK
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let flags = 0x0100 | 0x0004;
        options.custom_flags(flags);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    check_file_meta(&meta, path)?;
    if meta.len() > MAX_STORE_BYTES as u64 {
        return Err(format!(
            "launcher store too large ({} bytes, limit {MAX_STORE_BYTES})",
            meta.len()
        ));
    }
    if check_ancestors(parent_of(path), false)? != parent_id {
        return Err("launcher store parent changed during load; refusing".into());
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_STORE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    if buf.len() > MAX_STORE_BYTES {
        return Err(format!(
            "launcher store too large (over {MAX_STORE_BYTES} bytes)"
        ));
    }
    if buf.len() as u64 != meta.len() {
        return Err("launcher store changed size during load; refusing".into());
    }
    Ok(buf)
}

/// Load prefs from `path`. A missing file is an error the caller
/// treats as "fresh profile"; every other error means the
/// file must not be trusted or replaced.
pub fn load_prefs(path: &Path) -> Result<LauncherPrefs, String> {
    let bytes = read_bounded(path)?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{} is not valid UTF-8", path.display()))?;
    LauncherPrefs::deserialize(&text)
}

/// Save prefs atomically: owner-only parent creation,
/// unpredictable create-new temp (0600 on Unix), fsync,
/// parent/destination identity recheck, rename, directory
/// fsync. A pre-planted symlink at a predictable temp name is
/// never followed, and an existing foreign, malformed,
/// symlinked, hard-linked or other-accessible destination is
/// refused rather than clobbered.
pub fn save_prefs(prefs: &LauncherPrefs, path: &Path) -> Result<(), String> {
    validate_store_path(path)?;
    let text = prefs.serialize();
    if text.len() > MAX_STORE_BYTES {
        return Err(format!(
            "serialized store exceeds {MAX_STORE_BYTES} byte cap; not writing {}",
            path.display()
        ));
    }
    let parent = parent_of(path);
    check_ancestors(parent, true)?;
    // Newly created parents are owner-only (0700) on Unix,
    // not umask-default world-readable.
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(parent)
        .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
    let parent_id = check_ancestors(parent, false)?;
    // An existing target must be our own store before it is
    // replaced: save alone (no prior load) must not clobber a
    // foreign or malformed file the caller pointed at.
    let dest_id = dest_identity(path)?;
    if dest_id.is_some() {
        load_prefs(path)?;
    }
    let stem: String = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "launcher".into())
        .chars()
        .take(48)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last_err = String::new();
    for attempt in 0..64u32 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        // Mix time, pid and sequence so the temp name is not a
        // guessable function of any one of them; create_new
        // is the actual guard against a planted name.
        let nonce = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
                .hash(&mut h);
            std::process::id().hash(&mut h);
            seq.hash(&mut h);
            attempt.hash(&mut h);
            h.finish()
        };
        let tmp_name = format!(".{stem}.tmp-{nonce:016x}-{seq}");
        let tmp = parent.join(&tmp_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut file) => {
                let write = file
                    .write_all(text.as_bytes())
                    .and_then(|()| file.sync_all())
                    .and_then(|()| file.metadata())
                    .and_then(|meta| {
                        check_file_meta(&meta, &tmp)
                            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
                        if meta.len() != text.len() as u64 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "temp store size mismatch",
                            ));
                        }
                        Ok(())
                    });
                drop(file);
                if let Err(e) = write {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(format!("could not write {}: {e}", tmp.display()));
                }
                // The parent and destination must be exactly
                // what was checked before the temp was written.
                let recheck = check_ancestors(parent, false)
                    .and_then(|id| {
                        if id == parent_id {
                            dest_identity(path)
                        } else {
                            Err("launcher store parent changed during save; refusing".into())
                        }
                    })
                    .and_then(|id| {
                        if id == dest_id {
                            Ok(())
                        } else {
                            Err("launcher store destination changed during save; refusing".into())
                        }
                    });
                if let Err(e) = recheck {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e);
                }
                std::fs::rename(&tmp, path).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    format!("could not save {}: {e}", path.display())
                })?;
                #[cfg(unix)]
                if let Ok(dir) = std::fs::File::open(parent) {
                    let _ = dir.sync_all();
                }
                // Prove the published file is the owner-only
                // regular file of the expected size.
                let published = dest_identity(path)?;
                let size_ok = std::fs::symlink_metadata(path)
                    .map(|md| md.len() == text.len() as u64)
                    .unwrap_or(false);
                if published.is_none() || !size_ok {
                    return Err(format!(
                        "launcher store {} did not publish as expected",
                        path.display()
                    ));
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = e.to_string();
                continue;
            }
            Err(e) => return Err(format!("could not write {}: {e}", tmp.display())),
        }
    }
    Err(format!("could not create temp store file: {last_err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefs_roundtrip_and_apply() {
        let mut reg = Registry::with_suite();
        reg.record_launch("suite:clock", 1_797_372_330);
        reg.record_launch("suite:clock", 1_797_372_400);
        let prefs = LauncherPrefs::from_registry(StartStyle::Crabby, &reg);
        let text = prefs.serialize();
        let back = LauncherPrefs::deserialize(&text).unwrap();
        assert_eq!(back, prefs);

        let mut reg2 = Registry::with_suite();
        reg2.pinned.clear();
        back.apply_to(&mut reg2);
        assert_eq!(reg2.pinned, reg.pinned);
        assert_eq!(reg2.usage["suite:clock"].launches, 2);

        // Bad header / version refused; unknown lines ignored.
        assert!(LauncherPrefs::deserialize("style linux\n").is_err());
        assert!(LauncherPrefs::deserialize("crabby-launcher 99\n").is_err());
        let ok = LauncherPrefs::deserialize(
            "crabby-launcher 1\nfuture-record x y\nstyle crabby\npin suite:files\npin suite:files\n",
        )
        .unwrap();
        assert_eq!(ok.style, StartStyle::Crabby);
        assert_eq!(ok.pinned, vec!["suite:files"]);
    }

    #[test]
    fn start_style_slugs() {
        for style in StartStyle::ALL {
            assert_eq!(StartStyle::from_slug(style.slug()), Some(style));
        }
        assert_eq!(StartStyle::from_slug("crab"), None); // proof170: exact slug only
        assert_eq!(StartStyle::from_slug("nope"), None);
        // Host default is a convention style, never Crabby.
        assert_ne!(StartStyle::host_default(), StartStyle::Crabby);
    }

    #[test]
    fn layout_roundtrips_through_prefs_and_save_snapshot() {
        let mut reg = Registry::with_suite();
        let mut layout = StartLayout::new();
        let work = layout.create_group("Work").unwrap();
        layout.move_app("suite:files", Some(work)).unwrap();
        let prefs =
            LauncherPrefs::from_registry_with_layout(StartStyle::Linux, &reg, layout.clone());
        let back = LauncherPrefs::deserialize(&prefs.serialize()).unwrap();
        assert_eq!(back.layout, layout, "loaded layout must not be erased");
        // Re-snapshotting with the loaded layout keeps it.
        back.apply_to(&mut reg);
        let again = LauncherPrefs::from_registry_with_layout(back.style, &reg, back.layout.clone());
        assert_eq!(
            LauncherPrefs::deserialize(&again.serialize())
                .unwrap()
                .layout,
            layout
        );
    }

    #[test]
    fn hostile_ids_capped_and_cannot_inject() {
        let mut text = String::from("crabby-launcher 1\n");
        for i in 0..MAX_PINS + 10 {
            text.push_str(&format!("pin app:{i}\n"));
        }
        for i in 0..MAX_USAGE_ROWS + 10 {
            text.push_str(&format!("usage app:{i} 1 100\n"));
        }
        text.push_str(&format!("pin {}\n", "x".repeat(MAX_ID_CHARS + 1)));
        text.push_str("usage app:0 9 200\n"); // duplicate: first wins
        let prefs = LauncherPrefs::deserialize(&text).unwrap();
        assert_eq!(prefs.pinned.len(), MAX_PINS);
        assert_eq!(prefs.usage.len(), MAX_USAGE_ROWS);
        assert_eq!(prefs.usage[0].1.launches, 1);
        // Serialize-side injection: newline/space/comma ids dropped.
        let mut prefs = LauncherPrefs::default();
        prefs.pinned = vec![
            "ok:app".into(),
            "evil\npin hacked".into(),
            "has space".into(),
            "has,comma".into(),
            "ctl\u{1b}[31m".into(),
            "bidi\u{202e}app".into(),
        ];
        prefs.usage = vec![("evil\nusage x 1 1".into(), Usage::default())];
        let text = prefs.serialize();
        assert_eq!(text.matches("\npin ").count(), 1, "{text}");
        assert!(!text.contains("hacked"), "{text}");
        assert_eq!(
            LauncherPrefs::deserialize(&text).unwrap().pinned,
            vec!["ok:app"]
        );
        assert!(LauncherPrefs::deserialize(&"x".repeat(MAX_STORE_BYTES + 1)).is_err());
    }

    #[test]
    fn proof41_header_exact_fields_canonical_and_format_ids() {
        // Records before the header, a duplicate header, and a
        // header with trailing fields are not a store we wrote.
        assert!(LauncherPrefs::deserialize("pin a\ncrabby-launcher 1\n").is_err());
        assert!(LauncherPrefs::deserialize("group\tG\ta\ncrabby-launcher 1\n").is_err());
        assert!(LauncherPrefs::deserialize("crabby-launcher 1\ncrabby-launcher 1\n").is_err());
        assert!(LauncherPrefs::deserialize("crabby-launcher 1 junk\n").is_err());
        let prefs = LauncherPrefs::deserialize(
            "crabby-launcher 1\nstyle windows junk\npin good extra\npin ok\n\
             usage a +9 100\nusage b 009 100\nusage c 9 -0\nusage d 9 0100\n\
             usage e 9 100 extra\npin a\u{200b}b\npin a\u{2060}b\npin a\u{00ad}b\n",
        )
        .unwrap();
        assert_eq!(prefs.style, StartStyle::host_default());
        assert_eq!(prefs.pinned, vec!["ok"]);
        assert!(prefs.usage.is_empty(), "{:?}", prefs.usage);
        // Silent truncation past the line cap is false-complete.
        let mut big = String::from("crabby-launcher 1\n");
        for _ in 0..MAX_STORE_LINES {
            big.push_str("# filler\n");
        }
        assert!(LauncherPrefs::deserialize(&big).is_err());
    }

    #[test]
    fn default_store_path_absolute_only() {
        assert_eq!(
            default_store_path_from(Some(PathBuf::from("/xdg")), None, None, "linux"),
            Some(PathBuf::from("/xdg/crabby/launcher.txt"))
        );
        assert_eq!(
            default_store_path_from(
                Some(PathBuf::from("rel")),
                Some(PathBuf::from("rel")),
                None,
                "linux"
            ),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn guarded_load_save_symlinks_fifo_oversize_mode() {
        use std::os::unix::fs::PermissionsExt;
        let base =
            std::env::temp_dir().join(format!("crabby-launcher-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        // The store refuses group/world-writable ancestors, so
        // pin the fixture dirs owner-only instead of inheriting
        // whatever umask the test process runs under (a 0007
        // umask would otherwise make them 0770).
        for dir in [&base, &base.join("real")] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let victim = base.join("real/victim.txt");
        std::fs::write(&victim, "untouched").unwrap();
        let path = base.join("real/launcher.txt");
        // Old predictable temp name planted as symlink.
        std::os::unix::fs::symlink(&victim, base.join("real/launcher.tmp")).unwrap();
        save_prefs(&LauncherPrefs::default(), &path).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let link = base.join("link.txt");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(load_prefs(&link).is_err(), "symlinked store not read");
        std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
        assert!(save_prefs(&LauncherPrefs::default(), &base.join("linkdir/new.txt")).is_err());
        assert!(!base.join("real/new.txt").exists());
        let fifo = base.join("fifo.txt");
        if std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            assert!(load_prefs(&fifo).is_err());
        }
        let big = base.join("big.txt");
        let f = std::fs::File::create(&big).unwrap();
        f.set_len(MAX_STORE_BYTES as u64 + 1).unwrap();
        drop(f);
        assert!(load_prefs(&big).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    #[test]
    fn proof61_apply_empty_pins_clears_and_dedupes() {
        // A saved profile with every app unpinned must not
        // resurrect the default pinned set on load.
        let mut reg = Registry::with_suite();
        assert!(!reg.pinned.is_empty());
        let prefs = LauncherPrefs {
            pinned: Vec::new(),
            ..LauncherPrefs::default()
        };
        prefs.apply_to(&mut reg);
        assert!(reg.pinned.is_empty(), "{:?}", reg.pinned);
        // Duplicate pins in a hand-edited prefs value collapse.
        let prefs = LauncherPrefs {
            pinned: vec![
                "suite:files".into(),
                "suite:files".into(),
                "suite:clock".into(),
            ],
            ..LauncherPrefs::default()
        };
        prefs.apply_to(&mut reg);
        assert_eq!(reg.pinned, vec!["suite:files", "suite:clock"]);
        // A network (UNC) config base is not a local store.
        assert_eq!(
            default_store_path_from(
                None,
                None,
                Some(PathBuf::from("\\\\server\\share\\roaming")),
                "windows"
            ),
            None
        );
        assert_eq!(
            default_store_path_from(
                None,
                None,
                Some(PathBuf::from("//server/share/roaming")),
                "windows"
            ),
            None
        );
    }
}

#[cfg(test)]
mod proof137_tests {
    use super::*;
    #[test]
    fn proof137_store_exact_ascii_grammar_and_dup_style() {
        // Writer emits single ASCII spaces, no indent. Unicode/
        // tab/doubled separators are a second spelling, not a
        // record this store wrote.
        assert!(LauncherPrefs::deserialize("\u{a0}crabby-launcher 1\n").is_err());
        assert!(LauncherPrefs::deserialize("crabby-launcher\u{a0}1\n").is_err());
        assert!(LauncherPrefs::deserialize(" crabby-launcher 1\n").is_err());
        let prefs = LauncherPrefs::deserialize(
            "crabby-launcher 1\nstyle linux\nstyle windows\npin\tsuite:files\npin\u{a0}suite:clock\npin  suite:mail\n pin suite:notes\nusage suite:files  3 100\nusage suite:clock\t3\t100\npin suite:browser\n",
        )
        .unwrap();
        assert_eq!(prefs.style, StartStyle::Linux, "first style wins");
        assert_eq!(prefs.pinned, vec!["suite:browser"]);
        assert!(prefs.usage.is_empty(), "{:?}", prefs.usage);
    }
}

#[cfg(test)]
mod proof155_tests {
    use super::*;
    #[test]
    fn proof155_store_crlf_and_style_alias_not_repaired() {
        // Writer emits LF lines and the exact style slug; CRLF
        // (lines() silently strips CR) and CLI aliases/case are
        // second spellings, never repaired into records.
        assert!(LauncherPrefs::deserialize("crabby-launcher 1\r\nstyle linux\n").is_err());
        let prefs = LauncherPrefs::deserialize(
            "crabby-launcher 1\nstyle linux\r\npin suite:files\r\npin suite:clock\n",
        )
        .unwrap();
        assert_eq!(prefs.style, StartStyle::host_default());
        assert_eq!(prefs.pinned, vec!["suite:clock"]);
        for alias in ["win", "LINUX", "crab", "Windows"] {
            let prefs =
                LauncherPrefs::deserialize(&format!("crabby-launcher 1\nstyle {alias}\n")).unwrap();
            assert_eq!(prefs.style, StartStyle::host_default(), "{alias}");
        }
        let prefs = LauncherPrefs::deserialize("crabby-launcher 1\nstyle crabby\n").unwrap();
        assert_eq!(prefs.style, StartStyle::Crabby);
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_start_style_slug_exact() {
        for bad in ["win", "crab", "WINDOWS", " windows", "linux "] {
            assert_eq!(StartStyle::from_slug(bad), None, "{bad:?}");
        }
        for s in StartStyle::ALL {
            assert_eq!(StartStyle::from_slug(s.slug()), Some(s));
        }
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    #[test]
    fn depth_header_first_lf_terminated_no_blank_lines() {
        for bad in [
            "# comment\ncrabby-launcher 1\n",
            "\ncrabby-launcher 1\n",
            "crabby-launcher 1",
            "crabby-launcher 1\npin suite:files",
            "crabby-launcher 1\n\npin suite:files\n",
            "crabby-launcher 1\npin suite:files\n\n",
            "",
        ] {
            assert!(LauncherPrefs::deserialize(bad).is_err(), "{bad:?}");
        }
        assert!(LauncherPrefs::deserialize("crabby-launcher 1\n").is_ok());
        assert!(LauncherPrefs::deserialize("crabby-launcher 1\n# note\npin suite:files\n").is_ok());
    }

    #[test]
    fn depth_usage_range_first_wins_and_id_sanitizer() {
        let prefs = LauncherPrefs::deserialize(
            "crabby-launcher 1\nusage suite:files 3 100\nusage suite:files 999 200\n\
             usage suite:clock 1 -5\nusage suite:notes 1 9999999999\n\
             pin ../etc/passwd\npin -rf\npin ..\npin a/b\npin a\\b\npin suite:files\n",
        )
        .unwrap();
        assert_eq!(prefs.usage.len(), 1);
        assert_eq!(prefs.usage[0].1.launches, 3);
        assert_eq!(prefs.pinned, vec!["suite:files"]);
        for bad in ["", ".", "..", "-x", "a/b", "a\\b"] {
            assert_eq!(clean_app_id(bad), None, "{bad:?}");
        }
        // Hand-built apply: duplicates first-wins, range and
        // row caps enforced even bypassing deserialize.
        let mut reg = Registry::with_suite();
        let mut prefs = LauncherPrefs::default();
        prefs.usage = vec![
            (
                "suite:files".into(),
                Usage {
                    launches: 3,
                    last_launched_unix: 100,
                },
            ),
            (
                "suite:files".into(),
                Usage {
                    launches: 999,
                    last_launched_unix: 200,
                },
            ),
            (
                "suite:clock".into(),
                Usage {
                    launches: 1,
                    last_launched_unix: -1,
                },
            ),
        ];
        prefs.apply_to(&mut reg);
        assert_eq!(reg.usage.len(), 1);
        assert_eq!(reg.usage["suite:files"].launches, 3);
        // Serialize drops out-of-range rows instead of writing
        // a store its own loader would partially ignore.
        let text = prefs.serialize();
        assert!(!text.contains("suite:clock"), "{text}");
        assert_eq!(text.matches("usage suite:files").count(), 1, "{text}");
    }

    #[test]
    fn depth_default_base_rejects_dot_and_spoof_components() {
        for bad in [
            "/home/u/../../etc",
            "/home/./u",
            "/home/u\u{202e}x",
            "/home/u\nx",
        ] {
            assert_eq!(
                default_store_path_from(Some(PathBuf::from(bad)), None, None, "linux"),
                None,
                "{bad:?}"
            );
        }
        assert_eq!(
            default_store_path_from(Some(PathBuf::from("/home/u/.config")), None, None, "linux"),
            Some(PathBuf::from("/home/u/.config/crabby/launcher.txt"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn depth_save_load_owner_mode_hardlink_foreign_parent() {
        use std::os::unix::fs::PermissionsExt;
        // Distinct from discover's depth-test temp dir: tests
        // run in parallel in one process and must not share it.
        let base = std::env::temp_dir().join(format!(
            "crabby-launcher-persist-depth-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let set_mode = |p: &Path, mode: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        // Owner-only regardless of the process umask: the
        // store refuses group/world-writable ancestors.
        set_mode(&base, 0o700);

        // Created parents are owner-only; the store round-trips.
        let nested = base.join("new/sub/launcher.txt");
        save_prefs(&LauncherPrefs::default(), &nested).unwrap();
        assert_eq!(
            std::fs::metadata(base.join("new"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(load_prefs(&nested).is_ok());

        // Foreign existing file: save refuses, bytes untouched.
        let foreign = base.join("foreign.txt");
        std::fs::write(&foreign, "important notes\n").unwrap();
        set_mode(&foreign, 0o600);
        assert!(save_prefs(&LauncherPrefs::default(), &foreign).is_err());
        assert_eq!(
            std::fs::read_to_string(&foreign).unwrap(),
            "important notes\n"
        );

        // Group/world-accessible store: load and save refuse.
        let open = base.join("open.txt");
        save_prefs(&LauncherPrefs::default(), &open).unwrap();
        set_mode(&open, 0o644);
        assert!(load_prefs(&open).is_err());
        assert!(save_prefs(&LauncherPrefs::default(), &open).is_err());
        set_mode(&open, 0o600);
        assert!(load_prefs(&open).is_ok());

        // Hard-linked store: load and save refuse, alias intact.
        let alias = base.join("alias.txt");
        std::fs::hard_link(&open, &alias).unwrap();
        assert!(load_prefs(&open).is_err());
        assert!(save_prefs(&LauncherPrefs::default(), &open).is_err());
        std::fs::remove_file(&alias).unwrap();

        // Symlinked destination: save refuses to replace the
        // link itself, target untouched.
        let victim = base.join("victim.txt");
        std::fs::write(&victim, "keep\n").unwrap();
        set_mode(&victim, 0o600);
        let link = base.join("link.txt");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        assert!(save_prefs(&LauncherPrefs::default(), &link).is_err());
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep\n");

        // Group-writable parent: load and save refuse (another
        // user could replace the store whole).
        let shared = base.join("shared");
        std::fs::create_dir_all(&shared).unwrap();
        set_mode(&shared, 0o700);
        let in_shared = shared.join("launcher.txt");
        save_prefs(&LauncherPrefs::default(), &in_shared).unwrap();
        set_mode(&shared, 0o775);
        assert!(load_prefs(&in_shared).is_err());
        assert!(save_prefs(&LauncherPrefs::default(), &in_shared).is_err());
        assert!(save_prefs(&LauncherPrefs::default(), &shared.join("new.txt")).is_err());
        set_mode(&shared, 0o700);

        // No file name / empty path refused before any write.
        assert!(save_prefs(&LauncherPrefs::default(), Path::new("")).is_err());
        assert!(save_prefs(&LauncherPrefs::default(), &base).is_err());
        assert!(load_prefs(Path::new("")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn group_name_case_duplicates_first_wins_pinned() {
        // cleaned_layout path (serialize): the first group
        // with a given ASCII-folded name wins.
        let mut prefs = LauncherPrefs::default();
        prefs.layout.groups = vec![
            crate::start::PinGroup {
                name: "Work".into(),
                app_ids: vec!["suite:files".into()],
            },
            crate::start::PinGroup {
                name: "WORK".into(),
                app_ids: vec!["suite:clock".into()],
            },
        ];
        let text = prefs.serialize();
        assert_eq!(text.matches("group\t").count(), 1, "{text}");
        let back = LauncherPrefs::deserialize(&text).unwrap();
        assert_eq!(back.layout.groups.len(), 1);
        assert_eq!(back.layout.groups[0].name, "Work");
        // Deserialize path: a second case-variant group line
        // is dropped, the first is kept.
        let store =
            "crabby-launcher 1\nstyle linux\ngroup\tWork\tsuite:files\ngroup\twork\tsuite:clock\n";
        let prefs = LauncherPrefs::deserialize(store).unwrap();
        assert_eq!(prefs.layout.groups.len(), 1);
        assert_eq!(prefs.layout.groups[0].app_ids, vec!["suite:files"]);
    }
}
