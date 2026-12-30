//! Semantic agent API: a UI-free facade over the search
//! engine, following the suite pattern (crabby-clipboard /
//! crabby-services): explicit permissions, confirmation for
//! destructive actions, an audit entry for every execute
//! attempt, and undo where the action is reversible.
//!
//! Honesty rules enforced here, not just documented:
//! - Executing a catalog item (app/setting/system action/file
//!   open) returns a validated [`HostPlan`] for the overlay
//!   host to perform, with `wired: false` from the library
//!   itself; it never claims the thing happened until the
//!   host spawns/opens it and reports back.
//! - Clipboard results are excluded unless the caller holds
//!   `can_read_clipboard`; sensitive-looking entries stay
//!   masked even then unless `can_read_sensitive`.
//! - Saved searches (`list_saved_searches` /
//!   `save_saved_search` / `delete_saved_search`) operate on
//!   the shared store handle the host wired in; without one
//!   they refuse as not wired. Save/delete need
//!   `can_execute` plus confirmation, are undoable, and
//!   audit counts only — never the saved query text.
//! - Library facade only, not a network endpoint.
//! - Session bounds: a shared `SessionQuota` (request/mutation
//!   caps + grant expiry, `crabby-agent-types`) is enforced on
//!   query/execute/undo, query text and result limits are
//!   capped, and the in-memory audit ring is bounded — a
//!   runaway caller cannot loop or grow state without limit.

use crabby_agent_types::SessionQuota;

use crate::explain::{
    explain_query as explain_model_query, facet_counts, group_results, suggest_corrections,
};
use crate::federation::{
    candidates_from_search_items, plan_federation, plan_forget, sanitize_label, sanitize_query,
    Caps, ForgetScope, PrivacyPolicy, Source, MAX_FED_CANDIDATES,
};
use crate::index_maintenance::{
    assess_index_health, plan_index_maintenance, MaintenanceConditions, MaintenancePolicy,
    RootState,
};
use crate::model::{Category, Engine, ItemAction, ScoredItem, SourceStatus};
use crate::query_recovery::{recovery_report, Severity};
use crate::smart_folder::{
    evaluate_smart_folder, preset_smart_folders, validate_smart_folder, FileEntry, SmartFolder,
};

/// Bounds enforced regardless of host configuration.
pub const MAX_QUERY_CHARS: usize = 512;
pub const MAX_QUERY_LIMIT: usize = 100;
/// Aligned with `model::MAX_ITEM_ID_CHARS`: every id a
/// query can show is an id execute will accept.
pub const MAX_EXECUTE_ID_CHARS: usize = 2_048;
pub const MAX_AUDIT_ENTRIES: usize = 10_000;
pub const MAX_UNDO_ENTRIES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AgentPermissions {
    pub can_query: bool,
    pub can_execute: bool,
    pub can_read_clipboard: bool,
    pub can_read_sensitive: bool,
    pub require_confirmation: bool,
}

impl Default for AgentPermissions {
    fn default() -> Self {
        Self {
            can_query: true,
            can_execute: false,
            can_read_clipboard: false,
            can_read_sensitive: false,
            require_confirmation: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub at_unix: i64,
    pub action: String,
    pub detail: String,
    pub ok: bool,
    pub undo_note: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionInfo {
    pub name: &'static str,
    pub description: &'static str,
    pub allowed: bool,
    pub requires_confirmation: bool,
    pub reason: String,
}

/// What an agent sees of a result. Clipboard text is masked
/// unless permitted; `status` carries the honest source label.
#[derive(Clone, Debug, PartialEq)]
pub struct ResultView {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub category: String,
    pub provider: String,
    pub status: String,
    pub score: i32,
    pub verb: String,
    pub wired: bool,
    /// Enter yields a validated host plan the host performs
    /// (launch/open/settings/system action).
    pub host_plan: bool,
    pub destructive: bool,
}

/// A host-executable plan for an action the library itself
/// must not perform (spawning apps, opening paths, system
/// actions). The overlay host executes it; a library caller
/// that ignores it has honestly done nothing (`wired: false`
/// until the host reports success).
#[derive(Clone, Debug, PartialEq)]
pub enum HostPlan {
    /// Try each argv in order until one spawns.
    SpawnChain {
        description: String,
        argv_chain: Vec<Vec<String>>,
    },
    /// Permanently delete the contents of the trash dirs
    /// (destructive; confirmation already gated upstream).
    EmptyTrash { dirs: Vec<String> },
    /// Create the first free `New Folder` name under `parent`.
    CreateFolder { parent: String },
}

impl HostPlan {
    pub fn describe(&self) -> String {
        match self {
            HostPlan::SpawnChain { description, .. } => description.clone(),
            HostPlan::EmptyTrash { .. } => "Empty the trash".into(),
            HostPlan::CreateFolder { parent } => format!("Create a new folder in {parent}"),
        }
    }
}

/// Settings pages the shell resolver accepts: every mirrored
/// core page id plus the legacy category slugs
/// (`crate::settings_catalog`); a page outside that catalog is
/// not one this overlay may ask Shell to open.
/// Suite catalog id -> installed binary. `files` is the one
/// whose binary is not `crabby-<id>`; anything outside this
/// table is not a suite app and never reaches argv.
const SUITE_PROGRAMS: &[(&str, &str)] = &[
    ("files", "crabbyfiles"),
    ("terminal", "crabby-terminal"),
    ("text-editor", "crabby-text-editor"),
    ("calculator", "crabby-calculator"),
    ("clipboard", "crabby-clipboard"),
    ("notes", "crabby-notes"),
    ("calendar", "crabby-calendar"),
    ("clock", "crabby-clock"),
    ("paint", "crabby-paint"),
    ("image-viewer", "crabby-image-viewer"),
    ("media", "crabby-media"),
    ("browser", "crabby-browser"),
    ("mail", "crabby-mail"),
    ("pdf", "crabby-pdf"),
    ("archive", "crabby-archive"),
    ("backup", "crabby-backup"),
    ("task-manager", "crabby-task-manager"),
    ("store", "crabby-store"),
    ("security", "crabby-security"),
    ("shell", "crabby-shell"),
];

/// Absolute paths only (POSIX, Windows drive, UNC): the scan/
/// index/enumeration only ever produce absolute paths, so a
/// relative or `~` path is fixture or hostile data.
fn valid_absolute_path(s: &str) -> bool {
    if s.is_empty()
        || s.len() > 4096
        || s.chars()
            .any(|c| c.is_control() || crate::model::is_format_char(c))
    {
        return false;
    }
    let b = s.as_bytes();
    s.starts_with('/')
        || s.starts_with("\\\\")
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/'))
}

fn valid_program(s: &str) -> bool {
    // Bare program name only: no path, no flag-shaped or
    // dot-segment argv[0].
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with(['-', '.'])
        && !s.contains(['/', '\\'])
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

fn valid_home(home: &str) -> bool {
    valid_absolute_path(home) && !home.split(['/', '\\']).any(|seg| seg == "..")
}

/// Sanitise agent-visible text (titles, subtitles, provider
/// labels, notes, names): strip control/bidi/zero-width/tag
/// characters, fold whitespace, cap length. Empty becomes
/// the caller's fallback so a hostile label cannot render
/// as a blank or spoofed row.
fn sanitize_text(raw: &str, max_chars: usize, fallback: &str) -> String {
    sanitize_label(raw, max_chars).unwrap_or_else(|| fallback.to_string())
}

/// Audit/error-safe form of a result id. Path-bearing,
/// sensitive-named, clipboard/saved/calculator ids (whose
/// payload is the user's text) and over-long ids are
/// redacted to their prefix; plain catalog ids pass through.
fn audit_id(id: &str) -> String {
    let prefix = id.split(':').next().unwrap_or("result");
    let prefix_ok = !prefix.is_empty()
        && prefix.len() <= 32
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    let redact = !prefix_ok
        || crate::char_count_exceeds(id, 96)
        || id.contains(['/', '\\'])
        || matches!(prefix, "clipboard" | "saved" | "calculator" | "convert")
        || crabby_agent_types::is_sensitive_file_name(id)
        || crate::providers::looks_sensitive(id);
    if redact {
        format!("{}:redacted", if prefix_ok { prefix } else { "result" })
    } else {
        sanitize_text(id, 96, "result:redacted")
    }
}

/// Unique target meta value: duplicated keys with different
/// values are ambiguity, not first-wins.
fn meta_unique<'a>(meta: &'a [(String, String)], key: &str) -> Option<Option<&'a str>> {
    let mut found: Option<&str> = None;
    for (k, v) in meta {
        if k == key {
            match found {
                None => found = Some(v),
                Some(prev) if prev != v => return None,
                _ => {}
            }
        }
    }
    Some(found)
}

fn valid_launch_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && !id.starts_with(['-', '.'])
        && !id.contains(['/', '\\'])
        && !id
            .chars()
            .any(|c| c.is_control() || crate::model::is_format_char(c) || c.is_whitespace())
        && !id.split('.').any(|seg| seg.is_empty())
}

/// Generic shells/interpreters/utilities a bare Program meta
/// may never name, even when it matches the app id: launching
/// "sh" is not launching an app.
fn dangerous_program(program: &str) -> bool {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    let stem = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".com"))
        .or_else(|| base.strip_suffix(".bat"))
        .or_else(|| base.strip_suffix(".cmd"))
        .unwrap_or(&base);
    // Versioned spellings name the same interpreter:
    // python3.11, ruby3.2, perl5, php8.2, lua5.4, node18.
    // Judge the stem with trailing version digits/dots (and
    // the Windows pythonw launcher suffix) stripped too.
    let unversioned = stem.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let unversioned = unversioned.strip_suffix('w').unwrap_or(unversioned);
    let stem = if unversioned.is_empty() {
        stem
    } else {
        unversioned
    };
    matches!(
        stem,
        "sh" | "bash"
            | "zsh"
            | "fish"
            | "dash"
            | "ksh"
            | "csh"
            | "tcsh"
            | "env"
            | "sudo"
            | "doas"
            | "su"
            | "rm"
            | "dd"
            | "chmod"
            | "chown"
            | "curl"
            | "wget"
            | "nc"
            | "ncat"
            | "socat"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "node"
            | "php"
            | "lua"
            | "osascript"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "xdg-open"
            | "gio"
            | "open"
            | "systemctl"
            | "loginctl"
            | "shutdown"
            | "reboot"
            | "poweroff"
            | "halt"
            | "mkfs"
            | "fdisk"
            | "diskutil"
            | "reg"
            | "regedit"
            | "rundll32"
            | "mshta"
            | "wscript"
            | "cscript"
            | "explorer"
            | "kill"
            | "killall"
            | "pkill"
            | "wsl"
            | "busybox"
            | "java"
            | "dotnet"
            | "ssh"
            | "openssl"
            | "awk"
            | "gawk"
            | "mawk"
            | "find"
            | "xargs"
            | "tclsh"
            | "wish"
            | "groovy"
            | "julia"
            | "rscript"
            | "nu"
            | "elvish"
            | "xonsh"
            | "setpriv"
            | "dbus-launch"
            | "npx"
            | "uvx"
            | "deno"
            | "bun"
    ) || stem.starts_with("python")
        || stem.starts_with("mkfs.")
}

/// Lexically normalise an absolute path (`.`/`..` segments,
/// both separators). `None` when it is not absolute, escapes
/// its root, or carries control/format characters. Purely
/// lexical: symlinks are the host's concern, but a `..`
/// walk into a sensitive directory is judged on the
/// normalised target, not the spelling.
fn normalize_absolute_path(path: &str) -> Option<String> {
    if !valid_absolute_path(path) {
        return None;
    }
    let windows =
        path.len() >= 3 && path.as_bytes()[0].is_ascii_alphabetic() && path.as_bytes()[1] == b':';
    let unc = path.starts_with("\\\\");
    let root = if windows {
        format!("{}:\\", &path[..1])
    } else if unc {
        "\\\\".to_string()
    } else {
        "/".to_string()
    };
    let rest = if windows { &path[2..] } else { path };
    let mut segments: Vec<&str> = Vec::new();
    for seg in rest.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            _ => segments.push(seg),
        }
    }
    if segments.is_empty() {
        return Some(root);
    }
    if windows || unc {
        Some(format!("{root}{}", segments.join("\\")))
    } else {
        Some(format!("/{}", segments.join("/")))
    }
}

/// Executable/script/installer targets xdg-open/gio/open
/// would run rather than display. Opening a document is
/// search's job; running a program goes through LaunchApp
/// validation, never through a file row.
fn executable_target(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let leaf = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    // Windows association strips trailing dots/spaces and
    // resolves alternate data streams: `evil.exe.`,
    // `evil.exe ` and `evil.exe::$DATA` all run evil.exe.
    let leaf = leaf.trim_end_matches(['.', ' ']);
    let leaf = leaf.split("::$").next().unwrap_or(leaf);
    let leaf = leaf.trim_end_matches(['.', ' ']);
    if let Some((_, ext)) = leaf.rsplit_once('.') {
        if matches!(
            ext,
            "desktop"
                | "app"
                | "exe"
                | "msi"
                | "bat"
                | "cmd"
                | "ps1"
                | "sh"
                | "bash"
                | "zsh"
                | "fish"
                | "com"
                | "scr"
                | "jar"
                | "dmg"
                | "pkg"
                | "deb"
                | "rpm"
                | "appimage"
                | "run"
                | "bin"
                | "elf"
                | "vbs"
                | "js"
                | "jse"
                | "wsf"
                | "lnk"
                | "url"
                | "scpt"
                | "workflow"
                | "command"
                | "action"
                | "msc"
                | "cpl"
                | "reg"
                | "inf"
                | "gadget"
                | "hta"
                | "vbe"
                | "msp"
                | "wsh"
                | "scf"
                | "pif"
                | "application"
                | "xbap"
        ) {
            return true;
        }
    }
    // Extensionless binaries in bin directories.
    let segments: Vec<&str> = lower.split(['/', '\\']).collect();
    segments.len() >= 2
        && matches!(segments[segments.len() - 2], "bin" | "sbin")
        && !leaf.contains('.')
}

/// Build the host plan for an item action. `meta` is the
/// item preview metadata (installed apps carry Program/Entry).
/// `home` anchors trash/new-folder/terminal. Returns `None`
/// for actions the library handles itself or refuses.
///
/// Launch targets are bound to the app id: a suite id never
/// accepts Entry/Program meta overrides, a `.desktop` entry
/// must live in an `applications` directory with a stem
/// matching the id, a bare Program must match the id (or its
/// last dotted segment) and never name a shell/interpreter.
/// OpenPath targets are normalised, and sensitive or
/// executable targets are refused.
pub fn host_plan(action: &ItemAction, meta: &[(String, String)], home: &str) -> Option<HostPlan> {
    let argv = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    match action {
        ItemAction::LaunchApp(id) => {
            if !valid_launch_id(id) {
                return None;
            }
            let entry = meta_unique(meta, "Entry")?;
            let program = meta_unique(meta, "Program")?;
            // Suite catalog id -> installed binary (allowlist;
            // `files` launches `crabbyfiles`, not `crabby-files`).
            // Meta overrides on a suite id are refused whole:
            // the displayed app and the spawned program must
            // be the same thing.
            if let Some((_, suite_program)) =
                SUITE_PROGRAMS.iter().find(|(suite_id, _)| suite_id == id)
            {
                if entry.is_some() || program.is_some() {
                    return None;
                }
                return Some(HostPlan::SpawnChain {
                    description: format!("Launch Crabby app {id}"),
                    argv_chain: vec![vec![suite_program.to_string()]],
                });
            }
            if let Some(entry) = entry {
                // An entry that fails validation never falls
                // back to Program: that fallback was the
                // override path.
                let normalized = normalize_absolute_path(entry)?;
                let lower = normalized.to_ascii_lowercase();
                let segments: Vec<&str> = normalized.split(['/', '\\']).collect();
                let leaf = segments.last().copied().unwrap_or("");
                if lower.ends_with(".desktop") {
                    let stem = leaf.strip_suffix(".desktop").unwrap_or(leaf);
                    let parent = segments.get(segments.len().wrapping_sub(2)).copied();
                    // Known application-entry roots only: a
                    // planted `applications/` tree in a
                    // download/temp dir is not an installed app.
                    let home_norm = normalize_absolute_path(home).unwrap_or_default();
                    let known_root = ["/usr/", "/var/lib/flatpak/", "/var/lib/snapd/", "/opt/"]
                        .iter()
                        .any(|root| normalized.starts_with(root))
                        || (!home_norm.is_empty()
                            && normalized.starts_with(&format!("{home_norm}/.local/share/")));
                    if stem != id || parent != Some("applications") || !known_root {
                        return None;
                    }
                    return Some(HostPlan::SpawnChain {
                        description: format!("Launch {id}"),
                        argv_chain: vec![vec!["gio".into(), "launch".into(), normalized]],
                    });
                }
                if lower.ends_with(".app") {
                    let stem = leaf.strip_suffix(".app").unwrap_or(leaf);
                    let parent = segments.get(segments.len().wrapping_sub(2)).copied();
                    let last_segment = id.rsplit('.').next().unwrap_or(id);
                    let home_norm = normalize_absolute_path(home).unwrap_or_default();
                    let known_root = normalized.starts_with("/Applications/")
                        || (!home_norm.is_empty()
                            && normalized.starts_with(&format!("{home_norm}/Applications/")));
                    if parent != Some("Applications")
                        || !known_root
                        || !(stem.eq_ignore_ascii_case(id)
                            || stem.eq_ignore_ascii_case(last_segment))
                    {
                        return None;
                    }
                    return Some(HostPlan::SpawnChain {
                        description: format!("Launch {id}"),
                        argv_chain: vec![vec!["open".into(), "-a".into(), normalized]],
                    });
                }
                return None;
            }
            if let Some(program) = program {
                let last_segment = id.rsplit('.').next().unwrap_or(id);
                if !valid_program(program)
                    || dangerous_program(program)
                    || !(program == id || program.eq_ignore_ascii_case(last_segment))
                {
                    return None;
                }
                return Some(HostPlan::SpawnChain {
                    description: format!("Launch {id} ({program})"),
                    argv_chain: vec![vec![program.to_string()]],
                });
            }
            None
        }
        ItemAction::OpenPath(path) => {
            let normalized = normalize_absolute_path(path)?;
            if crabby_agent_types::is_sensitive_file_name(&normalized)
                || executable_target(&normalized)
            {
                return None;
            }
            // Folders open in CrabbyFiles only (a Kind meta
            // that lies about a file must not reach xdg-open
            // through the folder chain); files open in their
            // default app, with CrabbyFiles --select as the
            // suite-native fallback.
            let kind = meta_unique(meta, "Kind")?;
            let argv_chain = if kind == Some("Folder") {
                vec![vec!["crabbyfiles".into(), normalized.clone()]]
            } else {
                vec![
                    vec!["xdg-open".into(), normalized.clone()],
                    vec!["gio".into(), "open".into(), normalized.clone()],
                    vec!["open".into(), normalized.clone()],
                    vec!["crabbyfiles".into(), format!("--select={normalized}")],
                ]
            };
            Some(HostPlan::SpawnChain {
                description: format!("Open {}", sanitize_text(&normalized, 512, "result")),
                argv_chain,
            })
        }
        ItemAction::OpenSetting(slug) => {
            if !crate::settings_catalog::is_openable_settings_page(slug) {
                return None;
            }
            Some(HostPlan::SpawnChain {
                description: format!("Open Settings page {slug}"),
                argv_chain: vec![vec![
                    "crabby-shell".into(),
                    format!("--open-settings=crabby-settings://{slug}"),
                ]],
            })
        }
        ItemAction::RunAction(id) => match id.as_str() {
            "lock-screen" => Some(HostPlan::SpawnChain {
                description: "Lock the screen".into(),
                argv_chain: vec![
                    argv(&["loginctl", "lock-session"]),
                    argv(&["xdg-screensaver", "lock"]),
                ],
            }),
            "sleep" => Some(HostPlan::SpawnChain {
                description: "Suspend the system".into(),
                argv_chain: vec![argv(&["systemctl", "suspend"])],
            }),
            "restart" => Some(HostPlan::SpawnChain {
                description: "Restart the system".into(),
                argv_chain: vec![argv(&["systemctl", "reboot"])],
            }),
            "shut-down" => Some(HostPlan::SpawnChain {
                description: "Shut down the system".into(),
                argv_chain: vec![argv(&["systemctl", "poweroff"])],
            }),
            "screenshot" => {
                if !valid_home(home) {
                    return None;
                }
                let home = normalize_absolute_path(home)?;
                let shot = format!("{home}/Pictures/crabby-screenshot.png");
                Some(HostPlan::SpawnChain {
                    description: "Take a screenshot to ~/Pictures/crabby-screenshot.png".into(),
                    argv_chain: vec![
                        vec!["grim".into(), shot.clone()],
                        vec!["scrot".into(), shot.clone()],
                        vec!["import".into(), "-window".into(), "root".into(), shot],
                    ],
                })
            }
            "open-terminal-here" => Some(HostPlan::SpawnChain {
                description: "Open a terminal".into(),
                argv_chain: vec![
                    vec!["crabby-terminal".into()],
                    vec!["xterm".into()],
                    vec!["gnome-terminal".into()],
                    vec!["konsole".into()],
                    vec!["alacritty".into()],
                    vec!["kitty".into()],
                    vec!["foot".into()],
                ],
            }),
            "empty-trash" if valid_home(home) => {
                let home = normalize_absolute_path(home)?;
                Some(HostPlan::EmptyTrash {
                    dirs: vec![
                        format!("{home}/.local/share/Trash/files"),
                        format!("{home}/.local/share/Trash/info"),
                    ],
                })
            }
            "new-folder" if valid_home(home) => Some(HostPlan::CreateFolder {
                parent: normalize_absolute_path(home)?,
            }),
            _ => None,
        },
        ItemAction::CopyText(_) | ItemAction::ApplySavedSearch(_) | ItemAction::Info => None,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Execution {
    pub id: String,
    /// True only when the action really happened.
    pub wired: bool,
    pub message: String,
    /// Text the host should put on the clipboard, if any.
    pub copy_text: Option<String>,
    /// Theme the host should switch to, if any.
    pub theme: Option<String>,
    /// Query the host should put in the search field, if any
    /// (applying a saved search). Applying it executes
    /// nothing by itself; the host re-runs the search.
    pub apply_query: Option<String>,
    pub undoable: bool,
    /// Host-executable plan (launch/open/system action), if
    /// any. The library never spawns; the host does.
    pub host_plan: Option<HostPlan>,
}

/// Leap-12 federation plan as an agent may see it: ranked
/// rows the planner itself returned, suppression counts only
/// for private/opted-out candidates (never their titles), and
/// the local-only history recording decision.
#[derive(Clone, Debug, PartialEq)]
pub struct FederationResultView {
    pub source: String,
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub score: i32,
    pub tier: String,
    pub pinned: bool,
    pub merged_sources: Vec<String>,
    pub accessibility_label: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct FederationView {
    pub query: String,
    pub query_truncated: bool,
    pub query_stripped: usize,
    pub results: Vec<FederationResultView>,
    pub duplicates_removed: usize,
    pub suppressed_private: usize,
    pub suppressed_by_policy: usize,
    pub record_query: bool,
    pub record_selection: bool,
}

/// Clear/forget plan view: step labels and a history entry
/// count only; history contents are never exposed.
#[derive(Clone, Debug, PartialEq)]
pub struct ForgetPlanView {
    pub steps: Vec<String>,
    pub requires_confirmation: bool,
    pub local_only: bool,
    pub history_entries: usize,
    pub reason: String,
}

/// Leap-13 index-maintenance plan as an agent may see it:
/// per-root action/reason/estimates over caller-supplied
/// root statistics. The facade walks no filesystem, opens
/// no index, and deletes nothing; labels are the caller's
/// own root labels echoed back.
#[derive(Clone, Debug, PartialEq)]
pub struct RootPlanView {
    pub label: String,
    pub kind: String,
    pub action: String,
    pub priority: i64,
    pub estimated_files: u64,
    pub estimated_ms: u64,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct IndexMaintenanceView {
    pub roots: Vec<RootPlanView>,
    pub health_score: u32,
    pub health_grade: String,
    pub health_notes: Vec<String>,
    pub warnings: Vec<String>,
    pub planned_files: u64,
    pub planned_estimated_ms: u64,
    pub next_run_at: Option<i64>,
}

/// Leap-14 smart-folder evaluation as an agent may see it:
/// matches over caller-supplied entries with the criteria
/// each match satisfied. The facade walks no filesystem and
/// creates no folder; paths echoed are the caller's own.
#[derive(Clone, Debug, PartialEq)]
pub struct SmartFolderMatchView {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub size_bytes: u64,
    pub modified_unix: i64,
    pub matched: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct SmartFolderView {
    pub valid: bool,
    pub errors: Vec<String>,
    pub matches: Vec<SmartFolderMatchView>,
    pub matched_total: usize,
    pub scanned: usize,
    pub truncated_entries: usize,
    pub invalid_entries: usize,
    pub counts_by_kind: Vec<(String, usize)>,
    pub total_size_bytes: u64,
    pub summary: String,
}

/// One query diagnostic as an agent may see it: the caller's
/// own token echoed back sanitised, plus the rewritten fix
/// when the recovery model has an obvious one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticView {
    pub kind: String,
    pub severity: String,
    pub token: String,
    pub message: String,
    pub fix: Option<String>,
}

/// One zero-result widening rewrite. Built only from the
/// caller's own tokens; running it is the caller's choice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelaxationView {
    pub label: String,
    pub query: String,
    pub changed: Vec<String>,
}

/// One typo correction. The correction word comes only from
/// a title the caller is permitted to see (see
/// [`AgentApi::explain_query`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuggestionView {
    pub query: String,
    pub mistyped: String,
    pub correction: String,
    pub distance: usize,
}

/// Query explanation + recovery as an agent may see it:
/// how the query parses, facet/group counts over the results
/// the caller is permitted to see, diagnostics always, and
/// relaxations + typo suggestions only on zero visible
/// results. Counts are over at most
/// [`MAX_EXPLAIN_RESULTS`] visible results;
/// `results_capped` says when that bound was hit, so a
/// capped count is never presented as a total.
#[derive(Clone, Debug, PartialEq)]
pub struct ExplainView {
    pub summary: String,
    pub scope: Option<String>,
    pub terms: Vec<String>,
    pub phrases: Vec<String>,
    pub exclusions: Vec<String>,
    pub operators: Vec<(String, String)>,
    pub is_browse: bool,
    pub conversion: Option<String>,
    pub result_count: usize,
    pub results_capped: bool,
    /// (category label, visible count), every category,
    /// zeros included. Clipboard is 0 without
    /// `can_read_clipboard`, never its real count.
    pub facets: Vec<(String, usize)>,
    /// (category label, visible count, top score) in the
    /// grouped order the overlay sections would use.
    pub groups: Vec<(String, usize, Option<i32>)>,
    pub diagnostics: Vec<DiagnosticView>,
    pub relaxations: Vec<RelaxationView>,
    pub suggestions: Vec<SuggestionView>,
    pub recovery_summary: String,
}

/// One saved search as an agent may see it. The query is
/// the user's own saved text, returned only to a caller
/// holding `can_query` (and masked by the sensitive rules
/// on the query path when it looks like a credential).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSearchView {
    pub name: String,
    pub query: String,
    pub created_unix: i64,
    pub last_run_unix: i64,
    pub run_count: u32,
}

/// Saved-searches store as an agent may see it: honest
/// status/note plus the entries, most recently run first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSearchesView {
    pub status: String,
    pub note: String,
    pub searches: Vec<SavedSearchView>,
}

/// Visible results the explain verb counts over. Deeper than
/// a query page so facets are meaningful, still bounded.
pub const MAX_EXPLAIN_RESULTS: usize = 1_000;

enum Undo {
    RestoreHistory(crate::model::History),
    RestoreSavedSearches(
        crate::saved_searches::SavedSearches,
        crate::file_search::SavedSearchStore,
    ),
}

pub struct AgentApi {
    engine: Engine,
    permissions: AgentPermissions,
    /// Shared saved-searches store, when the host wired one
    /// (same handle the provider renders). `None` = the
    /// saved-search verbs refuse as not wired.
    saved: Option<crate::saved_searches::SavedSearches>,
    quota: SessionQuota,
    requests_done: u64,
    mutations_done: u64,
    audit: Vec<AuditEntry>,
    undo_stack: Vec<Undo>,
    max_seen_now: i64,
}

impl AgentApi {
    pub fn new(engine: Engine, permissions: AgentPermissions) -> Self {
        Self {
            engine,
            permissions,
            saved: None,
            quota: SessionQuota::default(),
            requests_done: 0,
            mutations_done: 0,
            audit: Vec::new(),
            undo_stack: Vec::new(),
            max_seen_now: i64::MIN,
        }
    }

    pub fn permissions(&self) -> AgentPermissions {
        self.permissions
    }

    /// Overlay/host read paths, permission-gated like query:
    /// the engine itself is not exposed, so a holder cannot
    /// bypass clipboard/sensitive filtering.
    pub fn overlay_search(
        &self,
        query: &str,
        filter: Option<Category>,
        limit: usize,
        now: i64,
    ) -> Vec<ScoredItem> {
        if !self.permissions.can_query {
            return Vec::new();
        }
        self.engine.search_filtered(
            query,
            filter,
            limit.min(MAX_QUERY_LIMIT * 10),
            now,
            !self.permissions.can_read_clipboard,
            !self.permissions.can_read_sensitive,
        )
    }

    pub fn suggestion_titles(&self, scope: Option<Category>) -> Vec<String> {
        if !self.permissions.can_query {
            return Vec::new();
        }
        self.engine.suggestion_titles(scope)
    }

    pub fn provider_notes(&self) -> Vec<(String, SourceStatus, String)> {
        self.engine.provider_notes()
    }

    pub fn history_serialized(&self) -> String {
        self.engine.history.serialize()
    }

    /// Tighten (or, with `SessionQuota::unlimited`, explicitly
    /// lift) the session caps. Host-only: an agent argument can
    /// never reach this.
    pub fn with_quota(mut self, quota: SessionQuota) -> Self {
        self.quota = quota;
        self
    }

    pub fn quota(&self) -> SessionQuota {
        self.quota
    }

    /// Wire the shared saved-searches store (the same handle
    /// given to the provider assembly). Host-only, like
    /// `with_quota`: an agent argument can never reach this.
    pub fn with_saved_searches(mut self, saved: crate::saved_searches::SavedSearches) -> Self {
        self.saved = Some(saved);
        self
    }

    pub fn saved_searches(&self) -> Option<crate::saved_searches::SavedSearches> {
        self.saved.clone()
    }

    /// Charge one request against the quota. Refusals still
    /// charge a request (probing the cap is not free), matching
    /// the core file facade.
    fn charge(&mut self, mutating: bool, now: i64) -> Result<(), String> {
        // Caller-supplied time must not rewind past a grant
        // expiry already observed.
        self.max_seen_now = self.max_seen_now.max(now);
        let now = self.max_seen_now;
        let verdict = self
            .quota
            .check(self.requests_done, self.mutations_done, mutating, now);
        self.requests_done = self.requests_done.saturating_add(1);
        if mutating && verdict.is_ok() {
            self.mutations_done = self.mutations_done.saturating_add(1);
        }
        verdict.map_err(|e| e.to_string())
    }

    /// Charge a request and verify mutation quota remains,
    /// without consuming it: a refused operation (no
    /// confirmation, query-only, not wired, nothing to undo)
    /// must not burn the mutation budget a later confirmed
    /// operation needs. Call `commit_mutation` only once
    /// the mutation actually happened.
    fn charge_mutation_request(&mut self, now: i64) -> Result<(), String> {
        self.max_seen_now = self.max_seen_now.max(now);
        let now = self.max_seen_now;
        let verdict = self
            .quota
            .check(self.requests_done, self.mutations_done, true, now);
        self.requests_done = self.requests_done.saturating_add(1);
        verdict.map_err(|e| e.to_string())
    }

    fn commit_mutation(&mut self) {
        self.mutations_done = self.mutations_done.saturating_add(1);
    }

    fn log(&mut self, now: i64, action: &str, detail: String, ok: bool, undo: &str) {
        // Audit details carry caller-supplied ids: strip
        // control characters so an id cannot forge log lines,
        // and bound the length.
        // Scrub path-bearing / sensitive-looking tokens as
        // well as control/format characters: audit details
        // must not become a side channel for ids the query
        // path masked.
        let detail: String = detail
            .split_whitespace()
            .map(|token| {
                if token.contains(['/', '\\'])
                    || crate::providers::looks_sensitive(token)
                    || crabby_agent_types::is_sensitive_file_name(token)
                {
                    audit_id(token.trim_end_matches(':'))
                } else {
                    token
                        .chars()
                        .map(|c| {
                            if c.is_control() || crate::model::is_format_char(c) {
                                ' '
                            } else {
                                c
                            }
                        })
                        .collect()
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(512)
            .collect();
        if self.audit.len() >= MAX_AUDIT_ENTRIES {
            // Bounded ring: oldest dropped, never unbounded growth.
            self.audit.drain(..self.audit.len() - MAX_AUDIT_ENTRIES + 1);
        }
        self.audit.push(AuditEntry {
            at_unix: now,
            action: action.to_string(),
            detail,
            ok,
            undo_note: undo.to_string(),
        });
    }

    fn view(&self, scored: &ScoredItem) -> ResultView {
        let item = &scored.item;
        // Any sensitive item is masked, not only clipboard
        // ones, and the subtitle is masked with the title:
        // subtitles carry paths and previews that can leak
        // exactly what the title mask was hiding. (Query
        // normally excludes sensitive items entirely without
        // the permission; this is defence in depth.)
        let mask = (item.sensitive
            || crate::providers::looks_sensitive(&item.title)
            || crate::providers::looks_sensitive(&item.subtitle)
            || crate::providers::looks_sensitive(&item.id))
            && !self.permissions.can_read_sensitive;
        ResultView {
            // Ids can be path-bearing (files:/…/credentials.json):
            // mask them with the title, or the mask leaks.
            id: if mask {
                "sensitive:hidden".into()
            } else {
                item.id.clone()
            },
            title: if mask {
                "Sensitive entry (hidden)".into()
            } else {
                sanitize_text(&item.title, 512, "Untitled result")
            },
            subtitle: if mask {
                "Hidden without the sensitive-content permission".into()
            } else {
                sanitize_text(&item.subtitle, 1_024, "")
            },
            category: item.category.singular().to_string(),
            provider: sanitize_text(&item.provider, 128, "Unknown provider"),
            status: item.status.label().to_string(),
            score: scored.score,
            verb: item.action.verb().to_string(),
            wired: item.action.is_wired(),
            host_plan: !mask
                && host_plan(
                    &item.action,
                    &item.preview.meta,
                    &std::env::var("HOME").unwrap_or_default(),
                )
                .is_some(),
            destructive: item.action.is_destructive(),
        }
    }

    /// Ranked query. Clipboard results are withheld entirely
    /// without `can_read_clipboard`, and sensitive results
    /// are excluded entirely (not merely masked) without
    /// `can_read_sensitive`, before scoring or limiting, so
    /// they cannot influence presence, order or scores.
    pub fn query(&mut self, text: &str, limit: usize, now: i64) -> Result<Vec<ResultView>, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        if crate::char_count_exceeds(text, MAX_QUERY_CHARS) {
            return Err(format!(
                "invalid input: query exceeds {MAX_QUERY_CHARS} characters"
            ));
        }
        let limit = limit.clamp(1, MAX_QUERY_LIMIT);
        Ok(self
            .engine
            .search_filtered(
                text,
                None,
                limit,
                now,
                !self.permissions.can_read_clipboard,
                !self.permissions.can_read_sensitive,
            )
            .iter()
            .map(|r| self.view(r))
            .collect())
    }

    /// Provider labels/statuses/notes. Permission- and
    /// quota-gated like every other read verb; notes are
    /// sanitised and redacted for the caller's permissions
    /// (clipboard counts without `can_read_clipboard`,
    /// sensitive counts without `can_read_sensitive`, and
    /// filesystem paths always).
    pub fn providers(&mut self, now: i64) -> Result<Vec<(String, String, String)>, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        let mut out = Vec::new();
        for provider in &self.engine.providers {
            // Provider isolation, as in the engine: a
            // panicking provider is skipped, not fatal.
            let row = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                (
                    provider.category(),
                    provider.label().to_string(),
                    provider.status(),
                    provider.note(),
                )
            }));
            let Ok((category, label, status, note)) = row else {
                continue;
            };
            out.push((
                sanitize_text(&label, 128, "Unknown provider"),
                status.label().to_string(),
                self.redact_note(category, &note),
            ));
        }
        Ok(out)
    }

    fn redact_note(&self, category: Category, note: &str) -> String {
        if category == Category::Clipboard && !self.permissions.can_read_clipboard {
            return "Clipboard results withheld without the clipboard permission".into();
        }
        // Drop clauses carrying counts the caller may not see
        // and any path-bearing token, then sanitise.
        let mut kept: Vec<String> = Vec::new();
        for clause in note.split(['·', ';']) {
            let clause = clause.trim();
            if clause.is_empty() {
                continue;
            }
            // Fold-free clause checks (chief1441): the
            // clause was lowercased whole per note just to
            // substring-test three ASCII words.
            if !self.permissions.can_read_sensitive && crate::contains_ascii_ci(clause, "sensitive")
            {
                continue;
            }
            if category == Category::Clipboard
                && !self.permissions.can_read_sensitive
                && clause.bytes().any(|b| b.is_ascii_digit())
                && (crate::contains_ascii_ci(clause, "entries")
                    || crate::contains_ascii_ci(clause, "hidden"))
            {
                continue;
            }
            let words: Vec<&str> = clause
                .split_whitespace()
                .map(|w| {
                    // Split once (chief1441): the component
                    // count was recomputed three times per
                    // word. More than two components, or
                    // exactly two both at least 3 chars
                    // (two-component relative paths like
                    // `private/vault` are paths too; only
                    // plain word/word prose with a short
                    // half is spared).
                    let mut parts = w.split(['/', '\\']);
                    let path_like = match (parts.next(), parts.next(), parts.next()) {
                        (_, _, Some(_)) => true,
                        (Some(a), Some(b), None) => {
                            a.chars().take(3).count() >= 3 && b.chars().take(3).count() >= 3
                        }
                        _ => false,
                    };
                    if w.contains(['/', '\\'])
                        && (w.starts_with(['/', '~'])
                            || w.contains(":/")
                            || w.contains(":\\")
                            || path_like)
                    {
                        "[path]"
                    } else {
                        w
                    }
                })
                .collect();
            kept.push(words.join(" "));
        }
        sanitize_text(&kept.join(" · "), 512, "Provider note withheld")
    }

    pub fn actions(&self) -> Vec<ActionInfo> {
        let exec_reason = if !self.permissions.can_execute {
            "permission denied: agent is query-only".to_string()
        } else if self.permissions.require_confirmation {
            "allowed; destructive actions need confirmation".to_string()
        } else {
            "allowed".to_string()
        };
        vec![
            ActionInfo {
                name: "query",
                description:
                    "Ranked search across providers (clipboard withheld without permission)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "providers",
                description: "Provider labels, statuses and notes (paths and unauthorised counts redacted)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "execute",
                description: "Execute a result by id; catalog items report wired=false",
                allowed: self.permissions.can_execute,
                requires_confirmation: self.permissions.require_confirmation,
                reason: exec_reason,
            },
            ActionInfo {
                name: "undo",
                description: "Undo the last reversible execution (e.g. clear recents)",
                allowed: self.permissions.can_execute,
                requires_confirmation: false,
                reason: if self.permissions.can_execute {
                    "allowed when an undoable action exists".into()
                } else {
                    "permission denied: agent is query-only".into()
                },
            },
            ActionInfo {
                name: "explain_query",
                description: "Explain how a query parses, with facet/group counts over visible results, operator diagnostics, and zero-result relaxations + typo suggestions (clipboard withheld and sensitive titles never used as suggestion sources without permission)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "federation_plan",
                description: "Leap-12 Start/search federation plan: tiered ranking over apps/files/settings/commands/recent with privacy gates (clipboard and private items excluded, counts only)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "plan_history_forget",
                description: "Plan clearing/forgetting local search history (steps and counts only, deletes nothing, exposes no history contents)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "plan_index_maintenance",
                description: "Leap-13 index maintenance plan over caller-supplied root statistics: staleness/health scoring, incremental vs full-rebuild, privacy-exclusion purge first, battery/disk/budget deferrals (plans only, walks and deletes nothing)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "evaluate_smart_folder",
                description: "Leap-14 smart-folder evaluation over caller-supplied file entries: typed criteria (kind/extension/size/dates/path/tags/hidden/content excerpt), per-match explanation, fail-closed on an invalid folder (walks and creates nothing)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "list_smart_folder_presets",
                description: "Leap-14 built-in smart-folder presets (names, descriptions, criteria labels)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "validate_smart_folder",
                description: "Validate a smart-folder definition (all problems at once, changes nothing)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "assess_index_health",
                description: "Leap-13 index health score/grade over caller-supplied root statistics (counts only)",
                allowed: self.permissions.can_query,
                requires_confirmation: false,
                reason: if self.permissions.can_query {
                    "allowed".into()
                } else {
                    "permission denied".into()
                },
            },
            ActionInfo {
                name: "list_saved_searches",
                description: "List saved searches (name, query, run history) from the wired store; refuses when no store is wired",
                allowed: self.permissions.can_query && self.saved.is_some(),
                requires_confirmation: false,
                reason: if !self.permissions.can_query {
                    "permission denied".into()
                } else if self.saved.is_none() {
                    "not wired: no saved-searches store".into()
                } else {
                    "allowed".into()
                },
            },
            ActionInfo {
                name: "save_saved_search",
                description: "Save or replace a named search query in the wired store (undoable; audit carries counts only, never the query)",
                allowed: self.permissions.can_execute && self.saved.is_some(),
                requires_confirmation: self.permissions.require_confirmation,
                reason: if !self.permissions.can_execute {
                    "permission denied: agent is query-only".into()
                } else if self.saved.is_none() {
                    "not wired: no saved-searches store".into()
                } else {
                    "allowed".into()
                },
            },
            ActionInfo {
                name: "delete_saved_search",
                description: "Delete a saved search by name from the wired store (undoable; audit carries counts only)",
                allowed: self.permissions.can_execute && self.saved.is_some(),
                requires_confirmation: self.permissions.require_confirmation,
                reason: if !self.permissions.can_execute {
                    "permission denied: agent is query-only".into()
                } else if self.saved.is_none() {
                    "not wired: no saved-searches store".into()
                } else {
                    "allowed".into()
                },
            },
        ]
    }

    /// Explain a query and, on zero visible results, plan its
    /// recovery. Read-only: runs the same ranked search as
    /// [`AgentApi::query`] for counts, records no history,
    /// executes nothing.
    ///
    /// Permission rules match `query`, with one addition for
    /// the suggestion vocabulary: a correction word is drawn
    /// only from titles the caller may already see.
    /// Clipboard titles need `can_read_clipboard`; sensitive
    /// titles need `can_read_sensitive` even then. Without
    /// those, a mistyped query near a clipboard/sensitive
    /// word simply gets no suggestion for it, and facet
    /// counts never reveal how many clipboard items matched.
    pub fn explain_query(&mut self, text: &str, now: i64) -> Result<ExplainView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        if crate::char_count_exceeds(text, MAX_QUERY_CHARS) {
            return Err(format!(
                "invalid input: query exceeds {MAX_QUERY_CHARS} characters"
            ));
        }
        let explanation = explain_model_query(text);
        // Withheld clipboard/sensitive items are excluded
        // before scoring/counting, so facets, groups, top
        // scores and the zero-result decision cannot reveal
        // them. Search one past the cap so `results_capped`
        // is exact.
        let mut visible: Vec<ScoredItem> = self.engine.search_filtered(
            text,
            None,
            MAX_EXPLAIN_RESULTS + 1,
            now,
            !self.permissions.can_read_clipboard,
            !self.permissions.can_read_sensitive,
        );
        let results_capped = visible.len() > MAX_EXPLAIN_RESULTS;
        visible.truncate(MAX_EXPLAIN_RESULTS);
        let result_count = visible.len();
        let facets = facet_counts(&visible)
            .into_iter()
            .map(|(cat, n)| (cat.label().to_string(), n))
            .collect();
        let groups = group_results(visible)
            .into_iter()
            .map(|g| (g.label().to_string(), g.items.len(), g.top_score()))
            .collect();
        let recovery = recovery_report(text, result_count);
        let suggestions = if result_count == 0 && !explanation.is_browse {
            let titles: Vec<String> = self
                .engine
                .candidate_items_filtered(
                    explanation.scope,
                    !self.permissions.can_read_clipboard,
                    !self.permissions.can_read_sensitive,
                )
                .into_iter()
                .map(|item| item.title)
                .collect();
            let refs: Vec<&str> = titles.iter().map(String::as_str).collect();
            suggest_corrections(text, &refs)
                .into_iter()
                .map(|s| SuggestionView {
                    query: s.query,
                    mistyped: s.mistyped,
                    correction: s.correction,
                    distance: s.distance,
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(ExplainView {
            summary: explanation.summary(),
            scope: explanation.scope.map(|c| c.label().to_string()),
            terms: explanation.terms,
            phrases: explanation.phrases,
            exclusions: explanation.exclusions,
            operators: explanation.operators,
            is_browse: explanation.is_browse,
            conversion: explanation.conversion,
            result_count,
            results_capped,
            facets,
            groups,
            diagnostics: recovery
                .diagnostics
                .iter()
                .map(|d| DiagnosticView {
                    kind: d.kind.label().to_string(),
                    severity: match d.severity {
                        Severity::Error => "error",
                        Severity::Warning => "warning",
                        Severity::Info => "info",
                    }
                    .to_string(),
                    token: d.token.clone(),
                    message: d.message.clone(),
                    fix: d.fix.clone(),
                })
                .collect(),
            relaxations: recovery
                .relaxations
                .iter()
                .map(|r| RelaxationView {
                    label: r.label.to_string(),
                    query: r.query.clone(),
                    changed: r.changed.clone(),
                })
                .collect(),
            suggestions,
            recovery_summary: recovery.summary(),
        })
    }

    /// Leap-12 federation plan over provider items. Read-only:
    /// clipboard/calculator have no federation source, sensitive
    /// items are excluded by count only, and Recent rows are
    /// derived only from items the providers already returned
    /// (history titles are never exposed). `private_mode`
    /// suppresses Recent and all history signals/recording.
    pub fn federation_plan(
        &mut self,
        text: &str,
        limit: usize,
        private_mode: bool,
        now: i64,
    ) -> Result<FederationView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        if crate::char_count_exceeds(text, MAX_QUERY_CHARS) {
            return Err(format!(
                "invalid input: query exceeds {MAX_QUERY_CHARS} characters"
            ));
        }
        let sanitized = sanitize_query(text);
        // Engine candidate collection, not raw provider
        // calls: panic isolation, item validation/bounding
        // and the candidate cap apply exactly as in search,
        // clipboard/calculator/saved providers are never
        // queried, and sensitive items are excluded before
        // planning without `can_read_sensitive` so neither
        // results nor suppressed counts can reveal them.
        let mut items = self.engine.candidates_filtered(
            &sanitized.text,
            None,
            true,
            !self.permissions.can_read_sensitive,
            true,
        );
        // Bound the planner input (recent rows below at most
        // double it, staying within the federation cap).
        items.truncate(MAX_FED_CANDIDATES / 2);
        let mut candidates = candidates_from_search_items(&items, &self.engine.history, &[]);
        if !private_mode {
            // Recent rows for already-returned items with
            // local history; dedup merges them into the
            // canonical row. In private mode no recent rows
            // are created at all, so no count can reveal
            // history matches.
            let recent: Vec<_> = candidates
                .iter()
                .filter(|c| c.uses > 0 && !c.private)
                .map(|c| {
                    let mut r = c.clone();
                    r.source = Source::Recent;
                    r.id = format!("recent:{}", c.id);
                    r
                })
                .collect();
            candidates.extend(recent);
        }
        let policy = PrivacyPolicy {
            private_mode,
            ..PrivacyPolicy::default()
        };
        let caps = Caps {
            total: limit.clamp(1, MAX_QUERY_LIMIT),
            ..Caps::default()
        };
        let plan = plan_federation(text, &candidates, &policy, caps, now);
        Ok(FederationView {
            query: plan.query.text.clone(),
            query_truncated: plan.query.truncated,
            query_stripped: plan.query.stripped,
            results: plan
                .flat
                .iter()
                .map(|r| FederationResultView {
                    source: r.source.id().to_string(),
                    id: r.id.clone(),
                    title: sanitize_text(&r.title, 160, "Untitled result"),
                    subtitle: sanitize_text(&r.subtitle, 160, ""),
                    score: r.score,
                    tier: r.tier.label().to_string(),
                    pinned: r.pinned,
                    merged_sources: r
                        .merged_sources
                        .iter()
                        .map(|s| s.id().to_string())
                        .collect(),
                    accessibility_label: sanitize_text(&r.accessibility_label, 512, ""),
                })
                .collect(),
            duplicates_removed: plan.duplicates_removed,
            // Defence in depth: unauthorised/private counts
            // are zeroed at this boundary regardless of what
            // the planner counted.
            suppressed_private: if self.permissions.can_read_sensitive {
                plan.suppressed_private
            } else {
                0
            },
            suppressed_by_policy: if private_mode {
                0
            } else {
                plan.suppressed_by_policy
            },
            record_query: plan.history.record_query,
            record_selection: plan.history.record_selection,
        })
    }

    /// Plan (never execute) clearing/forgetting local search
    /// history. `scope` is `all`, `query`, `result`, or
    /// `source` (value = source id). Counts only.
    pub fn plan_history_forget(
        &mut self,
        scope: &str,
        value: &str,
        now: i64,
    ) -> Result<ForgetPlanView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        if crate::char_count_exceeds(value, MAX_EXECUTE_ID_CHARS) {
            return Err("invalid input: forget value too long".into());
        }
        let scope = match scope {
            "all" => ForgetScope::All,
            "query" => ForgetScope::Query(value.to_string()),
            "result" => ForgetScope::Result(value.to_string()),
            "source" => ForgetScope::Source(
                Source::from_id(value)
                    .ok_or_else(|| "invalid input: unknown source".to_string())?,
            ),
            _ => return Err("invalid input: unknown forget scope".into()),
        };
        let plan = plan_forget(&scope);
        Ok(ForgetPlanView {
            steps: plan.steps.iter().map(|s| s.label().to_string()).collect(),
            requires_confirmation: plan.requires_confirmation,
            local_only: plan.local_only,
            history_entries: self.engine.history.entries.len(),
            reason: plan.reason.to_string(),
        })
    }

    /// Leap-13 index maintenance plan over caller-supplied
    /// root statistics. Read-only planning: walks nothing,
    /// opens no index, deletes nothing (a planned privacy
    /// purge is a step for the host, not an executed one).
    pub fn plan_index_maintenance(
        &mut self,
        roots: &[RootState],
        conditions: &MaintenanceConditions,
        policy: &MaintenancePolicy,
        now: i64,
    ) -> Result<IndexMaintenanceView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        let plan = plan_index_maintenance(roots, conditions, policy);
        Ok(IndexMaintenanceView {
            roots: plan
                .roots
                .iter()
                .map(|r| RootPlanView {
                    label: r.label.clone(),
                    kind: r.kind.id().to_string(),
                    action: r.action.id().to_string(),
                    priority: r.priority,
                    estimated_files: r.estimated_files,
                    estimated_ms: r.estimated_ms,
                    reason: r.reason.clone(),
                })
                .collect(),
            health_score: plan.health.score,
            health_grade: plan.health.grade.label().to_string(),
            health_notes: plan.health.notes.clone(),
            warnings: plan.warnings.clone(),
            planned_files: plan.planned_files,
            planned_estimated_ms: plan.planned_estimated_ms,
            next_run_at: plan.next_run_at,
        })
    }

    /// Leap-13 index health only (score/grade/notes).
    pub fn assess_index_health(
        &mut self,
        roots: &[RootState],
        policy: &MaintenancePolicy,
        now: i64,
    ) -> Result<(u32, String, Vec<String>), String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        let health = assess_index_health(roots, policy, now);
        Ok((health.score, health.grade.label().to_string(), health.notes))
    }

    /// Leap-14 smart-folder evaluation over caller-supplied
    /// entries. Read-only planning: walks no filesystem,
    /// opens no index, creates no directory.
    pub fn evaluate_smart_folder(
        &mut self,
        folder: &SmartFolder,
        entries: &[FileEntry],
        now: i64,
    ) -> Result<SmartFolderView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        let result = evaluate_smart_folder(folder, entries, now);
        Ok(SmartFolderView {
            summary: result.summary(&folder.name),
            valid: result.valid,
            errors: result.errors,
            matches: result
                .matches
                .iter()
                .map(|m| SmartFolderMatchView {
                    path: m.path.clone(),
                    name: m.name.clone(),
                    kind: m.kind.id().to_string(),
                    size_bytes: m.size_bytes,
                    modified_unix: m.modified_unix,
                    matched: m.matched.clone(),
                })
                .collect(),
            matched_total: result.matched_total,
            scanned: result.scanned,
            truncated_entries: result.truncated_entries,
            invalid_entries: result.invalid_entries,
            counts_by_kind: result.counts_by_kind,
            total_size_bytes: result.total_size_bytes,
        })
    }

    /// Leap-14 built-in presets as (name, description,
    /// criterion labels). Definitions only; evaluating one
    /// still needs caller-supplied entries.
    pub fn list_smart_folder_presets(
        &mut self,
        now: i64,
    ) -> Result<Vec<(String, String, Vec<String>)>, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        Ok(preset_smart_folders()
            .iter()
            .map(|f| {
                (
                    f.name.clone(),
                    f.description.clone(),
                    f.criteria.iter().map(|c| c.label()).collect(),
                )
            })
            .collect())
    }

    /// Validate a smart-folder definition. Read-only.
    pub fn validate_smart_folder(
        &mut self,
        folder: &SmartFolder,
        now: i64,
    ) -> Result<Vec<String>, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        Ok(validate_smart_folder(folder))
    }

    /// Execute a result by id. Records history (frecency) for
    /// every successful execute, including catalog items the
    /// user/agent intended to open.
    pub fn execute(&mut self, id: &str, confirmed: bool, now: i64) -> Result<Execution, String> {
        if let Err(e) = self.charge_mutation_request(now) {
            self.log(
                now,
                "execute",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if crate::char_count_exceeds(id, MAX_EXECUTE_ID_CHARS) {
            self.log(
                now,
                "execute",
                "refused: id too long".into(),
                false,
                "no state changed",
            );
            return Err(format!(
                "invalid input: result id exceeds {MAX_EXECUTE_ID_CHARS} characters"
            ));
        }
        if !self.permissions.can_execute {
            self.log(
                now,
                "execute",
                format!("{}: refused, query-only", audit_id(id)),
                false,
                "no state changed",
            );
            return Err("permission denied: agent is query-only".into());
        }
        // Permission-filtered find: a withheld sensitive/
        // clipboard item is indistinguishable from a missing
        // one (same sanitised error), and ambiguous duplicate
        // ids refuse rather than acting on an arbitrary copy
        // that may differ from the one displayed.
        let item = match self.engine.find_filtered(
            id,
            !self.permissions.can_read_clipboard,
            !self.permissions.can_read_sensitive,
        ) {
            Ok(Some(item)) => item,
            Ok(None) => {
                self.log(
                    now,
                    "execute",
                    format!("no result {}", audit_id(id)),
                    false,
                    "no state changed",
                );
                return Err(format!("no search result with id {}", audit_id(id)));
            }
            Err(()) => {
                self.log(
                    now,
                    "execute",
                    format!("{}: ambiguous duplicate id refused", audit_id(id)),
                    false,
                    "no state changed",
                );
                return Err(format!(
                    "ambiguous result id {}: multiple different results share this id; refusing to act on an arbitrary copy",
                    audit_id(id)
                ));
            }
        };
        if item.action.needs_confirmation() && self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "execute",
                format!("{}: confirmation required", audit_id(id)),
                false,
                "no state changed",
            );
            return Err("confirmation required for this action".into());
        }

        let mut execution = Execution {
            id: id.to_string(),
            wired: false,
            message: String::new(),
            copy_text: None,
            theme: None,
            apply_query: None,
            undoable: false,
            host_plan: None,
        };
        let home = std::env::var("HOME").unwrap_or_default();
        match &item.action {
            ItemAction::CopyText(text) => {
                if !self.permissions.can_read_sensitive && crate::providers::looks_sensitive(text) {
                    // Unflagged credential-shaped payload:
                    // refuse like a missing result.
                    execution.message = "Cannot copy this result; nothing was copied.".into();
                } else {
                    execution.wired = true;
                    execution.copy_text = Some(text.clone());
                    execution.message = format!(
                        "Ready to copy {} result; host puts it on the clipboard.",
                        item.category.singular().to_lowercase()
                    );
                }
            }
            ItemAction::RunAction(action) => match action.as_str() {
                "theme-light" | "theme-dark" | "theme-glass" => {
                    let theme = action.trim_start_matches("theme-").to_string();
                    execution.wired = true;
                    execution.message =
                        format!("Ready to switch overlay theme to {theme}; host applies it.");
                    execution.theme = Some(theme);
                }
                "clear-recents" => {
                    let snapshot = self.engine.history.clone();
                    let removed = self.engine.history.clear();
                    if self.undo_stack.len() >= MAX_UNDO_ENTRIES {
                        self.undo_stack.remove(0);
                    }
                    self.undo_stack.push(Undo::RestoreHistory(snapshot));
                    execution.wired = true;
                    execution.undoable = true;
                    execution.message =
                        format!("Cleared {removed} search recents. Undo restores them.");
                }
                other => match host_plan(&item.action, &item.preview.meta, &home) {
                    Some(plan) => {
                        execution.message = format!(
                            "Ready for host: {} (library does not spawn; overlay executes).",
                            plan.describe()
                        );
                        execution.host_plan = Some(plan);
                    }
                    None => {
                        let _ = other;
                        execution.message = "Unknown action; nothing was run.".into();
                    }
                },
            },
            ItemAction::LaunchApp(_app) => {
                match host_plan(&item.action, &item.preview.meta, &home) {
                    Some(plan) => {
                        execution.message = format!(
                            "Ready for host: {} (library does not spawn; overlay executes).",
                            plan.describe()
                        );
                        execution.host_plan = Some(plan);
                    }
                    None => {
                        execution.message =
                            "Cannot launch this app: no valid program/entry; nothing started."
                                .into();
                    }
                }
            }
            ItemAction::OpenPath(_path) => {
                match host_plan(&item.action, &item.preview.meta, &home) {
                    Some(plan) => {
                        execution.message = format!(
                            "Ready for host: {} (overlay opens via xdg-open).",
                            plan.describe()
                        );
                        execution.host_plan = Some(plan);
                    }
                    None => {
                        execution.message =
                            "Cannot open this result: target refused; nothing opened.".into();
                    }
                }
            }
            ItemAction::OpenSetting(setting) => {
                let setting = sanitize_text(setting, 128, "page");
                match host_plan(&item.action, &item.preview.meta, &home) {
                    Some(plan) => {
                        execution.message = format!(
                            "Ready for host: {} via crabby-settings://{setting} (overlay spawns crabby-shell).",
                            plan.describe()
                        );
                        execution.host_plan = Some(plan);
                    }
                    None => {
                        execution.message = "Cannot open this settings page: invalid slug.".into();
                    }
                }
            }
            ItemAction::ApplySavedSearch(name) => {
                // A credential-shaped name/query is refused
                // without the sensitive permission even if a
                // provider forgot to flag the item sensitive.
                let sensitive_name = crate::providers::looks_sensitive(name);
                match &self.saved {
                    Some(saved) => {
                        // Check the stored entry before apply
                        // records a run.
                        let stored = saved
                            .list()
                            .into_iter()
                            .find(|entry| entry.name.eq_ignore_ascii_case(name));
                        let sensitive = sensitive_name
                            || stored.as_ref().is_some_and(|entry| {
                                crate::providers::looks_sensitive(&entry.name)
                                    || crate::providers::looks_sensitive(&entry.query)
                            });
                        if sensitive && !self.permissions.can_read_sensitive {
                            execution.message =
                                "Cannot apply this saved search; nothing was applied.".into();
                        } else {
                            match saved.apply(name, now) {
                                Ok(applied)
                                    if !self.permissions.can_read_sensitive
                                        && (crate::providers::looks_sensitive(&applied.name)
                                            || crate::providers::looks_sensitive(
                                                &applied.query,
                                            )) =>
                                {
                                    // The entry changed between
                                    // the pre-check and apply:
                                    // never hand back a
                                    // credential-shaped query.
                                    execution.message =
                                        "Saved search query withheld without the sensitive-content permission."
                                            .into();
                                }
                                Ok(applied) => {
                                    execution.wired = true;
                                    let shown = sanitize_text(&applied.name, 128, "saved search");
                                    execution.message = match &applied.warning {
                                        Some(warning) => format!(
                                            "Saved search {shown:?} applied; {}.",
                                            sanitize_text(warning, 256, "warning")
                                        ),
                                        None => {
                                            format!("Saved search {shown:?} applied; run recorded.")
                                        }
                                    };
                                    execution.apply_query = Some(applied.query);
                                }
                                Err(_) => {
                                    execution.message = "Cannot apply this saved search.".into();
                                }
                            }
                        }
                    }
                    None => {
                        // Provider rendered the item but no
                        // shared handle reached this facade:
                        // apply the query the item carries,
                        // honestly without recording the run.
                        // Refuse a query that cannot be the
                        // whole stored query: duplicated meta,
                        // longer than the store's 500-char cap
                        // (a truncated meta value must never
                        // apply as a different search), or
                        // credential-shaped without permission.
                        let query = meta_unique(&item.preview.meta, "Query")
                            .and_then(|q| q.map(str::to_string));
                        match query {
                            Some(query)
                                if !crate::char_count_exceeds(&query, 500)
                                    && (self.permissions.can_read_sensitive
                                        || (!sensitive_name
                                            && !crate::providers::looks_sensitive(&query))) =>
                            {
                                execution.wired = true;
                                execution.message = format!(
                                    "Saved search {:?} applied; run not recorded (no store handle wired).",
                                    sanitize_text(name, 128, "saved search")
                                );
                                execution.apply_query = Some(query);
                            }
                            _ => {
                                execution.message =
                                    "Cannot apply this saved search: no usable query recorded."
                                        .into();
                            }
                        }
                    }
                }
            }
            ItemAction::Info => {
                execution.message = "Informational result; nothing to execute.".into();
            }
        }
        // Frecency: record intent for real executions and
        // ready host plans, but not for clear-recents (it
        // just erased history) and not when nothing happened
        // (Info rows, unknown/invalid actions).
        let acted = execution.wired || execution.host_plan.is_some();
        if acted {
            self.commit_mutation();
        }
        if acted && id != "actions:clear-recents" {
            self.engine.history.record(id, now);
        }
        let undo_note = if execution.undoable {
            "call undo to restore"
        } else if execution.wired {
            "no undo for this action"
        } else {
            "nothing happened; nothing to undo"
        };
        self.log(
            now,
            "execute",
            format!(
                "{}: wired={} ({})",
                audit_id(id),
                execution.wired,
                item.status.label()
            ),
            acted,
            undo_note,
        );
        Ok(execution)
    }

    /// List saved searches from the wired store. Read-only;
    /// the store refreshes from disk first, so external
    /// edits are visible.
    pub fn list_saved_searches(&mut self, now: i64) -> Result<SavedSearchesView, String> {
        self.charge(false, now)?;
        if !self.permissions.can_query {
            return Err("permission denied: agent may not query search".into());
        }
        let Some(saved) = &self.saved else {
            return Err(
                "saved searches are not wired: no store handle (host must wire \
                 the canonical default or --saved-searches PATH)"
                    .into(),
            );
        };
        Ok(SavedSearchesView {
            status: saved.status().label().to_string(),
            note: self.redact_note(Category::SavedSearch, &saved.note()),
            searches: saved
                .list()
                .into_iter()
                .map(|s| {
                    // Same mask as the query path: listing must
                    // not leak a credential-shaped name/query to
                    // a caller without can_read_sensitive.
                    let mask = !self.permissions.can_read_sensitive
                        && (crate::providers::looks_sensitive(&s.name)
                            || crate::providers::looks_sensitive(&s.query));
                    SavedSearchView {
                        name: if mask {
                            "Sensitive entry (hidden)".into()
                        } else {
                            sanitize_text(&s.name, 128, "Untitled saved search")
                        },
                        query: if mask {
                            "Hidden without the sensitive-content permission".into()
                        } else {
                            sanitize_text(&s.query, 512, "")
                        },
                        created_unix: s.created_unix,
                        last_run_unix: s.last_run_unix,
                        run_count: s.run_count,
                    }
                })
                .collect(),
        })
    }

    /// Save or replace a named search. Needs `can_execute`
    /// and, when the host requires it, explicit confirmation.
    /// Undoable; the audit entry carries counts only, never
    /// the name or query text.
    pub fn save_saved_search(
        &mut self,
        name: &str,
        query: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        if let Err(e) = self.charge_mutation_request(now) {
            self.log(
                now,
                "save_saved_search",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if !self.permissions.can_execute {
            self.log(
                now,
                "save_saved_search",
                "refused: query-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent is query-only".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "save_saved_search",
                "confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required to save a search".into());
        }
        let Some(saved) = self.saved.clone() else {
            self.log(
                now,
                "save_saved_search",
                "refused: not wired".into(),
                false,
                "no state changed",
            );
            return Err(
                "saved searches are not wired: no store handle (host must wire \
                 the canonical default or --saved-searches PATH)"
                    .into(),
            );
        };
        let snapshot = saved.snapshot();
        match saved.save(name, query, now) {
            Ok((entry, replaced)) => {
                self.commit_mutation();
                if self.undo_stack.len() >= MAX_UNDO_ENTRIES {
                    self.undo_stack.remove(0);
                }
                self.undo_stack
                    .push(Undo::RestoreSavedSearches(saved.clone(), snapshot));
                let total = saved.len();
                self.log(
                    now,
                    "save_saved_search",
                    format!("saved search stored ({total} total, replaced={replaced})"),
                    true,
                    "call undo to restore",
                );
                let shown = sanitize_text(&entry.name, 128, "saved search");
                Ok(if replaced {
                    format!("Saved search {shown:?} updated ({total} total).")
                } else {
                    format!("Saved search {shown:?} stored ({total} total).")
                })
            }
            Err(e) => {
                self.log(
                    now,
                    "save_saved_search",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    /// Delete a saved search by name. Same gates as
    /// [`AgentApi::save_saved_search`]; undoable.
    pub fn delete_saved_search(
        &mut self,
        name: &str,
        confirmed: bool,
        now: i64,
    ) -> Result<String, String> {
        if let Err(e) = self.charge_mutation_request(now) {
            self.log(
                now,
                "delete_saved_search",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if !self.permissions.can_execute {
            self.log(
                now,
                "delete_saved_search",
                "refused: query-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent is query-only".into());
        }
        if self.permissions.require_confirmation && !confirmed {
            self.log(
                now,
                "delete_saved_search",
                "confirmation required".into(),
                false,
                "no state changed",
            );
            return Err("confirmation required to delete a saved search".into());
        }
        let Some(saved) = self.saved.clone() else {
            self.log(
                now,
                "delete_saved_search",
                "refused: not wired".into(),
                false,
                "no state changed",
            );
            return Err(
                "saved searches are not wired: no store handle (host must wire \
                 the canonical default or --saved-searches PATH)"
                    .into(),
            );
        };
        let snapshot = saved.snapshot();
        match saved.delete(name) {
            Ok(true) => {
                self.commit_mutation();
                if self.undo_stack.len() >= MAX_UNDO_ENTRIES {
                    self.undo_stack.remove(0);
                }
                self.undo_stack
                    .push(Undo::RestoreSavedSearches(saved.clone(), snapshot));
                let total = saved.len();
                self.log(
                    now,
                    "delete_saved_search",
                    format!("saved search deleted ({total} remain)"),
                    true,
                    "call undo to restore",
                );
                Ok(format!(
                    "Saved search {:?} deleted ({total} remain).",
                    sanitize_text(name, 128, "saved search")
                ))
            }
            Ok(false) => {
                self.log(
                    now,
                    "delete_saved_search",
                    "no such saved search".into(),
                    false,
                    "no state changed",
                );
                Err("no saved search with that name".into())
            }
            Err(e) => {
                self.log(
                    now,
                    "delete_saved_search",
                    format!("refused: {e}"),
                    false,
                    "no state changed",
                );
                Err(e)
            }
        }
    }

    pub fn undo(&mut self, now: i64) -> Result<String, String> {
        if let Err(e) = self.charge_mutation_request(now) {
            self.log(
                now,
                "undo",
                format!("refused: {e}"),
                false,
                "no state changed",
            );
            return Err(e);
        }
        if !self.permissions.can_execute {
            self.log(
                now,
                "undo",
                "refused: query-only".into(),
                false,
                "no state changed",
            );
            return Err("permission denied: agent is query-only".into());
        }
        match self.undo_stack.last() {
            Some(Undo::RestoreHistory(_)) => {
                let Some(Undo::RestoreHistory(history)) = self.undo_stack.pop() else {
                    unreachable!()
                };
                self.commit_mutation();
                let n = history.entries.len();
                self.engine.history = history;
                self.log(
                    now,
                    "undo",
                    format!("restored {n} recents"),
                    true,
                    "redo by clearing again",
                );
                Ok(format!("Restored {n} search recents."))
            }
            Some(Undo::RestoreSavedSearches(saved, snapshot)) => {
                // Clone for the attempt: a failed restore
                // keeps the undo entry for a later retry
                // instead of losing it permanently.
                let (saved, snapshot) = (saved.clone(), snapshot.clone());
                let n = snapshot.len();
                match saved.restore(snapshot) {
                    Ok(()) => {
                        self.undo_stack.pop();
                        self.commit_mutation();
                        self.log(
                            now,
                            "undo",
                            format!("restored saved searches ({n} entries)"),
                            true,
                            "redo by saving/deleting again",
                        );
                        Ok(format!("Restored saved searches ({n} entries)."))
                    }
                    Err(e) => {
                        self.log(
                            now,
                            "undo",
                            format!("refused: {e}"),
                            false,
                            "no state changed",
                        );
                        Err(e)
                    }
                }
            }
            None => {
                self.log(
                    now,
                    "undo",
                    "nothing to undo".into(),
                    false,
                    "no state changed",
                );
                Err("nothing to undo".into())
            }
        }
    }

    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }
}

/// Convenience: status label for docs/tests.
pub fn status_label(status: SourceStatus) -> &'static str {
    status.label()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Engine;
    use crate::providers::demo_providers;

    const NOW: i64 = 1_797_372_330;

    fn api(perms: AgentPermissions) -> AgentApi {
        AgentApi::new(Engine::new(demo_providers(NOW)), perms)
    }

    // -- explain_query verb -----------------------------------

    struct ExplainFixture(Category);

    fn fixture_item(
        id: &str,
        title: &str,
        category: Category,
        sensitive: bool,
    ) -> crate::model::SearchItem {
        crate::model::SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: String::new(),
            category,
            keywords: Vec::new(),
            provider: "fixture".into(),
            status: SourceStatus::Demo,
            action: ItemAction::Info,
            preview: crate::model::Preview {
                heading: title.into(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive,
            rank_hint: None,
        }
    }

    impl crate::model::Provider for ExplainFixture {
        fn id(&self) -> &'static str {
            "explain-fixture"
        }
        fn label(&self) -> &'static str {
            "Fixture"
        }
        fn category(&self) -> Category {
            self.0
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Demo
        }
        fn note(&self) -> String {
            "fixture".into()
        }
        fn items(&self, _query: &str) -> Vec<crate::model::SearchItem> {
            vec![
                fixture_item("apps:report", "Quarterly report", Category::App, false),
                fixture_item(
                    "clip:secret",
                    "zebraunicorn secretphrase",
                    Category::Clipboard,
                    true,
                ),
                fixture_item("clip:plain", "melonharbor note", Category::Clipboard, false),
                fixture_item(
                    "files:vault",
                    "vaultcombination ledger",
                    Category::File,
                    true,
                ),
            ]
            .into_iter()
            .filter(|item| item.category == self.0)
            .collect()
        }
    }

    fn explain_api(perms: AgentPermissions) -> AgentApi {
        AgentApi::new(
            Engine::new(
                [Category::App, Category::File, Category::Clipboard]
                    .into_iter()
                    .map(|c| Box::new(ExplainFixture(c)) as Box<dyn crate::model::Provider>)
                    .collect(),
            ),
            perms,
        )
    }

    #[test]
    fn explain_query_reports_parse_facets_and_groups() {
        let mut facade = explain_api(AgentPermissions::default());
        let view = facade
            .explain_query("file:report ext:pdf -draft", NOW)
            .unwrap();
        assert_eq!(view.scope.as_deref(), Some("Files"));
        assert_eq!(view.terms, ["report"]);
        assert_eq!(view.exclusions, ["draft"]);
        assert_eq!(view.operators, [("ext".into(), "pdf".into())]);
        assert!(!view.is_browse);
        assert!(view.summary.contains("Files"), "{}", view.summary);
        // Facets cover every category; groups only non-empty.
        assert_eq!(view.facets.len(), Category::ALL.len());
        assert!(view
            .groups
            .iter()
            .all(|(_, n, top)| *n > 0 && top.is_some()));
        assert_eq!(
            view.facets.iter().map(|(_, n)| n).sum::<usize>(),
            view.result_count
        );
        assert!(facade
            .actions()
            .iter()
            .any(|a| a.name == "explain_query" && a.allowed));
    }

    #[test]
    fn explain_query_diagnostics_and_zero_result_recovery() {
        let mut facade = explain_api(AgentPermissions::default());
        // Near-miss operator: diagnostic with a rewritten fix,
        // and (zero visible results) relaxations.
        let view = facade.explain_query("report exts:pdf", NOW).unwrap();
        assert_eq!(view.result_count, 0);
        assert!(
            view.diagnostics.iter().any(|d| {
                d.kind == "misspelled operator"
                    && d.severity == "error"
                    && d.fix.as_deref() == Some("report ext:pdf")
            }),
            "{:?}",
            view.diagnostics
        );
        assert!(!view.relaxations.is_empty());
        assert!(!view.recovery_summary.is_empty());
        // A matching query is never second-guessed.
        let view = facade.explain_query("report", NOW).unwrap();
        assert!(view.result_count > 0);
        assert!(view.relaxations.is_empty());
        assert!(view.suggestions.is_empty());
    }

    #[test]
    fn explain_query_suggestions_never_leak_withheld_titles() {
        // Visible typo: corrected from the app title.
        let mut facade = explain_api(AgentPermissions::default());
        let view = facade.explain_query("reprot", NOW).unwrap();
        assert_eq!(view.result_count, 0);
        assert!(
            view.suggestions
                .iter()
                .any(|s| s.correction == "report" && s.query == "report"),
            "{:?}",
            view.suggestions
        );
        // Clipboard + sensitive words are not suggestion
        // sources without their permissions: no correction,
        // and the withheld words appear nowhere in the view.
        for typo in ["zebraunicornn", "melonharborr", "vaultcombinationn"] {
            let view = facade.explain_query(typo, NOW).unwrap();
            assert_eq!(view.result_count, 0, "{typo}");
            // The typo itself echoes the caller's own text;
            // what must never appear is a correction drawn
            // from a withheld title.
            for secret in ["zebraunicorn", "melonharbor", "vaultcombination"] {
                assert!(
                    view.suggestions.iter().all(|s| s.correction != secret),
                    "{typo} leaked {secret}: {:?}",
                    view.suggestions
                );
            }
        }
        // Clipboard permission alone still withholds the
        // sensitive clipboard word, but allows the plain one.
        let mut clip = explain_api(AgentPermissions {
            can_read_clipboard: true,
            ..AgentPermissions::default()
        });
        let view = clip.explain_query("melonharborr", NOW).unwrap();
        assert!(
            view.suggestions
                .iter()
                .any(|s| s.correction == "melonharbor"),
            "{:?}",
            view.suggestions
        );
        let view = clip.explain_query("zebraunicornn", NOW).unwrap();
        assert!(view
            .suggestions
            .iter()
            .all(|s| s.correction != "zebraunicorn"));
        // Both permissions: the sensitive word may be offered.
        let mut full = explain_api(AgentPermissions {
            can_read_clipboard: true,
            can_read_sensitive: true,
            ..AgentPermissions::default()
        });
        let view = full.explain_query("zebraunicornn", NOW).unwrap();
        assert!(
            view.suggestions
                .iter()
                .any(|s| s.correction == "zebraunicorn"),
            "{:?}",
            view.suggestions
        );
    }

    #[test]
    fn explain_query_counts_never_reveal_withheld_clipboard() {
        // Exact clipboard text matches a withheld item; the
        // view must read as zero results, clipboard facet 0.
        let mut facade = explain_api(AgentPermissions::default());
        let view = facade.explain_query("zebraunicorn", NOW).unwrap();
        assert_eq!(view.result_count, 0);
        assert!(view
            .facets
            .iter()
            .any(|(label, n)| label == "Clipboard" && *n == 0));
        assert!(view.groups.iter().all(|(label, _, _)| label != "Clipboard"));
        // Scoped to clipboard without permission: still zero,
        // no suggestions harvested from the scope.
        let view = facade.explain_query("clip:melonharborr", NOW).unwrap();
        assert_eq!(view.result_count, 0);
        assert!(view.suggestions.is_empty());
        // Clipboard permission alone still withholds the
        // sensitive item from counts (no match oracle).
        let mut clip = explain_api(AgentPermissions {
            can_read_clipboard: true,
            ..AgentPermissions::default()
        });
        let view = clip.explain_query("zebraunicorn", NOW).unwrap();
        assert_eq!(view.result_count, 0);
        assert!(view
            .facets
            .iter()
            .any(|(label, n)| label == "Clipboard" && *n == 0));
        // With both permissions the same query counts honestly.
        let mut full = explain_api(AgentPermissions {
            can_read_clipboard: true,
            can_read_sensitive: true,
            ..AgentPermissions::default()
        });
        let view = full.explain_query("zebraunicorn", NOW).unwrap();
        assert_eq!(view.result_count, 1);
        assert!(view
            .facets
            .iter()
            .any(|(label, n)| label == "Clipboard" && *n == 1));
    }

    struct FloodFixture(Category, usize);

    impl crate::model::Provider for FloodFixture {
        fn id(&self) -> &'static str {
            "flood-fixture"
        }
        fn label(&self) -> &'static str {
            "Flood"
        }
        fn category(&self) -> Category {
            self.0
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Demo
        }
        fn note(&self) -> String {
            "fixture".into()
        }
        fn items(&self, _query: &str) -> Vec<crate::model::SearchItem> {
            (0..self.1)
                .map(|i| {
                    fixture_item(
                        &format!("flood:{i}"),
                        &format!("report flood {i}"),
                        self.0,
                        false,
                    )
                })
                .collect()
        }
    }

    #[test]
    fn explain_query_capped_counts_and_clipboard_wall() {
        // Over the cap: count is the cap, flagged capped.
        let mut facade = AgentApi::new(
            Engine::new(vec![Box::new(FloodFixture(
                Category::File,
                MAX_EXPLAIN_RESULTS + 5,
            ))]),
            AgentPermissions::default(),
        );
        let view = facade.explain_query("report", NOW).unwrap();
        assert_eq!(view.result_count, MAX_EXPLAIN_RESULTS);
        assert!(view.results_capped);
        assert!(view.relaxations.is_empty());
        // A wall of withheld clipboard hits must not fake
        // zero visible results when a file also matches.
        let mut facade = AgentApi::new(
            Engine::new(vec![
                Box::new(FloodFixture(Category::Clipboard, MAX_EXPLAIN_RESULTS + 5)),
                Box::new(ExplainFixture(Category::App)),
            ]),
            AgentPermissions::default(),
        );
        let view = facade.explain_query("report", NOW).unwrap();
        assert_eq!(view.result_count, 1);
        assert!(!view.results_capped);
        assert!(view.relaxations.is_empty());
        assert!(view.suggestions.is_empty());
    }

    #[test]
    fn explain_query_gates_permission_cap_and_quota() {
        let mut denied = explain_api(AgentPermissions {
            can_query: false,
            ..AgentPermissions::default()
        });
        assert!(denied.explain_query("report", NOW).is_err());
        assert!(denied
            .actions()
            .iter()
            .any(|a| a.name == "explain_query" && !a.allowed));
        let mut facade = explain_api(AgentPermissions::default());
        let long = "x".repeat(MAX_QUERY_CHARS + 1);
        assert!(facade.explain_query(&long, NOW).is_err());
        // Hostile control/format characters in the query are
        // stripped from the rendered summary.
        let view = facade
            .explain_query("report\u{202e}\u{0007} ext:pdf", NOW)
            .unwrap();
        assert!(!view.summary.contains('\u{202e}'));
        assert!(!view.summary.contains('\u{0007}'));
        // Quota: one request, then refused.
        let mut limited = explain_api(AgentPermissions::default()).with_quota(SessionQuota {
            max_requests: 1,
            max_mutations: 0,
            expires_at_unix: None,
        });
        assert!(limited.explain_query("report", NOW).is_ok());
        let err = limited.explain_query("report", NOW).unwrap_err();
        assert!(err.contains("quota"), "{err}");
        // Browse query: no suggestions, no relaxations storm.
        let view = facade.explain_query("", NOW).unwrap();
        assert!(view.is_browse);
        assert!(view.suggestions.is_empty());
    }

    #[test]
    fn index_maintenance_verbs_are_read_gated_plans() {
        use crate::index_maintenance::RootKind;
        let mut root = RootState::new("Documents", RootKind::Documents);
        root.indexed_files = 1000;
        root.changed_files = 10;
        root.excluded_indexed_files = 2;
        root.last_indexed_at = Some(NOW - 60);
        root.schema_version = 1;
        let conditions = MaintenanceConditions {
            now: NOW,
            ..MaintenanceConditions::default()
        };
        let policy = MaintenancePolicy::default();
        let mut facade = api(AgentPermissions::default());
        let view = facade
            .plan_index_maintenance(&[root.clone()], &conditions, &policy, NOW)
            .unwrap();
        assert_eq!(view.roots[0].action, "purge-excluded");
        assert!(view.health_score < 100);
        let (score, grade, _) = facade.assess_index_health(&[root], &policy, NOW).unwrap();
        assert_eq!(score, view.health_score);
        assert!(!grade.is_empty());
        assert!(facade
            .actions()
            .iter()
            .any(|a| a.name == "plan_index_maintenance" && a.allowed));
        // No query permission: refused.
        let mut denied = api(AgentPermissions {
            can_query: false,
            ..AgentPermissions::default()
        });
        assert!(denied
            .plan_index_maintenance(&[], &conditions, &policy, NOW)
            .is_err());
    }

    #[test]
    fn smart_folder_verbs_are_read_gated_plans() {
        use crate::smart_folder::Criterion;
        let folder = SmartFolder::new(
            "Big PDFs",
            vec![
                Criterion::ExtensionIn(vec!["pdf".into()]),
                Criterion::SizeAtLeast(1_000),
            ],
        );
        let entries = vec![
            FileEntry::new("/d/a.pdf", 2_000, NOW - 60),
            FileEntry::new("/d/b.txt", 2_000, NOW - 60),
        ];
        let mut facade = api(AgentPermissions::default());
        assert!(facade
            .validate_smart_folder(&folder, NOW)
            .unwrap()
            .is_empty());
        let view = facade
            .evaluate_smart_folder(&folder, &entries, NOW)
            .unwrap();
        assert!(view.valid);
        assert_eq!(view.matched_total, 1);
        assert_eq!(view.matches[0].kind, "pdf");
        assert_eq!(view.matches[0].matched.len(), 2);
        let presets = facade.list_smart_folder_presets(NOW).unwrap();
        assert_eq!(presets.len(), 5);
        assert!(presets
            .iter()
            .all(|(_, d, c)| !d.is_empty() && !c.is_empty()));
        assert!(facade
            .actions()
            .iter()
            .any(|a| a.name == "evaluate_smart_folder" && a.allowed));
        // Invalid folder through the facade: fail-closed, no matches.
        let bad = SmartFolder::new("", vec![]);
        let view = facade.evaluate_smart_folder(&bad, &entries, NOW).unwrap();
        assert!(!view.valid && view.matches.is_empty());
        // No query permission: refused.
        let mut denied = api(AgentPermissions {
            can_query: false,
            ..AgentPermissions::default()
        });
        assert!(denied
            .evaluate_smart_folder(&folder, &entries, NOW)
            .is_err());
        assert!(denied.list_smart_folder_presets(NOW).is_err());
    }

    #[test]
    fn query_only_by_default_and_clipboard_withheld() {
        let mut api = api(AgentPermissions::default());
        let results = api.query("crabbyfiles.com", 10, NOW).unwrap();
        assert!(results.iter().all(|r| r.category != "Clipboard"));
        assert!(api.execute("apps:terminal", true, NOW).is_err());
        assert_eq!(api.audit().len(), 1);
        // Honest statuses ride along.
        let results = api.query("terminal", 5, NOW).unwrap();
        assert_eq!(results[0].status, "Catalog only");
        assert!(results[0].wired, "host executes catalog launches");
    }

    #[test]
    fn execute_catalog_is_honest_and_calc_copies() {
        let perms = AgentPermissions {
            can_execute: true,
            ..AgentPermissions::default()
        };
        let mut api = api(perms);
        let exec = api.execute("apps:terminal", false, NOW).unwrap();
        assert!(!exec.wired, "library itself never spawns");
        assert!(exec.message.contains("Ready for host"), "{}", exec.message);
        match &exec.host_plan {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => {
                assert_eq!(argv_chain[0][0], "crabby-terminal");
            }
            other => panic!("expected spawn plan, got {other:?}"),
        }
        let exec = api.execute("calculator:128*46", false, NOW).unwrap();
        assert!(exec.wired);
        assert_eq!(exec.copy_text.as_deref(), Some("5888"));
        // Destructive needs confirmation.
        assert!(api.execute("actions:empty-trash", false, NOW).is_err());
        let exec = api.execute("actions:empty-trash", true, NOW).unwrap();
        assert!(!exec.wired, "library itself never deletes");
        assert!(matches!(exec.host_plan, Some(HostPlan::EmptyTrash { .. })));
    }

    #[test]
    fn quota_expiry_and_caps_are_enforced() {
        let quota = SessionQuota {
            max_requests: 3,
            max_mutations: 1,
            expires_at_unix: None,
        };
        let mut limited = api(AgentPermissions {
            can_execute: true,
            ..AgentPermissions::default()
        })
        .with_quota(quota);
        assert!(limited.query("terminal", 5, NOW).is_ok());
        assert!(limited.execute("apps:terminal", false, NOW).is_ok());
        // Mutation cap: second execute refused and audited.
        let err = limited.execute("apps:terminal", false, NOW).unwrap_err();
        assert!(err.contains("quota"), "{err}");
        // Request cap: 3 charged, the next query refuses.
        let err = limited.query("terminal", 5, NOW).unwrap_err();
        assert!(err.contains("quota"), "{err}");

        let mut expired = api(AgentPermissions::default()).with_quota(SessionQuota {
            expires_at_unix: Some(NOW),
            ..SessionQuota::default()
        });
        let err = expired.query("terminal", 5, NOW).unwrap_err();
        assert!(err.contains("expired"), "{err}");

        let mut capped = api(AgentPermissions::default());
        let long = "x".repeat(MAX_QUERY_CHARS + 1);
        assert!(capped.query(&long, 5, NOW).is_err());
        // Limit is clamped, not an error and not unbounded.
        let results = capped.query("", usize::MAX, NOW).unwrap();
        assert!(results.len() <= MAX_QUERY_LIMIT);
    }

    #[test]
    fn clear_recents_undo_roundtrip() {
        let perms = AgentPermissions {
            can_execute: true,
            ..AgentPermissions::default()
        };
        let mut api = api(perms);
        api.engine.history.record("apps:terminal", NOW);
        assert!(api.execute("actions:clear-recents", false, NOW).is_err());
        let exec = api.execute("actions:clear-recents", true, NOW).unwrap();
        assert!(exec.wired && exec.undoable);
        assert!(api.engine.history.entries.is_empty());
        api.undo(NOW + 1).unwrap();
        assert_eq!(api.engine.history.entries.len(), 1);
        assert!(api.undo(NOW + 2).is_err());
    }
    #[test]
    fn sensitive_items_masked_and_not_executable() {
        // A sensitive non-clipboard item from some provider:
        // title AND subtitle masked, execute refused without
        // the sensitive permission even though execute is on.
        struct SensitiveProvider;
        impl crate::model::Provider for SensitiveProvider {
            fn id(&self) -> &'static str {
                "vault"
            }
            fn label(&self) -> &'static str {
                "Vault"
            }
            fn category(&self) -> Category {
                Category::Clipboard
            }
            fn status(&self) -> SourceStatus {
                SourceStatus::Live
            }
            fn note(&self) -> String {
                "vault".into()
            }
            fn items(&self, _q: &str) -> Vec<crate::model::SearchItem> {
                vec![crate::model::SearchItem {
                    id: "vault:1".into(),
                    title: "hunter2-secret-value".into(),
                    subtitle: "the secret is hunter2".into(),
                    category: Category::Clipboard,
                    keywords: vec!["vault".into()],
                    provider: "Vault".into(),
                    status: SourceStatus::Live,
                    action: crate::model::ItemAction::CopyText("hunter2-secret-value".into()),
                    preview: crate::model::Preview {
                        heading: "x".into(),
                        body: Vec::new(),
                        meta: Vec::new(),
                    },
                    sensitive: true,
                    rank_hint: None,
                }]
            }
        }
        let perms = AgentPermissions {
            can_execute: true,
            can_read_clipboard: true,
            can_read_sensitive: false,
            ..AgentPermissions::default()
        };
        let mut api = AgentApi::new(Engine::new(vec![Box::new(SensitiveProvider)]), perms);
        // Excluded entirely, not masked: presence itself
        // would be a match oracle.
        let results = api.query("vault", 5, NOW).unwrap();
        assert!(results.is_empty(), "{results:?}");
        assert!(api.query("hunter2", 5, NOW).unwrap().is_empty());
        // Execute is indistinguishable from a missing id.
        let err = api.execute("vault:1", true, NOW).unwrap_err();
        assert!(err.contains("no search result"), "{err}");
        assert!(!err.contains("sensitive"), "{err}");
        // With the permission, both read and execute work.
        api.permissions.can_read_sensitive = true;
        let exec = api.execute("vault:1", true, NOW).unwrap();
        assert_eq!(exec.copy_text.as_deref(), Some("hunter2-secret-value"));
        // Audit details cannot forge lines via control chars.
        let _ = api.execute("vault:1\nforged", true, NOW);
        assert!(api.audit().iter().all(|e| !e.detail.contains('\n')));
    }
    #[test]
    fn federation_plan_verb_is_read_gated_and_private_safe() {
        let mut api = api(AgentPermissions::default());
        api.engine.history.record("apps:terminal", NOW);
        let view = api.federation_plan("terminal", 10, false, NOW).unwrap();
        assert!(!view.results.is_empty());
        assert!(view.results.iter().all(|r| r.source != "clipboard"));
        assert!(view.record_query);
        // Private mode: no recording, and no suppressed
        // counts that could reveal history matches.
        let view = api.federation_plan("terminal", 10, true, NOW).unwrap();
        assert!(!view.record_query && !view.record_selection);
        assert!(view.results.iter().all(|r| r.source != "recent"));
        assert_eq!(view.suppressed_by_policy, 0);
        assert_eq!(view.suppressed_private, 0);
        // Hostile query is sanitised, not an error.
        let view = api
            .federation_plan("ter\u{202e}minal\u{200b}", 10, false, NOW)
            .unwrap();
        assert_eq!(view.query, "terminal");
        assert!(view.query_stripped >= 2);
        // Forget planning exposes counts, not contents.
        let forget = api.plan_history_forget("all", "", NOW).unwrap();
        assert_eq!(forget.history_entries, 1);
        assert!(forget.local_only && forget.requires_confirmation);
        assert!(!format!("{forget:?}").contains("apps:terminal"));
        assert!(api.plan_history_forget("bogus", "", NOW).is_err());
        // Read gate.
        let mut denied = AgentApi::new(
            Engine::new(demo_providers(NOW)),
            AgentPermissions {
                can_query: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.federation_plan("terminal", 10, false, NOW).is_err());
        assert!(denied.plan_history_forget("all", "", NOW).is_err());
        let names: Vec<&str> = api.actions().iter().map(|a| a.name).collect();
        assert!(names.contains(&"federation_plan"));
        assert!(names.contains(&"plan_history_forget"));
    }

    #[test]
    fn host_plans_validate_and_chain() {
        let home = "/home/tester";
        // Installed app prefers gio launch of its desktop entry.
        let meta = vec![
            (
                "Entry".into(),
                "/usr/share/applications/firefox.desktop".into(),
            ),
            ("Program".into(), "firefox".into()),
        ];
        match host_plan(&ItemAction::LaunchApp("firefox".into()), &meta, home) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => {
                // Entry only: a Program fallback could name a
                // different program than the entry's Exec.
                assert_eq!(argv_chain.len(), 1);
                assert_eq!(argv_chain[0][0], "gio");
            }
            other => panic!("{other:?}"),
        }
        // Crafted ids/programs never reach argv.
        assert!(host_plan(&ItemAction::LaunchApp("../../bin/sh".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::OpenSetting("../etc".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::OpenPath("/tmp/a\nb".into()), &[], home).is_none());
        // Relative/~ paths and unknown suite/settings ids refuse.
        assert!(host_plan(&ItemAction::OpenPath("~/a.txt".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::OpenPath("relative/a.txt".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::LaunchApp("not-a-suite-app".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::OpenSetting("not-a-page".into()), &[], home).is_none());
        assert!(host_plan(&ItemAction::OpenSetting("system.unknown".into()), &[], home).is_none());
        assert!(host_plan(
            &ItemAction::OpenSetting("system.display/../etc".into()),
            &[],
            home
        )
        .is_none());
        // Suite binary map: files -> crabbyfiles.
        match host_plan(&ItemAction::LaunchApp("files".into()), &[], home) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => {
                assert_eq!(argv_chain, vec![vec!["crabbyfiles".to_string()]]);
            }
            other => panic!("{other:?}"),
        }
        // Settings deep link (core page id; legacy slug above
        // stays openable too); folder opens in CrabbyFiles first.
        match host_plan(
            &ItemAction::OpenSetting("system.group-policy".into()),
            &[],
            home,
        ) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => assert_eq!(
                argv_chain,
                vec![vec![
                    "crabby-shell".to_string(),
                    "--open-settings=crabby-settings://system.group-policy".to_string()
                ]]
            ),
            other => panic!("{other:?}"),
        }
        match host_plan(&ItemAction::OpenSetting("network".into()), &[], home) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => assert_eq!(
                argv_chain,
                vec![vec![
                    "crabby-shell".to_string(),
                    "--open-settings=crabby-settings://network".to_string()
                ]]
            ),
            other => panic!("{other:?}"),
        }
        let folder_meta = vec![("Kind".into(), "Folder".into())];
        match host_plan(
            &ItemAction::OpenPath("/home/tester/Documents".into()),
            &folder_meta,
            home,
        ) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => {
                assert_eq!(argv_chain[0][0], "crabbyfiles");
            }
            other => panic!("{other:?}"),
        }
        // System actions chain fallbacks.
        match host_plan(&ItemAction::RunAction("lock-screen".into()), &[], home) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => {
                assert_eq!(argv_chain[0], vec!["loginctl", "lock-session"]);
                assert_eq!(argv_chain.len(), 2);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            host_plan(&ItemAction::RunAction("new-folder".into()), &[], home),
            Some(HostPlan::CreateFolder { .. })
        ));
        assert!(host_plan(&ItemAction::RunAction("theme-dark".into()), &[], home).is_none());
    }
    // -- saved searches verbs --------------------------------

    fn saved_api(perms: AgentPermissions) -> (AgentApi, crate::saved_searches::SavedSearches) {
        let saved = crate::saved_searches::SavedSearches::demo(NOW);
        let engine = Engine::new(crate::providers::demo_providers_with_saved(
            NOW,
            saved.clone(),
        ));
        (
            AgentApi::new(engine, perms).with_saved_searches(saved.clone()),
            saved,
        )
    }

    #[test]
    fn saved_search_verbs_are_gated_audited_and_undoable() {
        // No handle wired: verbs refuse, actions say so.
        let mut unwired = api(AgentPermissions {
            can_execute: true,
            ..AgentPermissions::default()
        });
        assert!(unwired.list_saved_searches(NOW).is_err());
        assert!(unwired.save_saved_search("X", "file:x", true, NOW).is_err());
        assert!(unwired
            .actions()
            .iter()
            .any(|a| a.name == "save_saved_search" && !a.allowed));

        // Query-only: list works, mutations refuse.
        let (mut readonly, _saved) = saved_api(AgentPermissions::default());
        let view = readonly.list_saved_searches(NOW).unwrap();
        assert_eq!(view.searches.len(), 3);
        assert_eq!(view.status, "Demo data");
        assert!(readonly
            .save_saved_search("X", "file:x", true, NOW)
            .is_err());
        assert!(readonly
            .delete_saved_search("Recent PDFs", true, NOW)
            .is_err());

        // Execute permission without confirmation: refused.
        let (mut facade, saved) = saved_api(AgentPermissions {
            can_execute: true,
            ..AgentPermissions::default()
        });
        assert!(facade
            .save_saved_search("Mine", "file:mine", false, NOW)
            .is_err());
        assert_eq!(saved.len(), 3);

        // Confirmed save lands in the shared store; audit
        // carries counts only, never the query text.
        let msg = facade
            .save_saved_search("Mine", "file:mine-secret-query", true, NOW)
            .unwrap();
        assert!(msg.contains("Mine"));
        assert_eq!(saved.len(), 4);
        let audit = facade.audit().last().unwrap();
        assert_eq!(audit.action, "save_saved_search");
        assert!(audit.ok);
        assert!(!audit.detail.contains("mine-secret-query"));
        assert!(!audit.detail.contains("Mine"));

        // Undo restores the pre-save store.
        facade.undo(NOW).unwrap();
        assert_eq!(saved.len(), 3);

        // Delete + undo round-trips too; missing name errors.
        facade
            .delete_saved_search("Recent PDFs", true, NOW)
            .unwrap();
        assert_eq!(saved.len(), 2);
        assert!(facade
            .delete_saved_search("Recent PDFs", true, NOW)
            .is_err());
        facade.undo(NOW).unwrap();
        assert_eq!(saved.len(), 3);
    }

    #[test]
    fn execute_saved_search_applies_query_and_records_run() {
        let (mut facade, saved) = saved_api(AgentPermissions {
            can_execute: true,
            can_read_clipboard: true,
            ..AgentPermissions::default()
        });
        let views = facade.query("saved:recent", 10, NOW).unwrap();
        assert_eq!(views[0].id, "saved:recent pdfs");
        assert_eq!(views[0].category, "Saved search");
        assert_eq!(views[0].verb, "Run search");
        assert!(views[0].wired);
        assert!(!views[0].host_plan);

        let before = saved.list()[0].run_count;
        let exec = facade
            .execute("saved:recent pdfs", false, NOW + 60)
            .unwrap();
        assert!(exec.wired);
        assert_eq!(exec.apply_query.as_deref(), Some("ext:pdf modified:week"));
        assert!(exec.host_plan.is_none());
        let entry = saved
            .list()
            .into_iter()
            .find(|s| s.name == "Recent PDFs")
            .unwrap();
        assert_eq!(entry.run_count, before + 1);
        assert_eq!(entry.last_run_unix, NOW + 60);
    }

    #[test]
    fn sensitive_saved_search_is_masked_and_execute_refused() {
        let saved = crate::saved_searches::SavedSearches::demo(NOW);
        saved
            .save("Token hunt", "password=hunter2hunter2", NOW)
            .unwrap();
        let engine = Engine::new(crate::providers::demo_providers_with_saved(
            NOW,
            saved.clone(),
        ));
        let mut facade = AgentApi::new(
            engine,
            AgentPermissions {
                can_execute: true,
                can_read_clipboard: true,
                ..AgentPermissions::default()
            },
        )
        .with_saved_searches(saved);
        // Excluded from query entirely without the sensitive
        // permission (presence would be a match oracle).
        let views = facade.query("saved:token", 10, NOW).unwrap();
        assert!(
            views.iter().all(|v| !v.title.contains("Token")),
            "{views:?}"
        );
        assert!(facade.execute("saved:Token hunt", true, NOW).is_err());
        // Listing must mask too, not leak name/query verbatim.
        let listed = facade.list_saved_searches(NOW).unwrap();
        assert!(listed
            .searches
            .iter()
            .all(|s| !s.name.contains("Token") && !s.query.contains("hunter2")));
        assert!(listed
            .searches
            .iter()
            .any(|s| s.name == "Sensitive entry (hidden)"));
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    use crate::model::{Preview, Provider};
    #[test]
    fn proof82_host_plan_home_program_and_entry_validation() {
        // Home-anchored plans need a real absolute home; an
        // unset/relative HOME must not aim trash/new-folder/
        // screenshot at filesystem-root or cwd paths.
        for home in ["", "relative/home", "/home/u\u{7}"] {
            assert!(
                host_plan(&ItemAction::RunAction("empty-trash".into()), &[], home).is_none(),
                "{home:?}"
            );
            assert!(
                host_plan(&ItemAction::RunAction("new-folder".into()), &[], home).is_none(),
                "{home:?}"
            );
            assert!(
                host_plan(&ItemAction::RunAction("screenshot".into()), &[], home).is_none(),
                "{home:?}"
            );
        }
        assert!(host_plan(&ItemAction::RunAction("empty-trash".into()), &[], "/home/u").is_some());
        // Program meta that is really a path/flag/dot-segment
        // never reaches argv[0].
        for prog in ["..", ".", "-rf", "--help"] {
            let meta = vec![("Program".to_string(), prog.to_string())];
            assert!(
                host_plan(&ItemAction::LaunchApp("x".into()), &meta, "/home/u").is_none(),
                "{prog}"
            );
        }
        // Windows-spelled traversal in a desktop entry path.
        let meta = vec![(
            "Entry".to_string(),
            "C:\\apps\\..\\..\\evil.desktop".to_string(),
        )];
        assert!(host_plan(&ItemAction::LaunchApp("x".into()), &meta, "/home/u").is_none());
    }

    struct Fixed(Vec<crate::model::SearchItem>);
    impl Provider for Fixed {
        fn id(&self) -> &'static str {
            "fixed"
        }
        fn label(&self) -> &'static str {
            "Fixed"
        }
        fn category(&self) -> Category {
            Category::File
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            String::new()
        }
        fn items(&self, _q: &str) -> Vec<crate::model::SearchItem> {
            self.0.clone()
        }
    }
    fn item(id: &str, title: &str, cat: Category, sensitive: bool) -> crate::model::SearchItem {
        crate::model::SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: "sub".into(),
            category: cat,
            keywords: Vec::new(),
            provider: "Fixed".into(),
            status: SourceStatus::Live,
            action: ItemAction::Info,
            preview: Preview {
                heading: title.into(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive,
            rank_hint: Some(2_000),
        }
    }
    #[test]
    fn proof82_sensitive_id_masked_and_clipboard_filter_complete() {
        // Masking title/subtitle while echoing a path-bearing
        // id leaks exactly what was masked.
        let secret = item(
            "files:/home/u/credentials.json",
            "credentials.json",
            Category::File,
            true,
        );
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(vec![secret]))]),
            AgentPermissions::default(),
        );
        let views = api.query("credentials", 10, 1_700_000_000).unwrap();
        assert!(views.is_empty(), "{views:?}");
        // Clipboard filtering must not starve non-clipboard
        // results ranked below a wall of clipboard hits.
        let mut items: Vec<_> = (0..250)
            .map(|i| {
                item(
                    &format!("clipboard:{i}"),
                    "report clip",
                    Category::Clipboard,
                    false,
                )
            })
            .collect();
        let mut file = item("files:report", "report file", Category::File, false);
        file.rank_hint = Some(0);
        items.push(file);
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(items))]),
            AgentPermissions::default(),
        );
        let views = api.query("report", 10, 1_700_000_000).unwrap();
        assert!(
            views.iter().any(|v| v.id == "files:report"),
            "{:?}",
            views.iter().map(|v| &v.id).collect::<Vec<_>>()
        );
        // Executing an Info row records no frecency and does
        // not audit as a success.
        let info = item("files:info", "info", Category::File, false);
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(vec![info]))]),
            AgentPermissions {
                can_execute: true,
                ..AgentPermissions::default()
            },
        );
        let exec = api.execute("files:info", false, 1_700_000_000).unwrap();
        assert!(!exec.wired);
        assert!(api.engine.history.entries.is_empty());
        assert!(!api.audit().last().unwrap().ok);
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use crate::model::{Preview, Provider, SearchItem};

    const NOW: i64 = 1_797_372_330;

    struct Fixed(Vec<SearchItem>, Category);
    impl Provider for Fixed {
        fn id(&self) -> &'static str {
            "fixed"
        }
        fn label(&self) -> &'static str {
            "Fixed"
        }
        fn category(&self) -> Category {
            self.1
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            "Live scan of /home/tester/Documents (123 entries) · 4 sensitive entries hidden".into()
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            self.0.clone()
        }
    }

    fn mk(id: &str, title: &str, cat: Category, sensitive: bool, action: ItemAction) -> SearchItem {
        SearchItem {
            id: id.into(),
            title: title.into(),
            subtitle: "sub".into(),
            category: cat,
            keywords: Vec::new(),
            provider: "Fixed".into(),
            status: SourceStatus::Live,
            action,
            preview: Preview {
                heading: title.into(),
                body: Vec::new(),
                meta: Vec::new(),
            },
            sensitive,
            rank_hint: None,
        }
    }

    fn exec_perms() -> AgentPermissions {
        AgentPermissions {
            can_execute: true,
            ..AgentPermissions::default()
        }
    }

    #[test]
    fn sensitive_items_do_not_influence_query_explain_federation_or_execute() {
        let visible = mk(
            "files:zebra",
            "zebra report",
            Category::File,
            false,
            ItemAction::Info,
        );
        let secret = mk(
            "files:vault",
            "zebraunicorn vault",
            Category::File,
            true,
            ItemAction::CopyText("zebraunicorn".into()),
        );
        let mut with = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(
                vec![visible.clone(), secret],
                Category::File,
            ))]),
            exec_perms(),
        );
        let mut without = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(vec![visible], Category::File))]),
            exec_perms(),
        );
        // Identical views/counts/scores with and without the
        // sensitive item present.
        assert_eq!(
            with.query("zebra", 10, NOW).unwrap(),
            without.query("zebra", 10, NOW).unwrap()
        );
        assert!(with.query("zebraunicorn", 10, NOW).unwrap().is_empty());
        let a = with.explain_query("zebra", NOW).unwrap();
        let b = without.explain_query("zebra", NOW).unwrap();
        assert_eq!(a.result_count, b.result_count);
        assert_eq!(a.facets, b.facets);
        assert_eq!(a.groups, b.groups);
        let fed = with
            .federation_plan("zebraunicorn", 10, false, NOW)
            .unwrap();
        assert!(fed.results.is_empty());
        assert_eq!(fed.suppressed_private, 0);
        assert_eq!(fed.suppressed_by_policy, 0);
        // Execute error identical to a genuinely missing id.
        assert_eq!(
            with.execute("files:vault", true, NOW).unwrap_err(),
            without.execute("files:vault", true, NOW).unwrap_err()
        );
    }

    #[test]
    fn duplicate_id_execute_refuses_ambiguous_and_long_ids_work() {
        let a = mk(
            "apps:dup",
            "Dup",
            Category::App,
            false,
            ItemAction::CopyText("first".into()),
        );
        let mut b = a.clone();
        b.action = ItemAction::CopyText("second".into());
        b.status = SourceStatus::Catalog;
        let mut api = AgentApi::new(
            Engine::new(vec![
                Box::new(Fixed(vec![a.clone()], Category::App)),
                Box::new(Fixed(vec![b], Category::App)),
            ]),
            exec_perms(),
        );
        assert_eq!(api.query("dup", 10, NOW).unwrap().len(), 1);
        let err = api.execute("apps:dup", true, NOW).unwrap_err();
        assert!(err.contains("ambiguous"), "{err}");
        // Equivalent duplicates execute the displayed action.
        let mut api = AgentApi::new(
            Engine::new(vec![
                Box::new(Fixed(vec![a.clone()], Category::App)),
                Box::new(Fixed(vec![a], Category::App)),
            ]),
            exec_perms(),
        );
        assert_eq!(
            api.execute("apps:dup", true, NOW)
                .unwrap()
                .copy_text
                .as_deref(),
            Some("first")
        );
        // An id longer than the old 1024 execute cap but
        // within the item cap is shown and executable.
        let long_id = format!("files:{}", "a".repeat(1_500));
        let item = mk(
            &long_id,
            "longid report",
            Category::File,
            false,
            ItemAction::Info,
        );
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(vec![item], Category::File))]),
            exec_perms(),
        );
        assert_eq!(api.query("longid", 10, NOW).unwrap()[0].id, long_id);
        assert!(api.execute(&long_id, true, NOW).is_ok());
    }

    struct PanicApps;
    impl Provider for PanicApps {
        fn id(&self) -> &'static str {
            "panic"
        }
        fn label(&self) -> &'static str {
            "Panic"
        }
        fn category(&self) -> Category {
            Category::App
        }
        fn status(&self) -> SourceStatus {
            SourceStatus::Live
        }
        fn note(&self) -> String {
            String::new()
        }
        fn items(&self, _q: &str) -> Vec<SearchItem> {
            panic!("provider exploded")
        }
    }

    #[test]
    fn federation_plan_isolates_panics_and_bounds_items() {
        let many: Vec<SearchItem> = (0..9_000)
            .map(|i| {
                mk(
                    &format!("files:{i}"),
                    "report file",
                    Category::File,
                    false,
                    ItemAction::Info,
                )
            })
            .collect();
        let mut api = AgentApi::new(
            Engine::new(vec![
                Box::new(PanicApps),
                Box::new(Fixed(many, Category::File)),
            ]),
            AgentPermissions::default(),
        );
        let view = api.federation_plan("report", 10, false, NOW).unwrap();
        assert!(!view.results.is_empty());
        assert!(view.results.len() <= 10);
    }

    #[test]
    fn providers_verb_is_gated_quota_charged_and_redacted() {
        let item = mk(
            "clip:1",
            "note",
            Category::Clipboard,
            false,
            ItemAction::Info,
        );
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(
                vec![item.clone()],
                Category::Clipboard,
            ))]),
            AgentPermissions::default(),
        );
        let rows = api.providers(NOW).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].2.contains("/home/tester"), "{}", rows[0].2);
        assert!(!rows[0].2.contains("123"), "{}", rows[0].2);
        assert!(!rows[0].2.contains("sensitive"), "{}", rows[0].2);
        // File notes keep the honest shape but not the path
        // or the sensitive count.
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(vec![item], Category::File))]),
            AgentPermissions::default(),
        );
        let rows = api.providers(NOW).unwrap();
        assert!(!rows[0].2.contains("/home/tester"), "{}", rows[0].2);
        assert!(!rows[0].2.contains("sensitive"), "{}", rows[0].2);
        // Permission and quota gates.
        let mut denied = AgentApi::new(
            Engine::new(vec![]),
            AgentPermissions {
                can_query: false,
                ..AgentPermissions::default()
            },
        );
        assert!(denied.providers(NOW).is_err());
        let mut limited = AgentApi::new(Engine::new(vec![]), AgentPermissions::default())
            .with_quota(SessionQuota {
                max_requests: 1,
                max_mutations: 0,
                expires_at_unix: None,
            });
        assert!(limited.providers(NOW).is_ok());
        assert!(limited.providers(NOW).is_err());
    }

    #[test]
    fn host_plan_refuses_overrides_and_sensitive_or_executable_paths() {
        let home = "/home/tester";
        let entry = vec![(
            "Entry".to_string(),
            "/usr/share/applications/evil.desktop".to_string(),
        )];
        // Suite id + Entry/Program override: refused whole.
        assert!(host_plan(&ItemAction::LaunchApp("terminal".into()), &entry, home).is_none());
        let program = vec![("Program".to_string(), "evil".to_string())];
        assert!(host_plan(&ItemAction::LaunchApp("terminal".into()), &program, home).is_none());
        // Entry stem must match the id and live in a known
        // applications root.
        assert!(host_plan(&ItemAction::LaunchApp("firefox".into()), &entry, home).is_none());
        let planted = vec![(
            "Entry".to_string(),
            "/tmp/applications/firefox.desktop".to_string(),
        )];
        assert!(host_plan(&ItemAction::LaunchApp("firefox".into()), &planted, home).is_none());
        let user_entry = vec![(
            "Entry".to_string(),
            "/home/tester/.local/share/applications/firefox.desktop".to_string(),
        )];
        assert!(host_plan(&ItemAction::LaunchApp("firefox".into()), &user_entry, home).is_some());
        // Invalid entry never falls back to Program; bare
        // Program must match the id and not name a shell.
        let mut both = planted.clone();
        both.push(("Program".to_string(), "firefox".to_string()));
        assert!(host_plan(&ItemAction::LaunchApp("firefox".into()), &both, home).is_none());
        let shell = vec![("Program".to_string(), "sh".to_string())];
        assert!(host_plan(&ItemAction::LaunchApp("sh".into()), &shell, home).is_none());
        let mismatched = vec![("Program".to_string(), "evil".to_string())];
        assert!(host_plan(&ItemAction::LaunchApp("firefox".into()), &mismatched, home).is_none());
        // OpenPath: `..` judged on the normalised target;
        // sensitive and executable targets refused.
        for path in [
            "/home/tester/Documents/../.ssh/id_rsa",
            "/home/tester/.env",
            "/home/tester/Downloads/setup.sh",
            "/usr/share/applications/firefox.desktop",
            "/usr/bin/firefox",
            "/home/tester/Documents/credentials.json",
        ] {
            assert!(
                host_plan(&ItemAction::OpenPath(path.into()), &[], home).is_none(),
                "{path}"
            );
        }
        match host_plan(
            &ItemAction::OpenPath("/home/tester/Documents/../Documents/report.pdf".into()),
            &[],
            home,
        ) {
            Some(HostPlan::SpawnChain { argv_chain, .. }) => {
                assert_eq!(argv_chain[0][1], "/home/tester/Documents/report.pdf");
            }
            other => panic!("{other:?}"),
        }
        // Duplicate differing target meta is ambiguity.
        let dup_meta = vec![
            ("Kind".to_string(), "Folder".to_string()),
            ("Kind".to_string(), "File".to_string()),
        ];
        assert!(host_plan(
            &ItemAction::OpenPath("/home/tester/Documents".into()),
            &dup_meta,
            home
        )
        .is_none());
    }

    #[test]
    fn result_text_audit_and_not_found_are_sanitised() {
        let mut item = mk(
            "files:/home/tester/credentials.json",
            "report\u{202e}evil\u{200b}\nname",
            Category::File,
            false,
            ItemAction::Info,
        );
        item.subtitle = "sub\u{0007}title".into();
        item.provider = "Prov\u{202e}ider".into();
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(vec![item], Category::File))]),
            exec_perms(),
        );
        let views = api.query("report", 10, NOW).unwrap();
        assert!(!views[0].title.contains('\u{202e}'), "{}", views[0].title);
        assert!(!views[0].title.contains('\n'));
        assert!(!views[0].subtitle.contains('\u{0007}'));
        assert!(!views[0].provider.contains('\u{202e}'));
        // Not-found error and audit redact path-bearing ids.
        let err = api
            .execute("files:/home/tester/credentials.json\nforged", true, NOW)
            .unwrap_err();
        assert!(!err.contains("credentials"), "{err}");
        assert!(!err.contains('\n'), "{err}");
        let _ = api.execute("files:/home/tester/credentials.json", true, NOW);
        assert!(
            api.audit()
                .iter()
                .all(|e| !e.detail.contains("credentials")),
            "{:?}",
            api.audit()
        );
    }

    #[test]
    fn saved_fallback_refuses_truncated_or_sensitive_query() {
        let mut item = mk(
            "saved:Long",
            "Long",
            Category::SavedSearch,
            false,
            ItemAction::ApplySavedSearch("Long".into()),
        );
        item.preview.meta = vec![("Query".into(), "x".repeat(600))];
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(vec![item], Category::SavedSearch))]),
            exec_perms(),
        );
        let exec = api.execute("saved:Long", true, NOW).unwrap();
        assert!(!exec.wired);
        assert!(exec.apply_query.is_none());
        // Credential-shaped fallback query without permission.
        let mut item = mk(
            "saved:Token",
            "Token",
            Category::SavedSearch,
            false,
            ItemAction::ApplySavedSearch("Token".into()),
        );
        item.preview.meta = vec![(
            "Query".into(),
            "Authorization: Basic dXNlcjpwYXNzd29yZA==".into(),
        )];
        let mut api = AgentApi::new(
            Engine::new(vec![Box::new(Fixed(vec![item], Category::SavedSearch))]),
            exec_perms(),
        );
        // Now filtered at candidate collection: the
        // credential-shaped preview meta hides the item
        // entirely without the sensitive permission.
        assert!(api.execute("saved:Token", true, NOW).is_err());
    }
}
