//! Providers: apps, files, settings, actions, calculator,
//! clipboard. Each declares its honest [`SourceStatus`]:
//!
//! - Files can be a **live scan** of a bounded home subset
//!   (real names/sizes/mtimes) or a labelled demo fixture.
//! - Suite apps/settings/actions are **catalogs**: the entries
//!   are real Crabby suite destinations; executing returns a
//!   validated host plan the overlay spawns/opens (sibling or
//!   PATH binary, crabby-shell settings page, system argv
//!   chains), reporting honestly when nothing is installed. OS
//!   installed apps are enumerated read-only beside the
//!   catalog (`crate::installed_apps`) and launched by the host.
//! - Calculator is fully real (own evaluator, copy works).
//! - Clipboard reads the real Crabby Clipboard store
//!   (canonical default or `--clipboard-store`, see
//!   `crate::store_paths`), refreshing when the store file
//!   changes; opted out / no usable base, it is honestly
//!   not wired. Demo/injected entries are labelled as
//!   such. Sensitive-looking entries are excluded at the
//!   provider boundary and never become search items.
//! - Saved searches (`crate::saved_searches`) read the
//!   saved-searches store (canonical default or
//!   `--saved-searches`), refreshing when it changes;
//!   opted out / no usable base they are honestly not
//!   wired, and demo mode uses a labelled fixture.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::calc;
use crate::model::{
    human_size, relative_time, Category, ItemAction, Preview, Provider, SearchItem, SourceStatus,
};
use crate::unit_convert;

fn item(
    id: String,
    title: &str,
    subtitle: String,
    category: Category,
    keywords: &[&str],
    provider: &str,
    status: SourceStatus,
    action: ItemAction,
    preview: Preview,
) -> SearchItem {
    SearchItem {
        id,
        title: title.to_string(),
        subtitle,
        category,
        keywords: keywords.iter().map(|s| s.to_string()).collect(),
        provider: provider.to_string(),
        status,
        action,
        preview,
        sensitive: false,
        rank_hint: None,
    }
}

fn preview(heading: &str, body: &[&str], meta: &[(&str, String)]) -> Preview {
    Preview {
        heading: heading.to_string(),
        body: body.iter().map(|s| s.to_string()).collect(),
        meta: meta
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    }
}

// ---------- apps (catalog) ----------

pub struct AppsProvider;

const APPS: &[(&str, &str, &str, &[&str])] = &[
    (
        "files",
        "CrabbyFiles",
        "File explorer",
        &["explorer", "folders", "finder"],
    ),
    (
        "terminal",
        "Crabby Terminal",
        "Shell and command line",
        &["shell", "console", "cli", "prompt"],
    ),
    (
        "text-editor",
        "Crabby Text Editor",
        "Plain-text editing",
        &["notepad", "edit", "write"],
    ),
    (
        "calculator",
        "Crabby Calculator",
        "Standard, scientific, converter",
        &["math", "calc", "convert"],
    ),
    (
        "clipboard",
        "Crabby Clipboard",
        "Clipboard history with masking",
        &["copy", "paste", "history"],
    ),
    ("notes", "Crabby Notes", "Quick notes", &["memo", "jot"]),
    (
        "calendar",
        "Crabby Calendar",
        "Events and reminders",
        &["schedule", "agenda"],
    ),
    (
        "clock",
        "Crabby Clock",
        "World clock, timers, alarms",
        &["timer", "alarm", "stopwatch"],
    ),
    (
        "paint",
        "Crabby Paint",
        "Draw and annotate",
        &["draw", "image", "sketch"],
    ),
    (
        "image-viewer",
        "Crabby Image Viewer",
        "Photos and pictures",
        &["photo", "picture", "gallery"],
    ),
    (
        "media",
        "Crabby Media",
        "Music and video player",
        &["music", "video", "player"],
    ),
    (
        "browser",
        "Crabby Browser",
        "Web browser",
        &["web", "internet"],
    ),
    ("mail", "Crabby Mail", "Email", &["email", "inbox"]),
    ("pdf", "Crabby PDF", "PDF reader", &["document", "reader"]),
    (
        "archive",
        "Crabby Archive",
        "Zip and archive manager",
        &["zip", "compress", "extract"],
    ),
    (
        "backup",
        "Crabby Backup",
        "Backups and restore points",
        &["restore", "snapshot"],
    ),
    (
        "task-manager",
        "Crabby Task Manager",
        "Processes and performance",
        &["processes", "cpu", "memory"],
    ),
    (
        "store",
        "Crabby Store",
        "Apps and updates",
        &["install", "download", "updates"],
    ),
    (
        "security",
        "Crabby Security",
        "Protection centre",
        &["antivirus", "firewall", "privacy"],
    ),
    (
        "shell",
        "Crabby Shell",
        "Launcher, taskbar and desktop",
        &["desktop", "launcher", "taskbar"],
    ),
];

impl Provider for AppsProvider {
    fn id(&self) -> &'static str {
        "apps"
    }
    fn label(&self) -> &'static str {
        "Apps"
    }
    fn category(&self) -> Category {
        Category::App
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Catalog
    }
    fn note(&self) -> String {
        "Crabby suite catalog; Enter launches the sibling/PATH crabby-<app> binary (OS installed apps are enumerated separately)".into()
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        APPS.iter()
            .map(|(id, name, desc, kw)| {
                item(
                    format!("apps:{id}"),
                    name,
                    desc.to_string(),
                    Category::App,
                    kw,
                    "Apps",
                    SourceStatus::Catalog,
                    ItemAction::LaunchApp(id.to_string()),
                    preview(
                        name,
                        &[desc, "Enter launches this app (sibling binary next to crabby-search, else PATH); if it is not installed the overlay says so."],
                        &[("Category", "App".into()), ("Source", "Catalog only".into()), ("Binary", format!("crabby-{id}"))],
                    ),
                )
            })
            .collect()
    }
}

// ---------- settings (catalog) ----------

pub struct SettingsProvider;

impl Provider for SettingsProvider {
    fn id(&self) -> &'static str {
        "settings"
    }
    fn label(&self) -> &'static str {
        "Settings"
    }
    fn category(&self) -> Category {
        Category::Setting
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Catalog
    }
    fn note(&self) -> String {
        "All 59 Shell Settings core pages; Enter opens the exact page".into()
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        crate::settings_catalog::SETTINGS_PAGES
            .iter()
            .map(|page| {
                // Shell's keyword string stays ONE keyword field:
                // split into single words, an exact keyword hit
                // ("terminal" on Default apps) would outrank the
                // app whose title the user typed. As one field
                // every word still matches (word-prefix), at
                // keyword weight below a title match.
                let mut keywords: Vec<&str> = vec![page.keywords];
                keywords.extend(page.alias_keywords.iter().copied());
                let mut meta = vec![
                    ("Category", "Setting".into()),
                    ("Source", "Catalog only".into()),
                    ("Bundle", page.bundle.into()),
                    ("Backend", page.backend.short().into()),
                    ("Deep link", format!("crabby-settings://{}", page.id)),
                ];
                if let Some(sibling) = page.sibling {
                    meta.push(("Sibling program", sibling.into()));
                }
                item(
                    format!("settings:{}", page.id),
                    page.title,
                    format!(
                        "Settings \u{b7} {} \u{b7} {}",
                        page.bundle,
                        page.backend.short()
                    ),
                    Category::Setting,
                    &keywords,
                    "Settings",
                    SourceStatus::Catalog,
                    ItemAction::OpenSetting(page.id.to_string()),
                    preview(
                        page.title,
                        &[&format!(
                            "{} page. Backend: {}. Enter opens it in Crabby Shell Settings.",
                            page.bundle,
                            page.backend.label()
                        )],
                        &meta,
                    ),
                )
            })
            .collect()
    }
}

// ---------- actions ----------

pub struct ActionsProvider;

const ACTIONS: &[(&str, &str, &str, &[&str], bool)] = &[
    // (id, title, subtitle, keywords, wired-inside-overlay)
    (
        "theme-light",
        "Switch to Light theme",
        "Action · applies immediately",
        &["appearance", "bright"],
        true,
    ),
    (
        "theme-dark",
        "Switch to Dark theme",
        "Action · applies immediately",
        &["appearance", "night"],
        true,
    ),
    (
        "theme-glass",
        "Switch to Glass theme",
        "Action · applies immediately",
        &["appearance", "translucent"],
        true,
    ),
    (
        "clear-recents",
        "Clear search recents",
        "Action · undoable",
        &["history", "frequents", "reset"],
        true,
    ),
    (
        "lock-screen",
        "Lock screen",
        "Action · host backend",
        &["lock", "sign out"],
        true,
    ),
    (
        "sleep",
        "Sleep",
        "Action · host backend",
        &["suspend", "power"],
        true,
    ),
    (
        "restart",
        "Restart",
        "Action · host backend",
        &["reboot", "power"],
        true,
    ),
    (
        "shut-down",
        "Shut down",
        "Action · host backend",
        &["power off"],
        true,
    ),
    (
        "empty-trash",
        "Empty trash",
        "Action · host backend",
        &["recycle bin", "delete"],
        true,
    ),
    (
        "screenshot",
        "Take a screenshot",
        "Action · host backend",
        &["capture", "snip"],
        true,
    ),
    (
        "new-folder",
        "New folder in CrabbyFiles",
        "Action · host backend",
        &["create", "directory"],
        true,
    ),
    (
        "open-terminal-here",
        "Open terminal in home folder",
        "Action · host backend",
        &["shell", "console"],
        true,
    ),
];

impl Provider for ActionsProvider {
    fn id(&self) -> &'static str {
        "actions"
    }
    fn label(&self) -> &'static str {
        "Actions"
    }
    fn category(&self) -> Category {
        Category::Action
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Catalog
    }
    fn note(&self) -> String {
        "Theme/clear-recents run in the overlay; system actions run via the host backend (loginctl/systemctl, confirmed when destructive)".into()
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        ACTIONS.iter()
            .map(|(id, name, desc, kw, wired)| {
                let body = if *wired {
                    "This action runs inside the overlay right away."
                } else {
                    "Enter runs this via the host backend (allowlisted argv chain); a missing tool is reported, never faked."
                };
                item(
                    format!("actions:{id}"),
                    name,
                    desc.to_string(),
                    Category::Action,
                    kw,
                    "Actions",
                    if *wired { SourceStatus::Live } else { SourceStatus::Catalog },
                    ItemAction::RunAction(id.to_string()),
                    preview(
                        name,
                        &[body],
                        &[
                            ("Category", "Action".into()),
                            ("Source", if *wired { "Works now".into() } else { "Catalog only".into() }),
                        ],
                    ),
                )
            })
            .collect()
    }
}

// ---------- calculator (real) ----------

pub struct CalculatorProvider;

impl Provider for CalculatorProvider {
    fn id(&self) -> &'static str {
        "calculator"
    }
    fn label(&self) -> &'static str {
        "Calculator"
    }
    fn category(&self) -> Category {
        Category::Calculator
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Live
    }
    fn note(&self) -> String {
        "Real evaluator; Enter copies the result".into()
    }
    fn items(&self, query: &str) -> Vec<SearchItem> {
        if !calc::looks_like_math(query) {
            return Vec::new();
        }
        calculator_item(query).into_iter().collect()
    }
}

pub fn calculator_item(query: &str) -> Option<SearchItem> {
    let value = calc::evaluate(query)?;
    let result = calc::format_result(value);
    let expr = query.trim().trim_start_matches('=').trim().to_string();
    Some(item(
        format!("calculator:{expr}"),
        &format!("{expr} = {result}"),
        "Calculator · Enter copies the result".into(),
        Category::Calculator,
        &["math", "equals"],
        "Calculator",
        SourceStatus::Live,
        ItemAction::CopyText(result.clone()),
        preview(
            &result,
            &[&format!("{expr} = {result}"), "Enter copies the result to the clipboard. Open Crabby Calculator for units, history and scientific mode."],
            &[("Category", "Calculator".into()), ("Source", "Live".into())],
        ),
    ))
}

/// Rebuild a calculator item from its id (agent execute path).
pub fn calculator_item_from_id(id: &str) -> Option<SearchItem> {
    id.strip_prefix("calculator:").and_then(calculator_item)
}

// ---------- unit conversion (real) ----------

/// Quick-answer provider for `5 km in miles` style queries
/// (see [`crate::unit_convert`]). Same Calculator category and
/// copy-on-Enter contract as arithmetic; currency and
/// cross-dimension queries never produce an item, so ordinary
/// search is never hijacked by a fabricated rate.
pub struct UnitConversionProvider;

impl Provider for UnitConversionProvider {
    fn id(&self) -> &'static str {
        "unit-convert"
    }
    fn label(&self) -> &'static str {
        "Unit Conversion"
    }
    fn category(&self) -> Category {
        Category::Calculator
    }
    fn status(&self) -> SourceStatus {
        SourceStatus::Live
    }
    fn note(&self) -> String {
        "Real converter (no currency: rates need a live source); Enter copies the answer".into()
    }
    fn items(&self, query: &str) -> Vec<SearchItem> {
        conversion_item(query).into_iter().collect()
    }
}

pub fn conversion_item(query: &str) -> Option<SearchItem> {
    let conv = unit_convert::parse_conversion(query)?;
    let answer = conv.answer_line();
    let copy = conv.copy_text();
    let mut body = vec![conv.answer_long(), conv.factor_line()];
    if let Some(inv) = conv.inverse() {
        body.push(format!("Inverse: {}", inv.answer_line()));
    }
    let related = conv.related(4);
    if !related.is_empty() {
        body.push(format!(
            "Also: {}",
            related
                .iter()
                .map(|r| r.copy_text())
                .collect::<Vec<_>>()
                .join(" · ")
        ));
    }
    body.push(
        "Enter copies the answer with its unit. Open Crabby Calculator for the full converter."
            .into(),
    );
    let body_refs: Vec<&str> = body.iter().map(|b| b.as_str()).collect();
    let mut it = item(
        format!("convert:{}", query.trim()),
        &answer,
        "Unit conversion · Enter copies the answer".into(),
        Category::Calculator,
        &["convert", "units", conv.from.name, conv.to.name],
        "Unit Conversion",
        SourceStatus::Live,
        ItemAction::CopyText(copy.clone()),
        preview(
            &copy,
            &body_refs,
            &[
                ("Category", "Calculator".into()),
                ("Source", "Live".into()),
                ("Dimension", conv.from.dimension.label().into()),
            ],
        ),
    );
    // A fully-parsed conversion is an exact quick answer: rank
    // it with arithmetic, above fuzzy file/app matches. The
    // engine clamps hints, so this cannot overflow scoring.
    it.rank_hint = Some(2_900);
    Some(it)
}

/// Rebuild a conversion item from its id (agent execute path).
pub fn conversion_item_from_id(id: &str) -> Option<SearchItem> {
    id.strip_prefix("convert:").and_then(conversion_item)
}

// ---------- clipboard (real store / demo / injected) ----------

/// One non-sensitive clipboard entry in the current
/// snapshot. Sensitive entries never enter a snapshot (the
/// initial load or any refresh), so no `SearchItem` field
/// (title, subtitle, keywords, preview, action, id) can
/// carry a secret, and a query equal to a secret substring
/// matches nothing: there is no match oracle. Deliberately
/// no `Debug` derive: entry text must not reach logs
/// through formatting.
/// Per-entry size cap (bytes): an oversized entry is
/// excluded whole, never truncated into a different copy
/// payload, and never scanned/cloned into a snapshot.
pub const MAX_CLIPBOARD_ENTRY_BYTES: usize = 262_144;
/// Entries examined per snapshot build, accepted or not: a
/// store flooded with sensitive/oversized entries must not
/// make startup scan it whole.
pub const MAX_CLIPBOARD_SNAPSHOT_SCAN: usize = 5_000;

struct ClipboardEntrySnapshot {
    id: u64,
    text: String,
    title: String,
    /// `title` folded once when the snapshot is built:
    /// titles are at most 91 chars and a snapshot holds at
    /// most MAX_CLIPBOARD_SNAPSHOT entries, while scoring
    /// used to re-fold every scanned entry's title on
    /// every keystroke. A store refresh rebuilds the whole
    /// snapshot, so this can never go stale against
    /// `title`.
    title_prepared: crate::model::PreparedField,
    kind: crabby_clipboard::EntryKind,
    pinned: bool,
    created_unix: Option<i64>,
    source_label: Option<&'static str>,
}

/// Defence in depth at the provider boundary: the store
/// never persists sensitive entries and drops them on load,
/// but a hand-built history or injected strings bypass that,
/// so re-check with the real detector plus the local shapes.
fn clipboard_entry_is_sensitive(entry: &crabby_clipboard::Entry) -> bool {
    entry.sensitive
        || crabby_clipboard::looks_sensitive(&entry.text)
        || looks_sensitive(&entry.text)
}

fn snapshot_entry(entry: &crabby_clipboard::Entry) -> Option<ClipboardEntrySnapshot> {
    // Size first: do not scan or clone an oversized entry
    // even to decide whether it is sensitive.
    if entry.text.len() > MAX_CLIPBOARD_ENTRY_BYTES || clipboard_entry_is_sensitive(entry) {
        return None;
    }
    let title = entry.preview();
    Some(ClipboardEntrySnapshot {
        id: entry.id,
        text: entry.text.clone(),
        title_prepared: crate::model::PreparedField::new(&title),
        title,
        kind: entry.kind,
        pinned: entry.pinned,
        created_unix: Some(entry.created_unix),
        source_label: Some(entry.source.label()),
    })
}

/// Mutable provider state behind a `RefCell`: the
/// [`Provider`] trait is `&self`, and a store-backed
/// provider refreshes its snapshot when the store file
/// changes (see [`ClipboardProvider::from_store`]).
/// `RefCell` is `Send` (the trait bound) but not `Sync`;
/// the overlay/agent host owns the provider on one thread,
/// like every other provider.
struct ClipboardState {
    entries: Vec<ClipboardEntrySnapshot>,
    status: SourceStatus,
    note: String,
    now_unix: i64,
    /// A store load has succeeded at least once, so a later
    /// unreadable store keeps the last good snapshot instead
    /// of dropping to not-wired.
    store_loaded: bool,
    /// Successful store reloads after construction.
    refreshes: usize,
    /// Store load attempts, initial load included. A stamp
    /// is recorded per attempt, so an unchanged unreadable
    /// store is not re-read on every keystroke.
    load_attempts: usize,
}

/// Identity of one store file at one moment, for change
/// detection without reading it: length + modification
/// time, plus the filesystem identity where the platform
/// exposes one, so an atomic-rename save that lands with
/// the same length and timestamp still counts as a change.
#[derive(Clone, Copy, PartialEq, Eq)]
struct StoreFileStamp {
    len: u64,
    modified: Option<SystemTime>,
    identity: u128,
}

fn store_file_stamp(path: &Path) -> Option<StoreFileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        ((meta.dev() as u128) << 64) | meta.ino() as u128
    };
    #[cfg(windows)]
    let identity = {
        use std::os::windows::fs::MetadataExt;
        meta.creation_time() as u128
    };
    #[cfg(not(any(unix, windows)))]
    let identity = 0u128;
    Some(StoreFileStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        identity,
    })
}

/// What a store-backed provider watches: the primary store
/// and its last-good backup (the loader recovers from the
/// backup, so a backup-only change is a real change), and
/// the stamps of the last load attempt.
struct ClipboardStoreWatch {
    path: PathBuf,
    stamps: RefCell<(Option<StoreFileStamp>, Option<StoreFileStamp>)>,
}

impl ClipboardStoreWatch {
    fn current_stamps(&self) -> (Option<StoreFileStamp>, Option<StoreFileStamp>) {
        (
            store_file_stamp(&self.path),
            store_file_stamp(&crabby_clipboard::backup_path(&self.path)),
        )
    }
}

pub struct ClipboardProvider {
    state: RefCell<ClipboardState>,
    /// `Some` only for [`ClipboardProvider::from_store`]:
    /// demo/injected/history snapshots are fixed by
    /// construction and never refresh.
    store: Option<ClipboardStoreWatch>,
}

/// Snapshot cap: a hostile or corrupted store must not make
/// the overlay clone an unbounded history at startup.
pub const MAX_CLIPBOARD_SNAPSHOT: usize = 1_000;
/// Total text bytes held in one snapshot: the per-entry
/// cap times the entry cap would otherwise clone ~250 MiB
/// of clipboard text into memory.
pub const MAX_CLIPBOARD_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
/// Body-match scan cap per entry (chars): title/keyword
/// fuzzy still applies past it.
const CLIPBOARD_BODY_SCAN_CHARS: usize = 65_536;

impl ClipboardProvider {
    fn from_snapshot(
        entries: Vec<ClipboardEntrySnapshot>,
        status: SourceStatus,
        note: String,
        now_unix: i64,
    ) -> Self {
        Self {
            state: RefCell::new(ClipboardState {
                entries,
                status,
                note,
                now_unix,
                store_loaded: false,
                refreshes: 0,
                load_attempts: 0,
            }),
            store: None,
        }
    }

    /// Successful store reloads since construction (0 for
    /// demo/injected/history providers, which never
    /// refresh). Hosts can surface this as a freshness
    /// diagnostic; it carries no entry data.
    pub fn refresh_count(&self) -> usize {
        self.state.borrow().refreshes
    }

    /// Sanitise plain strings (demo/injected) through the
    /// same boundary as real entries. Returns the snapshot
    /// plus how many strings were hidden as sensitive.
    fn sanitise_strings(
        texts: Vec<String>,
        source_label: Option<&'static str>,
    ) -> (Vec<ClipboardEntrySnapshot>, usize, usize) {
        let mut hidden = 0;
        let mut oversized = 0;
        let mut entries = Vec::new();
        let mut total_bytes = 0usize;
        // Scan past the snapshot cap like the store path:
        // sensitive/oversized strings must not crowd out
        // valid entries behind them.
        for (i, text) in texts
            .into_iter()
            .take(MAX_CLIPBOARD_SNAPSHOT_SCAN)
            .enumerate()
        {
            if entries.len() >= MAX_CLIPBOARD_SNAPSHOT {
                break;
            }
            if total_bytes.saturating_add(text.len()) > MAX_CLIPBOARD_SNAPSHOT_BYTES {
                oversized += 1;
                continue;
            }
            if text.len() > MAX_CLIPBOARD_ENTRY_BYTES {
                oversized += 1;
                continue;
            }
            let entry = crabby_clipboard::Entry {
                id: i as u64,
                kind: crabby_clipboard::classify(&text),
                text,
                pinned: false,
                created_unix: 0,
                source: crabby_clipboard::Source::Demo,
                sensitive: false,
                copy_count: 0,
            };
            match snapshot_entry(&entry) {
                Some(mut snap) => {
                    snap.created_unix = None;
                    snap.source_label = source_label;
                    total_bytes += snap.text.len();
                    entries.push(snap);
                }
                None => hidden += 1,
            }
        }
        (entries, hidden, oversized)
    }

    pub fn demo() -> Self {
        let (entries, hidden, oversized) = Self::sanitise_strings(
            vec![
                "https://crabbyfiles.com/download".into(),
                "cargo test --manifest-path crates/crabby-search/Cargo.toml".into(),
                "Meeting notes: ship the search overlay, then wire the shell hotkey.".into(),
                "#f06423".into(),
                "Quarterly report draft - final numbers pending review".into(),
            ],
            Some("Demo"),
        );
        let mut note = "Demo entries; not your real clipboard".to_string();
        if hidden > 0 {
            note.push_str(&format!(" · {hidden} sensitive entries hidden"));
        }
        if oversized > 0 {
            note.push_str(&format!(" · {oversized} oversized entries hidden"));
        }
        Self::from_snapshot(entries, SourceStatus::Demo, note, 0)
    }

    pub fn not_wired() -> Self {
        Self::from_snapshot(
            Vec::new(),
            SourceStatus::NotWired,
            "Not wired to a Crabby Clipboard store; no entries shown \
             (opted out, or no per-user data directory; pass \
             --clipboard-store PATH)"
                .into(),
            0,
        )
    }

    pub fn injected(entries: Vec<String>) -> Self {
        let (entries, hidden, oversized) = Self::sanitise_strings(entries, None);
        let mut note = format!(
            "Entries supplied by the host app · {} entries",
            entries.len()
        );
        if hidden > 0 {
            note.push_str(&format!(" · {hidden} sensitive entries hidden"));
        }
        if oversized > 0 {
            note.push_str(&format!(" · {oversized} oversized entries hidden"));
        }
        Self::from_snapshot(entries, SourceStatus::Live, note, 0)
    }

    /// Snapshot a loaded Crabby Clipboard history. Store
    /// order (newest first, as the model maintains it) is
    /// preserved; sensitive entries are excluded entirely.
    /// A fixed snapshot: it does not refresh (use
    /// [`ClipboardProvider::from_store`] for a live store).
    pub fn from_history(history: crabby_clipboard::History, now_unix: i64) -> Self {
        let (entries, note) = Self::snapshot_history(&history, 0, 0, 0, false, false);
        Self::from_snapshot(entries, SourceStatus::Live, note, now_unix)
    }

    /// Build a snapshot + honest note from a loaded history.
    /// `store_backed` distinguishes a live store (refreshes
    /// when the file changes) from a host-supplied snapshot;
    /// `recovered_from_backup` is surfaced, never hidden:
    /// the primary store could not be read and these entries
    /// came from its last-good backup copy.
    fn snapshot_history(
        history: &crabby_clipboard::History,
        skipped: usize,
        sensitive_dropped: usize,
        duplicates_dropped: usize,
        store_backed: bool,
        recovered_from_backup: bool,
    ) -> (Vec<ClipboardEntrySnapshot>, String) {
        // Count sensitive entries actually examined; entries
        // past the snapshot cap are neither shown nor counted
        // as hidden-sensitive.
        let mut entries: Vec<ClipboardEntrySnapshot> = Vec::new();
        let mut hidden = sensitive_dropped;
        let mut oversized = 0usize;
        let mut total_bytes = 0usize;
        // Bounded scan as well as bounded snapshot: entries
        // past the scan cap are neither shown nor counted.
        for entry in history.entries.iter().take(MAX_CLIPBOARD_SNAPSHOT_SCAN) {
            if entries.len() >= MAX_CLIPBOARD_SNAPSHOT {
                break;
            }
            if entry.text.len() > MAX_CLIPBOARD_ENTRY_BYTES
                || total_bytes.saturating_add(entry.text.len()) > MAX_CLIPBOARD_SNAPSHOT_BYTES
            {
                oversized += 1;
                continue;
            }
            match snapshot_entry(entry) {
                Some(snap) => {
                    total_bytes += snap.text.len();
                    entries.push(snap);
                }
                None => hidden += 1,
            }
        }
        let mut note = if store_backed {
            format!(
                "Live Crabby Clipboard store · {} entries · refreshes when the store changes",
                entries.len()
            )
        } else {
            format!(
                "Crabby Clipboard snapshot · {} entries · supplied by the host",
                entries.len()
            )
        };
        if recovered_from_backup {
            note.push_str(" · recovered from the backup copy (primary store unreadable)");
        }
        if hidden > 0 {
            note.push_str(&format!(" · {hidden} sensitive entries hidden"));
        }
        if oversized > 0 {
            note.push_str(&format!(" · {oversized} oversized entries hidden"));
        }
        if skipped > 0 {
            note.push_str(&format!(" · {skipped} corrupt lines skipped"));
        }
        if duplicates_dropped > 0 {
            note.push_str(&format!(" · {duplicates_dropped} duplicates dropped"));
        }
        (entries, note)
    }

    /// Wire the provider to a Crabby Clipboard store file,
    /// read-only. Never saves: rewriting would drop corrupt
    /// lines and race the Clipboard app.
    ///
    /// The snapshot refreshes when the store (or its
    /// last-good backup, which the loader recovers from)
    /// changes on disk: the stamps are checked on every
    /// `items`/`note`/`status` call, so entries copied
    /// after the overlay started appear without a restart,
    /// and entries removed from the store stop showing.
    /// Transitions are honest in the note: a store that
    /// appears after startup goes live; a store deleted
    /// after loading clears its entries (deleted history
    /// must not linger in search); a store that becomes
    /// unreadable keeps the last good snapshot, labelled as
    /// such, until a readable store replaces it. A missing
    /// store is live-but-empty; a store that has never been
    /// readable is not-wired with no entries. Notes carry
    /// counts only — never entry text, raw errors, or paths.
    pub fn from_store(path: &Path, now_unix: i64) -> Self {
        let watch = ClipboardStoreWatch {
            path: path.to_path_buf(),
            stamps: RefCell::new((None, None)),
        };
        let stamps = watch.current_stamps();
        *watch.stamps.borrow_mut() = stamps;
        let mut provider = Self::from_snapshot(
            Vec::new(),
            SourceStatus::Live,
            "Crabby Clipboard store not found; no entries shown".into(),
            now_unix,
        );
        provider.store = Some(watch);
        if stamps != (None, None) {
            provider.load_store(false);
        }
        provider
    }

    /// One store load attempt against the current files.
    /// `refresh` distinguishes a reload (counted, and an
    /// unreadable store keeps the last good snapshot) from
    /// the initial load. Callers record the stamps first,
    /// so a file that changes again mid-load is picked up
    /// by the next check instead of being lost.
    fn load_store(&self, refresh: bool) {
        let Some(watch) = &self.store else { return };
        let result = crabby_clipboard::load_history_with_report(&watch.path);
        let mut state = self.state.borrow_mut();
        state.load_attempts += 1;
        match result {
            Ok(report) => {
                let (entries, note) = Self::snapshot_history(
                    &report.history,
                    report.skipped_total,
                    report.sensitive_dropped,
                    report.duplicates_dropped,
                    true,
                    report.recovered_from_backup,
                );
                state.entries = entries;
                state.status = SourceStatus::Live;
                state.note = note;
                state.store_loaded = true;
                if refresh {
                    state.refreshes += 1;
                }
                // Relative-time labels must not freeze at
                // construction once the store is live.
                state.now_unix = state.now_unix.max(crate::now_unix());
            }
            Err(_) => {
                if state.store_loaded {
                    // Keep serving the last good snapshot,
                    // labelled; the recorded stamp stops a
                    // re-read loop until the file changes.
                    if !state.note.contains("refresh failed") {
                        state
                            .note
                            .push_str(" · refresh failed; showing last loaded entries");
                    }
                } else {
                    state.entries = Vec::new();
                    state.status = SourceStatus::NotWired;
                    state.note =
                        "Crabby Clipboard store could not be read; no entries shown".into();
                }
            }
        }
    }

    /// Reload the snapshot if the store or its backup
    /// changed since the last load attempt. Cheap when
    /// unchanged: two `stat`s, no read. No-op for
    /// demo/injected/history providers.
    fn refresh_if_changed(&self) {
        let Some(watch) = &self.store else { return };
        let current = watch.current_stamps();
        if current == *watch.stamps.borrow() {
            return;
        }
        *watch.stamps.borrow_mut() = current;
        if current == (None, None) {
            // Store and backup both gone. Clear rather than
            // keep showing history the user deleted; a store
            // that reappears reloads on the next check.
            let mut state = self.state.borrow_mut();
            let had_entries = !state.entries.is_empty() || state.store_loaded;
            state.entries = Vec::new();
            state.status = SourceStatus::Live;
            state.store_loaded = false;
            state.refreshes += 1;
            state.note = if had_entries {
                "Crabby Clipboard store removed; entries cleared".into()
            } else {
                "Crabby Clipboard store not found; no entries shown".into()
            };
            return;
        }
        self.load_store(true);
    }
}

/// Preview body cap: a 256 KiB entry must not be cloned
/// whole into every result's preview (the copy action still
/// carries the full text).
const CLIPBOARD_PREVIEW_MAX_LINES: usize = 20;
const CLIPBOARD_PREVIEW_MAX_CHARS: usize = 2000;

fn clipboard_preview_body(text: &str) -> String {
    // Bounded while building: a single 256 KiB line used
    // to be cloned whole into the preview, counted
    // char-by-char, then re-collected at the cap -- and
    // the count itself rescanned the growing body per
    // line. Track the char length incrementally and copy
    // at most the chars that can survive the cap; the
    // result (including exactly-at-cap and separator
    // edges) is byte-identical.
    let mut body = String::with_capacity(text.len().min(CLIPBOARD_PREVIEW_MAX_CHARS * 4));
    let mut body_chars = 0usize;
    let mut truncated = false;
    for (i, line) in text.lines().enumerate() {
        if i >= CLIPBOARD_PREVIEW_MAX_LINES {
            truncated = true;
            break;
        }
        if i > 0 {
            if body_chars >= CLIPBOARD_PREVIEW_MAX_CHARS {
                // The separator alone crosses the cap; the
                // old code truncated it (and the line) away.
                truncated = true;
                break;
            }
            body.push('\n');
            body_chars += 1;
        }
        let allowance = CLIPBOARD_PREVIEW_MAX_CHARS - body_chars;
        // Byte end of the first `allowance` chars, and
        // whether the line has any char past them.
        let mut end = line.len();
        let mut line_chars = 0usize;
        for (byte, _) in line.char_indices() {
            if line_chars == allowance {
                end = byte;
                break;
            }
            line_chars += 1;
        }
        if end < line.len() {
            body.push_str(&line[..end]);
            truncated = true;
            break;
        }
        body.push_str(line);
        body_chars += line_chars;
    }
    if truncated {
        body.push_str("\n… (preview truncated; Enter copies the full entry)");
    }
    body
}

impl ClipboardProvider {
    fn entry_item(
        &self,
        entry: &ClipboardEntrySnapshot,
        status: SourceStatus,
        now_unix: i64,
    ) -> SearchItem {
        let chars = entry.text.chars().count();
        let mut subtitle = format!("Clipboard · {}", entry.kind.label());
        if entry.pinned {
            subtitle.push_str(" · Pinned");
        }
        if let Some(created) = entry.created_unix {
            subtitle.push_str(&format!(" · {}", relative_time(now_unix, created)));
        }
        subtitle.push_str(&format!(" · {chars} chars · Enter copies"));
        let mut keywords = vec![
            "copy".to_string(),
            "paste".to_string(),
            clipboard_kind_keyword(entry.kind).to_string(),
        ];
        if entry.pinned {
            keywords.push("pinned".to_string());
        }
        let mut meta = vec![
            ("Category".to_string(), "Clipboard".into()),
            ("Source".to_string(), status.label().into()),
            ("Kind".to_string(), entry.kind.label().into()),
            ("Size".to_string(), format!("{chars} chars")),
            (
                "Pinned".to_string(),
                if entry.pinned {
                    "Yes".into()
                } else {
                    "No".into()
                },
            ),
        ];
        if let Some(source) = entry.source_label {
            meta.push(("Origin".to_string(), source.into()));
        }
        SearchItem {
            id: format!("clipboard:{}", entry.id),
            title: entry.title.clone(),
            subtitle,
            category: Category::Clipboard,
            keywords,
            provider: "Clipboard".into(),
            status,
            action: ItemAction::CopyText(entry.text.clone()),
            preview: Preview {
                heading: "Clipboard entry".into(),
                body: vec![
                    clipboard_preview_body(&entry.text),
                    "Enter copies this entry back to the clipboard.".into(),
                ],
                meta,
            },
            sensitive: false,
            rank_hint: None,
        }
    }
}

impl Provider for ClipboardProvider {
    fn id(&self) -> &'static str {
        "clipboard"
    }
    fn label(&self) -> &'static str {
        "Clipboard"
    }
    fn category(&self) -> Category {
        Category::Clipboard
    }
    fn status(&self) -> SourceStatus {
        self.refresh_if_changed();
        self.state.borrow().status
    }
    fn note(&self) -> String {
        self.refresh_if_changed();
        self.state.borrow().note.clone()
    }
    fn items(&self, query: &str) -> Vec<SearchItem> {
        self.refresh_if_changed();
        let state = self.state.borrow();
        let tokens: Vec<String> = query
            .split_whitespace()
            .take(crate::model::MAX_QUERY_TOKENS)
            .map(|t| t.to_lowercase())
            .collect();
        if tokens.is_empty() {
            return state
                .entries
                .iter()
                .take(50)
                .map(|e| self.entry_item(e, state.status, state.now_unix))
                .collect();
        }
        // KMP automata for ASCII body tokens, prepared once
        // per query: anchored candidate search is still
        // quadratic when the first byte is everywhere
        // (`a^511+b` over an `a^65536` body, per entry).
        let body_needles: Vec<Option<crate::index_executor::FoldedNeedle>> = tokens
            .iter()
            .map(|t| {
                let effective = t.strip_prefix('-').filter(|n| !n.is_empty()).unwrap_or(t);
                effective
                    .is_ascii()
                    .then(|| crate::index_executor::FoldedNeedle::new(effective.as_bytes()))
            })
            .collect();
        // Title-side scoring tokenises the query once and
        // scores borrowed fields: re-tokenising and
        // building a probe item per entry allocated an id,
        // title clone, subtitle, and keyword list for every
        // non-matching entry on every keystroke.
        // Folded once per query, not once per entry per field.
        let query_tokens = crate::model::prepare_tokens(&crate::model::tokenize_query(query));
        // A non-ASCII body token needs the entry prefix
        // folded; fold once per entry into one buffer
        // reused across entries (exactly `to_lowercase()`,
        // sigma included), not once per token per entry.
        let needs_folded_prefix = tokens.iter().any(|t| {
            !t.strip_prefix('-')
                .filter(|n| !n.is_empty())
                .unwrap_or(t)
                .is_ascii()
        });
        let mut folded_prefix = String::new();
        // Probe subtitle/keywords are statics from a closed
        // set (7 kinds x pinned), folded once per query
        // here and shared by every entry: scoring used to
        // re-fold the same subtitle and keyword strings
        // for each of up to MAX_CLIPBOARD_SNAPSHOT entries
        // on every keystroke. Slots fill lazily, so kinds
        // absent from the snapshot never fold at all.
        let mut probe_statics = ClipboardProbeStatics::default();
        let mut out = Vec::new();
        for entry in &state.entries {
            if out.len() >= 100 {
                break;
            }
            // Body matching: every query token must appear in
            // the entry text (Clipboard's own search matches
            // content; title-only fuzzy would miss line 3 of
            // a multi-line clip). Sensitive entries are not
            // in the snapshot, so this is never an oracle.
            // Bounded prefix, matched without lowercasing a
            // copy of every entry per keystroke: ASCII tokens
            // search the raw bytes case-insensitively; only a
            // non-ASCII token pays for a folded copy.
            let prefix_end = entry
                .text
                .char_indices()
                .nth(CLIPBOARD_BODY_SCAN_CHARS)
                .map(|(i, _)| i)
                .unwrap_or(entry.text.len());
            let prefix = &entry.text[..prefix_end];
            if needs_folded_prefix {
                crate::index_executor::fold_lowercase_into(&mut folded_prefix, prefix);
            }
            // Negated tokens (`-draft`) must exclude on body
            // too: rank_hint bypasses generic scoring, whose
            // negation only sees title/subtitle/keywords.
            let contains = |idx: usize, t: &str| -> bool {
                match &body_needles[idx] {
                    // Empty effective token never matches, as
                    // the old anchored helper behaved.
                    Some(needle) => !t.is_empty() && needle.contains_in(prefix.as_bytes()),
                    None => folded_prefix.contains(t),
                }
            };
            let body_match = tokens.iter().enumerate().all(|(idx, t)| {
                if let Some(neg) = t.strip_prefix('-').filter(|n| !n.is_empty()) {
                    !contains(idx, neg)
                } else {
                    contains(idx, t)
                }
            }) && tokens.iter().any(|t| !t.starts_with('-'));
            // Judge title/keyword fuzzy on borrowed fields
            // with no copy payload: constructing the real
            // item (full CopyText clone + preview) for every
            // non-matching entry is wasted work and copies
            // entry text into items that are then dropped.
            // Subtitle and keywords are the probe item's,
            // as statics folded once per query (above): the
            // kind set is closed, so no per-entry format,
            // lowercase, or fold allocation. The title is
            // the snapshot's own fold, built once per
            // snapshot instead of once per entry per
            // keystroke.
            let (probe_subtitle, probe_keywords) = probe_statics.get(entry.kind, entry.pinned);
            let mut fields = crate::model::PreparedFields::with_prepared_fields(
                &entry.title_prepared,
                probe_subtitle,
                probe_keywords,
            );
            let title_match = crate::model::score_fields_prepared(
                &query_tokens,
                Category::Clipboard,
                &mut fields,
            )
            .is_some();
            if body_match || title_match {
                let mut it = self.entry_item(entry, state.status, state.now_unix);
                if body_match && !title_match {
                    // Trust the provider match when the generic
                    // scorer cannot see it (token only in body);
                    // when title/keywords also match, keep normal
                    // scoring and highlighting.
                    it.rank_hint = Some(350);
                }
                out.push(it);
            }
        }
        out
    }
}

/// Folded probe statics for one clipboard query: one
/// subtitle per (kind, pinned) and one keyword triple
/// per kind, each folded on first use and then shared
/// by every entry of that kind. Exactly the fields the
/// per-entry `PreparedFields::new` folded, so scoring
/// (weights, field order, keyword cap, highlights) is
/// unchanged; only the repeated folding is gone.
#[derive(Default)]
struct ClipboardProbeStatics {
    subtitles: [Option<crate::model::PreparedField>; 14],
    keywords: [Option<[crate::model::PreparedField; 3]>; 7],
}

impl ClipboardProbeStatics {
    fn get(
        &mut self,
        kind: crabby_clipboard::EntryKind,
        pinned: bool,
    ) -> (&crate::model::PreparedField, &[crate::model::PreparedField]) {
        let kind_idx = crabby_clipboard::EntryKind::ALL
            .iter()
            .position(|k| *k == kind)
            .unwrap_or(0);
        let subtitle_idx = kind_idx * 2 + usize::from(pinned);
        if self.subtitles[subtitle_idx].is_none() {
            self.subtitles[subtitle_idx] = Some(crate::model::PreparedField::new(
                clipboard_probe_subtitle(kind, pinned),
            ));
        }
        if self.keywords[kind_idx].is_none() {
            self.keywords[kind_idx] = Some([
                crate::model::PreparedField::new("copy"),
                crate::model::PreparedField::new("paste"),
                crate::model::PreparedField::new(clipboard_kind_keyword(kind)),
            ]);
        }
        (
            self.subtitles[subtitle_idx].as_ref().unwrap(),
            self.keywords[kind_idx].as_ref().unwrap(),
        )
    }
}

/// Lowercase keyword for a clipboard kind: exactly
/// `kind.label().to_ascii_lowercase()` for the closed
/// kind set, without allocating per entry.
fn clipboard_kind_keyword(kind: crabby_clipboard::EntryKind) -> &'static str {
    use crabby_clipboard::EntryKind;
    match kind {
        EntryKind::Url => "url",
        EntryKind::Email => "email",
        EntryKind::Path => "path",
        EntryKind::Color => "colour",
        EntryKind::Number => "number",
        EntryKind::Code => "code",
        EntryKind::Text => "text",
    }
}

/// Probe subtitle for title-side scoring: exactly
/// `format!("Clipboard \u{b7} {}{} \u{b7} Enter copies",
/// kind.label(), pinned)` as a static per kind/pinned.
fn clipboard_probe_subtitle(kind: crabby_clipboard::EntryKind, pinned: bool) -> &'static str {
    use crabby_clipboard::EntryKind;
    match (kind, pinned) {
        (EntryKind::Url, false) => "Clipboard \u{b7} URL \u{b7} Enter copies",
        (EntryKind::Url, true) => "Clipboard \u{b7} URL \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Email, false) => "Clipboard \u{b7} Email \u{b7} Enter copies",
        (EntryKind::Email, true) => "Clipboard \u{b7} Email \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Path, false) => "Clipboard \u{b7} Path \u{b7} Enter copies",
        (EntryKind::Path, true) => "Clipboard \u{b7} Path \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Color, false) => "Clipboard \u{b7} Colour \u{b7} Enter copies",
        (EntryKind::Color, true) => "Clipboard \u{b7} Colour \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Number, false) => "Clipboard \u{b7} Number \u{b7} Enter copies",
        (EntryKind::Number, true) => "Clipboard \u{b7} Number \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Code, false) => "Clipboard \u{b7} Code \u{b7} Enter copies",
        (EntryKind::Code, true) => "Clipboard \u{b7} Code \u{b7} Pinned \u{b7} Enter copies",
        (EntryKind::Text, false) => "Clipboard \u{b7} Text \u{b7} Enter copies",
        (EntryKind::Text, true) => "Clipboard \u{b7} Text \u{b7} Pinned \u{b7} Enter copies",
    }
}

/// Case-insensitive ASCII substring search (KMP; see
/// `FoldedNeedle`). Anchoring on first-byte candidates was
/// still quadratic for a long near-match token over
/// `aaaa…` text. Empty needle never matches here, unlike
/// the manifest helper. Hot paths prepare the needle once
/// per query instead of calling this per entry.
#[cfg(test)]
fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    let folded: Vec<u8> = needle.iter().map(|b| b.to_ascii_lowercase()).collect();
    crate::index_executor::FoldedNeedle::new(&folded).contains_in(haystack)
}

/// First ASCII-case-insensitive occurrence of `needle`
/// (lowercase ASCII) at or after `from`, as a byte
/// position in `haystack`. Exactly the positions
/// `haystack.to_ascii_lowercase().find(needle)` reports:
/// ASCII folding preserves byte length and positions,
/// and a non-ASCII byte can never equal an ASCII needle
/// byte (UTF-8 lead/continuation bytes are >= 0x80), so
/// matches always land on char boundaries. Anchored on
/// first-byte candidates; every needle used here is at
/// most 13 bytes, so the scan stays linear in the
/// haystack with a small constant.
fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from > haystack.len() || needle.len() > haystack.len() - from {
        return None;
    }
    let first = needle[0].to_ascii_lowercase();
    (from..=haystack.len() - needle.len()).find(|&i| {
        haystack[i].to_ascii_lowercase() == first
            && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle)
    })
}

fn contains_ascii_case_insensitive_str(haystack: &str, needle: &str) -> bool {
    find_ascii_case_insensitive(haystack.as_bytes(), needle.as_bytes(), 0).is_some()
}

/// `text.ends_with(suffix)` under ASCII folding, for a
/// lowercase ASCII `suffix`.
fn ends_with_ascii_case_insensitive(text: &str, suffix: &str) -> bool {
    text.len() >= suffix.len()
        && text.as_bytes()[text.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

/// Lightweight secret shape check, kept as a second net
/// alongside Crabby Clipboard's full detector (see
/// `clipboard_entry_is_sensitive`).
pub fn looks_sensitive(text: &str) -> bool {
    // Format characters are stripped by display sanitisation,
    // so judge the same canonical text the user would see:
    // `ghp_<ZWSP>...` must not evade detection then reveal.
    // Only pay for the stripped copy when a format
    // character is actually present, and never build a
    // lowercased copy of the whole text: every check
    // below is an ASCII needle searched case-insensitively
    // in place (this runs per result item and per
    // clipboard entry, over text that can be large).
    let is_format = |c: char| matches!(c, '\u{00ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{feff}');
    let owned: std::borrow::Cow<'_, str> = if text.chars().any(is_format) {
        std::borrow::Cow::Owned(text.chars().filter(|c| !is_format(*c)).collect())
    } else {
        std::borrow::Cow::Borrowed(text)
    };
    let t = owned.trim();
    // Prefixed credential shapes, embedded ("token: ghp_…"
    // pasted from a log line is still a credential) but at a
    // word boundary with a plausible token body: "task-123"
    // and "disk-space" contain "sk-" without being keys, and
    // a bare "sk-" mention is not a secret either.
    const PREFIXES: &[(&str, usize)] = &[
        ("ghp_", 16),
        ("gho_", 16),
        ("github_pat_", 16),
        ("sk-", 16),
        ("sk_live_", 16),
        ("sk_test_", 16),
        ("rk_live_", 16),
        ("akia", 12),
        ("asia", 12),
        ("aiza", 20),
        ("glpat-", 16),
        ("xoxb-", 10),
        ("xoxp-", 10),
        ("xoxa-", 10),
        ("xoxs-", 10),
        ("xoxr-", 10),
        ("hf_", 20),
        ("npm_", 20),
        ("pypi-", 16),
        ("dop_v1_", 32),
        ("shpat_", 16),
    ];
    for (prefix, min_body) in PREFIXES {
        let mut from = 0;
        while let Some(pos) = find_ascii_case_insensitive(t.as_bytes(), prefix.as_bytes(), from) {
            // Distinctive prefixes are sensitive even glued
            // to a word (`xghp_...`); only the generic `sk-`
            // keeps the boundary rule (`task-...`).
            let boundary = *prefix != "sk-"
                || pos == 0
                || !t.as_bytes()[pos - 1].is_ascii_alphanumeric()
                    && !matches!(t.as_bytes()[pos - 1], b'_' | b'-');
            // AKIA/ASIA keys are uppercase in the original
            // text; AIza is mixed-case with that exact head.
            let case_ok = match *prefix {
                "akia" => t[pos..].starts_with("AKIA"),
                "asia" => t[pos..].starts_with("ASIA"),
                "aiza" => t[pos..].starts_with("AIza"),
                _ => true,
            };
            // Boundary/case first, and only count up to the
            // minimum body: collecting the whole token run
            // per occurrence is quadratic on text like
            // "x" + "sk-" * 80_000.
            let body_len = if boundary && case_ok {
                t[pos + prefix.len()..]
                    .chars()
                    .take(*min_body)
                    .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
                    .count()
            } else {
                0
            };
            if boundary && case_ok && body_len >= *min_body {
                return true;
            }
            from = pos + prefix.len();
        }
    }
    if contains_ascii_case_insensitive_str(t, "-----begin")
        && contains_ascii_case_insensitive_str(t, "private key")
    {
        return true;
    }
    // `Bearer <long token>` / `Authorization: Basic <base64>`
    // headers. Every occurrence: a benign first "bearer x"
    // must not shield a real token later in the same text.
    for scheme in ["bearer ", "basic "] {
        let mut from = 0;
        while let Some(pos) = find_ascii_case_insensitive(t.as_bytes(), scheme.as_bytes(), from) {
            let token = t[pos + scheme.len()..].trim_start();
            let token = token
                .split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
                .next()
                .unwrap_or("");
            let before = t[..pos].trim_end();
            let auth_context = ends_with_ascii_case_insensitive(before, "authorization:")
                || ends_with_ascii_case_insensitive(before, "authorization")
                || scheme == "bearer ";
            if auth_context
                && token.len() >= 12
                && token.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '/' | '=')
                })
                && (scheme == "basic "
                    || token.len() >= 16
                    || token.chars().any(|c| c.is_ascii_digit()))
            {
                return true;
            }
            from = pos + scheme.len();
        }
    }
    // JWT: three base64url segments, header segment starting
    // with the usual `eyJ` ({"alg"…). Also embedded in text.
    for token in t.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '<' | '>'
            )
    }) {
        let token = token.trim_matches(|c| matches!(c, '.' | ':' | '='));
        let mut parts = token.split('.');
        if let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            let seg = |v: &str| {
                v.len() >= 8
                    && v.chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
            };
            if a.starts_with("eyJ") && seg(a) && seg(b) && seg(c) {
                return true;
            }
        }
    }
    // Credential URL: scheme://user:password@host (including
    // redis://:password@host). A bare user@host is not enough.
    {
        let mut from = 0;
        while let Some(pos) = find_ascii_case_insensitive(t.as_bytes(), b"://", from) {
            let start = pos + 3;
            let rest = &t[start..];
            let authority = rest
                .split(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
                .next()
                .unwrap_or("");
            if let Some((userinfo, host)) = authority.rsplit_once('@') {
                if !host.is_empty() {
                    if let Some((user, pass)) = userinfo.split_once(':') {
                        if !pass.is_empty() && (!user.is_empty() || pass.len() >= 4) {
                            return true;
                        }
                    }
                }
            }
            from = start;
        }
    }
    if (contains_ascii_case_insensitive_str(t, "api_key")
        || contains_ascii_case_insensitive_str(t, "apikey")
        || contains_ascii_case_insensitive_str(t, "password")
        || contains_ascii_case_insensitive_str(t, "secret")
        || contains_ascii_case_insensitive_str(t, "access_token"))
        && (t.contains('=') || t.contains(':'))
    {
        return true;
    }
    // `api_key <value>` / `password is <value>` shapes: a
    // credential keyword followed by a long value token.
    for keyword in ["api_key", "apikey", "password", "secret", "access_token"] {
        let mut from = 0;
        while let Some(pos) = find_ascii_case_insensitive(t.as_bytes(), keyword.as_bytes(), from) {
            let rest = t[pos + keyword.len()..].trim_start_matches([' ', '\t', ':', '=']);
            let (rest, explicit_is) = match rest.strip_prefix("is ") {
                Some(r) => (r, true),
                None => (rest, false),
            };
            let value = rest.split_whitespace().next().unwrap_or("");
            // `password is hunter2`: explicit credential
            // assignment is sensitive at any value length.
            if value.len() >= 12 || (explicit_is && !value.is_empty()) {
                return true;
            }
            from = pos + keyword.len();
        }
    }
    false
}

// ---------- files: live bounded scan or demo fixture ----------

#[derive(Clone, Debug)]
pub struct FileEntry {
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: i64,
}

pub struct FilesProvider {
    pub entries: Vec<FileEntry>,
    pub status: SourceStatus,
    pub root_label: String,
    pub now_unix: i64,
}

impl FilesProvider {
    /// Real scan: bounded walk (depth, count) of `roots`,
    /// skipping hidden entries and build/VCS noise. Reads
    /// names and metadata only, never file contents.
    pub fn scan(roots: &[PathBuf], max_depth: usize, max_entries: usize, now_unix: i64) -> Self {
        Self::scan_scoped(roots, &[], max_depth, max_entries, now_unix)
    }

    /// Like [`FilesProvider::scan`], plus deny carve-outs:
    /// anything at or under a `deny_roots` path (compared
    /// canonically) is excluded, so an agent host can scope
    /// search to its granted roots without leaking a nested
    /// `Deny` subtree's file names. The walk itself also skips
    /// credential-named entries (`crabby_agent_types`) and
    /// never follows symlinks, so a planted link cannot widen
    /// the scan beyond the roots.
    pub fn scan_scoped(
        roots: &[PathBuf],
        deny_roots: &[PathBuf],
        max_depth: usize,
        max_entries: usize,
        now_unix: i64,
    ) -> Self {
        // Caller-supplied bounds are clamped: an unbounded
        // depth would recurse until the stack gives out on a
        // deep tree, and an unbounded count defeats the
        // bounded-scan promise.
        let max_depth = max_depth.min(32);
        let max_entries = max_entries.min(50_000);
        let deny: Vec<PathBuf> = deny_roots
            .iter()
            .filter_map(|d| std::fs::canonicalize(d).ok())
            .collect();
        let mut entries = Vec::new();
        for root in roots {
            walk(root, 0, max_depth, max_entries, &deny, &mut entries);
            if entries.len() >= max_entries {
                break;
            }
        }
        let root_label = roots
            .iter()
            .map(|r| r.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        Self {
            entries,
            status: SourceStatus::Live,
            root_label,
            now_unix,
        }
    }

    /// Default live roots: home plus the usual document
    /// folders when they exist (subset, not a full-disk index).
    pub fn scan_home(now_unix: i64) -> Self {
        Self::scan(&home_document_roots(), 3, 4000, now_unix)
    }

    pub fn demo(now_unix: i64) -> Self {
        let day = 86_400;
        let mk = |path: &str, is_dir: bool, size: u64, age_days: i64| FileEntry {
            path: PathBuf::from(path),
            is_dir,
            size,
            modified_unix: now_unix - age_days * day,
        };
        Self {
            entries: vec![
                mk("~/Documents/Quarterly report.pdf", false, 2_400_000, 1),
                mk("~/Documents/Search overlay spec.md", false, 18_240, 0),
                mk("~/Documents/Budget 2026.xlsx", false, 96_000, 3),
                mk("~/Downloads/crabbyfiles-setup.zip", false, 14_800_000, 2),
                mk("~/Pictures/Terminal screenshot.png", false, 840_000, 5),
                mk("~/Projects/crabby-search", true, 0, 0),
                mk("~/Projects/terminal-notes.txt", false, 4_096, 7),
                mk("~/Documents/Resume - Roshan.pdf", false, 210_000, 12),
                mk("~/Music/Focus playlist.m3u", false, 2_048, 20),
                mk("~/Documents/Travel itinerary.pdf", false, 320_000, 9),
            ],
            status: SourceStatus::Demo,
            root_label: "demo fixture".into(),
            now_unix,
        }
    }
}

fn walk(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    max_entries: usize,
    deny: &[PathBuf],
    out: &mut Vec<FileEntry>,
) {
    if depth > max_depth || out.len() >= max_entries {
        return;
    }
    let Ok(read) = std::fs::read_dir(dir) else {
        return;
    };
    // Bounded materialisation: one directory with millions
    // of entries must not allocate/sort them all before the
    // entry cap is consulted. Keep only as many as the
    // remaining budget could still list (plus slack for
    // skipped names); past that the scan is partial by cap,
    // which the entry count already reports.
    let remaining = max_entries.saturating_sub(out.len());
    let keep = remaining.saturating_mul(4).saturating_add(64).min(65_536);
    let mut children: Vec<PathBuf> = read
        .filter_map(|e| e.ok().map(|e| e.path()))
        .take(keep)
        .collect();
    children.sort();
    for path in children {
        if out.len() >= max_entries {
            return;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.starts_with('.')
            || matches!(name.as_str(), "target" | "node_modules" | "__pycache__")
            || crabby_agent_types::is_sensitive_file_name(&name)
        {
            continue;
        }
        // Symlinks are never listed or descended: following one
        // could escape the scan roots (or cycle), and listing
        // its name would leak an out-of-root target's existence
        // through an agent query.
        let Ok(link_meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if link_meta.file_type().is_symlink() {
            continue;
        }
        if !deny.is_empty() {
            match std::fs::canonicalize(&path) {
                Ok(canon) if deny.iter().any(|d| canon.starts_with(d)) => continue,
                Ok(_) => {}
                Err(_) => continue,
            }
        }
        let meta = link_meta;
        let modified_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        out.push(FileEntry {
            path: path.clone(),
            is_dir: meta.is_dir(),
            size: meta.len(),
            modified_unix,
        });
        if meta.is_dir() {
            walk(&path, depth + 1, max_depth, max_entries, deny, out);
        }
    }
}

impl Provider for FilesProvider {
    fn id(&self) -> &'static str {
        "files"
    }
    fn label(&self) -> &'static str {
        "Files"
    }
    fn category(&self) -> Category {
        Category::File
    }
    fn status(&self) -> SourceStatus {
        self.status
    }
    fn note(&self) -> String {
        match self.status {
            SourceStatus::Live => format!(
                "Live scan of {} ({} entries, names + metadata only)",
                self.root_label,
                self.entries.len()
            ),
            _ => "Demo fixture files; run without --demo for a live home scan".into(),
        }
    }
    fn items(&self, _query: &str) -> Vec<SearchItem> {
        self.entries
            .iter()
            .take(10_000)
            .map(|e| {
                let name = e
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| e.path.display().to_string());
                let parent = e
                    .path
                    .parent()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                let kind = if e.is_dir {
                    "Folder".to_string()
                } else {
                    e.path
                        .extension()
                        .map(|x| format!("{} file", x.to_string_lossy().to_uppercase()))
                        .unwrap_or_else(|| "File".into())
                };
                let modified = if e.modified_unix > 0 {
                    relative_time(self.now_unix, e.modified_unix)
                } else {
                    "unknown".into()
                };
                let mut it = item(
                    format!("files:{}", e.path.display()),
                    &name,
                    format!("{kind} · {parent}"),
                    Category::File,
                    &[if e.is_dir { "folder directory" } else { "document" }],
                    "Files",
                    self.status,
                    ItemAction::OpenPath(e.path.display().to_string()),
                    preview(
                        &name,
                        &[
                            &e.path.display().to_string(),
                            "Enter opens this (folders in CrabbyFiles; files in their default app).",
                        ],
                        &[
                            ("Category", "File".into()),
                            ("Source", self.status.label().into()),
                            ("Kind", kind),
                            ("Size", if e.is_dir { "-".into() } else { human_size(e.size) }),
                            ("Modified", modified),
                        ],
                    ),
                );
                // A credential-named entry (injected past the
                // walk's skip, or a sensitive parent dir) is
                // flagged so agent reads exclude it entirely.
                it.sensitive =
                    crabby_agent_types::is_sensitive_file_name(&e.path.display().to_string());
                it
            })
            .collect()
    }
}

// ---------- assembly ----------

/// Demo engine providers: fixture files + demo clipboard,
/// labelled everywhere. Catalogs and calculator are the same
/// as live (they are catalogs by nature).
pub fn demo_providers(now_unix: i64) -> Vec<Box<dyn Provider>> {
    demo_providers_with_saved(
        now_unix,
        crate::saved_searches::SavedSearches::demo(now_unix),
    )
}

/// Demo providers sharing `saved` with the host/agent facade,
/// so Ctrl+S / Delete / agent verbs mutate the same fixture
/// the provider renders (in memory only, never persisted).
pub fn demo_providers_with_saved(
    now_unix: i64,
    saved: crate::saved_searches::SavedSearches,
) -> Vec<Box<dyn Provider>> {
    vec![
        Box::new(AppsProvider),
        Box::new(FilesProvider::demo(now_unix)),
        Box::new(SettingsProvider),
        Box::new(ActionsProvider),
        Box::new(CalculatorProvider),
        Box::new(UnitConversionProvider),
        Box::new(ClipboardProvider::demo()),
        Box::new(crate::saved_searches::SavedSearchesProvider::new(saved)),
    ]
}

/// Default live file roots: home `Documents`/`Downloads`/
/// `Desktop` when they exist, else home itself, else none.
pub fn home_document_roots() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    let mut roots = Vec::new();
    if let Some(home) = home {
        for sub in ["Documents", "Downloads", "Desktop"] {
            let p = home.join(sub);
            if p.is_dir() {
                roots.push(p);
            }
        }
        if roots.is_empty() {
            roots.push(home);
        }
    }
    roots
}

fn clipboard_provider(store: Option<PathBuf>, now_unix: i64) -> ClipboardProvider {
    match store {
        Some(path) => ClipboardProvider::from_store(&path, now_unix),
        None => ClipboardProvider::not_wired(),
    }
}

/// Live providers: real bounded home scan for files;
/// clipboard honestly not wired without a store path;
/// catalogs as labelled.
pub fn live_providers(now_unix: i64, scan_root: Option<PathBuf>) -> Vec<Box<dyn Provider>> {
    live_providers_with_clipboard(now_unix, scan_root, None)
}

/// Live providers with the clipboard provider wired to a
/// Crabby Clipboard store file (read-only, refreshes when
/// the store changes; sensitive entries excluded). `None`
/// keeps clipboard honestly not wired; the binary resolves
/// the canonical default (`crate::store_paths`) unless the
/// user opted out, library hosts pass a path explicitly.
pub fn live_providers_with_clipboard(
    now_unix: i64,
    scan_root: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
) -> Vec<Box<dyn Provider>> {
    live_providers_with_clipboard_and_saved(
        now_unix,
        scan_root,
        clipboard_store,
        crate::saved_searches::SavedSearches::not_wired(now_unix),
    )
}

/// Live providers with clipboard and saved searches wired to
/// their store files. `saved` is the shared handle the host
/// also gives the agent facade, so provider, overlay keys
/// and agent verbs mutate one store. A not-wired handle
/// keeps saved searches honestly empty.
pub fn live_providers_with_clipboard_and_saved(
    now_unix: i64,
    scan_root: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
    saved: crate::saved_searches::SavedSearches,
) -> Vec<Box<dyn Provider>> {
    let files = match scan_root {
        Some(root) => FilesProvider::scan(&[root], 3, 4000, now_unix),
        None => FilesProvider::scan_home(now_unix),
    };
    vec![
        Box::new(AppsProvider),
        Box::new(crate::installed_apps::InstalledAppsProvider::system()),
        Box::new(files),
        Box::new(SettingsProvider),
        Box::new(ActionsProvider),
        Box::new(CalculatorProvider),
        Box::new(UnitConversionProvider),
        Box::new(clipboard_provider(clipboard_store, now_unix)),
        Box::new(crate::saved_searches::SavedSearchesProvider::new(saved)),
    ]
}

/// Live providers with the persistent CrabbyFiles index for
/// files (operator + content search, ranked; see
/// `crate::file_search`). With `cache_path`, the index is
/// loaded and incrementally updated instead of re-crawled.
/// Indexing is synchronous here; progress/cancellation are
/// available on `IndexedFilesProvider` directly.
pub fn live_providers_indexed(
    scan_root: Option<PathBuf>,
    cache_path: Option<PathBuf>,
) -> Result<Vec<Box<dyn Provider>>, crabby_core::IndexError> {
    live_providers_indexed_with_clipboard(crate::now_unix(), scan_root, cache_path, None)
}

/// Indexed live providers with clipboard wired to a Crabby
/// Clipboard store file (see `live_providers_with_clipboard`).
pub fn live_providers_indexed_with_clipboard(
    now_unix: i64,
    scan_root: Option<PathBuf>,
    cache_path: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
) -> Result<Vec<Box<dyn Provider>>, crabby_core::IndexError> {
    live_providers_indexed_with_clipboard_and_saved(
        now_unix,
        scan_root,
        cache_path,
        clipboard_store,
        crate::saved_searches::SavedSearches::not_wired(now_unix),
    )
}

/// Indexed live providers with clipboard and saved searches
/// wired (see `live_providers_with_clipboard_and_saved`).
pub fn live_providers_indexed_with_clipboard_and_saved(
    now_unix: i64,
    scan_root: Option<PathBuf>,
    cache_path: Option<PathBuf>,
    clipboard_store: Option<PathBuf>,
    saved: crate::saved_searches::SavedSearches,
) -> Result<Vec<Box<dyn Provider>>, crabby_core::IndexError> {
    let roots = match scan_root {
        Some(root) => vec![root],
        None => home_document_roots(),
    };
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let files = match cache_path {
        Some(cache) => {
            crate::file_search::IndexedFilesProvider::open_or_build(roots, cache, &|_| {}, &cancel)?
        }
        None => crate::file_search::IndexedFilesProvider::build(roots, &|_| {}, &cancel)?,
    };
    Ok(vec![
        Box::new(AppsProvider),
        Box::new(crate::installed_apps::InstalledAppsProvider::system()),
        Box::new(files),
        Box::new(SettingsProvider),
        Box::new(ActionsProvider),
        Box::new(CalculatorProvider),
        Box::new(UnitConversionProvider),
        Box::new(clipboard_provider(clipboard_store, now_unix)),
        Box::new(crate::saved_searches::SavedSearchesProvider::new(saved)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Engine;

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn ranking_across_providers() {
        let engine = Engine::new(demo_providers(NOW));
        let results = engine.search("terminal", None, 10, NOW);
        assert_eq!(results[0].item.id, "apps:terminal");
        // Calculator beats everything for math.
        let results = engine.search("128*46", None, 10, NOW);
        assert_eq!(results[0].item.category, Category::Calculator);
        assert!(results[0].item.title.contains("5888"));
        // Prefix scopes.
        let results = engine.search("file:report", None, 10, NOW);
        assert!(results.iter().all(|r| r.item.category == Category::File));
        assert!(results[0].item.title.contains("report"));
        let results = engine.search(">theme", None, 10, NOW);
        assert!(results.iter().all(|r| r.item.category == Category::Action));
        // Keyword match: "wifi" finds the network setting.
        let results = engine.search("wifi", None, 10, NOW);
        assert_eq!(results[0].item.id, "settings:network.wifi-ethernet");
        // Multi-token AND.
        let results = engine.search("crabby terminal", None, 10, NOW);
        assert_eq!(results[0].item.id, "apps:terminal");
        assert!(engine.search("zzzzqq", None, 10, NOW).is_empty());
    }

    #[test]
    fn settings_catalog_parity_queries_land() {
        let engine = Engine::new(demo_providers(NOW));
        // Pages the old 21-slug catalog could not find at all.
        for (query, want) in [
            ("group policy", "settings:system.group-policy"),
            ("storage spaces", "settings:system.storage-spaces"),
            ("task scheduler", "settings:apps.scheduler"),
            ("family safety", "settings:accounts.family-safety"),
            ("character map", "settings:accessibility.character-map"),
            (
                "speech recognition",
                "settings:accessibility.speech-recognition",
            ),
            ("device manager", "settings:devices.device-manager"),
            ("recovery", "settings:update.recovery"),
        ] {
            let results = engine.search(query, None, 10, NOW);
            assert_eq!(results[0].item.id, want, "query {query:?}");
        }
        // Legacy alias queries still land on their core page.
        for (query, want) in [
            ("appearance", "settings:personalization.theme"),
            ("wallpaper", "settings:personalization.theme"),
            ("about this device", "settings:system.about"),
            ("default browser", "settings:apps.defaults"),
        ] {
            let results = engine.search(query, None, 10, NOW);
            assert!(
                results.iter().take(5).any(|r| r.item.id == want),
                "query {query:?} -> {:?}",
                results.iter().map(|r| &r.item.id).collect::<Vec<_>>()
            );
        }
        // Honest backend wording rides the preview, never upgraded.
        let vpn = SettingsProvider
            .items("")
            .into_iter()
            .find(|i| i.id == "settings:network.vpn-proxy")
            .unwrap();
        assert!(vpn.subtitle.contains("stored only"), "{}", vpn.subtitle);
        assert!(vpn
            .preview
            .body
            .iter()
            .any(|b| b.contains("stored preferences; no system backend yet")));
        let recovery = SettingsProvider
            .items("")
            .into_iter()
            .find(|i| i.id == "settings:update.recovery")
            .unwrap();
        assert!(recovery
            .preview
            .meta
            .iter()
            .any(|(k, v)| k == "Sibling program" && v == "crabby-recovery"));
    }

    #[test]
    fn empty_query_recents_first() {
        let mut engine = Engine::new(demo_providers(NOW));
        engine.history.record("apps:calculator", NOW - 60);
        engine.history.record("apps:terminal", NOW - 3600);
        let results = engine.search("", None, 8, NOW);
        assert_eq!(results[0].item.id, "apps:calculator");
        assert_eq!(results[1].item.id, "apps:terminal");
        // Frecency reorders a near-tie query.
        let mut engine = Engine::new(demo_providers(NOW));
        for _ in 0..8 {
            engine.history.record("settings:privacy.search", NOW - 60);
        }
        let results = engine.search("search", None, 10, NOW);
        assert_eq!(results[0].item.id, "settings:privacy.search");
    }

    #[test]
    fn live_scan_reads_real_files() {
        let dir = std::env::temp_dir().join(format!("crabby-search-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("alpha-report.txt"), b"hello").unwrap();
        std::fs::write(dir.join("sub/beta.md"), b"# hi").unwrap();
        std::fs::write(dir.join(".hidden"), b"x").unwrap();
        let provider = FilesProvider::scan(&[dir.clone()], 3, 100, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        let titles: Vec<String> = provider.items("").iter().map(|i| i.title.clone()).collect();
        assert!(titles.contains(&"alpha-report.txt".to_string()));
        assert!(titles.contains(&"beta.md".to_string()));
        assert!(!titles.contains(&".hidden".to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn honest_statuses() {
        let live = live_providers(NOW, Some(PathBuf::from("/nonexistent-crabby-search")));
        let notes: Vec<_> = live.iter().map(|p| (p.id(), p.status())).collect();
        assert!(notes.contains(&("files", SourceStatus::Live)));
        assert!(notes.contains(&("clipboard", SourceStatus::NotWired)));
        assert!(notes.contains(&("apps", SourceStatus::Catalog)));
        assert!(notes.contains(&("calculator", SourceStatus::Live)));
    }

    // ---------- clipboard store wiring ----------

    fn clip_entry(id: u64, text: &str, pinned: bool, created_unix: i64) -> crabby_clipboard::Entry {
        crabby_clipboard::Entry {
            id,
            kind: crabby_clipboard::classify(text),
            text: text.to_string(),
            pinned,
            created_unix,
            source: crabby_clipboard::Source::Captured,
            sensitive: false,
            copy_count: 0,
        }
    }

    fn history_of(entries: Vec<crabby_clipboard::Entry>) -> crabby_clipboard::History {
        let mut history = crabby_clipboard::History::default();
        history.entries = entries;
        history
    }

    fn fake_secret() -> String {
        ["ghp", "_1234567890abcdefghij"].concat()
    }

    #[test]
    fn clipboard_from_history_maps_real_entries() {
        let provider = ClipboardProvider::from_history(
            history_of(vec![
                clip_entry(42, "https://example.com/docs", true, NOW - 3600),
                clip_entry(7, "plain meeting note", false, NOW - 60),
            ]),
            NOW,
        );
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(provider.note().contains("2 entries"), "{}", provider.note());
        assert!(!provider.note().contains("example"));
        let items = provider.items("");
        assert_eq!(items.len(), 2);
        let url = &items[0];
        assert_eq!(url.id, "clipboard:42");
        assert_eq!(url.title, "https://example.com/docs");
        assert!(url.subtitle.contains("URL"), "{}", url.subtitle);
        assert!(url.subtitle.contains("Pinned"), "{}", url.subtitle);
        assert!(url.subtitle.contains("1 h ago"), "{}", url.subtitle);
        assert!(url.keywords.iter().any(|k| k == "url"));
        assert!(url.keywords.iter().any(|k| k == "pinned"));
        assert!(!url.keywords.iter().any(|k| k.contains("example")));
        assert_eq!(
            url.action,
            ItemAction::CopyText("https://example.com/docs".into())
        );
        assert!(!url.sensitive);
        assert!(url
            .preview
            .meta
            .contains(&("Origin".to_string(), "Captured".into())));
        assert_eq!(items[1].id, "clipboard:7");
    }

    #[test]
    fn clipboard_sensitive_entry_never_appears() {
        let secret = fake_secret();
        let mut flagged = clip_entry(9, &secret, false, NOW);
        flagged.sensitive = true;
        let provider = ClipboardProvider::from_history(
            history_of(vec![flagged, clip_entry(3, "ordinary note", false, NOW)]),
            NOW,
        );
        assert!(
            provider.note().contains("1 sensitive"),
            "{}",
            provider.note()
        );
        assert!(!provider.note().contains(&secret));
        for query in ["", "ghp", "ghp_1234", secret.as_str()] {
            let items = provider.items(query);
            assert!(
                items.iter().all(|i| i.id != "clipboard:9"),
                "query {query:?} leaked the sensitive entry"
            );
            assert!(
                !format!("{items:?}").contains(&secret),
                "query {query:?} leaked secret text"
            );
        }
        assert_eq!(provider.items("").len(), 1);
        // Engine/agent path: scoped query is not an oracle.
        let engine = Engine::new(vec![Box::new(provider)]);
        let results = engine.search("clip:ghp", None, 10, NOW);
        assert!(results
            .iter()
            .all(|r| r.item.category != Category::Clipboard));
    }

    #[test]
    fn clipboard_unflagged_secret_is_still_excluded() {
        // Bearer shape: the local minimal check misses it, the
        // real Crabby Clipboard detector catches it. The entry
        // is pushed unflagged, bypassing model insert checks.
        let bearer = ["Bearer ", "abcdef1234567890ABCDEF"].concat();
        assert!(looks_sensitive(&bearer));
        assert!(crabby_clipboard::looks_sensitive(&bearer));
        let provider = ClipboardProvider::from_history(
            history_of(vec![
                clip_entry(5, &bearer, false, NOW),
                clip_entry(6, "visible note", false, NOW),
            ]),
            NOW,
        );
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:6");
        assert!(!format!("{items:?}").contains("abcdef1234567890"));
    }

    #[test]
    fn clipboard_query_matches_body_with_rank_hint() {
        let provider = ClipboardProvider::from_history(
            history_of(vec![clip_entry(
                11,
                "alpha line\nbeta line\ngamma-token here",
                false,
                NOW,
            )]),
            NOW,
        );
        let items = provider.items("gamma-token");
        assert_eq!(items.len(), 1);
        assert!(items[0].rank_hint.is_some());
        // Multi-token AND across lines.
        assert_eq!(provider.items("alpha gamma-token").len(), 1);
        assert!(provider.items("alpha missing-token").is_empty());
        assert!(provider.items("zzzzqq").is_empty());
        // Title fuzzy still works without a body substring.
        assert_eq!(provider.items("alpa").len(), 1);
    }

    #[test]
    fn clipboard_empty_query_is_capped_and_ordered() {
        let entries: Vec<_> = (1..=120u64)
            .map(|i| clip_entry(i, &format!("unique entry {i}"), false, NOW - i as i64))
            .collect();
        let provider = ClipboardProvider::from_history(history_of(entries), NOW);
        let items = provider.items("");
        assert_eq!(items.len(), 50);
        assert_eq!(items[0].id, "clipboard:1");
        assert_eq!(items[49].id, "clipboard:50");
        let queried = provider.items("unique");
        assert_eq!(queried.len(), 100);
        assert_eq!(queried[0].id, "clipboard:1");
        assert_eq!(queried[99].id, "clipboard:100");
    }

    #[test]
    fn clipboard_preview_is_capped() {
        let text = (0..30)
            .map(|i| format!("line {i} {}", "x".repeat(100)))
            .collect::<Vec<_>>()
            .join("\n");
        let provider = ClipboardProvider::from_history(
            history_of(vec![clip_entry(21, &text, false, NOW)]),
            NOW,
        );
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert!(items[0].preview.body[0].contains("preview truncated"));
        assert!(items[0].preview.body[0].chars().count() <= 2100);
        assert_eq!(items[0].action, ItemAction::CopyText(text));
        assert!(items[0].title.chars().count() <= 91);
    }

    fn clip_temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-search-clip-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn clipboard_from_store_missing_file_is_honest() {
        let dir = clip_temp_dir("missing");
        let path = dir.join("no-such-store.crabby");
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(provider.items("").is_empty());
        assert!(provider.note().contains("not found"), "{}", provider.note());
        assert!(!provider.note().contains(&dir.display().to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_from_store_corrupt_and_sensitive_lines_reported_by_count() {
        let dir = clip_temp_dir("corrupt");
        let path = dir.join("clipboard.crabby");
        let secret = fake_secret();
        let content = format!(
            "crabby-clipboard-history 2\n\
             entry 31 {NOW} 0 0 captured stored note text\n\
             this line is corrupt\n\
             entry 32 {NOW} 0 0 captured {secret}\n"
        );
        std::fs::write(&path, &content).unwrap();
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:31");
        assert!(provider.note().contains("1 corrupt"), "{}", provider.note());
        assert!(
            provider.note().contains("1 sensitive"),
            "{}",
            provider.note()
        );
        assert!(!provider.note().contains(&secret));
        assert!(!format!("{items:?}").contains(&secret));
        // Read-only: Search never rewrites the store.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_from_store_unreadable_is_not_wired() {
        let dir = clip_temp_dir("badheader");
        let path = dir.join("clipboard.crabby");
        std::fs::write(&path, "not a clipboard store\n").unwrap();
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::NotWired);
        assert!(provider.items("").is_empty());
        assert!(!provider.note().contains(&dir.display().to_string()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn write_clip_store(path: &Path, entries: &[(u64, &str)]) {
        let mut content = String::from("crabby-clipboard-history 2\n");
        for (id, text) in entries {
            content.push_str(&format!("entry {id} {NOW} 0 0 captured {text}\n"));
        }
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn clipboard_store_refresh_picks_up_new_and_removed_entries() {
        let dir = clip_temp_dir("refresh");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(51, "first copied note")]);
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.items("").len(), 1);
        assert_eq!(provider.refresh_count(), 0);
        assert!(
            provider.note().contains("refreshes when the store changes"),
            "{}",
            provider.note()
        );
        // Unchanged store: repeated calls do not reload.
        let _ = provider.items("");
        let _ = provider.note();
        let _ = provider.status();
        assert_eq!(provider.refresh_count(), 0);
        assert_eq!(provider.state.borrow().load_attempts, 1);
        // A new copy lands in the store: it appears without
        // rebuilding the provider (no overlay restart).
        write_clip_store(
            &path,
            &[(52, "second copied note"), (51, "first copied note")],
        );
        let items = provider.items("");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "clipboard:52");
        assert_eq!(provider.refresh_count(), 1);
        assert!(provider.note().contains("2 entries"), "{}", provider.note());
        // Removal is honoured too: deleted history must not
        // linger in search.
        write_clip_store(&path, &[(52, "second copied note")]);
        assert!(provider.items("first").is_empty());
        assert_eq!(provider.items("").len(), 1);
        assert_eq!(provider.refresh_count(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_store_appearing_after_startup_goes_live() {
        let dir = clip_temp_dir("appears");
        let path = dir.join("clipboard.crabby");
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(provider.items("").is_empty());
        assert!(provider.note().contains("not found"), "{}", provider.note());
        write_clip_store(&path, &[(61, "arrived after startup")]);
        let items = provider.items("arrived");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:61");
        assert_eq!(provider.refresh_count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_store_deleted_clears_entries_then_recovers() {
        let dir = clip_temp_dir("deleted");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(71, "soon to be deleted note")]);
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.items("").len(), 1);
        std::fs::remove_file(&path).unwrap();
        assert!(provider.items("").is_empty());
        assert!(provider.items("deleted").is_empty());
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(
            provider.note().contains("removed; entries cleared"),
            "{}",
            provider.note()
        );
        // A fresh store at the same path goes live again.
        write_clip_store(&path, &[(72, "fresh store note")]);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:72");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_store_unreadable_refresh_keeps_last_good_without_looping() {
        let dir = clip_temp_dir("refresh-bad");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(81, "last good note")]);
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.items("").len(), 1);
        // Primary and backup both unreadable: keep serving
        // the last good snapshot, labelled, and do not
        // re-read the same broken files on every call.
        std::fs::write(&path, "garbage, not a store, longer than before\n").unwrap();
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:81");
        assert_eq!(provider.status(), SourceStatus::Live);
        assert!(
            provider
                .note()
                .contains("refresh failed; showing last loaded entries"),
            "{}",
            provider.note()
        );
        let attempts = provider.state.borrow().load_attempts;
        let _ = provider.items("");
        let _ = provider.note();
        let _ = provider.status();
        assert_eq!(provider.state.borrow().load_attempts, attempts);
        assert_eq!(provider.refresh_count(), 0);
        // A readable store replaces it and clears the label.
        write_clip_store(&path, &[(82, "recovered note")]);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:82");
        assert!(!provider.note().contains("refresh failed"));
        assert_eq!(provider.refresh_count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_store_backup_recovery_is_used_and_labelled() {
        let dir = clip_temp_dir("backup");
        let path = dir.join("clipboard.crabby");
        // Only the backup copy exists (primary deleted or
        // never written): recovery must still find entries.
        write_clip_store(
            &crabby_clipboard::backup_path(&path),
            &[(91, "backup only note")],
        );
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.status(), SourceStatus::Live);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:91");
        assert!(
            provider.note().contains("recovered from the backup copy"),
            "{}",
            provider.note()
        );
        // Primary reappears healthy: normal live note again.
        write_clip_store(&path, &[(92, "primary is back note")]);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:92");
        assert!(!provider.note().contains("recovered from the backup"));
        // Primary corrupted while the backup is good:
        // refresh recovers from the backup, labelled.
        std::fs::write(&path, "corrupted primary, definitely not a store\n").unwrap();
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:91");
        assert!(
            provider.note().contains("recovered from the backup copy"),
            "{}",
            provider.note()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_refresh_never_surfaces_sensitive_entries() {
        let dir = clip_temp_dir("refresh-secret");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(101, "ordinary note")]);
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.items("").len(), 1);
        let secret = fake_secret();
        write_clip_store(&path, &[(102, &secret), (101, "ordinary note")]);
        assert_eq!(provider.items("").len(), 1);
        assert_eq!(provider.items("")[0].id, "clipboard:101");
        // No match oracle: a token only the secret contains
        // finds nothing (short fuzzy queries may still match
        // the ordinary entry, which carries no secret text).
        assert!(provider.items("1234567890abcdefghij").is_empty());
        assert!(provider.items(&secret).is_empty());
        assert!(
            provider.note().contains("1 sensitive"),
            "{}",
            provider.note()
        );
        assert!(!provider.note().contains(&secret));
        assert!(!format!("{:?}", provider.items("")).contains(&secret));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_engine_sees_refreshed_entries_without_rebuild() {
        let dir = clip_temp_dir("refresh-engine");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(111, "engine visible note")]);
        let engine = Engine::new(vec![Box::new(ClipboardProvider::from_store(&path, NOW))]);
        assert!(engine
            .search("clip:engine", None, 10, NOW)
            .iter()
            .any(|r| r.item.id == "clipboard:111"));
        write_clip_store(
            &path,
            &[(112, "engine refreshed note"), (111, "engine visible note")],
        );
        assert!(engine
            .search("clip:refreshed", None, 10, NOW)
            .iter()
            .any(|r| r.item.id == "clipboard:112"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clipboard_fixed_snapshots_never_refresh() {
        for provider in [
            ClipboardProvider::demo(),
            ClipboardProvider::injected(vec!["host supplied note".into()]),
            ClipboardProvider::not_wired(),
            ClipboardProvider::from_history(
                history_of(vec![clip_entry(121, "history note", false, NOW)]),
                NOW,
            ),
        ] {
            let before = provider.items("").len();
            let _ = provider.note();
            let _ = provider.status();
            assert_eq!(provider.items("").len(), before);
            assert_eq!(provider.refresh_count(), 0);
            assert_eq!(provider.state.borrow().load_attempts, 0);
        }
        // The host-supplied snapshot note must not claim to
        // be a live refreshing store.
        let provider = ClipboardProvider::from_history(
            history_of(vec![clip_entry(122, "history note", false, NOW)]),
            NOW,
        );
        assert!(
            provider.note().contains("supplied by the host"),
            "{}",
            provider.note()
        );
    }

    #[cfg(unix)]
    #[test]
    fn clipboard_store_atomic_rename_same_size_is_detected() {
        // Clipboard saves by atomic rename; a same-length
        // replacement must still refresh (filesystem
        // identity is part of the stamp).
        let dir = clip_temp_dir("rename");
        let path = dir.join("clipboard.crabby");
        write_clip_store(&path, &[(131, "aaaa bbbb")]);
        let provider = ClipboardProvider::from_store(&path, NOW);
        assert_eq!(provider.items("aaaa").len(), 1);
        let tmp = dir.join("clipboard.crabby.tmp");
        write_clip_store(&tmp, &[(131, "cccc dddd")]);
        std::fs::rename(&tmp, &path).unwrap();
        assert!(provider.items("aaaa").is_empty());
        assert_eq!(provider.items("cccc").len(), 1);
        assert_eq!(provider.refresh_count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_providers_with_clipboard_store_is_live() {
        let dir = clip_temp_dir("live");
        let path = dir.join("clipboard.crabby");
        std::fs::write(
            &path,
            format!("crabby-clipboard-history 2\nentry 41 {NOW} 1 0 manual wired entry\n"),
        )
        .unwrap();
        let providers = live_providers_with_clipboard(
            NOW,
            Some(PathBuf::from("/nonexistent-crabby-search")),
            Some(path),
        );
        let clipboard = providers.iter().find(|p| p.id() == "clipboard").unwrap();
        assert_eq!(clipboard.status(), SourceStatus::Live);
        let items = clipboard.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "clipboard:41");
        // Without a store path it stays honestly not wired
        // (also covered by honest_statuses).
        let providers = live_providers_with_clipboard(
            NOW,
            Some(PathBuf::from("/nonexistent-crabby-search")),
            None,
        );
        let clipboard = providers.iter().find(|p| p.id() == "clipboard").unwrap();
        assert_eq!(clipboard.status(), SourceStatus::NotWired);
        assert!(clipboard.items("").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn demo_and_injected_clipboard_unchanged_except_sanitised() {
        let demo = ClipboardProvider::demo();
        assert_eq!(demo.status(), SourceStatus::Demo);
        assert_eq!(demo.items("").len(), 5);
        let secret = fake_secret();
        let injected =
            ClipboardProvider::injected(vec!["host supplied note".into(), secret.clone()]);
        assert_eq!(injected.status(), SourceStatus::Live);
        let items = injected.items("");
        assert_eq!(items.len(), 1);
        assert!(!format!("{items:?}").contains(&secret));
        assert!(
            injected.note().contains("1 sensitive"),
            "{}",
            injected.note()
        );
    }

    #[test]
    fn file_scan_skips_sensitive_symlinks_and_deny_roots() {
        let base =
            std::env::temp_dir().join(format!("crabby-search-scan-test-{}", std::process::id()));
        let root = base.join("root");
        let vault = root.join("vault");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::write(root.join("report.txt"), "x").unwrap();
        std::fs::write(root.join("credentials.json"), "{}").unwrap();
        std::fs::write(root.join("key.pem"), "x").unwrap();
        std::fs::write(vault.join("inside.txt"), "x").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc", root.join("escape")).unwrap();
            std::os::unix::fs::symlink(root.join("report.txt"), root.join("alias.txt")).unwrap();
        }
        let provider = FilesProvider::scan_scoped(
            std::slice::from_ref(&root),
            std::slice::from_ref(&vault),
            3,
            4000,
            NOW,
        );
        let names: Vec<String> = provider
            .entries
            .iter()
            .map(|e| e.path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().any(|n| n == "report.txt"), "{names:?}");
        for banned in [
            "credentials.json",
            "key.pem",
            "inside.txt",
            "escape",
            "alias.txt",
        ] {
            assert!(
                !names.iter().any(|n| n == banned),
                "{banned} leaked: {names:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn sensitive_shapes_embedded_and_bearer() {
        assert!(looks_sensitive("token: ghp_0123456789abcdef"));
        assert!(looks_sensitive("Authorization: Bearer abcdef0123456789xyz"));
        assert!(looks_sensitive("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(looks_sensitive("access_token: abc"));
        assert!(!looks_sensitive("the bearer of good news"));
        assert!(!looks_sensitive("quarterly report draft"));
        // Embedded secrets never become clipboard items.
        let provider = ClipboardProvider::injected(vec![
            "ordinary note".into(),
            "see ghp_0123456789abcdef in the log".into(),
        ]);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "ordinary note");
    }

    #[test]
    fn scan_bounds_are_clamped() {
        // Absurd caller bounds do not hang or crash; the scan
        // still returns the bounded fixture entries.
        let dir =
            std::env::temp_dir().join(format!("crabby-search-scan-clamp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("a/b/c")).unwrap();
        std::fs::write(dir.join("a/b/c/deep.txt"), b"x").unwrap();
        let provider = FilesProvider::scan(&[dir.clone()], usize::MAX, usize::MAX, NOW);
        assert!(provider.entries.len() <= 50_000);
        assert!(provider
            .entries
            .iter()
            .any(|e| e.path.ends_with("deep.txt")));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn unit_conversion_is_a_live_quick_answer() {
        let engine = Engine::new(demo_providers(NOW));
        let results = engine.search("5 km in miles", None, 10, NOW);
        assert_eq!(results[0].item.id, "convert:5 km in miles");
        assert_eq!(results[0].item.category, Category::Calculator);
        assert!(results[0].item.title.contains("3.10686 mi"));
        assert!(matches!(
            &results[0].item.action,
            ItemAction::CopyText(t) if t == "3.10686 mi"
        ));
        // Scoped form and fraction form.
        let results = engine.search("convert:1/2 inch in mm", None, 10, NOW);
        assert!(results[0].item.title.contains("12.7 mm"));
        // Currency / cross-dimension never fabricate an answer.
        assert!(conversion_item("5 usd in eur").is_none());
        assert!(conversion_item("5 km in kg").is_none());
        // Agent execute rebuild path.
        let rebuilt = conversion_item_from_id("convert:100 f to c").unwrap();
        assert!(rebuilt.title.contains("37.777"));
        // Settings catalog mirrors all 59 Shell core pages.
        let settings = SettingsProvider.items("");
        assert_eq!(settings.len(), 59);
        assert!(settings.iter().any(|i| i.id == "settings:system.power"));
        assert!(settings
            .iter()
            .any(|i| i.id == "settings:system.group-policy"));
        assert!(settings.iter().all(|i| i
            .preview
            .meta
            .iter()
            .any(|(k, v)| k == "Deep link" && v.starts_with("crabby-settings://"))));
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_sensitive_shapes_embedded() {
        // Bearer token followed by more log text is still a
        // credential shape.
        assert!(looks_sensitive(
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789 (retry 2)"
        ));
        assert!(looks_sensitive("api_key abcdefghijklmnopqrstuvwxyz"));
        assert!(looks_sensitive("password is correcthorsebatterystaple"));
        // A benign first occurrence must not shield a later one.
        assert!(looks_sensitive("bearer x Bearer abcdefghijklmnop"));
        assert!(looks_sensitive(
            "password is x password is correcthorsebatterystaple"
        ));
        assert!(!looks_sensitive("the password field is empty"));
        assert!(!looks_sensitive("Bearer of good news"));
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    const NOW: i64 = 1_797_372_330;

    #[test]
    fn looks_sensitive_basic_jwt_credential_url_and_sk_boundary() {
        // False negatives fixed.
        assert!(looks_sensitive("Authorization: Basic dXNlcjpwYXNzd29yZA=="));
        assert!(looks_sensitive("authorization basic dXNlcjpwYXNzd29yZA=="));
        assert!(looks_sensitive(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123"
        ));
        assert!(looks_sensitive(
            "saved postgres://alice:hunter2pass@db.example.com/app"
        ));
        assert!(looks_sensitive("redis://:hunter2pass@cache.example.com"));
        assert!(looks_sensitive("key sk-proj-1234567890abcdefghij"));
        // sk- false positives: embedded in ordinary words or
        // too short to be a key.
        assert!(!looks_sensitive("task-123 is done"));
        assert!(!looks_sensitive("disk-space report"));
        assert!(!looks_sensitive("ask-me about the sk- prefix"));
        assert!(!looks_sensitive("basic principles of design"));
        assert!(!looks_sensitive("https://alice@example.com/docs"));
        assert!(!looks_sensitive("version 1.2.3 release notes"));
    }

    #[test]
    fn clipboard_oversized_entries_excluded_and_scan_capped() {
        let big = "x".repeat(MAX_CLIPBOARD_ENTRY_BYTES + 1);
        let provider = ClipboardProvider::injected(vec![big, "ordinary note".into()]);
        let items = provider.items("");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "ordinary note");
        assert!(
            provider.note().contains("1 oversized"),
            "{}",
            provider.note()
        );
        // Snapshot scan cap: a valid entry past the scan bound
        // (behind a flood of sensitive entries) is not shown,
        // and the hidden count stops at the bound.
        let mut entries: Vec<crabby_clipboard::Entry> = (0..MAX_CLIPBOARD_SNAPSHOT_SCAN)
            .map(|i| {
                let mut e = clip_entry_for_test(i as u64, "ordinary");
                e.sensitive = true;
                e
            })
            .collect();
        entries.push(clip_entry_for_test(999_999, "past the scan cap"));
        let provider = ClipboardProvider::from_history(history_for_test(entries), NOW);
        assert!(provider.items("").is_empty());
        assert!(
            provider
                .note()
                .contains(&format!("{MAX_CLIPBOARD_SNAPSHOT_SCAN} sensitive")),
            "{}",
            provider.note()
        );
    }

    #[test]
    fn clipboard_non_matching_entries_are_not_returned() {
        let provider = ClipboardProvider::injected(vec![
            "alpha meeting note".into(),
            "beta shopping list".into(),
        ]);
        assert!(provider.items("zebraunicorn").is_empty());
        let items = provider.items("alpha");
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].action,
            ItemAction::CopyText("alpha meeting note".into())
        );
    }

    fn clip_entry_for_test(id: u64, text: &str) -> crabby_clipboard::Entry {
        crabby_clipboard::Entry {
            id,
            kind: crabby_clipboard::classify(text),
            text: text.to_string(),
            pinned: false,
            created_unix: NOW,
            source: crabby_clipboard::Source::Captured,
            sensitive: false,
            copy_count: 0,
        }
    }

    fn history_for_test(entries: Vec<crabby_clipboard::Entry>) -> crabby_clipboard::History {
        let mut history = crabby_clipboard::History::default();
        history.entries = entries;
        history
    }
}

#[cfg(test)]
mod search6_tests {
    use super::*;

    #[test]
    fn password_is_short_value_sensitive() {
        assert!(looks_sensitive("password is hunter2"));
        assert!(!looks_sensitive("password policy document"));
    }

    #[test]
    fn ascii_contains_near_match() {
        assert!(contains_ascii_case_insensitive(b"xxAbCyy", b"abc"));
        assert!(!contains_ascii_case_insensitive(
            b"aaaaaaaaaaaaaaaaaaaa",
            b"aaaaaaaaaaaaaaaaaaab"
        ));
    }
}

#[cfg(test)]
mod chief1141_lowercase_audit_tests {
    use super::*;

    #[test]
    fn kind_statics_equal_formatted_probe_fields() {
        // The static keyword/subtitle tables must spell
        // exactly what the per-entry format/lowercase did,
        // for every kind and pinned state.
        for kind in crabby_clipboard::EntryKind::ALL {
            assert_eq!(
                clipboard_kind_keyword(kind),
                kind.label().to_ascii_lowercase(),
                "{kind:?}"
            );
            for pinned in [false, true] {
                assert_eq!(
                    clipboard_probe_subtitle(kind, pinned),
                    format!(
                        "Clipboard · {}{} · Enter copies",
                        kind.label(),
                        if pinned { " · Pinned" } else { "" }
                    ),
                    "{kind:?} pinned={pinned}"
                );
            }
        }
    }

    #[test]
    fn ascii_find_equals_lowercased_find_across_corpus() {
        // In-place ASCII search must report exactly the
        // positions the old whole-text lowercase copy did,
        // including around non-ASCII text and at offsets.
        let haystacks = [
            "",
            "hello",
            "HeLLo WORLD hello",
            "Äpfel GHP_token ΟΔΟΣ sk-test",
            "aaaaaab",
            "Authorization: Basic abc",
            "İstanbul PASSWORD",
            "x://user:pass@host",
        ];
        let needles = [
            "hello",
            "ghp_",
            "sk-",
            "authorization:",
            "password",
            "://",
            "aaaab",
            "missing",
        ];
        for haystack in haystacks {
            let lower = haystack.to_ascii_lowercase();
            for needle in needles {
                // Callers only ever pass char-boundary
                // offsets (0, or past an ASCII match).
                for from in [0usize, 1, 3, haystack.len()]
                    .into_iter()
                    .filter(|from| haystack.is_char_boundary(*from))
                {
                    let want = lower
                        .get(from..)
                        .and_then(|rest| rest.find(needle).map(|off| from + off));
                    assert_eq!(
                        find_ascii_case_insensitive(haystack.as_bytes(), needle.as_bytes(), from),
                        want,
                        "{haystack:?} needle {needle:?} from {from}"
                    );
                }
                assert_eq!(
                    contains_ascii_case_insensitive_str(haystack, needle),
                    lower.contains(needle),
                    "{haystack:?} needle {needle:?}"
                );
            }
        }
    }

    #[test]
    fn looks_sensitive_unchanged_without_lowercase_copy() {
        // Mixed-case spellings of every shape the lowered
        // copy used to catch, plus the boundary/case rules
        // that must not widen.
        for text in [
            "token: GHP_1234567890abcdefghij",
            "AKIA1234567890AB",
            "AIza1234567890abcdefghij",
            "-----BEGIN PRIVATE KEY-----",
            "-----begin rsa private key-----",
            "Authorization: Basic dXNlcjpwYXNzd29yZA==",
            "AUTHORIZATION: BASIC dXNlcjpwYXNzd29yZA==",
            "bearer abcdefghij123456",
            "BEARER abcdefghij123456",
            "postgres://user:secretpass@host/db",
            "API_KEY=whatever",
            "Password is hunter2",
            "ghp_\u{200b}1234567890abcdefghij",
        ] {
            assert!(looks_sensitive(text), "{text:?}");
        }
        for text in [
            "task-1234567890abcdefghij",
            "akia1234567890ab",
            "aiza1234567890abcdefghij",
            "the password field is empty",
            "basic cooking recipes for dinner",
            "https://example.com/path",
            "quarterly report and meeting notes",
            "",
        ] {
            assert!(!looks_sensitive(text), "{text:?}");
        }
    }

    #[test]
    fn clipboard_non_ascii_body_tokens_fold_once_and_match_exactly() {
        // Non-ASCII tokens match against the folded entry
        // prefix (reused buffer, whole-string sigma
        // semantics): a final-sigma query finds the
        // capital-sigma entry, negated non-ASCII tokens
        // exclude, and ASCII tokens still match raw.
        let entry = |id: u64, text: &str| crabby_clipboard::Entry {
            id,
            kind: crabby_clipboard::classify(text),
            text: text.to_string(),
            pinned: false,
            created_unix: 1_797_372_330,
            source: crabby_clipboard::Source::Captured,
            sensitive: false,
            copy_count: 0,
        };
        let mut history = crabby_clipboard::History::default();
        history.entries = vec![
            entry(1, "weekly sync\nnotes about ΟΔΟΣ and STRASSE"),
            entry(2, "plain meeting notes"),
        ];
        let provider = ClipboardProvider::from_history(history, 1_797_372_330);
        // Query token folds whole-string: "οδος" (final
        // sigma) is in "ΟΔΟΣ".to_lowercase().
        let hits = provider.items("οδος");
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].id, "clipboard:1");
        // Sharp-s does not fold to ss in to_lowercase:
        // "straße" must not body-match "STRASSE".
        assert!(provider.items("straße").is_empty());
        // Negated non-ASCII token excludes on body.
        let hits = provider.items("notes -οδος");
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].id, "clipboard:2");
        // Title/keyword side still scores borrowed fields:
        // the kind keyword finds both text entries.
        let hits = provider.items("text");
        assert_eq!(hits.len(), 2, "{hits:?}");
    }
}

#[cfg(test)]
mod chief1241_lane2_tests {
    use super::*;

    /// The pre-bounded preview (clone whole line, recount,
    /// re-collect at cap) as reference.
    fn reference_preview(text: &str) -> String {
        let mut body = String::new();
        let mut truncated = false;
        for (i, line) in text.lines().enumerate() {
            if i >= CLIPBOARD_PREVIEW_MAX_LINES {
                truncated = true;
                break;
            }
            if i > 0 {
                body.push('\n');
            }
            body.push_str(line);
            if body.chars().count() > CLIPBOARD_PREVIEW_MAX_CHARS {
                body = body.chars().take(CLIPBOARD_PREVIEW_MAX_CHARS).collect();
                truncated = true;
                break;
            }
        }
        if truncated {
            body.push_str("\n… (preview truncated; Enter copies the full entry)");
        }
        body
    }

    #[test]
    fn bounded_preview_equals_reference_across_corpus() {
        let mut corpus: Vec<String> = vec![
            String::new(),
            "one line".into(),
            "a\nb\nc".into(),
            "trailing\n".into(),
            "\n\n\n".into(),
            "x".repeat(CLIPBOARD_PREVIEW_MAX_CHARS),
            "x".repeat(CLIPBOARD_PREVIEW_MAX_CHARS + 1),
            // One huge line: never cloned whole any more.
            "y".repeat(262_144),
            // Multibyte at the cap boundary.
            "é".repeat(CLIPBOARD_PREVIEW_MAX_CHARS + 10),
            format!("{}\nsecond", "z".repeat(CLIPBOARD_PREVIEW_MAX_CHARS)),
            format!("{}\n", "z".repeat(CLIPBOARD_PREVIEW_MAX_CHARS - 1)),
            format!("{}\n\nthird", "z".repeat(CLIPBOARD_PREVIEW_MAX_CHARS)),
            // Exactly the line cap, and one past it.
            (0..CLIPBOARD_PREVIEW_MAX_LINES)
                .map(|i| format!("line {i}"))
                .collect::<Vec<_>>()
                .join("\n"),
            (0..CLIPBOARD_PREVIEW_MAX_LINES + 1)
                .map(|i| format!("line {i}"))
                .collect::<Vec<_>>()
                .join("\n"),
            // Many long lines crossing the char cap mid-line.
            (0..30)
                .map(|i| format!("line {i} {}", "x".repeat(100)))
                .collect::<Vec<_>>()
                .join("\n"),
            // CRLF: lines() strips \r; preserved.
            "alpha\r\nbeta\r\ngamma".into(),
        ];
        corpus.push("word ".repeat(50_000));
        for text in &corpus {
            assert_eq!(
                clipboard_preview_body(text),
                reference_preview(text),
                "text {:.60?}",
                text
            );
        }
    }

    #[test]
    fn probe_statics_fold_once_and_score_like_per_entry_fields() {
        // Every kind/pinned combo: the shared folded
        // statics score identically to folding the probe
        // subtitle/keywords fresh per entry.
        let mut statics = ClipboardProbeStatics::default();
        for kind in crabby_clipboard::EntryKind::ALL {
            for pinned in [false, true] {
                let (subtitle, keywords) = statics.get(kind, pinned);
                for query in [
                    "clipboard",
                    "copy paste",
                    "enter copies",
                    "\"enter copies\"",
                    "pinned",
                    "clipboard -pinned",
                    "-copy",
                    "zzzz",
                ] {
                    let tokens = crate::model::prepare_tokens(&crate::model::tokenize_query(query));
                    let title = crate::model::PreparedField::new("some entry title");
                    let mut borrowed = crate::model::PreparedFields::with_prepared_fields(
                        &title, subtitle, keywords,
                    );
                    let probe_keywords = ["copy", "paste", clipboard_kind_keyword(kind)];
                    let mut lazy = crate::model::PreparedFields::new(
                        "some entry title",
                        clipboard_probe_subtitle(kind, pinned),
                        &probe_keywords,
                    );
                    assert_eq!(
                        crate::model::score_fields_prepared(
                            &tokens,
                            Category::Clipboard,
                            &mut borrowed
                        ),
                        crate::model::score_fields_prepared(
                            &tokens,
                            Category::Clipboard,
                            &mut lazy
                        ),
                        "{kind:?} pinned={pinned} query {query:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn clipboard_large_snapshot_static_queries_unchanged() {
        // 1,000 entries (snapshot cap): kind-keyword and
        // pinned-subtitle queries still match through the
        // shared statics, capped and ordered as before.
        let entry = |id: u64, text: String, pinned: bool| crabby_clipboard::Entry {
            id,
            kind: crabby_clipboard::classify(&text),
            text,
            pinned,
            created_unix: 1_797_372_330,
            source: crabby_clipboard::Source::Captured,
            sensitive: false,
            copy_count: 0,
        };
        let mut history = crabby_clipboard::History::default();
        history.entries = (1..=1_000u64)
            .map(|i| entry(i, format!("unique entry number {i}"), i % 10 == 0))
            .collect();
        let provider = ClipboardProvider::from_history(history, 1_797_372_330);
        let hits = provider.items("text");
        assert_eq!(hits.len(), 100);
        assert_eq!(hits[0].id, "clipboard:1");
        // "pinned" appears only in pinned probe subtitles.
        let hits = provider.items("pinned");
        assert_eq!(hits.len(), 100);
        assert!(hits.iter().all(|h| h.subtitle.contains("Pinned")));
        // Body matching still answers multi-token queries
        // over the whole snapshot, capped as before.
        assert_eq!(provider.items("unique entry").len(), 100);
    }
}

#[cfg(test)]
mod chief1341_lane2_tests {
    use super::*;

    #[test]
    fn clipboard_title_fold_cached_per_snapshot_scores_like_fresh() {
        // The snapshot's cached title fold must score
        // exactly like folding the title fresh, for every
        // entry and query shape (expansion included).
        let provider = ClipboardProvider::injected(vec![
            "Quarterly report draft".into(),
            "Straße fest notes".into(),
            "fooBarBaz snippet".into(),
        ]);
        let state = provider.state.borrow();
        assert_eq!(state.entries.len(), 3);
        for entry in &state.entries {
            for query in ["quarterly", "qtrly", "strasse", "fbb", "zzzz", ""] {
                let prepared = crate::model::PreparedQuery::new(query);
                assert_eq!(
                    prepared.score(&entry.title_prepared),
                    prepared.score(&crate::model::PreparedField::new(&entry.title)),
                    "title {:?} query {query:?}",
                    entry.title
                );
            }
        }
        drop(state);
        // Title-only hits (no contiguous body match) still
        // surface through the cached fold, identically on
        // repeated keystrokes.
        for query in ["qtrly", "strasse", "fbb"] {
            let first: Vec<String> = provider.items(query).iter().map(|i| i.id.clone()).collect();
            let second: Vec<String> = provider.items(query).iter().map(|i| i.id.clone()).collect();
            assert_eq!(first.len(), 1, "query {query:?}");
            assert_eq!(first, second, "query {query:?}");
        }
    }

    #[test]
    fn chief2341_ascii_contains_near_match_linear() {
        let hay = "a".repeat(65_536);
        assert!(!contains_ascii_case_insensitive(
            hay.as_bytes(),
            format!("{}b", "a".repeat(511)).as_bytes()
        ));
        let hay = format!("{}B", "A".repeat(65_535));
        assert!(contains_ascii_case_insensitive(
            hay.as_bytes(),
            format!("{}b", "a".repeat(511)).as_bytes()
        ));
        assert!(!contains_ascii_case_insensitive(b"abc", b""));
        assert!(contains_ascii_case_insensitive(b"xxAbCyy", b"ABC"));
    }
}
