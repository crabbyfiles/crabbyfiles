//! App registry model: the built-in Crabby suite catalog plus
//! discovered system apps (`.desktop` files on Linux, Start Menu
//! entries on Windows), with pinned / recent / frequent ordering,
//! categories and ranked search.
//!
//! The suite table below is the launcher's copy of the known suite
//! list. A completeness test pins it against that list so a new
//! suite app cannot silently go missing from the Start menu; the
//! coordinator updates both together at integration time.

use std::collections::BTreeMap;

use crate::ranking::{
    acronym, frecency_boost, frecency_score, fuzzy_subsequence_score, within_one_edit,
};

/// Where an app entry came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppSource {
    /// Built-in Crabby suite catalog.
    Suite,
    /// Discovered from a freedesktop `.desktop` file.
    DesktopFile,
    /// Discovered from a Windows Start Menu entry (`.lnk` / `.url`
    /// / exported shortcut fixture).
    StartMenu,
    /// Seeded demo fixture, labelled as such in the UI. Never
    /// present outside `--demo` / headless render QA.
    DemoFixture,
}

impl AppSource {
    pub fn label(self) -> &'static str {
        match self {
            AppSource::Suite => "Crabby suite",
            AppSource::DesktopFile => "Installed (.desktop)",
            AppSource::StartMenu => "Installed (Start Menu)",
            AppSource::DemoFixture => "Demo fixture",
        }
    }
}

/// Launcher category. Suite apps carry one primary category;
/// discovered apps map their freedesktop `Categories=` list (or a
/// Start Menu folder name) onto the same set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Category {
    Productivity,
    Internet,
    Media,
    Graphics,
    Files,
    System,
    Security,
    Utilities,
    Development,
    Other,
}

impl Category {
    pub const ALL: [Category; 10] = [
        Category::Productivity,
        Category::Internet,
        Category::Media,
        Category::Graphics,
        Category::Files,
        Category::System,
        Category::Security,
        Category::Utilities,
        Category::Development,
        Category::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::Productivity => "Productivity",
            Category::Internet => "Internet",
            Category::Media => "Media",
            Category::Graphics => "Graphics",
            Category::Files => "Files",
            Category::System => "System",
            Category::Security => "Security",
            Category::Utilities => "Utilities",
            Category::Development => "Development",
            Category::Other => "Other",
        }
    }

    pub fn from_label(s: &str) -> Option<Category> {
        Category::ALL.into_iter().find(|c| c.label() == s)
    }

    /// Map one freedesktop category token onto a launcher
    /// category. Exact registered spelling only (proof170):
    /// no trim or case-fold repair.
    pub fn from_desktop_token(token: &str) -> Option<Category> {
        Some(match token {
            "Office" | "Calendar" | "ContactManagement" | "Email" | "Finance"
            | "ProjectManagement" | "Presentation" | "Spreadsheet" | "WordProcessor"
            | "TextEditor" | "Documentation" | "PDA" => Category::Productivity,
            "Network" | "WebBrowser" | "Chat" | "InstantMessaging" | "News" | "Feed"
            | "RemoteAccess" | "Telephony" => Category::Internet,
            "AudioVideo" | "Audio" | "Video" | "Player" | "Recorder" | "Music" => Category::Media,
            "Graphics" | "Photography" | "RasterGraphics" | "VectorGraphics" | "2DGraphics"
            | "3DGraphics" | "Scanning" | "OCR" => Category::Graphics,
            "FileManager" | "FileTools" | "Archiving" | "Compression" | "Filesystem" => {
                Category::Files
            }
            "System" | "Settings" | "HardwareSettings" | "PackageManager" | "Monitor"
            | "TerminalEmulator" | "Shell" => Category::System,
            "Security" | "Firewall" | "Antivirus" => Category::Security,
            "Utility" | "Accessories" | "Calculator" | "Clock" | "TextTools" | "Viewer"
            | "Accessibility" | "Amusement" | "Game" => Category::Utilities,
            "Development" | "IDE" | "Debugger" | "RevisionControl" | "Database"
            | "WebDevelopment" => Category::Development,
            _ => return None,
        })
    }

    /// Best category for a freedesktop `Categories=` value
    /// (semicolon separated); `Other` when nothing maps.
    pub fn from_desktop_categories(categories: &str) -> Category {
        // Exact list grammar (proof170): semicolon-terminated,
        // no empty/padded/duplicate tokens; a malformed list
        // is Other whole, never partially repaired.
        // Byte ceiling for the largest valid list (32 tokens of
        // 64 chars, 4 bytes each, plus separators) checked
        // before collecting: a semicolon flood must not
        // materialise a vector of slices first.
        if categories.is_empty() || categories.len() > 32 * 64 * 4 + 32 {
            return Category::Other;
        }
        let Some(body) = categories.strip_suffix(';') else {
            return Category::Other;
        };
        let tokens: Vec<&str> = body.split(';').collect();
        if tokens.len() > 32 || tokens.iter().any(|t| t.chars().take(65).count() > 64) {
            return Category::Other;
        }
        if tokens
            .iter()
            .any(|t| t.is_empty() || t.chars().any(|c| c.is_whitespace() || c.is_control()))
            || tokens
                .iter()
                .enumerate()
                .any(|(i, t)| tokens[..i].contains(t))
        {
            return Category::Other;
        }
        tokens
            .into_iter()
            .filter_map(Category::from_desktop_token)
            .next()
            .unwrap_or(Category::Other)
    }
}

/// Vector icon glyph: the shared suite set from
/// `crabby-suite-ui` (re-exported so this crate's public API is
/// unchanged).
pub use crabby_suite_ui::icons::IconGlyph;

/// One launchable (or honestly non-launchable) app entry.
#[derive(Clone, PartialEq)]
pub struct AppEntry {
    /// Stable id: `suite:<slug>`, `desktop:<file-stem>`,
    /// `startmenu:<slug>` or `demo:<slug>`.
    pub id: String,
    pub name: String,
    pub description: String,
    pub category: Category,
    /// Extra search terms (space separated, lower case).
    pub keywords: String,
    /// argv, program first. Empty when the target is unknown
    /// (for example a malformed `.lnk`); such entries are
    /// `launchable == false` and say why in `note`. Launching
    /// never goes through a shell.
    pub argv: Vec<String>,
    /// Working directory the entry asks to start in (a parsed
    /// `.lnk` WORKING_DIR), honoured by the launch plan via
    /// `Command::current_dir`. `None` inherits the launcher's.
    pub working_dir: Option<String>,
    pub icon: IconGlyph,
    /// Icon name from the source file, kept for display/debug.
    pub icon_name: String,
    pub source: AppSource,
    /// App expects a terminal (freedesktop `Terminal=true`).
    pub terminal: bool,
    pub launchable: bool,
    /// Honest caveat shown in the detail pane (may be empty).
    pub note: String,
}

impl std::fmt::Debug for AppEntry {
    /// argv can carry credentials; Debug lands in logs, so the
    /// command is shown redacted (see `launch::display_argv`).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppEntry")
            .field("id", &self.id)
            .field("name", &crate::launch::safe_label(&self.name))
            .field("category", &self.category)
            .field("command", &self.command_line())
            .field("working_dir", &self.working_dir)
            .field("source", &self.source)
            .field("terminal", &self.terminal)
            .field("launchable", &self.launchable)
            .finish()
    }
}

/// Caps for discovered entries: a hostile `.desktop`/shortcut
/// corpus cannot grow the registry (or its search/display
/// surfaces) without bound.
pub const MAX_REGISTRY_APPS: usize = 8_192;
pub const MAX_ENTRY_NAME_CHARS: usize = 256;
pub const MAX_ENTRY_TEXT_CHARS: usize = 1_024;
pub const MAX_ENTRY_ICON_CHARS: usize = 512;

/// Lowercase sort/tiebreak key for an entry name, folded from
/// at most the entry-name cap: valid entries are already
/// within it, and a hand-built megabyte name must not make
/// every listing/search allocate a full folded copy.
fn fold_name_capped(name: &str) -> String {
    let end = name
        .char_indices()
        .nth(MAX_ENTRY_NAME_CHARS)
        .map(|(i, _)| i)
        .unwrap_or(name.len());
    name[..end].to_lowercase()
}

impl AppEntry {
    pub fn program(&self) -> Option<&str> {
        self.argv.first().map(String::as_str)
    }

    /// argv rendered for display only (never re-parsed for
    /// launch). Empty arguments stay visible and control or
    /// bidi-format characters are escaped, so the detail strip
    /// cannot be spoofed into showing a different command.
    pub fn command_line(&self) -> String {
        crate::launch::display_argv(&self.argv)
    }
}

/// Per-app usage: launch count and last-launched time. Feeds the
/// Recent (by time) and Frequent (by count) sections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub launches: u32,
    pub last_launched_unix: i64,
}

/// One row of the built-in suite catalog.
struct SuiteApp {
    slug: &'static str,
    name: &'static str,
    description: &'static str,
    category: Category,
    keywords: &'static str,
    argv: &'static [&'static str],
    icon: IconGlyph,
    note: &'static str,
}

use Category as C;
use IconGlyph as G;

/// The known Crabby suite. Order is the catalog order shown in
/// "All apps" before alphabetical sorting is applied by views that
/// want it. Keep in sync with the completeness test's known list.
const SUITE_APPS: &[SuiteApp] = &[
    SuiteApp {
        slug: "files",
        name: "CrabbyFiles",
        description: "File explorer: browse, search, copy and organize files",
        category: C::Files,
        keywords: "files explorer folder finder file manager",
        argv: &["crabbyfiles"],
        icon: G::Folder,
        note: "",
    },
    SuiteApp {
        slug: "task-manager",
        name: "Task Manager",
        description: "CPU, memory and running processes",
        category: C::System,
        keywords: "task manager processes cpu memory performance",
        argv: &["crabby-task-manager"],
        icon: G::Gauge,
        note: "",
    },
    SuiteApp {
        slug: "terminal",
        name: "Terminal",
        description: "Tabbed terminal for PowerShell and bash",
        category: C::System,
        keywords: "terminal shell console command prompt powershell bash",
        argv: &["crabby-terminal"],
        icon: G::Terminal,
        note: "",
    },
    SuiteApp {
        slug: "text-editor",
        name: "Text Editor",
        description: "Tabbed editor with syntax highlighting and find/replace",
        category: C::Productivity,
        keywords: "editor text notepad code write",
        argv: &["crabby-text-editor"],
        icon: G::Pencil,
        note: "",
    },
    SuiteApp {
        slug: "image-viewer",
        name: "Image Viewer",
        description: "Photo viewer with zoom, gallery and EXIF",
        category: C::Graphics,
        keywords: "image photo picture viewer gallery exif",
        argv: &["crabby-image-viewer"],
        icon: G::Image,
        note: "",
    },
    SuiteApp {
        slug: "browser",
        name: "Browser",
        description: "Tabbed browser: history, bookmarks, downloads, reader",
        category: C::Internet,
        keywords: "browser web internet tabs",
        argv: &["crabby-browser"],
        icon: G::Globe,
        note: "",
    },
    SuiteApp {
        slug: "mail",
        name: "Mail",
        description: "Local-first mail client",
        category: C::Internet,
        keywords: "mail email inbox messages",
        argv: &["crabby-mail"],
        icon: G::Mail,
        note: "",
    },
    SuiteApp {
        slug: "calendar",
        name: "Calendar",
        description: "Month, week, day and agenda with reminders and ICS",
        category: C::Productivity,
        keywords: "calendar schedule events reminders agenda ics",
        argv: &["crabby-calendar"],
        icon: G::Calendar,
        note: "",
    },
    SuiteApp {
        slug: "notes",
        name: "Notes",
        description: "Notebooks, tags and markdown notes",
        category: C::Productivity,
        keywords: "notes notebook markdown memo",
        argv: &["crabby-notes"],
        icon: G::Note,
        note: "",
    },
    SuiteApp {
        slug: "media",
        name: "Media",
        description: "Music and video player with library",
        category: C::Media,
        keywords: "media music video player songs movies",
        argv: &["crabby-media"],
        icon: G::Play,
        note: "",
    },
    SuiteApp {
        slug: "pdf",
        name: "PDF Reader",
        description: "PDF reader with editor-lite tools",
        category: C::Productivity,
        keywords: "pdf document reader acrobat",
        argv: &["crabby-pdf"],
        icon: G::Document,
        note: "",
    },
    SuiteApp {
        slug: "office",
        name: "Office",
        description: "Writer, Sheets and Slides; imports DOCX/ODT read-only",
        category: C::Productivity,
        keywords: "office writer sheets slides documents spreadsheet presentation docx xlsx pptx odt ods odp word excel powerpoint",
        argv: &["crabby-office"],
        icon: G::Office,
        note: "Office-format import is read-only; saving writes Crabby formats.",
    },
    SuiteApp {
        slug: "archive",
        name: "Archive",
        description: "ZIP, TAR, gzip, xz, bzip2, zstd, 7z and RAR5 archives",
        category: C::Files,
        keywords: "archive zip tar 7z rar compress extract",
        argv: &["crabby-archive"],
        icon: G::Archive,
        note: "",
    },
    SuiteApp {
        slug: "backup",
        name: "Backup",
        description: "Local snapshot backup with verify and restore",
        category: C::Files,
        keywords: "backup snapshot restore copy",
        argv: &["crabby-backup"],
        icon: G::Backup,
        note: "",
    },
    SuiteApp {
        slug: "store",
        name: "Store",
        description: "Suite app catalog and signed updates",
        category: C::System,
        keywords: "store apps updates install catalog",
        argv: &["crabby-store"],
        icon: G::Store,
        note: "",
    },
    SuiteApp {
        slug: "device-manager",
        name: "Device Manager",
        description: "Hardware and device overview",
        category: C::System,
        keywords: "device manager hardware drivers",
        argv: &["crabby-devmgr"],
        icon: G::Chip,
        note: "",
    },
    SuiteApp {
        slug: "disk-management",
        name: "Disk Management",
        description: "Disks, partitions and volumes",
        category: C::System,
        keywords: "disk management partitions volumes drives storage",
        argv: &["crabby-diskmgr"],
        icon: G::Disk,
        note: "",
    },
    SuiteApp {
        slug: "event-viewer",
        name: "Event Viewer",
        description: "System logs: journal, /var/log and kernel",
        category: C::System,
        keywords: "event viewer logs journal system",
        argv: &["crabby-eventviewer"],
        icon: G::List,
        note: "",
    },
    SuiteApp {
        slug: "services",
        name: "Services",
        description: "Service manager for systemd and friends",
        category: C::System,
        keywords: "services systemd daemon start stop",
        argv: &["crabby-services"],
        icon: G::Gear,
        note: "",
    },
    SuiteApp {
        slug: "firewall",
        name: "Firewall",
        description: "Firewall status and rules",
        category: C::Security,
        keywords: "firewall rules ports network security",
        argv: &["crabby-firewall"],
        icon: G::Firewall,
        note: "",
    },
    SuiteApp {
        slug: "security",
        name: "Security Center",
        description: "Protection status, file hash and quarantine model",
        category: C::Security,
        keywords: "security center protection privacy quarantine hash",
        argv: &["crabby-security"],
        icon: G::Shield,
        note: "Status overview, not an antivirus.",
    },
    SuiteApp {
        slug: "recovery",
        name: "Recovery",
        description: "Restore points, backup status and recovery options",
        category: C::System,
        keywords: "recovery restore points repair reset",
        argv: &["crabby-recovery"],
        icon: G::Wrench,
        note: "",
    },
    SuiteApp {
        slug: "calculator",
        name: "Calculator",
        description: "Standard, scientific, converter and programmer modes",
        category: C::Utilities,
        keywords: "calculator math convert units programmer",
        argv: &["crabby-calculator"],
        icon: G::Calculator,
        note: "",
    },
    SuiteApp {
        slug: "clock",
        name: "Clock",
        description: "World clock, stopwatch, timers and alarms",
        category: C::Utilities,
        keywords: "clock time stopwatch timer alarm world",
        argv: &["crabby-clock"],
        icon: G::Clock,
        note: "",
    },
    SuiteApp {
        slug: "widgets",
        name: "Widgets",
        description: "Widget board: clock, calendar, weather, system, notes and media",
        category: C::Utilities,
        keywords: "widgets dashboard board clock calendar weather system battery network glance",
        argv: &["crabby-widgets"],
        icon: G::Widgets,
        note: "Weather and media show a not-connected state until a provider/session backend is wired.",
    },
    SuiteApp {
        slug: "paint",
        name: "Paint",
        description: "Raster drawing: brush, shapes and fill",
        category: C::Graphics,
        keywords: "paint draw drawing sketch canvas",
        argv: &["crabby-paint"],
        icon: G::Palette,
        note: "",
    },
    SuiteApp {
        slug: "clipboard",
        name: "Clipboard",
        description: "Clipboard history with search and pins",
        category: C::Utilities,
        keywords: "clipboard history copy paste pins",
        argv: &["crabby-clipboard"],
        icon: G::Clipboard,
        note: "",
    },
    SuiteApp {
        slug: "settings",
        name: "Settings",
        description: "Display, sound, network, privacy and personalization",
        category: C::System,
        keywords: "settings control center preferences options display sound network privacy",
        argv: &["crabby-shell", "--view", "settings"],
        icon: G::Sliders,
        note: "Opens the Settings view inside Crabby Shell.",
    },
    SuiteApp {
        slug: "shell",
        name: "Crabby Shell",
        description: "Taskbar, launcher, notifications and control center",
        category: C::System,
        keywords: "shell taskbar desktop launcher notifications",
        argv: &["crabby-shell"],
        icon: G::Crab,
        note: "",
    },
    SuiteApp {
        slug: "lock",
        name: "Lock Screen (Preview)",
        description: "Lock-screen preview",
        category: C::Security,
        keywords: "lock screen preview pin password session secure",
        argv: &["crabby-lock"],
        icon: G::Lock,
        note: "Preview only: opening this does not lock your session.",
    },
    SuiteApp {
        slug: "login",
        name: "Login Screen (Preview)",
        description: "Greeter preview",
        category: C::Security,
        keywords: "login greeter sign in user session preview",
        argv: &["crabby-login"],
        icon: G::Login,
        note: "Preview only: this does not log you in.",
    },
    SuiteApp {
        slug: "window-management",
        name: "Window Management",
        description: "Tiling layouts, snap zones, workspaces and Alt-Tab",
        category: C::System,
        keywords: "window manager tiling snap workspaces alt-tab desktop",
        argv: &["crabby-wm"],
        icon: G::Windows,
        note: "Model desktop plus read-only EWMH window listing on X11; does not move real windows yet.",
    },
    SuiteApp {
        slug: "launcher",
        name: "Launcher",
        description: "This Start menu: pinned, recent, frequent and search",
        category: C::System,
        keywords: "launcher start menu apps search pinned",
        argv: &["crabby-launcher"],
        icon: G::Grid,
        note: "",
    },
];

/// The known suite slugs, for the completeness test and for
/// integration checks against the workspace member list.
pub fn known_suite_slugs() -> Vec<&'static str> {
    SUITE_APPS.iter().map(|a| a.slug).collect()
}

/// Build the built-in suite catalog as registry entries.
pub fn suite_entries() -> Vec<AppEntry> {
    SUITE_APPS
        .iter()
        .map(|a| AppEntry {
            id: format!("suite:{}", a.slug),
            name: a.name.to_string(),
            description: a.description.to_string(),
            category: a.category,
            keywords: a.keywords.to_string(),
            argv: a.argv.iter().map(|s| s.to_string()).collect(),
            working_dir: None,
            icon: a.icon,
            icon_name: String::new(),
            source: AppSource::Suite,
            terminal: false,
            launchable: true,
            note: a.note.to_string(),
        })
        .collect()
}

/// Default pinned set for a fresh profile (suite ids, in order).
pub const DEFAULT_PINNED: &[&str] = &[
    "suite:files",
    "suite:browser",
    "suite:mail",
    "suite:terminal",
    "suite:text-editor",
    "suite:calendar",
    "suite:notes",
    "suite:media",
    "suite:settings",
    "suite:store",
];

/// The registry: entries plus pinned order and usage history.
#[derive(Clone, Debug, Default)]
pub struct Registry {
    pub apps: Vec<AppEntry>,
    /// Pinned app ids in display order.
    pub pinned: Vec<String>,
    pub usage: BTreeMap<String, Usage>,
}

impl Registry {
    /// Registry preloaded with the Crabby suite catalog and the
    /// default pinned set.
    pub fn with_suite() -> Self {
        Self {
            apps: suite_entries(),
            pinned: DEFAULT_PINNED.iter().map(|s| s.to_string()).collect(),
            usage: BTreeMap::new(),
        }
    }

    pub fn get(&self, id: &str) -> Option<&AppEntry> {
        self.apps.iter().find(|a| a.id == id)
    }

    /// First-entry-per-id index for bulk lookups; resolution
    /// matches [`Registry::get`] exactly (first match wins).
    pub(crate) fn by_id_index(&self) -> std::collections::HashMap<&str, &AppEntry> {
        // Bounded like the registry itself: a forged registry
        // past MAX_REGISTRY_APPS, or with megabyte ids, must
        // not reserve/hash unbounded state for one lookup
        // table. Clean ids are at most MAX_ID_CHARS, so an id
        // past the byte ceiling below can never be looked up
        // by a clean caller and is skipped before hashing.
        let mut by_id =
            std::collections::HashMap::with_capacity(self.apps.len().min(MAX_REGISTRY_APPS));
        for a in self.apps.iter().take(MAX_REGISTRY_APPS) {
            if a.id.len() <= crate::persist::MAX_ID_CHARS * 4 {
                by_id.entry(a.id.as_str()).or_insert(a);
            }
        }
        by_id
    }

    /// Add discovered entries, skipping ids already present and
    /// name duplicates of suite apps (a discovered "CrabbyFiles"
    /// desktop file should not shadow the suite entry). Returns
    /// how many were added.
    pub fn add_discovered(&mut self, entries: Vec<AppEntry>) -> usize {
        // Name comparison for suite shadowing ignores padding
        // and format characters, so " CrabbyFiles\u{200b}" cannot
        // pose as the suite app next to the real one.
        fn shadow_key(name: &str) -> String {
            name.trim()
                .chars()
                .filter(|c| !crate::is_format_spoof(*c))
                .collect::<String>()
                .to_lowercase()
        }
        fn text_bad(s: &str, cap: usize) -> bool {
            // One bounded pass: counting the whole field and
            // then rescanning it for spoof characters made a
            // megabyte field cost two full walks per entry.
            let mut n = 0usize;
            for c in s.chars() {
                n += 1;
                if n > cap || c.is_control() || crate::is_format_spoof(c) {
                    return true;
                }
            }
            false
        }
        // Precomputed sets: duplicate/shadow checks stay linear
        // in the corpus size instead of quadratic.
        // Only ids a clean candidate could equal are cloned
        // into the set (clean ids are at most MAX_ID_CHARS).
        let mut ids: std::collections::HashSet<String> = self
            .apps
            .iter()
            .filter(|a| a.id.len() <= crate::persist::MAX_ID_CHARS * 4)
            .map(|a| a.id.clone())
            .collect();
        let suite_keys: std::collections::HashSet<String> = self
            .apps
            .iter()
            .filter(|a| a.source == AppSource::Suite)
            .map(|a| shadow_key(&a.name))
            .collect();
        let mut added = 0;
        for mut e in entries {
            if self.apps.len() >= MAX_REGISTRY_APPS {
                break;
            }
            // A discovered entry may not claim suite provenance
            // or a suite id (wrong-target: pins/usage keyed by
            // `suite:<slug>` must resolve to the suite app),
            // carry an unusable id, or display an empty, padded,
            // oversize or control/format-spoofed name. Text
            // fields get the same spoof/cap treatment: they are
            // rendered in search results and the detail pane.
            if e.source == AppSource::Suite
                || e.id
                    .get(..6)
                    .is_some_and(|p| p.eq_ignore_ascii_case("suite:"))
                || crate::persist::clean_app_id(&e.id).is_none()
                || e.name.len() > MAX_ENTRY_NAME_CHARS * 4
                || e.name.trim().is_empty()
                || e.name.trim() != e.name
                || text_bad(&e.name, MAX_ENTRY_NAME_CHARS)
                || text_bad(&e.description, MAX_ENTRY_TEXT_CHARS)
                || text_bad(&e.keywords, MAX_ENTRY_TEXT_CHARS)
                || text_bad(&e.note, MAX_ENTRY_TEXT_CHARS)
                || text_bad(&e.icon_name, MAX_ENTRY_ICON_CHARS)
                || e.working_dir
                    .as_deref()
                    .is_some_and(|d| text_bad(d, crate::launch::MAX_WORKING_DIR_CHARS))
                || e.argv.len() > crate::launch::MAX_PLAN_ARGS + 1
                || e.argv.iter().any(|a| {
                    a.chars()
                        .take(crate::launch::MAX_PLAN_ARG_CHARS + 1)
                        .count()
                        > crate::launch::MAX_PLAN_ARG_CHARS
                })
            {
                continue;
            }
            if ids.contains(&e.id) || suite_keys.contains(&shadow_key(&e.name)) {
                continue;
            }
            ids.insert(e.id.clone());
            if e.launchable && e.argv.is_empty() {
                e.launchable = false;
                if e.note.is_empty() {
                    e.note = "No program to launch.".into();
                }
            }
            // Honest launchable flag: re-run the planner here so
            // no caller can register a shell payload / handler
            // target / bad working directory as ready to spawn.
            // The entry stays listed, marked not launchable with
            // the planner's reason appended.
            if e.launchable {
                if let Err(reason) = crate::launch::plan_for(&e, &[]) {
                    e.launchable = false;
                    let reason: String = reason.chars().take(256).collect();
                    if e.note.is_empty() {
                        e.note = reason;
                    } else if !e.note.contains(&reason) {
                        e.note = format!("{} ({reason})", e.note)
                            .chars()
                            .take(MAX_ENTRY_TEXT_CHARS)
                            .collect();
                    }
                }
            }
            self.apps.push(e);
            added += 1;
        }
        added
    }

    pub fn is_pinned(&self, id: &str) -> bool {
        self.pinned.iter().any(|p| p == id)
    }

    /// Pin or unpin; returns the new pinned state. Unknown ids
    /// are refused (false, no state change).
    pub fn toggle_pin(&mut self, id: &str) -> bool {
        if self.get(id).is_none() {
            return false;
        }
        if self.is_pinned(id) {
            // Remove every copy: duplicate pin rows must not
            // leave the app pinned after an "unpin".
            self.pinned.retain(|p| p != id);
            false
        } else if self.pinned.len() >= 512 {
            // Pin list cap (matches the prefs store bound):
            // refuse rather than grow state the store drops.
            false
        } else {
            self.pinned.push(id.to_string());
            true
        }
    }

    /// Pinned entries in pin order (stale ids skipped).
    pub fn pinned_apps(&self) -> Vec<&AppEntry> {
        // Bounded shared index (first entry per id wins,
        // exactly like `get`'s linear find): a forged
        // registry must not reserve/hash unbounded apps or
        // pins for one call, so the pin scan is capped at
        // MAX_PINS and overlong ids are length-rejected
        // before hashing, as in `suggested`.
        let by_id = self.by_id_index();
        let mut seen = std::collections::HashSet::new();
        self.pinned
            .iter()
            .take(crate::persist::MAX_PINS)
            .filter(|id| id.len() <= crate::persist::MAX_ID_CHARS * 4)
            .filter(|id| seen.insert(id.as_str()))
            .filter_map(|id| by_id.get(id.as_str()).copied())
            .collect()
    }

    /// Record a launch for Recent/Frequent. Unknown ids ignored.
    pub fn record_launch(&mut self, id: &str, now_unix: i64) {
        // A non-positive clock must not mint a usage row that
        // sorts/prunes as if it were real history.
        if now_unix <= 0 || self.get(id).is_none() {
            return;
        }
        let u = self.usage.entry(id.to_string()).or_default();
        u.launches = u.launches.saturating_add(1);
        // Clock skew must not move "last launched" backwards.
        u.last_launched_unix = u.last_launched_unix.max(now_unix);
    }

    /// Most recently launched first (ties: more launches, then name).
    pub fn recent(&self, limit: usize) -> Vec<&AppEntry> {
        let by_id = self.by_id_index();
        // Overlong usage ids are length-rejected before the
        // hash lookup (they can never be in the bounded
        // index), and the name tie-break uses the capped
        // fold key, as in `suggested`, so a forged megabyte
        // name is never compared whole per comparison.
        let mut rows: Vec<(&AppEntry, Usage, String)> = self
            .usage
            .iter()
            .take(crate::persist::MAX_USAGE_ROWS)
            .filter(|(id, u)| {
                id.len() <= crate::persist::MAX_ID_CHARS * 4
                    && u.launches > 0
                    && u.last_launched_unix > 0
            })
            .filter_map(|(id, u)| {
                by_id
                    .get(id.as_str())
                    .map(|a| (*a, *u, fold_name_capped(&a.name)))
            })
            .collect();
        rows.sort_by(|a, b| {
            b.1.last_launched_unix
                .cmp(&a.1.last_launched_unix)
                .then(b.1.launches.cmp(&a.1.launches))
                .then_with(|| a.2.cmp(&b.2))
        });
        rows.into_iter().take(limit).map(|(a, _, _)| a).collect()
    }

    /// Most frequently launched first (ties: more recent, then name).
    pub fn frequent(&self, limit: usize) -> Vec<&AppEntry> {
        let by_id = self.by_id_index();
        // Same bounds as `recent`: overlong usage ids are
        // length-rejected before hashing, name tie-break on
        // the capped fold key.
        let mut rows: Vec<(&AppEntry, Usage, String)> = self
            .usage
            .iter()
            .take(crate::persist::MAX_USAGE_ROWS)
            .filter(|(id, u)| id.len() <= crate::persist::MAX_ID_CHARS * 4 && u.launches > 0)
            .filter_map(|(id, u)| {
                by_id
                    .get(id.as_str())
                    .map(|a| (*a, *u, fold_name_capped(&a.name)))
            })
            .collect();
        rows.sort_by(|a, b| {
            b.1.launches
                .cmp(&a.1.launches)
                .then(b.1.last_launched_unix.cmp(&a.1.last_launched_unix))
                .then_with(|| a.2.cmp(&b.2))
        });
        rows.into_iter().take(limit).map(|(a, _, _)| a).collect()
    }

    /// Suggested apps for the Home / Recommended section: frecency
    /// order (frequency x recency, 14-day half-life) rather than raw
    /// count, so last year's daily driver fades and this week's
    /// picks surface. Pinned apps are excluded (they already have
    /// their own section); never-launched apps are not suggested.
    pub fn suggested(&self, limit: usize, now_unix: i64) -> Vec<&AppEntry> {
        let by_id = self.by_id_index();
        let pinned: std::collections::HashSet<&str> = self
            .pinned
            .iter()
            .take(crate::persist::MAX_PINS)
            .filter(|id| id.len() <= crate::persist::MAX_ID_CHARS * 4)
            .map(String::as_str)
            .collect();
        // Fold each name once for the tiebreak instead of
        // re-lowercasing both names on every comparison.
        let mut rows: Vec<(f64, String, &AppEntry)> = self
            .usage
            .iter()
            .take(crate::persist::MAX_USAGE_ROWS)
            .filter(|(id, u)| {
                // Length gate first: an overlong id can never
                // be in the filtered pinned set, and hashing
                // it whole is the sink being bounded.
                id.len() <= crate::persist::MAX_ID_CHARS * 4
                    && u.launches > 0
                    && !pinned.contains(id.as_str())
            })
            .filter_map(|(id, u)| {
                by_id
                    .get(id.as_str())
                    .map(|a| (frecency_score(u, now_unix), fold_name_capped(&a.name), *a))
            })
            .filter(|(score, _, _)| *score > 0.0)
            .collect();
        rows.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.cmp(&b.1))
        });
        rows.into_iter().take(limit).map(|(_, _, a)| a).collect()
    }

    /// Move a pinned app by `delta` slots (negative = earlier),
    /// clamped to the pin list. Returns true when the order changed.
    /// This is the model behind drag-to-reorder / keyboard reorder
    /// in the pinned grid; the new order persists via LauncherPrefs.
    pub fn move_pin(&mut self, id: &str, delta: i32) -> bool {
        let Some(pos) = self.pinned.iter().position(|p| p == id) else {
            return false;
        };
        let target = (pos as i64)
            .saturating_add(delta as i64)
            .clamp(0, self.pinned.len() as i64 - 1) as usize;
        if target == pos {
            return false;
        }
        let item = self.pinned.remove(pos);
        self.pinned.insert(target, item);
        true
    }

    /// Drop usage history older than `max_age_secs` (and zero-launch
    /// rows), returning how many rows were pruned. Keeps the prefs
    /// file and the Suggested section from accumulating apps the
    /// user stopped opening long ago. Pinned apps keep their usage.
    pub fn prune_usage(&mut self, now_unix: i64, max_age_secs: i64) -> usize {
        let max_age_secs = max_age_secs.max(0);
        let before = self.usage.len();
        let pinned: std::collections::HashSet<&str> =
            self.pinned.iter().map(String::as_str).collect();
        let known: std::collections::HashSet<&str> =
            self.apps.iter().map(|a| a.id.as_str()).collect();
        self.usage.retain(|id, u| {
            // Zero-launch rows and rows for apps that no longer
            // exist are residue, not history. A far-future
            // timestamp (clock skew / crafted prefs) must not
            // make a row immortal: beyond a day of skew it
            // prunes like a stale row, pinned or not.
            u.launches > 0
                && u.last_launched_unix > 0
                && u.last_launched_unix <= now_unix.saturating_add(86_400)
                && (known.contains(id.as_str()) || pinned.contains(id.as_str()))
                && (pinned.contains(id.as_str())
                    || now_unix.saturating_sub(u.last_launched_unix) <= max_age_secs)
        });
        before - self.usage.len()
    }

    /// All apps in one category, alphabetical.
    pub fn by_category(&self, category: Category) -> Vec<&AppEntry> {
        let mut rows: Vec<(String, &AppEntry)> = self
            .apps
            .iter()
            .filter(|a| a.category == category)
            .map(|a| (fold_name_capped(&a.name), a))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows.into_iter().map(|(_, a)| a).collect()
    }

    /// Categories that currently have at least one app, in
    /// canonical order, with counts.
    pub fn categories_present(&self) -> Vec<(Category, usize)> {
        // Single pass over the apps (was one full rescan per
        // category). `Category::ALL` is declared in enum
        // discriminant order, so `as usize` slots line up.
        let mut counts = [0usize; Category::ALL.len()];
        for a in &self.apps {
            counts[a.category as usize] += 1;
        }
        Category::ALL
            .into_iter()
            .zip(counts)
            .filter(|(_, n)| *n > 0)
            .collect()
    }

    /// All apps alphabetical (the "All apps" list).
    pub fn all_sorted(&self) -> Vec<&AppEntry> {
        let mut rows: Vec<(String, &AppEntry)> = self
            .apps
            .iter()
            .map(|a| (fold_name_capped(&a.name), a))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.id.cmp(&b.1.id)));
        rows.into_iter().map(|(_, a)| a).collect()
    }

    /// Ranked search over name, description, keywords, category
    /// and program. Every whitespace-separated query token must
    /// match somewhere (AND semantics); ranking prefers exact /
    /// prefix name matches, then word-prefix, then keyword and
    /// description hits. An optional category restricts results.
    /// Empty query returns everything in the category (or all),
    /// alphabetical.
    pub fn search(&self, query: &str, category: Option<Category>) -> Vec<&AppEntry> {
        self.search_at(query, category, crate::now_unix())
    }

    /// [`Registry::search`] with an explicit clock, so ranking
    /// (frecency boost) is deterministic in tests and demo renders.
    /// Text tiers, best first: exact name, name prefix, word prefix,
    /// acronym, name substring, keyword prefix, keyword/program
    /// substring, description/category, then the fuzzy fallback
    /// (subsequence or one-edit typo) which can never outrank a
    /// real text match for the same token.
    pub fn search_at(
        &self,
        query: &str,
        category: Option<Category>,
        now_unix: i64,
    ) -> Vec<&AppEntry> {
        // Duplicate tokens must not inflate scores; cap the
        // token count so a hostile query stays cheap.
        // Bounded query: an overlong token can match nothing
        // real, and AND semantics must not silently drop it
        // (that would widen the result set). Refuse the query.
        // Length guards scan at most cap+1 chars: a megabyte
        // query must not be walked whole before refusal.
        if query.chars().take(513).count() > 512 {
            return Vec::new();
        }
        // (folded token, long enough for the acronym tier)
        let mut tokens: Vec<(String, bool)> = Vec::new();
        for t in query.split_whitespace() {
            if t.chars().take(65).count() > 64 {
                return Vec::new();
            }
            let t = t.to_lowercase();
            if !tokens.iter().any(|(seen, _)| *seen == t) {
                // More than 32 distinct tokens: refuse whole.
                // Dropping the extras would silently widen the
                // AND result set (duplicates still collapse).
                if tokens.len() >= 32 {
                    return Vec::new();
                }
                let acronym_ok = t.chars().take(2).count() >= 2;
                tokens.push((t, acronym_ok));
            }
        }
        // Field text examined per app is capped, so an entry
        // built directly with megabyte fields cannot make every
        // keystroke search allocate/copy without bound. Slice
        // the bounded prefix first, then fold once (str fold,
        // not per-char, so final-sigma handling is unchanged).
        fn lower_capped(s: &str, cap: usize) -> String {
            let end = s.char_indices().nth(cap).map(|(i, _)| i).unwrap_or(s.len());
            s[..end].to_lowercase()
        }
        // Per-search constants folded once, not per app:
        // category labels and the pinned set.
        let cat_labels: [String; Category::ALL.len()] =
            Category::ALL.map(|c| c.label().to_lowercase());
        let pinned: std::collections::HashSet<&str> =
            self.pinned.iter().map(String::as_str).collect();
        let mut scored: Vec<(i32, String, &AppEntry)> = Vec::new();
        for app in &self.apps {
            if let Some(c) = category {
                if app.category != c {
                    continue;
                }
            }
            if tokens.is_empty() {
                scored.push((0, fold_name_capped(&app.name), app));
                continue;
            }
            let name = lower_capped(&app.name, MAX_ENTRY_NAME_CHARS);
            let desc = lower_capped(&app.description, MAX_ENTRY_TEXT_CHARS);
            let keys = lower_capped(&app.keywords, MAX_ENTRY_TEXT_CHARS);
            let cat = &cat_labels[app.category as usize];
            let prog = lower_capped(app.program().unwrap_or(""), 512);
            // Word lists and the acronym are per-app constants:
            // split/fold once here instead of once per token
            // (the acronym path also re-collected the capped
            // name for every token).
            let name_words: Vec<&str> = name.split_whitespace().collect();
            let key_words: Vec<&str> = keys.split_whitespace().collect();
            let mut app_acronym: Option<String> = None;
            let mut score = 0i32;
            let mut matched_all = true;
            for (tok, acronym_ok) in &tokens {
                // Best applicable tier wins: an acronym match
                // (55) must not be masked by a weaker keyword
                // substring hit (25) on the same app. Tiers are
                // checked best-first, so a tier at or below the
                // current best cannot raise it and is skipped.
                let mut s = 0i32;
                if name == *tok {
                    s = 100;
                }
                if s < 80 && name.starts_with(tok.as_str()) {
                    s = 80;
                }
                if s < 60 && name_words.iter().any(|w| w.starts_with(tok.as_str())) {
                    s = 60;
                }
                if s < 55 && *acronym_ok {
                    let acro = app_acronym.get_or_insert_with(|| {
                        acronym(
                            &app.name
                                .chars()
                                .take(MAX_ENTRY_NAME_CHARS)
                                .collect::<String>(),
                        )
                    });
                    if acro.starts_with(tok.as_str()) {
                        s = 55;
                    }
                }
                if s < 45 && name.contains(tok.as_str()) {
                    s = 45;
                }
                if s < 35 && key_words.iter().any(|w| w.starts_with(tok.as_str())) {
                    s = 35;
                }
                if s < 25 && (keys.contains(tok.as_str()) || prog.contains(tok.as_str())) {
                    s = 25;
                }
                if s < 15 && (desc.contains(tok.as_str()) || cat.contains(tok.as_str())) {
                    s = 15;
                }
                if s == 0 {
                    if let Some(f) = fuzzy_subsequence_score(tok, &name) {
                        // Fuzzy fallback tier: capped below every
                        // real text tier above (min 15).
                        s = (f / 4).clamp(2, 12);
                    } else if name_words.iter().any(|w| within_one_edit(tok, w)) {
                        s = 10;
                    }
                }
                if s == 0 {
                    matched_all = false;
                    break;
                }
                score += s;
            }
            if matched_all {
                // Pinned and frequently used apps float up slightly.
                if pinned.contains(app.id.as_str()) {
                    score += 5;
                }
                if let Some(u) = self.usage.get(&app.id) {
                    // Frecency, not raw count: recent use floats an
                    // app over near-ties; ancient heavy use fades.
                    score += frecency_boost(u, now_unix);
                }
                scored.push((score, fold_name_capped(&app.name), app));
            }
        }
        // Tiebreak folds each matched name once instead of
        // re-lowercasing both names on every comparison.
        scored.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.id.cmp(&b.2.id))
        });
        scored.into_iter().map(|(_, _, a)| a).collect()
    }
}

/// Slugify a display name for use in an id (`"LibreOffice Writer"`
/// becomes `"libreoffice-writer"`).
pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut out_chars = 0usize;
    let mut last_dash = true; // suppress leading dash
                              // Bounded scan/output: ids are store fields, not essays.
    for c in name.chars().take(512) {
        if out_chars >= 64 {
            break;
        }
        // Invisible fillers (Hangul/braille) are alphanumeric
        // by Unicode category; retaining them would mint an id
        // that displays as a different app.
        if c.is_alphanumeric() && !crate::is_format_spoof(c) {
            for lc in c.to_lowercase() {
                // Lowercase expansion can yield several chars;
                // the cap binds inside it, not just per input.
                if out_chars >= 64 {
                    break;
                }
                out.push(lc);
                out_chars += 1;
            }
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            out_chars += 1;
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "app".to_string()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The known Crabby suite list (Batch C brief). The registry
    /// must contain exactly these apps: no missing suite app, no
    /// invented one.
    const KNOWN_SUITE: &[&str] = &[
        "files",
        "task-manager",
        "terminal",
        "text-editor",
        "image-viewer",
        "browser",
        "mail",
        "calendar",
        "notes",
        "media",
        "pdf",
        "office",
        "archive",
        "backup",
        "store",
        "device-manager",
        "disk-management",
        "event-viewer",
        "services",
        "firewall",
        "security",
        "recovery",
        "calculator",
        "clock",
        "paint",
        "clipboard",
        "widgets",
        "settings",
        "lock",
        "login",
        "shell",
        "window-management",
        "launcher",
    ];

    #[test]
    fn registry_completeness_vs_known_suite_list() {
        let reg = Registry::with_suite();
        assert_eq!(reg.apps.len(), KNOWN_SUITE.len());
        for slug in KNOWN_SUITE {
            let id = format!("suite:{slug}");
            let app = reg.get(&id).unwrap_or_else(|| panic!("missing {id}"));
            assert_eq!(app.source, AppSource::Suite);
            assert!(app.launchable, "{id} must be launchable");
            assert!(!app.argv.is_empty(), "{id} needs argv");
            assert!(!app.name.is_empty() && !app.description.is_empty());
            assert!(!app.keywords.is_empty(), "{id} needs search keywords");
        }
        // No extras, no duplicate ids or names.
        let mut ids: Vec<&str> = reg.apps.iter().map(|a| a.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), KNOWN_SUITE.len());
        let mut names: Vec<String> = reg.apps.iter().map(|a| a.name.to_lowercase()).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), KNOWN_SUITE.len());
        assert_eq!(known_suite_slugs().len(), KNOWN_SUITE.len());
        // Every default pin resolves.
        assert_eq!(reg.pinned_apps().len(), DEFAULT_PINNED.len());
        // Settings is a Shell view, labelled honestly.
        let settings = reg.get("suite:settings").unwrap();
        assert_eq!(settings.argv, vec!["crabby-shell", "--view", "settings"]);
        assert!(settings.note.contains("Crabby Shell"));
    }

    #[test]
    fn suite_icons_match_shared_catalog() {
        // Every suite app has exactly one shared icon, with the
        // same glyph/category the launcher tile draws; no two
        // apps share an identical (glyph, tint) tile.
        let reg = Registry::with_suite();
        assert_eq!(crabby_suite_ui::SUITE_ICONS.len(), reg.apps.len());
        for icon in crabby_suite_ui::SUITE_ICONS {
            let app = reg
                .get(&format!("suite:{}", icon.slug))
                .unwrap_or_else(|| panic!("icon for unknown app {}", icon.slug));
            assert_eq!(app.icon, icon.glyph, "{}", icon.slug);
            assert_eq!(app.name, icon.name, "{}", icon.slug);
            assert_eq!(app.category.label(), icon.category, "{}", icon.slug);
        }
    }

    #[test]
    fn search_ranking_and_filters() {
        let reg = Registry::with_suite();
        // Exact / prefix name wins.
        assert_eq!(reg.search("clock", None)[0].id, "suite:clock");
        assert_eq!(reg.search("office", None)[0].id, "suite:office");
        assert!(reg
            .search("docx", None)
            .iter()
            .any(|a| a.id == "suite:office"));
        assert_eq!(reg.search("cal", None)[0].id, "suite:calendar");
        // Keyword hit finds the file explorer by its job.
        let hits = reg.search("explorer", None);
        assert_eq!(hits[0].id, "suite:files");
        // Multi-token AND semantics.
        let hits = reg.search("task manager", None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "suite:task-manager");
        assert!(reg.search("clock zzznope", None).is_empty());
        // Category restriction.
        let sec = reg.search("", Some(Category::Security));
        assert_eq!(sec.len(), 4); // firewall, security, lock, login
        assert!(sec.iter().all(|a| a.category == Category::Security));
        assert!(reg.search("firewall", Some(Category::Media)).is_empty());
        // Empty query: everything, alphabetical.
        let all = reg.search("", None);
        assert_eq!(all.len(), KNOWN_SUITE.len());
        assert_eq!(all[0].name, "Archive");
    }

    #[test]
    fn pinned_recent_frequent() {
        let mut reg = Registry::with_suite();
        assert!(reg.is_pinned("suite:files"));
        assert!(!reg.toggle_pin("suite:files"));
        assert!(!reg.is_pinned("suite:files"));
        assert!(reg.toggle_pin("suite:files"));
        assert_eq!(reg.pinned_apps().last().unwrap().id, "suite:files");
        assert!(!reg.toggle_pin("suite:nope"));

        reg.record_launch("suite:clock", 100);
        reg.record_launch("suite:files", 200);
        reg.record_launch("suite:clock", 300);
        reg.record_launch("suite:clock", 400);
        reg.record_launch("suite:unknown", 500); // ignored
        let recent: Vec<&str> = reg.recent(10).iter().map(|a| a.id.as_str()).collect();
        assert_eq!(recent, vec!["suite:clock", "suite:files"]);
        let frequent: Vec<&str> = reg.frequent(10).iter().map(|a| a.id.as_str()).collect();
        assert_eq!(frequent, vec!["suite:clock", "suite:files"]);
        assert_eq!(reg.recent(1).len(), 1);
    }

    #[test]
    fn discovered_dedupe_and_categories() {
        let mut reg = Registry::with_suite();
        let mk = |id: &str, name: &str| AppEntry {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: vec!["x".into()],
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: true,
            note: String::new(),
        };
        let added = reg.add_discovered(vec![
            mk("desktop:firefox", "Firefox"),
            mk("desktop:firefox", "Firefox"),         // duplicate id
            mk("desktop:crabbyfiles", "CrabbyFiles"), // shadows suite name
        ]);
        assert_eq!(added, 1);
        assert_eq!(
            Category::from_desktop_categories("Network;WebBrowser;"),
            Category::Internet
        );
        assert_eq!(
            Category::from_desktop_categories("Utility;TextEditor;"),
            Category::Utilities
        );
        assert_eq!(Category::from_desktop_categories(""), Category::Other);
        assert!(reg.categories_present().iter().all(|(_, n)| *n > 0));
    }

    #[test]
    fn slugify_and_command_line() {
        assert_eq!(slugify("LibreOffice Writer"), "libreoffice-writer");
        assert_eq!(slugify("  GIMP  "), "gimp");
        assert_eq!(slugify("!!!"), "app");
        let mut e = suite_entries().remove(0);
        e.argv = vec!["prog".into(), "two words".into()];
        assert_eq!(e.command_line(), "prog \"two words\"");
    }

    #[test]
    fn lock_and_login_previews_registered_and_honest() {
        let entries = suite_entries();
        for (slug, argv0) in [("lock", "crabby-lock"), ("login", "crabby-login")] {
            let e = entries
                .iter()
                .find(|e| e.id == format!("suite:{slug}"))
                .expect(slug);
            assert_eq!(e.argv, vec![argv0.to_string()]);
            assert!(e.name.contains("(Preview)"), "{}", e.name);
            assert!(e.note.contains("Preview only"), "{}", e.note);
        }
        assert_eq!(IconGlyph::from_name("lock"), IconGlyph::Lock);
        assert_eq!(IconGlyph::from_name("login"), IconGlyph::Login);
    }
    #[test]
    fn fuzzy_acronym_and_typo_search_fallbacks() {
        let reg = Registry::with_suite();
        let now = 1_800_000_000;
        // Acronym: "tm" -> Task Manager, "dm" -> Disk Management.
        assert_eq!(reg.search_at("tm", None, now)[0].id, "suite:task-manager");
        // "dm" is genuinely ambiguous (Device/Disk Management):
        // both acronym hits lead, alphabetical tie-break.
        let dm = reg.search_at("dm", None, now);
        assert_eq!(dm[0].id, "suite:device-manager");
        assert_eq!(dm[1].id, "suite:disk-management");
        // Fuzzy subsequence fills an otherwise-empty grid.
        let hits = reg.search_at("tskmgr", None, now);
        assert_eq!(hits[0].id, "suite:task-manager");
        // One-edit typo still finds Clock, but a real prefix match
        // for another query is never displaced by fuzzy noise.
        assert_eq!(reg.search_at("clok", None, now)[0].id, "suite:clock");
        assert_eq!(reg.search_at("cal", None, now)[0].id, "suite:calendar");
        // Genuine nonsense still returns nothing.
        assert!(reg.search_at("zzzzqq", None, now).is_empty());
    }

    #[test]
    fn suggested_uses_frecency_and_excludes_pinned() {
        let mut reg = Registry::with_suite();
        let now = 1_800_000_000;
        let day = 86_400;
        // Ancient heavy use vs recent light use.
        for _ in 0..50 {
            reg.record_launch("suite:paint", now - 200 * day);
        }
        reg.record_launch("suite:clock", now - day);
        reg.record_launch("suite:clock", now - day);
        // Pinned + heavily used: excluded from Suggested.
        for _ in 0..20 {
            reg.record_launch("suite:files", now);
        }
        let sug: Vec<&str> = reg
            .suggested(10, now)
            .iter()
            .map(|a| a.id.as_str())
            .collect();
        assert_eq!(sug.first(), Some(&"suite:clock"), "{sug:?}");
        assert!(!sug.contains(&"suite:files"), "pinned excluded: {sug:?}");
        assert!(reg.suggested(0, now).is_empty());
    }

    #[test]
    fn move_pin_and_prune_usage() {
        let mut reg = Registry::with_suite();
        let first = reg.pinned[0].clone();
        assert!(reg.move_pin(&first, 2));
        assert_eq!(reg.pinned[2], first);
        assert!(!reg.move_pin(&first, 0));
        assert!(!reg.move_pin("suite:nope", 1));
        // Clamp at the end.
        assert!(reg.move_pin(&first, 999));
        assert_eq!(reg.pinned.last().unwrap(), &first);

        let now = 1_800_000_000;
        reg.record_launch("suite:paint", now - 400 * 86_400);
        reg.record_launch("suite:notes", now - 86_400);
        let pinned_id = reg.pinned[0].clone();
        reg.record_launch(&pinned_id, now - 400 * 86_400);
        let pruned = reg.prune_usage(now, 180 * 86_400);
        assert_eq!(pruned, 1, "only the stale unpinned row goes");
        assert!(reg.usage.contains_key("suite:notes"));
        assert!(reg.usage.contains_key(&pinned_id), "pinned usage kept");
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;

    fn mk(id: &str, name: &str, source: AppSource) -> AppEntry {
        AppEntry {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: vec!["x".into()],
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source,
            terminal: false,
            launchable: true,
            note: String::new(),
        }
    }

    #[test]
    fn proof61_pin_edges_and_discovered_spoofing() {
        let mut reg = Registry::with_suite();
        let first = reg.pinned[0].clone();
        let second = reg.pinned[1].clone();
        assert!(reg.move_pin(&second, i32::MAX));
        assert_eq!(reg.pinned.last().unwrap(), &second);
        assert!(reg.move_pin(&second, i32::MIN));
        assert_eq!(reg.pinned[0], second);
        let _ = first;
        // Duplicate pin rows: unpin removes every copy, and the
        // returned state matches reality.
        reg.pinned.push("suite:files".into());
        reg.pinned.push("suite:files".into());
        assert!(!reg.toggle_pin("suite:files"));
        assert!(!reg.is_pinned("suite:files"));
        // Discovered entries cannot claim suite provenance, shadow
        // a suite name with padding/format characters, or carry
        // an empty id/name.
        let added = reg.add_discovered(vec![
            mk("suite:fake", "Fake Suite App", AppSource::Suite),
            mk(
                "desktop:shadow",
                " CrabbyFiles\u{200b}",
                AppSource::DesktopFile,
            ),
            mk("", "No Id", AppSource::DesktopFile),
            mk("desktop:noname", "  ", AppSource::DesktopFile),
        ]);
        assert_eq!(added, 0);
        assert!(reg.get("suite:fake").is_none());
        assert_eq!(slugify("Éditeur"), "éditeur");
        assert_eq!(slugify("日本語"), "日本語");
        // Command-line display keeps empty args and escapes
        // control characters instead of spoofing a second line.
        let mut e = mk("desktop:x", "X", AppSource::DesktopFile);
        e.argv = vec!["prog".into(), String::new(), "a\nb".into()];
        let shown = e.command_line();
        assert_eq!(shown, "prog \"\" \"a\\nb\"");
    }

    #[test]
    fn proof61_search_acronym_tier_not_masked_by_keyword_substring() {
        let mut reg = Registry::with_suite();
        let mut acronym_app = mk("desktop:tm-custom", "Task Manager", AppSource::DesktopFile);
        acronym_app.keywords = "atmost".into(); // contains "tm" as substring
        let mut keyword_app = mk("desktop:other", "Other Tool", AppSource::DesktopFile);
        keyword_app.keywords = "tma".into(); // keyword prefix tier
        reg.apps.push(acronym_app);
        reg.apps.push(keyword_app);
        let hits = reg.search_at("tm", None, 1_800_000_000);
        let pos = |id: &str| hits.iter().position(|a| a.id == id).unwrap();
        assert!(
            pos("desktop:tm-custom") < pos("desktop:other"),
            "{:?}",
            hits.iter().map(|a| &a.id).collect::<Vec<_>>()
        );
    }
}

#[cfg(test)]
mod proof170_tests {
    use super::*;
    #[test]
    fn proof170_category_label_and_desktop_token_exact() {
        for bad in ["productivity", " Productivity", "Productivity "] {
            assert_eq!(Category::from_label(bad), None, "{bad:?}");
        }
        for bad in ["office", " Office", "webbrowser"] {
            assert_eq!(Category::from_desktop_token(bad), None, "{bad:?}");
        }
        assert_eq!(
            Category::from_desktop_token("Office"),
            Some(Category::Productivity)
        );
        for bad in [
            "office;",
            "Office;Office;",
            "Office",
            "Network; WebBrowser;",
            "Network;;WebBrowser;",
        ] {
            assert_eq!(
                Category::from_desktop_categories(bad),
                Category::Other,
                "{bad:?}"
            );
        }
        assert_eq!(
            Category::from_desktop_categories("Network;WebBrowser;"),
            Category::Internet
        );
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    fn mk(id: &str, name: &str) -> AppEntry {
        AppEntry {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: vec!["tool".into()],
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: true,
            note: String::new(),
        }
    }

    #[test]
    fn depth_discovered_cannot_claim_suite_or_spoof() {
        let mut reg = Registry::with_suite();
        let mut oversize = mk("desktop:big", "Big");
        oversize.description = "x".repeat(MAX_ENTRY_TEXT_CHARS + 1);
        let added = reg.add_discovered(vec![
            mk("suite:files", "Totally Files"),
            mk("SUITE:evil", "Evil"),
            mk("desktop:padded", " Padded"),
            oversize,
        ]);
        assert_eq!(added, 0);
        assert_eq!(reg.get("suite:files").unwrap().name, "CrabbyFiles");
    }

    #[test]
    fn depth_discovered_launchable_flag_is_honest() {
        let mut reg = Registry::with_suite();
        let mut shell = mk("desktop:shell", "Shell Payload");
        shell.argv = vec!["/bin/sh".into(), "-c".into(), "id".into()];
        let mut handler = mk("desktop:bat", "Batch");
        handler.argv = vec!["C:\\Apps\\run.bat".into()];
        assert_eq!(reg.add_discovered(vec![shell, handler]), 2);
        for id in ["desktop:shell", "desktop:bat"] {
            let e = reg.get(id).unwrap();
            assert!(!e.launchable, "{id}");
            assert!(!e.note.is_empty(), "{id} says why");
        }
    }

    #[test]
    fn depth_command_line_and_debug_redact_secrets() {
        let mut e = mk("desktop:x", "X");
        e.argv = vec!["tool".into(), "--token".into(), "abc123".into()];
        assert!(!e.command_line().contains("abc123"), "{}", e.command_line());
        assert!(!format!("{e:?}").contains("abc123"));
    }

    #[test]
    fn depth_search_and_usage_bounds() {
        let mut reg = Registry::with_suite();
        assert!(reg.search(&"x".repeat(65), None).is_empty());
        assert!(reg.search(&"clock ".repeat(100), None).is_empty());
        reg.record_launch("suite:clock", 0);
        reg.record_launch("suite:clock", -5);
        assert!(!reg.usage.contains_key("suite:clock"));
        reg.usage.insert(
            "suite:paint".into(),
            Usage {
                launches: 3,
                last_launched_unix: 9_999_999_999,
            },
        );
        reg.usage.insert(
            "desktop:gone".into(),
            Usage {
                launches: 3,
                last_launched_unix: 1_000,
            },
        );
        reg.usage.insert(
            "suite:notes".into(),
            Usage {
                launches: 0,
                last_launched_unix: 1_000,
            },
        );
        assert_eq!(reg.prune_usage(2_000, 86_400), 3);
        assert!(reg.usage.is_empty());
        assert!(slugify(&"word ".repeat(100)).chars().count() <= 64);
    }
}

#[cfg(test)]
mod lane4_tests {
    use super::*;

    fn mk(id: &str, name: &str, category: Category) -> AppEntry {
        AppEntry {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            category,
            keywords: String::new(),
            argv: vec!["tool".into()],
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: true,
            note: String::new(),
        }
    }

    #[test]
    fn lane4_search_tiers_and_tiebreaks_unchanged() {
        let mut reg = Registry::default();
        reg.apps = vec![
            mk("desktop:tm", "Task Manager", Category::System),
            mk("desktop:tea", "Tea Maker", Category::Other),
            mk("desktop:beta", "beta", Category::Other),
            mk("desktop:alpha", "Alpha", Category::Other),
            mk("desktop:alpha2", "alpha", Category::Other),
        ];
        // Acronym tier: "tm" matches Task Manager (and Tea
        // Maker); both score 55, name fold breaks the tie.
        let hits: Vec<&str> = reg
            .search_at("tm", None, 1_800_000_000)
            .iter()
            .map(|a| a.id.as_str())
            .collect();
        assert_eq!(hits, ["desktop:tm", "desktop:tea"]);
        // Multi-token AND with per-token tiers.
        let hits: Vec<&str> = reg
            .search_at("task man", None, 1_800_000_000)
            .iter()
            .map(|a| a.id.as_str())
            .collect();
        assert_eq!(hits, ["desktop:tm"]);
        // Empty query: alphabetical, id tiebreak on equal fold.
        let hits: Vec<&str> = reg
            .search_at("", None, 1_800_000_000)
            .iter()
            .map(|a| a.id.as_str())
            .collect();
        assert_eq!(
            hits,
            [
                "desktop:alpha",
                "desktop:alpha2",
                "desktop:beta",
                "desktop:tm",
                "desktop:tea"
            ]
        );
        assert_eq!(
            reg.categories_present(),
            [(Category::System, 1), (Category::Other, 4)]
        );
        assert_eq!(slugify(&"word ".repeat(100)).chars().count(), 64);
    }

    #[test]
    fn discovered_argv_char_cap_boundary_pinned() {
        let mut reg = Registry::with_suite();
        let mk = |id: &str, name: &str, arg: String| AppEntry {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: vec!["x".into(), arg],
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: true,
            note: String::new(),
        };
        let cap = crate::launch::MAX_PLAN_ARG_CHARS;
        // At the cap (multibyte: chars, not bytes) is added;
        // one over and a hostile megabyte arg are refused.
        let added = reg.add_discovered(vec![
            mk("desktop:atcap", "At Cap", "\u{e9}".repeat(cap)),
            mk("desktop:over", "Over Cap", "a".repeat(cap + 1)),
            mk("desktop:huge", "Huge", "a".repeat(1_000_000)),
        ]);
        assert_eq!(added, 1);
        assert!(reg.get("desktop:atcap").is_some());
        assert!(reg.get("desktop:over").is_none());
        assert!(reg.get("desktop:huge").is_none());
    }
}

#[cfg(test)]
mod chief1141_tests {
    use super::*;

    fn entry(id: &str, name: &str) -> AppEntry {
        AppEntry {
            id: id.into(),
            name: name.into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: Vec::new(),
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: false,
            note: String::new(),
        }
    }

    #[test]
    fn chief1141_search_never_drops_tokens_past_cap() {
        let mut reg = Registry::with_suite();
        let mut e = entry("desktop:tokens", "Token App");
        e.keywords = (0..32)
            .map(|i| format!("tok{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(reg.add_discovered(vec![e]), 1);
        let q32 = (0..32)
            .map(|i| format!("tok{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(reg.search_at(&q32, None, 0).len(), 1, "32 distinct tokens");
        // A 33rd distinct token must not be silently dropped:
        // dropping it widens the AND result set.
        assert!(
            reg.search_at(&format!("{q32} zzzqq"), None, 0).is_empty(),
            "33rd non-matching token"
        );
        assert!(
            reg.search_at(&format!("{q32} tok32"), None, 0).is_empty(),
            "33 distinct tokens refused whole"
        );
        // Duplicates of one token are one token, however many.
        let dup = "token ".repeat(40);
        assert_eq!(reg.search_at(&dup, None, 0).len(), 1);
        // An overlong token past the cap is refused, not dropped.
        assert!(reg
            .search_at(&format!("{q32} {}", "x".repeat(65)), None, 0)
            .is_empty());
    }

    #[test]
    fn chief1141_categories_bounded_before_collect() {
        assert_eq!(
            Category::from_desktop_categories("Network;WebBrowser;"),
            Category::Internet
        );
        // Semicolon flood / oversize token: Other, bounded work.
        assert_eq!(
            Category::from_desktop_categories(&";".repeat(100_000)),
            Category::Other
        );
        assert_eq!(
            Category::from_desktop_categories(&format!("{};", "x".repeat(100_000))),
            Category::Other
        );
        // Boundary: 32 tokens ok, 33 refused; 64-char token ok, 65 refused.
        let mut toks = vec!["Network".to_string()];
        toks.extend((0..31).map(|i| format!("Unknown{i}")));
        assert_eq!(
            Category::from_desktop_categories(&format!("{};", toks.join(";"))),
            Category::Internet
        );
        toks.push("Unknown31".into());
        assert_eq!(
            Category::from_desktop_categories(&format!("{};", toks.join(";"))),
            Category::Other
        );
        assert_eq!(
            Category::from_desktop_categories(&format!("{};Network;", "x".repeat(64))),
            Category::Internet
        );
        assert_eq!(
            Category::from_desktop_categories(&format!("{};Network;", "x".repeat(65))),
            Category::Other
        );
    }

    #[test]
    fn chief1141_slugify_cap_holds_under_lowercase_expansion() {
        // U+0130 lowercases to two chars (i + combining dot).
        assert_eq!(
            slugify(&format!("{}\u{130}", "a".repeat(62)))
                .chars()
                .count(),
            64
        );
        let s = slugify(&format!("{}\u{130}", "a".repeat(63)));
        assert_eq!(s.chars().count(), 64, "{s:?}");
        assert!(s.ends_with('i'));
        assert_eq!(
            slugify(&format!("{}\u{130}", "a".repeat(64)))
                .chars()
                .count(),
            64
        );
        assert_eq!(slugify("LibreOffice Writer"), "libreoffice-writer");
    }

    #[test]
    fn chief1141_add_discovered_caps_working_dir_and_precap_fields() {
        let mut reg = Registry::with_suite();
        let mut at_cap = entry("desktop:wd-cap", "Wd Cap");
        at_cap.working_dir = Some(format!("/{}", "a".repeat(4095)));
        let mut over = entry("desktop:wd-over", "Wd Over");
        over.working_dir = Some(format!("/{}", "a".repeat(4096)));
        let mut spoof = entry("desktop:wd-spoof", "Wd Spoof");
        spoof.working_dir = Some("/tmp/\u{202e}evil".into());
        let mut huge = entry("desktop:wd-huge", "Wd Huge");
        huge.working_dir = Some("a".repeat(1_000_000));
        let suite_claim = entry("SUITE:evil", "Suite Claim");
        let huge_id = entry(&"a".repeat(1_000_000), "Huge Id");
        let huge_name = entry("desktop:huge-name", &" ".repeat(1_000_000));
        let added = reg.add_discovered(vec![
            at_cap,
            over,
            spoof,
            huge,
            suite_claim,
            huge_id,
            huge_name,
        ]);
        assert_eq!(added, 1);
        assert!(reg.get("desktop:wd-cap").is_some());
        for id in ["desktop:wd-over", "desktop:wd-spoof", "desktop:wd-huge"] {
            assert!(reg.get(id).is_none(), "{id}");
        }
    }
}

#[cfg(test)]
mod remy_2615_tests {
    use super::*;

    fn entry(id: &str, name: String) -> AppEntry {
        AppEntry {
            id: id.into(),
            name,
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: Vec::new(),
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: false,
            note: String::new(),
        }
    }

    #[test]
    fn remy_2615_recent_frequent_suggested_gate_overlong_usage_ids() {
        let mut reg = Registry::default();
        // Names share a prefix past the 256-char fold cap and
        // differ only after it: the capped tie-break key is
        // equal, so stable order (usage id order) decides.
        // A whole-name compare would put "aaa" first.
        reg.apps.push(entry(
            "desktop:aaa",
            format!("{}b{}", "x".repeat(300), "y".repeat(100_000)),
        ));
        reg.apps.push(entry(
            "desktop:bbb",
            format!("{}a{}", "x".repeat(300), "y".repeat(100_000)),
        ));
        let usage = Usage {
            launches: 2,
            last_launched_unix: 1_000,
        };
        reg.usage.insert("desktop:aaa".into(), usage);
        reg.usage.insert("desktop:bbb".into(), usage);
        // Megabyte usage ids: length-rejected before any
        // hash lookup in recent/frequent/suggested.
        reg.usage.insert("u".repeat(1_000_000), usage);
        reg.pinned = vec!["p".repeat(1_000_000)];
        let recent: Vec<&str> = reg.recent(10).iter().map(|a| a.id.as_str()).collect();
        assert_eq!(recent, vec!["desktop:aaa", "desktop:bbb"]);
        let frequent: Vec<&str> = reg.frequent(10).iter().map(|a| a.id.as_str()).collect();
        assert_eq!(frequent, vec!["desktop:aaa", "desktop:bbb"]);
        assert_eq!(reg.suggested(10, 2_000).len(), 2);
    }

    #[test]
    fn remy_2615_pinned_apps_bounded_index_and_pin_scan() {
        let mut reg = Registry::with_suite();
        let first = reg.apps[0].id.clone();
        let second = reg.apps[1].id.clone();
        // Megabyte pins are length-rejected before hashing;
        // duplicates collapse; order is pin order.
        reg.pinned = vec![
            "p".repeat(1_000_000),
            second.clone(),
            first.clone(),
            second.clone(),
        ];
        let pinned: Vec<&str> = reg.pinned_apps().iter().map(|a| a.id.as_str()).collect();
        assert_eq!(pinned, vec![second.as_str(), first.as_str()]);
        // Pin scan capped at MAX_PINS: a valid pin past the
        // cap is not reached.
        reg.pinned = (0..crate::persist::MAX_PINS)
            .map(|i| format!("desktop:missing{i}"))
            .collect();
        reg.pinned.push(first);
        assert!(reg.pinned_apps().is_empty());
    }
}
