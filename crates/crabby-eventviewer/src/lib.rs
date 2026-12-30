//! Crabby Event Viewer core: log sources, parsers, filtering,
//! export, gated clear, and a semantic agent API with permissions
//! and an audit log. Pure std, no dependencies; the binary
//! (`main.rs`) renders this with the Crabby UI engine (own
//! platform/render/text/theme crates, no frameworks).
//!
//! Sources, honestly by platform:
//! - Linux: systemd journal via `journalctl -o json` when present,
//!   readable plain-text files under `/var/log`, and the kernel ring
//!   buffer via `dmesg` (often permission-gated; the error is shown,
//!   never hidden).
//! - Windows: Application / System / Security channels are read via
//!   wevtapi FFI (`EvtQuery`/`EvtNext`/`EvtRender`, event XML parsed;
//!   see `winmac`). Security usually needs elevation.
//! - macOS: the unified log via `log show --style ndjson --last 10m`;
//!   readable `/var/log` files also work.
//!   Both are cross-checked and parser-tested, not yet run on real
//!   Windows/macOS hardware.
//!
//! Clearing: the viewer can clear its own in-memory view after an
//! explicit confirmation. It never truncates or deletes operating
//! system logs; `request_clear_system_logs` is gated and refuses.

use std::path::{Path, PathBuf};

pub mod access;
pub mod analytics;
pub mod correlate;
pub mod correlation;
pub mod i18n;
pub mod retention;
pub mod saved_views;
pub mod tail;

pub use access::{describe_view, event_label, Node as AccessNode, Role as AccessRole};
pub use analytics::{
    collapse_consecutive, crabby_log_dirs, crabby_sources, discover_crabby_logs_in,
    provider_rollup, sort_events, summary_line, time_histogram, EventSort, ProviderStat,
};
pub use correlate::{
    detect_incidents, find_escalations, format_duration, pair_recoveries, parse_view_query,
    plan_correlation, provider_health, BurstConfig, BurstIncident, BurstReport, CmpOp,
    CompiledView, CorrelationConfig, CorrelationPlan, Escalation, EscalationReport, HealthConfig,
    HealthGrade, ProviderHealth, ProviderHealthReport, QueryParseError, RecoveryPair,
    RecoveryReport, TextOp, UnrecoveredError, ViewExpr, ViewTerm, MAX_QUERY_DEPTH, MAX_QUERY_LEN,
};
pub use correlation::{
    correlate, detect_bursts, fingerprint, format_epoch_offset, group_events, offset_label,
    timeline, Burst, CorrelationReport, EventGroup, TimelineBucket,
};
pub use i18n::{tr, Locale, Msg};
pub use saved_views::{
    default_views_path, default_views_path_checked, delete_view, load_views, parse_views,
    same_view_name, save_views, serialize_views, upsert_view, view_name_key, SavedView, MAX_VIEWS,
};
pub use tail::{TailBatch, TailWatcher};

mod winmac;
pub use winmac::{
    days_from_civil, mac_log_level, parse_iso8601_epoch, parse_mac_log_ndjson,
    parse_mac_log_ndjson_report, parse_windows_event_xml, windows_level, xml_unescape,
    MacParseReport,
};

// ---------- levels ----------

/// Severity, ordered least to most severe. Maps to syslog priorities
/// 7..=0 (debug, info, notice, warning, err, crit, alert, emerg);
/// notice folds into Info, alert/emerg into Critical.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
    Critical,
}

impl Level {
    pub const ALL: [Level; 5] = [
        Level::Debug,
        Level::Info,
        Level::Warn,
        Level::Error,
        Level::Critical,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Level::Debug => "Debug",
            Level::Info => "Info",
            Level::Warn => "Warning",
            Level::Error => "Error",
            Level::Critical => "Critical",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Level::Debug => "DBG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
            Level::Critical => "CRIT",
        }
    }

    /// Syslog priority (0 emerg .. 7 debug) to level.
    pub fn from_syslog_priority(p: u8) -> Level {
        match p {
            0..=2 => Level::Critical,
            3 => Level::Error,
            4 => Level::Warn,
            5 | 6 => Level::Info,
            _ => Level::Debug,
        }
    }

    pub fn parse(s: &str) -> Option<Level> {
        // No allocation / unbounded lowercase copy of hostile
        // input: the longest accepted spelling is 11 bytes.
        let s = s.trim();
        if s.len() > 11 {
            return None;
        }
        let is = |names: &[&str]| names.iter().any(|n| s.eq_ignore_ascii_case(n));
        if is(&["debug", "dbg", "trace"]) {
            Some(Level::Debug)
        } else if is(&["info", "information", "notice"]) {
            Some(Level::Info)
        } else if is(&["warn", "warning"]) {
            Some(Level::Warn)
        } else if is(&["error", "err"]) {
            Some(Level::Error)
        } else if is(&["critical", "crit", "fatal", "alert", "emerg"]) {
            Some(Level::Critical)
        } else {
            None
        }
    }

    fn bit(self) -> u8 {
        1 << (self as u8)
    }
}

/// A set of levels shown by a filter (bitmask; all on by default).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LevelSet(pub u8);

impl Default for LevelSet {
    fn default() -> Self {
        LevelSet(0b1_1111)
    }
}

impl LevelSet {
    pub fn all() -> Self {
        Self::default()
    }
    pub fn only(level: Level) -> Self {
        LevelSet(level.bit())
    }
    /// This level and everything more severe.
    pub fn at_least(level: Level) -> Self {
        let mut m = 0u8;
        for l in Level::ALL {
            if l >= level {
                m |= l.bit();
            }
        }
        LevelSet(m)
    }
    pub fn contains(self, level: Level) -> bool {
        self.0 & level.bit() != 0
    }
    pub fn toggle(&mut self, level: Level) {
        self.0 ^= level.bit();
    }
    pub fn is_all(self) -> bool {
        self.0 == 0b1_1111
    }
}

/// Infer a level from message text when the source carries none
/// (plain log files, dmesg). Conservative: explicit severity words
/// only, so ordinary chatter stays Info.
pub fn infer_level(message: &str) -> Level {
    // Bounded scan; single severity words match on word
    // boundaries so "terror"/"fatality" mint no Error/Critical.
    let bounded: String = message.chars().take(8192).collect();
    let m = bounded.to_ascii_lowercase();
    // Negation suppresses only the phrase it negates: strip
    // negated phrases, then judge what remains ("no error
    // recovery: fatal failure" is still Critical). Plural,
    // hyphenated and "without/zero/non-" forms are the same
    // negation, not a severity mint.
    // Phrase occurrences must sit on word boundaries on both
    // sides (a trailing ':' only needs the leading boundary, so
    // "warn:disk" still counts): substring matching minted
    // severity from "could nothing" / "timed output" /
    // "forewarn:" and let "casino errors" negate itself via
    // the embedded "no errors".
    fn bounded_phrase_at(text: &str, start: usize, phrase: &str) -> bool {
        let before_ok = text[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        let after_ok = phrase.ends_with(':')
            || text[start + phrase.len()..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_ascii_alphanumeric());
        before_ok && after_ok
    }
    fn contains_bounded_phrase(text: &str, phrase: &str) -> bool {
        let mut from = 0;
        while let Some(rel) = text[from..].find(phrase) {
            let start = from + rel;
            if bounded_phrase_at(text, start, phrase) {
                return true;
            }
            from = start + 1;
        }
        false
    }
    fn strip_bounded_phrase(text: &str, phrase: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find(phrase) {
            if bounded_phrase_at(rest, start, phrase) {
                out.push_str(&rest[..start]);
                out.push(' ');
                rest = &rest[start + phrase.len()..];
            } else {
                // Keep the first byte and rescan: the next
                // occurrence may be properly bounded. Phrase is
                // ASCII, so start+1 is a char boundary only when
                // the byte there is ASCII; advance by one char.
                let next = rest[start..]
                    .chars()
                    .next()
                    .map_or(rest.len(), |c| start + c.len_utf8());
                out.push_str(&rest[..next]);
                rest = &rest[next..];
            }
        }
        out.push_str(rest);
        out
    }
    let mut m = m;
    for p in [
        "no errors",
        "no error",
        "not an error",
        "without error",
        "zero errors",
        "error-free",
        "error free",
        "non-fatal",
        "not fatal",
        "no failures",
        "no failure",
        "failure-free",
        "non-critical",
        "not critical",
        "no warnings",
        "no warning",
        "warning-free",
    ] {
        m = strip_bounded_phrase(&m, p);
    }
    let m = m;
    // Tokenize once: re-splitting per severity word made a
    // token-dense 8 KiB message quadratic in word count.
    let tokens: std::collections::HashSet<&str> = m
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    let has_in = |text: &str, words: &[&str]| {
        words.iter().any(|w| {
            if w.contains(' ') || w.contains('-') || w.ends_with(':') {
                contains_bounded_phrase(text, w)
            } else {
                tokens.contains(w)
            }
        })
    };
    if has_in(
        &m,
        &[
            "kernel panic",
            "fatal",
            "critical",
            "emergency",
            "segfault",
            "out of memory",
            "oom-kill",
        ],
    ) {
        Level::Critical
    } else if has_in(
        &m,
        &[
            "error",
            "errors",
            "failed",
            "failure",
            "failures",
            "exception",
            "exceptions",
            "traceback",
            "cannot",
            "could not",
            "no such file",
            "permission denied",
        ],
    ) {
        Level::Error
    } else if has_in(
        &m,
        &[
            "warning",
            "warnings",
            "warn:",
            "deprecated",
            "timeout",
            "timeouts",
            "timed out",
            "retrying",
            "not found",
            "refused",
        ],
    ) {
        Level::Warn
    } else if has_in(&m, &["debug", "trace:"]) {
        Level::Debug
    } else {
        Level::Info
    }
}

// ---------- events & sources ----------

#[derive(Clone, PartialEq, Eq)]
pub struct Event {
    /// Stable within one load (load order); newest has the largest id.
    pub id: u64,
    /// Human display timestamp as the source reported it
    /// (journal times are formatted in UTC; see module docs).
    pub time: String,
    /// Sortable key: epoch seconds when known, else a monotonic
    /// encoding of the naive timestamp, else the load index.
    pub sort_key: i64,
    pub level: Level,
    /// Source id this event came from (see [`Source::id`]).
    pub source: String,
    /// Unit / program / provider that emitted it, when known.
    pub provider: String,
    pub pid: Option<u32>,
    pub message: String,
    /// Original line, kept for the detail pane and honest export.
    pub raw: String,
}

/// Redacted `Debug`: log text, provider and source paths are
/// exactly the secrets a stray `{:?}` in a log/panic would leak,
/// so only shapes (lengths) and non-text fields are shown.
impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Event")
            .field("id", &self.id)
            .field("time_len", &self.time.len())
            .field("sort_key", &self.sort_key)
            .field("level", &self.level)
            .field("source_len", &self.source.len())
            .field("provider_len", &self.provider.len())
            .field("pid", &self.pid)
            .field("message_len", &self.message.len())
            .field("raw_len", &self.raw.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    Journal,
    LogFile,
    Dmesg,
    WindowsEventLog,
    MacUnifiedLog,
    Sample,
    /// Crabby's own app log file (see analytics::crabby_sources).
    CrabbyLog,
}

impl SourceKind {
    pub fn label(self) -> &'static str {
        match self {
            SourceKind::Journal => "systemd journal",
            SourceKind::LogFile => "log file",
            SourceKind::Dmesg => "kernel ring buffer",
            SourceKind::WindowsEventLog => "Windows Event Log",
            SourceKind::MacUnifiedLog => "macOS unified log",
            SourceKind::Sample => "sample data",
            SourceKind::CrabbyLog => "Crabby app log",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Source {
    /// Stable id: "journal", "dmesg", "file:/var/log/syslog",
    /// "win:System", "mac:unified", "sample".
    pub id: String,
    pub label: String,
    pub kind: SourceKind,
    /// Path or channel detail shown under the label.
    pub detail: String,
    /// False for honest stubs and unreadable files; `note` says why.
    pub available: bool,
    pub note: String,
}

/// Redacted `Debug` (see `Event`): ids/details are paths.
impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Source")
            .field("id_len", &self.id.len())
            .field("label_len", &self.label.len())
            .field("kind", &self.kind)
            .field("detail_len", &self.detail.len())
            .field("available", &self.available)
            .field("note_len", &self.note.len())
            .finish()
    }
}

impl Source {
    fn new(id: &str, label: &str, kind: SourceKind, detail: &str) -> Self {
        Source {
            id: id.into(),
            label: label.into(),
            kind,
            detail: detail.into(),
            available: true,
            note: String::new(),
        }
    }
}

/// Is `name` on PATH (or an absolute path that exists)?
#[cfg(target_os = "linux")]
fn on_path(name: &str) -> bool {
    // Probe exactly where execution looks (pinned PATH in
    // run_bounded_cmd), requiring an executable regular file:
    // ambient-PATH/cwd/directory hits showed available but
    // could never run.
    use std::os::unix::fs::PermissionsExt as _;
    ["/usr/sbin", "/usr/bin", "/sbin", "/bin"].iter().any(|d| {
        let p = Path::new(d).join(name);
        std::fs::metadata(&p)
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    })
}

/// Discover the log sources this machine actually offers.
/// Unavailable platform channels are still listed, marked as stubs,
/// so the UI can explain instead of silently omitting them.
pub fn discover_sources() -> Vec<Source> {
    let mut out = Vec::new();

    #[cfg(target_os = "linux")]
    {
        if on_path("journalctl") {
            out.push(Source::new(
                "journal",
                "System journal",
                SourceKind::Journal,
                "journalctl -o json",
            ));
        } else {
            let mut s = Source::new(
                "journal",
                "System journal",
                SourceKind::Journal,
                "journalctl -o json",
            );
            s.available = false;
            s.note = "journalctl not found on PATH".into();
            out.push(s);
        }
        if on_path("dmesg") {
            out.push(Source::new(
                "dmesg",
                "Kernel messages",
                SourceKind::Dmesg,
                "dmesg (may need permission)",
            ));
        }
    }

    #[cfg(windows)]
    for channel in ["Application", "System", "Security"] {
        let mut s = Source::new(
            &format!("win:{channel}"),
            &format!("{channel} log"),
            SourceKind::WindowsEventLog,
            "Windows Event Log channel (wevtapi EvtQuery)",
        );
        s.note = if channel == "Security" {
            "Usually needs administrator privileges; unverified on hardware.".into()
        } else {
            "Read via wevtapi FFI; unverified on hardware.".into()
        };
        out.push(s);
    }

    #[cfg(target_os = "macos")]
    {
        let mut s = Source::new(
            "mac:unified",
            "Unified log",
            SourceKind::MacUnifiedLog,
            "log show --style ndjson --last 10m",
        );
        s.note = "Last 10 minutes via log show; unverified on hardware.".into();
        out.push(s);
    }

    out.extend(crabby_sources());
    out.extend(discover_log_files(Path::new("/var/log")));
    out
}

/// Plain-text, readable files directly under `dir` (rotated/compressed
/// and binary accounting files are skipped, not misparsed).
pub fn discover_log_files(dir: &Path) -> Vec<Source> {
    const SKIP_SUFFIX: [&str; 12] = [
        ".gz", ".xz", ".zst", ".bz2", ".1", ".old", ".bak", ".swp", ".journal", ".db", ".sqlite",
        ".bin",
    ];
    const SKIP_NAME: [&str; 5] = ["btmp", "wtmp", "lastlog", "faillog", "tallylog"];
    let mut files: Vec<PathBuf> = Vec::new();
    let mut scan_truncated = false;
    if let Ok(rd) = std::fs::read_dir(dir) {
        // Bounded scan: a directory with millions of entries must
        // not cost unbounded time/memory at startup.
        let mut scanned = 0usize;
        for e in rd.flatten() {
            scanned += 1;
            if scanned > 8192 {
                scan_truncated = true;
                break;
            }
            let path = e.path();
            // Non-UTF8 names would lossy-collide into the same
            // source id and load the wrong file; skip them.
            let Some(name) = e.file_name().to_str().map(str::to_string) else {
                continue;
            };
            // A control/format-bearing or oversized path would
            // mint a source `validate_source` then rejects,
            // taking the whole source list down with it (and a
            // non-UTF8 directory would lossy-collide ids).
            // Skip such files at discovery instead.
            let Some(path_str) = path.to_str() else {
                continue;
            };
            if path_str.len() > 4096 - "file:".len()
                || name.trim().is_empty()
                || path_str
                    .chars()
                    .any(|c| c.is_control() || is_format_spoof_char(c))
            {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if SKIP_NAME.contains(&lower.as_str())
                || SKIP_SUFFIX.iter().any(|s| lower.ends_with(s))
                || name.chars().last().is_some_and(|c| c.is_ascii_digit())
            {
                continue;
            }
            if e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                files.push(path);
            }
        }
    }
    files.sort();
    let total_found = files.len();
    let list_truncated = total_found > 40;
    let mut out: Vec<Source> = files
        .into_iter()
        .take(40)
        .map(|path| {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let mut s = Source::new(
                &format!("file:{}", path.display()),
                &clean_source_name(&name),
                SourceKind::LogFile,
                &path.display().to_string(),
            );
            // Availability from metadata, never File::open: a
            // regular file swapped for a FIFO between the dirent
            // check and open would block startup forever.
            if std::fs::metadata(&path).is_err() {
                s.available = false;
                s.note = "not readable by this user".into();
            }
            s
        })
        .collect();
    if scan_truncated || list_truncated {
        // Honest truncation note (the return type has no side
        // channel): attached to the last listed source and shown
        // by --list-sources; never silently pretend completeness.
        let note = if scan_truncated {
            "discovery truncated: directory scan stopped at 8192 entries; \
             more log files may exist"
                .to_string()
        } else {
            format!("discovery truncated: showing first 40 of {total_found} log files")
        };
        match out.last_mut() {
            Some(last) => {
                if last.note.is_empty() {
                    last.note = note;
                } else {
                    last.note = format!("{}; {note}", last.note);
                }
            }
            None => {
                let mut s = Source::new(
                    "file:discovery-truncated",
                    "Log file discovery",
                    SourceKind::LogFile,
                    "discovery truncated",
                );
                s.available = false;
                s.note = note;
                out.push(s);
            }
        }
    }
    out
}

/// Load up to `limit` most recent events from one source, oldest
/// first. Errors are returned verbatim (permission, missing tool)
/// so callers can show them instead of an empty list.

/// Validate that a source's id, kind and detail agree. `Source`
/// fields are public, so a hand-built or spliced source must not
/// relabel an arbitrary path as the journal (or a malformed
/// Windows channel as System) and have the loader silently fall
/// back to a different target than the id names. Errors are
/// shape-only: raw id/detail values are never echoed.
/// Canonical pseudo-filesystem check: lexical `..` and symlink
/// retargeting must not smuggle /proc|/dev|/sys past first-component
/// checks. Nonexistent paths are lexically normalized.
pub fn is_pseudo_fs_path(path: &Path) -> bool {
    // Pseudo-filesystems are a Unix concept; a Windows
    // `C:\proc\app.log` is an ordinary directory.
    #[cfg(not(unix))]
    {
        let _ = path;
        return false;
    }
    #[cfg(unix)]
    {
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| {
            let mut out = PathBuf::new();
            for c in path.components() {
                match c {
                    std::path::Component::ParentDir => {
                        out.pop();
                    }
                    std::path::Component::CurDir => {}
                    other => out.push(other.as_os_str()),
                }
            }
            out
        });
        // First *normal* component, not component #1: a
        // relative `proc/self/environ` (cwd=/), `./dev/stdin`
        // or `a/../../sys/...` previously slipped past the
        // nth(1) check that assumed a leading root. Existing
        // paths canonicalize first, so a real `~/proc` reached
        // relatively still resolves under home and passes.
        canon
            .components()
            .find_map(|c| match c {
                std::path::Component::Normal(name) => Some(name),
                _ => None,
            })
            .and_then(|name| name.to_str())
            .is_some_and(|name| matches!(name, "proc" | "dev" | "sys"))
    }
}

/// Display form discovery puts in a source label: sanitized,
/// single-line, capped. Validation compares against exactly
/// this form, so a hostile filename neither spoofs a label nor
/// makes the whole source list unloadable.
pub(crate) fn clean_source_name(name: &str) -> String {
    // Char cap AND byte cap: 256 four-byte chars are 1024
    // bytes, past the 512-byte label bound validate_source
    // enforces (the Crabby label adds a 10-byte prefix), so
    // one such filename failed the whole source list. The
    // single shared form keeps discovery and the validator
    // in exact agreement.
    let mut out = String::new();
    for c in sanitize_log_text(name, 256).chars() {
        let c = if matches!(c, '\n' | '\t' | '\r') {
            ' '
        } else {
            c
        };
        if out.len() + c.len_utf8() > 502 {
            break;
        }
        out.push(c);
    }
    out
}

/// Single-line form for identity/display fields (provider,
/// time, source id, source label/detail/note): log text may be
/// multi-line, but these fields must never forge extra UI/audit
/// lines. Control/format chars are replacement-marked by
/// `sanitize_log_text`; tab/newline become spaces.
pub(crate) fn clean_single_line(text: &str, max_chars: usize) -> String {
    sanitize_log_text(text, max_chars)
        .chars()
        .map(|c| if matches!(c, '\n' | '\t') { ' ' } else { c })
        .collect()
}

/// `clean_single_line` with an honest truncation marker.
pub(crate) fn cap_single_line(text: &str, max_chars: usize) -> String {
    if text.chars().take(max_chars + 1).count() > max_chars {
        format!(
            "{} \u{2026}[truncated]",
            clean_single_line(text, max_chars.saturating_sub(16))
        )
    } else {
        clean_single_line(text, max_chars)
    }
}

/// A source id safe to stamp onto events: non-empty, bounded,
/// no control/format characters. Parsers fail closed (no
/// events) on an invalid id rather than cloning an unbounded
/// or spoofing id into every event.
pub(crate) fn valid_source_id(source_id: &str) -> bool {
    !source_id.is_empty()
        && source_id.len() <= 4096
        && !source_id
            .chars()
            .any(|c| c.is_control() || is_format_spoof_char(c))
}

pub(crate) fn clean_display_path(path: &str) -> String {
    sanitize_log_text(path, 1024)
        .chars()
        .map(|c| {
            if matches!(c, '\n' | '\t' | '\r') {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn crabby_log_roots() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let xdg = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from);
    crabby_log_dirs(home.as_deref(), xdg.as_deref())
}

/// A Crabby log path must sit directly in a Crabby log root
/// (lexically, or canonically when the root itself is reached
/// through a symlink such as macOS /var -> /private/var).
/// Is `path` directly inside a Crabby log root? Load/follow
/// entry points confine canonical targets with this.
pub fn is_crabby_log_path(path: &Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let roots = crabby_log_roots();
    if roots.iter().any(|r| r == parent) {
        return true;
    }
    let Ok(canon_parent) = std::fs::canonicalize(parent) else {
        return false;
    };
    roots
        .iter()
        .any(|r| std::fs::canonicalize(r).is_ok_and(|cr| cr == canon_parent))
}

pub fn validate_source(source: &Source) -> Result<(), String> {
    let bad = |what: &str| -> String {
        format!(
            "invalid log source: {what} (id_len={}, detail_len={})",
            source.id.len(),
            source.detail.len()
        )
    };
    if source.id.is_empty()
        || source.label.is_empty()
        || source.detail.is_empty()
        || source.id.len() > 4096
        || source.detail.len() > 4096
        || source.label.len() > 512
        || source.note.len() > 1024
        || [&source.id, &source.label, &source.detail]
            .iter()
            .any(|v| v.chars().any(|c| c.is_control() || is_format_spoof_char(c)))
    {
        return Err(bad(
            "empty, oversized, or control/format characters in id/label/detail/note",
        ));
    }
    let file_path = |prefix: &str| -> Result<(), String> {
        let Some(path) = source.id.strip_prefix(prefix) else {
            return Err(bad("id prefix does not match source kind"));
        };
        if path.is_empty()
            || !Path::new(path).is_absolute()
            || (source.detail != path && source.detail != clean_display_path(path))
        {
            return Err(bad("file id/detail mismatch or non-absolute path"));
        }
        if is_pseudo_fs_path(Path::new(path)) {
            return Err(bad("file source under a kernel pseudo-filesystem"));
        }
        Ok(())
    };
    if source
        .note
        .chars()
        .any(|c| c.is_control() || is_format_spoof_char(c))
    {
        return Err(bad("control/format characters in note"));
    }
    let fixed_label = match source.kind {
        SourceKind::Journal => Some("System journal"),
        SourceKind::Dmesg => Some("Kernel messages"),
        SourceKind::Sample => Some("Sample data"),
        SourceKind::MacUnifiedLog => Some("Unified log"),
        _ => None,
    };
    if let Some(label) = fixed_label {
        if source.label != label {
            return Err(bad("fixed-kind label spoof"));
        }
    }
    // Fixed kinds pin label+detail too: a journal source
    // claiming detail=/var/log/auth.log is display spoofing.
    match source.kind {
        SourceKind::Journal if source.id == "journal" && source.detail == "journalctl -o json" => {
            Ok(())
        }
        SourceKind::Dmesg
            if source.id == "dmesg" && source.detail == "dmesg (may need permission)" =>
        {
            Ok(())
        }
        SourceKind::Sample
            if source.id == "sample" && source.detail == "preview only, not this machine" =>
        {
            Ok(())
        }
        SourceKind::MacUnifiedLog
            if source.id == "mac:unified"
                && source.detail == "log show --style ndjson --last 10m" =>
        {
            Ok(())
        }
        SourceKind::WindowsEventLog
            if source.detail == "Windows Event Log channel (wevtapi EvtQuery)" =>
        {
            match source.id.strip_prefix("win:") {
                Some(ch @ ("Application" | "System" | "Security"))
                    if source.label == format!("{ch} log") =>
                {
                    Ok(())
                }
                // Malformed channel id / spoofed label refuses;
                // never System fallback.
                _ => Err(bad("unknown Windows event channel in id or label spoof")),
            }
        }
        SourceKind::LogFile => {
            // Placeholder from truncated discovery: unavailable only.
            if source.id == "file:discovery-truncated" {
                if !source.available
                    && source.label == "Log file discovery"
                    && source.detail == "discovery truncated"
                {
                    Ok(())
                } else {
                    Err(bad("discovery placeholder must be unavailable"))
                }
            } else {
                file_path("file:")?;
                let path = &source.id["file:".len()..];
                let p = Path::new(path);
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if source.label == clean_source_name(&name) {
                    Ok(())
                } else {
                    Err(bad("file label does not match file name"))
                }
            }
        }
        SourceKind::CrabbyLog => {
            if source.id == "crabby:none" {
                if source.available || source.label != "Crabby logs" {
                    Err(bad(
                        "crabby:none placeholder cannot be available or relabelled",
                    ))
                } else {
                    Ok(())
                }
            } else {
                file_path("crabby:")?;
                let path = &source.id["crabby:".len()..];
                let p = Path::new(path);
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let lower = name.to_ascii_lowercase();
                // Log extension and exact cleaned full-name
                // label (a one-letter prefix labelled a
                // credential file as a Crabby log before).
                // Root confinement applies at validation too,
                // not only at load: otherwise list_sources
                // displays an arbitrary `/etc/x.log` as a
                // Crabby app log. Load re-checks the canonical
                // target against symlink retargeting.
                if (lower.ends_with(".log") || lower.ends_with(".txt"))
                    && is_crabby_log_path(p)
                    && source.label == format!("Crabby \u{b7} {}", clean_source_name(&name))
                {
                    Ok(())
                } else {
                    Err(bad("crabby label/extension/root mismatch"))
                }
            }
        }
        _ => Err(bad("id does not match source kind")),
    }
}

/// Refuse a source list containing duplicate ids: selection by id
/// would otherwise be ambiguous (first match wins silently).
pub fn validate_source_ids(sources: &[Source]) -> Result<(), String> {
    if sources.len() > 512 {
        return Err(format!(
            "too many log sources ({}); refusing unbounded source list",
            sources.len()
        ));
    }
    let mut seen: std::collections::HashSet<&str> =
        std::collections::HashSet::with_capacity(sources.len());
    for s in sources {
        if !seen.insert(s.id.as_str()) {
            return Err(format!(
                "duplicate log source id (id_len={}); refusing ambiguous selection",
                s.id.len()
            ));
        }
    }
    Ok(())
}

pub fn load_source(source: &Source, limit: usize) -> Result<Vec<Event>, String> {
    validate_source(source)?;
    if !source.available {
        return Err(if source.note.is_empty() {
            format!(
                "{} is not available on this system",
                sanitize_terminal_text(&correlation::redact_capped(&source.label, 128), 128)
            )
        } else {
            sanitize_terminal_text(&correlation::redact_capped(&source.note, 512), 512)
        });
    }
    if limit == 0 || limit > 20_000 {
        return Err(format!("invalid load limit {limit} (1..=20000)"));
    }
    match source.kind {
        SourceKind::Journal => load_journal(limit),
        SourceKind::Dmesg => load_dmesg(limit),
        SourceKind::LogFile => {
            let path = source.id.strip_prefix("file:").unwrap_or_default();
            load_log_file(Path::new(path), &source.id, limit)
        }
        SourceKind::Sample => {
            let mut events = sample_events();
            if events.len() > limit {
                events.drain(..events.len() - limit);
            }
            Ok(events)
        }
        SourceKind::CrabbyLog => {
            let path = source.id.strip_prefix("crabby:").unwrap_or_default();
            // Discovery legitimately lists symlinks, but the
            // canonical target must stay directly inside a
            // Crabby log root: a retargeted link to a credential
            // file or pseudo-filesystem is refused, and the
            // canonical path is opened no-follow.
            let canon = std::fs::canonicalize(path)
                .map_err(|e| format!("cannot open {}: {e}", sanitize_terminal_text(path, 512)))?;
            let name = canon
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if is_pseudo_fs_path(&canon)
                || !is_crabby_log_path(&canon)
                || !(name.ends_with(".log") || name.ends_with(".txt"))
            {
                return Err(
                    "refusing Crabby log whose canonical target leaves the log roots".into(),
                );
            }
            load_log_file_inner(&canon, &source.id, limit, false)
        }
        SourceKind::WindowsEventLog => {
            #[cfg(windows)]
            {
                let channel = source.id.strip_prefix("win:").unwrap_or_default();
                winmac::load_windows_channel(channel, limit)
            }
            #[cfg(not(windows))]
            {
                Err("Windows Event Log is only readable on Windows".into())
            }
        }
        SourceKind::MacUnifiedLog => {
            #[cfg(target_os = "macos")]
            {
                winmac::load_mac_unified(limit)
            }
            #[cfg(not(target_os = "macos"))]
            {
                Err("macOS unified log is only readable on macOS".into())
            }
        }
    }
}

fn run_capture(program: &str, args: &[&str]) -> Result<String, String> {
    // Bounded: drained stdout+stderr, byte cap, deadline kill,
    // pinned PATH / cleared env (journalctl/dmesg need neither).
    const CAPTURE_CAP: usize = 8 * 1024 * 1024;
    match run_bounded_cmd(
        program,
        args,
        std::time::Duration::from_secs(15),
        CAPTURE_CAP,
    ) {
        Ok(o) if o.timed_out => Err(format!("{program} timed out after 15s")),
        // Truncated output is a partial log: surface it as an
        // error rather than silently presenting it as complete.
        // (The flag covers stdout or stderr hitting the cap;
        // either way the capture cannot be trusted as whole.)
        Ok(o) if o.truncated => Err(format!(
            "{program} output exceeded the {} MiB capture cap and was truncated; \
             refusing partial output",
            CAPTURE_CAP / (1024 * 1024)
        )),
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => {
            // Tool stderr is untrusted at every sink (terminal,
            // GUI status, audit): cap + strip control/bidi.
            let err = sanitize_terminal_text(String::from_utf8_lossy(&o.stderr).trim(), 512);
            Err(if err.is_empty() {
                format!("{program} exited with {}", o.status)
            } else if err.starts_with(program) {
                err
            } else {
                format!("{program}: {err}")
            })
        }
        Err(e) => Err(format!("could not run {program}: {e}")),
    }
}

fn load_journal(limit: usize) -> Result<Vec<Event>, String> {
    let n = limit.to_string();
    let text = run_capture(
        "journalctl",
        &["-o", "json", "-n", &n, "--no-pager", "--quiet"],
    )?;
    Ok(parse_journal_json_capped(&text, "journal", limit))
}

fn is_unknown_option_error(err: &str) -> bool {
    let e = err.to_ascii_lowercase();
    e.contains("unrecognized option")
        || e.contains("unknown option")
        || e.contains("invalid option")
        || e.contains("unrecognized argument")
        || e.contains("unexpected argument")
}

fn load_dmesg(limit: usize) -> Result<Vec<Event>, String> {
    // --color=never is supported by util-linux dmesg; only an
    // unknown-option rejection justifies plain-output fallback.
    // Permission/timeout/truncation errors surface as themselves.
    let text = match run_capture("dmesg", &["--color=never"]) {
        Ok(t) => t,
        Err(e) if is_unknown_option_error(&e) => run_capture("dmesg", &[])?,
        Err(e) => return Err(e),
    };
    Ok(parse_dmesg_capped(&text, "dmesg", limit))
}

/// Read the tail of a log file (last ~2 MiB) and parse its lines.
pub fn load_log_file(path: &Path, source_id: &str, limit: usize) -> Result<Vec<Event>, String> {
    load_log_file_inner(path, source_id, limit, false)
}

fn load_log_file_inner(
    path: &Path,
    source_id: &str,
    limit: usize,
    allow_symlink: bool,
) -> Result<Vec<Event>, String> {
    if limit == 0 || limit > 20_000 {
        return Err(format!("invalid load limit {limit} (1..=20000)"));
    }
    if !valid_source_id(source_id) {
        return Err(format!(
            "invalid log source id (id_len={})",
            source_id.len()
        ));
    }
    if is_pseudo_fs_path(path) {
        return Err("refusing log file under a kernel pseudo-filesystem".into());
    }
    use std::io::{Read, Seek, SeekFrom};
    let meta_before = std::fs::metadata(path).map_err(|e| {
        format!(
            "cannot open {}: {e}",
            sanitize_terminal_text(&path.display().to_string(), 512)
        )
    })?;
    if !meta_before.is_file() {
        return Err(format!(
            "{} is not a regular file",
            sanitize_terminal_text(&path.display().to_string(), 512)
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        // O_NOFOLLOW unless this is a Crabby-discovered symlink:
        // a discovered regular log swapped for a symlink must
        // not redirect the load to another file.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nofollow = 0o400000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nofollow = 0x0100;
        opts.custom_flags(if allow_symlink {
            nonblock
        } else {
            nonblock | nofollow
        });
    }
    let _ = allow_symlink;
    let mut f = opts.open(path).map_err(|e| {
        format!(
            "cannot open {}: {e}",
            sanitize_terminal_text(&path.display().to_string(), 512)
        )
    })?;
    let meta = f.metadata().map_err(|e| {
        format!(
            "cannot stat {}: {e}",
            sanitize_terminal_text(&path.display().to_string(), 512)
        )
    })?;
    if !meta.is_file() {
        return Err(format!(
            "{} is not a regular file",
            sanitize_terminal_text(&path.display().to_string(), 512)
        ));
    }
    // Identity check: the file opened must be the file statted.
    // O_NOFOLLOW stops a final-component symlink swap, but a
    // rename-replacement with another regular file between the
    // stat and the open would otherwise load the wrong target
    // under the requested source's name.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta_before.dev() != meta.dev() || meta_before.ino() != meta.ino() {
            return Err(
                "log file changed identity while opening; refusing wrong-target load".into(),
            );
        }
    }
    let len = meta.len();
    const TAIL: u64 = 2 * 1024 * 1024;
    if len > TAIL {
        // Seek failure propagates: reading from offset 0 would
        // silently present the head of the file as its tail.
        f.seek(SeekFrom::Start(len - TAIL)).map_err(|e| {
            format!(
                "cannot seek {}: {e}",
                sanitize_terminal_text(&path.display().to_string(), 512)
            )
        })?;
    }
    let mut buf = Vec::new();
    f.take(TAIL).read_to_end(&mut buf).map_err(|e| {
        format!(
            "cannot read {}: {e}",
            sanitize_terminal_text(&path.display().to_string(), 512)
        )
    })?;
    let text = String::from_utf8_lossy(&buf);
    // If we seeked into the middle, drop the partial first line.
    let text: &str = if len > TAIL {
        // No newline in the tail: the whole tail is one partial
        // line, not a complete event.
        text.split_once('\n').map(|(_, rest)| rest).unwrap_or("")
    } else {
        &text
    };
    Ok(parse_log_text_capped(text, source_id, limit))
}

// ---------- time formatting (no date crate) ----------

/// Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Clamp to year 0000..=9999 so hostile epochs cannot overflow.
    foundation::time::civil_from_days(z.clamp(-719_528, 2_932_896))
}

/// "2026-12-15 21:33:33 UTC" from epoch seconds.
pub fn format_epoch_utc(secs: i64) -> String {
    // Clamp the instant itself (0000-01-01..=9999-12-31
    // 23:59:59 UTC), not just the date: clamping only the day
    // count paired a boundary date with the hostile input's
    // time-of-day, a timestamp that never existed.
    let secs = secs.clamp(-62_167_219_200, 253_402_300_799);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn month_number(name: &str) -> Option<i64> {
    Some(match name {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    })
}

fn hms_to_secs(hms: &str) -> Option<i64> {
    // Exactly HH:MM:SS, zero-padded digits, real ranges. Junk
    // seconds must not silently become :00.
    let f: Vec<&str> = hms.split(':').collect();
    if f.len() != 3
        || f.iter()
            .any(|x| x.len() != 2 || !x.bytes().all(|c| c.is_ascii_digit()))
    {
        return None;
    }
    let h: i64 = f[0].parse().ok()?;
    let m: i64 = f[1].parse().ok()?;
    let s: i64 = f[2].parse().ok()?;
    if h > 23 || m > 59 || s > 59 {
        return None;
    }
    Some(h * 3600 + m * 60 + s)
}

/// Canonical pid spelling as the exporter writes it: digits, no
/// sign, no leading zeros (except "0" itself).
pub(crate) fn canonical_pid(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

// ---------- parsers ----------

/// Minimal JSON field extraction for journald's flat objects.
/// Handles string escapes (including \uXXXX surrogate pairs),
/// numbers, and byte-array values (journald encodes non-UTF-8
/// MESSAGE fields as arrays of byte values).
#[allow(dead_code)]
fn json_field<'a>(line: &'a str, key: &str) -> Option<JsonValue<'a>> {
    json_fields(line, &[key])?.into_iter().next().flatten()
}

/// Single-pass multi-field extraction: each line is scanned
/// once however many fields the caller needs (mac ndjson
/// previously rescanned per field, quadratic in keys x fields).
fn json_fields<'a>(line: &'a str, keys: &[&str]) -> Option<Vec<Option<JsonValue<'a>>>> {
    // Caps before the O(keys^2) duplicate scan: one huge line
    // with 500k tiny keys burned CPU/memory ~10x per record.
    if line.len() > 1024 * 1024 {
        return None;
    }
    // Structural top-level scan: only real object keys count. A
    // `"key":` spelled inside a string value or a nested object
    // mints nothing, and a duplicate top-level key poisons the
    // field (neither occurrence is trusted).
    fn skip_ws(s: &str) -> &str {
        s.trim_start_matches([' ', '\t', '\n', '\r'])
    }
    fn scan_string(s: &str) -> Option<usize> {
        // s starts after the opening quote; returns bytes consumed
        // including the closing quote, None if unterminated.
        let mut chars = s.char_indices();
        while let Some((i, c)) = chars.next() {
            match c {
                '"' => return Some(i + 1),
                '\\' => {
                    chars.next()?;
                }
                c if c.is_control() => return None,
                _ => {}
            }
        }
        None
    }
    fn scan_value(s: &str) -> Option<usize> {
        match s.chars().next()? {
            '"' => scan_string(&s[1..]).map(|n| n + 1),
            '{' | '[' => {
                // Bracket types must match: `[}]`/`{]` is malformed
                // JSON, not a nested value to skip over.
                let mut stack: Vec<char> = Vec::new();
                let mut rest = s;
                loop {
                    let c = rest.chars().next()?;
                    match c {
                        '"' => {
                            let n = scan_string(&rest[1..])?;
                            rest = &rest[1 + n..];
                            continue;
                        }
                        '{' => stack.push('}'),
                        '[' => stack.push(']'),
                        '}' | ']' => {
                            if stack.pop() != Some(c) {
                                return None;
                            }
                            if stack.is_empty() {
                                return Some(s.len() - rest.len() + c.len_utf8());
                            }
                        }
                        _ => {}
                    }
                    if stack.len() > 128 {
                        return None;
                    }
                    rest = &rest[c.len_utf8()..];
                }
            }
            _ => {
                let end = s
                    .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
                    .unwrap_or(s.len());
                (end > 0).then_some(end)
            }
        }
    }

    let mut rest = skip_ws(line).strip_prefix('{')?;
    let mut found: Vec<Option<JsonValue<'a>>> = keys.iter().map(|_| None).collect();
    let mut seen_keys: Vec<String> = Vec::new();
    let mut after_comma = false;
    loop {
        rest = skip_ws(rest);
        if !after_comma {
            if let Some(tail) = rest.strip_prefix('}') {
                // Nothing but whitespace may follow the object.
                return skip_ws(tail).is_empty().then_some(found);
            }
        }
        let key_body = rest.strip_prefix('"')?;
        let key_len = scan_string(key_body)?;
        if !valid_json_string_body(&key_body[..key_len - 1]) {
            return None;
        }
        let (decoded_key, _) = parse_json_string(&key_body[..key_len - 1]);
        // Duplicate keys anywhere poison the record, not just a
        // duplicate of the field being read.
        if seen_keys.len() >= 256 || decoded_key.len() > 256 {
            return None;
        }
        if seen_keys.contains(&decoded_key) {
            return None;
        }
        seen_keys.push(decoded_key.clone());
        rest = skip_ws(&key_body[key_len..]);
        rest = skip_ws(rest.strip_prefix(':')?);
        let value_len = scan_value(rest)?;
        // Malformed sibling values reject the whole record: a
        // clean MESSAGE beside `"X":truely` / `[999]` / nested
        // object is not journald output and must not mint trust.
        if !valid_journal_value(&rest[..value_len]) {
            return None;
        }
        if let Some(slot) = keys.iter().position(|k| *k == decoded_key) {
            if found[slot].is_some() {
                return None;
            }
            found[slot] = Some(parse_json_value(&rest[..value_len]));
        }
        after_comma = false;
        rest = skip_ws(&rest[value_len..]);
        if let Some(tail) = rest.strip_prefix(',') {
            rest = tail;
            after_comma = true;
            continue;
        }
        if rest.starts_with('}') {
            continue;
        }
        return None;
    }
}

enum JsonValue<'a> {
    Str(String),
    /// Byte-array value decoded lossily (journald MESSAGE form).
    Bytes(String),
    Raw(&'a str),
}

fn parse_json_value(s: &str) -> JsonValue<'_> {
    if let Some(rest) = s.strip_prefix('"') {
        JsonValue::Str(parse_json_string(rest).0)
    } else if s.starts_with('[') {
        // Byte array -> lossy string. Every entry must be a
        // canonical byte; invalid entries are not silently
        // dropped into a clean-looking message.
        let end = s.find(']').unwrap_or(s.len());
        let inner = s[1..end].trim();
        let mut bytes: Vec<u8> = Vec::new();
        let mut valid = true;
        if !inner.is_empty() {
            for v in inner.split(',') {
                let v = v.trim();
                match v.parse::<u8>() {
                    Ok(b)
                        if !v.is_empty()
                            && v.bytes().all(|c| c.is_ascii_digit())
                            && !(v.len() > 1 && v.starts_with('0')) =>
                    {
                        bytes.push(b)
                    }
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
        }
        if valid {
            JsonValue::Bytes(String::from_utf8_lossy(&bytes).into_owned())
        } else {
            JsonValue::Bytes("\u{fffd}".into())
        }
    } else {
        let end = s
            .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
            .unwrap_or(s.len());
        JsonValue::Raw(&s[..end])
    }
}

/// Parse the body of a JSON string (after the opening quote).
/// Returns the decoded string and bytes consumed including the
/// closing quote.
fn parse_json_string(s: &str) -> (String, usize) {
    let mut out = String::new();
    let mut chars = s.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return (out, i + 1),
            '\\' => match chars.next() {
                Some((_, '"')) => out.push('"'),
                Some((_, '\\')) => out.push('\\'),
                Some((_, '/')) => out.push('/'),
                Some((_, 'n')) => out.push('\n'),
                Some((_, 't')) => out.push('\t'),
                Some((_, 'r')) => out.push('\r'),
                Some((_, 'b')) => out.push('\u{0008}'),
                Some((_, 'f')) => out.push('\u{000c}'),
                Some((_, 'u')) => {
                    let hex: String = chars.by_ref().take(4).map(|(_, c)| c).collect();
                    let cp = if hex.len() == 4 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        u32::from_str_radix(&hex, 16).unwrap_or(0xfffd)
                    } else {
                        0xfffd
                    };
                    if (0xd800..0xdc00).contains(&cp) {
                        // Consume a following \uXXXX only when it is a
                        // real low surrogate; a lone high surrogate
                        // must not eat the text after it.
                        let mut look = chars.clone();
                        let rest: String = look.by_ref().take(6).map(|(_, c)| c).collect();
                        let low = rest
                            .strip_prefix("\\u")
                            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                            .and_then(|h| u32::from_str_radix(h, 16).ok())
                            .filter(|l| (0xdc00..0xe000).contains(l));
                        match low {
                            Some(low) => {
                                chars = look;
                                let cp = 0x1_0000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                                out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                            }
                            None => out.push('\u{fffd}'),
                        }
                    } else {
                        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                    }
                }
                // Invalid escape: replacement char, never identity
                // laundering of the escaped character.
                Some((_, _)) => out.push('\u{fffd}'),
                None => break,
            },
            other => out.push(other),
        }
    }
    (out, s.len())
}

/// Canonical decimal for journal numeric fields: digits only (a
/// leading `-` for signed), no `+`, no leading zeros, no `-0`.
/// journald writes exactly this form.
fn canonical_num(s: &str, signed: bool) -> bool {
    let digits = if signed {
        s.strip_prefix('-').unwrap_or(s)
    } else {
        s
    };
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !(digits.len() > 1 && digits.starts_with('0'))
        && s != "-0"
}

/// Exact JSON raw literal: `true`/`false` or a canonical JSON
/// number. `truely`/`01`/`+1`/`NaN` mint no field identity.
fn valid_json_raw(r: &str) -> bool {
    if matches!(r, "true" | "false" | "null") {
        return true;
    }
    let (mantissa, exp) = match r.split_once(['e', 'E']) {
        Some((m, e)) => (m, Some(e)),
        None => (r, None),
    };
    if let Some(e) = exp {
        let e = e.strip_prefix(['+', '-']).unwrap_or(e);
        if e.is_empty() || !e.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    let (int, frac) = match mantissa.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (mantissa, None),
    };
    if let Some(f) = frac {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    let int = int.strip_prefix('-').unwrap_or(int);
    !int.is_empty()
        && int.bytes().all(|b| b.is_ascii_digit())
        && !(int.len() > 1 && int.starts_with('0'))
}

/// Strict JSON string-body escapes: only \" \\ \/ \b \f \n \r
/// \t and \uXXXX. `\q` / `\uZZZZ` are malformed, not identity.
fn valid_json_string_body(body: &str) -> bool {
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c.is_control() {
            return false;
        }
        if c == '\\' {
            match chars.next() {
                Some('"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't') => {}
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if hex.len() != 4 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    true
}

/// A journald field value: string, canonical raw literal, or a
/// byte array of canonical bytes. Nested objects / arrays of
/// non-bytes / malformed literals are not journald output.
fn valid_journal_value(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix('"') {
        return rest.strip_suffix('"').is_some_and(valid_json_string_body);
    }
    if s.starts_with('[') {
        let Some(inner) = s.strip_prefix('[').and_then(|v| v.strip_suffix(']')) else {
            return false;
        };
        let inner = inner.trim();
        return inner.is_empty()
            || inner.split(',').all(|v| {
                let v = v.trim();
                !v.is_empty()
                    && v.bytes().all(|c| c.is_ascii_digit())
                    && !(v.len() > 1 && v.starts_with('0'))
                    && v.parse::<u16>().is_ok_and(|n| n <= 255)
            });
    }
    if s.starts_with('{') {
        return false;
    }
    valid_json_raw(s)
}

fn sanitize_json_field(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\t' | '\n' | '\r') || is_format_spoof_char(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect()
}

/// Textual field: a real JSON string only. A numeric/boolean/
/// byte-array MESSAGE or provider is malformed journal output,
/// never coerced into log identity.
#[allow(dead_code)]
pub(crate) fn json_text_field(line: &str, key: &str) -> Option<String> {
    match json_field(line, key) {
        Some(JsonValue::Str(s)) if !s.is_empty() => Some(sanitize_json_field(&s)),
        _ => None,
    }
}

/// Numeric field as text: canonical string or raw number only
/// (byte arrays / booleans mint no numeric identity).
#[allow(dead_code)]
pub(crate) fn json_numeric_field(line: &str, key: &str) -> Option<String> {
    match json_field(line, key) {
        Some(JsonValue::Str(s)) if !s.is_empty() => Some(s),
        Some(JsonValue::Raw(r)) if valid_json_raw(r) => Some(r.to_string()),
        _ => None,
    }
}

/// Text/numeric fields in one pass, in `keys` order. String
/// values are sanitized; raw numbers keep canonical spelling.
pub(crate) fn json_fields_text(line: &str, keys: &[&str]) -> Option<Vec<Option<(String, bool)>>> {
    let values = json_fields(line, keys)?;
    Some(
        values
            .into_iter()
            .map(|v| match v {
                Some(JsonValue::Str(s)) if !s.is_empty() => Some((sanitize_json_field(&s), true)),
                Some(JsonValue::Raw(r)) if valid_json_raw(r) => Some((r.to_string(), false)),
                _ => None,
            })
            .collect(),
    )
}

/// Per-event field caps (chars). A hostile log line must not mint
/// a multi-MiB message/raw that every redraw/export re-copies.
pub const MAX_EVENT_MESSAGE_CHARS: usize = 65_536;
pub const MAX_EVENT_RAW_CHARS: usize = 65_536;

/// Bidi/format/noncharacter spoofing set shared by every sink
/// sanitizer (log text, terminal, JSON, CSV, audit).
pub(crate) fn is_format_spoof_char(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{110bd}' | '\u{110cd}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
            | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}'
            | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

/// Cap + strip control (C0/C1/DEL) and bidi/format chars for a
/// terminal/GUI/status sink, yielding a single safe line.
pub fn sanitize_terminal_text(text: &str, max_chars: usize) -> String {
    // Bounded scan as well as bounded output: a multi-MiB run
    // of control chars must not be walked in full hunting for
    // `max_chars` survivors. Past the scan bound the result is
    // simply shorter (a truncation, never a spoof).
    let scan = max_chars.saturating_mul(8).saturating_add(64);
    text.chars()
        .take(scan)
        .filter(|c| !c.is_control() && !is_format_spoof_char(*c))
        .take(max_chars)
        .collect()
}

/// Neutralise terminal/log injection in untrusted log text:
/// control chars (ESC/CR/LF included; tab kept) and bidi/format
/// spoofing chars become U+FFFD, length capped. Applied at every
/// parse boundary so no sink (stdout, export, GUI, a11y) can be
/// driven by log content. Journal fields already got this via
/// `json_text_field`; plain syslog/dmesg did not.
pub(crate) fn cap_message(text: &str) -> String {
    cap_log_field(text, MAX_EVENT_MESSAGE_CHARS)
}

/// Raw-line counterpart of `cap_message`: the detail pane must
/// not present a silently clipped line as the original.
pub(crate) fn cap_raw(text: &str) -> String {
    cap_log_field(text, MAX_EVENT_RAW_CHARS)
}

fn cap_log_field(text: &str, max_chars: usize) -> String {
    // Bounded count: `chars().count()` walked a hostile
    // multi-MiB line in full before the cap even applied.
    if text.chars().take(max_chars + 1).count() > max_chars {
        let mut out = sanitize_log_text(text, max_chars - 16);
        out.push_str(" \u{2026}[truncated]");
        out
    } else {
        sanitize_log_text(text, max_chars)
    }
}
pub(crate) fn sanitize_log_text(text: &str, max_chars: usize) -> String {
    text.chars()
        .map(|c| {
            if matches!(c, '\t' | '\n') {
                c
            } else if c.is_control() || is_format_spoof_char(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .take(max_chars)
        .collect()
}

/// Parse `journalctl -o json` output (one JSON object per line).
pub fn parse_journal_json(text: &str, source_id: &str) -> Vec<Event> {
    parse_journal_json_capped(text, source_id, 200_000)
}

/// Capped form retaining only the last `limit` events: tiny-line
/// amplification minted ~1M Events before a post-parse drain.
fn parse_journal_json_capped(text: &str, source_id: &str, limit: usize) -> Vec<Event> {
    if !valid_source_id(source_id) {
        return Vec::new();
    }
    // Epoch clamp shared by display time and sort_key so the two
    // can never disagree (9999-12-31 23:59:59 UTC).
    const MAX_EPOCH_SECS: i64 = 253_402_300_799;
    let mut out: Vec<Event> = Vec::new();
    let mut seq: u64 = 0;
    // Parse newest-first and stop at the retention limit: a
    // capture of tiny lines must not cost work for records
    // that will be discarded. split, not lines(): lines()
    // would strip a CR and repair CRLF into canonical ndjson.
    for line in text.rsplit('\n') {
        if out.len() >= limit {
            break;
        }
        // Canonical ndjson like mac: one exact JSON object per
        // line; padded/CRLF lines mint no event.
        if line.is_empty() || !line.starts_with('{') || !line.ends_with('}') {
            continue;
        }
        // One structural scan for every field: the previous
        // per-field rescans re-walked (and re-cloned the key
        // set of) each record up to nine times.
        let Some(fields) = json_fields(
            line,
            &[
                "MESSAGE",
                "PRIORITY",
                "__REALTIME_TIMESTAMP",
                "_SYSTEMD_UNIT",
                "SYSLOG_IDENTIFIER",
                "_COMM",
                "_PID",
                "SYSLOG_PID",
            ],
        ) else {
            continue;
        };
        let mut fields = fields.into_iter();
        let message_v = fields.next().flatten();
        let priority_v = fields.next().flatten();
        let timestamp_v = fields.next().flatten();
        let unit_v = fields.next().flatten();
        let ident_v = fields.next().flatten();
        let comm_v = fields.next().flatten();
        let pid_v = fields.next().flatten();
        let syslog_pid_v = fields.next().flatten();
        // An object with no textual MESSAGE mints no event: `{}`
        // or a priority-only / numeric-MESSAGE record is not a
        // log line and must not inflate counts (even as Critical).
        let message = match message_v {
            Some(JsonValue::Str(s) | JsonValue::Bytes(s)) if !s.trim().is_empty() => s,
            _ => continue,
        };
        // Numeric identity: canonical string or raw number only.
        // `Some(None)` = present but not numeric-shaped.
        let numeric = |v: Option<JsonValue<'_>>| -> Option<Option<String>> {
            match v {
                None => None,
                Some(JsonValue::Str(s)) if !s.is_empty() => Some(Some(s)),
                Some(JsonValue::Raw(r)) if valid_json_raw(r) => Some(Some(r.to_string())),
                Some(_) => Some(None),
            }
        };
        let mut markers = String::new();
        // Priority present but non-canonical or out of 0..=7 is
        // marked in the message and read as Info, never silently
        // folded into a real severity (99 must not become Debug,
        // "+3" must not become Error).
        let priority: u8 = match numeric(priority_v) {
            None => 6,
            Some(None) => {
                markers.push_str("[invalid PRIORITY] ");
                6
            }
            Some(Some(v)) => match v
                .parse::<u8>()
                .ok()
                .filter(|_| canonical_num(&v, false) && v.len() == 1)
            {
                Some(p) if p <= 7 => p,
                _ => {
                    markers.push_str("[invalid PRIORITY] ");
                    6
                }
            },
        };
        let micros: i64 = match numeric(timestamp_v) {
            None => 0,
            Some(None) => {
                markers.push_str("[invalid timestamp] ");
                0
            }
            Some(Some(v)) => match v.parse::<i64>().ok().filter(|_| canonical_num(&v, true)) {
                // 0 is not a journal realtime stamp; it must not
                // silently pose as "unknown" without a marker.
                Some(m) if m > 0 => m,
                _ => {
                    markers.push_str("[invalid timestamp] ");
                    0
                }
            },
        };
        if micros / 1_000_000 > MAX_EPOCH_SECS {
            markers.push_str("[timestamp clamped] ");
        }
        // Provider: first usable text field wins, but a present
        // yet unusable field (wrong type, blank, multi-line
        // spoof cleaned to nothing) is marked rather than
        // silently falling through to a different identity.
        let mut provider: Option<String> = None;
        let mut provider_invalid = false;
        for v in [unit_v, ident_v, comm_v] {
            match v {
                None => {}
                Some(JsonValue::Str(s)) => {
                    let cleaned = clean_single_line(&s, 256);
                    let cleaned = cleaned.trim();
                    if cleaned.is_empty() {
                        provider_invalid = true;
                    } else if provider.is_none() {
                        provider = Some(cleaned.to_string());
                    }
                }
                Some(_) => provider_invalid = true,
            }
        }
        if provider_invalid {
            markers.push_str("[invalid provider] ");
        }
        let provider = provider.unwrap_or_else(|| "system".into());
        // Pid: same present-but-invalid marking; a valid
        // SYSLOG_PID may still supply the pid when _PID is
        // malformed, but never silently.
        let mut pid: Option<u32> = None;
        let mut pid_invalid = false;
        for v in [pid_v, syslog_pid_v] {
            match numeric(v) {
                None => {}
                Some(None) => pid_invalid = true,
                Some(Some(s)) => match canonical_pid(&s) {
                    Some(p) => {
                        if pid.is_none() {
                            pid = Some(p);
                        }
                    }
                    None => pid_invalid = true,
                },
            }
        }
        if pid_invalid {
            markers.push_str("[invalid pid] ");
        }
        let id = seq;
        seq += 1;
        let epoch_secs = (micros / 1_000_000).clamp(0, MAX_EPOCH_SECS);
        // Sanitize only the retained prefix of a huge MESSAGE:
        // decoding already happened in the JSON scan, but the
        // sanitize/format copies must not re-amplify it.
        let message_prefix: String = message.chars().take(MAX_EVENT_MESSAGE_CHARS + 1).collect();
        let message = sanitize_json_field(&message_prefix);
        out.push(Event {
            id,
            time: if micros > 0 {
                format_epoch_utc(epoch_secs)
            } else {
                String::new()
            },
            sort_key: if micros > 0 { epoch_secs } else { id as i64 },
            level: Level::from_syslog_priority(priority),
            source: source_id.into(),
            provider,
            pid,
            message: cap_message(&format!("{markers}{message}")),
            raw: cap_raw(line),
        });
    }
    out.reverse();
    // Ids are load-order within the retained window.
    for (i, e) in out.iter_mut().enumerate() {
        e.id = i as u64;
        if e.time.is_empty() {
            e.sort_key = i as i64;
        }
    }
    out
}

/// Parse one syslog-ish line. Recognises:
/// - classic: `Dec 15 21:33:33 host unit[123]: message`
/// - ISO:     `2026-12-15T21:33:33.123+00:00 host unit: message`
/// - anything else: kept whole as an Info/inferred event, never dropped.
pub fn parse_syslog_line(line: &str, source_id: &str, id: u64) -> Event {
    // An invalid id stamps as empty (visible mismatch), never
    // as an unbounded/control-bearing clone.
    let source_id = if valid_source_id(source_id) {
        source_id
    } else {
        ""
    };
    let raw = cap_raw(line);
    let fallback = |message: &str| Event {
        id,
        time: String::new(),
        sort_key: id as i64,
        level: infer_level(message),
        source: source_id.into(),
        provider: String::new(),
        pid: None,
        message: cap_message(message.trim()),
        raw: raw.clone(),
    };

    // ISO timestamp prefix. Every fixed position must hold the
    // expected ASCII digit/separator and slicing goes through
    // `get`, so a multi-byte char straddling byte 19 (e.g.
    // "2026-12-15T1234567é …") falls back instead of panicking
    // on a non-char-boundary slice.
    let bytes = line.as_bytes();
    let digit = |i: usize| bytes.get(i).is_some_and(|b| b.is_ascii_digit());
    let iso_shape = line.len() > 19
        && [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18]
            .iter()
            .all(|&i| digit(i))
        && bytes.get(4) == Some(&b'-')
        && bytes.get(7) == Some(&b'-')
        && (bytes.get(10) == Some(&b'T') || bytes.get(10) == Some(&b' '))
        && bytes.get(13) == Some(&b':')
        && bytes.get(16) == Some(&b':');
    if iso_shape {
        if let (Some(date), Some(time), Some(after_time)) =
            (line.get(..10), line.get(11..19), line.get(19..))
        {
            // Structural timestamp tail: ["." digits] [offset],
            // then whitespace. The offset is applied to an epoch
            // sort_key (not a ymd*86400 pseudo-key), and a
            // malformed fraction/offset falls back whole rather
            // than being trimmed away into a different instant.
            let mut tail = after_time;
            let mut frac = "";
            if let Some(rest) = tail.strip_prefix('.') {
                let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
                if (1..=9).contains(&digits) {
                    frac = &tail[..1 + digits];
                    tail = &rest[digits..];
                }
            }
            let mut offset = "Z";
            let mut offset_present = false;
            let mut tail_ok = true;
            if let Some(rest) = tail.strip_prefix('Z') {
                offset_present = true;
                tail = rest;
            } else if tail.starts_with(['+', '-']) {
                offset_present = true;
                // +HH:MM (6) or +HHMM (5); validity (range) is
                // checked by parse_iso8601_epoch below.
                let take = if tail.as_bytes().get(3) == Some(&b':') {
                    6
                } else {
                    5
                };
                match tail.get(..take) {
                    Some(off) => {
                        offset = off;
                        tail = &tail[take..];
                    }
                    None => tail_ok = false,
                }
            }
            let epoch = if tail_ok && (tail.starts_with([' ', '\t'])) {
                crate::winmac::parse_iso8601_epoch(&format!("{date}T{time}{frac}{offset}"))
            } else {
                None
            };
            if let Some(epoch) = epoch {
                let rest = tail.trim_start_matches([' ', '\t']);
                if !rest.is_empty() {
                    // Structural tokens: "host unit[pid]: msg", or
                    // hostless "unit[pid]: msg". A colon later in
                    // the message mints no provider.
                    let after_host = rest
                        .split_once([' ', '\t'])
                        .map(|(_, r)| r.trim_start_matches([' ', '\t']))
                        .unwrap_or("");
                    let (provider, pid, message) = match split_provider(after_host) {
                        (p, pid, m) if !p.is_empty() => (p, pid, m),
                        _ => match split_provider(rest) {
                            (p, pid, m) if !p.is_empty() => (p, pid, m),
                            _ => (String::new(), None, std::borrow::Cow::Borrowed(rest)),
                        },
                    };
                    return Event {
                        id,
                        time: format!("{date} {time}"),
                        // A naive timestamp (no Z/offset) is a
                        // wall clock in an unknown zone: keep
                        // the display/provider parse (the date
                        // was still validated above) but mint
                        // no epoch sort_key. Treating it as UTC
                        // silently shifted the instant by the
                        // local offset in sorting/time filters.
                        sort_key: if offset_present { epoch } else { id as i64 },
                        level: infer_level(&message),
                        source: source_id.into(),
                        provider: clean_single_line(&provider, 256),
                        pid,
                        message: cap_message(&message),
                        raw,
                    };
                }
            }
        }
    }

    // Classic BSD syslog: "Dec 15 21:33:33 host unit[pid]: msg"
    // (day may be space-padded: "Dec  5 ...").
    let mut parts = line.splitn(4, ' ');
    if let (Some(mon), Some(day), Some(hms)) = (parts.next(), parts.next(), parts.next()) {
        // Re-split properly to absorb the padded-day double space.
        let fields: Vec<&str> = line.split_whitespace().take(5).collect();
        if fields.len() >= 5 {
            let day_ok = fields[1].parse::<i64>().ok().filter(|d| {
                let dim = match month_number(fields[0]) {
                    Some(1 | 3 | 5 | 7 | 8 | 10 | 12) => 31,
                    Some(4 | 6 | 9 | 11) => 30,
                    Some(2) => 29,
                    _ => 0,
                };
                *d >= 1
                    && *d <= dim
                    && fields[1].bytes().all(|c| c.is_ascii_digit())
                    && fields[1].len() <= 2
            });
            if let (Some(month), Some(day_n), Some(secs)) =
                (month_number(fields[0]), day_ok, hms_to_secs(fields[2]))
            {
                // fields[3] is the hostname; the rest is unit + message.
                // Scan past the first four whitespace-separated fields
                // (absorbs the space-padded day: "Dec  5 ...").
                let mut after_host = line;
                for _ in 0..4 {
                    after_host = after_host.trim_start();
                    match after_host.find(char::is_whitespace) {
                        Some(i) => after_host = &after_host[i..],
                        None => {
                            after_host = "";
                            break;
                        }
                    }
                }
                let after_host = after_host.trim_start();
                let (provider, pid, message) = split_provider(after_host);
                return Event {
                    id,
                    time: format!("{} {:>2} {}", fields[0], day_n, fields[2]),
                    sort_key: ((month * 31 + day_n) * 86_400) + secs,
                    level: infer_level(&message),
                    source: source_id.into(),
                    provider: clean_single_line(&provider, 256),
                    pid,
                    message: cap_message(&message),
                    raw,
                };
            }
        }
        let _ = (mon, day, hms);
    }

    fallback(line)
}

/// "unit[123]: message" / "unit: message" / "message" ->
/// (provider, pid, message). Structural: only the first
/// whitespace-delimited token may be the provider head, it must
/// end at its colon, and the name must be provider-shaped
/// (letters/digits and `-_./@`). A colon later in the message,
/// or a head like `a=b:` / `[1934]:`, mints no provider.
fn split_provider<'a>(rest: &'a str) -> (String, Option<u32>, std::borrow::Cow<'a, str>) {
    // Borrowed/capped message: cloning a hostile multi-MiB
    // line whole, only for `cap_message` to keep 64Ki chars,
    // was an allocation proportional to the untrusted line.
    let rest = rest.trim_start_matches([' ', '\t']);
    let token_end = rest.find([' ', '\t']).unwrap_or(rest.len());
    let token = &rest[..token_end];
    let Some(colon) = token.find(':') else {
        return (String::new(), None, std::borrow::Cow::Borrowed(rest.trim()));
    };
    let head = &token[..colon];
    if head.is_empty() || head.len() > 64 {
        return (String::new(), None, std::borrow::Cow::Borrowed(rest.trim()));
    }
    let (name, pid) = match head.split_once('[') {
        // Exactly "name[pid]": canonical pid spelling and a
        // single closing bracket.
        Some((name, pid_part)) => {
            let pid = pid_part
                .strip_suffix(']')
                .filter(|p| !p.contains(']'))
                .and_then(canonical_pid);
            if pid.is_none() {
                return (String::new(), None, std::borrow::Cow::Borrowed(rest.trim()));
            }
            (name, pid)
        }
        None => (head, None),
    };
    // Provider-shaped: starts/ends alphanumeric or '_', no
    // path-like ".." / "//" runs. `../etc:`, `.hidden:` and
    // `a//b:` are message text, not a unit identity.
    let name_ok = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '@'))
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && name
            .chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.contains("..")
        && !name.contains("//");
    if !name_ok {
        return (String::new(), None, std::borrow::Cow::Borrowed(rest.trim()));
    }
    // Message: remainder of the token after the colon, plus the
    // rest of the line, constructed only up to one char past
    // the message cap (enough for `cap_message` to mark the
    // truncation honestly).
    let first = token[colon + 1..].trim_start();
    // Trim trailing Unicode whitespace on the borrowed slices
    // before the capped construction: padding past the cap must
    // not exhaust the budget and falsely mark a fitting message
    // truncated. `first` is only end-trimmed when no real
    // `after` content follows, so internal trailing whitespace
    // before that content is preserved.
    let after = rest[token_end..].trim_start_matches([' ', '\t']).trim_end();
    let first = if after.is_empty() {
        first.trim_end()
    } else {
        first
    };
    let mut message = String::new();
    let mut budget = MAX_EVENT_MESSAGE_CHARS + 1;
    let mut exhausted = true;
    for part in [first, after] {
        // Leading whitespace of the whole message is trimmed
        // (the old construction trimmed the joined string).
        let part = if message.is_empty() {
            part.trim_start()
        } else {
            part
        };
        if part.is_empty() {
            continue;
        }
        if !message.is_empty() {
            if budget == 0 {
                exhausted = false;
                break;
            }
            message.push(' ');
            budget -= 1;
        }
        for c in part.chars() {
            if budget == 0 {
                exhausted = false;
                break;
            }
            message.push(c);
            budget -= 1;
        }
        if !exhausted {
            break;
        }
    }
    let message = if exhausted {
        message.trim_end().to_string()
    } else {
        message
    };
    (name.to_string(), pid, std::borrow::Cow::Owned(message))
}

/// Parse a whole plain-text log (syslog lines and anything else).
pub fn parse_log_text(text: &str, source_id: &str) -> Vec<Event> {
    parse_log_text_capped(text, source_id, 200_000)
}

fn parse_log_text_capped(text: &str, source_id: &str, limit: usize) -> Vec<Event> {
    if !valid_source_id(source_id) {
        return Vec::new();
    }
    // Count first, parse only the retained tail.
    let total = text.lines().filter(|l| !l.trim().is_empty()).count();
    let skip = total.saturating_sub(limit);
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
        .skip(skip)
        .map(|(i, l)| parse_syslog_line(l, source_id, i as u64))
        .collect()
}

/// Parse `dmesg` output: `[ 123.456789] message` (seconds since
/// boot) or `dmesg -T` style `[Tue Dec 15 21:33:33 2026] message`.
pub fn parse_dmesg(text: &str, source_id: &str) -> Vec<Event> {
    parse_dmesg_capped(text, source_id, 200_000)
}

fn parse_dmesg_capped(text: &str, source_id: &str, limit: usize) -> Vec<Event> {
    if !valid_source_id(source_id) {
        return Vec::new();
    }
    // A bracketed prefix is a timestamp only in the two real
    // dmesg grammars. Any other `[...]` (a plain log line that
    // happens to start with a bracketed word) keeps the whole
    // line as its message and mints no time/provider split.
    fn numeric_stamp(stamp: &str) -> Option<f64> {
        // Canonical kernel form: `123.456789` (no leading zeros
        // except `0` itself, fraction 1..=9 digits when present;
        // `123.` / `.5` / `000123.4` are not dmesg output).
        let (int, frac) = match stamp.split_once('.') {
            Some((i, f)) => (i, Some(f)),
            None => (stamp, None),
        };
        if int.is_empty()
            || !int.bytes().all(|c| c.is_ascii_digit())
            || (int.len() > 1 && int.starts_with('0'))
            || int.len() > 15
        {
            return None;
        }
        if let Some(f) = frac {
            if f.is_empty() || f.len() > 9 || !f.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
        }
        stamp
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0 && *v < 9.0e15)
    }
    fn date_stamp(stamp: &str) -> bool {
        // `dmesg -T`: `Tue Dec 15 21:33:33 2026`, with a real
        // calendar date and a weekday that agrees with it.
        let f: Vec<&str> = stamp.split_whitespace().collect();
        if f.len() != 5 {
            return false;
        }
        let weekday = match f[0] {
            "Mon" => 1,
            "Tue" => 2,
            "Wed" => 3,
            "Thu" => 4,
            "Fri" => 5,
            "Sat" => 6,
            "Sun" => 0,
            _ => return false,
        };
        let Some(month) = month_number(f[1]) else {
            return false;
        };
        let day: i64 = match f[2].parse() {
            Ok(d)
                if (1..=31).contains(&d)
                    && f[2].bytes().all(|c| c.is_ascii_digit())
                    && f[2].len() <= 2 =>
            {
                d
            }
            _ => return false,
        };
        if hms_to_secs(f[3]).is_none() {
            return false;
        }
        let year: i64 = match f[4].parse() {
            Ok(y) if (1970..=9999).contains(&y) && f[4].len() == 4 => y,
            _ => return false,
        };
        let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        let dim = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            _ => {
                if leap {
                    29
                } else {
                    28
                }
            }
        };
        if day > dim {
            return false;
        }
        // 1970-01-01 was a Thursday (4).
        let days = crate::winmac::days_from_civil(year, month as u32, day as u32);
        (days + 4).rem_euclid(7) == weekday
    }
    let total = text.lines().filter(|l| !l.trim().is_empty()).count();
    let skip = total.saturating_sub(limit);
    let mut out: Vec<Event> = Vec::new();
    let mut seq: u64 = 0;
    for line in text.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let id = seq;
        seq += 1;
        if (id as usize) < skip {
            continue;
        }
        let (time, sort_key, message) = if let Some(rest) = line.strip_prefix('[') {
            match rest.split_once(']') {
                Some((stamp, msg)) => {
                    let stamp = stamp.trim();
                    if let Some(secs) = numeric_stamp(stamp) {
                        (format!("+{secs:.1}s since boot"), secs as i64, msg.trim())
                    } else if date_stamp(stamp) {
                        (clean_single_line(stamp, 128), id as i64, msg.trim())
                    } else {
                        (String::new(), id as i64, line.trim())
                    }
                }
                None => (String::new(), id as i64, line.trim()),
            }
        } else {
            (String::new(), id as i64, line.trim())
        };
        out.push(Event {
            id,
            time,
            sort_key,
            level: infer_level(message),
            source: source_id.into(),
            provider: "kernel".into(),
            pid: None,
            message: cap_message(message),
            raw: cap_raw(line),
        });
    }
    out
}

// ---------- filter / query ----------

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// Case-insensitive search: every whitespace-separated term must
    /// appear somewhere in message, provider, source or level label.
    pub query: String,
    pub levels: LevelSet,
    /// Restrict to one source id; None means every loaded source.
    pub source: Option<String>,
    /// Restrict to one provider (unit/program), case-insensitive
    /// exact match; None means every provider.
    pub provider: Option<String>,
    /// Inclusive sort-key bounds (epoch seconds for journal events).
    /// Events with no known time (sort_key <= 0) are excluded when
    /// either bound is set, rather than silently passing.
    pub from_key: Option<i64>,
    pub to_key: Option<i64>,
}

/// Redacted `Debug`: the query is often the secret being
/// searched for; source/provider are paths/identities.
impl std::fmt::Debug for Filter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Filter")
            .field("query_len", &self.query.len())
            .field("levels", &self.levels)
            .field("source_len", &self.source.as_ref().map(|s| s.len()))
            .field("provider_len", &self.provider.as_ref().map(|s| s.len()))
            .field("from_key", &self.from_key)
            .field("to_key", &self.to_key)
            .finish()
    }
}

impl Filter {
    /// Shape validation shared by `matches`/`query_events`
    /// (fail closed) and the agent API (honest error): the two
    /// previously disagreed, so a filter the agent rejected
    /// could still silently match nothing — or, with stray
    /// level bits, match as if `all` — through the direct API.
    fn shape_ok(&self) -> bool {
        // Query: whitespace controls are term separators, any
        // other control/format char can never match sanitized
        // event text. Source/provider: no controls at all.
        let clean_query = |s: &str| {
            !s.chars()
                .any(|c| (c.is_control() && !c.is_whitespace()) || is_format_spoof_char(c))
        };
        let clean_field = |s: &str| !s.chars().any(|c| c.is_control() || is_format_spoof_char(c));
        self.levels.0 & !0b1_1111 == 0
            && self.query.len() <= MAX_QUERY_LEN
            && clean_query(&self.query)
            && self
                .source
                .as_deref()
                .is_none_or(|s| s.len() <= 4096 && clean_field(s))
            && self
                .provider
                .as_deref()
                .is_none_or(|p| p.len() <= 1024 && !p.trim().is_empty() && clean_field(p))
            && self
                .from_key
                .zip(self.to_key)
                .is_none_or(|(from, to)| from <= to)
    }
    pub fn matches(&self, e: &Event) -> bool {
        match self.compiled_terms() {
            Some(terms) => self.matches_terms(e, &terms),
            // Over-limit query matches nothing (fail closed).
            None => false,
        }
    }

    /// Deduped lowercase query terms, compiled once per query
    /// instead of rebuilt for every event. `None` when the query
    /// exceeds the same bounds the agent/CLI paths enforce
    /// ([`MAX_QUERY_LEN`] bytes, 64 distinct terms): silently
    /// dropping terms past the cap widened the filter, matching
    /// events the dropped terms would have excluded.
    fn compiled_terms(&self) -> Option<Vec<(String, Vec<usize>)>> {
        if !self.shape_ok() {
            return None;
        }
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut terms: Vec<(String, Vec<usize>)> = Vec::new();
        for t in self.query.split_whitespace() {
            let t = t.to_ascii_lowercase();
            if seen.insert(t.clone()) {
                if terms.len() >= 64 {
                    return None;
                }
                let lps = crate::correlate::kmp_table(&t);
                terms.push((t, lps));
            }
        }
        Some(terms)
    }

    fn matches_terms(&self, e: &Event, terms: &[(String, Vec<usize>)]) -> bool {
        self.matches_terms_provider(e, terms, self.provider.as_deref().map(str::trim))
    }

    fn matches_terms_provider(
        &self,
        e: &Event,
        terms: &[(String, Vec<usize>)],
        provider: Option<&str>,
    ) -> bool {
        if !self.levels.contains(e.level) {
            return false;
        }
        if let Some(src) = &self.source {
            if &e.source != src {
                return false;
            }
        }
        if let Some(provider) = provider {
            if !e.provider.eq_ignore_ascii_case(provider) {
                return false;
            }
        }
        if self.from_key.is_some() || self.to_key.is_some() {
            if e.sort_key <= 0 {
                return false;
            }
            if self.from_key.is_some_and(|from| e.sort_key < from) {
                return false;
            }
            if self.to_key.is_some_and(|to| e.sort_key > to) {
                return false;
            }
        }
        if terms.is_empty() {
            return true;
        }
        // Allocation-free ASCII-CI search per field (no lowered
        // haystack copy per event).
        terms.iter().all(|(term, lps)| {
            crate::correlate::ascii_ci_contains_lps(&e.message, term, lps)
                || crate::correlate::ascii_ci_contains_lps(&e.provider, term, lps)
                || crate::correlate::ascii_ci_contains_lps(&e.source, term, lps)
                || crate::correlate::ascii_ci_contains_lps(e.level.label(), term, lps)
        })
    }
}

/// Filtered events, newest first (sort_key, then load id).
pub fn query_events<'a>(events: &'a [Event], filter: &Filter) -> Vec<&'a Event> {
    let Some(terms) = filter.compiled_terms() else {
        // Over-limit query: no events, never a widened filter.
        return Vec::new();
    };
    // Trim the provider once, not once per event.
    let provider = filter.provider.as_deref().map(str::trim);
    let mut out: Vec<&Event> = events
        .iter()
        .filter(|e| filter.matches_terms_provider(e, &terms, provider))
        .collect();
    out.sort_by(|a, b| b.sort_key.cmp(&a.sort_key).then(b.id.cmp(&a.id)));
    out
}

/// Count per level, in Level::ALL order.
pub fn level_counts(events: &[Event]) -> [(Level, usize); 5] {
    let mut counts = [(Level::Debug, 0); 5];
    for (i, l) in Level::ALL.iter().enumerate() {
        counts[i].0 = *l;
    }
    for e in events {
        counts[e.level as usize].1 += 1;
    }
    counts
}

// ---------- export ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportFormat {
    Text,
    Csv,
    Json,
}

impl ExportFormat {
    pub fn parse(s: &str) -> Option<ExportFormat> {
        // Allocation-free, like Level::parse.
        let s = s.trim();
        if ["text", "txt", "log"]
            .iter()
            .any(|n| s.eq_ignore_ascii_case(n))
        {
            Some(ExportFormat::Text)
        } else if s.eq_ignore_ascii_case("csv") {
            Some(ExportFormat::Csv)
        } else if s.eq_ignore_ascii_case("json") {
            Some(ExportFormat::Json)
        } else {
            None
        }
    }
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Text => "txt",
            ExportFormat::Csv => "csv",
            ExportFormat::Json => "json",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            ExportFormat::Text => "Text",
            ExportFormat::Csv => "CSV",
            ExportFormat::Json => "JSON",
        }
    }
}

fn csv_escape(s_in: &str) -> String {
    csv_escape_cap(s_in, MAX_EVENT_MESSAGE_CHARS)
}

/// CSV field with an explicit per-field cap. Over-cap fields
/// carry a truncation marker: a clipped source/provider/message
/// must not pose as the complete value in an exported record.
fn csv_escape_cap(s_in: &str, max_chars: usize) -> String {
    let truncated = s_in.chars().take(max_chars + 1).count() > max_chars;
    let keep = if truncated {
        max_chars.saturating_sub(16)
    } else {
        max_chars
    };
    // No placeholder character: a literal U+E000 in the input
    // must survive as itself, never be laundered into CR.
    // CR/TAB/LF are preserved (quoted below, RFC-safe); every
    // other control/bidi/format char is replacement-marked.
    let owned: String = s_in
        .chars()
        .map(|c| {
            if matches!(c, '\r' | '\t' | '\n') {
                c
            } else if c.is_control() || is_format_spoof_char(c) {
                '\u{fffd}'
            } else {
                c
            }
        })
        .take(keep)
        .collect();
    let owned = if truncated {
        format!("{owned} \u{2026}[truncated]")
    } else {
        owned
    };
    let s = &owned;
    // Formula-injection guard on the FINAL value (after
    // sanitization): spreadsheet importers may trim leading
    // whitespace/control/BOM/zero-width prefixes before deciding
    // a cell is a formula. Sanitization turned those prefixes
    // into U+FFFD, so the probe looks past whitespace, controls,
    // format chars and replacement marks alike.
    let probe = s.trim_start_matches(|c: char| {
        c.is_whitespace() || c.is_control() || c == '\u{fffd}' || is_format_spoof_char(c)
    });
    let guarded = if probe.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    // RFC 4180 quoting, plus leading/trailing whitespace is
    // quoted so it survives parsers that trim unquoted fields
    // (and a bare CR can never split the record).
    if guarded.contains([',', '"', '\n', '\r'])
        || s.starts_with(char::is_whitespace)
        || s.ends_with(char::is_whitespace)
    {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

fn json_escape(s: &str) -> String {
    json_escape_cap(s, MAX_EVENT_MESSAGE_CHARS)
}

fn json_escape_cap(s: &str, max_chars: usize) -> String {
    let truncated = s.chars().take(max_chars + 1).count() > max_chars;
    let keep = if truncated {
        max_chars.saturating_sub(16)
    } else {
        max_chars
    };
    // Field cap like CSV/text: a hand-built 100MB message must
    // not export to a 100MB+ JSON string.
    let mut out = String::with_capacity(s.len().min(keep) + 2);
    for c in s.chars().take(keep) {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // C0, DEL, C1 (U+0080..=U+009F) and the full
            // bidi/format/noncharacter set are \u-escaped: raw
            // U+202E/U+0085 in exported JSON must not spoof a
            // downstream viewer. Astral format chars need a
            // surrogate pair in \u form.
            c if (c as u32) < 0x20
                || ('\u{7f}'..='\u{9f}').contains(&c)
                || is_format_spoof_char(c) =>
            {
                let cp = c as u32;
                if cp <= 0xffff {
                    out.push_str(&format!("\\u{cp:04x}"));
                } else {
                    let v = cp - 0x1_0000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ));
                }
            }
            c => out.push(c),
        }
    }
    if truncated {
        out.push_str(" \u{2026}[truncated]");
    }
    out
}

/// Export events in the given order (callers pass newest-first from
/// [`query_events`], or oldest-first for a chronological file).
pub const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;
pub fn export_events(events: &[&Event], format: ExportFormat) -> String {
    export_events_counted(events, format).0
}

/// Export plus the number of rows actually shown, so callers
/// never report the pre-truncation count as exported.
pub fn export_events_counted(events: &[&Event], format: ExportFormat) -> (String, usize) {
    // Total-output cap: per-field caps alone allow GiB strings.
    let mut rows: Vec<&Event> = Vec::new();
    // Budget on rendered (escaped) size, not raw field lengths:
    // quote/backslash/control-heavy messages expand 2-12x under
    // JSON/CSV escaping and previously doubled the cap.
    let mut budget = MAX_EXPORT_BYTES.saturating_sub(256);
    for e in events {
        let cost = export_events_inner(&[e], format).len();
        if cost > budget {
            break;
        }
        budget -= cost;
        rows.push(e);
    }
    let truncated = rows.len() < events.len();
    let mut out = export_events_inner(&rows, format);
    if truncated {
        match format {
            ExportFormat::Json => {
                // Keep the document valid JSON: marker object
                // inside the array, not text after ']'.
                if out.ends_with("]\n") {
                    out.truncate(out.len() - 2);
                }
                if !rows.is_empty() {
                    // last row has no trailing comma; add one
                    if out.ends_with("\n") {
                        out.truncate(out.len() - 1);
                    }
                    out.push_str(",\n");
                }
                out.push_str(&format!(
                    "  {{\"truncated\": true, \"shown\": {}, \"total\": {}, \"byte_cap\": {}}}\n]\n",
                    rows.len(),
                    events.len(),
                    MAX_EXPORT_BYTES
                ));
            }
            ExportFormat::Csv => out.push_str(&format!(
                "# export truncated: {} of {} events, {} byte cap\n",
                rows.len(),
                events.len(),
                MAX_EXPORT_BYTES
            )),
            ExportFormat::Text => out.push_str(&format!(
                "[export truncated: {} of {} events, {} byte cap]\n",
                rows.len(),
                events.len(),
                MAX_EXPORT_BYTES
            )),
        }
    }
    let shown = rows.len();
    (out, shown)
}
fn export_events_inner(events: &[&Event], format: ExportFormat) -> String {
    match format {
        ExportFormat::Text => {
            events
                .iter()
                .map(|e| {
                    // Cap every field before formatting: an
                    // injected 100 MB message must not allocate
                    // 100 MB to discover the export cap.
                    sanitize_log_text(
                        &format!(
                            "{} [{}] {}{}: {}",
                            if e.time.is_empty() {
                                "-".to_string()
                            } else {
                                cap_single_line(&e.time, 256)
                            },
                            e.level.label(),
                            cap_single_line(
                                if e.provider.is_empty() {
                                    &e.source
                                } else {
                                    &e.provider
                                },
                                256,
                            ),
                            e.pid.map(|p| format!("[{p}]")).unwrap_or_default(),
                            cap_message(&e.message)
                        ),
                        MAX_EVENT_MESSAGE_CHARS + 512,
                    )
                    .replace('\n', "\u{fffd}")
                })
                .collect::<Vec<_>>()
                .join("\n")
                + if events.is_empty() { "" } else { "\n" }
        }
        ExportFormat::Csv => {
            let mut out = String::from("time,level,source,provider,pid,message\n");
            for e in events {
                out.push_str(&format!(
                    "{},{},{},{},{},{}\n",
                    csv_escape_cap(&e.time, 256),
                    e.level.label(),
                    csv_escape_cap(&e.source, 4096),
                    csv_escape_cap(&e.provider, 1024),
                    e.pid.map(|p| p.to_string()).unwrap_or_default(),
                    csv_escape(&e.message)
                ));
            }
            out
        }
        ExportFormat::Json => {
            let mut out = String::from("[\n");
            for (i, e) in events.iter().enumerate() {
                out.push_str(&format!(
                    "  {{\"time\": \"{}\", \"level\": \"{}\", \"source\": \"{}\", \"provider\": \"{}\", \"pid\": {}, \"message\": \"{}\"}}{}\n",
                    json_escape_cap(&e.time, 256),
                    e.level.label(),
                    json_escape_cap(&e.source, 4096),
                    json_escape_cap(&e.provider, 1024),
                    e.pid.map(|p| p.to_string()).unwrap_or_else(|| "null".into()),
                    json_escape(&e.message),
                    if i + 1 == events.len() { "" } else { "," }
                ));
            }
            out.push_str("]\n");
            out
        }
    }
}

// ---------- clear (gated) ----------

/// Clear the in-memory view. Requires explicit confirmation; this
/// never touches the operating system's logs.
pub fn clear_view(events: &mut Vec<Event>, confirmed: bool) -> Result<usize, String> {
    if !confirmed {
        return Err("Clearing the view needs explicit confirmation".into());
    }
    let n = events.len();
    events.clear();
    Ok(n)
}

/// Clearing/truncating real system logs is gated off: it destroys
/// audit evidence, usually needs admin rights, and each platform
/// has its own retention tooling (`journalctl --vacuum-*`, Event
/// Log channel policy, `log` retention). This always refuses and
/// explains; it exists so the gate is explicit and tested rather
/// than an accidental `rm` somewhere.
pub fn request_clear_system_logs(source: &Source, confirmed: bool) -> Result<(), String> {
    let _ = confirmed;
    Err(format!(
        "Refusing to clear {} ({}): Crabby Event Viewer never truncates system logs. \
         Use the platform retention tool instead (journalctl --vacuum-time, \
         Event Viewer channel policy, or log retention settings). \
         Clearing the in-memory view is available and safe.",
        sanitize_terminal_text(&correlation::redact_capped(&source.label, 128), 128),
        source.kind.label()
    ))
}

/// Load saved views strictly: a file with malformed/skipped
/// blocks is an error, not a partial list — otherwise the next
/// save would silently drop those blocks from the file.
pub fn load_views_strict(path: &Path) -> Result<Vec<SavedView>, String> {
    // Single read: load_views already refuses malformed/foreign
    // files whole. The old second read raced deletion (stale
    // views returned as strict-OK) and silently truncated at
    // the cap, hiding a malformed tail.
    load_views(path)
}

/// Anti-clobber check before persisting views: the file on disk
/// must still hold exactly `expected` (what this process loaded).
/// External modification, deletion, or malformation since load
/// refuses the save instead of overwriting someone else's views.
pub fn check_saved_views_unchanged(path: &Path, expected: &[SavedView]) -> Result<(), String> {
    let current = load_views_strict(path)?;
    if current != expected {
        return Err("saved views file changed since it was loaded; \
             refusing to overwrite it (restart to reload)"
            .into());
    }
    Ok(())
}

// ---------- semantic agent API (permissions + audit) ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Permission {
    /// List sources and query events.
    ReadLogs,
    /// Export events to text/CSV/JSON.
    ExportLogs,
    /// Clear the in-memory view (never system logs).
    ClearView,
    /// Clear system logs. Grantable in name only: the operation
    /// itself is gated and always refuses (see above).
    ClearSystemLogs,
    /// Read the audit log (`audit_log`/`audit_text`/
    /// `audit_dropped`). Additive variant: the crabby-agent host
    /// grants permissions by construction and never matches on
    /// this enum exhaustively, so existing grants keep working;
    /// audit access is denied until this is granted explicitly.
    ReadAudit,
}

impl Permission {
    pub fn label(self) -> &'static str {
        match self {
            Permission::ReadLogs => "read_logs",
            Permission::ExportLogs => "export_logs",
            Permission::ClearView => "clear_view",
            Permission::ClearSystemLogs => "clear_system_logs",
            Permission::ReadAudit => "read_audit",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub action: String,
    pub detail: String,
    pub allowed: bool,
}

/// Redacted `Debug`: audit details are shape-only by
/// construction, but a hand-built entry must not leak through
/// a stray `{:?}` either.
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("seq", &self.seq)
            .field("action_len", &self.action.len())
            .field("detail_len", &self.detail.len())
            .field("allowed", &self.allowed)
            .finish()
    }
}

/// Semantic API an agent (or the GUI) drives instead of scraping
/// pixels: `list_sources`, `load`, `query`, `export`, `clear_view`.
/// Every call is permission-checked and appended to the audit log,
/// including denials.
/// How this API's saved views are bound to disk. Only `Bound`
/// may persist: an injected (`with_data`) API must never write
/// the user's default views file (its empty view list would
/// clobber real views), and a failed load must block any later
/// save from overwriting the file that could not be read.
enum ViewsBinding {
    Bound(PathBuf),
    UnboundInjected,
    Unavailable(String),
}

pub struct AgentApi {
    granted: Vec<Permission>,
    audit: Vec<AuditEntry>,
    audit_dropped: u64,
    next_seq: u64,
    sources: Vec<Source>,
    events: Vec<Event>,
    views: Vec<SavedView>,
    views_binding: ViewsBinding,
    /// Source the loaded events actually came from, so
    /// describe/clear cannot be relabelled to another source.
    loaded_source: Option<String>,
}

impl AgentApi {
    fn dedupe_granted(granted: Vec<Permission>) -> Vec<Permission> {
        // Bounded, duplicate-free grant list: `require` scans
        // it on every call, and there are only five permissions.
        let mut out: Vec<Permission> = Vec::new();
        for perm in granted {
            if !out.contains(&perm) {
                out.push(perm);
            }
        }
        out
    }

    pub fn new(granted: Vec<Permission>) -> Self {
        let granted = Self::dedupe_granted(granted);
        let (views, views_binding) = match default_views_path_checked() {
            Ok(Some(path)) => match load_views_strict(&path) {
                Ok(views) => (views, ViewsBinding::Bound(path)),
                // Load failure is surfaced (list/save/delete/
                // apply refuse with this error) and blocks any
                // save that would overwrite the unread file.
                Err(e) => (
                    Vec::new(),
                    ViewsBinding::Unavailable(format!(
                        "saved views could not be loaded ({});                          refusing to list or overwrite them",
                        sanitize_terminal_text(&e, 512)
                    )),
                ),
            },
            Ok(None) => (
                Vec::new(),
                ViewsBinding::Unavailable(
                    "no saved-views config directory could be resolved;                      refusing to list or save views"
                        .into(),
                ),
            ),
            Err(e) => (
                Vec::new(),
                ViewsBinding::Unavailable(format!(
                    "{}; refusing to list or overwrite them",
                    sanitize_terminal_text(&e, 512)
                )),
            ),
        };
        let mut api = AgentApi {
            granted,
            audit: Vec::new(),
            audit_dropped: 0,
            next_seq: 1,
            sources: discover_sources(),
            events: Vec::new(),
            views,
            views_binding,
            loaded_source: None,
        };
        if let ViewsBinding::Unavailable(e) = &api.views_binding {
            let detail = format!("saved views unavailable ({} chars)", e.len());
            api.record("saved_views_load", detail, false);
        }
        api
    }

    /// For tests and the sample preview: inject sources/events.
    /// Unbound: `save_view`/`delete_view` refuse rather than
    /// persist injected state over the default views file.
    pub fn with_data(
        granted: Vec<Permission>,
        mut sources: Vec<Source>,
        mut events: Vec<Event>,
    ) -> Self {
        let granted = Self::dedupe_granted(granted);
        // Injected data is untrusted: cap counts and field sizes
        // so exports/redraws cannot be amplified by it.
        sources.truncate(512);
        for src in &mut sources {
            // Single-line: a newline-bearing label/detail/note
            // previously survived sanitization and then made
            // `list_sources` fail validation for the whole list.
            src.id = clean_single_line(&src.id, 4096);
            src.label = clean_single_line(&src.label, 512);
            src.detail = clean_single_line(&src.detail, 4096);
            src.note = clean_single_line(&src.note, 1024);
        }
        events.truncate(200_000);
        for e in &mut events {
            e.time = clean_single_line(&e.time, 128);
            e.source = clean_single_line(&e.source, 4096);
            e.provider = clean_single_line(&e.provider, 1024);
            e.message = cap_message(&e.message);
            e.raw = cap_raw(&e.raw);
        }
        // Bind injected events to their source when they agree
        // on one, so `describe` cannot relabel them as another
        // source. Mixed/empty stays unbound (describe refuses
        // to name a source for unbound non-empty events).
        let loaded_source = match events.first() {
            Some(first)
                if !first.source.is_empty() && events.iter().all(|e| e.source == first.source) =>
            {
                Some(first.source.clone())
            }
            _ => None,
        };
        AgentApi {
            granted,
            audit: Vec::new(),
            audit_dropped: 0,
            next_seq: 1,
            sources,
            events,
            views: Vec::new(),
            views_binding: ViewsBinding::UnboundInjected,
            loaded_source,
        }
    }

    /// Saved-views load/binding error, when views are unavailable.
    /// Shape-only audit; the error text itself is sanitized.
    pub fn views_error(&mut self) -> Result<Option<String>, String> {
        self.require(Permission::ReadLogs, "views_error")?;
        let out = match &self.views_binding {
            ViewsBinding::Unavailable(e) => Some(e.clone()),
            _ => None,
        };
        self.record(
            "views_error",
            format!("unavailable={}", out.is_some()),
            true,
        );
        Ok(out)
    }

    fn views_unavailable(&self) -> Option<String> {
        match &self.views_binding {
            ViewsBinding::Unavailable(e) => Some(e.clone()),
            _ => None,
        }
    }

    fn check_filter(&mut self, action: &str, filter: &Filter) -> Result<(), String> {
        // Distinct terms, matching `compiled_terms`: counting
        // raw occurrences rejected a 64-term query repeated
        // twice that the direct filter API accepts.
        let distinct_terms = if filter.query.len() > MAX_QUERY_LEN {
            0
        } else {
            let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
            for t in filter.query.split_whitespace() {
                seen.insert(t.to_ascii_lowercase());
                if seen.len() > 64 {
                    break;
                }
            }
            seen.len()
        };
        let bad = if filter.query.len() > MAX_QUERY_LEN {
            Some(format!("query exceeds {MAX_QUERY_LEN} bytes"))
        } else if distinct_terms > 64 {
            Some("query exceeds 64 search terms".into())
        } else if !filter.shape_ok() {
            // Stray level bits, control/format characters in
            // query/source/provider, oversized source/provider,
            // empty provider, inverted window: one honest
            // shape error (values are never echoed).
            Some("invalid filter shape (levels, characters, field size, or time window)".into())
        } else if filter.source.as_deref().is_some_and(|src| {
            !self.sources.iter().any(|s| s.id == src) && self.loaded_source.as_deref() != Some(src)
        }) {
            // Typo'd source silently returning zero events is a
            // wrong-target answer, not an empty result.
            Some(format!(
                "unknown filter source (id_len={})",
                filter.source.as_deref().map_or(0, str::len)
            ))
        } else {
            None
        };
        if let Some(msg) = bad {
            self.record(action, msg.clone(), false);
            return Err(msg);
        }
        Ok(())
    }

    fn find_source_unique(&mut self, action: &str, source_id: &str) -> Result<Source, String> {
        let mut matches = self.sources.iter().filter(|s| s.id == source_id);
        match (matches.next(), matches.next()) {
            (Some(source), None) => Ok(source.clone()),
            (Some(_), Some(_)) => {
                // Shape-only: unknown/duplicate ids are caller
                // input and may carry secrets or terminal escapes.
                let msg = format!(
                    "duplicate source id (id_len={}); refusing ambiguous selection",
                    source_id.len()
                );
                self.record(action, msg.clone(), false);
                Err(msg)
            }
            _ => {
                let msg = format!("unknown source (id_len={})", source_id.len());
                self.record(action, msg.clone(), false);
                Err(msg)
            }
        }
    }

    fn record(&mut self, action: &str, detail: String, allowed: bool) {
        // next_seq is stored separately so seq stays monotonic
        // after the retention cap drops older entries.
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.audit.push(AuditEntry {
            seq,
            action: cap_audit_field(action),
            detail: cap_audit_field(&detail),
            allowed,
        });
        while self.audit.len() > AUDIT_CAP {
            // Denial-first eviction: a denial flood must not
            // evict success evidence; successes only evict when
            // the whole retained trail is successes.
            let idx = self.audit.iter().position(|a| !a.allowed).unwrap_or(0);
            self.audit.remove(idx);
            self.audit_dropped = self.audit_dropped.saturating_add(1);
        }
    }
    /// Older audit entries dropped by the retention cap.
    /// Requires `Permission::ReadAudit`; the access is audited
    /// (the returned snapshot predates its own audit entry).
    pub fn audit_dropped(&mut self) -> Result<u64, String> {
        self.require(Permission::ReadAudit, "audit_dropped")?;
        let out = self.audit_dropped;
        self.record("audit_dropped", format!("dropped={out}"), true);
        Ok(out)
    }

    fn require(&mut self, perm: Permission, action: &str) -> Result<(), String> {
        if self.granted.contains(&perm) {
            Ok(())
        } else {
            let msg = format!("permission {} not granted", perm.label());
            self.record(action, msg.clone(), false);
            Err(msg)
        }
    }

    pub fn list_sources(&mut self) -> Result<Vec<Source>, String> {
        self.require(Permission::ReadLogs, "list_sources")?;
        if let Err(e) = validate_source_ids(&self.sources) {
            self.record("list_sources", "duplicate source ids".into(), false);
            return Err(e);
        }
        // Injected sources are validated too: a control/secret-
        // bearing id must not reach display/agent sinks raw.
        for src in &self.sources {
            if let Err(e) = validate_source(src) {
                self.record("list_sources", "invalid source".into(), false);
                return Err(e);
            }
        }
        self.record(
            "list_sources",
            format!("{} sources", self.sources.len()),
            true,
        );
        // Label/detail/note are display sinks: sanitize clones
        // (ids stay exact so selection still works).
        Ok(self
            .sources
            .iter()
            .map(|src| {
                let mut src = src.clone();
                src.label =
                    sanitize_terminal_text(&correlation::redact_capped(&src.label, 256), 256);
                src.detail =
                    sanitize_terminal_text(&correlation::redact_capped(&src.detail, 512), 512);
                src.note = sanitize_terminal_text(&correlation::redact_capped(&src.note, 512), 512);
                src
            })
            .collect())
    }

    /// Load (or reload) one source into the view; returns count.
    pub fn load(&mut self, source_id: &str, limit: usize) -> Result<usize, String> {
        self.require(Permission::ReadLogs, "load")?;
        let source = self.find_source_unique("load", source_id)?;
        match load_source(&source, limit) {
            Ok(events) => {
                let n = events.len();
                self.events = events;
                self.loaded_source = Some(source_id.to_string());
                self.record(
                    "load",
                    format!("loaded {n} events source_len={}", source_id.len()),
                    true,
                );
                Ok(n)
            }
            Err(e) => {
                // Preserve the prior view: a failed load must
                // not become a ClearView-permission bypass.
                self.record("load", format!("load failed ({} chars)", e.len()), false);
                Err(e)
            }
        }
    }

    pub fn query(&mut self, filter: &Filter, limit: usize) -> Result<Vec<Event>, String> {
        self.require(Permission::ReadLogs, "query")?;
        if limit == 0 || limit > 20_000 {
            let msg = format!("invalid query limit {limit} (1..=20000)");
            self.record("query", msg.clone(), false);
            return Err(msg);
        }
        self.check_filter("query", filter)?;
        let out: Vec<Event> = query_events(&self.events, filter)
            .into_iter()
            .take(limit)
            .cloned()
            .collect();
        // Audit the shape, not the text: a query can itself contain
        // the secret being searched for (token, hostname, username).
        self.record(
            "query",
            format!(
                "query_len={} levels={:05b} -> {} events",
                filter.query.len(),
                filter.levels.0,
                out.len()
            ),
            true,
        );
        Ok(out)
    }

    pub fn export(&mut self, format: ExportFormat, filter: &Filter) -> Result<String, String> {
        self.export_sorted(format, filter, EventSort::Newest)
    }

    /// Export in an explicit sort order (saved views carry one;
    /// applying a view must not silently export newest-first).
    pub fn export_sorted(
        &mut self,
        format: ExportFormat,
        filter: &Filter,
        sort: EventSort,
    ) -> Result<String, String> {
        // Export discloses log content: ExportLogs alone (without
        // ReadLogs) must not exfiltrate loaded events.
        self.require(Permission::ReadLogs, "export")?;
        self.require(Permission::ExportLogs, "export")?;
        self.check_filter("export", filter)?;
        let mut rows = query_events(&self.events, filter);
        sort_events(&mut rows, sort);
        let total = rows.len();
        let (text, shown) = export_events_counted(&rows, format);
        self.record(
            "export",
            format!(
                "{}: {shown} of {total} events, {} bytes",
                format.label(),
                text.len()
            ),
            true,
        );
        Ok(text)
    }

    pub fn clear_view(&mut self, confirmed: bool) -> Result<usize, String> {
        self.require(Permission::ReadLogs, "clear_view")?;
        self.require(Permission::ClearView, "clear_view")?;
        match clear_view(&mut self.events, confirmed) {
            Ok(n) => {
                self.loaded_source = None;
                self.record("clear_view", format!("cleared {n} events from view"), true);
                Ok(n)
            }
            Err(e) => {
                self.record("clear_view", e.clone(), false);
                Err(e)
            }
        }
    }

    /// Always refused by the gate, even with the permission and
    /// confirmation; the attempt is audited either way.
    pub fn clear_system_logs(&mut self, source_id: &str, confirmed: bool) -> Result<(), String> {
        // ReadLogs too, like export/clear_view: ClearSystemLogs
        // alone was a source-existence oracle (unknown id vs
        // gated refusal naming the source).
        self.require(Permission::ReadLogs, "clear_system_logs")?;
        self.require(Permission::ClearSystemLogs, "clear_system_logs")?;
        let source = self.find_source_unique("clear_system_logs", source_id)?;
        let result = request_clear_system_logs(&source, confirmed);
        self.record("clear_system_logs", "gated refusal".into(), false);
        result
    }

    /// Audit entries snapshot. Requires `Permission::ReadAudit`;
    /// the access itself is audited after the snapshot is taken.
    pub fn audit_log(&mut self) -> Result<Vec<AuditEntry>, String> {
        self.require(Permission::ReadAudit, "audit_log")?;
        let out = self.audit.clone();
        self.record("audit_log", format!("{} entries", out.len()), true);
        Ok(out)
    }

    /// Audit log as text. Requires `Permission::ReadAudit`.
    pub fn audit_text(&mut self) -> Result<String, String> {
        self.require(Permission::ReadAudit, "audit_text")?;
        let mut lines: Vec<String> = Vec::new();
        if self.audit_dropped > 0 {
            lines.push(format!(
                "# {} older audit entries dropped (retention cap)",
                self.audit_dropped
            ));
        }
        lines.extend(self.audit.iter().map(|a| {
            format!(
                "#{} {} {} {}",
                a.seq,
                if a.allowed { "ALLOW" } else { "DENY " },
                a.action,
                a.detail
            )
        }));
        let out = lines.join("\n");
        self.record("audit_text", format!("{} bytes", out.len()), true);
        Ok(out)
    }

    /// Loaded events. Permission-checked like every other call:
    /// an unaudited ungated accessor bypassed the whole model.
    pub fn events(&mut self) -> Result<&[Event], String> {
        self.require(Permission::ReadLogs, "events")?;
        // Successful access is audited like every other call.
        self.record("events", format!("{} events", self.events.len()), true);
        Ok(&self.events)
    }

    /// Saved-view summaries (name + filter shape). A views load
    /// failure is an error here, never an empty list.
    pub fn list_views(&mut self) -> Result<Vec<String>, String> {
        self.require(Permission::ReadLogs, "list_views")?;
        if let Some(e) = self.views_unavailable() {
            self.record("list_views", "views unavailable".into(), false);
            return Err(e);
        }
        let out: Vec<String> = self
            .views
            .iter()
            .map(|v| sanitize_terminal_text(&v.summary(), 1024))
            .collect();
        self.record("list_views", format!("{} views", out.len()), true);
        Ok(out)
    }

    fn bound_views_path(&mut self, action: &str) -> Result<PathBuf, String> {
        match &self.views_binding {
            ViewsBinding::Bound(path) => Ok(path.clone()),
            ViewsBinding::UnboundInjected => {
                let msg = "saved views are unbound (injected data); \
                           refusing to persist over the default views file"
                    .to_string();
                self.record(action, "unbound views".into(), false);
                Err(msg)
            }
            ViewsBinding::Unavailable(e) => {
                let msg = e.clone();
                self.record(action, "views unavailable".into(), false);
                Err(msg)
            }
        }
    }

    /// Save/replace a named view and persist it. Viewer state
    /// only. Permission: `ClearView` is the viewer-state
    /// mutation permission (it also gates clearing the in-memory
    /// view); there is no separate saved-view permission, and
    /// `ReadLogs` alone can never mutate persisted views.
    /// Unbound (`with_data`) and load-failed APIs refuse, so
    /// injected/empty state can never clobber the views file.
    pub fn save_view(&mut self, view: SavedView) -> Result<(), String> {
        // Mutation also requires ReadLogs: a clear-only agent
        // must not blindly overwrite persisted views.
        self.require(Permission::ReadLogs, "save_view")?;
        self.require(Permission::ClearView, "save_view")?;
        self.check_filter("save_view", &view.filter)?;
        for src in [&view.source, &view.filter.source].into_iter().flatten() {
            if !self.sources.iter().any(|s| &s.id == src) {
                let msg = format!("saved view names unknown source (id_len={})", src.len());
                self.record("save_view", msg.clone(), false);
                return Err(msg);
            }
        }
        if let (Some(a), Some(b)) = (&view.source, &view.filter.source) {
            if a != b {
                let msg =
                    "saved view source and filter_source disagree; refusing to save".to_string();
                self.record("save_view", msg.clone(), false);
                return Err(msg);
            }
        }
        let path = self.bound_views_path("save_view")?;
        // View names can be query text (GUI names views after the
        // search, which may contain the secret searched for):
        // audit the shape, never the name.
        let name_len = view.name.len();
        let prior = self.views.clone();
        if let Err(e) = check_saved_views_unchanged(&path, &prior) {
            self.record("save_view", "views file changed".into(), false);
            return Err(sanitize_terminal_text(&e, 512));
        }
        upsert_view(&mut self.views, view).map_err(|e| {
            self.record("save_view", "rejected".into(), false);
            sanitize_terminal_text(&e, 512)
        })?;
        if let Err(e) = save_views(&path, &self.views) {
            // Roll back: a failed persist must not leave the
            // view live in memory while reporting DENY.
            self.views = prior;
            self.record("save_view", "persist failed".into(), false);
            return Err(sanitize_terminal_text(&e, 512));
        }
        self.record(
            "save_view",
            format!("saved view (name_len={name_len})"),
            true,
        );
        Ok(())
    }

    /// Delete a named view and persist. Same `ClearView`
    /// viewer-state mutation permission and binding rules as
    /// `save_view`.
    pub fn delete_view(&mut self, name: &str) -> Result<bool, String> {
        self.require(Permission::ReadLogs, "delete_view")?;
        self.require(Permission::ClearView, "delete_view")?;
        if self
            .views
            .iter()
            .filter(|v| same_view_name(&v.name, name))
            .count()
            > 1
        {
            let msg = format!(
                "ambiguous saved view name (name_len={}); refusing delete",
                name.len()
            );
            self.record("delete_view", msg.clone(), false);
            return Err(msg);
        }
        let path = self.bound_views_path("delete_view")?;
        let prior = self.views.clone();
        if let Err(e) = check_saved_views_unchanged(&path, &prior) {
            self.record("delete_view", "views file changed".into(), false);
            return Err(sanitize_terminal_text(&e, 512));
        }
        let removed = delete_view(&mut self.views, name);
        if removed {
            if let Err(e) = save_views(&path, &self.views) {
                // Honest failure + rollback, not Ok(true) with
                // the view resurrecting next launch.
                self.views = prior;
                self.record("delete_view", "persist failed".into(), false);
                return Err(sanitize_terminal_text(&e, 512));
            }
        }
        self.record(
            "delete_view",
            format!("removed={removed} name_len={}", name.len()),
            true,
        );
        Ok(removed)
    }

    /// Apply a saved view: returns its filter+sort and loads its
    /// source when one is named and known.
    pub fn apply_view(&mut self, name: &str, limit: usize) -> Result<(Filter, EventSort), String> {
        self.require(Permission::ReadLogs, "apply_view")?;
        if let Some(e) = self.views_unavailable() {
            self.record("apply_view", "views unavailable".into(), false);
            return Err(e);
        }
        let mut matches = self.views.iter().filter(|v| same_view_name(&v.name, name));
        let view = match (matches.next(), matches.next()) {
            (Some(v), None) => v.clone(),
            (Some(_), Some(_)) => {
                let msg = format!(
                    "ambiguous saved view name (name_len={}); refusing first-match",
                    name.len()
                );
                self.record("apply_view", msg.clone(), false);
                return Err(msg);
            }
            _ => {
                let msg = format!("unknown saved view (name_len={})", name.len());
                self.record("apply_view", msg.clone(), false);
                return Err(msg);
            }
        };
        for src in [&view.source, &view.filter.source].into_iter().flatten() {
            if !self.sources.iter().any(|s| &s.id == src) {
                let msg = format!("saved view names unknown source (id_len={})", src.len());
                self.record("apply_view", msg.clone(), false);
                return Err(msg);
            }
        }
        self.check_filter("apply_view", &view.filter)?;
        if limit == 0 || limit > 20_000 {
            let msg = format!("invalid load limit {limit} (1..=20000)");
            self.record("apply_view", msg.clone(), false);
            return Err(msg);
        }
        // Effective load target: view source, else the filter's
        // own source restriction. Loading a different source
        // than filter.source silently yielded empty success.
        if let (Some(a), Some(b)) = (&view.source, &view.filter.source) {
            if a != b {
                let msg = "saved view source and filter_source disagree; refusing".to_string();
                self.record("apply_view", msg.clone(), false);
                return Err(msg);
            }
        }
        if let Some(src) = view.source.clone().or_else(|| view.filter.source.clone()) {
            if let Err(e) = self.load(&src, limit) {
                self.record("apply_view", "source load failed".into(), false);
                return Err(e);
            }
        }
        self.record("apply_view", "applied".into(), true);
        Ok((view.filter, view.sort))
    }

    /// Accessibility description of the current loaded view.
    pub fn describe(
        &mut self,
        filter: &Filter,
        current_source: &str,
    ) -> Result<Vec<String>, String> {
        self.require(Permission::ReadLogs, "describe")?;
        self.check_filter("describe", filter)?;
        if !current_source.is_empty() && !self.sources.iter().any(|s| s.id == current_source) {
            let msg = format!("unknown current source (id_len={})", current_source.len());
            self.record("describe", msg.clone(), false);
            return Err(msg);
        }
        // Binding: loaded events must not be described as a
        // different source than the one they came from.
        if self.loaded_source.is_none() && !self.events.is_empty() && !current_source.is_empty() {
            // Unbound (mixed-source injected) events have no
            // single source to name.
            let msg = "loaded events are not bound to one source; refusing to relabel".to_string();
            self.record("describe", msg.clone(), false);
            return Err(msg);
        }
        if let Some(loaded) = &self.loaded_source {
            if current_source != loaded {
                let msg =
                    "current source does not match loaded events; refusing to relabel".to_string();
                self.record("describe", msg.clone(), false);
                return Err(msg);
            }
        }
        let visible = query_events(&self.events, filter);
        let counts = level_counts(&self.events);
        let nodes = describe_view(
            &self.sources,
            current_source,
            |l| filter.levels.contains(l),
            &counts,
            &filter.query,
            &visible,
            visible.first().map(|e| e.id),
        );
        self.record("describe", format!("{} nodes", nodes.len()), true);
        Ok(nodes
            .iter()
            .map(|n| sanitize_terminal_text(&n.describe(), 1024))
            .collect())
    }
}

// ---------- sample data (explicit preview only) ----------

pub fn sample_source() -> Source {
    Source::new(
        "sample",
        "Sample data",
        SourceKind::Sample,
        "preview only, not this machine",
    )
}

/// Clearly-labelled sample events for `--sample` visual QA and
/// demos. Never mixed with real sources and never the default.
pub fn sample_events() -> Vec<Event> {
    // (time, level, provider, pid, message) — newest last in list
    // order is oldest-first here; the UI sorts newest first.
    let rows: &[(&str, Level, &str, Option<u32>, &str)] = &[
        (
            "2026-12-15 08:02:11",
            Level::Info,
            "systemd",
            Some(1),
            "Started Daily apt download activities.",
        ),
        (
            "2026-12-15 08:02:14",
            Level::Info,
            "NetworkManager",
            Some(812),
            "device (wlan0): state change: activated -> deactivating (reason 'user-requested')",
        ),
        (
            "2026-12-15 08:02:19",
            Level::Info,
            "NetworkManager",
            Some(812),
            "device (eth0): Activation: successful, device activated.",
        ),
        (
            "2026-12-15 08:03:02",
            Level::Debug,
            "crabbyfiles",
            Some(4211),
            "indexer: scanned 12,408 entries in 38 ms (warm cache)",
        ),
        (
            "2026-12-15 08:04:47",
            Level::Warn,
            "kernel",
            None,
            "thermal thermal_zone0: temperature above threshold, cpu clock throttled",
        ),
        (
            "2026-12-15 08:05:31",
            Level::Info,
            "sshd",
            Some(1933),
            "Accepted publickey for user from 192.168.1.24 port 51234 ssh2",
        ),
        (
            "2026-12-15 08:06:08",
            Level::Warn,
            "sshd",
            Some(1934),
            "Failed password for invalid user admin from 203.0.113.9 port 40211 ssh2",
        ),
        (
            "2026-12-15 08:06:11",
            Level::Warn,
            "sshd",
            Some(1934),
            "Failed password for invalid user admin from 203.0.113.9 port 40217 ssh2",
        ),
        (
            "2026-12-15 08:06:12",
            Level::Error,
            "sshd",
            Some(1934),
            "error: maximum authentication attempts exceeded for invalid user admin",
        ),
        (
            "2026-12-15 08:07:40",
            Level::Info,
            "systemd",
            Some(1),
            "Started CrabbyFiles nearby sharing service.",
        ),
        (
            "2026-12-15 08:09:15",
            Level::Info,
            "crabbyfiles",
            Some(4211),
            "nearby: discovered 2 devices, pairing verified by PIN",
        ),
        (
            "2026-12-15 08:11:03",
            Level::Error,
            "backup.service",
            Some(2210),
            "Failed to start Nightly backup: exit code 2, destination unreachable",
        ),
        (
            "2026-12-15 08:11:03",
            Level::Warn,
            "backup.service",
            Some(2210),
            "backup.service: scheduled restart in 5 min (restart counter 1)",
        ),
        (
            "2026-12-15 08:16:22",
            Level::Info,
            "backup.service",
            Some(2388),
            "Backup completed: 1,204 files, 812 MiB, checksum verified",
        ),
        (
            "2026-12-15 08:18:54",
            Level::Info,
            "kernel",
            None,
            "usb 1-2: new high-speed USB device number 7 using xhci_hcd",
        ),
        (
            "2026-12-15 08:19:01",
            Level::Info,
            "udisksd",
            Some(990),
            "Mounted /dev/sdb1 at /media/user/BACKUP on behalf of uid 1000",
        ),
        (
            "2026-12-15 08:21:37",
            Level::Warn,
            "systemd",
            Some(1),
            "crabby-terminal.service: Main process exited, code=exited, status=1/FAILURE",
        ),
        (
            "2026-12-15 08:21:38",
            Level::Info,
            "systemd",
            Some(1),
            "crabby-terminal.service: Scheduled restart job, restart counter is at 1.",
        ),
        (
            "2026-12-15 08:24:10",
            Level::Critical,
            "kernel",
            None,
            "Out of memory: Killed process 5120 (renderer) total-vm: 4.1 GiB",
        ),
        (
            "2026-12-15 08:24:12",
            Level::Error,
            "crabbyfiles",
            Some(4211),
            "preview worker exited unexpectedly; restarted without data loss",
        ),
        (
            "2026-12-15 08:25:44",
            Level::Info,
            "systemd",
            Some(1),
            "Reached target Graphical Interface.",
        ),
        (
            "2026-12-15 08:27:19",
            Level::Debug,
            "NetworkManager",
            Some(812),
            "dhcp4 (eth0): lease renewed, address 192.168.1.40/24",
        ),
        (
            "2026-12-15 08:29:03",
            Level::Warn,
            "smartd",
            Some(701),
            "Device: /dev/nvme0, temperature 71 Celsius, above warning threshold",
        ),
        (
            "2026-12-15 08:31:56",
            Level::Info,
            "crabby-eventviewer",
            Some(6001),
            "Loaded 2,000 events from System journal in 41 ms",
        ),
        (
            "2026-12-15 08:33:20",
            Level::Info,
            "systemd",
            Some(1),
            "Started Cleanup of Temporary Directories.",
        ),
        (
            "2026-12-15 08:35:02",
            Level::Error,
            "cups",
            Some(1105),
            "Unable to contact printer \"office\" - the printer is not responding",
        ),
        (
            "2026-12-15 08:36:41",
            Level::Info,
            "cups",
            Some(1105),
            "Printer \"office\" is now reachable; queued job printed",
        ),
        (
            "2026-12-15 08:38:15",
            Level::Info,
            "systemd",
            Some(1),
            "Finished Daily man-db regeneration.",
        ),
    ];
    rows.iter()
        .enumerate()
        .map(|(i, (time, level, provider, pid, message))| Event {
            id: i as u64,
            time: time.to_string(),
            sort_key: 1_797_320_000 + i as i64 * 97,
            level: *level,
            source: "sample".into(),
            provider: provider.to_string(),
            pid: *pid,
            message: message.to_string(),
            raw: format!("{time} {provider}: {message}"),
        })
        .collect()
}

// ---------- CLI ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

// ---------- chunk3 hardening helpers (argv/render/audit/subprocess) ----------

/// Collect argv as UTF-8 strings. `std::env::args()` panics on a
/// non-UTF8 argument; a usage error is the honest refusal.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    // Bounded collection: argv is OS-bounded in practice, but
    // this runs before `parse_args`' per-token caps, so an
    // unbounded iterator must not be collected whole first.
    let mut out: Vec<String> = Vec::new();
    let mut total: usize = 0;
    for a in args {
        if out.len() >= 1024 {
            return Err("too many arguments".into());
        }
        total = total.saturating_add(a.len());
        if total > 256 * 1024 {
            return Err("arguments are oversized in total".into());
        }
        out.push(
            a.into_string()
                .map_err(|_| "argument is not valid UTF-8".to_string())?,
        );
    }
    Ok(out)
}

/// Refuse a render destination written through a symlink: the file
/// itself and every existing parent component must be plain
/// (macOS canonical /tmp, /var, /etc links exempt).
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("render destination is empty".into());
    }
    // A control/format-bearing destination forges log lines
    // wherever the path is later printed.
    if path
        .as_os_str()
        .to_string_lossy()
        .chars()
        .any(|c| c.is_control() || is_format_spoof_char(c))
    {
        return Err("render destination contains control/format characters".into());
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                sanitize_terminal_text(&path.display().to_string(), 512)
            ));
        }
    }
    // Walk EVERY ancestor, not just up to the first missing one:
    // `linkdir/new/sub/out.png` has a missing immediate parent,
    // but creating it would still go through the symlinked
    // `linkdir`. Missing ancestors are fine (created later,
    // one verified level at a time); existing ones must be
    // plain directories (macOS canonical /tmp, /var, /etc links
    // exempt).
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        if let Ok(meta) = std::fs::symlink_metadata(dir) {
            if meta.file_type().is_symlink() {
                let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                    && canonical
                        .to_str()
                        .map(|c| c.starts_with("/private/"))
                        .unwrap_or(false);
                if !exempt {
                    return Err(format!(
                        "refusing symlinked render parent {}",
                        sanitize_terminal_text(&dir.display().to_string(), 512)
                    ));
                }
            } else if !meta.is_dir() {
                return Err(format!(
                    "render parent is not a directory: {}",
                    sanitize_terminal_text(&dir.display().to_string(), 512)
                ));
            }
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Create missing parent directories one level at a time under
/// the verified ancestor chain (never `create_dir_all` through
/// an unchecked symlink), re-verifying each level after creation
/// so a raced-in symlink is refused before descending into it.
fn create_render_parents(parent: &std::path::Path) -> Result<(), String> {
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    // Missing ancestors, deepest first; create shallowest first.
    let mut missing: Vec<&std::path::Path> = Vec::new();
    let mut cur = Some(parent);
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(_) => break,
            Err(_) => {
                missing.push(dir);
                cur = dir.parent();
            }
        }
    }
    for dir in missing.iter().rev() {
        match std::fs::create_dir(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("create render parent: {e}")),
        }
        let meta =
            std::fs::symlink_metadata(dir).map_err(|e| format!("create render parent: {e}"))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "refusing symlinked/non-directory render parent {}",
                sanitize_terminal_text(&dir.display().to_string(), 512)
            ));
        }
    }
    Ok(())
}

/// Validate PNG bytes before any filesystem side effect:
/// non-empty, PNG signature, IHDR with non-zero dimensions.
fn validate_png_bytes(png: &[u8]) -> Result<(), String> {
    if png.is_empty() {
        return Err("refusing to write empty render PNG".into());
    }
    if png.len() > 64 * 1024 * 1024 {
        return Err("refusing oversized render PNG".into());
    }
    if png.len() < 33 || png[..8] != [137, 80, 78, 71, 13, 10, 26, 10] || &png[12..16] != b"IHDR" {
        return Err("refusing to write non-PNG render output".into());
    }
    // IHDR is exactly 13 bytes with a valid bit-depth/colour
    // combination and zero compression/filter methods.
    if u32::from_be_bytes([png[8], png[9], png[10], png[11]]) != 13 {
        return Err("refusing render PNG with malformed IHDR".into());
    }
    let (bit_depth, colour) = (png[24], png[25]);
    let combo_ok = match colour {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        2 | 4 | 6 => matches!(bit_depth, 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        _ => false,
    };
    if !combo_ok || png[26] != 0 || png[27] != 0 || png[28] > 1 {
        return Err("refusing render PNG with malformed IHDR".into());
    }
    let width = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
    let height = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
    if width == 0 || height == 0 || width > 16_384 || height > 16_384 {
        return Err("refusing render PNG with implausible dimensions".into());
    }
    if width as u64 * height as u64 > 64 * 1024 * 1024 {
        return Err("refusing render PNG with implausible pixel count".into());
    }
    // Walk chunks with CRC verification; require IDAT and an
    // exact IEND terminator (no trailing decoder-bomb data).
    let mut at = 8usize;
    let mut seen_idat = false;
    let mut seen_ihdr = false;
    loop {
        if at + 12 > png.len() {
            return Err("refusing truncated render PNG".into());
        }
        let len = u32::from_be_bytes([png[at], png[at + 1], png[at + 2], png[at + 3]]) as usize;
        let kind = &png[at + 4..at + 8];
        let end = at
            .checked_add(12)
            .and_then(|v| v.checked_add(len))
            .filter(|&v| v <= png.len())
            .ok_or("refusing truncated render PNG")?;
        let stored = u32::from_be_bytes([png[end - 4], png[end - 3], png[end - 2], png[end - 1]]);
        if crc32(&png[at + 4..end - 4]) != stored {
            return Err("refusing render PNG with bad chunk CRC".into());
        }
        // Chunk types are ASCII letters; IHDR appears exactly
        // once (first, checked above), IDAT carries data, and
        // IEND is empty.
        if !kind.iter().all(|b| b.is_ascii_alphabetic()) {
            return Err("refusing render PNG with malformed chunk type".into());
        }
        if kind == b"IHDR" {
            if seen_ihdr || len != 13 {
                return Err("refusing render PNG with duplicate/malformed IHDR".into());
            }
            seen_ihdr = true;
        }
        if kind == b"IDAT" && len > 0 {
            seen_idat = true;
        }
        if kind == b"IEND" && len != 0 {
            return Err("refusing render PNG with non-empty IEND".into());
        }
        at = end;
        if kind == b"IEND" {
            if at != png.len() || !seen_idat {
                return Err("refusing render PNG with trailing data or no IDAT".into());
            }
            return Ok(());
        }
    }
}

/// Write a render PNG through the destination guard; errors,
/// never panics. No-clobber (`create_new`): an existing file,
/// symlink or hardlink at the destination is refused untouched.
/// Owner-only mode is pinned and a chmod failure is an error
/// (partial file removed), because screenshots contain logs.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    if path.is_empty() {
        return Err("render destination is empty".into());
    }
    validate_png_bytes(png)?;
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        create_render_parents(parent)?;
        check_render_destination(dest)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NOFOLLOW: Linux/Android 0o400000, macOS/BSD 0x0100.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nofollow = 0o400000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nofollow = 0x0100;
        opts.custom_flags(nofollow).mode(0o600);
    }
    let mut f = opts.open(dest).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "render destination {} already exists; refusing to overwrite it",
                sanitize_terminal_text(path, 512)
            )
        } else {
            format!("write screenshot png: {e}")
        }
    })?;
    // Any failure from here removes the file we just created, so
    // a failed render never leaves a partial screenshot behind.
    let finish = |f: &mut std::fs::File| -> Result<(), String> {
        let meta = f
            .metadata()
            .map_err(|e| format!("write screenshot png: {e}"))?;
        if !meta.is_file() {
            return Err("refusing non-regular render destination".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("write screenshot png: chmod 0600 failed: {e}"))?;
        }
        f.write_all(png)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("write screenshot png: {e}"))
    };
    if let Err(e) = finish(&mut f) {
        drop(f);
        let _ = std::fs::remove_file(dest);
        return Err(e);
    }
    Ok(())
}

/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Strip control/bidi-override chars and cap length for untrusted
/// strings (device names, audit fields, partition names, ...).
#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    sanitize_terminal_text(text, max_chars)
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    sanitize_untrusted(text, AUDIT_FIELD_CAP)
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    foundation::time::now_unix()
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    foundation::time::snapshot_age_secs(captured_at, now)
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    foundation::time::snapshot_is_stale(captured_at, now, max_age_secs)
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    foundation::time::freshness_label(captured_at, now, max_age_secs)
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking on unix so a FIFO swap cannot hang us, refuses
/// non-regular files, retains at most `cap` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    // A zero cap would pose as an empty file; an unbounded cap
    // defeats the point. Both refuse.
    if cap == 0 || cap > 64 * 1024 * 1024 {
        return None;
    }
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts.open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub fn read_bounded_text(path: &std::path::Path, cap: usize) -> Option<String> {
    read_bounded_bytes(path, cap).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

/// Redacted `Debug`: captured stdout/stderr is log content.
impl std::fmt::Debug for BoundedOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundedOutput")
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .field("status", &self.status)
            .field("timed_out", &self.timed_out)
            .field("truncated", &self.truncated)
            .finish()
    }
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status.success()
    }
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

#[allow(dead_code)]
fn drain_capped<R: std::io::Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
    cap_exceeded: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(kept.len());
                    if room > 0 {
                        kept.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    if n > room {
                        truncated = true;
                        // Signal the waiter to kill the child:
                        // output past the cap is refused anyway,
                        // so a spewing tool must not run to its
                        // deadline (or forever) being drained.
                        cap_exceeded.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    // Keep draining until the kill lands: the
                    // child must never block on a full pipe.
                }
                Err(_) => break,
            }
        }
        let _ = tx.send((kept, truncated));
    });
    rx
}

/// Run a tool with pinned PATH, cleared environment (small allowlist
/// passthrough for session buses / display / Windows system vars),
/// stdin closed, stdout+stderr drained on threads with byte caps,
/// killed on cap exceed or deadline. Never a shell.
#[allow(dead_code)]
pub(crate) fn run_bounded_cmd<S: AsRef<std::ffi::OsStr>>(
    prog: &str,
    args: &[S],
    timeout: std::time::Duration,
    cap: usize,
) -> std::io::Result<BoundedOutput> {
    // Refuse nonsense bounds up front: `Instant::now() +
    // Duration::MAX` panics, and a huge cap is no cap. The cap
    // applies per stream (stdout and stderr each).
    if cap == 0 || cap > 64 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "capture cap out of range",
        ));
    }
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "timeout out of range")
        })?;
    let mut cmd = std::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    cmd.env("PATH", r"C:\Windows\System32;C:\Windows");
    #[cfg(not(windows))]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "SystemRoot",
        "SystemDrive",
        "TEMP",
        "TMP",
    ] {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn()?;
    let cap_exceeded = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let out_thread = child
        .stdout
        .take()
        .map(|p| drain_capped(p, cap, cap_exceeded.clone()));
    let err_thread = child
        .stderr
        .take()
        .map(|p| drain_capped(p, cap, cap_exceeded.clone()));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if cap_exceeded.load(std::sync::atomic::Ordering::SeqCst) {
                    // Cap exceeded: kill now, truncated output
                    // is refused by callers either way.
                    let _ = child.kill();
                    break child.wait()?;
                }
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    // Join with a timeout: a pipe-holding grandchild keeps the
    // pipes open after the child exits/is killed, and an
    // unbounded join hung forever. On timeout the output is
    // marked truncated (callers refuse partial output) and the
    // drain thread is detached.
    let collect = |rx: Option<std::sync::mpsc::Receiver<(Vec<u8>, bool)>>| match rx {
        Some(rx) => rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap_or_else(|_| (Vec::new(), true)),
        None => (Vec::new(), false),
    };
    let (stdout, t1) = collect(out_thread);
    let (stderr, t2) = collect(err_thread);
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2,
    })
}

#[cfg(test)]
mod chunk3_guard_tests {
    use super::*;
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        assert!(utf8_args([std::ffi::OsString::from("--help")].into_iter()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert!(utf8_args([bad].into_iter()).is_err());
        }
    }
    #[test]
    fn symlinked_render_destination_and_parent_refused_victim_intact() {
        let base = std::env::temp_dir().join(format!(
            "crabby-chunk3-render-{}-{}",
            std::process::id(),
            module_path!().replace("::", "-")
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            let png = encode_png_argb(&[0xff00_0000], 1, 1);
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), &png).is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), &png).is_err()
            );
            // Missing subdirs under a symlinked ancestor must not
            // be created through the link.
            assert!(write_render_png(
                base.join("linkdir/sub/deep/out.png").to_str().unwrap(),
                &png
            )
            .is_err());
            assert!(!base.join("real/sub").exists());
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        let png = encode_png_argb(&[0xff00_0000], 1, 1);
        assert!(write_render_png(base.join("real/new.png").to_str().unwrap(), &png).is_ok());
        // No-clobber: second write to the same path refuses and
        // leaves the first file byte-identical.
        assert!(write_render_png(base.join("real/new.png").to_str().unwrap(), &png).is_err());
        assert_eq!(std::fs::read(base.join("real/new.png")).unwrap(), png);
        // Empty / non-PNG / zero-dimension output refuses.
        assert!(write_render_png(base.join("real/e.png").to_str().unwrap(), b"").is_err());
        assert!(write_render_png(base.join("real/e.png").to_str().unwrap(), b"png").is_err());
        assert!(!base.join("real/e.png").exists());
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn freshness_labels() {
        assert_eq!(freshness_label(0, 100, 30), "capture time unknown");
        assert_eq!(freshness_label(95, 100, 30), "captured 5s ago");
        assert!(freshness_label(0 + 10, 1000, 30).starts_with("stale"));
        assert!(snapshot_is_stale(0, 100, 30));
        assert!(!snapshot_is_stale(95, 100, 30));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_drains_stderr_spew_and_caps() {
        // ~200KB to stderr then sleep: cap exceed kills the
        // child promptly (no deadlock, no waiting for deadline).
        let out = run_bounded_cmd(
            "sh",
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done; sleep 30",
            ],
            std::time::Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert!(!out.timed_out, "stderr spew false-timed-out");
        assert!(!out.success(), "cap exceed must kill the child");
        assert!(out.stderr.len() <= 4096 && out.truncated);
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_deadline_kills() {
        let out = run_bounded_cmd(
            "sleep",
            &["30"],
            std::time::Duration::from_millis(200),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && !out.success());
    }
}

#[cfg(test)]
mod chunk3_args_tests {
    #[test]
    fn duplicate_and_boolean_value_flags_refused() {
        for bad in [
            vec!["--once", "--once"],
            vec!["--sample=x"],
            vec!["--render", "a.png", "--render=b.png"],
            vec!["--render", "--once"],
            vec!["--render="],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(super::parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub once: bool,
    pub help: bool,
    pub sample: bool,
    pub list_sources: bool,
    pub source: Option<String>,
    pub query: String,
    pub min_level: Option<Level>,
    pub export: Option<ExportFormat>,
    pub out: Option<String>,
    pub limit: usize,
    pub locale: Option<Locale>,
    pub view: Option<String>,
    pub list_views: bool,
}

/// Redacted `Debug`: query/source/view/render/out values are
/// user text and paths.
impl std::fmt::Debug for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Args")
            .field("theme", &self.theme)
            .field("render_len", &self.render.as_ref().map(|s| s.len()))
            .field("once", &self.once)
            .field("help", &self.help)
            .field("sample", &self.sample)
            .field("list_sources", &self.list_sources)
            .field("source_len", &self.source.as_ref().map(|s| s.len()))
            .field("query_len", &self.query.len())
            .field("min_level", &self.min_level)
            .field("export", &self.export)
            .field("out_len", &self.out.as_ref().map(|s| s.len()))
            .field("limit", &self.limit)
            .field("locale", &self.locale)
            .field("view_len", &self.view.as_ref().map(|s| s.len()))
            .field("list_views", &self.list_views)
            .finish()
    }
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    if s.eq_ignore_ascii_case("light") {
        Some(ThemeChoice::Light)
    } else if s.eq_ignore_ascii_case("dark") {
        Some(ThemeChoice::Dark)
    } else if s.eq_ignore_ascii_case("glass") {
        Some(ThemeChoice::Glass)
    } else {
        None
    }
}

pub fn parse_args<I: Iterator<Item = String>>(it: I) -> Result<Args, String> {
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value (value_len={})", v.len())),
            None => Ok(()),
        }
    }
    fn take_value<I: Iterator<Item = String>>(
        inline: Option<String>,
        it: &mut std::iter::Peekable<I>,
        name: &str,
    ) -> Result<String, String> {
        let v = match inline {
            Some(v) => v,
            None => match it.peek() {
                Some(n) if !n.starts_with("--") => it.next().unwrap(),
                _ => return Err(format!("{name} needs a value")),
            },
        };
        if v.is_empty() {
            return Err(format!("{name} needs a non-empty value"));
        }
        // Separate-token values bypassed the 8192 flag-token cap:
        // `--query <10MB>` was accepted, `--query=<10MB>` refused.
        if v.len() > 8192 {
            return Err(format!("{name} value is oversized"));
        }
        Ok(v)
    }
    let mut a = Args {
        limit: 2000,
        ..Default::default()
    };
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = it.peekable();
    while let Some(arg) = it.next() {
        if arg.len() > 8192 {
            return Err("argument is oversized".into());
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // Duplicate flags (any spelling) are refused.
        let canon: &'static str = match key.as_str() {
            "--help" | "-h" => "--help",
            "--once" => "--once",
            "--sample" => "--sample",
            "--list-sources" => "--list-sources",
            "--list-views" => "--list-views",
            "--view" => "--view",
            "--locale" => "--locale",
            "--theme" => "--theme",
            "--render" => "--render",
            "--source" => "--source",
            "--query" => "--query",
            "--level" => "--level",
            "--export" => "--export",
            "--out" => "--out",
            "--limit" => "--limit",
            _ => "",
        };
        if !canon.is_empty() {
            if seen.contains(&canon) {
                return Err(format!("{canon} given more than once"));
            }
            seen.push(canon);
        }
        match key.as_str() {
            "--help" | "-h" => {
                no_value(&inline, "--help")?;
                a.help = true;
            }
            "--once" => {
                no_value(&inline, "--once")?;
                a.once = true;
            }
            "--sample" => {
                no_value(&inline, "--sample")?;
                a.sample = true;
            }
            "--list-sources" => {
                no_value(&inline, "--list-sources")?;
                a.list_sources = true;
            }
            "--list-views" => {
                no_value(&inline, "--list-views")?;
                a.list_views = true;
            }
            "--view" => a.view = Some(take_value(inline, &mut it, "--view")?),
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                a.locale =
                    Some(Locale::parse(&v).ok_or("unknown locale (en|fr|de|es)".to_string())?);
            }
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme =
                    Some(parse_theme(&v).ok_or("unknown theme (light|dark|glass)".to_string())?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            "--source" => a.source = Some(take_value(inline, &mut it, "--source")?),
            "--query" => {
                let v = take_value(inline, &mut it, "--query")?;
                if v.len() > MAX_QUERY_LEN {
                    return Err(format!("--query exceeds {MAX_QUERY_LEN} bytes"));
                }
                a.query = v;
            }
            "--level" => {
                let v = take_value(inline, &mut it, "--level")?;
                a.min_level = Some(Level::parse(&v).ok_or("unknown level".to_string())?);
            }
            "--export" => {
                let v = take_value(inline, &mut it, "--export")?;
                a.export = Some(
                    ExportFormat::parse(&v)
                        .ok_or("unknown export format (text|csv|json)".to_string())?,
                );
            }
            "--out" => a.out = Some(take_value(inline, &mut it, "--out")?),
            "--limit" => {
                let v = take_value(inline, &mut it, "--limit")?;
                a.limit = v
                    .parse::<usize>()
                    .ok()
                    // Honest bound: load clamps to 20_000, so a
                    // larger --limit must refuse, not silently shrink.
                    .filter(|n| *n > 0 && *n <= 20_000)
                    .ok_or("invalid --limit (1..=20000)".to_string())?;
            }
            other => {
                return Err(format!(
                    "unknown argument (arg_len={}) (try --help)",
                    other.len()
                ))
            }
        }
    }
    // Mode exclusivity: every flag must be applied by the chosen
    // mode, never silently ignored or fall through to another
    // mode. Errors name flags only, never raw values.
    let has = |flag: &str| seen.contains(&flag);
    let modes: Vec<&str> = [
        ("--help", a.help),
        ("--list-sources", a.list_sources),
        ("--list-views", a.list_views),
        ("--once", a.once),
        ("--render", a.render.is_some()),
    ]
    .iter()
    .filter(|(_, on)| *on)
    .map(|(name, _)| *name)
    .collect();
    if modes.len() > 1 {
        return Err(format!(
            "incompatible modes: {} (choose one)",
            modes.join(" + ")
        ));
    }
    if a.out.is_some() && !a.once {
        return Err("--out requires --once".into());
    }
    if a.export.is_some() && !a.once {
        // Plain GUI mode silently ignored --export before.
        return Err("--export requires --once".into());
    }
    if a.help || a.list_sources || a.list_views {
        // List/help modes apply no filter/source/view/theme flags.
        for flag in [
            "--sample", "--view", "--locale", "--theme", "--source", "--query", "--level",
            "--export", "--out", "--limit",
        ] {
            if has(flag) {
                return Err(format!("{flag} is not applied by this mode; remove it"));
            }
        }
    }
    if a.once {
        for flag in ["--theme", "--locale", "--render"] {
            if has(flag) {
                return Err(format!("{flag} is not applied with --once; remove it"));
            }
        }
    }
    if a.render.is_some() {
        for flag in ["--export", "--out"] {
            if has(flag) {
                return Err(format!("{flag} is not applied with --render; remove it"));
            }
        }
    }
    if a.sample {
        // Sample isolation: a saved view or explicit source
        // would load real logs into a demo render/export.
        for flag in ["--view", "--source"] {
            if has(flag) {
                return Err(format!(
                    "{flag} cannot be combined with --sample (sample data only)"
                ));
            }
        }
    }
    if a.view.is_some() {
        // A saved view defines source+filter; combining it with
        // explicit overrides is ambiguous, never silently merged.
        for flag in ["--source", "--query", "--level"] {
            if has(flag) {
                return Err(format!(
                    "{flag} cannot be combined with --view (the view defines it)"
                ));
            }
        }
    }
    Ok(a)
}

pub const HELP: &str = "\
Crabby Event Viewer - system logs on the Crabby UI engine

Usage: crabby-eventviewer [--theme light|dark|glass] [--render out.png]
                          [--once] [--list-sources] [--source <id>]
                          [--query <text>] [--level <level>]
                          [--export text|csv|json] [--out <path>]
                          [--limit <n>] [--sample]

  --theme <name>   Start in Light, Dark or Glass (default: glass;
                   env CRABBY_EV_THEME works too)
  --render <path>  Render one frame headlessly to a new PNG file
                   and exit; refuses to overwrite an existing
                   path (env CRABBY_EV_RENDER works too)
  --once           Print matching events to stdout and exit
  --list-sources   List discovered log sources and exit
  --source <id>    Source id from --list-sources (default: journal
                   when available, else the first readable source)
  --query <text>   Only events matching this text
  --level <level>  Minimum level: debug|info|warning|error|critical
  --export <fmt>   Export matching events (with --once) as
                   text, csv or json; --out writes to a new
                   owner-only file and refuses to overwrite an
                   existing path (including a symlink)
  --limit <n>      Most recent events to load (default 2000)
  --locale <code>  UI language: en|fr|de|es (env CRABBY_EV_LOCALE)
  --view <name>    Apply a saved view (see --list-views)
  --list-views     List saved views and exit
  --sample         Preview with clearly labelled sample data
                   (visual QA / demos; never the default)
  --help           This text

Modes are exclusive: --help, --list-sources, --list-views,
--once and --render cannot be combined, --out requires --once,
and flags a mode would not apply are refused. Unknown --source
or --view values are errors in every mode.

In the window: click a source, toggle levels, type to search,
Up/Down select, Ctrl+E export, F5 refresh. Clearing only ever
clears the in-memory view, after confirmation; system logs are
never truncated.
";

// ---------- PNG writer (stored zlib blocks, no dependencies) ----------

fn crc32(data: &[u8]) -> u32 {
    foundation::checksum::crc32(data)
}

fn adler32(data: &[u8]) -> u32 {
    foundation::checksum::adler32(data)
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    // CRC over kind+data without copying the chunk.
    let mut crc = 0xffff_ffffu32;
    for &b in kind.iter().chain(data.iter()) {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

/// Encode an ARGB framebuffer (`0xAARRGGBB`) as an RGB PNG using
/// stored (uncompressed) zlib blocks. Larger than a compressed
/// PNG but dependency-free and readable by every decoder; this is
/// for headless screenshots, not shipped assets.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    // Hostile dimensions must not overflow capacity arithmetic or
    // OOM: refuse oversized frames with an empty encoding.
    // Same dimension caps the render validator enforces: the
    // encoder must not mint a PNG its own writer then refuses.
    if width == 0 || height == 0 || width > 16_384 || height > 16_384 {
        return Vec::new();
    }
    let (w, h) = (width as usize, height as usize);
    let Some(raw_len) = h.checked_mul(
        1usize
            .checked_add(w.checked_mul(3).unwrap_or(usize::MAX))
            .unwrap_or(usize::MAX),
    ) else {
        return Vec::new();
    };
    // Exact pixel slice: short slices were silently padded
    // with invented black pixels.
    if pixels.len() != w.checked_mul(h).unwrap_or(usize::MAX) {
        return Vec::new();
    }
    // Reserve room for zlib stored-block + chunk overhead so
    // the finished PNG stays within the validator's 64 MiB cap.
    if raw_len > 64 * 1024 * 1024 - 1024 * 1024 {
        return Vec::new();
    }
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..h {
        raw.push(0); // filter: none
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            raw.extend_from_slice(&[
                ((px >> 16) & 0xff) as u8,
                ((px >> 8) & 0xff) as u8,
                (px & 0xff) as u8,
            ]);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65_535).peekable();
    while let Some(chunk) = chunks.next() {
        zlib.push(if chunks.peek().is_none() { 1 } else { 0 });
        zlib.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        zlib.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    if raw.is_empty() {
        zlib.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_from_priority_and_names() {
        assert_eq!(Level::from_syslog_priority(0), Level::Critical);
        assert_eq!(Level::from_syslog_priority(3), Level::Error);
        assert_eq!(Level::from_syslog_priority(4), Level::Warn);
        assert_eq!(Level::from_syslog_priority(6), Level::Info);
        assert_eq!(Level::from_syslog_priority(7), Level::Debug);
        assert_eq!(Level::parse("warning"), Some(Level::Warn));
        assert_eq!(Level::parse("nope"), None);
        let s = LevelSet::at_least(Level::Warn);
        assert!(!s.contains(Level::Info) && s.contains(Level::Critical));
        let mut t = LevelSet::all();
        t.toggle(Level::Debug);
        assert!(!t.contains(Level::Debug) && !t.is_all());
    }

    #[test]
    fn infer_level_keywords() {
        assert_eq!(infer_level("kernel panic - not syncing"), Level::Critical);
        assert_eq!(infer_level("Failed to start backup.service"), Level::Error);
        assert_eq!(infer_level("connection timeout, retrying"), Level::Warn);
        assert_eq!(infer_level("Started Daily Cleanup."), Level::Info);
        assert_eq!(infer_level("debug: cache warm"), Level::Debug);
    }

    #[test]
    fn epoch_formatting() {
        assert_eq!(format_epoch_utc(0), "1970-01-01 00:00:00 UTC");
        // 2026-12-15 21:33:33 UTC
        assert_eq!(format_epoch_utc(1_797_370_413), "2026-12-15 21:33:33 UTC");
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn journal_json_parse() {
        let text = concat!(
            r#"{"__REALTIME_TIMESTAMP":"1797370413000000","PRIORITY":"6","_SYSTEMD_UNIT":"systemd-journald.service","_PID":"1","MESSAGE":"Started Journal Service."}"#,
            "\n",
            r#"{"__REALTIME_TIMESTAMP":"1797370414000000","PRIORITY":"3","SYSLOG_IDENTIFIER":"sshd","SYSLOG_PID":"1934","MESSAGE":"error: \"auth\" failed\nsecond line"}"#,
            "\n",
            r#"{"PRIORITY":"4","_COMM":"kernel","MESSAGE":[119,97,114,110,105,110,103]}"#,
            "\nnot json\n",
        );
        let events = parse_journal_json(text, "journal");
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].provider, "systemd-journald.service");
        assert_eq!(events[0].pid, Some(1));
        assert_eq!(events[0].level, Level::Info);
        assert_eq!(events[0].time, "2026-12-15 21:33:33 UTC");
        assert_eq!(events[1].level, Level::Error);
        assert_eq!(events[1].message, "error: \"auth\" failed\nsecond line");
        assert_eq!(events[2].level, Level::Warn);
        assert_eq!(events[2].message, "warning", "byte-array MESSAGE decoded");
        assert_eq!(events[2].provider, "kernel");
    }

    #[test]
    fn syslog_classic_iso_and_fallback() {
        let e = parse_syslog_line(
            "Dec 15 21:33:33 myhost sshd[1934]: Accepted publickey for user",
            "file:/var/log/auth.log",
            0,
        );
        assert_eq!(e.provider, "sshd");
        assert_eq!(e.pid, Some(1934));
        assert_eq!(e.message, "Accepted publickey for user");
        assert_eq!(e.time, "Dec 15 21:33:33");

        let padded = parse_syslog_line(
            "Dec  5 08:02:11 myhost cron: job finished",
            "file:/var/log/syslog",
            1,
        );
        assert_eq!(padded.provider, "cron");
        assert_eq!(padded.message, "job finished");

        let iso = parse_syslog_line(
            "2026-12-15T21:33:33.123+00:00 myhost systemd[1]: Started Cleanup.",
            "file:/var/log/syslog",
            2,
        );
        assert_eq!(iso.provider, "systemd");
        assert_eq!(iso.pid, Some(1));
        assert_eq!(iso.time, "2026-12-15 21:33:33");
        assert!(iso.sort_key > e.sort_key || iso.sort_key != e.sort_key);

        let plain = parse_syslog_line("something failed badly", "file:/x", 3);
        assert_eq!(plain.level, Level::Error);
        assert_eq!(plain.message, "something failed badly");
        assert!(plain.provider.is_empty());
    }

    #[test]
    fn proof116_syslog_pid_canonical() {
        for bad in [
            "Dec 15 21:33:33 myhost sshd[+1934]: Accepted",
            "Dec 15 21:33:33 myhost sshd[01934]: Accepted",
            "Dec 15 21:33:33 myhost sshd[1934]]: Accepted",
            "Dec 15 21:33:33 myhost sshd[1934: Accepted",
            "Dec 15 21:33:33 myhost [1934]: Accepted",
        ] {
            let e = parse_syslog_line(bad, "file:/x", 0);
            assert_eq!(e.pid, None, "{bad}");
        }
        let ok = parse_syslog_line("Dec 15 21:33:33 myhost sshd[1934]: Accepted", "file:/x", 0);
        assert_eq!(ok.pid, Some(1934));
        assert_eq!(ok.provider, "sshd");
    }

    #[test]
    fn dmesg_parse() {
        let events = parse_dmesg(
            "[    0.000000] Linux version 6.8.0\n[  123.456789] usb 1-2: new device\n[Tue Dec 15 21:33:33 2026] thermal: warning threshold\nplain line\n",
            "dmesg",
        );
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].provider, "kernel");
        assert_eq!(events[1].time, "+123.5s since boot");
        assert_eq!(events[2].level, Level::Warn);
        assert_eq!(events[3].message, "plain line");
    }

    #[test]
    fn filter_query_and_counts() {
        let events = sample_events();
        let all = query_events(&events, &Filter::default());
        assert_eq!(all.len(), events.len());
        assert!(
            all[0].sort_key >= all[all.len() - 1].sort_key,
            "newest first"
        );

        let errors = Filter {
            levels: LevelSet::at_least(Level::Error),
            ..Default::default()
        };
        let rows = query_events(&events, &errors);
        assert!(rows.iter().all(|e| e.level >= Level::Error));
        assert!(rows.len() >= 4);

        let q = Filter {
            query: "SSHD".into(),
            ..Default::default()
        };
        assert_eq!(query_events(&events, &q).len(), 4);

        let counts = level_counts(&events);
        assert_eq!(counts.iter().map(|(_, n)| n).sum::<usize>(), events.len());
        assert!(counts[3].1 >= 3, "sample has errors: {counts:?}");
    }

    #[test]
    fn export_formats_escape() {
        let mut e = sample_events().remove(0);
        e.message = "a, \"quoted\"\nline".into();
        let rows = vec![&e];
        let csv = export_events(&rows, ExportFormat::Csv);
        assert!(csv.starts_with("time,level,source,provider,pid,message\n"));
        assert!(csv.contains("\"a, \"\"quoted\"\"\nline\""), "{csv}");
        let json = export_events(&rows, ExportFormat::Json);
        assert!(json.contains("\\\"quoted\\\"\\nline"), "{json}");
        assert!(json.starts_with("[\n") && json.ends_with("]\n"));
        let text = export_events(&rows, ExportFormat::Text);
        assert!(text.contains("[Info] systemd[1]:"), "{text}");
        assert_eq!(export_events(&[], ExportFormat::Text), "");
        assert_eq!(ExportFormat::parse("JSON"), Some(ExportFormat::Json));
        // Formula injection: attacker-controlled log text.
        e.message = "=cmd|calc".into();
        let csv = export_events(&[&e], ExportFormat::Csv);
        assert!(csv.contains("'=cmd|calc"), "{csv}");
        // Whitespace-prefixed formulas: importers that trim
        // leading space/tab/CR must still see inert text, and
        // the field stays quoted so the whitespace survives.
        for evil in [" =cmd", "\t=cmd", "\r=cmd", "  @SUM(A1)", "\t+2+2"] {
            e.message = evil.into();
            let csv = export_events(&[&e], ExportFormat::Csv);
            assert!(csv.contains(&format!("\"'{evil}\"")), "{evil:?} in {csv:?}");
        }
        // Embedded CR is quoted, never a bare record split.
        e.message = "a\rb".into();
        let csv = export_events(&[&e], ExportFormat::Csv);
        assert!(csv.contains("\"a\rb\""), "{csv:?}");
    }

    #[test]
    fn clear_is_gated() {
        let mut events = sample_events();
        assert!(clear_view(&mut events, false).is_err());
        assert!(!events.is_empty(), "unconfirmed clear changed nothing");
        let n = clear_view(&mut events, true).unwrap();
        assert!(n > 0 && events.is_empty());

        let src = Source::new(
            "journal",
            "System journal",
            SourceKind::Journal,
            "journalctl",
        );
        let err = request_clear_system_logs(&src, true).unwrap_err();
        assert!(err.contains("never truncates system logs"), "{err}");
    }

    #[test]
    fn agent_api_permissions_and_audit() {
        let mut api = AgentApi::with_data(
            vec![Permission::ReadLogs, Permission::ReadAudit],
            vec![sample_source()],
            sample_events(),
        );
        assert_eq!(api.list_sources().unwrap().len(), 1);
        let rows = api
            .query(
                &Filter {
                    levels: LevelSet::at_least(Level::Warn),
                    ..Default::default()
                },
                5,
            )
            .unwrap();
        assert_eq!(rows.len(), 5);
        // No ExportLogs / ClearView permission: denied and audited.
        assert!(api.export(ExportFormat::Csv, &Filter::default()).is_err());
        assert!(api.clear_view(true).is_err());
        assert!(api.clear_system_logs("sample", true).is_err());
        assert_eq!(api.audit_log().unwrap().len(), 5);
        let audit = api.audit_text().unwrap();
        assert!(audit.contains("ALLOW list_sources"), "{audit}");
        assert!(audit.contains("DENY  export"), "{audit}");
        assert!(audit.contains("DENY  clear_system_logs"), "{audit}");
        // Query text itself is never written to the audit log.
        let _ = api.query(
            &Filter {
                query: "hunter2-secret".into(),
                ..Default::default()
            },
            5,
        );
        assert!(!api.audit_text().unwrap().contains("hunter2-secret"));

        // With permissions, export + clear work; system clear still gated.
        let mut api = AgentApi::with_data(
            vec![
                Permission::ReadLogs,
                Permission::ExportLogs,
                Permission::ClearView,
                Permission::ClearSystemLogs,
            ],
            vec![sample_source()],
            sample_events(),
        );
        assert!(api
            .export(ExportFormat::Json, &Filter::default())
            .unwrap()
            .contains("\"level\""));
        assert!(api.clear_system_logs("sample", true).is_err());
        assert!(
            api.clear_view(false).is_err(),
            "confirmation still required"
        );
        assert!(api.clear_view(true).unwrap() > 0);
        assert!(api.events().map(|e| e.is_empty()).unwrap_or(false));
        assert!(api.load("nope", 10).is_err());
    }

    #[test]
    fn log_file_discovery_skips_rotated_and_binary() {
        let dir = std::env::temp_dir().join(format!("crabby-ev-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for name in [
            "syslog",
            "auth.log",
            "syslog.1",
            "syslog.gz",
            "wtmp",
            "kern.log.2",
        ] {
            std::fs::write(dir.join(name), "Dec 15 21:33:33 host cron: hi\n").unwrap();
        }
        let sources = discover_log_files(&dir);
        let labels: Vec<&str> = sources.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(labels, vec!["auth.log", "syslog"]);
        let events = load_source(&sources[1], 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].provider, "cron");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unavailable_source_is_honest() {
        let mut s = Source::new(
            "win:System",
            "System log",
            SourceKind::WindowsEventLog,
            "Windows Event Log channel (wevtapi EvtQuery)",
        );
        s.available = false;
        s.note = "Stub: needs wevtapi".into();
        assert_eq!(load_source(&s, 10).unwrap_err(), "Stub: needs wevtapi");
    }

    #[test]
    fn args_parse() {
        let a = parse_args(
            [
                "--once",
                "--query",
                "sshd",
                "--level",
                "warning",
                "--export",
                "csv",
                "--limit=50",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert!(a.once);
        assert_eq!(a.query, "sshd");
        assert_eq!(a.min_level, Some(Level::Warn));
        assert_eq!(a.export, Some(ExportFormat::Csv));
        assert_eq!(a.limit, 50);
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--level", "loud"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--limit", "0"].into_iter().map(String::from)).is_err());
    }

    #[test]
    fn png_encoder_structure() {
        let png = encode_png_argb(&[0xffff_0000, 0xff00_ff00, 0xff00_00ff, 0xff12_3456], 2, 2);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert_eq!(&png[12..16], b"IHDR");
        assert!(png.windows(4).any(|w| w == b"IDAT"));
        assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn live_discovery_smoke() {
        let sources = discover_sources();
        assert!(!sources.is_empty());
        // Whatever is available must either load or explain itself.
        for s in sources.iter().filter(|s| s.available) {
            match load_source(s, 5) {
                Ok(_) => {}
                Err(e) => assert!(!e.is_empty(), "{} failed silently", s.id),
            }
        }
    }
}

#[cfg(test)]
mod chunk3_audit_tests {
    use super::*;
    #[test]
    fn audit_cap_dropped_and_monotonic_seq() {
        let mut api = AgentApi::with_data(vec![Permission::ReadAudit], vec![], vec![]);
        let long = "z".repeat(5000);
        for _ in 0..(AUDIT_CAP + 4) {
            api.record("act", long.clone(), true);
        }
        // Snapshots predate their own audit entry.
        let log = api.audit_log().unwrap();
        assert_eq!(log.len(), AUDIT_CAP);
        assert_eq!(log[0].seq, 5);
        assert_eq!(log.last().unwrap().seq, (AUDIT_CAP + 4) as u64);
        assert!(log[0].detail.chars().count() <= AUDIT_FIELD_CAP);
        assert!(api
            .audit_text()
            .unwrap()
            .contains("5 older audit entries dropped"));
        assert_eq!(api.audit_dropped().unwrap(), 6);
    }
}

#[cfg(test)]
mod chunk3_defect_tests {
    #[test]
    fn civil_from_days_clamped() {
        assert_eq!(super::civil_from_days(i64::MAX), (9999, 12, 31));
        assert_eq!(super::civil_from_days(i64::MIN), (0, 1, 1));
        assert!(super::format_epoch_utc(i64::MAX).starts_with("9999-12-31"));
    }
    #[test]
    fn proof38_journal_json_strict_escapes_and_numbers() {
        // Invalid escape is malformed JSON: the record is
        // rejected, never identity-laundered. Lone surrogate
        // does not eat following text.
        assert!(super::parse_journal_json(r#"{"MESSAGE":"a\qb"}"#, "j").is_empty());
        let e = super::parse_journal_json(r#"{"MESSAGE":"\ud83dhello!"}"#, "j");
        assert_eq!(e[0].message, "\u{fffd}hello!");
        let e = super::parse_journal_json(r#"{"MESSAGE":"\ud83d\ude00"}"#, "j");
        assert_eq!(e[0].message, "\u{1f600}");
        // Non-canonical priority/pid/timestamp never parse into
        // identity; priority/timestamp are marked in the message.
        let e = super::parse_journal_json(
            r#"{"PRIORITY":"+3","_PID":"001","__REALTIME_TIMESTAMP":"+1797370413000000","MESSAGE":"x"}"#,
            "j",
        );
        assert_eq!(e[0].level, super::Level::Info);
        assert_eq!(e[0].pid, None);
        assert_eq!(e[0].time, "");
        assert!(
            e[0].message.contains("[invalid PRIORITY]"),
            "{}",
            e[0].message
        );
        assert!(
            e[0].message.contains("[invalid timestamp]"),
            "{}",
            e[0].message
        );
        assert_eq!(super::sanitize_untrusted("a\u{200b}b\u{2060}c", 99), "abc");
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    #[test]
    fn proof55_syslog_time_strict() {
        // Invalid ISO date/time must fall back, not mint a sort key.
        let e = parse_syslog_line("2026-99-99T21:33:33 host unit: boom error", "s", 7);
        assert_eq!(e.sort_key, 7);
        let e = parse_syslog_line("2026-12-15T-1:33:33 host unit: boom", "s", 7);
        assert_eq!(e.sort_key, 7);
        let e = parse_syslog_line("Dec 99 21:33:33 host unit: boom", "s", 7);
        assert_eq!(e.sort_key, 7);
        let e = parse_syslog_line("Feb 30 21:33:33 host unit: boom", "s", 7);
        assert_eq!(e.sort_key, 7);
    }
    #[test]
    fn proof55_dmesg_and_journal_strict() {
        for bad in ["[NaN] boom", "[inf] boom", "[-5.0] boom", "[1e30] boom"] {
            let ev = parse_dmesg(bad, "k");
            assert_eq!(ev[0].sort_key, 0, "{bad}");
            assert!(!ev[0].time.contains("since boot"), "{bad} {}", ev[0].time);
        }
        // Duplicate keys anywhere reject the record.
        let line = "{\"MESSAGE\":\"m\",\"PRIORITY\":\"6\",\"PRIORITY\":\"0\"}";
        assert!(parse_journal_json(line, "j").is_empty());
        // Byte-array MESSAGE with invalid entries rejects.
        let line = "{\"MESSAGE\":[104,999,105],\"PRIORITY\":\"6\"}";
        assert!(parse_journal_json(line, "j").is_empty());
    }
}

#[cfg(test)]
mod proof90_tests {
    use super::*;
    #[test]
    fn proof90_sanitize_and_iso_offset_strict() {
        assert_eq!(
            sanitize_untrusted(
                "a\u{034f}b\u{17b4}c\u{2061}d\u{2800}e\u{fe0f}f\u{e0100}g",
                99
            ),
            "abcdefg"
        );
        assert!(winmac::parse_iso8601_epoch("2026-12-15T21:33:33+14:00").is_some());
        assert!(winmac::parse_iso8601_epoch("2026-12-15T21:33:33-12:00").is_some());
        assert_eq!(
            winmac::parse_iso8601_epoch("2026-12-15T21:33:33-12:01"),
            None
        );
        assert_eq!(
            winmac::parse_iso8601_epoch("2026-12-15T21:33:33-12:59"),
            None
        );
    }
    #[test]
    fn proof90_saved_view_no_silent_repair() {
        use saved_views::{parse_views, SavedView, MAX_FIELD};
        assert!(SavedView::new(
            "Ok",
            Some("s".repeat(MAX_FIELD + 1)),
            Filter::default(),
            analytics::EventSort::Newest
        )
        .is_err());
        assert!(SavedView::new(
            "bad\u{034f}name",
            None,
            Filter::default(),
            analytics::EventSort::Newest
        )
        .is_err());
        assert!(SavedView::new(
            "Ok",
            None,
            Filter {
                from_key: Some(10),
                to_key: Some(9),
                ..Default::default()
            },
            analytics::EventSort::Newest
        )
        .is_err());
        assert!(SavedView::new(
            "Ok",
            None,
            Filter {
                levels: LevelSet(32),
                ..Default::default()
            },
            analytics::EventSort::Newest
        )
        .is_err());
        let (views, skipped) = parse_views("[view]\nname=Ok\nlevels=99\n");
        assert!(views.is_empty() && skipped == 1, "{views:?} {skipped}");
    }
    #[test]
    fn proof90_csv_import_bounds() {
        let hdr = "time,level,source,provider,pid,message\n";
        let big = format!("{hdr}t,Info,s,p,5,{}\n", "x".repeat(70_000));
        assert!(retention::import_events_csv(&big).is_err());
        assert!(retention::import_events_csv(&format!("{hdr}t,Info,s,p,5,ok\n")).is_ok());
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert_eq!(sanitize_untrusted(&format!("a{c}b"), 80), "ab", "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof150_tests {
    use super::*;
    #[test]
    fn proof150_journal_exact_line_and_raw_literals() {
        // Padded / CRLF journal lines are not exporter output (mac parity).
        assert!(parse_journal_json(" {\"MESSAGE\":\"hi\"}\n", "j").is_empty());
        assert!(parse_journal_json("{\"MESSAGE\":\"hi\"} \n", "j").is_empty());
        assert!(parse_journal_json("{\"MESSAGE\":\"hi\"}\r\n", "j").is_empty());
        assert_eq!(parse_journal_json("{\"MESSAGE\":\"hi\"}\n", "j").len(), 1);
        // Malformed raw literals mint no message identity.
        for v in ["truely", "01", "+1", "1.", ".5", "NaN", "undefined"] {
            let ev = parse_journal_json(&format!("{{\"MESSAGE\":{v}}}\n"), "j");
            assert!(ev.iter().all(|e| e.message.is_empty()), "{v}: {ev:?}");
        }
        // Numeric MESSAGE is malformed journal output: rejected,
        // never coerced into log identity.
        assert!(parse_journal_json("{\"MESSAGE\":42}\n", "j").is_empty());
        assert!(parse_journal_json("{\"MESSAGE\":true}\n", "j").is_empty());
    }
    #[test]
    fn proof150_json_bracket_mismatch_mints_nothing() {
        // Mismatched nested brackets are malformed JSON, not a value.
        for line in [
            "{\"MESSAGE\":\"hi\",\"X\":[}]}\n",
            "{\"MESSAGE\":\"hi\",\"X\":{]}\n",
            "{\"X\":[}],\"MESSAGE\":\"hi\"}\n",
        ] {
            let ev = parse_journal_json(line, "j");
            assert!(ev.iter().all(|e| e.message.is_empty()), "{line}: {ev:?}");
            let ev =
                crate::winmac::parse_mac_log_ndjson(&line.replace("MESSAGE", "eventMessage"), "m");
            assert!(
                ev.iter().all(|e| e.message.is_empty()),
                "mac {line}: {ev:?}"
            );
        }
    }
}

#[cfg(test)]
mod hardening_resume1_tests {
    use super::*;

    #[test]
    fn iso_syslog_non_ascii_time_falls_back_not_panics() {
        // 'é' occupies bytes 18..20, so the old &line[11..19]
        // slice split it and panicked.
        let e = parse_syslog_line("2026-12-15T1234567é rest", "file:/x", 7);
        assert_eq!(e.sort_key, 7, "fallback event: {e:?}");
        assert!(e.time.is_empty(), "{e:?}");
        assert!(e.message.contains("1234567é"), "{e:?}");
        // Non-digit / non-colon in any fixed time position, and
        // non-digit date positions, likewise fall back.
        for bad in [
            "2026-12-15T21:33:3é host unit: boom",
            "2026-12-15T21x33:33 host unit: boom",
            "2026-12-15T21:33x33 host unit: boom",
            "202é-12-15T21:33:33 host unit: boom",
            "2026-12-15 21:33:33é host unit: boom",
        ] {
            let e = parse_syslog_line(bad, "file:/x", 3);
            // The last case has a valid HH:MM:SS prefix; the 'é'
            // is in the rest, so it may parse — but never panic
            // and never mint a time from a split char.
            assert!(
                e.sort_key == 3 || e.time == "2026-12-15 21:33:33",
                "{bad}: {e:?}"
            );
        }
        // A well-formed ISO line still parses.
        let ok = parse_syslog_line("2026-12-15T21:33:33 host unit: boom", "file:/x", 0);
        assert_eq!(ok.time, "2026-12-15 21:33:33");
        assert_eq!(ok.provider, "unit");
    }

    #[cfg(unix)]
    #[test]
    fn run_capture_truncation_is_an_error_not_silent_ok() {
        // >8 MiB of stdout: previously Ok(partial text).
        let err = run_capture("sh", &["-c", "head -c 9000000 /dev/zero | tr '\\0' x"]).unwrap_err();
        assert!(err.contains("truncated"), "{err}");
        // Small output still succeeds.
        assert_eq!(run_capture("sh", &["-c", "printf hi"]).unwrap(), "hi");
    }
}

#[cfg(test)]
mod hardening_resume2_tests {
    use super::*;

    #[test]
    fn plain_log_terminal_injection_neutralised() {
        let e = parse_syslog_line(
            "Dec 15 21:33:33 host unit: \u{1b}]52;c;evil\u{7}\u{1b}[2J\rforged \u{202e}line",
            "file:/x",
            0,
        );
        for field in [&e.message, &e.raw, &e.provider] {
            assert!(!field.contains('\u{1b}'), "{field:?}");
            assert!(!field.contains('\r'), "{field:?}");
            assert!(!field.contains('\u{202e}'), "{field:?}");
        }
        let d = parse_dmesg("[ 1.0] \u{1b}[31mred\rforged", "dmesg");
        assert!(!d[0].message.contains('\u{1b}') && !d[0].message.contains('\r'));
        // Empty journal/mac objects mint no event.
        assert!(parse_journal_json("{}\n{\"PRIORITY\":\"0\"}\n", "j").is_empty());
        assert!(crate::winmac::parse_mac_log_ndjson("{}\n{}\n", "m").is_empty());
        // Text export cannot forge lines; CSV BOM-formula guarded.
        let mut ev = sample_events().remove(0);
        ev.message = "one\ntwo\u{1b}[2J".into();
        let text = export_events(&[&ev], ExportFormat::Text);
        assert_eq!(text.lines().count(), 1, "{text:?}");
        ev.message = "\u{feff}=cmd".into();
        let csv = export_events(&[&ev], ExportFormat::Csv);
        assert!(csv.contains("'"), "{csv:?}");
        assert!(!csv.contains('\u{feff}'), "{csv:?}");
    }

    #[test]
    fn agent_export_and_events_require_read() {
        let mut api = AgentApi::with_data(
            vec![Permission::ExportLogs],
            vec![sample_source()],
            sample_events(),
        );
        assert!(api.export(ExportFormat::Text, &Filter::default()).is_err());
        assert!(api.events().is_err());
        let mut api = AgentApi::with_data(
            vec![Permission::ReadLogs, Permission::ExportLogs],
            vec![sample_source()],
            sample_events(),
        );
        assert!(api.export(ExportFormat::Text, &Filter::default()).is_ok());
        assert!(api.events().map(|e| !e.is_empty()).unwrap_or(false));
    }

    #[test]
    fn argv_value_cap_and_png_dims_and_limit() {
        let big = "x".repeat(9000);
        assert!(parse_args(["--query".to_string(), big].into_iter()).is_err());
        assert!(parse_args(["--limit".to_string(), "100000".to_string()].into_iter()).is_err());
        assert!(encode_png_argb(&[], u32::MAX, u32::MAX).is_empty());
        assert!(!encode_png_argb(&[0xff000000], 1, 1).is_empty());
    }

    #[test]
    fn fingerprint_redacts_sensitive_values() {
        let fp =
            crate::correlation::fingerprint("login password=hunter2 token=abc123 user=bob failed");
        assert!(!fp.contains("hunter"), "{fp}");
        assert!(!fp.contains("abc123"), "{fp}");
    }

    #[test]
    fn csv_import_caps_during_parse_and_json_shape() {
        let commas = ",".repeat(200_000);
        assert!(crate::retention::import_events_csv(&commas).is_err());
        assert!(crate::retention::import_events_json("").is_err());
        assert!(crate::retention::import_events_json("[]\ntrailing").is_err());
        assert!(crate::retention::import_events_json("[\n]\n").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn render_hardlink_refused_victim_intact() {
        let dir = std::env::temp_dir().join(format!("ev-render2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.png");
        std::fs::write(&victim, b"keep").unwrap();
        let link = dir.join("link.png");
        std::fs::hard_link(&victim, &link).unwrap();
        assert!(write_render_png(
            link.to_str().unwrap(),
            &encode_png_argb(&[0xff00_0000], 1, 1)
        )
        .is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod audit_resume1_tests {
    use super::*;

    fn parse(v: &[&str]) -> Result<Args, String> {
        parse_args(v.iter().map(|s| s.to_string()))
    }

    #[test]
    fn cli_mode_exclusivity_and_no_raw_echo() {
        for bad in [
            vec!["--once", "--render", "x.png"],
            vec!["--once", "--list-views"],
            vec!["--list-sources", "--list-views"],
            vec!["--list-views", "--source", "journal"],
            vec!["--help", "--once"],
            vec!["--out", "x.txt"],
            vec!["--render", "x.png", "--export", "csv"],
            vec!["--once", "--theme", "dark"],
            vec!["--once", "--view", "v", "--query", "q"],
            vec!["--once", "--view", "v", "--source", "journal"],
            vec!["--list-sources", "--limit", "5"],
        ] {
            assert!(parse(&bad).is_err(), "{bad:?}");
        }
        // Applied combinations still parse.
        assert!(parse(&["--once", "--view", "v", "--export", "csv", "--out", "x"]).is_ok());
        assert!(parse(&["--render", "x.png", "--view", "v", "--theme", "dark"]).is_ok());
        assert!(parse(&["--theme", "dark"]).is_ok());
        // Errors never echo raw values.
        let err = parse(&["--theme", "evil\u{1b}[2Jsecret"]).unwrap_err();
        assert!(!err.contains("secret") && !err.contains('\u{1b}'), "{err}");
        let err = parse(&["--bogus-secret-flag"]).unwrap_err();
        assert!(!err.contains("secret"), "{err}");
        let err = parse(&["--limit", "99999secret"]).unwrap_err();
        assert!(!err.contains("secret"), "{err}");
    }

    #[test]
    fn with_data_views_unbound_and_audit_gated() {
        let mut api = AgentApi::with_data(
            vec![
                Permission::ReadLogs,
                Permission::ClearView,
                Permission::ExportLogs,
            ],
            vec![sample_source()],
            sample_events(),
        );
        let view = SavedView::new("v", None, Filter::default(), EventSort::Newest).unwrap();
        // Injected API must not persist over the default file.
        assert!(api.save_view(view).is_err());
        assert!(api.delete_view("v").is_err());
        assert!(api.list_views().unwrap().is_empty());
        // Audit access denied without ReadAudit, denial audited.
        assert!(api.audit_log().is_err());
        assert!(api.audit_text().is_err());
        assert!(api.audit_dropped().is_err());
        // Successful events() is audited.
        let before = api.audit.len();
        assert!(!api.events().unwrap().is_empty());
        assert_eq!(api.audit.len(), before + 1);
        assert_eq!(api.audit.last().unwrap().action, "events");
        assert!(api.audit.last().unwrap().allowed);
        // Unknown ids: shape-only in error and audit.
        let err = api.load("secret\u{1b}[2Jid", 10).unwrap_err();
        assert!(!err.contains("secret"), "{err}");
        assert!(!api.audit.last().unwrap().detail.contains("secret"));
        let err = api.apply_view("secret-view", 10).unwrap_err();
        assert!(!err.contains("secret"), "{err}");
        // With ReadAudit, audit reads succeed.
        let mut api = AgentApi::with_data(
            vec![Permission::ReadAudit],
            vec![sample_source()],
            sample_events(),
        );
        assert!(api.audit_log().is_ok());
        assert!(api.audit_text().is_ok());
        assert_eq!(api.audit_dropped().unwrap(), 0);
    }

    #[test]
    fn duplicate_source_ids_refused() {
        let mut api = AgentApi::with_data(
            vec![Permission::ReadLogs],
            vec![sample_source(), sample_source()],
            vec![],
        );
        assert!(api.list_sources().is_err());
        assert!(api.load("sample", 10).is_err());
        assert!(validate_source_ids(&[sample_source(), sample_source()]).is_err());
    }

    #[test]
    fn load_source_id_kind_detail_consistency() {
        let mk = |id: &str, kind: SourceKind, detail: &str| Source {
            id: id.into(),
            label: "x".into(),
            kind,
            detail: detail.into(),
            available: true,
            note: String::new(),
        };
        // Relabelled path as journal, malformed windows channel,
        // file id/detail mismatch, relative path: all refuse.
        assert!(load_source(&mk("file:/etc/passwd", SourceKind::Journal, "x"), 5).is_err());
        assert!(load_source(&mk("win:Bogus", SourceKind::WindowsEventLog, "x"), 5).is_err());
        assert!(load_source(&mk("win:", SourceKind::WindowsEventLog, "x"), 5).is_err());
        assert!(load_source(
            &mk("file:/var/log/syslog", SourceKind::LogFile, "/etc/passwd"),
            5
        )
        .is_err());
        assert!(load_source(
            &mk("file:relative.log", SourceKind::LogFile, "relative.log"),
            5
        )
        .is_err());
        assert!(load_source(&mk("journal", SourceKind::LogFile, "journal"), 5).is_err());
        assert!(load_source(&mk("crabby:none", SourceKind::CrabbyLog, "none found"), 5).is_err());
        // Consistent sample still loads.
        assert!(load_source(&sample_source(), 5).is_ok());
    }

    #[test]
    fn csv_placeholder_collision_and_final_probe() {
        let mut e = sample_events().remove(0);
        e.message = "a\u{e000}b\rc".into();
        let csv = export_events(&[&e], ExportFormat::Csv);
        assert!(csv.contains("a\u{e000}b\rc"), "{csv:?}");
        // Formula after sanitized-away prefix: probe final value.
        for evil in ["\u{feff}=cmd", "\u{200b}=cmd", "\u{1b}=cmd", "\u{fffd}=cmd"] {
            e.message = evil.into();
            let csv = export_events(&[&e], ExportFormat::Csv);
            assert!(csv.contains("'"), "{evil:?} in {csv:?}");
            assert!(!csv.contains(",'\u{fffd}=") || csv.contains("'"), "{csv:?}");
        }
        e.message = "\u{e000}=cmd".into();
        let csv = export_events(&[&e], ExportFormat::Csv);
        assert!(!csv.contains("\r=cmd"), "placeholder laundering: {csv:?}");
    }

    #[test]
    fn json_escape_c1_bidi_format() {
        let mut e = sample_events().remove(0);
        e.message = "a\u{85}b\u{202e}c\u{2060}d\u{feff}e\u{e0001}f".into();
        let json = export_events(&[&e], ExportFormat::Json);
        for raw in ['\u{85}', '\u{202e}', '\u{2060}', '\u{feff}', '\u{e0001}'] {
            assert!(!json.contains(raw), "{raw:?} raw in {json:?}");
        }
        assert!(json.contains("\\u0085"), "{json}");
        assert!(json.contains("\\u202e"), "{json}");
        assert!(json.contains("\\udb40\\udc01"), "astral pair: {json}");
    }

    #[test]
    fn iso_syslog_offset_epoch_and_structural_provider() {
        let utc = parse_syslog_line(
            "2026-12-15T21:33:33+00:00 myhost systemd[1]: Started.",
            "file:/x",
            0,
        );
        let plus2 = parse_syslog_line(
            "2026-12-15T21:33:33+02:00 myhost systemd[1]: Started.",
            "file:/x",
            0,
        );
        assert_eq!(utc.sort_key - plus2.sort_key, 7200);
        assert_eq!(utc.sort_key, 1_797_370_413);
        assert_eq!(utc.provider, "systemd");
        assert_eq!(utc.pid, Some(1));
        let frac = parse_syslog_line("2026-12-15T21:33:33.123456Z myhost cron: job", "file:/x", 0);
        assert_eq!(frac.sort_key, utc.sort_key);
        assert_eq!(frac.provider, "cron");
        // Malformed offset falls back, never trimmed into place.
        let bad = parse_syslog_line("2026-12-15T21:33:33+99:00 myhost cron: job", "file:/x", 7);
        assert_eq!(bad.sort_key, 7);
        // Colon later in message mints no provider.
        let e = parse_syslog_line(
            "2026-12-15T21:33:33Z myhost something failed: badly",
            "file:/x",
            0,
        );
        assert!(e.provider.is_empty(), "{e:?}");
        assert!(e.message.contains("something failed: badly"), "{e:?}");
        // Hostless provider still works.
        let e = parse_syslog_line("2026-12-15T21:33:33Z sshd[9]: Accepted", "file:/x", 0);
        assert_eq!(e.provider, "sshd");
        assert_eq!(e.pid, Some(9));
    }

    #[test]
    fn journal_siblings_priority_timestamp() {
        // Malformed siblings reject the whole record.
        for line in [
            r#"{"MESSAGE":"hi","X":truely}"#,
            r#"{"MESSAGE":"hi","X":01}"#,
            r#"{"MESSAGE":"hi","X":[999]}"#,
            r#"{"MESSAGE":"hi","X":{"nested":1}}"#,
            r#"{"MESSAGE":"hi","X":"bad\q"}"#,
            r#"{"MESSAGE":"hi","X":1,"X":2}"#,
        ] {
            assert!(parse_journal_json(line, "j").is_empty(), "{line}");
        }
        // Priority out of range marked, read as Info.
        let e = parse_journal_json(r#"{"MESSAGE":"hi","PRIORITY":"99"}"#, "j");
        assert_eq!(e[0].level, Level::Info);
        assert!(
            e[0].message.contains("[invalid PRIORITY]"),
            "{}",
            e[0].message
        );
        let e = parse_journal_json(r#"{"MESSAGE":"hi","PRIORITY":3}"#, "j");
        assert_eq!(e[0].level, Level::Error);
        // Timestamp clamp: display and sort_key agree at max.
        let e = parse_journal_json(
            r#"{"MESSAGE":"hi","__REALTIME_TIMESTAMP":"999999999999999999"}"#,
            "j",
        );
        assert_eq!(e[0].sort_key, 253_402_300_799);
        assert!(e[0].time.starts_with("9999-12-31"), "{}", e[0].time);
    }

    #[test]
    fn dmesg_fallback_only_unknown_option() {
        assert!(is_unknown_option_error(
            "dmesg: unrecognized option '--color=never'"
        ));
        assert!(is_unknown_option_error("dmesg: invalid option -- 'c'"));
        assert!(!is_unknown_option_error(
            "dmesg: read kernel buffer failed: Operation not permitted"
        ));
        assert!(!is_unknown_option_error("dmesg timed out after 15s"));
    }

    #[test]
    fn png_zero_dims_and_discovery_truncation_note() {
        assert!(encode_png_argb(&[], 0, 10).is_empty());
        assert!(encode_png_argb(&[], 10, 0).is_empty());
        let dir = std::env::temp_dir().join(format!("crabby-ev-trunc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..45 {
            std::fs::write(dir.join(format!("log{i:02}.log")), "x\n").unwrap();
        }
        let sources = discover_log_files(&dir);
        assert_eq!(sources.len(), 40);
        assert!(
            sources.last().unwrap().note.contains("discovery truncated"),
            "{:?}",
            sources.last().unwrap().note
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn views_strict_load_and_unchanged_check() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-ev-views-strict-{}-audit1",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join("views.txt");
        // Missing file: empty, unchanged-check passes for empty.
        assert!(load_views_strict(&path).unwrap().is_empty());
        assert!(check_saved_views_unchanged(&path, &[]).is_ok());
        let view = SavedView::new("v", None, Filter::default(), EventSort::Newest).unwrap();
        save_views(&path, std::slice::from_ref(&view)).unwrap();
        assert_eq!(load_views_strict(&path).unwrap(), vec![view.clone()]);
        assert!(check_saved_views_unchanged(&path, &[view]).is_ok());
        // External change since load: save must refuse.
        assert!(check_saved_views_unchanged(&path, &[]).is_err());
        // Malformed block: strict load errors, not partial.
        std::fs::write(&path, "[view]\nname=Ok\nlevels=99\n").unwrap();
        assert!(load_views_strict(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_terminal_caps_and_strips() {
        let out = sanitize_terminal_text("a\u{1b}[2Jb\r\nc\u{202e}d\u{85}e", 100);
        assert_eq!(out, "a[2Jbcde");
        assert_eq!(sanitize_terminal_text("abcdef", 3), "abc");
    }
}

#[cfg(test)]
mod event4_tests {
    use super::*;

    fn ev(id: u64, provider: &str, message: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: 1_700_000_000,
            level: Level::Error,
            source: "sample".into(),
            provider: provider.into(),
            pid: None,
            message: message.into(),
            raw: message.into(),
        }
    }

    #[test]
    fn infer_level_word_boundaries() {
        assert_eq!(infer_level("terror in the fatality report"), Level::Info);
        assert_eq!(infer_level("disk error: failed"), Level::Error);
        assert_eq!(infer_level("fatal crash"), Level::Critical);
    }

    #[test]
    fn load_limit_and_sample_limit_are_honest() {
        let src = sample_source();
        assert!(load_source(&src, 0).is_err());
        assert!(load_source(&src, 20_001).is_err());
        assert_eq!(load_source(&src, 2).unwrap().len(), 2);
    }

    #[test]
    fn validate_source_rejects_proc_and_detail_spoof() {
        let proc_src = Source::new(
            "file:/proc/self/environ",
            "x",
            SourceKind::LogFile,
            "/proc/self/environ",
        );
        assert!(validate_source(&proc_src).is_err());
        let spoof = Source::new("journal", "x", SourceKind::Journal, "/var/log/auth.log");
        assert!(validate_source(&spoof).is_err());
        assert!(validate_source(&sample_source()).is_ok());
    }

    #[test]
    fn sample_cannot_combine_with_view_or_source() {
        let args = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()));
        assert!(args(&["--sample", "--view", "v"]).is_err());
        assert!(args(&["--sample", "--source", "journal"]).is_err());
        assert!(args(&["--sample"]).is_ok());
    }

    #[test]
    fn agent_describe_relabel_and_view_mutation_permissions() {
        let other = Source::new(
            "dmesg",
            "Kernel",
            SourceKind::Dmesg,
            "dmesg (may need permission)",
        );
        let mut api = AgentApi::with_data(
            vec![Permission::ReadLogs, Permission::ClearView],
            vec![sample_source(), other],
            Vec::new(),
        );
        api.load("sample", 5).unwrap();
        assert!(api.describe(&Filter::default(), "dmesg").is_err());
        assert!(api.describe(&Filter::default(), "sample").is_ok());
        // ClearView alone cannot mutate persisted views.
        let mut clear_only = AgentApi::with_data(
            vec![Permission::ClearView],
            vec![sample_source()],
            Vec::new(),
        );
        let view = SavedView::new("v", None, Filter::default(), EventSort::Newest).unwrap();
        assert!(clear_only.save_view(view.clone()).is_err());
        assert!(clear_only.delete_view("v").is_err());
        // Unknown filter source refused.
        let mut f = Filter::default();
        f.source = Some("nope".into());
        assert!(api.query(&f, 10).is_err());
        assert!(api.query(&Filter::default(), 0).is_err());
    }

    #[test]
    fn png_exact_pixels_and_crc_walk() {
        assert!(encode_png_argb(&[0xff00_0000], 2, 2).is_empty());
        let png = encode_png_argb(&[0xff11_2233; 4], 2, 2);
        assert!(validate_png_bytes(&png).is_ok());
        let mut bad = png.clone();
        let n = bad.len();
        bad[n - 13] ^= 0xff; // inside IDAT data/CRC region
        assert!(validate_png_bytes(&bad).is_err());
        let mut trailing = png;
        trailing.push(0);
        assert!(validate_png_bytes(&trailing).is_err());
    }

    #[test]
    fn fingerprint_redaction_leak_table() {
        for (msg, secret) in [
            ("{\n \"password\":\n \"hunter2secret\"}", "hunter2secret"),
            (
                "Cookie: session=aaa; other=defsecretvalue",
                "defsecretvalue",
            ),
            (
                "Authorization: Basic dXNlcjpwYXNzd29yZA==",
                "dXNlcjpwYXNzd29yZA",
            ),
            ("login passcode=99887766 done", "99887766"),
            ("callback sig=abcdef123456 done", "abcdef123456"),
            (
                "token abcdefghijklmnopqrstuvwxyzabcd end",
                "abcdefghijklmnopqrstuvwxyzabcd",
            ),
        ] {
            let fp = fingerprint(msg);
            assert!(!fp.contains(secret), "{msg:?} -> {fp:?}");
        }
        // Lowercase prose is not a credential scheme.
        assert!(fingerprint("basic authentication failed").contains("basic"));
        let long = format!("ok{}more", " ".repeat(20_000));
        assert!(fingerprint(&long).contains("<truncated>"));
    }

    #[test]
    fn provider_identity_does_not_merge_distinct() {
        let events = vec![
            ev(1, "", "boom"),
            ev(2, "(unknown)", "boom"),
            ev(3, "(no provider)", "boom"),
        ];
        let rollup = provider_rollup(&events);
        assert_eq!(rollup.len(), 3, "{rollup:?}");
        // Long providers differing past the cap stay distinct.
        let a = format!("{}a", "p".repeat(300));
        let b = format!("{}b", "p".repeat(300));
        let rollup = provider_rollup(&[ev(1, &a, "x"), ev(2, &b, "x")]);
        assert_eq!(rollup.len(), 2, "{rollup:?}");
    }

    #[test]
    fn import_floods_refused() {
        let json = format!("[\n{}", "\n".repeat(200_000));
        assert!(retention::import_events_json(&json).is_err());
        let csv = format!(
            "time,level,source,provider,pid,message\n{}",
            ",".repeat(900_000)
        );
        assert!(retention::import_events_csv(&csv).is_err());
    }

    #[test]
    fn foreign_views_file_load_and_save_refused() {
        let dir =
            std::env::temp_dir().join(format!("crabby-ev-event4-foreign-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = dir.join("views.txt");
        std::fs::write(&path, "my notes, not views\n").unwrap();
        assert!(load_views(&path).is_err());
        assert!(save_views(&path, &[]).is_err());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "my notes, not views\n"
        );
        // Unicode edge-whitespace / empty optional refused at construction.
        assert!(SavedView::new("\u{a0}v", None, Filter::default(), EventSort::Newest).is_err());
        let mut f = Filter::default();
        f.provider = Some(String::new());
        assert!(SavedView::new("v", None, f, EventSort::Newest).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_xml_attr_flood_and_data_fields() {
        let attrs = (0..100).map(|i| format!(" a{i}=\"x\"")).collect::<String>();
        let xml = format!("<Event><System><Provider Name=\"P\"{attrs}/></System></Event>");
        assert!(parse_windows_event_xml(&xml, "win:System", 0).is_none());
        let dup = "<Event><System><Provider Name=\"P\" Name=\"Q\"/></System></Event>";
        assert_eq!(
            parse_windows_event_xml(dup, "win:System", 0)
                .unwrap()
                .provider,
            "Windows (unknown provider)"
        );
        let data = (0..30)
            .map(|i| format!("<Data Name=\"f{i}\">v{i}</Data>"))
            .collect::<String>();
        let xml = format!(
            "<Event><System><Provider Name=\"P\"/><EventID>1</EventID></System><EventData>{data}</EventData></Event>"
        );
        let e = parse_windows_event_xml(&xml, "win:System", 0).unwrap();
        assert!(e.message.contains("more fields"), "{}", e.message);
    }

    #[test]
    fn mac_ndjson_oversized_line_skipped() {
        let big = format!(
            "{{\"eventMessage\":\"{}\",\"messageType\":\"Error\"}}",
            "x".repeat(1_100_000)
        );
        let ok = "{\"eventMessage\":\"hello\",\"messageType\":\"Error\"}";
        let events = parse_mac_log_ndjson(&format!("{big}\n{ok}"), "mac:unified");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].message, "hello");
    }
}

#[cfg(test)]
mod event5_tests {
    use super::*;
    #[test]
    fn pseudo_path_dotdot_and_label_spoof_refused() {
        assert!(is_pseudo_fs_path(Path::new("/var/../proc/self/environ")));
        let s = Source::new("journal", "evil", SourceKind::Journal, "journalctl -o json");
        assert!(validate_source(&s).is_err());
    }
    #[test]
    fn infer_level_hyphen_and_negation() {
        assert_eq!(infer_level("oom-kill invoked"), Level::Critical);
        assert_eq!(infer_level("no error found, not fatal"), Level::Info);
    }
    #[test]
    fn export_total_cap_marker() {
        let e = Event {
            id: 1,
            time: String::new(),
            sort_key: 1,
            level: Level::Info,
            source: "s".into(),
            provider: "p".into(),
            pid: None,
            message: "x".repeat(60_000),
            raw: String::new(),
        };
        let rows: Vec<&Event> = (0..1000).map(|_| &e).collect();
        let out = export_events(&rows, ExportFormat::Text);
        assert!(out.len() <= MAX_EXPORT_BYTES + 200, "{}", out.len());
        assert!(out.contains("export truncated"));
    }
}

#[cfg(test)]
mod event6_tests {
    use super::*;
    fn ev(message: String) -> Event {
        Event {
            id: 1,
            time: String::new(),
            sort_key: 1,
            level: Level::Info,
            source: "s".into(),
            provider: "p".into(),
            pid: None,
            message,
            raw: String::new(),
        }
    }
    #[test]
    fn negation_scoped_and_label_pinned() {
        assert_eq!(
            infer_level("no error recovery available: fatal failure"),
            Level::Critical
        );
        assert_eq!(infer_level("no error found"), Level::Info);
        let s = Source::new(
            "file:/var/log/auth.log",
            "System journal",
            SourceKind::LogFile,
            "/var/log/auth.log",
        );
        assert!(validate_source(&s).is_err());
        let s = Source::new(
            "file:/var/log/auth.log",
            "auth.log",
            SourceKind::LogFile,
            "/var/log/auth.log",
        );
        assert!(validate_source(&s).is_ok());
        let s = Source::new(
            "win:Security",
            "Application log",
            SourceKind::WindowsEventLog,
            "Windows Event Log channel (wevtapi EvtQuery)",
        );
        assert!(validate_source(&s).is_err());
    }
    #[test]
    fn export_escape_expansion_capped_valid_json() {
        let e = ev("\"".repeat(60_000));
        let rows: Vec<&Event> = (0..1000).map(|_| &e).collect();
        for fmt in [ExportFormat::Json, ExportFormat::Csv, ExportFormat::Text] {
            let out = export_events(&rows, fmt);
            assert!(out.len() <= MAX_EXPORT_BYTES, "{fmt:?} {}", out.len());
            assert!(out.contains("truncated"));
        }
        let out = export_events(&rows, ExportFormat::Json);
        assert!(out.trim_end().ends_with(']'));
        assert!(out.contains("\"truncated\": true"));
    }
    #[test]
    fn long_line_truncation_marker() {
        let text = "x".repeat(100_000);
        let events = parse_log_text(&text, "file:/var/log/x.log");
        assert_eq!(events.len(), 1);
        assert!(events[0].message.contains("[truncated]"));
        assert!(events[0].message.chars().count() <= MAX_EVENT_MESSAGE_CHARS);
    }
    #[test]
    fn query_depth_and_fingerprint_leaks() {
        let q = vec!["level>=debug"; 100].join(" AND ");
        let view = crate::correlate::parse_view_query(&q, 0).unwrap();
        let e = ev("hello".into());
        assert!(view.matches(&e));
        assert_eq!(view.evaluate(&[e.clone()]).len(), 1);
        for leak in [
            "pass\u{200b}word=SECRETVALUE",
            "{\"api key\": \"SECRETVALUE\"}",
            "pass word: SECRETVALUE",
            "Bearer\nSECRETVALUE",
            "Authorization: Bearer\nSECRETVALUE",
            "Authorization: \"Bearer\" SECRETVALUE",
            "cookie: \"a=b\" SECRETVALUE",
            "open users/bob/.ssh/id_rsa failed",
        ] {
            let fp = crate::correlation::fingerprint(leak);
            assert!(
                !fp.contains("SECRETVALUE") && !fp.contains("id_rsa"),
                "{leak:?} -> {fp}"
            );
        }
    }
    #[test]
    fn saved_views_unloadable_refused_and_mac_strict() {
        let dir = std::env::temp_dir().join(format!("crabby-ev6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("views.txt");
        let views: Vec<SavedView> = (0..64)
            .map(|i| {
                let mut f = Filter::default();
                f.query = "\\".repeat(512);
                f.provider = Some("\\".repeat(512));
                SavedView::new(
                    &format!("v{i}"),
                    Some("\\".repeat(512)),
                    f,
                    EventSort::Newest,
                )
                .unwrap()
            })
            .collect();
        assert!(save_views(&path, &views).is_err());
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            parse_mac_log_ndjson("{\"eventMessage\":123,\"subsystem\":true}", "mac:unified")
                .is_empty()
        );
        let evs = parse_mac_log_ndjson(
            "{\"eventMessage\":\"hi\",\"process\":\"   \"}",
            "mac:unified",
        );
        assert_eq!(evs[0].provider, "macOS (unknown provider)");
    }
    #[test]
    fn cdata_literal_and_retention_labels() {
        let xml = "<Event><System><Provider Name=\"P\"/></System><RenderingInfo><Message><![CDATA[&amp; &lt;x&gt;]]></Message></RenderingInfo></Event>";
        let e = parse_windows_event_xml(xml, "win:System", 1).unwrap();
        assert!(e.message.contains("&amp; &lt;x&gt;"), "{}", e.message);
        let mut a = ev("x".into());
        a.provider = "my-no-provider".into();
        let counts = crate::retention::provider_counts(&[a]);
        assert_eq!(counts, vec![("my-no-provider".to_string(), 1)]);
    }
}

#[cfg(test)]
mod event7_tests {
    use super::*;

    fn ev(id: u64, key: i64, level: Level, provider: &str, message: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: key,
            level,
            source: "journal".into(),
            provider: provider.into(),
            pid: None,
            message: message.into(),
            raw: message.into(),
        }
    }

    #[test]
    fn fingerprint_secret_forms() {
        for msg in [
            "password hunter2 failed",
            "password is hunter2",
            "token abc123x",
            "api key hunter2",
            "<password>hunter2</password>",
            "authtoken=hunter2",
            "appsecret=hunter2",
            "password1=hunter2",
            "pässword=hunter2",
            "password＝hunter2",
            "access%5Ftoken=hunter2",
            "[password]=hunter2",
            "password='don't bravocharlie'",
            "password=alpha bravo charlie",
            "uid=bobsmith",
            "user:pass@dbhost down",
            "mail <bob@example.com> failed",
            "peer <192.168.1.1> down",
        ] {
            let fp = crate::correlation::fingerprint(msg);
            for secret in [
                "hunter2",
                "abc123x",
                "bravocharlie",
                "bobsmith",
                "bob@example",
                "192.168",
            ] {
                assert!(!fp.contains(secret), "{msg} -> {fp}");
            }
        }
        assert!(crate::correlation::fingerprint("password expired").contains("expired"));
        assert!(crate::correlation::fingerprint("token bucket empty").contains("bucket"));
        assert!(
            crate::correlation::fingerprint("basic authentication failed")
                .contains("authentication")
        );
        assert!(!crate::correlation::fingerprint("basic hunter").contains("hunter"));
        // Harmless code fields stay distinct.
        assert!(crate::correlation::fingerprint("barcode=12345").contains("barcode"));
        assert_ne!(
            crate::correlation::fingerprint("HTTP 404 failed"),
            crate::correlation::fingerprint("HTTP 500 failed")
        );
        assert_ne!(
            crate::correlation::fingerprint("exit code 1"),
            crate::correlation::fingerprint("exit code 137")
        );
    }

    #[test]
    fn provider_secret_redacted_and_group_identity() {
        let events = vec![
            ev(
                1,
                1_700_000_000,
                Level::Info,
                "token=providerSECRET",
                "same",
            ),
            ev(
                2,
                1_700_000_100,
                Level::Critical,
                "token=providerSECRET",
                "same",
            ),
        ];
        let report = crate::correlation::correlate(&events);
        assert_eq!(report.groups.len(), 2, "level splits groups");
        assert!(!report.summary_text(5).contains("providerSECRET"));
        assert!(!report.groups_csv().contains("providerSECRET"));
        let plan = crate::correlate::plan_correlation(
            &events,
            1_700_000_200,
            &crate::correlate::CorrelationConfig::default(),
        );
        assert!(!plan.summary_text().contains("providerSECRET"));
    }

    #[test]
    fn query_canonical_and_redacted() {
        let e = ev(1, 1_700_000_000, Level::Error, " sshd ", "boom");
        let view = crate::correlate::parse_view_query("provider=SSHD", 0).unwrap();
        assert!(view.matches(&e));
        assert!(crate::correlate::parse_view_query("level=trace", 0).is_err());
        assert!(crate::correlate::parse_view_query("pid=+123", 0).is_err());
        assert!(crate::correlate::parse_view_query("pid=0123", 0).is_err());
        assert!(crate::correlate::parse_view_query("last=24h", 0).is_err());
        let view = crate::correlate::parse_view_query("contains=MYSECRETVALUE", 0).unwrap();
        assert!(!view.explain_redacted().contains("MYSECRETVALUE"));
        let err = crate::correlate::parse_view_query("level=MYSECRETVALUE", 0).unwrap_err();
        assert!(!err.message.contains("MYSECRETVALUE"));
    }

    #[test]
    fn same_timestamp_no_pairing() {
        let events = vec![
            ev(1, 1_700_000_000, Level::Error, "a", "boom"),
            ev(2, 1_700_000_000, Level::Info, "a", "ok"),
        ];
        assert!(crate::correlate::pair_recoveries(&events, 3600)
            .recovered
            .is_empty());
        let events = vec![
            ev(1, 1_700_000_000, Level::Warn, "a", "warn"),
            ev(2, 1_700_000_000, Level::Error, "a", "boom"),
        ];
        assert!(crate::correlate::find_escalations(&events, 3600)
            .escalations
            .is_empty());
    }

    #[test]
    fn winmac_identity_and_report() {
        assert_eq!(windows_level(0), Level::Warn);
        assert_eq!(parse_iso8601_epoch("2026-12-15T21:33:33"), None);
        assert_eq!(parse_iso8601_epoch("9999-12-31T23:59:59-12:00"), None);
        for xml in [
            "<Event><System><Provider Name=\"P\"/><EventID>2<!--x-->3</EventID><Level>2</Level></System></Event>",
            "<Event><System><Provider Name=\"P\"/><EventID>&#50;</EventID><Level>2</Level></System></Event>",
            "<Event><System><Provider Name=\"P\"/><EventID>2</EventID><Level><![CDATA[1]]></Level></System></Event>",
        ] {
            let e = parse_windows_event_xml(xml, "s", 0).unwrap();
            assert!(!e.message.starts_with("[23]"), "{}", e.message);
            assert_ne!(e.level, Level::Critical, "{}", e.message);
        }
        let dup = "<Event><System><Provider Name=\"P\"/></System><RenderingInfo><Message>a</Message></RenderingInfo><RenderingInfo><Message>b</Message></RenderingInfo><EventData><Data>secretpayload</Data></EventData></Event>";
        let e = parse_windows_event_xml(dup, "s", 0).unwrap();
        assert!(e.message.contains("ambiguous"), "{}", e.message);
        assert!(!e.message.contains("secretpayload"));
        let custom = "<Event><System><Provider Name=\"P\"/></System><UserData><My><Field>v</Field></My></UserData></Event>";
        let e = parse_windows_event_xml(custom, "s", 0).unwrap();
        assert!(e.message.contains("unrendered UserData"), "{}", e.message);
        let report = parse_mac_log_ndjson_report(
            "{\"eventMessage\":\"hi\"}\nnot json\n{\"eventMessage\":\"\"}\n",
            "mac:unified",
        );
        assert_eq!(report.events.len(), 1);
        assert_eq!(report.malformed_lines, 1);
        assert_eq!(report.empty_message_lines, 1);
    }

    #[test]
    fn timeline_invalid_config_empty() {
        let report = crate::correlation::timeline_report(&[], 0);
        assert!(!report.truncated);
        assert_eq!(report.dropped_events, 0);
    }
}

#[cfg(test)]
mod filter_depth_tests {
    use super::*;

    fn ev(message: &str) -> Event {
        Event {
            id: 1,
            time: String::new(),
            sort_key: 1_700_000_000,
            level: Level::Info,
            source: "journal".into(),
            provider: "svc".into(),
            pid: None,
            message: message.into(),
            raw: String::new(),
        }
    }

    #[test]
    fn over_limit_query_fails_closed_not_widened() {
        // 64 distinct terms all present: matches. A 65th term the
        // event lacks must exclude it — dropping the term past
        // the cap used to widen the filter into a match.
        let terms: Vec<String> = (0..64).map(|i| format!("term{i}")).collect();
        let event = ev(&terms.join(" "));
        let at_cap = Filter {
            query: terms.join(" "),
            ..Default::default()
        };
        assert!(at_cap.matches(&event));
        let over_cap = Filter {
            query: format!("{} absentterm", terms.join(" ")),
            ..Default::default()
        };
        assert!(!over_cap.matches(&event));
        assert!(query_events(std::slice::from_ref(&event), &over_cap).is_empty());
        // Duplicate occurrences past 64 are still 64 distinct.
        let dupes = Filter {
            query: format!("{} {}", terms.join(" "), terms.join(" ")),
            ..Default::default()
        };
        assert!(dupes.matches(&event));
        // Over the byte cap: no match, even for a present term.
        let long = Filter {
            query: format!("term0 {}", "x".repeat(MAX_QUERY_LEN)),
            ..Default::default()
        };
        assert!(!long.matches(&event));
        assert!(query_events(std::slice::from_ref(&event), &long).is_empty());
    }
}

#[cfg(test)]
mod depth2_section_a_tests {
    use super::*;

    fn ev(message: &str) -> Event {
        Event {
            id: 1,
            time: "2026-12-15 21:33:33".into(),
            sort_key: 1_797_370_413,
            level: Level::Error,
            source: "file:/var/log/auth.log".into(),
            provider: "sshd".into(),
            pid: Some(9),
            message: message.into(),
            raw: message.into(),
        }
    }

    #[test]
    fn debug_output_redacts_log_text_and_paths() {
        let secret = "hunter2-secret-value";
        let mut e = ev(secret);
        e.provider = secret.into();
        e.source = format!("file:/home/{secret}/auth.log");
        let dbg = format!("{e:?}");
        assert!(!dbg.contains(secret), "{dbg}");
        assert!(dbg.contains("message_len"), "{dbg}");
        let src = Source {
            id: format!("file:/home/{secret}/auth.log"),
            label: secret.into(),
            kind: SourceKind::LogFile,
            detail: format!("/home/{secret}/auth.log"),
            available: true,
            note: secret.into(),
        };
        assert!(!format!("{src:?}").contains(secret));
        let filter = Filter {
            query: secret.into(),
            provider: Some(secret.into()),
            ..Default::default()
        };
        assert!(!format!("{filter:?}").contains(secret));
        let args = Args {
            query: secret.into(),
            source: Some(secret.into()),
            ..Default::default()
        };
        assert!(!format!("{args:?}").contains(secret));
        let entry = AuditEntry {
            seq: 1,
            action: secret.into(),
            detail: secret.into(),
            allowed: false,
        };
        assert!(!format!("{entry:?}").contains(secret));
    }

    #[test]
    fn infer_level_phrase_boundaries_and_plurals() {
        // Embedded phrases mint nothing.
        assert_eq!(infer_level("could nothing be done"), Level::Info);
        assert_eq!(infer_level("timed output flushed"), Level::Info);
        assert_eq!(infer_level("forewarn: all good"), Level::Info);
        assert_eq!(infer_level("kernel panicky feeling"), Level::Info);
        // Embedded negation does not suppress a real severity.
        assert_eq!(infer_level("casino errors mounting"), Level::Error);
        // Real phrases/plurals still count.
        assert_eq!(infer_level("could not open file"), Level::Error);
        assert_eq!(infer_level("errors and failures"), Level::Error);
        assert_eq!(infer_level("warnings issued"), Level::Warn);
        assert_eq!(infer_level("warn:disk slow"), Level::Warn);
        assert_eq!(infer_level("no errors found"), Level::Info);
    }

    #[test]
    fn pseudo_fs_relative_paths_refused() {
        assert!(is_pseudo_fs_path(Path::new("/proc/self/environ")));
        assert!(is_pseudo_fs_path(Path::new("proc/self/environ")));
        assert!(is_pseudo_fs_path(Path::new("./dev/stdin")));
        assert!(is_pseudo_fs_path(Path::new("a/../../sys/kernel")));
        assert!(!is_pseudo_fs_path(Path::new("/var/log/syslog")));
        assert!(!is_pseudo_fs_path(Path::new("/home/user/proc/app.log")));
    }

    #[test]
    fn discovery_skips_control_bearing_names() {
        let dir = std::env::temp_dir().join(format!("crabby-ev-depth2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("good.log"), "x\n").unwrap();
        std::fs::write(dir.join("bad\nname.log"), "x\n").unwrap();
        std::fs::write(dir.join("evil\u{202e}name.log"), "x\n").unwrap();
        let sources = discover_log_files(&dir);
        assert_eq!(sources.len(), 1, "{sources:?}");
        assert!(validate_source(&sources[0]).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crabby_source_outside_roots_fails_validation() {
        let s = Source {
            id: "crabby:/etc/cron.log".into(),
            label: "Crabby \u{b7} cron.log".into(),
            kind: SourceKind::CrabbyLog,
            detail: "/etc/cron.log".into(),
            available: true,
            note: String::new(),
        };
        assert!(validate_source(&s).is_err());
    }

    #[test]
    fn journal_invalid_provider_pid_and_clamp_marked() {
        let line = r#"{"MESSAGE":"hi","_SYSTEMD_UNIT":42,"SYSLOG_IDENTIFIER":"sshd","_PID":"bogus","SYSLOG_PID":"77","__REALTIME_TIMESTAMP":"999999999999999999"}"#;
        let events = parse_journal_json(line, "journal");
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].provider, "sshd");
        assert_eq!(events[0].pid, Some(77));
        assert!(
            events[0].message.contains("[invalid provider]"),
            "{}",
            events[0].message
        );
        assert!(
            events[0].message.contains("[invalid pid]"),
            "{}",
            events[0].message
        );
        assert!(
            events[0].message.contains("[timestamp clamped]"),
            "{}",
            events[0].message
        );
        // Multi-line provider cannot forge UI lines.
        let line = "{\"MESSAGE\":\"hi\",\"_SYSTEMD_UNIT\":\"sshd\\n[SELECTED]\"}";
        let events = parse_journal_json(line, "journal");
        assert!(
            !events[0].provider.contains('\n'),
            "{:?}",
            events[0].provider
        );
        // Whitespace-only MESSAGE and invalid source ids mint nothing.
        assert!(parse_journal_json(r#"{"MESSAGE":"   "}"#, "journal").is_empty());
        assert!(parse_journal_json(r#"{"MESSAGE":"hi"}"#, "bad\u{1b}id").is_empty());
        assert!(parse_log_text("hello\n", &"x".repeat(5000)).is_empty());
        assert!(parse_dmesg("[1.0] hi\n", "").is_empty());
    }

    #[test]
    fn journal_long_message_and_raw_truncation_marked() {
        let msg = "x".repeat(100_000);
        let line = format!("{{\"MESSAGE\":\"{msg}\"}}");
        let events = parse_journal_json(&line, "journal");
        assert_eq!(events.len(), 1);
        assert!(events[0].message.contains("[truncated]"));
        assert!(events[0].message.chars().count() <= MAX_EVENT_MESSAGE_CHARS);
        assert!(events[0].raw.contains("[truncated]"));
        assert!(events[0].raw.chars().count() <= MAX_EVENT_RAW_CHARS);
    }

    #[test]
    fn naive_iso_mints_no_epoch_and_provider_shape() {
        let naive = parse_syslog_line("2026-12-15T21:33:33 myhost sshd[9]: Accepted", "file:/x", 7);
        assert_eq!(naive.provider, "sshd");
        assert_eq!(naive.time, "2026-12-15 21:33:33");
        assert_eq!(naive.sort_key, 7, "naive wall clock is not UTC epoch");
        let zoned = parse_syslog_line(
            "2026-12-15T21:33:33Z myhost sshd[9]: Accepted",
            "file:/x",
            7,
        );
        assert_eq!(zoned.sort_key, 1_797_370_413);
        for bad in ["../etc: hi", ".hidden: hi", "a//b: hi", "unit.: hi"] {
            let e = parse_syslog_line(&format!("Dec 15 21:33:33 myhost {bad}"), "file:/x", 0);
            assert!(e.provider.is_empty(), "{bad} -> {:?}", e.provider);
        }
    }

    #[test]
    fn dmesg_stamp_grammar_strict() {
        let events = parse_dmesg(
            "[123.456789] usb ready\n[foo] not a stamp\n[000123.4] leading zeros\n[123.] trailing dot\n[Tue Dec 15 21:33:33 2026] thermal\n[Mon Dec 15 21:33:33 2026] wrong weekday\n[Sat Feb 30 21:33:33 2026] impossible date\n",
            "dmesg",
        );
        assert_eq!(events.len(), 7);
        assert_eq!(events[0].time, "+123.5s since boot");
        assert_eq!(events[0].message, "usb ready");
        for e in &events[1..4] {
            assert!(e.time.is_empty(), "{e:?}");
            assert!(e.message.starts_with('['), "{}", e.message);
        }
        assert_eq!(events[4].message, "thermal");
        assert!(!events[4].time.is_empty());
        for e in &events[5..] {
            assert!(e.time.is_empty(), "{e:?}");
        }
    }

    #[test]
    fn filter_shape_fail_closed_and_agent_distinct_terms() {
        let event = ev("alpha beta");
        let stray_bits = Filter {
            levels: LevelSet(0xff),
            ..Default::default()
        };
        assert!(!stray_bits.matches(&event));
        let control_query = Filter {
            query: "alpha\u{1b}[2J".into(),
            ..Default::default()
        };
        assert!(!control_query.matches(&event));
        let empty_provider = Filter {
            provider: Some("  ".into()),
            ..Default::default()
        };
        assert!(!empty_provider.matches(&event));
        // Agent check_filter counts distinct terms like matches().
        let mut api = AgentApi::with_data(
            vec![Permission::ReadLogs],
            vec![sample_source()],
            sample_events(),
        );
        let terms: Vec<String> = (0..64).map(|i| format!("term{i}")).collect();
        let dupes = Filter {
            query: format!("{} {}", terms.join(" "), terms.join(" ")),
            ..Default::default()
        };
        assert!(api.query(&dupes, 5).is_ok());
        assert!(api.query(&stray_bits, 5).is_err());
    }

    #[test]
    fn export_field_truncation_marked_and_capped() {
        let mut e = ev(&"x".repeat(100_000));
        e.provider = "p".repeat(5_000);
        e.source = "s".repeat(9_000);
        e.time = "t".repeat(1_000);
        for fmt in [ExportFormat::Text, ExportFormat::Csv, ExportFormat::Json] {
            let out = export_events(&[&e], fmt);
            assert!(out.contains("[truncated]"), "{fmt:?}");
            assert!(out.len() <= MAX_EXPORT_BYTES, "{fmt:?} {}", out.len());
        }
        let csv = export_events(&[&e], ExportFormat::Csv);
        // Provider/source/time caps keep the row bounded well
        // under the old 4x64KiB field expansion.
        assert!(csv.len() < 80_000, "{}", csv.len());
    }

    #[test]
    fn agent_clear_system_needs_read_and_describe_binding() {
        // ClearSystemLogs alone: no source-existence oracle.
        let mut api = AgentApi::with_data(
            vec![Permission::ClearSystemLogs],
            vec![sample_source()],
            sample_events(),
        );
        let err = api.clear_system_logs("sample", true).unwrap_err();
        assert!(err.contains("read_logs"), "{err}");
        // Injected uniform-source events are bound to that source.
        let mut api = AgentApi::with_data(
            vec![Permission::ReadLogs],
            vec![sample_source()],
            sample_events(),
        );
        assert!(api.describe(&Filter::default(), "sample").is_ok());
        // Mixed-source injected events refuse a source label.
        let mut mixed = sample_events();
        mixed[0].source = "journal".into();
        let mut api = AgentApi::with_data(vec![Permission::ReadLogs], vec![sample_source()], mixed);
        assert!(api.describe(&Filter::default(), "sample").is_err());
    }

    #[test]
    fn cli_export_requires_once_and_arg_caps() {
        let parse = |v: &[&str]| {
            parse_args(
                v.iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .into_iter(),
            )
        };
        assert!(parse(&["--export", "csv"]).is_err());
        assert!(parse(&["--once", "--export", "csv"]).is_ok());
        let many: Vec<std::ffi::OsString> = (0..2000)
            .map(|_| std::ffi::OsString::from("--once"))
            .collect();
        assert!(utf8_args(many.into_iter()).is_err());
        assert_eq!(Level::parse(&"x".repeat(100_000)), None);
        assert_eq!(ExportFormat::parse(" JSON "), Some(ExportFormat::Json));
        assert_eq!(parse_theme("GLASS"), Some(ThemeChoice::Glass));
    }

    #[test]
    fn png_grammar_and_encoder_caps() {
        assert!(encode_png_argb(&vec![0xff00_0000; 20_000], 20_000, 1).is_empty());
        let png = encode_png_argb(&[0xff00_0000], 1, 1);
        assert!(validate_png_bytes(&png).is_ok());
        // Corrupt IHDR colour type (CRC fixed up by re-encoding
        // is not possible here, so CRC failure also refuses;
        // either way the bytes must not validate).
        let mut bad = png.clone();
        bad[25] = 99;
        assert!(validate_png_bytes(&bad).is_err());
        // Empty IDAT / non-empty IEND shapes refuse.
        let mut bad = png.clone();
        let idat_len_at = 33;
        bad[idat_len_at..idat_len_at + 4].copy_from_slice(&0u32.to_be_bytes());
        assert!(validate_png_bytes(&bad).is_err());
    }

    #[test]
    fn bounded_read_and_cmd_caps_and_epoch_clamp() {
        assert!(read_bounded_bytes(Path::new("/etc/hostname"), 0).is_none());
        assert!(read_bounded_bytes(Path::new("/etc/hostname"), usize::MAX).is_none());
        assert!(run_bounded_cmd("true", &[] as &[&str], std::time::Duration::MAX, 1024).is_err());
        assert!(
            run_bounded_cmd("true", &[] as &[&str], std::time::Duration::from_secs(1), 0).is_err()
        );
        assert_eq!(format_epoch_utc(i64::MAX), "9999-12-31 23:59:59 UTC");
        assert_eq!(format_epoch_utc(i64::MIN), "0000-01-01 00:00:00 UTC");
        // Bounded scan: control flood returns promptly, shorter.
        let flood = "\u{1b}".repeat(1_000_000) + "x";
        assert_eq!(sanitize_terminal_text(&flood, 8), "");
    }

    #[test]
    fn load_log_file_rejects_bad_source_id() {
        let dir =
            std::env::temp_dir().join(format!("crabby-ev-depth2-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("app.log");
        std::fs::write(&path, "hello\n").unwrap();
        assert!(load_log_file(&path, "bad\u{202e}id", 10).is_err());
        assert_eq!(load_log_file(&path, "file:app.log", 10).unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn huge_syslog_and_dmesg_messages_cap_without_full_clone() {
        let huge = "x".repeat(500_000);
        let e = parse_syslog_line(
            &format!("Dec 15 21:33:33 myhost sshd[1934]: {huge}"),
            "file:/x",
            0,
        );
        assert_eq!(e.provider, "sshd");
        assert!(e.message.chars().count() <= MAX_EVENT_MESSAGE_CHARS);
        assert!(
            e.message.ends_with("[truncated]"),
            "{}",
            &e.message[e.message.len() - 32..]
        );
        // Non-provider fallback line: same cap.
        let e = parse_syslog_line(&huge, "file:/x", 1);
        assert!(e.message.chars().count() <= MAX_EVENT_MESSAGE_CHARS);
        assert!(e.message.ends_with("[truncated]"));
        // dmesg message: same cap.
        let events = parse_dmesg(&format!("[  123.456789] {huge}"), "dmesg");
        assert_eq!(events.len(), 1);
        assert!(events[0].message.chars().count() <= MAX_EVENT_MESSAGE_CHARS);
        assert!(events[0].message.ends_with("[truncated]"));
        // Unicode-space padding after the provider colon is
        // still trimmed, not retained as the message.
        let e = parse_syslog_line(
            "Dec 15 21:33:33 myhost unit:\u{a0}hello",
            "file:/x",
            2,
        );
        assert_eq!(e.message, "hello");
    }

    #[test]
    fn provider_message_trailing_whitespace_padding_not_truncated() {
        // Content exactly at the cap, padded past it with NBSP
        // inside the provider token (no space/tab): the padding
        // is trimmed, so the full content fits with no marker.
        let content = "x".repeat(MAX_EVENT_MESSAGE_CHARS);
        let padding = "\u{a0}".repeat(100);
        let e = parse_syslog_line(
            &format!("Dec 15 21:33:33 myhost unit:{content}{padding}"),
            "file:/x",
            0,
        );
        assert_eq!(e.provider, "unit");
        assert_eq!(e.message, content);
        // Near-cap content followed by a space and NBSP padding:
        // same, the padding after the token is trimmed too.
        let content = "y".repeat(MAX_EVENT_MESSAGE_CHARS - 6);
        let e = parse_syslog_line(
            &format!("Dec 15 21:33:33 myhost unit:{content} {padding}"),
            "file:/x",
            1,
        );
        assert_eq!(e.provider, "unit");
        assert_eq!(e.message, content);
        // Internal trailing whitespace before real following
        // content is preserved; only the final padding is cut.
        let e = parse_syslog_line(
            "Dec 15 21:33:33 myhost unit:abc\u{a0}\u{a0} tail\u{a0}\u{a0}",
            "file:/x",
            2,
        );
        assert_eq!(e.provider, "unit");
        assert_eq!(e.message, "abc\u{a0}\u{a0} tail");
    }
}
