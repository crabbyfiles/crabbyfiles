//! Event analytics + Crabby app-log discovery: provider rollups,
//! time-bucket histograms, sortable event order, consecutive-duplicate
//! collapsing, and finding Crabby's own log files when they exist
//! (honest "none found" source when they do not). Pure std, read-only.

use crate::{Event, Level, Source, SourceKind};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Directories Crabby apps may log to, in priority order. Pure
/// function of (home, xdg_state) so it is fixture-testable.
pub fn crabby_log_dirs(home: Option<&Path>, xdg_state: Option<&Path>) -> Vec<PathBuf> {
    // Absolute only: empty/relative HOME or XDG_STATE_HOME would
    // resolve against the CWD and discover planted logs there.
    // A `..` component is refused too: lexical roots containing
    // it name a different directory than they appear to, and
    // canonical confinement checks compare against them.
    let plain_absolute = |p: &&Path| {
        p.is_absolute()
            && !p
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
    };
    let home = home.filter(plain_absolute);
    let xdg_state = xdg_state.filter(plain_absolute);
    let mut out = Vec::new();
    if let Some(x) = xdg_state {
        out.push(x.join("crabby"));
        out.push(x.join("crabbyfiles"));
    }
    if let Some(h) = home {
        out.push(h.join(".local/state/crabby"));
        out.push(h.join(".local/state/crabbyfiles"));
        out.push(h.join(".crabby/logs"));
        out.push(h.join(".config/crabby/logs"));
    }
    out.push(PathBuf::from("/var/log/crabby"));
    // Order-preserving full dedup (dedup() only removed
    // consecutive duplicates).
    let mut seen = std::collections::HashSet::new();
    out.retain(|d| seen.insert(d.clone()));
    out
}

/// Single-line sanitized display text for labels/details/notes:
/// a hostile filename (ESC/newline/bidi) cannot forge UI lines
/// or drive a terminal. The exact path stays in `Source::id`.
fn clean_display(text: &str, max_chars: usize) -> String {
    // Redact before cap: summary/top-provider text is a
    // display sink, and capping first leaked the prefix of a
    // quoted credential straddling the cap.
    crate::correlation::redact_capped(text, max_chars)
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

/// Is `path` a readable regular file right now? Metadata first
/// (a FIFO/device/directory named `*.log` is never opened, so
/// discovery cannot hang), then an actual open — permission
/// bits alone do not prove this user can read it. On Unix the
/// open is non-blocking as a belt against a path swapped for a
/// FIFO between the metadata check and the open, and the opened
/// handle is re-checked to be a regular file.
fn readable_regular_file(path: &Path) -> bool {
    let before = match std::fs::metadata(path) {
        Ok(md) if md.is_file() => md,
        _ => return false,
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o4000); // O_NONBLOCK
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0004); // O_NONBLOCK (macOS/BSD)
    }
    match opts.open(path) {
        Ok(f) => f
            .metadata()
            .map(|md| {
                if !md.is_file() {
                    return false;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt as _;
                    // Same file as the pre-open metadata, not a
                    // regular-file swap during the open.
                    (md.dev(), md.ino()) == (before.dev(), before.ino())
                }
                #[cfg(not(unix))]
                {
                    let _ = &before;
                    true
                }
            })
            .unwrap_or(false),
        Err(_) => false,
    }
}

/// Discover Crabby log files under `dirs` (`.log`/`.txt`).
/// Returns one source per file; `available` is true only for a
/// readable regular file. Caps (8,192 entries scanned per
/// directory, 20 files returned) are disclosed in each returned
/// source's note when they bite, never silent. Empty when none
/// exist — the caller adds the honest unavailable placeholder
/// (see `crabby_sources`).
pub fn discover_crabby_logs_in(dirs: &[PathBuf]) -> Vec<Source> {
    const MAX_ENTRIES_PER_DIR: usize = 8192;
    const MAX_FILES: usize = 20;
    // (file, directory it was discovered in) — the directory
    // is needed to confine symlinked files to their root.
    let mut files: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut scan_capped = false;
    let mut dirs_capped = dirs.len() > 64;
    let mut entry_errors = 0usize;
    let mut non_utf8 = 0usize;
    let mut unreadable_dirs = 0usize;
    for dir in dirs.iter().take(64) {
        if files.len() >= 4096 {
            dirs_capped = true;
            break;
        }
        // Relative or `..`-bearing roots resolve against the
        // CWD / a different directory than named: never scan
        // them, and disclose the skip as unreadable.
        if !dir.is_absolute()
            || dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            unreadable_dirs += 1;
            continue;
        }
        match std::fs::read_dir(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => unreadable_dirs += 1,
            Ok(rd) => {
                let mut examined = 0usize;
                for entry in rd {
                    if examined >= MAX_ENTRIES_PER_DIR || files.len() >= 4096 {
                        scan_capped = true;
                        break;
                    }
                    examined += 1;
                    let Ok(e) = entry else {
                        entry_errors += 1;
                        continue;
                    };
                    let path = e.path();
                    // Extension first (lossy is enough for the
                    // ASCII suffix): a non-UTF-8 non-log file is
                    // not a "skipped log name" in the disclosure.
                    let lossy_name = e.file_name().to_string_lossy().to_lowercase();
                    if !(lossy_name.ends_with(".log") || lossy_name.ends_with(".txt")) {
                        continue;
                    }
                    // Non-UTF-8 names lossy-collide into one
                    // source id; skip and disclose instead.
                    if e.file_name().to_str().is_none() {
                        non_utf8 += 1;
                        continue;
                    }
                    // Regular files only (symlinks to regular files
                    // count; FIFOs/devices/dirs named *.log do not).
                    // A path whose metadata fails (broken symlink,
                    // race) is listed unavailable rather than hidden.
                    match std::fs::metadata(&path) {
                        Ok(md) if md.is_file() => files.push((path, dir.clone())),
                        Ok(_) => {}
                        Err(_) => files.push((path, dir.clone())),
                    }
                }
            }
        }
    }
    files.sort();
    files.dedup_by(|a, b| a.0 == b.0);
    if files.is_empty()
        && (scan_capped || dirs_capped || unreadable_dirs > 0 || entry_errors > 0 || non_utf8 > 0)
    {
        // Honest empty: capped/unreadable scan is not "none found".
        return vec![Source {
            id: "crabby:none".into(),
            label: "Crabby logs".into(),
            kind: SourceKind::CrabbyLog,
            detail: "none found".into(),
            available: false,
            note: format!(
                "log discovery incomplete: {unreadable_dirs} unreadable directorie(s), {entry_errors} entry error(s), {non_utf8} non-UTF-8 name(s) skipped{}",
                if scan_capped || dirs_capped {
                    ", scan capped; some logs may be omitted"
                } else {
                    ""
                }
            ),
        }];
    }
    let total_found = files.len();
    let mut notes: Vec<String> = Vec::new();
    if total_found > MAX_FILES {
        notes.push(format!(
            "showing first {MAX_FILES} of {total_found} discovered log files (cap)"
        ));
    }
    if scan_capped {
        notes.push(format!(
            "directory scan capped at {MAX_ENTRIES_PER_DIR} entries per directory; some logs may be omitted"
        ));
    }
    if dirs_capped {
        notes.push("directory list capped; some logs may be omitted".into());
    }
    if entry_errors > 0 {
        notes.push(format!(
            "{entry_errors} directory entry error(s); some logs may be omitted"
        ));
    }
    if non_utf8 > 0 {
        notes.push(format!("{non_utf8} non-UTF-8 log name(s) skipped"));
    }
    if unreadable_dirs > 0 {
        notes.push(format!(
            "{unreadable_dirs} directorie(s) unreadable; some logs may be omitted"
        ));
    }
    let cap_note = notes.join("; ");
    files
        .into_iter()
        .take(MAX_FILES)
        .map(|(path, dir)| {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let id = format!("crabby:{}", path.display());
            // A symlinked log is available only when its
            // canonical target stays directly in the same
            // directory with a log extension — the same
            // confinement the loader applies. Marking an
            // escaping link (e.g. to a credential file)
            // available was a wrong-target promise the load
            // then refused. An over-long id likewise cannot
            // pass source validation, so it is not available.
            let confined = match std::fs::symlink_metadata(&path) {
                Ok(md) if md.file_type().is_symlink() => {
                    match (std::fs::canonicalize(&path), std::fs::canonicalize(&dir)) {
                        (Ok(target), Ok(root)) => {
                            target.parent() == Some(root.as_path())
                                && target
                                    .file_name()
                                    .map(|n| n.to_string_lossy().to_lowercase())
                                    .is_some_and(|n| n.ends_with(".log") || n.ends_with(".txt"))
                        }
                        _ => false,
                    }
                }
                _ => true,
            };
            let available = confined && id.len() <= 4096 && readable_regular_file(&path);
            let mut note = cap_note.clone();
            if !available {
                if !note.is_empty() {
                    note.push_str("; ");
                }
                note.push_str(if !confined {
                    "symlink target leaves the log directory; refusing"
                } else if id.len() > 4096 {
                    "path too long to use as a source id"
                } else {
                    "not a readable regular file"
                });
            }
            Source {
                id,
                // Exactly the form validate_source recomputes
                // (clean_source_name): discovery capped at 128
                // chars while the validator expected the
                // 256-char form, so one 129+-char filename
                // made the whole source list fail validation.
                label: format!("Crabby · {}", crate::clean_source_name(&name)),
                kind: SourceKind::CrabbyLog,
                detail: crate::clean_display_path(&path.display().to_string()),
                available,
                note,
            }
        })
        .collect()
}

/// Crabby sources for this machine: real files when present, else a
/// single unavailable entry naming where we looked (honest empty
/// state instead of silently omitting Crabby logs).
pub fn crabby_sources() -> Vec<Source> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let xdg = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from);
    let dirs = crabby_log_dirs(home.as_deref(), xdg.as_deref());
    let found = discover_crabby_logs_in(&dirs);
    if !found.is_empty() {
        return found;
    }
    vec![Source {
        id: "crabby:none".into(),
        label: "Crabby logs".into(),
        kind: SourceKind::CrabbyLog,
        detail: "none found".into(),
        available: false,
        // Every directory looked in when they fit the note
        // bound source validation enforces (1024 bytes);
        // otherwise an honest count, never an over-long note
        // that makes the placeholder itself invalid.
        note: {
            let full = format!(
                "looked in {}",
                dirs.iter()
                    .map(|d| clean_display(&d.display().to_string(), 1024))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if full.len() <= 1024 {
                full
            } else {
                format!(
                    "looked in {} directories (paths too long to list here)",
                    dirs.len()
                )
            }
        },
    }]
}

// ---------- rollups ----------

#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProviderStat {
    pub provider: String,
    pub total: usize,
    pub errors: usize, // Error + Critical
    pub warnings: usize,
}

/// Provider text is untrusted log content: Debug shows its
/// length and the counts, never the provider itself.
impl std::fmt::Debug for ProviderStat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderStat")
            .field("provider_chars", &self.provider.chars().take(4097).count())
            .field("total", &self.total)
            .field("errors", &self.errors)
            .field("warnings", &self.warnings)
            .finish()
    }
}

/// Display identity for a cleaned provider/count key that is
/// not the empty-provider sentinel. A literal name that could
/// be mistaken for a generated display — any quote-layered
/// `(no provider)`, or a trailing `#<16 hex>` like the
/// long-key hash suffix — is quoted one more layer, so two
/// distinct keys never render as the same row.
pub(crate) fn disambiguated_display(cleaned: String) -> String {
    let mut core = cleaned.as_str();
    while core.len() >= 2 && core.starts_with('"') && core.ends_with('"') {
        core = &core[1..core.len() - 1];
    }
    let hash_suffix = |s: &str| {
        let bytes = s.as_bytes();
        bytes.len() > 17
            && bytes[bytes.len() - 17] == b'#'
            && bytes[bytes.len() - 16..]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    };
    // Quote-layered forms of a generated display are quoted
    // again, so they cannot collide with the quoted literal.
    if core == "(no provider)" || hash_suffix(&cleaned) || hash_suffix(core) {
        format!("{cleaned:?}")
    } else {
        cleaned
    }
}

/// Per-provider counts, busiest first (errors break ties).
/// Only the last 200,000 events in input order are considered
/// (analysis cap); `summary_line` discloses this when it bites.
pub fn provider_rollup(events: &[Event]) -> Vec<ProviderStat> {
    let mut map: HashMap<String, ProviderStat> = HashMap::new();
    // Analysis cap + bounded sanitized identity: distinct
    // multi-MiB/control-bearing providers were cloned whole.
    // Empty provider is "(no provider)", distinct from a real
    // provider literally named "(unknown)".
    for e in &events[events.len().saturating_sub(200_000)..] {
        // Internal sentinel key: display label "(no provider)"
        // must not merge with a real provider of that name.
        let (key, display) = if e.provider.trim().is_empty() {
            ("\u{0}no-provider".to_string(), "(no provider)".to_string())
        } else {
            // Stream a bounded collapsed identity: collecting/
            // joining a multi-MiB provider before the 256-char
            // cap allocated proportionally to the hostile field.
            let mut cleaned = String::new();
            let mut pending_space = false;
            let mut cleaned_len = 0usize;
            let mut trimmed_chars = 0usize;
            for c in e.provider.trim().chars() {
                trimmed_chars = trimmed_chars.saturating_add(1).min(257);
                if c.is_whitespace() {
                    pending_space = !cleaned.is_empty();
                    continue;
                }
                if pending_space && cleaned_len < 256 {
                    cleaned.push(' ');
                    cleaned_len += 1;
                }
                pending_space = false;
                if cleaned_len < 256 {
                    cleaned.push(c);
                    cleaned_len += 1;
                }
            }
            let cleaned = crate::sanitize_log_text(&cleaned, 256);
            if trimmed_chars > 256 {
                let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
                for b in e.provider.trim().bytes() {
                    hash ^= b as u64;
                    hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                }
                let k = format!("{cleaned}#{hash:016x}");
                // Display is redacted before its cap (the
                // identity key above is never displayed):
                // capping the raw provider at 256 first left
                // a quoted credential straddling the cap as a
                // leaked prefix in summary_line.
                let shown = crate::correlation::redact_capped(e.provider.trim(), 239);
                let shown: String = shown.split_whitespace().collect::<Vec<_>>().join(" ");
                (k, format!("{shown}#{hash:016x}"))
            } else {
                // Literal name, quoted when it could be
                // confused with the empty-provider row or a
                // generated long-key display. Redacted first:
                // a provider carrying `password="…"` must not
                // reach summary_line verbatim.
                let shown = crate::correlation::redact_capped(e.provider.trim(), 256);
                let shown: String = shown.split_whitespace().collect::<Vec<_>>().join(" ");
                // Redaction can make distinct providers
                // display identically (`password=<redacted>`);
                // a key hash keeps the rows distinguishable.
                let display = if shown != cleaned {
                    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
                    for b in cleaned.bytes() {
                        hash ^= b as u64;
                        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
                    }
                    disambiguated_display(format!("{shown}#{hash:016x}"))
                } else {
                    disambiguated_display(shown)
                };
                (cleaned, display)
            }
        };
        let s = map.entry(key).or_insert_with(|| ProviderStat {
            provider: display,
            ..Default::default()
        });
        s.total += 1;
        match e.level {
            Level::Error | Level::Critical => s.errors += 1,
            Level::Warn => s.warnings += 1,
            _ => {}
        }
    }
    let mut out: Vec<_> = map.into_values().collect();
    out.sort_by(|a, b| {
        b.total
            .cmp(&a.total)
            .then_with(|| b.errors.cmp(&a.errors))
            .then_with(|| a.provider.cmp(&b.provider))
    });
    out
}

/// Histogram of events over time: `buckets` equal slices between the
/// oldest and newest sort_key. All-zero when empty; a single
/// instant puts every event in the last bucket.
///
/// `buckets` is clamped to `1..=4096` before any allocation, so a
/// hostile/huge request (e.g. `usize::MAX`) cannot force a giant
/// allocation; the returned vec is at most 4096 long. Span/offset
/// math is exact i128, so `i64::MIN`/`i64::MAX` sort_keys cannot
/// overflow or lose precision.
pub fn time_histogram(events: &[Event], buckets: usize) -> Vec<usize> {
    const MAX_BUCKETS: usize = 4096;
    let buckets = buckets.clamp(1, MAX_BUCKETS);
    // Empty check before allocating the (capped) bucket vec.
    if events.is_empty() {
        return vec![0usize; buckets];
    }
    let mut out = vec![0usize; buckets];
    let lo = events.iter().map(|e| e.sort_key).min().unwrap_or(0);
    let hi = events.iter().map(|e| e.sort_key).max().unwrap_or(0);
    if hi <= lo {
        out[buckets - 1] = events.len();
        return out;
    }
    // i128 offsets: exact across the whole i64 range, where f64
    // span/offset math loses the low bits (adjacent keys near
    // 2^62 collapsed into one bucket) and saturating_sub lied
    // about the span at the extremes.
    let span = hi as i128 - lo as i128;
    for e in events {
        let offset = e.sort_key as i128 - lo as i128;
        let i = (offset * buckets as i128 / span) as usize;
        let cell = &mut out[i.min(buckets - 1)];
        *cell = cell.saturating_add(1);
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventSort {
    Newest,
    Oldest,
    Severity,
    Provider,
}
impl EventSort {
    pub fn label(self) -> &'static str {
        match self {
            Self::Newest => "Newest first",
            Self::Oldest => "Oldest first",
            Self::Severity => "Severity",
            Self::Provider => "Provider",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        // Exact writer label only (proof168): saved-views files
        // carry label(); aliases/casing are not that shape.
        match s {
            "Newest first" => Some(Self::Newest),
            "Oldest first" => Some(Self::Oldest),
            "Severity" => Some(Self::Severity),
            "Provider" => Some(Self::Provider),
            _ => None,
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::Newest => Self::Severity,
            Self::Severity => Self::Provider,
            Self::Provider => Self::Oldest,
            Self::Oldest => Self::Newest,
        }
    }
}
pub fn sort_events(events: &mut [&Event], key: EventSort) {
    if key == EventSort::Provider {
        // Cached key: the lowercased provider is computed once
        // per event, not once per comparison.
        events.sort_by_cached_key(|e| {
            (
                e.provider
                    .chars()
                    .take(256)
                    .collect::<String>()
                    .to_lowercase(),
                std::cmp::Reverse(e.sort_key),
                std::cmp::Reverse(e.id),
            )
        });
        return;
    }
    events.sort_by(|a, b| match key {
        EventSort::Newest => b.sort_key.cmp(&a.sort_key).then_with(|| b.id.cmp(&a.id)),
        EventSort::Oldest => a.sort_key.cmp(&b.sort_key).then_with(|| a.id.cmp(&b.id)),
        EventSort::Severity => b
            .level
            .cmp(&a.level)
            .then_with(|| b.sort_key.cmp(&a.sort_key))
            .then_with(|| b.id.cmp(&a.id)),
        EventSort::Provider => unreachable!("handled by cached-key sort above"),
    });
}

/// Collapse runs of identical (level, provider, message) events —
/// journal spam (repeated service restarts) becomes one row with a
/// repeat count. Input order preserved.
pub fn collapse_consecutive<'a>(events: &[&'a Event]) -> Vec<(&'a Event, usize)> {
    let mut out: Vec<(&Event, usize)> = Vec::new();
    for e in events {
        if let Some((last, n)) = out.last_mut() {
            if last.level == e.level && last.provider == e.provider && last.message == e.message {
                *n += 1;
                continue;
            }
        }
        out.push((e, 1));
    }
    out
}

/// One-line triage summary for the analytics strip / `--once`.
pub fn summary_line(events: &[Event]) -> String {
    if events.is_empty() {
        return "no events loaded".into();
    }
    let counts = crate::level_counts(events);
    let get = |l: Level| {
        counts
            .iter()
            .find(|(k, _)| *k == l)
            .map(|(_, n)| *n)
            .unwrap_or(0)
    };
    let top = provider_rollup(events)
        .into_iter()
        .next()
        .map(|p| {
            format!(
                " · top provider {:?} ({})",
                clean_display(&p.provider, 256),
                p.total
            )
        })
        .unwrap_or_default();
    let cap_note = if events.len() > 200_000 {
        " (provider rollup: last 200000 in input order considered)"
    } else {
        ""
    };
    format!(
        "{} events · {} critical · {} errors · {} warnings{}{cap_note}",
        events.len(),
        get(Level::Critical),
        get(Level::Error),
        get(Level::Warn),
        top
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ev(id: u64, key: i64, level: Level, provider: &str, msg: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: key,
            level,
            source: "t".into(),
            provider: provider.into(),
            pid: None,
            message: msg.into(),
            raw: msg.into(),
        }
    }
    #[test]
    fn crabby_dirs_priority_and_dedup() {
        let dirs = crabby_log_dirs(
            Some(Path::new("/home/u")),
            Some(Path::new("/home/u/.local/state")),
        );
        assert_eq!(dirs[0], PathBuf::from("/home/u/.local/state/crabby"));
        assert!(dirs.iter().any(|d| d == Path::new("/var/log/crabby")));
        assert_eq!(
            crabby_log_dirs(None, None),
            [PathBuf::from("/var/log/crabby")]
        );
    }
    #[test]
    fn discover_crabby_logs_finds_only_log_files() {
        let dir = std::env::temp_dir().join(format!("crabby-ev-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("shell.log"), "hello\n").unwrap();
        std::fs::write(dir.join("notes.md"), "nope\n").unwrap();
        let found = discover_crabby_logs_in(&[dir.clone()]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, SourceKind::CrabbyLog);
        assert!(found[0].id.starts_with("crabby:"));
        // Missing dirs are "none found", not unreadable.
        let missing = discover_crabby_logs_in(&[dir.join("missing")]);
        assert!(missing.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn provider_rollup_counts_severity() {
        let evs = vec![
            ev(1, 1, Level::Error, "sshd", "a"),
            ev(2, 2, Level::Warn, "sshd", "b"),
            ev(3, 3, Level::Info, "cron", "c"),
            ev(4, 4, Level::Critical, "", "d"),
        ];
        let r = provider_rollup(&evs);
        assert_eq!(r[0].provider, "sshd");
        assert_eq!((r[0].total, r[0].errors, r[0].warnings), (2, 1, 1));
        assert!(r.iter().any(|p| p.provider == "(no provider)"));
    }
    #[test]
    fn histogram_buckets_span() {
        let evs: Vec<Event> = (0..10)
            .map(|i| ev(i, i as i64 * 10, Level::Info, "p", "m"))
            .collect();
        let h = time_histogram(&evs, 5);
        assert_eq!(h.iter().sum::<usize>(), 10);
        assert_eq!(h, [2, 2, 2, 2, 2]);
        assert_eq!(time_histogram(&[], 4), [0, 0, 0, 0]);
        assert_eq!(time_histogram(&evs[..1], 4), [0, 0, 0, 1]);
    }
    #[test]
    fn histogram_caps_buckets_and_saturates_extreme_keys() {
        let evs = vec![
            ev(1, i64::MIN, Level::Info, "p", "m"),
            ev(2, i64::MAX, Level::Info, "p", "m"),
        ];
        // usize::MAX buckets: capped, no giant allocation/panic,
        // and MIN/MAX span/offset math does not overflow.
        let h = time_histogram(&evs, usize::MAX);
        assert_eq!(h.len(), 4096);
        assert_eq!(h.iter().sum::<usize>(), 2);
        assert_eq!(h[0], 1, "i64::MIN lands in the first bucket");
        assert_eq!(h[h.len() - 1], 1, "i64::MAX lands in the last bucket");
        // Empty input with a huge request is likewise capped.
        let empty = time_histogram(&[], usize::MAX);
        assert_eq!(empty.len(), 4096);
        assert!(empty.iter().all(|n| *n == 0));
        // Zero buckets clamps to one; extremes in one bucket.
        assert_eq!(time_histogram(&evs, 0), [2]);
        // Single extreme instant: last bucket, no overflow.
        assert_eq!(time_histogram(&evs[..1], 4), [0, 0, 0, 1]);
    }
    #[test]
    fn sort_orders() {
        let evs = vec![
            ev(1, 10, Level::Info, "zeta", "a"),
            ev(2, 30, Level::Error, "alpha", "b"),
            ev(3, 20, Level::Critical, "alpha", "c"),
        ];
        let mut refs: Vec<&Event> = evs.iter().collect();
        sort_events(&mut refs, EventSort::Newest);
        assert_eq!(refs[0].id, 2);
        sort_events(&mut refs, EventSort::Severity);
        assert_eq!(refs[0].id, 3);
        sort_events(&mut refs, EventSort::Provider);
        assert_eq!(refs[0].provider, "alpha");
        assert_eq!(EventSort::Newest.next(), EventSort::Severity);
    }
    #[test]
    fn collapse_repeats() {
        let evs = vec![
            ev(1, 1, Level::Error, "svc", "boom"),
            ev(2, 2, Level::Error, "svc", "boom"),
            ev(3, 3, Level::Info, "svc", "ok"),
            ev(4, 4, Level::Error, "svc", "boom"),
        ];
        let refs: Vec<&Event> = evs.iter().collect();
        let c = collapse_consecutive(&refs);
        assert_eq!(c.len(), 3);
        assert_eq!(c[0].1, 2);
    }
    #[test]
    fn summary_line_honest_empty() {
        assert_eq!(summary_line(&[]), "no events loaded");
        let s = summary_line(&[ev(1, 1, Level::Error, "sshd", "x")]);
        assert!(s.contains("1 events") && s.contains("sshd"), "{s}");
    }
}

#[cfg(test)]
mod audit_fix_tests {
    use super::*;

    fn ev(id: u64, key: i64, level: Level, provider: &str, msg: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: key,
            level,
            source: "t".into(),
            provider: provider.into(),
            pid: None,
            message: msg.into(),
            raw: msg.into(),
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-ev-audit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn discovery_available_is_readable_regular_file() {
        let dir = temp_dir("readable");
        std::fs::write(dir.join("ok.log"), "hello\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            // Symlink to a regular file counts and is readable.
            symlink(dir.join("ok.log"), dir.join("link.log")).unwrap();
            // Symlink to a device is not a regular file: excluded.
            symlink("/dev/null", dir.join("device.log")).unwrap();
            // Unreadable regular file is listed but unavailable.
            let secret = dir.join("secret.log");
            std::fs::write(&secret, "nope\n").unwrap();
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).unwrap();
            let found = discover_crabby_logs_in(&[dir.clone()]);
            let by_label = |needle: &str| {
                found
                    .iter()
                    .find(|s| s.label.contains(needle))
                    .unwrap_or_else(|| panic!("{needle} in {found:?}"))
            };
            assert!(by_label("ok.log").available);
            assert!(by_label("link.log").available);
            assert!(!found.iter().any(|s| s.label.contains("device.log")));
            // Root can read regardless of mode bits; only assert
            // unavailability when this user truly cannot open it.
            if std::fs::File::open(&secret).is_err() {
                assert!(!by_label("secret.log").available);
                assert!(by_label("secret.log").note.contains("not a readable"));
            }
            std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovery_sanitizes_filename_and_discloses_cap() {
        let dir = temp_dir("cap");
        for i in 0..25 {
            std::fs::write(dir.join(format!("app{i:02}.log")), "x\n").unwrap();
        }
        let found = discover_crabby_logs_in(&[dir.clone()]);
        assert_eq!(found.len(), 20);
        assert!(
            found[0].note.contains("first 20 of 25"),
            "{}",
            found[0].note
        );
        let _ = std::fs::remove_dir_all(&dir);

        let dir = temp_dir("evilname");
        std::fs::write(dir.join("evil\u{1b}[31m\nname.log"), "x\n").unwrap();
        let found = discover_crabby_logs_in(&[dir.clone()]);
        assert_eq!(found.len(), 1);
        assert!(!found[0].label.contains('\u{1b}') && !found[0].label.contains('\n'));
        assert!(!found[0].detail.contains('\u{1b}') && !found[0].detail.contains('\n'));
        // Exact path remains available in the id for opening.
        assert!(found[0].id.contains("evil\u{1b}"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn histogram_i128_offsets_exact_at_large_keys() {
        let base: i64 = 1 << 62;
        let evs = vec![
            ev(1, base, Level::Info, "p", "m"),
            ev(2, base + 1, Level::Info, "p", "m"),
            ev(3, base + 2, Level::Info, "p", "m"),
        ];
        // f64 span/offset math collapsed these adjacent keys.
        assert_eq!(time_histogram(&evs, 3), [1, 1, 1]);
    }

    #[test]
    fn provider_sort_case_insensitive_newest_tiebreak() {
        let evs = vec![
            ev(1, 10, Level::Info, "Beta", "a"),
            ev(2, 30, Level::Info, "alpha", "b"),
            ev(3, 20, Level::Info, "ALPHA", "c"),
        ];
        let mut refs: Vec<&Event> = evs.iter().collect();
        sort_events(&mut refs, EventSort::Provider);
        assert_eq!(refs.iter().map(|e| e.id).collect::<Vec<_>>(), [2, 3, 1]);
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    fn ev(id: u64, provider: &str) -> Event {
        Event {
            id,
            time: String::new(),
            sort_key: id as i64,
            level: Level::Info,
            source: "t".into(),
            provider: provider.into(),
            pid: None,
            message: "m".into(),
            raw: "m".into(),
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-ev-depth2-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn log_dirs_refuse_parent_components() {
        let dirs = crabby_log_dirs(
            Some(Path::new("/home/u/../victim")),
            Some(Path::new("/state/../victim")),
        );
        assert_eq!(dirs, [PathBuf::from("/var/log/crabby")]);
    }

    #[cfg(unix)]
    #[test]
    fn discovery_symlink_escape_unavailable_and_relative_dir_disclosed() {
        let dir = temp_dir("escape");
        let outside = temp_dir("outside");
        std::fs::write(outside.join("secret.log"), "host app[1]: secret\n").unwrap();
        std::fs::write(dir.join("ok.log"), "host app[1]: ok\n").unwrap();
        std::os::unix::fs::symlink(outside.join("secret.log"), dir.join("escape.log")).unwrap();
        // Same-directory symlink target without a log
        // extension is likewise not loadable, hence unavailable.
        std::fs::write(dir.join("data.bin"), "x\n").unwrap();
        std::os::unix::fs::symlink(dir.join("data.bin"), dir.join("alias.log")).unwrap();
        let found = discover_crabby_logs_in(&[dir.clone()]);
        let by_label = |needle: &str| {
            found
                .iter()
                .find(|s| s.label.contains(needle))
                .unwrap_or_else(|| panic!("{needle} in {found:?}"))
        };
        assert!(by_label("ok.log").available);
        assert!(!by_label("escape.log").available);
        assert!(by_label("escape.log")
            .note
            .contains("leaves the log directory"));
        assert!(!by_label("alias.log").available);
        // Relative root: never scanned against the CWD, and
        // the skip is disclosed instead of "none found".
        let found = discover_crabby_logs_in(&[PathBuf::from("relative/logs")]);
        assert_eq!(found.len(), 1);
        assert!(!found[0].available);
        assert!(
            found[0].note.contains("discovery incomplete"),
            "{}",
            found[0].note
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn provider_display_identities_do_not_collide() {
        let evs = vec![
            ev(1, ""),
            ev(2, "(no provider)"),
            ev(3, "\"(no provider)\""),
            ev(4, "svc#0123456789abcdef"),
        ];
        let rollup = provider_rollup(&evs);
        let mut displays: Vec<&str> = rollup.iter().map(|p| p.provider.as_str()).collect();
        displays.sort_unstable();
        displays.dedup();
        assert_eq!(displays.len(), 4, "{rollup:?}");
        assert!(rollup.iter().any(|p| p.provider == "(no provider)"));
    }

    #[test]
    fn provider_stat_debug_redacts_provider() {
        let stat = ProviderStat {
            provider: "SECRETVALUE".into(),
            total: 1,
            errors: 0,
            warnings: 0,
        };
        let dbg = format!("{stat:?}");
        assert!(!dbg.contains("SECRETVALUE"), "{dbg}");
        assert!(dbg.contains("provider_chars"), "{dbg}");
    }
}

#[cfg(test)]
mod mustfix_tests {
    use super::*;

    fn ev(provider: &str) -> Event {
        Event {
            id: 1,
            time: String::new(),
            sort_key: 1,
            level: Level::Error,
            source: "t".into(),
            provider: provider.into(),
            pid: None,
            message: "m".into(),
            raw: "m".into(),
        }
    }

    #[test]
    fn summary_redacts_provider_quoted_secret_straddling_cap() {
        // Secret starts before the 256-char provider cap and
        // its closing quote is far past it.
        let provider = format!(
            "{} password=\"SECRETSTRADDLE{}\"",
            "p".repeat(220),
            "x".repeat(400)
        );
        let rollup = provider_rollup(&[ev(&provider)]);
        assert!(
            !rollup[0].provider.contains("SECRETSTRADDLE"),
            "{}",
            rollup[0].provider
        );
        let summary = summary_line(&[ev(&provider)]);
        assert!(!summary.contains("SECRETSTRADDLE"), "{summary}");
        assert!(summary.contains("<redacted>"), "{summary}");
        // Plain credential provider, no straddle.
        let summary = summary_line(&[ev("svc password=hunter2secret")]);
        assert!(!summary.contains("hunter2secret"), "{summary}");
    }

    #[test]
    fn discovery_long_filename_label_matches_validator() {
        // 129..=256-char names: discovery capped the label at
        // 128 while validate_source expected the 256-char
        // clean_source_name form, failing the whole list.
        let dir = std::env::temp_dir().join(format!("crabby-ev-mustfix-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let name = format!("{}.log", "a".repeat(180));
        std::fs::write(dir.join(&name), "x\n").unwrap();
        let found = discover_crabby_logs_in(&[dir.clone()]);
        assert_eq!(found.len(), 1);
        assert_eq!(
            found[0].label,
            format!("Crabby · {}", crate::clean_source_name(&name))
        );
        assert!(found[0].label.len() <= 512);
        let _ = std::fs::remove_dir_all(&dir);
        // Byte bound: multi-byte names stay within 512 bytes
        // including the Crabby prefix.
        let cleaned = crate::clean_source_name(&"é".repeat(300));
        assert!(
            cleaned.len() + "Crabby · ".len() <= 512,
            "{}",
            cleaned.len()
        );
    }
}
