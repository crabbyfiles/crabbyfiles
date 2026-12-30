//! Picker models for form controls: select dropdown, color
//! picker and file picker. Pure logic (no UI, no new
//! dependencies) so the shell chrome in `main.rs` stays a thin
//! draw/hit-test layer over tested behavior.
//!
//! Honest scope: the file picker is Crabby's own in-window
//! dialog (no OS file dialog exists in the own UI engine yet);
//! it lists real directories, honors the `accept` attribute for
//! extensions and common media types, and caps uploads at
//! [`MAX_UPLOAD_BYTES`]. Color values normalize to `#rrggbb`
//! exactly as HTML requires. Select dropdowns show every
//! option (disabled ones visible but unchoosable), with
//! keyboard navigation that skips disabled options.

use std::path::{Path, PathBuf};

/// Upload cap: a chosen file larger than this is refused with a
/// labeled status instead of being read into memory.
pub const MAX_UPLOAD_BYTES: u64 = 16 * 1024 * 1024;

// ---------- color ----------

/// Normalize a color value to lowercase `#rrggbb`. Accepts
/// `#rgb`, `#rrggbb`, and bare hex; anything else is `None`
/// (the caller keeps the previous value and says so).
pub fn normalize_hex(input: &str) -> Option<String> {
    let hex = input.trim().trim_start_matches('#');
    if !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    match hex.len() {
        3 => {
            let mut out = String::from("#");
            for c in hex.chars() {
                out.push(c.to_ascii_lowercase());
                out.push(c.to_ascii_lowercase());
            }
            Some(out)
        }
        6 => Some(format!("#{}", hex.to_ascii_lowercase())),
        _ => None,
    }
}

/// The picker palette: 8 hues x 4 shades plus neutrals, as
/// `#rrggbb` strings in row-major order (8 columns).
pub const COLOR_PALETTE: &[&str] = &[
    "#f6c9b8", "#f9e2ae", "#fdf3b8", "#cdeac0", "#b8e3e0", "#bcd6f7", "#d9c8f5", "#f5c6e0",
    "#f06423", "#f2b705", "#e8d44d", "#2e9e5b", "#1f8a8c", "#2f6fd0", "#7c4dff", "#d6336c",
    "#b23c0e", "#c47f02", "#a68b00", "#1d6b3c", "#145c5e", "#1e4a8a", "#4a2a9e", "#8f1d47",
    "#ffffff", "#d8d2c4", "#a49c8c", "#6b6558", "#3d3a33", "#1a1d24", "#122238", "#000000",
];

// ---------- select dropdown ----------

/// Next enabled option index moving `delta` (+1/-1) from
/// `current`, wrapping. `None` when every option is disabled
/// (or there are none).
pub fn next_enabled(disabled: &[bool], current: usize, delta: isize) -> Option<usize> {
    let n = disabled.len();
    if n == 0 || disabled.iter().all(|d| *d) {
        return None;
    }
    // Bounded walk: delta 0, or a delta sharing a factor
    // with n, can cycle through disabled options forever
    // even though an enabled one exists. At most n steps;
    // if the stepped cycle finds none, fall back to the
    // first enabled option (existence checked above).
    // Normalize delta first: `i + delta` overflowed (panic
    // in debug, wrap in release) for delta = isize::MAX/MIN.
    // rem_euclid by n preserves the stepped cycle exactly.
    let step = delta.rem_euclid(n as isize);
    let mut i = current.min(n - 1) as isize;
    for _ in 0..n {
        i = (i + step).rem_euclid(n as isize);
        if !disabled[i as usize] {
            return Some(i as usize);
        }
    }
    first_enabled(disabled)
}

/// First enabled option, if any.
pub fn first_enabled(disabled: &[bool]) -> Option<usize> {
    disabled.iter().position(|d| !d)
}

/// Scroll offset (in rows) keeping `highlight` inside a window
/// of `visible` rows, clamped to the list.
pub fn dropdown_scroll(highlight: usize, scroll: usize, visible: usize, total: usize) -> usize {
    if visible == 0 || total <= visible {
        return 0;
    }
    let mut s = scroll.min(total - visible);
    if highlight < s {
        s = highlight;
    } else if highlight >= s + visible {
        // saturating: a hostile/stale highlight of
        // usize::MAX overflowed here in debug builds.
        s = highlight.saturating_add(1).saturating_sub(visible);
    }
    s.min(total - visible)
}

// ---------- file picker ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: u64,
}

/// Does `name` satisfy an HTML `accept` list? Empty accept
/// matches everything. Tokens are extensions (`.png`), exact
/// MIME types (`image/png`, matched by a small built-in
/// extension table), or wildcards (`image/*`, `audio/*`,
/// `video/*`, `text/*`). Unknown MIME tokens match nothing
/// rather than everything, so the filter never lies.
pub fn accept_matches(accept: &str, name: &str) -> bool {
    AcceptFilter::parse(accept).matches(name)
}

/// Distinct `accept` tokens stored at most. Real accept
/// lists name a handful of types; a page-supplied list
/// past this is truncated fail-closed (later tokens match
/// nothing) rather than stored and scanned per file.
pub const MAX_ACCEPT_TOKENS: usize = 256;
/// Tokens longer than this are ignored fail-closed: no
/// directory-entry name (hence no extension) they could
/// match is that long, and storing them is pure weight.
pub const MAX_ACCEPT_TOKEN_BYTES: usize = 256;

/// An `accept` list parsed once, indexed for matching.
/// `list_dir` used to re-split and re-lowercase every
/// token for every file (files x tokens allocations, with
/// `accept` coming from the page), and even parsed-once
/// matching scanned every token per file (100k tokens over
/// a 10k-file directory is ~10^9 token checks). Tokens are
/// now deduped, capped at [`MAX_ACCEPT_TOKENS`] distinct,
/// and indexed by kind -- extension set, exact-MIME set,
/// wildcard-kind set -- so matching one file is a few set
/// lookups by its extension. Parsing itself is linear in
/// the accept string the page already supplied.
struct AcceptFilter {
    /// Empty accept (or a `*/*` token): matches everything.
    match_all: bool,
    /// Extensions from `.png`-style tokens, without the dot.
    extensions: std::collections::HashSet<String>,
    /// Exact MIME tokens (`image/png`).
    mime_types: std::collections::HashSet<String>,
    /// Wildcard kinds from `image/*`-style tokens.
    kinds: std::collections::HashSet<String>,
}

impl AcceptFilter {
    fn parse(accept: &str) -> AcceptFilter {
        let accept = accept.trim();
        let mut filter = AcceptFilter {
            match_all: accept.is_empty(),
            extensions: std::collections::HashSet::new(),
            mime_types: std::collections::HashSet::new(),
            kinds: std::collections::HashSet::new(),
        };
        if filter.match_all {
            return filter;
        }
        let mut distinct = 0usize;
        for raw in accept.split(',') {
            if distinct >= MAX_ACCEPT_TOKENS {
                break;
            }
            let tok = raw.trim();
            if tok.len() > MAX_ACCEPT_TOKEN_BYTES {
                continue;
            }
            let tok = tok.to_ascii_lowercase();
            if tok == "*/*" {
                filter.match_all = true;
                // Keep parsing nothing else: match-all
                // already decides every file.
                break;
            }
            let inserted = if let Some(ext) = tok.strip_prefix('.') {
                filter.extensions.insert(ext.to_string())
            } else if let Some(kind) = tok.strip_suffix("/*") {
                filter.kinds.insert(kind.to_string())
            } else {
                filter.mime_types.insert(tok)
            };
            if inserted {
                distinct += 1;
            }
        }
        filter
    }

    fn matches(&self, name: &str) -> bool {
        if self.match_all {
            return true;
        }
        let lower = name.to_ascii_lowercase();
        let ext = lower.rsplit('.').next().unwrap_or("");
        self.extensions.contains(ext)
            || mime_kind(ext).is_some_and(|kind| self.kinds.contains(kind))
            || mime_for_ext(ext).is_some_and(|mime| self.mime_types.contains(mime))
    }
}

fn mime_kind(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "svg" | "ico" | "avif" => "image",
        "mp3" | "wav" | "ogg" | "flac" | "m4a" | "aac" => "audio",
        "mp4" | "webm" | "mkv" | "mov" | "avi" => "video",
        "txt" | "md" | "csv" | "html" | "htm" | "log" => "text",
        _ => return None,
    })
}

/// Content-Type sent for an uploaded file (multipart part).
pub fn mime_for_ext(ext: &str) -> Option<&'static str> {
    Some(match ext.to_ascii_lowercase().as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "flac" => "audio/flac",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "txt" | "md" | "log" => "text/plain",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        _ => return None,
    })
}

/// List a directory for the picker: folders first, then files,
/// each alphabetical (case-insensitive). Hidden entries (dot
/// names) are excluded; files failing `accept` are excluded
/// (folders always show so the user can keep navigating).
/// Unreadable entries are skipped, never faked.
/// chief1111: picker listing cap; a hostile directory with
/// millions of entries must not materialize unbounded.
pub const MAX_PICKER_ENTRIES: usize = 10_000;

/// Examined-entries bound for `list_dir`: hidden and
/// accept-filtered entries count toward it, so a directory of
/// millions of non-matching files is not iterated in full.
/// Four times the retained cap leaves room for filtering.
pub const MAX_PICKER_EXAMINED_ENTRIES: usize = MAX_PICKER_ENTRIES * 4;

/// One raw directory candidate before hidden/accept
/// filtering. `meta` is `None` for hidden entries (never
/// stat-ed) and unreadable ones; both are dropped, but both
/// count as examined.
struct PickerCandidate {
    name: String,
    path: PathBuf,
    meta: Option<(bool, u64)>,
}

fn collect_picker_entries(
    candidates: impl Iterator<Item = PickerCandidate>,
    filter: &AcceptFilter,
) -> Vec<FileEntry> {
    let mut out = Vec::new();
    for cand in candidates.take(MAX_PICKER_EXAMINED_ENTRIES) {
        if out.len() >= MAX_PICKER_ENTRIES {
            break;
        }
        if cand.name.starts_with('.') {
            continue;
        }
        let Some((is_dir, size)) = cand.meta else {
            continue;
        };
        if !is_dir && !filter.matches(&cand.name) {
            continue;
        }
        out.push(FileEntry {
            name: cand.name,
            path: cand.path,
            is_dir,
            size: if is_dir { 0 } else { size },
        });
    }
    // Fold each name once, not twice per comparison.
    out.sort_by_cached_key(|e| (std::cmp::Reverse(e.is_dir), e.name.to_lowercase()));
    out
}

pub fn list_dir(dir: &Path, accept: &str) -> Vec<FileEntry> {
    let filter = AcceptFilter::parse(accept);
    let Ok(read) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let candidates = read.map(|entry| match entry {
        Ok(entry) => {
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = if name.starts_with('.') {
                None
            } else {
                entry
                    .metadata()
                    .ok()
                    .map(|meta| (meta.is_dir(), meta.len()))
            };
            PickerCandidate {
                name,
                path: entry.path(),
                meta,
            }
        }
        Err(_) => PickerCandidate {
            name: String::new(),
            path: PathBuf::new(),
            meta: None,
        },
    });
    collect_picker_entries(candidates, &filter)
}

/// Where the file picker opens: Downloads when it exists, else
/// the home directory, else the filesystem root.
pub fn picker_start_dir() -> PathBuf {
    if let Some(home) = home_dir() {
        let downloads = home.join("Downloads");
        if downloads.is_dir() {
            return downloads;
        }
        return home;
    }
    PathBuf::from("/")
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chief1111_list_dir_cap_constant() {
        assert_eq!(MAX_PICKER_ENTRIES, 10_000);
        let dir = std::env::temp_dir().join(format!("chief1111-picker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.txt"), b"x").unwrap();
        assert_eq!(list_dir(&dir, "").len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_dir_examined_entries_bounded() {
        // Hidden entries count as examined: the iterator must
        // not be drained past the examined bound, and a visible
        // entry beyond it is not reached.
        let pulled = std::cell::Cell::new(0usize);
        let total = MAX_PICKER_EXAMINED_ENTRIES + 5_000;
        let candidates = (0..total).map(|i| {
            pulled.set(pulled.get() + 1);
            if i + 1 == total {
                PickerCandidate {
                    name: "visible.txt".to_string(),
                    path: PathBuf::from("visible.txt"),
                    meta: Some((false, 1)),
                }
            } else {
                PickerCandidate {
                    name: format!(".hidden{i}"),
                    path: PathBuf::new(),
                    meta: None,
                }
            }
        });
        let out = collect_picker_entries(candidates, &AcceptFilter::parse(""));
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(pulled.get(), MAX_PICKER_EXAMINED_ENTRIES);
        // Accept-filtered entries count as examined too.
        let pulled = std::cell::Cell::new(0usize);
        let candidates = (0..total).map(|i| {
            pulled.set(pulled.get() + 1);
            PickerCandidate {
                name: format!("file{i}.bin"),
                path: PathBuf::new(),
                meta: Some((false, 1)),
            }
        });
        let out = collect_picker_entries(candidates, &AcceptFilter::parse(".png"));
        assert!(out.is_empty());
        assert_eq!(pulled.get(), MAX_PICKER_EXAMINED_ENTRIES);
    }

    #[test]
    fn hex_normalizes() {
        assert_eq!(normalize_hex("#F06423").as_deref(), Some("#f06423"));
        assert_eq!(normalize_hex("f60").as_deref(), Some("#ff6600"));
        assert_eq!(normalize_hex(" #abc ").as_deref(), Some("#aabbcc"));
        assert_eq!(normalize_hex("#12345"), None);
        assert_eq!(normalize_hex("red"), None);
        assert_eq!(normalize_hex(""), None);
        assert!(COLOR_PALETTE.iter().all(|c| normalize_hex(c).is_some()));
        assert_eq!(COLOR_PALETTE.len() % 8, 0);
    }

    #[test]
    fn dropdown_keyboard_skips_disabled_and_wraps() {
        let d = [false, true, false, true];
        assert_eq!(next_enabled(&d, 0, 1), Some(2));
        assert_eq!(next_enabled(&d, 2, 1), Some(0));
        assert_eq!(next_enabled(&d, 0, -1), Some(2));
        assert_eq!(next_enabled(&[true, true], 0, 1), None);
        assert_eq!(next_enabled(&[], 0, 1), None);
        assert_eq!(first_enabled(&d), Some(0));
        assert_eq!(dropdown_scroll(9, 0, 5, 20), 5);
        assert_eq!(dropdown_scroll(2, 5, 5, 20), 2);
        assert_eq!(dropdown_scroll(3, 0, 5, 4), 0);
    }

    #[test]
    fn accept_filtering() {
        assert!(accept_matches("", "anything.bin"));
        assert!(accept_matches(".png,.jpg", "Photo.PNG"));
        assert!(!accept_matches(".png", "notes.txt"));
        assert!(accept_matches("image/*", "a.webp"));
        assert!(!accept_matches("image/*", "a.mp3"));
        assert!(accept_matches("application/pdf", "a.pdf"));
        assert!(!accept_matches("application/x-unknown", "a.pdf"));
        assert!(accept_matches("*/*", "a.bin"));
    }

    #[test]
    fn list_dir_sorts_and_filters() {
        let dir = std::env::temp_dir().join(format!("crabby-pickers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("Zeta")).unwrap();
        std::fs::create_dir_all(dir.join("alpha")).unwrap();
        std::fs::write(dir.join("b.txt"), b"bb").unwrap();
        std::fs::write(dir.join("a.png"), b"a").unwrap();
        std::fs::write(dir.join(".hidden"), b"h").unwrap();
        let all = list_dir(&dir, "");
        let names: Vec<&str> = all.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["alpha", "Zeta", "a.png", "b.txt"]);
        let imgs = list_dir(&dir, "image/*");
        let names: Vec<&str> = imgs.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["alpha", "Zeta", "a.png"]);
        assert_eq!(imgs[2].size, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn chief0641b_next_enabled_terminates_and_scroll_saturates() {
        // delta 0 on a disabled current, and delta sharing
        // a factor with n, used to loop forever.
        assert_eq!(next_enabled(&[true, false], 0, 0), Some(1));
        assert_eq!(next_enabled(&[true, false, true, true], 0, 2), Some(1));
        // Ordinary +-1 navigation unchanged.
        assert_eq!(next_enabled(&[false, true, false], 0, 1), Some(2));
        assert_eq!(next_enabled(&[false, true, false], 0, -1), Some(2));
        assert_eq!(next_enabled(&[true, true], 0, 1), None);
        // Hostile highlight must not overflow.
        assert_eq!(dropdown_scroll(usize::MAX, 0, 5, 100), 95);
        assert_eq!(dropdown_scroll(50, 0, 5, 100), 46);
        // Parsed-once filter keeps accept semantics.
        let filter = AcceptFilter::parse(".png, image/*");
        assert!(filter.matches("a.PNG"));
        assert!(filter.matches("a.webp"));
        assert!(!filter.matches("a.mp3"));
    }

    #[test]
    fn chief0711_next_enabled_extreme_delta_and_accept_cap() {
        // isize::MAX/MIN delta overflowed `i + delta`
        // (panic in debug, wrap in release); normalized
        // rem_euclid preserves the stepped cycle.
        let d = [false, true, false, true];
        for delta in [isize::MAX, isize::MIN] {
            let got = next_enabled(&d, 0, delta).expect("enabled exists");
            assert!(!d[got], "delta {delta} landed on disabled {got}");
        }
        // Exact: MAX mod 4 = 3, MIN mod 4 = 0 (euclid).
        assert_eq!(next_enabled(&d, 0, isize::MAX), Some(2));
        assert_eq!(next_enabled(&[true, false], 0, isize::MIN), Some(1));
        // Accept tokens: deduped, capped, indexed. 100k
        // distinct tokens store at most MAX_ACCEPT_TOKENS;
        // tokens past the cap match nothing (fail-closed),
        // tokens inside it still match by extension/MIME/kind.
        let mut accept = String::from(".png, image/*, application/pdf");
        for i in 0..100_000 {
            accept.push_str(&format!(", .ext{i}"));
        }
        let filter = AcceptFilter::parse(&accept);
        let stored = filter.extensions.len() + filter.mime_types.len() + filter.kinds.len();
        assert!(stored <= MAX_ACCEPT_TOKENS, "{stored}");
        assert!(filter.matches("a.png"));
        assert!(filter.matches("a.webp"));
        assert!(filter.matches("a.pdf"));
        assert!(!filter.matches("a.ext99999"));
        // Duplicates do not consume the distinct budget:
        // a real token after 100k repeats still lands.
        let mut accept = ".png,".repeat(100_000);
        accept.push_str(".jpg");
        assert!(accept_matches(&accept, "a.jpg"));
        // Over-long tokens are ignored, not stored.
        let long = format!(".{}", "x".repeat(10_000));
        assert!(!accept_matches(&long, "a.png"));
        assert!(accept_matches(&format!("{long},.png"), "a.png"));
    }
}
