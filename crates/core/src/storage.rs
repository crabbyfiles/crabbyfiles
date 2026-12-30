//! Storage analytics for Explorer: where the bytes in a tree
//! actually are, in one bounded, honest walk.
//!
//! [`crate::entry::usage_report`] answers "how big is this tree"
//! with totals only; this module answers the follow-ups a storage
//! surface needs, without re-walking per question:
//!
//! - **Per-folder rollup**: every folder's direct and recursive
//!   (total) files/bytes, so a treemap or "biggest folders" list
//!   needs no second scan.
//! - **Extension and category breakdown**: files/logical/unique
//!   bytes per normalized extension (compound `tar.gz` kept whole)
//!   and per coarse category (images, video, archives, ...).
//! - **Largest files** and **stale files** (not modified since a
//!   cutoff, optionally above a size floor), with complete
//!   stale totals even when the returned list is capped.
//! - **Age buckets** for the whole tree, empty-file/folder counts,
//!   and sparse-file detection where the platform reports blocks.
//! - **Growth snapshots**: [`StorageReport::snapshot`] captures a
//!   compact, serializable summary; [`diff_snapshots`] compares
//!   two captures (added/removed/grown/shrunk folders, extension
//!   and category deltas) so "what grew since last week" is a
//!   diff, not a guess.
//!
//! Honesty rules, matching the rest of core:
//!
//! - Symlinks are never followed below the root (a symlinked root
//!   itself is resolved once). A link contributes its own length
//!   to `symlink_bytes`, never its target's size, and broken links
//!   are counted as such. Target bytes belong to the target tree.
//! - Hard links: `logical_bytes` counts every link (what a naive
//!   sum shows); `unique_bytes` counts each inode once (what
//!   deleting the tree would actually reclaim), credited to the
//!   first link in deterministic sorted-DFS order. Folder,
//!   extension, and category unique bytes use the same credit, so
//!   they sum to the tree total. Where inode identity is
//!   unavailable (non-Unix), unique equals logical and no hard
//!   link is reported as a duplicate.
//! - Bounded scans say so: hitting the entry cap, the depth cap,
//!   or cancellation sets flags on the report and
//!   [`StorageReport::is_complete`] is false; totals are then a
//!   floor, never silently presented as the whole tree.
//! - Unreadable/vanished entries are recorded (capped list,
//!   complete count) instead of silently skipped. A missing or
//!   non-directory root is an error, not an empty report.
//! - No file contents are read. This is metadata only.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::entry::{format_size, now_unix};

/// Default cap on entries examined by one scan.
pub const DEFAULT_MAX_ENTRIES: usize = 200_000;
/// Default cap on folder depth below the root that is descended.
pub const DEFAULT_MAX_DEPTH: usize = 64;
/// Default number of largest files returned.
pub const DEFAULT_MAX_LARGEST: usize = 50;
/// Default number of stale files returned (totals stay complete).
pub const DEFAULT_MAX_STALE: usize = 50;
/// Cap on recorded per-entry errors (the count stays complete).
pub const MAX_RECORDED_ERRORS: usize = 100;
/// One year in seconds, the default stale horizon.
pub const DEFAULT_STALE_AFTER_SECS: i64 = 365 * 24 * 60 * 60;

/// Coarse storage category for the breakdown view. Finer detail
/// lives in the per-extension stats; this is the "what kind of
/// stuff is eating the disk" grouping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StorageCategory {
    Images,
    Video,
    Audio,
    Documents,
    Spreadsheets,
    Presentations,
    Archives,
    Code,
    Text,
    Executables,
    Fonts,
    Databases,
    DiskImages,
    Other,
}

impl StorageCategory {
    pub fn label(self) -> &'static str {
        match self {
            StorageCategory::Images => "Images",
            StorageCategory::Video => "Video",
            StorageCategory::Audio => "Audio",
            StorageCategory::Documents => "Documents",
            StorageCategory::Spreadsheets => "Spreadsheets",
            StorageCategory::Presentations => "Presentations",
            StorageCategory::Archives => "Archives",
            StorageCategory::Code => "Code",
            StorageCategory::Text => "Text",
            StorageCategory::Executables => "Executables",
            StorageCategory::Fonts => "Fonts",
            StorageCategory::Databases => "Databases",
            StorageCategory::DiskImages => "Disk images",
            StorageCategory::Other => "Other",
        }
    }

    fn from_label(label: &str) -> Option<StorageCategory> {
        const ALL: [StorageCategory; 14] = [
            StorageCategory::Images,
            StorageCategory::Video,
            StorageCategory::Audio,
            StorageCategory::Documents,
            StorageCategory::Spreadsheets,
            StorageCategory::Presentations,
            StorageCategory::Archives,
            StorageCategory::Code,
            StorageCategory::Text,
            StorageCategory::Executables,
            StorageCategory::Fonts,
            StorageCategory::Databases,
            StorageCategory::DiskImages,
            StorageCategory::Other,
        ];
        ALL.into_iter().find(|c| c.label() == label)
    }
}

/// Category for a normalized extension (see [`storage_extension`]).
/// Compound archive extensions (`tar.gz`, ...) classify as
/// archives; a bare `gz` does too.
pub fn storage_category_for_extension(ext: &str) -> StorageCategory {
    use StorageCategory::*;
    match ext {
        "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp" | "svg" | "ico" | "tif" | "tiff"
        | "avif" | "heic" | "heif" | "jxl" | "qoi" | "tga" | "psd" | "xcf" | "raw" | "cr2"
        | "nef" | "dng" => Images,
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "wmv" | "flv" | "m4v" | "mpg" | "mpeg" | "3gp"
        | "mts" | "ts" => Video,
        "mp3" | "wav" | "flac" | "ogg" | "m4a" | "aac" | "opus" | "m4b" | "aiff" | "wma"
        | "mid" | "midi" => Audio,
        "pdf" | "doc" | "docx" | "docm" | "odt" | "rtf" | "epub" | "mobi" | "azw3" | "tex"
        | "pages" | "djvu" | "chm" => Documents,
        "xls" | "xlsx" | "xlsm" | "xlsb" | "ods" | "csv" | "tsv" | "numbers" => Spreadsheets,
        "ppt" | "pptx" | "pptm" | "odp" | "key" => Presentations,
        "zip" | "7z" | "rar" | "tar" | "gz" | "bz2" | "xz" | "zst" | "lz4" | "cab" | "tgz"
        | "tbz2" | "txz" | "tar.gz" | "tar.bz2" | "tar.xz" | "tar.zst" | "tar.lz4" => Archives,
        "rs" | "c" | "h" | "cpp" | "hpp" | "cc" | "py" | "js" | "mjs" | "cjs" | "jsx" | "tsx"
        | "go" | "java" | "kt" | "kts" | "swift" | "rb" | "php" | "html" | "htm" | "css"
        | "scss" | "sass" | "less" | "sh" | "bash" | "zsh" | "fish" | "ps1" | "bat" | "cmd"
        | "toml" | "yaml" | "yml" | "json" | "jsonc" | "xml" | "sql" | "lua" | "pl" | "r"
        | "scala" | "hs" | "ml" | "clj" | "ex" | "exs" | "erl" | "dart" | "vue" | "svelte"
        | "ipynb" | "lock" => Code,
        "txt" | "md" | "markdown" | "log" | "ini" | "cfg" | "conf" | "rst" | "org" | "text" => Text,
        "exe" | "msi" | "dll" | "so" | "dylib" | "appimage" | "deb" | "rpm" | "apk" | "com"
        | "scr" | "flatpak" | "bin" | "elf" | "o" | "a" | "lib" | "pdb" => Executables,
        "ttf" | "otf" | "woff" | "woff2" | "eot" | "fon" => Fonts,
        "db" | "sqlite" | "sqlite3" | "mdb" | "accdb" | "dbf" | "parquet" | "arrow" => Databases,
        "iso" | "dmg" | "img" | "vhd" | "vhdx" | "vmdk" | "qcow2" | "vdi" => DiskImages,
        _ => Other,
    }
}

/// Normalized extension for analytics: lowercase, no leading dot,
/// empty when there is none. A leading-dot name (`.gitignore`) has
/// no extension; a trailing dot (`notes.`) has none either.
/// Compound tarball suffixes stay whole (`tar.gz`, not `gz`) so
/// they do not merge with plain gzip files.
pub fn storage_extension(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    for compound in ["tar.gz", "tar.bz2", "tar.xz", "tar.zst", "tar.lz4"] {
        if lower.len() > compound.len() + 1
            && lower.ends_with(compound)
            && lower.as_bytes()[lower.len() - compound.len() - 1] == b'.'
        {
            return compound.to_string();
        }
    }
    match lower.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext.to_string(),
        _ => String::new(),
    }
}

/// What kind of entry a scan filter is being asked about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageEntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Bounds and knobs for one storage scan.
#[derive(Debug, Clone)]
pub struct StorageOptions {
    /// Cap on entries examined (files, folders, links, others,
    /// including skipped ones, so the cap bounds the work).
    pub max_entries: usize,
    /// Deepest entry depth scanned; the root is depth 0 and its
    /// children depth 1. Folders at the cap are counted but not
    /// descended, and the report says so.
    pub max_depth: usize,
    /// Include dot-named entries. When false they are skipped
    /// (and counted) and hidden folders are not descended.
    pub include_hidden: bool,
    /// Largest-files list length.
    pub max_largest: usize,
    /// Stale-files list length (stale totals stay complete).
    pub max_stale: usize,
    /// A file is stale when its mtime is at or before this Unix
    /// time. `None` means `now_unix - DEFAULT_STALE_AFTER_SECS`.
    pub stale_before_unix: Option<i64>,
    /// Stale files below this size are not counted as stale.
    pub stale_min_bytes: u64,
    /// "Now" for age buckets and the default stale cutoff.
    /// `None` uses the system clock; tests and reproducible
    /// reports set it explicitly.
    pub now_unix: Option<i64>,
}

impl Default for StorageOptions {
    fn default() -> Self {
        StorageOptions {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_depth: DEFAULT_MAX_DEPTH,
            include_hidden: true,
            max_largest: DEFAULT_MAX_LARGEST,
            max_stale: DEFAULT_MAX_STALE,
            stale_before_unix: None,
            stale_min_bytes: 0,
            now_unix: None,
        }
    }
}

impl StorageOptions {
    fn validate(&self) -> Result<(), StorageError> {
        if self.max_entries == 0 {
            return Err(StorageError::InvalidOptions(
                "max_entries must be at least 1".to_string(),
            ));
        }
        if self.max_depth > 4096 {
            return Err(StorageError::InvalidOptions(
                "max_depth must be at most 4096".to_string(),
            ));
        }
        Ok(())
    }

    fn now(&self) -> i64 {
        self.now_unix.unwrap_or_else(now_unix)
    }

    fn stale_before(&self, now: i64) -> i64 {
        self.stale_before_unix
            .unwrap_or_else(|| now.saturating_sub(DEFAULT_STALE_AFTER_SECS))
    }
}

/// Why a scan could not run at all. Per-entry problems during a
/// scan are recorded on the report instead of failing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageError {
    NotFound(PathBuf),
    NotDirectory(PathBuf),
    InvalidOptions(String),
    Io { path: PathBuf, reason: String },
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StorageError::NotFound(p) => write!(f, "not found: {}", p.display()),
            StorageError::NotDirectory(p) => write!(f, "not a directory: {}", p.display()),
            StorageError::InvalidOptions(r) => write!(f, "invalid storage options: {r}"),
            StorageError::Io { path, reason } => {
                write!(f, "cannot scan {}: {reason}", path.display())
            }
        }
    }
}

impl std::error::Error for StorageError {}

/// One entry the scan could not stat or read. The report keeps
/// the first [`MAX_RECORDED_ERRORS`] and a complete count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageEntryError {
    pub path: PathBuf,
    /// Stable tag: `stat`, `read-dir`, or `entry`.
    pub tag: &'static str,
    pub reason: String,
}

/// One regular file in the largest/stale lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageFile {
    pub path: PathBuf,
    pub size: u64,
    pub modified_unix: i64,
    pub extension: String,
    pub category: StorageCategory,
    /// Hard-link count where the platform reports it, else 1.
    pub link_count: u64,
    /// True when another link to the same inode was already
    /// credited in `unique_bytes`; deleting this link alone
    /// would reclaim nothing.
    pub hardlink_duplicate: bool,
}

/// Per-folder rollup. `direct_*` counts entries immediately in
/// the folder; `total_*` includes every descendant. The root
/// folder is included (depth 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderRollup {
    pub path: PathBuf,
    pub depth: usize,
    /// Counted entries immediately in the folder (hidden/
    /// excluded entries are not counted here).
    pub direct_entries: u64,
    pub direct_files: u64,
    pub direct_logical_bytes: u64,
    pub total_files: u64,
    pub total_dirs: u64,
    pub total_symlinks: u64,
    pub total_logical_bytes: u64,
    /// Inode-once bytes credited to this subtree (see module
    /// docs for the hard-link credit rule).
    pub total_unique_bytes: u64,
    /// Allocated (on-disk) bytes credited to this subtree where
    /// the platform reports blocks; logical bytes elsewhere.
    pub total_allocated_bytes: u64,
    pub total_symlink_bytes: u64,
}

impl FolderRollup {
    /// Share of the root's unique bytes, in basis points
    /// (10_000 = 100%). Zero when the root has no unique bytes.
    pub fn share_basis_points(&self, root_unique_bytes: u64) -> u64 {
        if root_unique_bytes == 0 {
            return 0;
        }
        ((self.total_unique_bytes as u128 * 10_000) / root_unique_bytes as u128) as u64
    }
}

/// Files/bytes for one normalized extension (`""` = no extension).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionStat {
    pub extension: String,
    pub files: u64,
    pub logical_bytes: u64,
    pub unique_bytes: u64,
}

impl ExtensionStat {
    pub fn label(&self) -> &str {
        if self.extension.is_empty() {
            "(none)"
        } else {
            &self.extension
        }
    }
}

/// Files/bytes for one [`StorageCategory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategoryStat {
    pub category: StorageCategory,
    pub files: u64,
    pub logical_bytes: u64,
    pub unique_bytes: u64,
}

/// Modification-age bucket for regular files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgeBucket {
    pub label: &'static str,
    pub files: u64,
    pub logical_bytes: u64,
}

const AGE_LABELS: [&str; 6] = [
    "under 30 days",
    "30-90 days",
    "90 days-1 year",
    "1-3 years",
    "over 3 years",
    "future or unknown",
];

fn age_bucket_index(now: i64, modified_unix: i64) -> usize {
    if modified_unix <= 0 || modified_unix > now {
        return 5;
    }
    let age = now - modified_unix;
    const DAY: i64 = 24 * 60 * 60;
    if age < 30 * DAY {
        0
    } else if age < 90 * DAY {
        1
    } else if age < 365 * DAY {
        2
    } else if age < 3 * 365 * DAY {
        3
    } else {
        4
    }
}

/// The whole result of one storage scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageReport {
    pub root: PathBuf,
    pub scanned_at_unix: i64,
    /// Entries examined under the root (including skipped).
    pub visited: usize,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub broken_symlinks: u64,
    /// FIFOs, sockets, devices: counted, never read.
    pub other_entries: u64,
    /// Sum of regular-file lengths, every hard link counted.
    pub logical_bytes: u64,
    /// Sum counting each inode once (reclaimable by deletion).
    pub unique_bytes: u64,
    /// On-disk allocated bytes for the unique inodes where the
    /// platform reports blocks; equals `unique_bytes` elsewhere.
    pub allocated_bytes: u64,
    /// Sum of symlink lengths (targets never counted here).
    pub symlink_bytes: u64,
    /// Extra hard links beyond the first per inode.
    pub hardlink_duplicates: u64,
    /// Bytes the extra links would double-count.
    pub hardlink_double_counted_bytes: u64,
    pub empty_files: u64,
    /// Folders with no counted entries (root included if empty).
    pub empty_dirs: u64,
    /// Files whose allocated bytes are below their length.
    pub sparse_files: u64,
    /// Per-folder rollups, biggest (unique bytes) first, then
    /// by path. Includes the root.
    pub folders: Vec<FolderRollup>,
    /// Per-extension stats, unique bytes descending, then name.
    pub extensions: Vec<ExtensionStat>,
    /// Per-category stats, unique bytes descending. Categories
    /// with no files are omitted.
    pub categories: Vec<CategoryStat>,
    /// Largest regular files, size descending, then path.
    pub largest: Vec<StorageFile>,
    /// Stale files (see [`StorageOptions`]), size descending,
    /// then oldest, then path. Capped; totals below are complete
    /// for the scanned portion.
    pub stale: Vec<StorageFile>,
    pub stale_count: u64,
    pub stale_bytes: u64,
    pub age_buckets: Vec<AgeBucket>,
    /// Entries skipped because they are dot-named and hidden
    /// entries were not included.
    pub skipped_hidden: u64,
    /// Entries skipped by the caller's exclusion filter.
    pub excluded_entries: u64,
    /// Folders counted but not descended due to the depth cap.
    pub depth_limited_dirs: u64,
    pub errors: Vec<StorageEntryError>,
    pub error_count: u64,
    /// Entry cap reached with work remaining.
    pub truncated: bool,
    pub cancelled: bool,
}

impl StorageReport {
    /// True only when the whole tree was scanned: no cap, no
    /// cancellation, no depth limit, no unreadable entries.
    /// Skipped-hidden/excluded entries are the caller's choice
    /// and do not make a scan incomplete.
    pub fn is_complete(&self) -> bool {
        !self.truncated && !self.cancelled && self.depth_limited_dirs == 0 && self.error_count == 0
    }

    /// Bytes deleting this tree would reclaim from regular files
    /// plus the links themselves.
    pub fn reclaimable_bytes(&self) -> u64 {
        self.unique_bytes.saturating_add(self.symlink_bytes)
    }

    /// Compact snapshot for later growth comparison.
    pub fn snapshot(&self) -> StorageSnapshot {
        let mut folders: Vec<FolderSnapshot> = self
            .folders
            .iter()
            .map(|f| FolderSnapshot {
                path: f.path.clone(),
                logical_bytes: f.total_logical_bytes,
                unique_bytes: f.total_unique_bytes,
                files: f.total_files,
            })
            .collect();
        folders.sort_by(|a, b| a.path.cmp(&b.path));
        StorageSnapshot {
            root: self.root.clone(),
            taken_at_unix: self.scanned_at_unix,
            files: self.files,
            dirs: self.dirs,
            symlinks: self.symlinks,
            logical_bytes: self.logical_bytes,
            unique_bytes: self.unique_bytes,
            allocated_bytes: self.allocated_bytes,
            folders,
            extensions: self.extensions.clone(),
            categories: self.categories.clone(),
        }
    }
}

/// Scan `root` with default progress/cancel handling.
pub fn scan_storage(root: &Path, options: &StorageOptions) -> Result<StorageReport, StorageError> {
    scan_storage_with(
        root,
        options,
        &AtomicBool::new(false),
        &mut |_| {},
        &mut |_, _| false,
    )
}

/// Scan `root` with cancellation, progress (entries visited),
/// and an exclusion filter. The filter is asked about every
/// entry under the root before it is counted or descended;
/// returning true skips the entry (a folder's whole subtree)
/// and counts it in `excluded_entries`. This is how the agent
/// facade keeps denied/sensitive subtrees out of the numbers
/// entirely instead of filtering names after the fact.
pub fn scan_storage_with(
    root: &Path,
    options: &StorageOptions,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(usize),
    exclude: &mut dyn FnMut(&Path, StorageEntryKind) -> bool,
) -> Result<StorageReport, StorageError> {
    options.validate()?;
    let root_meta =
        fs::symlink_metadata(root).map_err(|_| StorageError::NotFound(root.to_path_buf()))?;
    // A symlinked root is resolved once (the user pointed at it);
    // links below the root are never followed.
    let root_path = if root_meta.file_type().is_symlink() {
        fs::canonicalize(root).map_err(|_| StorageError::NotFound(root.to_path_buf()))?
    } else {
        root.to_path_buf()
    };
    if !fs::metadata(&root_path)
        .map(|m| m.is_dir())
        .unwrap_or(false)
    {
        return Err(StorageError::NotDirectory(root.to_path_buf()));
    }
    // The root itself must be readable, or there is no report to
    // give: an unreadable root is an error, not an empty tree.
    fs::read_dir(&root_path).map_err(|e| StorageError::Io {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    let now = options.now();
    let stale_before = options.stale_before(now);
    let mut report = StorageReport {
        root: root_path.clone(),
        scanned_at_unix: now,
        visited: 0,
        files: 0,
        dirs: 0,
        symlinks: 0,
        broken_symlinks: 0,
        other_entries: 0,
        logical_bytes: 0,
        unique_bytes: 0,
        allocated_bytes: 0,
        symlink_bytes: 0,
        hardlink_duplicates: 0,
        hardlink_double_counted_bytes: 0,
        empty_files: 0,
        empty_dirs: 0,
        sparse_files: 0,
        folders: Vec::new(),
        extensions: Vec::new(),
        categories: Vec::new(),
        largest: Vec::new(),
        stale: Vec::new(),
        stale_count: 0,
        stale_bytes: 0,
        age_buckets: AGE_LABELS
            .iter()
            .map(|label| AgeBucket {
                label,
                files: 0,
                logical_bytes: 0,
            })
            .collect(),
        skipped_hidden: 0,
        excluded_entries: 0,
        depth_limited_dirs: 0,
        errors: Vec::new(),
        error_count: 0,
        truncated: false,
        cancelled: false,
    };

    let mut folders: BTreeMap<PathBuf, FolderRollup> = BTreeMap::new();
    folders.insert(
        root_path.clone(),
        FolderRollup {
            path: root_path.clone(),
            depth: 0,
            direct_entries: 0,
            direct_files: 0,
            direct_logical_bytes: 0,
            total_files: 0,
            total_dirs: 0,
            total_symlinks: 0,
            total_logical_bytes: 0,
            total_unique_bytes: 0,
            total_allocated_bytes: 0,
            total_symlink_bytes: 0,
        },
    );
    let mut extensions: BTreeMap<String, ExtensionStat> = BTreeMap::new();
    let mut categories: HashMap<StorageCategory, CategoryStat> = HashMap::new();
    let mut largest: Vec<StorageFile> = Vec::new();
    let mut stale: Vec<StorageFile> = Vec::new();
    #[cfg(unix)]
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();

    let mut record_error =
        |report: &mut StorageReport, path: &Path, tag: &'static str, reason: String| {
            report.error_count += 1;
            if report.errors.len() < MAX_RECORDED_ERRORS {
                report.errors.push(StorageEntryError {
                    path: path.to_path_buf(),
                    tag,
                    reason,
                });
            }
        };

    // Iterative sorted DFS: children are pushed in reverse so
    // they pop in name order, making hard-link credit and every
    // tie-break deterministic.
    let mut stack: Vec<(PathBuf, usize)> = Vec::new();
    push_children(&root_path, 1, &mut stack, &mut report, &mut record_error);

    while let Some((path, depth)) = stack.pop() {
        if cancel.load(Ordering::SeqCst) {
            report.cancelled = true;
            break;
        }
        if report.visited >= options.max_entries {
            report.truncated = true;
            break;
        }
        report.visited += 1;
        if report.visited % 1024 == 0 {
            progress(report.visited);
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !options.include_hidden && name.starts_with('.') && name.len() > 1 {
            report.skipped_hidden += 1;
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                record_error(&mut report, &path, "stat", e.to_string());
                continue;
            }
        };
        let kind = if meta.file_type().is_symlink() {
            StorageEntryKind::Symlink
        } else if meta.is_dir() {
            StorageEntryKind::Dir
        } else if meta.is_file() {
            StorageEntryKind::File
        } else {
            StorageEntryKind::Other
        };
        if exclude(&path, kind) {
            report.excluded_entries += 1;
            continue;
        }
        let parent = path.parent().map(|p| p.to_path_buf());
        if let Some(parent) = &parent {
            if let Some(rollup) = folders.get_mut(parent) {
                rollup.direct_entries += 1;
            }
        }
        match kind {
            StorageEntryKind::Symlink => {
                report.symlinks += 1;
                report.symlink_bytes = report.symlink_bytes.saturating_add(meta.len());
                if fs::metadata(&path).is_err() {
                    report.broken_symlinks += 1;
                }
                if let Some(parent) = &parent {
                    if let Some(rollup) = folders.get_mut(parent) {
                        rollup.total_symlinks += 1;
                        rollup.total_symlink_bytes =
                            rollup.total_symlink_bytes.saturating_add(meta.len());
                    }
                }
            }
            StorageEntryKind::Dir => {
                report.dirs += 1;
                folders.entry(path.clone()).or_insert(FolderRollup {
                    path: path.clone(),
                    depth,
                    direct_entries: 0,
                    direct_files: 0,
                    direct_logical_bytes: 0,
                    total_files: 0,
                    total_dirs: 0,
                    total_symlinks: 0,
                    total_logical_bytes: 0,
                    total_unique_bytes: 0,
                    total_allocated_bytes: 0,
                    total_symlink_bytes: 0,
                });
                if let Some(parent) = &parent {
                    if let Some(rollup) = folders.get_mut(parent) {
                        rollup.total_dirs += 1;
                    }
                }
                if depth >= options.max_depth {
                    report.depth_limited_dirs += 1;
                } else {
                    push_children(&path, depth + 1, &mut stack, &mut report, &mut record_error);
                }
            }
            StorageEntryKind::Other => {
                report.other_entries += 1;
            }
            StorageEntryKind::File => {
                let size = meta.len();
                let modified_unix = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                #[cfg(unix)]
                let (link_count, allocated, hardlink_duplicate) = {
                    use std::os::unix::fs::MetadataExt;
                    let duplicate = !seen_inodes.insert((meta.dev(), meta.ino()));
                    (meta.nlink(), meta.blocks().saturating_mul(512), duplicate)
                };
                #[cfg(not(unix))]
                let (link_count, allocated, hardlink_duplicate) = (1u64, size, false);
                let unique = if hardlink_duplicate { 0 } else { size };
                let unique_allocated = if hardlink_duplicate { 0 } else { allocated };

                report.files += 1;
                report.logical_bytes = report.logical_bytes.saturating_add(size);
                report.unique_bytes = report.unique_bytes.saturating_add(unique);
                report.allocated_bytes = report.allocated_bytes.saturating_add(unique_allocated);
                if size == 0 {
                    report.empty_files += 1;
                }
                if allocated < size {
                    report.sparse_files += 1;
                }
                if hardlink_duplicate {
                    report.hardlink_duplicates += 1;
                    report.hardlink_double_counted_bytes =
                        report.hardlink_double_counted_bytes.saturating_add(size);
                }
                let bucket = &mut report.age_buckets[age_bucket_index(now, modified_unix)];
                bucket.files += 1;
                bucket.logical_bytes = bucket.logical_bytes.saturating_add(size);

                let extension = storage_extension(&name);
                let category = storage_category_for_extension(&extension);
                let ext_stat = extensions
                    .entry(extension.clone())
                    .or_insert(ExtensionStat {
                        extension: extension.clone(),
                        files: 0,
                        logical_bytes: 0,
                        unique_bytes: 0,
                    });
                ext_stat.files += 1;
                ext_stat.logical_bytes = ext_stat.logical_bytes.saturating_add(size);
                ext_stat.unique_bytes = ext_stat.unique_bytes.saturating_add(unique);
                let cat_stat = categories.entry(category).or_insert(CategoryStat {
                    category,
                    files: 0,
                    logical_bytes: 0,
                    unique_bytes: 0,
                });
                cat_stat.files += 1;
                cat_stat.logical_bytes = cat_stat.logical_bytes.saturating_add(size);
                cat_stat.unique_bytes = cat_stat.unique_bytes.saturating_add(unique);

                if let Some(parent) = &parent {
                    if let Some(rollup) = folders.get_mut(parent) {
                        rollup.direct_files += 1;
                        rollup.direct_logical_bytes =
                            rollup.direct_logical_bytes.saturating_add(size);
                        rollup.total_files += 1;
                        rollup.total_logical_bytes =
                            rollup.total_logical_bytes.saturating_add(size);
                        rollup.total_unique_bytes =
                            rollup.total_unique_bytes.saturating_add(unique);
                        rollup.total_allocated_bytes = rollup
                            .total_allocated_bytes
                            .saturating_add(unique_allocated);
                    }
                }

                let fact = StorageFile {
                    path: path.clone(),
                    size,
                    modified_unix,
                    extension,
                    category,
                    link_count,
                    hardlink_duplicate,
                };
                largest.push(fact.clone());
                if modified_unix > 0
                    && modified_unix <= stale_before
                    && size >= options.stale_min_bytes
                {
                    report.stale_count += 1;
                    report.stale_bytes = report.stale_bytes.saturating_add(size);
                    stale.push(fact);
                }
            }
        }
    }
    progress(report.visited);

    // Roll totals up: deepest folders first, each adding its
    // totals into its parent. Direct-file totals were credited
    // to the immediate parent during the walk; symlink/dir
    // counts likewise, so only the recursive sums move here.
    let mut order: Vec<PathBuf> = folders.keys().cloned().collect();
    order.sort_by_key(|p| std::cmp::Reverse(folders[p].depth));
    for path in order {
        if path == root_path {
            continue;
        }
        let Some(parent) = path.parent().map(|p| p.to_path_buf()) else {
            continue;
        };
        if !folders.contains_key(&parent) {
            continue;
        }
        let child = folders[&path].clone();
        if let Some(rollup) = folders.get_mut(&parent) {
            rollup.total_files += child.total_files;
            rollup.total_dirs += child.total_dirs;
            rollup.total_symlinks += child.total_symlinks;
            rollup.total_logical_bytes = rollup
                .total_logical_bytes
                .saturating_add(child.total_logical_bytes);
            rollup.total_unique_bytes = rollup
                .total_unique_bytes
                .saturating_add(child.total_unique_bytes);
            rollup.total_allocated_bytes = rollup
                .total_allocated_bytes
                .saturating_add(child.total_allocated_bytes);
            rollup.total_symlink_bytes = rollup
                .total_symlink_bytes
                .saturating_add(child.total_symlink_bytes);
        }
    }
    // The walk credited each file/dir/link to its immediate
    // parent's totals, so parents of leaves already hold direct
    // counts; the rollup above would double-count a folder's own
    // direct entries if they were also in the child. They are
    // not: a child's totals hold only its subtree. But the
    // immediate-parent credit means `total_files` for a folder
    // started as its direct count, and children add theirs:
    // exactly the recursive total. One correction: `total_dirs`
    // for a folder was seeded with its direct subfolder count,
    // and each child adds its own descendant count, which is
    // also exactly recursive. No adjustment needed.

    report.empty_dirs = folders.values().filter(|f| f.direct_entries == 0).count() as u64;
    let mut folder_list: Vec<FolderRollup> = folders.into_values().collect();
    folder_list.sort_by(|a, b| {
        b.total_unique_bytes
            .cmp(&a.total_unique_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    report.folders = folder_list;

    let mut extension_list: Vec<ExtensionStat> = extensions.into_values().collect();
    extension_list.sort_by(|a, b| {
        b.unique_bytes
            .cmp(&a.unique_bytes)
            .then_with(|| a.extension.cmp(&b.extension))
    });
    report.extensions = extension_list;

    let mut category_list: Vec<CategoryStat> = categories.into_values().collect();
    category_list.sort_by(|a, b| {
        b.unique_bytes
            .cmp(&a.unique_bytes)
            .then_with(|| a.category.label().cmp(b.category.label()))
    });
    report.categories = category_list;

    largest.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.path.cmp(&b.path)));
    largest.truncate(options.max_largest);
    report.largest = largest;

    stale.sort_by(|a, b| {
        b.size
            .cmp(&a.size)
            .then_with(|| a.modified_unix.cmp(&b.modified_unix))
            .then_with(|| a.path.cmp(&b.path))
    });
    stale.truncate(options.max_stale);
    report.stale = stale;

    Ok(report)
}

fn push_children(
    dir: &Path,
    depth: usize,
    stack: &mut Vec<(PathBuf, usize)>,
    report: &mut StorageReport,
    record_error: &mut dyn FnMut(&mut StorageReport, &Path, &'static str, String),
) {
    let read = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) => {
            record_error(report, dir, "read-dir", e.to_string());
            return;
        }
    };
    let mut children: Vec<PathBuf> = Vec::new();
    for item in read {
        match item {
            Ok(item) => children.push(item.path()),
            Err(e) => record_error(report, dir, "entry", e.to_string()),
        }
    }
    children.sort();
    for child in children.into_iter().rev() {
        stack.push((child, depth));
    }
}

/// One folder inside a [`StorageSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderSnapshot {
    pub path: PathBuf,
    pub logical_bytes: u64,
    pub unique_bytes: u64,
    pub files: u64,
}

/// Compact, serializable capture of a storage scan for growth
/// comparison. Produced by [`StorageReport::snapshot`];
/// [`encode_snapshot`]/[`decode_snapshot`] persist it in an own
/// versioned text format (no new dependencies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageSnapshot {
    pub root: PathBuf,
    pub taken_at_unix: i64,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub logical_bytes: u64,
    pub unique_bytes: u64,
    pub allocated_bytes: u64,
    /// Sorted by path.
    pub folders: Vec<FolderSnapshot>,
    pub extensions: Vec<ExtensionStat>,
    pub categories: Vec<CategoryStat>,
}

const SNAPSHOT_HEADER: &str = "crabby-storage-snapshot\t1";
/// Decode bound: a snapshot is folder/extension rows, never a
/// file listing, so this is generous while still bounded.
const MAX_SNAPSHOT_LINES: usize = 1_000_000;

fn escape_field(value: &str) -> String {
    foundation::text::escape_field(value)
}

fn unescape_field(value: &str) -> Result<String, String> {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            _ => return Err(format!("bad escape in snapshot field {value:?}")),
        }
    }
    Ok(out)
}

/// Serialize a snapshot to the versioned text format.
pub fn encode_snapshot(snapshot: &StorageSnapshot) -> String {
    let mut out = String::new();
    out.push_str(SNAPSHOT_HEADER);
    out.push('\n');
    out.push_str(&format!(
        "root\t{}\n",
        escape_field(&snapshot.root.to_string_lossy())
    ));
    out.push_str(&format!("taken_at\t{}\n", snapshot.taken_at_unix));
    out.push_str(&format!(
        "totals\t{}\t{}\t{}\t{}\t{}\t{}\n",
        snapshot.files,
        snapshot.dirs,
        snapshot.symlinks,
        snapshot.logical_bytes,
        snapshot.unique_bytes,
        snapshot.allocated_bytes
    ));
    for folder in &snapshot.folders {
        out.push_str(&format!(
            "folder\t{}\t{}\t{}\t{}\n",
            escape_field(&folder.path.to_string_lossy()),
            folder.logical_bytes,
            folder.unique_bytes,
            folder.files
        ));
    }
    for ext in &snapshot.extensions {
        out.push_str(&format!(
            "ext\t{}\t{}\t{}\t{}\n",
            escape_field(&ext.extension),
            ext.files,
            ext.logical_bytes,
            ext.unique_bytes
        ));
    }
    for cat in &snapshot.categories {
        out.push_str(&format!(
            "cat\t{}\t{}\t{}\t{}\n",
            cat.category.label(),
            cat.files,
            cat.logical_bytes,
            cat.unique_bytes
        ));
    }
    out
}

/// Parse a snapshot written by [`encode_snapshot`]. Unknown
/// lines, bad numbers, duplicate folders, and oversized inputs
/// are rejected with a reason rather than partially loaded.
pub fn decode_snapshot(text: &str) -> Result<StorageSnapshot, String> {
    let mut lines = text.lines();
    match lines.next() {
        Some(header) if header == SNAPSHOT_HEADER => {}
        _ => return Err("not a crabby storage snapshot (bad header)".to_string()),
    }
    let mut root: Option<PathBuf> = None;
    let mut taken_at: Option<i64> = None;
    let mut totals: Option<(u64, u64, u64, u64, u64, u64)> = None;
    let mut folders: Vec<FolderSnapshot> = Vec::new();
    let mut folder_paths: HashSet<PathBuf> = HashSet::new();
    let mut extensions: Vec<ExtensionStat> = Vec::new();
    let mut categories: Vec<CategoryStat> = Vec::new();
    let parse_u64 = |field: &str, what: &str| -> Result<u64, String> {
        field
            .parse::<u64>()
            .map_err(|_| format!("bad {what} in snapshot: {field:?}"))
    };
    for (index, line) in lines.enumerate() {
        if index >= MAX_SNAPSHOT_LINES {
            return Err("storage snapshot too large".to_string());
        }
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        match fields[0] {
            "root" if fields.len() == 2 => {
                root = Some(PathBuf::from(unescape_field(fields[1])?));
            }
            "taken_at" if fields.len() == 2 => {
                taken_at = Some(
                    fields[1]
                        .parse::<i64>()
                        .map_err(|_| format!("bad taken_at in snapshot: {:?}", fields[1]))?,
                );
            }
            "totals" if fields.len() == 7 => {
                totals = Some((
                    parse_u64(fields[1], "files")?,
                    parse_u64(fields[2], "dirs")?,
                    parse_u64(fields[3], "symlinks")?,
                    parse_u64(fields[4], "logical bytes")?,
                    parse_u64(fields[5], "unique bytes")?,
                    parse_u64(fields[6], "allocated bytes")?,
                ));
            }
            "folder" if fields.len() == 5 => {
                let path = PathBuf::from(unescape_field(fields[1])?);
                if !folder_paths.insert(path.clone()) {
                    return Err(format!("duplicate folder in snapshot: {}", path.display()));
                }
                folders.push(FolderSnapshot {
                    path,
                    logical_bytes: parse_u64(fields[2], "folder logical bytes")?,
                    unique_bytes: parse_u64(fields[3], "folder unique bytes")?,
                    files: parse_u64(fields[4], "folder files")?,
                });
            }
            "ext" if fields.len() == 5 => {
                extensions.push(ExtensionStat {
                    extension: unescape_field(fields[1])?,
                    files: parse_u64(fields[2], "extension files")?,
                    logical_bytes: parse_u64(fields[3], "extension logical bytes")?,
                    unique_bytes: parse_u64(fields[4], "extension unique bytes")?,
                });
            }
            "cat" if fields.len() == 5 => {
                let category = StorageCategory::from_label(fields[1])
                    .ok_or_else(|| format!("unknown category in snapshot: {:?}", fields[1]))?;
                categories.push(CategoryStat {
                    category,
                    files: parse_u64(fields[2], "category files")?,
                    logical_bytes: parse_u64(fields[3], "category logical bytes")?,
                    unique_bytes: parse_u64(fields[4], "category unique bytes")?,
                });
            }
            other => return Err(format!("unknown snapshot line: {other:?}")),
        }
    }
    let (files, dirs, symlinks, logical_bytes, unique_bytes, allocated_bytes) =
        totals.ok_or_else(|| "storage snapshot missing totals".to_string())?;
    folders.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(StorageSnapshot {
        root: root.ok_or_else(|| "storage snapshot missing root".to_string())?,
        taken_at_unix: taken_at.ok_or_else(|| "storage snapshot missing taken_at".to_string())?,
        files,
        dirs,
        symlinks,
        logical_bytes,
        unique_bytes,
        allocated_bytes,
        folders,
        extensions,
        categories,
    })
}

/// How one folder changed between snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderChangeKind {
    Added,
    Removed,
    Grown,
    Shrunk,
    /// Same unique bytes, different file count.
    Rearranged,
}

/// One changed folder between two snapshots. Deltas are
/// `new - old` in unique (reclaimable) bytes unless named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderChange {
    pub path: PathBuf,
    pub kind: FolderChangeKind,
    pub old_unique_bytes: u64,
    pub new_unique_bytes: u64,
    pub delta_unique_bytes: i128,
    pub delta_logical_bytes: i128,
    pub old_files: u64,
    pub new_files: u64,
}

/// One changed extension/category row between snapshots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakdownChange {
    pub key: String,
    pub old_files: u64,
    pub new_files: u64,
    pub old_unique_bytes: u64,
    pub new_unique_bytes: u64,
    pub delta_unique_bytes: i128,
}

/// Growth comparison of two snapshots of (normally) one tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotDiff {
    /// False when the snapshots describe different roots; the
    /// diff is still computed, but callers should warn.
    pub roots_match: bool,
    /// `new.taken_at - old.taken_at` (negative if out of order).
    pub elapsed_secs: i64,
    pub delta_files: i128,
    pub delta_dirs: i128,
    pub delta_unique_bytes: i128,
    pub delta_logical_bytes: i128,
    /// Changed folders only, biggest absolute unique-byte delta
    /// first, then path.
    pub folder_changes: Vec<FolderChange>,
    pub unchanged_folders: usize,
    pub extension_changes: Vec<BreakdownChange>,
    pub category_changes: Vec<BreakdownChange>,
}

impl SnapshotDiff {
    /// The folder that grew the most (unique bytes), if any grew.
    pub fn fastest_growing_folder(&self) -> Option<&FolderChange> {
        self.folder_changes
            .iter()
            .filter(|c| c.delta_unique_bytes > 0)
            .max_by_key(|c| c.delta_unique_bytes)
    }

    /// Average unique-byte growth per day over the elapsed
    /// window; `None` when the window is not positive.
    pub fn unique_bytes_per_day(&self) -> Option<i128> {
        if self.elapsed_secs <= 0 {
            return None;
        }
        Some(self.delta_unique_bytes * 86_400 / self.elapsed_secs as i128)
    }
}

fn breakdown_diff(old: &[(String, u64, u64)], new: &[(String, u64, u64)]) -> Vec<BreakdownChange> {
    let old_map: HashMap<&str, (u64, u64)> =
        old.iter().map(|(k, f, b)| (k.as_str(), (*f, *b))).collect();
    let new_map: HashMap<&str, (u64, u64)> =
        new.iter().map(|(k, f, b)| (k.as_str(), (*f, *b))).collect();
    let mut keys: Vec<&str> = old_map.keys().chain(new_map.keys()).copied().collect();
    keys.sort_unstable();
    keys.dedup();
    let mut changes = Vec::new();
    for key in keys {
        let (old_files, old_bytes) = old_map.get(key).copied().unwrap_or((0, 0));
        let (new_files, new_bytes) = new_map.get(key).copied().unwrap_or((0, 0));
        if old_files == new_files && old_bytes == new_bytes {
            continue;
        }
        changes.push(BreakdownChange {
            key: key.to_string(),
            old_files,
            new_files,
            old_unique_bytes: old_bytes,
            new_unique_bytes: new_bytes,
            delta_unique_bytes: new_bytes as i128 - old_bytes as i128,
        });
    }
    changes.sort_by(|a, b| {
        b.delta_unique_bytes
            .abs()
            .cmp(&a.delta_unique_bytes.abs())
            .then_with(|| a.key.cmp(&b.key))
    });
    changes
}

/// Compare two snapshots. Folder identity is the full path, so
/// snapshots of the same root compare folder-by-folder; a moved
/// tree reads as removed + added, which is the honest answer.
pub fn diff_snapshots(old: &StorageSnapshot, new: &StorageSnapshot) -> SnapshotDiff {
    let old_folders: HashMap<&Path, &FolderSnapshot> =
        old.folders.iter().map(|f| (f.path.as_path(), f)).collect();
    let new_folders: HashMap<&Path, &FolderSnapshot> =
        new.folders.iter().map(|f| (f.path.as_path(), f)).collect();
    let mut paths: Vec<&Path> = old_folders
        .keys()
        .chain(new_folders.keys())
        .copied()
        .collect();
    paths.sort_unstable();
    paths.dedup();
    let mut folder_changes = Vec::new();
    let mut unchanged_folders = 0usize;
    for path in paths {
        let before = old_folders.get(path);
        let after = new_folders.get(path);
        let (old_unique, old_logical, old_files) = before
            .map(|f| (f.unique_bytes, f.logical_bytes, f.files))
            .unwrap_or((0, 0, 0));
        let (new_unique, new_logical, new_files) = after
            .map(|f| (f.unique_bytes, f.logical_bytes, f.files))
            .unwrap_or((0, 0, 0));
        if before.is_some()
            && after.is_some()
            && old_unique == new_unique
            && old_logical == new_logical
            && old_files == new_files
        {
            unchanged_folders += 1;
            continue;
        }
        let kind = match (before, after) {
            (None, Some(_)) => FolderChangeKind::Added,
            (Some(_), None) => FolderChangeKind::Removed,
            _ if new_unique > old_unique => FolderChangeKind::Grown,
            _ if new_unique < old_unique => FolderChangeKind::Shrunk,
            _ => FolderChangeKind::Rearranged,
        };
        folder_changes.push(FolderChange {
            path: path.to_path_buf(),
            kind,
            old_unique_bytes: old_unique,
            new_unique_bytes: new_unique,
            delta_unique_bytes: new_unique as i128 - old_unique as i128,
            delta_logical_bytes: new_logical as i128 - old_logical as i128,
            old_files,
            new_files,
        });
    }
    folder_changes.sort_by(|a, b| {
        b.delta_unique_bytes
            .abs()
            .cmp(&a.delta_unique_bytes.abs())
            .then_with(|| a.path.cmp(&b.path))
    });
    let ext_rows = |s: &StorageSnapshot| -> Vec<(String, u64, u64)> {
        s.extensions
            .iter()
            .map(|e| (e.extension.clone(), e.files, e.unique_bytes))
            .collect()
    };
    let cat_rows = |s: &StorageSnapshot| -> Vec<(String, u64, u64)> {
        s.categories
            .iter()
            .map(|c| (c.category.label().to_string(), c.files, c.unique_bytes))
            .collect()
    };
    SnapshotDiff {
        roots_match: old.root == new.root,
        elapsed_secs: new.taken_at_unix.saturating_sub(old.taken_at_unix),
        delta_files: new.files as i128 - old.files as i128,
        delta_dirs: new.dirs as i128 - old.dirs as i128,
        delta_unique_bytes: new.unique_bytes as i128 - old.unique_bytes as i128,
        delta_logical_bytes: new.logical_bytes as i128 - old.logical_bytes as i128,
        folder_changes,
        unchanged_folders,
        extension_changes: breakdown_diff(&ext_rows(old), &ext_rows(new)),
        category_changes: breakdown_diff(&cat_rows(old), &cat_rows(new)),
    }
}

/// Plain-text summary for a details pane or clipboard: totals,
/// biggest folders/categories, largest files, stale summary.
/// Incomplete scans are labeled as such in the first lines.
pub fn format_storage_report(report: &StorageReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("Storage: {}\n", report.root.display()));
    if !report.is_complete() {
        out.push_str(&format!(
            "Partial scan (truncated: {}, cancelled: {}, depth-limited folders: {}, errors: {}); totals are a floor.\n",
            report.truncated, report.cancelled, report.depth_limited_dirs, report.error_count
        ));
    }
    out.push_str(&format!(
        "{} files, {} folders, {} symlinks ({} broken)\n",
        report.files, report.dirs, report.symlinks, report.broken_symlinks
    ));
    out.push_str(&format!(
        "Unique {} (logical {}, allocated {}, links {})\n",
        format_size(report.unique_bytes),
        format_size(report.logical_bytes),
        format_size(report.allocated_bytes),
        format_size(report.symlink_bytes)
    ));
    if report.hardlink_duplicates > 0 {
        out.push_str(&format!(
            "Hard links: {} extra links double-counting {}\n",
            report.hardlink_duplicates,
            format_size(report.hardlink_double_counted_bytes)
        ));
    }
    out.push_str(&format!(
        "Stale: {} files, {}\n",
        report.stale_count,
        format_size(report.stale_bytes)
    ));
    out.push_str("\nBiggest folders:\n");
    for folder in report.folders.iter().take(10) {
        out.push_str(&format!(
            "  {}  {} ({} files)\n",
            format_size(folder.total_unique_bytes),
            folder.path.display(),
            folder.total_files
        ));
    }
    out.push_str("\nCategories:\n");
    for cat in &report.categories {
        out.push_str(&format!(
            "  {}  {} ({} files)\n",
            format_size(cat.unique_bytes),
            cat.category.label(),
            cat.files
        ));
    }
    out.push_str("\nLargest files:\n");
    for file in report.largest.iter().take(10) {
        out.push_str(&format!(
            "  {}  {}\n",
            format_size(file.size),
            file.path.display()
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dup_plan::set_modified_unix;
    use crate::entry::testutil::TempDir;

    const NOW: i64 = 1_800_000_000; // 2027-01-15, fixed for age/stale math.

    fn options() -> StorageOptions {
        StorageOptions {
            now_unix: Some(NOW),
            ..StorageOptions::default()
        }
    }

    fn folder<'a>(report: &'a StorageReport, suffix: &str) -> &'a FolderRollup {
        report
            .folders
            .iter()
            .find(|f| f.path.ends_with(suffix))
            .unwrap_or_else(|| panic!("folder {suffix} missing"))
    }

    #[test]
    fn rollup_extension_category_and_largest() {
        let dir = TempDir::new("storage-rollup");
        dir.write("photos/a.png", &[1u8; 100]);
        dir.write("photos/b.JPG", &[2u8; 300]);
        dir.write("docs/readme.md", &[3u8; 50]);
        dir.write("docs/deep/archive.tar.gz", &[4u8; 1000]);
        dir.write("top.bin", &[5u8; 10]);
        dir.mkdir("empty");
        let report = scan_storage(dir.path(), &options()).unwrap();
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.files, 5);
        assert_eq!(report.dirs, 4); // photos, docs, docs/deep, empty
        assert_eq!(report.logical_bytes, 1460);
        assert_eq!(report.unique_bytes, 1460);
        assert_eq!(report.empty_dirs, 1);
        // Root rollup is the tree total; children roll into parents.
        let root = folder(&report, dir.path().file_name().unwrap().to_str().unwrap());
        assert_eq!(root.depth, 0);
        assert_eq!(root.total_files, 5);
        assert_eq!(root.total_unique_bytes, 1460);
        assert_eq!(root.direct_files, 1);
        let docs = folder(&report, "docs");
        assert_eq!(docs.total_files, 2);
        assert_eq!(docs.total_unique_bytes, 1050);
        assert_eq!(docs.direct_files, 1);
        assert_eq!(folder(&report, "photos").total_unique_bytes, 400);
        // Biggest folder first.
        assert_eq!(report.folders[0].depth, 0);
        // Extensions normalized, compound kept whole.
        let ext = |name: &str| {
            report
                .extensions
                .iter()
                .find(|e| e.extension == name)
                .unwrap_or_else(|| panic!("ext {name} missing"))
        };
        assert_eq!(ext("tar.gz").unique_bytes, 1000);
        assert_eq!(ext("jpg").files, 1);
        assert_eq!(report.extensions[0].extension, "tar.gz");
        // Categories sum to the unique total.
        let cat_sum: u64 = report.categories.iter().map(|c| c.unique_bytes).sum();
        assert_eq!(cat_sum, report.unique_bytes);
        let images = report
            .categories
            .iter()
            .find(|c| c.category == StorageCategory::Images)
            .unwrap();
        assert_eq!((images.files, images.unique_bytes), (2, 400));
        // Largest first, with category attached.
        assert_eq!(report.largest[0].size, 1000);
        assert_eq!(report.largest[0].category, StorageCategory::Archives);
        assert_eq!(report.largest[1].size, 300);
        // Share math.
        assert_eq!(
            docs.share_basis_points(report.unique_bytes),
            1050 * 10_000 / 1460
        );
        assert_eq!(docs.share_basis_points(0), 0);
    }

    #[cfg(unix)]
    #[test]
    fn hardlinks_and_symlinks_counted_honestly() {
        let dir = TempDir::new("storage-links");
        let original = dir.write("a/data.bin", &[7u8; 500]);
        fs::create_dir_all(dir.path().join("b")).unwrap();
        fs::hard_link(&original, dir.path().join("b/data-link.bin")).unwrap();
        dir.write("b/other.txt", &[8u8; 20]);
        std::os::unix::fs::symlink(&original, dir.path().join("file-link")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("a"), dir.path().join("dir-link")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("nope"), dir.path().join("broken")).unwrap();
        let report = scan_storage(dir.path(), &options()).unwrap();
        assert!(report.is_complete(), "{report:?}");
        // Two links to one inode plus one real file; the symlinked
        // dir is not descended (its contents are not double-counted).
        assert_eq!(report.files, 3);
        assert_eq!(report.logical_bytes, 1020);
        assert_eq!(report.unique_bytes, 520);
        assert_eq!(report.hardlink_duplicates, 1);
        assert_eq!(report.hardlink_double_counted_bytes, 500);
        assert_eq!(report.symlinks, 3);
        assert_eq!(report.broken_symlinks, 1);
        assert!(report.symlink_bytes > 0);
        assert_eq!(report.reclaimable_bytes(), 520 + report.symlink_bytes);
        // Unique credit goes to the first link in sorted DFS (a/),
        // so folder unique bytes still sum to the tree total.
        assert_eq!(folder(&report, "a").total_unique_bytes, 500);
        assert_eq!(folder(&report, "b").total_unique_bytes, 20);
        assert_eq!(folder(&report, "b").total_logical_bytes, 520);
        let dup = report
            .largest
            .iter()
            .find(|f| f.path.ends_with("data-link.bin"))
            .unwrap();
        assert!(dup.hardlink_duplicate);
        assert_eq!(dup.link_count, 2);
    }

    #[test]
    fn hidden_and_exclusion_filter_skip_before_counting() {
        let dir = TempDir::new("storage-filter");
        dir.write("visible.txt", &[1u8; 10]);
        dir.write(".hidden.txt", &[2u8; 100]);
        dir.write(".hiddendir/inside.txt", &[3u8; 100]);
        dir.write("vault/secret.txt", &[4u8; 1000]);
        let mut opts = options();
        opts.include_hidden = false;
        let report = scan_storage_with(
            dir.path(),
            &opts,
            &AtomicBool::new(false),
            &mut |_| {},
            &mut |path, kind| kind == StorageEntryKind::Dir && path.ends_with("vault"),
        )
        .unwrap();
        assert_eq!(report.files, 1);
        assert_eq!(report.unique_bytes, 10);
        assert_eq!(report.skipped_hidden, 2);
        assert_eq!(report.excluded_entries, 1);
        // Excluded/hidden subtrees contribute nothing, not even names.
        assert!(report.folders.iter().all(|f| !f.path.ends_with("vault")));
        assert!(report.largest.iter().all(|f| f.size == 10));
        assert!(report.is_complete());
        // With hidden included and no filter, everything counts.
        let full = scan_storage(dir.path(), &options()).unwrap();
        assert_eq!(full.files, 4);
        assert_eq!(full.unique_bytes, 1210);
    }

    #[test]
    fn bounded_depth_and_cancelled_scans_say_so() {
        let dir = TempDir::new("storage-bounded");
        for n in 0..10 {
            dir.write(&format!("f{n}.bin"), &[1u8; 10]);
        }
        dir.write("deep/deeper/leaf.bin", &[2u8; 10]);
        let mut opts = options();
        opts.max_entries = 4;
        let capped = scan_storage(dir.path(), &opts).unwrap();
        assert!(capped.truncated);
        assert!(!capped.is_complete());
        assert_eq!(capped.visited, 4);
        // Depth cap: deep/ is depth 1, deeper/ depth 2 not descended.
        let mut opts = options();
        opts.max_depth = 1;
        let shallow = scan_storage(dir.path(), &opts).unwrap();
        assert_eq!(shallow.depth_limited_dirs, 1);
        assert!(!shallow.is_complete());
        assert_eq!(shallow.files, 10);
        // Cancellation before the walk starts.
        let cancelled = scan_storage_with(
            dir.path(),
            &options(),
            &AtomicBool::new(true),
            &mut |_| {},
            &mut |_, _| false,
        )
        .unwrap();
        assert!(cancelled.cancelled);
        assert_eq!(cancelled.files, 0);
        assert!(!cancelled.is_complete());
    }

    #[test]
    fn stale_detection_and_age_buckets() {
        let dir = TempDir::new("storage-stale");
        let old_big = dir.write("old-big.bin", &[1u8; 900]);
        let old_small = dir.write("old-small.bin", &[2u8; 5]);
        let fresh = dir.write("fresh.bin", &[3u8; 100]);
        let ancient = dir.write("ancient.bin", &[4u8; 50]);
        set_modified_unix(&old_big, NOW - 400 * 86_400).unwrap();
        set_modified_unix(&old_small, NOW - 400 * 86_400).unwrap();
        set_modified_unix(&fresh, NOW - 86_400).unwrap();
        set_modified_unix(&ancient, NOW - 5 * 365 * 86_400).unwrap();
        // Default cutoff is one year before now.
        let report = scan_storage(dir.path(), &options()).unwrap();
        assert_eq!(report.stale_count, 3);
        assert_eq!(report.stale_bytes, 955);
        assert_eq!(report.stale[0].size, 900);
        // Size floor and list cap: totals stay complete.
        let mut opts = options();
        opts.stale_min_bytes = 100;
        opts.max_stale = 1;
        let floored = scan_storage(dir.path(), &opts).unwrap();
        assert_eq!(floored.stale_count, 1);
        assert_eq!(floored.stale.len(), 1);
        // Explicit cutoff overrides the default horizon.
        let mut opts = options();
        opts.stale_before_unix = Some(NOW - 10 * 86_400);
        let explicit = scan_storage(dir.path(), &opts).unwrap();
        assert_eq!(explicit.stale_count, 3);
        // Age buckets cover every file exactly once.
        let bucket_files: u64 = report.age_buckets.iter().map(|b| b.files).sum();
        assert_eq!(bucket_files, 4);
        assert_eq!(report.age_buckets[0].files, 1); // fresh
        assert_eq!(report.age_buckets[3].files, 2); // 1-3 years
        assert_eq!(report.age_buckets[4].files, 1); // over 3 years
    }

    #[test]
    fn snapshot_round_trip_and_growth_diff() {
        let dir = TempDir::new("storage-snapshot");
        dir.write("keep/a.txt", &[1u8; 100]);
        dir.write("grow/b.png", &[2u8; 200]);
        dir.write("gone/c.txt", &[3u8; 50]);
        let before = scan_storage(dir.path(), &options()).unwrap().snapshot();
        // Grow one folder, remove one, add one, leave one alone.
        dir.write("grow/more.png", &[4u8; 300]);
        fs::remove_dir_all(dir.path().join("gone")).unwrap();
        dir.write("new/d.txt", &[5u8; 70]);
        let mut later = options();
        later.now_unix = Some(NOW + 7 * 86_400);
        let after = scan_storage(dir.path(), &later).unwrap().snapshot();

        let encoded = encode_snapshot(&before);
        let decoded = decode_snapshot(&encoded).unwrap();
        assert_eq!(decoded, before);

        let diff = diff_snapshots(&before, &after);
        assert!(diff.roots_match);
        assert_eq!(diff.elapsed_secs, 7 * 86_400);
        assert_eq!(diff.delta_unique_bytes, 300 - 50 + 70);
        assert_eq!(diff.unique_bytes_per_day(), Some(320 / 7));
        let change = |suffix: &str| {
            diff.folder_changes
                .iter()
                .find(|c| c.path.ends_with(suffix))
                .unwrap_or_else(|| panic!("change {suffix} missing"))
        };
        assert_eq!(change("grow").kind, FolderChangeKind::Grown);
        assert_eq!(change("grow").delta_unique_bytes, 300);
        assert_eq!(change("gone").kind, FolderChangeKind::Removed);
        assert_eq!(change("new").kind, FolderChangeKind::Added);
        // keep/ is unchanged; the root grew.
        assert_eq!(diff.unchanged_folders, 1);
        assert!(diff
            .folder_changes
            .iter()
            .all(|c| !c.path.ends_with("keep")));
        assert_eq!(
            diff.fastest_growing_folder().unwrap().delta_unique_bytes,
            320 // the root itself
        );
        // Extension delta: png grew by the new file.
        let png = diff
            .extension_changes
            .iter()
            .find(|c| c.key == "png")
            .unwrap();
        assert_eq!(png.delta_unique_bytes, 300);
        // Different roots are flagged, not silently diffed.
        let mut elsewhere = after.clone();
        elsewhere.root = PathBuf::from("/elsewhere");
        assert!(!diff_snapshots(&before, &elsewhere).roots_match);
    }

    #[test]
    fn snapshot_decode_rejects_garbage() {
        assert!(decode_snapshot("hello").is_err());
        assert!(decode_snapshot("crabby-storage-snapshot\t99\n").is_err());
        let dir = TempDir::new("storage-snap-bad");
        dir.write("a.txt", b"x");
        let snapshot = scan_storage(dir.path(), &options()).unwrap().snapshot();
        let encoded = encode_snapshot(&snapshot);
        assert!(decode_snapshot(&format!("{encoded}bogus\t1\n")).is_err());
        assert!(decode_snapshot(&encoded.replace("totals\t", "totals\tNaN\t")).is_err());
        // Duplicate folder rows are rejected.
        let folder_line = encoded
            .lines()
            .find(|l| l.starts_with("folder\t"))
            .unwrap()
            .to_string();
        assert!(decode_snapshot(&format!("{encoded}{folder_line}\n")).is_err());
        // Escaped paths survive the round trip.
        let mut weird = snapshot.clone();
        weird.root = PathBuf::from("/tmp/with\ttab\\and");
        let round = decode_snapshot(&encode_snapshot(&weird)).unwrap();
        assert_eq!(round.root, weird.root);
    }

    #[test]
    fn root_and_option_errors_are_honest() {
        let dir = TempDir::new("storage-errors");
        let file = dir.write("file.txt", b"x");
        assert!(matches!(
            scan_storage(&dir.path().join("missing"), &options()),
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            scan_storage(&file, &options()),
            Err(StorageError::NotDirectory(_))
        ));
        let mut bad = options();
        bad.max_entries = 0;
        assert!(matches!(
            scan_storage(dir.path(), &bad),
            Err(StorageError::InvalidOptions(_))
        ));
        // An empty tree is a valid, complete, all-zero report.
        let empty = TempDir::new("storage-empty");
        let report = scan_storage(empty.path(), &options()).unwrap();
        assert!(report.is_complete());
        assert_eq!(report.files, 0);
        assert_eq!(report.empty_dirs, 1);
        assert_eq!(report.folders.len(), 1);
    }

    #[test]
    fn extension_normalization_rules() {
        assert_eq!(storage_extension("Photo.JPG"), "jpg");
        assert_eq!(storage_extension("archive.tar.gz"), "tar.gz");
        assert_eq!(storage_extension("archive.TAR.XZ"), "tar.xz");
        assert_eq!(storage_extension("plain.gz"), "gz");
        assert_eq!(storage_extension(".gitignore"), "");
        assert_eq!(storage_extension("notes."), "");
        assert_eq!(storage_extension("Makefile"), "");
        assert_eq!(storage_extension(".hidden.txt"), "txt");
        assert_eq!(
            storage_category_for_extension("tar.gz"),
            StorageCategory::Archives
        );
        assert_eq!(storage_category_for_extension(""), StorageCategory::Other);
    }

    #[test]
    fn largest_ties_are_deterministic_and_capped() {
        let dir = TempDir::new("storage-ties");
        dir.write("b.bin", &[1u8; 100]);
        dir.write("a.bin", &[2u8; 100]);
        dir.write("c.bin", &[3u8; 100]);
        let mut opts = options();
        opts.max_largest = 2;
        let report = scan_storage(dir.path(), &opts).unwrap();
        assert_eq!(report.largest.len(), 2);
        assert!(report.largest[0].path.ends_with("a.bin"));
        assert!(report.largest[1].path.ends_with("b.bin"));
        let text = format_storage_report(&report);
        assert!(text.contains("3 files"));
        assert!(text.contains("Biggest folders:"));
    }
}
