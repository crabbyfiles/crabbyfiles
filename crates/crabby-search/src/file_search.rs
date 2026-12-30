//! Real file search for the overlay, backed by the persistent
//! CrabbyFiles index (`crabby-core`): crawl once, persist to a
//! cache file, then incrementally update on later opens
//! (unchanged directory subtrees are pruned by mtime; see
//! `crabby_core::index` for the in-place-edit blind spot that a
//! full refresh covers).
//!
//! Queries are the Everything-style operator language:
//! `report ext:pdf size:>1mb modified:week path:downloads
//! kind:file content:"quarterly numbers"`, plus plain terms
//! ranked by name quality + content occurrences + recency
//! (score breakdown from `FileIndex::search_ranked_limit`),
//! with a fuzzy-subsequence fallback for plain queries
//! (`rprt` still finds `report.pdf`).
//!
//! Honest limits: indexing is synchronous at open/refresh
//! (progress + cooperative cancellation are exposed; a
//! cancelled refresh keeps the previous index usable), caps
//! bound entries/content for overlay use and truncation is
//! reported in the provider note, there is no filesystem
//! watcher yet, and opening a result still needs Crabby
//! Shell / CrabbyFiles integration. No telemetry; the cache
//! file is written only where the caller asks.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use crabby_core::{FileIndex, IndexError, IndexOptions, UpdateStats};

use crate::model::{
    human_size, relative_time, Category, ItemAction, PreparedField, PreparedQuery, Preview,
    Provider, SearchItem, SourceStatus,
};

/// Overlay-sized index caps: big enough for a home document
/// tree, small enough that opening the overlay stays snappy
/// and RAM stays bounded even on a huge profile.
pub fn overlay_index_options(cache_path: Option<&Path>) -> IndexOptions {
    let mut skip_paths = Vec::new();
    if let Some(cache) = cache_path {
        skip_paths.push(cache.to_path_buf());
        skip_paths.push(cache.with_extension("bin.tmp"));
    }
    IndexOptions {
        skip_paths,
        index_content: true,
        max_content_bytes: 256 * 1024,
        max_entries: 60_000,
        max_content_docs: 2_000,
        max_content_excerpt_bytes: 4 * 1024 * 1024,
        skip_junk_dirs: true,
    }
}

/// How the index behind a provider was obtained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexSource {
    /// Crawled from scratch (no cache requested or none existed).
    Built,
    /// Loaded from cache and incrementally updated.
    LoadedAndUpdated,
    /// Cache existed but was unusable (corrupt, or built for
    /// different roots); rebuilt from scratch. Reason included.
    RebuiltAfterCacheMiss(String),
    /// Cache loaded but the incremental update failed or was
    /// cancelled; the previous index is served, possibly stale.
    LoadedStale(String),
}

/// What opening the index did, for honest status reporting.
#[derive(Clone, Debug)]
pub struct IndexOpenReport {
    pub source: IndexSource,
    pub entries: usize,
    pub content_docs: usize,
    pub truncated: bool,
    /// Incremental diff when a cached index was updated.
    pub update: Option<UpdateStats>,
    /// Whether the (re)built/updated index was written to cache.
    pub cache_saved: bool,
    pub warning: Option<String>,
}

/// One owned file-search result for API consumers.
#[derive(Clone, Debug, PartialEq)]
pub struct FileSearchHit {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: i64,
    pub score: i64,
    pub name_score: i64,
    pub content_score: i64,
    pub recency_score: i64,
    pub snippet: Option<String>,
    /// Credential-named file: snippet is withheld and
    /// downstream consumers must mask like the agent path.
    pub sensitive: bool,
}

/// Files provider backed by the persistent index. Replaces the
/// bounded depth-3 startup scan when the caller opts in
/// (`--index` / `--index-cache` in the binary).
pub struct IndexedFilesProvider {
    index: FileIndex,
    roots: Vec<PathBuf>,
    cache_path: Option<PathBuf>,
    pub report: IndexOpenReport,
}

impl IndexedFilesProvider {
    /// Crawl `roots` from scratch (no persistence).
    pub fn build(
        roots: Vec<PathBuf>,
        progress: &dyn Fn(usize),
        cancel: &AtomicBool,
    ) -> Result<Self, IndexError> {
        let options = overlay_index_options(None);
        let (index, stats) = FileIndex::build_with(&roots, &options, progress, cancel)?;
        let report = IndexOpenReport {
            source: IndexSource::Built,
            entries: index.len(),
            content_docs: index.content_doc_count(),
            truncated: stats.truncated,
            update: None,
            cache_saved: false,
            warning: None,
        };
        Ok(Self {
            index,
            roots,
            cache_path: None,
            report,
        })
    }

    /// Load the cache at `cache_path` when it exists and was
    /// built for exactly `roots`, incrementally update it
    /// (mtime-pruned), and save it back. Otherwise crawl from
    /// scratch and save. A corrupt/mismatched cache is rebuilt,
    /// never trusted; a failed/cancelled update keeps serving
    /// the loaded index and says so in the report. Only a
    /// cancelled/failed initial crawl is an error.
    pub fn open_or_build(
        roots: Vec<PathBuf>,
        cache_path: PathBuf,
        progress: &dyn Fn(usize),
        cancel: &AtomicBool,
    ) -> Result<Self, IndexError> {
        let options = overlay_index_options(Some(&cache_path));
        let mut warning = None;
        // Never hand a FIFO/device cache path to the loader:
        // opening it could block forever. A non-regular
        // cache is rebuilt (and save_cache refuses to
        // replace it), never read.
        // Pin the cache through a non-blocking regular-file
        // open first: checking metadata then reopening by
        // name lets a FIFO swapped in between hang the
        // loader. On Unix the loader reads through
        // /dev/fd/<pinned>, the same regular file.
        let pinned_cache = crate::store_paths::open_regular_file(&cache_path);
        // NotFound at pin time means no cache: loading by
        // name afterwards would reopen the FIFO-swap race
        // the pin exists to close.
        let cache_is_regular = pinned_cache.is_ok();
        if !cache_is_regular
            && !matches!(&pinned_cache, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            warning = Some("cache path is not a regular file".to_string());
        }
        let loaded = if !cache_is_regular {
            None
        } else {
            #[cfg(unix)]
            let load_result = match &pinned_cache {
                Ok(file) => {
                    use std::os::unix::io::AsRawFd;
                    FileIndex::load(Path::new(&format!("/dev/fd/{}", file.as_raw_fd())))
                }
                Err(e) => Err(IndexError::Io(std::io::Error::from(e.kind()))),
            };
            #[cfg(not(unix))]
            let load_result = FileIndex::load(&cache_path);
            match load_result {
                Ok(index) if index.roots() == roots.as_slice() => Some(index),
                Ok(_) => {
                    warning = Some("cache was built for different roots".to_string());
                    None
                }
                Err(IndexError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    warning = Some(format!("cache unusable: {e}"));
                    None
                }
            }
        };
        if let Some(mut index) = loaded {
            let (source, update) = match index.update(&roots, &options, progress, cancel) {
                Ok(stats) => (IndexSource::LoadedAndUpdated, Some(stats)),
                Err(e) => (IndexSource::LoadedStale(e.to_string()), None),
            };
            let (cache_saved, save_warning) = save_cache(&index, &cache_path);
            let report = IndexOpenReport {
                source,
                entries: index.len(),
                content_docs: index.content_doc_count(),
                truncated: index.is_truncated(),
                update,
                cache_saved,
                warning: save_warning,
            };
            return Ok(Self {
                index,
                roots,
                cache_path: Some(cache_path),
                report,
            });
        }
        let (index, stats) = FileIndex::build_with(&roots, &options, progress, cancel)?;
        let (cache_saved, save_warning) = save_cache(&index, &cache_path);
        let source = match warning {
            Some(reason) => IndexSource::RebuiltAfterCacheMiss(reason),
            None => IndexSource::Built,
        };
        let report = IndexOpenReport {
            source,
            entries: index.len(),
            content_docs: index.content_doc_count(),
            truncated: stats.truncated,
            update: None,
            cache_saved,
            warning: save_warning,
        };
        Ok(Self {
            index,
            roots,
            cache_path: Some(cache_path),
            report,
        })
    }

    /// Bring the index up to date. `full = false` is the
    /// mtime-pruned incremental update; `full = true` re-crawls
    /// and also notices in-place content edits. On error or
    /// cancellation the previous index stays usable. Saves the
    /// cache afterwards when one is configured; a save failure
    /// is reported in `report.warning`, not hidden.
    pub fn refresh(
        &mut self,
        full: bool,
        progress: &dyn Fn(usize),
        cancel: &AtomicBool,
    ) -> Result<UpdateStats, IndexError> {
        let options = overlay_index_options(self.cache_path.as_deref());
        let stats = if full {
            self.index
                .refresh(&self.roots, &options, progress, cancel)?
        } else {
            self.index.update(&self.roots, &options, progress, cancel)?
        };
        self.report.entries = self.index.len();
        self.report.content_docs = self.index.content_doc_count();
        self.report.truncated = self.index.is_truncated();
        self.report.update = Some(stats);
        // A successful refresh ends any stale serving: the
        // note must not keep claiming the update failed.
        if matches!(self.report.source, IndexSource::LoadedStale(_)) {
            self.report.source = IndexSource::LoadedAndUpdated;
        }
        if let Some(cache) = &self.cache_path {
            let (saved, warning) = save_cache(&self.index, cache);
            self.report.cache_saved = saved;
            self.report.warning = warning;
        }
        Ok(stats)
    }

    pub fn index(&self) -> &FileIndex {
        &self.index
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Ranked operator search over the index (no fuzzy
    /// fallback; that is an overlay-typing concern in
    /// [`Provider::items`]).
    pub fn search_files(
        &self,
        query: &str,
        limit: usize,
        now_unix: i64,
    ) -> (Vec<FileSearchHit>, usize) {
        // Bounded like every other query path: an agent or a
        // pasted megabyte must not turn into unbounded index
        // work. Limit clamps to 1..=1000.
        if crate::char_count_exceeds(query, crate::model::MAX_SEARCH_QUERY_CHARS) {
            // Truncating could drop a trailing restrictive
            // operator and widen results; refuse whole.
            return (Vec::new(), 0);
        }
        let (hits, total) = self
            .index
            .search_ranked_limit(query, limit.clamp(1, 1_000), now_unix);
        (
            hits.into_iter()
                .map(|h| {
                    let name = h.entry.name().into_owned();
                    // Judge every path component, not just
                    // the basename: `~/.ssh/config` and
                    // `~/.aws/credentials`-style leaves are
                    // sensitive through their directory even
                    // when the leaf name is benign. The
                    // checker splits on both separators.
                    let sensitive =
                        crabby_agent_types::is_sensitive_file_name(&h.entry.path.to_string_lossy());
                    FileSearchHit {
                        path: h.entry.path.to_path_buf(),
                        name,
                        is_dir: h.entry.is_dir(),
                        size: h.entry.size,
                        modified_unix: h.entry.modified_unix,
                        score: h.score,
                        name_score: h.name_score,
                        content_score: h.content_score,
                        recency_score: h.recency_score,
                        snippet: if sensitive {
                            None
                        } else {
                            h.snippet.map(|s| s.text)
                        },
                        sensitive,
                    }
                })
                .collect(),
            total,
        )
    }

    fn entry_item(
        &self,
        path: &Path,
        is_dir: bool,
        size: u64,
        modified_unix: i64,
        rank_hint: i32,
        snippet: Option<&str>,
        now: i64,
    ) -> SearchItem {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());
        let parent = path
            .parent()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let kind = if is_dir {
            "Folder".to_string()
        } else {
            path.extension()
                .map(|x| format!("{} file", x.to_string_lossy().to_uppercase()))
                .unwrap_or_else(|| "File".into())
        };
        let modified = if modified_unix > 0 {
            relative_time(now, modified_unix)
        } else {
            "unknown".into()
        };
        // Credential-named files are marked sensitive (agent
        // reads mask them, execute is refused without the
        // sensitive permission) and their content snippet is
        // never put in the preview: a content search must not
        // become a way to read a key file line by line.
        let sensitive = crabby_agent_types::is_sensitive_file_name(&path.to_string_lossy());
        let mut body = vec![path.display().to_string()];
        if let Some(snippet) = snippet {
            if !sensitive {
                body.push(snippet.to_string());
            }
        }
        body.push(
            "Enter opens this (folders in CrabbyFiles; files in their default app).".to_string(),
        );
        SearchItem {
            id: format!("files:{}", path.display()),
            title: name.clone(),
            subtitle: format!("{kind} · {parent}"),
            category: Category::File,
            keywords: vec![if is_dir {
                "folder directory"
            } else {
                "document"
            }
            .to_string()],
            provider: "Files".to_string(),
            status: SourceStatus::Live,
            action: ItemAction::OpenPath(path.display().to_string()),
            preview: Preview {
                heading: name,
                body,
                meta: vec![
                    ("Category".into(), "File".into()),
                    ("Source".into(), "Live index".into()),
                    ("Kind".into(), kind),
                    (
                        "Size".into(),
                        if is_dir { "-".into() } else { human_size(size) },
                    ),
                    ("Modified".into(), modified),
                ],
            },
            sensitive,
            rank_hint: Some(rank_hint),
        }
    }
}

fn save_cache(index: &FileIndex, cache_path: &Path) -> (bool, Option<String>) {
    // Refuse to replace a symlink or non-regular cache
    // path (FIFO, device, directory): the core save's
    // atomic rename would silently destroy the link/FIFO
    // instead of writing through it, which is never what a
    // planted or misconfigured cache path should cause.
    // Identity is re-verified immediately before handing
    // the path to the core save, so a destination swapped
    // for a symlink after the first check is refused too.
    // (The core owns the temp+rename itself; its mode is
    // core's contract, not this crate's.)
    let snapshot = |p: &Path| match std::fs::symlink_metadata(p) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => None,
        Ok(meta) => Some(crate::store_paths::fs_identity(&meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    };
    // Distinguish "missing" (fine, first save) from
    // "present but not a regular file" (refuse).
    let present_bad = matches!(std::fs::symlink_metadata(cache_path),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file());
    if present_bad {
        return (
            false,
            Some(format!(
                "index cache not saved: {} is not a regular file",
                cache_path.display()
            )),
        );
    }
    let before = snapshot(cache_path);
    if before.is_none() || snapshot(cache_path) != before {
        return (
            false,
            Some(format!(
                "index cache not saved: {} changed while checking",
                cache_path.display()
            )),
        );
    }
    match index.save(cache_path) {
        Ok(()) => (true, None),
        Err(e) => (false, Some(format!("index cache not saved: {e}"))),
    }
}

impl Provider for IndexedFilesProvider {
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
        SourceStatus::Live
    }
    fn note(&self) -> String {
        let roots = self
            .roots
            .iter()
            .map(|r| r.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let mut note = format!(
            "Live index of {} ({} entries, {} content docs{})",
            if roots.is_empty() {
                "no roots".into()
            } else {
                roots
            },
            self.index.len(),
            self.index.content_doc_count(),
            if self.index.is_truncated() {
                ", truncated at overlay caps"
            } else {
                ""
            },
        );
        if let IndexSource::LoadedStale(reason) = &self.report.source {
            note.push_str(&format!(
                "; update failed, serving previous index: {reason}"
            ));
        }
        note
    }
    fn items(&self, query: &str) -> Vec<SearchItem> {
        let now = crate::now_unix();
        if crate::char_count_exceeds(query, crate::model::MAX_SEARCH_QUERY_CHARS) {
            return Vec::new();
        }
        let query = query.trim();
        if query.is_empty() {
            // Most recently modified first, bounded: the empty
            // overlay is recents/suggestions, not a file dump.
            // Select the top 50 instead of fully sorting up to
            // the overlay index cap (60k entries) on every
            // empty-query call (chief0941); the entry index
            // tiebreak reproduces the old stable sort exactly.
            let mut recent: Vec<_> = self.index.entries().iter().enumerate().collect();
            let by_recency =
                |a: &(usize, &crabby_core::IndexedEntry),
                 b: &(usize, &crabby_core::IndexedEntry)| {
                    b.1.modified_unix
                        .cmp(&a.1.modified_unix)
                        .then_with(|| a.1.path.cmp(&b.1.path))
                        .then(a.0.cmp(&b.0))
                };
            if recent.len() > 50 {
                recent.select_nth_unstable_by(50, by_recency);
                recent.truncate(50);
            }
            recent.sort_by(by_recency);
            return recent
                .into_iter()
                .map(|(_, e)| e)
                .enumerate()
                .map(|(i, e)| {
                    self.entry_item(
                        &e.path,
                        e.is_dir(),
                        e.size,
                        e.modified_unix,
                        200 - i as i32,
                        None,
                        now,
                    )
                })
                .collect();
        }
        let (hits, _total) = self.index.search_ranked_limit(query, 200, now);
        let mut seen: std::collections::HashSet<PathBuf> =
            hits.iter().map(|h| h.entry.path.to_path_buf()).collect();
        let mut items: Vec<SearchItem> = hits
            .into_iter()
            .map(|h| {
                self.entry_item(
                    &h.entry.path,
                    h.entry.is_dir(),
                    h.entry.size,
                    h.entry.modified_unix,
                    h.score.clamp(-500, 2000) as i32,
                    h.snippet.as_ref().map(|s| s.text.as_str()),
                    now,
                )
            })
            .collect();
        // Fuzzy fallback for plain typing (`rprt`): operator
        // queries are exact by design and skip this. Fuzzy hits
        // rank below every real substring/operator hit.
        let parsed = crabby_core::parse_query(query);
        if !parsed.has_operators() && items.len() < 200 && query.split_whitespace().count() <= 8 {
            // Tokens split once, scores summed without a
            // per-entry Vec, and only the retained top-k
            // selected instead of fully sorting every fuzzy
            // match in a 60k-entry index (chief0941). The
            // entry index tiebreak reproduces the old stable
            // sort exactly.
            // Each token folded once for the whole index, and
            // each entry name folded once for all tokens:
            // `fuzzy_score` per token per entry re-folded
            // both sides up to 8 x 60k times per keystroke.
            let tokens: Vec<PreparedQuery> = query
                .split_whitespace()
                .take(8)
                .map(PreparedQuery::new)
                .collect();
            let keep = 200 - items.len();
            let mut fuzzy: Vec<(i32, usize, &crabby_core::IndexedEntry)> = self
                .index
                .entries()
                .iter()
                .enumerate()
                .filter(|(_, e)| !seen.contains(e.path.as_ref()))
                .filter_map(|(i, e)| {
                    let name = e.name();
                    let field = PreparedField::new(&name);
                    let mut total: i32 = 0;
                    for t in &tokens {
                        total += t.score(&field)?.0;
                    }
                    Some((total / 2 - 100, i, e))
                })
                .collect();
            let by_score =
                |a: &(i32, usize, &crabby_core::IndexedEntry),
                 b: &(i32, usize, &crabby_core::IndexedEntry)| {
                    b.0.cmp(&a.0)
                        .then_with(|| a.2.path.cmp(&b.2.path))
                        .then(a.1.cmp(&b.1))
                };
            if fuzzy.len() > keep {
                fuzzy.select_nth_unstable_by(keep, by_score);
                fuzzy.truncate(keep);
            }
            fuzzy.sort_by(by_score);
            for (score, _, e) in fuzzy {
                seen.insert(e.path.to_path_buf());
                items.push(self.entry_item(
                    &e.path,
                    e.is_dir(),
                    e.size,
                    e.modified_unix,
                    score,
                    None,
                    now,
                ));
            }
        }
        items
    }
}

// ---------- saved searches ----------

pub const MAX_SAVED_SEARCHES: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSearch {
    pub name: String,
    pub query: String,
    pub created_unix: i64,
    pub last_run_unix: i64,
    pub run_count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SavedSearchError {
    EmptyName,
    EmptyQuery,
    NameTooLong,
    QueryTooLong,
    StoreFull,
}

impl std::fmt::Display for SavedSearchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let msg = match self {
            SavedSearchError::EmptyName => "saved search needs a name",
            SavedSearchError::EmptyQuery => "saved search needs a query",
            SavedSearchError::NameTooLong => "saved search name is too long (80 chars max)",
            SavedSearchError::QueryTooLong => "saved search query is too long (500 chars max)",
            SavedSearchError::StoreFull => "saved search store is full (200 max)",
        };
        f.write_str(msg)
    }
}
impl std::error::Error for SavedSearchError {}

/// Canonical identity key for a saved-search name: full
/// Unicode case folding (lowercase, ß->ss, final sigma
/// ς->σ), used by *every* name lookup and by duplicate
/// detection on load. ASCII-only folding in lookups while
/// the loader folded Unicode made `Äpfel`/`äpfel` two
/// searches in memory that poisoned each other on reload
/// (and vice versa); one key function keeps identity
/// consistent in both directions.
pub(crate) fn saved_name_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.trim().chars() {
        match c {
            'ß' | 'ẞ' => out.push_str("ss"),
            'ς' => out.push('σ'),
            _ => out.extend(c.to_lowercase()),
        }
    }
    out
}

/// Named queries the user can re-run (`ext:pdf modified:week`
/// as "Recent PDFs"). Persistence is a small escaped line
/// format, saved atomically; no telemetry, local file only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SavedSearchStore {
    searches: Vec<SavedSearch>,
    /// The loaded file had content past the read/scan caps
    /// (or an invalid-UTF-8 tail): this in-memory copy is
    /// partial and must never be saved over the original.
    truncated: bool,
}

impl SavedSearchStore {
    pub fn len(&self) -> usize {
        self.searches.len()
    }
    pub fn is_empty(&self) -> bool {
        self.searches.is_empty()
    }
    /// True when loading cut content off (oversized file,
    /// scan cap, invalid tail): saving would destroy the
    /// unloaded tail, so save refuses.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
    /// Most recently run first, then name.
    pub fn list(&self) -> Vec<&SavedSearch> {
        let mut out: Vec<&SavedSearch> = self.searches.iter().collect();
        // Cached key: the folded name is computed once per
        // entry, not once per comparison (chief0941).
        out.sort_by_cached_key(|s| (std::cmp::Reverse(s.last_run_unix), saved_name_key(&s.name)));
        out
    }
    pub fn get(&self, name: &str) -> Option<&SavedSearch> {
        let key = saved_name_key(name);
        self.searches
            .iter()
            .find(|s| saved_name_key(&s.name) == key)
    }
    /// Insert or replace by case-insensitive name. Replacing
    /// keeps the original creation time and run count.
    pub fn upsert(
        &mut self,
        name: &str,
        query: &str,
        now_unix: i64,
    ) -> Result<&SavedSearch, SavedSearchError> {
        let name = name.trim();
        let query = query.trim();
        if name.is_empty() {
            return Err(SavedSearchError::EmptyName);
        }
        if query.is_empty() {
            return Err(SavedSearchError::EmptyQuery);
        }
        if crate::char_count_exceeds(&name, 80) {
            return Err(SavedSearchError::NameTooLong);
        }
        if crate::char_count_exceeds(&query, 500) {
            return Err(SavedSearchError::QueryTooLong);
        }
        // Control characters would corrupt the line format
        // (a newline in a name forges extra saved searches).
        if name.chars().any(|c| {
            (c.is_control() && c != '\t')
                || crate::model::is_format_char(c)
                || (c.is_whitespace() && c != ' ' && c != '\t')
        }) || query.chars().any(|c| {
            (c.is_control() && c != '\t')
                || crate::model::is_format_char(c)
                || (c.is_whitespace() && c != ' ' && c != '\t')
        }) {
            return Err(SavedSearchError::EmptyName);
        }
        let key = saved_name_key(name);
        let existing = self
            .searches
            .iter()
            .position(|s| saved_name_key(&s.name) == key);
        // A negative creation time would serialize into a
        // line the strict loader drops; refuse new entries.
        if existing.is_none() && now_unix < 0 {
            return Err(SavedSearchError::EmptyName);
        }
        if let Some(pos) = existing {
            self.searches[pos].name = name.to_string();
            self.searches[pos].query = query.to_string();
            return Ok(&self.searches[pos]);
        }
        if self.searches.len() >= MAX_SAVED_SEARCHES {
            return Err(SavedSearchError::StoreFull);
        }
        self.searches.push(SavedSearch {
            name: name.to_string(),
            query: query.to_string(),
            created_unix: now_unix,
            last_run_unix: 0,
            run_count: 0,
        });
        Ok(self.searches.last().unwrap())
    }
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.searches.len();
        let key = saved_name_key(name);
        self.searches.retain(|s| saved_name_key(&s.name) != key);
        self.searches.len() != before
    }
    /// Mark a saved search as run now. Returns its query.
    pub fn record_run(&mut self, name: &str, now_unix: i64) -> Option<String> {
        let key = saved_name_key(name);
        let entry = self
            .searches
            .iter_mut()
            .find(|s| saved_name_key(&s.name) == key)?;
        // Run times must stay coherent with the strict store
        // format (positive, at/after creation, never backwards):
        // mutating into an incoherent state would make the
        // loader discard the entry wholesale on next load.
        if now_unix <= 0 || now_unix < entry.created_unix || now_unix < entry.last_run_unix {
            return None;
        }
        entry.last_run_unix = now_unix;
        entry.run_count = entry.run_count.saturating_add(1);
        Some(entry.query.clone())
    }
    /// Line format v1, tab-separated with `\t`/`\n`/`\\`
    /// escaping in name and query.
    pub fn serialize(&self) -> String {
        let mut out = String::from("# crabby-search saved searches v1\n");
        for s in &self.searches {
            out.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                escape(&s.name),
                escape(&s.query),
                s.created_unix,
                s.last_run_unix,
                s.run_count
            ));
        }
        out
    }
    pub fn deserialize(text: &str) -> SavedSearchStore {
        let mut store = SavedSearchStore::default();
        // split('\n'), not lines(): a CRLF file is foreign,
        // not the LF writer grammar lines() would repair it to.
        let mut lines = text.split('\n');
        // Exact v1 header: lines from a foreign file are not
        // saved searches, however well-formed they look.
        if lines.next() != Some("# crabby-search saved searches v1") {
            return store;
        }
        // Bounded scan: a hostile store file cannot stall
        // startup, and entries are held to the same limits
        // upsert enforces.
        let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut lines = lines.peekable();
        for line in lines.by_ref().take(MAX_SAVED_SEARCHES * 4) {
            if line.is_empty() {
                continue;
            }
            // A valid line is bounded (80-char name + 500-char
            // query, escaped, + three numbers): never split a
            // hostile megabyte of tabs into a vector, or copy
            // it through `unescape`, before rejecting it --
            // the same guard `History::deserialize` applies.
            if line.len() > (80 + 500) * 4 + 64 {
                store.truncated = true;
                continue;
            }
            let parts: Vec<&str> = line.splitn(6, '\t').collect();
            if parts.len() != 5 || store.searches.len() >= MAX_SAVED_SEARCHES {
                store.truncated = true;
                continue;
            }
            // Canonical numerics and coherent run history:
            // never-run means last_run 0, a run means a real
            // last_run at or after creation.
            let parsed = crate::model::canonical_i64(parts[2])
                .filter(|t| *t >= 0)
                .zip(crate::model::canonical_i64(parts[3]).filter(|t| *t >= 0))
                .zip(crate::model::canonical_u64(parts[4]).and_then(|n| u32::try_from(n).ok()));
            let Some(((created, last_run), run_count)) = parsed else {
                store.truncated = true;
                continue;
            };
            if (run_count == 0) != (last_run == 0) || (run_count > 0 && last_run < created) {
                store.truncated = true;
                continue;
            }
            let (Some(name), Some(query)) = (unescape(parts[0]), unescape(parts[1])) else {
                store.truncated = true;
                continue;
            };
            if name.trim().is_empty()
                || query.trim().is_empty()
                || name.trim() != name
                || query.trim() != query
                || crate::char_count_exceeds(&name, 80)
                || crate::char_count_exceeds(&query, 500)
                || name.chars().any(|c| {
                    (c.is_control() && c != '\t')
                        || crate::model::is_format_char(c)
                        || (c.is_whitespace() && c != ' ' && c != '\t')
                })
                || query.chars().any(|c| {
                    (c.is_control() && c != '\t')
                        || crate::model::is_format_char(c)
                        || (c.is_whitespace() && c != ' ' && c != '\t')
                })
            {
                store.truncated = true;
                continue;
            }
            // Conflicting duplicates poison the name whole:
            // first-wins would let a planted first line shadow
            // the real saved query.
            let key = saved_name_key(&name);
            if poisoned.contains(&key) {
                store.truncated = true;
                continue;
            }
            if store.get(&name).is_some() {
                store.searches.retain(|s| saved_name_key(&s.name) != key);
                poisoned.insert(key);
                store.truncated = true;
                continue;
            }
            store.searches.push(SavedSearch {
                name,
                query,
                created_unix: created,
                last_run_unix: last_run,
                run_count,
            });
        }
        if lines.any(|l| !l.is_empty()) {
            store.truncated = true;
        }
        store
    }
    /// Atomic save (temp sibling + rename), creating
    /// parents. Refuses a symlink or non-regular
    /// destination (rename would silently destroy the
    /// link/FIFO), re-verifies destination identity
    /// immediately before the rename, temp is `0600` and a
    /// restrictive destination mode is preserved (see
    /// `store_paths::atomic_write`). Foreign regular files
    /// are the handle-level rule in `saved_searches`;
    /// direct save remains the explicit
    /// replacement/recovery path.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if self.truncated {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "saved-searches store was truncated on load; refusing to overwrite the unloaded tail",
            ));
        }
        crate::store_paths::atomic_write(path, self.serialize().as_bytes(), "saved-searches")
    }
    /// Missing file = empty store (first run), other IO errors
    /// are surfaced.
    pub fn load_or_empty(path: &Path) -> std::io::Result<SavedSearchStore> {
        use std::io::Read;
        // Bounded read (1 MiB is far past 200 max-length
        // entries): a hostile or runaway file is truncated,
        // and the partial last line fails validation.
        match crate::store_paths::open_regular_file(path) {
            Ok(file) => {
                // Valid-prefix decode: invalid/truncated UTF-8
                // in a hostile tail must not lose valid entries
                // before it, and replacement-char lines must
                // not be accepted as real entries.
                let mut bytes = Vec::new();
                // One byte past the cap detects overflow
                // instead of silently truncating.
                file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
                let oversized = bytes.len() > 1024 * 1024;
                bytes.truncate(1024 * 1024);
                let (text, invalid_tail) = match std::str::from_utf8(&bytes) {
                    Ok(t) => (t.to_string(), false),
                    Err(e) => (
                        String::from_utf8_lossy(&bytes[..e.valid_up_to()]).into_owned(),
                        true,
                    ),
                };
                let mut store = Self::deserialize(&text);
                if oversized || invalid_tail {
                    store.truncated = true;
                }
                Ok(store)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }
}

fn escape(s: &str) -> String {
    // Shared foundation field escape (byte-identical
    // replace chain, delegated so copies cannot drift).
    foundation::text::escape_field_replace_chain(s)
}

fn unescape(s: &str) -> Option<String> {
    // Only the escapes `escape` emits: a foreign or trailing
    // backslash is corruption, not a literal to guess at.
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                't' => out.push('\t'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Engine;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn temp_dir(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "crabby-search-{tag}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fixture(tag: &str) -> PathBuf {
        let dir = temp_dir(tag);
        std::fs::create_dir_all(dir.join("downloads")).unwrap();
        std::fs::write(dir.join("downloads/report.pdf"), b"%PDF fake").unwrap();
        std::fs::write(dir.join("downloads/quarterly-report.pdf"), b"%PDF fake").unwrap();
        std::fs::write(dir.join("notes.md"), b"quarterly numbers and fox fox fox\n").unwrap();
        std::fs::write(dir.join("photo.jpg"), [0u8; 64]).unwrap();
        dir
    }

    #[test]
    fn chief0041_escape_delegation_round_trip() {
        assert_eq!(escape("a\tb\nc\\d\re"), "a\\tb\\nc\\\\d\\re");
        assert_eq!(
            unescape(&escape("a\tb\nc\\d\re")).as_deref(),
            Some("a\tb\nc\\d\re")
        );
        assert_eq!(escape("plain"), "plain");
    }

    #[test]
    fn indexed_provider_operator_content_and_fuzzy() {
        let dir = fixture("indexed");
        let cancel = AtomicBool::new(false);
        let provider = IndexedFilesProvider::build(vec![dir.clone()], &|_| {}, &cancel).unwrap();
        assert_eq!(provider.report.source, IndexSource::Built);
        assert!(provider.note().contains("Live index"));
        let now = crate::now_unix();
        let (_hits, total) = provider.search_files("ext:pdf modified:week kind:file", 10, now);
        assert_eq!(total, 2);
        let (hits, _) = provider.search_files("content:fox", 10, now);
        assert_eq!(hits[0].name, "notes.md");
        assert!(hits[0].snippet.as_deref().unwrap().contains("fox"));
        // Through the engine: operator tokens must not be
        // fuzzy-filtered away, plain fuzzy still works.
        let engine = Engine::new(vec![Box::new(provider)]);
        let results = engine.search("file:ext:pdf modified:week", None, 10, now);
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|r| r.item.category == Category::File));
        let results = engine.search("rprt", None, 10, now);
        assert!(results.iter().any(|r| r.item.title == "report.pdf"));
        let results = engine.search("report", None, 10, now);
        assert_eq!(results[0].item.title, "report.pdf");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistent_cache_incremental_and_rebuild_paths() {
        let dir = fixture("cache");
        let cache = dir.join("index-cache.bin");
        let roots = vec![dir.clone()];
        let cancel = AtomicBool::new(false);
        let first =
            IndexedFilesProvider::open_or_build(roots.clone(), cache.clone(), &|_| {}, &cancel)
                .unwrap();
        assert_eq!(first.report.source, IndexSource::Built);
        assert!(first.report.cache_saved);
        // The cache file itself is not indexed.
        assert!(first.index().entry(&cache).is_none());
        let entries_before = first.index().len();
        drop(first);

        std::fs::write(dir.join("new-file.txt"), b"hello").unwrap();
        let second =
            IndexedFilesProvider::open_or_build(roots.clone(), cache.clone(), &|_| {}, &cancel)
                .unwrap();
        assert_eq!(second.report.source, IndexSource::LoadedAndUpdated);
        let update = second.report.update.unwrap();
        assert_eq!(update.added, 1, "{update:?}");
        assert_eq!(second.index().len(), entries_before + 1);
        drop(second);

        // Corrupt cache: rebuilt, never trusted.
        std::fs::write(&cache, b"not an index").unwrap();
        let third =
            IndexedFilesProvider::open_or_build(roots.clone(), cache.clone(), &|_| {}, &cancel)
                .unwrap();
        assert!(matches!(
            third.report.source,
            IndexSource::RebuiltAfterCacheMiss(_)
        ));
        assert!(third.index().entry(&dir.join("new-file.txt")).is_some());
        drop(third);

        // Different roots: rebuilt for the new roots.
        let other = fixture("cache-other");
        let fourth = IndexedFilesProvider::open_or_build(
            vec![other.clone()],
            cache.clone(),
            &|_| {},
            &cancel,
        )
        .unwrap();
        assert!(matches!(
            fourth.report.source,
            IndexSource::RebuiltAfterCacheMiss(_)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&other);
    }

    #[test]
    fn cancellation_and_stale_serving() {
        let dir = fixture("cancel");
        let cancel = AtomicBool::new(true);
        assert!(matches!(
            IndexedFilesProvider::build(vec![dir.clone()], &|_| {}, &cancel),
            Err(IndexError::Cancelled)
        ));
        // Cancelled refresh keeps the previous index usable.
        let live = AtomicBool::new(false);
        let mut provider = IndexedFilesProvider::build(vec![dir.clone()], &|_| {}, &live).unwrap();
        let before = provider.index().len();
        assert!(provider.refresh(false, &|_| {}, &cancel).is_err());
        assert_eq!(provider.index().len(), before);
        assert!(!provider.items("report").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn saved_searches_crud_persistence_and_limits() {
        let dir = temp_dir("saved");
        let path = dir.join("saved.crabby");
        let mut store = SavedSearchStore::load_or_empty(&path).unwrap();
        assert!(store.is_empty());
        store
            .upsert("Recent PDFs", "ext:pdf modified:week", 100)
            .unwrap();
        store
            .upsert("Fox notes\twith tab", "content:fox", 200)
            .unwrap();
        // Case-insensitive replace keeps created/run history.
        assert_eq!(
            store.record_run("recent pdfs", 300).unwrap(),
            "ext:pdf modified:week"
        );
        store
            .upsert("RECENT PDFs", "ext:pdf modified:month", 400)
            .unwrap();
        assert_eq!(store.len(), 2);
        let entry = store.get("recent pdfs").unwrap();
        assert_eq!(entry.created_unix, 100);
        assert_eq!(entry.run_count, 1);
        assert_eq!(store.list()[0].name, "RECENT PDFs");
        assert_eq!(store.upsert(" ", "x", 0), Err(SavedSearchError::EmptyName));
        assert_eq!(store.upsert("x", " ", 0), Err(SavedSearchError::EmptyQuery));
        store.save(&path).unwrap();
        let back = SavedSearchStore::load_or_empty(&path).unwrap();
        assert_eq!(back, store);
        let mut back = back;
        assert!(back.remove("fox notes\twith tab"));
        assert!(!back.remove("missing"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn sensitive_files_marked_and_snippet_withheld() {
        let dir = fixture("sensitive");
        std::fs::write(dir.join("credentials.json"), b"{\"token\": \"foxsecret\"}").unwrap();
        let cancel = AtomicBool::new(false);
        let provider = IndexedFilesProvider::build(vec![dir.clone()], &|_| {}, &cancel).unwrap();
        let items = provider.items("credentials");
        let cred = items
            .iter()
            .find(|i| i.title == "credentials.json")
            .expect("credential file is findable by name");
        assert!(cred.sensitive, "credential-named file must be sensitive");
        assert!(
            cred.preview.body.iter().all(|b| !b.contains("foxsecret")),
            "snippet must not leak credential content"
        );
        // search_files must withhold the snippet too.
        let (hits, _) = provider.search_files("content:foxsecret", 10, crate::now_unix());
        for hit in &hits {
            if hit.name == "credentials.json" {
                assert!(hit.sensitive);
                assert!(hit.snippet.is_none(), "snippet leaked: {:?}", hit.snippet);
            }
        }
        // Bounded search_files: absurd limit/query still answer.
        let (hits, _total) =
            provider.search_files(&"report ".repeat(500), usize::MAX, crate::now_unix());
        assert!(hits.len() <= 1_000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn saved_search_hostile_store() {
        let mut store = SavedSearchStore::default();
        assert!(store.upsert("bad\nname", "ext:pdf", 0).is_err());
        assert!(store.upsert("ok", "ext:pdf\nforged", 0).is_err());
        // Over-long / forged lines in a store file are skipped,
        // valid ones survive.
        let long_name = "x".repeat(200);
        let text = format!(
            "# crabby-search saved searches v1\nGood\text:pdf\t1\t2\t3\n{long_name}\text:pdf\t1\t2\t3\nBad\t{}\t1\t2\t3\n",
            "q".repeat(600)
        );
        let back = SavedSearchStore::deserialize(&text);
        assert_eq!(back.len(), 1);
        assert_eq!(back.list()[0].name, "Good");
        // Save leaves no temp file behind.
        let dir = temp_dir("saved-atomic");
        let path = dir.join("saved.crabby");
        store.upsert("Recent PDFs", "ext:pdf", 1).unwrap();
        store.save(&path).unwrap();
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_saved_search_strict_store() {
        let text = "# crabby-search saved searches v1\n\
            Good\text:pdf\t1\t2\t3\n\
            Loose\\xescape\text:pdf\t1\t2\t3\n\
            Trail\\\text:pdf\t1\t2\t3\n\
            Lead\text:pdf\t01\t2\t3\n\
            Plus\text:pdf\t+1\t2\t3\n\
            Backwards\text:pdf\t10\t2\t3\n\
            NeverRun\text:pdf\t1\t2\t0\n\
            RunNoTime\text:pdf\t1\t0\t3\n\
            Format\u{2061}Name\text:pdf\t1\t2\t3\n\
             Padded \text:pdf\t1\t2\t3\n";
        let back = SavedSearchStore::deserialize(text);
        assert_eq!(back.len(), 1, "{:?}", back.list());
        assert_eq!(back.list()[0].name, "Good");
        assert_eq!(
            SavedSearchStore::deserialize("Good\text:pdf\t1\t2\t3\n").len(),
            0
        );
        let mut store = SavedSearchStore::default();
        assert!(store.upsert("bad\u{fff9}name", "ext:pdf", 1).is_err());
    }
}

#[cfg(test)]
mod proof82_tests {
    use super::*;
    #[test]
    fn proof82_saved_search_timestamps_and_lossy_load() {
        let mut store = SavedSearchStore::default();
        // Negative creation would serialize into a line the
        // strict loader drops: refuse it up front.
        assert!(store.upsert("X", "ext:pdf", -5).is_err());
        assert!(store.is_empty());
        store.upsert("X", "ext:pdf", 100).unwrap();
        // Backwards/zero run times must not mutate into a state
        // the loader then discards wholesale.
        assert_eq!(store.record_run("X", 50), None);
        assert_eq!(store.record_run("X", 0), None);
        assert_eq!(store.get("X").unwrap().run_count, 0);
        assert_eq!(store.record_run("X", 100).as_deref(), Some("ext:pdf"));
        assert_eq!(store.record_run("X", 99), None);
        let back = SavedSearchStore::deserialize(&store.serialize());
        assert_eq!(back, store);
        // Invalid UTF-8 tail (truncated/hostile file) must not
        // lose the valid entries before it.
        let dir =
            std::env::temp_dir().join(format!("crabby-search-proof82-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("saved.crabby");
        let mut bytes = store.serialize().into_bytes();
        bytes.extend_from_slice(b"Bad\t\xff\xfe\t1\t2\t3\n");
        std::fs::write(&path, bytes).unwrap();
        let loaded = SavedSearchStore::load_or_empty(&path).unwrap();
        assert_eq!(loaded.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod chief0025_lane5_tests {
    use super::*;
    #[test]
    fn chief0025_saved_search_duplicate_poison_crlf_space_spoof() {
        // Conflicting duplicate names: first-wins lets a planted
        // first line shadow the real saved query. Poison both.
        let text = "# crabby-search saved searches v1\n\
            Recent\tquery:planted\t1\t0\t0\n\
            recent\tquery:real\t2\t0\t0\n\
            Other\tquery:ok\t3\t0\t0\n";
        let store = SavedSearchStore::deserialize(text);
        assert!(store.get("recent").is_none());
        assert!(store.get("other").is_some());
        // CRLF header is not the LF writer grammar.
        let crlf = text.replace('\n', "\r\n");
        assert_eq!(SavedSearchStore::deserialize(&crlf).len(), 0);
        // Unicode-space spoof names/queries are refused at upsert.
        let mut store = SavedSearchStore::default();
        assert!(store.upsert("Recent\u{a0}PDFs", "ext:pdf", 1).is_err());
        assert!(store.upsert("Recent PDFs", "ext:\u{3000}pdf", 1).is_err());
        assert!(store.upsert("Recent PDFs", "ext:pdf", 1).is_ok());
    }
}

#[cfg(test)]
mod search2_store_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn saved_store_save_refuses_symlink_destination() {
        let dir = std::env::temp_dir().join(format!(
            "crabby-search-search2-store-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "keep").unwrap();
        let link = dir.join("saved.crabby");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let store = SavedSearchStore::default();
        assert!(store.save(&link).is_err());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn saved_store_load_fifo_fails_fast() {
        let dir =
            std::env::temp_dir().join(format!("crabby-search-search2-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("saved.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo available on unix test hosts");
        assert!(status.success());
        assert!(SavedSearchStore::load_or_empty(&fifo).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod sensitive_path_and_name_identity_tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-file-search-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sensitive_directory_component_withholds_snippet() {
        // Benign leaf names under credential directories:
        // basename-only checking leaked their snippets.
        let dir = temp_dir("sensitive-path");
        for sub in [".ssh", ".aws", ".gnupg"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
            std::fs::write(dir.join(sub).join("config"), format!("foxsecret-{sub}")).unwrap();
        }
        std::fs::write(dir.join("config"), "foxsecret-plain").unwrap();
        let cancel = AtomicBool::new(false);
        let provider = IndexedFilesProvider::build(vec![dir.clone()], &|_| {}, &cancel).unwrap();
        let (hits, _) = provider.search_files("config", 50, crate::now_unix());
        let mut saw_plain = false;
        let mut sensitive_hits = 0;
        for hit in &hits {
            let path = hit.path.to_string_lossy().replace('\\', "/");
            if path.contains("/.ssh/") || path.contains("/.aws/") || path.contains("/.gnupg/") {
                sensitive_hits += 1;
                assert!(hit.sensitive, "{path} must be sensitive by component");
                assert!(hit.snippet.is_none(), "snippet leaked for {path}");
            } else if hit.name == "config" {
                saw_plain = true;
                assert!(!hit.sensitive, "plain config is not sensitive");
            }
        }
        assert!(saw_plain, "plain config hit missing: {hits:?}");
        assert_eq!(sensitive_hits, 3, "credential-dir hits missing: {hits:?}");
        // Content search must not surface their snippets.
        let (hits, _) = provider.search_files("content:foxsecret", 50, crate::now_unix());
        for hit in &hits {
            if hit.sensitive {
                assert!(hit.snippet.is_none(), "snippet leaked: {hit:?}");
            }
        }
        // Provider items apply the same component rule.
        for item in provider.items("config") {
            let body = item.preview.body.join("\n");
            if body.contains(".ssh") || body.contains(".aws") || body.contains(".gnupg") {
                assert!(item.sensitive, "item under credential dir: {body}");
                assert!(!body.contains("foxsecret-."), "snippet leaked: {body}");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn saved_name_identity_unicode_both_directions() {
        let mut store = SavedSearchStore::default();
        store.upsert("Äpfel", "ext:pdf", 100).unwrap();
        // Lookup, replace, record and remove all fold
        // Unicode, not only ASCII.
        assert!(store.get("äpfel").is_some());
        assert!(store.get("ÄPFEL").is_some());
        store.upsert("äPFEL", "ext:txt", 200).unwrap();
        assert_eq!(store.len(), 1, "Unicode case variant must replace");
        assert_eq!(store.get("Äpfel").unwrap().query, "ext:txt");
        assert_eq!(store.record_run("äpfel", 300).as_deref(), Some("ext:txt"));
        // ß/ss fold the same way in both directions.
        store.upsert("Straße", "a", 100).unwrap();
        assert!(store.get("STRASSE").is_some());
        store.upsert("strasse", "b", 200).unwrap();
        assert_eq!(store.len(), 2);
        assert!(store.remove("STRAßE"));
        assert!(store.remove("ÄPFEL"));
        assert!(store.is_empty());
        // Loader duplicate poisoning uses the same key:
        // Ä/ä lines poison the name whole instead of one
        // surviving under a key lookups cannot reach.
        let text = "# crabby-search saved searches v1\n\
            Äpfel\text:pdf\t1\t0\t0\n\
            äpfel\text:txt\t1\t0\t0\n\
            Straße\ta\t1\t0\t0\n\
            STRASSE\tb\t1\t0\t0\n\
            Good\text:pdf\t1\t0\t0\n";
        let back = SavedSearchStore::deserialize(text);
        assert_eq!(back.len(), 1);
        assert_eq!(back.list()[0].name, "Good");
    }

    #[cfg(unix)]
    #[test]
    fn saved_store_save_mode_and_symlink_refusal() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("saved-mode");
        let path = dir.join("saved.crabby");
        let mut store = SavedSearchStore::default();
        store.upsert("X", "ext:pdf", 1).unwrap();
        store.save(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        store.save(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o400,
            "restrictive mode must be preserved"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod search6_tests {
    use super::*;

    #[test]
    fn dropped_saved_lines_mark_truncated_and_block_save() {
        let text = "# crabby-search saved searches v1\n\
                    Good\treport\t1\t0\t0\n\
                    malformed line\n";
        let store = SavedSearchStore::deserialize(text);
        assert_eq!(store.len(), 1);
        assert!(store.is_truncated());
        let dup = "# crabby-search saved searches v1\n\
                   A\treport\t1\t0\t0\n\
                   a\tother\t1\t0\t0\n";
        assert!(SavedSearchStore::deserialize(dup).is_truncated());
    }

    #[test]
    fn hostile_oversized_lines_are_skipped_not_split_or_copied() {
        // One line of tabs (split-collect amplification) and
        // one oversized name (unescape-copy amplification)
        // must be dropped as truncated evidence while a
        // max-size valid entry still loads.
        let tabs = "\t".repeat(100_000);
        let big_name = "n".repeat(100_000);
        let max_name = "n".repeat(80);
        let max_query = "q".repeat(500);
        let text = format!(
            "# crabby-search saved searches v1\n{tabs}\n{big_name}\treport\t1\t0\t0\n{max_name}\t{max_query}\t1\t0\t0\n"
        );
        let store = SavedSearchStore::deserialize(&text);
        assert_eq!(store.len(), 1);
        assert_eq!(store.list()[0].name, max_name);
        assert!(store.is_truncated());
    }
}
