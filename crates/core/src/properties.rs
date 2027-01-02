//! Explorer Properties service: file/folder property snapshots,
//! multi-selection aggregates, an attributes editor (read-only,
//! timestamps, Unix mode) with undo, and embedded-metadata editors
//! for the formats Explorer's Details pane can edit.
//!
//! Read-only metadata extraction lives in [`crate::preview`]; this
//! module is the writable half:
//!
//! - [`properties_for`] / [`selection_properties`]: the General tab
//!   (kind, location, size incl. bounded recursive folder totals,
//!   on-disk usage, timestamps, attributes, link target, Unix
//!   mode/owner/inode where the platform exposes them) plus a plain
//!   text rendering for the details pane / "copy properties".
//! - [`apply_attribute_edits`] / [`undo_attribute_edits`]: batch
//!   read-only / modified+accessed time / Unix mode changes with a
//!   per-item report and captured before-values for undo. Nothing
//!   is silently chmodded to force a write: a read-only file whose
//!   edit does not clear read-only fails per-item, honestly.
//! - [`read_tags`] / [`edit_tags`] / [`batch_edit_tags`] /
//!   [`strip_metadata`]: embedded tag editing written from spec —
//!   ID3v2.2/v2.3/v2.4 text + comment frames (unknown frames
//!   preserved byte-exact, v2.2 frames mapped to their v2.3 ids on
//!   write, unsynchronisation decoded, extended headers skipped,
//!   v2.4 footers accounted for, tag created for bare MP3 frame
//!   streams), FLAC
//!   Vorbis comments (unknown keys and every other metadata block
//!   preserved, audio frames untouched), PNG `tEXt`/`iTXt`/`zTXt`
//!   text chunks (CRC-validated walk, writes as uncompressed
//!   `iTXt`), JPEG EXIF Details editing (Title/Artist/Year/
//!   Comment via the XP tags + legacy fallbacks, TIFF graph
//!   rebuilt with unmanaged entries, GPS and thumbnails
//!   preserved; Album/Track/Genre/Composer have no EXIF
//!   equivalent and refuse) plus privacy
//!   stripping of EXIF/XMP (`APP1`), Photoshop (`APP13`) and ICC
//!   (`APP2`) segments, and PDF document-information dictionaries
//!   (incremental-update append: original bytes are never touched,
//!   unknown info keys preserved, encrypted/signed PDFs refused),
//!   Ogg Vorbis / Opus comment headers (packet-preserving
//!   repagination with granule positions kept, unknown entries and
//!   vendor byte-exact, multiplexed/chained/corrupt streams
//!   refused), WAV RIFF `LIST INFO` tags (unknown INFO
//!   entries and every other chunk preserved byte-exact, an
//!   embedded `id3 ` chunk read as fallback and kept in sync on
//!   edit, RF64/BW64 and truncated chunks refused),
//!   AIFF/AIFC text chunks (`NAME`/`AUTH`/`ANNO`, every other
//!   chunk preserved byte-exact, an embedded `ID3 ` chunk read
//!   as fallback and kept in sync on edit, fields with no
//!   native chunk refused by name when no ID3 chunk can carry
//!   them), AVI RIFF `LIST INFO` tags (consolidated before
//!   `movi`, `idx1` offsets validated against the actual
//!   chunk ids and shifted when absolute, OpenDML
//!   `indx`/`ix##`/`odml` rewrites refused), standalone TIFF
//!   tags (`ImageDescription`/`Artist`/`DateTime` plus the XP
//!   spellings, the same TIFF graph rebuild as JPEG EXIF with
//!   strip/tile blobs relocated byte-exact; BigTIFF, MakerNote,
//!   free-space offsets and overlapping regions refused), SVG
//!   `<title>`/`<desc>` plus Dublin Core/RDF metadata (span
//!   edits only, drawing bytes untouched; DOCTYPE entities,
//!   duplicate titles and non-UTF-8 encodings refused), and
//!   ASF/WMA/WMV Content Description + Extended Content
//!   Description objects ([`crate::asf_tags`]: padding
//!   absorbs header size changes, unknown objects/records
//!   byte-exact, signed/DRM files refused for rewrites), and
//!   MP4/M4A/MOV iTunes-style `meta/ilst` atoms
//!   ([`crate::mp4_tags`]: unknown atoms and boxes byte-exact,
//!   `stco`/`co64` chunk offsets shifted with the rebuilt
//!   `moov`, fragmented files refused for rewrites), and
//!   ZIP-container document core properties
//!   ([`crate::zip_doc_tags`]: OOXML `docProps/core.xml`,
//!   ODF `meta.xml`, EPUB OPF Dublin Core; untouched parts
//!   byte-exact, ZIP64/encrypted/gapped packages refused
//!   for rewrites).
//!   WebP `EXIF`/`XMP ` chunks plus GIF comment/XMP
//!   extensions ([`crate::webp_gif_tags`]).
//!   Rewrites are atomic (temp file in the same folder + rename),
//!   preserve permissions, and can preserve the modification time.
//!   Unsupported shapes (ID3v2.2 whole-tag compression or frames
//!   with no v2.3 equivalent, corrupt PNG CRCs,
//!   BigTIFF/MakerNote/duplicate-EXIF JPEGs) are
//!   refused with a typed error, never guessed.
//!
//! Pure `std`, no new dependencies, no telemetry.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::entry::{format_date_utc, format_size, Kind};
use crate::permissions::{self, ModeAggregate};

/// Largest file the tag editors will load for a rewrite. Tag edits
/// are whole-file rewrites; past this the honest answer is refusal
/// rather than an unbounded allocation.
pub const MAX_TAG_EDIT_BYTES: u64 = 1024 * 1024 * 1024;
/// Default cap on entries scanned for a recursive folder total.
pub const DEFAULT_FOLDER_SCAN_LIMIT: usize = 200_000;
/// Longest accepted tag value, in chars.
pub const MAX_TAG_VALUE_CHARS: usize = 4096;

#[derive(Debug)]
pub enum PropertiesError {
    Io(io::Error),
    NotFound(PathBuf),
    Invalid(String),
    Unsupported(String),
    TooLarge { size: u64, limit: u64 },
    ReadOnly(PathBuf),
}

impl fmt::Display for PropertiesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PropertiesError::Io(e) => write!(f, "{e}"),
            PropertiesError::NotFound(p) => write!(f, "not found: {}", p.display()),
            PropertiesError::Invalid(m) => write!(f, "invalid: {m}"),
            PropertiesError::Unsupported(m) => write!(f, "unsupported: {m}"),
            PropertiesError::TooLarge { size, limit } => {
                write!(f, "file is {size} bytes, tag-edit limit is {limit}")
            }
            PropertiesError::ReadOnly(p) => {
                write!(f, "file is read-only: {}", p.display())
            }
        }
    }
}

impl std::error::Error for PropertiesError {}

impl From<io::Error> for PropertiesError {
    fn from(e: io::Error) -> Self {
        PropertiesError::Io(e)
    }
}

pub type PropertiesResult<T> = Result<T, PropertiesError>;

fn system_time_to_unix(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

fn unix_to_system_time(unix: i64) -> SystemTime {
    if unix >= 0 {
        UNIX_EPOCH + Duration::from_secs(unix as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(unix.unsigned_abs())
    }
}

// ---------------------------------------------------------------------------
// Property snapshots (General tab)
// ---------------------------------------------------------------------------

/// Recursive folder totals, bounded so Properties on a huge tree
/// stays responsive; `truncated` says the cap was hit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderTotals {
    pub files: u64,
    pub folders: u64,
    pub symlinks: u64,
    pub bytes: u64,
    pub entries_scanned: usize,
    pub truncated: bool,
    pub unreadable: u64,
}

/// One item's property snapshot. Platform-specific fields are
/// `None` where the OS does not expose them (never fabricated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileProperties {
    pub path: PathBuf,
    pub name: String,
    pub parent: Option<PathBuf>,
    pub extension: String,
    pub kind: Kind,
    pub kind_label: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    /// Target of a symlink, as stored (may be relative/broken).
    pub link_target: Option<PathBuf>,
    pub link_broken: bool,
    /// File size; for folders the recursive total when scanned.
    pub size: u64,
    /// Allocated bytes on disk where the platform reports blocks.
    pub size_on_disk: Option<u64>,
    pub folder_totals: Option<FolderTotals>,
    pub created_unix: Option<i64>,
    pub modified_unix: Option<i64>,
    pub accessed_unix: Option<i64>,
    pub readonly: bool,
    pub hidden: bool,
    /// Unix permission bits (low 12) on Unix, else `None`.
    pub unix_mode: Option<u32>,
    pub unix_mode_symbolic: Option<String>,
    pub owner_uid: Option<u32>,
    pub owner_gid: Option<u32>,
    pub hard_links: Option<u64>,
    pub inode: Option<u64>,
    pub device: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
pub struct PropertiesOptions {
    /// Recursively total folders (bounded by `folder_scan_limit`).
    pub scan_folder: bool,
    pub folder_scan_limit: usize,
}

impl Default for PropertiesOptions {
    fn default() -> Self {
        PropertiesOptions {
            scan_folder: true,
            folder_scan_limit: DEFAULT_FOLDER_SCAN_LIMIT,
        }
    }
}

fn is_hidden_name(name: &str) -> bool {
    name.starts_with('.') && name.len() > 1
}

#[cfg(windows)]
fn windows_hidden(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x2 != 0 // FILE_ATTRIBUTE_HIDDEN
}
#[cfg(not(windows))]
fn windows_hidden(_meta: &fs::Metadata) -> bool {
    false
}

fn scan_folder(root: &Path, limit: usize) -> FolderTotals {
    let mut totals = FolderTotals::default();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => {
                totals.unreadable += 1;
                continue;
            }
        };
        for entry in entries {
            if totals.entries_scanned >= limit {
                totals.truncated = true;
                return totals;
            }
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    totals.unreadable += 1;
                    continue;
                }
            };
            totals.entries_scanned += 1;
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => {
                    totals.unreadable += 1;
                    continue;
                }
            };
            if ft.is_symlink() {
                totals.symlinks += 1;
            } else if ft.is_dir() {
                totals.folders += 1;
                stack.push(entry.path());
            } else {
                totals.files += 1;
                if let Ok(meta) = entry.metadata() {
                    totals.bytes = totals.bytes.saturating_add(meta.len());
                } else {
                    totals.unreadable += 1;
                }
            }
        }
    }
    totals
}

/// Property snapshot for one path (symlinks are described, not
/// followed, except that `link_broken` reports target existence).
pub fn properties_for(path: &Path) -> PropertiesResult<FileProperties> {
    properties_for_with_options(path, PropertiesOptions::default())
}

pub fn properties_for_with_options(
    path: &Path,
    options: PropertiesOptions,
) -> PropertiesResult<FileProperties> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(PropertiesError::NotFound(path.to_path_buf()));
        }
        Err(e) => return Err(e.into()),
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let extension = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => ext.to_ascii_lowercase(),
        _ => String::new(),
    };
    let is_symlink = meta.file_type().is_symlink();
    let link_target = if is_symlink {
        fs::read_link(path).ok()
    } else {
        None
    };
    let link_broken = is_symlink && fs::metadata(path).is_err();
    let is_dir = if is_symlink {
        fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false)
    } else {
        meta.is_dir()
    };
    let kind = if is_dir {
        Kind::Folder
    } else if is_symlink && extension.is_empty() {
        Kind::Link
    } else {
        Kind::from_extension(&extension)
    };
    let folder_totals = if is_dir && !is_symlink && options.scan_folder {
        Some(scan_folder(path, options.folder_scan_limit))
    } else {
        None
    };
    let size = if let Some(t) = &folder_totals {
        t.bytes
    } else if meta.is_dir() {
        0
    } else {
        meta.len()
    };

    #[cfg(unix)]
    let (unix_mode, owner_uid, owner_gid, hard_links, inode, device, size_on_disk) = {
        use std::os::unix::fs::MetadataExt;
        (
            Some(meta.mode() & 0o7777),
            Some(meta.uid()),
            Some(meta.gid()),
            Some(meta.nlink()),
            Some(meta.ino()),
            Some(meta.dev()),
            Some(meta.blocks().saturating_mul(512)),
        )
    };
    #[cfg(not(unix))]
    let (unix_mode, owner_uid, owner_gid, hard_links, inode, device, size_on_disk) =
        (None, None, None, None, None, None, None);

    Ok(FileProperties {
        parent: path.parent().map(|p| p.to_path_buf()),
        kind_label: kind.label().to_string(),
        hidden: is_hidden_name(&name) || windows_hidden(&meta),
        readonly: meta.permissions().readonly(),
        created_unix: meta.created().ok().map(system_time_to_unix),
        modified_unix: meta.modified().ok().map(system_time_to_unix),
        accessed_unix: meta.accessed().ok().map(system_time_to_unix),
        unix_mode_symbolic: unix_mode.map(|m| permissions::symbolic_mode(m, meta.is_dir())),
        path: path.to_path_buf(),
        name,
        extension,
        kind,
        is_dir,
        is_symlink,
        link_target,
        link_broken,
        size,
        size_on_disk,
        folder_totals,
        unix_mode,
        owner_uid,
        owner_gid,
        hard_links,
        inode,
        device,
    })
}

/// Aggregate properties for a multi-selection (Explorer shows one
/// Properties sheet for the whole selection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionProperties {
    pub items: usize,
    pub files: usize,
    pub folders: usize,
    pub symlinks: usize,
    pub missing: usize,
    /// Sum of file sizes plus recursive folder totals.
    pub total_bytes: u64,
    pub total_on_disk: Option<u64>,
    /// Deepest common parent directory of all existing items.
    pub common_parent: Option<PathBuf>,
    pub readonly_count: usize,
    pub hidden_count: usize,
    pub mode_aggregate: ModeAggregate,
    pub oldest_modified_unix: Option<i64>,
    pub newest_modified_unix: Option<i64>,
    /// Extension -> count, most common first (ties alphabetical).
    pub extensions: Vec<(String, usize)>,
    pub folder_scan_truncated: bool,
}

pub fn selection_properties(paths: &[PathBuf]) -> SelectionProperties {
    let mut out = SelectionProperties {
        items: paths.len(),
        files: 0,
        folders: 0,
        symlinks: 0,
        missing: 0,
        total_bytes: 0,
        total_on_disk: None,
        common_parent: None,
        readonly_count: 0,
        hidden_count: 0,
        mode_aggregate: permissions::aggregate_modes(&[]),
        oldest_modified_unix: None,
        newest_modified_unix: None,
        extensions: Vec::new(),
        folder_scan_truncated: false,
    };
    let mut modes: Vec<Option<u32>> = Vec::new();
    let mut ext_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut parents: Vec<PathBuf> = Vec::new();
    let mut on_disk_sum: u64 = 0;
    let mut on_disk_any = false;
    for path in paths {
        let props = match properties_for(path) {
            Ok(p) => p,
            Err(_) => {
                out.missing += 1;
                continue;
            }
        };
        if props.is_symlink {
            out.symlinks += 1;
        } else if props.is_dir {
            out.folders += 1;
        } else {
            out.files += 1;
        }
        out.total_bytes = out.total_bytes.saturating_add(props.size);
        if let Some(d) = props.size_on_disk {
            on_disk_sum = on_disk_sum.saturating_add(d);
            on_disk_any = true;
        }
        if props.readonly {
            out.readonly_count += 1;
        }
        if props.hidden {
            out.hidden_count += 1;
        }
        if let Some(t) = &props.folder_totals {
            out.folder_scan_truncated |= t.truncated;
        }
        if let Some(m) = props.modified_unix {
            out.oldest_modified_unix = Some(out.oldest_modified_unix.map_or(m, |o: i64| o.min(m)));
            out.newest_modified_unix = Some(out.newest_modified_unix.map_or(m, |n: i64| n.max(m)));
        }
        if !props.extension.is_empty() && !props.is_dir {
            *ext_counts.entry(props.extension.clone()).or_default() += 1;
        }
        modes.push(props.unix_mode);
        if let Some(parent) = props.parent {
            parents.push(parent);
        }
    }
    out.mode_aggregate = permissions::aggregate_modes(&modes);
    if on_disk_any {
        out.total_on_disk = Some(on_disk_sum);
    }
    out.common_parent = common_parent(&parents);
    let mut exts: Vec<(String, usize)> = ext_counts.into_iter().collect();
    exts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out.extensions = exts;
    out
}

fn common_parent(parents: &[PathBuf]) -> Option<PathBuf> {
    let first = parents.first()?;
    let mut common: Vec<std::ffi::OsString> = first
        .components()
        .map(|c| c.as_os_str().to_os_string())
        .collect();
    for parent in &parents[1..] {
        let comps: Vec<std::ffi::OsString> = parent
            .components()
            .map(|c| c.as_os_str().to_os_string())
            .collect();
        let mut keep = 0;
        while keep < common.len() && keep < comps.len() && common[keep] == comps[keep] {
            keep += 1;
        }
        common.truncate(keep);
        if common.is_empty() {
            return None;
        }
    }
    let mut out = PathBuf::new();
    for comp in common {
        out.push(comp);
    }
    Some(out)
}

/// Plain-text General-tab rendering (details pane / copy text).
pub fn format_properties_text(props: &FileProperties) -> String {
    let mut s = String::new();
    s.push_str(&format!("Name: {}\n", props.name));
    s.push_str(&format!("Type: {}\n", props.kind_label));
    if let Some(parent) = &props.parent {
        s.push_str(&format!("Location: {}\n", parent.display()));
    }
    s.push_str(&format!(
        "Size: {} ({} bytes)\n",
        format_size(props.size),
        props.size
    ));
    if let Some(disk) = props.size_on_disk {
        s.push_str(&format!(
            "Size on disk: {} ({} bytes)\n",
            format_size(disk),
            disk
        ));
    }
    if let Some(t) = &props.folder_totals {
        s.push_str(&format!(
            "Contains: {} files, {} folders, {} links{}\n",
            t.files,
            t.folders,
            t.symlinks,
            if t.truncated { " (scan truncated)" } else { "" }
        ));
    }
    if let Some(target) = &props.link_target {
        s.push_str(&format!(
            "Link target: {}{}\n",
            target.display(),
            if props.link_broken { " (broken)" } else { "" }
        ));
    }
    for (label, when) in [
        ("Created", props.created_unix),
        ("Modified", props.modified_unix),
        ("Accessed", props.accessed_unix),
    ] {
        if let Some(unix) = when {
            s.push_str(&format!("{label}: {}\n", format_date_utc(unix)));
        }
    }
    let mut attrs = Vec::new();
    if props.readonly {
        attrs.push("read-only");
    }
    if props.hidden {
        attrs.push("hidden");
    }
    if !attrs.is_empty() {
        s.push_str(&format!("Attributes: {}\n", attrs.join(", ")));
    }
    if let (Some(mode), Some(sym)) = (props.unix_mode, &props.unix_mode_symbolic) {
        s.push_str(&format!("Permissions: {sym} ({mode:o})\n"));
    }
    if let (Some(uid), Some(gid)) = (props.owner_uid, props.owner_gid) {
        s.push_str(&format!("Owner: uid {uid}, gid {gid}\n"));
    }
    if let Some(links) = props.hard_links {
        if links > 1 {
            s.push_str(&format!("Hard links: {links}\n"));
        }
    }
    s
}

/// Plain-text rendering of a selection aggregate.
pub fn format_selection_text(sel: &SelectionProperties) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "{} items: {} files, {} folders, {} links{}\n",
        sel.items,
        sel.files,
        sel.folders,
        sel.symlinks,
        if sel.missing > 0 {
            format!(", {} missing", sel.missing)
        } else {
            String::new()
        }
    ));
    if let Some(parent) = &sel.common_parent {
        s.push_str(&format!("Location: {}\n", parent.display()));
    }
    s.push_str(&format!(
        "Total size: {} ({} bytes){}\n",
        format_size(sel.total_bytes),
        sel.total_bytes,
        if sel.folder_scan_truncated {
            " (folder scan truncated)"
        } else {
            ""
        }
    ));
    if let Some(disk) = sel.total_on_disk {
        s.push_str(&format!(
            "Size on disk: {} ({} bytes)\n",
            format_size(disk),
            disk
        ));
    }
    if sel.readonly_count > 0 {
        s.push_str(&format!(
            "Read-only: {} of {}\n",
            sel.readonly_count, sel.items
        ));
    }
    if let (Some(old), Some(new)) = (sel.oldest_modified_unix, sel.newest_modified_unix) {
        s.push_str(&format!(
            "Modified: {} to {}\n",
            format_date_utc(old),
            format_date_utc(new)
        ));
    }
    if !sel.extensions.is_empty() {
        let list: Vec<String> = sel
            .extensions
            .iter()
            .take(8)
            .map(|(e, n)| format!(".{e} x{n}"))
            .collect();
        s.push_str(&format!("Types: {}\n", list.join(", ")));
    }
    s
}

// ---------------------------------------------------------------------------
// Attributes editor (read-only / timestamps / Unix mode) with undo
// ---------------------------------------------------------------------------

/// One batch attribute change; `None` fields are left alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AttributeEdit {
    pub readonly: Option<bool>,
    pub modified_unix: Option<i64>,
    pub accessed_unix: Option<i64>,
    /// Unix permission bits (low 12). Unix only; elsewhere the
    /// item fails honestly instead of pretending.
    pub unix_mode: Option<u32>,
}

impl AttributeEdit {
    pub fn is_empty(&self) -> bool {
        self.readonly.is_none()
            && self.modified_unix.is_none()
            && self.accessed_unix.is_none()
            && self.unix_mode.is_none()
    }
}

/// Before-values captured for one item, enough to undo the edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeUndo {
    pub path: PathBuf,
    pub readonly: bool,
    pub modified_unix: Option<i64>,
    pub accessed_unix: Option<i64>,
    pub unix_mode: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeItemReport {
    pub path: PathBuf,
    pub applied: Vec<&'static str>,
    pub error: Option<String>,
}

impl AttributeItemReport {
    pub fn succeeded(&self) -> bool {
        self.error.is_none()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttributeReport {
    pub items: Vec<AttributeItemReport>,
    pub undo: Vec<AttributeUndo>,
}

impl AttributeReport {
    pub fn succeeded(&self) -> usize {
        self.items.iter().filter(|i| i.succeeded()).count()
    }
    pub fn failed(&self) -> usize {
        self.items.len() - self.succeeded()
    }
}

fn set_times(path: &Path, modified: Option<i64>, accessed: Option<i64>) -> io::Result<()> {
    // Read current values first so an untouched field is rewritten
    // with its existing value (set_times has no "leave alone" for
    // a field we pass; FileTimes::set_* only marks passed fields,
    // so build it field by field).
    let mut times = fs::FileTimes::new();
    if let Some(m) = modified {
        times = times.set_modified(unix_to_system_time(m));
    }
    if let Some(a) = accessed {
        times = times.set_accessed(unix_to_system_time(a));
    }
    // Write access is required on Windows; on Unix opening a
    // directory read-only still allows futimens. Try write first,
    // fall back to read so directories work on Unix.
    let file = match fs::OpenOptions::new().write(true).open(path) {
        Ok(f) => f,
        Err(_) => fs::File::open(path)?,
    };
    file.set_times(times)
}

fn apply_one_attribute_edit(
    path: &Path,
    edit: &AttributeEdit,
) -> Result<(Vec<&'static str>, AttributeUndo), PropertiesError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(PropertiesError::NotFound(path.to_path_buf()));
        }
        Err(e) => return Err(e.into()),
    };
    if meta.file_type().is_symlink() {
        return Err(PropertiesError::Unsupported(format!(
            "refusing to edit attributes through a symlink: {}",
            path.display()
        )));
    }
    if let Some(mode) = edit.unix_mode {
        permissions::validate_mode(mode).map_err(|e| PropertiesError::Invalid(e.to_string()))?;
    }
    let undo = AttributeUndo {
        path: path.to_path_buf(),
        readonly: meta.permissions().readonly(),
        modified_unix: meta.modified().ok().map(system_time_to_unix),
        accessed_unix: meta.accessed().ok().map(system_time_to_unix),
        unix_mode: permissions::unix_mode(path).ok().flatten(),
    };
    let mut applied: Vec<&'static str> = Vec::new();

    // Clear read-only first when the edit asks for it, so the time
    // edit below can open the file for writing.
    if edit.readonly == Some(false) && undo.readonly {
        let mut perms = meta.permissions();
        perms.set_readonly(false);
        fs::set_permissions(path, perms)?;
        applied.push("readonly");
    }
    if edit.modified_unix.is_some() || edit.accessed_unix.is_some() {
        set_times(path, edit.modified_unix, edit.accessed_unix).map_err(|e| {
            if undo.readonly && edit.readonly != Some(false) {
                PropertiesError::ReadOnly(path.to_path_buf())
            } else {
                PropertiesError::Io(e)
            }
        })?;
        if edit.modified_unix.is_some() {
            applied.push("modified");
        }
        if edit.accessed_unix.is_some() {
            applied.push("accessed");
        }
    }
    if let Some(mode) = edit.unix_mode {
        #[cfg(unix)]
        {
            permissions::set_unix_mode(path, mode)
                .map_err(|e| PropertiesError::Invalid(e.to_string()))?;
            applied.push("unix_mode");
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
            return Err(PropertiesError::Unsupported(
                "Unix mode editing is not available on this platform".to_string(),
            ));
        }
    }
    // Set read-only last so it cannot block the edits above.
    if edit.readonly == Some(true) && !undo.readonly {
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms)?;
        applied.push("readonly");
    } else if edit.readonly == Some(false) && !undo.readonly {
        // Already writable: record as applied (idempotent edit).
        if !applied.contains(&"readonly") {
            applied.push("readonly");
        }
    } else if edit.readonly == Some(true) && undo.readonly {
        applied.push("readonly");
    }
    Ok((applied, undo))
}

/// Apply one attribute edit to many paths. Per-item failures are
/// reported, never abort the batch; before-values for every
/// succeeded item are returned for [`undo_attribute_edits`].
pub fn apply_attribute_edits(paths: &[PathBuf], edit: &AttributeEdit) -> AttributeReport {
    let mut report = AttributeReport::default();
    if edit.is_empty() {
        for path in paths {
            report.items.push(AttributeItemReport {
                path: path.clone(),
                applied: Vec::new(),
                error: Some("empty attribute edit".to_string()),
            });
        }
        return report;
    }
    for path in paths {
        match apply_one_attribute_edit(path, edit) {
            Ok((applied, undo)) => {
                report.items.push(AttributeItemReport {
                    path: path.clone(),
                    applied,
                    error: None,
                });
                report.undo.push(undo);
            }
            Err(e) => report.items.push(AttributeItemReport {
                path: path.clone(),
                applied: Vec::new(),
                error: Some(e.to_string()),
            }),
        }
    }
    report
}

/// Restore before-values captured by [`apply_attribute_edits`].
pub fn undo_attribute_edits(undo: &[AttributeUndo]) -> AttributeReport {
    let mut report = AttributeReport::default();
    for item in undo {
        let edit = AttributeEdit {
            readonly: Some(item.readonly),
            modified_unix: item.modified_unix,
            accessed_unix: item.accessed_unix,
            unix_mode: item.unix_mode,
        };
        match apply_one_attribute_edit(&item.path, &edit) {
            Ok((applied, _)) => report.items.push(AttributeItemReport {
                path: item.path.clone(),
                applied,
                error: None,
            }),
            Err(e) => report.items.push(AttributeItemReport {
                path: item.path.clone(),
                applied: Vec::new(),
                error: Some(e.to_string()),
            }),
        }
    }
    report
}

// ---------------------------------------------------------------------------
// Embedded metadata (Details tab) editing
// ---------------------------------------------------------------------------

/// A Details-tab field editable across formats. Each format maps
/// it to its native key (ID3 frame / Vorbis key / PNG keyword /
/// EXIF tag); fields a format cannot represent (JPEG
/// Album/Track/Genre/Composer, PDF Album/Track/Composer, AIFF
/// Album/Year/Track/Genre/Composer without an embedded ID3
/// chunk to carry them, OOXML/ODF Track/Composer, EPUB
/// Album/Track) are refused per-file rather than
/// silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagField {
    Title,
    Artist,
    Album,
    Year,
    Track,
    Genre,
    Composer,
    Comment,
}

impl TagField {
    pub fn label(self) -> &'static str {
        match self {
            TagField::Title => "Title",
            TagField::Artist => "Artist",
            TagField::Album => "Album",
            TagField::Year => "Year",
            TagField::Track => "Track",
            TagField::Genre => "Genre",
            TagField::Composer => "Composer",
            TagField::Comment => "Comment",
        }
    }
    fn id3_frame(self, major: u8) -> &'static [u8; 4] {
        match self {
            TagField::Title => b"TIT2",
            TagField::Artist => b"TPE1",
            TagField::Album => b"TALB",
            // v2.4 renamed TYER to TDRC.
            TagField::Year => {
                if major == 4 {
                    b"TDRC"
                } else {
                    b"TYER"
                }
            }
            TagField::Track => b"TRCK",
            TagField::Genre => b"TCON",
            TagField::Composer => b"TCOM",
            TagField::Comment => b"COMM",
        }
    }
    fn vorbis_key(self) -> &'static str {
        match self {
            TagField::Title => "TITLE",
            TagField::Artist => "ARTIST",
            TagField::Album => "ALBUM",
            TagField::Year => "DATE",
            TagField::Track => "TRACKNUMBER",
            TagField::Genre => "GENRE",
            TagField::Composer => "COMPOSER",
            TagField::Comment => "COMMENT",
        }
    }
    fn png_keyword(self) -> &'static str {
        match self {
            TagField::Title => "Title",
            TagField::Artist => "Author",
            TagField::Album => "Album",
            TagField::Year => "Creation Time",
            TagField::Track => "Track",
            TagField::Genre => "Genre",
            TagField::Composer => "Composer",
            TagField::Comment => "Comment",
        }
    }
    fn from_vorbis_key(key: &str) -> Option<TagField> {
        match key.to_ascii_uppercase().as_str() {
            "TITLE" => Some(TagField::Title),
            "ARTIST" => Some(TagField::Artist),
            "ALBUM" => Some(TagField::Album),
            "DATE" | "YEAR" => Some(TagField::Year),
            "TRACKNUMBER" => Some(TagField::Track),
            "GENRE" => Some(TagField::Genre),
            "COMPOSER" => Some(TagField::Composer),
            "COMMENT" | "DESCRIPTION" => Some(TagField::Comment),
            _ => None,
        }
    }
    /// RIFF INFO fourcc written for this field. Composer and
    /// Track have no single canonical code (IMUS/ICMP/ICOM and
    /// ITRK/IPRT are all in the wild); IMUS and ITRK are the
    /// spellings written, the rest are read aliases removed on
    /// edit so a stale alias cannot resurrect the old value.
    fn riff_info_code(self) -> &'static [u8; 4] {
        match self {
            TagField::Title => b"INAM",
            TagField::Artist => b"IART",
            TagField::Album => b"IPRD",
            TagField::Year => b"ICRD",
            TagField::Track => b"ITRK",
            TagField::Genre => b"IGNR",
            TagField::Composer => b"IMUS",
            TagField::Comment => b"ICMT",
        }
    }
    fn from_riff_info_code(code: &[u8; 4]) -> Option<TagField> {
        match code {
            b"INAM" => Some(TagField::Title),
            b"IART" => Some(TagField::Artist),
            b"IPRD" => Some(TagField::Album),
            b"ICRD" => Some(TagField::Year),
            b"ITRK" | b"IPRT" => Some(TagField::Track),
            b"IGNR" => Some(TagField::Genre),
            b"IMUS" | b"ICMP" | b"ICOM" => Some(TagField::Composer),
            b"ICMT" => Some(TagField::Comment),
            _ => None,
        }
    }
    fn from_png_keyword(keyword: &str) -> Option<TagField> {
        match keyword {
            "Title" => Some(TagField::Title),
            "Author" => Some(TagField::Artist),
            "Album" => Some(TagField::Album),
            "Creation Time" => Some(TagField::Year),
            "Track" => Some(TagField::Track),
            "Genre" => Some(TagField::Genre),
            "Composer" => Some(TagField::Composer),
            "Comment" | "Description" => Some(TagField::Comment),
            _ => None,
        }
    }
}

/// Which embedded format a file carries (by magic bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagFormat {
    Id3v2,
    Flac,
    Png,
    Jpeg,
    /// Bare MP3 frame stream with no tag yet (a tag can be created).
    Mp3NoTag,
    /// PDF document-information dictionary (incremental update).
    Pdf,
    /// Ogg Vorbis comment header (second packet).
    OggVorbis,
    /// Ogg OpusTags header (second packet).
    OggOpus,
    /// WAV (RIFF/RIFX WAVE) `LIST INFO` tags, plus an embedded
    /// `id3 ` chunk when present.
    Wav,
    /// AIFF/AIFC (FORM) `NAME`/`AUTH`/`ANNO` text chunks, plus
    /// an embedded `ID3 ` chunk when present.
    Aiff,
    /// AVI (RIFF `AVI `) `LIST INFO` tags.
    Avi,
    /// MP4/M4A/MOV iTunes-style `meta/ilst` atoms.
    Mp4,
    /// OOXML (docx/xlsx/pptx) `docProps/core.xml`.
    Ooxml,
    /// ODF (odt/ods/odp) `meta.xml`.
    Odf,
    /// EPUB OPF Dublin Core metadata.
    Epub,
    /// WebP (RIFF/WEBP) `EXIF`/`XMP ` chunks.
    WebP,
    /// GIF87a/89a comment + XMP application extensions.
    Gif,
    /// Standalone TIFF (classic 42; BigTIFF detected so it can
    /// be refused by name) IFD0/Exif descriptive tags.
    Tiff,
    /// SVG `<title>`/`<desc>` and Dublin Core/RDF metadata.
    Svg,
    /// ASF/WMA/WMV Content Description + Extended Content
    /// Description objects.
    Asf,
}

impl TagFormat {
    pub fn label(self) -> &'static str {
        match self {
            TagFormat::Id3v2 => "ID3v2",
            TagFormat::Flac => "FLAC Vorbis comment",
            TagFormat::Png => "PNG text chunks",
            TagFormat::Jpeg => "JPEG segments",
            TagFormat::Mp3NoTag => "MP3 (no tag yet)",
            TagFormat::Pdf => "PDF info dictionary",
            TagFormat::OggVorbis => "Ogg Vorbis comment",
            TagFormat::OggOpus => "Ogg Opus tags",
            TagFormat::Wav => "WAV RIFF INFO",
            TagFormat::Aiff => "AIFF/AIFC text chunks",
            TagFormat::Avi => "AVI RIFF INFO",
            TagFormat::Mp4 => "MP4/M4A iTunes atoms",
            TagFormat::Ooxml => "OOXML core properties",
            TagFormat::Odf => "ODF meta.xml",
            TagFormat::Epub => "EPUB OPF metadata",
            TagFormat::WebP => "WebP EXIF/XMP",
            TagFormat::Gif => "GIF comment/XMP",
            TagFormat::Tiff => "TIFF tags",
            TagFormat::Svg => "SVG title/description",
            TagFormat::Asf => "ASF/WMA/WMV content description",
        }
    }
}

/// Current tag values, in field order, duplicates collapsed to the
/// first value (multi-value frames stay untouched on edit unless
/// their field is edited).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagSet {
    pub format: TagFormat,
    pub fields: Vec<(TagField, String)>,
}

impl TagSet {
    pub fn get(&self, field: TagField) -> Option<&str> {
        self.fields
            .iter()
            .find(|(f, _)| *f == field)
            .map(|(_, v)| v.as_str())
    }
}

/// One field change: `Some(value)` sets, `None` removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagEdit {
    pub field: TagField,
    pub value: Option<String>,
}

impl TagEdit {
    pub fn set(field: TagField, value: impl Into<String>) -> TagEdit {
        TagEdit {
            field,
            value: Some(value.into()),
        }
    }
    pub fn remove(field: TagField) -> TagEdit {
        TagEdit { field, value: None }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TagEditOptions {
    /// Restore the original modification time after the rewrite
    /// (Explorer's tag edit normally bumps it; batch retagging of
    /// an archive often must not).
    pub preserve_modified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagEditReport {
    pub path: PathBuf,
    pub format: TagFormat,
    pub fields_changed: Vec<TagField>,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BatchTagReport {
    pub edited: Vec<TagEditReport>,
    pub failures: Vec<(PathBuf, String)>,
}

impl BatchTagReport {
    pub fn succeeded(&self) -> usize {
        self.edited.len()
    }
    pub fn failed(&self) -> usize {
        self.failures.len()
    }
}

/// Validate one tag value: non-empty after trim, bounded, no
/// control characters except none at all (tags are single-line in
/// every Details pane), year/track shapes checked loosely.
pub fn validate_tag_value(field: TagField, value: &str) -> PropertiesResult<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(PropertiesError::Invalid(format!(
            "{} must not be empty (remove the field instead)",
            field.label()
        )));
    }
    if value.chars().count() > MAX_TAG_VALUE_CHARS {
        return Err(PropertiesError::Invalid(format!(
            "{} exceeds {MAX_TAG_VALUE_CHARS} characters",
            field.label()
        )));
    }
    if value.chars().any(|c| c.is_control()) {
        return Err(PropertiesError::Invalid(format!(
            "{} contains control characters",
            field.label()
        )));
    }
    match field {
        TagField::Year => {
            // Accept YYYY, YYYY-MM, YYYY-MM-DD (ID3 TDRC / Vorbis DATE).
            // Boundary-safe: a multibyte Year (e.g. two euro
            // signs, 6 bytes) must get the named error below,
            // not a char-boundary panic on `value[..4]`.
            let ok = value
                .get(..4)
                .is_some_and(|head| head.bytes().all(|b| b.is_ascii_digit()))
                && (value.len() == 4
                    || (value.as_bytes().get(4) == Some(&b'-')
                        && value[5..].bytes().all(|b| b.is_ascii_digit() || b == b'-')));
            if !ok {
                return Err(PropertiesError::Invalid(format!(
                    "Year must start with a 4-digit year, got {value:?}"
                )));
            }
        }
        TagField::Track => {
            // Accept N or N/M.
            let ok = value
                .split('/')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                && value.matches('/').count() <= 1;
            if !ok {
                return Err(PropertiesError::Invalid(format!(
                    "Track must be a number or N/M, got {value:?}"
                )));
            }
        }
        _ => {}
    }
    Ok(value.to_string())
}

fn validated_edits(edits: &[TagEdit]) -> PropertiesResult<Vec<TagEdit>> {
    let mut out: Vec<TagEdit> = Vec::new();
    for edit in edits {
        // Last edit for a field wins.
        out.retain(|e: &TagEdit| e.field != edit.field);
        let value = match &edit.value {
            Some(v) => Some(validate_tag_value(edit.field, v)?),
            None => None,
        };
        out.push(TagEdit {
            field: edit.field,
            value,
        });
    }
    if out.is_empty() {
        return Err(PropertiesError::Invalid("no tag edits given".to_string()));
    }
    Ok(out)
}

fn detect_tag_format(data: &[u8]) -> Option<TagFormat> {
    if data.starts_with(b"ID3") {
        Some(TagFormat::Id3v2)
    } else if data.starts_with(b"fLaC") {
        Some(TagFormat::Flac)
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(TagFormat::Png)
    } else if data.starts_with(&[0xFF, 0xD8]) {
        Some(TagFormat::Jpeg)
    } else if data.starts_with(b"%PDF-") {
        Some(TagFormat::Pdf)
    } else if data.len() >= 12
        && (data.starts_with(b"RIFF") || data.starts_with(b"RIFX"))
        && &data[8..12] == b"WAVE"
    {
        Some(TagFormat::Wav)
    } else if data.len() >= 12
        && data.starts_with(b"FORM")
        && (&data[8..12] == b"AIFF" || &data[8..12] == b"AIFC")
    {
        Some(TagFormat::Aiff)
    } else if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"AVI " {
        Some(TagFormat::Avi)
    } else if data.starts_with(b"OggS") && data.len() >= 27 {
        // Codec from the first packet, which starts right after
        // the first page's segment table.
        let payload = 27 + data[26] as usize;
        data.get(payload..).and_then(ogg_codec)
    } else if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        Some(TagFormat::WebP)
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some(TagFormat::Gif)
    } else if data.starts_with(b"II*\0")
        || data.starts_with(b"MM\0*")
        || data.starts_with(b"II+\0")
        || data.starts_with(b"MM\0+")
    {
        // Classic TIFF, plus BigTIFF (magic 43) so rewrites can
        // refuse it by name instead of "unknown format".
        Some(TagFormat::Tiff)
    } else if crate::asf_tags::is_asf(data) {
        Some(TagFormat::Asf)
    } else if is_svg_bytes(data) {
        Some(TagFormat::Svg)
    } else if crate::mp4_tags::is_mp4(data) {
        Some(TagFormat::Mp4)
    } else if let Some(format) = crate::zip_doc_tags::detect_zip_doc(data) {
        Some(format)
    } else if data.len() >= 2 && data[0] == 0xFF && data[1] & 0xE0 == 0xE0 {
        // MPEG audio frame sync.
        Some(TagFormat::Mp3NoTag)
    } else {
        None
    }
}

fn read_for_tag_edit(path: &Path) -> PropertiesResult<(Vec<u8>, fs::Metadata)> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(PropertiesError::NotFound(path.to_path_buf()));
        }
        Err(e) => return Err(e.into()),
    };
    if meta.is_dir() {
        return Err(PropertiesError::Invalid(format!(
            "not a file: {}",
            path.display()
        )));
    }
    if meta.permissions().readonly() {
        return Err(PropertiesError::ReadOnly(path.to_path_buf()));
    }
    if meta.len() > MAX_TAG_EDIT_BYTES {
        return Err(PropertiesError::TooLarge {
            size: meta.len(),
            limit: MAX_TAG_EDIT_BYTES,
        });
    }
    // Bounded single open: stat len is not a guarantee — a
    // FIFO reports 0 and a file can grow past the cap between
    // check and read. Over-cap from bytes read is TooLarge.
    use io::Read as _;
    let file = foundation::fs::open_regular_nonblocking(path, true)?;
    let mut data = Vec::new();
    file.take(MAX_TAG_EDIT_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_TAG_EDIT_BYTES {
        return Err(PropertiesError::TooLarge {
            size: data.len() as u64,
            limit: MAX_TAG_EDIT_BYTES,
        });
    }
    Ok((data, meta))
}

/// Atomic whole-file rewrite: temp file beside the target, same
/// permissions, fsync, rename over. The original survives any
/// failure before the rename.
fn atomic_rewrite(
    path: &Path,
    data: &[u8],
    meta: &fs::Metadata,
    preserve_modified: bool,
) -> PropertiesResult<()> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let tmp = parent.join(format!(".crabby-props-{}-{n}.tmp", std::process::id()));
    let result = (|| -> io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.set_permissions(meta.permissions())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        if preserve_modified {
            if let Ok(modified) = meta.modified() {
                let _ = set_times(path, Some(system_time_to_unix(modified)), None);
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(PropertiesError::from)
}

// --- ID3v2 -----------------------------------------------------------------

fn synchsafe(size: usize) -> [u8; 4] {
    [
        ((size >> 21) & 0x7F) as u8,
        ((size >> 14) & 0x7F) as u8,
        ((size >> 7) & 0x7F) as u8,
        (size & 0x7F) as u8,
    ]
}

fn read_synchsafe(b: &[u8]) -> usize {
    ((b[0] as usize & 0x7F) << 21)
        | ((b[1] as usize & 0x7F) << 14)
        | ((b[2] as usize & 0x7F) << 7)
        | (b[3] as usize & 0x7F)
}

fn decode_id3_text(body: &[u8]) -> String {
    if body.is_empty() {
        return String::new();
    }
    let (encoding, rest) = (body[0], &body[1..]);
    let text = match encoding {
        0 => rest.iter().map(|&b| b as char).collect::<String>(),
        3 => String::from_utf8_lossy(rest).into_owned(),
        1 | 2 => {
            let (big_endian, bytes) = if encoding == 1 {
                if rest.starts_with(&[0xFF, 0xFE]) {
                    (false, &rest[2..])
                } else if rest.starts_with(&[0xFE, 0xFF]) {
                    (true, &rest[2..])
                } else {
                    (true, rest)
                }
            } else {
                (true, rest)
            };
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| {
                    if big_endian {
                        u16::from_be_bytes([c[0], c[1]])
                    } else {
                        u16::from_le_bytes([c[0], c[1]])
                    }
                })
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(rest).into_owned(),
    };
    text.trim_end_matches('\0').trim().to_string()
}

fn encode_id3_text(major: u8, value: &str) -> Vec<u8> {
    if major == 4 {
        let mut out = vec![3u8]; // UTF-8
        out.extend_from_slice(value.as_bytes());
        out
    } else {
        // v2.3 has no UTF-8 encoding byte; UTF-16LE with BOM.
        let mut out = vec![1u8, 0xFF, 0xFE];
        for unit in value.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }
}

struct Id3Frame {
    id: [u8; 4],
    /// Frame flags, preserved on rewrite so compressed/encrypted/
    /// grouped frames are never silently reinterpreted as plain.
    /// (The v2.4 unsynchronisation bit is cleared once the body
    /// has been de-unsynchronised.)
    flags: [u8; 2],
    body: Vec<u8>,
}

struct Id3Tag {
    /// Major version as read (2, 3, or 4).
    major: u8,
    /// Frames normalized to four-character ids (v2.2 three-char
    /// ids mapped to their v2.3 equivalents, PIC/LNK bodies
    /// converted), in original order, padding dropped.
    frames: Vec<Id3Frame>,
    /// v2.2 frame ids with no v2.3 equivalent. Reads ignore them;
    /// a rewrite refuses by name rather than dropping them.
    unmappable: Vec<[u8; 3]>,
    /// Offset where audio data begins (past any v2.4 footer).
    audio_start: usize,
}

impl Id3Tag {
    /// Version written back: v2.2 upgrades to v2.3 (the first
    /// version with four-character frame ids), v2.3/v2.4 stay.
    fn write_major(&self) -> u8 {
        if self.major == 2 {
            3
        } else {
            self.major
        }
    }
    fn frame_count(&self) -> usize {
        self.frames.len() + self.unmappable.len()
    }
}

/// Remove ID3 unsynchronisation stuffing: every `FF 00` pair
/// written to keep an MPEG frame sync out of the tag becomes
/// `FF` again.
fn deunsynchronise(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        out.push(bytes[i]);
        if bytes[i] == 0xFF && bytes.get(i + 1) == Some(&0) {
            i += 1; // skip the stuffed zero
        }
        i += 1;
    }
    out
}

/// ID3v2.2 three-character frame id -> its ID3v2.3 four-character
/// equivalent, per the v2.2/v2.3 frame tables. `CRM` (encrypted
/// meta frame) and unknown/custom ids have no equivalent and
/// return `None`.
fn id3v22_frame_id(id: &[u8; 3]) -> Option<&'static [u8; 4]> {
    Some(match id {
        b"BUF" => b"RBUF",
        b"CNT" => b"PCNT",
        b"COM" => b"COMM",
        b"CRA" => b"AENC",
        b"ETC" => b"ETCO",
        b"EQU" => b"EQUA",
        b"GEO" => b"GEOB",
        b"IPL" => b"IPLS",
        b"LNK" => b"LINK",
        b"MCI" => b"MCDI",
        b"MLL" => b"MLLT",
        b"PIC" => b"APIC",
        b"POP" => b"POPM",
        b"REV" => b"RVRB",
        b"RVA" => b"RVAD",
        b"SLT" => b"SYLT",
        b"STC" => b"SYTC",
        b"TAL" => b"TALB",
        b"TBP" => b"TBPM",
        b"TCM" => b"TCOM",
        b"TCO" => b"TCON",
        b"TCR" => b"TCOP",
        b"TDA" => b"TDAT",
        b"TDY" => b"TDLY",
        b"TEN" => b"TENC",
        b"TFT" => b"TFLT",
        b"TIM" => b"TIME",
        b"TKE" => b"TKEY",
        b"TLA" => b"TLAN",
        b"TLE" => b"TLEN",
        b"TMT" => b"TMED",
        b"TOA" => b"TOPE",
        b"TOF" => b"TOFN",
        b"TOL" => b"TOLY",
        b"TOR" => b"TORY",
        b"TOT" => b"TOAL",
        b"TP1" => b"TPE1",
        b"TP2" => b"TPE2",
        b"TP3" => b"TPE3",
        b"TP4" => b"TPE4",
        b"TPA" => b"TPOS",
        b"TPB" => b"TPUB",
        b"TRC" => b"TSRC",
        b"TRD" => b"TRDA",
        b"TRK" => b"TRCK",
        b"TSI" => b"TSIZ",
        b"TSS" => b"TSSE",
        b"TT1" => b"TIT1",
        b"TT2" => b"TIT2",
        b"TT3" => b"TIT3",
        b"TXT" => b"TEXT",
        b"TXX" => b"TXXX",
        b"TYE" => b"TYER",
        b"UFI" => b"UFID",
        b"ULT" => b"USLT",
        b"WAF" => b"WOAF",
        b"WAR" => b"WOAR",
        b"WAS" => b"WOAS",
        b"WCM" => b"WCOM",
        b"WCP" => b"WCOP",
        b"WPB" => b"WPUB",
        b"WXX" => b"WXXX",
        _ => return None,
    })
}

/// Convert a v2.2 frame body whose layout changed in v2.3.
/// `PIC` carries a three-letter image format where `APIC`
/// carries a MIME type; `LNK` embeds a three-character frame
/// id where `LINK` embeds four. Every other mapped frame keeps
/// its body byte-exact. `None` means the body is malformed or
/// unconvertible, so the frame is treated as unmappable.
fn convert_id3v22_body(id: &[u8; 3], body: &[u8]) -> Option<Vec<u8>> {
    match id {
        b"PIC" => {
            // encoding(1) + format(3) + picture type(1) +
            // description (terminated) + image data.
            if body.len() < 5 {
                return None;
            }
            let mime: &[u8] = match &body[1..4] {
                b"JPG" => b"image/jpeg",
                b"PNG" => b"image/png",
                b"GIF" => b"image/gif",
                b"BMP" => b"image/bmp",
                b"-->" => b"-->",
                _ => return None,
            };
            let mut out = vec![body[0]];
            out.extend_from_slice(mime);
            out.push(0);
            out.extend_from_slice(&body[4..]);
            Some(out)
        }
        b"LNK" => {
            if body.len() < 3 {
                return None;
            }
            let target: [u8; 3] = body[..3].try_into().ok()?;
            let mut out = id3v22_frame_id(&target)?.to_vec();
            out.extend_from_slice(&body[3..]);
            Some(out)
        }
        _ => Some(body.to_vec()),
    }
}

fn parse_id3(data: &[u8]) -> PropertiesResult<Id3Tag> {
    parse_id3_inner(data, false)
}

/// Lenient variant for the preview pane, which reads only the
/// leading bytes of a file: a tag running past the buffer is
/// clamped instead of refused, and unsupported shapes yield
/// `None`. Returns normalized (id, body) frames.
pub(crate) fn id3_frames_lenient(data: &[u8]) -> Option<Vec<([u8; 4], Vec<u8>)>> {
    let tag = parse_id3_inner(data, true).ok()?;
    Some(tag.frames.into_iter().map(|f| (f.id, f.body)).collect())
}

fn parse_id3_inner(data: &[u8], lenient: bool) -> PropertiesResult<Id3Tag> {
    if !data.starts_with(b"ID3") || data.len() < 10 {
        return Err(PropertiesError::Invalid("not an ID3v2 tag".to_string()));
    }
    let major = data[3];
    if !(2..=4).contains(&major) {
        return Err(PropertiesError::Unsupported(format!(
            "ID3v2.{major} (only v2.2/v2.3/v2.4 are read)"
        )));
    }
    let flags = data[5];
    // Header flag bits per version: 0x80 unsynchronisation in
    // all three; 0x40 is whole-tag compression in v2.2 but the
    // extended header in v2.3/v2.4; 0x20 experimental (v2.3+);
    // 0x10 footer (v2.4 only). Anything else is refused by name
    // rather than dropped silently on rewrite.
    if major == 2 && flags & 0x40 != 0 {
        return Err(PropertiesError::Unsupported(
            "ID3v2.2 whole-tag compression".to_string(),
        ));
    }
    let known_flags = match major {
        2 => 0x80,
        3 => 0xE0,
        _ => 0xF0,
    };
    if flags & !known_flags != 0 {
        return Err(PropertiesError::Unsupported(format!(
            "ID3v2.{major} header flags {flags:#04x}"
        )));
    }
    let unsync = flags & 0x80 != 0;
    let tag_size = read_synchsafe(&data[6..10]);
    let body_end = 10usize.saturating_add(tag_size);
    if body_end > data.len() && !lenient {
        return Err(PropertiesError::Invalid(format!(
            "truncated ID3v2.{major} tag (declares {tag_size} bytes, file has {})",
            data.len() - 10
        )));
    }
    let mut audio_start = body_end.min(data.len());
    if major == 4 && flags & 0x10 != 0 {
        // Ten-byte "3DI" footer after the tag body; audio starts
        // past it, so strip/edit never eat or keep footer bytes
        // as if they were audio.
        let footer = data.get(body_end..body_end.saturating_add(10));
        match footer {
            Some(f) if f.starts_with(b"3DI") => {
                audio_start = body_end + 10;
            }
            _ if lenient => {}
            _ => {
                return Err(PropertiesError::Invalid(
                    "ID3v2.4 footer flag set but no 3DI footer follows the tag".to_string(),
                ));
            }
        }
    }
    let raw_body = &data[10..body_end.min(data.len())];
    // v2.2/v2.3 unsynchronisation covers the whole tag body
    // (frame sizes count the de-unsynchronised bytes); v2.4
    // applies it per frame, handled in the frame loop.
    let body_owned;
    let body: &[u8] = if unsync && major != 4 {
        body_owned = deunsynchronise(raw_body);
        &body_owned
    } else {
        raw_body
    };
    let mut pos = 0usize;
    if flags & 0x40 != 0 && major >= 3 {
        // Extended header before the first frame. v2.3: a plain
        // size counting the bytes after the size field itself
        // (6, or 10 with CRC). v2.4: a synchsafe size counting
        // the whole extended header including the size field.
        let skip = if major == 3 {
            let size = body
                .get(pos..pos + 4)
                .map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize);
            match size {
                Some(size) if size >= 6 => 4 + size,
                _ => {
                    return Err(PropertiesError::Invalid(
                        "malformed ID3v2.3 extended header".to_string(),
                    ));
                }
            }
        } else {
            let size = body.get(pos..pos + 4).map(read_synchsafe);
            match size {
                Some(size) if size >= 6 => size,
                _ => {
                    return Err(PropertiesError::Invalid(
                        "malformed ID3v2.4 extended header".to_string(),
                    ));
                }
            }
        };
        if pos + skip > body.len() {
            return Err(PropertiesError::Invalid(
                "ID3 extended header runs past the tag".to_string(),
            ));
        }
        pos += skip;
    }
    let mut frames = Vec::new();
    let mut unmappable = Vec::new();
    if major == 2 {
        // Six-byte frame headers: three-char id, three-byte size,
        // no frame flags.
        while pos + 6 <= body.len() {
            let id: [u8; 3] = body[pos..pos + 3].try_into().unwrap();
            if id[0] == 0 {
                break; // padding
            }
            if !id
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                break; // corrupt tail: treat rest as padding
            }
            let size = ((body[pos + 3] as usize) << 16)
                | ((body[pos + 4] as usize) << 8)
                | body[pos + 5] as usize;
            let frame_body = match body.get(pos + 6..pos + 6 + size) {
                Some(b) => b,
                None => break,
            };
            match id3v22_frame_id(&id).and_then(|mapped| {
                convert_id3v22_body(&id, frame_body).map(|converted| (*mapped, converted))
            }) {
                Some((mapped, converted)) => frames.push(Id3Frame {
                    id: mapped,
                    flags: [0, 0],
                    body: converted,
                }),
                None => unmappable.push(id),
            }
            pos += 6 + size;
        }
    } else {
        while pos + 10 <= body.len() {
            let id: [u8; 4] = body[pos..pos + 4].try_into().unwrap();
            if id[0] == 0 {
                break; // padding
            }
            if !id
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                break; // corrupt tail: treat rest as padding
            }
            let size = if major == 4 {
                read_synchsafe(&body[pos + 4..pos + 8])
            } else {
                u32::from_be_bytes(body[pos + 4..pos + 8].try_into().unwrap()) as usize
            };
            let frame_body = match body.get(pos + 10..pos + 10 + size) {
                Some(b) => b,
                None => break,
            };
            let mut frame_flags: [u8; 2] = body[pos + 8..pos + 10].try_into().unwrap();
            // v2.4: the header flag means every frame is
            // unsynchronised; a frame may also carry its own
            // unsynchronisation bit (second flag byte, 0x02).
            // Frame sizes count the stored (stuffed) bytes.
            let frame_body = if major == 4 && (unsync || frame_flags[1] & 0x02 != 0) {
                frame_flags[1] &= !0x02;
                deunsynchronise(frame_body)
            } else {
                frame_body.to_vec()
            };
            frames.push(Id3Frame {
                id,
                flags: frame_flags,
                body: frame_body,
            });
            pos += 10 + size;
        }
    }
    Ok(Id3Tag {
        major,
        frames,
        unmappable,
        audio_start,
    })
}

fn id3_field_of(id: &[u8; 4]) -> Option<TagField> {
    match id {
        b"TIT2" => Some(TagField::Title),
        b"TPE1" => Some(TagField::Artist),
        b"TALB" => Some(TagField::Album),
        b"TYER" | b"TDRC" => Some(TagField::Year),
        b"TRCK" => Some(TagField::Track),
        b"TCON" => Some(TagField::Genre),
        b"TCOM" => Some(TagField::Composer),
        b"COMM" => Some(TagField::Comment),
        _ => None,
    }
}

fn decode_comm(body: &[u8]) -> String {
    // encoding(1) + language(3) + descriptor(null-terminated) + text
    if body.len() < 5 {
        return String::new();
    }
    let encoding = body[0];
    let rest = &body[4..];
    let text_start = if encoding == 1 || encoding == 2 {
        let mut i = 0;
        while i + 1 < rest.len() && !(rest[i] == 0 && rest[i + 1] == 0) {
            i += 2;
        }
        (i + 2).min(rest.len())
    } else {
        match rest.iter().position(|&b| b == 0) {
            Some(i) => i + 1,
            None => return String::new(),
        }
    };
    let mut synthetic = vec![encoding];
    synthetic.extend_from_slice(&rest[text_start..]);
    decode_id3_text(&synthetic)
}

fn encode_comm(major: u8, value: &str) -> Vec<u8> {
    let text = encode_id3_text(major, value);
    let mut out = vec![text[0]];
    out.extend_from_slice(b"eng");
    // Empty descriptor, terminated per encoding width.
    if text[0] == 1 {
        out.extend_from_slice(&[0, 0]);
    } else {
        out.push(0);
    }
    out.extend_from_slice(&text[1..]);
    out
}

fn edit_id3(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let (major, mut frames, audio): (u8, Vec<Id3Frame>, &[u8]) = if data.starts_with(b"ID3") {
        let tag = parse_id3(data)?;
        if !tag.unmappable.is_empty() {
            let names: Vec<String> = tag
                .unmappable
                .iter()
                .map(|id| String::from_utf8_lossy(id).into_owned())
                .collect();
            return Err(PropertiesError::Unsupported(format!(
                "ID3v2.2 frame(s) {} have no ID3v2.3 equivalent; \
                     refusing to rewrite and drop them",
                names.join(", ")
            )));
        }
        let audio = data.get(tag.audio_start..).unwrap_or(&[]);
        (tag.write_major(), tag.frames, audio)
    } else {
        (4, Vec::new(), data)
    };
    for edit in edits {
        let frame_id = *edit.field.id3_frame(major);
        // Drop every existing frame for the field (incl. the other
        // year's spelling) so no stale duplicate survives.
        frames.retain(|frame| id3_field_of(&frame.id) != Some(edit.field));
        if let Some(value) = &edit.value {
            let body = if edit.field == TagField::Comment {
                encode_comm(major, value)
            } else {
                encode_id3_text(major, value)
            };
            frames.push(Id3Frame {
                id: frame_id,
                flags: [0, 0],
                body,
            });
        }
    }
    let mut body = Vec::new();
    for frame in &frames {
        body.extend_from_slice(&frame.id);
        if major == 4 {
            body.extend_from_slice(&synchsafe(frame.body.len()));
        } else {
            body.extend_from_slice(&(frame.body.len() as u32).to_be_bytes());
        }
        body.extend_from_slice(&frame.flags);
        body.extend_from_slice(&frame.body);
    }
    body.resize(body.len() + 1024, 0); // padding for future edits
    let mut out = Vec::with_capacity(10 + body.len() + audio.len());
    out.extend_from_slice(b"ID3");
    out.extend_from_slice(&[major, 0, 0]);
    out.extend_from_slice(&synchsafe(body.len()));
    out.extend_from_slice(&body);
    out.extend_from_slice(audio);
    Ok(out)
}

fn read_id3_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    if !data.starts_with(b"ID3") {
        return Ok(TagSet {
            format: TagFormat::Mp3NoTag,
            fields: Vec::new(),
        });
    }
    let tag = parse_id3(data)?;
    let mut fields: Vec<(TagField, String)> = Vec::new();
    for frame in &tag.frames {
        if let Some(field) = id3_field_of(&frame.id) {
            if fields.iter().any(|(f, _)| *f == field) {
                continue;
            }
            let value = if field == TagField::Comment {
                decode_comm(&frame.body)
            } else {
                decode_id3_text(&frame.body)
            };
            if !value.is_empty() {
                fields.push((field, value));
            }
        }
    }
    Ok(TagSet {
        format: TagFormat::Id3v2,
        fields,
    })
}

// --- FLAC ------------------------------------------------------------------

struct FlacBlock {
    block_type: u8,
    body: Vec<u8>,
}

fn parse_flac_blocks(data: &[u8]) -> PropertiesResult<(Vec<FlacBlock>, usize)> {
    if !data.starts_with(b"fLaC") {
        return Err(PropertiesError::Invalid("not a FLAC stream".to_string()));
    }
    let mut blocks = Vec::new();
    let mut pos = 4usize;
    loop {
        let header = *data
            .get(pos)
            .ok_or_else(|| PropertiesError::Invalid("truncated FLAC metadata".to_string()))?;
        let last = header & 0x80 != 0;
        let block_type = header & 0x7F;
        if block_type == 127 {
            return Err(PropertiesError::Invalid(
                "FLAC metadata block type 127 is invalid".to_string(),
            ));
        }
        let len = ((data.get(pos + 1).copied().unwrap_or(0) as usize) << 16)
            | ((data.get(pos + 2).copied().unwrap_or(0) as usize) << 8)
            | (data.get(pos + 3).copied().unwrap_or(0) as usize);
        let body = data
            .get(pos + 4..pos + 4 + len)
            .ok_or_else(|| PropertiesError::Invalid("truncated FLAC metadata block".to_string()))?
            .to_vec();
        blocks.push(FlacBlock { block_type, body });
        pos += 4 + len;
        if last {
            break;
        }
        if blocks.len() > 128 {
            return Err(PropertiesError::Invalid(
                "implausible FLAC metadata block count".to_string(),
            ));
        }
    }
    if blocks.first().map(|b| b.block_type) != Some(0) {
        return Err(PropertiesError::Invalid(
            "FLAC stream does not start with STREAMINFO".to_string(),
        ));
    }
    Ok((blocks, pos))
}

fn parse_vorbis_entries(body: &[u8]) -> PropertiesResult<(String, Vec<(String, String)>)> {
    let le32 = |off: usize| -> PropertiesResult<usize> {
        let s = body
            .get(off..off + 4)
            .ok_or_else(|| PropertiesError::Invalid("truncated Vorbis comment".to_string()))?;
        Ok(u32::from_le_bytes(s.try_into().unwrap()) as usize)
    };
    let vendor_len = le32(0)?;
    let vendor = body
        .get(4..4 + vendor_len)
        .ok_or_else(|| PropertiesError::Invalid("truncated Vorbis vendor".to_string()))?;
    let vendor = String::from_utf8_lossy(vendor).into_owned();
    let mut pos = 4 + vendor_len;
    let count = le32(pos)?;
    pos += 4;
    if count > 100_000 {
        return Err(PropertiesError::Invalid(
            "implausible Vorbis comment count".to_string(),
        ));
    }
    let mut entries = Vec::new();
    for _ in 0..count {
        let len = le32(pos)?;
        pos += 4;
        let raw = body
            .get(pos..pos + len)
            .ok_or_else(|| PropertiesError::Invalid("truncated Vorbis entry".to_string()))?;
        pos += len;
        let text = String::from_utf8_lossy(raw);
        if let Some((key, value)) = text.split_once('=') {
            entries.push((key.to_string(), value.to_string()));
        }
    }
    Ok((vendor, entries))
}

fn build_vorbis_body(vendor: &str, entries: &[(String, String)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    out.extend_from_slice(vendor.as_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for (key, value) in entries {
        let entry = format!("{key}={value}");
        out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        out.extend_from_slice(entry.as_bytes());
    }
    out
}

fn edit_flac(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let (mut blocks, audio_start) = parse_flac_blocks(data)?;
    let original_meta_len = audio_start;
    let comment_idx = blocks.iter().position(|b| b.block_type == 4);
    let (vendor, mut entries) = match comment_idx {
        Some(i) => parse_vorbis_entries(&blocks[i].body)?,
        None => ("CrabbyFiles".to_string(), Vec::new()),
    };
    for edit in edits {
        let key = edit.field.vorbis_key();
        entries.retain(|(k, _)| TagField::from_vorbis_key(k) != Some(edit.field));
        if let Some(value) = &edit.value {
            entries.push((key.to_string(), value.clone()));
        }
    }
    let comment = FlacBlock {
        block_type: 4,
        body: build_vorbis_body(&vendor, &entries),
    };
    // Drop old comment + padding; padding is rebuilt below to keep
    // the total metadata size (and thus audio offset) stable when
    // the new comment fits in the old footprint.
    blocks.retain(|b| b.block_type != 4 && b.block_type != 1);
    blocks.insert(1.min(blocks.len()), comment);
    let new_meta_len: usize = 4 + blocks.iter().map(|b| 4 + b.body.len()).sum::<usize>();
    if new_meta_len + 4 <= original_meta_len {
        let pad = original_meta_len - new_meta_len - 4;
        blocks.push(FlacBlock {
            block_type: 1,
            body: vec![0u8; pad],
        });
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(b"fLaC");
    let last = blocks.len() - 1;
    for (i, block) in blocks.iter().enumerate() {
        out.push(block.block_type | if i == last { 0x80 } else { 0 });
        let len = block.body.len();
        out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        out.extend_from_slice(&block.body);
    }
    out.extend_from_slice(&data[audio_start..]);
    Ok(out)
}

fn read_flac_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let (blocks, _) = parse_flac_blocks(data)?;
    let mut fields: Vec<(TagField, String)> = Vec::new();
    if let Some(block) = blocks.iter().find(|b| b.block_type == 4) {
        let (_, entries) = parse_vorbis_entries(&block.body)?;
        for (key, value) in entries {
            if let Some(field) = TagField::from_vorbis_key(&key) {
                // First non-empty wins. Note
                // `parse_vorbis_entries` has already decoded
                // every (key, value) String, so this dedup
                // only skips the trim scan and retention of
                // repeats -- bounded by the comment block
                // either way, no amplification either way.
                if !fields.iter().any(|(f, _)| *f == field) && !value.trim().is_empty() {
                    fields.push((field, value));
                }
            }
        }
    }
    Ok(TagSet {
        format: TagFormat::Flac,
        fields,
    })
}

// --- Ogg Vorbis / Opus -----------------------------------------------------
//
// Ogg is a paged packet container: the comment header is the second
// packet (Vorbis `\x03vorbis` + Vorbis comment + framing bit, Opus
// `OpusTags` + Vorbis comment). Editing therefore repaginates the
// single logical stream from its packets. Packet bytes, order, the
// stream serial, BOS/EOS and every page granule position that the
// original pagination made observable are preserved: a packet that
// was the last to complete on its original page carries that page's
// granule, and repagination flushes a page when such a packet
// completes, so audio pages keep their exact granule positions.
// Unknown comment entries (including Opus METADATA_BLOCK_PICTURE)
// and the vendor string are preserved byte-exact. Multiplexed or
// chained streams, sequence gaps, bad page CRCs and truncated
// packets refuse rewrites by name; reads and preview are lenient
// and surface the first stream's tags.

const OGG_CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut r = (i as u32) << 24;
        let mut bit = 0;
        while bit < 8 {
            r = if r & 0x8000_0000 != 0 {
                (r << 1) ^ 0x04C1_1DB7
            } else {
                r << 1
            };
            bit += 1;
        }
        table[i] = r;
        i += 1;
    }
    table
};

fn ogg_crc(data: &[u8]) -> u32 {
    let mut crc = 0u32;
    for &b in data {
        crc = (crc << 8) ^ OGG_CRC_TABLE[(((crc >> 24) as u8) ^ b) as usize];
    }
    crc
}

struct OggPacket {
    data: Vec<u8>,
    /// Granule of the page this packet last completed on, when the
    /// original pagination made it observable.
    granule: Option<i64>,
}

struct OggStream {
    serial: u32,
    codec: TagFormat,
    packets: Vec<OggPacket>,
    eos: bool,
}

fn ogg_codec(first_packet: &[u8]) -> Option<TagFormat> {
    if first_packet.starts_with(b"\x01vorbis") {
        Some(TagFormat::OggVorbis)
    } else if first_packet.starts_with(b"OpusHead") {
        Some(TagFormat::OggOpus)
    } else {
        None
    }
}

fn ogg_invalid(msg: &str) -> PropertiesError {
    PropertiesError::Invalid(msg.to_string())
}

/// Walk Ogg pages into packets. `strict` (rewrites) refuses bad
/// CRCs, sequence gaps, multiplexed/chained streams, inconsistent
/// continuation flags and truncated tails; lenient (read/preview)
/// stops at the first such boundary and returns the complete
/// packets of the first stream seen so far.
fn parse_ogg(data: &[u8], strict: bool) -> PropertiesResult<OggStream> {
    let mut pos = 0usize;
    let mut serial: Option<u32> = None;
    let mut expected_seq: u32 = 0;
    let mut packets: Vec<OggPacket> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    let mut in_packet = false;
    let mut eos = false;
    let mut first_page = true;
    while pos < data.len() {
        if eos {
            if strict {
                return Err(ogg_invalid(
                    "chained Ogg stream (data after end-of-stream page); refusing to rewrite",
                ));
            }
            break;
        }
        let header = match data.get(pos..pos + 27) {
            Some(h) if h.starts_with(b"OggS") => h,
            _ => {
                if strict || first_page {
                    return Err(ogg_invalid(
                        "truncated or non-Ogg page where an Ogg page was expected",
                    ));
                }
                break;
            }
        };
        let version = header[4];
        let flags = header[5];
        let granule = i64::from_le_bytes(header[6..14].try_into().unwrap());
        let page_serial = u32::from_le_bytes(header[14..18].try_into().unwrap());
        let seq = u32::from_le_bytes(header[18..22].try_into().unwrap());
        let stored_crc = u32::from_le_bytes(header[22..26].try_into().unwrap());
        let nseg = header[26] as usize;
        let seg_table = match data.get(pos + 27..pos + 27 + nseg) {
            Some(s) => s,
            None => {
                if strict || first_page {
                    return Err(ogg_invalid("truncated Ogg segment table"));
                }
                break;
            }
        };
        let payload_len: usize = seg_table.iter().map(|&s| s as usize).sum();
        let page_end = pos + 27 + nseg + payload_len;
        let page = match data.get(pos..page_end) {
            Some(p) => p,
            None => {
                if strict || first_page {
                    return Err(ogg_invalid("truncated Ogg page payload"));
                }
                break;
            }
        };
        if version != 0 {
            if strict || first_page {
                return Err(ogg_invalid("unsupported Ogg page version"));
            }
            break;
        }
        match serial {
            None => {
                if flags & 0x02 == 0 {
                    return Err(ogg_invalid(
                        "first Ogg page is not a beginning-of-stream page",
                    ));
                }
                if strict && seq != 0 {
                    return Err(ogg_invalid(
                        "Ogg stream does not start at page sequence 0; refusing to rewrite",
                    ));
                }
                serial = Some(page_serial);
                expected_seq = seq;
            }
            Some(s) if s != page_serial => {
                if strict {
                    return Err(ogg_invalid(
                        "multiplexed Ogg stream (multiple logical streams); refusing to rewrite",
                    ));
                }
                break;
            }
            _ => {}
        }
        if strict {
            if flags & 0x02 != 0 && !first_page {
                return Err(ogg_invalid(
                    "chained Ogg stream (second beginning-of-stream page); refusing to rewrite",
                ));
            }
            if seq != expected_seq {
                return Err(ogg_invalid(
                    "Ogg page sequence gap (missing pages); refusing to rewrite",
                ));
            }
            if (flags & 0x01 != 0) != in_packet {
                return Err(ogg_invalid(
                    "Ogg continuation flag disagrees with packet boundaries; refusing to rewrite",
                ));
            }
            let mut crc_input = page.to_vec();
            crc_input[22..26].copy_from_slice(&[0, 0, 0, 0]);
            if ogg_crc(&crc_input) != stored_crc {
                return Err(ogg_invalid(
                    "Ogg page CRC mismatch; refusing to rewrite a corrupt stream",
                ));
            }
        }
        expected_seq = seq.wrapping_add(1);
        // Empty-packet amplification: one page of zero-length
        // segments mints 255 packet structs. Lenient tag reads
        // only need the identification + comment packets, so
        // stop there; strict rewrites cap total packets in
        // proportion to input pages (each packet struct must be
        // backed by at least a segment-table byte plus page
        // overhead already present).
        let packet_cap = if strict {
            (data.len() / 8).max(65_536)
        } else {
            2
        };
        if packets.len() > packet_cap {
            if strict {
                return Err(ogg_invalid(
                    "Ogg packet count exceeds input-proportional cap",
                ));
            }
            break;
        }
        let mut offset = pos + 27 + nseg;
        let mut last_completed: Option<usize> = None;
        for &seg in seg_table {
            current.extend_from_slice(&data[offset..offset + seg as usize]);
            offset += seg as usize;
            if seg < 255 {
                packets.push(OggPacket {
                    data: std::mem::take(&mut current),
                    granule: None,
                });
                last_completed = Some(packets.len() - 1);
                in_packet = false;
            } else {
                in_packet = true;
            }
        }
        if let (Some(idx), true) = (last_completed, granule != -1) {
            packets[idx].granule = Some(granule);
        }
        if flags & 0x04 != 0 {
            eos = true;
        }
        first_page = false;
        pos = page_end;
        if !strict && packets.len() >= 2 {
            break;
        }
    }
    if strict && in_packet {
        return Err(ogg_invalid(
            "Ogg stream ends mid-packet; refusing to rewrite",
        ));
    }
    let first = packets
        .first()
        .ok_or_else(|| ogg_invalid("Ogg stream carries no complete packet"))?;
    let codec = ogg_codec(&first.data).ok_or_else(|| {
        PropertiesError::Unsupported(
            "Ogg codec is not Vorbis or Opus (Theora/FLAC-in-Ogg/Speex tags are not editable)"
                .to_string(),
        )
    })?;
    Ok(OggStream {
        serial: serial.unwrap_or(0),
        codec,
        packets,
        eos,
    })
}

/// Repaginate a parsed stream. See the section comment for the
/// granule-preservation rule.
fn write_ogg(stream: &OggStream) -> Vec<u8> {
    struct Page {
        segments: Vec<u8>,
        payload: Vec<u8>,
        granule: i64,
        continued: bool,
    }
    let mut pages: Vec<Page> = Vec::new();
    let mut cur = Page {
        segments: Vec::new(),
        payload: Vec::new(),
        granule: -1,
        continued: false,
    };
    for packet in &stream.packets {
        let mut offset = 0usize;
        loop {
            let remaining = packet.data.len() - offset;
            let seg = remaining.min(255);
            if cur.segments.len() == 255 {
                pages.push(std::mem::replace(
                    &mut cur,
                    Page {
                        segments: Vec::new(),
                        payload: Vec::new(),
                        granule: -1,
                        continued: true,
                    },
                ));
            }
            cur.segments.push(seg as u8);
            cur.payload
                .extend_from_slice(&packet.data[offset..offset + seg]);
            offset += seg;
            if seg < 255 {
                break;
            }
            if offset == packet.data.len() {
                // Packet length is a multiple of 255: a zero-length
                // segment terminates it.
                if cur.segments.len() == 255 {
                    pages.push(std::mem::replace(
                        &mut cur,
                        Page {
                            segments: Vec::new(),
                            payload: Vec::new(),
                            granule: -1,
                            continued: true,
                        },
                    ));
                }
                cur.segments.push(0);
                break;
            }
        }
        if let Some(granule) = packet.granule {
            cur.granule = granule;
            pages.push(std::mem::replace(
                &mut cur,
                Page {
                    segments: Vec::new(),
                    payload: Vec::new(),
                    granule: -1,
                    continued: false,
                },
            ));
        }
    }
    if !cur.segments.is_empty() {
        pages.push(cur);
    }
    let mut out = Vec::new();
    let last = pages.len().saturating_sub(1);
    for (i, page) in pages.iter().enumerate() {
        let mut flags = 0u8;
        if page.continued {
            flags |= 0x01;
        }
        if i == 0 {
            flags |= 0x02;
        }
        if stream.eos && i == last {
            flags |= 0x04;
        }
        let start = out.len();
        out.extend_from_slice(b"OggS");
        out.push(0);
        out.push(flags);
        out.extend_from_slice(&page.granule.to_le_bytes());
        out.extend_from_slice(&stream.serial.to_le_bytes());
        out.extend_from_slice(&(i as u32).to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]); // CRC placeholder
        out.push(page.segments.len() as u8);
        out.extend_from_slice(&page.segments);
        out.extend_from_slice(&page.payload);
        let crc = ogg_crc(&out[start..]);
        out[start + 22..start + 26].copy_from_slice(&crc.to_le_bytes());
    }
    out
}

/// Split the comment packet into (vendor, raw entries, trailing
/// padding). Entries stay raw so unknown keys survive byte-exact.
fn ogg_comment_parts(
    codec: TagFormat,
    packet: &[u8],
) -> PropertiesResult<(Vec<u8>, Vec<Vec<u8>>, Vec<u8>)> {
    let body: &[u8] = match codec {
        TagFormat::OggVorbis => {
            if !packet.starts_with(b"\x03vorbis") {
                return Err(ogg_invalid(
                    "second Vorbis packet is not the comment header",
                ));
            }
            match packet.last() {
                Some(&1) => &packet[7..packet.len() - 1],
                _ => return Err(ogg_invalid("Vorbis comment header lacks its framing bit")),
            }
        }
        TagFormat::OggOpus => {
            if !packet.starts_with(b"OpusTags") {
                return Err(ogg_invalid("second Opus packet is not OpusTags"));
            }
            &packet[8..]
        }
        _ => return Err(ogg_invalid("not an Ogg comment packet")),
    };
    let le32 = |off: usize| -> PropertiesResult<usize> {
        let s = body
            .get(off..off + 4)
            .ok_or_else(|| ogg_invalid("truncated Ogg comment header"))?;
        Ok(u32::from_le_bytes(s.try_into().unwrap()) as usize)
    };
    let vendor_len = le32(0)?;
    let vendor = body
        .get(4..4 + vendor_len)
        .ok_or_else(|| ogg_invalid("truncated Ogg comment vendor"))?
        .to_vec();
    let mut pos = 4 + vendor_len;
    let count = le32(pos)?;
    pos += 4;
    if count > 100_000 {
        return Err(ogg_invalid("implausible Ogg comment count"));
    }
    let mut entries = Vec::new();
    for _ in 0..count {
        let len = le32(pos)?;
        pos += 4;
        let raw = body
            .get(pos..pos + len)
            .ok_or_else(|| ogg_invalid("truncated Ogg comment entry"))?;
        entries.push(raw.to_vec());
        pos += len;
    }
    // OpusTags may carry trailing padding for in-place edits; keep
    // it. Vorbis has no such allowance, but preserving trailing
    // bytes is safer than refusing a readable stream.
    let trailing = body[pos..].to_vec();
    Ok((vendor, entries, trailing))
}

fn build_ogg_comment(
    codec: TagFormat,
    vendor: &[u8],
    entries: &[Vec<u8>],
    trailing: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    match codec {
        TagFormat::OggVorbis => out.extend_from_slice(b"\x03vorbis"),
        _ => out.extend_from_slice(b"OpusTags"),
    }
    out.extend_from_slice(&(vendor.len() as u32).to_le_bytes());
    out.extend_from_slice(vendor);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        out.extend_from_slice(&(entry.len() as u32).to_le_bytes());
        out.extend_from_slice(entry);
    }
    out.extend_from_slice(trailing);
    if codec == TagFormat::OggVorbis {
        out.push(1); // framing bit
    }
    out
}

fn ogg_entry_field(raw: &[u8]) -> Option<TagField> {
    let eq = raw.iter().position(|&b| b == b'=')?;
    let key = std::str::from_utf8(&raw[..eq]).ok()?;
    TagField::from_vorbis_key(key)
}

fn ogg_fields_from_entries(entries: &[Vec<u8>]) -> Vec<(TagField, String)> {
    let mut fields: Vec<(TagField, String)> = Vec::new();
    for raw in entries {
        if let Some(field) = ogg_entry_field(raw) {
            // Dedup before lossy decoding: repeated keys with
            // huge values must not each allocate a lossy
            // String only to be discarded (first non-empty
            // wins). The raw entries themselves were already
            // materialised by `ogg_comment_parts`.
            if fields.iter().any(|(f, _)| *f == field) {
                continue;
            }
            let eq = raw.iter().position(|&b| b == b'=').unwrap();
            let value = String::from_utf8_lossy(&raw[eq + 1..]);
            if !value.trim().is_empty() {
                fields.push((field, value.into_owned()));
            }
        }
    }
    fields
}

fn read_ogg_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let stream = parse_ogg(data, false)?;
    let packet = stream
        .packets
        .get(1)
        .ok_or_else(|| ogg_invalid("Ogg stream has no comment header packet"))?;
    let (_, entries, _) = ogg_comment_parts(stream.codec, &packet.data)?;
    Ok(TagSet {
        format: stream.codec,
        fields: ogg_fields_from_entries(&entries),
    })
}

/// Lenient comment fields for the preview pane: complete packets
/// from a bounded head scan only, never an error.
pub(crate) fn ogg_comment_fields(data: &[u8]) -> Vec<(TagField, String)> {
    let head = &data[..data.len().min(2 * 1024 * 1024)];
    let Ok(stream) = parse_ogg(head, false) else {
        return Vec::new();
    };
    let Some(packet) = stream.packets.get(1) else {
        return Vec::new();
    };
    match ogg_comment_parts(stream.codec, &packet.data) {
        Ok((_, entries, _)) => ogg_fields_from_entries(&entries),
        Err(_) => Vec::new(),
    }
}

fn edit_ogg(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let mut stream = parse_ogg(data, true)?;
    if stream.packets.len() < 2 {
        return Err(ogg_invalid("Ogg stream has no comment header packet"));
    }
    let (vendor, mut entries, trailing) = ogg_comment_parts(stream.codec, &stream.packets[1].data)?;
    for edit in edits {
        entries.retain(|raw| ogg_entry_field(raw) != Some(edit.field));
        if let Some(value) = &edit.value {
            entries.push(format!("{}={value}", edit.field.vorbis_key()).into_bytes());
        }
    }
    stream.packets[1].data = build_ogg_comment(stream.codec, &vendor, &entries, &trailing);
    Ok(write_ogg(&stream))
}

fn strip_ogg(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    if !options.all_tags && !options.comments {
        // EXIF does not live in an Ogg comment; honest no-op.
        return Ok(data.to_vec());
    }
    let mut stream = parse_ogg(data, true)?;
    if stream.packets.len() < 2 {
        return Err(ogg_invalid("Ogg stream has no comment header packet"));
    }
    let (vendor, entries, trailing) = ogg_comment_parts(stream.codec, &stream.packets[1].data)?;
    let kept: Vec<Vec<u8>> = if options.all_tags {
        if !entries.is_empty() {
            removed.push(format!(
                "{} comment entries ({})",
                stream.codec.label(),
                entries.len()
            ));
        }
        Vec::new()
    } else {
        let kept: Vec<Vec<u8>> = entries
            .iter()
            .filter(|raw| ogg_entry_field(raw) != Some(TagField::Comment))
            .cloned()
            .collect();
        if kept.len() != entries.len() {
            removed.push(format!("{} COMMENT", stream.codec.label()));
        }
        kept
    };
    if kept.len() == entries.len() && !options.all_tags {
        return Ok(data.to_vec());
    }
    stream.packets[1].data = build_ogg_comment(stream.codec, &vendor, &kept, &trailing);
    Ok(write_ogg(&stream))
}

// --- WAV (RIFF INFO + embedded ID3) ----------------------------------------
//
// WAV files had no editable metadata: `read_tags`/`edit_tags`/
// `strip_metadata` refused RIFF/WAVE outright while every other
// audio format in the Details tab (ID3, FLAC, Ogg) was writable.
// The native tag container is a `LIST` chunk of type `INFO`
// holding NUL-terminated string subchunks; many taggers also
// embed a whole ID3v2 tag in an `id3 ` chunk, so reads fall back
// to it for fields INFO lacks and edits keep it in sync (a stale
// ID3 chunk would otherwise resurrect the old values in other
// players). No ID3 chunk is created when none exists: INFO is
// the native container. Every other chunk (`fmt `, `data`,
// `fact`, `cue `, `LIST adtl`, unknown chunks) is preserved
// byte-exact (pad bytes normalize to zero). When the declared
// RIFF size is sane, the chunk walk is bounded by it and every
// byte past the RIFF end — an ID3v1 `TAG` trailer, appended
// junk, even a chunk-shaped trailer — is carried verbatim
// outside the recomputed RIFF size, never walked, surfaced as
// tags, or swallowed; placeholder/overshoot RIFF sizes
// (streaming writers) fall back to the whole-file walk.
// Multiple `id3 ` chunks are all read (fill-missing), all kept
// in sync on edit, and all checked on comments strip, so no
// copy can resurrect a stale value. INFO entry count is capped
// like the other formats' chunk counts. RF64/BW64 (64-bit
// `ds64` sizes) and truncated chunks refuse rewrites by name;
// reads stay lenient and surface the chunks that are whole.

struct RiffChunk {
    id: [u8; 4],
    body: Vec<u8>,
}

struct WavFile {
    /// RIFX stores chunk sizes big-endian; RIFF little-endian.
    big_endian: bool,
    /// RIFF size field is 0xFFFFFFFF (RF64/BW64 streaming form).
    rf64: bool,
    chunks: Vec<RiffChunk>,
    /// Bytes after the last whole chunk: any sub-chunk leftover
    /// inside the RIFF container, then everything past the
    /// declared RIFF end, verbatim.
    trailing: Vec<u8>,
    /// How many of `trailing`'s bytes sat past the declared
    /// RIFF end; the recomputed RIFF size excludes exactly
    /// those, so a trailer stays outside the container and a
    /// second rewrite sees the same shape as the first.
    outside_riff_len: usize,
}

/// Cap on `LIST INFO` entries materialized, matching the
/// 100_000 chunk caps elsewhere: empty 8-byte entries must not
/// amplify a hostile file into unbounded allocations.
const MAX_WAV_INFO_ENTRIES: usize = 100_000;

/// Bounded, printable label for a chunk/entry id in error
/// strings: printable ASCII passes, anything else (a hostile
/// id can carry ESC/control bytes) renders as hex.
fn riff_id_label(id: &[u8; 4]) -> String {
    if id.iter().all(|b| (0x20..0x7F).contains(b)) {
        std::str::from_utf8(id).unwrap_or("").to_string()
    } else {
        format!("0x{:02X}{:02X}{:02X}{:02X}", id[0], id[1], id[2], id[3])
    }
}

fn wav_invalid(msg: impl Into<String>) -> PropertiesError {
    PropertiesError::Invalid(msg.into())
}

fn riff_size(bytes: &[u8], big_endian: bool) -> usize {
    let raw: [u8; 4] = bytes.try_into().unwrap();
    if big_endian {
        u32::from_be_bytes(raw) as usize
    } else {
        u32::from_le_bytes(raw) as usize
    }
}

/// Walk the top-level chunks. When the declared RIFF size is
/// sane (covers `WAVE`, ends inside the file, not the RF64
/// sentinel) the walk is bounded by the RIFF end and bytes
/// past it are trailing verbatim; placeholder (0..4) and
/// overshoot sizes keep the whole-file walk streaming writers
/// need. Strict mode (rewrites) refuses a chunk whose declared
/// body runs past its bound; lenient mode (reads/preview)
/// stops at that chunk and keeps what was whole. All offset
/// arithmetic is checked, so a near-`u32::MAX` declared length
/// cannot overflow on 32-bit targets either.
fn parse_wav(data: &[u8], strict: bool) -> PropertiesResult<WavFile> {
    if data.len() < 12
        || !(data.starts_with(b"RIFF") || data.starts_with(b"RIFX"))
        || &data[8..12] != b"WAVE"
    {
        return Err(wav_invalid("not a WAV (RIFF/RIFX WAVE) file"));
    }
    let big_endian = data.starts_with(b"RIFX");
    let declared = riff_size(&data[4..8], big_endian);
    let rf64 = declared == u32::MAX as usize;
    let riff_end = 8usize
        .checked_add(declared)
        .filter(|end| !rf64 && declared >= 4 && *end <= data.len());
    let limit = riff_end.unwrap_or(data.len());
    let mut chunks = Vec::new();
    let mut pos = 12usize;
    while pos + 8 <= limit {
        let id: [u8; 4] = data[pos..pos + 4].try_into().unwrap();
        let len = riff_size(&data[pos + 4..pos + 8], big_endian);
        let body_range = pos
            .checked_add(8)
            .and_then(|start| start.checked_add(len).map(|end| (start, end)))
            .filter(|(_, end)| *end <= limit);
        let Some((body_start, body_end)) = body_range else {
            if strict {
                return Err(wav_invalid(format!(
                    "WAV chunk {} declares {len} bytes past the end of the file; \
                     refusing to rewrite a truncated/streaming WAV",
                    riff_id_label(&id)
                )));
            }
            break;
        };
        chunks.push(RiffChunk {
            id,
            body: data[body_start..body_end].to_vec(),
        });
        if chunks.len() > 100_000 {
            return Err(wav_invalid("implausible WAV chunk count"));
        }
        // Chunks are word-aligned: an odd body carries one pad
        // byte, which a file ending exactly at the body may omit.
        pos = body_end + (len % 2);
        if pos > limit {
            pos = limit;
        }
    }
    Ok(WavFile {
        big_endian,
        rf64,
        chunks,
        trailing: data[pos..].to_vec(),
        outside_riff_len: riff_end.map(|end| data.len() - end).unwrap_or(0),
    })
}

fn write_wav(wav: &WavFile) -> PropertiesResult<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(if wav.big_endian { b"RIFX" } else { b"RIFF" });
    out.extend_from_slice(&[0; 4]); // RIFF size, filled below
    out.extend_from_slice(b"WAVE");
    for chunk in &wav.chunks {
        out.extend_from_slice(&chunk.id);
        let len = chunk.body.len();
        if wav.big_endian {
            out.extend_from_slice(&(len as u32).to_be_bytes());
        } else {
            out.extend_from_slice(&(len as u32).to_le_bytes());
        }
        out.extend_from_slice(&chunk.body);
        if len % 2 == 1 {
            out.push(0);
        }
    }
    out.extend_from_slice(&wav.trailing);
    // The RIFF size covers the chunks plus any in-container
    // leftover, never the verbatim trailer past the old RIFF
    // end (see `outside_riff_len`).
    let riff_len = out.len() - 8 - wav.outside_riff_len;
    if riff_len > u32::MAX as usize {
        return Err(wav_invalid("WAV file too large for RIFF size field"));
    }
    let size = if wav.big_endian {
        (riff_len as u32).to_be_bytes()
    } else {
        (riff_len as u32).to_le_bytes()
    };
    out[4..8].copy_from_slice(&size);
    Ok(out)
}

fn wav_is_info(chunk: &RiffChunk) -> bool {
    &chunk.id == b"LIST" && chunk.body.starts_with(b"INFO")
}

fn wav_is_id3(chunk: &RiffChunk) -> bool {
    &chunk.id == b"id3 " || &chunk.id == b"ID3 "
}

/// Every `LIST INFO` subchunk in the file, in order, capped
/// at [`MAX_WAV_INFO_ENTRIES`]. Strict mode refuses truncated
/// subchunks and entry floods by name; lenient mode stops at
/// them (reads/preview keep the entries already whole).
fn wav_all_info_entries(wav: &WavFile, strict: bool) -> PropertiesResult<Vec<([u8; 4], Vec<u8>)>> {
    riff_info_entries(&wav.chunks, wav.big_endian, strict, "WAV")
}

/// Shared `LIST INFO` entry walk for WAV and AVI (same entry
/// shape, different container endianness and error label).
fn riff_info_entries(
    chunks: &[RiffChunk],
    big_endian: bool,
    strict: bool,
    label: &str,
) -> PropertiesResult<Vec<([u8; 4], Vec<u8>)>> {
    let mut entries = Vec::new();
    for chunk in chunks.iter().filter(|c| wav_is_info(c)) {
        let body = &chunk.body[4..];
        let mut pos = 0usize;
        while pos + 8 <= body.len() {
            if entries.len() >= MAX_WAV_INFO_ENTRIES {
                if strict {
                    return Err(wav_invalid(format!(
                        "{label} LIST INFO holds more than {MAX_WAV_INFO_ENTRIES} entries; \
                         refusing to rewrite"
                    )));
                }
                return Ok(entries);
            }
            let code: [u8; 4] = body[pos..pos + 4].try_into().unwrap();
            let len = riff_size(&body[pos + 4..pos + 8], big_endian);
            let value_range = pos
                .checked_add(8)
                .and_then(|start| start.checked_add(len).map(|end| (start, end)))
                .filter(|(_, end)| *end <= body.len());
            let Some((value_start, value_end)) = value_range else {
                if strict {
                    return Err(wav_invalid(format!(
                        "{label} INFO entry {} declares {len} bytes past its LIST chunk; \
                         refusing to rewrite",
                        riff_id_label(&code)
                    )));
                }
                break;
            };
            entries.push((code, body[value_start..value_end].to_vec()));
            pos = value_end + (len % 2);
            if pos > body.len() {
                pos = body.len();
            }
        }
        if strict && pos < body.len() {
            return Err(wav_invalid(format!(
                "{label} LIST INFO chunk has trailing bytes that are not a whole entry; \
                 refusing to rewrite"
            )));
        }
    }
    Ok(entries)
}

/// INFO strings are NUL-terminated and traditionally ANSI
/// (Windows-1252); modern writers store UTF-8. Valid UTF-8 wins,
/// anything else decodes as Windows-1252 so legacy titles with
/// accented bytes read correctly instead of as replacement chars.
fn decode_riff_info_text(body: &[u8]) -> String {
    let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
    let bytes = &body[..end];
    let text = match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| cp1252_char(b)).collect(),
    };
    text.trim_start_matches('\u{feff}').trim().to_string()
}

fn cp1252_char(b: u8) -> char {
    // Windows-1252 0x80..=0x9F (WHATWG mapping for the undefined
    // slots); every other byte is its Latin-1 code point.
    const HIGH: [char; 32] = [
        '\u{20ac}', '\u{0081}', '\u{201a}', '\u{0192}', '\u{201e}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02c6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008d}',
        '\u{017d}', '\u{008f}', '\u{0090}', '\u{2018}', '\u{2019}', '\u{201c}', '\u{201d}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02dc}', '\u{2122}', '\u{0161}', '\u{203a}',
        '\u{0153}', '\u{009d}', '\u{017e}', '\u{0178}',
    ];
    match b {
        0x80..=0x9f => HIGH[(b - 0x80) as usize],
        _ => b as char,
    }
}

fn wav_fields(wav: &WavFile) -> Vec<(TagField, String)> {
    let mut fields: Vec<(TagField, String)> = Vec::new();
    if let Ok(entries) = wav_all_info_entries(wav, false) {
        for (code, body) in &entries {
            if let Some(field) = TagField::from_riff_info_code(code) {
                if fields.iter().any(|(f, _)| *f == field) {
                    continue;
                }
                let value = decode_riff_info_text(body);
                if !value.is_empty() {
                    fields.push((field, value));
                }
            }
        }
    }
    // Embedded ID3 fills only the fields INFO lacks; every
    // `id3 ` chunk is consulted in order, so a field present
    // only in a second copy still reads.
    for chunk in wav.chunks.iter().filter(|c| wav_is_id3(c)) {
        if chunk.body.starts_with(b"ID3") {
            if let Ok(tags) = read_id3_tags(&chunk.body) {
                for (field, value) in tags.fields {
                    if !fields.iter().any(|(f, _)| *f == field) {
                        fields.push((field, value));
                    }
                }
            }
        }
    }
    fields
}

fn read_wav_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let wav = parse_wav(data, false)?;
    Ok(TagSet {
        format: TagFormat::Wav,
        fields: wav_fields(&wav),
    })
}

/// Lenient tag fields for the preview pane: whole chunks from a
/// bounded head scan only, never an error.
pub(crate) fn wav_info_fields(data: &[u8]) -> Vec<(TagField, String)> {
    let head = &data[..data.len().min(4 * 1024 * 1024)];
    match parse_wav(head, false) {
        Ok(wav) => wav_fields(&wav),
        Err(_) => Vec::new(),
    }
}

fn build_info_chunk(entries: &[([u8; 4], Vec<u8>)], big_endian: bool) -> RiffChunk {
    let mut body = b"INFO".to_vec();
    for (code, value) in entries {
        body.extend_from_slice(code);
        if big_endian {
            body.extend_from_slice(&(value.len() as u32).to_be_bytes());
        } else {
            body.extend_from_slice(&(value.len() as u32).to_le_bytes());
        }
        body.extend_from_slice(value);
        if value.len() % 2 == 1 {
            body.push(0);
        }
    }
    RiffChunk { id: *b"LIST", body }
}

/// Replace every `LIST INFO` chunk with one consolidated list
/// holding `entries` (or none when empty), at the position of
/// the first existing list, else before the audio data.
fn wav_set_info(wav: &mut WavFile, entries: &[([u8; 4], Vec<u8>)]) {
    let first_info = wav.chunks.iter().position(wav_is_info);
    wav.chunks.retain(|c| !wav_is_info(c));
    if entries.is_empty() {
        return;
    }
    let chunk = build_info_chunk(entries, wav.big_endian);
    let at = match first_info {
        Some(i) => i.min(wav.chunks.len()),
        None => wav
            .chunks
            .iter()
            .position(|c| &c.id == b"data" || &c.id == b"wavl")
            .unwrap_or(wav.chunks.len()),
    };
    wav.chunks.insert(at, chunk);
}

/// Apply the same edits to every embedded `id3 ` chunk so
/// none can resurrect stale values; unknown frames in each
/// copy are preserved by the ID3 editor, and a chunk left
/// with no frames is dropped. A chunk that does not start
/// with an ID3v2 header refuses the rewrite before anything
/// is mutated.
fn wav_sync_id3(wav: &mut WavFile, edits: &[TagEdit]) -> PropertiesResult<()> {
    sync_embedded_id3(&mut wav.chunks, edits, wav_is_id3, "WAV")
}

/// Shared embedded-ID3 sync for WAV (`id3 `) and AIFF (`ID3 `).
fn sync_embedded_id3(
    chunks: &mut Vec<RiffChunk>,
    edits: &[TagEdit],
    is_id3: fn(&RiffChunk) -> bool,
    label: &str,
) -> PropertiesResult<()> {
    // Compute every replacement first: a garbage later copy
    // must refuse without half-syncing the earlier ones.
    let mut replacements: Vec<Option<Vec<u8>>> = Vec::with_capacity(chunks.len());
    for chunk in chunks.iter() {
        if !is_id3(chunk) {
            replacements.push(None);
            continue;
        }
        if !chunk.body.starts_with(b"ID3") {
            return Err(PropertiesError::Unsupported(format!(
                "{label} id3 chunk does not start with an ID3v2 header; refusing to rewrite it"
            )));
        }
        let new_body = edit_id3(&chunk.body, edits)?;
        let empty = parse_id3(&new_body)
            .map(|t| t.frame_count() == 0)
            .unwrap_or(false);
        replacements.push(Some(if empty { Vec::new() } else { new_body }));
    }
    let mut index = 0usize;
    chunks.retain_mut(|chunk| {
        let replacement = replacements[index].take();
        index += 1;
        match replacement {
            // Empty replacement marks a synced-to-empty id3
            // chunk to drop; non-id3 chunks keep `None`.
            Some(body) if body.is_empty() => false,
            Some(body) => {
                chunk.body = body;
                true
            }
            None => true,
        }
    });
    Ok(())
}

fn wav_refuse_rf64(wav: &WavFile) -> PropertiesResult<()> {
    if wav.rf64 || wav.chunks.iter().any(|c| &c.id == b"ds64") {
        return Err(PropertiesError::Unsupported(
            "RF64/BW64 WAV (64-bit ds64 sizes) tag rewriting is not supported; \
             refusing to rewrite"
                .to_string(),
        ));
    }
    Ok(())
}

fn edit_wav(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let mut wav = parse_wav(data, true)?;
    wav_refuse_rf64(&wav)?;
    let mut entries = wav_all_info_entries(&wav, true)?;
    for edit in edits {
        // Drop every spelling of the field (incl. composer/track
        // aliases) so no stale duplicate survives.
        entries.retain(|(code, _)| TagField::from_riff_info_code(code) != Some(edit.field));
        if let Some(value) = &edit.value {
            let mut body = value.clone().into_bytes();
            body.push(0); // INFO strings are NUL-terminated
            entries.push((*edit.field.riff_info_code(), body));
        }
    }
    wav_set_info(&mut wav, &entries);
    wav_sync_id3(&mut wav, edits)?;
    write_wav(&wav)
}

fn strip_wav(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    if !options.all_tags && !options.comments {
        // EXIF does not live in WAV; honest no-op.
        return Ok(data.to_vec());
    }
    let mut wav = parse_wav(data, true)?;
    wav_refuse_rf64(&wav)?;
    if options.all_tags {
        let info_entries = wav_all_info_entries(&wav, true)?.len();
        let had_info = wav.chunks.iter().any(wav_is_info);
        let had_id3 = wav.chunks.iter().any(wav_is_id3);
        let had_bext = wav.chunks.iter().any(|c| &c.id == b"bext");
        wav.chunks
            .retain(|c| !wav_is_info(c) && !wav_is_id3(c) && &c.id != b"bext");
        if had_info {
            removed.push(format!("WAV RIFF INFO list ({info_entries} entries)"));
        }
        if had_id3 {
            removed.push("WAV ID3 chunk".to_string());
        }
        if had_bext {
            // Broadcast extension carries description/originator.
            removed.push("WAV bext (broadcast) chunk".to_string());
        }
        if removed.is_empty() {
            return Ok(data.to_vec());
        }
        return write_wav(&wav);
    }
    // Comments only: INFO ICMT plus the embedded ID3 comment.
    let entries = wav_all_info_entries(&wav, true)?;
    let kept: Vec<([u8; 4], Vec<u8>)> = entries
        .iter()
        .filter(|(code, _)| TagField::from_riff_info_code(code) != Some(TagField::Comment))
        .cloned()
        .collect();
    let mut changed = false;
    if kept.len() != entries.len() {
        wav_set_info(&mut wav, &kept);
        removed.push("WAV RIFF INFO comment (ICMT)".to_string());
        changed = true;
    }
    // Every embedded ID3 copy is checked: a comment hiding in
    // a second chunk must not survive a comments strip, and a
    // garbage copy that cannot be checked refuses by name
    // (via the sync) instead of claiming success.
    let id3_chunks: Vec<&RiffChunk> = wav.chunks.iter().filter(|c| wav_is_id3(c)).collect();
    let had_comment = id3_chunks.iter().any(|chunk| {
        chunk.body.starts_with(b"ID3")
            && read_id3_tags(&chunk.body)
                .map(|t| t.get(TagField::Comment).is_some())
                .unwrap_or(false)
    });
    let has_garbage_id3 = id3_chunks
        .iter()
        .any(|chunk| !chunk.body.starts_with(b"ID3"));
    if had_comment || has_garbage_id3 {
        wav_sync_id3(&mut wav, &[TagEdit::remove(TagField::Comment)])?;
        if had_comment {
            removed.push("WAV ID3 comment frame".to_string());
            changed = true;
        }
    }
    if !changed {
        return Ok(data.to_vec());
    }
    write_wav(&wav)
}

// --- AIFF/AIFC (FORM text chunks + embedded ID3) ---------------------------
//
// AIFF/AIFC files had no editable metadata: `read_tags` /
// `edit_tags` / `strip_metadata` refused FORM/AIFF outright
// while WAV (the other uncompressed-audio container) was fully
// editable. The native text chunks are `NAME` (title), `AUTH`
// (author/artist) and `ANNO` (annotation/comment); `(c) `
// (copyright) and every other chunk (`COMM`, `SSND`, `MARK`,
// `COMT`, `APPL`, unknown chunks) are preserved byte-exact on
// edit (pad bytes normalize to zero). Many taggers also embed
// a whole ID3v2 tag in an `ID3 ` chunk, so reads fall back to
// it for fields the text chunks lack and edits keep every
// copy in sync, exactly as WAV; no ID3 chunk is created when
// none exists. Album/Year/Track/Genre/Composer have no native
// AIFF chunk, so editing them refuses by name unless an
// embedded ID3 chunk exists to carry them. The chunk walk
// mirrors WAV: big-endian sizes, a sane declared FORM size
// bounds the walk and bytes past it are carried verbatim
// outside the recomputed size, placeholder/overshoot sizes
// fall back to the whole-file walk, strict rewrites refuse
// truncated chunks, and the chunk count is capped. Text is
// written as UTF-8 with no terminator; reads take valid
// UTF-8 first and otherwise fall back to Windows-1252 (an
// approximation of the legacy encodings in the wild, not
// Mac OS Roman — stated honestly rather than guessed).

struct AiffFile {
    /// `AIFF` or `AIFC`, preserved verbatim on write.
    form_type: [u8; 4],
    chunks: Vec<RiffChunk>,
    /// Bytes after the last whole chunk, verbatim (see
    /// `WavFile::trailing`).
    trailing: Vec<u8>,
    /// How many of `trailing`'s bytes sat past the declared
    /// FORM end; excluded from the recomputed FORM size.
    outside_form_len: usize,
}

fn aiff_invalid(msg: impl Into<String>) -> PropertiesError {
    PropertiesError::Invalid(msg.into())
}

fn parse_aiff(data: &[u8], strict: bool) -> PropertiesResult<AiffFile> {
    if data.len() < 12
        || !data.starts_with(b"FORM")
        || (&data[8..12] != b"AIFF" && &data[8..12] != b"AIFC")
    {
        return Err(aiff_invalid("not an AIFF/AIFC (FORM AIFF/AIFC) file"));
    }
    let declared = riff_size(&data[4..8], true);
    let form_end = 8usize
        .checked_add(declared)
        .filter(|end| declared >= 4 && *end <= data.len());
    let limit = form_end.unwrap_or(data.len());
    let mut chunks = Vec::new();
    let mut pos = 12usize;
    while pos + 8 <= limit {
        let id: [u8; 4] = data[pos..pos + 4].try_into().unwrap();
        let len = riff_size(&data[pos + 4..pos + 8], true);
        let body_range = pos
            .checked_add(8)
            .and_then(|start| start.checked_add(len).map(|end| (start, end)))
            .filter(|(_, end)| *end <= limit);
        let Some((body_start, body_end)) = body_range else {
            if strict {
                return Err(aiff_invalid(format!(
                    "AIFF chunk {} declares {len} bytes past the end of the file; \
                     refusing to rewrite a truncated/streaming AIFF",
                    riff_id_label(&id)
                )));
            }
            break;
        };
        chunks.push(RiffChunk {
            id,
            body: data[body_start..body_end].to_vec(),
        });
        if chunks.len() > 100_000 {
            return Err(aiff_invalid("implausible AIFF chunk count"));
        }
        pos = body_end + (len % 2);
        if pos > limit {
            pos = limit;
        }
    }
    Ok(AiffFile {
        form_type: data[8..12].try_into().unwrap(),
        chunks,
        trailing: data[pos..].to_vec(),
        outside_form_len: form_end.map(|end| data.len() - end).unwrap_or(0),
    })
}

fn write_aiff(aiff: &AiffFile) -> PropertiesResult<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(b"FORM");
    out.extend_from_slice(&[0; 4]); // FORM size, filled below
    out.extend_from_slice(&aiff.form_type);
    for chunk in &aiff.chunks {
        out.extend_from_slice(&chunk.id);
        out.extend_from_slice(&(chunk.body.len() as u32).to_be_bytes());
        out.extend_from_slice(&chunk.body);
        if chunk.body.len() % 2 == 1 {
            out.push(0);
        }
    }
    out.extend_from_slice(&aiff.trailing);
    let form_len = out.len() - 8 - aiff.outside_form_len;
    if form_len > u32::MAX as usize {
        return Err(aiff_invalid("AIFF file too large for FORM size field"));
    }
    out[4..8].copy_from_slice(&(form_len as u32).to_be_bytes());
    Ok(out)
}

/// The native text chunk carrying a field, if any. Album,
/// Year, Track, Genre and Composer have none.
fn aiff_native_chunk(field: TagField) -> Option<&'static [u8; 4]> {
    match field {
        TagField::Title => Some(b"NAME"),
        TagField::Artist => Some(b"AUTH"),
        TagField::Comment => Some(b"ANNO"),
        _ => None,
    }
}

fn aiff_chunk_field(id: &[u8; 4]) -> Option<TagField> {
    match id {
        b"NAME" => Some(TagField::Title),
        b"AUTH" => Some(TagField::Artist),
        b"ANNO" => Some(TagField::Comment),
        _ => None,
    }
}

fn aiff_is_id3(chunk: &RiffChunk) -> bool {
    &chunk.id == b"ID3 " || &chunk.id == b"id3 "
}

fn aiff_chunk_fields(aiff: &AiffFile) -> Vec<(TagField, String)> {
    let mut fields: Vec<(TagField, String)> = Vec::new();
    for chunk in &aiff.chunks {
        if let Some(field) = aiff_chunk_field(&chunk.id) {
            if fields.iter().any(|(f, _)| *f == field) {
                continue;
            }
            // Same decode as RIFF INFO: UTF-8 wins, legacy
            // bytes fall back to Windows-1252.
            let value = decode_riff_info_text(&chunk.body);
            if !value.is_empty() {
                fields.push((field, value));
            }
        }
    }
    // Embedded ID3 fills only the fields the text chunks
    // lack; every copy is consulted in order.
    for chunk in aiff.chunks.iter().filter(|c| aiff_is_id3(c)) {
        if chunk.body.starts_with(b"ID3") {
            if let Ok(tags) = read_id3_tags(&chunk.body) {
                for (field, value) in tags.fields {
                    if !fields.iter().any(|(f, _)| *f == field) {
                        fields.push((field, value));
                    }
                }
            }
        }
    }
    fields
}

fn read_aiff_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let aiff = parse_aiff(data, false)?;
    Ok(TagSet {
        format: TagFormat::Aiff,
        fields: aiff_chunk_fields(&aiff),
    })
}

/// Lenient tag fields for the preview pane: whole chunks from
/// a bounded head scan only, never an error.
pub(crate) fn aiff_tag_fields(data: &[u8]) -> Vec<(TagField, String)> {
    let head = &data[..data.len().min(4 * 1024 * 1024)];
    match parse_aiff(head, false) {
        Ok(aiff) => aiff_chunk_fields(&aiff),
        Err(_) => Vec::new(),
    }
}

fn edit_aiff(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let mut aiff = parse_aiff(data, true)?;
    let has_id3 = aiff.chunks.iter().any(aiff_is_id3);
    if !has_id3 {
        let unrepresentable: Vec<&str> = edits
            .iter()
            .filter(|e| aiff_native_chunk(e.field).is_none())
            .map(|e| e.field.label())
            .collect();
        if !unrepresentable.is_empty() {
            return Err(PropertiesError::Unsupported(format!(
                "AIFF/AIFC has no native {} chunk and no embedded ID3 chunk \
                 to carry it; refusing to drop the edit",
                unrepresentable.join("/")
            )));
        }
    }
    // Sync every embedded ID3 copy first: a garbage copy
    // refuses before any native chunk is touched, and fields
    // with no native chunk live only there.
    sync_embedded_id3(&mut aiff.chunks, edits, aiff_is_id3, "AIFF")?;
    for edit in edits {
        let Some(native) = aiff_native_chunk(edit.field) else {
            continue;
        };
        // Drop every copy of the edited field's chunk so a
        // stale duplicate cannot resurrect the old value;
        // unedited duplicates (e.g. several ANNO) stay.
        let first_pos = aiff.chunks.iter().position(|c| &c.id == native);
        aiff.chunks.retain(|c| &c.id != native);
        if let Some(value) = &edit.value {
            let chunk = RiffChunk {
                id: *native,
                body: value.clone().into_bytes(),
            };
            let at = match first_pos {
                Some(i) => i.min(aiff.chunks.len()),
                None => aiff
                    .chunks
                    .iter()
                    .position(|c| &c.id == b"SSND")
                    .unwrap_or(aiff.chunks.len()),
            };
            aiff.chunks.insert(at, chunk);
        }
    }
    write_aiff(&aiff)
}

fn strip_aiff(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    if !options.all_tags && !options.comments {
        // EXIF does not live in AIFF; honest no-op.
        return Ok(data.to_vec());
    }
    let mut aiff = parse_aiff(data, true)?;
    if options.all_tags {
        // NAME/AUTH/ANNO/(c) /ID3 go; COMM/SSND and every
        // other chunk (incl. COMT timestamped comments, a
        // documented remainder) stay byte-exact.
        for (id, name) in [
            (b"NAME", "AIFF NAME (title) chunk"),
            (b"AUTH", "AIFF AUTH (author) chunk"),
            (b"ANNO", "AIFF ANNO (annotation) chunk"),
            (b"(c) ", "AIFF (c) (copyright) chunk"),
        ] {
            if aiff.chunks.iter().any(|c| &c.id == id) {
                removed.push(name.to_string());
            }
        }
        let had_id3 = aiff.chunks.iter().any(aiff_is_id3);
        if had_id3 {
            removed.push("AIFF ID3 chunk".to_string());
        }
        if removed.is_empty() {
            return Ok(data.to_vec());
        }
        aiff.chunks
            .retain(|c| !matches!(&c.id, b"NAME" | b"AUTH" | b"ANNO" | b"(c) ") && !aiff_is_id3(c));
        return write_aiff(&aiff);
    }
    // Comments only: every ANNO chunk plus the embedded ID3
    // comment in every copy (a garbage copy that cannot be
    // checked refuses by name via the sync).
    let mut changed = false;
    if aiff.chunks.iter().any(|c| &c.id == b"ANNO") {
        aiff.chunks.retain(|c| &c.id != b"ANNO");
        removed.push("AIFF ANNO (annotation) chunk".to_string());
        changed = true;
    }
    let id3_chunks: Vec<&RiffChunk> = aiff.chunks.iter().filter(|c| aiff_is_id3(c)).collect();
    let had_comment = id3_chunks.iter().any(|chunk| {
        chunk.body.starts_with(b"ID3")
            && read_id3_tags(&chunk.body)
                .map(|t| t.get(TagField::Comment).is_some())
                .unwrap_or(false)
    });
    let has_garbage_id3 = id3_chunks
        .iter()
        .any(|chunk| !chunk.body.starts_with(b"ID3"));
    if had_comment || has_garbage_id3 {
        sync_embedded_id3(
            &mut aiff.chunks,
            &[TagEdit::remove(TagField::Comment)],
            aiff_is_id3,
            "AIFF",
        )?;
        if had_comment {
            removed.push("AIFF ID3 comment frame".to_string());
            changed = true;
        }
    }
    if !changed {
        return Ok(data.to_vec());
    }
    write_aiff(&aiff)
}

// --- AVI (RIFF LIST INFO) --------------------------------------------------
//
// AVI files had no editable metadata either, while the other
// video container (MP4/MOV) was editable. The native tag
// container is the same `LIST INFO` as WAV (same codes and
// read aliases), consolidated into one list inserted before
// `movi` on rewrite; every other chunk (`hdrl`/`avih`/`strl`,
// `movi` frames, `JUNK`, unknown chunks) is preserved
// byte-exact and bytes past a sane declared RIFF end are
// carried verbatim. Moving `movi` is the hazard: `idx1`
// entries carry chunk offsets in one of two dialects —
// absolute file offsets, or offsets relative to the `movi`
// list — and the file does not say which. When a rewrite
// moves `movi`, every entry is validated against the actual
// chunk ids in the original bytes under both readings:
// all-absolute shifts by the movi delta, all-relative is
// left alone, and ambiguous, mixed, unvalidatable or
// over-cap indexes refuse the rewrite by name rather than
// guessing. An `idx1` past the declared RIFF end sits in
// the verbatim trailing bytes where that validation cannot
// reach it, so a rewrite that would move `movi` refuses
// instead. OpenDML files (`indx` super-indexes, `ix##`
// index chunks, `LIST odml`, appended `RIFF AVIX` segments)
// carry further absolute offsets this editor does not
// rewrite, so their rewrites refuse by name — as do files
// whose header lists the OpenDML scan cannot walk to the
// end, since a marker could hide past where it stopped;
// reads stay lenient and surface the INFO tags.

struct AviFile {
    chunks: Vec<RiffChunk>,
    trailing: Vec<u8>,
    outside_riff_len: usize,
}

/// Cap on `idx1` entries validated on a rewrite that moves
/// `movi`; past it the honest answer is refusal, not an
/// unbounded validation walk over a hostile index.
const MAX_AVI_IDX_ENTRIES: usize = 4_000_000;

fn avi_invalid(msg: impl Into<String>) -> PropertiesError {
    PropertiesError::Invalid(msg.into())
}

fn parse_avi(data: &[u8], strict: bool) -> PropertiesResult<AviFile> {
    if data.len() < 12 || !data.starts_with(b"RIFF") || &data[8..12] != b"AVI " {
        return Err(avi_invalid("not an AVI (RIFF AVI) file"));
    }
    let declared = riff_size(&data[4..8], false);
    let riff_end = 8usize
        .checked_add(declared)
        .filter(|end| declared >= 4 && *end <= data.len());
    let limit = riff_end.unwrap_or(data.len());
    let mut chunks = Vec::new();
    let mut pos = 12usize;
    while pos + 8 <= limit {
        let id: [u8; 4] = data[pos..pos + 4].try_into().unwrap();
        let len = riff_size(&data[pos + 4..pos + 8], false);
        let body_range = pos
            .checked_add(8)
            .and_then(|start| start.checked_add(len).map(|end| (start, end)))
            .filter(|(_, end)| *end <= limit);
        let Some((body_start, body_end)) = body_range else {
            if strict {
                return Err(avi_invalid(format!(
                    "AVI chunk {} declares {len} bytes past the end of the file; \
                     refusing to rewrite a truncated/streaming AVI",
                    riff_id_label(&id)
                )));
            }
            break;
        };
        chunks.push(RiffChunk {
            id,
            body: data[body_start..body_end].to_vec(),
        });
        if chunks.len() > 100_000 {
            return Err(avi_invalid("implausible AVI chunk count"));
        }
        pos = body_end + (len % 2);
        if pos > limit {
            pos = limit;
        }
    }
    Ok(AviFile {
        chunks,
        trailing: data[pos..].to_vec(),
        outside_riff_len: riff_end.map(|end| data.len() - end).unwrap_or(0),
    })
}

fn write_avi(avi: &AviFile) -> PropertiesResult<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&[0; 4]); // RIFF size, filled below
    out.extend_from_slice(b"AVI ");
    for chunk in &avi.chunks {
        out.extend_from_slice(&chunk.id);
        out.extend_from_slice(&(chunk.body.len() as u32).to_le_bytes());
        out.extend_from_slice(&chunk.body);
        if chunk.body.len() % 2 == 1 {
            out.push(0);
        }
    }
    out.extend_from_slice(&avi.trailing);
    let riff_len = out.len() - 8 - avi.outside_riff_len;
    if riff_len > u32::MAX as usize {
        return Err(avi_invalid("AVI file too large for RIFF size field"));
    }
    out[4..8].copy_from_slice(&(riff_len as u32).to_le_bytes());
    Ok(out)
}

fn avi_is_movi(chunk: &RiffChunk) -> bool {
    &chunk.id == b"LIST" && chunk.body.starts_with(b"movi")
}

/// Byte offset of a top-level chunk's header in the written
/// file (chunks are contiguous from offset 12).
fn avi_chunk_offset(chunks: &[RiffChunk], index: usize) -> usize {
    12 + chunks[..index]
        .iter()
        .map(|c| 8 + c.body.len() + (c.body.len() % 2))
        .sum::<usize>()
}

/// Outcome of the OpenDML scan when it does not prove the
/// header lists marker-free: either a marker was found, or
/// the scan could not complete. Both refuse a rewrite —
/// an incomplete scan must never read as "no marker",
/// because a marker hiding past the point where the scan
/// gave up would be left with stale absolute offsets when
/// `movi` moves.
enum AviOpendmlScan {
    Marker(String),
    Incomplete(&'static str),
}

/// The OpenDML marker a rewrite must refuse on, if present:
/// `indx` (inside `hdrl`/`strl`), `ix##` index chunks, a
/// `LIST odml`, or an appended `RIFF AVIX` segment (which
/// sits past the declared RIFF end, in the trailing bytes,
/// or surfaces as a nested `RIFF` chunk when the declared
/// size covers it). Markers past the declared RIFF end are
/// judged on a chunk walk starting at that end — the last
/// `outside_riff_len` trailing bytes — never at the start
/// of `trailing`, which can hold sub-chunk leftover bytes
/// from inside the container that must not shield an
/// appended segment. `None` only when the scan walked every
/// header list to its end and found no marker; a scan cut
/// short by the depth/count caps or a subchunk declaring
/// bytes past its list body reports `Incomplete` instead.
fn avi_opendml_marker(avi: &AviFile) -> Option<AviOpendmlScan> {
    fn is_ix(id: &[u8; 4]) -> bool {
        &id[..2] == b"ix" && id[2].is_ascii_digit() && id[3].is_ascii_digit()
    }
    fn scan_list(body: &[u8], depth: usize) -> Option<AviOpendmlScan> {
        // body starts with the list type; subchunks follow.
        if depth > 4 {
            return Some(AviOpendmlScan::Incomplete(
                "header lists nested past the scan depth",
            ));
        }
        let mut pos = 4usize;
        let mut count = 0usize;
        while pos + 8 <= body.len() {
            count += 1;
            if count > 100_000 {
                return Some(AviOpendmlScan::Incomplete(
                    "more than 100,000 subchunks in a header list",
                ));
            }
            let id: [u8; 4] = body[pos..pos + 4].try_into().unwrap();
            let len = riff_size(&body[pos + 4..pos + 8], false);
            let Some(end) = pos
                .checked_add(8)
                .and_then(|start| start.checked_add(len))
                .filter(|end| *end <= body.len())
            else {
                return Some(AviOpendmlScan::Incomplete(
                    "a header subchunk declares bytes past its list body",
                ));
            };
            if &id == b"indx" || is_ix(&id) {
                return Some(AviOpendmlScan::Marker(riff_id_label(&id)));
            }
            if &id == b"LIST" && body[pos + 8..end].starts_with(b"odml") {
                return Some(AviOpendmlScan::Marker("odml".to_string()));
            }
            if &id == b"LIST" {
                if let Some(scan) = scan_list(&body[pos + 8..end], depth + 1) {
                    return Some(scan);
                }
            }
            pos = end + (len % 2);
            if pos > body.len() {
                pos = body.len();
            }
        }
        None
    }
    for chunk in &avi.chunks {
        if &chunk.id == b"indx" || is_ix(&chunk.id) {
            return Some(AviOpendmlScan::Marker(riff_id_label(&chunk.id)));
        }
        if &chunk.id == b"RIFF" && chunk.body.starts_with(b"AVIX") {
            return Some(AviOpendmlScan::Marker("AVIX".to_string()));
        }
        if &chunk.id == b"LIST" {
            if chunk.body.starts_with(b"odml") {
                return Some(AviOpendmlScan::Marker("odml".to_string()));
            }
            // The header lists are where `indx` lives; the
            // `movi` frame list is not scanned (frame ids are
            // not index markers, and it can be huge).
            if chunk.body.starts_with(b"hdrl") {
                if let Some(scan) = scan_list(&chunk.body, 0) {
                    return Some(scan);
                }
            }
        }
    }
    // Past the declared RIFF end, walk whole chunks from
    // that end (the last `outside_riff_len` trailing
    // bytes): `trailing` may start with sub-chunk leftover
    // bytes from inside the container, and no leftover
    // length may shield an appended `RIFF AVIX` segment —
    // or a chunk-shaped `indx`/`ix##`/`LIST odml` index —
    // sitting in the canonical second-segment position.
    let Some(mut pos) = avi.trailing.len().checked_sub(avi.outside_riff_len) else {
        return Some(AviOpendmlScan::Incomplete(
            "trailing bytes shorter than the span past the declared RIFF end",
        ));
    };
    while pos + 8 <= avi.trailing.len() {
        let id: [u8; 4] = avi.trailing[pos..pos + 4].try_into().unwrap();
        let len = riff_size(&avi.trailing[pos + 4..pos + 8], false);
        if &id == b"indx" || is_ix(&id) {
            return Some(AviOpendmlScan::Marker(riff_id_label(&id)));
        }
        if &id == b"RIFF" && avi.trailing.get(pos + 8..pos + 12) == Some(&b"AVIX"[..]) {
            return Some(AviOpendmlScan::Marker("AVIX".to_string()));
        }
        if &id == b"LIST" && avi.trailing.get(pos + 8..pos + 12) == Some(&b"odml"[..]) {
            return Some(AviOpendmlScan::Marker("odml".to_string()));
        }
        let Some(end) = pos
            .checked_add(8)
            .and_then(|start| start.checked_add(len))
            .filter(|end| *end <= avi.trailing.len())
        else {
            break;
        };
        pos = end + (len % 2);
        if pos > avi.trailing.len() {
            pos = avi.trailing.len();
        }
    }
    None
}

fn avi_refuse_opendml(avi: &AviFile) -> PropertiesResult<()> {
    match avi_opendml_marker(avi) {
        Some(AviOpendmlScan::Marker(marker)) => Err(PropertiesError::Unsupported(format!(
            "OpenDML AVI ({marker} index) tag rewriting is not supported; \
             refusing to rewrite"
        ))),
        Some(AviOpendmlScan::Incomplete(reason)) => Err(PropertiesError::Unsupported(format!(
            "OpenDML AVI check incomplete ({reason}); refusing to rewrite \
             an AVI whose header lists could not be proven free of an \
             OpenDML index"
        ))),
        None => Ok(()),
    }
}

/// Whether a chunk-shaped `idx1` with entries sits past the
/// declared RIFF end. Such an index lands in `trailing`,
/// not `chunks`, so the in-container validation never sees
/// it, yet its entries can carry absolute offsets into the
/// part of the file a rewrite moves. The walk starts at
/// the declared RIFF end (the last `outside_riff_len`
/// trailing bytes) and follows whole chunks from there; an
/// `idx1` header on that walk counts even when its declared
/// body is truncated or not a whole number of entries,
/// while an empty `idx1` carries no offsets and does not.
/// A strongly chunk-shaped `idx1` displaced behind
/// non-chunk trailing bytes (whole 16-byte entries that
/// fit, first entry id alphanumeric) counts too, since a
/// player scanning the trailer could still find it.
fn avi_trailing_idx1(avi: &AviFile) -> bool {
    let Some(start) = avi.trailing.len().checked_sub(avi.outside_riff_len) else {
        return false;
    };
    let mut pos = start;
    while pos + 8 <= avi.trailing.len() {
        let id: [u8; 4] = avi.trailing[pos..pos + 4].try_into().unwrap();
        let len = riff_size(&avi.trailing[pos + 4..pos + 8], false);
        if &id == b"idx1" && len > 0 {
            return true;
        }
        let Some(end) = pos
            .checked_add(8)
            .and_then(|start| start.checked_add(len))
            .filter(|end| *end <= avi.trailing.len())
        else {
            break;
        };
        pos = end + (len % 2);
        if pos > avi.trailing.len() {
            pos = avi.trailing.len();
        }
    }
    let region = &avi.trailing[start..];
    region.windows(8).enumerate().any(|(at, header)| {
        if &header[..4] != b"idx1" {
            return false;
        }
        let len = riff_size(&header[4..8], false);
        len > 0
            && len % 16 == 0
            && len <= region.len()
            && at + 8 + len <= region.len()
            && region[at + 8..at + 12]
                .iter()
                .all(|b| b.is_ascii_alphanumeric())
    })
}

fn avi_fields(avi: &AviFile) -> Vec<(TagField, String)> {
    let mut fields: Vec<(TagField, String)> = Vec::new();
    if let Ok(entries) = riff_info_entries(&avi.chunks, false, false, "AVI") {
        for (code, body) in &entries {
            if let Some(field) = TagField::from_riff_info_code(code) {
                if fields.iter().any(|(f, _)| *f == field) {
                    continue;
                }
                let value = decode_riff_info_text(body);
                if !value.is_empty() {
                    fields.push((field, value));
                }
            }
        }
    }
    fields
}

fn read_avi_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let avi = parse_avi(data, false)?;
    Ok(TagSet {
        format: TagFormat::Avi,
        fields: avi_fields(&avi),
    })
}

/// Lenient tag fields for the preview pane.
pub(crate) fn avi_tag_fields(data: &[u8]) -> Vec<(TagField, String)> {
    let head = &data[..data.len().min(4 * 1024 * 1024)];
    match parse_avi(head, false) {
        Ok(avi) => avi_fields(&avi),
        Err(_) => Vec::new(),
    }
}

/// Replace every `LIST INFO` chunk with one consolidated
/// list holding `entries` (or none when empty), inserted
/// before `movi` (else before `idx1`, else at the end).
fn avi_set_info(avi: &mut AviFile, entries: &[([u8; 4], Vec<u8>)]) {
    avi.chunks.retain(|c| !wav_is_info(c));
    if entries.is_empty() {
        return;
    }
    let at = avi
        .chunks
        .iter()
        .position(avi_is_movi)
        .or_else(|| avi.chunks.iter().position(|c| &c.id == b"idx1"))
        .unwrap_or(avi.chunks.len());
    avi.chunks.insert(at, build_info_chunk(entries, false));
}

/// Validate every `idx1` entry offset against the chunk ids
/// in the original bytes and, for the all-absolute dialect,
/// shift offsets by the movi delta. `movi_header` is the
/// original offset of the `movi` LIST header and `movi_end`
/// the end of its body; an entry validates under a reading
/// only when the target lands on a chunk header inside
/// `movi` whose id equals the entry's. Relative readings
/// (from the `movi` fourcc, or from the first frame chunk)
/// both leave offsets unchanged when `movi` moves.
fn avi_shift_idx1(
    original: &[u8],
    chunks: &mut [RiffChunk],
    movi_header: usize,
    movi_end: usize,
    delta: i64,
    cap: usize,
) -> PropertiesResult<()> {
    // Classify every idx1 copy before mutating any of them.
    let mut plans: Vec<Option<Vec<u32>>> = Vec::with_capacity(chunks.len());
    for chunk in chunks.iter() {
        if &chunk.id != b"idx1" {
            plans.push(None);
            continue;
        }
        if chunk.body.len() % 16 != 0 {
            return Err(avi_invalid(
                "AVI idx1 chunk is not a whole number of 16-byte entries; \
                 refusing to rewrite",
            ));
        }
        let count = chunk.body.len() / 16;
        if count > cap {
            return Err(avi_invalid(format!(
                "AVI idx1 holds {count} entries, over the {cap} rewrite cap; \
                 refusing to rewrite"
            )));
        }
        let first_frame = movi_header + 12;
        let fourcc = movi_header + 8;
        let validates = |target: usize, ckid: &[u8]| -> bool {
            target >= first_frame
                && target + 4 <= movi_end
                && original.get(target..target + 4) == Some(ckid)
        };
        let mut absolute: Option<bool> = None;
        let mut offsets = Vec::with_capacity(count);
        for entry in chunk.body.chunks_exact(16) {
            let ckid = &entry[..4];
            let offset = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
            let abs_ok = validates(offset, ckid);
            let rel_ok = validates(fourcc.saturating_add(offset), ckid)
                || validates(first_frame.saturating_add(offset), ckid);
            let entry_absolute = match (abs_ok, rel_ok) {
                (true, false) => true,
                (false, true) => false,
                (true, true) => {
                    return Err(avi_invalid(format!(
                        "AVI idx1 entry for chunk {} validates as both an absolute \
                         and a movi-relative offset; refusing to guess",
                        riff_id_label(ckid.try_into().unwrap())
                    )));
                }
                (false, false) => {
                    return Err(avi_invalid(format!(
                        "AVI idx1 entry for chunk {} does not point at a chunk \
                         with that id under either offset reading; \
                         refusing to rewrite",
                        riff_id_label(ckid.try_into().unwrap())
                    )));
                }
            };
            match absolute {
                None => absolute = Some(entry_absolute),
                Some(prev) if prev != entry_absolute => {
                    return Err(avi_invalid(
                        "AVI idx1 mixes absolute and movi-relative offsets; \
                         refusing to rewrite",
                    ));
                }
                _ => {}
            }
            offsets.push(offset as u32);
        }
        plans.push(Some(if absolute == Some(true) {
            let mut shifted = Vec::with_capacity(offsets.len());
            for offset in offsets {
                let new = offset as i64 + delta;
                if new < 0 || new > u32::MAX as i64 {
                    return Err(avi_invalid(
                        "AVI idx1 offset would overflow when shifted; \
                         refusing to rewrite",
                    ));
                }
                shifted.push(new as u32);
            }
            shifted
        } else {
            offsets
        }));
    }
    for (chunk, plan) in chunks.iter_mut().zip(plans) {
        if let Some(offsets) = plan {
            for (entry, offset) in chunk.body.chunks_exact_mut(16).zip(offsets) {
                entry[8..12].copy_from_slice(&offset.to_le_bytes());
            }
        }
    }
    Ok(())
}

/// Shared AVI rewrite over the caller's single strict
/// parse: OpenDML refusal, INFO consolidation before
/// `movi`, then `idx1` validation / shifting when `movi`
/// actually moved. `entries` is the full new INFO entry
/// list; `data` is the original bytes, kept only so `idx1`
/// offsets can be validated against the chunk ids they
/// pointed at before the move. Taking the parsed file by
/// value keeps peak memory at input + one parse + output
/// instead of holding two full parses at once.
fn avi_rewrite(
    data: &[u8],
    mut avi: AviFile,
    entries: &[([u8; 4], Vec<u8>)],
) -> PropertiesResult<Vec<u8>> {
    avi_refuse_opendml(&avi)?;
    let movi_count = avi.chunks.iter().filter(|c| avi_is_movi(c)).count();
    if movi_count > 1 {
        return Err(PropertiesError::Unsupported(
            "AVI with more than one movi list; refusing to rewrite".to_string(),
        ));
    }
    let old_movi = avi.chunks.iter().position(avi_is_movi).map(|i| {
        let header = avi_chunk_offset(&avi.chunks, i);
        (header, header + 8 + avi.chunks[i].body.len())
    });
    let trailing_idx1 = avi_trailing_idx1(&avi);
    avi_set_info(&mut avi, entries);
    if let Some((old_header, old_end)) = old_movi {
        let new_index = avi.chunks.iter().position(avi_is_movi).unwrap();
        let new_header = avi_chunk_offset(&avi.chunks, new_index);
        let delta = new_header as i64 - old_header as i64;
        if delta != 0 {
            if trailing_idx1 {
                // An index past the declared RIFF end is
                // carried verbatim in the trailing bytes;
                // moving `movi` would leave its absolute
                // offsets pointing at the wrong bytes, and
                // it is outside the container this editor
                // validates, so refuse rather than guess.
                return Err(avi_invalid(
                    "AVI idx1 index past the declared RIFF end; \
                     refusing to rewrite a file whose movi list would move",
                ));
            }
            avi_shift_idx1(
                data,
                &mut avi.chunks,
                old_header,
                old_end,
                delta,
                MAX_AVI_IDX_ENTRIES,
            )?;
        }
    } else if trailing_idx1
        || avi
            .chunks
            .iter()
            .any(|c| &c.id == b"idx1" && c.body.len() >= 16)
    {
        // An index with no movi to validate against: moving
        // bytes before it could silently break absolute
        // offsets, so refuse rather than guess.
        return Err(avi_invalid(
            "AVI idx1 index without a movi list; refusing to rewrite",
        ));
    }
    write_avi(&avi)
}

fn edit_avi(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let avi = parse_avi(data, true)?;
    avi_refuse_opendml(&avi)?;
    let mut entries = riff_info_entries(&avi.chunks, false, true, "AVI")?;
    for edit in edits {
        entries.retain(|(code, _)| TagField::from_riff_info_code(code) != Some(edit.field));
        if let Some(value) = &edit.value {
            let mut body = value.clone().into_bytes();
            body.push(0); // INFO strings are NUL-terminated
            entries.push((*edit.field.riff_info_code(), body));
        }
    }
    avi_rewrite(data, avi, &entries)
}

fn strip_avi(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    if !options.all_tags && !options.comments {
        // EXIF does not live in AVI; honest no-op.
        return Ok(data.to_vec());
    }
    let avi = parse_avi(data, true)?;
    avi_refuse_opendml(&avi)?;
    let entries = riff_info_entries(&avi.chunks, false, true, "AVI")?;
    if options.all_tags {
        if !avi.chunks.iter().any(wav_is_info) {
            return Ok(data.to_vec());
        }
        removed.push(format!("AVI RIFF INFO list ({} entries)", entries.len()));
        return avi_rewrite(data, avi, &[]);
    }
    // Comments only: the INFO comment entry.
    let kept: Vec<([u8; 4], Vec<u8>)> = entries
        .iter()
        .filter(|(code, _)| TagField::from_riff_info_code(code) != Some(TagField::Comment))
        .cloned()
        .collect();
    if kept.len() == entries.len() {
        return Ok(data.to_vec());
    }
    removed.push("AVI RIFF INFO comment (ICMT)".to_string());
    avi_rewrite(data, avi, &kept)
}

// --- PNG -------------------------------------------------------------------

struct PngChunk {
    chunk_type: [u8; 4],
    body: Vec<u8>,
}

fn parse_png_chunks(data: &[u8]) -> PropertiesResult<Vec<PngChunk>> {
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(PropertiesError::Invalid("not a PNG image".to_string()));
    }
    let mut chunks = Vec::new();
    let mut pos = 8usize;
    loop {
        let header = data
            .get(pos..pos + 8)
            .ok_or_else(|| PropertiesError::Invalid("truncated PNG chunk".to_string()))?;
        let len = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
        let chunk_type: [u8; 4] = header[4..8].try_into().unwrap();
        let body = data
            .get(pos + 8..pos + 8 + len)
            .ok_or_else(|| PropertiesError::Invalid("truncated PNG chunk body".to_string()))?;
        let crc_bytes = data
            .get(pos + 8 + len..pos + 12 + len)
            .ok_or_else(|| PropertiesError::Invalid("truncated PNG CRC".to_string()))?;
        let stored_crc = u32::from_be_bytes(crc_bytes.try_into().unwrap());
        let mut crc_input = Vec::with_capacity(4 + len);
        crc_input.extend_from_slice(&chunk_type);
        crc_input.extend_from_slice(body);
        if crate::archive::crc32(&crc_input) != stored_crc {
            return Err(PropertiesError::Invalid(format!(
                "PNG chunk {} has a bad CRC; refusing to rewrite",
                String::from_utf8_lossy(&chunk_type)
            )));
        }
        let is_iend = &chunk_type == b"IEND";
        chunks.push(PngChunk {
            chunk_type,
            body: body.to_vec(),
        });
        pos += 12 + len;
        if is_iend {
            break;
        }
        if chunks.len() > 100_000 {
            return Err(PropertiesError::Invalid(
                "implausible PNG chunk count".to_string(),
            ));
        }
    }
    if chunks.first().map(|c| &c.chunk_type) != Some(b"IHDR") {
        return Err(PropertiesError::Invalid(
            "PNG does not start with IHDR".to_string(),
        ));
    }
    Ok(chunks)
}

fn write_png(chunks: &[PngChunk]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    for chunk in chunks {
        out.extend_from_slice(&(chunk.body.len() as u32).to_be_bytes());
        out.extend_from_slice(&chunk.chunk_type);
        out.extend_from_slice(&chunk.body);
        let mut crc_input = Vec::with_capacity(4 + chunk.body.len());
        crc_input.extend_from_slice(&chunk.chunk_type);
        crc_input.extend_from_slice(&chunk.body);
        out.extend_from_slice(&crate::archive::crc32(&crc_input).to_be_bytes());
    }
    out
}

/// Keyword of a PNG text chunk without decoding (or, for
/// zTXt/iTXt, inflating) its value.
fn png_text_keyword(chunk: &PngChunk) -> Option<String> {
    if !matches!(&chunk.chunk_type, b"tEXt" | b"iTXt" | b"zTXt") {
        return None;
    }
    let nul = chunk.body.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&chunk.body[..nul]).into_owned())
}

/// Cap for one decoded PNG text value: tags are short strings,
/// not a decompression channel (the uncapped inflate allowed
/// a small zTXt/iTXt to materialize gigabytes).
const PNG_TEXT_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Cumulative decoded-text budget across all chunks of one
/// PNG: a per-value cap alone lets ~100k repeated-keyword
/// chunks each inflate to the cap sequentially.
const PNG_TEXT_TOTAL_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Byte length `String::from_utf8_lossy` would produce,
/// counted without materializing it (each invalid sequence
/// becomes one 3-byte U+FFFD).
fn lossy_utf8_len(raw: &[u8]) -> u64 {
    let mut total: u64 = 0;
    let mut rest = raw;
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => return total + s.len() as u64,
            Err(e) => {
                total += e.valid_up_to() as u64 + 3;
                match e.error_len() {
                    Some(n) => rest = &rest[e.valid_up_to() + n..],
                    None => return total,
                }
            }
        }
    }
}

/// (keyword, value) of a text chunk, if it is one and decodes.
/// `cap` bounds this value's decoded size (the caller's
/// remaining cumulative budget, at most the per-value cap).
fn png_text_entry_capped(chunk: &PngChunk, cap: u64) -> Option<(String, String, u64)> {
    if !matches!(&chunk.chunk_type, b"tEXt" | b"iTXt" | b"zTXt") {
        return None;
    }
    let body = &chunk.body;
    let nul = body.iter().position(|&b| b == 0)?;
    let keyword = String::from_utf8_lossy(&body[..nul]).into_owned();
    let value = match &chunk.chunk_type {
        b"tEXt" => {
            // Uncompressed: refuse before collecting when the
            // Latin-1 expansion (up to 2 bytes/char) would pass
            // the cap, same as the inflate branches.
            let raw = &body[nul + 1..];
            let expanded: u64 = raw.iter().map(|&b| if b < 0x80 { 1 } else { 2 }).sum();
            if expanded > cap {
                return None;
            }
            raw.iter().map(|&b| b as char).collect()
        }
        b"zTXt" => {
            // keyword\0 compression-method(0=deflate) compressed text
            let compressed = body.get(nul + 2..)?;
            let raw = crate::archive::inflate_capped(compressed, cap).ok()?;
            // Latin-1 collection doubles high bytes: the cap
            // bounds the retained value, not just the inflate.
            let expanded: u64 = raw.iter().map(|&b| if b < 0x80 { 1 } else { 2 }).sum();
            if expanded > cap {
                return None;
            }
            raw.iter().map(|&b| b as char).collect()
        }
        b"iTXt" => {
            // keyword\0 compflag compmethod language\0 translated\0 text
            let mut rest = body.get(nul + 1..)?;
            let comp_flag = *rest.first()?;
            rest = rest.get(2..)?; // flag + method
            let lang_end = rest.iter().position(|&b| b == 0)?;
            rest = rest.get(lang_end + 1..)?;
            let trans_end = rest.iter().position(|&b| b == 0)?;
            let text = rest.get(trans_end + 1..)?;
            if comp_flag == 1 {
                let raw = crate::archive::inflate_capped(text, cap).ok()?;
                // Lossy conversion triples invalid bytes to
                // U+FFFD: bound the retained value, counted
                // without materializing the expansion.
                if lossy_utf8_len(&raw) > cap {
                    return None;
                }
                String::from_utf8_lossy(&raw).into_owned()
            } else {
                // Uncompressed iTXt: lossy conversion can expand
                // invalid sequences; bound input by cap first.
                if text.len() as u64 > cap {
                    return None;
                }
                let value = String::from_utf8_lossy(text).into_owned();
                if value.len() as u64 > cap {
                    return None;
                }
                value
            }
        }
        _ => return None,
    };
    let decoded_len = value.len() as u64;
    Some((keyword, value.trim().to_string(), decoded_len))
}

#[cfg(test)]
fn png_text_entry(chunk: &PngChunk) -> Option<(String, String)> {
    png_text_entry_capped(chunk, PNG_TEXT_MAX_BYTES).map(|(k, v, _)| (k, v))
}

fn build_itxt(keyword: &str, value: &str) -> PngChunk {
    let mut body = Vec::new();
    body.extend_from_slice(keyword.as_bytes());
    body.push(0);
    body.push(0); // not compressed
    body.push(0); // compression method
    body.push(0); // empty language tag
    body.push(0); // empty translated keyword
    body.extend_from_slice(value.as_bytes());
    PngChunk {
        chunk_type: *b"iTXt",
        body,
    }
}

fn edit_png(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    let mut chunks = parse_png_chunks(data)?;
    for edit in edits {
        let keyword = edit.field.png_keyword();
        // Keyword only: decoding (inflating) every text chunk
        // per edit re-inflated unrelated hostile values.
        chunks.retain(|chunk| match png_text_keyword(chunk) {
            Some(k) => TagField::from_png_keyword(&k) != Some(edit.field),
            None => true,
        });
        if let Some(value) = &edit.value {
            let insert_at = chunks
                .iter()
                .position(|c| &c.chunk_type == b"IDAT")
                .unwrap_or(chunks.len().saturating_sub(1));
            chunks.insert(insert_at, build_itxt(keyword, value));
        }
    }
    Ok(write_png(&chunks))
}

fn read_png_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let chunks = parse_png_chunks(data)?;
    let mut fields: Vec<(TagField, String)> = Vec::new();
    let mut attempted: Vec<TagField> = Vec::new();
    let mut decoded_total: u64 = 0;
    for chunk in &chunks {
        // Keyword first: a hostile PNG can repeat one text
        // keyword in thousands of chunks, each zTXt/iTXt
        // inflating a large value that dedup then discards.
        // Only decode a chunk whose field is still missing.
        let Some(keyword) = png_text_keyword(chunk) else {
            continue;
        };
        let Some(field) = TagField::from_png_keyword(&keyword) else {
            continue;
        };
        if fields.iter().any(|(f, _)| *f == field) || attempted.contains(&field) {
            continue;
        }
        let remaining = PNG_TEXT_TOTAL_MAX_BYTES.saturating_sub(decoded_total);
        if remaining == 0 {
            break;
        }
        let cap = PNG_TEXT_MAX_BYTES.min(remaining);
        match png_text_entry_capped(chunk, cap) {
            Some((_, value, decoded_len)) => {
                // Charge pre-trim decoded length: a
                // whitespace-only value trims to empty but
                // still burned its inflate.
                decoded_total = decoded_total.saturating_add(decoded_len);
                // Empty burns no budget and does not mark
                // attempted: first-non-empty wins, so a
                // leading empty chunk must not suppress a
                // later keeper for the same field.
                if !value.is_empty() {
                    fields.push((field, value));
                }
            }
            None => {
                // A capped/failed decode marks the field
                // attempted and charges the cap it burned,
                // so repeated hostile chunks for one keyword
                // cannot re-inflate past the cumulative
                // budget.
                decoded_total = decoded_total.saturating_add(cap);
                attempted.push(field);
            }
        }
    }
    Ok(TagSet {
        format: TagFormat::Png,
        fields,
    })
}

// --- JPEG ------------------------------------------------------------------

struct JpegSegment {
    marker: u8,
    /// Segment payload (without marker/length); empty for
    /// standalone markers. `None` marks the SOS tail (scan data
    /// through EOF, kept verbatim).
    body: Option<Vec<u8>>,
}

fn parse_jpeg_segments(data: &[u8]) -> PropertiesResult<Vec<JpegSegment>> {
    if !data.starts_with(&[0xFF, 0xD8]) {
        return Err(PropertiesError::Invalid("not a JPEG image".to_string()));
    }
    let mut segments = Vec::new();
    let mut pos = 2usize;
    loop {
        // Find marker prefix, skipping fill 0xFF bytes.
        if data.get(pos) != Some(&0xFF) {
            return Err(PropertiesError::Invalid(format!(
                "corrupt JPEG: expected marker at offset {pos}"
            )));
        }
        while data.get(pos) == Some(&0xFF) && data.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        let marker = *data
            .get(pos + 1)
            .ok_or_else(|| PropertiesError::Invalid("truncated JPEG marker".to_string()))?;
        if marker == 0xDA {
            // SOS: header + entropy-coded data + EOI, verbatim tail.
            segments.push(JpegSegment { marker, body: None });
            // Stash the tail offset in a trailing pseudo-segment is
            // unnecessary: caller keeps `data[pos..]` via tail fn.
            segments.push(JpegSegment {
                marker: 0,
                body: Some(data[pos..].to_vec()),
            });
            return Ok(segments);
        }
        if marker == 0xD9 {
            segments.push(JpegSegment {
                marker,
                body: Some(Vec::new()),
            });
            return Ok(segments);
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            segments.push(JpegSegment {
                marker,
                body: Some(Vec::new()),
            });
            pos += 2;
            continue;
        }
        let len_bytes = data
            .get(pos + 2..pos + 4)
            .ok_or_else(|| PropertiesError::Invalid("truncated JPEG segment".to_string()))?;
        let len = u16::from_be_bytes(len_bytes.try_into().unwrap()) as usize;
        if len < 2 {
            return Err(PropertiesError::Invalid(
                "corrupt JPEG segment length".to_string(),
            ));
        }
        let body = data
            .get(pos + 4..pos + 2 + len)
            .ok_or_else(|| PropertiesError::Invalid("truncated JPEG segment body".to_string()))?
            .to_vec();
        segments.push(JpegSegment {
            marker,
            body: Some(body),
        });
        pos += 2 + len;
        if segments.len() > 4096 {
            return Err(PropertiesError::Invalid(
                "implausible JPEG segment count".to_string(),
            ));
        }
    }
}

fn write_jpeg(segments: &[JpegSegment]) -> Vec<u8> {
    let mut out = vec![0xFF, 0xD8];
    for seg in segments {
        match (&seg.body, seg.marker) {
            (None, _) => {} // SOS marker itself is in the tail
            (Some(tail), 0) => out.extend_from_slice(tail),
            (Some(body), marker) => {
                out.push(0xFF);
                out.push(marker);
                if !body.is_empty() || !(0xD0..=0xD9).contains(&marker) && marker != 0x01 {
                    out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
                    out.extend_from_slice(body);
                }
            }
        }
    }
    out
}

// --- JPEG EXIF (APP1 TIFF) -------------------------------------------------
//
// Details-tab fields with a real EXIF home: Title (`XPTitle`
// 0x9C9B, legacy `ImageDescription` 0x010E), Artist (`XPAuthor`
// 0x9C9D, legacy `Artist` 0x013B), Year (`DateTimeOriginal`
// 0x9003 in the Exif IFD; `CreateDate` 0x9004 is read as a
// fallback and removed with it — IFD0 `DateTime` is a
// modification stamp, not a capture year, so it is neither read
// nor written as Year), and Comment (`XPComment` 0x9C9C,
// `UserComment` 0x9286 read fallback, COM segment kept in sync).
// Album/Track/Genre/Composer have no EXIF equivalent and are
// refused per-file, never mapped onto keywords or other tags.
//
// Editing rebuilds the TIFF directory graph (IFD0 chain, Exif /
// GPS / Interop sub-IFDs, `SubIFDs`, thumbnail and strip/tile
// blobs) with recomputed offsets; every unmanaged entry value is
// copied byte-exact. Shapes that cannot be preserved honestly —
// BigTIFF, MakerNote (internal offsets), unknown field types,
// pointer/blob tags without their counts, cycles or shared IFDs,
// duplicate EXIF APP1 segments, a rebuilt segment past the JPEG
// APP1 size limit — are refused before anything is written. A
// corrupt EXIF segment does not block a Comment-only edit (COM
// still updates, the segment is left untouched) and reads fall
// back to COM, matching the pre-EXIF behaviour.

const EXIF_TAG_IMAGE_DESCRIPTION: u16 = 0x010E;
const EXIF_TAG_ARTIST: u16 = 0x013B;
const EXIF_TAG_XP_TITLE: u16 = 0x9C9B;
const EXIF_TAG_XP_COMMENT: u16 = 0x9C9C;
const EXIF_TAG_XP_AUTHOR: u16 = 0x9C9D;
const EXIF_TAG_DATE_TIME_ORIGINAL: u16 = 0x9003;
const EXIF_TAG_CREATE_DATE: u16 = 0x9004;
const EXIF_TAG_USER_COMMENT: u16 = 0x9286;
const EXIF_TAG_EXIF_IFD: u16 = 0x8769;
/// Largest EXIF TIFF payload that fits a JPEG APP1 segment
/// (64 KiB length field minus length bytes and `Exif\0\0`).
const MAX_EXIF_TIFF_BYTES: usize = 65_533 - 6;

fn tiff_type_size(ty: u16) -> Option<usize> {
    match ty {
        1 | 2 | 6 | 7 => Some(1), // BYTE ASCII SBYTE UNDEFINED
        3 | 8 => Some(2),         // SHORT SSHORT
        4 | 9 | 11 => Some(4),    // LONG SLONG FLOAT
        5 | 10 | 12 => Some(8),   // RATIONAL SRATIONAL DOUBLE
        13 => Some(4),            // IFD
        _ => None,
    }
}

fn tiff_u16(data: &[u8], off: usize, little: bool) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(if little {
        u16::from_le_bytes([b[0], b[1]])
    } else {
        u16::from_be_bytes([b[0], b[1]])
    })
}

fn tiff_u32(data: &[u8], off: usize, little: bool) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(if little {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    } else {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    })
}

fn tiff_put_u16(out: &mut [u8], off: usize, v: u16, little: bool) {
    let b = if little {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    };
    out[off..off + 2].copy_from_slice(&b);
}

fn tiff_put_u32(out: &mut [u8], off: usize, v: u32, little: bool) {
    let b = if little {
        v.to_le_bytes()
    } else {
        v.to_be_bytes()
    };
    out[off..off + 4].copy_from_slice(&b);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TiffData {
    /// Raw value bytes (`count * type_size` long), copied verbatim.
    Value(Vec<u8>),
    /// Sub-IFD pointer(s): indices into `TiffDoc::ifds`.
    Pointers(Vec<usize>),
    /// Offset-to-blob entry (thumbnail / strips / tiles): the
    /// blob bytes, relocated on write. The paired byte-count
    /// entry stays a plain `Value`.
    Blobs(Vec<Vec<u8>>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TiffEntry {
    tag: u16,
    ty: u16,
    count: u32,
    data: TiffData,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct TiffIfd {
    entries: Vec<TiffEntry>,
    next: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TiffDoc {
    little: bool,
    /// `ifds[0]` is IFD0; sub-IFDs and chain IFDs follow.
    ifds: Vec<TiffIfd>,
}

impl TiffDoc {
    fn exif_ifd_index(&self) -> Option<usize> {
        self.ifds.first()?.entries.iter().find_map(|e| {
            if e.tag == EXIF_TAG_EXIF_IFD {
                if let TiffData::Pointers(targets) = &e.data {
                    return targets.first().copied();
                }
            }
            None
        })
    }

    fn ensure_exif_ifd(&mut self) -> usize {
        if let Some(idx) = self.exif_ifd_index() {
            return idx;
        }
        self.ifds.push(TiffIfd::default());
        let idx = self.ifds.len() - 1;
        tiff_set_entry(
            &mut self.ifds[0],
            TiffEntry {
                tag: EXIF_TAG_EXIF_IFD,
                ty: 4,
                count: 1,
                data: TiffData::Pointers(vec![idx]),
            },
        );
        idx
    }
}

fn tiff_entry<'a>(ifd: &'a TiffIfd, tag: u16) -> Option<&'a TiffEntry> {
    ifd.entries.iter().find(|e| e.tag == tag)
}

/// First non-empty value among duplicate entries for a
/// managed tag. A duplicate whose first copy is empty (or
/// the wrong type) must not shadow a later copy carrying
/// the real value: reads, seeding and the comments-strip
/// gate all go through here, and the apply path's
/// set/remove already collapse every duplicate, so a
/// strip that sees the value really removes all copies.
fn tiff_first_value(
    ifd: &TiffIfd,
    tag: u16,
    value: fn(&TiffEntry) -> Option<String>,
) -> Option<String> {
    ifd.entries.iter().filter(|e| e.tag == tag).find_map(value)
}

fn tiff_set_entry(ifd: &mut TiffIfd, entry: TiffEntry) {
    ifd.entries.retain(|e| e.tag != entry.tag);
    ifd.entries.push(entry);
}

fn tiff_remove_entry(ifd: &mut TiffIfd, tag: u16) {
    ifd.entries.retain(|e| e.tag != tag);
}

struct TiffParser<'a> {
    data: &'a [u8],
    little: bool,
    /// Standalone TIFF file (vs a JPEG EXIF segment): larger
    /// structural caps, TIFF-named refusals, and overlapping
    /// directory/value/blob regions refused, since a whole
    /// file's strips must relocate exactly.
    standalone: bool,
    visited: Vec<usize>,
    ifds: Vec<TiffIfd>,
    /// Total entry/blob bytes copied out of the segment.
    /// Entries may all point at the same large value, so
    /// without a budget a 64 KiB segment amplifies into
    /// gigabytes of retained copies (1024 entries x 32 IFDs).
    copied_bytes: usize,
    total_entries: usize,
    /// (start, end) of every directory / external value /
    /// blob region, for the standalone overlap check.
    regions: Vec<(usize, usize)>,
}

impl TiffParser<'_> {
    fn charge_copied(&mut self, bytes: usize) -> PropertiesResult<()> {
        self.copied_bytes = self.copied_bytes.saturating_add(bytes);
        // Legit values/blobs partition the segment; 8x plus
        // slack is generous for shared/overlapping values.
        if self.copied_bytes > self.data.len().saturating_mul(8).saturating_add(4096) {
            return Err(self.invalid("entry value bytes budget exceeded"));
        }
        Ok(())
    }

    fn invalid(&self, what: &str) -> PropertiesError {
        if self.standalone {
            PropertiesError::Invalid(format!("corrupt TIFF: {what}"))
        } else {
            PropertiesError::Invalid(format!("corrupt EXIF: {what}"))
        }
    }

    fn name(&self) -> &'static str {
        if self.standalone {
            "TIFF"
        } else {
            "JPEG EXIF"
        }
    }

    /// Decode a SHORT/LONG entry's raw bytes into integers.
    fn decode_ints(&self, ty: u16, bytes: &[u8]) -> PropertiesResult<Vec<u64>> {
        let mut out = Vec::new();
        match ty {
            3 => {
                for pair in bytes.chunks_exact(2) {
                    out.push(if self.little {
                        u16::from_le_bytes([pair[0], pair[1]]) as u64
                    } else {
                        u16::from_be_bytes([pair[0], pair[1]]) as u64
                    });
                }
            }
            4 => {
                for quad in bytes.chunks_exact(4) {
                    out.push(if self.little {
                        u32::from_le_bytes([quad[0], quad[1], quad[2], quad[3]]) as u64
                    } else {
                        u32::from_be_bytes([quad[0], quad[1], quad[2], quad[3]]) as u64
                    });
                }
            }
            _ => {
                return Err(self.invalid("offset entry is not SHORT/LONG"));
            }
        }
        Ok(out)
    }

    /// Parse one IFD plus its sub-IFDs; returns (index, next offset).
    fn parse_ifd(&mut self, offset: usize, depth: usize) -> PropertiesResult<(usize, usize)> {
        if depth > 8 {
            return Err(self.invalid("sub-IFD nesting too deep"));
        }
        if offset < 8 || offset >= self.data.len() {
            return Err(self.invalid("IFD offset out of bounds"));
        }
        if self.visited.contains(&offset) {
            return Err(self.invalid("IFD cycle or shared IFD"));
        }
        if self.ifds.len() >= if self.standalone { 1024 } else { 32 } {
            return Err(self.invalid("too many IFDs"));
        }
        self.visited.push(offset);
        let count = tiff_u16(self.data, offset, self.little)
            .ok_or_else(|| self.invalid("truncated IFD"))? as usize;
        if count > if self.standalone { 4096 } else { 1024 } {
            return Err(self.invalid("implausible IFD entry count"));
        }
        self.total_entries = self.total_entries.saturating_add(count);
        if self.standalone && self.total_entries > 262_144 {
            return Err(self.invalid("too many IFD entries in total"));
        }
        if self.standalone {
            self.regions.push((offset, offset + 2 + count * 12 + 4));
        }
        let entries_at = offset + 2;
        let next_at = entries_at + count * 12;
        let next_offset = tiff_u32(self.data, next_at, self.little)
            .ok_or_else(|| self.invalid("truncated IFD"))? as usize;

        // Raw entries with resolved value bytes first, so blob
        // pairs can find their byte-count entry in any order.
        struct Raw {
            tag: u16,
            ty: u16,
            count: u32,
            bytes: Vec<u8>,
        }
        let mut raw: Vec<Raw> = Vec::with_capacity(count);
        for i in 0..count {
            let at = entries_at + i * 12;
            let tag = tiff_u16(self.data, at, self.little).unwrap();
            let ty = tiff_u16(self.data, at + 2, self.little).unwrap();
            let n = tiff_u32(self.data, at + 4, self.little).unwrap();
            if tag == 0x927C {
                return Err(PropertiesError::Unsupported(format!(
                    "{} MakerNote (internal offsets cannot be preserved); \
                     refusing to rewrite",
                    self.name()
                )));
            }
            if self.standalone && tag == 0x0120 {
                // FreeOffsets: describes free space, whose
                // offsets a rebuild invalidates.
                return Err(PropertiesError::Unsupported(
                    "TIFF FreeOffsets (free-space offsets cannot be preserved); \
                     refusing to rewrite"
                        .to_string(),
                ));
            }
            let unit = tiff_type_size(ty).ok_or_else(|| {
                PropertiesError::Unsupported(format!(
                    "{} field type {ty} (tag 0x{tag:04X}); refusing to rewrite",
                    self.name()
                ))
            })?;
            let total = (n as usize)
                .checked_mul(unit)
                .filter(|t| *t <= self.data.len())
                .ok_or_else(|| self.invalid("entry value size out of bounds"))?;
            self.charge_copied(total)?;
            let bytes = if total <= 4 {
                self.data[at + 8..at + 8 + total].to_vec()
            } else {
                let value_at = tiff_u32(self.data, at + 8, self.little).unwrap() as usize;
                if value_at < 8 {
                    return Err(self.invalid("entry value offset inside TIFF header"));
                }
                if self.standalone {
                    self.regions.push((value_at, value_at + total));
                }
                self.data
                    .get(value_at..value_at + total)
                    .ok_or_else(|| self.invalid("entry value out of bounds"))?
                    .to_vec()
            };
            raw.push(Raw {
                tag,
                ty,
                count: n,
                bytes,
            });
        }

        // Reserve this IFD's slot before recursing into sub-IFDs.
        self.ifds.push(TiffIfd::default());
        let index = self.ifds.len() - 1;

        const POINTER_TAGS: [u16; 4] = [0x8769, 0x8825, 0xA005, 0x014A];
        const BLOB_PAIRS: [(u16, u16); 3] = [(0x0201, 0x0202), (0x0111, 0x0117), (0x0144, 0x0145)];
        let mut entries: Vec<TiffEntry> = Vec::with_capacity(count);
        let mut seen_structural: Vec<u16> = Vec::new();
        for entry in &raw {
            if POINTER_TAGS.contains(&entry.tag)
                || BLOB_PAIRS.iter().any(|(off_tag, _)| *off_tag == entry.tag)
            {
                if seen_structural.contains(&entry.tag) {
                    return Err(self.invalid("duplicate pointer/blob entry"));
                }
                seen_structural.push(entry.tag);
            }
            if POINTER_TAGS.contains(&entry.tag) {
                if entry.ty != 4 {
                    return Err(self.invalid("sub-IFD pointer is not LONG"));
                }
                let offsets = self.decode_ints(entry.ty, &entry.bytes)?;
                if entry.tag != 0x014A && offsets.len() != 1 {
                    return Err(self.invalid("sub-IFD pointer count is not 1"));
                }
                let mut targets = Vec::new();
                for off in offsets {
                    if off == 0 {
                        continue; // zero pointer: no sub-IFD
                    }
                    let (target, chain_next) = self.parse_ifd(off as usize, depth + 1)?;
                    targets.push(target);
                    // A sub-IFD with a chain: keep following it.
                    let mut prev = target;
                    let mut next = chain_next;
                    while next != 0 {
                        let (chained, following) = self.parse_ifd(next, depth + 1)?;
                        self.ifds[prev].next = Some(chained);
                        prev = chained;
                        next = following;
                    }
                }
                if !targets.is_empty() {
                    entries.push(TiffEntry {
                        tag: entry.tag,
                        ty: 4,
                        count: targets.len() as u32,
                        data: TiffData::Pointers(targets),
                    });
                }
            } else if let Some((_, counts_tag)) =
                BLOB_PAIRS.iter().find(|(off_tag, _)| *off_tag == entry.tag)
            {
                let counts_entry = raw
                    .iter()
                    .find(|r| r.tag == *counts_tag)
                    .ok_or_else(|| self.invalid("blob offsets without byte counts"))?;
                let offsets = self.decode_ints(entry.ty, &entry.bytes)?;
                let sizes = self.decode_ints(counts_entry.ty, &counts_entry.bytes)?;
                if offsets.len() != sizes.len() || offsets.is_empty() {
                    return Err(self.invalid("blob offset/count mismatch"));
                }
                let mut blobs = Vec::with_capacity(offsets.len());
                for (off, size) in offsets.iter().zip(&sizes) {
                    let (off, size) = (*off as usize, *size as usize);
                    if off < 8 {
                        return Err(self.invalid("blob offset inside TIFF header"));
                    }
                    if self.standalone && size > 0 {
                        self.regions.push((off, off + size));
                    }
                    let blob = self
                        .data
                        .get(off..off + size)
                        .ok_or_else(|| self.invalid("blob out of bounds"))?;
                    self.charge_copied(size)?;
                    blobs.push(blob.to_vec());
                }
                entries.push(TiffEntry {
                    tag: entry.tag,
                    ty: entry.ty,
                    count: blobs.len() as u32,
                    data: TiffData::Blobs(blobs),
                });
            } else {
                entries.push(TiffEntry {
                    tag: entry.tag,
                    ty: entry.ty,
                    count: entry.count,
                    data: TiffData::Value(entry.bytes.clone()),
                });
            }
        }
        self.ifds[index].entries = entries;
        Ok((index, next_offset))
    }

    fn parse_chain(&mut self, mut offset: usize) -> PropertiesResult<usize> {
        let (first, mut next) = self.parse_ifd(offset, 0)?;
        let mut prev = first;
        while next != 0 {
            offset = next;
            let (chained, following) = self.parse_ifd(offset, 0)?;
            self.ifds[prev].next = Some(chained);
            prev = chained;
            next = following;
        }
        Ok(first)
    }
}

fn parse_tiff(data: &[u8]) -> PropertiesResult<TiffDoc> {
    parse_tiff_inner(data, false)
}

/// Standalone TIFF file: same graph parser, larger caps and
/// the overlap check (identical shared ranges are allowed —
/// deduplicated values/strips — partial overlaps are not).
fn parse_tiff_standalone(data: &[u8]) -> PropertiesResult<TiffDoc> {
    parse_tiff_inner(data, true)
}

fn parse_tiff_inner(data: &[u8], standalone: bool) -> PropertiesResult<TiffDoc> {
    let kind = if standalone { "TIFF" } else { "EXIF" };
    if data.len() < 8 {
        return Err(PropertiesError::Invalid(format!(
            "corrupt {kind}: truncated TIFF header"
        )));
    }
    let little = match &data[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => {
            return Err(PropertiesError::Invalid(format!(
                "corrupt {kind}: bad TIFF byte order"
            )))
        }
    };
    match tiff_u16(data, 2, little) {
        Some(42) => {}
        Some(43) => {
            return Err(PropertiesError::Unsupported(if standalone {
                "BigTIFF; refusing to rewrite".to_string()
            } else {
                "BigTIFF EXIF; refusing to rewrite EXIF".to_string()
            }))
        }
        _ => {
            return Err(PropertiesError::Invalid(format!(
                "corrupt {kind}: bad TIFF magic"
            )))
        }
    }
    let ifd0_at = tiff_u32(data, 4, little).unwrap() as usize;
    if ifd0_at == 0 {
        return Ok(TiffDoc {
            little,
            ifds: vec![TiffIfd::default()],
        });
    }
    let mut parser = TiffParser {
        data,
        little,
        standalone,
        visited: Vec::new(),
        ifds: Vec::new(),
        copied_bytes: 0,
        total_entries: 0,
        regions: Vec::new(),
    };
    parser.parse_chain(ifd0_at)?;
    if standalone {
        // No region may touch the 8-byte header or partially
        // overlap another region. Identical ranges (shared /
        // deduplicated values or strips) copy out safely.
        let mut regions = parser.regions.clone();
        regions.sort_unstable();
        let mut widest: Option<(usize, usize)> = None;
        for region in regions {
            if region.0 < 8 {
                return Err(PropertiesError::Invalid(
                    "corrupt TIFF: region overlaps the TIFF header".to_string(),
                ));
            }
            if let Some(prev) = widest {
                if region.0 < prev.1 && region != prev {
                    return Err(PropertiesError::Unsupported(
                        "TIFF with overlapping directory/value/strip regions; \
                         refusing to rewrite"
                            .to_string(),
                    ));
                }
            }
            if widest.map(|w| region.1 > w.1).unwrap_or(true) {
                widest = Some(region);
            }
        }
    }
    Ok(TiffDoc {
        little,
        ifds: parser.ifds,
    })
}

fn serialize_tiff(doc: &TiffDoc) -> PropertiesResult<Vec<u8>> {
    serialize_tiff_capped(doc, MAX_EXIF_TIFF_BYTES, true)
}

/// Serialize with a caller-named cap (WebP `EXIF` chunk body:
/// no 64 KiB segment limit, but the rewrite cap still refuses
/// by name past it).
fn serialize_tiff_with_limit(
    doc: &TiffDoc,
    max_bytes: usize,
    what: &str,
    limit_name: &str,
) -> PropertiesResult<Vec<u8>> {
    serialize_tiff_inner(doc, max_bytes, |offset| {
        format!("{what} would grow to {offset} bytes, past {limit_name}")
    })
}

/// Rebuild a TIFF graph. Only IFDs reachable from IFD0 are
/// written (a stripped Exif/GPS pointer must not leave its
/// bytes behind as an orphan), and SHORT strip/tile offset
/// entries are promoted to LONG when the rebuilt file would
/// push a blob past the SHORT range.
fn serialize_tiff_capped(doc: &TiffDoc, cap: usize, exif: bool) -> PropertiesResult<Vec<u8>> {
    serialize_tiff_inner(doc, cap, |offset| {
        if exif {
            format!("JPEG EXIF would grow to {offset} bytes, past the APP1 segment limit")
        } else {
            format!("TIFF would grow to {offset} bytes, past the rewrite limit")
        }
    })
}

fn serialize_tiff_inner(
    doc: &TiffDoc,
    cap: usize,
    over_limit: impl Fn(usize) -> String,
) -> PropertiesResult<Vec<u8>> {
    let little = doc.little;
    // Prune unreachable IFDs, remapping pointer/next indices.
    let mut reachable = vec![false; doc.ifds.len()];
    let mut stack = vec![0usize];
    while let Some(i) = stack.pop() {
        if i >= doc.ifds.len() || reachable[i] {
            continue;
        }
        reachable[i] = true;
        if let Some(next) = doc.ifds[i].next {
            stack.push(next);
        }
        for entry in &doc.ifds[i].entries {
            if let TiffData::Pointers(targets) = &entry.data {
                stack.extend(targets.iter().copied());
            }
        }
    }
    let mut remap = vec![usize::MAX; doc.ifds.len()];
    let mut ifds: Vec<TiffIfd> = Vec::new();
    for (i, ifd) in doc.ifds.iter().enumerate() {
        if reachable[i] {
            remap[i] = ifds.len();
            ifds.push(ifd.clone());
        }
    }
    for ifd in &mut ifds {
        ifd.next = ifd.next.map(|n| remap[n]);
        for entry in &mut ifd.entries {
            if let TiffData::Pointers(targets) = &mut entry.data {
                for target in targets.iter_mut() {
                    *target = remap[*target];
                }
            }
        }
        // Entries sorted by tag (TIFF order), stable for duplicates.
        ifd.entries.sort_by_key(|e| e.tag);
    }
    // Promote SHORT blob-offset entries when the output will
    // exceed the SHORT offset range (standalone TIFF only in
    // practice; the EXIF cap is below 64 KiB). The estimate
    // is an upper bound on layout size before promotion.
    let estimated: usize = 8 + ifds
        .iter()
        .map(|ifd| {
            2 + ifd.entries.len() * 12
                + 4
                + ifd
                    .entries
                    .iter()
                    .map(|e| match &e.data {
                        TiffData::Value(bytes) => bytes.len() + 2,
                        TiffData::Pointers(t) => t.len() * 4 + 2,
                        TiffData::Blobs(blobs) => {
                            blobs.len() * 4 + 2 + blobs.iter().map(|b| b.len() + 2).sum::<usize>()
                        }
                    })
                    .sum::<usize>()
        })
        .sum::<usize>();
    if estimated > u16::MAX as usize {
        for ifd in &mut ifds {
            for entry in &mut ifd.entries {
                if entry.ty == 3 && matches!(entry.data, TiffData::Blobs(_)) {
                    entry.ty = 4;
                }
            }
        }
    }
    let align = |off: usize| off + (off % 2);
    let encoded_len = |entry: &TiffEntry| -> usize {
        match &entry.data {
            TiffData::Value(bytes) => bytes.len(),
            TiffData::Pointers(targets) => targets.len() * 4,
            TiffData::Blobs(blobs) => blobs.len() * tiff_type_size(entry.ty).unwrap_or(4),
        }
    };
    // Layout: header, then each IFD followed by its external
    // value data and blobs, all word-aligned.
    let mut ifd_offsets: Vec<usize> = Vec::with_capacity(ifds.len());
    let mut data_offsets: Vec<Vec<Option<usize>>> = Vec::with_capacity(ifds.len());
    let mut blob_offsets: Vec<Vec<Vec<usize>>> = Vec::with_capacity(ifds.len());
    let mut offset = 8usize;
    for ifd in &ifds {
        offset = align(offset);
        ifd_offsets.push(offset);
        offset += 2 + ifd.entries.len() * 12 + 4;
        let mut entry_data = Vec::with_capacity(ifd.entries.len());
        let mut entry_blobs = Vec::with_capacity(ifd.entries.len());
        for entry in &ifd.entries {
            if encoded_len(entry) > 4 {
                offset = align(offset);
                entry_data.push(Some(offset));
                offset += encoded_len(entry);
            } else {
                entry_data.push(None);
            }
            let mut blobs_at = Vec::new();
            if let TiffData::Blobs(blobs) = &entry.data {
                for blob in blobs {
                    offset = align(offset);
                    blobs_at.push(offset);
                    offset += blob.len();
                }
            }
            entry_blobs.push(blobs_at);
        }
        data_offsets.push(entry_data);
        blob_offsets.push(entry_blobs);
    }
    if offset > cap {
        return Err(PropertiesError::Unsupported(over_limit(offset)));
    }
    let mut out = vec![0u8; offset];
    out[0..2].copy_from_slice(if little { b"II" } else { b"MM" });
    tiff_put_u16(&mut out, 2, 42, little);
    tiff_put_u32(&mut out, 4, ifd_offsets[0] as u32, little);
    for (i, ifd) in ifds.iter().enumerate() {
        let at = ifd_offsets[i];
        tiff_put_u16(&mut out, at, ifd.entries.len() as u16, little);
        for (j, entry) in ifd.entries.iter().enumerate() {
            let entry_at = at + 2 + j * 12;
            let count = match &entry.data {
                TiffData::Value(bytes) => {
                    (bytes.len() / tiff_type_size(entry.ty).unwrap_or(1)) as u32
                }
                TiffData::Pointers(targets) => targets.len() as u32,
                TiffData::Blobs(blobs) => blobs.len() as u32,
            };
            tiff_put_u16(&mut out, entry_at, entry.tag, little);
            tiff_put_u16(&mut out, entry_at + 2, entry.ty, little);
            tiff_put_u32(&mut out, entry_at + 4, count, little);
            // Encoded value bytes (offsets resolved).
            let mut encoded: Vec<u8> = Vec::with_capacity(encoded_len(entry));
            match &entry.data {
                TiffData::Value(bytes) => encoded.extend_from_slice(bytes),
                TiffData::Pointers(targets) => {
                    for target in targets {
                        let v = ifd_offsets[*target] as u32;
                        encoded.extend_from_slice(&if little {
                            v.to_le_bytes()
                        } else {
                            v.to_be_bytes()
                        });
                    }
                }
                TiffData::Blobs(_) => {
                    for blob_at in &blob_offsets[i][j] {
                        if entry.ty == 3 {
                            let v = *blob_at as u16;
                            encoded.extend_from_slice(&if little {
                                v.to_le_bytes()
                            } else {
                                v.to_be_bytes()
                            });
                        } else {
                            let v = *blob_at as u32;
                            encoded.extend_from_slice(&if little {
                                v.to_le_bytes()
                            } else {
                                v.to_be_bytes()
                            });
                        }
                    }
                }
            }
            match data_offsets[i][j] {
                None => {
                    out[entry_at + 8..entry_at + 8 + encoded.len()].copy_from_slice(&encoded);
                }
                Some(data_at) => {
                    tiff_put_u32(&mut out, entry_at + 8, data_at as u32, little);
                    out[data_at..data_at + encoded.len()].copy_from_slice(&encoded);
                }
            }
            if let TiffData::Blobs(blobs) = &entry.data {
                for (blob, blob_at) in blobs.iter().zip(&blob_offsets[i][j]) {
                    out[*blob_at..*blob_at + blob.len()].copy_from_slice(blob);
                }
            }
        }
        let next = ifd.next.map(|n| ifd_offsets[n] as u32).unwrap_or(0);
        tiff_put_u32(&mut out, at + 2 + ifd.entries.len() * 12, next, little);
    }
    Ok(out)
}

fn tiff_ascii_value(entry: &TiffEntry) -> Option<String> {
    if entry.ty != 2 {
        return None;
    }
    if let TiffData::Value(bytes) = &entry.data {
        let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        // TIFF ASCII is nominally 7-bit, but UTF-8 in ASCII
        // tags is widespread; decode it when valid instead of
        // mangling it byte-wise.
        let text: String = match std::str::from_utf8(&bytes[..end]) {
            Ok(s) => s.to_string(),
            Err(_) => bytes[..end].iter().map(|b| *b as char).collect(),
        };
        let text = text.trim().to_string();
        if !text.is_empty() {
            return Some(text);
        }
    }
    None
}

fn tiff_xp_value(entry: &TiffEntry) -> Option<String> {
    if entry.ty != 1 && entry.ty != 7 {
        return None;
    }
    if let TiffData::Value(bytes) = &entry.data {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|u| *u != 0)
            .collect();
        let text = String::from_utf16_lossy(&units).trim().to_string();
        if !text.is_empty() {
            return Some(text);
        }
    }
    None
}

fn tiff_user_comment_value(entry: &TiffEntry) -> Option<String> {
    if entry.ty != 7 {
        return None;
    }
    if let TiffData::Value(bytes) = &entry.data {
        if bytes.len() < 8 {
            return None;
        }
        let (charset, rest) = bytes.split_at(8);
        let text = if charset == b"ASCII\0\0\0" {
            rest.iter()
                .take_while(|b| **b != 0)
                .map(|b| *b as char)
                .collect::<String>()
        } else if charset == b"UNICODE\0" {
            let units: Vec<u16> = rest
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .take_while(|u| *u != 0)
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            return None; // JIS / undefined charset: not guessed
        };
        let text = text.trim().to_string();
        if !text.is_empty() {
            return Some(text);
        }
    }
    None
}

fn tiff_ascii_entry(tag: u16, value: &str) -> TiffEntry {
    let mut bytes = value.as_bytes().to_vec();
    bytes.push(0);
    TiffEntry {
        tag,
        ty: 2,
        count: bytes.len() as u32,
        data: TiffData::Value(bytes),
    }
}

fn tiff_xp_entry(tag: u16, value: &str) -> TiffEntry {
    let mut bytes = Vec::with_capacity(value.len() * 2 + 2);
    for unit in value.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&[0, 0]);
    TiffEntry {
        tag,
        ty: 1,
        count: bytes.len() as u32,
        data: TiffData::Value(bytes),
    }
}

fn exif_days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parse an EXIF `YYYY:MM:DD HH:MM:SS` stamp. Returns
/// (year, month, day, hour, minute, second) with invalid
/// month/day/time components zeroed rather than guessed.
fn parse_exif_stamp(text: &str) -> Option<(u32, u32, u32, u32, u32, u32)> {
    let b = text.as_bytes();
    if b.len() < 10 || b[4] != b':' || b[7] != b':' {
        return None;
    }
    let num = |from: usize, to: usize| -> Option<u32> {
        let slice = text.get(from..to)?;
        if slice.bytes().all(|c| c.is_ascii_digit()) {
            slice.parse().ok()
        } else {
            None
        }
    };
    let year = num(0, 4)?;
    if year == 0 {
        return None; // 0000:... placeholder stamp
    }
    let month = num(5, 7).unwrap_or(0);
    let day = num(8, 10).unwrap_or(0);
    let (month, day) =
        if (1..=12).contains(&month) && day >= 1 && day <= exif_days_in_month(year, month) {
            (month, day)
        } else {
            (0, 0)
        };
    let (hour, minute, second) = if b.len() >= 19 && b[13] == b':' && b[16] == b':' {
        let h = num(11, 13).unwrap_or(0);
        let m = num(14, 16).unwrap_or(0);
        let s = num(17, 19).unwrap_or(0);
        if h < 24 && m < 60 && s < 60 {
            (h, m, s)
        } else {
            (0, 0, 0)
        }
    } else {
        (0, 0, 0)
    };
    Some((year, month, day, hour, minute, second))
}

fn exif_year_value(doc: &TiffDoc) -> Option<String> {
    let exif = &doc.ifds[doc.exif_ifd_index()?];
    for tag in [EXIF_TAG_DATE_TIME_ORIGINAL, EXIF_TAG_CREATE_DATE] {
        // Duplicate stamps: first parseable copy wins, an
        // empty/unparseable first copy shadows nothing.
        let stamp = exif
            .entries
            .iter()
            .filter(|e| e.tag == tag)
            .filter_map(tiff_ascii_value)
            .find(|stamp| parse_exif_stamp(stamp).is_some());
        if let Some(stamp) = stamp {
            if let Some((year, month, day, ..)) = parse_exif_stamp(&stamp) {
                return Some(if month == 0 {
                    format!("{year:04}")
                } else {
                    format!("{year:04}-{month:02}-{day:02}")
                });
            }
        }
    }
    None
}

/// Remove every entry carrying one of `tags` from every IFD
/// except `keep` (or all IFDs when `keep` is `None`).
/// Managed tags are only read from their canonical IFD
/// (IFD0, or the Exif sub-IFD for UserComment/stamps), but
/// a copy sitting in the IFD0 chain (IFD1), a GPS/interop
/// sub-IFD, or any other IFD is still a copy of the field
/// other readers may surface: an edit or strip that claims
/// the field replaced/removed must not leave it behind.
/// Unmanaged entries everywhere stay byte-exact.
fn tiff_purge_managed(doc: &mut TiffDoc, tags: &[u16], keep: Option<usize>) {
    for (idx, ifd) in doc.ifds.iter_mut().enumerate() {
        if Some(idx) == keep {
            continue;
        }
        ifd.entries.retain(|e| !tags.contains(&e.tag));
    }
}

/// Build an EXIF/TIFF `YYYY:MM:DD HH:MM:SS` stamp from a
/// `YYYY[-MM[-DD]]` Year edit. Missing month/day and the time
/// of day are preserved from the existing stamp (day clamped
/// into a shorter month); a fresh stamp starts Jan 1, 00:00:00.
fn tiff_year_stamp(
    existing: Option<(u32, u32, u32, u32, u32, u32)>,
    value: &str,
    format: &str,
) -> PropertiesResult<String> {
    let parts: Vec<&str> = value.split('-').collect();
    let parse_part = |s: &str, digits: usize| -> Option<u32> {
        if s.len() == digits && s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    let invalid = || {
        PropertiesError::Invalid(format!(
            "Year for {format} must be YYYY[-MM[-DD]] with a real date, got {value:?}"
        ))
    };
    if parts.len() > 3 {
        return Err(invalid());
    }
    let year = parse_part(parts[0], 4)
        .filter(|y| *y >= 1)
        .ok_or_else(invalid)?;
    let month = match parts.get(1) {
        Some(s) => parse_part(s, 2)
            .filter(|m| (1..=12).contains(m))
            .ok_or_else(invalid)?,
        None => existing.map(|e| e.1).filter(|m| *m != 0).unwrap_or(1),
    };
    let max_day = exif_days_in_month(year, month);
    let day = match parts.get(2) {
        Some(s) => parse_part(s, 2)
            .filter(|d| *d >= 1 && *d <= max_day)
            .ok_or_else(invalid)?,
        None => existing
            .map(|e| e.2)
            .filter(|d| *d != 0)
            .unwrap_or(1)
            .min(max_day),
    };
    let (hour, minute, second) = existing.map(|e| (e.3, e.4, e.5)).unwrap_or((0, 0, 0));
    Ok(format!(
        "{year:04}:{month:02}:{day:02} {hour:02}:{minute:02}:{second:02}"
    ))
}

/// Apply Title/Artist/Year/Comment edits to a parsed EXIF doc.
fn apply_exif_edits(doc: &mut TiffDoc, edits: &[TagEdit], format: &str) -> PropertiesResult<()> {
    for edit in edits {
        match (edit.field, &edit.value) {
            (TagField::Title, Some(value)) => {
                let ifd0 = &mut doc.ifds[0];
                tiff_set_entry(ifd0, tiff_xp_entry(EXIF_TAG_XP_TITLE, value));
                if value.is_ascii() {
                    tiff_set_entry(ifd0, tiff_ascii_entry(EXIF_TAG_IMAGE_DESCRIPTION, value));
                } else {
                    // No ASCII legacy form: drop the stale one
                    // rather than leave a conflicting title.
                    tiff_remove_entry(ifd0, EXIF_TAG_IMAGE_DESCRIPTION);
                }
                tiff_purge_managed(
                    doc,
                    &[EXIF_TAG_XP_TITLE, EXIF_TAG_IMAGE_DESCRIPTION],
                    Some(0),
                );
            }
            (TagField::Title, None) => {
                tiff_purge_managed(doc, &[EXIF_TAG_XP_TITLE, EXIF_TAG_IMAGE_DESCRIPTION], None);
            }
            (TagField::Artist, Some(value)) => {
                let ifd0 = &mut doc.ifds[0];
                tiff_set_entry(ifd0, tiff_xp_entry(EXIF_TAG_XP_AUTHOR, value));
                if value.is_ascii() {
                    tiff_set_entry(ifd0, tiff_ascii_entry(EXIF_TAG_ARTIST, value));
                } else {
                    tiff_remove_entry(ifd0, EXIF_TAG_ARTIST);
                }
                tiff_purge_managed(doc, &[EXIF_TAG_XP_AUTHOR, EXIF_TAG_ARTIST], Some(0));
            }
            (TagField::Artist, None) => {
                tiff_purge_managed(doc, &[EXIF_TAG_XP_AUTHOR, EXIF_TAG_ARTIST], None);
            }
            (TagField::Comment, Some(value)) => {
                tiff_set_entry(&mut doc.ifds[0], tiff_xp_entry(EXIF_TAG_XP_COMMENT, value));
                // Drop every other comment spelling wherever
                // it sits (the Exif-IFD UserComment fallback
                // included) so none can shadow or resurrect
                // the comment.
                tiff_purge_managed(doc, &[EXIF_TAG_XP_COMMENT, EXIF_TAG_USER_COMMENT], Some(0));
            }
            (TagField::Comment, None) => {
                tiff_purge_managed(doc, &[EXIF_TAG_XP_COMMENT, EXIF_TAG_USER_COMMENT], None);
            }
            (TagField::Year, Some(value)) => {
                let existing = doc.exif_ifd_index().and_then(|exif| {
                    [EXIF_TAG_DATE_TIME_ORIGINAL, EXIF_TAG_CREATE_DATE]
                        .iter()
                        .find_map(|tag| {
                            doc.ifds[exif]
                                .entries
                                .iter()
                                .filter(|e| e.tag == *tag)
                                .filter_map(tiff_ascii_value)
                                .find_map(|s| parse_exif_stamp(&s))
                        })
                });
                let stamp = tiff_year_stamp(existing, value, &format!("{format} EXIF"))?;
                let exif = doc.ensure_exif_ifd();
                // CreateDate is the read fallback for the
                // same Year: keep an existing copy in step
                // rather than leaving the old stamp behind
                // for readers that prefer it.
                let had_create_date = doc.ifds[exif]
                    .entries
                    .iter()
                    .any(|e| e.tag == EXIF_TAG_CREATE_DATE);
                tiff_set_entry(
                    &mut doc.ifds[exif],
                    tiff_ascii_entry(EXIF_TAG_DATE_TIME_ORIGINAL, &stamp),
                );
                if had_create_date {
                    tiff_set_entry(
                        &mut doc.ifds[exif],
                        tiff_ascii_entry(EXIF_TAG_CREATE_DATE, &stamp),
                    );
                }
                tiff_purge_managed(
                    doc,
                    &[EXIF_TAG_DATE_TIME_ORIGINAL, EXIF_TAG_CREATE_DATE],
                    Some(exif),
                );
            }
            (TagField::Year, None) => {
                tiff_purge_managed(
                    doc,
                    &[EXIF_TAG_DATE_TIME_ORIGINAL, EXIF_TAG_CREATE_DATE],
                    None,
                );
            }
            _ => unreachable!("unsupported JPEG fields refused before EXIF edit"),
        }
    }
    Ok(())
}

fn jpeg_exif_segment_indices(segments: &[JpegSegment]) -> Vec<usize> {
    segments
        .iter()
        .enumerate()
        .filter(|(_, s)| {
            s.marker == 0xE1
                && s.body
                    .as_ref()
                    .map(|b| b.starts_with(b"Exif\0\0"))
                    .unwrap_or(false)
        })
        .map(|(i, _)| i)
        .collect()
}

fn edit_jpeg(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    for edit in edits {
        if matches!(
            edit.field,
            TagField::Album | TagField::Track | TagField::Genre | TagField::Composer
        ) {
            return Err(PropertiesError::Unsupported(format!(
                "JPEG {} editing (no EXIF equivalent; Title/Artist/Year/Comment are writable)",
                edit.field.label()
            )));
        }
    }
    let mut segments = parse_jpeg_segments(data)?;
    let exif_at = jpeg_exif_segment_indices(&segments);
    if exif_at.len() > 1 {
        return Err(PropertiesError::Unsupported(
            "JPEG with duplicate EXIF APP1 segments; refusing to guess which is authoritative"
                .to_string(),
        ));
    }
    let comment_only = edits.iter().all(|e| e.field == TagField::Comment);
    // Resolve the EXIF doc to rewrite, if any. Removal-only edits
    // on a file with no EXIF create nothing; a corrupt EXIF does
    // not block a Comment-only edit (COM path, segment untouched).
    let mut doc: Option<TiffDoc> = None;
    let mut create_segment = false;
    match exif_at.first() {
        Some(&i) => {
            let body = segments[i].body.as_ref().unwrap();
            match parse_tiff(&body[6..]) {
                Ok(parsed) => doc = Some(parsed),
                Err(e) => {
                    if !comment_only {
                        return Err(e);
                    }
                }
            }
        }
        None => {
            if edits.iter().any(|e| e.value.is_some()) {
                doc = Some(TiffDoc {
                    little: true,
                    ifds: vec![TiffIfd::default()],
                });
                create_segment = true;
            }
        }
    }
    if let Some(doc) = &mut doc {
        apply_exif_edits(doc, edits, "JPEG")?;
        let tiff = serialize_tiff(doc)?;
        let mut body = b"Exif\0\0".to_vec();
        body.extend_from_slice(&tiff);
        if create_segment {
            let insert_at = segments
                .iter()
                .position(|s| s.marker != 0xE0)
                .unwrap_or(segments.len());
            segments.insert(
                insert_at,
                JpegSegment {
                    marker: 0xE1,
                    body: Some(body),
                },
            );
        } else {
            segments[exif_at[0]].body = Some(body);
        }
    }
    // COM stays in sync with Comment edits.
    if let Some(edit) = edits.iter().find(|e| e.field == TagField::Comment) {
        segments.retain(|s| s.marker != 0xFE);
        if let Some(value) = &edit.value {
            if value.len() + 2 > u16::MAX as usize {
                return Err(PropertiesError::Invalid(
                    "JPEG comment exceeds segment size".to_string(),
                ));
            }
            let insert_at = segments
                .iter()
                .position(|s| s.marker != 0xE0)
                .unwrap_or(segments.len());
            segments.insert(
                insert_at,
                JpegSegment {
                    marker: 0xFE,
                    body: Some(value.as_bytes().to_vec()),
                },
            );
        }
    }
    Ok(write_jpeg(&segments))
}

fn read_jpeg_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let segments = parse_jpeg_segments(data)?;
    let mut title = None;
    let mut artist = None;
    let mut year = None;
    let mut comment = None;
    // First EXIF segment wins on read; a corrupt one falls back
    // to COM exactly as before EXIF editing existed.
    if let Some(&i) = jpeg_exif_segment_indices(&segments).first() {
        if let Ok(doc) = parse_tiff(&segments[i].body.as_ref().unwrap()[6..]) {
            let ifd0 = &doc.ifds[0];
            title = tiff_first_value(ifd0, EXIF_TAG_XP_TITLE, tiff_xp_value)
                .or_else(|| tiff_first_value(ifd0, EXIF_TAG_IMAGE_DESCRIPTION, tiff_ascii_value));
            artist = tiff_first_value(ifd0, EXIF_TAG_XP_AUTHOR, tiff_xp_value)
                .or_else(|| tiff_first_value(ifd0, EXIF_TAG_ARTIST, tiff_ascii_value));
            year = exif_year_value(&doc);
            comment = tiff_first_value(ifd0, EXIF_TAG_XP_COMMENT, tiff_xp_value);
            if comment.is_none() {
                if let Some(exif) = doc.exif_ifd_index() {
                    comment = tiff_first_value(
                        &doc.ifds[exif],
                        EXIF_TAG_USER_COMMENT,
                        tiff_user_comment_value,
                    );
                }
            }
        }
    }
    if comment.is_none() {
        for seg in &segments {
            if seg.marker == 0xFE {
                if let Some(body) = &seg.body {
                    let value = String::from_utf8_lossy(body).trim().to_string();
                    if !value.is_empty() {
                        comment = Some(value);
                        break;
                    }
                }
            }
        }
    }
    let mut fields = Vec::new();
    for (field, value) in [
        (TagField::Title, title),
        (TagField::Artist, artist),
        (TagField::Year, year),
        (TagField::Comment, comment),
    ] {
        if let Some(value) = value {
            fields.push((field, value));
        }
    }
    Ok(TagSet {
        format: TagFormat::Jpeg,
        fields,
    })
}

/// Largest EXIF TIFF payload the WebP editor will parse or
/// rebuild (a WebP `EXIF` chunk has no 64 KiB segment limit,
/// but an unbounded TIFF graph is still refused by name).
pub(crate) const MAX_WEBP_EXIF_BYTES: usize = 16 * 1024 * 1024;

/// Details fields from a bare TIFF payload (WebP `EXIF` chunk
/// body, no `Exif\0\0` prefix), same mapping as JPEG. `None`
/// when the payload is corrupt or past the size cap: reads
/// stay lenient and fall back to the other container. Values
/// are capped at `MAX_TAG_VALUE_CHARS` like the XMP and
/// GIF-comment read paths, so an oversized EXIF value cannot
/// reach the TagSet (or seed an XMP packet) unbounded; the
/// EXIF entry itself is only rewritten when its own field is
/// edited, so the cap never silently truncates it.
pub(crate) fn exif_tiff_fields(tiff: &[u8]) -> Option<Vec<(TagField, String)>> {
    if tiff.len() > MAX_WEBP_EXIF_BYTES {
        return None;
    }
    let doc = parse_tiff(tiff).ok()?;
    let ifd0 = &doc.ifds[0];
    let title = tiff_first_value(ifd0, EXIF_TAG_XP_TITLE, tiff_xp_value)
        .or_else(|| tiff_first_value(ifd0, EXIF_TAG_IMAGE_DESCRIPTION, tiff_ascii_value));
    let artist = tiff_first_value(ifd0, EXIF_TAG_XP_AUTHOR, tiff_xp_value)
        .or_else(|| tiff_first_value(ifd0, EXIF_TAG_ARTIST, tiff_ascii_value));
    let mut comment = tiff_first_value(ifd0, EXIF_TAG_XP_COMMENT, tiff_xp_value);
    if comment.is_none() {
        if let Some(exif) = doc.exif_ifd_index() {
            comment = tiff_first_value(
                &doc.ifds[exif],
                EXIF_TAG_USER_COMMENT,
                tiff_user_comment_value,
            );
        }
    }
    let mut fields = Vec::new();
    for (field, value) in [
        (TagField::Title, title),
        (TagField::Artist, artist),
        (TagField::Year, exif_year_value(&doc)),
        (TagField::Comment, comment),
    ] {
        if let Some(value) = value {
            let value = if value.chars().count() > MAX_TAG_VALUE_CHARS {
                value.chars().take(MAX_TAG_VALUE_CHARS).collect()
            } else {
                value
            };
            fields.push((field, value));
        }
    }
    Some(fields)
}

/// Whether a bare TIFF payload carries any comment entry
/// with a payload, judged by managed-entry presence across
/// the whole TIFF graph rather than by a decoded value in
/// the canonical IFD. A UserComment in an undefined/JIS
/// charset, a wrong-type XPComment, text after a leading
/// NUL unit, or a comment tag in the chain/another sub-IFD
/// all decode to nothing on read, but the bytes are still
/// a comment a strip must not claim removed while they
/// survive. `None` when the payload is corrupt or past the
/// size cap (the caller then attempts the removal and
/// refuses by name); `Some(false)` only when the graph
/// parses and no comment entry carries anything past its
/// charset header / NUL padding.
pub(crate) fn exif_tiff_has_comment_payload(tiff: &[u8]) -> Option<bool> {
    if tiff.len() > MAX_WEBP_EXIF_BYTES {
        return None;
    }
    let doc = parse_tiff(tiff).ok()?;
    Some(doc.ifds.iter().any(|ifd| {
        ifd.entries.iter().any(|entry| {
            let payload: &[u8] = match (&entry.data, entry.tag) {
                (TiffData::Value(bytes), EXIF_TAG_XP_COMMENT) => bytes,
                (TiffData::Value(bytes), EXIF_TAG_USER_COMMENT) => {
                    // Past the 8-byte charset code when one is
                    // present; a shorter value is payload
                    // itself, however malformed.
                    if bytes.len() > 8 {
                        &bytes[8..]
                    } else {
                        bytes
                    }
                }
                _ => return false,
            };
            payload.iter().any(|b| *b != 0)
        })
    }))
}

/// Whether IFD0 (following sub-IFD pointers) holds any real
/// entry. Iterative with a visited set: duplicate pointer
/// entries naming the same IFD must not multiply the walk
/// across levels (a hostile TIFF can repeat a pointer tag
/// many times per IFD).
fn tiff_has_meaningful_entries(doc: &TiffDoc) -> bool {
    let mut visited = vec![false; doc.ifds.len()];
    let mut stack = vec![0usize];
    while let Some(idx) = stack.pop() {
        if idx >= doc.ifds.len() || visited[idx] {
            continue;
        }
        visited[idx] = true;
        for entry in &doc.ifds[idx].entries {
            match &entry.data {
                TiffData::Pointers(targets) => stack.extend(targets.iter().copied()),
                _ => return true,
            }
        }
    }
    false
}

/// Apply Title/Artist/Year/Comment edits to a bare TIFF
/// payload, creating one when `existing` is `None` and an
/// edit sets a value. Returns `None` when no payload should
/// remain (removal-only with nothing there, or the last entry
/// removed). Unmanaged entries (GPS, thumbnails, ...) are
/// preserved by the same TIFF graph rebuild JPEG uses;
/// corrupt/hostile shapes refuse by name.
pub(crate) fn exif_tiff_apply(
    existing: Option<&[u8]>,
    edits: &[TagEdit],
    format: &str,
) -> PropertiesResult<Option<Vec<u8>>> {
    let rename = |e: PropertiesError| match e {
        PropertiesError::Invalid(m) => {
            PropertiesError::Invalid(m.replace("JPEG EXIF", &format!("{format} EXIF")))
        }
        PropertiesError::Unsupported(m) => {
            PropertiesError::Unsupported(m.replace("JPEG EXIF", &format!("{format} EXIF")))
        }
        other => other,
    };
    let mut doc = match existing {
        Some(tiff) => {
            if tiff.len() > MAX_WEBP_EXIF_BYTES {
                return Err(PropertiesError::Unsupported(format!(
                    "{format} EXIF chunk is {} bytes, past the {MAX_WEBP_EXIF_BYTES}-byte \
                     rewrite limit; refusing to rewrite it",
                    tiff.len()
                )));
            }
            parse_tiff(tiff).map_err(rename)?
        }
        None => {
            if edits.iter().all(|e| e.value.is_none()) {
                return Ok(None);
            }
            TiffDoc {
                little: true,
                ifds: vec![TiffIfd::default()],
            }
        }
    };
    apply_exif_edits(&mut doc, edits, format).map_err(rename)?;
    // No payload remains when every entry is gone, counting
    // a sub-IFD pointer to an empty IFD (the Exif IFD a Year
    // edit created, say) as gone too. GPS/thumbnail entries
    // are real entries and keep the payload alive.
    if !tiff_has_meaningful_entries(&doc) && doc.ifds.first().is_some_and(|ifd| ifd.next.is_none())
    {
        return Ok(None);
    }
    let tiff = serialize_tiff_with_limit(
        &doc,
        MAX_WEBP_EXIF_BYTES,
        &format!("{format} EXIF"),
        "the EXIF rewrite limit",
    )?;
    Ok(Some(tiff))
}

// --- Standalone TIFF -------------------------------------------------------
//
// Details-tab fields with a real TIFF home: Title
// (`ImageDescription` 270, `XPTitle` kept in sync), Artist
// (315, `XPAuthor` in sync), Comment (`XPComment`, legacy
// `UserComment` read fallback), Year (`DateTimeOriginal` in
// the Exif IFD and `DateTime` 306 kept in sync — standalone
// readers overwhelmingly look at 306). Album/Track/Genre/
// Composer have no TIFF equivalent and are refused per-file,
// never mapped onto keywords or other tags.
//
// Rewrites reuse the JPEG EXIF graph parser/rebuilder with
// standalone caps: every unmanaged entry, sub-IFD, page in
// the IFD chain and strip/tile blob is copied byte-exact and
// relocated. BigTIFF, MakerNote, FreeOffsets, unknown field
// types, duplicate/cyclic/shared IFDs, offsets into the
// header, truncated values and partially overlapping
// directory/value/strip regions refuse by name before
// anything is written. Bytes no IFD references (free space,
// trailers) are not carried into a rewrite. Reads are a
// bounded lenient IFD0/Exif scan, so a file whose strips are
// damaged still shows its title; only rewrites need the
// whole graph to be sound.

const TIFF_TAG_MAKE: u16 = 0x010F;
const TIFF_TAG_MODEL: u16 = 0x0110;
const TIFF_TAG_SOFTWARE: u16 = 0x0131;
const TIFF_TAG_DATE_TIME: u16 = 0x0132;
const TIFF_TAG_HOST_COMPUTER: u16 = 0x013C;
const TIFF_TAG_COPYRIGHT: u16 = 0x8298;
const TIFF_TAG_XMP: u16 = 0x02BC;
const TIFF_TAG_IPTC: u16 = 0x83BB;
const TIFF_TAG_PHOTOSHOP: u16 = 0x8649;
const TIFF_TAG_GPS_IFD: u16 = 0x8825;
/// Largest standalone TIFF a rewrite will produce: the tag
/// edit input cap plus room for the edited fields.
const MAX_TIFF_BYTES: usize = MAX_TAG_EDIT_BYTES as usize + 16 * 1024 * 1024;

/// Lenient IFD scan for reads/preview: first occurrence of
/// each wanted tag in IFD0, plus `DateTimeOriginal` /
/// `UserComment` from the Exif IFD when it is in bounds.
/// Returns (tag fields, Make/Model/Software labels).
fn tiff_lenient_fields(
    data: &[u8],
) -> PropertiesResult<(Vec<(TagField, String)>, Vec<(&'static str, String)>)> {
    if data.len() < 8 {
        return Err(PropertiesError::Invalid(
            "corrupt TIFF: truncated TIFF header".to_string(),
        ));
    }
    let little = match &data[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => {
            return Err(PropertiesError::Invalid(
                "corrupt TIFF: bad TIFF byte order".to_string(),
            ))
        }
    };
    match tiff_u16(data, 2, little) {
        Some(42) => {}
        Some(43) => {
            return Err(PropertiesError::Unsupported(
                "BigTIFF; refusing to read or rewrite".to_string(),
            ))
        }
        _ => {
            return Err(PropertiesError::Invalid(
                "corrupt TIFF: bad TIFF magic".to_string(),
            ))
        }
    }
    // Bounded entry values for one IFD; text values past the
    // cap are skipped rather than materialized. Only the
    // first occurrence of each wanted tag is copied: copying
    // every entry would let 4096 entries sharing one 64 KiB
    // value materialize ~256 MiB of retained copies from a
    // ~113 KiB file (the strict parser's `charge_copied`
    // budget exists for the same shape). The wanted sets are
    // tiny, so retained bytes stay under
    // `wanted.len() * 64 KiB` per IFD regardless of entry
    // count or value sharing.
    let scan = |offset: usize, wanted: &[u16]| -> PropertiesResult<Vec<TiffEntry>> {
        if offset < 8 || offset >= data.len() {
            return Err(PropertiesError::Invalid(
                "corrupt TIFF: IFD offset out of bounds".to_string(),
            ));
        }
        let count = tiff_u16(data, offset, little)
            .ok_or_else(|| PropertiesError::Invalid("corrupt TIFF: truncated IFD".to_string()))?
            as usize;
        if count > 4096 {
            return Err(PropertiesError::Invalid(
                "corrupt TIFF: implausible IFD entry count".to_string(),
            ));
        }
        let mut entries: Vec<TiffEntry> = Vec::new();
        for i in 0..count {
            let at = offset + 2 + i * 12;
            let (Some(tag), Some(ty), Some(n)) = (
                tiff_u16(data, at, little),
                tiff_u16(data, at + 2, little),
                tiff_u32(data, at + 4, little),
            ) else {
                return Err(PropertiesError::Invalid(
                    "corrupt TIFF: truncated IFD".to_string(),
                ));
            };
            if !wanted.contains(&tag) || entries.iter().any(|e| e.tag == tag) {
                continue; // not read here, or first occurrence kept
            }
            let Some(unit) = tiff_type_size(ty) else {
                continue; // unknown type: not a text field we read
            };
            let Some(total) = (n as usize).checked_mul(unit) else {
                continue;
            };
            if total > 64 * 1024 {
                continue;
            }
            let bytes = if total <= 4 {
                match data.get(at + 8..at + 8 + total) {
                    Some(b) => b.to_vec(),
                    None => continue,
                }
            } else {
                let Some(value_at) = tiff_u32(data, at + 8, little) else {
                    continue;
                };
                match data.get(value_at as usize..value_at as usize + total) {
                    Some(b) => b.to_vec(),
                    None => continue,
                }
            };
            entries.push(TiffEntry {
                tag,
                ty,
                count: n,
                data: TiffData::Value(bytes),
            });
        }
        Ok(entries)
    };
    let ifd0_at = tiff_u32(data, 4, little).unwrap() as usize;
    if ifd0_at == 0 {
        return Ok((Vec::new(), Vec::new()));
    }
    let ifd0 = scan(
        ifd0_at,
        &[
            EXIF_TAG_IMAGE_DESCRIPTION,
            EXIF_TAG_XP_TITLE,
            EXIF_TAG_ARTIST,
            EXIF_TAG_XP_AUTHOR,
            EXIF_TAG_XP_COMMENT,
            TIFF_TAG_DATE_TIME,
            TIFF_TAG_MAKE,
            TIFF_TAG_MODEL,
            TIFF_TAG_SOFTWARE,
            EXIF_TAG_EXIF_IFD,
        ],
    )?;
    fn get<'a>(entries: &'a [TiffEntry], tag: u16) -> Option<&'a TiffEntry> {
        entries.iter().find(|e| e.tag == tag)
    }
    // Exif sub-IFD, when the pointer is a plain in-bounds LONG.
    let exif_entries: Vec<TiffEntry> = get(&ifd0, EXIF_TAG_EXIF_IFD)
        .and_then(|e| {
            if e.ty == 4 {
                if let TiffData::Value(bytes) = &e.data {
                    let b: [u8; 4] = bytes.get(0..4)?.try_into().ok()?;
                    let off = if little {
                        u32::from_le_bytes(b)
                    } else {
                        u32::from_be_bytes(b)
                    } as usize;
                    if off >= 8 {
                        return scan(
                            off,
                            &[
                                EXIF_TAG_DATE_TIME_ORIGINAL,
                                EXIF_TAG_CREATE_DATE,
                                EXIF_TAG_USER_COMMENT,
                            ],
                        )
                        .ok();
                    }
                }
            }
            None
        })
        .unwrap_or_default();

    let title = get(&ifd0, EXIF_TAG_IMAGE_DESCRIPTION)
        .and_then(tiff_ascii_value)
        .or_else(|| get(&ifd0, EXIF_TAG_XP_TITLE).and_then(tiff_xp_value));
    let artist = get(&ifd0, EXIF_TAG_ARTIST)
        .and_then(tiff_ascii_value)
        .or_else(|| get(&ifd0, EXIF_TAG_XP_AUTHOR).and_then(tiff_xp_value));
    let stamp = [EXIF_TAG_DATE_TIME_ORIGINAL, EXIF_TAG_CREATE_DATE]
        .iter()
        .find_map(|tag| get(&exif_entries, *tag).and_then(tiff_ascii_value))
        .or_else(|| get(&ifd0, TIFF_TAG_DATE_TIME).and_then(tiff_ascii_value));
    let year = stamp.as_deref().and_then(|s| {
        parse_exif_stamp(s).map(|(year, month, day, ..)| {
            if month == 0 {
                format!("{year:04}")
            } else {
                format!("{year:04}-{month:02}-{day:02}")
            }
        })
    });
    let comment = get(&ifd0, EXIF_TAG_XP_COMMENT)
        .and_then(tiff_xp_value)
        .or_else(|| get(&exif_entries, EXIF_TAG_USER_COMMENT).and_then(tiff_user_comment_value));
    let mut fields = Vec::new();
    for (field, value) in [
        (TagField::Title, title),
        (TagField::Artist, artist),
        (TagField::Year, year),
        (TagField::Comment, comment),
    ] {
        if let Some(value) = value {
            fields.push((field, value));
        }
    }
    let mut device = Vec::new();
    for (label, tag) in [
        ("Make", TIFF_TAG_MAKE),
        ("Model", TIFF_TAG_MODEL),
        ("Software", TIFF_TAG_SOFTWARE),
    ] {
        if let Some(value) = get(&ifd0, tag).and_then(tiff_ascii_value) {
            device.push((label, value));
        }
    }
    Ok((fields, device))
}

fn read_tiff_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let (fields, _) = tiff_lenient_fields(data)?;
    Ok(TagSet {
        format: TagFormat::Tiff,
        fields,
    })
}

/// Lenient tag fields for the preview pane, never an error.
pub(crate) fn tiff_tag_fields(data: &[u8]) -> Vec<(TagField, String)> {
    tiff_lenient_fields(data)
        .map(|(f, _)| f)
        .unwrap_or_default()
}

/// Lenient Make/Model/Software labels for the preview pane.
pub(crate) fn tiff_device_fields(data: &[u8]) -> Vec<(&'static str, String)> {
    tiff_lenient_fields(data)
        .map(|(_, d)| d)
        .unwrap_or_default()
}

fn edit_tiff(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    for edit in edits {
        if matches!(
            edit.field,
            TagField::Album | TagField::Track | TagField::Genre | TagField::Composer
        ) {
            return Err(PropertiesError::Unsupported(format!(
                "TIFF {} editing (no TIFF equivalent; Title/Artist/Year/Comment are writable)",
                edit.field.label()
            )));
        }
    }
    let mut doc = parse_tiff_standalone(data)?;
    for edit in edits {
        match (edit.field, &edit.value) {
            (TagField::Title, Some(value)) => {
                let ifd0 = &mut doc.ifds[0];
                tiff_set_entry(ifd0, tiff_xp_entry(EXIF_TAG_XP_TITLE, value));
                if value.is_ascii() {
                    tiff_set_entry(ifd0, tiff_ascii_entry(EXIF_TAG_IMAGE_DESCRIPTION, value));
                } else {
                    tiff_remove_entry(ifd0, EXIF_TAG_IMAGE_DESCRIPTION);
                }
            }
            (TagField::Title, None) => {
                let ifd0 = &mut doc.ifds[0];
                tiff_remove_entry(ifd0, EXIF_TAG_XP_TITLE);
                tiff_remove_entry(ifd0, EXIF_TAG_IMAGE_DESCRIPTION);
            }
            (TagField::Artist, Some(value)) => {
                let ifd0 = &mut doc.ifds[0];
                tiff_set_entry(ifd0, tiff_xp_entry(EXIF_TAG_XP_AUTHOR, value));
                if value.is_ascii() {
                    tiff_set_entry(ifd0, tiff_ascii_entry(EXIF_TAG_ARTIST, value));
                } else {
                    tiff_remove_entry(ifd0, EXIF_TAG_ARTIST);
                }
            }
            (TagField::Artist, None) => {
                let ifd0 = &mut doc.ifds[0];
                tiff_remove_entry(ifd0, EXIF_TAG_XP_AUTHOR);
                tiff_remove_entry(ifd0, EXIF_TAG_ARTIST);
            }
            (TagField::Comment, Some(value)) => {
                tiff_set_entry(&mut doc.ifds[0], tiff_xp_entry(EXIF_TAG_XP_COMMENT, value));
                if let Some(exif) = doc.exif_ifd_index() {
                    tiff_remove_entry(&mut doc.ifds[exif], EXIF_TAG_USER_COMMENT);
                }
            }
            (TagField::Comment, None) => {
                tiff_remove_entry(&mut doc.ifds[0], EXIF_TAG_XP_COMMENT);
                if let Some(exif) = doc.exif_ifd_index() {
                    tiff_remove_entry(&mut doc.ifds[exif], EXIF_TAG_USER_COMMENT);
                }
            }
            (TagField::Year, Some(value)) => {
                let existing = doc
                    .exif_ifd_index()
                    .and_then(|exif| {
                        [EXIF_TAG_DATE_TIME_ORIGINAL, EXIF_TAG_CREATE_DATE]
                            .iter()
                            .find_map(|tag| {
                                tiff_entry(&doc.ifds[exif], *tag)
                                    .and_then(tiff_ascii_value)
                                    .and_then(|s| parse_exif_stamp(&s))
                            })
                    })
                    .or_else(|| {
                        tiff_entry(&doc.ifds[0], TIFF_TAG_DATE_TIME)
                            .and_then(tiff_ascii_value)
                            .and_then(|s| parse_exif_stamp(&s))
                    });
                let stamp = tiff_year_stamp(existing, value, "TIFF")?;
                let exif = doc.ensure_exif_ifd();
                tiff_set_entry(
                    &mut doc.ifds[exif],
                    tiff_ascii_entry(EXIF_TAG_DATE_TIME_ORIGINAL, &stamp),
                );
                tiff_set_entry(
                    &mut doc.ifds[0],
                    tiff_ascii_entry(TIFF_TAG_DATE_TIME, &stamp),
                );
            }
            (TagField::Year, None) => {
                tiff_remove_entry(&mut doc.ifds[0], TIFF_TAG_DATE_TIME);
                if let Some(exif) = doc.exif_ifd_index() {
                    tiff_remove_entry(&mut doc.ifds[exif], EXIF_TAG_DATE_TIME_ORIGINAL);
                    tiff_remove_entry(&mut doc.ifds[exif], EXIF_TAG_CREATE_DATE);
                }
            }
            _ => unreachable!("unsupported TIFF fields refused before edit"),
        }
    }
    serialize_tiff_capped(&doc, MAX_TIFF_BYTES, false)
}

fn strip_tiff(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    let mut doc = parse_tiff_standalone(data)?;
    // (tag, name) pairs removed per option set. Strip is the
    // privacy surface, so removals apply to *every* IFD in
    // the graph — each page in the chain, SubIFDs, and the
    // Exif/GPS/Interop sub-IFDs — not just IFD0: personal
    // metadata on page 2+ must not survive "remove
    // properties and personal information" while the report
    // claims it was removed. (Read/edit stay IFD0-scoped.)
    let mut tags: Vec<(u16, &str)> = Vec::new();
    if options.comments || options.all_tags {
        tags.push((EXIF_TAG_XP_COMMENT, "TIFF XPComment"));
        tags.push((EXIF_TAG_USER_COMMENT, "TIFF UserComment"));
    }
    if options.exif || options.all_tags {
        tags.push((EXIF_TAG_EXIF_IFD, "TIFF Exif IFD"));
        tags.push((TIFF_TAG_GPS_IFD, "TIFF GPS IFD"));
        tags.push((0xA005, "TIFF Interop IFD"));
    }
    if options.all_tags {
        tags.extend([
            (EXIF_TAG_IMAGE_DESCRIPTION, "TIFF ImageDescription (title)"),
            (EXIF_TAG_XP_TITLE, "TIFF XPTitle"),
            (EXIF_TAG_ARTIST, "TIFF Artist"),
            (EXIF_TAG_XP_AUTHOR, "TIFF XPAuthor"),
            (0x9C9E, "TIFF XPKeywords"),
            (0x9C9F, "TIFF XPSubject"),
            (TIFF_TAG_MAKE, "TIFF Make"),
            (TIFF_TAG_MODEL, "TIFF Model"),
            (TIFF_TAG_SOFTWARE, "TIFF Software"),
            (TIFF_TAG_DATE_TIME, "TIFF DateTime"),
            (TIFF_TAG_HOST_COMPUTER, "TIFF HostComputer"),
            (TIFF_TAG_COPYRIGHT, "TIFF Copyright"),
            (TIFF_TAG_XMP, "TIFF XMP packet"),
            (TIFF_TAG_IPTC, "TIFF IPTC data"),
            (TIFF_TAG_PHOTOSHOP, "TIFF Photoshop data"),
        ]);
    }
    let mut changed = false;
    for (tag, name) in tags {
        let mut hits = 0usize;
        for ifd in &mut doc.ifds {
            if tiff_entry(ifd, tag).is_some() {
                tiff_remove_entry(ifd, tag);
                hits += 1;
            }
        }
        if hits > 0 {
            removed.push(if hits > 1 {
                format!("{name} x{hits}")
            } else {
                name.to_string()
            });
            changed = true;
        }
    }
    if options.exif || options.all_tags {
        // The embedded JPEG thumbnail (0x0201 offsets +
        // 0x0202 byte counts) is a second copy of the image
        // that can carry its own EXIF; it goes with the
        // Exif/GPS pointers on every page. Strip/tile image
        // data (0x0111/0x0144) is the picture itself and
        // stays.
        let mut hits = 0usize;
        for ifd in &mut doc.ifds {
            let had = tiff_entry(ifd, 0x0201).is_some() || tiff_entry(ifd, 0x0202).is_some();
            if had {
                tiff_remove_entry(ifd, 0x0201);
                tiff_remove_entry(ifd, 0x0202);
                hits += 1;
            }
        }
        if hits > 0 {
            removed.push(if hits > 1 {
                format!("TIFF JPEG thumbnail x{hits}")
            } else {
                "TIFF JPEG thumbnail".to_string()
            });
            changed = true;
        }
    }
    if !changed {
        return Ok(data.to_vec());
    }
    // The serializer prunes IFDs orphaned by pointer removal,
    // so stripped Exif/GPS bytes leave the file entirely.
    serialize_tiff_capped(&doc, MAX_TIFF_BYTES, false)
}

// --- PDF info dictionary ---------------------------------------------------
//
// The document-information dictionary (Title/Author/Subject/
// Keywords/Creator/Producer/dates) edited the way PDF requires:
// an incremental update appended to the file. Original bytes are
// never modified, so content streams, signatures over earlier
// revisions, and xref offsets stay valid; a new revision of the
// info object (and of the catalog, when stripping XMP) plus a
// classic xref section and trailer chained via /Prev are appended.
// Unknown info keys are preserved as parsed values (strings
// byte-exact via hex serialization). Encrypted PDFs (info strings
// are encrypted) and signed PDFs (an appended revision would
// silently change a signed document) are refused, never guessed.

#[derive(Debug, Clone, PartialEq)]
enum PdfValue {
    Name(String),
    /// Number token kept verbatim (integers and reals).
    Number(String),
    Str(Vec<u8>),
    Array(Vec<PdfValue>),
    Dict(Vec<(String, PdfValue)>),
    Ref(u32, u32),
    Bool(bool),
    Null,
    Keyword(String),
}

impl PdfValue {
    fn as_ref(&self) -> Option<(u32, u32)> {
        match self {
            PdfValue::Ref(n, g) => Some((*n, *g)),
            _ => None,
        }
    }
    fn as_int(&self) -> Option<i64> {
        match self {
            PdfValue::Number(tok) => tok.parse().ok(),
            _ => None,
        }
    }
}

fn pdf_dict_get<'a>(dict: &'a [(String, PdfValue)], key: &str) -> Option<&'a PdfValue> {
    // Last occurrence wins, as in PDF readers.
    dict.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
}

struct PdfParser<'a> {
    data: &'a [u8],
    pos: usize,
    /// Furthest offset reached, including lookahead probes that
    /// rewind `pos`: the metered span a candidate parse touched,
    /// used to charge the candidate-parse work budget.
    peak: usize,
}

const PDF_MAX_DEPTH: usize = 32;
const PDF_MAX_ENTRIES: usize = 4096;

fn pdf_invalid(msg: &str) -> PropertiesError {
    PropertiesError::Invalid(format!("malformed PDF: {msg}"))
}

impl<'a> PdfParser<'a> {
    fn new(data: &'a [u8], pos: usize) -> PdfParser<'a> {
        PdfParser {
            data,
            pos,
            peak: pos,
        }
    }

    fn skip_ws_comments(&mut self) {
        loop {
            while self.pos < self.data.len()
                && matches!(self.data[self.pos], 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ')
            {
                self.pos += 1;
            }
            if self.pos < self.data.len() && self.data[self.pos] == b'%' {
                while self.pos < self.data.len() && !matches!(self.data[self.pos], b'\n' | b'\r') {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
        self.peak = self.peak.max(self.pos);
    }

    fn peek_token(&mut self) -> &'a [u8] {
        let save = self.pos;
        self.skip_ws_comments();
        let start = self.pos;
        let mut end = start;
        while end < self.data.len()
            && !matches!(
                self.data[end],
                0 | b'\t'
                    | b'\n'
                    | 0x0C
                    | b'\r'
                    | b' '
                    | b'('
                    | b')'
                    | b'<'
                    | b'>'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'/'
                    | b'%'
            )
        {
            end += 1;
        }
        self.peak = self.peak.max(end);
        self.pos = save;
        &self.data[start..end]
    }

    fn parse_value(&mut self, depth: usize) -> PropertiesResult<PdfValue> {
        let result = self.parse_value_inner(depth);
        self.peak = self.peak.max(self.pos);
        result
    }

    fn parse_value_inner(&mut self, depth: usize) -> PropertiesResult<PdfValue> {
        if depth > PDF_MAX_DEPTH {
            return Err(pdf_invalid("object nesting too deep"));
        }
        self.skip_ws_comments();
        let byte = *self
            .data
            .get(self.pos)
            .ok_or_else(|| pdf_invalid("unexpected end of file"))?;
        match byte {
            b'<' if self.data.get(self.pos + 1) == Some(&b'<') => {
                self.pos += 2;
                let mut entries = Vec::new();
                loop {
                    self.skip_ws_comments();
                    if self.data[self.pos..].starts_with(b">>") {
                        self.pos += 2;
                        break;
                    }
                    if entries.len() >= PDF_MAX_ENTRIES {
                        return Err(pdf_invalid("dictionary too large"));
                    }
                    let key = match self.parse_value(depth + 1)? {
                        PdfValue::Name(name) => name,
                        _ => return Err(pdf_invalid("dictionary key is not a name")),
                    };
                    let value = self.parse_value(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(PdfValue::Dict(entries))
            }
            b'<' => {
                // Hex string; odd nibble count pads a trailing 0.
                self.pos += 1;
                let mut nibbles: Vec<u8> = Vec::new();
                loop {
                    let c = *self
                        .data
                        .get(self.pos)
                        .ok_or_else(|| pdf_invalid("unterminated hex string"))?;
                    self.pos += 1;
                    if c == b'>' {
                        break;
                    }
                    if c.is_ascii_whitespace() {
                        continue;
                    }
                    let v = (c as char)
                        .to_digit(16)
                        .ok_or_else(|| pdf_invalid("bad hex string digit"))?
                        as u8;
                    nibbles.push(v);
                    if nibbles.len() > 2 * 1024 * 1024 {
                        return Err(pdf_invalid("hex string too large"));
                    }
                }
                if nibbles.len() % 2 == 1 {
                    nibbles.push(0);
                }
                Ok(PdfValue::Str(
                    nibbles
                        .chunks_exact(2)
                        .map(|p| (p[0] << 4) | p[1])
                        .collect(),
                ))
            }
            b'(' => Ok(PdfValue::Str(self.parse_literal_string()?)),
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_ws_comments();
                    if self.data.get(self.pos) == Some(&b']') {
                        self.pos += 1;
                        break;
                    }
                    if items.len() >= PDF_MAX_ENTRIES {
                        return Err(pdf_invalid("array too large"));
                    }
                    items.push(self.parse_value(depth + 1)?);
                }
                Ok(PdfValue::Array(items))
            }
            b'/' => {
                self.pos += 1;
                let mut name = Vec::new();
                while let Some(&c) = self.data.get(self.pos) {
                    if matches!(
                        c,
                        0 | b'\t'
                            | b'\n'
                            | 0x0C
                            | b'\r'
                            | b' '
                            | b'('
                            | b')'
                            | b'<'
                            | b'>'
                            | b'['
                            | b']'
                            | b'{'
                            | b'}'
                            | b'/'
                            | b'%'
                    ) {
                        break;
                    }
                    if c == b'#' {
                        let hex = self
                            .data
                            .get(self.pos + 1..self.pos + 3)
                            .ok_or_else(|| pdf_invalid("truncated name escape"))?;
                        let text =
                            std::str::from_utf8(hex).map_err(|_| pdf_invalid("bad name escape"))?;
                        let v = u8::from_str_radix(text, 16)
                            .map_err(|_| pdf_invalid("bad name escape"))?;
                        name.push(v);
                        self.pos += 3;
                    } else {
                        name.push(c);
                        self.pos += 1;
                    }
                    if name.len() > 1024 {
                        return Err(pdf_invalid("name too long"));
                    }
                }
                Ok(PdfValue::Name(String::from_utf8_lossy(&name).into_owned()))
            }
            _ => {
                // Bare token: number, boolean, null, keyword, or the
                // start of an indirect reference `n g R`.
                let start = self.pos;
                while let Some(&c) = self.data.get(self.pos) {
                    if matches!(
                        c,
                        0 | b'\t'
                            | b'\n'
                            | 0x0C
                            | b'\r'
                            | b' '
                            | b'('
                            | b')'
                            | b'<'
                            | b'>'
                            | b'['
                            | b']'
                            | b'{'
                            | b'}'
                            | b'/'
                            | b'%'
                    ) {
                        break;
                    }
                    self.pos += 1;
                }
                if start == self.pos {
                    return Err(pdf_invalid("unexpected delimiter"));
                }
                let token = String::from_utf8_lossy(&self.data[start..self.pos]).into_owned();
                match token.as_str() {
                    "true" => return Ok(PdfValue::Bool(true)),
                    "false" => return Ok(PdfValue::Bool(false)),
                    "null" => return Ok(PdfValue::Null),
                    _ => {}
                }
                let is_number = {
                    let t = token.strip_prefix(['+', '-']).unwrap_or(&token);
                    !t.is_empty()
                        && t.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                        && t.bytes().any(|b| b.is_ascii_digit())
                };
                if !is_number {
                    return Ok(PdfValue::Keyword(token));
                }
                // Indirect reference lookahead: `<int> <int> R`.
                if let Ok(num) = token.parse::<u32>() {
                    let save = self.pos;
                    let gen_token = self.peek_token().to_vec();
                    if let Ok(gen) = std::str::from_utf8(&gen_token).unwrap_or("").parse::<u32>() {
                        let mut probe = PdfParser::new(self.data, self.pos);
                        probe.skip_ws_comments();
                        probe.pos += gen_token.len();
                        let is_ref = probe.peek_token() == b"R";
                        self.peak = self.peak.max(probe.peak);
                        if is_ref {
                            probe.skip_ws_comments();
                            probe.pos += 1;
                            self.pos = probe.pos;
                            return Ok(PdfValue::Ref(num, gen));
                        }
                    }
                    self.pos = save;
                }
                Ok(PdfValue::Number(token))
            }
        }
    }

    fn parse_literal_string(&mut self) -> PropertiesResult<Vec<u8>> {
        // self.pos at '('.
        self.pos += 1;
        let mut out = Vec::new();
        let mut depth = 1usize;
        while self.pos < self.data.len() {
            let c = self.data[self.pos];
            self.pos += 1;
            match c {
                b'\\' => {
                    let e = *self
                        .data
                        .get(self.pos)
                        .ok_or_else(|| pdf_invalid("unterminated string escape"))?;
                    self.pos += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'(' | b')' | b'\\' => out.push(e),
                        b'\r' => {
                            if self.data.get(self.pos) == Some(&b'\n') {
                                self.pos += 1;
                            }
                        }
                        b'\n' => {}
                        b'0'..=b'7' => {
                            let mut value = (e - b'0') as u32;
                            for _ in 0..2 {
                                match self.data.get(self.pos) {
                                    Some(&d @ b'0'..=b'7') => {
                                        value = value * 8 + (d - b'0') as u32;
                                        self.pos += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push((value & 0xFF) as u8);
                        }
                        other => out.push(other),
                    }
                }
                b'(' => {
                    depth += 1;
                    out.push(c);
                }
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Ok(out);
                    }
                    out.push(c);
                }
                b'\r' => {
                    // CR / CRLF inside a literal string normalize to LF.
                    if self.data.get(self.pos) == Some(&b'\n') {
                        self.pos += 1;
                    }
                    out.push(b'\n');
                }
                _ => out.push(c),
            }
            if out.len() > 1024 * 1024 {
                return Err(pdf_invalid("string too large"));
            }
        }
        Err(pdf_invalid("unterminated literal string"))
    }
}

fn pdf_write_value(out: &mut Vec<u8>, value: &PdfValue) {
    match value {
        PdfValue::Name(name) => {
            out.push(b'/');
            for &b in name.as_bytes() {
                if matches!(
                    b,
                    0..=0x20
                        | b'('
                        | b')'
                        | b'<'
                        | b'>'
                        | b'['
                        | b']'
                        | b'{'
                        | b'}'
                        | b'/'
                        | b'%'
                        | b'#'
                ) {
                    out.extend_from_slice(format!("#{b:02X}").as_bytes());
                } else {
                    out.push(b);
                }
            }
        }
        PdfValue::Number(tok) => out.extend_from_slice(tok.as_bytes()),
        PdfValue::Str(bytes) => {
            // Hex form: byte-exact for any preserved string.
            out.push(b'<');
            for b in bytes {
                out.extend_from_slice(format!("{b:02X}").as_bytes());
            }
            out.push(b'>');
        }
        PdfValue::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                pdf_write_value(out, item);
            }
            out.push(b']');
        }
        PdfValue::Dict(entries) => {
            out.extend_from_slice(b"<<");
            for (key, val) in entries {
                out.push(b' ');
                pdf_write_value(out, &PdfValue::Name(key.clone()));
                out.push(b' ');
                pdf_write_value(out, val);
            }
            out.extend_from_slice(b" >>");
        }
        PdfValue::Ref(n, g) => out.extend_from_slice(format!("{n} {g} R").as_bytes()),
        PdfValue::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        PdfValue::Null => out.extend_from_slice(b"null"),
        PdfValue::Keyword(k) => out.extend_from_slice(k.as_bytes()),
    }
}

/// PDF text string bytes -> String: UTF-16BE/LE with BOM, else
/// PDFDocEncoding (Latin-1 above 0xA0, the standard 0x80..=0xA0
/// specials below it).
fn pdf_decode_text(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    // PDFDocEncoding 0x80..=0xA0.
    const SPECIALS: [char; 33] = [
        '\u{2022}', '\u{2020}', '\u{2021}', '\u{2026}', '\u{2014}', '\u{2013}', '\u{0192}',
        '\u{2044}', '\u{2039}', '\u{203A}', '\u{2212}', '\u{2030}', '\u{201E}', '\u{201C}',
        '\u{201D}', '\u{2018}', '\u{2019}', '\u{201A}', '\u{2122}', '\u{FB01}', '\u{FB02}',
        '\u{0141}', '\u{0152}', '\u{0160}', '\u{0178}', '\u{017D}', '\u{0131}', '\u{0142}',
        '\u{0153}', '\u{0161}', '\u{017E}', '\u{FFFD}', '\u{20AC}',
    ];
    bytes
        .iter()
        .map(|&b| match b {
            0x80..=0xA0 => SPECIALS[(b - 0x80) as usize],
            _ => b as char,
        })
        .collect()
}

/// String -> PDF text string bytes: PDFDocEncoding when every char
/// fits it, UTF-16BE with BOM otherwise.
fn pdf_encode_text(value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for c in value.chars() {
        let code = c as u32;
        if code < 0x80 || (0xA1..=0xFF).contains(&code) {
            out.push(code as u8);
        } else {
            let mut utf16 = vec![0xFE, 0xFF];
            for unit in value.encode_utf16() {
                utf16.extend_from_slice(&unit.to_be_bytes());
            }
            return utf16;
        }
    }
    out
}

struct PdfTrailer {
    dict: Vec<(String, PdfValue)>,
    /// Offset of the newest xref section (for /Prev chaining).
    startxref: usize,
    /// Classic-xref offsets by object number (newest section wins),
    /// gathered along the /Prev chain when sections are tables.
    xref_offsets: std::collections::BTreeMap<u32, usize>,
}

fn pdf_find_last(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// Parse the newest trailer (classic xref table or xref stream)
/// and validate the file tail. Refuses encrypted PDFs: their info
/// strings are encrypted, so reading them as plain text would lie.
fn pdf_parse_trailer(data: &[u8]) -> PropertiesResult<PdfTrailer> {
    if !data.starts_with(b"%PDF-") {
        return Err(pdf_invalid("missing %PDF- header"));
    }
    let eof = pdf_find_last(data, b"%%EOF").ok_or_else(|| pdf_invalid("missing %%EOF marker"))?;
    if data[eof + 5..].iter().any(|b| !b.is_ascii_whitespace()) {
        return Err(pdf_invalid("trailing data after %%EOF"));
    }
    let sx = pdf_find_last(&data[..eof], b"startxref")
        .ok_or_else(|| pdf_invalid("missing startxref"))?;
    let mut parser = PdfParser::new(data, sx + b"startxref".len());
    let startxref = match parser.parse_value(0)? {
        PdfValue::Number(tok) => tok
            .parse::<usize>()
            .map_err(|_| pdf_invalid("bad startxref value"))?,
        _ => return Err(pdf_invalid("bad startxref value")),
    };
    if startxref >= data.len() {
        return Err(pdf_invalid("startxref past end of file"));
    }
    let mut offsets = std::collections::BTreeMap::new();
    let dict = pdf_trailer_at(data, startxref, &mut offsets, 0)?;
    if pdf_dict_get(&dict, "Encrypt").is_some() {
        return Err(PropertiesError::Unsupported(
            "encrypted PDF metadata (info strings are encrypted)".to_string(),
        ));
    }
    if pdf_dict_get(&dict, "Root").is_none() {
        return Err(pdf_invalid("trailer has no /Root"));
    }
    Ok(PdfTrailer {
        dict,
        startxref,
        xref_offsets: offsets,
    })
}

/// Trailer dict at one xref section; classic tables also record
/// object offsets and follow /Prev for older sections (newest
/// entries already recorded win).
fn pdf_trailer_at(
    data: &[u8],
    offset: usize,
    offsets: &mut std::collections::BTreeMap<u32, usize>,
    depth: usize,
) -> PropertiesResult<Vec<(String, PdfValue)>> {
    if depth > 32 || offset >= data.len() {
        return Err(pdf_invalid("xref chain too deep or out of range"));
    }
    let mut parser = PdfParser::new(data, offset);
    parser.skip_ws_comments();
    if data[parser.pos..].starts_with(b"xref") && !data[parser.pos + 4..].starts_with(b"stream") {
        parser.pos += 4;
        loop {
            parser.skip_ws_comments();
            if data[parser.pos..].starts_with(b"trailer") {
                parser.pos += b"trailer".len();
                break;
            }
            let first = match parser.parse_value(0)? {
                PdfValue::Number(tok) => tok
                    .parse::<u32>()
                    .map_err(|_| pdf_invalid("bad xref subsection"))?,
                _ => return Err(pdf_invalid("bad xref subsection")),
            };
            let count = match parser.parse_value(0)? {
                PdfValue::Number(tok) => tok
                    .parse::<u32>()
                    .map_err(|_| pdf_invalid("bad xref subsection"))?,
                _ => return Err(pdf_invalid("bad xref subsection")),
            };
            if count > 10_000_000 {
                return Err(pdf_invalid("implausible xref subsection size"));
            }
            for i in 0..count {
                let entry_offset = match parser.parse_value(0)? {
                    PdfValue::Number(tok) => tok.parse::<usize>().unwrap_or(0),
                    _ => return Err(pdf_invalid("bad xref entry")),
                };
                let _gen = parser.parse_value(0)?;
                let kind = parser.parse_value(0)?;
                if kind == PdfValue::Keyword("n".to_string()) && entry_offset > 0 {
                    // `first` is a hostile u32: first + i
                    // overflowed for a subsection starting at
                    // the u32 limit with two entries.
                    let num = first
                        .checked_add(i)
                        .ok_or_else(|| pdf_invalid("bad xref subsection"))?;
                    offsets.entry(num).or_insert(entry_offset);
                }
            }
        }
        let dict = match parser.parse_value(0)? {
            PdfValue::Dict(entries) => entries,
            _ => return Err(pdf_invalid("trailer is not a dictionary")),
        };
        if depth == 0 {
            // Follow /Prev only to collect older object offsets;
            // the newest trailer dict is authoritative. A broken
            // older section does not block the newest revision.
            let mut prev = pdf_dict_get(&dict, "Prev").and_then(PdfValue::as_int);
            let mut hops = 0;
            // A /Prev cycle must not re-parse the same huge
            // section 32 times: each offset is visited once.
            let mut visited = std::collections::HashSet::new();
            visited.insert(offset);
            while let Some(p) = prev {
                hops += 1;
                if hops > 32 || p < 0 || !visited.insert(p as usize) {
                    break;
                }
                match pdf_trailer_at(data, p as usize, offsets, depth + 1) {
                    Ok(older) => {
                        prev = pdf_dict_get(&older, "Prev").and_then(PdfValue::as_int);
                    }
                    Err(_) => break,
                }
            }
        }
        Ok(dict)
    } else {
        // Xref stream: an indirect object whose dict is the trailer.
        let (_num, _gen, dict) = pdf_parse_indirect_at(data, offset)?;
        match pdf_dict_get(&dict, "Type") {
            Some(PdfValue::Name(name)) if name == "XRef" => Ok(dict),
            _ => Err(pdf_invalid(
                "startxref points at neither xref table nor xref stream",
            )),
        }
    }
}

/// Total work budget for confirming matching object candidates
/// in one lookup. A hostile file can repeat a matching header
/// whose dictionary parse runs to EOF (unterminated string,
/// nested dictionaries) at every repeat, so confirming each
/// candidate is quadratic in file size even though the header
/// scan itself is linear. Each candidate parse is charged the
/// span it touched (parser peak minus its offset, plus a fixed
/// per-candidate cost); stream searches and inflation are
/// charged likewise. The budget is a multiple of the file size
/// plus slack, far above what disjoint legitimate definitions
/// cost. Exhaustion is an error the caller must propagate --
/// never a silent "not found", which would fail open (catalog
/// read as XMP-absent, or a colliding object number allocated).
/// The check runs before each candidate, so a lookup that
/// examined every candidate still reports its true result even
/// if the last parse spent the budget.
struct PdfCandidateBudget {
    remaining: usize,
}

impl PdfCandidateBudget {
    fn new(data_len: usize) -> PdfCandidateBudget {
        PdfCandidateBudget {
            // Slack covers one capped metadata-stream inflate
            // (4 MiB output cap) on top of the linear term.
            remaining: data_len
                .saturating_mul(8)
                .saturating_add((1 << 20) + (4 << 20)),
        }
    }

    fn check(&self) -> PropertiesResult<()> {
        if self.remaining == 0 {
            Err(pdf_invalid("object candidate parse budget exceeded"))
        } else {
            Ok(())
        }
    }

    fn charge(&mut self, work: usize) {
        self.remaining = self.remaining.saturating_sub(work.saturating_add(64));
    }
}

/// Parse `n g obj <dict>` at a byte offset.
fn pdf_parse_indirect_at(
    data: &[u8],
    offset: usize,
) -> PropertiesResult<(u32, u32, Vec<(String, PdfValue)>)> {
    let (num, gen, dict, _pos) = pdf_parse_indirect_full(data, offset)?;
    Ok((num, gen, dict))
}

/// [`pdf_parse_indirect_at`] charged to a candidate budget.
/// The caller checks the budget before each candidate.
fn pdf_parse_indirect_at_metered(
    data: &[u8],
    offset: usize,
    budget: &mut PdfCandidateBudget,
) -> PropertiesResult<(u32, u32, Vec<(String, PdfValue)>)> {
    let (num, gen, dict, _pos) = pdf_parse_indirect_full_metered(data, offset, budget)?;
    Ok((num, gen, dict))
}

/// As [`pdf_parse_indirect_at`], plus the offset just past the
/// dictionary (where a `stream` keyword would start).
fn pdf_parse_indirect_full(
    data: &[u8],
    offset: usize,
) -> PropertiesResult<(u32, u32, Vec<(String, PdfValue)>, usize)> {
    pdf_parse_indirect_impl(data, offset).0
}

/// [`pdf_parse_indirect_full`] charged to a candidate budget.
fn pdf_parse_indirect_full_metered(
    data: &[u8],
    offset: usize,
    budget: &mut PdfCandidateBudget,
) -> PropertiesResult<(u32, u32, Vec<(String, PdfValue)>, usize)> {
    let (result, work) = pdf_parse_indirect_impl(data, offset);
    budget.charge(work);
    result
}

fn pdf_parse_indirect_impl(
    data: &[u8],
    offset: usize,
) -> (
    PropertiesResult<(u32, u32, Vec<(String, PdfValue)>, usize)>,
    usize,
) {
    let mut parser = PdfParser::new(data, offset);
    let result = pdf_parse_indirect_with(&mut parser, data);
    let work = parser.peak.saturating_sub(offset);
    (result, work)
}

fn pdf_parse_indirect_with(
    parser: &mut PdfParser<'_>,
    data: &[u8],
) -> PropertiesResult<(u32, u32, Vec<(String, PdfValue)>, usize)> {
    let num = match parser.parse_value(0)? {
        PdfValue::Number(tok) => tok
            .parse::<u32>()
            .map_err(|_| pdf_invalid("bad object number"))?,
        _ => return Err(pdf_invalid("expected indirect object")),
    };
    let gen = match parser.parse_value(0)? {
        PdfValue::Number(tok) => tok
            .parse::<u32>()
            .map_err(|_| pdf_invalid("bad generation number"))?,
        _ => return Err(pdf_invalid("expected indirect object")),
    };
    parser.skip_ws_comments();
    if !data[parser.pos..].starts_with(b"obj") {
        return Err(pdf_invalid("expected indirect object"));
    }
    parser.pos += 3;
    match parser.parse_value(0)? {
        PdfValue::Dict(entries) => Ok((num, gen, entries, parser.pos)),
        _ => Err(pdf_invalid("indirect object is not a dictionary")),
    }
}

/// Locate the newest plain (uncompressed) definition of an object
/// Cheap `n g obj` header probe at a digit offset: exactly the
/// candidates for which [`pdf_parse_indirect_full`] can succeed,
/// without parsing (and allocating) the dictionary that follows.
/// Token boundaries, comment skipping, and number acceptance
/// mirror `PdfParser::parse_value`: the object number is a bare
/// digit token, the generation a bare optionally-`+`-signed digit
/// token, both fitting `u32`, then the literal `obj`. A header
/// whose dictionary does not parse is still reported here;
/// callers confirm by parsing only matching candidates under a
/// total work budget ([`PdfCandidateBudget`]), so a hostile file
/// full of non-matching (or nested, overlapping) object
/// dictionaries costs one linear scan, and matching-but-malformed
/// candidates cannot force a full dictionary parse per repeat.
fn pdf_object_header_at(data: &[u8], at: usize) -> Option<(u32, u32)> {
    pdf_object_header_at_cached(data, at, &mut PdfSkipMemo::default())
}

/// Memoized [`PdfParser::skip_ws_comments`] outcomes for one
/// header scan. A one-entry comment-end cache is evicted by a
/// second comment (or a long whitespace run after the comment),
/// so probes embedded in `1 0% 1 0% ...` followed by another
/// long comment -- or a long whitespace run -- before `obj`
/// rescanned that tail per probe, quadratic. Instead: comment
/// and whitespace intervals are recorded as discovered (a probe
/// landing inside a known interval jumps to its end, and a scan
/// that reaches a known interval jumps over it, so each byte is
/// scanned as part of a segment at most once), and every
/// landing position visited is memoized to the final skip
/// outcome with path compression (so a probe landing one
/// segment later does not re-walk the remaining segments).
/// Semantics are identical, including headers embedded in
/// comments counting as candidates.
#[derive(Default)]
struct PdfSkipMemo {
    /// Landing position -> final skip outcome.
    outcomes: HashMap<usize, usize>,
    /// Comment interval start -> end (the newline, or EOF).
    comments: BTreeMap<usize, usize>,
    /// Whitespace interval start -> end (first non-whitespace).
    whitespace: BTreeMap<usize, usize>,
    /// Bare-token start -> (end, plain value, `+`-allowed
    /// value). Probes that skip-jump to the same generation
    /// token (comment-embedded headers before one long digit
    /// run) must not each rescan it to its delimiter or
    /// re-validate its digits: that was quadratic even with
    /// the skip memo. A long leading-zero generation is
    /// valid, so no scan cap can substitute for memoizing.
    tokens: HashMap<usize, (usize, Option<u32>, Option<u32>)>,
}

impl PdfSkipMemo {
    /// End of the recorded interval containing `pos`, if any.
    fn interval_end(intervals: &BTreeMap<usize, usize>, pos: usize) -> Option<usize> {
        intervals
            .range(..=pos)
            .next_back()
            .and_then(|(_, &end)| (pos < end).then_some(end))
    }

    /// Scan one segment (whitespace run or comment) starting at
    /// `pos`, reusing and recording intervals. Returns the
    /// segment end, always past `pos`.
    fn segment_end(
        intervals: &mut BTreeMap<usize, usize>,
        data: &[u8],
        pos: usize,
        is_segment_byte: fn(u8) -> bool,
    ) -> usize {
        if let Some(end) = Self::interval_end(intervals, pos) {
            return end;
        }
        // A known interval starting ahead on this segment can be
        // jumped over once the bytes up to it check out; those
        // bytes then belong to the merged interval recorded
        // below, so no byte is segment-scanned twice.
        let next = intervals
            .range(pos + 1..)
            .next()
            .map(|(&start, &end)| (start, end));
        let limit = next.map_or(data.len(), |(start, _)| start);
        let mut end = pos;
        while end < limit && is_segment_byte(data[end]) {
            end += 1;
        }
        if end == limit {
            if let Some((_, next_end)) = next {
                end = next_end;
            }
        }
        intervals.insert(pos, end);
        end
    }

    fn skip(&mut self, data: &[u8], pos: usize) -> usize {
        if let Some(&outcome) = self.outcomes.get(&pos) {
            return outcome;
        }
        let mut visited: Vec<usize> = Vec::new();
        let mut cur = pos;
        let outcome = loop {
            if let Some(&outcome) = self.outcomes.get(&cur) {
                break outcome;
            }
            match data.get(cur) {
                Some(&b) if matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ') => {
                    visited.push(cur);
                    cur = Self::segment_end(&mut self.whitespace, data, cur, |b| {
                        matches!(b, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ')
                    });
                }
                Some(b'%') => {
                    visited.push(cur);
                    cur = Self::segment_end(&mut self.comments, data, cur, |b| {
                        !matches!(b, b'\n' | b'\r')
                    });
                }
                _ => break cur,
            }
        };
        for landing in visited {
            self.outcomes.insert(landing, outcome);
        }
        self.outcomes.insert(pos, outcome);
        outcome
    }
}

fn pdf_object_header_at_cached(
    data: &[u8],
    at: usize,
    skip_memo: &mut PdfSkipMemo,
) -> Option<(u32, u32)> {
    fn uint_token(token: &[u8], allow_plus: bool) -> Option<u32> {
        let digits = match token {
            [b'+', rest @ ..] if allow_plus => rest,
            _ => token,
        };
        if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut value: u32 = 0;
        for &b in digits {
            value = value.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
        }
        Some(value)
    }
    // (end, value) of the bare token at `start`, memoized by
    // start offset in the scan memo (see `tokens`).
    fn token_at(
        data: &[u8],
        start: usize,
        allow_plus: bool,
        memo: &mut PdfSkipMemo,
    ) -> (usize, Option<u32>) {
        if let Some(&(end, plain, plus)) = memo.tokens.get(&start) {
            return (end, if allow_plus { plus } else { plain });
        }
        let mut end = start;
        while end < data.len()
            && !matches!(
                data[end],
                0 | b'\t'
                    | b'\n'
                    | 0x0C
                    | b'\r'
                    | b' '
                    | b'('
                    | b')'
                    | b'<'
                    | b'>'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'/'
                    | b'%'
            )
        {
            end += 1;
        }
        let token = &data[start..end];
        let plain = uint_token(token, false);
        let plus = uint_token(token, true);
        memo.tokens.insert(start, (end, plain, plus));
        (end, if allow_plus { plus } else { plain })
    }
    let (num_end, num) = token_at(data, at, false, skip_memo);
    let num = num?;
    let gen_start = skip_memo.skip(data, num_end);
    let (gen_end, gen) = token_at(data, gen_start, true, skip_memo);
    let gen = gen?;
    let pos = skip_memo.skip(data, gen_end);
    if !data[pos..].starts_with(b"obj") {
        return None;
    }
    Some((num, gen))
}

/// Ascending offsets of every `num gen obj` header in `data`
/// (dictionary not yet parsed; see [`pdf_object_header_at`]).
fn pdf_scan_object_offsets(data: &[u8], num: u32, gen: u32) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut skip_memo = PdfSkipMemo::default();
    let mut i = 0usize;
    while i < data.len() {
        // Object headers start with a digit after whitespace/BOL.
        if data[i].is_ascii_digit()
            && (i == 0 || data[i - 1].is_ascii_whitespace())
            && pdf_object_header_at_cached(data, i, &mut skip_memo) == Some((num, gen))
        {
            offsets.push(i);
        }
        i += 1;
    }
    offsets
}

/// Object numbers `>= from` that
/// `pdf_find_object_dict(data, trailer, num, 0)` would find:
/// an xref offset parsing to that number (generation ignored,
/// as there), or a plain `num 0 obj` definition whose
/// dictionary parses. Computed in one scan so allocating a
/// fresh number past a long run of defined objects is linear
/// instead of one full-file scan per candidate.
fn pdf_defined_gen0_numbers(
    data: &[u8],
    trailer: &PdfTrailer,
    from: u32,
) -> PropertiesResult<HashSet<u32>> {
    let mut budget = PdfCandidateBudget::new(data.len());
    let mut defined: HashSet<u32> = HashSet::new();
    for (&num, &offset) in &trailer.xref_offsets {
        if num >= from {
            budget.check()?;
            if let Ok((n, _g, _dict)) = pdf_parse_indirect_at_metered(data, offset, &mut budget) {
                if n == num {
                    defined.insert(num);
                }
            }
        }
    }
    // Candidate offsets per number, ascending; each dictionary
    // is parsed at most once, and only until one parses.
    let mut candidates: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut skip_memo = PdfSkipMemo::default();
    let mut i = 0usize;
    while i < data.len() {
        if data[i].is_ascii_digit() && (i == 0 || data[i - 1].is_ascii_whitespace()) {
            if let Some((num, 0)) = pdf_object_header_at_cached(data, i, &mut skip_memo) {
                if num >= from && !defined.contains(&num) {
                    candidates.entry(num).or_default().push(i);
                }
            }
        }
        i += 1;
    }
    for (num, offsets) in candidates {
        for &offset in &offsets {
            budget.check()?;
            if pdf_parse_indirect_at_metered(data, offset, &mut budget).is_ok() {
                defined.insert(num);
                break;
            }
        }
    }
    Ok(defined)
}

/// Locate the newest plain (uncompressed) definition of an object
/// dictionary. Trailer-referenced objects (info, catalog) may not
/// live in object streams, so a plain definition must exist;
/// classic-xref offsets are tried first, then a header scan
/// (newest definition last in the file wins). Matching-but-
/// malformed candidates are confirmed under a total work
/// budget; exhausting it is an error, not "not found".
fn pdf_find_object_dict(
    data: &[u8],
    trailer: &PdfTrailer,
    num: u32,
    gen: u32,
) -> PropertiesResult<Option<Vec<(String, PdfValue)>>> {
    let mut budget = PdfCandidateBudget::new(data.len());
    if let Some(&offset) = trailer.xref_offsets.get(&num) {
        budget.check()?;
        if let Ok((n, _g, dict)) = pdf_parse_indirect_at_metered(data, offset, &mut budget) {
            if n == num {
                return Ok(Some(dict));
            }
        }
    }
    // Newest definition wins: parse matching candidates from
    // the end of the file backwards and take the first whose
    // dictionary parses -- the same dictionary the old
    // forward scan kept last, without parsing every
    // non-matching dictionary in the file.
    for offset in pdf_scan_object_offsets(data, num, gen).into_iter().rev() {
        budget.check()?;
        if let Ok((n, g, dict)) = pdf_parse_indirect_at_metered(data, offset, &mut budget) {
            if n == num && g == gen {
                return Ok(Some(dict));
            }
        }
    }
    Ok(None)
}

/// Current info dictionary plus its object reference when indirect.
fn pdf_info_dict(
    data: &[u8],
    trailer: &PdfTrailer,
) -> PropertiesResult<(Vec<(String, PdfValue)>, Option<(u32, u32)>)> {
    match pdf_dict_get(&trailer.dict, "Info") {
        None => Ok((Vec::new(), None)),
        Some(PdfValue::Dict(entries)) => Ok((entries.clone(), None)),
        Some(value) => {
            let (num, gen) = value
                .as_ref()
                .ok_or_else(|| pdf_invalid("/Info is not a reference or dictionary"))?;
            let dict = pdf_find_object_dict(data, trailer, num, gen)?.ok_or_else(|| {
                PropertiesError::Unsupported(format!(
                    "PDF info object {num} {gen} is not a plain object (compressed or missing)"
                ))
            })?;
            Ok((dict, Some((num, gen))))
        }
    }
}

fn pdf_field_key(field: TagField) -> Option<&'static str> {
    match field {
        TagField::Title => Some("Title"),
        TagField::Artist => Some("Author"),
        TagField::Comment => Some("Subject"),
        TagField::Genre => Some("Keywords"),
        TagField::Year => Some("CreationDate"),
        // Album/Track/Composer have no info-dictionary equivalent.
        TagField::Album | TagField::Track | TagField::Composer => None,
    }
}

fn pdf_info_string(dict: &[(String, PdfValue)], key: &str) -> Option<String> {
    match pdf_dict_get(dict, key) {
        Some(PdfValue::Str(bytes)) => {
            let text = pdf_decode_text(bytes).trim().to_string();
            if text.is_empty() {
                None
            } else {
                Some(text)
            }
        }
        _ => None,
    }
}

fn read_pdf_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let trailer = pdf_parse_trailer(data)?;
    let (info, _reference) = pdf_info_dict(data, &trailer)?;
    // XMP fills fields the info dictionary lacks (many producers
    // write only one of the two); where both exist the info
    // dictionary wins, matching this module's edit target. A
    // hostile/unreadable packet never blocks info reading.
    let xmp = match pdf_xmp_state(data, &trailer) {
        PdfXmpState::Packet(packet) => packet.fields,
        _ => PdfXmpFields::default(),
    };
    let mut fields = Vec::new();
    for field in [
        TagField::Title,
        TagField::Artist,
        TagField::Album,
        TagField::Year,
        TagField::Track,
        TagField::Genre,
        TagField::Composer,
        TagField::Comment,
    ] {
        // Album/Track/Composer have no info-dictionary equivalent:
        // their only home is the XMP Dynamic Media properties.
        // Artist/Genre/Year fall back info -> dc/pdf/xmp -> xmpDM
        // (xmpDM:artist / xmpDM:genre / xmpDM:releaseDate), the
        // order media tools write them in.
        let from_xmp = match field {
            TagField::Title => xmp.title.clone(),
            TagField::Artist => xmp.creator.clone().or_else(|| xmp.dm_artist.clone()),
            TagField::Album => xmp.album.clone(),
            TagField::Comment => xmp.description.clone(),
            TagField::Genre => xmp.keywords.clone().or_else(|| xmp.dm_genre.clone()),
            TagField::Year => xmp
                .create_date
                .clone()
                .or_else(|| xmp.dm_release_date.clone()),
            TagField::Track => xmp.track_number.clone(),
            TagField::Composer => xmp.composer.clone(),
        };
        let from_info = pdf_field_key(field).and_then(|key| pdf_info_string(&info, key));
        if let Some(value) = from_info.or(from_xmp) {
            let value = if field == TagField::Year {
                // D:YYYYMMDDHHmmSS... -> the year the Details tab shows.
                let digits: String = value
                    .strip_prefix("D:")
                    .unwrap_or(&value)
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if digits.len() >= 4 {
                    digits[..4].to_string()
                } else {
                    continue;
                }
            } else {
                value
            };
            fields.push((field, value));
        }
    }
    Ok(TagSet {
        format: TagFormat::Pdf,
        fields,
    })
}

fn pdf_now_date() -> String {
    let unix = crate::entry::now_unix();
    let date = format_date_utc(unix).replace('-', "");
    let secs = unix.rem_euclid(86_400);
    format!(
        "D:{date}{:02}{:02}{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Year edit -> /CreationDate value, preserving the existing
/// month/day/time when the edit names only a year.
fn pdf_creation_date(value: &str, existing: Option<&str>) -> PropertiesResult<String> {
    let parts: Vec<&str> = value.split('-').collect();
    let year: u32 = parts[0]
        .parse()
        .map_err(|_| PropertiesError::Invalid(format!("bad year {value:?}")))?;
    let (mut month, mut day) = (1u32, 1u32);
    let mut tail = "000000Z".to_string();
    if let Some(existing) = existing {
        let digits: String = existing
            .strip_prefix("D:")
            .unwrap_or(existing)
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if digits.len() >= 8 {
            month = digits[4..6].parse().unwrap_or(1);
            day = digits[6..8].parse().unwrap_or(1);
            if digits.len() > 8 {
                tail = format!("{}Z", &digits[8..digits.len().min(14)]);
            }
        }
    }
    if parts.len() >= 2 {
        month = parts[1]
            .parse()
            .map_err(|_| PropertiesError::Invalid(format!("bad year {value:?}")))?;
    }
    if parts.len() >= 3 {
        day = parts[2]
            .parse()
            .map_err(|_| PropertiesError::Invalid(format!("bad year {value:?}")))?;
        tail = "000000Z".to_string();
    }
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(PropertiesError::Invalid(format!(
            "Year date out of range: {value:?}"
        )));
    }
    Ok(format!("D:{year:04}{month:02}{day:02}{tail}"))
}

fn pdf_refuse_signed(data: &[u8]) -> PropertiesResult<()> {
    // A signature dictionary carries /ByteRange; appending a
    // revision would change a signed document under its signature.
    if pdf_find_last(data, b"/ByteRange").is_some() {
        return Err(PropertiesError::Unsupported(
            "signed PDF metadata editing (appended revision would alter a signed document)"
                .to_string(),
        ));
    }
    Ok(())
}

/// One revised object in an incremental update: a dictionary,
/// optionally with a stream body (the XMP metadata object).
struct PdfAppendObject {
    num: u32,
    gen: u32,
    dict: Vec<(String, PdfValue)>,
    stream: Option<Vec<u8>>,
}

impl PdfAppendObject {
    fn dict(num: u32, gen: u32, dict: Vec<(String, PdfValue)>) -> PdfAppendObject {
        PdfAppendObject {
            num,
            gen,
            dict,
            stream: None,
        }
    }
}

/// Append one incremental update: the given revised objects, a
/// classic xref section, and a trailer chained to the previous
/// revision. `info_ref` / `root` are the trailer values to carry.
fn pdf_append_update(
    data: &[u8],
    trailer: &PdfTrailer,
    objects: &[PdfAppendObject],
    info_ref: (u32, u32),
    root: PdfValue,
    size: u32,
) -> Vec<u8> {
    let mut out = data.to_vec();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mut entries: Vec<(u32, u32, usize)> = Vec::new();
    for object in objects {
        entries.push((object.num, object.gen, out.len()));
        out.extend_from_slice(format!("{} {} obj\n", object.num, object.gen).as_bytes());
        pdf_write_value(&mut out, &PdfValue::Dict(object.dict.clone()));
        if let Some(stream) = &object.stream {
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(stream);
            out.extend_from_slice(b"\nendstream");
        }
        out.extend_from_slice(b"\nendobj\n");
    }
    entries.sort_by_key(|(num, _, _)| *num);
    let xref_offset = out.len();
    out.extend_from_slice(b"xref\n");
    // Group contiguous object numbers into subsections.
    let mut i = 0;
    while i < entries.len() {
        let start = entries[i].0;
        let mut j = i;
        while j + 1 < entries.len() && entries[j].0.checked_add(1) == Some(entries[j + 1].0) {
            j += 1;
        }
        out.extend_from_slice(format!("{start} {}\n", j - i + 1).as_bytes());
        for (_num, gen, offset) in &entries[i..=j] {
            out.extend_from_slice(format!("{offset:010} {gen:05} n\r\n").as_bytes());
        }
        i = j + 1;
    }
    let mut trailer_dict: Vec<(String, PdfValue)> = vec![
        ("Size".to_string(), PdfValue::Number(size.to_string())),
        ("Root".to_string(), root),
        ("Info".to_string(), PdfValue::Ref(info_ref.0, info_ref.1)),
        (
            "Prev".to_string(),
            PdfValue::Number(trailer.startxref.to_string()),
        ),
    ];
    if let Some(id) = pdf_dict_get(&trailer.dict, "ID") {
        trailer_dict.push(("ID".to_string(), id.clone()));
    }
    out.extend_from_slice(b"trailer\n");
    pdf_write_value(&mut out, &PdfValue::Dict(trailer_dict));
    out.extend_from_slice(format!("\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes());
    out
}

/// Trailer `/Size` as written (positive, else 1). Kept in
/// `i64`: casting a hostile `/Size 4294967296` to `u32`
/// truncated it to 0, restarting allocation at 1 where it
/// could hand out a number belonging to a compressed object
/// the defined-set scan cannot see.
fn pdf_trailer_size(trailer: &PdfTrailer) -> i64 {
    pdf_dict_get(&trailer.dict, "Size")
        .and_then(PdfValue::as_int)
        .filter(|s| *s > 0)
        .unwrap_or(1)
}

/// First allocatable object number at/after `/Size`. A
/// `/Size` past the `u32` object-number space leaves no
/// number that is provably free, so allocation refuses
/// instead of truncating or clamping into possibly-defined
/// numbers.
fn pdf_allocation_start(trailer: &PdfTrailer) -> PropertiesResult<u32> {
    let size = pdf_trailer_size(trailer);
    u32::try_from(size)
        .map(|n| n.max(1))
        .map_err(|_| pdf_invalid("no free object number below the u32 limit"))
}

/// Choose the (num, gen) for the revised info object and the new
/// trailer /Size: reuse the existing object with gen+1, else
/// allocate at /Size (skipping numbers already defined).
fn pdf_info_target(
    data: &[u8],
    trailer: &PdfTrailer,
    existing: Option<(u32, u32)>,
) -> PropertiesResult<(u32, u32, u32)> {
    match existing {
        // Reuse allocates nothing; the reported /Size
        // saturates at the largest representable value.
        Some((num, gen)) if gen < 65_535 => {
            let size = (pdf_trailer_size(trailer).min(i64::from(u32::MAX)) as u32)
                .max(num.saturating_add(1));
            Ok((num, gen + 1, size))
        }
        _ => {
            let mut num = pdf_allocation_start(trailer)?;
            let defined = pdf_defined_gen0_numbers(data, trailer, num)?;
            while defined.contains(&num) {
                num = num
                    .checked_add(1)
                    .ok_or_else(|| pdf_invalid("no free object number below the u32 limit"))?;
            }
            Ok((num, 0, num.saturating_add(1)))
        }
    }
}

// --- PDF XMP metadata packet ---------------------------------------------
//
// The catalog /Metadata stream carries the same five fields as the
// info dictionary in XMP form (dc:title / dc:creator /
// dc:description / pdf:Keywords / xmp:CreateDate), plus the three
// Details fields with no info equivalent in XMP Dynamic Media form
// (xmpDM:album / xmpDM:trackNumber / xmpDM:composer) and the
// xmpDM:artist / xmpDM:genre / xmpDM:releaseDate fallbacks media
// tools write. Readers that
// prefer XMP would otherwise keep showing pre-edit values, and
// XMP-only documents would read as untagged. Reading fills info
// gaps from XMP; editing rewrites the managed properties to match
// the revised info dictionary in the same incremental update,
// preserving unknown RDF properties verbatim. A packet that is not
// RDF at all is replaced with a fresh valid packet; a metadata
// stream we cannot decode (unknown filter, predictor parameters)
// refuses the edit rather than leaving stale XMP behind. Packets
// are size-capped both compressed and inflated.

const PDF_XMP_MAX_BYTES: usize = 4 * 1024 * 1024;
const XMP_NS_DC: &str = "http://purl.org/dc/elements/1.1/";
const XMP_NS_PDF: &str = "http://ns.adobe.com/pdf/1.3/";
const XMP_NS_XMP: &str = "http://ns.adobe.com/xap/1.0/";
const XMP_NS_RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const XMP_NS_DM: &str = "http://ns.adobe.com/xmp/1.0/DynamicMedia/";
const XMP_NS_PHOTOSHOP: &str = "http://ns.adobe.com/photoshop/1.0/";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PdfXmpFields {
    title: Option<String>,
    creator: Option<String>,
    description: Option<String>,
    keywords: Option<String>,
    /// ISO 8601 as written in the packet.
    create_date: Option<String>,
    album: Option<String>,
    /// Normalized decimal integer (xmpDM:trackNumber has no total,
    /// unlike ID3 TRCK's N/M).
    track_number: Option<String>,
    composer: Option<String>,
    dm_artist: Option<String>,
    dm_genre: Option<String>,
    /// ISO 8601 as written in the packet.
    dm_release_date: Option<String>,
    /// photoshop:Headline read fallback for dc:title
    /// (WebP/GIF packets; never written back).
    photoshop_headline: Option<String>,
    /// photoshop:DateCreated read fallback for
    /// xmp:CreateDate (never written back).
    photoshop_date_created: Option<String>,
}

impl PdfXmpFields {
    fn any(&self) -> bool {
        self.title.is_some()
            || self.creator.is_some()
            || self.description.is_some()
            || self.keywords.is_some()
            || self.create_date.is_some()
            || self.album.is_some()
            || self.track_number.is_some()
            || self.composer.is_some()
            || self.dm_artist.is_some()
            || self.dm_genre.is_some()
            || self.dm_release_date.is_some()
    }
}

struct PdfXmpPacket {
    reference: (u32, u32),
    /// Existing metadata-stream dictionary (unknown keys preserved
    /// on rewrite, /Length and /Filter replaced).
    dict: Vec<(String, PdfValue)>,
    text: String,
    fields: PdfXmpFields,
}

enum PdfXmpState {
    Absent,
    Packet(Box<PdfXmpPacket>),
    /// /Metadata exists but its stream cannot be decoded here.
    Unreadable(String),
}

/// Catalog dictionary plus its reference, when /Root is a plain
/// indirect object.
fn pdf_catalog(
    data: &[u8],
    trailer: &PdfTrailer,
) -> PropertiesResult<Option<((u32, u32), Vec<(String, PdfValue)>)>> {
    let Some((num, gen)) = pdf_dict_get(&trailer.dict, "Root").and_then(PdfValue::as_ref) else {
        return Ok(None);
    };
    let dict = pdf_find_object_dict(data, trailer, num, gen)?;
    Ok(dict.map(|dict| ((num, gen), dict)))
}

/// Newest plain definition of an object with its stream body
/// decoded (no filter, or FlateDecode via core inflate, capped).
fn pdf_object_stream(
    data: &[u8],
    trailer: &PdfTrailer,
    num: u32,
    gen: u32,
) -> Result<(Vec<(String, PdfValue)>, Vec<u8>), String> {
    let xref_offset = trailer.xref_offsets.get(&num).copied();
    // Header scan only: dictionaries are parsed by
    // `pdf_stream_at` for matching candidates, newest first,
    // instead of parsing every object dictionary in the file
    // (and rescanning the candidate list per match).
    let mut offsets = pdf_scan_object_offsets(data, num, gen);
    if let Some(offset) = xref_offset {
        if offsets.binary_search(&offset).is_err() {
            offsets.push(offset);
        }
    }
    // Newest definition last in the file wins; xref offset first
    // only when it is also the newest, so try by descending offset.
    offsets.sort_unstable_by(|a, b| b.cmp(a));
    let mut budget = PdfCandidateBudget::new(data.len());
    let mut last_err = "metadata object is not a plain object".to_string();
    for offset in offsets {
        if budget.check().is_err() {
            // Not "not a plain object": remaining candidates
            // were never examined, so the caller must treat
            // the packet as unreadable, not absent.
            return Err("object candidate parse budget exceeded".to_string());
        }
        match pdf_stream_at(data, offset, num, gen, &mut budget) {
            Ok(found) => return Ok(found),
            // A scan candidate whose dictionary does not parse
            // was never a candidate under the old full-parse
            // scan, so it does not replace the error; the xref
            // offset was always tried and always reports.
            Err(PdfStreamAtError::NotCandidate(e)) if Some(offset) != xref_offset => {
                let _ = e;
            }
            Err(PdfStreamAtError::NotCandidate(e) | PdfStreamAtError::Failed(e)) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}

/// Why [`pdf_stream_at`] failed: `NotCandidate` when the offset
/// does not hold a parseable dictionary for the requested
/// object (the header-scan caller treats those as absent),
/// `Failed` for a real definition whose stream is unusable.
enum PdfStreamAtError {
    NotCandidate(String),
    Failed(String),
}

impl From<String> for PdfStreamAtError {
    fn from(message: String) -> Self {
        PdfStreamAtError::Failed(message)
    }
}

fn pdf_stream_at(
    data: &[u8],
    offset: usize,
    num: u32,
    gen: u32,
    budget: &mut PdfCandidateBudget,
) -> Result<(Vec<(String, PdfValue)>, Vec<u8>), PdfStreamAtError> {
    let (n, g, dict, mut pos) = pdf_parse_indirect_full_metered(data, offset, budget)
        .map_err(|_| PdfStreamAtError::NotCandidate("unparseable object".to_string()))?;
    if n != num || g != gen {
        return Err(PdfStreamAtError::NotCandidate(
            "object number mismatch".to_string(),
        ));
    }
    let dict_end = pos;
    while pos < data.len() && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    budget.charge(pos - dict_end);
    if !data[pos..].starts_with(b"stream") {
        return Err(PdfStreamAtError::Failed(
            "metadata object has no stream".to_string(),
        ));
    }
    pos += b"stream".len();
    // Stream data starts after CRLF or a single LF.
    if data[pos..].starts_with(b"\r\n") {
        pos += 2;
    } else if data.get(pos) == Some(&b'\n') {
        pos += 1;
    } else {
        return Err(PdfStreamAtError::Failed(
            "malformed stream keyword".to_string(),
        ));
    }
    let raw: &[u8] = match pdf_dict_get(&dict, "Length").and_then(PdfValue::as_int) {
        Some(len) if len >= 0 => {
            let len = len as usize;
            if len > PDF_XMP_MAX_BYTES {
                return Err(PdfStreamAtError::Failed(
                    "metadata stream too large".to_string(),
                ));
            }
            data.get(pos..pos + len)
                .ok_or_else(|| "metadata stream truncated".to_string())?
        }
        _ => {
            // Without /Length each candidate searches for
            // `endstream` to EOF; charge the searched span so
            // overlapping candidates cannot repeat it unbounded.
            let found = data[pos..]
                .windows(b"endstream".len())
                .position(|w| w == b"endstream");
            budget.charge(found.map_or(data.len() - pos, |end| end + b"endstream".len()));
            let end = found.ok_or_else(|| "metadata stream has no endstream".to_string())?;
            let mut slice = &data[pos..pos + end];
            while matches!(slice.last(), Some(b'\n' | b'\r')) {
                slice = &slice[..slice.len() - 1];
            }
            if slice.len() > PDF_XMP_MAX_BYTES {
                return Err(PdfStreamAtError::Failed(
                    "metadata stream too large".to_string(),
                ));
            }
            slice
        }
    };
    if pdf_dict_get(&dict, "DecodeParms").is_some() || pdf_dict_get(&dict, "DP").is_some() {
        return Err(PdfStreamAtError::Failed(
            "metadata stream uses decode parameters".to_string(),
        ));
    }
    let flate = match pdf_dict_get(&dict, "Filter") {
        None => false,
        Some(PdfValue::Name(name)) if name == "FlateDecode" || name == "Fl" => true,
        Some(PdfValue::Array(items)) if items.len() == 1 => match &items[0] {
            PdfValue::Name(name) if name == "FlateDecode" || name == "Fl" => true,
            _ => {
                return Err(PdfStreamAtError::Failed(
                    "metadata stream filter is not FlateDecode".to_string(),
                ))
            }
        },
        _ => {
            return Err(PdfStreamAtError::Failed(
                "metadata stream filter is not FlateDecode".to_string(),
            ))
        }
    };
    // Charge the decode up front at its bounded worst case:
    // raw bytes plus, for FlateDecode, the full output cap (a
    // small overlapping bomb candidate must not inflate to the
    // cap per repeat for free).
    budget.charge(raw.len() + if flate { PDF_XMP_MAX_BYTES } else { 0 });
    let decoded = if flate {
        // FlateDecode is zlib-wrapped DEFLATE; core inflate is raw,
        // so unwrap and verify the Adler-32 trailer. A bare raw
        // stream (seen from some producers) is tried as-is.
        let zlib = raw.len() >= 6
            && raw[0] & 0x0F == 8
            && ((raw[0] as u32) << 8 | raw[1] as u32) % 31 == 0
            && raw[1] & 0x20 == 0;
        if zlib {
            let out =
                crate::archive::inflate_capped(&raw[2..raw.len() - 4], PDF_XMP_MAX_BYTES as u64)
                    .map_err(|_| "metadata stream does not inflate".to_string())?;
            let (mut a, mut b) = (1u32, 0u32);
            for &byte in &out {
                a = (a + byte as u32) % 65_521;
                b = (b + a) % 65_521;
            }
            let expected = u32::from_be_bytes([
                raw[raw.len() - 4],
                raw[raw.len() - 3],
                raw[raw.len() - 2],
                raw[raw.len() - 1],
            ]);
            if (b << 16 | a) != expected {
                return Err(PdfStreamAtError::Failed(
                    "metadata stream Adler-32 mismatch".to_string(),
                ));
            }
            out
        } else {
            crate::archive::inflate_capped(raw, PDF_XMP_MAX_BYTES as u64)
                .map_err(|_| "metadata stream does not inflate".to_string())?
        }
    } else {
        raw.to_vec()
    };
    Ok((dict, decoded))
}

fn pdf_xmp_state(data: &[u8], trailer: &PdfTrailer) -> PdfXmpState {
    let catalog = match pdf_catalog(data, trailer) {
        Ok(Some((_, catalog))) => catalog,
        Ok(None) => return PdfXmpState::Absent,
        // Budget exhaustion is not absence: edits must refuse
        // rather than leave a possibly-present packet stale.
        Err(e) => return PdfXmpState::Unreadable(e.to_string()),
    };
    let Some(metadata) = pdf_dict_get(&catalog, "Metadata") else {
        return PdfXmpState::Absent;
    };
    let Some(reference) = metadata.as_ref() else {
        return PdfXmpState::Unreadable("/Metadata is not an indirect stream".to_string());
    };
    match pdf_object_stream(data, trailer, reference.0, reference.1) {
        Ok((dict, bytes)) => {
            let text = String::from_utf8_lossy(&bytes)
                .trim_start_matches('\u{FEFF}')
                .to_string();
            let (fields, incomplete) = xmp_parse_fields(&text);
            if let Some(reason) = incomplete {
                // Same fail-closed shape as an unreadable
                // packet: edits/strip refuse rather than
                // sync against a partial scan.
                return PdfXmpState::Unreadable(format!(
                    "XMP packet cannot be scanned completely ({reason})"
                ));
            }
            PdfXmpState::Packet(Box::new(PdfXmpPacket {
                reference,
                dict,
                text,
                fields,
            }))
        }
        Err(e) => PdfXmpState::Unreadable(e),
    }
}

// Minimal bounded XML scanning for XMP packets: tags with quoted
// attributes, comments/CDATA/processing instructions skipped. This
// is deliberately not a general XML parser; it only needs to find
// and excise the managed properties while leaving every other byte
// of the packet untouched.

struct XmlTag {
    start: usize,
    /// Offset just past `>`.
    end: usize,
    name: String,
    closing: bool,
    self_closing: bool,
    /// (qname, raw value, span incl. preceding whitespace)
    attrs: Vec<(String, String, usize, usize)>,
}

/// Scan tags, reporting why the scan is incomplete when it
/// is (`Some(reason)`): the tag cap reached with more
/// markup remaining, or an unterminated comment / CDATA /
/// processing instruction / declaration / tag. Callers that
/// rewrite or strip must fail closed on an incomplete
/// scan -- a managed property past the stopping point
/// would otherwise survive a rewrite that claims to have
/// replaced or removed it, and a value inserted before an
/// unterminated comment would be silently lost inside it.
fn xmp_scan_tags(text: &str) -> (Vec<XmlTag>, Option<&'static str>) {
    let bytes = text.as_bytes();
    let mut tags = Vec::new();
    let mut incomplete: Option<&'static str> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if tags.len() >= 65_536 {
            // Trailing text alone hides no managed element;
            // any remaining markup might.
            if bytes[i..].contains(&b'<') {
                incomplete = Some("more than 65536 tags");
            }
            break;
        }
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &text[i..];
        let skipped = if rest.starts_with("<!--") {
            Some((rest.find("-->").map(|e| e + 3), "unterminated comment"))
        } else if rest.starts_with("<![CDATA[") {
            Some((
                rest.find("]]>").map(|e| e + 3),
                "unterminated CDATA section",
            ))
        } else if rest.starts_with("<?") {
            Some((
                rest.find("?>").map(|e| e + 2),
                "unterminated processing instruction",
            ))
        } else if rest.starts_with("<!") {
            Some((rest.find('>').map(|e| e + 1), "unterminated declaration"))
        } else {
            None
        };
        if let Some((len, reason)) = skipped {
            match len {
                Some(len) => i += len,
                None => {
                    incomplete = Some(reason);
                    break;
                }
            }
            continue;
        }
        // Find the closing '>' respecting quoted attribute values.
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            match (quote, bytes[j]) {
                (Some(q), b) if b == q => quote = None,
                (None, q @ (b'"' | b'\'')) => quote = Some(q),
                (None, b'>') => break,
                _ => {}
            }
            j += 1;
        }
        if j >= bytes.len() {
            incomplete = Some("unterminated tag");
            break;
        }
        let inner = &text[i + 1..j];
        let (closing, inner) = match inner.strip_prefix('/') {
            Some(rest) => (true, rest),
            None => (false, inner),
        };
        let self_closing = !closing && inner.trim_end().ends_with('/');
        let name_end = inner
            .find(|c: char| c.is_whitespace() || c == '/')
            .unwrap_or(inner.len());
        let name = inner[..name_end].to_string();
        if name.is_empty() {
            i = j + 1;
            continue;
        }
        let mut attrs = Vec::new();
        if !closing {
            let attr_base = i + 1 + usize::from(closing) + name_end;
            let attr_text = &inner[name_end..];
            let ab = attr_text.as_bytes();
            let mut k = 0usize;
            while k < ab.len() {
                let ws_start = k;
                while k < ab.len() && ab[k].is_ascii_whitespace() {
                    k += 1;
                }
                if k >= ab.len() || ab[k] == b'/' {
                    break;
                }
                let name_start = k;
                while k < ab.len() && !ab[k].is_ascii_whitespace() && ab[k] != b'=' && ab[k] != b'/'
                {
                    k += 1;
                }
                let attr_name = &attr_text[name_start..k];
                while k < ab.len() && ab[k].is_ascii_whitespace() {
                    k += 1;
                }
                let mut value = String::new();
                if k < ab.len() && ab[k] == b'=' {
                    k += 1;
                    while k < ab.len() && ab[k].is_ascii_whitespace() {
                        k += 1;
                    }
                    if k < ab.len() && (ab[k] == b'"' || ab[k] == b'\'') {
                        let q = ab[k];
                        k += 1;
                        let value_start = k;
                        while k < ab.len() && ab[k] != q {
                            k += 1;
                        }
                        value = attr_text[value_start..k].to_string();
                        k = (k + 1).min(ab.len());
                    }
                }
                if !attr_name.is_empty() {
                    attrs.push((
                        attr_name.to_string(),
                        value,
                        attr_base + ws_start,
                        attr_base + k,
                    ));
                }
            }
        }
        tags.push(XmlTag {
            start: i,
            end: j + 1,
            name,
            closing,
            self_closing,
            attrs,
        });
        i = j + 1;
    }
    (tags, incomplete)
}

/// xmlns prefix -> namespace URI declarations anywhere in the
/// packet. First declaration of a prefix wins. Indexed: a
/// hostile packet can carry tens of thousands of distinct
/// prefixes, and every tag/attribute lookup below would
/// otherwise rescan the whole declaration list.
fn xmp_namespaces(tags: &[XmlTag]) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    for tag in tags {
        for (name, value, _, _) in &tag.attrs {
            if let Some(prefix) = name.strip_prefix("xmlns:") {
                map.entry(prefix.to_string())
                    .or_insert_with(|| value.clone());
            }
        }
    }
    map
}

/// True when some prefix is declared to two different
/// namespace URIs and a tag or attribute using that prefix
/// carries a local name that could be a managed property
/// (or `rdf:RDF`/`rdf:li`). Judgement is by prefix against
/// the first declaration, so a redeclaration -- wrong URI
/// at the root, correct one on an inner element, or the
/// reverse -- would make the managed/unmanaged call depend
/// on scope this flat scan does not track. Rather than
/// guess (and risk a strip claiming a description gone
/// while it survives under the other declaration, or a
/// rewrite deleting an unmanaged property), callers treat
/// the packet as incompletely scanned and refuse rewrites
/// by name. Redeclaring a prefix to the same URI, and
/// conflicting declarations for prefixes no managed local
/// name uses, stay harmless.
fn xmp_namespace_conflict(tags: &[XmlTag]) -> bool {
    let mut declared: HashMap<&str, &str> = HashMap::new();
    // Indexed: a hostile packet can declare and redeclare
    // tens of thousands of prefixes within the packet cap,
    // and a linear scan per redeclaration/qname is
    // quadratic in that count.
    let mut conflicting: HashSet<&str> = HashSet::new();
    for tag in tags {
        for (name, value, _, _) in &tag.attrs {
            if let Some(prefix) = name.strip_prefix("xmlns:") {
                match declared.get(prefix) {
                    None => {
                        declared.insert(prefix, value);
                    }
                    Some(first) if *first != value => {
                        conflicting.insert(prefix);
                    }
                    _ => {}
                }
            }
        }
    }
    if conflicting.is_empty() {
        return false;
    }
    let managed_local = |local: &str| {
        local == "RDF" || local == "li" || XMP_MANAGED.iter().any(|(_, _, name)| *name == local)
    };
    tags.iter().any(|tag| {
        let qname_conflicts = |qname: &str| match qname.split_once(':') {
            Some((prefix, local)) => conflicting.contains(prefix) && managed_local(local),
            None => false,
        };
        qname_conflicts(&tag.name)
            || tag
                .attrs
                .iter()
                .any(|(name, _, _, _)| qname_conflicts(name))
    })
}

/// For each opening tag, the index of its matching closing tag
/// (same name, nesting counted), or `None` when it never
/// closes. One stack pass per name instead of rescanning the
/// remaining tags for every managed element. Matches the old
/// per-element depth scan exactly, including unmatched
/// closing tags being ignored. (The parse path additionally
/// skips re-evaluating nested empty elements; see
/// [`xmp_parse_fields`].)
fn xmp_matching_closes(tags: &[XmlTag]) -> Vec<Option<usize>> {
    let mut matches: Vec<Option<usize>> = vec![None; tags.len()];
    let mut open: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, tag) in tags.iter().enumerate() {
        if tag.closing {
            if let Some(stack) = open.get_mut(tag.name.as_str()) {
                if let Some(open_idx) = stack.pop() {
                    matches[open_idx] = Some(idx);
                }
            }
        } else if !tag.self_closing {
            open.entry(tag.name.as_str()).or_default().push(idx);
        }
    }
    matches
}

/// True when `qname` names `local` in namespace `uri` (conventional
/// prefix accepted when the packet never declares it).
fn xmp_qname_is(
    qname: &str,
    namespaces: &HashMap<String, String>,
    conventional: &str,
    uri: &str,
    local: &str,
) -> bool {
    let Some((prefix, name)) = qname.split_once(':') else {
        return false;
    };
    if name != local {
        return false;
    }
    match namespaces.get(prefix) {
        Some(declared) => declared == uri,
        None => prefix == conventional,
    }
}

/// Managed properties: (conventional prefix, namespace, local name).
/// ModifyDate/MetadataDate are removal-only (restamped on write).
const XMP_MANAGED: [(&str, &str, &str); 15] = [
    ("dc", XMP_NS_DC, "title"),
    ("dc", XMP_NS_DC, "creator"),
    ("dc", XMP_NS_DC, "description"),
    ("pdf", XMP_NS_PDF, "Keywords"),
    ("xmp", XMP_NS_XMP, "CreateDate"),
    ("xmpDM", XMP_NS_DM, "album"),
    ("xmpDM", XMP_NS_DM, "trackNumber"),
    ("xmpDM", XMP_NS_DM, "composer"),
    ("xmpDM", XMP_NS_DM, "artist"),
    ("xmpDM", XMP_NS_DM, "genre"),
    ("xmpDM", XMP_NS_DM, "releaseDate"),
    // Photoshop mirrors of dc:title / xmp:CreateDate: parsed
    // in the same budgeted pass as every other value field
    // (a separate per-element rescan was quadratic on nested
    // unclosed Headline elements) and used as read fallbacks
    // by the WebP/GIF reader. Removal on rewrite is scoped
    // to those formats: the PDF reader has no photoshop
    // fallback, so a PDF rewrite keeps them as unmanaged
    // properties instead of deleting data it never read.
    ("photoshop", XMP_NS_PHOTOSHOP, "Headline"),
    ("photoshop", XMP_NS_PHOTOSHOP, "DateCreated"),
    ("xmp", XMP_NS_XMP, "ModifyDate"),
    ("xmp", XMP_NS_XMP, "MetadataDate"),
];
/// Value-bearing managed properties (all but the removal-only
/// ModifyDate/MetadataDate stamps).
const XMP_VALUE_FIELDS: usize = 13;
/// Index of the first photoshop mirror in `XMP_MANAGED`.
const XMP_PHOTOSHOP_FIRST: usize = 11;

fn xmp_is_managed(
    qname: &str,
    namespaces: &HashMap<String, String>,
    strip_photoshop_mirrors: bool,
) -> bool {
    XMP_MANAGED
        .iter()
        .enumerate()
        .any(|(idx, (prefix, uri, local))| {
            (strip_photoshop_mirrors || idx < XMP_PHOTOSHOP_FIRST || idx >= XMP_VALUE_FIELDS)
                && xmp_qname_is(qname, namespaces, prefix, uri, local)
        })
}

fn xmp_decode_entities(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        // Search only the entity window: an unbounded `find`
        // rescans the tail for every `&` in a packet with no
        // `;`, quadratic.
        let Some(semi) = tail.as_bytes()[..tail.len().min(13)]
            .iter()
            .position(|b| *b == b';')
        else {
            out.push('&');
            rest = &tail[1..];
            continue;
        };
        let entity = &tail[1..semi];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                .or_else(|| {
                    entity
                        .strip_prefix('#')
                        .and_then(|dec| dec.parse::<u32>().ok())
                })
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => out.push(c),
            None => out.push_str(&tail[..=semi]),
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    out
}

/// Text content of an XML fragment: CDATA verbatim, tags dropped,
/// entities decoded.
fn xmp_inner_text(fragment: &str) -> String {
    let mut out = String::new();
    let mut rest = fragment;
    loop {
        if let Some(at) = rest.find("<![CDATA[") {
            out.push_str(&xmp_strip_tags(&rest[..at]));
            let tail = &rest[at + 9..];
            match tail.find("]]>") {
                Some(end) => {
                    out.push_str(&tail[..end]);
                    rest = &tail[end + 3..];
                }
                None => {
                    out.push_str(tail);
                    break;
                }
            }
        } else {
            out.push_str(&xmp_strip_tags(rest));
            break;
        }
    }
    xmp_decode_entities(&out)
}

fn xmp_strip_tags(fragment: &str) -> String {
    let mut out = String::new();
    let mut rest = fragment;
    while let Some(at) = rest.find('<') {
        out.push_str(&rest[..at]);
        match rest[at..].find('>') {
            Some(end) => rest = &rest[at + end + 1..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

fn xmp_clean_value(raw: String) -> Option<String> {
    let value = raw.trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value.chars().take(MAX_TAG_VALUE_CHARS).collect())
    }
}

/// Value of one managed element's inner XML: rdf:Alt/Seq/Bag items
/// (x-default preferred, creator items joined), else plain text.
fn xmp_element_value(inner: &str, join_items: bool) -> Option<String> {
    let (tags, _) = xmp_scan_tags(inner);
    let namespaces = xmp_namespaces(&tags);
    let closes = xmp_matching_closes(&tags);
    let mut items: Vec<(Option<String>, String)> = Vec::new();
    let mut idx = 0usize;
    while idx < tags.len() {
        let tag = &tags[idx];
        if !tag.closing
            && !tag.self_closing
            && xmp_qname_is(&tag.name, &namespaces, "rdf", XMP_NS_RDF, "li")
        {
            let lang = tag
                .attrs
                .iter()
                .find(|(name, _, _, _)| name == "xml:lang")
                .map(|(_, value, _, _)| value.clone());
            let (close_start, j) = match closes[idx] {
                Some(close_idx) => (tags[close_idx].start, close_idx),
                None => (inner.len(), tags.len()),
            };
            if let Some(value) = xmp_clean_value(xmp_inner_text(&inner[tag.end..close_start])) {
                items.push((lang, value));
            }
            idx = j;
        }
        idx += 1;
    }
    if items.is_empty() {
        return xmp_clean_value(xmp_inner_text(inner));
    }
    if join_items {
        return xmp_clean_value(
            items
                .into_iter()
                .map(|(_, value)| value)
                .collect::<Vec<_>>()
                .join(", "),
        );
    }
    if let Some((_, value)) = items
        .iter()
        .find(|(lang, _)| lang.as_deref() == Some("x-default"))
    {
        return Some(value.clone());
    }
    items.into_iter().next().map(|(_, value)| value)
}

/// xmpDM:trackNumber is a bare integer: normalize leading zeros,
/// reject anything else (signs, N/M totals, overflow) as absent
/// rather than guessing a track the packet does not state.
fn xmp_clean_track(value: Option<String>) -> Option<String> {
    let value = value?;
    if value.is_empty() || value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u32>().ok().map(|n| n.to_string())
}

/// True when a value-bearing managed element sits inside
/// another one (photoshop-mirror inside photoshop-mirror
/// excepted: both are the same Title/Year fallback). A
/// wrapper's element value is its inner text, so a nested
/// description's text is also the wrapper field's value:
/// seeding a rewrite/strip from the parsed fields would
/// migrate the nested secret into the wrapper's field and
/// write it back while claiming the nested property
/// removed. Legitimate XMP never nests managed properties
/// (rdf:Alt/Seq/Bag and rdf:li are not managed), so
/// callers treat the packet as incompletely scanned.
fn xmp_has_nested_managed(
    tags: &[XmlTag],
    namespaces: &HashMap<String, String>,
    closes: &[Option<usize>],
    text_len: usize,
) -> bool {
    // Stack of open managed intervals (close start,
    // photoshop mirror), in start order, with running
    // counts so the nesting check stays O(1) per tag even
    // under tens of thousands of nested elements.
    let mut open: Vec<(usize, bool)> = Vec::new();
    let mut open_non_photoshop = 0usize;
    for (idx, tag) in tags.iter().enumerate() {
        if tag.closing {
            continue;
        }
        let Some(field_idx) =
            XMP_MANAGED[..XMP_VALUE_FIELDS]
                .iter()
                .position(|(prefix, uri, local)| {
                    xmp_qname_is(&tag.name, namespaces, prefix, uri, local)
                })
        else {
            continue;
        };
        let photoshop = field_idx >= XMP_PHOTOSHOP_FIRST;
        while open
            .last()
            .is_some_and(|(close_start, _)| *close_start <= tag.start)
        {
            if !open.pop().unwrap().1 {
                open_non_photoshop -= 1;
            }
        }
        let nested = if photoshop {
            open_non_photoshop > 0
        } else {
            !open.is_empty()
        };
        if nested {
            return true;
        }
        if !tag.self_closing {
            let close_start = closes[idx].map_or(text_len, |close_idx| tags[close_idx].start);
            open.push((close_start, photoshop));
            if !photoshop {
                open_non_photoshop += 1;
            }
        }
    }
    false
}

/// Managed fields plus the scan-completeness signal from
/// [`xmp_scan_tags`]: `Some(reason)` means fields past the
/// stopping point may be missing, so rewrite/strip
/// callers must refuse instead of trusting the partial set.
fn xmp_parse_fields(text: &str) -> (PdfXmpFields, Option<&'static str>) {
    let (tags, mut incomplete) = xmp_scan_tags(text);
    let namespaces = xmp_namespaces(&tags);
    let closes = xmp_matching_closes(&tags);
    let mut fields = PdfXmpFields::default();
    fn slot<'a>(fields: &'a mut PdfXmpFields, local: &str) -> &'a mut Option<String> {
        match local {
            "title" => &mut fields.title,
            "creator" => &mut fields.creator,
            "description" => &mut fields.description,
            "Keywords" => &mut fields.keywords,
            "album" => &mut fields.album,
            "trackNumber" => &mut fields.track_number,
            "composer" => &mut fields.composer,
            "artist" => &mut fields.dm_artist,
            "genre" => &mut fields.dm_genre,
            "releaseDate" => &mut fields.dm_release_date,
            "Headline" => &mut fields.photoshop_headline,
            "DateCreated" => &mut fields.photoshop_date_created,
            _ => &mut fields.create_date,
        }
    }
    fn clean(local: &str, value: Option<String>) -> Option<String> {
        if local == "trackNumber" {
            xmp_clean_track(value)
        } else {
            value
        }
    }
    // A managed element with no matching close, or a
    // conflicting namespace declaration for a managed
    // prefix, makes the scan incomplete in the same sense
    // as the tag cap: the element's true end (or namespace)
    // is unknowable, so a rewrite excising only its opening
    // tag would leave its text behind as bare text while
    // claiming the property replaced or removed. Rewrite
    // and strip callers refuse on the signal below. The
    // photoshop mirrors are exempt here: they are read
    // fallbacks only, and a packet of nested unclosed
    // Headline elements must still read (linearly) rather
    // than surface nothing; a WebP/GIF rewrite still
    // refuses an unclosed mirror in `xmp_rewrite_packet`,
    // where mirrors are managed removals.
    if incomplete.is_none() && xmp_namespace_conflict(&tags) {
        incomplete = Some("conflicting namespace declarations for a managed property");
    }
    if incomplete.is_none() && xmp_has_nested_managed(&tags, &namespaces, &closes, text.len()) {
        incomplete = Some("nested managed XMP elements");
    }
    if incomplete.is_none()
        && tags.iter().enumerate().any(|(idx, tag)| {
            !tag.closing
                && !tag.self_closing
                && closes[idx].is_none()
                && XMP_MANAGED[..XMP_PHOTOSHOP_FIRST]
                    .iter()
                    .any(|(prefix, uri, local)| {
                        xmp_qname_is(&tag.name, &namespaces, prefix, uri, local)
                    })
        })
    {
        incomplete = Some("unclosed managed XMP element");
    }
    // Covered span per field: when an element's raw value is
    // empty and its inner XML contains no `&`, every
    // same-field element nested inside it is empty too (its
    // inner text and rdf:li items are a subset of an
    // already-empty span; the `&` guard excludes an entity
    // reference split across the nested element boundary,
    // which can decode to whitespace outside while leaving
    // literal text inside), so re-evaluating each nested
    // repeat -- tens of thousands of unclosed or nested-empty
    // managed elements, each rescanning the remaining packet
    // -- is skipped. Attribute forms still run per tag. A
    // total element-value work cap backstops the shapes the
    // covered span cannot prove empty (a trackNumber whose
    // raw value is present but not a bare integer, nested
    // repeatedly): past the cap, element forms are skipped
    // and attribute forms still apply, but the skip is
    // reported as an incomplete scan -- a budget-skipped
    // element could be the very property a strip claims to
    // remove (nested managed wrappers around a long
    // description), so rewrite/strip callers must refuse
    // instead of trusting the partial field set.
    let mut covered_until = [0usize; XMP_VALUE_FIELDS];
    let mut value_work_remaining = text.len().saturating_mul(8).saturating_add(64 * 1024);
    for (idx, tag) in tags.iter().enumerate() {
        // Attribute forms on rdf:Description and friends.
        for (name, value, _, _) in &tag.attrs {
            for (prefix, uri, local) in XMP_MANAGED[..XMP_VALUE_FIELDS].iter() {
                if xmp_qname_is(name, &namespaces, prefix, uri, local) {
                    let target = slot(&mut fields, local);
                    if target.is_none() {
                        *target = clean(local, xmp_clean_value(xmp_decode_entities(value)));
                    }
                }
            }
        }
        if tag.closing || tag.self_closing {
            continue;
        }
        for (field_idx, (prefix, uri, local)) in XMP_MANAGED[..XMP_VALUE_FIELDS].iter().enumerate()
        {
            if !xmp_qname_is(&tag.name, &namespaces, prefix, uri, local) {
                continue;
            }
            if slot(&mut fields, local).is_some() || tag.start < covered_until[field_idx] {
                continue;
            }
            let close_start = closes[idx].map_or(text.len(), |close_idx| tags[close_idx].start);
            let inner = &text[tag.end..close_start];
            if inner.len() > value_work_remaining {
                if incomplete.is_none() {
                    incomplete = Some("managed element values past the scan work budget");
                }
                continue;
            }
            value_work_remaining -= inner.len();
            let raw = xmp_element_value(inner, matches!(*local, "creator" | "composer"));
            if raw.is_none() && !inner.contains('&') {
                covered_until[field_idx] = covered_until[field_idx].max(close_start);
            }
            *slot(&mut fields, local) = clean(local, raw);
        }
    }
    (fields, incomplete)
}

fn xmp_escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if (c as u32) < 0x20 && !matches!(c, '\t' | '\n' | '\r') => {}
            c => out.push(c),
        }
    }
    out
}

fn xmp_now_iso() -> String {
    let unix = crate::entry::now_unix();
    let secs = unix.rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        format_date_utc(unix),
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// PDF date `D:YYYYMMDDHHmmSS+HH'mm'` -> ISO 8601, preserving the
/// precision the info dictionary actually carries.
fn pdf_date_to_iso(value: &str) -> Option<String> {
    let body = value.strip_prefix("D:").unwrap_or(value);
    let digits: String = body.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() < 4 {
        return None;
    }
    let mut out = digits[..4].to_string();
    if digits.len() >= 6 {
        out.push_str(&format!("-{}", &digits[4..6]));
    }
    if digits.len() >= 8 {
        out.push_str(&format!("-{}", &digits[6..8]));
    }
    if digits.len() >= 10 {
        out.push_str(&format!("T{}", &digits[8..10]));
    }
    if digits.len() >= 12 {
        out.push_str(&format!(":{}", &digits[10..12]));
    }
    if digits.len() >= 14 {
        out.push_str(&format!(":{}", &digits[12..14]));
    }
    let tail = &body[digits.len()..];
    if tail.starts_with('Z') {
        out.push('Z');
    } else if (tail.starts_with('+') || tail.starts_with('-')) && tail.len() >= 3 {
        let sign = &tail[..1];
        let hh = &tail[1..3];
        let mm: String = tail[3..]
            .chars()
            .filter(|c| c.is_ascii_digit())
            .take(2)
            .collect();
        out.push_str(&format!("{sign}{hh}:{:0<2}", mm));
    }
    Some(out)
}

fn xmp_description(fields: &PdfXmpFields) -> String {
    let mut out = String::from(
        "<rdf:Description rdf:about=\"\" \
         xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
         xmlns:pdf=\"http://ns.adobe.com/pdf/1.3/\" \
         xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\" \
         xmlns:xmpDM=\"http://ns.adobe.com/xmp/1.0/DynamicMedia/\">",
    );
    if let Some(title) = &fields.title {
        out.push_str(&format!(
            "<dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">{}</rdf:li></rdf:Alt></dc:title>",
            xmp_escape_text(title)
        ));
    }
    if let Some(creator) = &fields.creator {
        out.push_str(&format!(
            "<dc:creator><rdf:Seq><rdf:li>{}</rdf:li></rdf:Seq></dc:creator>",
            xmp_escape_text(creator)
        ));
    }
    if let Some(description) = &fields.description {
        out.push_str(&format!(
            "<dc:description><rdf:Alt><rdf:li xml:lang=\"x-default\">{}</rdf:li></rdf:Alt></dc:description>",
            xmp_escape_text(description)
        ));
    }
    if let Some(keywords) = &fields.keywords {
        out.push_str(&format!(
            "<pdf:Keywords>{}</pdf:Keywords>",
            xmp_escape_text(keywords)
        ));
    }
    if let Some(create_date) = &fields.create_date {
        out.push_str(&format!(
            "<xmp:CreateDate>{}</xmp:CreateDate>",
            xmp_escape_text(create_date)
        ));
    }
    if let Some(album) = &fields.album {
        out.push_str(&format!(
            "<xmpDM:album>{}</xmpDM:album>",
            xmp_escape_text(album)
        ));
    }
    if let Some(track) = &fields.track_number {
        out.push_str(&format!(
            "<xmpDM:trackNumber>{}</xmpDM:trackNumber>",
            xmp_escape_text(track)
        ));
    }
    if let Some(composer) = &fields.composer {
        out.push_str(&format!(
            "<xmpDM:composer>{}</xmpDM:composer>",
            xmp_escape_text(composer)
        ));
    }
    if let Some(artist) = &fields.dm_artist {
        out.push_str(&format!(
            "<xmpDM:artist>{}</xmpDM:artist>",
            xmp_escape_text(artist)
        ));
    }
    if let Some(genre) = &fields.dm_genre {
        out.push_str(&format!(
            "<xmpDM:genre>{}</xmpDM:genre>",
            xmp_escape_text(genre)
        ));
    }
    if let Some(release_date) = &fields.dm_release_date {
        out.push_str(&format!(
            "<xmpDM:releaseDate>{}</xmpDM:releaseDate>",
            xmp_escape_text(release_date)
        ));
    }
    let now = xmp_now_iso();
    out.push_str(&format!(
        "<xmp:ModifyDate>{now}</xmp:ModifyDate><xmp:MetadataDate>{now}</xmp:MetadataDate>"
    ));
    out.push_str("</rdf:Description>");
    out
}

fn xmp_fresh_packet(fields: &PdfXmpFields) -> String {
    format!(
        "<?xpacket begin=\"\u{FEFF}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
         <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
         <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">{}</rdf:RDF>\
         </x:xmpmeta>\n<?xpacket end=\"w\"?>",
        xmp_description(fields)
    )
}

/// Rewrite a packet's managed properties to `fields`, preserving
/// every other byte. Non-RDF packets become a fresh valid packet.
/// `None` when the tag scan is incomplete (including an
/// unclosed managed element or conflicting namespace
/// declarations for a managed prefix): excising only the
/// managed properties the partial scan saw could leave a stale
/// copy behind (or insert inside an unterminated comment), so
/// the caller refuses by name instead.
fn xmp_rewrite_packet(
    text: &str,
    fields: &PdfXmpFields,
    strip_photoshop_mirrors: bool,
) -> Option<String> {
    let (tags, incomplete) = xmp_scan_tags(text);
    if incomplete.is_some() || xmp_namespace_conflict(&tags) {
        return None;
    }
    let namespaces = xmp_namespaces(&tags);
    let closes = xmp_matching_closes(&tags);
    // A managed element with no matching close has no
    // knowable end: excising only its opening tag would
    // leave its text as bare text in the output while the
    // rewrite claims the property replaced or removed.
    // Refuse (the caller names it) instead. Attribute forms
    // on an unclosed element stay removable: their span is
    // exact regardless of the element's end.
    if tags.iter().enumerate().any(|(idx, tag)| {
        !tag.closing
            && !tag.self_closing
            && closes[idx].is_none()
            && xmp_is_managed(&tag.name, &namespaces, strip_photoshop_mirrors)
    }) {
        return None;
    }
    // Nested managed elements would migrate the inner
    // property's text into the wrapper field's seeded
    // value (see `xmp_has_nested_managed`).
    if xmp_has_nested_managed(&tags, &namespaces, &closes, text.len()) {
        return None;
    }
    let rdf_qname = tags
        .iter()
        .find(|tag| !tag.closing && xmp_qname_is(&tag.name, &namespaces, "rdf", XMP_NS_RDF, "RDF"))
        .map(|tag| tag.name.clone());
    let Some(rdf_qname) = rdf_qname else {
        return Some(xmp_fresh_packet(fields));
    };
    let mut removals: Vec<(usize, usize)> = Vec::new();
    for (idx, tag) in tags.iter().enumerate() {
        for (name, _, span_start, span_end) in &tag.attrs {
            if xmp_is_managed(name, &namespaces, strip_photoshop_mirrors) {
                removals.push((*span_start, *span_end));
            }
        }
        if tag.closing || !xmp_is_managed(&tag.name, &namespaces, strip_photoshop_mirrors) {
            continue;
        }
        if tag.self_closing {
            removals.push((tag.start, tag.end));
            continue;
        }
        let span_end = closes[idx].map_or(tag.end, |close_idx| tags[close_idx].end);
        removals.push((tag.start, span_end));
    }
    removals.sort_unstable();
    let mut cleaned = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end) in removals {
        if start < cursor {
            continue;
        }
        cleaned.push_str(&text[cursor..start]);
        cursor = end;
    }
    cleaned.push_str(&text[cursor..]);
    let closing = format!("</{rdf_qname}>");
    match cleaned.rfind(&closing) {
        Some(at) => {
            cleaned.insert_str(at, &xmp_description(fields));
            Some(cleaned)
        }
        // An RDF element that never closes is malformed,
        // not a non-RDF packet: replacing it with a fresh
        // packet would silently discard every unknown
        // property it carries. Refuse instead.
        None => None,
    }
}

/// Largest XMP packet the WebP/GIF editors will parse or
/// rewrite (the PDF packet cap).
pub(crate) const MAX_XMP_PACKET_BYTES: usize = PDF_XMP_MAX_BYTES;

/// ISO 8601 XMP date -> Details Year (`YYYY[-MM[-DD]]`),
/// keeping only the precision actually present. An
/// impossible month/day (Feb 30, month 13) degrades to
/// year-only, mirroring `parse_exif_stamp`: emitting the
/// impossible date would poison the desired state and
/// block unrelated edits, and dropping the year entirely
/// would lose a fact the packet does state.
fn xmp_year_value(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    if b.len() < 4 || !b[..4].iter().all(|c| c.is_ascii_digit()) || &raw[..4] == "0000" {
        return None;
    }
    let year: u32 = raw[..4].parse().ok()?;
    let mut out = raw[..4].to_string();
    let part = |from: usize| -> Option<u32> {
        let s = raw.get(from..from + 2)?;
        if s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    if b.get(4) == Some(&b'-') {
        let Some(month) = part(5).filter(|m| (1..=12).contains(m)) else {
            return Some(out);
        };
        if b.get(7) == Some(&b'-') {
            match part(8).filter(|d| *d >= 1 && *d <= exif_days_in_month(year, month)) {
                Some(day) => out.push_str(&format!("-{month:02}-{day:02}")),
                None => return Some(out),
            }
        } else {
            out.push_str(&format!("-{month:02}"));
        }
    }
    Some(out)
}

/// Whether an ISO stamp's time-of-day, when present, is a
/// real time. A stamp like `2024-02-29T25:99:99Z` has a
/// real date but an impossible time; preserving it
/// verbatim across sync edits would keep writing a stamp
/// no reader can parse, so preservation requires a
/// plausible `Thh[:mm[:ss]]` (zone suffix unchecked).
fn xmp_stamp_time_plausible(stamp: &str) -> bool {
    let b = stamp.as_bytes();
    if b.len() == 10 {
        return true; // date only, nothing to check
    }
    if b.get(10) != Some(&b'T') {
        return false;
    }
    let part = |from: usize| -> Option<u32> {
        let s = stamp.get(from..from + 2)?;
        if s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    let Some(hour) = part(11).filter(|h| *h < 24) else {
        return false;
    };
    let _ = hour;
    if b.get(13) == Some(&b':') {
        if part(14).filter(|m| *m < 60).is_none() {
            return false;
        }
        if b.get(16) == Some(&b':') && part(17).filter(|s| *s < 60).is_none() {
            return false;
        }
    }
    true
}

/// Details fields from an XMP packet (WebP `XMP ` chunk / GIF
/// application extension): dc:title (photoshop:Headline
/// fallback), dc:creator, dc:description, xmp:CreateDate
/// (xmpDM:releaseDate / photoshop:DateCreated fallbacks) and
/// the xmpDM album/trackNumber/genre/composer set. `None`
/// when the packet is not UTF-8, past the size cap, or
/// cannot be scanned completely (tag cap, unterminated
/// comment/CDATA/processing instruction/tag, unclosed
/// managed element, conflicting namespace declarations, or
/// element values past the scan work budget).
pub(crate) fn xmp_packet_fields(packet: &[u8]) -> Option<Vec<(TagField, String)>> {
    if packet.len() > MAX_XMP_PACKET_BYTES {
        return None;
    }
    let text = std::str::from_utf8(packet).ok()?;
    let (parsed, incomplete) = xmp_parse_fields(text);
    if incomplete.is_some() {
        // Partial fields would let a comments strip claim a
        // description past the stopping point is gone.
        return None;
    }
    // Headline/DateCreated arrive from the same budgeted
    // parse as every other field (see XMP_MANAGED).
    let title = parsed.title.or(parsed.photoshop_headline);
    let year = parsed
        .create_date
        .as_deref()
        .and_then(xmp_year_value)
        .or_else(|| parsed.dm_release_date.as_deref().and_then(xmp_year_value))
        .or_else(|| {
            parsed
                .photoshop_date_created
                .as_deref()
                .and_then(xmp_year_value)
        });
    let mut fields = Vec::new();
    for (field, value) in [
        (TagField::Title, title),
        (TagField::Artist, parsed.creator.or(parsed.dm_artist)),
        (TagField::Album, parsed.album),
        (TagField::Year, year),
        (TagField::Track, parsed.track_number),
        (TagField::Genre, parsed.dm_genre),
        (TagField::Composer, parsed.composer),
        (TagField::Comment, parsed.description),
    ] {
        if let Some(value) = value {
            fields.push((field, value));
        }
    }
    Some(fields)
}

/// Rewrite an XMP packet so its managed properties equal
/// `fields` (the complete desired Details state), preserving
/// unknown RDF properties and pdf:Keywords; a non-RDF packet
/// becomes a fresh valid packet, as in the PDF editor.
/// Creates a fresh packet when `existing` is `None`.
/// Photoshop mirrors are dropped (they are read fallbacks
/// here, so a stale copy must not resurrect). When Year was
/// not itself edited, an existing CreateDate/releaseDate
/// stamp that agrees with the desired Year at the desired
/// precision is preserved verbatim, time of day included,
/// instead of being truncated to the date. The editor
/// never writes a packet its own reader would refuse: a
/// desired value past the tag-value cap, or a result past
/// the packet cap, refuses by name.
pub(crate) fn xmp_packet_rewrite(
    existing: Option<&[u8]>,
    fields: &[(TagField, String)],
    format: &str,
    year_edited: bool,
) -> PropertiesResult<Vec<u8>> {
    for (field, value) in fields {
        if value.chars().count() > MAX_TAG_VALUE_CHARS {
            return Err(PropertiesError::Unsupported(format!(
                "{format} {} value is past the {MAX_TAG_VALUE_CHARS}-character tag limit; refusing to seed an XMP packet with it",
                field.label()
            )));
        }
    }
    let get = |field: TagField| {
        fields
            .iter()
            .find(|(f, _)| *f == field)
            .map(|(_, v)| v.clone())
    };
    let mut desired = PdfXmpFields {
        title: get(TagField::Title),
        creator: get(TagField::Artist),
        description: get(TagField::Comment),
        keywords: None,
        create_date: get(TagField::Year),
        album: get(TagField::Album),
        track_number: get(TagField::Track),
        composer: get(TagField::Composer),
        dm_artist: None,
        dm_genre: get(TagField::Genre),
        dm_release_date: None,
        ..PdfXmpFields::default()
    };
    let packet = match existing {
        None => xmp_fresh_packet(&desired),
        Some(packet) => {
            if packet.len() > MAX_XMP_PACKET_BYTES {
                return Err(PropertiesError::Unsupported(format!(
                    "{format} XMP packet is {} bytes, past the {MAX_XMP_PACKET_BYTES}-byte \
                     rewrite limit; refusing to rewrite it",
                    packet.len()
                )));
            }
            let text = std::str::from_utf8(packet).map_err(|_| {
                PropertiesError::Unsupported(format!(
                    "{format} XMP packet is not UTF-8; refusing to rewrite it"
                ))
            })?;
            let (current, incomplete) = xmp_parse_fields(text);
            if let Some(reason) = incomplete {
                return Err(PropertiesError::Unsupported(format!(
                    "{format} XMP packet cannot be scanned completely ({reason}); \
                     refusing to rewrite it"
                )));
            }
            desired.keywords = current.keywords;
            // Preserve the full existing stamp (time of day,
            // zone) when Year is unedited and the stamp
            // agrees with the desired Year at that precision:
            // the desired Year is date-precision, so writing
            // it back would silently truncate the stamp on
            // every unrelated sync edit.
            let desired_year = desired.create_date.clone();
            let preserve_stamp = |stamp: &Option<String>| -> Option<String> {
                if year_edited {
                    return None;
                }
                let stamp = stamp.as_ref()?;
                let desired_year = desired_year.as_ref()?;
                let stamp_year = xmp_year_value(stamp)?;
                // Only a stamp whose date part is a real
                // full date is preserved: an impossible date
                // (Feb 30) degrades to the desired year-only
                // form instead of being written back verbatim.
                (stamp_year.len() == 10
                    && xmp_stamp_time_plausible(stamp)
                    && (stamp_year == *desired_year
                        || stamp_year
                            .strip_prefix(desired_year.as_str())
                            .is_some_and(|rest| rest.starts_with('-'))))
                .then(|| stamp.clone())
            };
            if let Some(stamp) = preserve_stamp(&current.create_date) {
                desired.create_date = Some(stamp);
            }
            // Mirror the Dynamic Media copies only when the
            // packet already carries them, so no stale copy
            // resurrects and none is invented.
            if current.dm_artist.is_some() {
                desired.dm_artist = desired.creator.clone();
            }
            if current.dm_release_date.is_some() {
                desired.dm_release_date = preserve_stamp(&current.dm_release_date)
                    .or_else(|| desired.create_date.clone());
            }
            // Completeness was checked above, so the
            // rewrite cannot decline; map it anyway rather
            // than unwrap.
            xmp_rewrite_packet(text, &desired, true).ok_or_else(|| {
                PropertiesError::Unsupported(format!(
                    "{format} XMP packet cannot be scanned completely; refusing to rewrite it"
                ))
            })?
        }
    };
    if packet.len() > MAX_XMP_PACKET_BYTES {
        return Err(PropertiesError::Unsupported(format!(
            "{format} XMP rewrite would produce a {}-byte packet, past the \
             {MAX_XMP_PACKET_BYTES}-byte rewrite limit; refusing to write a \
             packet the reader would refuse",
            packet.len()
        )));
    }
    Ok(packet.into_bytes())
}

/// Desired XMP state after an edit: edited fields follow the
/// revised info dictionary exactly (removals included); unedited
/// fields keep the info value, falling back to the existing XMP
/// value so an unrelated edit never drops XMP-only metadata.
fn pdf_xmp_desired(
    revised: &[(String, PdfValue)],
    existing: &PdfXmpFields,
    edits: &[TagEdit],
) -> PdfXmpFields {
    let edited = |field: TagField| edits.iter().any(|edit| edit.field == field);
    let pick = |field: TagField, key: &str, current: &Option<String>| -> Option<String> {
        if edited(field) {
            pdf_info_string(revised, key)
        } else {
            pdf_info_string(revised, key).or_else(|| current.clone())
        }
    };
    // Album/Track/Composer live only in XMP: an edit sets/removes
    // them there, an unrelated edit preserves them verbatim.
    let pick_dm = |field: TagField, current: &Option<String>| -> Option<String> {
        match edits.iter().find(|edit| edit.field == field) {
            Some(edit) => edit.value.clone(),
            None => current.clone(),
        }
    };
    // xmpDM artist/genre/releaseDate mirror their canonical field
    // when the packet already carries them (so no stale copy
    // resurrects) or when that field is the one being edited;
    // otherwise they are not invented.
    let mirror =
        |field: TagField, current: &Option<String>, canonical: &Option<String>| -> Option<String> {
            if edited(field) {
                canonical.clone()
            } else if current.is_some() {
                canonical.clone().or_else(|| current.clone())
            } else {
                None
            }
        };
    let create_date = if edited(TagField::Year) {
        pdf_info_string(revised, "CreationDate").and_then(|value| pdf_date_to_iso(&value))
    } else {
        pdf_info_string(revised, "CreationDate")
            .and_then(|value| pdf_date_to_iso(&value))
            .or_else(|| existing.create_date.clone())
    };
    let creator = pick(TagField::Artist, "Author", &existing.creator);
    let keywords = pick(TagField::Genre, "Keywords", &existing.keywords);
    PdfXmpFields {
        title: pick(TagField::Title, "Title", &existing.title),
        dm_artist: mirror(TagField::Artist, &existing.dm_artist, &creator),
        creator,
        description: pick(TagField::Comment, "Subject", &existing.description),
        dm_genre: mirror(TagField::Genre, &existing.dm_genre, &keywords),
        keywords,
        dm_release_date: mirror(TagField::Year, &existing.dm_release_date, &create_date),
        create_date,
        album: pick_dm(TagField::Album, &existing.album),
        track_number: pick_dm(TagField::Track, &existing.track_number)
            .and_then(|value| xmp_clean_track(Some(value))),
        composer: pick_dm(TagField::Composer, &existing.composer),
        ..PdfXmpFields::default()
    }
}

/// Allocate a fresh object number at/after /Size, skipping defined
/// objects and numbers already claimed by this update.
fn pdf_allocate_object(data: &[u8], trailer: &PdfTrailer, taken: &[u32]) -> PropertiesResult<u32> {
    let mut num = pdf_allocation_start(trailer)?;
    let defined = pdf_defined_gen0_numbers(data, trailer, num)?;
    let taken: HashSet<u32> = taken.iter().copied().collect();
    while taken.contains(&num) || defined.contains(&num) {
        num = num
            .checked_add(1)
            .ok_or_else(|| pdf_invalid("no free object number below the u32 limit"))?;
    }
    Ok(num)
}

/// Objects revising the catalog + metadata stream so the packet
/// reads as `fields`. Returns (objects, new /Root value).
fn pdf_xmp_sync_objects(
    data: &[u8],
    trailer: &PdfTrailer,
    state: &PdfXmpState,
    fields: &PdfXmpFields,
    taken: &[u32],
) -> PropertiesResult<Option<(Vec<PdfAppendObject>, PdfValue)>> {
    let Some(((root_num, root_gen), catalog)) = pdf_catalog(data, trailer)? else {
        return Ok(None);
    };
    let (packet_text, metadata_ref, mut metadata_dict) = match state {
        PdfXmpState::Packet(packet) => (
            // PDF keeps photoshop mirrors: its reader has no
            // photoshop fallback, so they are unmanaged data.
            // pdf_xmp_state already refused incomplete
            // scans as Unreadable; decline to sync if one
            // somehow reaches here.
            match xmp_rewrite_packet(&packet.text, fields, false) {
                Some(text) => text,
                None => return Ok(None),
            },
            if packet.reference.1 < 65_535 {
                (packet.reference.0, packet.reference.1 + 1)
            } else {
                packet.reference
            },
            packet.dict.clone(),
        ),
        PdfXmpState::Absent => (
            xmp_fresh_packet(fields),
            (pdf_allocate_object(data, trailer, taken)?, 0),
            Vec::new(),
        ),
        PdfXmpState::Unreadable(_) => return Ok(None),
    };
    metadata_dict
        .retain(|(key, _)| !matches!(key.as_str(), "Length" | "Filter" | "DecodeParms" | "DP"));
    if pdf_dict_get(&metadata_dict, "Type").is_none() {
        metadata_dict.push(("Type".to_string(), PdfValue::Name("Metadata".to_string())));
    }
    if pdf_dict_get(&metadata_dict, "Subtype").is_none() {
        metadata_dict.push(("Subtype".to_string(), PdfValue::Name("XML".to_string())));
    }
    metadata_dict.push((
        "Length".to_string(),
        PdfValue::Number(packet_text.len().to_string()),
    ));
    let mut cleaned_catalog: Vec<(String, PdfValue)> = catalog
        .into_iter()
        .filter(|(key, _)| key != "Metadata")
        .collect();
    cleaned_catalog.push((
        "Metadata".to_string(),
        PdfValue::Ref(metadata_ref.0, metadata_ref.1),
    ));
    let new_root_gen = if root_gen < 65_535 {
        root_gen + 1
    } else {
        root_gen
    };
    Ok(Some((
        vec![
            PdfAppendObject {
                num: metadata_ref.0,
                gen: metadata_ref.1,
                dict: metadata_dict,
                stream: Some(packet_text.into_bytes()),
            },
            PdfAppendObject::dict(root_num, new_root_gen, cleaned_catalog),
        ],
        PdfValue::Ref(root_num, new_root_gen),
    )))
}

fn edit_pdf(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    // Album/Track/Composer have no info-dictionary equivalent and
    // are stored in XMP Dynamic Media; Track there is a bare
    // integer, so an N/M total is refused rather than truncated.
    let mut edits: Vec<TagEdit> = edits.to_vec();
    for edit in &mut edits {
        if edit.field == TagField::Track {
            if let Some(value) = &edit.value {
                if value.contains('/') {
                    return Err(PropertiesError::Unsupported(format!(
                        "PDF Track total in {value:?} (xmpDM:trackNumber is a single integer with no total)"
                    )));
                }
                edit.value = Some(xmp_clean_track(Some(value.clone())).ok_or_else(|| {
                    PropertiesError::Invalid(format!("Track must be a number, got {value:?}"))
                })?);
            }
        }
    }
    let edits = &edits[..];
    pdf_refuse_signed(data)?;
    let trailer = pdf_parse_trailer(data)?;
    // Setting an XMP-only field needs a catalog to hang /Metadata
    // off; without one the edit would silently vanish.
    if edits
        .iter()
        .any(|edit| pdf_field_key(edit.field).is_none() && edit.value.is_some())
        && pdf_catalog(data, &trailer)?.is_none()
    {
        return Err(PropertiesError::Unsupported(
            "PDF Album/Track/Composer editing (catalog is not a plain object, nowhere to store XMP)"
                .to_string(),
        ));
    }
    let (info, existing_ref) = pdf_info_dict(data, &trailer)?;
    let mut revised: Vec<(String, PdfValue)> = info.clone();
    for edit in edits {
        let Some(key) = pdf_field_key(edit.field) else {
            continue;
        };
        let existing_value = pdf_info_string(&info, key);
        revised.retain(|(k, _)| k != key);
        if let Some(value) = &edit.value {
            let stored = if edit.field == TagField::Year {
                pdf_creation_date(value, existing_value.as_deref())?
            } else {
                value.clone()
            };
            revised.push((key.to_string(), PdfValue::Str(pdf_encode_text(&stored))));
        }
    }
    let normalized = |dict: &[(String, PdfValue)]| {
        let mut rows: Vec<(String, PdfValue)> = dict.to_vec();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    };
    let info_changed = normalized(&revised) != normalized(&info);
    // Keep the XMP packet in step: XMP-preferring readers must not
    // keep showing pre-edit values, and a stale packet is repaired
    // even when the info edit itself is a no-op.
    let xmp_state = pdf_xmp_state(data, &trailer);
    let existing_xmp = match &xmp_state {
        PdfXmpState::Packet(packet) => packet.fields.clone(),
        _ => PdfXmpFields::default(),
    };
    let desired_xmp = pdf_xmp_desired(&revised, &existing_xmp, edits);
    // An XMP-only field being set is a change even when the info
    // dictionary does not move; removing one from a packetless
    // file is a no-op that appends nothing.
    let xmp_only_set = edits
        .iter()
        .any(|edit| pdf_field_key(edit.field).is_none() && edit.value.is_some());
    let xmp_only_edited = edits.iter().any(|edit| pdf_field_key(edit.field).is_none());
    let xmp_needed = match &xmp_state {
        PdfXmpState::Packet(packet) => packet.fields != desired_xmp,
        PdfXmpState::Absent => {
            (info_changed || xmp_only_set)
                && desired_xmp.any()
                && pdf_catalog(data, &trailer)?.is_some()
        }
        PdfXmpState::Unreadable(reason) => {
            if info_changed || xmp_only_edited {
                return Err(PropertiesError::Unsupported(format!(
                    "PDF XMP metadata cannot be synced ({reason}); refusing to leave it stale"
                )));
            }
            false
        }
    };
    if !info_changed && !xmp_needed {
        return Ok(data.to_vec());
    }
    let root = pdf_dict_get(&trailer.dict, "Root")
        .cloned()
        .ok_or_else(|| pdf_invalid("trailer has no /Root"))?;
    let mut objects: Vec<PdfAppendObject> = Vec::new();
    let (num, gen, mut size) = pdf_info_target(data, &trailer, existing_ref)?;
    let info_ref = if info_changed {
        revised.retain(|(k, _)| k != "ModDate");
        revised.push((
            "ModDate".to_string(),
            PdfValue::Str(pdf_now_date().into_bytes()),
        ));
        objects.push(PdfAppendObject::dict(num, gen, revised));
        (num, gen)
    } else if let Some(reference) = existing_ref {
        reference
    } else {
        // XMP-only repair with no info object yet: append the
        // (unchanged) info dictionary so the trailer /Info the
        // update carries points at a real object.
        objects.push(PdfAppendObject::dict(num, gen, revised));
        (num, gen)
    };
    let mut new_root = root;
    if xmp_needed {
        match pdf_xmp_sync_objects(data, &trailer, &xmp_state, &desired_xmp, &[info_ref.0])? {
            Some((xmp_objects, synced_root)) => {
                objects.extend(xmp_objects);
                new_root = synced_root;
            }
            None => {
                return Err(PropertiesError::Unsupported(
                    "PDF XMP metadata cannot be synced (catalog is not a plain object)".to_string(),
                ));
            }
        }
    }
    size = objects
        .iter()
        .map(|object| object.num.saturating_add(1))
        .max()
        .unwrap_or(0)
        .max(size);
    Ok(pdf_append_update(
        data, &trailer, &objects, info_ref, new_root, size,
    ))
}

fn strip_pdf(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    pdf_refuse_signed(data)?;
    let trailer = pdf_parse_trailer(data)?;
    let (info, existing_ref) = pdf_info_dict(data, &trailer)?;
    let mut revised = info.clone();
    if options.all_tags {
        for (key, _) in &info {
            removed.push(format!("PDF info /{key}"));
        }
        revised.clear();
    } else if options.comments {
        if pdf_dict_get(&info, "Subject").is_some() {
            removed.push("PDF info /Subject".to_string());
        }
        revised.retain(|(k, _)| k != "Subject");
    }
    // XMP metadata (may carry EXIF/GPS) hangs off the catalog.
    let root = pdf_dict_get(&trailer.dict, "Root")
        .cloned()
        .ok_or_else(|| pdf_invalid("trailer has no /Root"))?;
    let mut objects: Vec<PdfAppendObject> = Vec::new();
    let mut new_root = root.clone();
    if options.exif || options.all_tags {
        if let Some((root_num, root_gen)) = root.as_ref() {
            if let Some(catalog) = pdf_find_object_dict(data, &trailer, root_num, root_gen)? {
                if pdf_dict_get(&catalog, "Metadata").is_some() {
                    let cleaned: Vec<(String, PdfValue)> = catalog
                        .into_iter()
                        .filter(|(k, _)| k != "Metadata")
                        .collect();
                    let gen = if root_gen < 65_535 {
                        root_gen + 1
                    } else {
                        root_gen
                    };
                    objects.push(PdfAppendObject::dict(root_num, gen, cleaned));
                    new_root = PdfValue::Ref(root_num, gen);
                    removed.push("PDF XMP /Metadata stream reference".to_string());
                    // Name the Dynamic Media fields that go with
                    // it when the packet is readable; an
                    // unreadable packet still strips by reference.
                    if let PdfXmpState::Packet(packet) = pdf_xmp_state(data, &trailer) {
                        for (present, name) in [
                            (packet.fields.album.is_some(), "PDF XMP xmpDM:album"),
                            (
                                packet.fields.track_number.is_some(),
                                "PDF XMP xmpDM:trackNumber",
                            ),
                            (packet.fields.composer.is_some(), "PDF XMP xmpDM:composer"),
                        ] {
                            if present {
                                removed.push(name.to_string());
                            }
                        }
                    }
                }
            }
        }
    } else if options.comments {
        // The subject also lives in XMP as dc:description; leaving
        // it would resurrect the comment on the next read.
        let xmp_state = pdf_xmp_state(data, &trailer);
        match &xmp_state {
            PdfXmpState::Packet(packet) if packet.fields.description.is_some() => {
                let mut fields = packet.fields.clone();
                fields.description = None;
                if let Some((xmp_objects, synced_root)) =
                    pdf_xmp_sync_objects(data, &trailer, &xmp_state, &fields, &[])?
                {
                    objects.extend(xmp_objects);
                    new_root = synced_root;
                    removed.push("PDF XMP dc:description".to_string());
                }
            }
            PdfXmpState::Unreadable(reason) => {
                return Err(PropertiesError::Unsupported(format!(
                    "PDF XMP metadata cannot be checked for a description ({reason})"
                )));
            }
            _ => {}
        }
    }
    if revised == info && objects.is_empty() {
        return Ok(data.to_vec());
    }
    let (num, gen, size) = pdf_info_target(data, &trailer, existing_ref)?;
    let size = objects
        .iter()
        .map(|object| object.num.saturating_add(1))
        .max()
        .unwrap_or(0)
        .max(size);
    // XMP-only strip: keep pointing at the existing info object
    // instead of appending an unchanged revision of it.
    let info_ref = if revised == info {
        existing_ref.unwrap_or((num, gen))
    } else {
        objects.push(PdfAppendObject::dict(num, gen, revised));
        (num, gen)
    };
    Ok(pdf_append_update(
        data, &trailer, &objects, info_ref, new_root, size,
    ))
}

// --- SVG title/description + Dublin Core -----------------------------------
//
// SVG is XML text, edited as span replacements only: every
// byte outside an edited `<title>`/`<desc>`/Dublin Core span
// (drawing content, styles, scripts, comments, formatting)
// is preserved exactly. Title maps to a direct-child
// `<title>` (Dublin Core `dc:title` in `<metadata>` kept in
// sync when present), Comment to `<desc>` (`dc:description`
// in sync), Artist to `dc:creator`, Year to `dc:date`;
// Album/Track/Genre/Composer have no SVG equivalent and are
// refused. Setting Artist/Year with no Dublin Core present
// creates the `metadata`/RDF block (or inserts into an
// existing RDF container); setting Title/Comment creates
// `<title>`/`<desc>` as first children of the root. Strip
// is broader than read/edit: title/desc/metadata/Dublin
// Core are removed at any depth (nested metadata is where
// editors put RDF), outermost spans only.
//
// Safety: bounded size, UTF-8 only (a declared non-UTF-8
// encoding or a UTF-16 BOM refuses by name rather than
// corrupting), DOCTYPE internal subsets declaring entities
// refuse (nothing is ever fetched or expanded), duplicate
// title/desc/Dublin Core targets refuse rewrites (reads
// take the first), nested markup inside a field refuses
// rewrites, unknown entities in a field refuse, and values
// are XML-escaped on write.

const MAX_SVG_BYTES: usize = 64 * 1024 * 1024;
const DC_NS: &str = "http://purl.org/dc/elements/1.1/";
const RDF_NS: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";

fn svg_unsupported(what: String) -> PropertiesError {
    PropertiesError::Unsupported(what)
}

fn svg_invalid(what: &str) -> PropertiesError {
    PropertiesError::Invalid(format!("malformed SVG: {what}"))
}

/// Cheap root check for format detection: skip the XML
/// prolog (declaration, comments, processing instructions,
/// DOCTYPE) and require an `<svg>` root element. UTF-16
/// documents are detected too, so they can be refused by
/// name instead of falling through as unknown.
fn is_svg_bytes(data: &[u8]) -> bool {
    if data.starts_with(&[0xFF, 0xFE, 0x3C, 0x00]) || data.starts_with(&[0xFE, 0xFF, 0x00, 0x3C]) {
        return true;
    }
    match scan_svg_prolog(data) {
        Ok(prolog) => svg_root_name(data, prolog.root_at)
            .map(|(_, local)| local == "svg")
            .unwrap_or(false),
        Err(_) => false,
    }
}

struct SvgProlog {
    root_at: usize,
    encoding: Option<String>,
    doctype_entities: bool,
}

/// Scan the XML prolog on raw bytes (detection must work
/// before UTF-8 validation). Bounded: a prolog past 1 MiB
/// is not a plausible SVG header.
fn scan_svg_prolog(data: &[u8]) -> Result<SvgProlog, String> {
    let mut pos = 0usize;
    if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
        pos = 3;
    }
    let mut encoding = None;
    let mut doctype_entities = false;
    let limit = data.len().min(1024 * 1024);
    loop {
        while pos < limit && matches!(data[pos], b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        }
        if pos >= limit {
            return Err("no root element".to_string());
        }
        if data[pos..].starts_with(b"<?") {
            let end = find_subslice(&data[pos..limit], b"?>")
                .map(|i| pos + i + 2)
                .ok_or("unterminated processing instruction")?;
            if data[pos..].starts_with(b"<?xml")
                && matches!(data.get(pos + 5), Some(b' ') | Some(b'\t') | Some(b'?'))
            {
                encoding = svg_declared_encoding(&data[pos..end]);
            }
            pos = end;
        } else if data[pos..].starts_with(b"<!--") {
            let end = find_subslice(&data[pos..limit], b"-->")
                .map(|i| pos + i + 3)
                .ok_or("unterminated comment")?;
            pos = end;
        } else if data[pos..].starts_with(b"<!DOCTYPE") {
            // Walk to the closing '>' at bracket depth 0,
            // respecting quotes and the internal subset.
            let mut i = pos + 9;
            let mut subset: Option<(usize, usize)> = None;
            let mut subset_closed = false;
            let mut quote: Option<u8> = None;
            let mut end = None;
            while i < limit {
                let b = data[i];
                match quote {
                    Some(q) => {
                        if b == q {
                            quote = None;
                        }
                    }
                    None => match b {
                        b'"' | b'\'' => quote = Some(b),
                        b'[' if subset.is_none() => subset = Some((i, i)),
                        b']' => {
                            if let Some((start, _)) = subset {
                                subset = Some((start, i));
                                subset_closed = true;
                            }
                        }
                        b'>' if subset.is_none() || subset_closed => {
                            end = Some(i + 1);
                            break;
                        }
                        _ => {}
                    },
                }
                i += 1;
            }
            let end = end.ok_or("unterminated DOCTYPE")?;
            if let Some((start, subset_end)) = subset {
                if subset_end > start {
                    let inner = &data[start..subset_end];
                    if find_subslice(inner, b"<!ENTITY").is_some()
                        || find_subslice(inner, b"<!%").is_some()
                    {
                        doctype_entities = true;
                    }
                }
            }
            pos = end;
        } else {
            break;
        }
    }
    Ok(SvgProlog {
        root_at: pos,
        encoding,
        doctype_entities,
    })
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// `encoding="..."` from an XML declaration, if present.
fn svg_declared_encoding(decl: &[u8]) -> Option<String> {
    let at = find_subslice(decl, b"encoding")? + 8;
    let rest = &decl[at..];
    let eq = rest.iter().position(|b| *b == b'=')?;
    if rest[..eq].iter().any(|b| !matches!(b, b' ' | b'\t')) {
        return None;
    }
    let rest = &rest[eq + 1..];
    let quote_at = rest.iter().position(|b| *b == b'"' || *b == b'\'')?;
    if rest[..quote_at].iter().any(|b| !matches!(b, b' ' | b'\t')) {
        return None;
    }
    let quote = rest[quote_at];
    let value = &rest[quote_at + 1..];
    let end = value.iter().position(|b| *b == quote)?;
    Some(String::from_utf8_lossy(&value[..end]).into_owned())
}

/// Qualified name at a `<` position: (prefix, local).
fn svg_root_name(data: &[u8], at: usize) -> Option<(Option<String>, String)> {
    if data.get(at) != Some(&b'<') {
        return None;
    }
    let mut end = at + 1;
    while end < data.len() && svg_name_byte(data[end]) {
        end += 1;
    }
    if end == at + 1 {
        return None;
    }
    // The name must be followed by whitespace, '/' or '>'.
    if !matches!(
        data.get(end),
        Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n') | Some(b'/') | Some(b'>')
    ) {
        return None;
    }
    let name = std::str::from_utf8(&data[at + 1..end]).ok()?;
    Some(split_qname(name))
}

fn svg_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':') || b >= 0x80
}

fn split_qname(name: &str) -> (Option<String>, String) {
    match name.split_once(':') {
        Some((prefix, local)) if !prefix.is_empty() && !local.is_empty() => {
            (Some(prefix.to_string()), local.to_string())
        }
        _ => (None, name.to_string()),
    }
}

#[derive(Debug, Clone)]
struct SvgAttr {
    name: String,
    /// Span of the value inside its quotes.
    value_start: usize,
    value_end: usize,
    /// Span of the whole attribute including leading space.
    span_start: usize,
    span_end: usize,
}

#[derive(Debug, Clone)]
struct SvgElement {
    name: String,
    prefix: Option<String>,
    local: String,
    start: usize,
    inner_start: usize,
    inner_end: usize,
    end: usize,
    self_closing: bool,
    parent: Option<usize>,
    /// Nested element/comment/PI inside (CDATA is text).
    has_markup: bool,
    /// Inside (or itself) a `<metadata>` at any depth —
    /// editors commonly nest RDF metadata inside groups,
    /// and strip must reach it there.
    in_metadata: bool,
    attrs: Vec<SvgAttr>,
}

struct SvgDoc {
    elements: Vec<SvgElement>,
    root: usize,
}

impl SvgDoc {
    fn direct_children(&self, local: &str) -> Vec<usize> {
        self.elements
            .iter()
            .enumerate()
            .filter(|(_, e)| e.parent == Some(self.root) && e.local == local)
            .map(|(i, _)| i)
            .collect()
    }

    fn in_metadata(&self, idx: usize) -> bool {
        self.elements[idx].in_metadata
    }

    /// Namespace URI bound to `prefix` at element `idx`
    /// (walking ancestors), if declared. Memoized per
    /// (element, prefix) so a deep metadata subtree with
    /// many Dublin Core candidates stays linear.
    fn ns_binding(
        &self,
        text: &str,
        idx: usize,
        prefix: &str,
        cache: &mut HashMap<(usize, String), Option<String>>,
    ) -> Option<String> {
        let mut path = Vec::new();
        let mut cur = idx;
        let result = loop {
            if let Some(hit) = cache.get(&(cur, prefix.to_string())) {
                break hit.clone();
            }
            path.push(cur);
            let e = &self.elements[cur];
            let declared = e.attrs.iter().find_map(|attr| {
                if attr.name == format!("xmlns:{prefix}") {
                    Some(text[attr.value_start..attr.value_end].to_string())
                } else {
                    None
                }
            });
            if let Some(uri) = declared {
                break Some(uri);
            }
            match e.parent {
                Some(parent) => cur = parent,
                None => break None,
            }
        };
        for node in path {
            cache.insert((node, prefix.to_string()), result.clone());
        }
        result
    }

    /// Dublin Core qualification: the prefix is bound to the
    /// DC namespace, or is literally `dc` and not bound
    /// elsewhere.
    fn is_dc(
        &self,
        text: &str,
        idx: usize,
        prefix: &Option<String>,
        cache: &mut HashMap<(usize, String), Option<String>>,
    ) -> bool {
        let Some(prefix) = prefix else {
            return false;
        };
        match self.ns_binding(text, idx, prefix, cache) {
            Some(uri) => uri == DC_NS,
            None => prefix == "dc",
        }
    }
}

/// Validate the document-level constraints and return the
/// text. Refusals are by name: size, UTF-16, declared
/// non-UTF-8 encoding, DOCTYPE entities, invalid UTF-8.
fn svg_text(data: &[u8]) -> PropertiesResult<&str> {
    if data.len() > MAX_SVG_BYTES {
        return Err(svg_unsupported(format!(
            "SVG larger than {} MiB; refusing to rewrite",
            MAX_SVG_BYTES / (1024 * 1024)
        )));
    }
    if data.starts_with(&[0xFF, 0xFE]) || data.starts_with(&[0xFE, 0xFF]) {
        return Err(svg_unsupported(
            "SVG in UTF-16; only UTF-8 SVG metadata can be edited".to_string(),
        ));
    }
    let prolog = scan_svg_prolog(data).map_err(|e| svg_invalid(&e))?;
    if prolog.doctype_entities {
        return Err(svg_unsupported(
            "SVG DOCTYPE declares entities; refusing to expand or rewrite".to_string(),
        ));
    }
    if let Some(encoding) = &prolog.encoding {
        let normalized = encoding.trim().to_ascii_lowercase();
        if normalized != "utf-8" && normalized != "utf8" {
            return Err(svg_unsupported(format!(
                "SVG declared encoding {encoding:?}; only UTF-8 SVG metadata can be edited"
            )));
        }
    }
    std::str::from_utf8(data)
        .map_err(|_| svg_unsupported("SVG is not valid UTF-8; refusing to rewrite".to_string()))
}

/// Parse attributes in a start-tag span (`<name ...>` or
/// `<name .../>`). Values are entity-decoded on demand;
/// here only spans are recorded.
fn parse_svg_attrs(text: &str, mut pos: usize, tag_end: usize) -> PropertiesResult<Vec<SvgAttr>> {
    let bytes = text.as_bytes();
    let mut attrs = Vec::new();
    loop {
        let span_start = pos;
        while pos < tag_end && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        }
        if pos >= tag_end {
            break;
        }
        if bytes[pos] == b'/' && pos + 1 == tag_end {
            break; // self-closing marker; tag_end is the '>'
        }
        let name_start = pos;
        while pos < tag_end && svg_name_byte(bytes[pos]) {
            pos += 1;
        }
        if pos == name_start {
            return Err(svg_invalid("bad attribute name"));
        }
        let name = text[name_start..pos].to_string();
        while pos < tag_end && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        }
        if pos >= tag_end || bytes[pos] != b'=' {
            return Err(svg_invalid("attribute without value"));
        }
        pos += 1;
        while pos < tag_end && matches!(bytes[pos], b' ' | b'\t' | b'\r' | b'\n') {
            pos += 1;
        }
        if pos >= tag_end || !matches!(bytes[pos], b'"' | b'\'') {
            return Err(svg_invalid("attribute value not quoted"));
        }
        let quote = bytes[pos];
        let value_start = pos + 1;
        let mut value_end = value_start;
        while value_end < tag_end && bytes[value_end] != quote {
            if bytes[value_end] == b'<' {
                return Err(svg_invalid("'<' in attribute value"));
            }
            value_end += 1;
        }
        if value_end >= tag_end {
            return Err(svg_invalid("unterminated attribute value"));
        }
        pos = value_end + 1;
        if attrs.iter().any(|a: &SvgAttr| a.name == name) {
            return Err(svg_invalid("duplicate attribute"));
        }
        attrs.push(SvgAttr {
            name,
            value_start,
            value_end,
            span_start,
            span_end: pos,
        });
        if attrs.len() > 4096 {
            return Err(svg_invalid("too many attributes"));
        }
    }
    Ok(attrs)
}

/// Tokenize the document into an element list with spans,
/// validating tag matching. Only structure is checked;
/// drawing content is never interpreted.
fn parse_svg(text: &str) -> PropertiesResult<SvgDoc> {
    let bytes = text.as_bytes();
    let prolog = scan_svg_prolog(bytes).map_err(|e| svg_invalid(&e))?;
    let mut pos = prolog.root_at;
    let mut elements: Vec<SvgElement> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut root: Option<usize> = None;
    // Whether each stack frame is inside a metadata subtree
    // (attributes are captured there and near the root).
    let mut capture_stack: Vec<bool> = Vec::new();
    let mut total_attrs = 0usize;
    while pos < bytes.len() {
        if bytes[pos] != b'<' {
            // Text run: outside the root only whitespace is
            // legal (prolog/epilog misc).
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b'<' {
                pos += 1;
            }
            if stack.is_empty() && !text[start..pos].trim().is_empty() {
                return Err(svg_invalid("text outside the root element"));
            }
            continue;
        }
        if bytes[pos..].starts_with(b"<!--") {
            let end = find_subslice(&bytes[pos..], b"-->")
                .map(|i| pos + i + 3)
                .ok_or_else(|| svg_invalid("unterminated comment"))?;
            if let Some(&top) = stack.last() {
                elements[top].has_markup = true;
            }
            pos = end;
        } else if bytes[pos..].starts_with(b"<![CDATA[") {
            if stack.is_empty() {
                return Err(svg_invalid("CDATA outside the root element"));
            }
            let end = find_subslice(&bytes[pos..], b"]]>")
                .map(|i| pos + i + 3)
                .ok_or_else(|| svg_invalid("unterminated CDATA section"))?;
            pos = end;
        } else if bytes[pos..].starts_with(b"<?") {
            let end = find_subslice(&bytes[pos..], b"?>")
                .map(|i| pos + i + 2)
                .ok_or_else(|| svg_invalid("unterminated processing instruction"))?;
            if let Some(&top) = stack.last() {
                elements[top].has_markup = true;
            }
            pos = end;
        } else if bytes[pos..].starts_with(b"<!") {
            // DOCTYPE was handled in the prolog; anything
            // else here is not valid inside the document.
            return Err(svg_invalid("unexpected markup declaration"));
        } else if bytes[pos..].starts_with(b"</") {
            let mut end = pos + 2;
            while end < bytes.len() && svg_name_byte(bytes[end]) {
                end += 1;
            }
            let name = &text[pos + 2..end];
            while end < bytes.len() && matches!(bytes[end], b' ' | b'\t' | b'\r' | b'\n') {
                end += 1;
            }
            if end >= bytes.len() || bytes[end] != b'>' || name.is_empty() {
                return Err(svg_invalid("bad end tag"));
            }
            let Some(top) = stack.pop() else {
                return Err(svg_invalid("end tag without start tag"));
            };
            capture_stack.pop();
            if elements[top].name != name {
                return Err(svg_invalid("mismatched end tag"));
            }
            elements[top].inner_end = pos;
            elements[top].end = end + 1;
            pos = end + 1;
        } else {
            // Start tag: find its '>' respecting quotes.
            let mut end = pos + 1;
            let mut quote: Option<u8> = None;
            while end < bytes.len() {
                match quote {
                    Some(q) => {
                        if bytes[end] == q {
                            quote = None;
                        }
                    }
                    None => match bytes[end] {
                        b'"' | b'\'' => quote = Some(bytes[end]),
                        b'>' => break,
                        b'<' => return Err(svg_invalid("'<' in start tag")),
                        _ => {}
                    },
                }
                end += 1;
            }
            if end >= bytes.len() {
                return Err(svg_invalid("unterminated start tag"));
            }
            let self_closing = end > pos + 1 && bytes[end - 1] == b'/';
            let mut name_end = pos + 1;
            while name_end < end && svg_name_byte(bytes[name_end]) {
                name_end += 1;
            }
            if name_end == pos + 1 {
                return Err(svg_invalid("bad element name"));
            }
            let name = text[pos + 1..name_end].to_string();
            let (prefix, local) = split_qname(&name);
            let parent = stack.last().copied();
            if parent.is_none() {
                if root.is_some() {
                    return Err(svg_invalid("multiple root elements"));
                }
                if local != "svg" {
                    return Err(svg_invalid("root element is not <svg>"));
                }
            }
            if stack.len() > 512 {
                return Err(svg_invalid("element nesting too deep"));
            }
            if elements.len() >= 1_000_000 {
                return Err(svg_unsupported(
                    "SVG with over a million elements; refusing to rewrite".to_string(),
                ));
            }
            let in_metadata = capture_stack.last().copied().unwrap_or(false) || local == "metadata";
            let capture = stack.len() <= 1 || in_metadata;
            let attrs = if capture {
                let attrs = parse_svg_attrs(text, name_end, end)?;
                total_attrs = total_attrs.saturating_add(attrs.len());
                if total_attrs > 262_144 {
                    return Err(svg_unsupported(
                        "SVG metadata with too many attributes; refusing to rewrite".to_string(),
                    ));
                }
                attrs
            } else {
                Vec::new()
            };
            if let Some(top) = parent {
                elements[top].has_markup = true;
            }
            let idx = elements.len();
            if parent.is_none() {
                root = Some(idx);
            }
            elements.push(SvgElement {
                name,
                prefix,
                local,
                start: pos,
                inner_start: end + 1,
                inner_end: end + 1,
                end: end + 1,
                self_closing,
                parent,
                has_markup: false,
                in_metadata,
                attrs,
            });
            if !self_closing {
                stack.push(idx);
                capture_stack.push(in_metadata);
            }
            pos = end + 1;
        }
    }
    if !stack.is_empty() {
        return Err(svg_invalid("unclosed element"));
    }
    let root = root.ok_or_else(|| svg_invalid("no root element"))?;
    Ok(SvgDoc { elements, root })
}

/// Decode XML text: predefined entities, numeric character
/// references and CDATA sections. Unknown entities refuse —
/// they would need a DTD we never expand.
fn decode_svg_text(raw: &str) -> PropertiesResult<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    loop {
        if let Some(cdata) = rest.find("<![CDATA[") {
            out.push_str(&decode_svg_entities(&rest[..cdata])?);
            let body = &rest[cdata + 9..];
            let end = body
                .find("]]>")
                .ok_or_else(|| svg_invalid("unterminated CDATA section"))?;
            out.push_str(&body[..end]);
            rest = &body[end + 3..];
        } else {
            out.push_str(&decode_svg_entities(rest)?);
            break;
        }
    }
    Ok(out)
}

fn decode_svg_entities(raw: &str) -> PropertiesResult<String> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        let semi = tail
            .find(';')
            .filter(|i| *i <= 12)
            .ok_or_else(|| svg_invalid("unterminated entity reference"))?;
        let entity = &tail[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                let n = u32::from_str_radix(&entity[2..], 16)
                    .map_err(|_| svg_invalid("bad character reference"))?;
                out.push(char::from_u32(n).ok_or_else(|| svg_invalid("bad character reference"))?);
            }
            _ if entity.starts_with('#') => {
                let n: u32 = entity[1..]
                    .parse()
                    .map_err(|_| svg_invalid("bad character reference"))?;
                out.push(char::from_u32(n).ok_or_else(|| svg_invalid("bad character reference"))?);
            }
            _ => {
                return Err(svg_unsupported(format!(
                    "SVG entity &{entity}; in metadata; refusing to expand"
                )))
            }
        }
        rest = &tail[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// Text content of an element (nested markup contributes
/// its text, as `textContent` would), trimmed.
fn svg_element_text(text: &str, doc: &SvgDoc, idx: usize) -> PropertiesResult<String> {
    let e = &doc.elements[idx];
    if e.self_closing {
        return Ok(String::new());
    }
    let inner = &text[e.inner_start..e.inner_end];
    if !e.has_markup {
        return Ok(decode_svg_text(inner)?.trim().to_string());
    }
    // Strip tags/comments/PIs, keeping text and CDATA.
    let bytes = inner.as_bytes();
    let mut kept = String::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos..].starts_with(b"<![CDATA[") {
            let end = find_subslice(&bytes[pos..], b"]]>")
                .map(|i| pos + i + 3)
                .ok_or_else(|| svg_invalid("unterminated CDATA section"))?;
            kept.push_str(&inner[pos..end]);
            pos = end;
        } else if bytes[pos] == b'<' {
            let end = inner[pos..]
                .find('>')
                .map(|i| pos + i + 1)
                .ok_or_else(|| svg_invalid("unterminated tag"))?;
            pos = end;
        } else {
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b'<' {
                pos += 1;
            }
            kept.push_str(&inner[start..pos]);
        }
    }
    Ok(decode_svg_text(&kept)?.trim().to_string())
}

fn escape_svg_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

fn escape_svg_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

/// Where a field lives in an SVG: a native element, a
/// Dublin Core element inside `<metadata>`, or a Dublin
/// Core attribute on an RDF container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SvgTarget {
    Native(usize),
    DcElement(usize),
    DcAttr(usize, usize), // element index, attr index
}

fn svg_dc_local(field: TagField) -> Option<&'static str> {
    match field {
        TagField::Title => Some("title"),
        TagField::Artist => Some("creator"),
        TagField::Year => Some("date"),
        TagField::Comment => Some("description"),
        _ => None,
    }
}

fn svg_targets(text: &str, doc: &SvgDoc, field: TagField) -> Vec<SvgTarget> {
    let mut targets = Vec::new();
    match field {
        TagField::Title => {
            for idx in doc.direct_children("title") {
                targets.push(SvgTarget::Native(idx));
            }
        }
        TagField::Comment => {
            for idx in doc.direct_children("desc") {
                targets.push(SvgTarget::Native(idx));
            }
        }
        _ => {}
    }
    let Some(dc_local) = svg_dc_local(field) else {
        return targets;
    };
    let mut ns_cache: HashMap<(usize, String), Option<String>> = HashMap::new();
    for (idx, e) in doc.elements.iter().enumerate() {
        if idx == doc.root || !doc.in_metadata(idx) {
            continue;
        }
        if e.local == dc_local && doc.is_dc(text, idx, &e.prefix, &mut ns_cache) {
            targets.push(SvgTarget::DcElement(idx));
        }
        // RDF property attributes on Description/Work nodes.
        if matches!(e.local.as_str(), "Description" | "Work") {
            for (attr_idx, attr) in e.attrs.iter().enumerate() {
                let (prefix, local) = split_qname(&attr.name);
                if local == dc_local && doc.is_dc(text, idx, &prefix, &mut ns_cache) {
                    targets.push(SvgTarget::DcAttr(idx, attr_idx));
                }
            }
        }
    }
    targets
}

fn svg_target_value(text: &str, doc: &SvgDoc, target: SvgTarget) -> PropertiesResult<String> {
    match target {
        SvgTarget::Native(idx) | SvgTarget::DcElement(idx) => svg_element_text(text, doc, idx),
        SvgTarget::DcAttr(idx, attr_idx) => {
            let attr = &doc.elements[idx].attrs[attr_idx];
            Ok(
                decode_svg_entities(&text[attr.value_start..attr.value_end])?
                    .trim()
                    .to_string(),
            )
        }
    }
}

/// Dublin Core dates are often full ISO timestamps; surface
/// the date part when the shape is unambiguous.
fn svg_year_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if bytes.len() > 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && matches!(bytes[10], b'T' | b' ')
        && raw[..10].bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        raw[..10].to_string()
    } else {
        raw.to_string()
    }
}

fn svg_fields(text: &str, doc: &SvgDoc) -> PropertiesResult<Vec<(TagField, String)>> {
    let mut fields = Vec::new();
    for field in [
        TagField::Title,
        TagField::Artist,
        TagField::Year,
        TagField::Comment,
    ] {
        for target in svg_targets(text, doc, field) {
            let value = svg_target_value(text, doc, target)?;
            if !value.is_empty() {
                let value = if field == TagField::Year {
                    svg_year_value(&value)
                } else {
                    value
                };
                fields.push((field, value));
                break;
            }
        }
    }
    Ok(fields)
}

fn read_svg_tags(data: &[u8]) -> PropertiesResult<TagSet> {
    let text = svg_text(data)?;
    let doc = parse_svg(text)?;
    Ok(TagSet {
        format: TagFormat::Svg,
        fields: svg_fields(text, &doc)?,
    })
}

/// Lenient tag fields for the preview pane, never an error.
pub(crate) fn svg_tag_fields(data: &[u8]) -> Vec<(TagField, String)> {
    let Ok(text) = svg_text(data) else {
        return Vec::new();
    };
    let Ok(doc) = parse_svg(text) else {
        return Vec::new();
    };
    svg_fields(text, &doc).unwrap_or_default()
}

/// Root attributes for the preview pane (width/height/
/// viewBox), lenient.
pub(crate) fn svg_root_attrs(data: &[u8]) -> Option<Vec<(String, String)>> {
    let text = svg_text(data).ok()?;
    let doc = parse_svg(text).ok()?;
    Some(
        doc.elements[doc.root]
            .attrs
            .iter()
            .filter(|a| matches!(a.name.as_str(), "width" | "height" | "viewBox"))
            .map(|a| (a.name.clone(), text[a.value_start..a.value_end].to_string()))
            .collect(),
    )
}

/// One span replacement in the source text.
struct SvgSpanEdit {
    start: usize,
    end: usize,
    replacement: String,
}

fn apply_svg_span_edits(text: &str, mut edits: Vec<SvgSpanEdit>) -> PropertiesResult<String> {
    // Insertions (zero-length) sort before a span starting
    // at the same point, so the insertion lands ahead of
    // the span's replacement.
    edits.sort_by_key(|e| (e.start, e.end));
    for pair in edits.windows(2) {
        if pair[0].end > pair[1].start {
            return Err(svg_invalid("overlapping metadata spans"));
        }
    }
    // Single forward rebuild, O(file + edits). Applying
    // edits with `replace_range` instead memmoves the
    // remaining suffix per edit — quadratic on a strip
    // removing tens of thousands of metadata elements.
    let capacity = edits
        .iter()
        .fold(text.len(), |acc, e| acc.saturating_add(e.replacement.len()));
    let mut out = String::with_capacity(capacity);
    let mut cursor = 0usize;
    for edit in &edits {
        out.push_str(&text[cursor..edit.start]);
        out.push_str(&edit.replacement);
        cursor = edit.end;
    }
    out.push_str(&text[cursor..]);
    Ok(out)
}

/// Span edit setting an element's text, preserving its
/// start tag (and attributes) byte-exact.
fn svg_set_element_text(
    text: &str,
    doc: &SvgDoc,
    idx: usize,
    value: &str,
) -> PropertiesResult<SvgSpanEdit> {
    let e = &doc.elements[idx];
    if e.has_markup {
        return Err(svg_unsupported(format!(
            "SVG <{}> contains nested markup; refusing to rewrite it",
            e.name
        )));
    }
    if e.self_closing {
        // `<title/>` -> `<title>value</title>`, attributes kept.
        let open = format!("{}>", &text[e.start..e.inner_start - 2]);
        return Ok(SvgSpanEdit {
            start: e.start,
            end: e.end,
            replacement: format!("{open}{}</{}>", escape_svg_text(value), e.name),
        });
    }
    Ok(SvgSpanEdit {
        start: e.inner_start,
        end: e.inner_end,
        replacement: escape_svg_text(value),
    })
}

fn svg_remove_target(doc: &SvgDoc, target: SvgTarget) -> SvgSpanEdit {
    match target {
        SvgTarget::Native(idx) | SvgTarget::DcElement(idx) => {
            let e = &doc.elements[idx];
            SvgSpanEdit {
                start: e.start,
                end: e.end,
                replacement: String::new(),
            }
        }
        SvgTarget::DcAttr(idx, attr_idx) => {
            let attr = &doc.elements[idx].attrs[attr_idx];
            SvgSpanEdit {
                start: attr.span_start,
                end: attr.span_end,
                replacement: String::new(),
            }
        }
    }
}

fn edit_svg(data: &[u8], edits: &[TagEdit]) -> PropertiesResult<Vec<u8>> {
    for edit in edits {
        if matches!(
            edit.field,
            TagField::Album | TagField::Track | TagField::Genre | TagField::Composer
        ) {
            return Err(svg_unsupported(format!(
                "SVG {} editing (no SVG equivalent; Title/Artist/Year/Comment are writable)",
                edit.field.label()
            )));
        }
    }
    let text = svg_text(data)?;
    let doc = parse_svg(text)?;
    let root = &doc.elements[doc.root];
    let mut span_edits: Vec<SvgSpanEdit> = Vec::new();
    // Creations at the root's first-child position, in
    // canonical title/desc/metadata order.
    let mut create_title: Option<String> = None;
    let mut create_desc: Option<String> = None;
    // Dublin Core creations (Artist/Year with no dc target).
    let mut create_dc: Vec<(TagField, String)> = Vec::new();

    for edit in edits {
        let targets = svg_targets(text, &doc, edit.field);
        let native: Vec<SvgTarget> = targets
            .iter()
            .copied()
            .filter(|t| matches!(t, SvgTarget::Native(_)))
            .collect();
        let dc: Vec<SvgTarget> = targets
            .iter()
            .copied()
            .filter(|t| !matches!(t, SvgTarget::Native(_)))
            .collect();
        if native.len() > 1 || dc.len() > 1 {
            return Err(svg_unsupported(format!(
                "SVG with duplicate {} metadata; refusing to guess which is authoritative",
                edit.field.label()
            )));
        }
        match &edit.value {
            Some(value) => {
                if let Some(SvgTarget::Native(idx)) = native.first() {
                    span_edits.push(svg_set_element_text(text, &doc, *idx, value)?);
                } else if edit.field == TagField::Title {
                    create_title = Some(value.clone());
                } else if edit.field == TagField::Comment {
                    create_desc = Some(value.clone());
                }
                match dc.first() {
                    Some(SvgTarget::DcElement(idx)) => {
                        span_edits.push(svg_set_element_text(text, &doc, *idx, value)?);
                    }
                    Some(SvgTarget::DcAttr(idx, attr_idx)) => {
                        let attr = &doc.elements[*idx].attrs[*attr_idx];
                        span_edits.push(SvgSpanEdit {
                            start: attr.value_start,
                            end: attr.value_end,
                            replacement: escape_svg_attr(value),
                        });
                    }
                    _ => {
                        // Artist/Year live only in Dublin Core;
                        // Title/Comment already have a native
                        // home and do not grow one.
                        if matches!(edit.field, TagField::Artist | TagField::Year) {
                            create_dc.push((edit.field, value.clone()));
                        }
                    }
                }
            }
            None => {
                for target in &targets {
                    span_edits.push(svg_remove_target(&doc, *target));
                }
            }
        }
    }

    // Dublin Core creation: into an existing RDF container,
    // else a new RDF block in existing metadata, else a new
    // metadata block at the root.
    let mut create_metadata: Option<String> = None;
    if !create_dc.is_empty() {
        let dc_elements = |declared: bool| -> String {
            create_dc
                .iter()
                .map(|(field, value)| {
                    let local = svg_dc_local(*field).unwrap();
                    if declared {
                        format!("<dc:{local}>{}</dc:{local}>", escape_svg_text(value))
                    } else {
                        format!(
                            "<dc:{local} xmlns:dc=\"{DC_NS}\">{}</dc:{local}>",
                            escape_svg_text(value)
                        )
                    }
                })
                .collect()
        };
        let container = doc
            .elements
            .iter()
            .enumerate()
            .find(|(idx, e)| {
                *idx != doc.root
                    && doc.in_metadata(*idx)
                    && matches!(e.local.as_str(), "Description" | "Work")
            })
            .map(|(idx, _)| idx);
        let metadata = doc.direct_children("metadata").first().copied();
        if let Some(container) = container {
            let declared = doc
                .ns_binding(text, container, "dc", &mut HashMap::new())
                .as_deref()
                == Some(DC_NS);
            let e = &doc.elements[container];
            if e.self_closing {
                // Fold any edits inside the container's own
                // start tag (dc attribute updates) into the
                // expanded open tag instead of overlapping.
                let mut inner: Vec<SvgSpanEdit> = Vec::new();
                span_edits.retain(|edit| {
                    if edit.start >= e.start && edit.end <= e.end {
                        inner.push(SvgSpanEdit {
                            start: edit.start - e.start,
                            end: edit.end - e.start,
                            replacement: edit.replacement.clone(),
                        });
                        false
                    } else {
                        true
                    }
                });
                let open_tag = apply_svg_span_edits(&text[e.start..e.end], inner)?;
                let open = format!("{}>", open_tag.trim_end_matches("/>"));
                span_edits.push(SvgSpanEdit {
                    start: e.start,
                    end: e.end,
                    replacement: format!("{open}{}</{}>", dc_elements(declared), e.name),
                });
            } else {
                span_edits.push(SvgSpanEdit {
                    start: e.inner_start,
                    end: e.inner_start,
                    replacement: dc_elements(declared),
                });
            }
        } else if let Some(metadata) = metadata {
            let rdf = format!(
                "<rdf:RDF xmlns:rdf=\"{RDF_NS}\" xmlns:dc=\"{DC_NS}\">\
                 <rdf:Description rdf:about=\"\">{}</rdf:Description></rdf:RDF>",
                dc_elements(true)
            );
            let e = &doc.elements[metadata];
            if e.self_closing {
                let open = format!("{}>", &text[e.start..e.inner_start - 2]);
                span_edits.push(SvgSpanEdit {
                    start: e.start,
                    end: e.end,
                    replacement: format!("{open}{rdf}</{}>", e.name),
                });
            } else {
                span_edits.push(SvgSpanEdit {
                    start: e.inner_start,
                    end: e.inner_start,
                    replacement: rdf,
                });
            }
        } else {
            create_metadata = Some(format!(
                "<metadata><rdf:RDF xmlns:rdf=\"{RDF_NS}\" xmlns:dc=\"{DC_NS}\">\
                 <rdf:Description rdf:about=\"\">{}</rdf:Description></rdf:RDF></metadata>",
                dc_elements(true)
            ));
        }
    }

    let mut insertion = String::new();
    if let Some(value) = &create_title {
        insertion.push_str(&format!("<title>{}</title>", escape_svg_text(value)));
    }
    if let Some(value) = &create_desc {
        insertion.push_str(&format!("<desc>{}</desc>", escape_svg_text(value)));
    }
    if let Some(metadata) = &create_metadata {
        insertion.push_str(metadata);
    }
    if !insertion.is_empty() {
        if root.self_closing {
            // `<svg .../>` -> `<svg ...>inserted</svg>`.
            span_edits.push(SvgSpanEdit {
                start: root.inner_start - 2,
                end: root.inner_start,
                replacement: format!(">{insertion}</{}>", root.name),
            });
        } else {
            span_edits.push(SvgSpanEdit {
                start: root.inner_start,
                end: root.inner_start,
                replacement: insertion,
            });
        }
    }
    let out = apply_svg_span_edits(text, span_edits)?;
    Ok(out.into_bytes())
}

fn strip_svg(
    data: &[u8],
    options: StripOptions,
    removed: &mut Vec<String>,
) -> PropertiesResult<Vec<u8>> {
    if !options.all_tags && !options.comments {
        // EXIF does not live in SVG; honest no-op.
        return Ok(data.to_vec());
    }
    let text = svg_text(data)?;
    let doc = parse_svg(text)?;
    // Strip is the privacy surface: metadata elements are
    // removed at any depth, not just as direct children of
    // the root — nested <title>/<desc> are valid SVG and
    // editors commonly nest <metadata> RDF inside groups.
    // (Read/edit stay direct-child-scoped for the native
    // fields.) Candidates nested inside another candidate
    // (a <title> inside a removed <metadata>) are dropped
    // so spans never overlap; only outermost spans apply
    // and are counted.
    let element_spans = |locals: &[&str]| -> Vec<(usize, usize)> {
        doc.elements
            .iter()
            .enumerate()
            .filter(|(idx, e)| *idx != doc.root && locals.contains(&e.local.as_str()))
            .map(|(_, e)| (e.start, e.end))
            .collect()
    };
    // (start, end, report name) candidates; filtered to
    // outermost spans before counting or applying, so a
    // candidate nested inside another (dc:creator inside a
    // removed <metadata>, <title> inside <metadata>) is
    // neither double-counted nor an overlapping span.
    let mut candidates: Vec<(usize, usize, &'static str)> = Vec::new();
    if options.all_tags {
        for (local, name) in [
            ("title", "SVG <title>"),
            ("desc", "SVG <desc>"),
            ("metadata", "SVG <metadata> (RDF/Dublin Core)"),
        ] {
            for (start, end) in element_spans(&[local]) {
                candidates.push((start, end, name));
            }
        }
        // Dublin Core elements outside any <metadata> are
        // still metadata; ones inside a removed <metadata>
        // drop out as contained spans.
        let mut ns_cache: HashMap<(usize, String), Option<String>> = HashMap::new();
        for (idx, e) in doc.elements.iter().enumerate() {
            if idx != doc.root && doc.is_dc(text, idx, &e.prefix, &mut ns_cache) {
                candidates.push((e.start, e.end, "SVG Dublin Core"));
            }
        }
    } else {
        // Comments only: <desc> at any depth plus every
        // dc:description (element or RDF attribute form),
        // so the comment cannot resurrect on read.
        for (start, end) in element_spans(&["desc"]) {
            candidates.push((start, end, "SVG description (<desc>/dc:description)"));
        }
        for target in svg_targets(text, &doc, TagField::Comment) {
            if matches!(target, SvgTarget::Native(_)) {
                continue; // direct-child desc already a candidate
            }
            let edit = svg_remove_target(&doc, target);
            candidates.push((
                edit.start,
                edit.end,
                "SVG description (<desc>/dc:description)",
            ));
        }
    }
    candidates.sort_by_key(|c| (c.0, std::cmp::Reverse(c.1)));
    let mut kept: Vec<(usize, usize, &'static str)> = Vec::new();
    for candidate in candidates {
        if kept
            .last()
            .is_some_and(|last| candidate.0 >= last.0 && candidate.1 <= last.1)
        {
            continue;
        }
        kept.push(candidate);
    }
    if kept.is_empty() {
        return Ok(data.to_vec());
    }
    if options.all_tags {
        for name in [
            "SVG <title>",
            "SVG <desc>",
            "SVG <metadata> (RDF/Dublin Core)",
            "SVG Dublin Core",
        ] {
            let hits = kept.iter().filter(|c| c.2 == name).count();
            if hits > 0 {
                removed.push(if hits > 1 {
                    format!("{name} x{hits}")
                } else {
                    name.to_string()
                });
            }
        }
    } else {
        removed.push("SVG description (<desc>/dc:description)".to_string());
    }
    let span_edits: Vec<SvgSpanEdit> = kept
        .into_iter()
        .map(|(start, end, _)| SvgSpanEdit {
            start,
            end,
            replacement: String::new(),
        })
        .collect();
    let out = apply_svg_span_edits(text, span_edits)?;
    Ok(out.into_bytes())
}

// --- Dispatch --------------------------------------------------------------

/// Read embedded tags (Details tab values) by magic bytes.
pub fn read_tags(path: &Path) -> PropertiesResult<TagSet> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(PropertiesError::NotFound(path.to_path_buf()));
        }
        Err(e) => return Err(e.into()),
    };
    if meta.len() > MAX_TAG_EDIT_BYTES {
        return Err(PropertiesError::TooLarge {
            size: meta.len(),
            limit: MAX_TAG_EDIT_BYTES,
        });
    }
    use io::Read as _;
    let file = foundation::fs::open_regular_nonblocking(path, true)?;
    let mut data = Vec::new();
    file.take(MAX_TAG_EDIT_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_TAG_EDIT_BYTES {
        return Err(PropertiesError::TooLarge {
            size: data.len() as u64,
            limit: MAX_TAG_EDIT_BYTES,
        });
    }
    read_tags_from_bytes(&data)
}

pub fn read_tags_from_bytes(data: &[u8]) -> PropertiesResult<TagSet> {
    match detect_tag_format(data) {
        Some(TagFormat::Id3v2) | Some(TagFormat::Mp3NoTag) => read_id3_tags(data),
        Some(TagFormat::Flac) => read_flac_tags(data),
        Some(TagFormat::Png) => read_png_tags(data),
        Some(TagFormat::Jpeg) => read_jpeg_tags(data),
        Some(TagFormat::Pdf) => read_pdf_tags(data),
        Some(TagFormat::OggVorbis) | Some(TagFormat::OggOpus) => read_ogg_tags(data),
        Some(TagFormat::Wav) => read_wav_tags(data),
        Some(TagFormat::Aiff) => read_aiff_tags(data),
        Some(TagFormat::Avi) => read_avi_tags(data),
        Some(TagFormat::Mp4) => crate::mp4_tags::read_mp4_tags(data),
        Some(TagFormat::Ooxml) | Some(TagFormat::Odf) | Some(TagFormat::Epub) => {
            crate::zip_doc_tags::read_zip_doc_tags(data)
        }
        Some(TagFormat::WebP) => crate::webp_gif_tags::read_webp_tags(data),
        Some(TagFormat::Gif) => crate::webp_gif_tags::read_gif_tags(data),
        Some(TagFormat::Tiff) => read_tiff_tags(data),
        Some(TagFormat::Svg) => read_svg_tags(data),
        Some(TagFormat::Asf) => crate::asf_tags::read_asf_tags(data),
        None => Err(PropertiesError::Unsupported(
            "no editable embedded metadata (ID3v2/FLAC/PNG/JPEG/PDF/Ogg Vorbis/Ogg Opus/WAV/AIFF/AVI/MP4/WebP/GIF/TIFF/SVG/ASF/OOXML/ODF/EPUB only)"
                .to_string(),
        )),
    }
}

/// Edit embedded tags in one file, atomically. Unknown frames /
/// keys / chunks / segments and the media payload are preserved.
pub fn edit_tags(
    path: &Path,
    edits: &[TagEdit],
    options: TagEditOptions,
) -> PropertiesResult<TagEditReport> {
    let edits = validated_edits(edits)?;
    let (data, meta) = read_for_tag_edit(path)?;
    let format = detect_tag_format(&data).ok_or_else(|| {
        PropertiesError::Unsupported(
            "no editable embedded metadata (ID3v2/FLAC/PNG/JPEG/PDF/Ogg Vorbis/Ogg Opus/WAV/AIFF/AVI/MP4/WebP/GIF/TIFF/SVG/ASF/OOXML/ODF/EPUB only)"
                .to_string(),
        )
    })?;
    let new_data = match format {
        TagFormat::Id3v2 | TagFormat::Mp3NoTag => edit_id3(&data, &edits)?,
        TagFormat::Flac => edit_flac(&data, &edits)?,
        TagFormat::Png => edit_png(&data, &edits)?,
        TagFormat::Jpeg => edit_jpeg(&data, &edits)?,
        TagFormat::Pdf => edit_pdf(&data, &edits)?,
        TagFormat::OggVorbis | TagFormat::OggOpus => edit_ogg(&data, &edits)?,
        TagFormat::Wav => edit_wav(&data, &edits)?,
        TagFormat::Aiff => edit_aiff(&data, &edits)?,
        TagFormat::Avi => edit_avi(&data, &edits)?,
        TagFormat::Mp4 => crate::mp4_tags::edit_mp4(&data, &edits)?,
        TagFormat::Ooxml | TagFormat::Odf | TagFormat::Epub => {
            crate::zip_doc_tags::edit_zip_doc(&data, &edits)?
        }
        TagFormat::WebP => crate::webp_gif_tags::edit_webp(&data, &edits)?,
        TagFormat::Gif => crate::webp_gif_tags::edit_gif(&data, &edits)?,
        TagFormat::Tiff => edit_tiff(&data, &edits)?,
        TagFormat::Svg => edit_svg(&data, &edits)?,
        TagFormat::Asf => crate::asf_tags::edit_asf(&data, &edits)?,
    };
    let bytes_before = data.len() as u64;
    let bytes_after = new_data.len() as u64;
    atomic_rewrite(path, &new_data, &meta, options.preserve_modified)?;
    Ok(TagEditReport {
        path: path.to_path_buf(),
        format,
        fields_changed: edits.iter().map(|e| e.field).collect(),
        bytes_before,
        bytes_after,
    })
}

/// Apply the same tag edits to a selection; failures are per-file.
pub fn batch_edit_tags(
    paths: &[PathBuf],
    edits: &[TagEdit],
    options: TagEditOptions,
) -> BatchTagReport {
    let mut report = BatchTagReport::default();
    for path in paths {
        match edit_tags(path, edits, options) {
            Ok(r) => report.edited.push(r),
            Err(e) => report.failures.push((path.clone(), e.to_string())),
        }
    }
    report
}

// --- Privacy strip ---------------------------------------------------------

#[derive(Debug, Clone, Copy, Default)]
pub struct StripOptions {
    /// JPEG APP1 (EXIF incl. GPS, XMP), PNG eXIf.
    pub exif: bool,
    /// JPEG COM/XPComment/UserComment, PNG text chunks, ID3 COMM,
    /// Vorbis COMMENT.
    pub comments: bool,
    /// All embedded tags: ID3 tag, Vorbis comment block, PNG text
    /// chunks, JPEG APP1/APP2/APP13/COM.
    pub all_tags: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripReport {
    pub path: PathBuf,
    pub format: TagFormat,
    /// Human-readable names of what was removed.
    pub removed: Vec<String>,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

/// Remove embedded metadata (the "remove properties and personal
/// information" action). Media payload bytes are preserved.
pub fn strip_metadata(
    path: &Path,
    options: StripOptions,
    edit_options: TagEditOptions,
) -> PropertiesResult<StripReport> {
    if !options.exif && !options.comments && !options.all_tags {
        return Err(PropertiesError::Invalid(
            "nothing selected to strip".to_string(),
        ));
    }
    let (data, meta) = read_for_tag_edit(path)?;
    let format = detect_tag_format(&data).ok_or_else(|| {
        PropertiesError::Unsupported(
            "no strippable embedded metadata (ID3v2/FLAC/PNG/JPEG/PDF/Ogg Vorbis/Ogg Opus/WAV/AIFF/AVI/MP4/WebP/GIF/TIFF/SVG/ASF/OOXML/ODF/EPUB only)"
                .to_string(),
        )
    })?;
    let mut removed: Vec<String> = Vec::new();
    let new_data = match format {
        TagFormat::Id3v2 => {
            let tag = parse_id3(&data)?;
            if options.all_tags {
                removed.push(format!(
                    "ID3v2.{} tag ({} frames)",
                    tag.major,
                    tag.frame_count()
                ));
                data[tag.audio_start..].to_vec()
            } else if options.comments {
                let before = tag.frame_count();
                let out = edit_id3(&data, &[TagEdit::remove(TagField::Comment)])?;
                if before != parse_id3(&out).map(|t| t.frame_count()).unwrap_or(before) {
                    removed.push("ID3 comment frame".to_string());
                }
                out
            } else {
                // EXIF does not live in ID3; honest no-op.
                data.clone()
            }
        }
        TagFormat::Mp3NoTag => data.clone(),
        TagFormat::Flac => {
            if options.all_tags {
                // Drop the whole Vorbis comment block, unknown keys
                // included; other blocks + audio preserved.
                let (mut blocks, audio_start) = parse_flac_blocks(&data)?;
                let had_comment = blocks.iter().any(|b| b.block_type == 4);
                blocks.retain(|b| b.block_type != 4);
                if had_comment {
                    removed.push("FLAC Vorbis comment block".to_string());
                }
                let mut out = Vec::with_capacity(data.len());
                out.extend_from_slice(b"fLaC");
                let last = blocks.len() - 1;
                for (i, block) in blocks.iter().enumerate() {
                    out.push(block.block_type | if i == last { 0x80 } else { 0 });
                    let len = block.body.len();
                    out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
                    out.extend_from_slice(&block.body);
                }
                out.extend_from_slice(&data[audio_start..]);
                out
            } else if options.comments {
                let edits: Vec<TagEdit> = if options.all_tags {
                    [
                        TagField::Title,
                        TagField::Artist,
                        TagField::Album,
                        TagField::Year,
                        TagField::Track,
                        TagField::Genre,
                        TagField::Composer,
                        TagField::Comment,
                    ]
                    .iter()
                    .map(|f| TagEdit::remove(*f))
                    .collect()
                } else {
                    vec![TagEdit::remove(TagField::Comment)]
                };
                let before = read_flac_tags(&data)?;
                let out = edit_flac(&data, &edits)?;
                for (field, _) in &before.fields {
                    if options.all_tags || *field == TagField::Comment {
                        removed.push(format!("Vorbis {}", field.vorbis_key()));
                    }
                }
                out
            } else {
                data.clone()
            }
        }
        TagFormat::Png => {
            let mut chunks = parse_png_chunks(&data)?;
            chunks.retain(|chunk| {
                let drop = match &chunk.chunk_type {
                    b"eXIf" => options.exif || options.all_tags,
                    b"tEXt" | b"iTXt" | b"zTXt" => options.comments || options.all_tags,
                    b"tIME" => options.all_tags,
                    _ => false,
                };
                if drop {
                    removed.push(format!(
                        "PNG {} chunk",
                        String::from_utf8_lossy(&chunk.chunk_type)
                    ));
                }
                !drop
            });
            write_png(&chunks)
        }
        TagFormat::Jpeg if options.comments && !options.exif && !options.all_tags => {
            // Comments-only: COM plus the EXIF comment spellings
            // (XPComment/UserComment), so the comment cannot
            // resurrect on the next read. If the EXIF cannot be
            // rewritten (duplicate segments), fall back to COM
            // removal alone rather than failing the strip.
            match edit_jpeg(&data, &[TagEdit::remove(TagField::Comment)]) {
                Ok(out) => {
                    if out != data {
                        removed.push("JPEG comment (COM/XPComment/UserComment)".to_string());
                    }
                    out
                }
                Err(_) => {
                    let mut segments = parse_jpeg_segments(&data)?;
                    segments.retain(|seg| {
                        if seg.marker == 0xFE {
                            removed.push("JPEG COM comment".to_string());
                            false
                        } else {
                            true
                        }
                    });
                    write_jpeg(&segments)
                }
            }
        }
        TagFormat::Jpeg => {
            let mut segments = parse_jpeg_segments(&data)?;
            segments.retain(|seg| {
                let (drop, name) = match seg.marker {
                    0xE1 => (options.exif || options.all_tags, "JPEG APP1 (EXIF/XMP)"),
                    0xE2 => (options.all_tags, "JPEG APP2 (ICC profile)"),
                    0xED => (options.all_tags, "JPEG APP13 (Photoshop/IPTC)"),
                    0xFE => (options.comments || options.all_tags, "JPEG COM comment"),
                    _ => (false, ""),
                };
                if drop {
                    removed.push(name.to_string());
                }
                !drop
            });
            write_jpeg(&segments)
        }
        TagFormat::Pdf => strip_pdf(&data, options, &mut removed)?,
        TagFormat::OggVorbis | TagFormat::OggOpus => strip_ogg(&data, options, &mut removed)?,
        TagFormat::Wav => strip_wav(&data, options, &mut removed)?,
        TagFormat::Aiff => strip_aiff(&data, options, &mut removed)?,
        TagFormat::Avi => strip_avi(&data, options, &mut removed)?,
        TagFormat::Mp4 => crate::mp4_tags::strip_mp4(&data, options, &mut removed)?,
        TagFormat::Ooxml | TagFormat::Odf | TagFormat::Epub => {
            crate::zip_doc_tags::strip_zip_doc(&data, options, &mut removed)?
        }
        TagFormat::WebP => crate::webp_gif_tags::strip_webp(&data, options, &mut removed)?,
        TagFormat::Gif => crate::webp_gif_tags::strip_gif(&data, options, &mut removed)?,
        TagFormat::Tiff => strip_tiff(&data, options, &mut removed)?,
        TagFormat::Svg => strip_svg(&data, options, &mut removed)?,
        TagFormat::Asf => crate::asf_tags::strip_asf(&data, options, &mut removed)?,
    };
    let bytes_before = data.len() as u64;
    let bytes_after = new_data.len() as u64;
    if new_data != data {
        atomic_rewrite(path, &new_data, &meta, edit_options.preserve_modified)?;
    }
    Ok(StripReport {
        path: path.to_path_buf(),
        format,
        removed,
        bytes_before,
        bytes_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::testutil::TempDir;

    fn bare_mp3() -> Vec<u8> {
        // Two fake MPEG frame headers + payload; tag code only
        // needs the sync and must preserve these bytes verbatim.
        let mut v = vec![0xFF, 0xFB, 0x90, 0x00];
        v.extend_from_slice(&[0x11; 200]);
        v
    }

    fn id3_v23_fixture() -> Vec<u8> {
        // TIT2 (UTF-16) + unknown PRIV frame + audio.
        let mut body = Vec::new();
        let title = encode_id3_text(3, "Old Title");
        body.extend_from_slice(b"TIT2");
        body.extend_from_slice(&(title.len() as u32).to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&title);
        body.extend_from_slice(b"PRIV");
        body.extend_from_slice(&5u32.to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(b"owner");
        let mut out = Vec::new();
        out.extend_from_slice(b"ID3");
        out.extend_from_slice(&[3, 0, 0]);
        out.extend_from_slice(&synchsafe(body.len()));
        out.extend_from_slice(&body);
        out.extend_from_slice(&bare_mp3());
        out
    }

    fn flac_fixture(with_comment: bool) -> Vec<u8> {
        let mut streaminfo = vec![0u8; 34];
        streaminfo[0..2].copy_from_slice(&4096u16.to_be_bytes());
        let mut blocks: Vec<(u8, Vec<u8>)> = vec![(0, streaminfo)];
        if with_comment {
            let entries = vec![
                ("TITLE".to_string(), "Old".to_string()),
                ("CUSTOMKEY".to_string(), "keepme".to_string()),
            ];
            blocks.push((4, build_vorbis_body("test-vendor", &entries)));
        }
        blocks.push((1, vec![0u8; 64])); // padding
        let mut out = b"fLaC".to_vec();
        let last = blocks.len() - 1;
        for (i, (t, body)) in blocks.iter().enumerate() {
            out.push(t | if i == last { 0x80 } else { 0 });
            out.extend_from_slice(&[
                (body.len() >> 16) as u8,
                (body.len() >> 8) as u8,
                body.len() as u8,
            ]);
            out.extend_from_slice(body);
        }
        out.extend_from_slice(b"\xFF\xF8audio-frames");
        out
    }

    fn png_fixture() -> Vec<u8> {
        let ihdr = vec![0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
        let mut text = b"Title\0Old PNG".to_vec();
        text.extend_from_slice(b"");
        let chunks = vec![
            PngChunk {
                chunk_type: *b"IHDR",
                body: ihdr,
            },
            PngChunk {
                chunk_type: *b"tEXt",
                body: text,
            },
            PngChunk {
                chunk_type: *b"IDAT",
                body: vec![0x78, 0x9C, 1, 2, 3],
            },
            PngChunk {
                chunk_type: *b"IEND",
                body: Vec::new(),
            },
        ];
        write_png(&chunks)
    }

    fn jpeg_fixture() -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        // APP0 JFIF
        out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        out.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        // APP1 EXIF with fake GPS payload
        let exif = b"Exif\0\0GPSDATA";
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(exif);
        // COM
        let com = b"old comment";
        out.extend_from_slice(&[0xFF, 0xFE]);
        out.extend_from_slice(&((com.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(com);
        // SOS + scan data + EOI
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0]);
        out.extend_from_slice(&[0x12, 0x34, 0xFF, 0x00, 0x56]);
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    #[test]
    fn properties_file_and_folder() {
        let dir = TempDir::new("props-basic");
        let file = dir.write("sub/report.pdf", b"hello world");
        dir.write("sub/.hidden", b"x");
        dir.write("sub/nested/a.txt", b"abc");
        let props = properties_for(&file).unwrap();
        assert_eq!(props.name, "report.pdf");
        assert_eq!(props.extension, "pdf");
        assert_eq!(props.size, 11);
        assert!(!props.is_dir);
        assert!(props.modified_unix.is_some());
        let text = format_properties_text(&props);
        assert!(text.contains("Name: report.pdf"));
        assert!(text.contains("11 bytes"));

        let folder = properties_for(&dir.path().join("sub")).unwrap();
        assert!(folder.is_dir);
        let totals = folder.folder_totals.unwrap();
        assert_eq!(totals.files, 3);
        assert_eq!(totals.folders, 1);
        assert_eq!(totals.bytes, 11 + 1 + 3);
        assert_eq!(folder.size, totals.bytes);

        let missing = properties_for(&dir.path().join("nope.txt"));
        assert!(matches!(missing, Err(PropertiesError::NotFound(_))));
    }

    #[test]
    fn selection_aggregate() {
        let dir = TempDir::new("props-selection");
        let a = dir.write("x/one.txt", b"12345");
        let b = dir.write("x/two.txt", b"123");
        let c = dir.write("x/y/three.md", b"1");
        let missing = dir.path().join("x/gone.txt");
        let sel = selection_properties(&[a, b, c, missing]);
        assert_eq!(sel.items, 4);
        assert_eq!(sel.files, 3);
        assert_eq!(sel.missing, 1);
        assert_eq!(sel.total_bytes, 9);
        assert_eq!(sel.common_parent, Some(dir.path().join("x")));
        assert_eq!(sel.extensions[0], ("txt".to_string(), 2));
        assert!(sel.oldest_modified_unix.is_some());
        assert!(format_selection_text(&sel).contains("Total size"));
    }

    #[test]
    fn attribute_edit_batch_and_undo() {
        let dir = TempDir::new("props-attrs");
        let a = dir.write("a.txt", b"a");
        let b = dir.write("b.txt", b"b");
        let missing = dir.path().join("gone.txt");
        let edit = AttributeEdit {
            readonly: Some(true),
            modified_unix: Some(1_000_000),
            accessed_unix: Some(1_100_000),
            unix_mode: None,
        };
        let report = apply_attribute_edits(&[a.clone(), b.clone(), missing], &edit);
        assert_eq!(report.succeeded(), 2);
        assert_eq!(report.failed(), 1);
        for p in [&a, &b] {
            let props = properties_for(p).unwrap();
            assert!(props.readonly);
            assert_eq!(props.modified_unix, Some(1_000_000));
        }
        let undo = undo_attribute_edits(&report.undo);
        assert_eq!(undo.failed(), 0);
        for p in [&a, &b] {
            assert!(!properties_for(p).unwrap().readonly);
        }
        // Empty edit fails per-item, not silently.
        let empty = apply_attribute_edits(&[a], &AttributeEdit::default());
        assert_eq!(empty.failed(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn attribute_unix_mode_and_symlink_refusal() {
        let dir = TempDir::new("props-mode");
        let a = dir.write("run.sh", b"#!/bin/sh\n");
        let edit = AttributeEdit {
            unix_mode: Some(0o755),
            ..Default::default()
        };
        let report = apply_attribute_edits(std::slice::from_ref(&a), &edit);
        assert_eq!(report.succeeded(), 1);
        assert_eq!(properties_for(&a).unwrap().unix_mode, Some(0o755));
        // Invalid mode bits rejected.
        let bad = AttributeEdit {
            unix_mode: Some(0o10000),
            ..Default::default()
        };
        assert_eq!(apply_attribute_edits(&[a.clone()], &bad).failed(), 1);
        // Symlink attribute edits refused (would hit the target).
        let link = dir.path().join("link.sh");
        std::os::unix::fs::symlink(&a, &link).unwrap();
        let props = properties_for(&link).unwrap();
        assert!(props.is_symlink);
        assert_eq!(props.link_target.as_deref(), Some(a.as_path()));
        assert!(!props.link_broken);
        assert_eq!(apply_attribute_edits(&[link], &edit).failed(), 1);
    }

    #[test]
    fn tag_value_validation() {
        assert!(validate_tag_value(TagField::Title, "  Song  ").unwrap() == "Song");
        assert!(validate_tag_value(TagField::Title, "   ").is_err());
        assert!(validate_tag_value(TagField::Title, "a\nb").is_err());
        assert!(validate_tag_value(TagField::Year, "1999").is_ok());
        assert!(validate_tag_value(TagField::Year, "1999-05-01").is_ok());
        assert!(validate_tag_value(TagField::Year, "99").is_err());
        // Multibyte Year: named error, not a char-boundary
        // panic slicing value[..4] (two euro signs = 6 bytes).
        let err = validate_tag_value(TagField::Year, "\u{20ac}\u{20ac}").unwrap_err();
        assert!(err.to_string().contains("4-digit year"), "{err}");
        assert!(validate_tag_value(TagField::Track, "3").is_ok());
        assert!(validate_tag_value(TagField::Track, "3/12").is_ok());
        assert!(validate_tag_value(TagField::Track, "three").is_err());
    }

    #[test]
    fn id3_create_edit_remove_and_unknown_frame_preserved() {
        let dir = TempDir::new("props-id3");
        // Bare MP3: tag created.
        let bare = dir.write("bare.mp3", &bare_mp3());
        assert_eq!(read_tags(&bare).unwrap().format, TagFormat::Mp3NoTag);
        let report = edit_tags(
            &bare,
            &[
                TagEdit::set(TagField::Title, "New Song"),
                TagEdit::set(TagField::Artist, "The Band"),
                TagEdit::set(TagField::Year, "2024"),
                TagEdit::set(TagField::Comment, "a note"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, TagFormat::Mp3NoTag);
        let tags = read_tags(&bare).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New Song"));
        assert_eq!(tags.get(TagField::Comment), Some("a note"));
        // preview's independent parser agrees.
        let meta = crate::preview::parse_id3v2(&fs::read(&bare).unwrap()).unwrap();
        assert_eq!(meta.get("Title"), Some("New Song"));
        // Audio payload preserved at the tail.
        assert!(fs::read(&bare).unwrap().ends_with(&bare_mp3()));

        // v2.3: edit title, unknown PRIV frame survives, UTF-16 path.
        let v23 = dir.write("old.mp3", &id3_v23_fixture());
        assert_eq!(
            read_tags(&v23).unwrap().get(TagField::Title),
            Some("Old Title")
        );
        edit_tags(
            &v23,
            &[
                TagEdit::set(TagField::Title, "Renamed"),
                TagEdit::set(TagField::Genre, "Jazz"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&v23).unwrap();
        assert_eq!(data[3], 3, "stays v2.3");
        assert!(
            data.windows(5).any(|w| w == b"owner"),
            "PRIV frame preserved"
        );
        let tags = read_tags(&v23).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Renamed"));
        assert_eq!(tags.get(TagField::Genre), Some("Jazz"));
        // Remove.
        edit_tags(
            &v23,
            &[TagEdit::remove(TagField::Title)],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(read_tags(&v23).unwrap().get(TagField::Title), None);
        // Strip all tags -> bare audio.
        let strip = strip_metadata(
            &v23,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 1);
        assert_eq!(fs::read(&v23).unwrap(), bare_mp3());
    }

    /// ID3 unsynchronisation encoder for fixtures: stuff a zero
    /// after every 0xFF that precedes a byte which could look
    /// like an MPEG sync (or a literal zero, to stay reversible).
    fn unsynchronise(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, &b) in bytes.iter().enumerate() {
            out.push(b);
            if b == 0xFF {
                if let Some(&next) = bytes.get(i + 1) {
                    if next == 0 || next & 0xE0 == 0xE0 {
                        out.push(0);
                    }
                }
            }
        }
        out
    }

    fn id3_header(major: u8, flags: u8, body_len: usize) -> Vec<u8> {
        let mut out = b"ID3".to_vec();
        out.extend_from_slice(&[major, 0, flags]);
        out.extend_from_slice(&synchsafe(body_len));
        out
    }

    fn id3_v22_fixture() -> Vec<u8> {
        // TT2/TP1/COM text, PIC cover, LNK link, CNT play count.
        let frame = |id: &[u8; 3], body: &[u8]| {
            let mut f = id.to_vec();
            f.extend_from_slice(&[
                (body.len() >> 16) as u8,
                (body.len() >> 8) as u8,
                body.len() as u8,
            ]);
            f.extend_from_slice(body);
            f
        };
        let mut body = Vec::new();
        body.extend(frame(b"TT2", b"\0Old Song"));
        body.extend(frame(b"TP1", b"\0The Band"));
        body.extend(frame(b"COM", b"\0eng\0a v22 note"));
        body.extend(frame(b"PIC", b"\0JPG\x03cover\0\xFF\xD8\xFF\xE0jpegdata"));
        body.extend(frame(b"LNK", b"TT2https://example.invalid\0mirror"));
        body.extend(frame(b"CNT", &[0, 0, 0, 7]));
        let mut out = id3_header(2, 0, body.len());
        out.extend_from_slice(&body);
        out.extend_from_slice(&bare_mp3());
        out
    }

    #[test]
    fn id3v22_read_edit_upgrade_pic_lnk_and_strip() {
        let dir = TempDir::new("props-id3v22");
        let path = dir.write("old.mp3", &id3_v22_fixture());
        let tags = read_tags(&path).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Old Song"));
        assert_eq!(tags.get(TagField::Artist), Some("The Band"));
        assert_eq!(tags.get(TagField::Comment), Some("a v22 note"));
        let meta = crate::preview::parse_id3v2(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(meta.get("Title"), Some("Old Song"));
        assert_eq!(meta.get("Artist"), Some("The Band"));

        edit_tags(
            &path,
            &[TagEdit::set(TagField::Title, "New Song")],
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&path).unwrap();
        assert_eq!(data[3], 3, "v2.2 upgrades to v2.3 on write");
        assert!(data.ends_with(&bare_mp3()), "audio preserved");
        let tag = parse_id3(&data).unwrap();
        let frame = |id: &[u8; 4]| {
            tag.frames
                .iter()
                .find(|f| &f.id == id)
                .unwrap_or_else(|| panic!("frame {} present", String::from_utf8_lossy(id)))
        };
        // PIC became APIC with a MIME type, image bytes intact.
        assert_eq!(
            frame(b"APIC").body,
            b"\0image/jpeg\0\x03cover\0\xFF\xD8\xFF\xE0jpegdata"
        );
        // LNK became LINK with a four-character target id.
        assert_eq!(frame(b"LINK").body, b"TIT2https://example.invalid\0mirror");
        assert_eq!(frame(b"PCNT").body, [0, 0, 0, 7]);
        assert_eq!(
            read_tags(&path).unwrap().get(TagField::Title),
            Some("New Song")
        );

        // Comments-only strip on a fresh v2.2 file removes COM
        // (as COMM after upgrade) and keeps the rest.
        let path2 = dir.write("old2.mp3", &id3_v22_fixture());
        let strip = strip_metadata(
            &path2,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed, ["ID3 comment frame"]);
        let tags = read_tags(&path2).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("Old Song"));
    }

    #[test]
    fn id3v22_unmappable_and_compression_refused_by_name() {
        let dir = TempDir::new("props-id3v22-refuse");
        // CRM (encrypted meta frame) has no v2.3 equivalent.
        let mut body = Vec::new();
        body.extend_from_slice(b"TT2\0\0\x09\0Old Song");
        body.extend_from_slice(b"CRM\0\0\x04secret");
        let mut data = id3_header(2, 0, body.len());
        data.extend_from_slice(&body);
        data.extend_from_slice(&bare_mp3());
        let path = dir.write("crm.mp3", &data);
        // Reading still works; rewriting refuses and names CRM,
        // leaving the file untouched.
        assert_eq!(
            read_tags(&path).unwrap().get(TagField::Title),
            Some("Old Song")
        );
        let err = edit_tags(
            &path,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("CRM"), "refusal names the frame: {err}");
        assert_eq!(fs::read(&path).unwrap(), data);
        // Stripping the whole tag needs no frame mapping.
        strip_metadata(
            &path,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(fs::read(&path).unwrap(), bare_mp3());

        // Whole-tag compression and unknown header flags refuse.
        for (flags, needle) in [(0x40u8, "compression"), (0x20, "header flags")] {
            let mut data = id3_header(2, flags, body.len());
            data.extend_from_slice(&body);
            data.extend_from_slice(&bare_mp3());
            let path = dir.write("flagged.mp3", &data);
            let err = read_tags(&path).unwrap_err().to_string();
            assert!(err.contains(needle), "flags {flags:#x}: {err}");
        }
    }

    #[test]
    fn id3_unsync_extended_header_and_footer() {
        let dir = TempDir::new("props-id3-unsync");
        let priv_body: &[u8] = b"\xFF\xFB\xFF\x00\xFF\xE0owner";

        // v2.3: extended header + whole-tag unsynchronisation.
        let mut plain = Vec::new();
        plain.extend_from_slice(&6u32.to_be_bytes()); // ext size
        plain.extend_from_slice(&[0, 0]); // ext flags
        plain.extend_from_slice(&0u32.to_be_bytes()); // padding size
        let title = encode_id3_text(3, "Sync Song");
        plain.extend_from_slice(b"TIT2");
        plain.extend_from_slice(&(title.len() as u32).to_be_bytes());
        plain.extend_from_slice(&[0, 0]);
        plain.extend_from_slice(&title);
        plain.extend_from_slice(b"PRIV");
        plain.extend_from_slice(&(priv_body.len() as u32).to_be_bytes());
        plain.extend_from_slice(&[0, 0]);
        plain.extend_from_slice(priv_body);
        let stuffed = unsynchronise(&plain);
        assert!(stuffed.len() > plain.len(), "fixture really stuffed");
        let mut data = id3_header(3, 0x80 | 0x40, stuffed.len());
        data.extend_from_slice(&stuffed);
        data.extend_from_slice(&bare_mp3());
        let path = dir.write("v23sync.mp3", &data);
        assert_eq!(
            read_tags(&path).unwrap().get(TagField::Title),
            Some("Sync Song")
        );
        edit_tags(
            &path,
            &[TagEdit::set(TagField::Genre, "Jazz")],
            TagEditOptions::default(),
        )
        .unwrap();
        let out = fs::read(&path).unwrap();
        assert_eq!(out[5], 0, "written clean: no unsync/ext flags");
        assert!(out.ends_with(&bare_mp3()));
        let tag = parse_id3(&out).unwrap();
        let priv_frame = tag.frames.iter().find(|f| &f.id == b"PRIV").unwrap();
        assert_eq!(priv_frame.body, priv_body, "de-unsynchronised exactly");

        // v2.4: extended header + footer + per-frame unsync.
        let mut body = Vec::new();
        body.extend_from_slice(&synchsafe(6)); // ext header size
        body.extend_from_slice(&[1, 0]); // one flag byte, no flags
        let title = encode_id3_text(4, "Footer Song");
        body.extend_from_slice(b"TIT2");
        body.extend_from_slice(&synchsafe(title.len()));
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&title);
        let stuffed_priv = unsynchronise(priv_body);
        body.extend_from_slice(b"PRIV");
        body.extend_from_slice(&synchsafe(stuffed_priv.len()));
        body.extend_from_slice(&[0, 0x02]); // frame unsync bit
        body.extend_from_slice(&stuffed_priv);
        let mut data = id3_header(4, 0x40 | 0x10, body.len());
        data.extend_from_slice(&body);
        data.extend_from_slice(b"3DI");
        data.extend_from_slice(&[4, 0, 0x40 | 0x10]);
        data.extend_from_slice(&synchsafe(body.len()));
        data.extend_from_slice(&bare_mp3());
        let path = dir.write("v24footer.mp3", &data);
        assert_eq!(
            read_tags(&path).unwrap().get(TagField::Title),
            Some("Footer Song")
        );
        // Strip-all must return exactly the audio, footer gone.
        let strip_path = dir.write("v24strip.mp3", &data);
        strip_metadata(
            &strip_path,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(fs::read(&strip_path).unwrap(), bare_mp3());
        // Edit keeps audio exact and the PRIV body de-stuffed.
        edit_tags(
            &path,
            &[TagEdit::set(TagField::Artist, "Band")],
            TagEditOptions::default(),
        )
        .unwrap();
        let out = fs::read(&path).unwrap();
        assert!(out.ends_with(&bare_mp3()));
        let tag = parse_id3(&out).unwrap();
        let priv_frame = tag.frames.iter().find(|f| &f.id == b"PRIV").unwrap();
        assert_eq!(priv_frame.body, priv_body);
        assert_eq!(priv_frame.flags, [0, 0], "unsync bit cleared");

        // v2.4 header unsync flag: every frame stuffed, no
        // per-frame bits.
        let mut body = Vec::new();
        body.extend_from_slice(b"PRIV");
        body.extend_from_slice(&synchsafe(stuffed_priv.len()));
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(&stuffed_priv);
        let mut data = id3_header(4, 0x80, body.len());
        data.extend_from_slice(&body);
        data.extend_from_slice(&bare_mp3());
        let tag = parse_id3(&data).unwrap();
        assert_eq!(tag.frames[0].body, priv_body);

        // Footer flag without a footer refuses instead of
        // eating ten audio bytes.
        let mut data = id3_header(4, 0x10, body.len());
        data.extend_from_slice(&body);
        data.extend_from_slice(&bare_mp3());
        let path = dir.write("nofooter.mp3", &data);
        let err = read_tags(&path).unwrap_err().to_string();
        assert!(err.contains("footer"), "{err}");
    }

    #[test]
    fn id3_frame_flags_preserved_on_rewrite() {
        // A v2.3 frame marked compressed must keep its flags and
        // body byte-exact when an unrelated field is edited.
        let dir = TempDir::new("props-id3-flags");
        let mut body = Vec::new();
        body.extend_from_slice(b"PRIV");
        body.extend_from_slice(&5u32.to_be_bytes());
        body.extend_from_slice(&[0, 0x80]); // compression bit
        body.extend_from_slice(b"owner");
        let mut data = id3_header(3, 0, body.len());
        data.extend_from_slice(&body);
        data.extend_from_slice(&bare_mp3());
        let path = dir.write("flagged.mp3", &data);
        edit_tags(
            &path,
            &[TagEdit::set(TagField::Title, "T")],
            TagEditOptions::default(),
        )
        .unwrap();
        let tag = parse_id3(&fs::read(&path).unwrap()).unwrap();
        let priv_frame = tag.frames.iter().find(|f| &f.id == b"PRIV").unwrap();
        assert_eq!(priv_frame.flags, [0, 0x80]);
        assert_eq!(priv_frame.body, b"owner");
    }

    #[test]
    fn id3_truncated_refused_and_mutations_never_panic() {
        let dir = TempDir::new("props-id3-hostile");
        // Declared tag size runs past the file: strict read/strip
        // refuse (no panic, no silent audio loss); the lenient
        // preview parser still shows the complete first frame.
        let mut data = id3_v22_fixture();
        let declared = data.len() + 500;
        data[6..10].copy_from_slice(&synchsafe(declared));
        let path = dir.write("truncated.mp3", &data);
        assert!(read_tags(&path).is_err());
        assert!(strip_metadata(
            &path,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .is_err());
        let meta = crate::preview::parse_id3v2(&data).unwrap();
        assert_eq!(meta.get("Title"), Some("Old Song"));

        // Seeded mutations + every truncation of v2.2/v2.3
        // fixtures: parsers and the editor never panic.
        let fixtures = [id3_v22_fixture(), id3_v23_fixture()];
        let mut state: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for fixture in &fixtures {
            for len in 0..fixture.len() {
                let cut = &fixture[..len];
                let _ = parse_id3(cut);
                let _ = id3_frames_lenient(cut);
                let _ = crate::preview::parse_id3v2(cut);
            }
            for _ in 0..2000 {
                let mut mutated = fixture.clone();
                for _ in 0..1 + (next() % 8) {
                    let at = (next() as usize) % mutated.len();
                    mutated[at] = next() as u8;
                }
                let _ = parse_id3(&mutated);
                let _ = read_id3_tags(&mutated);
                let _ = edit_id3(&mutated, &[TagEdit::set(TagField::Title, "X")]);
                let _ = id3_frames_lenient(&mutated);
                let _ = crate::preview::parse_id3v2(&mutated);
            }
        }
    }

    #[test]
    fn flac_edit_preserves_unknown_keys_and_audio() {
        let dir = TempDir::new("props-flac");
        let file = dir.write("song.flac", &flac_fixture(true));
        let before_len = fs::metadata(&file).unwrap().len();
        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "New"),
                TagEdit::set(TagField::Artist, "Singer"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New"));
        assert_eq!(tags.get(TagField::Artist), Some("Singer"));
        let data = fs::read(&file).unwrap();
        assert!(
            data.windows(6).any(|w| w == b"keepme"),
            "unknown key preserved"
        );
        assert!(data.ends_with(b"\xFF\xF8audio-frames"), "audio preserved");
        assert_eq!(data.len() as u64, before_len, "padding keeps size stable");
        // preview parser agrees.
        let meta = crate::preview::parse_flac(&data).unwrap();
        assert_eq!(meta.get("Title"), Some("New"));

        // No comment block: one is inserted after STREAMINFO.
        let bare = dir.write("bare.flac", &flac_fixture(false));
        edit_tags(
            &bare,
            &[TagEdit::set(TagField::Album, "Record")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(
            read_tags(&bare).unwrap().get(TagField::Album),
            Some("Record")
        );

        // Strip all removes the whole comment block incl. unknown keys.
        let strip = strip_metadata(
            &file,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 1);
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(6).any(|w| w == b"keepme"));
        assert!(data.ends_with(b"\xFF\xF8audio-frames"));
        assert!(read_tags(&file).unwrap().fields.is_empty());
    }

    fn ogg_fixture(codec: TagFormat) -> Vec<u8> {
        let (id, comment, setup): (Vec<u8>, Vec<u8>, Vec<u8>) = match codec {
            TagFormat::OggOpus => {
                let mut id = b"OpusHead".to_vec();
                id.extend_from_slice(&[1, 2, 0, 0, 0x80, 0xBB, 0, 0, 0, 0, 0]);
                let entries = vec![
                    b"TITLE=Old Opus".to_vec(),
                    b"METADATA_BLOCK_PICTURE=QUJD".to_vec(),
                    b"DESCRIPTION=note".to_vec(),
                ];
                (
                    id,
                    build_ogg_comment(codec, b"test-vendor", &entries, &[0, 0, 0, 0]),
                    vec![0xF8, 0xFF, 0xFE],
                )
            }
            _ => {
                let mut id = b"\x01vorbis".to_vec();
                id.extend_from_slice(&[0, 0, 0, 0, 2]);
                id.extend_from_slice(&44100u32.to_le_bytes());
                id.extend_from_slice(&[0; 13]);
                let entries = vec![
                    b"TITLE=Old".to_vec(),
                    b"CUSTOMKEY=keepme".to_vec(),
                    b"DESCRIPTION=note".to_vec(),
                ];
                let mut setup = b"\x05vorbis".to_vec();
                setup.extend_from_slice(&[0xAB; 600]);
                (
                    id,
                    build_ogg_comment(codec, b"test-vendor", &entries, &[]),
                    setup,
                )
            }
        };
        let stream = OggStream {
            serial: 0x1234_5678,
            codec,
            eos: true,
            packets: vec![
                OggPacket {
                    data: id,
                    granule: Some(0),
                },
                OggPacket {
                    data: comment,
                    granule: None,
                },
                OggPacket {
                    data: setup,
                    granule: Some(0),
                },
                OggPacket {
                    data: vec![0x11; 300],
                    granule: Some(1024),
                },
                OggPacket {
                    data: vec![0x22; 510],
                    granule: Some(2048),
                },
                OggPacket {
                    data: vec![0x33; 17],
                    granule: Some(3072),
                },
            ],
        };
        write_ogg(&stream)
    }

    #[test]
    fn ogg_crc_check_value() {
        // Ogg CRC-32 (poly 0x04C11DB7, init 0, no reflection/xor).
        assert_eq!(ogg_crc(b"123456789"), 0x89A1_897F);
    }

    #[test]
    fn ogg_vorbis_opus_edit_strip_preserves_packets() {
        let dir = TempDir::new("props-ogg");
        for (codec, name) in [
            (TagFormat::OggVorbis, "song.ogg"),
            (TagFormat::OggOpus, "song.opus"),
        ] {
            let original = ogg_fixture(codec);
            let before = parse_ogg(&original, true).unwrap();
            let file = dir.write(name, &original);
            let tags = read_tags(&file).unwrap();
            assert_eq!(tags.format, codec);
            assert!(tags.get(TagField::Title).unwrap().starts_with("Old"));
            assert_eq!(tags.get(TagField::Comment), Some("note"));
            // Long value forces the comment packet across pages.
            let long_title = "T".repeat(700);
            edit_tags(
                &file,
                &[
                    TagEdit::set(TagField::Title, long_title.clone()),
                    TagEdit::set(TagField::Artist, "Singer"),
                    TagEdit::set(TagField::Track, "3/9"),
                ],
                TagEditOptions::default(),
            )
            .unwrap();
            let tags = read_tags(&file).unwrap();
            assert_eq!(tags.get(TagField::Title), Some(long_title.as_str()));
            assert_eq!(tags.get(TagField::Artist), Some("Singer"));
            assert_eq!(tags.get(TagField::Track), Some("3/9"));
            // Every non-comment packet and every granule survives.
            let after = parse_ogg(&fs::read(&file).unwrap(), true).unwrap();
            assert_eq!(after.serial, before.serial);
            assert!(after.eos);
            assert_eq!(after.packets.len(), before.packets.len());
            for (i, (a, b)) in after.packets.iter().zip(&before.packets).enumerate() {
                assert_eq!(a.granule, b.granule, "granule packet {i}");
                if i != 1 {
                    assert_eq!(a.data, b.data, "packet {i} byte-exact");
                }
            }
            let data = fs::read(&file).unwrap();
            assert!(data.windows(11).any(|w| w == b"test-vendor"));
            if codec == TagFormat::OggVorbis {
                assert!(data.windows(6).any(|w| w == b"keepme"));
            } else {
                assert!(data.windows(4).any(|w| w == b"QUJD"), "picture entry kept");
            }
            // Preview surfaces the same fields.
            let meta = crate::preview::ogg_metadata(&data).unwrap();
            assert_eq!(meta.get("Artist"), Some("Singer"));
            // Comments-only strip removes DESCRIPTION, keeps the rest.
            let strip = strip_metadata(
                &file,
                StripOptions {
                    comments: true,
                    ..Default::default()
                },
                TagEditOptions::default(),
            )
            .unwrap();
            assert_eq!(strip.removed.len(), 1);
            assert_eq!(read_tags(&file).unwrap().get(TagField::Comment), None);
            assert_eq!(
                read_tags(&file).unwrap().get(TagField::Artist),
                Some("Singer")
            );
            // All-tags strip clears unknown entries too, vendor stays,
            // audio packets stay.
            let strip = strip_metadata(
                &file,
                StripOptions {
                    all_tags: true,
                    ..Default::default()
                },
                TagEditOptions::default(),
            )
            .unwrap();
            assert_eq!(strip.removed.len(), 1);
            assert!(read_tags(&file).unwrap().fields.is_empty());
            let data = fs::read(&file).unwrap();
            assert!(!data.windows(6).any(|w| w == b"keepme"));
            assert!(!data.windows(4).any(|w| w == b"QUJD"));
            assert!(data.windows(11).any(|w| w == b"test-vendor"));
            let after = parse_ogg(&data, true).unwrap();
            assert_eq!(after.packets[3].data, before.packets[3].data);
            assert_eq!(after.packets[5].granule, Some(3072));
        }
    }

    #[test]
    fn ogg_refusals_and_mutation_safety() {
        let dir = TempDir::new("props-ogg-refuse");
        let original = ogg_fixture(TagFormat::OggVorbis);
        // Bad page CRC: edit refuses, file untouched; read still works.
        let mut corrupt = original.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xFF;
        let file = dir.write("corrupt.ogg", &corrupt);
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("CRC"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), corrupt);
        assert_eq!(read_tags(&file).unwrap().get(TagField::Title), Some("Old"));
        // Chained stream refuses.
        let mut chained = original.clone();
        chained.extend_from_slice(&original);
        let file = dir.write("chained.ogg", &chained);
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("chained"), "{err}");
        // Truncated tail refuses.
        let file = dir.write("trunc.ogg", &original[..original.len() - 5]);
        assert!(edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default()
        )
        .is_err());
        // Theora is named unsupported, not guessed.
        let mut theora_id = b"\x80theora".to_vec();
        theora_id.extend_from_slice(&[0; 20]);
        let stream = OggStream {
            serial: 7,
            codec: TagFormat::OggVorbis,
            eos: true,
            packets: vec![
                OggPacket {
                    data: theora_id,
                    granule: Some(0),
                },
                OggPacket {
                    data: vec![1, 2, 3],
                    granule: Some(0),
                },
            ],
        };
        let file = dir.write("video.ogv", &write_ogg(&stream));
        assert!(read_tags(&file).is_err());
        // Seeded truncations/mutations never panic.
        let mut state = 0x2545_F491u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..300 {
            let mut mutated = original.clone();
            let cut = (next() as usize) % (mutated.len() + 1);
            mutated.truncate(cut);
            for _ in 0..4 {
                if !mutated.is_empty() {
                    let i = (next() as usize) % mutated.len();
                    mutated[i] ^= (next() & 0xFF) as u8;
                }
            }
            let _ = read_tags_from_bytes(&mutated);
            let _ = edit_ogg(&mutated, &[TagEdit::set(TagField::Title, "X")]);
            let _ = crate::preview::ogg_metadata(&mutated);
        }
    }

    fn riff_chunk(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(id);
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        if body.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    fn wav_fmt_chunk() -> Vec<u8> {
        let mut fmt = Vec::new();
        fmt.extend_from_slice(&1u16.to_le_bytes()); // PCM
        fmt.extend_from_slice(&2u16.to_le_bytes()); // stereo
        fmt.extend_from_slice(&44100u32.to_le_bytes());
        fmt.extend_from_slice(&176400u32.to_le_bytes());
        fmt.extend_from_slice(&4u16.to_le_bytes());
        fmt.extend_from_slice(&16u16.to_le_bytes());
        riff_chunk(b"fmt ", &fmt)
    }

    fn wav_info_chunk(entries: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut body = b"INFO".to_vec();
        for (code, value) in entries {
            body.extend_from_slice(&riff_chunk(code, value));
        }
        riff_chunk(b"LIST", &body)
    }

    fn wav_wrap(chunks: &[Vec<u8>], trailing: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(b"WAVE");
        for chunk in chunks {
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(trailing);
        let size = (out.len() - 8) as u32;
        out[4..8].copy_from_slice(&size.to_le_bytes());
        out
    }

    fn wav_fixture() -> Vec<u8> {
        // INFO (incl. CP1252 artist, unknown ISFT, composer/track
        // aliases) + bext + embedded ID3 (genre only there) +
        // odd-sized data + cue after data + trailing junk.
        let info = wav_info_chunk(&[
            (b"INAM", b"Old Title\0"),
            (b"IART", b"Caf\xe9 Singer\0"),
            (b"IPRD", b"Old Album\0"),
            (b"ISFT", b"keepme-soft\0"),
            (b"ICMP", b"Alias Composer\0"),
            (b"IPRT", b"7\0"),
        ]);
        let id3 = edit_id3(
            &[],
            &[
                TagEdit::set(TagField::Title, "ID3 Title"),
                TagEdit::set(TagField::Genre, "ID3 Genre"),
            ],
        )
        .unwrap();
        wav_wrap(
            &[
                wav_fmt_chunk(),
                info,
                riff_chunk(b"bext", b"broadcast-originator\0"),
                riff_chunk(b"id3 ", &id3),
                riff_chunk(b"data", &[0xAA; 101]),
                riff_chunk(b"cue ", &[1, 2, 3, 4, 5, 6, 7, 8]),
            ],
            b"junk!",
        )
    }

    #[test]
    fn wav_info_edit_strip_preserves_chunks() {
        let dir = TempDir::new("props-wav");
        let original = wav_fixture();
        let file = dir.write("song.wav", &original);
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.format, TagFormat::Wav);
        // INFO wins over the embedded ID3; ID3 fills the gaps.
        assert_eq!(tags.get(TagField::Title), Some("Old Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Café Singer")); // CP1252
        assert_eq!(tags.get(TagField::Album), Some("Old Album"));
        assert_eq!(tags.get(TagField::Composer), Some("Alias Composer")); // ICMP
        assert_eq!(tags.get(TagField::Track), Some("7")); // IPRT
        assert_eq!(tags.get(TagField::Genre), Some("ID3 Genre")); // ID3 fallback
        let meta = crate::preview::wav_metadata(&original).unwrap();
        assert_eq!(meta.get("Title"), Some("Old Title"));
        assert_eq!(meta.get("Artist"), Some("Café Singer"));
        assert_eq!(meta.get("Genre"), Some("ID3 Genre"));
        assert_eq!(meta.get("Channels"), Some("2"));

        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "New Title"),
                TagEdit::set(TagField::Composer, "Real Composer"),
                TagEdit::set(TagField::Track, "3/9"),
                TagEdit::remove(TagField::Album),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New Title"));
        assert_eq!(tags.get(TagField::Composer), Some("Real Composer"));
        assert_eq!(tags.get(TagField::Track), Some("3/9"));
        assert_eq!(tags.get(TagField::Album), None);
        assert_eq!(tags.get(TagField::Artist), Some("Café Singer"));
        assert_eq!(tags.get(TagField::Genre), Some("ID3 Genre"));
        let data = fs::read(&file).unwrap();
        // Unknown INFO entry, audio, cue and trailing junk survive;
        // alias spellings are gone, canonical ones written.
        assert!(data.windows(11).any(|w| w == b"keepme-soft"));
        assert!(!data.windows(4).any(|w| w == b"ICMP"));
        assert!(!data.windows(4).any(|w| w == b"IPRT"));
        assert!(data.windows(4).any(|w| w == b"IMUS"));
        assert!(data.windows(4).any(|w| w == b"ITRK"));
        assert!(data.windows(101).any(|w| w == [0xAA; 101]));
        assert!(data.windows(4).any(|w| w == b"cue "));
        assert!(data.ends_with(b"junk!"));
        assert_eq!(
            u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize,
            data.len() - 8
        );
        // The embedded ID3 chunk was kept in sync.
        let wav = parse_wav(&data, true).unwrap();
        let id3 = wav.chunks.iter().find(|c| wav_is_id3(c)).unwrap();
        let id3_tags = read_id3_tags(&id3.body).unwrap();
        assert_eq!(id3_tags.get(TagField::Title), Some("New Title"));
        assert_eq!(id3_tags.get(TagField::Composer), Some("Real Composer"));
        assert_eq!(id3_tags.get(TagField::Genre), Some("ID3 Genre"));

        // EXIF strip is an honest no-op for WAV.
        let before = fs::read(&file).unwrap();
        let strip = strip_metadata(
            &file,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(strip.removed.is_empty());
        assert_eq!(fs::read(&file).unwrap(), before);

        // Comments strip removes ICMT and the ID3 comment only.
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Comment, "secret note")],
            TagEditOptions::default(),
        )
        .unwrap();
        let strip = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 2, "{:?}", strip.removed);
        assert_eq!(read_tags(&file).unwrap().get(TagField::Comment), None);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("New Title")
        );

        // All-tags strip removes INFO, ID3 and bext; audio stays.
        let strip = strip_metadata(
            &file,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 3, "{:?}", strip.removed);
        assert!(read_tags(&file).unwrap().fields.is_empty());
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(11).any(|w| w == b"keepme-soft"));
        assert!(!data.windows(4).any(|w| w == b"bext"));
        assert!(data.windows(101).any(|w| w == [0xAA; 101]));
        assert!(data.windows(4).any(|w| w == b"fmt "));
    }

    #[test]
    fn wav_create_info_and_rifx() {
        let dir = TempDir::new("props-wav-create");
        // No INFO yet: created before the data chunk.
        let bare = wav_wrap(&[wav_fmt_chunk(), riff_chunk(b"data", &[0x55; 64])], &[]);
        let file = dir.write("bare.wav", &bare);
        assert!(read_tags(&file).unwrap().fields.is_empty());
        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "Created"),
                TagEdit::set(TagField::Year, "2026-12-31"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Created"));
        assert_eq!(tags.get(TagField::Year), Some("2026-12-31"));
        let data = fs::read(&file).unwrap();
        let list_at = data.windows(4).position(|w| w == b"LIST").unwrap();
        let data_at = data.windows(4).position(|w| w == b"data").unwrap();
        assert!(list_at < data_at, "INFO inserted before audio");
        assert!(data.windows(64).any(|w| w == [0x55; 64]));
        // Removing every field drops the LIST chunk entirely.
        edit_tags(
            &file,
            &[
                TagEdit::remove(TagField::Title),
                TagEdit::remove(TagField::Year),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(4).any(|w| w == b"LIST"));
        assert!(read_tags(&file).unwrap().fields.is_empty());

        // RIFX (big-endian chunk sizes) reads and writes as RIFX.
        let mut rifx = Vec::new();
        rifx.extend_from_slice(b"RIFX");
        rifx.extend_from_slice(&[0; 4]);
        rifx.extend_from_slice(b"WAVE");
        let be_chunk = |id: &[u8; 4], body: &[u8]| {
            let mut out = Vec::new();
            out.extend_from_slice(id);
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(body);
            if body.len() % 2 == 1 {
                out.push(0);
            }
            out
        };
        let mut info_body = b"INFO".to_vec();
        info_body.extend_from_slice(&be_chunk(b"INAM", b"BE Title\0"));
        rifx.extend_from_slice(&be_chunk(b"LIST", &info_body));
        rifx.extend_from_slice(&be_chunk(b"data", &[0x11; 32]));
        let size = (rifx.len() - 8) as u32;
        rifx[4..8].copy_from_slice(&size.to_be_bytes());
        let file = dir.write("be.wav", &rifx);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("BE Title")
        );
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Artist, "BE Artist")],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("BE Title"));
        assert_eq!(tags.get(TagField::Artist), Some("BE Artist"));
        let data = fs::read(&file).unwrap();
        assert!(data.starts_with(b"RIFX"));
        assert!(parse_wav(&data, true).unwrap().big_endian);
    }

    #[test]
    fn wav_refusals_and_mutation_safety() {
        let dir = TempDir::new("props-wav-refuse");
        // Known CP1252 / UTF-8 decoding values.
        assert_eq!(
            decode_riff_info_text(b"Caf\xe9 \x93quoted\x94\0"),
            "Café \u{201c}quoted\u{201d}"
        );
        assert_eq!(decode_riff_info_text("Café\0".as_bytes()), "Café");
        assert_eq!(decode_riff_info_text(b"no terminator"), "no terminator");

        // RF64: reads surface INFO, rewrites refuse by name.
        let mut rf64 = wav_wrap(
            &[
                riff_chunk(b"ds64", &[0; 28]),
                wav_fmt_chunk(),
                wav_info_chunk(&[(b"INAM", b"RF64 Title\0")]),
                riff_chunk(b"data", &[0x22; 32]),
            ],
            &[],
        );
        rf64[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let file = dir.write("rf64.wav", &rf64);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("RF64 Title")
        );
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("RF64"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), rf64);

        // Truncated/streaming data chunk: read ok, edit refuses.
        let mut truncated = wav_wrap(
            &[wav_fmt_chunk(), wav_info_chunk(&[(b"INAM", b"Streamed\0")])],
            &[],
        );
        truncated.extend_from_slice(b"data");
        truncated.extend_from_slice(&1000u32.to_le_bytes());
        truncated.extend_from_slice(&[0x33; 10]);
        // The RIFF size covers the truncated data chunk header:
        // this is a streaming shape inside the container, not a
        // trailer past the RIFF end (which is preserved instead).
        let size = (truncated.len() - 8) as u32;
        truncated[4..8].copy_from_slice(&size.to_le_bytes());
        let file = dir.write("streamed.wav", &truncated);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("Streamed")
        );
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("data"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), truncated);

        // INFO entry declaring bytes past its LIST chunk.
        let mut bad_info_body = b"INFO".to_vec();
        bad_info_body.extend_from_slice(b"INAM");
        bad_info_body.extend_from_slice(&50u32.to_le_bytes());
        bad_info_body.extend_from_slice(b"short\0");
        let bad = wav_wrap(
            &[
                wav_fmt_chunk(),
                riff_chunk(b"LIST", &bad_info_body),
                riff_chunk(b"data", &[0x44; 16]),
            ],
            &[],
        );
        let file = dir.write("badinfo.wav", &bad);
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("INAM"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), bad);

        // Garbage id3 chunk: read falls back to INFO, edit refuses
        // rather than rewriting the chunk into a tag + garbage.
        let garbage = wav_wrap(
            &[
                wav_fmt_chunk(),
                wav_info_chunk(&[(b"INAM", b"Kept\0")]),
                riff_chunk(b"id3 ", b"not-a-tag"),
                riff_chunk(b"data", &[0x66; 16]),
            ],
            &[],
        );
        let file = dir.write("garbage.wav", &garbage);
        assert_eq!(read_tags(&file).unwrap().get(TagField::Title), Some("Kept"));
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("id3"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), garbage);

        // Seeded truncations/mutations never panic.
        let original = wav_fixture();
        let mut state = 0x9E37_79B9u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..300 {
            let mut mutated = original.clone();
            let cut = (next() as usize) % (mutated.len() + 1);
            mutated.truncate(cut);
            for _ in 0..4 {
                if !mutated.is_empty() {
                    let i = (next() as usize) % mutated.len();
                    mutated[i] ^= (next() & 0xFF) as u8;
                }
            }
            let _ = read_tags_from_bytes(&mutated);
            let _ = edit_wav(&mutated, &[TagEdit::set(TagField::Title, "X")]);
            let mut removed = Vec::new();
            let _ = strip_wav(
                &mutated,
                StripOptions {
                    all_tags: true,
                    ..Default::default()
                },
                &mut removed,
            );
            let _ = crate::preview::wav_metadata(&mutated);
        }
    }

    #[test]
    fn wav_trailing_past_riff_end_is_verbatim_not_walked() {
        let dir = TempDir::new("props-wav-trailer");
        let base = wav_wrap(
            &[
                wav_fmt_chunk(),
                wav_info_chunk(&[(b"INAM", b"Inside Title\0"), (b"ICMT", b"note\0")]),
                riff_chunk(b"data", &[0x77; 64]),
            ],
            &[],
        );
        // ID3v1-style 128-byte trailer past the RIFF end.
        let mut id3v1 = b"TAG".to_vec();
        id3v1.extend_from_slice(&[b'x'; 125]);
        // Chunk-shaped trailer: a whole LIST INFO that must
        // neither surface as tags nor be swallowed on rewrite.
        let chunk_trailer = wav_info_chunk(&[(b"INAM", b"Trailer Title\0")]);
        for trailer in [id3v1, chunk_trailer] {
            let mut file_bytes = base.clone();
            file_bytes.extend_from_slice(&trailer);
            let file = dir.write("trailer.wav", &file_bytes);
            assert_eq!(
                read_tags(&file).unwrap().get(TagField::Title),
                Some("Inside Title"),
                "trailer must not surface as tags"
            );
            edit_tags(
                &file,
                &[TagEdit::set(TagField::Title, "Edited Inside")],
                TagEditOptions::default(),
            )
            .unwrap();
            let data = fs::read(&file).unwrap();
            assert!(data.ends_with(&trailer), "trailer preserved verbatim");
            assert_eq!(
                u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize,
                data.len() - 8 - trailer.len(),
                "RIFF size excludes the trailer"
            );
            assert_eq!(
                read_tags(&file).unwrap().get(TagField::Title),
                Some("Edited Inside")
            );
            // A second rewrite sees the same shape and works.
            let strip = strip_metadata(
                &file,
                StripOptions {
                    comments: true,
                    ..Default::default()
                },
                TagEditOptions::default(),
            )
            .unwrap();
            assert!(!strip.removed.is_empty());
            let data = fs::read(&file).unwrap();
            assert!(data.ends_with(&trailer));
            assert_eq!(read_tags(&file).unwrap().get(TagField::Comment), None);
        }

        // Placeholder (0) and overshoot RIFF sizes keep the
        // whole-file walk streaming writers need.
        for declared in [0u32, (base.len() + 100) as u32] {
            let mut bytes = base.clone();
            bytes[4..8].copy_from_slice(&declared.to_le_bytes());
            let file = dir.write("streaming-size.wav", &bytes);
            edit_tags(
                &file,
                &[TagEdit::set(TagField::Artist, "Streamer")],
                TagEditOptions::default(),
            )
            .unwrap();
            assert_eq!(
                read_tags(&file).unwrap().get(TagField::Artist),
                Some("Streamer")
            );
        }
    }

    #[test]
    fn wav_info_entry_flood_is_capped() {
        // One real entry, then empty entries past the cap.
        let mut body = b"INFO".to_vec();
        body.extend_from_slice(&riff_chunk(b"INAM", b"Flood Title\0"));
        for _ in 0..MAX_WAV_INFO_ENTRIES {
            body.extend_from_slice(&riff_chunk(b"ISFT", &[]));
        }
        let bytes = wav_wrap(
            &[
                wav_fmt_chunk(),
                riff_chunk(b"LIST", &body),
                riff_chunk(b"data", &[0x88; 16]),
            ],
            &[],
        );
        // Lenient read stops at the cap and still surfaces fields.
        let wav = parse_wav(&bytes, false).unwrap();
        assert_eq!(
            wav_all_info_entries(&wav, false).unwrap().len(),
            MAX_WAV_INFO_ENTRIES
        );
        assert_eq!(
            read_wav_tags(&bytes).unwrap().get(TagField::Title),
            Some("Flood Title")
        );
        // Strict rewrite refuses by name.
        let err = edit_wav(&bytes, &[TagEdit::set(TagField::Title, "X")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("entries"), "{err}");
    }

    #[test]
    fn wav_multiple_id3_chunks_read_sync_and_strip() {
        let dir = TempDir::new("props-wav-multi-id3");
        let id3_first = edit_id3(
            &[],
            &[
                TagEdit::set(TagField::Title, "Old ID3 Title"),
                TagEdit::set(TagField::Genre, "First Genre"),
            ],
        )
        .unwrap();
        let id3_second = edit_id3(
            &[],
            &[
                TagEdit::set(TagField::Album, "Second Album"),
                TagEdit::set(TagField::Comment, "second secret"),
            ],
        )
        .unwrap();
        let bytes = wav_wrap(
            &[
                wav_fmt_chunk(),
                wav_info_chunk(&[(b"INAM", b"INFO Title\0"), (b"ICMT", b"info note\0")]),
                riff_chunk(b"id3 ", &id3_first),
                riff_chunk(b"data", &[0x99; 32]),
                riff_chunk(b"ID3 ", &id3_second),
            ],
            &[],
        );
        let file = dir.write("multi.wav", &bytes);
        // Read merges both copies (fill-missing).
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("INFO Title"));
        assert_eq!(tags.get(TagField::Genre), Some("First Genre"));
        assert_eq!(tags.get(TagField::Album), Some("Second Album"));
        assert_eq!(tags.get(TagField::Comment), Some("info note"));

        // Edit syncs every copy; fields only in the second
        // copy survive.
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "New Title")],
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&file).unwrap();
        let wav = parse_wav(&data, true).unwrap();
        let copies: Vec<_> = wav.chunks.iter().filter(|c| wav_is_id3(c)).collect();
        assert_eq!(copies.len(), 2, "both id3 chunks kept");
        for copy in &copies {
            assert_eq!(
                read_id3_tags(&copy.body).unwrap().get(TagField::Title),
                Some("New Title")
            );
        }
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Album),
            Some("Second Album")
        );

        // Comments strip checks every copy: the comment that
        // lived only in the second chunk cannot survive.
        let strip = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(
            strip.removed.iter().any(|r| r.contains("ID3")),
            "{:?}",
            strip.removed
        );
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(13).any(|w| w == b"second secret"));
        assert_eq!(read_tags(&file).unwrap().get(TagField::Comment), None);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Album),
            Some("Second Album")
        );
    }

    #[test]
    fn wav_rifx_preview_and_id_labels() {
        // RIFX preview: big-endian sizes and fmt fields, plus
        // the INFO tag fields.
        let be_chunk = |id: &[u8; 4], body: &[u8]| {
            let mut out = Vec::new();
            out.extend_from_slice(id);
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(body);
            if body.len() % 2 == 1 {
                out.push(0);
            }
            out
        };
        let mut fmt = Vec::new();
        fmt.extend_from_slice(&1u16.to_be_bytes());
        fmt.extend_from_slice(&2u16.to_be_bytes());
        fmt.extend_from_slice(&44100u32.to_be_bytes());
        fmt.extend_from_slice(&176400u32.to_be_bytes());
        fmt.extend_from_slice(&4u16.to_be_bytes());
        fmt.extend_from_slice(&16u16.to_be_bytes());
        let mut info_body = b"INFO".to_vec();
        info_body.extend_from_slice(&be_chunk(b"INAM", b"BE Preview\0"));
        let mut rifx = Vec::new();
        rifx.extend_from_slice(b"RIFX");
        rifx.extend_from_slice(&[0; 4]);
        rifx.extend_from_slice(b"WAVE");
        rifx.extend_from_slice(&be_chunk(b"fmt ", &fmt));
        rifx.extend_from_slice(&be_chunk(b"LIST", &info_body));
        rifx.extend_from_slice(&be_chunk(b"data", &[0x11; 1764]));
        let size = (rifx.len() - 8) as u32;
        rifx[4..8].copy_from_slice(&size.to_be_bytes());
        let meta = crate::preview::wav_metadata(&rifx).unwrap();
        assert_eq!(meta.get("Channels"), Some("2"));
        assert_eq!(meta.get("Sample rate"), Some("44100 Hz"));
        assert_eq!(meta.get("Bit depth"), Some("16 bit"));
        assert_eq!(meta.get("Title"), Some("BE Preview"));

        assert_eq!(riff_id_label(b"data"), "data");
        let hostile = riff_id_label(&[0x1B, b'[', b'3', b'1']);
        assert!(!hostile.contains('\u{1B}'), "ESC must not echo: {hostile}");
    }

    fn aiff_chunk(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(id);
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        if body.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    fn aiff_comm_chunk() -> Vec<u8> {
        let mut comm = Vec::new();
        comm.extend_from_slice(&2i16.to_be_bytes()); // stereo
        comm.extend_from_slice(&44100u32.to_be_bytes()); // sample frames
        comm.extend_from_slice(&16i16.to_be_bytes()); // bit depth
                                                      // 44100 Hz as an 80-bit extended float.
        comm.extend_from_slice(&[0x40, 0x0E, 0xAC, 0x44, 0, 0, 0, 0, 0, 0]);
        aiff_chunk(b"COMM", &comm)
    }

    fn aiff_wrap(form_type: &[u8; 4], chunks: &[Vec<u8>], trailing: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"FORM");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(form_type);
        for chunk in chunks {
            out.extend_from_slice(chunk);
        }
        // Declared FORM size excludes the trailing bytes.
        let size = (out.len() - 8) as u32;
        out[4..8].copy_from_slice(&size.to_be_bytes());
        out.extend_from_slice(trailing);
        out
    }

    fn aiff_ssnd_chunk() -> Vec<u8> {
        let mut body = vec![0u8; 8]; // offset + block size
        body.extend_from_slice(&[0xAA; 101]);
        aiff_chunk(b"SSND", &body)
    }

    fn aiff_fixture() -> Vec<u8> {
        let id3 = edit_id3(
            &[],
            &[
                TagEdit::set(TagField::Title, "ID3 Title"),
                TagEdit::set(TagField::Album, "ID3 Album"),
                TagEdit::set(TagField::Genre, "ID3 Genre"),
                TagEdit::set(TagField::Comment, "id3 secret"),
            ],
        )
        .unwrap();
        aiff_wrap(
            b"AIFF",
            &[
                aiff_comm_chunk(),
                aiff_chunk(b"NAME", b"Old Title"),
                aiff_chunk(b"AUTH", b"Caf\xe9 Singer"),
                aiff_chunk(b"ANNO", b"old note"),
                aiff_chunk(b"(c) ", b"2026 Someone"),
                aiff_chunk(b"APPL", b"keepme!"),
                aiff_chunk(b"ID3 ", &id3),
                aiff_ssnd_chunk(),
            ],
            b"junk!",
        )
    }

    #[test]
    fn aiff_edit_strip_preserves_chunks() {
        let dir = TempDir::new("props-aiff");
        let original = aiff_fixture();
        let file = dir.write("song.aiff", &original);
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.format, TagFormat::Aiff);
        // Native text chunks win; embedded ID3 fills the gaps.
        assert_eq!(tags.get(TagField::Title), Some("Old Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Café Singer")); // CP1252
        assert_eq!(tags.get(TagField::Comment), Some("old note"));
        assert_eq!(tags.get(TagField::Album), Some("ID3 Album"));
        assert_eq!(tags.get(TagField::Genre), Some("ID3 Genre"));
        let meta = crate::preview::aiff_metadata(&original).unwrap();
        assert_eq!(meta.kind, "AIFF audio");
        assert_eq!(meta.get("Channels"), Some("2"));
        assert_eq!(meta.get("Sample rate"), Some("44100 Hz"));
        assert_eq!(meta.get("Bit depth"), Some("16 bit"));
        assert_eq!(meta.get("Title"), Some("Old Title"));
        assert_eq!(meta.get("Genre"), Some("ID3 Genre"));
        assert_eq!(
            crate::preview::metadata_from_bytes(&original).unwrap().kind,
            "AIFF audio"
        );
        let doc = crate::preview::preview_document("song.aiff", &original, 5);
        assert_eq!(doc.handler, crate::preview::PreviewHandlerKind::Audio);
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "Title" && v == "Old Title"));

        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "New Title"),
                TagEdit::set(TagField::Artist, "New Artist"),
                // No native chunk: carried by the embedded ID3.
                TagEdit::set(TagField::Album, "New Album"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New Title"));
        assert_eq!(tags.get(TagField::Artist), Some("New Artist"));
        assert_eq!(tags.get(TagField::Album), Some("New Album"));
        assert_eq!(tags.get(TagField::Genre), Some("ID3 Genre"));
        let data = fs::read(&file).unwrap();
        // Copyright, unknown and audio chunks and the trailer
        // past the FORM end survive byte-exact.
        assert!(data.windows(12).any(|w| w == b"2026 Someone"));
        assert!(data.windows(7).any(|w| w == b"keepme!"));
        assert!(data.windows(101).any(|w| w == [0xAA; 101]));
        assert!(data.ends_with(b"junk!"));
        assert_eq!(
            u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize,
            data.len() - 8 - 5
        );
        // The embedded ID3 chunk was kept in sync.
        let aiff = parse_aiff(&data, true).unwrap();
        let id3 = aiff.chunks.iter().find(|c| aiff_is_id3(c)).unwrap();
        let id3_tags = read_id3_tags(&id3.body).unwrap();
        assert_eq!(id3_tags.get(TagField::Title), Some("New Title"));
        assert_eq!(id3_tags.get(TagField::Album), Some("New Album"));

        // EXIF strip is an honest no-op for AIFF.
        let before = fs::read(&file).unwrap();
        let strip = strip_metadata(
            &file,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(strip.removed.is_empty());
        assert_eq!(fs::read(&file).unwrap(), before);

        // Comments strip removes ANNO and the ID3 comment only.
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Comment, "secret note")],
            TagEditOptions::default(),
        )
        .unwrap();
        let strip = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 2, "{:?}", strip.removed);
        assert_eq!(read_tags(&file).unwrap().get(TagField::Comment), None);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("New Title")
        );

        // All-tags strip removes NAME/AUTH/(c) /ID3; COMM,
        // SSND and the unknown chunk stay.
        let strip = strip_metadata(
            &file,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 4, "{:?}", strip.removed);
        assert!(read_tags(&file).unwrap().fields.is_empty());
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(12).any(|w| w == b"2026 Someone"));
        assert!(data.windows(7).any(|w| w == b"keepme!"));
        assert!(data.windows(101).any(|w| w == [0xAA; 101]));
        assert!(data.windows(4).any(|w| w == b"COMM"));
    }

    #[test]
    fn aiff_create_non_native_refusal_and_duplicates() {
        let dir = TempDir::new("props-aiff-create");
        // Bare AIFC: text chunks are created before SSND and
        // the form type is preserved.
        let bare = aiff_wrap(b"AIFC", &[aiff_comm_chunk(), aiff_ssnd_chunk()], &[]);
        let file = dir.write("bare.aifc", &bare);
        assert!(read_tags(&file).unwrap().fields.is_empty());
        assert_eq!(
            crate::preview::aiff_metadata(&bare).unwrap().kind,
            "AIFF-C audio"
        );
        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "Café Created"),
                TagEdit::set(TagField::Artist, "Created Artist"),
                TagEdit::set(TagField::Comment, "created note"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Café Created")); // UTF-8
        assert_eq!(tags.get(TagField::Artist), Some("Created Artist"));
        assert_eq!(tags.get(TagField::Comment), Some("created note"));
        let data = fs::read(&file).unwrap();
        assert_eq!(&data[8..12], b"AIFC");
        let name_at = data.windows(4).position(|w| w == b"NAME").unwrap();
        let ssnd_at = data.windows(4).position(|w| w == b"SSND").unwrap();
        assert!(name_at < ssnd_at, "text chunks inserted before audio");

        // Fields with no native chunk refuse by name when no
        // embedded ID3 chunk can carry them.
        let file = dir.write("bare2.aiff", &bare);
        for (field, value) in [
            (TagField::Album, "Album"),
            (TagField::Year, "2026"),
            (TagField::Track, "3"),
            (TagField::Genre, "Genre"),
            (TagField::Composer, "Composer"),
        ] {
            let err = edit_tags(
                &file,
                &[TagEdit::set(field, value)],
                TagEditOptions::default(),
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains(field.label()), "{err}");
            assert_eq!(fs::read(&file).unwrap(), bare);
        }

        // Duplicate NAME consolidates on edit; duplicate ANNO
        // chunks are untouched until the comment is edited or
        // stripped.
        let dup = aiff_wrap(
            b"AIFF",
            &[
                aiff_comm_chunk(),
                aiff_chunk(b"NAME", b"First Title"),
                aiff_chunk(b"NAME", b"Second Title"),
                aiff_chunk(b"ANNO", b"note one"),
                aiff_chunk(b"ANNO", b"note two"),
                aiff_ssnd_chunk(),
            ],
            &[],
        );
        let file = dir.write("dup.aiff", &dup);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("First Title")
        );
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "Consolidated")],
            TagEditOptions::default(),
        )
        .unwrap();
        let aiff = parse_aiff(&fs::read(&file).unwrap(), true).unwrap();
        assert_eq!(aiff.chunks.iter().filter(|c| &c.id == b"NAME").count(), 1);
        assert_eq!(aiff.chunks.iter().filter(|c| &c.id == b"ANNO").count(), 2);
        let strip = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 1, "{:?}", strip.removed);
        let aiff = parse_aiff(&fs::read(&file).unwrap(), true).unwrap();
        assert_eq!(aiff.chunks.iter().filter(|c| &c.id == b"ANNO").count(), 0);
    }

    #[test]
    fn aiff_multiple_id3_sync_garbage_and_empty_drop() {
        let dir = TempDir::new("props-aiff-multi-id3");
        let id3_first = edit_id3(
            &[],
            &[
                TagEdit::set(TagField::Title, "Old ID3 Title"),
                TagEdit::set(TagField::Genre, "First Genre"),
            ],
        )
        .unwrap();
        let id3_second = edit_id3(
            &[],
            &[
                TagEdit::set(TagField::Album, "Second Album"),
                TagEdit::set(TagField::Comment, "second secret"),
            ],
        )
        .unwrap();
        let bytes = aiff_wrap(
            b"AIFF",
            &[
                aiff_comm_chunk(),
                aiff_chunk(b"NAME", b"Native Title"),
                aiff_chunk(b"ID3 ", &id3_first),
                aiff_ssnd_chunk(),
                aiff_chunk(b"id3 ", &id3_second),
            ],
            &[],
        );
        let file = dir.write("multi.aiff", &bytes);
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Native Title"));
        assert_eq!(tags.get(TagField::Genre), Some("First Genre"));
        assert_eq!(tags.get(TagField::Album), Some("Second Album"));
        assert_eq!(tags.get(TagField::Comment), Some("second secret"));

        edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "New Title")],
            TagEditOptions::default(),
        )
        .unwrap();
        let aiff = parse_aiff(&fs::read(&file).unwrap(), true).unwrap();
        let copies: Vec<_> = aiff.chunks.iter().filter(|c| aiff_is_id3(c)).collect();
        assert_eq!(copies.len(), 2, "both ID3 chunks kept");
        for copy in &copies {
            assert_eq!(
                read_id3_tags(&copy.body).unwrap().get(TagField::Title),
                Some("New Title")
            );
        }
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Album),
            Some("Second Album")
        );

        // The comment living only in the second copy cannot
        // survive a comments strip.
        let strip = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(
            strip.removed.iter().any(|r| r.contains("ID3")),
            "{:?}",
            strip.removed
        );
        assert!(!fs::read(&file)
            .unwrap()
            .windows(13)
            .any(|w| w == b"second secret"));
        assert_eq!(read_tags(&file).unwrap().get(TagField::Comment), None);

        // A garbage ID3 copy refuses the rewrite untouched.
        let garbage = aiff_wrap(
            b"AIFF",
            &[
                aiff_comm_chunk(),
                aiff_chunk(b"NAME", b"Kept"),
                aiff_chunk(b"ID3 ", &id3_first),
                aiff_chunk(b"ID3 ", b"not-a-tag"),
                aiff_ssnd_chunk(),
            ],
            &[],
        );
        let file = dir.write("garbage.aiff", &garbage);
        assert_eq!(read_tags(&file).unwrap().get(TagField::Title), Some("Kept"));
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("id3"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), garbage);

        // An ID3 chunk synced to no frames is dropped.
        let only = edit_id3(&[], &[TagEdit::set(TagField::Title, "Only Title")]).unwrap();
        let bytes = aiff_wrap(
            b"AIFF",
            &[
                aiff_comm_chunk(),
                aiff_chunk(b"NAME", b"Only Title"),
                aiff_chunk(b"ID3 ", &only),
                aiff_ssnd_chunk(),
            ],
            &[],
        );
        let file = dir.write("only.aiff", &bytes);
        edit_tags(
            &file,
            &[TagEdit::remove(TagField::Title)],
            TagEditOptions::default(),
        )
        .unwrap();
        let aiff = parse_aiff(&fs::read(&file).unwrap(), true).unwrap();
        assert!(!aiff.chunks.iter().any(|c| &c.id == b"NAME"));
        assert!(!aiff.chunks.iter().any(aiff_is_id3));
        assert!(read_tags(&file).unwrap().fields.is_empty());
    }

    #[test]
    fn aiff_refusals_trailer_and_mutation_safety() {
        let dir = TempDir::new("props-aiff-refuse");
        // Truncated SSND inside the declared FORM size: read
        // is lenient, rewrite refuses by chunk name.
        let mut truncated = aiff_wrap(
            b"AIFF",
            &[aiff_comm_chunk(), aiff_chunk(b"NAME", b"Streamed")],
            &[],
        );
        truncated.extend_from_slice(b"SSND");
        truncated.extend_from_slice(&1000u32.to_be_bytes());
        truncated.extend_from_slice(&[0x33; 10]);
        let size = (truncated.len() - 8) as u32;
        truncated[4..8].copy_from_slice(&size.to_be_bytes());
        let file = dir.write("streamed.aiff", &truncated);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("Streamed")
        );
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("SSND"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), truncated);

        // A hostile chunk id is labelled as hex, never echoed
        // with its control bytes.
        let mut hostile = aiff_wrap(b"AIFF", &[aiff_comm_chunk()], &[]);
        hostile.extend_from_slice(&[0x1B, b'[', b'3', b'1']);
        hostile.extend_from_slice(&1000u32.to_be_bytes());
        hostile.extend_from_slice(&[0x33; 4]);
        let size = (hostile.len() - 8) as u32;
        hostile[4..8].copy_from_slice(&size.to_be_bytes());
        let err = edit_aiff(&hostile, &[TagEdit::set(TagField::Title, "X")])
            .unwrap_err()
            .to_string();
        assert!(!err.contains('\u{1B}'), "ESC must not echo: {err}");
        assert!(err.contains("0x1B"), "{err}");

        // A chunk-shaped trailer past the FORM end is neither
        // surfaced as tags nor swallowed on rewrite.
        let base = aiff_wrap(
            b"AIFF",
            &[
                aiff_comm_chunk(),
                aiff_chunk(b"NAME", b"Inside Title"),
                aiff_chunk(b"ANNO", b"inside note"),
                aiff_ssnd_chunk(),
            ],
            &[],
        );
        let trailer = aiff_chunk(b"NAME", b"Trailer Title");
        let mut with_trailer = base.clone();
        with_trailer.extend_from_slice(&trailer);
        let file = dir.write("trailer.aiff", &with_trailer);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("Inside Title")
        );
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "Edited Inside")],
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&file).unwrap();
        assert!(data.ends_with(&trailer), "trailer preserved verbatim");
        assert_eq!(
            u32::from_be_bytes(data[4..8].try_into().unwrap()) as usize,
            data.len() - 8 - trailer.len()
        );

        // Chunk-count flood refuses strict rewrites.
        let flood: Vec<Vec<u8>> = (0..100_001).map(|_| aiff_chunk(b"XTRA", &[])).collect();
        let bytes = aiff_wrap(b"AIFF", &flood, &[]);
        let err = edit_aiff(&bytes, &[TagEdit::set(TagField::Title, "X")])
            .unwrap_err()
            .to_string();
        assert!(err.contains("chunk count"), "{err}");

        // Seeded truncations/mutations never panic.
        let original = aiff_fixture();
        let mut state = 0x85EB_CA6Bu32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..300 {
            let mut mutated = original.clone();
            let cut = (next() as usize) % (mutated.len() + 1);
            mutated.truncate(cut);
            for _ in 0..4 {
                if !mutated.is_empty() {
                    let i = (next() as usize) % mutated.len();
                    mutated[i] ^= (next() & 0xFF) as u8;
                }
            }
            let _ = read_tags_from_bytes(&mutated);
            let _ = edit_aiff(&mutated, &[TagEdit::set(TagField::Title, "X")]);
            let mut removed = Vec::new();
            let _ = strip_aiff(
                &mutated,
                StripOptions {
                    all_tags: true,
                    ..Default::default()
                },
                &mut removed,
            );
            let _ = crate::preview::aiff_metadata(&mutated);
        }
    }

    fn avi_avih_chunk(micro_per_frame: u32, width: u32, height: u32) -> Vec<u8> {
        let mut body = vec![0u8; 56];
        body[0..4].copy_from_slice(&micro_per_frame.to_le_bytes());
        body[16..20].copy_from_slice(&2u32.to_le_bytes()); // total frames
        body[24..28].copy_from_slice(&2u32.to_le_bytes()); // streams
        body[32..36].copy_from_slice(&width.to_le_bytes());
        body[36..40].copy_from_slice(&height.to_le_bytes());
        riff_chunk(b"avih", &body)
    }

    fn avi_hdrl_chunk() -> Vec<u8> {
        let mut strl_body = b"strl".to_vec();
        strl_body.extend_from_slice(&riff_chunk(b"strh", &[0u8; 56]));
        let mut hdrl_body = b"hdrl".to_vec();
        hdrl_body.extend_from_slice(&avi_avih_chunk(40_000, 640, 480));
        hdrl_body.extend_from_slice(&riff_chunk(b"LIST", &strl_body));
        riff_chunk(b"LIST", &hdrl_body)
    }

    fn avi_movi_chunk(frames: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut body = b"movi".to_vec();
        for (id, data) in frames {
            body.extend_from_slice(&riff_chunk(id, data));
        }
        riff_chunk(b"LIST", &body)
    }

    fn avi_idx1_chunk(entries: &[(&[u8; 4], u32, u32)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (id, offset, size) in entries {
            body.extend_from_slice(*id);
            body.extend_from_slice(&0x10u32.to_le_bytes()); // keyframe flag
            body.extend_from_slice(&offset.to_le_bytes());
            body.extend_from_slice(&size.to_le_bytes());
        }
        riff_chunk(b"idx1", &body)
    }

    fn avi_wrap(chunks: &[Vec<u8>], trailing: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(b"AVI ");
        for chunk in chunks {
            out.extend_from_slice(chunk);
        }
        let size = (out.len() - 8) as u32;
        out[4..8].copy_from_slice(&size.to_le_bytes());
        out.extend_from_slice(trailing);
        out
    }

    /// AVI fixture with INFO before movi; returns the bytes
    /// and the absolute header offsets of the three frame
    /// chunks inside movi.
    fn avi_fixture(absolute_idx: bool) -> (Vec<u8>, Vec<usize>) {
        let hdrl = avi_hdrl_chunk();
        let info = wav_info_chunk(&[
            (b"INAM", b"Old Title\0"),
            (b"IART", b"Old Artist\0"),
            (b"ISFT", b"keepme-soft\0"),
            (b"ICMP", b"Alias Composer\0"),
            (b"ICMT", b"old comment\0"),
        ]);
        let frames: [(&[u8; 4], &[u8]); 3] = [
            (b"00dc", &[0xAA; 100]),
            (b"01wb", &[0xBB; 50]),
            (b"00dc", &[0xCC; 80]),
        ];
        let movi = avi_movi_chunk(&frames);
        let movi_header = 12 + hdrl.len() + info.len();
        let mut offsets = Vec::new();
        let mut at = movi_header + 12;
        for (_, data) in &frames {
            offsets.push(at);
            at += 8 + data.len() + (data.len() % 2);
        }
        let idx_entries: Vec<(&[u8; 4], u32, u32)> = frames
            .iter()
            .zip(&offsets)
            .map(|((id, data), &abs)| {
                let offset = if absolute_idx {
                    abs as u32
                } else {
                    // Relative to the `movi` fourcc.
                    (abs - (movi_header + 8)) as u32
                };
                (*id, offset, data.len() as u32)
            })
            .collect();
        let bytes = avi_wrap(&[hdrl, info, movi, avi_idx1_chunk(&idx_entries)], &[]);
        (bytes, offsets)
    }

    fn avi_idx_offsets(data: &[u8]) -> Vec<u32> {
        let avi = parse_avi(data, true).unwrap();
        let idx = avi.chunks.iter().find(|c| &c.id == b"idx1").unwrap();
        idx.body
            .chunks_exact(16)
            .map(|e| u32::from_le_bytes(e[8..12].try_into().unwrap()))
            .collect()
    }

    #[test]
    fn avi_info_edit_strip_relative_idx() {
        let dir = TempDir::new("props-avi");
        let (original, _) = avi_fixture(false);
        let file = dir.write("clip.avi", &original);
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.format, TagFormat::Avi);
        assert_eq!(tags.get(TagField::Title), Some("Old Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Old Artist"));
        assert_eq!(tags.get(TagField::Composer), Some("Alias Composer")); // ICMP
        assert_eq!(tags.get(TagField::Comment), Some("old comment"));
        let meta = crate::preview::avi_metadata(&original).unwrap();
        assert_eq!(meta.kind, "AVI video");
        assert_eq!(meta.get("Dimensions"), Some("640 × 480 px"));
        assert_eq!(meta.get("Frame rate"), Some("25 fps"));
        assert_eq!(meta.get("Title"), Some("Old Title"));
        assert_eq!(
            crate::preview::metadata_from_bytes(&original).unwrap().kind,
            "AVI video"
        );
        let doc = crate::preview::preview_document("clip.avi", &original, 5);
        assert_eq!(doc.handler, crate::preview::PreviewHandlerKind::Video);
        assert!(doc
            .fields
            .iter()
            .any(|(l, v)| l == "Dimensions" && v == "640 × 480 px"));

        let idx_before = avi_idx_offsets(&original);
        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "A Much Longer New Title"),
                TagEdit::set(TagField::Composer, "Real Composer"),
                TagEdit::remove(TagField::Artist),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("A Much Longer New Title"));
        assert_eq!(tags.get(TagField::Composer), Some("Real Composer"));
        assert_eq!(tags.get(TagField::Artist), None);
        let data = fs::read(&file).unwrap();
        assert!(data.windows(11).any(|w| w == b"keepme-soft"));
        assert!(!data.windows(4).any(|w| w == b"ICMP"));
        assert!(data.windows(4).any(|w| w == b"IMUS"));
        assert!(data.windows(100).any(|w| w == [0xAA; 100]));
        let info_at = data.windows(4).position(|w| w == b"INFO").unwrap();
        let movi_at = data.windows(4).position(|w| w == b"movi").unwrap();
        assert!(info_at < movi_at, "INFO consolidated before movi");
        // Movi-relative idx1 offsets do not move with movi.
        assert_eq!(avi_idx_offsets(&data), idx_before);
        assert_eq!(
            u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize,
            data.len() - 8
        );

        // EXIF strip is an honest no-op for AVI.
        let before = fs::read(&file).unwrap();
        let strip = strip_metadata(
            &file,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(strip.removed.is_empty());
        assert_eq!(fs::read(&file).unwrap(), before);

        // Comments strip removes ICMT only.
        let strip = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 1, "{:?}", strip.removed);
        assert_eq!(read_tags(&file).unwrap().get(TagField::Comment), None);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("A Much Longer New Title")
        );
        assert_eq!(avi_idx_offsets(&fs::read(&file).unwrap()), idx_before);

        // All-tags strip removes the INFO list; movi and the
        // relative index stay.
        let strip = strip_metadata(
            &file,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 1, "{:?}", strip.removed);
        assert!(read_tags(&file).unwrap().fields.is_empty());
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(11).any(|w| w == b"keepme-soft"));
        assert!(data.windows(100).any(|w| w == [0xAA; 100]));
        assert_eq!(avi_idx_offsets(&data), idx_before);
    }

    #[test]
    fn avi_absolute_idx_shift_and_create() {
        let dir = TempDir::new("props-avi-abs");
        let (original, frame_offsets) = avi_fixture(true);
        let file = dir.write("abs.avi", &original);
        let old_movi = original.windows(4).position(|w| w == b"movi").unwrap() - 8;
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "A Much Longer New Title")],
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&file).unwrap();
        let new_movi = data.windows(4).position(|w| w == b"movi").unwrap() - 8;
        let delta = new_movi as i64 - old_movi as i64;
        assert!(delta > 0, "INFO grew, movi moved later");
        let offsets = avi_idx_offsets(&data);
        for (offset, &frame) in offsets.iter().zip(&frame_offsets) {
            assert_eq!(*offset as i64, frame as i64 + delta);
            // The shifted offset still lands on a frame header.
            assert!(matches!(
                &data[*offset as usize..*offset as usize + 4],
                b"00dc" | b"01wb"
            ));
        }
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("A Much Longer New Title")
        );

        // Stripping all tags moves movi back; absolute
        // offsets shift with it.
        strip_metadata(
            &file,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&file).unwrap();
        for offset in avi_idx_offsets(&data) {
            assert!(matches!(
                &data[offset as usize..offset as usize + 4],
                b"00dc" | b"01wb"
            ));
        }
        assert!(read_tags(&file).unwrap().fields.is_empty());

        // No INFO yet: created before movi, absolute idx1
        // shifted by the new list's size.
        let hdrl = avi_hdrl_chunk();
        let frames: [(&[u8; 4], &[u8]); 1] = [(b"00dc", &[0xAA; 64])];
        let movi = avi_movi_chunk(&frames);
        let first_frame = 12 + hdrl.len() + 12;
        let bare = avi_wrap(
            &[
                hdrl,
                movi,
                avi_idx1_chunk(&[(b"00dc", first_frame as u32, 64)]),
            ],
            &[],
        );
        let file = dir.write("bare.avi", &bare);
        assert!(read_tags(&file).unwrap().fields.is_empty());
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "Created Title")],
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&file).unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("Created Title")
        );
        let offset = avi_idx_offsets(&data)[0] as usize;
        assert!(offset > first_frame, "idx shifted past the new INFO");
        assert_eq!(&data[offset..offset + 4], b"00dc");

        // A frame interval that is not a whole frame rate
        // shows dimensions but no rounded frame rate.
        let mut hdrl_body = b"hdrl".to_vec();
        hdrl_body.extend_from_slice(&avi_avih_chunk(33_367, 320, 240));
        let bytes = avi_wrap(&[riff_chunk(b"LIST", &hdrl_body)], &[]);
        let meta = crate::preview::avi_metadata(&bytes).unwrap();
        assert_eq!(meta.get("Dimensions"), Some("320 × 240 px"));
        assert_eq!(meta.get("Frame rate"), None);
    }

    #[test]
    fn avi_idx_refusals_and_opendml() {
        let dir = TempDir::new("props-avi-refuse");
        let hdrl = avi_hdrl_chunk();
        let info = wav_info_chunk(&[(b"INAM", b"Old Title\0")]);
        let frames: [(&[u8; 4], &[u8]); 3] = [
            (b"00dc", &[0xAA; 100]),
            (b"01wb", &[0xBB; 50]),
            (b"00dc", &[0xCC; 80]),
        ];
        let movi = avi_movi_chunk(&frames);
        let movi_header = 12 + hdrl.len() + info.len();
        let first = movi_header + 12;
        let second = first + 108;
        let rel = |abs: usize| (abs - (movi_header + 8)) as u32;

        // Mixed dialects refuse.
        let mixed = avi_wrap(
            &[
                hdrl.clone(),
                info.clone(),
                movi.clone(),
                avi_idx1_chunk(&[(b"00dc", first as u32, 100), (b"01wb", rel(second), 50)]),
            ],
            &[],
        );
        let file = dir.write("mixed.avi", &mixed);
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "A Longer Title Here")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("mixes"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), mixed);

        // An entry pointing at no chunk with its id refuses.
        let neither = avi_wrap(
            &[
                hdrl.clone(),
                info.clone(),
                movi.clone(),
                avi_idx1_chunk(&[(b"00dc", (first + 20) as u32, 100)]),
            ],
            &[],
        );
        let file = dir.write("neither.avi", &neither);
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "A Longer Title Here")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("does not point"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), neither);

        // Ambiguous: constant spacing makes the first entry
        // validate under both readings.
        let fourcc = movi_header + 8;
        let big_frame = vec![0xAAu8; fourcc - 8];
        let amb_movi = avi_movi_chunk(&[(b"00dc", &big_frame), (b"00dc", &[0xCC; 16])]);
        let ambiguous = avi_wrap(
            &[
                hdrl.clone(),
                info.clone(),
                amb_movi,
                avi_idx1_chunk(&[(b"00dc", first as u32, big_frame.len() as u32)]),
            ],
            &[],
        );
        let file = dir.write("ambiguous.avi", &ambiguous);
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "A Longer Title Here")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("both"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), ambiguous);

        // Over-cap idx1 refuses (cap injected small here).
        let (fixture, _) = avi_fixture(true);
        let mut chunks = vec![RiffChunk {
            id: *b"idx1",
            body: vec![0u8; 32],
        }];
        let err = avi_shift_idx1(&fixture, &mut chunks, movi_header, fixture.len(), 10, 1)
            .unwrap_err()
            .to_string();
        assert!(err.contains("cap"), "{err}");

        // OpenDML shapes: reads work, rewrites refuse by name.
        let mut strl_body = b"strl".to_vec();
        strl_body.extend_from_slice(&riff_chunk(b"strh", &[0u8; 56]));
        strl_body.extend_from_slice(&riff_chunk(b"indx", &[0u8; 24]));
        let mut hdrl_body = b"hdrl".to_vec();
        hdrl_body.extend_from_slice(&avi_avih_chunk(40_000, 640, 480));
        hdrl_body.extend_from_slice(&riff_chunk(b"LIST", &strl_body));
        let mut odml_body = b"odml".to_vec();
        odml_body.extend_from_slice(&riff_chunk(b"dmlh", &[0u8; 4]));
        let (base, _) = avi_fixture(false);
        let mut avix = base.clone();
        avix.extend_from_slice(b"RIFF");
        avix.extend_from_slice(&12u32.to_le_bytes());
        avix.extend_from_slice(b"AVIX");
        avix.extend_from_slice(&[0u8; 8]);
        let variants: Vec<Vec<u8>> = vec![
            avi_wrap(
                &[riff_chunk(b"LIST", &hdrl_body), info.clone(), movi.clone()],
                &[],
            ),
            avi_wrap(
                &[
                    hdrl.clone(),
                    info.clone(),
                    movi.clone(),
                    riff_chunk(b"LIST", &odml_body),
                ],
                &[],
            ),
            avi_wrap(
                &[
                    hdrl.clone(),
                    info.clone(),
                    movi.clone(),
                    riff_chunk(b"ix00", &[0u8; 16]),
                ],
                &[],
            ),
            avix,
        ];
        for (i, bytes) in variants.iter().enumerate() {
            let file = dir.write(&format!("opendml{i}.avi"), bytes);
            assert_eq!(
                read_tags(&file).unwrap().get(TagField::Title),
                Some("Old Title"),
                "variant {i} reads"
            );
            let err = edit_tags(
                &file,
                &[TagEdit::set(TagField::Title, "X")],
                TagEditOptions::default(),
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("OpenDML"), "variant {i}: {err}");
            assert_eq!(&fs::read(&file).unwrap(), bytes, "variant {i} untouched");
        }

        // Truncated movi inside the declared RIFF size.
        let mut truncated = avi_wrap(&[hdrl, info], &[]);
        truncated.extend_from_slice(b"LIST");
        truncated.extend_from_slice(&1000u32.to_le_bytes());
        truncated.extend_from_slice(b"movi");
        truncated.extend_from_slice(&[0x33; 8]);
        let size = (truncated.len() - 8) as u32;
        truncated[4..8].copy_from_slice(&size.to_le_bytes());
        let file = dir.write("truncated.avi", &truncated);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("Old Title")
        );
        let err = edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("LIST"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), truncated);
    }

    #[test]
    fn avi_incomplete_opendml_scan_and_trailing_idx1_refuse() {
        let dir = TempDir::new("props-avi-incomplete");
        let info = wav_info_chunk(&[(b"INAM", b"Old Title\0")]);
        let frames: [(&[u8; 4], &[u8]); 1] = [(b"00dc", &[0xAA; 64])];
        let movi = avi_movi_chunk(&frames);
        let longer = [TagEdit::set(TagField::Title, "A Much Longer New Title")];

        // A JUNK flood in `hdrl` must not hide a following
        // `strl`/`indx` from the OpenDML scan: the scan
        // cannot finish, so the rewrite refuses untouched
        // instead of moving `movi` past a super-index.
        let mut strl_body = b"strl".to_vec();
        strl_body.extend_from_slice(&riff_chunk(b"indx", &[0u8; 24]));
        let flood_hdrl = |junk_count: usize, strl: &[u8]| {
            let mut body = b"hdrl".to_vec();
            body.extend_from_slice(&avi_avih_chunk(40_000, 640, 480));
            for _ in 0..junk_count {
                body.extend_from_slice(&riff_chunk(b"JUNK", &[]));
            }
            body.extend_from_slice(&riff_chunk(b"LIST", strl));
            riff_chunk(b"LIST", &body)
        };
        let flooded = avi_wrap(
            &[flood_hdrl(100_001, &strl_body), info.clone(), movi.clone()],
            &[],
        );
        let file = dir.write("flooded.avi", &flooded);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("Old Title")
        );
        let err = edit_tags(&file, &longer, TagEditOptions::default())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("OpenDML") && err.contains("incomplete"),
            "{err}"
        );
        assert_eq!(fs::read(&file).unwrap(), flooded);

        // Benign twin at the cap: exactly 100,000 `hdrl`
        // subchunks (avih + JUNK flood + marker-free strl)
        // scan to the end, so the edit goes through.
        let mut clean_strl = b"strl".to_vec();
        clean_strl.extend_from_slice(&riff_chunk(b"strh", &[0u8; 56]));
        let at_cap = avi_wrap(
            &[flood_hdrl(99_998, &clean_strl), info.clone(), movi.clone()],
            &[],
        );
        let file = dir.write("at-cap.avi", &at_cap);
        edit_tags(&file, &longer, TagEditOptions::default()).unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("A Much Longer New Title")
        );

        // Nesting past the scan depth and a subchunk
        // declaring bytes past its list body are likewise
        // incomplete scans, not proof of no marker.
        let nest = |levels: usize, innermost: &[u8]| {
            let mut body = innermost.to_vec();
            for _ in 0..levels {
                let mut wrapped = b"xxxx".to_vec();
                wrapped.extend_from_slice(&riff_chunk(b"LIST", &body));
                body = wrapped;
            }
            let mut hdrl_body = b"hdrl".to_vec();
            hdrl_body.extend_from_slice(&riff_chunk(b"LIST", &body));
            riff_chunk(b"LIST", &hdrl_body)
        };
        let deep = avi_wrap(&[nest(5, &strl_body), info.clone(), movi.clone()], &[]);
        let file = dir.write("deep.avi", &deep);
        let err = edit_tags(&file, &longer, TagEditOptions::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("incomplete"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), deep);

        // Benign depth twin: shallow nesting, no marker.
        let shallow = avi_wrap(&[nest(2, &clean_strl), info.clone(), movi.clone()], &[]);
        let file = dir.write("shallow.avi", &shallow);
        edit_tags(&file, &longer, TagEditOptions::default()).unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("A Much Longer New Title")
        );

        let mut malformed_body = b"hdrl".to_vec();
        malformed_body.extend_from_slice(&avi_avih_chunk(40_000, 640, 480));
        malformed_body.extend_from_slice(b"JUNK");
        malformed_body.extend_from_slice(&1000u32.to_le_bytes());
        malformed_body.extend_from_slice(&[0u8; 8]);
        let malformed = avi_wrap(
            &[
                riff_chunk(b"LIST", &malformed_body),
                info.clone(),
                movi.clone(),
            ],
            &[],
        );
        let file = dir.write("malformed.avi", &malformed);
        let err = edit_tags(&file, &longer, TagEditOptions::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("incomplete"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), malformed);

        // Benign twin: the same JUNK subchunk whole.
        let mut whole_body = b"hdrl".to_vec();
        whole_body.extend_from_slice(&avi_avih_chunk(40_000, 640, 480));
        whole_body.extend_from_slice(&riff_chunk(b"JUNK", &[0u8; 8]));
        let whole = avi_wrap(
            &[riff_chunk(b"LIST", &whole_body), info.clone(), movi.clone()],
            &[],
        );
        let file = dir.write("whole.avi", &whole);
        edit_tags(&file, &longer, TagEditOptions::default()).unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("A Much Longer New Title")
        );

        // An `idx1` past the declared RIFF end: growing
        // INFO would move `movi` and strand its absolute
        // offsets in the verbatim trailing bytes, so both
        // edit and strip refuse untouched.
        let hdrl = avi_hdrl_chunk();
        let first_frame = 12 + hdrl.len() + info.len() + 12;
        let trailing_idx = avi_idx1_chunk(&[(b"00dc", first_frame as u32, 64)]);
        let past_end = avi_wrap(&[hdrl.clone(), info.clone(), movi.clone()], &trailing_idx);
        let file = dir.write("past-end.avi", &past_end);
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("Old Title")
        );
        let err = edit_tags(&file, &longer, TagEditOptions::default())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("idx1") && err.contains("past the declared RIFF end"),
            "{err}"
        );
        assert_eq!(fs::read(&file).unwrap(), past_end);
        let err = strip_metadata(
            &file,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("idx1"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), past_end);

        // The same index behind a whole JUNK chunk past the
        // RIFF end is still found and refused.
        let mut junk_then_idx = riff_chunk(b"JUNK", &[0u8; 4]);
        junk_then_idx.extend_from_slice(&trailing_idx);
        let behind_junk = avi_wrap(&[hdrl.clone(), info.clone(), movi.clone()], &junk_then_idx);
        let file = dir.write("behind-junk.avi", &behind_junk);
        let err = edit_tags(&file, &longer, TagEditOptions::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("idx1"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), behind_junk);

        // Displaced behind non-chunk trailing bytes, a
        // whole chunk-shaped `idx1` still refuses.
        let mut garbage_then_idx = b"not a chunk!".to_vec();
        garbage_then_idx.extend_from_slice(&trailing_idx);
        let displaced = avi_wrap(
            &[hdrl.clone(), info.clone(), movi.clone()],
            &garbage_then_idx,
        );
        let file = dir.write("displaced.avi", &displaced);
        let err = edit_tags(&file, &longer, TagEditOptions::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("idx1"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), displaced);

        // Benign twin: trailing text merely mentioning
        // `idx1` is not a chunk and does not block the edit.
        let text_trailer = b"note: idx1 mentioned here, not a chunk".to_vec();
        let text_past_end = avi_wrap(&[hdrl.clone(), info.clone(), movi.clone()], &text_trailer);
        let file = dir.write("text-trailer.avi", &text_past_end);
        edit_tags(&file, &longer, TagEditOptions::default()).unwrap();
        let data = fs::read(&file).unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("A Much Longer New Title")
        );
        assert!(data.ends_with(&text_trailer));

        // Benign twin: a same-length edit does not move
        // `movi`, so the trailing index stays valid and is
        // carried verbatim.
        let file = dir.write("past-end-same.avi", &past_end);
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "New Title")],
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&file).unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("New Title")
        );
        assert!(data.ends_with(&trailing_idx));
        assert_eq!(&data[first_frame..first_frame + 4], b"00dc");

        // Benign twin: an empty trailing `idx1` carries no
        // offsets, so growing INFO is fine.
        let empty_idx = riff_chunk(b"idx1", &[]);
        let empty_past_end = avi_wrap(&[hdrl.clone(), info.clone(), movi.clone()], &empty_idx);
        let file = dir.write("empty-idx.avi", &empty_past_end);
        edit_tags(&file, &longer, TagEditOptions::default()).unwrap();
        let data = fs::read(&file).unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("A Much Longer New Title")
        );
        assert!(data.ends_with(&empty_idx));

        // No `movi` to validate a trailing index against:
        // refuse like an in-container index without `movi`.
        let no_movi = avi_wrap(&[hdrl, info], &trailing_idx);
        let file = dir.write("no-movi.avi", &no_movi);
        let err = edit_tags(&file, &longer, TagEditOptions::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("idx1"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), no_movi);
    }

    #[test]
    fn avi_appended_avix_behind_in_container_leftover_refuses() {
        let dir = TempDir::new("props-avi-avix-leftover");
        let hdrl = avi_hdrl_chunk();
        let info = wav_info_chunk(&[(b"INAM", b"Old Title\0")]);
        let frames: [(&[u8; 4], &[u8]); 1] = [(b"00dc", &[0xAA; 64])];
        let movi = avi_movi_chunk(&frames);
        let longer = [TagEdit::set(TagField::Title, "A Much Longer New Title")];

        // A canonical OpenDML second segment: `RIFF AVIX`
        // carrying its own `movi` and `ix00` index.
        let mut avix_body = b"AVIX".to_vec();
        avix_body.extend_from_slice(&movi);
        avix_body.extend_from_slice(&riff_chunk(b"ix00", &[0u8; 16]));
        let avix = riff_chunk(b"RIFF", &avix_body);

        // Any sub-chunk leftover length inside the declared
        // RIFF end (alignment padding is a real writer
        // behaviour) must not shield the appended segment
        // past that end: edit and strip refuse untouched.
        for leftover in 1..=7usize {
            let bytes = avi_wrap(
                &[
                    hdrl.clone(),
                    info.clone(),
                    movi.clone(),
                    vec![0u8; leftover],
                ],
                &avix,
            );
            let file = dir.write(&format!("avix-leftover-{leftover}.avi"), &bytes);
            assert_eq!(
                read_tags(&file).unwrap().get(TagField::Title),
                Some("Old Title"),
                "leftover {leftover} reads"
            );
            let err = edit_tags(&file, &longer, TagEditOptions::default())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("OpenDML") && err.contains("AVIX"),
                "leftover {leftover}: {err}"
            );
            assert_eq!(fs::read(&file).unwrap(), bytes, "leftover {leftover}");
            let err = strip_metadata(
                &file,
                StripOptions {
                    all_tags: true,
                    ..Default::default()
                },
                TagEditOptions::default(),
            )
            .unwrap_err()
            .to_string();
            assert!(err.contains("OpenDML"), "leftover {leftover}: {err}");
            assert_eq!(fs::read(&file).unwrap(), bytes, "leftover {leftover}");
        }

        // No-leftover twin: AVIX at the exact declared end
        // still refuses, as before.
        let bytes = avi_wrap(&[hdrl.clone(), info.clone(), movi.clone()], &avix);
        let file = dir.write("avix-exact.avi", &bytes);
        let err = edit_tags(&file, &longer, TagEditOptions::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("AVIX"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), bytes);

        // The same trailing walk judges the other index
        // markers: a chunk-shaped `indx`/`ix##` past the
        // declared end, behind in-container leftover and
        // behind a whole JUNK chunk past the end, refuses
        // like the AVIX segment does.
        for (name, marker) in [
            ("indx", riff_chunk(b"indx", &[0u8; 24])),
            ("ix00", riff_chunk(b"ix00", &[0u8; 16])),
            ("ix99", riff_chunk(b"ix99", &[0u8; 16])),
        ] {
            let bytes = avi_wrap(
                &[hdrl.clone(), info.clone(), movi.clone(), vec![0u8; 4]],
                &marker,
            );
            let file = dir.write(&format!("trailing-{name}.avi"), &bytes);
            let err = edit_tags(&file, &longer, TagEditOptions::default())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("OpenDML") && err.contains(name),
                "{name}: {err}"
            );
            assert_eq!(fs::read(&file).unwrap(), bytes, "{name} untouched");

            let mut junk_then_marker = riff_chunk(b"JUNK", &[0u8; 4]);
            junk_then_marker.extend_from_slice(&marker);
            let bytes = avi_wrap(
                &[hdrl.clone(), info.clone(), movi.clone(), vec![0u8; 4]],
                &junk_then_marker,
            );
            let file = dir.write(&format!("trailing-junk-{name}.avi"), &bytes);
            let err = edit_tags(&file, &longer, TagEditOptions::default())
                .unwrap_err()
                .to_string();
            assert!(err.contains("OpenDML"), "{name} behind JUNK: {err}");
            assert_eq!(fs::read(&file).unwrap(), bytes, "{name} behind JUNK");
        }

        // An AVIX segment behind a whole JUNK chunk past
        // the declared end is on the same walk.
        let mut junk_then_avix = riff_chunk(b"JUNK", &[0u8; 4]);
        junk_then_avix.extend_from_slice(&avix);
        let bytes = avi_wrap(
            &[hdrl.clone(), info.clone(), movi.clone(), vec![0u8; 4]],
            &junk_then_avix,
        );
        let file = dir.write("avix-behind-junk.avi", &bytes);
        let err = edit_tags(&file, &longer, TagEditOptions::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("AVIX"), "{err}");
        assert_eq!(fs::read(&file).unwrap(), bytes);

        // Benign twin: the same leftover with no appended
        // segment edits, leftover carried verbatim.
        let bytes = avi_wrap(
            &[hdrl.clone(), info.clone(), movi.clone(), vec![0u8; 4]],
            &[],
        );
        let file = dir.write("leftover-only.avi", &bytes);
        edit_tags(&file, &longer, TagEditOptions::default()).unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("A Much Longer New Title")
        );
        assert!(fs::read(&file).unwrap().ends_with(&[0u8; 4]));

        // Benign twin: trailing text merely mentioning
        // AVIX (and `ix00`/`indx`) past the declared end,
        // behind the same leftover, is not a segment or an
        // index chunk and does not block the edit.
        let text_trailer = b"note: AVIX ix00 indx mentioned, not chunks".to_vec();
        let bytes = avi_wrap(
            &[hdrl.clone(), info.clone(), movi.clone(), vec![0u8; 4]],
            &text_trailer,
        );
        let file = dir.write("avix-text.avi", &bytes);
        edit_tags(&file, &longer, TagEditOptions::default()).unwrap();
        let data = fs::read(&file).unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("A Much Longer New Title")
        );
        assert!(data.ends_with(&text_trailer));
    }

    #[test]
    fn avi_duplicate_info_consolidation_and_mutations() {
        let dir = TempDir::new("props-avi-dup");
        let hdrl = avi_hdrl_chunk();
        let info_one = wav_info_chunk(&[(b"INAM", b"First Title\0"), (b"ISFT", b"soft-one\0")]);
        let frames: [(&[u8; 4], &[u8]); 1] = [(b"00dc", &[0xAA; 64])];
        let movi = avi_movi_chunk(&frames);
        let info_two =
            wav_info_chunk(&[(b"IART", b"Second Artist\0"), (b"INAM", b"Second Title\0")]);
        let idx = avi_idx1_chunk(&[(b"00dc", 4, 64)]);
        let bytes = avi_wrap(&[hdrl, info_one, movi, info_two, idx], &[]);
        let file = dir.write("dup.avi", &bytes);
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("First Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Second Artist"));

        edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "Consolidated Title")],
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&file).unwrap();
        let avi = parse_avi(&data, true).unwrap();
        assert_eq!(avi.chunks.iter().filter(|c| wav_is_info(c)).count(), 1);
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Consolidated Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Second Artist"));
        assert!(data.windows(8).any(|w| w == b"soft-one"));
        assert_eq!(avi_idx_offsets(&data), vec![4]);

        // Seeded truncations/mutations never panic.
        let (original, _) = avi_fixture(true);
        let mut state = 0x27D4_EB2Fu32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for _ in 0..300 {
            let mut mutated = original.clone();
            let cut = (next() as usize) % (mutated.len() + 1);
            mutated.truncate(cut);
            for _ in 0..4 {
                if !mutated.is_empty() {
                    let i = (next() as usize) % mutated.len();
                    mutated[i] ^= (next() & 0xFF) as u8;
                }
            }
            let _ = read_tags_from_bytes(&mutated);
            let _ = edit_avi(&mutated, &[TagEdit::set(TagField::Title, "X")]);
            let mut removed = Vec::new();
            let _ = strip_avi(
                &mutated,
                StripOptions {
                    all_tags: true,
                    ..Default::default()
                },
                &mut removed,
            );
            let _ = crate::preview::avi_metadata(&mutated);
        }
    }

    #[test]
    fn png_edit_strip_and_crc_refusal() {
        let dir = TempDir::new("props-png");
        let file = dir.write("pic.png", &png_fixture());
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("Old PNG")
        );
        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "New PNG"),
                TagEdit::set(TagField::Artist, "Painter"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New PNG"));
        assert_eq!(tags.get(TagField::Artist), Some("Painter"));
        // IDAT payload untouched.
        let chunks = parse_png_chunks(&fs::read(&file).unwrap()).unwrap();
        let idat = chunks.iter().find(|c| &c.chunk_type == b"IDAT").unwrap();
        assert_eq!(idat.body, vec![0x78, 0x9C, 1, 2, 3]);
        // Strip comments removes text chunks.
        let strip = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 2);
        assert!(read_tags(&file).unwrap().fields.is_empty());
        // Corrupt CRC: refuse rather than rewrite.
        let mut bad = png_fixture();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        let bad_file = dir.write("bad.png", &bad);
        assert!(edit_tags(
            &bad_file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default()
        )
        .is_err());
    }

    #[test]
    fn jpeg_comment_edit_and_exif_strip() {
        let dir = TempDir::new("props-jpeg");
        let file = dir.write("photo.jpg", &jpeg_fixture());
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Comment),
            Some("old comment")
        );
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Comment, "new comment")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Comment),
            Some("new comment")
        );
        // This fixture's EXIF payload is not a TIFF at all: a
        // Title edit refuses rather than discarding it, while the
        // Comment edit above still landed via COM. Fields with no
        // EXIF equivalent refuse as Unsupported.
        assert!(edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "X")],
            TagEditOptions::default()
        )
        .is_err());
        assert!(matches!(
            edit_tags(
                &file,
                &[TagEdit::set(TagField::Album, "X")],
                TagEditOptions::default()
            ),
            Err(PropertiesError::Unsupported(_))
        ));
        let strip = strip_metadata(
            &file,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.removed.len(), 1);
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(7).any(|w| w == b"GPSDATA"), "EXIF gone");
        assert!(data.windows(4).any(|w| w == b"JFIF"), "JFIF kept");
        assert!(data.ends_with(&[0xFF, 0xD9]), "scan tail + EOI kept");
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Comment),
            Some("new comment")
        );
    }

    fn jpeg_with_exif(doc: &TiffDoc) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
        out.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        let mut exif = b"Exif\0\0".to_vec();
        exif.extend_from_slice(&serialize_tiff(doc).unwrap());
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(&exif);
        // XMP APP1 must survive EXIF edits untouched.
        let xmp = b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>";
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&((xmp.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(xmp);
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0]);
        out.extend_from_slice(&[0x12, 0x34, 0xFF, 0x00, 0x56]);
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    fn rich_exif_doc(little: bool) -> TiffDoc {
        // IFD0 (make + unknown + Exif/GPS pointers) -> IFD1 with a
        // JPEG thumbnail blob; Exif IFD with capture stamp +
        // UserComment; GPS IFD with rationals.
        let rational = |num: u32, den: u32| -> Vec<u8> {
            let mut v = Vec::new();
            for n in [num, den] {
                v.extend_from_slice(&if little {
                    n.to_le_bytes()
                } else {
                    n.to_be_bytes()
                });
            }
            v
        };
        TiffDoc {
            little,
            ifds: vec![
                TiffIfd {
                    entries: vec![
                        tiff_ascii_entry(0x010F, "CrabbyCam"),
                        TiffEntry {
                            tag: 0xC001,
                            ty: 7,
                            count: 5,
                            data: TiffData::Value(vec![9, 8, 7, 6, 5]),
                        },
                        TiffEntry {
                            tag: EXIF_TAG_EXIF_IFD,
                            ty: 4,
                            count: 1,
                            data: TiffData::Pointers(vec![2]),
                        },
                        TiffEntry {
                            tag: 0x8825,
                            ty: 4,
                            count: 1,
                            data: TiffData::Pointers(vec![3]),
                        },
                    ],
                    next: Some(1),
                },
                TiffIfd {
                    entries: vec![
                        TiffEntry {
                            tag: 0x0201,
                            ty: 4,
                            count: 1,
                            data: TiffData::Blobs(vec![vec![0xFF, 0xD8, 1, 2, 3, 0xFF, 0xD9]]),
                        },
                        TiffEntry {
                            tag: 0x0202,
                            ty: 4,
                            count: 1,
                            data: TiffData::Value(if little {
                                7u32.to_le_bytes().to_vec()
                            } else {
                                7u32.to_be_bytes().to_vec()
                            }),
                        },
                    ],
                    next: None,
                },
                TiffIfd {
                    entries: vec![
                        tiff_ascii_entry(EXIF_TAG_DATE_TIME_ORIGINAL, "2019:06:15 10:30:00"),
                        TiffEntry {
                            tag: EXIF_TAG_USER_COMMENT,
                            ty: 7,
                            count: 16,
                            data: TiffData::Value(b"ASCII\0\0\0old note".to_vec()),
                        },
                    ],
                    next: None,
                },
                TiffIfd {
                    entries: vec![
                        TiffEntry {
                            tag: 0x0002,
                            ty: 5,
                            count: 3,
                            data: TiffData::Value(
                                [rational(37, 1), rational(46, 1), rational(3000, 100)].concat(),
                            ),
                        },
                        tiff_ascii_entry(0x0001, "N"),
                    ],
                    next: None,
                },
            ],
        }
    }

    fn parsed_exif_of(jpeg: &[u8]) -> TiffDoc {
        let segments = parse_jpeg_segments(jpeg).unwrap();
        let at = jpeg_exif_segment_indices(&segments);
        assert_eq!(at.len(), 1);
        parse_tiff(&segments[at[0]].body.as_ref().unwrap()[6..]).unwrap()
    }

    #[test]
    fn chief2311_jpeg_exif_edit_preserves_graph() {
        for little in [true, false] {
            let dir = TempDir::new(if little {
                "props-exif-le"
            } else {
                "props-exif-be"
            });
            let file = dir.write("photo.jpg", &jpeg_with_exif(&rich_exif_doc(little)));
            let before = read_tags(&file).unwrap();
            assert_eq!(before.get(TagField::Year), Some("2019-06-15"));
            assert_eq!(before.get(TagField::Comment), Some("old note"));
            assert_eq!(before.get(TagField::Title), None);

            edit_tags(
                &file,
                &[
                    TagEdit::set(TagField::Title, "Sunset — café"),
                    TagEdit::set(TagField::Artist, "Ada"),
                    TagEdit::set(TagField::Year, "2021"),
                    TagEdit::set(TagField::Comment, "new note"),
                ],
                TagEditOptions::default(),
            )
            .unwrap();
            let tags = read_tags(&file).unwrap();
            assert_eq!(tags.get(TagField::Title), Some("Sunset — café"));
            assert_eq!(tags.get(TagField::Artist), Some("Ada"));
            // Year-only edit preserves month/day and time of day.
            assert_eq!(tags.get(TagField::Year), Some("2021-06-15"));
            assert_eq!(tags.get(TagField::Comment), Some("new note"));

            let data = fs::read(&file).unwrap();
            assert!(data.windows(12).any(|w| w == b"<x:xmpmeta/>"), "XMP kept");
            assert!(data.ends_with(&[0xFF, 0xD9]), "scan tail kept");
            let doc = parsed_exif_of(&data);
            assert_eq!(doc.little, little);
            // Unmanaged entries byte-exact: make, unknown, GPS, thumbnail.
            assert_eq!(
                tiff_entry(&doc.ifds[0], 0x010F).and_then(tiff_ascii_value),
                Some("CrabbyCam".to_string())
            );
            assert_eq!(
                tiff_entry(&doc.ifds[0], 0xC001).map(|e| &e.data),
                Some(&TiffData::Value(vec![9, 8, 7, 6, 5]))
            );
            // Non-ASCII title: XP only, no stale legacy description.
            assert!(tiff_entry(&doc.ifds[0], EXIF_TAG_IMAGE_DESCRIPTION).is_none());
            assert_eq!(
                tiff_entry(&doc.ifds[0], EXIF_TAG_ARTIST).and_then(tiff_ascii_value),
                Some("Ada".to_string())
            );
            let gps = doc.ifds[0]
                .entries
                .iter()
                .find(|e| e.tag == 0x8825)
                .and_then(|e| match &e.data {
                    TiffData::Pointers(t) => t.first().copied(),
                    _ => None,
                })
                .unwrap();
            assert_eq!(
                tiff_entry(&doc.ifds[gps], 0x0001).and_then(tiff_ascii_value),
                Some("N".to_string())
            );
            assert!(matches!(
                tiff_entry(&doc.ifds[gps], 0x0002).map(|e| &e.data),
                Some(TiffData::Value(v)) if v.len() == 24
            ));
            let ifd1 = doc.ifds[0].next.unwrap();
            assert_eq!(
                tiff_entry(&doc.ifds[ifd1], 0x0201).map(|e| &e.data),
                Some(&TiffData::Blobs(vec![vec![
                    0xFF, 0xD8, 1, 2, 3, 0xFF, 0xD9
                ]]))
            );
            let exif = doc.exif_ifd_index().unwrap();
            assert_eq!(
                tiff_entry(&doc.ifds[exif], EXIF_TAG_DATE_TIME_ORIGINAL).and_then(tiff_ascii_value),
                Some("2021:06:15 10:30:00".to_string())
            );
            assert!(tiff_entry(&doc.ifds[exif], EXIF_TAG_USER_COMMENT).is_none());

            // Removal removes every managed spelling; nothing resurrects.
            edit_tags(
                &file,
                &[
                    TagEdit::remove(TagField::Title),
                    TagEdit::remove(TagField::Artist),
                    TagEdit::remove(TagField::Year),
                    TagEdit::remove(TagField::Comment),
                ],
                TagEditOptions::default(),
            )
            .unwrap();
            let tags = read_tags(&file).unwrap();
            for field in [
                TagField::Title,
                TagField::Artist,
                TagField::Year,
                TagField::Comment,
            ] {
                assert_eq!(tags.get(field), None, "{field:?} removed");
            }
            // GPS/thumbnail still there after removal rewrite.
            let doc = parsed_exif_of(&fs::read(&file).unwrap());
            assert!(doc.ifds.iter().any(|ifd| tiff_entry(ifd, 0x0201).is_some()));
        }
    }

    #[test]
    fn chief2311_jpeg_exif_created_and_refusals() {
        let dir = TempDir::new("props-exif-new");
        // No EXIF at all: Title/Year create the segment, COM syncs.
        let mut plain = vec![
            0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0x3F, 0, 0x42,
        ];
        plain.extend_from_slice(&[0xFF, 0xD9]);
        let file = dir.write("plain.jpg", &plain);
        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "Created"),
                TagEdit::set(TagField::Year, "2024-02-29"),
                TagEdit::set(TagField::Comment, "hello"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Created"));
        assert_eq!(tags.get(TagField::Year), Some("2024-02-29"));
        assert_eq!(tags.get(TagField::Comment), Some("hello"));
        // Feb 29 -> year-only edit clamps to Feb 28 in a non-leap year.
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Year, "2025")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Year),
            Some("2025-02-28")
        );
        // Invalid calendar dates refuse and write nothing.
        let snapshot = fs::read(&file).unwrap();
        for bad in [
            "2023-02-29",
            "2024-13-01",
            "2024-00-10",
            "0000",
            "2024-1-01",
        ] {
            assert!(
                edit_tags(
                    &file,
                    &[TagEdit::set(TagField::Year, bad)],
                    TagEditOptions::default()
                )
                .is_err(),
                "{bad} refused"
            );
            assert_eq!(fs::read(&file).unwrap(), snapshot, "{bad} wrote nothing");
        }
        // Fields with no EXIF equivalent refuse by name, no write.
        for (field, value) in [
            (TagField::Album, "X"),
            (TagField::Track, "1"),
            (TagField::Genre, "X"),
            (TagField::Composer, "X"),
        ] {
            assert!(matches!(
                edit_tags(
                    &file,
                    &[TagEdit::set(field, value)],
                    TagEditOptions::default()
                ),
                Err(PropertiesError::Unsupported(_))
            ));
            assert_eq!(fs::read(&file).unwrap(), snapshot);
        }
        // Comments-only strip removes XPComment/UserComment/COM,
        // keeps the rest of EXIF.
        let strip = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(!strip.removed.is_empty());
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("Created"));
    }

    #[test]
    fn chief2311_jpeg_exif_hostile_refused() {
        let dir = TempDir::new("props-exif-hostile");
        let wrap = |tiff: &[u8]| -> Vec<u8> {
            let mut out = vec![0xFF, 0xD8];
            let mut exif = b"Exif\0\0".to_vec();
            exif.extend_from_slice(tiff);
            out.extend_from_slice(&[0xFF, 0xE1]);
            out.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
            out.extend_from_slice(&exif);
            out.extend_from_slice(&[0xFF, 0xD9]);
            out
        };
        // (name, tiff bytes) — every one must refuse a Title edit
        // and leave the file byte-identical.
        let mut cycle = b"II*\0\x08\0\0\0".to_vec();
        cycle.extend_from_slice(&[0, 0]); // 0 entries
        cycle.extend_from_slice(&8u32.to_le_bytes()); // next -> itself
        let mut unknown_type = b"II*\0\x08\0\0\0".to_vec();
        unknown_type.extend_from_slice(&1u16.to_le_bytes());
        unknown_type.extend_from_slice(&0x010Fu16.to_le_bytes());
        unknown_type.extend_from_slice(&99u16.to_le_bytes()); // bogus type
        unknown_type.extend_from_slice(&1u32.to_le_bytes());
        unknown_type.extend_from_slice(&[0, 0, 0, 0]);
        unknown_type.extend_from_slice(&0u32.to_le_bytes());
        let mut overflow_count = b"II*\0\x08\0\0\0".to_vec();
        overflow_count.extend_from_slice(&1u16.to_le_bytes());
        overflow_count.extend_from_slice(&0x010Fu16.to_le_bytes());
        overflow_count.extend_from_slice(&5u16.to_le_bytes()); // RATIONAL
        overflow_count.extend_from_slice(&u32::MAX.to_le_bytes());
        overflow_count.extend_from_slice(&100u32.to_le_bytes());
        overflow_count.extend_from_slice(&0u32.to_le_bytes());
        let mut blob_no_counts = b"II*\0\x08\0\0\0".to_vec();
        blob_no_counts.extend_from_slice(&1u16.to_le_bytes());
        blob_no_counts.extend_from_slice(&0x0201u16.to_le_bytes());
        blob_no_counts.extend_from_slice(&4u16.to_le_bytes());
        blob_no_counts.extend_from_slice(&1u32.to_le_bytes());
        blob_no_counts.extend_from_slice(&30u32.to_le_bytes());
        blob_no_counts.extend_from_slice(&0u32.to_le_bytes());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("cycle", cycle),
            ("unknown-type", unknown_type),
            ("overflow-count", overflow_count),
            ("blob-no-counts", blob_no_counts),
            ("bigtiff", b"II+\0\x08\0\0\0\0\0\0\0".to_vec()),
            ("truncated", b"II*\0\x08\0".to_vec()),
            ("bad-order", b"ZZ*\0\x08\0\0\0".to_vec()),
            ("ifd-oob", b"II*\0\xFF\xFF\0\0".to_vec()),
        ];
        for (name, tiff) in &cases {
            let file = dir.write(&format!("{name}.jpg"), &wrap(tiff));
            let snapshot = fs::read(&file).unwrap();
            assert!(
                edit_tags(
                    &file,
                    &[TagEdit::set(TagField::Title, "X")],
                    TagEditOptions::default()
                )
                .is_err(),
                "{name} refused"
            );
            assert_eq!(fs::read(&file).unwrap(), snapshot, "{name} untouched");
            // Reads stay tolerant (COM fallback), never panic.
            let _ = read_tags(&file).unwrap();
        }
        // MakerNote refuses (internal offsets), by name.
        let mut doc = rich_exif_doc(true);
        let exif = doc.exif_ifd_index().unwrap();
        doc.ifds[exif].entries.push(TiffEntry {
            tag: 0x927C,
            ty: 7,
            count: 4,
            data: TiffData::Value(vec![1, 2, 3, 4]),
        });
        let file = dir.write("makernote.jpg", &jpeg_with_exif(&doc));
        let snapshot = fs::read(&file).unwrap();
        assert!(matches!(
            edit_tags(
                &file,
                &[TagEdit::set(TagField::Title, "X")],
                TagEditOptions::default()
            ),
            Err(PropertiesError::Unsupported(_))
        ));
        assert_eq!(fs::read(&file).unwrap(), snapshot);
        // Duplicate EXIF segments refuse any edit.
        let mut dup = jpeg_with_exif(&rich_exif_doc(true));
        let second = {
            let segments = parse_jpeg_segments(&dup).unwrap();
            let at = jpeg_exif_segment_indices(&segments)[0];
            segments[at].body.clone().unwrap()
        };
        let mut with_dup = vec![0xFF, 0xD8, 0xFF, 0xE1];
        with_dup.extend_from_slice(&((second.len() + 2) as u16).to_be_bytes());
        with_dup.extend_from_slice(&second);
        with_dup.extend_from_slice(&dup[2..]);
        dup = with_dup;
        let file = dir.write("dup.jpg", &dup);
        assert!(edit_tags(
            &file,
            &[TagEdit::set(TagField::Comment, "X")],
            TagEditOptions::default()
        )
        .is_err());
        // Oversize rebuilt EXIF refuses instead of truncating.
        let mut doc = rich_exif_doc(true);
        doc.ifds[0].entries.push(TiffEntry {
            tag: 0xC002,
            ty: 7,
            count: 65_000,
            data: TiffData::Value(vec![7u8; 65_000]),
        });
        // Fixture itself fits APP1; adding a long title pushes past.
        let file = dir.write("huge.jpg", &jpeg_with_exif(&doc));
        let snapshot = fs::read(&file).unwrap();
        assert!(edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "x".repeat(500))],
            TagEditOptions::default()
        )
        .is_err());
        assert_eq!(fs::read(&file).unwrap(), snapshot);
    }

    #[test]
    fn chief2311_jpeg_exif_seeded_preservation_model() {
        // Seeded random unmanaged entries across IFD0/Exif/GPS
        // must survive a Title edit byte-exact (multiset compare).
        let dir = TempDir::new("props-exif-model");
        let mut state: u64 = 0x2311_1222;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..12 {
            let little = round % 2 == 0;
            let mut doc = rich_exif_doc(little);
            let mut expected: Vec<(u16, u16, Vec<u8>)> = Vec::new();
            for ifd_idx in [0usize, 2, 3] {
                for _ in 0..(next() % 6) {
                    let tag = 0xC100 + (next() % 0x100) as u16;
                    if doc.ifds[ifd_idx].entries.iter().any(|e| e.tag == tag) {
                        continue;
                    }
                    let len = (next() % 40) as usize;
                    let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                    expected.push((tag, 7, bytes.clone()));
                    doc.ifds[ifd_idx].entries.push(TiffEntry {
                        tag,
                        ty: 7,
                        count: len as u32,
                        data: TiffData::Value(bytes),
                    });
                }
            }
            let file = dir.write(&format!("m{round}.jpg"), &jpeg_with_exif(&doc));
            edit_tags(
                &file,
                &[TagEdit::set(TagField::Title, format!("Round {round}"))],
                TagEditOptions::default(),
            )
            .unwrap();
            assert_eq!(
                read_tags(&file).unwrap().get(TagField::Title),
                Some(format!("Round {round}").as_str())
            );
            let parsed = parsed_exif_of(&fs::read(&file).unwrap());
            let mut found: Vec<(u16, u16, Vec<u8>)> = Vec::new();
            for ifd in &parsed.ifds {
                for entry in &ifd.entries {
                    if (0xC100..0xC200).contains(&entry.tag) {
                        if let TiffData::Value(bytes) = &entry.data {
                            found.push((entry.tag, entry.ty, bytes.clone()));
                        }
                    }
                }
            }
            expected.sort();
            found.sort();
            assert_eq!(found, expected, "round {round} unmanaged entries preserved");
        }
    }

    #[test]
    fn batch_edit_preserve_mtime_and_readonly_refusal() {
        let dir = TempDir::new("props-batch");
        let a = dir.write("a.mp3", &bare_mp3());
        let b = dir.write("b.flac", &flac_fixture(true));
        let c = dir.write("c.bin", b"not media at all");
        // Pin a's mtime, then preserve it through the tag rewrite.
        apply_attribute_edits(
            std::slice::from_ref(&a),
            &AttributeEdit {
                modified_unix: Some(1_234_567),
                ..Default::default()
            },
        );
        let report = batch_edit_tags(
            &[a.clone(), b.clone(), c],
            &[TagEdit::set(TagField::Album, "Batch Album")],
            TagEditOptions {
                preserve_modified: true,
            },
        );
        assert_eq!(report.succeeded(), 2);
        assert_eq!(report.failed(), 1);
        assert_eq!(
            read_tags(&a).unwrap().get(TagField::Album),
            Some("Batch Album")
        );
        assert_eq!(
            read_tags(&b).unwrap().get(TagField::Album),
            Some("Batch Album")
        );
        assert_eq!(properties_for(&a).unwrap().modified_unix, Some(1_234_567));
        // Read-only file: refused, not silently chmodded.
        apply_attribute_edits(
            std::slice::from_ref(&b),
            &AttributeEdit {
                readonly: Some(true),
                ..Default::default()
            },
        );
        assert!(matches!(
            edit_tags(
                &b,
                &[TagEdit::set(TagField::Title, "X")],
                TagEditOptions::default()
            ),
            Err(PropertiesError::ReadOnly(_))
        ));
        // Unsupported content and empty strip are typed errors.
        let d = dir.write("d.txt", b"plain text");
        assert!(matches!(
            read_tags(&d),
            Err(PropertiesError::Unsupported(_))
        ));
        assert!(strip_metadata(&a, StripOptions::default(), TagEditOptions::default()).is_err());
    }

    /// Minimal classic-xref PDF: catalog 1, pages 2, info 3
    /// (when `info` is Some), optional XMP metadata object 4.
    fn pdf_fixture(info: Option<&str>, with_xmp: bool) -> Vec<u8> {
        pdf_fixture_trailer(info, with_xmp, None)
    }

    fn pdf_fixture_trailer(
        info: Option<&str>,
        with_xmp: bool,
        trailer_info: Option<&str>,
    ) -> Vec<u8> {
        let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets: Vec<(u32, usize)> = Vec::new();
        let mut push_obj = |out: &mut Vec<u8>, num: u32, body: &str| {
            offsets.push((num, out.len()));
            out.extend_from_slice(format!("{num} 0 obj\n{body}\nendobj\n").as_bytes());
        };
        let metadata = if with_xmp { " /Metadata 4 0 R" } else { "" };
        push_obj(
            &mut out,
            1,
            &format!("<< /Type /Catalog /Pages 2 0 R{metadata} >>"),
        );
        push_obj(&mut out, 2, "<< /Type /Pages /Kids [] /Count 0 >>");
        if let Some(info) = info {
            push_obj(&mut out, 3, info);
        }
        if with_xmp {
            push_obj(
                &mut out,
                4,
                "<< /Type /Metadata /Subtype /XML /Length 5 >>\nstream\n<x/>\nendstream",
            );
        }
        let size = offsets.iter().map(|(n, _)| n + 1).max().unwrap_or(1);
        let xref = out.len();
        out.extend_from_slice(format!("xref\n0 {size}\n").as_bytes());
        out.extend_from_slice(b"0000000000 65535 f\r\n");
        for num in 1..size {
            let offset = offsets
                .iter()
                .find(|(n, _)| *n == num)
                .map(|(_, o)| *o)
                .unwrap_or(0);
            out.extend_from_slice(format!("{offset:010} 00000 n\r\n").as_bytes());
        }
        let info_ref = match trailer_info {
            Some(text) => text.to_string(),
            None if info.is_some() => " /Info 3 0 R".to_string(),
            None => String::new(),
        };
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {size} /Root 1 0 R{info_ref} /ID [<0123456789ABCDEF0123456789ABCDEF> <0123456789ABCDEF0123456789ABCDEF>] >>\nstartxref\n{xref}\n%%EOF\n"
            )
            .as_bytes(),
        );
        out
    }

    const PDF_INFO: &str = "<< /Title (Old \\(Title\\)) /Author <FEFF0041007500740068006F0072> \
        /Subject (A subject) /Keywords (alpha, beta) /Creator (Crabby Test) \
        /Producer (Keep Me) /CreationDate (D:20240305112233Z) /Trapped /False \
        /CustomKey (keep (me)) /Nested << /Inner [1 2.5 /Name#20X] >> >>";

    #[test]
    fn pdf_read_info_fields() {
        let data = pdf_fixture(Some(PDF_INFO), false);
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.format, TagFormat::Pdf);
        assert_eq!(tags.format.label(), "PDF info dictionary");
        assert_eq!(tags.get(TagField::Title), Some("Old (Title)"));
        assert_eq!(tags.get(TagField::Artist), Some("Author"));
        assert_eq!(tags.get(TagField::Comment), Some("A subject"));
        assert_eq!(tags.get(TagField::Genre), Some("alpha, beta"));
        assert_eq!(tags.get(TagField::Year), Some("2024"));
        // No info dictionary at all: empty set, not an error.
        let bare = pdf_fixture(None, false);
        assert!(read_tags_from_bytes(&bare).unwrap().fields.is_empty());
    }

    #[test]
    fn pdf_edit_appends_incremental_update() {
        let data = pdf_fixture(Some(PDF_INFO), false);
        let edited = edit_pdf(
            &data,
            &[
                TagEdit::set(TagField::Title, "New Title"),
                TagEdit::set(TagField::Artist, "作者"),
                TagEdit::remove(TagField::Comment),
            ],
        )
        .unwrap();
        // Original revision byte-exact prefix; update appended.
        assert!(edited.starts_with(&data));
        assert!(edited.len() > data.len());
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New Title"));
        assert_eq!(tags.get(TagField::Artist), Some("作者"));
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Genre), Some("alpha, beta"));
        // Unknown keys survive; ModDate stamped; /ID carried over.
        let trailer = pdf_parse_trailer(&edited).unwrap();
        let (info, reference) = pdf_info_dict(&edited, &trailer).unwrap();
        assert_eq!(reference, Some((3, 1)));
        assert_eq!(
            pdf_info_string(&info, "Producer").as_deref(),
            Some("Keep Me")
        );
        assert_eq!(
            pdf_info_string(&info, "CustomKey").as_deref(),
            Some("keep (me)")
        );
        assert!(pdf_info_string(&info, "ModDate").is_some());
        assert!(pdf_dict_get(&info, "Nested").is_some());
        assert!(pdf_dict_get(&trailer.dict, "ID").is_some());
        assert!(pdf_dict_get(&trailer.dict, "Prev").is_some());
        // A second edit chains on the first revision.
        let again = edit_pdf(&edited, &[TagEdit::set(TagField::Title, "Third")]).unwrap();
        assert!(again.starts_with(&edited));
        assert_eq!(
            read_tags_from_bytes(&again).unwrap().get(TagField::Title),
            Some("Third")
        );
        let trailer = pdf_parse_trailer(&again).unwrap();
        assert_eq!(pdf_info_dict(&again, &trailer).unwrap().1, Some((3, 2)));
    }

    #[test]
    fn pdf_edit_creates_missing_info_and_noop_appends_nothing() {
        let data = pdf_fixture(None, false);
        // Removing an absent field is a no-op: identical bytes.
        let noop = edit_pdf(&data, &[TagEdit::remove(TagField::Title)]).unwrap();
        assert_eq!(noop, data);
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Title, "Created")]).unwrap();
        assert!(edited.starts_with(&data));
        assert_eq!(
            read_tags_from_bytes(&edited).unwrap().get(TagField::Title),
            Some("Created")
        );
        // Setting the same value again appends nothing.
        let same = edit_pdf(&edited, &[TagEdit::set(TagField::Title, "Created")]).unwrap();
        assert_eq!(same, edited);
    }

    #[test]
    fn pdf_year_edit_preserves_date_tail() {
        let data = pdf_fixture(Some(PDF_INFO), false);
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Year, "1999")]).unwrap();
        let trailer = pdf_parse_trailer(&edited).unwrap();
        let (info, _) = pdf_info_dict(&edited, &trailer).unwrap();
        assert_eq!(
            pdf_info_string(&info, "CreationDate").as_deref(),
            Some("D:19990305112233Z")
        );
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Year, "2001-02-03")]).unwrap();
        let trailer = pdf_parse_trailer(&edited).unwrap();
        let (info, _) = pdf_info_dict(&edited, &trailer).unwrap();
        assert_eq!(
            pdf_info_string(&info, "CreationDate").as_deref(),
            Some("D:20010203000000Z")
        );
        assert!(edit_pdf(&data, &[TagEdit::set(TagField::Year, "2001-13-40")]).is_err());
    }

    #[test]
    fn pdf_xref_stream_trailer() {
        // Catalog/info objects, then an xref-stream object as trailer.
        let mut out = b"%PDF-1.5\n".to_vec();
        let mut offsets = Vec::new();
        for (num, body) in [
            (1, "<< /Type /Catalog /Pages 2 0 R >>"),
            (2, "<< /Type /Pages /Kids [] /Count 0 >>"),
            (3, "<< /Title (Streamed) >>"),
        ] {
            offsets.push(out.len());
            out.extend_from_slice(format!("{num} 0 obj\n{body}\nendobj\n").as_bytes());
        }
        let xref_at = out.len();
        let mut stream = vec![0u8; 5 * 7];
        for (i, offset) in offsets.iter().enumerate() {
            let row = (i + 1) * 7;
            stream[row] = 1;
            stream[row + 1..row + 5].copy_from_slice(&(*offset as u32).to_be_bytes());
        }
        out.extend_from_slice(
            format!(
                "4 0 obj\n<< /Type /XRef /Size 5 /Root 1 0 R /Info 3 0 R /W [1 4 2] /Length {} >>\nstream\n",
                stream.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&stream);
        out.extend_from_slice(
            format!("\nendstream\nendobj\nstartxref\n{xref_at}\n%%EOF\n").as_bytes(),
        );
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Title),
            Some("Streamed")
        );
        let edited = edit_pdf(&out, &[TagEdit::set(TagField::Artist, "Ada")]).unwrap();
        assert!(edited.starts_with(&out));
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Streamed"));
        assert_eq!(tags.get(TagField::Artist), Some("Ada"));
    }

    #[test]
    fn pdf_refusals_are_typed_and_leave_bytes_alone() {
        let data = pdf_fixture(Some(PDF_INFO), false);
        // Track with a total: xmpDM:trackNumber has no total slot.
        assert!(matches!(
            edit_pdf(&data, &[TagEdit::set(TagField::Track, "3/12")]),
            Err(PropertiesError::Unsupported(_))
        ));
        assert!(matches!(
            edit_pdf(&data, &[TagEdit::set(TagField::Track, "three")]),
            Err(PropertiesError::Invalid(_))
        ));
        // Encrypted: trailer /Encrypt refuses read and edit.
        let mut encrypted = data.clone();
        let at = pdf_find_last(&encrypted, b" /Info 3 0 R").unwrap();
        encrypted[at..at + 12].copy_from_slice(b" /Encrypt 9 ");
        assert!(matches!(
            read_tags_from_bytes(&encrypted),
            Err(PropertiesError::Unsupported(_))
        ));
        // Signed: /ByteRange refuses edit/strip, read still works.
        let signed = pdf_fixture(
            Some("<< /Title (Signed) /ByteRange [0 100 200 100] >>"),
            false,
        );
        assert_eq!(
            read_tags_from_bytes(&signed).unwrap().get(TagField::Title),
            Some("Signed")
        );
        assert!(matches!(
            edit_pdf(&signed, &[TagEdit::set(TagField::Title, "x")]),
            Err(PropertiesError::Unsupported(_))
        ));
        let mut removed = Vec::new();
        assert!(strip_pdf(
            &signed,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed
        )
        .is_err());
        // Malformed tails are Invalid, never guessed.
        assert!(matches!(
            read_tags_from_bytes(b"%PDF-1.7\nno xref here"),
            Err(PropertiesError::Invalid(_))
        ));
        let mut trailing = data.clone();
        trailing.extend_from_slice(b"garbage");
        assert!(read_tags_from_bytes(&trailing).is_err());
        let mut bad_startxref = data.clone();
        let at = pdf_find_last(&bad_startxref, b"startxref\n").unwrap() + b"startxref\n".len();
        let mut i = at;
        while bad_startxref[i].is_ascii_digit() {
            bad_startxref[i] = b'9';
            i += 1;
        }
        assert!(read_tags_from_bytes(&bad_startxref).is_err());
    }

    #[test]
    fn pdf_strip_scopes() {
        let data = pdf_fixture(Some(PDF_INFO), true);
        // Comments: only /Subject goes, XMP stays.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(removed, vec!["PDF info /Subject".to_string()]);
        assert!(out.starts_with(&data));
        let tags = read_tags_from_bytes(&out).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("Old (Title)"));
        // EXIF scope: XMP reference goes, info stays.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(removed.len(), 1);
        let trailer = pdf_parse_trailer(&out).unwrap();
        let (root_num, root_gen) = pdf_dict_get(&trailer.dict, "Root")
            .and_then(PdfValue::as_ref)
            .unwrap();
        let catalog = pdf_find_object_dict(&out, &trailer, root_num, root_gen)
            .unwrap()
            .unwrap();
        assert!(pdf_dict_get(&catalog, "Metadata").is_none());
        assert!(pdf_dict_get(&catalog, "Pages").is_some());
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Title),
            Some("Old (Title)")
        );
        // All tags: info emptied and XMP reference removed.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert!(removed.iter().any(|r| r == "PDF info /Title"));
        assert!(removed.iter().any(|r| r.contains("XMP")));
        assert!(read_tags_from_bytes(&out).unwrap().fields.is_empty());
        // Stripping again appends nothing.
        let mut removed = Vec::new();
        let again = strip_pdf(
            &out,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(again, out);
        assert!(removed.is_empty());
    }

    #[test]
    fn pdf_hostile_info_shapes() {
        // Duplicate keys: last wins on read, edit removes both.
        let data = pdf_fixture(
            Some("<< /Title (First) /Title (Second) /Author (A\\050B\\051) >>"),
            false,
        );
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Second"));
        assert_eq!(tags.get(TagField::Artist), Some("A(B)"));
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Title, "Only")]).unwrap();
        let trailer = pdf_parse_trailer(&edited).unwrap();
        let (info, _) = pdf_info_dict(&edited, &trailer).unwrap();
        assert_eq!(info.iter().filter(|(k, _)| k == "Title").count(), 1);
        // Direct info dictionary in the trailer (nonstandard but seen).
        let direct = pdf_fixture_trailer(None, false, Some(" /Info << /Title (Direct) >>"));
        assert_eq!(
            read_tags_from_bytes(&direct).unwrap().get(TagField::Title),
            Some("Direct")
        );
        let edited = edit_pdf(&direct, &[TagEdit::set(TagField::Artist, "Ada")]).unwrap();
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Direct"));
        assert_eq!(tags.get(TagField::Artist), Some("Ada"));
        // PDFDocEncoding specials round-trip through read.
        let doc_enc = pdf_fixture(Some("<< /Title <93> >>"), false);
        assert_eq!(
            read_tags_from_bytes(&doc_enc).unwrap().get(TagField::Title),
            Some("\u{FB01}")
        );
    }

    #[test]
    fn pdf_tags_via_file_and_batch() {
        let dir = TempDir::new("props-pdf");
        let pdf = dir.write("doc.pdf", &pdf_fixture(Some(PDF_INFO), true));
        let report = edit_tags(
            &pdf,
            &[TagEdit::set(TagField::Title, "File Title")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, TagFormat::Pdf);
        assert!(report.bytes_after > report.bytes_before);
        assert_eq!(
            read_tags(&pdf).unwrap().get(TagField::Title),
            Some("File Title")
        );
        let strip = strip_metadata(
            &pdf,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.format, TagFormat::Pdf);
        assert!(!strip.removed.is_empty());
        assert!(read_tags(&pdf).unwrap().fields.is_empty());
        // Batch across formats: PDF + PNG in one call.
        let png = dir.write("img.png", &png_fixture());
        let batch = batch_edit_tags(
            &[pdf.clone(), png],
            &[TagEdit::set(TagField::Title, "Batch")],
            TagEditOptions::default(),
        );
        assert_eq!(batch.succeeded(), 2);
        assert_eq!(batch.failed(), 0);
        assert_eq!(read_tags(&pdf).unwrap().get(TagField::Title), Some("Batch"));
    }

    #[test]
    fn zip_doc_tags_via_file_and_batch() {
        // OOXML through the file dispatch: read, edit, batch
        // with a PNG, strip. Plain ZIP stays unsupported.
        let dir = TempDir::new("props-zip-doc");
        let mut writer = crate::archive::ZipWriter::new();
        writer.add_file(
            "docProps/core.xml",
            br#"<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:title>Doc Title</dc:title><dc:creator>Doc Author</dc:creator></cp:coreProperties>"#,
            true,
        );
        writer.add_file("word/document.xml", b"<w:document/>", true);
        let docx = dir.write("report.docx", &writer.finish());
        let tags = read_tags(&docx).unwrap();
        assert_eq!(tags.format, TagFormat::Ooxml);
        assert_eq!(tags.get(TagField::Title), Some("Doc Title"));
        let report = edit_tags(
            &docx,
            &[TagEdit::set(TagField::Title, "Retitled")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, TagFormat::Ooxml);
        assert_eq!(
            read_tags(&docx).unwrap().get(TagField::Title),
            Some("Retitled")
        );
        let png = dir.write("img.png", &png_fixture());
        let batch = batch_edit_tags(
            &[docx.clone(), png],
            &[TagEdit::set(TagField::Artist, "Batch Author")],
            TagEditOptions::default(),
        );
        assert_eq!(batch.succeeded(), 2);
        assert_eq!(batch.failed(), 0);
        let strip = strip_metadata(
            &docx,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(strip.format, TagFormat::Ooxml);
        assert!(!strip.removed.is_empty());
        assert!(read_tags(&docx).unwrap().fields.is_empty());
        // A plain ZIP is not claimed as a document package.
        let mut writer = crate::archive::ZipWriter::new();
        writer.add_file("hello.txt", b"hi", true);
        let plain = dir.write("plain.zip", &writer.finish());
        assert!(matches!(
            read_tags(&plain),
            Err(PropertiesError::Unsupported(_))
        ));
    }
    /// PDF with a real XMP packet in object 4 (plain or FlateDecode).
    fn pdf_fixture_xmp(info: Option<&str>, packet: &str, flate: bool) -> Vec<u8> {
        let mut out = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
        let mut offsets: Vec<(u32, usize)> = Vec::new();
        let mut push = |out: &mut Vec<u8>, num: u32, body: &[u8]| {
            offsets.push((num, out.len()));
            out.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        };
        push(
            &mut out,
            1,
            b"<< /Type /Catalog /Pages 2 0 R /Metadata 4 0 R /Lang (en) >>",
        );
        push(&mut out, 2, b"<< /Type /Pages /Kids [] /Count 0 >>");
        if let Some(info) = info {
            push(&mut out, 3, info.as_bytes());
        }
        let stream: Vec<u8> = if flate {
            let mut zlib = vec![0x78, 0x9C];
            zlib.extend_from_slice(&crate::archive::deflate(packet.as_bytes()));
            let mut adler: u32 = 1;
            for &b in packet.as_bytes() {
                let a = (adler & 0xFFFF) + b as u32;
                let bb = (adler >> 16) + a;
                adler = ((bb % 65_521) << 16) | (a % 65_521);
            }
            zlib.extend_from_slice(&adler.to_be_bytes());
            zlib
        } else {
            packet.as_bytes().to_vec()
        };
        let filter = if flate { " /Filter /FlateDecode" } else { "" };
        let mut body = format!(
            "<< /Type /Metadata /Subtype /XML /Length {}{filter} >>\nstream\n",
            stream.len()
        )
        .into_bytes();
        body.extend_from_slice(&stream);
        body.extend_from_slice(b"\nendstream");
        push(&mut out, 4, &body);
        let size = 5;
        let xref = out.len();
        out.extend_from_slice(format!("xref\n0 {size}\n0000000000 65535 f\r\n").as_bytes());
        for num in 1..size {
            let offset = offsets
                .iter()
                .find(|(n, _)| *n == num)
                .map(|(_, o)| *o)
                .unwrap_or(0);
            out.extend_from_slice(format!("{offset:010} 00000 n\r\n").as_bytes());
        }
        let info_ref = if info.is_some() { " /Info 3 0 R" } else { "" };
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {size} /Root 1 0 R{info_ref} >>\nstartxref\n{xref}\n%%EOF\n"
            )
            .as_bytes(),
        );
        out
    }

    const XMP_PACKET: &str = "<?xpacket begin=\"\u{FEFF}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
        <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\
        <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
        <rdf:Description rdf:about=\"\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
        xmlns:pdf=\"http://ns.adobe.com/pdf/1.3/\" xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\" \
        xmlns:photoshop=\"http://ns.adobe.com/photoshop/1.0/\" \
        photoshop:Credit=\"Keep &amp; Credit\">\
        <dc:title><rdf:Alt><rdf:li xml:lang=\"fr\">Titre</rdf:li>\
        <rdf:li xml:lang=\"x-default\">XMP &lt;Title&gt;</rdf:li></rdf:Alt></dc:title>\
        <dc:creator><rdf:Seq><rdf:li>Ada</rdf:li><rdf:li>Bo</rdf:li></rdf:Seq></dc:creator>\
        <dc:description><rdf:Alt><rdf:li xml:lang=\"x-default\">XMP subject</rdf:li></rdf:Alt></dc:description>\
        <pdf:Keywords>xmp, keys</pdf:Keywords>\
        <xmp:CreateDate>2019-05-06T07:08:09Z</xmp:CreateDate>\
        <xmp:CreatorTool>KeepTool 1.0</xmp:CreatorTool>\
        </rdf:Description></rdf:RDF></x:xmpmeta>\n<?xpacket end=\"w\"?>";

    fn xmp_fields_of(data: &[u8]) -> PdfXmpFields {
        let trailer = pdf_parse_trailer(data).unwrap();
        match pdf_xmp_state(data, &trailer) {
            PdfXmpState::Packet(packet) => packet.fields,
            _ => panic!("expected an XMP packet"),
        }
    }

    fn xmp_text_of(data: &[u8]) -> String {
        let trailer = pdf_parse_trailer(data).unwrap();
        match pdf_xmp_state(data, &trailer) {
            PdfXmpState::Packet(packet) => packet.text,
            _ => panic!("expected an XMP packet"),
        }
    }

    #[test]
    fn chief1511_pdf_xmp_read_fills_info_gaps() {
        // No info dictionary: every field comes from XMP.
        let data = pdf_fixture_xmp(None, XMP_PACKET, false);
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("XMP <Title>"));
        assert_eq!(tags.get(TagField::Artist), Some("Ada, Bo"));
        assert_eq!(tags.get(TagField::Comment), Some("XMP subject"));
        assert_eq!(tags.get(TagField::Genre), Some("xmp, keys"));
        assert_eq!(tags.get(TagField::Year), Some("2019"));
        // Info wins where both exist; XMP fills the rest.
        let data = pdf_fixture_xmp(Some("<< /Title (Info Title) >>"), XMP_PACKET, false);
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Info Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Ada, Bo"));
        // FlateDecode packet reads the same.
        let data = pdf_fixture_xmp(None, XMP_PACKET, true);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Title),
            Some("XMP <Title>")
        );
        // Attribute forms and renamed prefixes bound to the real URIs.
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" xmlns:d=\"http://purl.org/dc/elements/1.1/\" \
            xmlns:p=\"http://ns.adobe.com/pdf/1.3/\" p:Keywords=\"attr keys\">\
            <d:title>Renamed</d:title></rdf:Description></rdf:RDF>";
        let data = pdf_fixture_xmp(None, packet, false);
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Renamed"));
        assert_eq!(tags.get(TagField::Genre), Some("attr keys"));
        // A dc prefix bound to a different URI is not Dublin Core.
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" xmlns:dc=\"http://example.invalid/not-dc/\">\
            <dc:title>Impostor</dc:title></rdf:Description></rdf:RDF>";
        let data = pdf_fixture_xmp(None, packet, false);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Title),
            None
        );
        // Hostile packet never blocks info reading.
        let data = pdf_fixture_xmp(Some(PDF_INFO), "<dc:title>unclosed", false);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Title),
            Some("Old (Title)")
        );
    }

    #[test]
    fn chief1511_pdf_xmp_edit_syncs_and_preserves_unknown() {
        let data = pdf_fixture_xmp(Some(PDF_INFO), XMP_PACKET, false);
        let edited = edit_pdf(
            &data,
            &[
                TagEdit::set(TagField::Title, "New & <Title>"),
                TagEdit::remove(TagField::Comment),
            ],
        )
        .unwrap();
        assert!(edited.starts_with(&data));
        let fields = xmp_fields_of(&edited);
        assert_eq!(fields.title.as_deref(), Some("New & <Title>"));
        // Author was unedited: info value wins over the XMP pair.
        assert_eq!(fields.creator.as_deref(), Some("Author"));
        // Removed subject is gone from XMP too, not just info.
        assert_eq!(fields.description, None);
        assert_eq!(fields.keywords.as_deref(), Some("alpha, beta"));
        assert_eq!(fields.create_date.as_deref(), Some("2024-03-05T11:22:33Z"));
        // Unknown properties and catalog keys survive verbatim.
        let text = xmp_text_of(&edited);
        assert!(
            text.contains("photoshop:Credit=\"Keep &amp; Credit\""),
            "{text}"
        );
        assert!(text.contains("<xmp:CreatorTool>KeepTool 1.0</xmp:CreatorTool>"));
        assert!(text.contains("<xmp:ModifyDate>"));
        let trailer = pdf_parse_trailer(&edited).unwrap();
        let (_, catalog) = pdf_catalog(&edited, &trailer).unwrap().unwrap();
        assert!(pdf_dict_get(&catalog, "Lang").is_some());
        assert!(pdf_dict_get(&catalog, "Metadata").is_some());
        // Read-back agrees, and re-applying the same edit is a no-op.
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("New & <Title>"));
        assert_eq!(tags.get(TagField::Comment), None);
        let again = edit_pdf(
            &edited,
            &[
                TagEdit::set(TagField::Title, "New & <Title>"),
                TagEdit::remove(TagField::Comment),
            ],
        )
        .unwrap();
        assert_eq!(again, edited);
        // Year edit converts to ISO CreateDate.
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Year, "2001-02-03")]).unwrap();
        assert_eq!(
            xmp_fields_of(&edited).create_date.as_deref(),
            Some("2001-02-03T00:00:00Z")
        );
    }

    #[test]
    fn chief1511_pdf_xmp_created_and_stale_packet_repaired() {
        // No packet: an info-changing edit creates one.
        let data = pdf_fixture(Some(PDF_INFO), false);
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Title, "Created")]).unwrap();
        let fields = xmp_fields_of(&edited);
        assert_eq!(fields.title.as_deref(), Some("Created"));
        assert_eq!(fields.creator.as_deref(), Some("Author"));
        assert_eq!(fields.create_date.as_deref(), Some("2024-03-05T11:22:33Z"));
        assert!(xmp_text_of(&edited).starts_with("<?xpacket"));
        // A no-op edit on a packetless file appends nothing.
        assert_eq!(
            edit_pdf(&data, &[TagEdit::remove(TagField::Album)]).unwrap(),
            data
        );
        let bare = pdf_fixture(None, false);
        assert_eq!(
            edit_pdf(&bare, &[TagEdit::remove(TagField::Title)]).unwrap(),
            bare
        );
        // Stale packet + info no-op edit: packet is repaired.
        let stale = pdf_fixture_xmp(Some("<< /Title (Info Title) >>"), XMP_PACKET, false);
        let repaired = edit_pdf(&stale, &[TagEdit::set(TagField::Title, "Info Title")]).unwrap();
        assert!(repaired.starts_with(&stale));
        assert!(repaired.len() > stale.len());
        assert_eq!(
            xmp_fields_of(&repaired).title.as_deref(),
            Some("Info Title")
        );
        // Unedited XMP-only fields survive the repair.
        assert_eq!(xmp_fields_of(&repaired).creator.as_deref(), Some("Ada, Bo"));
        // Non-RDF packet is replaced with a fresh valid one on edit.
        let junk = pdf_fixture(Some(PDF_INFO), true);
        let edited = edit_pdf(&junk, &[TagEdit::set(TagField::Title, "Fresh")]).unwrap();
        assert_eq!(xmp_fields_of(&edited).title.as_deref(), Some("Fresh"));
        assert!(xmp_text_of(&edited).contains("<rdf:RDF"));
    }

    #[test]
    fn chief1511_pdf_xmp_strip_comments_removes_description() {
        // Subject only in XMP: comments strip removes it there.
        let data = pdf_fixture_xmp(Some("<< /Title (T) >>"), XMP_PACKET, false);
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(removed, vec!["PDF XMP dc:description".to_string()]);
        assert_eq!(xmp_fields_of(&out).description, None);
        assert_eq!(xmp_fields_of(&out).title.as_deref(), Some("XMP <Title>"));
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Comment),
            None
        );
        // Subject in both: both entries reported, nothing resurrects.
        let data = pdf_fixture_xmp(Some(PDF_INFO), XMP_PACKET, false);
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(
            removed,
            vec![
                "PDF info /Subject".to_string(),
                "PDF XMP dc:description".to_string()
            ]
        );
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Comment),
            None
        );
        // Stripping again appends nothing.
        let mut removed = Vec::new();
        let again = strip_pdf(
            &out,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(again, out);
        assert!(removed.is_empty());
    }

    #[test]
    fn chief1511_pdf_xmp_unreadable_stream_refuses_edit() {
        // Unknown filter: edit refuses rather than leaving stale XMP;
        // read still serves the info dictionary.
        let mut data = pdf_fixture_xmp(Some(PDF_INFO), XMP_PACKET, true);
        let at = data
            .windows(b"FlateDecode".len())
            .position(|w| w == b"FlateDecode")
            .unwrap();
        data[at..at + 11].copy_from_slice(b"JBIG2Decode");
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Title),
            Some("Old (Title)")
        );
        assert!(matches!(
            edit_pdf(&data, &[TagEdit::set(TagField::Title, "x")]),
            Err(PropertiesError::Unsupported(_))
        ));
        let mut removed = Vec::new();
        assert!(strip_pdf(
            &data,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed
        )
        .is_err());
        // All-tags strip still works: it drops the reference itself.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert!(read_tags_from_bytes(&out).unwrap().fields.is_empty());
    }

    const XMP_DM_PACKET: &str = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
        <rdf:Description rdf:about=\"\" xmlns:xmpDM=\"http://ns.adobe.com/xmp/1.0/DynamicMedia/\" \
        xmlns:dc=\"http://purl.org/dc/elements/1.1/\" xmpDM:genre=\"Attr Genre\">\
        <xmpDM:album>Kind of &amp; Blue</xmpDM:album>\
        <xmpDM:trackNumber>03</xmpDM:trackNumber>\
        <xmpDM:composer><rdf:Bag><rdf:li>Miles</rdf:li><rdf:li>Bill</rdf:li></rdf:Bag></xmpDM:composer>\
        <xmpDM:artist>DM Artist</xmpDM:artist>\
        <xmpDM:releaseDate>1959-08-17</xmpDM:releaseDate>\
        <xmpDM:discNumber>1</xmpDM:discNumber>\
        </rdf:Description></rdf:RDF>";

    #[test]
    fn chief1641_pdf_xmpdm_read_album_track_composer() {
        let data = pdf_fixture_xmp(None, XMP_DM_PACKET, false);
        let tags = read_tags_from_bytes(&data).unwrap();
        assert_eq!(tags.get(TagField::Album), Some("Kind of & Blue"));
        // Leading zero normalized to the integer the packet states.
        assert_eq!(tags.get(TagField::Track), Some("3"));
        assert_eq!(tags.get(TagField::Composer), Some("Miles, Bill"));
        // xmpDM fallbacks fill Artist/Genre/Year with no info/dc.
        assert_eq!(tags.get(TagField::Artist), Some("DM Artist"));
        assert_eq!(tags.get(TagField::Genre), Some("Attr Genre"));
        assert_eq!(tags.get(TagField::Year), Some("1959"));
        // Info and dc outrank xmpDM where both exist.
        let data = pdf_fixture_xmp(Some("<< /Author (Info Author) >>"), XMP_DM_PACKET, false);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Artist),
            Some("Info Author")
        );
        // Renamed prefix bound to the Dynamic Media URI reads;
        // the conventional prefix bound elsewhere does not.
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" xmlns:dm=\"http://ns.adobe.com/xmp/1.0/DynamicMedia/\">\
            <dm:album>Renamed Album</dm:album></rdf:Description></rdf:RDF>";
        let data = pdf_fixture_xmp(None, packet, false);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Album),
            Some("Renamed Album")
        );
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
            <rdf:Description rdf:about=\"\" xmlns:xmpDM=\"http://example.invalid/not-dm/\">\
            <xmpDM:album>Impostor</xmpDM:album></rdf:Description></rdf:RDF>";
        let data = pdf_fixture_xmp(None, packet, false);
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Album),
            None
        );
        // Hostile track shapes read as absent, never guessed.
        for bad in ["3/12", "-1", "99999999999", "three", ""] {
            let packet = format!(
                "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
                 <rdf:Description rdf:about=\"\" xmlns:xmpDM=\"http://ns.adobe.com/xmp/1.0/DynamicMedia/\">\
                 <xmpDM:trackNumber>{bad}</xmpDM:trackNumber></rdf:Description></rdf:RDF>"
            );
            let data = pdf_fixture_xmp(None, &packet, false);
            assert_eq!(
                read_tags_from_bytes(&data).unwrap().get(TagField::Track),
                None,
                "track {bad:?}"
            );
        }
    }

    #[test]
    fn chief1641_pdf_xmpdm_edit_create_remove_preserve() {
        // Packetless file: setting the trio creates the packet,
        // info fields ride along, read-back agrees, re-edit no-ops.
        let data = pdf_fixture(Some(PDF_INFO), false);
        let edited = edit_pdf(
            &data,
            &[
                TagEdit::set(TagField::Album, "New <Album>"),
                TagEdit::set(TagField::Track, "07"),
                TagEdit::set(TagField::Composer, "Ada & Bo"),
            ],
        )
        .unwrap();
        assert!(edited.starts_with(&data));
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Album), Some("New <Album>"));
        assert_eq!(tags.get(TagField::Track), Some("7"));
        assert_eq!(tags.get(TagField::Composer), Some("Ada & Bo"));
        assert_eq!(tags.get(TagField::Title), Some("Old (Title)"));
        let text = xmp_text_of(&edited);
        assert!(text.contains("xmlns:xmpDM=\"http://ns.adobe.com/xmp/1.0/DynamicMedia/\""));
        assert!(text.contains("<xmpDM:trackNumber>7</xmpDM:trackNumber>"));
        let again = edit_pdf(
            &edited,
            &[
                TagEdit::set(TagField::Album, "New <Album>"),
                TagEdit::set(TagField::Track, "7"),
                TagEdit::set(TagField::Composer, "Ada & Bo"),
            ],
        )
        .unwrap();
        assert_eq!(again, edited);
        // Removal drops only the named property.
        let removed = edit_pdf(&edited, &[TagEdit::remove(TagField::Track)]).unwrap();
        let tags = read_tags_from_bytes(&removed).unwrap();
        assert_eq!(tags.get(TagField::Track), None);
        assert_eq!(tags.get(TagField::Album), Some("New <Album>"));
        // Unrelated info edit preserves the trio and unknown
        // xmpDM properties verbatim.
        let data = pdf_fixture_xmp(Some(PDF_INFO), XMP_DM_PACKET, false);
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Title, "Retitled")]).unwrap();
        let tags = read_tags_from_bytes(&edited).unwrap();
        assert_eq!(tags.get(TagField::Album), Some("Kind of & Blue"));
        assert_eq!(tags.get(TagField::Track), Some("3"));
        assert_eq!(tags.get(TagField::Composer), Some("Miles, Bill"));
        assert!(xmp_text_of(&edited).contains("<xmpDM:discNumber>1</xmpDM:discNumber>"));
        // Editing Artist syncs the existing xmpDM:artist copy so
        // it cannot resurrect; removing Artist removes both.
        let edited = edit_pdf(&data, &[TagEdit::set(TagField::Artist, "New Artist")]).unwrap();
        assert_eq!(
            xmp_fields_of(&edited).dm_artist.as_deref(),
            Some("New Artist")
        );
        assert_eq!(
            xmp_fields_of(&edited).creator.as_deref(),
            Some("New Artist")
        );
        let edited = edit_pdf(&data, &[TagEdit::remove(TagField::Artist)]).unwrap();
        assert_eq!(xmp_fields_of(&edited).dm_artist, None);
        assert_eq!(
            read_tags_from_bytes(&edited).unwrap().get(TagField::Artist),
            None
        );
        // No info object at all: trio edit still lands.
        let bare = pdf_fixture(None, false);
        let edited = edit_pdf(&bare, &[TagEdit::set(TagField::Album, "Bare Album")]).unwrap();
        assert_eq!(
            read_tags_from_bytes(&edited).unwrap().get(TagField::Album),
            Some("Bare Album")
        );
    }

    #[test]
    fn chief1641_pdf_xmpdm_strip_and_unreadable() {
        let data = pdf_fixture_xmp(Some(PDF_INFO), XMP_DM_PACKET, false);
        // Comments-only strip leaves the trio alone.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Album),
            Some("Kind of & Blue")
        );
        // All-tags strip names the Dynamic Media fields it drops.
        let mut removed = Vec::new();
        let out = strip_pdf(
            &data,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        for name in [
            "PDF XMP xmpDM:album",
            "PDF XMP xmpDM:trackNumber",
            "PDF XMP xmpDM:composer",
        ] {
            assert!(removed.iter().any(|r| r == name), "{removed:?}");
        }
        assert!(read_tags_from_bytes(&out).unwrap().fields.is_empty());
        // Unreadable packet: trio edit refuses, all-tags strip works.
        let mut data = pdf_fixture_xmp(Some(PDF_INFO), XMP_DM_PACKET, true);
        let at = data
            .windows(b"FlateDecode".len())
            .position(|w| w == b"FlateDecode")
            .unwrap();
        data[at..at + 11].copy_from_slice(b"JBIG2Decode");
        assert!(matches!(
            edit_pdf(&data, &[TagEdit::set(TagField::Album, "x")]),
            Err(PropertiesError::Unsupported(_))
        ));
        assert!(matches!(
            edit_pdf(&data, &[TagEdit::remove(TagField::Composer)]),
            Err(PropertiesError::Unsupported(_))
        ));
    }

    #[test]
    fn chief1641_pdf_xmpdm_via_file_and_batch() {
        let dir = TempDir::new("props-pdf-dm");
        let pdf = dir.write("doc.pdf", &pdf_fixture(Some(PDF_INFO), false));
        let report = edit_tags(
            &pdf,
            &[
                TagEdit::set(TagField::Album, "File Album"),
                TagEdit::set(TagField::Composer, "File Composer"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, TagFormat::Pdf);
        assert_eq!(
            read_tags(&pdf).unwrap().get(TagField::Album),
            Some("File Album")
        );
        // Batch PDF + PNG with Album: both formats now accept it.
        let png = dir.write("img.png", &png_fixture());
        let batch = batch_edit_tags(
            &[pdf.clone(), png.clone()],
            &[TagEdit::set(TagField::Album, "Batch Album")],
            TagEditOptions::default(),
        );
        assert_eq!(batch.succeeded(), 2);
        assert_eq!(batch.failed(), 0);
        assert_eq!(
            read_tags(&pdf).unwrap().get(TagField::Album),
            Some("Batch Album")
        );
        assert_eq!(
            read_tags(&png).unwrap().get(TagField::Album),
            Some("Batch Album")
        );
    }

    #[test]
    fn chief0641_repeated_tag_keys_first_nonempty_wins() {
        // Ogg/Vorbis entries: empty first, then the keeper,
        // then thousands of huge repeats that must not win.
        let mut entries: Vec<Vec<u8>> = vec![b"TITLE=".to_vec(), b"TITLE=Keeper".to_vec()];
        for _ in 0..2_000 {
            let mut e = b"TITLE=".to_vec();
            e.extend(std::iter::repeat_n(b'x', 4_096));
            entries.push(e);
        }
        entries.push(b"ARTIST=Singer".to_vec());
        let fields = ogg_fields_from_entries(&entries);
        assert_eq!(
            fields,
            [
                (TagField::Title, "Keeper".to_string()),
                (TagField::Artist, "Singer".to_string())
            ]
        );
        // PNG text chunks: same first-non-empty rule.
        let chunk = |body: &[u8]| PngChunk {
            chunk_type: *b"tEXt",
            body: body.to_vec(),
        };
        let mut chunks = vec![
            PngChunk {
                chunk_type: *b"IHDR",
                body: vec![0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
            },
            chunk(b"Title\0"),
            chunk(b"Title\0PNG Keeper"),
        ];
        for _ in 0..2_000 {
            let mut body = b"Title\0".to_vec();
            body.extend(std::iter::repeat_n(b'y', 4_096));
            chunks.push(chunk(&body));
        }
        chunks.push(PngChunk {
            chunk_type: *b"IEND",
            body: Vec::new(),
        });
        let tags = read_png_tags(&write_png(&chunks)).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("PNG Keeper"));
    }

    #[test]
    fn chief0541_pdf_header_scan_matches_full_parse() {
        // Header probe acceptance mirrors the full parser:
        // signed generation and `obj` glued to the dictionary
        // count, decimals/overflow/references do not.
        assert_eq!(pdf_object_header_at(b"12 0 obj <<>>", 0), Some((12, 0)));
        assert_eq!(pdf_object_header_at(b"12 +3 obj<<>>", 0), Some((12, 3)));
        assert_eq!(pdf_object_header_at(b"12 -0 obj <<>>", 0), None);
        assert_eq!(pdf_object_header_at(b"1.5 0 obj <<>>", 0), None);
        assert_eq!(pdf_object_header_at(b"99999999999 0 obj <<>>", 0), None);
        assert_eq!(pdf_object_header_at(b"5 0 R", 0), None);
        assert_eq!(pdf_object_header_at(b"5 0 objx <<>>", 0), Some((5, 0)));

        // Newest parseable definition wins; a malformed newest
        // dictionary and many non-matching objects are skipped.
        let mut data = b"7 0 obj << /Title (old) >> endobj\n".to_vec();
        for n in 100..400 {
            data.extend_from_slice(
                format!("{n} 0 obj << /Filler ({}) >> endobj\n", "x".repeat(64)).as_bytes(),
            );
        }
        data.extend_from_slice(b"7 +0 obj << /Title (plus) >> endobj\n");
        data.extend_from_slice(b"7 0 obj << /Broken >> endobj\n");
        let trailer = PdfTrailer {
            dict: Vec::new(),
            startxref: 0,
            xref_offsets: BTreeMap::new(),
        };
        let dict = pdf_find_object_dict(&data, &trailer, 7, 0)
            .unwrap()
            .unwrap();
        assert_eq!(pdf_info_string(&dict, "Title").as_deref(), Some("plus"));
        assert!(pdf_find_object_dict(&data, &trailer, 7, 1)
            .unwrap()
            .is_none());
        assert!(pdf_find_object_dict(&data, &trailer, 999, 0)
            .unwrap()
            .is_none());
    }

    #[test]
    fn chief0541_pdf_allocate_skips_defined_run_in_one_scan() {
        let mut data = Vec::new();
        for n in 10..=2000 {
            data.extend_from_slice(format!("{n} 0 obj <<>> endobj\n").as_bytes());
        }
        // Malformed dictionary only: not defined.
        data.extend_from_slice(b"2003 0 obj << /Broken >> endobj\n");
        // Xref-defined under a different generation: defined,
        // as the old per-candidate lookup also reported.
        let xref_at = data.len();
        data.extend_from_slice(b"2005 3 obj <<>> endobj\n");
        let mut xref_offsets = BTreeMap::new();
        xref_offsets.insert(2005, xref_at);
        let trailer = PdfTrailer {
            dict: vec![("Size".to_string(), PdfValue::Number("10".to_string()))],
            startxref: 0,
            xref_offsets,
        };
        let defined = pdf_defined_gen0_numbers(&data, &trailer, 10).unwrap();
        assert!(defined.contains(&2000) && defined.contains(&2005));
        assert!(!defined.contains(&2003) && !defined.contains(&2001));
        assert_eq!(
            pdf_allocate_object(&data, &trailer, &[2001, 2002]).unwrap(),
            2003
        );
        assert_eq!(
            pdf_info_target(&data, &trailer, None).unwrap(),
            (2001, 0, 2002)
        );
    }

    #[test]
    fn chief0541_pdf_object_stream_error_semantics_preserved() {
        let trailer = PdfTrailer {
            dict: Vec::new(),
            startxref: 0,
            xref_offsets: BTreeMap::new(),
        };
        // Malformed newest candidate is absent, not an error:
        // the older real definition's stream error is reported.
        let data = b"4 0 obj << /Length 1 >> endobj\n4 0 obj << /Broken >> endobj\n";
        assert_eq!(
            pdf_object_stream(data, &trailer, 4, 0).unwrap_err(),
            "metadata object has no stream"
        );
        // Only a malformed candidate: not a plain object.
        let data = b"4 0 obj << /Broken >> endobj\n";
        assert_eq!(
            pdf_object_stream(data, &trailer, 4, 0).unwrap_err(),
            "metadata object is not a plain object"
        );
        // The xref offset was always tried: its parse failure
        // is reported verbatim.
        let mut xref_offsets = BTreeMap::new();
        xref_offsets.insert(4, 0);
        let trailer = PdfTrailer {
            dict: Vec::new(),
            startxref: 0,
            xref_offsets,
        };
        assert_eq!(
            pdf_object_stream(data, &trailer, 4, 0).unwrap_err(),
            "unparseable object"
        );
    }

    #[test]
    fn xmp_photoshop_mirrors_scoped_and_packet_rewrite_caps() {
        // PDF rewrites keep photoshop mirrors (no fallback
        // reader there); WebP/GIF rewrites drop them.
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
                      xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
                      xmlns:photoshop=\"http://ns.adobe.com/photoshop/1.0/\">\
                      <rdf:Description rdf:about=\"\">\
                      <dc:title>Old</dc:title>\
                      <photoshop:Headline>Keep Or Drop</photoshop:Headline>\
                      </rdf:Description></rdf:RDF>";
        let fields = PdfXmpFields {
            title: Some("New".to_string()),
            ..PdfXmpFields::default()
        };
        let pdf = xmp_rewrite_packet(packet, &fields, false).unwrap();
        assert!(pdf.contains("Keep Or Drop"), "{pdf}");
        let webp = xmp_rewrite_packet(packet, &fields, true).unwrap();
        assert!(!webp.contains("Keep Or Drop"), "{webp}");

        // A desired value past the tag cap refuses by name
        // instead of seeding an unreadable packet.
        let err = xmp_packet_rewrite(
            None,
            &[(TagField::Title, "x".repeat(MAX_TAG_VALUE_CHARS + 1))],
            "WebP",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("tag limit"), "{err}");
    }

    #[test]
    fn tiff_meaningful_entries_duplicate_pointers_stay_linear() {
        // Many duplicate pointer entries per IFD, several
        // levels deep, with no real entry anywhere: the
        // visited-set walk returns instead of multiplying
        // paths across levels.
        let pointer_ifd = |targets: Vec<usize>| TiffIfd {
            entries: (0..64)
                .map(|_| TiffEntry {
                    tag: 0x8769,
                    ty: 4,
                    count: targets.len() as u32,
                    data: TiffData::Pointers(targets.clone()),
                })
                .collect(),
            next: None,
        };
        let doc = TiffDoc {
            little: true,
            ifds: vec![
                pointer_ifd(vec![1; 64]),
                pointer_ifd(vec![2; 64]),
                pointer_ifd(vec![3; 64]),
                TiffIfd::default(),
            ],
        };
        assert!(!tiff_has_meaningful_entries(&doc));
        // A real entry behind the duplicates is still found,
        // and a pointer cycle with no entry terminates.
        let mut doc = doc;
        doc.ifds[3].entries.push(TiffEntry {
            tag: 0x010E,
            ty: 2,
            count: 2,
            data: TiffData::Value(b"x\0".to_vec()),
        });
        assert!(tiff_has_meaningful_entries(&doc));
        let cycle = TiffDoc {
            little: true,
            ifds: vec![pointer_ifd(vec![1]), pointer_ifd(vec![0])],
        };
        assert!(!tiff_has_meaningful_entries(&cycle));
    }

    #[test]
    fn chief0541_xmp_namespaces_indexed_and_matching_closes() {
        // Matching-close stack: nested same-name, unmatched
        // close ignored, self-closing never matches.
        let (tags, incomplete) = xmp_scan_tags("<a><a></a></b><a/>");
        assert_eq!(incomplete, None);
        assert_eq!(
            xmp_matching_closes(&tags),
            vec![None, Some(2), None, None, None]
        );

        // Thousands of distinct prefixes: namespace lookup
        // is indexed, so managed fields still resolve
        // without rescanning the declaration list per tag.
        let mut packet = String::from(
            "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\"",
        );
        for i in 0..5000 {
            packet.push_str(&format!(" xmlns:p{i}=\"urn:{i}\""));
        }
        packet.push_str(
            "><dc:title>Real</dc:title>             <dc:creator><rdf:Seq><rdf:li>Ann</rdf:li><rdf:li>Bob</rdf:li></rdf:Seq></dc:creator>             </rdf:RDF>",
        );
        let (fields, incomplete) = xmp_parse_fields(&packet);
        assert_eq!(incomplete, None);
        assert_eq!(fields.title.as_deref(), Some("Real"));
        assert_eq!(fields.creator.as_deref(), Some("Ann, Bob"));

        // A hostile redeclaration of dc to a different URI
        // makes the scan incomplete instead of letting the
        // first declaration silently win: the flat scan
        // cannot judge which declaration scopes a managed
        // element, so rewrite/strip callers refuse by name.
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
                      xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
                      <rdf:Description xmlns:dc=\"urn:wrong\">\
                      <dc:creator>Ann</dc:creator></rdf:Description></rdf:RDF>";
        let (_, incomplete) = xmp_parse_fields(packet);
        assert_eq!(
            incomplete,
            Some("conflicting namespace declarations for a managed property")
        );

        // Nested managed elements are likewise incomplete:
        // the wrapper's value is its inner text, so seeding
        // a rewrite from the parsed fields would migrate
        // the inner property's text into the wrapper field.
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
                      xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
                      <dc:description>outer<dc:description>inner</dc:description>tail</dc:description></rdf:RDF>";
        let (_, incomplete) = xmp_parse_fields(packet);
        assert_eq!(incomplete, Some("nested managed XMP elements"));

        // Unclosed managed element in a rewrite: the
        // rewrite refuses instead of removing only its
        // opening tag and leaving its text as bare text
        // beside the inserted value.
        let packet = "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
                      xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\
                      <dc:title>KeepMe</rdf:RDF>";
        assert!(xmp_rewrite_packet(
            packet,
            &PdfXmpFields {
                title: Some("New".to_string()),
                ..PdfXmpFields::default()
            },
            false,
        )
        .is_none());
        let (_, incomplete) = xmp_parse_fields(packet);
        assert_eq!(incomplete, Some("unclosed managed XMP element"));
    }

    #[test]
    fn xmp_many_conflicting_prefixes_still_refuse() {
        // Tens of thousands of prefixes declared on the root
        // and redeclared to a different URI on an inner tag,
        // alongside a conflicting managed prefix actually in
        // use: the conflict judgement must still refuse, and
        // (with the conflicting set indexed) without a
        // quadratic scan per redeclaration/qname.
        let mut packet = String::from(
            "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\"",
        );
        for i in 0..20_000 {
            packet.push_str(&format!(" xmlns:p{i}=\"urn:a{i}\""));
        }
        packet.push_str("><rdf:Description xmlns:dc=\"urn:wrong\"");
        for i in 0..20_000 {
            packet.push_str(&format!(" xmlns:p{i}=\"urn:b{i}\""));
        }
        packet.push_str(
            "><dc:description>secret-desc</dc:description>\
             </rdf:Description></rdf:RDF>",
        );
        let (_, incomplete) = xmp_parse_fields(&packet);
        assert_eq!(
            incomplete,
            Some("conflicting namespace declarations for a managed property")
        );
    }

    #[test]
    fn chief0541_pdf_comment_embedded_digits_stay_linear_and_count() {
        // A long comment full of digit/% probes with no
        // newline until the real object: every probe's comment
        // shares the cached end instead of rescanning to the
        // newline. The real object after it still resolves,
        // and a header split by comments still counts.
        let mut data = Vec::new();
        for _ in 0..50_000 {
            data.extend_from_slice(b"1 % ");
        }
        data.extend_from_slice(b"\n7 % comment\n0 % comment\nobj << /Title (kept) >> endobj\n");
        let trailer = PdfTrailer {
            dict: Vec::new(),
            startxref: 0,
            xref_offsets: BTreeMap::new(),
        };
        let dict = pdf_find_object_dict(&data, &trailer, 7, 0)
            .unwrap()
            .unwrap();
        assert_eq!(pdf_info_string(&dict, "Title").as_deref(), Some("kept"));
        // Defined-number scan over the same hostile prefix.
        let defined = pdf_defined_gen0_numbers(&data, &trailer, 1).unwrap();
        assert!(defined.contains(&7));
        assert!(!defined.contains(&1));
    }

    #[test]
    fn chief0741_xmp_unclosed_and_nested_empty_managed_elements_linear() {
        // 50k unclosed managed elements: the first evaluation
        // covers the rest (raw value empty), no quadratic
        // rescan of the remaining packet per repeat.
        let packet = "<dc:title>".repeat(50_000);
        assert_eq!(xmp_parse_fields(&packet).0.title, None);
        // Closed-but-empty nesting is the same shape.
        let packet = "<dc:title>".repeat(20_000) + &"</dc:title>".repeat(20_000);
        assert_eq!(xmp_parse_fields(&packet).0.title, None);
        // Attribute forms inside a covered span still run.
        let packet = "<dc:title><rdf:Description dc:title=\"Attr\"/></dc:title>";
        assert_eq!(xmp_parse_fields(packet).0.title.as_deref(), Some("Attr"));
        // An entity split across the nested boundary decodes
        // to whitespace outside but leaves literal text inside:
        // the covered-span skip must not hide the inner value.
        let packet = "<dc:title>&#32<dc:title>;</dc:title></dc:title>";
        assert_eq!(xmp_parse_fields(packet).0.title.as_deref(), Some(";"));
        // trackNumber present-but-invalid outside, valid inside.
        let packet =
            "<xmpDM:trackNumber>x<xmpDM:trackNumber>5</xmpDM:trackNumber></xmpDM:trackNumber>";
        assert_eq!(
            xmp_parse_fields(packet).0.track_number.as_deref(),
            Some("5")
        );
        // Repeated invalid unclosed trackNumbers hit the work
        // cap instead of rescanning the tail per repeat.
        let packet = "<xmpDM:trackNumber>x".repeat(20_000);
        assert_eq!(xmp_parse_fields(&packet).0.track_number, None);
        // Entity decoding with no ';' anywhere stays linear
        // and verbatim; real entities still decode.
        let amps = "&".repeat(100_000);
        assert_eq!(xmp_decode_entities(&amps), amps);
        assert_eq!(xmp_decode_entities("a&#65;&amp;b"), "aA&b");
    }

    #[test]
    fn chief0741_pdf_skip_memo_two_comments_and_whitespace() {
        // Probes embedded in a comment, followed by a second
        // long comment before `obj`: every probe is a (1, 0)
        // header, and the memoized skip must not rescan the
        // second comment per probe.
        let mut data = " 1 0%".repeat(30_000).into_bytes();
        data.extend_from_slice(b"\n%");
        data.extend_from_slice(&vec![b'B'; 200_000]);
        data.extend_from_slice(b"\nobj <<>>");
        assert_eq!(pdf_scan_object_offsets(&data, 1, 0).len(), 30_000);
        // Whitespace-run variant: cache hit on the comment,
        // then a long whitespace run before `obj`.
        let mut data = " 1 0%".repeat(30_000).into_bytes();
        data.extend_from_slice(b"\n");
        data.extend_from_slice(&vec![b' '; 200_000]);
        data.extend_from_slice(b"obj <<>>");
        assert_eq!(pdf_scan_object_offsets(&data, 1, 0).len(), 30_000);
        // Memoized skip equals the naive parser skip at every
        // position, probed forwards and backwards (interval
        // reuse in both directions).
        let data: &[u8] = b"  % comment 1 0 obj\n\t%second\r\n   7 0 obj %tail\n  x";
        for order in [0usize, 1] {
            let mut memo = PdfSkipMemo::default();
            let positions: Vec<usize> = if order == 0 {
                (0..=data.len()).collect()
            } else {
                (0..=data.len()).rev().collect()
            };
            for pos in positions {
                let mut naive = PdfParser::new(data, pos);
                naive.skip_ws_comments();
                assert_eq!(memo.skip(data, pos), naive.pos, "pos {pos} order {order}");
            }
        }
    }

    #[test]
    fn chief0741_pdf_candidate_budget_errors_not_fail_open() {
        let trailer = PdfTrailer {
            dict: Vec::new(),
            startxref: 0,
            xref_offsets: BTreeMap::new(),
        };
        // Matching-but-malformed candidates: each dictionary
        // parse runs an unterminated literal string to EOF.
        // The lookup must error on budget, not return None
        // after quadratic work.
        let data = "5 0 obj << /A (x ".repeat(20_000).into_bytes();
        let err = pdf_find_object_dict(&data, &trailer, 5, 0).unwrap_err();
        assert!(err.to_string().contains("budget"), "{err}");
        // Catalog lookup surfaces as XMP-unreadable, not absent.
        let trailer = PdfTrailer {
            dict: vec![("Root".to_string(), PdfValue::Ref(5, 0))],
            startxref: 0,
            xref_offsets: BTreeMap::new(),
        };
        match pdf_xmp_state(&data, &trailer) {
            PdfXmpState::Unreadable(reason) => {
                assert!(reason.contains("budget"), "{reason}")
            }
            _ => panic!("budget exhaustion must not read as XMP-absent"),
        }
        // Distinct malformed numbers: defined-set computation
        // errors instead of returning a partial set that
        // allocation could collide with.
        let mut data = Vec::new();
        for n in 100..20_100u32 {
            data.extend_from_slice(format!("{n} 0 obj << /A (x ").as_bytes());
        }
        let trailer = PdfTrailer {
            dict: vec![("Size".to_string(), PdfValue::Number("100".to_string()))],
            startxref: 0,
            xref_offsets: BTreeMap::new(),
        };
        let err = pdf_defined_gen0_numbers(&data, &trailer, 100).unwrap_err();
        assert!(err.to_string().contains("budget"), "{err}");
        assert!(pdf_allocate_object(&data, &trailer, &[]).is_err());
        // Stream candidates with no endstream: each search
        // runs to EOF; budget errors instead of the generic
        // not-a-plain-object after quadratic searching.
        let data = "4 0 obj <<>> stream\n".repeat(20_000).into_bytes();
        let trailer = PdfTrailer {
            dict: Vec::new(),
            startxref: 0,
            xref_offsets: BTreeMap::new(),
        };
        let err = pdf_object_stream(&data, &trailer, 4, 0).unwrap_err();
        assert!(err.contains("budget"), "{err}");
    }

    #[test]
    fn chief0741_flac_repeated_keys_first_nonempty_wins() {
        let mut entries: Vec<(String, String)> = vec![
            ("TITLE".to_string(), String::new()),
            ("TITLE".to_string(), "Keeper".to_string()),
        ];
        for _ in 0..2_000 {
            entries.push(("TITLE".to_string(), "x".repeat(4_096)));
        }
        entries.push(("ARTIST".to_string(), "Singer".to_string()));
        let body = build_vorbis_body("test-vendor", &entries);
        let mut data = b"fLaC".to_vec();
        data.push(0);
        data.extend_from_slice(&[0, 0, 34]);
        data.extend_from_slice(&[0u8; 34]);
        data.push(0x84);
        data.extend_from_slice(&[
            (body.len() >> 16) as u8,
            (body.len() >> 8) as u8,
            body.len() as u8,
        ]);
        data.extend_from_slice(&body);
        let tags = read_flac_tags(&data).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Keeper"));
        assert_eq!(tags.get(TagField::Artist), Some("Singer"));
    }

    #[test]
    fn chief1011_pdf_xref_subsection_overflow_refused() {
        // Xref subsection starting at the u32 limit with two
        // entries: first + i overflowed.
        let xref = b"xref\n4294967295 2\n0000000000 65535 f \n0000000010 00000 n \ntrailer\n<< /Root 1 0 R >>\n";
        let mut data = b"%PDF-1.7\n".to_vec();
        let startxref = data.len();
        data.extend_from_slice(xref);
        data.extend_from_slice(format!("startxref\n{startxref}\n%%EOF\n").as_bytes());
        let err = pdf_parse_trailer(&data).err().unwrap();
        assert!(err.to_string().contains("xref"), "{err}");
    }

    #[test]
    fn chief1011_exif_overlapping_values_budget() {
        // 100 entries all pointing at one 4 KiB value in a
        // ~5.5 KiB segment: copying each would retain 400 KiB.
        let value_at = 8 + 2 + 100 * 12 + 4;
        let mut data = vec![0u8; value_at + 4096];
        data[0..2].copy_from_slice(b"II");
        data[2..4].copy_from_slice(&42u16.to_le_bytes());
        data[4..8].copy_from_slice(&8u32.to_le_bytes());
        data[8..10].copy_from_slice(&100u16.to_le_bytes());
        for i in 0..100usize {
            let at = 10 + i * 12;
            data[at..at + 2].copy_from_slice(&(0x1000 + i as u16).to_le_bytes());
            data[at + 2..at + 4].copy_from_slice(&7u16.to_le_bytes());
            data[at + 4..at + 8].copy_from_slice(&4096u32.to_le_bytes());
            data[at + 8..at + 12].copy_from_slice(&(value_at as u32).to_le_bytes());
        }
        let err = parse_tiff(&data).unwrap_err();
        assert!(err.to_string().contains("budget"), "{err}");
    }

    #[test]
    fn chief1011_png_ogg_pdf_residuals() {
        // zTXt inflating past the tag cap is refused, not materialized.
        let big = vec![b'A'; (PNG_TEXT_MAX_BYTES as usize) + 1];
        let mut body = b"Title\0\0".to_vec();
        body.extend_from_slice(&crate::archive::deflate(&big));
        let chunk = PngChunk {
            chunk_type: *b"zTXt",
            body,
        };
        assert!(png_text_entry(&chunk).is_none());
        // Repeated hostile Title chunks: the first capped
        // failure marks the field attempted, so later
        // chunks do not re-inflate; a following good
        // keyword still reads.
        let ihdr = PngChunk {
            chunk_type: *b"IHDR",
            body: vec![0; 13],
        };
        let mut chunks = vec![ihdr];
        for _ in 0..50 {
            chunks.push(PngChunk {
                chunk_type: *b"zTXt",
                body: chunk.body.clone(),
            });
        }
        chunks.push(build_itxt("Author", "someone"));
        chunks.push(PngChunk {
            chunk_type: *b"IEND",
            body: Vec::new(),
        });
        let tags = read_png_tags(&write_png(&chunks)).unwrap();
        assert!(tags.fields.iter().any(|(_, v)| v == "someone"));
        assert!(!tags.fields.iter().any(|(_, v)| v.len() > 1024));
        // Uncompressed branches obey the same cap: a tEXt
        // past the per-value cap (Latin-1 expansion counts)
        // and an uncompressed iTXt past it are refused.
        let mut body = b"Title\0".to_vec();
        body.extend(vec![b'A'; (PNG_TEXT_MAX_BYTES as usize) + 1]);
        assert!(png_text_entry(&PngChunk {
            chunk_type: *b"tEXt",
            body
        })
        .is_none());
        let mut body = b"Title\0".to_vec();
        body.extend(vec![0xE9u8; (PNG_TEXT_MAX_BYTES as usize) / 2 + 1]);
        assert!(png_text_entry(&PngChunk {
            chunk_type: *b"tEXt",
            body
        })
        .is_none());
        let big_itxt = build_itxt("Author", &"B".repeat((PNG_TEXT_MAX_BYTES as usize) + 1));
        assert!(png_text_entry(&big_itxt).is_none());
        // Compressed branches: expansion after inflate
        // counts against the cap. zTXt inflating to exactly
        // cap of 0xE9 would retain 2x cap Latin-1; refused.
        let mut body = b"Title\0\0".to_vec();
        body.extend_from_slice(&crate::archive::deflate(&vec![
            0xE9u8;
            PNG_TEXT_MAX_BYTES as usize
        ]));
        assert!(png_text_entry(&PngChunk {
            chunk_type: *b"zTXt",
            body
        })
        .is_none());
        // Compressed iTXt inflating to cap of 0xFF would
        // retain 3x cap lossy; refused, per field and
        // cumulatively across Title+Author.
        let comp_itxt = |keyword: &str| {
            let mut body = keyword.as_bytes().to_vec();
            body.extend_from_slice(&[0, 1, 0, 0, 0]);
            body.extend_from_slice(&crate::archive::deflate(&vec![
                0xFFu8;
                PNG_TEXT_MAX_BYTES as usize
            ]));
            PngChunk {
                chunk_type: *b"iTXt",
                body,
            }
        };
        assert!(png_text_entry(&comp_itxt("Title")).is_none());
        let chunks = vec![
            PngChunk {
                chunk_type: *b"IHDR",
                body: vec![0; 13],
            },
            comp_itxt("Title"),
            comp_itxt("Author"),
            PngChunk {
                chunk_type: *b"IEND",
                body: Vec::new(),
            },
        ];
        let tags = read_png_tags(&write_png(&chunks)).unwrap();
        assert!(tags.fields.is_empty());
        // Empty first Title does not block the keeper.
        let chunks = vec![
            PngChunk {
                chunk_type: *b"IHDR",
                body: vec![0; 13],
            },
            build_itxt("Title", ""),
            build_itxt("Title", "PNG Keeper"),
            PngChunk {
                chunk_type: *b"IEND",
                body: Vec::new(),
            },
        ];
        let tags = read_png_tags(&write_png(&chunks)).unwrap();
        assert!(tags.fields.iter().any(|(_, v)| v == "PNG Keeper"));
        // PDF object-number saturation.
        assert_eq!(u32::MAX.saturating_add(1), u32::MAX);
    }

    #[test]
    fn chief1111_pdf_shared_generation_token_memoized() {
        // Remy #2344.1: every comment-embedded `1` probe
        // skip-jumps to the same 200k digit run; without token
        // memoization each probe rescans it (quadratic). The
        // scan must stay prompt and find no header (the run
        // overflows u32), and a long leading-zero generation
        // shared the same way must still parse as gen 0.
        let mut data = " 1%".repeat(30_000).into_bytes();
        data.push(b'\n');
        data.extend_from_slice("9".repeat(200_000).as_bytes());
        data.extend_from_slice(b" obj");
        assert!(pdf_scan_object_offsets(&data, 1, 0).is_empty());
        let mut data = " 1%".repeat(30_000).into_bytes();
        data.push(b'\n');
        data.extend_from_slice("0".repeat(200_000).as_bytes());
        data.extend_from_slice(b" obj");
        assert_eq!(pdf_scan_object_offsets(&data, 1, 0).len(), 30_000);
        // Non-digit shared token likewise.
        let mut data = " 1%".repeat(30_000).into_bytes();
        data.push(b'\n');
        data.extend_from_slice("x".repeat(200_000).as_bytes());
        data.extend_from_slice(b" obj");
        assert!(pdf_scan_object_offsets(&data, 1, 0).is_empty());
    }

    #[test]
    fn chief1111_pdf_size_past_u32_refuses_allocation() {
        // Remy #2344.3: /Size 4294967296 truncated to 0 and
        // allocation restarted at 1. Now allocation refuses;
        // reuse of an existing object saturates the size.
        let trailer = PdfTrailer {
            dict: vec![(
                "Size".to_string(),
                PdfValue::Number("4294967296".to_string()),
            )],
            startxref: 0,
            xref_offsets: Default::default(),
        };
        assert!(pdf_allocate_object(b"", &trailer, &[]).is_err());
        assert!(pdf_info_target(b"", &trailer, None).is_err());
        assert_eq!(
            pdf_info_target(b"", &trailer, Some((u32::MAX, 0))).unwrap(),
            (u32::MAX, 1, u32::MAX)
        );
        // Ordinary /Size still allocates at /Size.
        let trailer = PdfTrailer {
            dict: vec![("Size".to_string(), PdfValue::Number("7".to_string()))],
            startxref: 0,
            xref_offsets: Default::default(),
        };
        assert_eq!(pdf_allocate_object(b"", &trailer, &[]).unwrap(), 7);
    }
    // --- Standalone TIFF + SVG metadata ---

    fn tiff_fixture(little: bool) -> Vec<u8> {
        // IFD0 (descriptive tags + 2 strips + Exif/GPS
        // pointers) -> page 2 IFD (1 strip); Exif IFD with
        // capture stamp + UserComment; GPS IFD.
        let long = |v: u32| -> Vec<u8> {
            if little {
                v.to_le_bytes().to_vec()
            } else {
                v.to_be_bytes().to_vec()
            }
        };
        let longs = |vs: &[u32]| -> Vec<u8> { vs.iter().flat_map(|v| long(*v)).collect() };
        let doc = TiffDoc {
            little,
            ifds: vec![
                TiffIfd {
                    entries: vec![
                        TiffEntry {
                            tag: 256,
                            ty: 4,
                            count: 1,
                            data: TiffData::Value(long(640)),
                        },
                        TiffEntry {
                            tag: 257,
                            ty: 4,
                            count: 1,
                            data: TiffData::Value(long(480)),
                        },
                        tiff_ascii_entry(EXIF_TAG_IMAGE_DESCRIPTION, "Old Title"),
                        tiff_ascii_entry(TIFF_TAG_MAKE, "CrabbyCam"),
                        tiff_ascii_entry(TIFF_TAG_MODEL, "CC-1"),
                        tiff_ascii_entry(TIFF_TAG_SOFTWARE, "CrabbyEdit 1.0"),
                        tiff_ascii_entry(TIFF_TAG_DATE_TIME, "2018:01:02 03:04:05"),
                        tiff_ascii_entry(EXIF_TAG_ARTIST, "Old Artist"),
                        TiffEntry {
                            tag: 0xC001,
                            ty: 7,
                            count: 5,
                            data: TiffData::Value(vec![9, 8, 7, 6, 5]),
                        },
                        TiffEntry {
                            tag: 0x0111,
                            ty: 4,
                            count: 2,
                            data: TiffData::Blobs(vec![vec![0xAA; 100], (0u8..50).collect()]),
                        },
                        TiffEntry {
                            tag: 0x0117,
                            ty: 4,
                            count: 2,
                            data: TiffData::Value(longs(&[100, 50])),
                        },
                        TiffEntry {
                            tag: EXIF_TAG_EXIF_IFD,
                            ty: 4,
                            count: 1,
                            data: TiffData::Pointers(vec![2]),
                        },
                        TiffEntry {
                            tag: TIFF_TAG_GPS_IFD,
                            ty: 4,
                            count: 1,
                            data: TiffData::Pointers(vec![3]),
                        },
                    ],
                    next: Some(1),
                },
                TiffIfd {
                    entries: vec![
                        TiffEntry {
                            tag: 256,
                            ty: 4,
                            count: 1,
                            data: TiffData::Value(long(10)),
                        },
                        TiffEntry {
                            tag: 0x0111,
                            ty: 4,
                            count: 1,
                            data: TiffData::Blobs(vec![b"page-two-strip".to_vec()]),
                        },
                        TiffEntry {
                            tag: 0x0117,
                            ty: 4,
                            count: 1,
                            data: TiffData::Value(long(14)),
                        },
                    ],
                    next: None,
                },
                TiffIfd {
                    entries: vec![
                        tiff_ascii_entry(EXIF_TAG_DATE_TIME_ORIGINAL, "2019:06:15 10:30:00"),
                        TiffEntry {
                            tag: EXIF_TAG_USER_COMMENT,
                            ty: 7,
                            count: 16,
                            data: TiffData::Value(b"ASCII\0\0\0old note".to_vec()),
                        },
                    ],
                    next: None,
                },
                TiffIfd {
                    entries: vec![tiff_ascii_entry(0x0001, "GPSMARK")],
                    next: None,
                },
            ],
        };
        serialize_tiff_capped(&doc, MAX_TIFF_BYTES, false).unwrap()
    }

    fn tiff_strips(data: &[u8]) -> Vec<Vec<u8>> {
        let doc = parse_tiff_standalone(data).unwrap();
        let mut strips = Vec::new();
        for ifd in &doc.ifds {
            for entry in &ifd.entries {
                if entry.tag == 0x0111 {
                    if let TiffData::Blobs(blobs) = &entry.data {
                        strips.extend(blobs.iter().cloned());
                    }
                }
            }
        }
        strips
    }

    #[test]
    fn tiff_edit_roundtrip_both_endians() {
        for little in [true, false] {
            let dir = TempDir::new(if little {
                "props-tiff-le"
            } else {
                "props-tiff-be"
            });
            let file = dir.write("scan.tif", &tiff_fixture(little));
            let before = read_tags(&file).unwrap();
            assert_eq!(before.format, TagFormat::Tiff);
            assert_eq!(before.get(TagField::Title), Some("Old Title"));
            assert_eq!(before.get(TagField::Artist), Some("Old Artist"));
            // DateTimeOriginal wins over DateTime for Year.
            assert_eq!(before.get(TagField::Year), Some("2019-06-15"));
            assert_eq!(before.get(TagField::Comment), Some("old note"));

            let meta = crate::preview::metadata_from_bytes(&fs::read(&file).unwrap()).unwrap();
            assert_eq!(meta.kind, "TIFF image");
            assert_eq!(meta.get("Dimensions"), Some("640 × 480 px"));
            assert_eq!(meta.get("Make"), Some("CrabbyCam"));
            assert_eq!(meta.get("Software"), Some("CrabbyEdit 1.0"));
            assert_eq!(meta.get("Title"), Some("Old Title"));

            edit_tags(
                &file,
                &[
                    TagEdit::set(TagField::Title, "New Title"),
                    TagEdit::set(TagField::Artist, "Ada"),
                    TagEdit::set(TagField::Year, "2021"),
                    TagEdit::set(TagField::Comment, "new note"),
                ],
                TagEditOptions::default(),
            )
            .unwrap();
            let tags = read_tags(&file).unwrap();
            assert_eq!(tags.get(TagField::Title), Some("New Title"));
            assert_eq!(tags.get(TagField::Artist), Some("Ada"));
            assert_eq!(tags.get(TagField::Year), Some("2021-06-15"));
            assert_eq!(tags.get(TagField::Comment), Some("new note"));
            // Strips (both pages), GPS and unknown entries exact.
            let data = fs::read(&file).unwrap();
            assert_eq!(
                tiff_strips(&data),
                vec![
                    vec![0xAA; 100],
                    (0u8..50).collect::<Vec<u8>>(),
                    b"page-two-strip".to_vec()
                ]
            );
            assert!(data.windows(7).any(|w| w == b"GPSMARK"));
            let doc = parse_tiff_standalone(&data).unwrap();
            assert!(tiff_entry(&doc.ifds[0], 0xC001).is_some());
            let page2 = doc.ifds[0].next.expect("page chain kept");
            assert!(tiff_entry(&doc.ifds[page2], 0x0111).is_some());
            // DateTime kept in sync with DateTimeOriginal.
            assert_eq!(
                tiff_entry(&doc.ifds[0], TIFF_TAG_DATE_TIME).and_then(tiff_ascii_value),
                Some("2021:06:15 10:30:00".to_string())
            );
            // Idempotent: same edit again, same bytes.
            edit_tags(
                &file,
                &[
                    TagEdit::set(TagField::Title, "New Title"),
                    TagEdit::set(TagField::Artist, "Ada"),
                    TagEdit::set(TagField::Year, "2021-06-15"),
                    TagEdit::set(TagField::Comment, "new note"),
                ],
                TagEditOptions::default(),
            )
            .unwrap();
            assert_eq!(fs::read(&file).unwrap(), data);
            // Removal clears every spelling.
            edit_tags(
                &file,
                &[
                    TagEdit::remove(TagField::Title),
                    TagEdit::remove(TagField::Artist),
                    TagEdit::remove(TagField::Year),
                    TagEdit::remove(TagField::Comment),
                ],
                TagEditOptions::default(),
            )
            .unwrap();
            assert!(read_tags(&file).unwrap().fields.is_empty());
            assert_eq!(tiff_strips(&fs::read(&file).unwrap()).len(), 3);
        }
    }

    #[test]
    fn tiff_year_datetime_fallback_and_field_refusals() {
        // No Exif IFD: Year reads DateTime, writes both.
        let doc = TiffDoc {
            little: true,
            ifds: vec![TiffIfd {
                entries: vec![tiff_ascii_entry(TIFF_TAG_DATE_TIME, "2017:03:04 05:06:07")],
                next: None,
            }],
        };
        let data = serialize_tiff_capped(&doc, MAX_TIFF_BYTES, false).unwrap();
        assert_eq!(
            read_tags_from_bytes(&data).unwrap().get(TagField::Year),
            Some("2017-03-04")
        );
        let out = edit_tiff(&data, &[TagEdit::set(TagField::Year, "2020")]).unwrap();
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Year),
            Some("2020-03-04")
        );
        // Non-ASCII title: XP spelling carries it, ASCII drops.
        let out = edit_tiff(&data, &[TagEdit::set(TagField::Title, "Sunset — café")]).unwrap();
        assert_eq!(
            read_tags_from_bytes(&out).unwrap().get(TagField::Title),
            Some("Sunset — café")
        );
        // Album has no TIFF home.
        let err = edit_tiff(&data, &[TagEdit::set(TagField::Album, "X")]).unwrap_err();
        assert!(err.to_string().contains("Album"), "{err}");
    }

    #[test]
    fn tiff_strip_modes() {
        let dir = TempDir::new("props-tiff-strip");
        // Comments only.
        let file = dir.write("a.tif", &tiff_fixture(true));
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Comment, "secret note")],
            TagEditOptions::default(),
        )
        .unwrap();
        let report = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, TagFormat::Tiff);
        assert!(!report.removed.is_empty());
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("Old Title"));
        assert!(fs::read(&file).unwrap().windows(7).any(|w| w == b"GPSMARK"));

        // EXIF only: Exif + GPS IFDs and their bytes leave.
        let file = dir.write("b.tif", &tiff_fixture(true));
        strip_metadata(
            &file,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(7).any(|w| w == b"GPSMARK"), "GPS bytes gone");
        assert!(
            !data.windows(8).any(|w| w == b"old note"),
            "UserComment gone"
        );
        assert_eq!(
            read_tags(&file).unwrap().get(TagField::Title),
            Some("Old Title")
        );
        assert_eq!(tiff_strips(&data).len(), 3);

        // All tags: descriptive IFD0 tags go, strips stay.
        let file = dir.write("c.tif", &tiff_fixture(false));
        let report = strip_metadata(
            &file,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(report.removed.len() >= 5, "{:?}", report.removed);
        let data = fs::read(&file).unwrap();
        assert!(read_tags(&file).unwrap().fields.is_empty());
        assert!(!data.windows(8).any(|w| w == b"CrabbyCam"));
        assert!(!data.windows(7).any(|w| w == b"GPSMARK"));
        assert_eq!(tiff_strips(&data).len(), 3);

        // Nothing to strip: byte-identical no-op.
        let plain = serialize_tiff_capped(
            &TiffDoc {
                little: true,
                ifds: vec![TiffIfd {
                    entries: vec![TiffEntry {
                        tag: 256,
                        ty: 4,
                        count: 1,
                        data: TiffData::Value(1u32.to_le_bytes().to_vec()),
                    }],
                    next: None,
                }],
            },
            MAX_TIFF_BYTES,
            false,
        )
        .unwrap();
        let file = dir.write("d.tif", &plain);
        let report = strip_metadata(
            &file,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(report.removed.is_empty());
        assert_eq!(fs::read(&file).unwrap(), plain);
    }

    #[test]
    fn tiff_strip_walks_every_page_subifd_and_thumbnail() {
        // Page 2, a SubIFD, and page 2's Exif/GPS carry the
        // personal metadata; IFD0 is comparatively clean.
        // Strip must reach all of it (privacy surface), drop
        // the JPEG thumbnails on exif/all-tags, and keep
        // every page's strip image data.
        let long = |v: u32| v.to_le_bytes().to_vec();
        let thumbnail = |marker: &[u8]| {
            vec![
                TiffEntry {
                    tag: 0x0201,
                    ty: 4,
                    count: 1,
                    data: TiffData::Blobs(vec![marker.to_vec()]),
                },
                TiffEntry {
                    tag: 0x0202,
                    ty: 4,
                    count: 1,
                    data: TiffData::Value(long(marker.len() as u32)),
                },
            ]
        };
        let strip = |bytes: &[u8]| {
            vec![
                TiffEntry {
                    tag: 0x0111,
                    ty: 4,
                    count: 1,
                    data: TiffData::Blobs(vec![bytes.to_vec()]),
                },
                TiffEntry {
                    tag: 0x0117,
                    ty: 4,
                    count: 1,
                    data: TiffData::Value(long(bytes.len() as u32)),
                },
            ]
        };
        let mut page1 = vec![
            tiff_ascii_entry(EXIF_TAG_IMAGE_DESCRIPTION, "Page One"),
            TiffEntry {
                tag: 0x014A,
                ty: 4,
                count: 1,
                data: TiffData::Pointers(vec![3]),
            },
        ];
        page1.extend(thumbnail(b"THUMBONE-EXIF"));
        page1.extend(strip(b"page-one-strip"));
        let mut page2 = vec![
            tiff_ascii_entry(EXIF_TAG_IMAGE_DESCRIPTION, "Page2 Secret"),
            tiff_ascii_entry(EXIF_TAG_ARTIST, "Page2 Artist"),
            tiff_xp_entry(EXIF_TAG_XP_COMMENT, "page2 xp note"),
            TiffEntry {
                tag: TIFF_TAG_XMP,
                ty: 7,
                count: 11,
                data: TiffData::Value(b"XMPPACKET2!".to_vec()),
            },
            TiffEntry {
                tag: EXIF_TAG_EXIF_IFD,
                ty: 4,
                count: 1,
                data: TiffData::Pointers(vec![4]),
            },
            TiffEntry {
                tag: TIFF_TAG_GPS_IFD,
                ty: 4,
                count: 1,
                data: TiffData::Pointers(vec![2]),
            },
        ];
        page2.extend(thumbnail(b"THUMBTWO-EXIF"));
        page2.extend(strip(b"page-two-strip"));
        let mut sub = vec![
            tiff_ascii_entry(EXIF_TAG_IMAGE_DESCRIPTION, "Sub Secret"),
            tiff_ascii_entry(TIFF_TAG_MAKE, "SubCam"),
        ];
        sub.extend(strip(b"sub-strip"));
        let doc = TiffDoc {
            little: true,
            ifds: vec![
                TiffIfd {
                    entries: page1,
                    next: Some(1),
                },
                TiffIfd {
                    entries: page2,
                    next: None,
                },
                TiffIfd {
                    entries: vec![tiff_ascii_entry(0x0001, "GPSMARK2")],
                    next: None,
                },
                TiffIfd {
                    entries: sub,
                    next: None,
                },
                TiffIfd {
                    entries: vec![
                        tiff_ascii_entry(EXIF_TAG_DATE_TIME_ORIGINAL, "2019:06:15 10:30:00"),
                        TiffEntry {
                            tag: EXIF_TAG_USER_COMMENT,
                            ty: 7,
                            count: 19,
                            data: TiffData::Value(b"ASCII\0\0\0page2 note!".to_vec()),
                        },
                    ],
                    next: None,
                },
            ],
        };
        let data = serialize_tiff_capped(&doc, MAX_TIFF_BYTES, false).unwrap();
        let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);

        // All tags: nothing personal survives on any page,
        // SubIFD, or thumbnail; image strips stay.
        let mut removed = Vec::new();
        let out = strip_tiff(
            &data,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        for marker in [
            &b"Page One"[..],
            b"Page2 Secret",
            b"Page2 Artist",
            b"XMPPACKET2!",
            b"GPSMARK2",
            b"Sub Secret",
            b"SubCam",
            b"THUMBONE-EXIF",
            b"THUMBTWO-EXIF",
            b"page2 note!",
        ] {
            assert!(
                !contains(&out, marker),
                "all-tags strip left {:?} behind",
                String::from_utf8_lossy(marker)
            );
        }
        assert!(
            removed.iter().any(|r| r.contains("JPEG thumbnail x2")),
            "{removed:?}"
        );
        assert!(removed.iter().any(|r| r.contains("GPS IFD")), "{removed:?}");
        assert_eq!(tiff_strips(&out).len(), 3, "page/SubIFD strips kept");
        let parsed = parse_tiff_standalone(&out).unwrap();
        assert!(parsed.ifds[0].next.is_some(), "page chain kept");
        for ifd in &parsed.ifds {
            assert!(tiff_entry(ifd, 0x0201).is_none());
            assert!(tiff_entry(ifd, 0x0202).is_none());
            assert!(tiff_entry(ifd, TIFF_TAG_GPS_IFD).is_none());
            assert!(tiff_entry(ifd, EXIF_TAG_EXIF_IFD).is_none());
        }

        // EXIF only: Exif/GPS/thumbnails go from every page;
        // descriptive tags stay.
        let mut removed = Vec::new();
        let out = strip_tiff(
            &data,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert!(!contains(&out, b"GPSMARK2"));
        assert!(!contains(&out, b"THUMBTWO-EXIF"));
        assert!(!contains(&out, b"THUMBONE-EXIF"));
        assert!(contains(&out, b"Page2 Secret"), "descriptive kept");
        assert_eq!(tiff_strips(&out).len(), 3);

        // Comments only: XPComment on page 2 and UserComment
        // in page 2's Exif IFD go; title/GPS/thumbnail stay.
        let mut removed = Vec::new();
        let out = strip_tiff(
            &data,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert!(!contains(&out, b"page2 note!"), "UserComment gone");
        assert!(contains(&out, b"Page2 Secret"), "title kept");
        assert!(contains(&out, b"GPSMARK2"), "GPS kept");
        assert!(contains(&out, b"THUMBTWO-EXIF"), "thumbnail kept");
        assert!(
            removed.iter().any(|r| r.contains("XPComment")),
            "{removed:?}"
        );
        assert!(
            removed.iter().any(|r| r.contains("UserComment")),
            "{removed:?}"
        );
    }

    #[test]
    fn tiff_lenient_scan_shared_value_flood_stays_bounded() {
        // 4096 IFD0 entries all pointing at one shared
        // 64 KiB value (~113 KiB file): the lenient
        // read/preview scan must copy only wanted tags, not
        // materialize ~256 MiB of retained copies. The one
        // real title (first wanted occurrence) still reads;
        // later duplicate wanted entries do not replace it.
        let value_at = 8 + 2 + 4096 * 12 + 4;
        let mut data = Vec::new();
        data.extend_from_slice(b"II*\0");
        data.extend_from_slice(&8u32.to_le_bytes());
        data.extend_from_slice(&4096u16.to_le_bytes());
        for i in 0..4096u32 {
            // Entry 0: real title; entry 1: duplicate title
            // pointing at the flood value; the rest unwanted.
            let (tag, ty, count, at) = match i {
                0 => (EXIF_TAG_IMAGE_DESCRIPTION, 2u16, 3u32, 0),
                1 => (EXIF_TAG_IMAGE_DESCRIPTION, 2, 64 * 1024, value_at as u32),
                _ => (0xC001, 7, 64 * 1024, value_at as u32),
            };
            data.extend_from_slice(&tag.to_le_bytes());
            data.extend_from_slice(&ty.to_le_bytes());
            data.extend_from_slice(&count.to_le_bytes());
            if i == 0 {
                data.extend_from_slice(b"Hi\0\0");
            } else {
                data.extend_from_slice(&at.to_le_bytes());
            }
        }
        data.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(data.len(), value_at);
        data.resize(value_at + 64 * 1024, b'A');
        let (fields, device) = tiff_lenient_fields(&data).unwrap();
        assert_eq!(fields, vec![(TagField::Title, "Hi".to_string())]);
        assert!(device.is_empty());
        // Preview entry points run the same bounded scan.
        assert_eq!(
            tiff_tag_fields(&data),
            vec![(TagField::Title, "Hi".to_string())]
        );
        assert!(tiff_device_fields(&data).is_empty());
    }

    #[test]
    fn tiff_hostile_refusals() {
        let good = tiff_fixture(true);
        let edit = [TagEdit::set(TagField::Title, "X")];
        // BigTIFF refused by name on read and edit.
        let mut big = good.clone();
        big[2] = 43;
        assert!(read_tags_from_bytes(&big)
            .unwrap_err()
            .to_string()
            .contains("BigTIFF"));
        assert!(edit_tiff(&big, &edit)
            .unwrap_err()
            .to_string()
            .contains("BigTIFF"));
        // Truncated file.
        assert!(edit_tiff(&good[..good.len() / 2], &edit).is_err());
        // IFD offset into the header.
        let mut bad = good.clone();
        bad[4..8].copy_from_slice(&4u32.to_le_bytes());
        assert!(edit_tiff(&bad, &edit).is_err());
        // Implausible entry count.
        let mut bad = good.clone();
        bad[8..10].copy_from_slice(&0xFFFFu16.to_le_bytes());
        assert!(edit_tiff(&bad, &edit).is_err());
        // Cyclic IFD chain: page 2 next points back to IFD0.
        let doc = parse_tiff_standalone(&good).unwrap();
        let mut cyclic_doc = doc.clone();
        cyclic_doc.ifds[1].next = Some(0);
        // Serialize by hand: the serializer prunes by
        // reachability, so patch the next-offset instead.
        let mut bad = good.clone();
        let ifd0_entries = tiff_u16(&bad, 8, true).unwrap() as usize;
        let next_at = 8 + 2 + ifd0_entries * 12;
        // Point IFD0's next at itself.
        bad[next_at..next_at + 4].copy_from_slice(&8u32.to_le_bytes());
        assert!(edit_tiff(&bad, &edit)
            .unwrap_err()
            .to_string()
            .contains("cycle"));
        drop(cyclic_doc);
        // MakerNote and unknown field type refuse by name.
        for (tag, ty, needle) in [(0x927C, 7, "MakerNote"), (0xC002, 99, "field type 99")] {
            let doc = TiffDoc {
                little: true,
                ifds: vec![TiffIfd {
                    entries: vec![TiffEntry {
                        tag,
                        ty,
                        count: 1,
                        data: TiffData::Value(vec![0]),
                    }],
                    next: None,
                }],
            };
            // Unknown types cannot serialize through the
            // typed path; build via a known type then patch.
            let mut bytes =
                serialize_tiff_capped(&doc, MAX_TIFF_BYTES, false).unwrap_or_else(|_| {
                    let doc2 = TiffDoc {
                        little: true,
                        ifds: vec![TiffIfd {
                            entries: vec![TiffEntry {
                                tag,
                                ty: 1,
                                count: 1,
                                data: TiffData::Value(vec![0]),
                            }],
                            next: None,
                        }],
                    };
                    let mut b = serialize_tiff_capped(&doc2, MAX_TIFF_BYTES, false).unwrap();
                    b[12..14].copy_from_slice(&ty.to_le_bytes());
                    b
                });
            if ty == 7 {
                bytes[12..14].copy_from_slice(&7u16.to_le_bytes());
            }
            let err = edit_tiff(&bytes, &edit).unwrap_err();
            assert!(err.to_string().contains(needle), "{err}");
        }
        // FreeOffsets refuses.
        let doc = TiffDoc {
            little: true,
            ifds: vec![TiffIfd {
                entries: vec![TiffEntry {
                    tag: 0x0120,
                    ty: 4,
                    count: 1,
                    data: TiffData::Value(100u32.to_le_bytes().to_vec()),
                }],
                next: None,
            }],
        };
        let bytes = serialize_tiff_capped(&doc, MAX_TIFF_BYTES, false).unwrap();
        assert!(edit_tiff(&bytes, &edit)
            .unwrap_err()
            .to_string()
            .contains("FreeOffsets"));
        // Overlapping strip/directory regions refuse; the
        // same file with the strip after the IFD edits fine.
        let raw_tiff = |strip_at: u32| -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"II*\0");
            v.extend_from_slice(&8u32.to_le_bytes());
            v.extend_from_slice(&3u16.to_le_bytes());
            for (tag, value) in [(256u16, 2u32), (0x0111, strip_at), (0x0117, 10)] {
                v.extend_from_slice(&tag.to_le_bytes());
                v.extend_from_slice(&4u16.to_le_bytes());
                v.extend_from_slice(&1u32.to_le_bytes());
                v.extend_from_slice(&value.to_le_bytes());
            }
            v.extend_from_slice(&0u32.to_le_bytes());
            assert_eq!(v.len(), 50);
            v.extend_from_slice(&[0x5A; 10]);
            v
        };
        assert!(edit_tiff(&raw_tiff(20), &edit)
            .unwrap_err()
            .to_string()
            .contains("overlapping"));
        let out = edit_tiff(&raw_tiff(50), &edit).unwrap();
        assert_eq!(tiff_strips(&out), vec![vec![0x5A; 10]]);
    }

    #[test]
    fn tiff_short_strip_offsets_promote_to_long() {
        // A 70 KiB strip pushes relocated offsets past the
        // SHORT range; the offset entry must promote.
        let blob = vec![0x3C; 70_000];
        let doc = TiffDoc {
            little: false,
            ifds: vec![TiffIfd {
                entries: vec![
                    TiffEntry {
                        tag: 0x0111,
                        ty: 3,
                        count: 1,
                        data: TiffData::Blobs(vec![blob.clone()]),
                    },
                    TiffEntry {
                        tag: 0x0117,
                        ty: 4,
                        count: 1,
                        data: TiffData::Value(70_000u32.to_be_bytes().to_vec()),
                    },
                ],
                next: None,
            }],
        };
        let data = serialize_tiff_capped(&doc, MAX_TIFF_BYTES, false).unwrap();
        let out = edit_tiff(&data, &[TagEdit::set(TagField::Title, "Big")]).unwrap();
        assert_eq!(tiff_strips(&out), vec![blob]);
        let parsed = parse_tiff_standalone(&out).unwrap();
        assert_eq!(tiff_entry(&parsed.ifds[0], 0x0111).unwrap().ty, 4);
    }

    const SVG_DRAWING: &str = "<rect x=\"1\" y=\"2\" width=\"30\" height=\"40\" fill=\"#336699\"/>";

    #[test]
    fn svg_edit_create_and_sync() {
        let dir = TempDir::new("props-svg");
        let original = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100\" height=\"50\" viewBox=\"0 0 100 50\">{SVG_DRAWING}</svg>\n"
        );
        let file = dir.write("icon.svg", original.as_bytes());
        assert_eq!(read_tags(&file).unwrap().format, TagFormat::Svg);
        assert!(read_tags(&file).unwrap().fields.is_empty());

        edit_tags(
            &file,
            &[
                TagEdit::set(TagField::Title, "A & B <icon>"),
                TagEdit::set(TagField::Artist, "Ada"),
                TagEdit::set(TagField::Year, "2021-06-15"),
                TagEdit::set(TagField::Comment, "the note"),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        let text = fs::read_to_string(&file).unwrap();
        // Drawing and declaration byte-exact; title/desc are
        // first children; values escaped.
        assert!(text.contains(SVG_DRAWING), "{text}");
        assert!(text.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(
            text.contains("<title>A &amp; B &lt;icon&gt;</title>"),
            "{text}"
        );
        assert!(text.contains("<desc>the note</desc>"));
        assert!(text.contains("<dc:creator>Ada</dc:creator>"));
        assert!(text.contains("<dc:date>2021-06-15</dc:date>"));
        let title_at = text.find("<title>").unwrap();
        let rect_at = text.find("<rect").unwrap();
        assert!(title_at < rect_at);
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("A & B <icon>"));
        assert_eq!(tags.get(TagField::Artist), Some("Ada"));
        assert_eq!(tags.get(TagField::Year), Some("2021-06-15"));
        assert_eq!(tags.get(TagField::Comment), Some("the note"));

        let meta = crate::preview::metadata_from_bytes(text.as_bytes()).unwrap();
        assert_eq!(meta.kind, "SVG image");
        assert_eq!(meta.get("Dimensions"), Some("100 × 50"));
        assert_eq!(meta.get("View box"), Some("0 0 100 50"));
        assert_eq!(meta.get("Artist"), Some("Ada"));

        // Idempotent re-edit; then removal of every field.
        let before = fs::read(&file).unwrap();
        edit_tags(
            &file,
            &[TagEdit::set(TagField::Title, "A & B <icon>")],
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(fs::read(&file).unwrap(), before);
        edit_tags(
            &file,
            &[
                TagEdit::remove(TagField::Title),
                TagEdit::remove(TagField::Artist),
                TagEdit::remove(TagField::Year),
                TagEdit::remove(TagField::Comment),
            ],
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(read_tags(&file).unwrap().fields.is_empty());
        assert!(fs::read_to_string(&file).unwrap().contains(SVG_DRAWING));
    }

    #[test]
    fn svg_rdf_sync_and_attr_form() {
        // Inkscape-style metadata: cc:Work with dc elements.
        let original = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:dc=\"{DC_NS}\" \
             xmlns:cc=\"http://creativecommons.org/ns#\" \
             xmlns:rdf=\"{RDF_NS}\"><title>Native</title><metadata>\
             <rdf:RDF><cc:Work rdf:about=\"\"><dc:title>DC Title</dc:title>\
             <dc:creator>Old Creator</dc:creator>\
             <dc:date>2019-06-15T10:30:00Z</dc:date>\
             <dc:description>DC desc</dc:description></cc:Work></rdf:RDF>\
             </metadata>{SVG_DRAWING}</svg>"
        );
        let tags = read_tags_from_bytes(original.as_bytes()).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Native"));
        assert_eq!(tags.get(TagField::Artist), Some("Old Creator"));
        assert_eq!(tags.get(TagField::Year), Some("2019-06-15"));
        assert_eq!(tags.get(TagField::Comment), Some("DC desc"));

        let out = edit_svg(
            original.as_bytes(),
            &[
                TagEdit::set(TagField::Title, "Synced"),
                TagEdit::set(TagField::Artist, "New Creator"),
                TagEdit::set(TagField::Comment, "Synced desc"),
            ],
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("<title>Synced</title>"), "{text}");
        assert!(text.contains("<dc:title>Synced</dc:title>"));
        assert!(text.contains("<dc:creator>New Creator</dc:creator>"));
        assert!(text.contains("<desc>Synced desc</desc>"));
        assert!(text.contains("<dc:description>Synced desc</dc:description>"));
        assert!(text.contains(SVG_DRAWING));

        // RDF property-attribute form.
        let attr_form = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><metadata>\
             <rdf:RDF xmlns:rdf=\"{RDF_NS}\" xmlns:dc=\"{DC_NS}\">\
             <rdf:Description rdf:about=\"\" dc:title=\"Attr Title\" \
             dc:creator=\"Attr Creator\"/></rdf:RDF></metadata>{SVG_DRAWING}</svg>"
        );
        let tags = read_tags_from_bytes(attr_form.as_bytes()).unwrap();
        assert_eq!(tags.get(TagField::Title), Some("Attr Title"));
        assert_eq!(tags.get(TagField::Artist), Some("Attr Creator"));
        let out = edit_svg(
            attr_form.as_bytes(),
            &[
                TagEdit::set(TagField::Artist, "Edited"),
                TagEdit::set(TagField::Year, "2022"),
            ],
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("dc:creator=\"Edited\""), "{text}");
        // Year inserted into the (expanded) container.
        assert!(text.contains("<dc:date>2022</dc:date>"), "{text}");
        assert_eq!(
            read_tags_from_bytes(text.as_bytes())
                .unwrap()
                .get(TagField::Year),
            Some("2022")
        );

        // Metadata exists without an RDF container.
        let bare_meta = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><metadata><foo/></metadata>{SVG_DRAWING}</svg>"
        );
        let out = edit_svg(
            bare_meta.as_bytes(),
            &[TagEdit::set(TagField::Artist, "Inserted")],
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("<dc:creator>Inserted</dc:creator>"), "{text}");
        assert!(text.contains("<foo/>"), "existing metadata kept: {text}");
    }

    #[test]
    fn svg_strip_modes() {
        let dir = TempDir::new("props-svg-strip");
        let original = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><title>T</title><desc>D</desc>\
             <metadata><rdf:RDF xmlns:rdf=\"{RDF_NS}\" xmlns:dc=\"{DC_NS}\">\
             <rdf:Description rdf:about=\"\"><dc:creator>C</dc:creator>\
             <dc:description>DC</dc:description></rdf:Description></rdf:RDF>\
             </metadata>{SVG_DRAWING}</svg>"
        );
        // Comments only: desc + dc:description go.
        let file = dir.write("a.svg", original.as_bytes());
        let report = strip_metadata(
            &file,
            StripOptions {
                comments: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, TagFormat::Svg);
        let tags = read_tags(&file).unwrap();
        assert_eq!(tags.get(TagField::Comment), None);
        assert_eq!(tags.get(TagField::Title), Some("T"));
        assert_eq!(tags.get(TagField::Artist), Some("C"));

        // All tags: title/desc/metadata go, drawing stays.
        let file = dir.write("b.svg", original.as_bytes());
        let report = strip_metadata(
            &file,
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert_eq!(report.removed.len(), 3, "{:?}", report.removed);
        let text = fs::read_to_string(&file).unwrap();
        assert!(read_tags(&file).unwrap().fields.is_empty());
        assert!(text.contains(SVG_DRAWING));
        assert!(!text.contains("metadata"));

        // EXIF only: honest no-op, bytes identical.
        let file = dir.write("c.svg", original.as_bytes());
        let report = strip_metadata(
            &file,
            StripOptions {
                exif: true,
                ..Default::default()
            },
            TagEditOptions::default(),
        )
        .unwrap();
        assert!(report.removed.is_empty());
        assert_eq!(fs::read(&file).unwrap(), original.as_bytes());
    }

    #[test]
    fn svg_strip_reaches_nested_metadata() {
        // Nested title/desc/metadata (valid SVG; editors
        // nest RDF in groups) must not survive a privacy
        // strip, and candidates nested inside other
        // candidates must not overlap or double-count.
        let original = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:dc=\"{DC_NS}\">\
             <title>Top</title>\
             <g><title>Group Secret</title><desc>Group Desc</desc>\
             <metadata><rdf:RDF xmlns:rdf=\"{RDF_NS}\">\
             <rdf:Description rdf:about=\"\"><dc:creator>Nested Creator</dc:creator>\
             <dc:description>Nested DC Desc</dc:description></rdf:Description>\
             </rdf:RDF></metadata>{SVG_DRAWING}</g>\
             <dc:creator>Stray Creator</dc:creator></svg>"
        );
        // All tags: every metadata element at any depth
        // goes, drawing stays, counts are outermost-only
        // (dc:creator inside <metadata> is not separate).
        let mut removed = Vec::new();
        let out = strip_svg(
            original.as_bytes(),
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        for marker in [
            "Top",
            "Group Secret",
            "Group Desc",
            "Nested Creator",
            "Nested DC Desc",
            "Stray Creator",
            "<metadata",
            "<title",
            "<desc",
        ] {
            assert!(
                !text.contains(marker),
                "all-tags strip left {marker:?}: {text}"
            );
        }
        assert!(text.contains(SVG_DRAWING), "{text}");
        assert!(
            removed.contains(&"SVG <title> x2".to_string()),
            "{removed:?}"
        );
        assert!(
            removed.contains(&"SVG <metadata> (RDF/Dublin Core)".to_string()),
            "{removed:?}"
        );
        assert!(
            removed.contains(&"SVG Dublin Core".to_string()),
            "{removed:?}"
        );

        // Comments only: nested <desc> and dc:description
        // inside nested <metadata> go; titles/creator stay.
        let mut removed = Vec::new();
        let out = strip_svg(
            original.as_bytes(),
            StripOptions {
                comments: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("Group Desc"), "{text}");
        assert!(!text.contains("Nested DC Desc"), "{text}");
        assert!(text.contains("Group Secret"), "title kept: {text}");
        assert!(text.contains("Nested Creator"), "creator kept: {text}");
        assert!(text.contains(SVG_DRAWING), "{text}");
        assert_eq!(removed.len(), 1, "{removed:?}");

        // A <title> inside a removed <metadata> is one
        // outermost span, not an overlap error.
        let nested_in_metadata = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\">\
             <metadata><title>Inner</title></metadata>{SVG_DRAWING}</svg>"
        );
        let mut removed = Vec::new();
        let out = strip_svg(
            nested_in_metadata.as_bytes(),
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("Inner"), "{text}");
        assert!(text.contains(SVG_DRAWING), "{text}");
        assert_eq!(
            removed,
            vec!["SVG <metadata> (RDF/Dublin Core)".to_string()]
        );
    }

    #[test]
    fn svg_span_edits_linear_rebuild_and_many_titles() {
        // Insertion at a replaced span's start lands first;
        // adjacent spans and same-point insertions keep
        // order (forward-rebuild semantics).
        let out = apply_svg_span_edits(
            "abcdef",
            vec![
                SvgSpanEdit {
                    start: 2,
                    end: 4,
                    replacement: "X".to_string(),
                },
                SvgSpanEdit {
                    start: 2,
                    end: 2,
                    replacement: "I".to_string(),
                },
                SvgSpanEdit {
                    start: 4,
                    end: 5,
                    replacement: String::new(),
                },
            ],
        )
        .unwrap();
        assert_eq!(out, "abIXf");
        // Overlapping spans still refuse.
        assert!(apply_svg_span_edits(
            "abcdef",
            vec![
                SvgSpanEdit {
                    start: 1,
                    end: 4,
                    replacement: String::new(),
                },
                SvgSpanEdit {
                    start: 3,
                    end: 5,
                    replacement: String::new(),
                },
            ],
        )
        .is_err());
        // Strip over many metadata elements: correct output
        // (the rebuild is O(file + edits), not quadratic
        // replace_range suffix memmoves).
        let mut original = String::from("<svg xmlns=\"http://www.w3.org/2000/svg\">");
        for i in 0..20_000 {
            original.push_str(&format!("<title>t{i}</title>"));
        }
        original.push_str(SVG_DRAWING);
        original.push_str("</svg>");
        let mut removed = Vec::new();
        let out = strip_svg(
            original.as_bytes(),
            StripOptions {
                all_tags: true,
                ..Default::default()
            },
            &mut removed,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\">{SVG_DRAWING}</svg>")
        );
        assert_eq!(removed, vec!["SVG <title> x20000".to_string()]);
    }

    #[test]
    fn svg_hostile_refusals() {
        let edit = [TagEdit::set(TagField::Title, "X")];
        // DOCTYPE with entities refuses; plain DOCTYPE works.
        let entity = format!(
            "<?xml version=\"1.0\"?><!DOCTYPE svg [<!ENTITY xxe \"boom\">]>\
             <svg xmlns=\"http://www.w3.org/2000/svg\">{SVG_DRAWING}</svg>"
        );
        assert!(edit_svg(entity.as_bytes(), &edit)
            .unwrap_err()
            .to_string()
            .contains("entities"));
        let plain_doctype = format!(
            "<?xml version=\"1.0\"?><!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \
             \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\">\
             <svg xmlns=\"http://www.w3.org/2000/svg\">{SVG_DRAWING}</svg>"
        );
        assert!(edit_svg(plain_doctype.as_bytes(), &edit).is_ok());
        // Duplicate title: read takes first, rewrite refuses.
        let dup = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><title>One</title>\
             <title>Two</title>{SVG_DRAWING}</svg>"
        );
        assert_eq!(
            read_tags_from_bytes(dup.as_bytes())
                .unwrap()
                .get(TagField::Title),
            Some("One")
        );
        assert!(edit_svg(dup.as_bytes(), &edit)
            .unwrap_err()
            .to_string()
            .contains("duplicate"));
        // Declared non-UTF-8 encoding refuses by name.
        let latin = format!(
            "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\
             <svg xmlns=\"http://www.w3.org/2000/svg\">{SVG_DRAWING}</svg>"
        );
        assert!(edit_svg(latin.as_bytes(), &edit)
            .unwrap_err()
            .to_string()
            .contains("ISO-8859-1"));
        // Invalid UTF-8 and UTF-16 refuse by name.
        let mut invalid = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><title>".to_vec();
        invalid.push(0xFF);
        invalid.extend_from_slice(b"</title></svg>");
        assert!(edit_svg(&invalid, &edit)
            .unwrap_err()
            .to_string()
            .contains("UTF-8"));
        let utf16: Vec<u8> = "<svg xmlns=\"http://www.w3.org/2000/svg\"/>"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let mut utf16_bom = vec![0xFF, 0xFE];
        utf16_bom.extend_from_slice(&utf16);
        assert!(matches!(
            read_tags_from_bytes(&utf16_bom),
            Err(PropertiesError::Unsupported(_))
        ));
        // Unknown entity in a field refuses.
        let unknown = "<svg xmlns=\"http://www.w3.org/2000/svg\">\
                       <title>a &nosuch; b</title></svg>";
        assert!(read_tags_from_bytes(unknown.as_bytes()).is_err());
        // Nested markup in title refuses rewrite.
        let nested = "<svg xmlns=\"http://www.w3.org/2000/svg\">\
                      <title>a <tspan>b</tspan></title></svg>";
        assert!(edit_svg(nested.as_bytes(), &edit)
            .unwrap_err()
            .to_string()
            .contains("nested markup"));
        // Mismatched tags refuse.
        let broken = "<svg xmlns=\"http://www.w3.org/2000/svg\"><g></svg>";
        assert!(edit_svg(broken.as_bytes(), &edit).is_err());
        // Album has no SVG home.
        assert!(edit_svg(
            plain_doctype.as_bytes(),
            &[TagEdit::set(TagField::Album, "X")]
        )
        .unwrap_err()
        .to_string()
        .contains("Album"));
        // Self-closing root expands; BOM is preserved.
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\"/>");
        let out = edit_svg(&bom, &edit).unwrap();
        assert!(out.starts_with(&[0xEF, 0xBB, 0xBF]));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("<title>X</title></svg>"), "{text}");
        // Removing the first-child title while creating a
        // desc at the same insertion point.
        let swap = format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><title>Old</title>{SVG_DRAWING}</svg>"
        );
        let out = edit_svg(
            swap.as_bytes(),
            &[
                TagEdit::remove(TagField::Title),
                TagEdit::set(TagField::Comment, "fresh desc"),
            ],
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("<desc>fresh desc</desc>"), "{text}");
        assert!(!text.contains("Old"), "{text}");
        assert!(text.contains(SVG_DRAWING));
        // Non-SVG XML/HTML is not claimed.
        assert!(matches!(
            read_tags_from_bytes(b"<html><head><title>x</title></head></html>"),
            Err(PropertiesError::Unsupported(_))
        ));
        assert!(matches!(
            read_tags_from_bytes(b"<?xml version=\"1.0\"?><feed><title>x</title></feed>"),
            Err(PropertiesError::Unsupported(_))
        ));
    }

    #[test]
    fn tiff_svg_batch_preserve_mtime_and_readonly() {
        let dir = TempDir::new("props-tiff-svg-batch");
        let tif = dir.write("a.tif", &tiff_fixture(true));
        let svg = dir.write(
            "b.svg",
            format!("<svg xmlns=\"http://www.w3.org/2000/svg\">{SVG_DRAWING}</svg>").as_bytes(),
        );
        apply_attribute_edits(
            std::slice::from_ref(&tif),
            &AttributeEdit {
                modified_unix: Some(1_234_567),
                ..Default::default()
            },
        );
        let report = batch_edit_tags(
            &[tif.clone(), svg.clone()],
            &[TagEdit::set(TagField::Title, "Batch Title")],
            TagEditOptions {
                preserve_modified: true,
            },
        );
        assert_eq!(report.succeeded(), 2, "{:?}", report.failures);
        assert_eq!(
            read_tags(&tif).unwrap().get(TagField::Title),
            Some("Batch Title")
        );
        assert_eq!(
            read_tags(&svg).unwrap().get(TagField::Title),
            Some("Batch Title")
        );
        assert_eq!(properties_for(&tif).unwrap().modified_unix, Some(1_234_567));
        // Read-only SVG: per-file failure, not a silent chmod.
        apply_attribute_edits(
            std::slice::from_ref(&svg),
            &AttributeEdit {
                readonly: Some(true),
                ..Default::default()
            },
        );
        let report = batch_edit_tags(
            &[svg],
            &[TagEdit::set(TagField::Title, "Nope")],
            TagEditOptions::default(),
        );
        assert_eq!(report.succeeded(), 0);
        assert_eq!(report.failed(), 1);
    }
}
