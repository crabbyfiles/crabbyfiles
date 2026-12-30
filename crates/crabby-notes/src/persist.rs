//! Local persistence and markdown import/export.
//!
//! The store file is a small line-oriented text format
//! (`crabby-notes-store v2`; v1 files without revision records
//! still load, and v2 files written before revision attachment
//! records load with empty revision attachments): one record
//! per line, tab-separated
//! fields, backslash escaping for tabs/newlines/backslashes inside
//! field values. It is diff-friendly, needs no dependencies, and
//! loads strictly: unknown versions, malformed lines, duplicate
//! ids and dangling references are errors, never silent data loss.
//! Saves are atomic (write temp file, then rename).
//!
//! Markdown export writes one `.md` file per note with a small
//! front-matter block (title, notebook, tags, flags, timestamps,
//! attachment metadata). Import reads that front matter back, or
//! falls back to the first `# heading` / file name as the title,
//! so plain markdown files from anywhere import cleanly.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::model::{
    normalize_tag, valid_reminder_at, Attachment, Id, Note, NoteRevision, Notebook, Reminder,
    ReminderRepeat, Store,
};

#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    Format(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "{e}"),
            StoreError::Format(m) => write!(f, "invalid store file: {m}"),
        }
    }
}
impl std::error::Error for StoreError {}
impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}

type Result<T> = std::result::Result<T, StoreError>;

fn fmt_err(msg: impl Into<String>) -> StoreError {
    StoreError::Format(msg.into())
}

// Hardening caps. Generous for real vaults; they exist so a
// hostile or corrupt file/folder cannot force unbounded memory,
// quadratic scans, or unbounded copies. Anything past a cap is
// a named error / reported miss, never a partial silent apply.
pub const MAX_STORE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_STORE_RECORDS: usize = 2_000_000;
pub(crate) const MAX_NOTEBOOKS: usize = 10_000;
pub(crate) const MAX_NOTES: usize = 200_000;
pub(crate) const MAX_REVISIONS: usize = 500_000;
pub(crate) const MAX_ATTACHMENTS_TOTAL: usize = 200_000;
pub(crate) const MAX_ATTACHMENTS_PER_NOTE: usize = 1_000;
pub(crate) const MAX_TAGS_PER_RECORD: usize = 256;
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_SHORT_FIELD_BYTES: usize = 4_096;
pub(crate) const MAX_ATTACHMENT_SIZE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MAX_IMPORT_FILES: usize = 10_000;
const MAX_IMPORT_DIR_ENTRIES: usize = 50_000;
const MAX_IMPORT_MD_BYTES: u64 = 16 * 1024 * 1024;
const MAX_IMPORT_MD_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_IMPORT_ATTACHMENT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_IMPORT_ATTACHMENTS_TOTAL: usize = 10_000;
const MAX_IMPORT_ATTACHMENT_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_EXPORT_ATTACHMENT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_EXPORT_ATTACHMENTS_TOTAL: usize = 10_000;
const MAX_EXPORT_ATTACHMENT_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

fn check_len(what: &str, value: &str, max: usize) -> Result<()> {
    if value.len() > max {
        return Err(fmt_err(format!("{what} exceeds {max} bytes")));
    }
    Ok(())
}

pub(crate) fn valid_sha256_hex(s: &str) -> bool {
    foundation::text::is_sha256_hex(s)
}

pub(crate) fn valid_mime(s: &str) -> bool {
    s.len() <= 128
        && s.split_once('/').is_some_and(|(a, b)| {
            !a.is_empty()
                && !b.is_empty()
                && !b.contains('/')
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"!#$&^_.+-/".contains(&c))
        })
}

/// A recorded attachment path must be a plain relative path on
/// every platform: no absolute/drive paths, no `..` component
/// under either separator, no controls. (The copy helpers also
/// symlink-check each component on disk.)
pub(crate) fn valid_recorded_rel_path(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_SHORT_FIELD_BYTES {
        return false;
    }
    if path.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7f) {
        return false;
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return false;
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return false; // Windows drive path
    }
    path.split(['/', '\\'])
        .all(|part| !part.is_empty() && part != "." && part != "..")
}

pub(crate) fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SHORT_FIELD_BYTES
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || (c as u32) < 0x20 || c as u32 == 0x7f)
}

/// Create `path` exclusively with owner-only permissions on Unix
/// (0600 at creation, never chmod-after-write). A pre-planted
/// symlink at `path` makes this fail instead of being followed.
fn create_new_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent() {
            let dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            if let Ok(f) = std::fs::File::open(dir) {
                let _ = f.sync_all();
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Write `bytes` to a brand-new private file at `path` and fsync
/// it. Fails if anything (including a dangling symlink) already
/// exists there; removes the partial file on write failure.
fn write_new_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = create_new_private(path)?;
    let result = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = result {
        let _ = std::fs::remove_file(path);
        return Err(e.into());
    }
    sync_parent_dir(path);
    Ok(())
}

/// Open a regular file without a metadata/open race: on Unix
/// `O_NONBLOCK` makes opening a swapped-in FIFO return instead
/// of blocking, `O_NOFOLLOW` (when `follow` is false) refuses a
/// swapped-in symlink at open time rather than trusting an
/// earlier `symlink_metadata`, and the opened handle is
/// re-checked with fstat. Harmless for regular files.
pub(crate) fn open_regular(path: &Path, follow: bool) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK | O_NOFOLLOW values differ by OS family.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (nonblock, nofollow) = (0o4000, 0o400000);
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        ))]
        let (nonblock, nofollow) = (0x0004, 0x0100);
        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd"
        )))]
        let (nonblock, nofollow) = (0, 0);
        opts.custom_flags(if follow {
            nonblock
        } else {
            nonblock | nofollow
        });
    }
    #[cfg(not(unix))]
    let _ = follow;
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

/// True when the opened file has more than one hard link.
/// Unix reads `nlink` from the handle metadata; Windows asks
/// the handle (`GetFileInformationByHandle`), since std
/// metadata does not expose the count there. Fail-closed:
/// a metadata/handle error counts as multiple links, so a
/// caller refusing hardlink escapes refuses rather than
/// guessing. The inode checked is the inode read, so a
/// path swap cannot race the check.
pub(crate) fn has_multiple_links(file: &std::fs::File) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        file.metadata().map(|m| m.nlink() > 1).unwrap_or(true)
    }
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle as _;
        #[repr(C)]
        #[derive(Default)]
        struct ByHandleFileInformation {
            file_attributes: u32,
            creation_time: [u32; 2],
            last_access_time: [u32; 2],
            last_write_time: [u32; 2],
            volume_serial_number: u32,
            file_size_high: u32,
            file_size_low: u32,
            number_of_links: u32,
            file_index_high: u32,
            file_index_low: u32,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetFileInformationByHandle(
                file: *mut c_void,
                information: *mut ByHandleFileInformation,
            ) -> i32;
        }
        let mut info = ByHandleFileInformation::default();
        // SAFETY: `file` is a live opened handle for the whole
        // call and `info` is a valid writable out-pointer of
        // the exact repr(C) layout the API fills.
        let ok =
            unsafe { GetFileInformationByHandle(file.as_raw_handle() as *mut c_void, &mut info) };
        ok == 0 || info.number_of_links > 1
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        false
    }
}

/// Bounded read of a regular file: metadata size pre-check plus
/// a `take(cap + 1)` read, so a growing/FIFO/device file cannot
/// be materialised without bound. Symlinks are followed only
/// where the caller passes a user-chosen path (store load);
/// import paths are opened no-follow (see [`open_regular`]).
fn read_file_capped(path: &Path, cap: u64, what: &str) -> Result<Vec<u8>> {
    read_file_capped_follow(path, cap, what, true)
}

fn read_file_capped_follow(path: &Path, cap: u64, what: &str, follow: bool) -> Result<Vec<u8>> {
    let meta = if follow {
        std::fs::metadata(path)?
    } else {
        std::fs::symlink_metadata(path)?
    };
    if !meta.is_file() {
        return Err(fmt_err(format!("{what} is not a regular file")));
    }
    if meta.len() > cap {
        return Err(fmt_err(format!("{what} exceeds {cap} bytes")));
    }
    let file = open_regular(path, follow)?;
    let mut buf = Vec::new();
    file.take(cap.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        return Err(fmt_err(format!("{what} exceeds {cap} bytes")));
    }
    Ok(buf)
}

// ----- field escaping -----
use foundation::text::escape_field as escape;

fn unescape(s: &str) -> Result<String> {
    foundation::text::unescape_field(s).map_err(fmt_err)
}

const HEADER: &str = "crabby-notes-store\tv2";
const HEADER_V1: &str = "crabby-notes-store\tv1";

pub fn serialize_store(store: &Store) -> String {
    let mut out = String::new();
    out.push_str(HEADER);
    out.push('\n');
    out.push_str(&format!("next-id\t{}\n", store.next_id));
    for nb in &store.notebooks {
        out.push_str(&format!(
            "notebook\t{}\t{:06x}\t{}\n",
            nb.id,
            nb.color_rgb & 0xff_ffff,
            escape(&nb.name)
        ));
    }
    for note in &store.notes {
        out.push_str(&format!(
            "note\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            note.id,
            note.notebook_id
                .map(|i| i.to_string())
                .unwrap_or_else(|| "-".into()),
            note.pinned as u8,
            note.archived as u8,
            note.trashed as u8,
            note.created_at,
            note.updated_at,
            escape(&note.tags.join(",")),
            escape(&note.title),
        ));
        out.push_str(&format!("body\t{}\t{}\n", note.id, escape(&note.body)));
        // v2: one record per tag (tags may contain commas, which the
        // v1 comma-joined field above cannot represent exactly; the
        // joined field is kept only so the file stays skimmable and
        // is ignored when reading v2).
        for tag in &note.tags {
            out.push_str(&format!("note-tag\t{}\t{}\n", note.id, escape(tag)));
        }
        if let Some(r) = note.reminder {
            // Optional record (older v2 files simply lack it and
            // load with no reminder).
            // Plain reminders keep the original 4-field record;
            // recurring ones append the encoded repeat rule.
            match r.repeat {
                Some(rep) => out.push_str(&format!(
                    "note-reminder\t{}\t{}\t{}\t{}\n",
                    note.id,
                    r.at,
                    r.done as u8,
                    rep.encode()
                )),
                None => out.push_str(&format!(
                    "note-reminder\t{}\t{}\t{}\n",
                    note.id, r.at, r.done as u8
                )),
            }
        }
        for att in &note.attachments {
            out.push_str(&format!(
                "attachment\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                note.id,
                att.id,
                att.size_bytes,
                escape(&att.mime),
                escape(att.sha256_hex.as_deref().unwrap_or("-")),
                escape(&att.file_name),
                escape(&att.relative_path),
            ));
        }
    }
    for revision in &store.revisions {
        out.push_str(&format!(
            "revision\t{}\t{}\t{}\t{}\t{}\t{}\n",
            revision.id,
            revision.note_id,
            revision.saved_at,
            revision
                .notebook_id
                .map(|i| i.to_string())
                .unwrap_or_else(|| "-".into()),
            escape(&revision.title),
            escape(&revision.body),
        ));
        // One record per tag: tags may contain commas, so a joined
        // field would not round-trip exactly.
        for tag in &revision.tags {
            out.push_str(&format!("revision-tag\t{}\t{}\n", revision.id, escape(tag)));
        }
        // Attachment records as snapshotted. Ids are the original
        // file-record ids and may repeat across revisions, so
        // these records do not claim a fresh global id on load.
        for att in &revision.attachments {
            out.push_str(&format!(
                "revision-attachment\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                revision.id,
                att.id,
                att.size_bytes,
                escape(&att.mime),
                escape(att.sha256_hex.as_deref().unwrap_or("-")),
                escape(&att.file_name),
                escape(&att.relative_path),
            ));
        }
        if revision.pinned || revision.label.is_some() {
            out.push_str(&format!(
                "revision-meta\t{}\t{}\t{}\n",
                revision.id,
                revision.pinned as u8,
                escape(revision.label.as_deref().unwrap_or("-")),
            ));
        }
    }
    out
}

fn parse_u64(s: &str, what: &str) -> Result<u64> {
    s.parse().map_err(|_| fmt_err(format!("bad {what}: {s:?}")))
}
fn parse_i64(s: &str, what: &str) -> Result<i64> {
    s.parse().map_err(|_| fmt_err(format!("bad {what}: {s:?}")))
}
fn parse_flag(s: &str) -> Result<bool> {
    match s {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(fmt_err(format!("bad flag: {s:?}"))),
    }
}

pub fn deserialize_store(text: &str) -> Result<Store> {
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(fmt_err(format!("store exceeds {MAX_STORE_BYTES} bytes")));
    }
    let mut lines = text.lines();
    let version2 = match lines.next() {
        // v1 files predate revision history; they load with an
        // empty history and are rewritten as v2 on the next save.
        Some(HEADER) => true,
        Some(HEADER_V1) => false,
        other => {
            return Err(fmt_err(format!(
                "expected {HEADER:?} header, got {other:?}"
            )))
        }
    };
    let mut store = Store::new();
    let mut seen_ids: HashSet<Id> = HashSet::new();
    let mut have_next_id = false;
    let mut seen_body: HashSet<Id> = HashSet::new();
    let mut seen_revision_meta: HashSet<Id> = HashSet::new();
    // id -> index maps keep hostile many-record files linear
    // instead of rescanning notes/revisions for every record.
    let mut note_index: HashMap<Id, usize> = HashMap::new();
    let mut revision_index: HashMap<Id, usize> = HashMap::new();
    let mut attachment_total = 0usize;
    let mut record_count = 0usize;

    for (lineno, line) in lines.enumerate() {
        if line.is_empty() {
            continue;
        }
        record_count += 1;
        if record_count > MAX_STORE_RECORDS {
            return Err(fmt_err(format!(
                "store exceeds {MAX_STORE_RECORDS} records"
            )));
        }
        // splitn with a sentinel field: collecting every
        // tab-separated field first turned one 128 MiB line
        // of tabs into a ~2 GiB Vec before arity was checked.
        // No record carries more than 10 fields.
        let fields: Vec<&str> = line.splitn(11, '\t').collect();
        let at = |msg: String| fmt_err(format!("line {}: {msg}", lineno + 2));
        let claim_id = |id: Id, seen: &mut HashSet<Id>| -> Result<()> {
            if id == 0 || id > u64::MAX - 1_000_000 || !seen.insert(id) {
                return Err(fmt_err(format!("duplicate or out-of-range id {id}")));
            }
            Ok(())
        };
        match fields[0] {
            "next-id" if fields.len() == 2 => {
                if have_next_id {
                    return Err(at("duplicate next-id record".into()));
                }
                store.next_id = parse_u64(fields[1], "next-id").map_err(|e| at(e.to_string()))?;
                if store.next_id == 0 || store.next_id > u64::MAX - 1_000_000 {
                    return Err(at("next-id out of range".into()));
                }
                have_next_id = true;
            }
            "notebook" if fields.len() == 4 => {
                if store.notebooks.len() >= MAX_NOTEBOOKS {
                    return Err(at(format!("more than {MAX_NOTEBOOKS} notebooks")));
                }
                let id = parse_u64(fields[1], "notebook id")?;
                claim_id(id, &mut seen_ids)?;
                let color_rgb = u32::from_str_radix(fields[2], 16)
                    .map_err(|_| at(format!("bad color {:?}", fields[2])))?;
                let name = unescape(fields[3])?;
                check_len("notebook name", &name, MAX_SHORT_FIELD_BYTES)
                    .map_err(|e| at(e.to_string()))?;
                store.notebooks.push(Notebook {
                    id,
                    name,
                    color_rgb,
                });
            }
            "note" if fields.len() == 10 => {
                if store.notes.len() >= MAX_NOTES {
                    return Err(at(format!("more than {MAX_NOTES} notes")));
                }
                let id = parse_u64(fields[1], "note id")?;
                claim_id(id, &mut seen_ids)?;
                let notebook_id = if fields[2] == "-" {
                    None
                } else {
                    Some(parse_u64(fields[2], "notebook ref")?)
                };
                // v1: comma-joined tags. v2: exact `note-tag`
                // records follow; the joined field is ignored.
                let mut tags: Vec<String> = if version2 {
                    Vec::new()
                } else {
                    // Sentinel past the cap: a comma-flooded
                    // field must not materialise millions of
                    // tag strings before the cap check below.
                    unescape(fields[8])?
                        .split(',')
                        .map(normalize_tag)
                        .filter(|t| !t.is_empty())
                        .take(MAX_TAGS_PER_RECORD + 1)
                        .collect()
                };
                if tags.len() > MAX_TAGS_PER_RECORD {
                    return Err(at(format!(
                        "more than {MAX_TAGS_PER_RECORD} tags on note {id}"
                    )));
                }
                for tag in &tags {
                    check_len("tag", tag, MAX_SHORT_FIELD_BYTES).map_err(|e| at(e.to_string()))?;
                }
                tags.sort();
                tags.dedup();
                let title = unescape(fields[9])?;
                check_len("note title", &title, MAX_SHORT_FIELD_BYTES)
                    .map_err(|e| at(e.to_string()))?;
                note_index.insert(id, store.notes.len());
                store.notes.push(Note {
                    id,
                    notebook_id,
                    pinned: parse_flag(fields[3])?,
                    archived: parse_flag(fields[4])?,
                    trashed: parse_flag(fields[5])?,
                    created_at: parse_i64(fields[6], "created_at")?,
                    updated_at: parse_i64(fields[7], "updated_at")?,
                    tags,
                    title,
                    body: String::new(),
                    attachments: Vec::new(),
                    reminder: None,
                });
            }
            "body" if fields.len() == 3 => {
                let id = parse_u64(fields[1], "body note id")?;
                if !seen_body.insert(id) {
                    return Err(at(format!("duplicate body record for note {id}")));
                }
                let body = unescape(fields[2])?;
                check_len("note body", &body, MAX_BODY_BYTES).map_err(|e| at(e.to_string()))?;
                let idx = *note_index
                    .get(&id)
                    .ok_or_else(|| at(format!("body for unknown note {id}")))?;
                store.notes[idx].body = body;
            }
            "attachment" if fields.len() == 8 => {
                attachment_total += 1;
                if attachment_total > MAX_ATTACHMENTS_TOTAL {
                    return Err(at(format!("more than {MAX_ATTACHMENTS_TOTAL} attachments")));
                }
                let note_id = parse_u64(fields[1], "attachment note id")?;
                let att_id = parse_u64(fields[2], "attachment id")?;
                claim_id(att_id, &mut seen_ids)?;
                let size_bytes = parse_u64(fields[3], "attachment size")?;
                if size_bytes > MAX_ATTACHMENT_SIZE_BYTES {
                    return Err(at(format!(
                        "attachment size exceeds {MAX_ATTACHMENT_SIZE_BYTES} bytes"
                    )));
                }
                let mime = unescape(fields[4])?;
                if !valid_mime(&mime) {
                    return Err(at(format!("bad attachment mime {mime:?}")));
                }
                let sha = unescape(fields[5])?;
                let sha256_hex = if sha == "-" {
                    None
                } else if valid_sha256_hex(&sha) {
                    Some(sha)
                } else {
                    return Err(at("bad attachment sha256".into()));
                };
                let file_name = unescape(fields[6])?;
                if !valid_file_name(&file_name) {
                    return Err(at(format!("bad attachment file name {file_name:?}")));
                }
                let relative_path = unescape(fields[7])?;
                if !valid_recorded_rel_path(&relative_path) {
                    return Err(at(format!(
                        "unsafe attachment relative path {relative_path:?}"
                    )));
                }
                let idx = *note_index
                    .get(&note_id)
                    .ok_or_else(|| at(format!("attachment for unknown note {note_id}")))?;
                if store.notes[idx].attachments.len() >= MAX_ATTACHMENTS_PER_NOTE {
                    return Err(at(format!(
                        "more than {MAX_ATTACHMENTS_PER_NOTE} attachments on note {note_id}"
                    )));
                }
                store.notes[idx].attachments.push(Attachment {
                    id: att_id,
                    size_bytes,
                    mime,
                    sha256_hex,
                    file_name,
                    relative_path,
                });
            }
            "note-reminder" if fields.len() == 4 || fields.len() == 5 => {
                let id = parse_u64(fields[1], "note-reminder note id")?;
                let due = parse_i64(fields[2], "reminder_at")?;
                if !valid_reminder_at(due) {
                    return Err(at(format!("reminder_at out of range for note {id}")));
                }
                let done = parse_flag(fields[3])?;
                let idx = *note_index
                    .get(&id)
                    .ok_or_else(|| at(format!("note-reminder for unknown note {id}")))?;
                if store.notes[idx].reminder.is_some() {
                    return Err(at(format!("duplicate note-reminder record for note {id}")));
                }
                let repeat = if fields.len() == 5 {
                    Some(
                        ReminderRepeat::decode(fields[4])
                            .filter(|rep| rep.is_valid(due))
                            .ok_or_else(|| at(format!("bad reminder repeat for note {id}")))?,
                    )
                } else {
                    None
                };
                store.notes[idx].reminder = Some(Reminder {
                    at: due,
                    done,
                    repeat,
                });
            }
            "note-tag" if fields.len() == 3 => {
                let id = parse_u64(fields[1], "note-tag note id")?;
                let tag = unescape(fields[2])?;
                check_len("tag", &tag, MAX_SHORT_FIELD_BYTES).map_err(|e| at(e.to_string()))?;
                let idx = *note_index
                    .get(&id)
                    .ok_or_else(|| at(format!("note-tag for unknown note {id}")))?;
                let note = &mut store.notes[idx];
                // Tags stay sorted as records load; binary
                // search finds the duplicate/insertion point
                // instead of a linear scan plus a full sort
                // per tag record. A duplicate at the cap is
                // still accepted (skipped), as before.
                if let Err(pos) = note.tags.binary_search(&tag) {
                    if note.tags.len() >= MAX_TAGS_PER_RECORD {
                        return Err(at(format!(
                            "more than {MAX_TAGS_PER_RECORD} tags on note {id}"
                        )));
                    }
                    note.tags.insert(pos, tag);
                }
            }
            "revision" if fields.len() == 7 => {
                if store.revisions.len() >= MAX_REVISIONS {
                    return Err(at(format!("more than {MAX_REVISIONS} revisions")));
                }
                let id = parse_u64(fields[1], "revision id")?;
                claim_id(id, &mut seen_ids)?;
                let notebook_id = if fields[4] == "-" {
                    None
                } else {
                    Some(parse_u64(fields[4], "revision notebook ref")?)
                };
                let title = unescape(fields[5])?;
                check_len("revision title", &title, MAX_SHORT_FIELD_BYTES)
                    .map_err(|e| at(e.to_string()))?;
                let body = unescape(fields[6])?;
                check_len("revision body", &body, MAX_BODY_BYTES).map_err(|e| at(e.to_string()))?;
                revision_index.insert(id, store.revisions.len());
                store.revisions.push(NoteRevision {
                    id,
                    note_id: parse_u64(fields[2], "revision note ref")?,
                    saved_at: parse_i64(fields[3], "revision saved_at")?,
                    notebook_id,
                    title,
                    body,
                    tags: Vec::new(),
                    attachments: Vec::new(),
                    label: None,
                    pinned: false,
                });
            }
            "revision-tag" if fields.len() == 3 => {
                let id = parse_u64(fields[1], "revision-tag revision id")?;
                let tag = unescape(fields[2])?;
                check_len("tag", &tag, MAX_SHORT_FIELD_BYTES).map_err(|e| at(e.to_string()))?;
                let idx = *revision_index
                    .get(&id)
                    .ok_or_else(|| at(format!("revision-tag for unknown revision {id}")))?;
                let revision = &mut store.revisions[idx];
                if let Err(pos) = revision.tags.binary_search(&tag) {
                    if revision.tags.len() >= MAX_TAGS_PER_RECORD {
                        return Err(at(format!(
                            "more than {MAX_TAGS_PER_RECORD} tags on revision {id}"
                        )));
                    }
                    revision.tags.insert(pos, tag);
                }
            }
            "revision-attachment" if fields.len() == 8 => {
                attachment_total += 1;
                if attachment_total > MAX_ATTACHMENTS_TOTAL {
                    return Err(at(format!("more than {MAX_ATTACHMENTS_TOTAL} attachments")));
                }
                let revision_id = parse_u64(fields[1], "revision-attachment revision id")?;
                // Not claim_id: the same file record legitimately
                // appears in many revisions. It must still be a
                // plausible id, unique within this revision.
                let att_id = parse_u64(fields[2], "revision attachment id")?;
                if att_id == 0 || att_id > u64::MAX - 1_000_000 {
                    return Err(at(format!("revision attachment id out of range {att_id}")));
                }
                let size_bytes = parse_u64(fields[3], "revision attachment size")?;
                if size_bytes > MAX_ATTACHMENT_SIZE_BYTES {
                    return Err(at(format!(
                        "revision attachment size exceeds {MAX_ATTACHMENT_SIZE_BYTES} bytes"
                    )));
                }
                let mime = unescape(fields[4])?;
                if !valid_mime(&mime) {
                    return Err(at(format!("bad revision attachment mime {mime:?}")));
                }
                let sha = unescape(fields[5])?;
                let sha256_hex = if sha == "-" {
                    None
                } else if valid_sha256_hex(&sha) {
                    Some(sha)
                } else {
                    return Err(at("bad revision attachment sha256".into()));
                };
                let file_name = unescape(fields[6])?;
                if !valid_file_name(&file_name) {
                    return Err(at(format!(
                        "bad revision attachment file name {file_name:?}"
                    )));
                }
                let relative_path = unescape(fields[7])?;
                if !valid_recorded_rel_path(&relative_path) {
                    return Err(at(format!(
                        "unsafe revision attachment relative path {relative_path:?}"
                    )));
                }
                let idx = *revision_index.get(&revision_id).ok_or_else(|| {
                    at(format!(
                        "revision-attachment for unknown revision {revision_id}"
                    ))
                })?;
                let revision = &mut store.revisions[idx];
                if revision.attachments.iter().any(|a| a.id == att_id) {
                    return Err(at(format!(
                        "duplicate attachment {att_id} on revision {revision_id}"
                    )));
                }
                if revision.attachments.len() >= MAX_ATTACHMENTS_PER_NOTE {
                    return Err(at(format!(
                        "more than {MAX_ATTACHMENTS_PER_NOTE} attachments on revision {revision_id}"
                    )));
                }
                revision.attachments.push(Attachment {
                    id: att_id,
                    size_bytes,
                    mime,
                    sha256_hex,
                    file_name,
                    relative_path,
                });
            }
            "revision-meta" if fields.len() == 4 => {
                let id = parse_u64(fields[1], "revision-meta revision id")?;
                if !seen_revision_meta.insert(id) {
                    return Err(at(format!(
                        "duplicate revision-meta record for revision {id}"
                    )));
                }
                let idx = *revision_index
                    .get(&id)
                    .ok_or_else(|| at(format!("revision-meta for unknown revision {id}")))?;
                let label = unescape(fields[3])?;
                check_len("revision label", &label, MAX_SHORT_FIELD_BYTES)
                    .map_err(|e| at(e.to_string()))?;
                let revision = &mut store.revisions[idx];
                revision.pinned = parse_flag(fields[2])?;
                revision.label = (label != "-").then_some(label);
            }
            other => return Err(at(format!("unknown or malformed record {other:?}"))),
        }
    }

    if !have_next_id {
        return Err(fmt_err("missing next-id record"));
    }
    // The serializer writes exactly one body record per note; a
    // note without one is a truncated/corrupt file, not an empty
    // note. Loading it as empty would let the next autosave make
    // the loss permanent and invisible.
    for note in &store.notes {
        if !seen_body.contains(&note.id) {
            return Err(fmt_err(format!("missing body record for note {}", note.id)));
        }
    }
    // Referential integrity + next_id must stay ahead of every id.
    let notebook_ids: HashSet<Id> = store.notebooks.iter().map(|n| n.id).collect();
    for note in &store.notes {
        if let Some(nb) = note.notebook_id {
            if !notebook_ids.contains(&nb) {
                return Err(fmt_err(format!(
                    "note {} references missing notebook {nb}",
                    note.id
                )));
            }
        }
    }
    // Revisions must belong to a real note (and notebook, if set),
    // or history would point at content that no longer exists.
    let note_ids: HashSet<Id> = store.notes.iter().map(|n| n.id).collect();
    for revision in &store.revisions {
        if !note_ids.contains(&revision.note_id) {
            return Err(fmt_err(format!(
                "revision {} references missing note {}",
                revision.id, revision.note_id
            )));
        }
        if let Some(nb) = revision.notebook_id {
            if !notebook_ids.contains(&nb) {
                return Err(fmt_err(format!(
                    "revision {} references missing notebook {nb}",
                    revision.id
                )));
            }
        }
    }
    if let Some(max_id) = seen_ids.iter().max() {
        if store.next_id <= *max_id {
            return Err(fmt_err("next-id is not ahead of existing ids"));
        }
    }
    validate_revision_attachment_ids(&store)?;
    Ok(store)
}

/// Revision attachment ids are the one id class that may repeat
/// (the same file record snapshotted into many revisions of the
/// *same* note), so they never claimed a global id on load. They
/// must still be identities the allocator once issued to that
/// note: below `next_id`, never equal to a notebook/note/revision
/// id, never another note's attachment id, and never shared by
/// revisions of two different notes. Anything else loads today
/// and then bricks the store: restoring the revision copies the
/// colliding id onto a live note, after which every save refuses
/// a duplicate id. Reject at load, and mirror in save validation
/// so an in-memory store is never written unloadable.
fn validate_revision_attachment_ids(store: &Store) -> Result<()> {
    let mut record_ids: HashSet<Id> = HashSet::new();
    record_ids.extend(store.notebooks.iter().map(|n| n.id));
    record_ids.extend(store.notes.iter().map(|n| n.id));
    record_ids.extend(store.revisions.iter().map(|r| r.id));
    let mut note_att_owner: HashMap<Id, Id> = HashMap::new();
    for note in &store.notes {
        for att in &note.attachments {
            note_att_owner.insert(att.id, note.id);
        }
    }
    let mut revision_att_owner: HashMap<Id, Id> = HashMap::new();
    for revision in &store.revisions {
        for att in &revision.attachments {
            if att.id >= store.next_id
                || record_ids.contains(&att.id)
                || note_att_owner
                    .get(&att.id)
                    .is_some_and(|owner| *owner != revision.note_id)
                || revision_att_owner
                    .insert(att.id, revision.note_id)
                    .is_some_and(|owner| owner != revision.note_id)
            {
                return Err(fmt_err(format!(
                    "revision {} attachment id {} collides with another record",
                    revision.id, att.id
                )));
            }
        }
    }
    Ok(())
}

/// Refuse to write a store the loader would reject: in-memory
/// mutation paths (GUI typing, import, sync apply, model
/// callers) have no field caps of their own, and persisting a
/// record the loader rejects would brick the store file on next
/// launch. This mirrors every structural rule in
/// [`deserialize_store`] — field caps, attachment record
/// validity, reminder range, globally unique ids (revision
/// attachment ids may repeat across revisions, never within
/// one), referential integrity, and `next_id` ahead of every
/// id. The existing file is left untouched when this refuses.
fn validate_store_for_save(store: &Store) -> Result<()> {
    if store.notebooks.len() > MAX_NOTEBOOKS
        || store.notes.len() > MAX_NOTES
        || store.revisions.len() > MAX_REVISIONS
    {
        return Err(fmt_err("store record count over cap; refusing to save"));
    }
    if store.next_id == 0 || store.next_id > u64::MAX - 1_000_000 {
        return Err(fmt_err("next-id out of range; refusing to save"));
    }
    let mut seen_ids: HashSet<Id> = HashSet::new();
    let mut claim = |id: Id| -> Result<()> {
        if id == 0 || id > u64::MAX - 1_000_000 || !seen_ids.insert(id) {
            return Err(fmt_err(format!(
                "duplicate or out-of-range id {id}; refusing to save"
            )));
        }
        Ok(())
    };
    let check_attachment = |att: &Attachment| -> Result<()> {
        if att.size_bytes > MAX_ATTACHMENT_SIZE_BYTES
            || !valid_mime(&att.mime)
            || att
                .sha256_hex
                .as_deref()
                .is_some_and(|h| !valid_sha256_hex(h))
            || !valid_file_name(&att.file_name)
            || !valid_recorded_rel_path(&att.relative_path)
        {
            return Err(fmt_err(
                "invalid attachment record; refusing to save a store the loader would reject",
            ));
        }
        Ok(())
    };
    let mut attachments = 0usize;
    for nb in &store.notebooks {
        claim(nb.id)?;
        check_len("notebook name", &nb.name, MAX_SHORT_FIELD_BYTES)?;
    }
    let notebook_ids: HashSet<Id> = store.notebooks.iter().map(|n| n.id).collect();
    for note in &store.notes {
        claim(note.id)?;
        if note
            .notebook_id
            .is_some_and(|nb| !notebook_ids.contains(&nb))
        {
            return Err(fmt_err(format!(
                "note {} references missing notebook; refusing to save",
                note.id
            )));
        }
        if note.reminder.is_some_and(|r| {
            !valid_reminder_at(r.at) || r.repeat.is_some_and(|rep| !rep.is_valid(r.at))
        }) {
            return Err(fmt_err(
                "reminder out of range; refusing to save a store the loader would reject",
            ));
        }
        check_len("note title", &note.title, MAX_SHORT_FIELD_BYTES)?;
        check_len("note body", &note.body, MAX_BODY_BYTES)?;
        if note.tags.len() > MAX_TAGS_PER_RECORD
            || note.attachments.len() > MAX_ATTACHMENTS_PER_NOTE
        {
            return Err(fmt_err(
                "note tag/attachment count over cap; refusing to save",
            ));
        }
        for tag in &note.tags {
            check_len("tag", tag, MAX_SHORT_FIELD_BYTES)?;
        }
        attachments += note.attachments.len();
        for att in &note.attachments {
            claim(att.id)?;
            check_attachment(att)?;
        }
    }
    let note_ids: HashSet<Id> = store.notes.iter().map(|n| n.id).collect();
    for revision in &store.revisions {
        claim(revision.id)?;
        if !note_ids.contains(&revision.note_id) {
            return Err(fmt_err(format!(
                "revision {} references missing note; refusing to save",
                revision.id
            )));
        }
        if revision
            .notebook_id
            .is_some_and(|nb| !notebook_ids.contains(&nb))
        {
            return Err(fmt_err(format!(
                "revision {} references missing notebook; refusing to save",
                revision.id
            )));
        }
        check_len("revision title", &revision.title, MAX_SHORT_FIELD_BYTES)?;
        check_len("revision body", &revision.body, MAX_BODY_BYTES)?;
        if let Some(label) = &revision.label {
            check_len("revision label", label, MAX_SHORT_FIELD_BYTES)?;
        }
        if revision.tags.len() > MAX_TAGS_PER_RECORD
            || revision.attachments.len() > MAX_ATTACHMENTS_PER_NOTE
        {
            return Err(fmt_err(
                "revision tag/attachment count over cap; refusing to save",
            ));
        }
        for tag in &revision.tags {
            check_len("tag", tag, MAX_SHORT_FIELD_BYTES)?;
        }
        attachments += revision.attachments.len();
        let mut revision_att_ids: HashSet<Id> = HashSet::new();
        for att in &revision.attachments {
            if att.id == 0 || att.id > u64::MAX - 1_000_000 || !revision_att_ids.insert(att.id) {
                return Err(fmt_err(
                    "duplicate or out-of-range revision attachment id; refusing to save",
                ));
            }
            check_attachment(att)?;
        }
    }
    if attachments > MAX_ATTACHMENTS_TOTAL {
        return Err(fmt_err("attachment count over cap; refusing to save"));
    }
    if let Some(max_id) = seen_ids.iter().max() {
        if store.next_id <= *max_id {
            return Err(fmt_err(
                "next-id is not ahead of existing ids; refusing to save",
            ));
        }
    }
    validate_revision_attachment_ids(store)
        .map_err(|e| fmt_err(format!("{e}; refusing to save")))?;
    Ok(())
}

/// The aggregate caps a post-apply store must fit, as one
/// value so the projection check below can be pinned at
/// small caps in tests. Production always passes
/// [`STORE_CAPS`].
#[derive(Clone, Copy)]
pub(crate) struct StoreCaps {
    pub(crate) notebooks: usize,
    pub(crate) notes: usize,
    pub(crate) revisions: usize,
    pub(crate) attachments: usize,
    pub(crate) bytes: u64,
}

pub(crate) const STORE_CAPS: StoreCaps = StoreCaps {
    notebooks: MAX_NOTEBOOKS,
    notes: MAX_NOTES,
    revisions: MAX_REVISIONS,
    attachments: MAX_ATTACHMENTS_TOTAL,
    bytes: MAX_STORE_BYTES,
};

/// Does `store` fit every aggregate store cap — notebooks,
/// notes, revisions, attachments (note + revision records,
/// as the loader counts them), and serialized bytes (exact,
/// via [`serialize_store`], not an estimate)? Callers that
/// apply untrusted input (folder sync, ENEX import) run
/// this on a clone they have already applied the input to,
/// so the projection is the actual post-apply state:
/// snapshot revisions a pull creates (and any prune /
/// identical-to-latest no-op), attachments a replacement
/// removes as well as adds, notebooks reused vs created,
/// deletes that only trash, and conflict copies that
/// dedupe away are all counted exactly as they land,
/// instead of an existing-plus-incoming sum that both
/// undercounts (snapshot revisions/bytes, a new notebook)
/// and over-refuses benign updates at a cap. The error
/// names the first cap exceeded, with both counts.
pub(crate) fn check_store_fits(store: &Store) -> std::result::Result<(), String> {
    check_store_fits_with(store, &STORE_CAPS)
}

fn check_store_fits_with(store: &Store, caps: &StoreCaps) -> std::result::Result<(), String> {
    let over = |what: &str, count: usize, cap: usize| -> std::result::Result<(), String> {
        if count > cap {
            Err(format!("{count} {what} over the {cap} cap"))
        } else {
            Ok(())
        }
    };
    over("notebooks", store.notebooks.len(), caps.notebooks)?;
    over("notes", store.notes.len(), caps.notes)?;
    over("revisions", store.revisions.len(), caps.revisions)?;
    let attachments = store
        .notes
        .iter()
        .map(|n| n.attachments.len())
        .chain(store.revisions.iter().map(|r| r.attachments.len()))
        .fold(0usize, usize::saturating_add);
    over("attachments", attachments, caps.attachments)?;
    // Serialized last: an over-count store never pays for
    // (or allocates) its serialized form.
    let bytes = serialize_store(store).len() as u64;
    if bytes > caps.bytes {
        return Err(format!(
            "{bytes} serialized store bytes over the {} cap",
            caps.bytes
        ));
    }
    Ok(())
}

/// Atomic private save: write a uniquely-named temp file in the
/// same directory with `create_new` + 0600 (Unix), fsync it,
/// rename over `<path>` (rename replaces a planted symlink at
/// the destination instead of following it), then fsync the
/// parent directory. The predictable `<path>.tmp` name is never
/// used, so a planted temp symlink cannot redirect the write.
pub fn save_store(store: &Store, path: &Path) -> Result<()> {
    validate_store_for_save(store)?;
    let bytes = serialize_store(store);
    if bytes.len() as u64 > MAX_STORE_BYTES {
        return Err(fmt_err(format!(
            "store exceeds {MAX_STORE_BYTES} bytes; refusing to save"
        )));
    }
    atomic_write_private(path, bytes.as_bytes())
}

/// The atomic private write behind [`save_store`], shared with
/// the prefs sidecar (`crate::prefs`).
pub(crate) fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            std::fs::create_dir_all(parent)?;
            parent.to_path_buf()
        }
        _ => PathBuf::from("."),
    };
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".into());
    let mut last_err = None;
    for _ in 0..64 {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = parent.join(format!(
            ".{file_name}.tmp-{}-{nanos}-{n}",
            std::process::id()
        ));
        match create_new_private(&tmp) {
            Ok(mut f) => {
                let result = f.write_all(bytes).and_then(|()| f.sync_all());
                drop(f);
                if let Err(e) = result {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e.into());
                }
                if let Err(e) = std::fs::rename(&tmp, path) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e.into());
                }
                sync_parent_dir(path);
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(last_err
        .map(StoreError::Io)
        .unwrap_or_else(|| fmt_err("could not create a unique temp file")))
}

/// Bounded load: refuses non-regular files and anything over
/// [`MAX_STORE_BYTES`] before materialising it.
pub fn load_store(path: &Path) -> Result<Store> {
    let bytes = read_file_capped(path, MAX_STORE_BYTES, "store file")?;
    let text = String::from_utf8(bytes).map_err(|_| fmt_err("store file is not valid UTF-8"))?;
    deserialize_store(&text)
}

/// Open the store at `path`, creating an empty one only when
/// nothing is there. Anything already present — a corrupt or
/// truncated file, a directory, a dangling symlink, an
/// unreadable file — is an error and is left byte-for-byte
/// untouched: treating "cannot stat/load" as "absent" and
/// writing a fresh empty store over it would destroy the very
/// data the user needs to repair. (`Path::exists` returns
/// false on permission errors and dangling symlinks, so it
/// must not gate creation.) Returns the store and whether it
/// was newly created.
pub fn load_or_create_store(path: &Path) -> Result<(Store, bool)> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let store = Store::new();
            save_store(&store, path)?;
            Ok((store, true))
        }
        Err(e) => Err(StoreError::Io(e)),
        Ok(_) => Ok((load_store(path)?, false)),
    }
}

// ----- markdown import / export -----

/// Filesystem-safe slug for a note title.
pub fn slugify(title: &str) -> String {
    let mut slug = String::new();
    let mut slug_chars = 0usize;
    let mut last_dash = true; // suppress leading dash
    for ch in title.chars() {
        if ch.is_alphanumeric() {
            for lower in ch.to_lowercase() {
                slug.push(lower);
                slug_chars += 1;
            }
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            slug_chars += 1;
            last_dash = true;
        }
        // Tracked count instead of recounting the slug per
        // title character.
        if slug_chars >= 60 {
            break;
        }
    }
    let slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        "untitled-note".into()
    } else {
        slug
    }
}

/// YAML double-quoted scalar. Escapes everything that could break
/// the one-key-per-line front matter (quotes, backslashes,
/// newlines and other control characters), so a hostile or odd
/// title/tag can never inject extra front-matter keys.
fn yaml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn yaml_unquote(s: &str) -> String {
    let s = s.trim();
    if s.len() < 2 || !s.starts_with('"') || !s.ends_with('"') {
        return s.to_string();
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                    Some(c) => out.push(c),
                    None => {
                        out.push_str("\\u");
                        out.push_str(&hex);
                    }
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Split a YAML flow sequence body on commas that are not inside
/// double quotes (exported tags are quoted, so a tag may itself
/// contain commas/brackets). Backslash escapes inside quotes are
/// kept verbatim for `yaml_unquote`.
fn split_flow_items(inner: &str) -> Vec<String> {
    // Cap items as they are produced: a front-matter line
    // of millions of `a,a,a,...` built every tag String
    // before the 256-tag truncation ran. One sentinel past
    // the cap keeps truncation detectable by callers.
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if in_quotes => {
                cur.push(ch);
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            ',' if !in_quotes => {
                items.push(std::mem::take(&mut cur));
                if items.len() > MAX_TAGS_PER_RECORD {
                    return items;
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.trim().is_empty() || !items.is_empty() {
        items.push(cur);
    }
    items
}

/// RFC 3339 UTC timestamp (`2026-12-17T15:04:05Z`) from Unix
/// seconds, for human-readable front matter alongside the epoch
/// fields the importer round-trips.
fn rfc3339_utc(unix: i64) -> String {
    let secs = unix.rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        crate::civil_date(unix),
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// One note as a markdown document with front matter. The body
/// is written verbatim, so checklist items (`- [ ]` / `- [x]`)
/// and `[[wiki links]]` survive export unchanged and re-import
/// as the same markdown source.
pub fn export_note_markdown(store: &Store, note: &Note) -> String {
    let notebook_name = note
        .notebook_id
        .and_then(|id| store.notebook(id))
        .map(|nb| nb.name.as_str());
    export_note_markdown_named(note, notebook_name)
}

/// [`export_note_markdown`] with the notebook name already
/// resolved (batch export indexes names once instead of
/// scanning notebooks per note).
fn export_note_markdown_named(note: &Note, notebook_name: Option<&str>) -> String {
    let mut out = String::from("---\n");
    out.push_str(&format!("title: {}\n", yaml_quote(note.display_title())));
    if let Some(name) = notebook_name {
        out.push_str(&format!("notebook: {}\n", yaml_quote(name)));
    }
    if !note.tags.is_empty() {
        let tags: Vec<String> = note.tags.iter().map(|t| yaml_quote(t)).collect();
        out.push_str(&format!("tags: [{}]\n", tags.join(", ")));
    }
    out.push_str(&format!("pinned: {}\n", note.pinned));
    if let Some(r) = note.reminder {
        out.push_str(&format!("reminder_at: {}\n", r.at));
        out.push_str(&format!("reminder: {}\n", yaml_quote(&rfc3339_utc(r.at))));
        out.push_str(&format!("reminder_done: {}\n", r.done));
        if let Some(rep) = r.repeat {
            out.push_str(&format!("reminder_repeat: {}\n", rep.encode()));
        }
    }
    out.push_str(&format!("archived: {}\n", note.archived));
    out.push_str(&format!("created_at: {}\n", note.created_at));
    out.push_str(&format!(
        "created: {}\n",
        yaml_quote(&rfc3339_utc(note.created_at))
    ));
    out.push_str(&format!("updated_at: {}\n", note.updated_at));
    out.push_str(&format!(
        "updated: {}\n",
        yaml_quote(&rfc3339_utc(note.updated_at))
    ));
    for att in &note.attachments {
        out.push_str(&format!(
            "attachment: {} ({} bytes, {})\n",
            yaml_quote(&att.relative_path),
            att.size_bytes,
            att.mime
        ));
    }
    out.push_str("---\n\n");
    out.push_str(&note.body);
    if !note.body.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Parsed import result, ready to insert into a store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedNote {
    pub title: String,
    pub body: String,
    pub notebook_name: Option<String>,
    pub tags: Vec<String>,
    pub pinned: bool,
    pub archived: bool,
    /// Front-matter timestamps, when present and sane. `None`
    /// (plain markdown, or a bogus value) means the import time
    /// is used, as before.
    pub created_at: Option<i64>,
    pub updated_at: Option<i64>,
    /// Attachment records from `attachment:` front-matter lines
    /// (the form [`export_note_markdown`] writes). Files are
    /// copied/registered by
    /// [`import_markdown_dir_with_attachments`]; a plain
    /// [`import_into`] registers the metadata only.
    pub attachments: Vec<ImportedAttachment>,
    /// Reminder from `reminder_at`/`reminder` + `reminder_done`
    /// front matter, when present and in range.
    pub reminder: Option<Reminder>,
}

/// One `attachment:` front-matter record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedAttachment {
    pub relative_path: String,
    pub size_bytes: u64,
    pub mime: String,
}

/// Parse `"path" (123 bytes, image/png)` (exporter form).
/// Anything else is `None` — a malformed line never invents an
/// attachment.
fn parse_attachment_line(value: &str) -> Option<ImportedAttachment> {
    let value = value.trim();
    if !value.starts_with('"') {
        return None;
    }
    let mut end = None;
    let mut chars = value.char_indices().skip(1);
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '"' => {
                end = Some(i);
                break;
            }
            _ => {}
        }
    }
    let end = end?;
    let relative_path = yaml_unquote(&value[..=end]);
    if relative_path.is_empty() {
        return None;
    }
    let rest = value[end + 1..]
        .trim()
        .strip_prefix('(')?
        .strip_suffix(')')?;
    let (size, mime) = rest.split_once(',')?;
    let size_bytes: u64 = size.trim().strip_suffix(" bytes")?.trim().parse().ok()?;
    let mime = mime.trim();
    // Strict token/token: the exporter writes mime back into
    // front matter unquoted, so anything else is malformed.
    let mime_ok = mime.split_once('/').is_some_and(|(a, b)| {
        !a.is_empty()
            && !b.is_empty()
            && !b.contains('/')
            && mime
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "!#$&^_.+-/".contains(c))
    });
    if !mime_ok {
        return None;
    }
    Some(ImportedAttachment {
        relative_path,
        size_bytes,
        mime: mime.to_string(),
    })
}

/// Sane imported-timestamp ceiling: 9999-12-31T23:59:59Z, the
/// last instant the exporter's RFC 3339 form can name. A
/// front-matter epoch past it is bogus/hostile, not a date.
const MAX_IMPORTED_AT: i64 = 253_402_300_799;

/// Parse an RFC 3339 UTC timestamp (`2023-11-14T22:13:20Z`,
/// optional fractional seconds) to Unix seconds. Only the `Z`
/// form our own exporter writes, with a real calendar day and
/// in-range clock fields; anything else is `None`. Field
/// widths are exact so a hostile year cannot overflow the
/// civil-date arithmetic.
fn parse_rfc3339_utc(s: &str) -> Option<i64> {
    let s = yaml_unquote(s);
    let (date, time) = s.split_once('T')?;
    let time = time.strip_suffix('Z')?;
    let time = time.split('.').next()?;
    let digits = |part: &str, width: usize| -> Option<i64> {
        (part.len() == width && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse().ok())?
    };
    let mut d = date.split('-');
    let (year, month, day) = (
        digits(d.next()?, 4)?,
        digits(d.next()?, 2)?,
        digits(d.next()?, 2)?,
    );
    if d.next().is_some() || !(1970..=9999).contains(&year) {
        return None;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if !(1..=days_in_month).contains(&day) {
        return None;
    }
    let mut t = time.split(':');
    let (hh, mm, ss) = (
        digits(t.next()?, 2)?,
        digits(t.next()?, 2)?,
        digits(t.next()?, 2)?,
    );
    if t.next().is_some() || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days since the epoch; year/month/day validated above.
    let days = foundation::time::days_from_civil(year, month as u32, day as u32);
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// A front-matter timestamp: epoch seconds, sane range only.
fn parse_epoch(s: &str) -> Option<i64> {
    s.parse::<i64>()
        .ok()
        .filter(|v| (0..=MAX_IMPORTED_AT).contains(v))
}

pub fn parse_imported_markdown(text: &str, fallback_title: &str) -> ImportedNote {
    let mut title: Option<String> = None;
    let mut notebook_name = None;
    let mut tags: Vec<String> = Vec::new();
    let mut pinned = false;
    let mut archived = false;
    let mut reminder_at: Option<i64> = None;
    let mut reminder_done = false;
    let mut reminder_repeat: Option<ReminderRepeat> = None;
    let mut created_at = None;
    let mut updated_at = None;
    let mut attachments: Vec<ImportedAttachment> = Vec::new();
    // First record per relative path wins; indexed so a
    // front-matter block full of attachment lines (cap
    // MAX_ATTACHMENTS_PER_NOTE) is not a quadratic scan.
    let mut attachment_paths: HashSet<String> = HashSet::new();
    let mut body = text;

    if let Some(rest) = text
        .strip_prefix("---\n")
        .or_else(|| text.strip_prefix("---\r\n"))
    {
        if let Some(end) = rest.find("\n---") {
            let (front, after) = rest.split_at(end);
            for line in front.lines() {
                let Some((key, value)) = line.split_once(':') else {
                    continue;
                };
                let value = value.trim();
                match key.trim() {
                    "title" => title = Some(yaml_unquote(value)),
                    "notebook" => notebook_name = Some(yaml_unquote(value)),
                    "tags" => {
                        let inner = value.trim_start_matches('[').trim_end_matches(']');
                        tags = split_flow_items(inner)
                            .iter()
                            .map(|t| normalize_tag(&yaml_unquote(t)))
                            .filter(|t| !t.is_empty())
                            .collect();
                    }
                    "pinned" => pinned = value == "true",
                    // Epoch authoritative, RFC 3339 fallback,
                    // range-checked like the store record: a
                    // bogus reminder is dropped, never invented.
                    "reminder_at" => {
                        reminder_at = parse_epoch(value)
                            .filter(|v| valid_reminder_at(*v))
                            .or(reminder_at)
                    }
                    "reminder" => {
                        reminder_at = reminder_at
                            .or_else(|| parse_rfc3339_utc(value).filter(|v| valid_reminder_at(*v)))
                    }
                    "reminder_done" => reminder_done = value == "true",
                    "reminder_repeat" => {
                        reminder_repeat = ReminderRepeat::decode(value.trim_matches('"'))
                    }
                    "archived" => archived = value == "true",
                    // Epoch fields are authoritative; the RFC
                    // 3339 `created`/`updated` pair (written by
                    // newer exporters) is the fallback.
                    "created_at" => created_at = parse_epoch(value).or(created_at),
                    "updated_at" => updated_at = parse_epoch(value).or(updated_at),
                    "created" => created_at = created_at.or_else(|| parse_rfc3339_utc(value)),
                    "updated" => updated_at = updated_at.or_else(|| parse_rfc3339_utc(value)),
                    "attachment" => {
                        if attachments.len() < MAX_ATTACHMENTS_PER_NOTE {
                            if let Some(att) = parse_attachment_line(value) {
                                // Unsafe/oversized records are kept
                                // here so import can report them as
                                // missing; import_into refuses to
                                // register them in the store.
                                if attachment_paths.insert(att.relative_path.clone()) {
                                    attachments.push(att);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            body = after
                .strip_prefix("\n---\n")
                .or_else(|| after.strip_prefix("\n---\r\n"))
                .or_else(|| after.strip_prefix("\n---"))
                .unwrap_or(after);
            body = body.strip_prefix('\n').unwrap_or(body);
        }
    }

    // Title fallback: first H1, then the caller's fallback (file
    // name). An H1 used as the title stays in the body; notes keep
    // their heading when re-exported.
    let title = title
        .filter(|t| !t.trim().is_empty())
        .or_else(|| {
            body.lines().find_map(|line| {
                line.trim()
                    .strip_prefix("# ")
                    .map(|h| h.trim().to_string())
                    .filter(|h| !h.is_empty())
            })
        })
        .unwrap_or_else(|| fallback_title.to_string());

    tags.sort();
    tags.dedup();
    tags.truncate(MAX_TAGS_PER_RECORD);
    // Short fields are capped at deserialize time; truncate on
    // import (char-boundary safe) so an imported note can always
    // be saved and reloaded instead of bricking the store.
    fn trunc_bytes(mut s: String, max: usize) -> String {
        if s.len() > max {
            let mut end = max;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            s.truncate(end);
        }
        s
    }
    let title = trunc_bytes(title, MAX_SHORT_FIELD_BYTES);
    let notebook_name = notebook_name.map(|n| trunc_bytes(n, MAX_SHORT_FIELD_BYTES));
    let tags: Vec<String> = tags
        .into_iter()
        .map(|t| trunc_bytes(t, MAX_SHORT_FIELD_BYTES))
        .collect();
    ImportedNote {
        title,
        body: body.to_string(),
        notebook_name,
        tags,
        pinned,
        archived,
        created_at,
        updated_at,
        attachments,
        reminder: reminder_at.map(|at| Reminder {
            at,
            done: reminder_done,
            repeat: reminder_repeat.filter(|rep| rep.is_valid(at)),
        }),
    }
}

/// Indexes for batch import, built once and maintained as
/// imports append: resolving each imported note's notebook
/// by scanning all notebooks, and its position by scanning
/// all notes, made batch import quadratic in library size
/// (Remy #2315 residual). First-match semantics are the
/// old scans': first notebook whose name matches
/// ASCII-case-insensitively (untrimmed query; a created
/// notebook is indexed under its trimmed stored name, so
/// an untrimmed repeat still misses and creates, exactly
/// as the scan did), and first note with an allocated id
/// (collision case). Valid only across appends: callers
/// must not delete/reorder notes or notebooks between
/// imports sharing one index.
pub(crate) struct ImportIndexes {
    notebook_by_folded_name: HashMap<String, Id>,
    first_pos_by_id: HashMap<Id, usize>,
}

impl ImportIndexes {
    pub(crate) fn new(store: &Store) -> Self {
        let mut notebook_by_folded_name = HashMap::with_capacity(store.notebooks.len());
        for notebook in &store.notebooks {
            notebook_by_folded_name
                .entry(notebook.name.to_ascii_lowercase())
                .or_insert(notebook.id);
        }
        let mut first_pos_by_id = HashMap::with_capacity(store.notes.len());
        for (position, note) in store.notes.iter().enumerate() {
            first_pos_by_id.entry(note.id).or_insert(position);
        }
        Self {
            notebook_by_folded_name,
            first_pos_by_id,
        }
    }

    /// First position of a note id, once imported/indexed.
    pub(crate) fn note_position(&self, id: Id) -> Option<usize> {
        self.first_pos_by_id.get(&id).copied()
    }
}

/// Insert an imported note, creating its notebook if needed.
///
/// Single-import cheap path: building batch
/// [`ImportIndexes`] here cloned and hashed every
/// notebook name and hashed every note id for one note
/// (allocation churn per call; a pub-API loop over a
/// large store paid it per note). One import instead
/// scans: first notebook whose name matches
/// ASCII-case-insensitively (exactly the folded-index
/// equality -- ASCII lowercasing preserves length and
/// non-ASCII bytes, so `eq_ignore_ascii_case` decides
/// the same pairs, untrimmed query included), and the
/// first position of the allocated id. Both scans are
/// allocation-free with early exit; batch callers keep
/// the shared indexes.
pub fn import_into(store: &mut Store, imported: ImportedNote, now: i64) -> Id {
    import_into_inner(store, imported, now, None)
}

/// [`import_into`] sharing batch [`ImportIndexes`].
pub(crate) fn import_into_indexed(
    store: &mut Store,
    imported: ImportedNote,
    now: i64,
    indexes: &mut ImportIndexes,
) -> Id {
    import_into_inner(store, imported, now, Some(indexes))
}

fn import_into_inner(
    store: &mut Store,
    imported: ImportedNote,
    now: i64,
    mut indexes: Option<&mut ImportIndexes>,
) -> Id {
    let notebook_id = match &imported.notebook_name {
        None => None,
        Some(name) => {
            let existing = match &indexes {
                Some(indexes) => indexes
                    .notebook_by_folded_name
                    .get(&name.to_ascii_lowercase())
                    .copied(),
                None => store
                    .notebooks
                    .iter()
                    .find(|nb| nb.name.eq_ignore_ascii_case(name))
                    .map(|nb| nb.id),
            };
            Some(match existing {
                Some(id) => id,
                None => {
                    let id = store.create_notebook(name, 0x64748b);
                    if let Some(indexes) = &mut indexes {
                        // `create_notebook` trims the stored
                        // name; index that form (first wins)
                        // so a trimmed query finds the first
                        // such notebook while an untrimmed
                        // query still misses, as the old scan
                        // behaved.
                        indexes
                            .notebook_by_folded_name
                            .entry(name.trim().to_ascii_lowercase())
                            .or_insert(id);
                    }
                    id
                }
            })
        }
    };
    // Notebook id is indexed or just created, so it is
    // known to exist; `create_note`'s existence rescan
    // per import is skipped.
    let id = store.create_note_indexed(&imported.title, &imported.body, notebook_id, now);
    // Address the note by first position for its id: on
    // an allocated-id collision (forged/stale `next_id`,
    // or `u64::MAX` saturation) the old id-based mutations
    // hit the FIRST note with that id, not the appended
    // one; the index preserves that exactly.
    let position = match &mut indexes {
        Some(indexes) => *indexes
            .first_pos_by_id
            .entry(id)
            .or_insert(store.notes.len() - 1),
        // First position of the allocated id: an earlier
        // note with the same id (collision) wins over the
        // appended one, exactly as the index resolved it.
        None => store
            .notes
            .iter()
            .position(|note| note.id == id)
            .unwrap_or(store.notes.len() - 1),
    };
    for tag in &imported.tags {
        store.add_tag_at(position, tag, now);
    }
    if let Some(r) = imported.reminder {
        store.notes[position].reminder = Some(r);
    }
    store.notes[position].pinned = imported.pinned;
    if imported.archived {
        // `Store::set_archived(true)` field effects.
        let note = &mut store.notes[position];
        note.archived = true;
        note.trashed = false;
        note.updated_at = now;
    }
    // Register attachment metadata (files themselves are copied
    // by import_markdown_dir_with_attachments; hash is filled
    // there from the copied bytes).
    for att in &imported.attachments {
        if !valid_recorded_rel_path(&att.relative_path)
            || att.size_bytes > MAX_ATTACHMENT_SIZE_BYTES
            || !valid_mime(&att.mime)
        {
            continue; // never register an unsafe attachment record
        }
        let file_name = att
            .relative_path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&att.relative_path);
        if !valid_file_name(file_name) {
            continue;
        }
        if let Some(att_id) = store.add_attachment_at(
            position,
            file_name,
            att.size_bytes,
            None,
            &att.relative_path,
            now,
        ) {
            if let Some(rec) = store.notes[position]
                .attachments
                .iter_mut()
                .find(|a| a.id == att_id)
            {
                rec.mime = att.mime.clone();
            }
        }
    }
    // Restore the exported timestamps last, after the mutations
    // above bumped `updated_at` to the import time. A lone
    // created/updated fills the other; updated never precedes
    // created.
    if imported.created_at.is_some() || imported.updated_at.is_some() {
        let created = imported.created_at.or(imported.updated_at).unwrap();
        let updated = imported.updated_at.unwrap_or(created).max(created);
        let note = &mut store.notes[position];
        note.created_at = created;
        note.updated_at = updated;
    }
    id
}

/// Write one note's markdown into `dir` as `<slug>.md`,
/// suffixing `-2`, `-3`, … past both names used in this run and
/// anything already on disk (including a planted symlink, which
/// `create_new` refuses rather than follows). Files are private
/// (0600 on Unix) and fsynced; earlier exports are never
/// overwritten.
fn write_markdown_export(
    notebook_name: Option<&str>,
    dir: &Path,
    used: &mut HashSet<String>,
    note: &Note,
) -> Result<PathBuf> {
    let base = slugify(note.display_title());
    let bytes = export_note_markdown_named(note, notebook_name);
    let mut n = 1u64;
    loop {
        let name = if n == 1 {
            format!("{base}.md")
        } else {
            format!("{base}-{n}.md")
        };
        n += 1;
        if !used.insert(name.clone()) {
            continue;
        }
        let path = dir.join(&name);
        match write_new_private(&path, bytes.as_bytes()) {
            Ok(()) => return Ok(path),
            Err(StoreError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Export a single note beside the store (GUI Export action):
/// same never-overwrite, private-file rules as the bulk export.
/// Returns the path actually written.
pub fn export_note_markdown_to_new_file(store: &Store, note: &Note, dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    // One note needs one notebook name: first-match scan
    // with early exit instead of hashing every notebook
    // id into an index (batch exports keep the index).
    let notebook_name = note
        .notebook_id
        .and_then(|id| store.notebook(id))
        .map(|nb| nb.name.as_str());
    write_markdown_export(notebook_name, dir, &mut HashSet::new(), note)
}

fn export_notes_markdown<'a>(
    store: &Store,
    dir: &Path,
    notes: impl Iterator<Item = &'a Note>,
) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(dir)?;
    let notebook_names = store.notebook_name_index();
    let mut used: HashSet<String> = HashSet::new();
    let mut written = Vec::new();
    for note in notes {
        let notebook_name = note
            .notebook_id
            .and_then(|id| notebook_names.get(&id).copied());
        written.push(write_markdown_export(notebook_name, dir, &mut used, note)?);
    }
    Ok(written)
}

/// What an export-all run wrote: the note files, the attachment
/// files copied alongside them, and the attachment paths that
/// could not be copied (missing on disk, or an unsafe recorded
/// path). Missing attachments never abort the export — the notes
/// still export and the caller reports the gap honestly.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExportReport {
    pub notes: Vec<PathBuf>,
    pub attachments_copied: Vec<PathBuf>,
    pub attachments_missing: Vec<String>,
}

/// A recorded attachment path is only ever copied when it is a
/// plain relative path: no absolute paths, no `..` traversal out
/// of the attachment folder or the export folder.
pub(crate) fn safe_attachment_rel(path: &str) -> Option<PathBuf> {
    let p = Path::new(path);
    if path.is_empty() || p.is_absolute() {
        return None;
    }
    let mut out = PathBuf::new();
    for component in p.components() {
        match component {
            std::path::Component::Normal(part) => out.push(part),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

/// Copy `root/rel` to `dir/rel` symlink-safely: every source
/// component below `root` must be a real dir / regular file,
/// every destination component below `dir` is created as a real
/// directory or must already be one, and the destination file
/// is `create_new` private (0600) — an existing file or planted
/// symlink is never overwritten or followed. The copy is capped
/// at [`MAX_EXPORT_ATTACHMENT_BYTES`]; an oversized source is a
/// reported miss and leaves no partial destination.
fn copy_attachment_export(root: &Path, dir: &Path, rel: &Path) -> bool {
    // Validate + open the source without following symlinks.
    let mut src_path = root.to_path_buf();
    let mut comps = rel.components().peekable();
    while let Some(comp) = comps.next() {
        src_path.push(comp.as_os_str());
        let Ok(meta) = std::fs::symlink_metadata(&src_path) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        if comps.peek().is_some() {
            if !meta.is_dir() {
                return false;
            }
        } else if !meta.is_file() || meta.len() > MAX_EXPORT_ATTACHMENT_BYTES {
            return false;
        }
    }
    let Ok(mut src) = open_regular(&src_path, false) else {
        return false;
    };
    // A hardlink inside the store pointing outside it is
    // not a symlink and component checks cannot see it;
    // refuse multi-link sources (same invariant as ENEX
    // export).
    if has_multiple_links(&src) {
        return false;
    }
    // Create destination parents as real directories only.
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let mut dest_path = dir.to_path_buf();
    let mut comps = rel.components().peekable();
    while let Some(comp) = comps.next() {
        dest_path.push(comp.as_os_str());
        let last = comps.peek().is_none();
        match std::fs::symlink_metadata(&dest_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return false;
                }
                if last {
                    return false; // never overwrite
                }
                if !meta.is_dir() {
                    return false;
                }
            }
            Err(_) if !last => {
                if std::fs::create_dir(&dest_path).is_err() {
                    return false;
                }
            }
            Err(_) => {}
        }
    }
    let Ok(mut dest) = create_new_private(&dest_path) else {
        return false;
    };
    let copied = std::io::copy(
        &mut std::io::Read::by_ref(&mut src).take(MAX_EXPORT_ATTACHMENT_BYTES + 1),
        &mut dest,
    );
    let ok = matches!(copied, Ok(n) if n <= MAX_EXPORT_ATTACHMENT_BYTES) && dest.sync_all().is_ok();
    drop(dest);
    if !ok {
        let _ = std::fs::remove_file(&dest_path);
        return false;
    }
    sync_parent_dir(&dest_path);
    true
}

/// Export every non-trashed note to `<dir>/<slug>.md`, suffixing
/// `-2`, `-3`, … on slug collisions. Returns the written paths.
pub fn export_all_markdown(store: &Store, dir: &Path) -> Result<Vec<PathBuf>> {
    Ok(export_all_markdown_with_attachments(store, dir, None)?.notes)
}

/// Like [`export_all_markdown`], and when `source_root` (the
/// folder the store file lives in, so recorded
/// `attachments/…` paths resolve) is given, also copy each
/// exported note's attachment files to the same relative path
/// inside the export folder — so `![x](attachments/x.png)` in an
/// exported body still resolves. A file shared by several notes
/// is copied once; an already-existing destination is never
/// overwritten (counted as missing so the caller can say so).
pub fn export_all_markdown_with_attachments(
    store: &Store,
    dir: &Path,
    source_root: Option<&Path>,
) -> Result<ExportReport> {
    export_notes_with_attachments(
        store,
        dir,
        store.notes.iter().filter(|n| !n.trashed),
        source_root,
    )
}

/// Shared core of the attachment-copying exports: write each
/// note to `<dir>/<slug>.md` (slug-collision suffixed) and, when
/// `source_root` is given, copy its attachment files to the same
/// relative path inside `dir` under the safety rules documented
/// on [`export_all_markdown_with_attachments`].
fn export_notes_with_attachments<'a>(
    store: &Store,
    dir: &Path,
    notes: impl Iterator<Item = &'a Note>,
    source_root: Option<&Path>,
) -> Result<ExportReport> {
    std::fs::create_dir_all(dir)?;
    let mut report = ExportReport::default();
    let mut used: HashSet<String> = HashSet::new();
    let mut copied: HashSet<PathBuf> = HashSet::new();
    let mut attachment_count = 0usize;
    let mut attachment_total_bytes = 0u64;
    let notebook_names = store.notebook_name_index();
    for note in notes {
        let notebook_name = note
            .notebook_id
            .and_then(|id| notebook_names.get(&id).copied());
        let path = write_markdown_export(notebook_name, dir, &mut used, note)?;
        report.notes.push(path);
        let Some(root) = source_root else { continue };
        for att in &note.attachments {
            let Some(rel) = safe_attachment_rel(&att.relative_path) else {
                report.attachments_missing.push(att.relative_path.clone());
                continue;
            };
            if !copied.insert(rel.clone()) {
                continue; // shared attachment, already copied
            }
            // Aggregate budget (mirrors import): one export run
            // cannot copy unbounded attachment bytes; over-budget
            // files are reported missing, never silently dropped.
            attachment_count += 1;
            // Budget by actual bytes, not the recorded size:
            // records claiming 0 for 256 MiB files composed
            // into an unbounded export.
            let actual_bytes = std::fs::symlink_metadata(root.join(&rel))
                .map(|m| m.len())
                .unwrap_or(att.size_bytes);
            let budget_bytes = att.size_bytes.max(actual_bytes);
            if attachment_count > MAX_EXPORT_ATTACHMENTS_TOTAL
                || budget_bytes > MAX_EXPORT_ATTACHMENT_BYTES
                || attachment_total_bytes.saturating_add(budget_bytes)
                    > MAX_EXPORT_ATTACHMENT_TOTAL_BYTES
            {
                report.attachments_missing.push(att.relative_path.clone());
                continue;
            }
            attachment_total_bytes = attachment_total_bytes.saturating_add(budget_bytes);
            let dest = dir.join(&rel);
            let copied_ok = copy_attachment_export(root, dir, &rel);
            if copied_ok {
                report.attachments_copied.push(dest);
            } else {
                report.attachments_missing.push(att.relative_path.clone());
            }
        }
    }
    Ok(report)
}

/// Export every live note (neither archived nor trashed) to
/// `<dir>/<slug>.md`. Returns the written paths.
pub fn export_live_markdown(store: &Store, dir: &Path) -> Result<Vec<PathBuf>> {
    export_notes_markdown(
        store,
        dir,
        store.notes.iter().filter(|n| !n.trashed && !n.archived),
    )
}

/// Export the live notes of one notebook (archived/trashed notes
/// filed under it stay behind) to `<dir>/<slug>.md`. An unknown
/// notebook id exports nothing and writes no directory.
pub fn export_notebook_markdown(
    store: &Store,
    notebook_id: Id,
    dir: &Path,
) -> Result<Vec<PathBuf>> {
    if store.notebook(notebook_id).is_none() {
        return Ok(Vec::new());
    }
    export_notes_markdown(
        store,
        dir,
        store
            .notes
            .iter()
            .filter(|n| n.notebook_id == Some(notebook_id) && !n.trashed && !n.archived),
    )
}

/// Like [`export_notebook_markdown`] (live notes of one notebook;
/// unknown id exports nothing and writes no directory), and when
/// `source_root` is given, also copy each exported note's
/// attachment files alongside the markdown under the same safety
/// rules as [`export_all_markdown_with_attachments`]: shared
/// files copied once, existing destinations never overwritten,
/// missing or unsafe recorded paths reported by name in the
/// [`ExportReport`], never followed and never fatal. Notes in
/// other notebooks, and archived/trashed notes in this one,
/// contribute no attachments.
pub fn export_notebook_markdown_with_attachments(
    store: &Store,
    notebook_id: Id,
    dir: &Path,
    source_root: Option<&Path>,
) -> Result<ExportReport> {
    if store.notebook(notebook_id).is_none() {
        return Ok(ExportReport::default());
    }
    export_notes_with_attachments(
        store,
        dir,
        store
            .notes
            .iter()
            .filter(|n| n.notebook_id == Some(notebook_id) && !n.trashed && !n.archived),
        source_root,
    )
}

/// Collect the markdown files directly inside `dir`, sorted by
/// file name, with hostile-folder bounds enforced *before* any
/// note is imported (no partial import on a cap error): entry
/// count, file count, per-file and total bytes are capped, and
/// symlinked markdown files are refused — an import folder must
/// not pull note bodies from outside itself.
fn collect_import_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut entries = 0usize;
    let mut total_bytes = 0u64;
    for entry in std::fs::read_dir(dir)? {
        entries += 1;
        if entries > MAX_IMPORT_DIR_ENTRIES {
            return Err(fmt_err(format!(
                "import folder has more than {MAX_IMPORT_DIR_ENTRIES} entries"
            )));
        }
        let path = entry?.path();
        let is_md = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("md") || e.eq_ignore_ascii_case("markdown"))
            .unwrap_or(false);
        if !is_md {
            continue;
        }
        let meta = std::fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(fmt_err(format!(
                "refusing symlinked markdown file {}",
                path.display()
            )));
        }
        if !meta.is_file() {
            continue;
        }
        if meta.len() > MAX_IMPORT_MD_BYTES {
            return Err(fmt_err(format!(
                "markdown file {} exceeds {MAX_IMPORT_MD_BYTES} bytes",
                path.display()
            )));
        }
        total_bytes = total_bytes.saturating_add(meta.len());
        if total_bytes > MAX_IMPORT_MD_TOTAL_BYTES {
            return Err(fmt_err(format!(
                "import markdown exceeds {MAX_IMPORT_MD_TOTAL_BYTES} bytes total"
            )));
        }
        files.push(path);
        if files.len() > MAX_IMPORT_FILES {
            return Err(fmt_err(format!(
                "more than {MAX_IMPORT_FILES} markdown files to import"
            )));
        }
    }
    files.sort();
    Ok(files)
}

fn read_import_markdown(path: &Path) -> Result<String> {
    // Re-check at read time (the file may have been swapped for
    // a symlink since collection), then bounded-read.
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(fmt_err(format!(
            "refusing non-regular markdown file {}",
            path.display()
        )));
    }
    let bytes = read_file_capped_follow(path, MAX_IMPORT_MD_BYTES, "markdown file", false)?;
    String::from_utf8(bytes).map_err(|_| fmt_err("markdown file is not valid UTF-8"))
}

fn import_fallback_title(path: &Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Untitled note")
        .replace(['-', '_'], " ")
}

/// Import every `.md` / `.markdown` file directly inside `dir`
/// (sorted by file name for determinism). Returns imported ids.
/// Bounded and symlink-refusing: see [`collect_import_files`].
/// Refuse a whole-folder import up front when applying it
/// would push the store past a loader cap (notes, notebooks,
/// attachments, serialized bytes). Without this the import
/// mutated the store (and copied attachment files) and only
/// the subsequent save refused, leaving an unsavable in-memory
/// library. Nothing is inserted or copied when this errors.
fn check_import_fits(store: &Store, parsed: &[ImportedNote]) -> Result<()> {
    if store.notes.len() + parsed.len() > MAX_NOTES {
        return Err(fmt_err(format!(
            "import of {} notes would exceed the {MAX_NOTES}-note store cap; nothing imported",
            parsed.len()
        )));
    }
    // Existing names folded once: rescanning every notebook
    // per imported note was quadratic in library size.
    // ASCII-fold set membership is eq_ignore_ascii_case.
    let existing_notebooks: HashSet<String> = store
        .notebooks
        .iter()
        .map(|n| n.name.to_ascii_lowercase())
        .collect();
    let mut new_notebooks: HashSet<String> = HashSet::new();
    for imported in parsed {
        if let Some(name) = &imported.notebook_name {
            let folded = name.to_ascii_lowercase();
            if !existing_notebooks.contains(&folded) {
                new_notebooks.insert(folded);
            }
        }
    }
    if store.notebooks.len() + new_notebooks.len() > MAX_NOTEBOOKS {
        return Err(fmt_err(format!(
            "import would exceed the {MAX_NOTEBOOKS}-notebook store cap; nothing imported"
        )));
    }
    let existing_attachments: usize = store
        .notes
        .iter()
        .map(|n| n.attachments.len())
        .sum::<usize>()
        + store
            .revisions
            .iter()
            .map(|r| r.attachments.len())
            .sum::<usize>();
    let imported_attachments: usize = parsed
        .iter()
        .flat_map(|n| &n.attachments)
        .filter(|att| {
            valid_recorded_rel_path(&att.relative_path)
                && att.size_bytes <= MAX_ATTACHMENT_SIZE_BYTES
                && valid_mime(&att.mime)
        })
        .count();
    if existing_attachments + imported_attachments > MAX_ATTACHMENTS_TOTAL {
        return Err(fmt_err(format!(
            "import would exceed the {MAX_ATTACHMENTS_TOTAL}-attachment store cap; nothing imported"
        )));
    }
    // Serialized-size estimate with exact escape expansion for
    // bodies/titles/tags plus generous per-record overhead.
    fn escaped_len(s: &str) -> usize {
        s.len()
            + s.bytes()
                .filter(|b| matches!(b, b'\\' | b'\t' | b'\n' | b'\r'))
                .count()
    }
    let mut projected = serialize_store(store).len() as u64;
    for imported in parsed {
        projected += 512
            + escaped_len(&imported.title) as u64
            + escaped_len(&imported.body) as u64
            + imported
                .tags
                .iter()
                .map(|t| escaped_len(t) as u64 + 16)
                .sum::<u64>()
            + (imported.attachments.len() as u64) * 512;
        if projected > MAX_STORE_BYTES {
            return Err(fmt_err(format!(
                "import would exceed the {MAX_STORE_BYTES}-byte store cap; nothing imported"
            )));
        }
    }
    Ok(())
}

pub fn import_markdown_dir(store: &mut Store, dir: &Path, now: i64) -> Result<Vec<Id>> {
    let files = collect_import_files(dir)?;
    // Read everything before inserting anything, so a read/cap
    // error cannot leave a half-imported folder behind.
    let mut parsed = Vec::with_capacity(files.len());
    for path in &files {
        let text = read_import_markdown(path)?;
        parsed.push(parse_imported_markdown(&text, &import_fallback_title(path)));
    }
    check_import_fits(store, &parsed)?;
    let mut indexes = ImportIndexes::new(store);
    let mut ids = Vec::new();
    for imported in parsed {
        ids.push(import_into_indexed(store, imported, now, &mut indexes));
    }
    Ok(ids)
}

/// What an import-with-attachments run did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub note_ids: Vec<Id>,
    pub attachments_copied: Vec<PathBuf>,
    /// Recorded paths not copied: missing in the import folder,
    /// unsafe (absolute/`..`), size mismatch vs front matter, or
    /// a different file already at the destination (never
    /// overwritten). The note still imports; its attachment
    /// record stays, hashless, so the audit can flag it.
    pub attachments_missing: Vec<String>,
}

/// Read `root/rel` only if every component below `root` is a
/// real directory (never a symlink) and the final file is a
/// regular file of exactly `size` bytes. A planted symlink in
/// an import folder must not pull bytes from outside it, and
/// the size check runs on metadata before any bytes are read.
pub(crate) fn read_attachment_source(root: &Path, rel: &Path, size: u64) -> Option<Vec<u8>> {
    if size > MAX_IMPORT_ATTACHMENT_BYTES {
        return None; // recorded size itself is over the import cap
    }
    let mut cur = root.to_path_buf();
    let mut comps = rel.components().peekable();
    while let Some(comp) = comps.next() {
        cur.push(comp.as_os_str());
        let meta = std::fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        if comps.peek().is_some() {
            if !meta.is_dir() {
                return None;
            }
        } else if !meta.is_file() || meta.len() != size {
            return None;
        }
    }
    let file = open_regular(&cur, false).ok()?;
    if has_multiple_links(&file) {
        return None;
    }
    let mut buf = Vec::new();
    file.take(size.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    (buf.len() as u64 == size).then_some(buf)
}

/// Place `bytes` at `root/rel` without ever following a symlink
/// below `root` or overwriting: an existing regular file is
/// kept only if byte-identical; a new file is created with
/// `create_new` under real (non-symlink) parent directories.
pub(crate) fn place_attachment_dest(root: &Path, rel: &Path, bytes: &[u8]) -> bool {
    // The root itself is the caller's chosen store folder;
    // only components below it are symlink-checked.
    if std::fs::create_dir_all(root).is_err() {
        return false;
    }
    let mut cur = root.to_path_buf();
    let mut comps = rel.components().peekable();
    while let Some(comp) = comps.next() {
        cur.push(comp.as_os_str());
        let last = comps.peek().is_none();
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return false;
                }
                if last {
                    // Bounded no-follow compare: a destination
                    // swapped/grown after the metadata check must
                    // not be materialised without bound.
                    return meta.is_file()
                        && meta.len() == bytes.len() as u64
                        && read_file_capped_follow(&cur, bytes.len() as u64, "attachment", false)
                            .map(|b| b == bytes)
                            .unwrap_or(false);
                }
                if !meta.is_dir() {
                    return false;
                }
            }
            Err(_) if !last => {
                if std::fs::create_dir(&cur).is_err() {
                    return false;
                }
            }
            Err(_) => {
                let Ok(mut f) = create_new_private(&cur) else {
                    return false;
                };
                let ok = f.write_all(bytes).and_then(|()| f.sync_all()).is_ok();
                drop(f);
                if !ok {
                    let _ = std::fs::remove_file(&cur);
                } else {
                    sync_parent_dir(&cur);
                }
                return ok;
            }
        }
    }
    false
}

/// Like [`import_markdown_dir`], and copy each imported note's
/// recorded attachment files from `dir` to the same relative
/// path under `dest_root` (the folder the store file lives in),
/// filling in SHA-256 from the copied bytes. Shared files copy
/// once; an identical destination is kept and hashed, a
/// differing one is never overwritten.
pub fn import_markdown_dir_with_attachments(
    store: &mut Store,
    dir: &Path,
    dest_root: &Path,
    now: i64,
) -> Result<ImportReport> {
    let files = collect_import_files(dir)?;
    let mut parsed = Vec::with_capacity(files.len());
    for path in &files {
        let text = read_import_markdown(path)?;
        parsed.push(parse_imported_markdown(&text, &import_fallback_title(path)));
    }
    check_import_fits(store, &parsed)?;
    let mut report = ImportReport::default();
    let mut done: HashSet<PathBuf> = HashSet::new();
    let mut attachment_count = 0usize;
    let mut attachment_total_bytes = 0u64;
    // Batch indexes (notebook + first note position per
    // id), extended as imports append: per-import scans
    // were quadratic. A pre-existing duplicate id still
    // resolves to that first note, as the find did.
    let mut indexes = ImportIndexes::new(store);
    for imported in parsed {
        let recorded = imported.attachments.clone();
        let id = import_into_indexed(store, imported, now, &mut indexes);
        report.note_ids.push(id);
        let note_pos = indexes.note_position(id).unwrap_or(store.notes.len() - 1);
        // First attachment record per relative path in that
        // note, built lazily on the first stamped hash
        // (records only gain a hash below, never move).
        let mut first_att_by_rel: Option<HashMap<String, usize>> = None;
        for att in &recorded {
            attachment_count += 1;
            let over_budget = attachment_count > MAX_IMPORT_ATTACHMENTS_TOTAL
                || att.size_bytes > MAX_IMPORT_ATTACHMENT_BYTES
                || attachment_total_bytes.saturating_add(att.size_bytes)
                    > MAX_IMPORT_ATTACHMENT_TOTAL_BYTES;
            if over_budget {
                report.attachments_missing.push(att.relative_path.clone());
                continue;
            }
            let Some(rel) = safe_attachment_rel(&att.relative_path) else {
                report.attachments_missing.push(att.relative_path.clone());
                continue;
            };
            let dest = dest_root.join(&rel);
            let Some(bytes) = read_attachment_source(dir, &rel, att.size_bytes) else {
                report.attachments_missing.push(att.relative_path.clone());
                continue;
            };
            attachment_total_bytes = attachment_total_bytes.saturating_add(att.size_bytes);
            let hash = crate::attachments::sha256_hex(&bytes);
            let dest_ok = place_attachment_dest(dest_root, &rel, &bytes);
            if !dest_ok {
                report.attachments_missing.push(att.relative_path.clone());
                continue;
            }
            if done.insert(rel) {
                report.attachments_copied.push(dest);
            }
            let first_att_by_rel = first_att_by_rel.get_or_insert_with(|| {
                let mut map: HashMap<String, usize> = HashMap::new();
                for (i, rec) in store.notes[note_pos].attachments.iter().enumerate() {
                    map.entry(rec.relative_path.clone()).or_insert(i);
                }
                map
            });
            if let Some(&att_pos) = first_att_by_rel.get(&att.relative_path) {
                store.notes[note_pos].attachments[att_pos].sha256_hex = Some(hash);
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::demo_store;

    #[test]
    fn store_roundtrip_preserves_everything() {
        let store = demo_store(1_700_000_000);
        let text = serialize_store(&store);
        let back = deserialize_store(&text).unwrap();
        assert_eq!(back, store);
        // Tricky characters survive escaping.
        let mut s = Store::new();
        let id = s.create_note("Tab\tand\\slash", "line1\nline2\t\\end", None, 5);
        s.add_tag(id, "x", 5);
        let back = deserialize_store(&serialize_store(&s)).unwrap();
        assert_eq!(back.note(id).unwrap().title, "Tab\tand\\slash");
        assert_eq!(back.note(id).unwrap().body, "line1\nline2\t\\end");
    }

    #[test]
    fn revisions_roundtrip_and_v1_files_still_load() {
        let mut s = Store::new();
        let nb = s.create_notebook("Work", 0x2f6fed);
        let id = s.create_note("Draft", "alpha\n", Some(nb), 1_000);
        s.add_tag(id, "deep,work", 1_000);
        s.set_body(id, "beta\n", 2_000); // snapshots the original
        assert_eq!(s.revisions_for(id).len(), 1);
        let back = deserialize_store(&serialize_store(&s)).unwrap();
        assert_eq!(back, s);
        assert_eq!(
            back.revisions_for(id)[0].tags,
            vec!["deep,work".to_string()],
            "comma tags round-trip via revision-tag records"
        );

        // A v1 file (no revision records) loads with empty history.
        let v1 = "crabby-notes-store\tv1\nnext-id\t3\nnotebook\t1\t2f6fed\tWork\nnote\t2\t1\t0\t0\t0\t100\t100\t\tOld note\nbody\t2\tfrom v1\n";
        let loaded = deserialize_store(v1).unwrap();
        assert_eq!(loaded.notes.len(), 1);
        assert!(loaded.revisions.is_empty());
        // ...and reserializes as v2.
        assert!(serialize_store(&loaded).starts_with(HEADER));

        // Dangling revision references are corruption, not history.
        let dangling = format!("{HEADER}\nnext-id\t9\nrevision\t5\t7\t100\t-\tT\tbody\n");
        assert!(deserialize_store(&dangling).is_err());
    }

    #[test]
    fn revision_attachments_roundtrip_and_validate() {
        let mut s = Store::new();
        let id = s.create_note("Draft", "alpha\n", None, 1_000);
        let att = s
            .add_attachment(id, "chart.png", 42, None, "attachments/chart.png", 1_000)
            .unwrap();
        let rev = s.snapshot_labeled(id, "With chart", 1_100).unwrap();
        s.remove_attachment(id, att, 1_200);
        // Same attachment id in the revision and (after restore)
        // on the note is legitimate, not a duplicate-id error.
        let text = serialize_store(&s);
        assert!(text.contains("revision-attachment\t"));
        let back = deserialize_store(&text).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.revision(rev).unwrap().attachments[0].id, att);
        // A pre-attachment-records v2 file loads with none.
        let stripped: String = text
            .lines()
            .filter(|l| !l.starts_with("revision-attachment\t"))
            .collect::<Vec<_>>()
            .join("\n");
        let old = deserialize_store(&stripped).unwrap();
        assert!(old.revision(rev).unwrap().attachments.is_empty());
        // Hostile records are rejected: unsafe path, duplicate
        // within one revision, unknown revision.
        let bad_path = text.replace("attachments/chart.png", "../chart.png");
        assert!(deserialize_store(&bad_path).is_err());
        let dup = format!(
            "{}{}",
            text,
            text.lines()
                .find(|l| l.starts_with("revision-attachment\t"))
                .unwrap()
                .to_string()
                + "\n"
        );
        assert!(
            deserialize_store(&dup).is_err(),
            "duplicate in one revision"
        );
        let unknown = format!(
            "{HEADER}\nnext-id\t99\nnote\t1\t-\t0\t0\t0\t1\t1\t\tT\nbody\t1\tx\nrevision-attachment\t7\t8\t1\timage/png\t-\ta.png\tattachments/a.png\n"
        );
        assert!(deserialize_store(&unknown).is_err());
    }

    #[test]
    fn store_rejects_corruption() {
        assert!(deserialize_store("").is_err());
        assert!(deserialize_store("crabby-notes-store\tv99\n").is_err());
        assert!(
            deserialize_store(&format!("{HEADER}\n")).is_err(),
            "no next-id"
        );
        let dup = format!("{HEADER}\nnext-id\t9\nnotebook\t1\tff0000\tA\nnotebook\t1\t00ff00\tB\n");
        assert!(deserialize_store(&dup).is_err(), "duplicate id");
        let dangling =
            format!("{HEADER}\nnext-id\t9\nnote\t1\t7\t0\t0\t0\t1\t1\t\tT\nbody\t1\tx\n");
        assert!(deserialize_store(&dangling).is_err(), "missing notebook");
        let stale = format!("{HEADER}\nnext-id\t1\nnotebook\t5\tff0000\tA\n");
        assert!(deserialize_store(&stale).is_err(), "next-id behind ids");
    }

    #[test]
    fn save_and_load_file() {
        let dir = std::env::temp_dir().join(format!("crabby-notes-test-{}", std::process::id()));
        let path = dir.join("store.txt");
        let store = demo_store(42);
        save_store(&store, &path).unwrap();
        assert_eq!(load_store(&path).unwrap(), store);
        assert!(
            !path.with_extension("tmp").exists(),
            "temp file renamed away"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn markdown_export_import_roundtrip() {
        let store = demo_store(1_700_000_000);
        let note = store.notes.iter().find(|n| n.pinned).unwrap();
        let md = export_note_markdown(&store, note);
        assert!(md.starts_with("---\n"));
        let imported = parse_imported_markdown(&md, "fallback");
        assert_eq!(imported.title, note.title);
        assert_eq!(imported.notebook_name.as_deref(), Some("Personal"));
        assert_eq!(imported.tags, note.tags);
        assert!(imported.pinned);
        assert!(imported.body.contains("demo data"));
    }

    #[test]
    fn import_preserves_exported_timestamps() {
        // Round trip: exported epoch timestamps survive import,
        // even though tagging/archiving bump updated_at to `now`.
        let mut store = Store::new();
        let id = store.create_note("Old note", "body\n", None, 1_000_000);
        store.add_tag(id, "demo", 1_000_000);
        store.set_archived(id, true, 2_000_000);
        let md = export_note_markdown(&store, store.note(id).unwrap());
        let mut fresh = Store::new();
        let new_id = import_into(&mut fresh, parse_imported_markdown(&md, "x"), 9_999_999);
        let note = fresh.note(new_id).unwrap();
        assert_eq!(note.created_at, 1_000_000);
        assert_eq!(note.updated_at, 2_000_000);
        assert!(note.archived);

        // RFC 3339 fallback (newer exporters), epoch wins when
        // both are present, bogus values fall back to import time.
        let rfc = parse_imported_markdown(
            "---\ntitle: T\ncreated: \"2023-11-14T22:13:20Z\"\nupdated: \"2023-11-15T22:13:20Z\"\n---\n\nbody\n",
            "x",
        );
        assert_eq!(rfc.created_at, Some(1_700_000_000));
        assert_eq!(rfc.updated_at, Some(1_700_086_400));
        let both = parse_imported_markdown(
            "---\ntitle: T\ncreated: \"2023-11-14T22:13:20Z\"\ncreated_at: 42\n---\n\nbody\n",
            "x",
        );
        assert_eq!(both.created_at, Some(42));
        let bogus = parse_imported_markdown(
            "---\ntitle: T\ncreated_at: -5\nupdated_at: soon\ncreated: yesterday\n---\n\nbody\n",
            "x",
        );
        assert_eq!(bogus.created_at, None);
        assert_eq!(bogus.updated_at, None);
        let mut fresh = Store::new();
        let new_id = import_into(&mut fresh, bogus, 777);
        assert_eq!(fresh.note(new_id).unwrap().created_at, 777);

        // updated before created is clamped, lone updated fills
        // created.
        let skewed = parse_imported_markdown(
            "---\ntitle: T\ncreated_at: 500\nupdated_at: 400\n---\n\nbody\n",
            "x",
        );
        let mut fresh = Store::new();
        let new_id = import_into(&mut fresh, skewed, 777);
        let note = fresh.note(new_id).unwrap();
        assert_eq!((note.created_at, note.updated_at), (500, 500));
    }

    #[test]
    fn import_into_large_store_preserves_fields() {
        // Position-addressed import: tags (normalised,
        // deduped, sorted), pin/archive/reminder,
        // attachment metadata with stamped mime, unsafe
        // attachment skipped, notebook reused
        // case-insensitively, timestamps restored.
        let mut store = Store::new();
        let work = store.create_notebook("Work", 0x123456);
        for i in 0..50 {
            store.create_note(&format!("Existing {i}"), "body", None, 100);
        }
        let imported = ImportedNote {
            title: "Imported".into(),
            body: "hello".into(),
            notebook_name: Some("work".into()),
            tags: vec!["Beta".into(), "alpha".into(), "beta".into()],
            pinned: true,
            archived: true,
            created_at: Some(1_000),
            updated_at: Some(2_000),
            attachments: vec![
                ImportedAttachment {
                    relative_path: "attachments/chart.png".into(),
                    size_bytes: 9,
                    mime: "image/png".into(),
                },
                ImportedAttachment {
                    relative_path: "../evil.txt".into(),
                    size_bytes: 3,
                    mime: "text/plain".into(),
                },
            ],
            reminder: Some(crate::model::Reminder {
                at: 3_000,
                done: false,
                repeat: None,
            }),
        };
        let id = import_into(&mut store, imported, 9_999);
        assert_eq!(store.notes.len(), 51);
        assert_eq!(store.notebooks.len(), 1);
        let note = store.note(id).unwrap();
        assert_eq!(note.notebook_id, Some(work));
        assert_eq!(note.tags, vec!["alpha".to_string(), "beta".to_string()]);
        assert!(note.pinned);
        assert!(note.archived);
        assert!(!note.trashed);
        assert_eq!(note.reminder.map(|r| r.at), Some(3_000));
        assert_eq!(note.attachments.len(), 1);
        assert_eq!(note.attachments[0].file_name, "chart.png");
        assert_eq!(note.attachments[0].mime, "image/png");
        assert_eq!((note.created_at, note.updated_at), (1_000, 2_000));
    }

    #[test]
    fn chief0641_import_into_id_collision_mutates_first_note() {
        // Remy #2300 must-fix, persist side: forged
        // next_id collides with an existing note id; the
        // old id-based import mutations hit the FIRST note
        // with that id, leaving the appended note bare.
        fn imported(title: &str, tag: &str) -> ImportedNote {
            ImportedNote {
                title: title.into(),
                body: "hello".into(),
                notebook_name: None,
                tags: vec![tag.into()],
                pinned: true,
                archived: true,
                created_at: Some(1_000),
                updated_at: Some(2_000),
                attachments: vec![ImportedAttachment {
                    relative_path: "attachments/chart.png".into(),
                    size_bytes: 9,
                    mime: "image/png".into(),
                }],
                reminder: Some(crate::model::Reminder {
                    at: 3_000,
                    done: false,
                    repeat: None,
                }),
            }
        }
        let mut store = Store::new();
        store.create_note("Original", "orig", None, 100);
        store.notes[0].id = 5;
        store.next_id = 5;
        let id = import_into(&mut store, imported("Imported", "alpha"), 9_999);
        assert_eq!(id, 5);
        assert_eq!(store.notes.len(), 2);
        let first = &store.notes[0];
        assert_eq!(first.title, "Original");
        assert_eq!(first.tags, vec!["alpha".to_string()]);
        assert!(first.pinned && first.archived);
        assert_eq!(first.attachments.len(), 1);
        assert_eq!(first.reminder.map(|r| r.at), Some(3_000));
        assert_eq!((first.created_at, first.updated_at), (1_000, 2_000));
        let appended = &store.notes[1];
        assert_eq!(appended.title, "Imported");
        assert!(appended.tags.is_empty() && !appended.pinned && !appended.archived);
        assert!(appended.attachments.is_empty() && appended.reminder.is_none());
        assert_eq!((appended.created_at, appended.updated_at), (9_999, 9_999));

        // Saturation: repeated imports at u64::MAX all
        // return MAX and keep mutating the first MAX note.
        let mut store = Store::new();
        store.create_note("Original", "orig", None, 100);
        store.notes[0].id = u64::MAX;
        store.next_id = u64::MAX;
        assert_eq!(import_into(&mut store, imported("One", "a"), 500), u64::MAX);
        assert_eq!(import_into(&mut store, imported("Two", "b"), 600), u64::MAX);
        assert_eq!(store.notes.len(), 3);
        assert!(store.notes.iter().all(|n| n.id == u64::MAX));
        assert_eq!(store.notes[0].tags, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(store.notes[0].attachments.len(), 2);
        for bare in &store.notes[1..] {
            assert!(bare.tags.is_empty() && bare.attachments.is_empty());
        }
    }

    #[test]
    fn chief0741_batch_import_indexes_notebook_and_collision() {
        // Shared ImportIndexes: notebook reuse is
        // ASCII-case-insensitive first-wins, an untrimmed
        // name still misses a trimmed stored notebook (and
        // creates another, as the old scan did), and a
        // colliding allocated id still mutates the first
        // note across the batch.
        fn imported(title: &str, notebook: Option<&str>, tag: &str) -> ImportedNote {
            ImportedNote {
                title: title.into(),
                body: "hello".into(),
                notebook_name: notebook.map(str::to_string),
                tags: vec![tag.into()],
                pinned: false,
                archived: false,
                created_at: None,
                updated_at: None,
                attachments: Vec::new(),
                reminder: None,
            }
        }
        let mut store = Store::new();
        let work = store.create_notebook("Work", 0x123456);
        for i in 0..200 {
            store.create_note(&format!("Existing {i}"), "body", None, 100);
        }
        let mut indexes = ImportIndexes::new(&store);
        let a = import_into_indexed(
            &mut store,
            imported("A", Some("work"), "a"),
            200,
            &mut indexes,
        );
        let b = import_into_indexed(
            &mut store,
            imported("B", Some("WORK"), "b"),
            200,
            &mut indexes,
        );
        assert_eq!(store.note(a).unwrap().notebook_id, Some(work));
        assert_eq!(store.note(b).unwrap().notebook_id, Some(work));
        assert_eq!(store.notebooks.len(), 1);
        // Untrimmed query misses "Work", creates a second
        // trimmed "Work"; a trimmed query still finds the
        // first, and the untrimmed query misses again.
        let c = import_into_indexed(
            &mut store,
            imported("C", Some(" Work "), "c"),
            200,
            &mut indexes,
        );
        assert_eq!(store.notebooks.len(), 2);
        assert_ne!(store.note(c).unwrap().notebook_id, Some(work));
        let d = import_into_indexed(
            &mut store,
            imported("D", Some("work"), "d"),
            200,
            &mut indexes,
        );
        assert_eq!(store.note(d).unwrap().notebook_id, Some(work));
        let e = import_into_indexed(
            &mut store,
            imported("E", Some(" Work "), "e"),
            200,
            &mut indexes,
        );
        assert_eq!(store.notebooks.len(), 3);
        assert_ne!(store.note(e).unwrap().notebook_id, Some(work));

        // Collision inside a batch: first note mutated,
        // appended notes bare, positions from the index.
        let mut store = Store::new();
        store.create_note("Original", "orig", None, 100);
        store.notes[0].id = 5;
        store.next_id = 5;
        let mut indexes = ImportIndexes::new(&store);
        assert_eq!(
            import_into_indexed(&mut store, imported("One", None, "a"), 500, &mut indexes),
            5
        );
        assert_eq!(
            import_into_indexed(&mut store, imported("Two", None, "b"), 600, &mut indexes),
            6
        );
        assert_eq!(indexes.note_position(5), Some(0));
        assert_eq!(store.notes[0].tags, vec!["a".to_string()]);
        assert!(store.notes[1].tags.is_empty());
        assert_eq!(store.notes[2].tags, vec!["b".to_string()]);
    }

    #[test]
    fn chief1011_single_import_and_export_cheap_paths() {
        // Single import_into scans instead of building
        // batch indexes: notebook resolution must keep
        // first-wins ASCII-folded semantics, the untrimmed
        // query must still miss, and non-ASCII names match
        // only byte-exactly (ASCII folding leaves them).
        fn imported(title: &str, notebook: Option<&str>) -> ImportedNote {
            ImportedNote {
                title: title.into(),
                body: "hello".into(),
                notebook_name: notebook.map(str::to_string),
                tags: Vec::new(),
                pinned: false,
                archived: false,
                created_at: None,
                updated_at: None,
                attachments: Vec::new(),
                reminder: None,
            }
        }
        let mut store = Store::new();
        let first = store.create_notebook("Work", 0x111111);
        store.create_notebook("WORK", 0x222222);
        let cafe = store.create_notebook("Caf\u{e9}", 0x333333);
        for i in 0..200 {
            store.create_note(&format!("Existing {i}"), "body", None, 100);
        }
        let a = import_into(&mut store, imported("A", Some("wOrK")), 200);
        assert_eq!(store.note(a).unwrap().notebook_id, Some(first));
        assert_eq!(store.notebooks.len(), 3);
        let b = import_into(&mut store, imported("B", Some(" Work ")), 200);
        assert_eq!(
            store.notebooks.len(),
            4,
            "untrimmed query misses and creates"
        );
        assert_ne!(store.note(b).unwrap().notebook_id, Some(first));
        let c = import_into(&mut store, imported("C", Some("caf\u{e9}")), 200);
        assert_eq!(store.note(c).unwrap().notebook_id, Some(cafe));
        let d = import_into(&mut store, imported("D", Some("CAF\u{c9}")), 200);
        assert_eq!(store.notebooks.len(), 5, "non-ASCII case does not fold");
        assert_ne!(store.note(d).unwrap().notebook_id, Some(cafe));

        // Single-note export resolves the notebook name by
        // first-match scan: duplicate notebook ids keep
        // the first name, a missing notebook omits the
        // field, exactly as the index resolved them.
        let dir = std::env::temp_dir().join(format!(
            "crabby-notes-chief1011-single-export-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = Store::new();
        let nb = store.create_notebook("First Name", 0x111111);
        store.create_notebook("Second Name", 0x222222);
        store.notebooks[1].id = nb;
        let id = store.create_note("Solo", "body", Some(nb), 100);
        let note = store.note(id).unwrap().clone();
        let path = export_note_markdown_to_new_file(&store, &note, &dir).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("notebook: \"First Name\""), "{text}");
        let orphan = {
            let mut note = note.clone();
            note.notebook_id = Some(999_999);
            note
        };
        let path = export_note_markdown_to_new_file(&store, &orphan, &dir).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("notebook:"), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_markdown_import_fallbacks() {
        let with_h1 = parse_imported_markdown("# My Heading\n\nbody\n", "file-name");
        assert_eq!(with_h1.title, "My Heading");
        let bare = parse_imported_markdown("just text\n", "file name");
        assert_eq!(bare.title, "file name");
        assert_eq!(bare.body, "just text\n");
    }

    #[test]
    fn export_dir_and_reimport() {
        let dir = std::env::temp_dir().join(format!("crabby-notes-md-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = demo_store(1_700_000_000);
        let written = export_all_markdown(&store, &dir).unwrap();
        // All non-trashed notes, unique file names.
        assert_eq!(
            written.len(),
            store.notes.iter().filter(|n| !n.trashed).count()
        );
        let mut fresh = Store::new();
        let ids = import_markdown_dir(&mut fresh, &dir, 99).unwrap();
        assert_eq!(ids.len(), written.len());
        assert!(fresh.notes.iter().any(|n| n.pinned));
        assert!(fresh.notebooks.iter().any(|n| n.name == "Personal"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn markdown_export_escapes_front_matter_and_roundtrips() {
        let mut s = Store::new();
        let nb = s.create_notebook("Work \"Q\" \\ notes\npinned: true", 0x2f6fed);
        let id = s.create_note(
            "Title \"x\" \\ y\narchived: true",
            "- [x] done\n- [ ] open\n\nSee [[Other Note]] and [[A|alias]].\n",
            Some(nb),
            1_700_000_000,
        );
        // Tags are stored normalized; commas/brackets/quotes in a
        // tag must not split the flow sequence on re-import.
        s.add_tag(id, "deep,work", 1_700_000_000);
        s.add_tag(id, "a]b\"c", 1_700_000_000);
        let note = s.note(id).unwrap().clone();
        let md = export_note_markdown(&s, &note);
        // No injected front-matter keys: exactly one pinned/archived.
        assert_eq!(md.matches("\npinned:").count(), 1, "{md}");
        assert_eq!(md.matches("\narchived:").count(), 1, "{md}");
        assert!(md.contains("created: \"2023-11-14T22:13:20Z\""), "{md}");
        // Checklist + wiki links verbatim in the body.
        assert!(md.contains("- [x] done\n- [ ] open\n"));
        assert!(md.contains("[[Other Note]] and [[A|alias]]"));
        let imported = parse_imported_markdown(&md, "fallback");
        assert_eq!(imported.title, note.title);
        assert_eq!(
            imported.notebook_name.as_deref(),
            Some("Work \"Q\" \\ notes\npinned: true")
        );
        assert_eq!(imported.tags, note.tags);
        assert!(!imported.pinned && !imported.archived, "no key injection");
        assert_eq!(imported.body, note.body);
        // Unquoted legacy tags still import.
        let legacy = parse_imported_markdown("---\ntitle: T\ntags: [one, two]\n---\n\nbody\n", "f");
        assert_eq!(legacy.tags, vec!["one".to_string(), "two".to_string()]);
    }

    #[test]
    fn notebook_and_live_export_skip_archived_and_trashed() {
        let dir = std::env::temp_dir().join(format!("crabby-notes-nb-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = Store::new();
        let nb = s.create_notebook("Work", 0x2f6fed);
        let other = s.create_notebook("Home", 0x00aa00);
        let live = s.create_note("Live", "a\n", Some(nb), 10);
        let arch = s.create_note("Archived", "b\n", Some(nb), 10);
        s.set_archived(arch, true, 11);
        let trash = s.create_note("Trashed", "c\n", Some(nb), 10);
        s.trash(trash, 11);
        s.create_note("Elsewhere", "d\n", Some(other), 10);
        s.create_note("Unfiled", "e\n", None, 10);
        let _ = live;

        let written = export_notebook_markdown(&s, nb, &dir.join("nb")).unwrap();
        assert_eq!(written.len(), 1);
        assert!(written[0].ends_with("live.md"));
        // Unknown notebook: no paths, no directory created.
        let missing = dir.join("missing");
        assert!(export_notebook_markdown(&s, 999_999, &missing)
            .unwrap()
            .is_empty());
        assert!(!missing.exists());

        let live_written = export_live_markdown(&s, &dir.join("live")).unwrap();
        assert_eq!(live_written.len(), 3, "live + elsewhere + unfiled");
        // export_all keeps its documented semantics: archived in,
        // trashed out.
        let all_written = export_all_markdown(&s, &dir.join("all")).unwrap();
        assert_eq!(all_written.len(), 4);

        // Notebook export re-imports into the same notebook name.
        let mut fresh = Store::new();
        let ids = import_markdown_dir(&mut fresh, &dir.join("nb"), 99).unwrap();
        assert_eq!(ids.len(), 1);
        assert_eq!(fresh.notes[0].title, "Live");
        assert!(fresh.notebooks.iter().any(|n| n.name == "Work"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_copies_attachments_and_reports_missing() {
        let root = std::env::temp_dir().join(format!("crabby-notes-att-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store_dir = root.join("store");
        let export_dir = root.join("export");
        std::fs::create_dir_all(store_dir.join("attachments")).unwrap();
        std::fs::write(store_dir.join("attachments/chart.png"), b"png-bytes").unwrap();

        let mut store = Store::new();
        let a = store.create_note("With chart", "![c](attachments/chart.png)\n", None, 10);
        store.add_attachment(a, "chart.png", 9, None, "attachments/chart.png", 10);
        // Same file attached to a second note: copied once.
        let b = store.create_note("Also chart", "see chart\n", None, 11);
        store.add_attachment(b, "chart.png", 9, None, "attachments/chart.png", 11);
        // Missing on disk and an unsafe recorded path: reported,
        // never abort the export, never escape the folders.
        let c = store.create_note("Gaps", "x\n", None, 12);
        store.add_attachment(c, "gone.pdf", 3, None, "attachments/gone.pdf", 12);
        store.add_attachment(c, "evil", 3, None, "../evil.txt", 12);
        // Trashed notes export nothing, attachments included.
        let d = store.create_note("Trashed", "x\n", None, 13);
        store.add_attachment(d, "chart.png", 9, None, "attachments/chart.png", 13);
        store.trash(d, 14);

        let report =
            export_all_markdown_with_attachments(&store, &export_dir, Some(&store_dir)).unwrap();
        assert_eq!(report.notes.len(), 3);
        assert_eq!(
            report.attachments_copied,
            vec![export_dir.join("attachments/chart.png")]
        );
        assert_eq!(
            std::fs::read(export_dir.join("attachments/chart.png")).unwrap(),
            b"png-bytes"
        );
        assert_eq!(
            report.attachments_missing,
            vec![
                "attachments/gone.pdf".to_string(),
                "../evil.txt".to_string()
            ]
        );
        assert!(!root.join("evil.txt").exists());

        // Re-export into the same folder never overwrites the
        // attachment already there.
        std::fs::write(export_dir.join("attachments/chart.png"), b"keep me").unwrap();
        let again =
            export_all_markdown_with_attachments(&store, &export_dir, Some(&store_dir)).unwrap();
        assert!(again.attachments_copied.is_empty());
        assert_eq!(
            std::fs::read(export_dir.join("attachments/chart.png")).unwrap(),
            b"keep me"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn notebook_export_copies_attachments_and_reports_missing() {
        let root = std::env::temp_dir().join(format!("crabby-notes-nb-att-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store_dir = root.join("store");
        let export_dir = root.join("export");
        std::fs::create_dir_all(store_dir.join("attachments")).unwrap();
        std::fs::write(store_dir.join("attachments/chart.png"), b"png-bytes").unwrap();
        std::fs::write(store_dir.join("attachments/other.png"), b"other").unwrap();

        let mut store = Store::new();
        let work = store.create_notebook("Work", 0x2f6fed);
        let home = store.create_notebook("Home", 0x00aa00);
        let a = store.create_note(
            "With chart",
            "![c](attachments/chart.png)\n",
            Some(work),
            10,
        );
        store.add_attachment(a, "chart.png", 9, None, "attachments/chart.png", 10);
        store.add_attachment(a, "gone.pdf", 3, None, "attachments/gone.pdf", 10);
        store.add_attachment(a, "evil", 3, None, "../evil.txt", 10);
        // Archived in the same notebook and live in another
        // notebook: neither exports, attachments included.
        let b = store.create_note("Archived", "x\n", Some(work), 11);
        store.add_attachment(b, "other.png", 5, None, "attachments/other.png", 11);
        store.set_archived(b, true, 12);
        let c = store.create_note("Elsewhere", "x\n", Some(home), 13);
        store.add_attachment(c, "other.png", 5, None, "attachments/other.png", 13);

        let report =
            export_notebook_markdown_with_attachments(&store, work, &export_dir, Some(&store_dir))
                .unwrap();
        assert_eq!(report.notes.len(), 1);
        assert_eq!(
            report.attachments_copied,
            vec![export_dir.join("attachments/chart.png")]
        );
        assert_eq!(
            std::fs::read(export_dir.join("attachments/chart.png")).unwrap(),
            b"png-bytes"
        );
        assert!(!export_dir.join("attachments/other.png").exists());
        assert_eq!(
            report.attachments_missing,
            vec![
                "attachments/gone.pdf".to_string(),
                "../evil.txt".to_string()
            ]
        );
        assert!(!root.join("evil.txt").exists());

        // Unknown notebook: empty report, no directory created.
        let missing_dir = root.join("nope");
        let report = export_notebook_markdown_with_attachments(
            &store,
            999_999,
            &missing_dir,
            Some(&store_dir),
        )
        .unwrap();
        assert_eq!(report, ExportReport::default());
        assert!(!missing_dir.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn import_copies_attachments_and_reports_gaps() {
        let root =
            std::env::temp_dir().join(format!("crabby-notes-imp-att-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("export");
        let dest = root.join("store");
        std::fs::create_dir_all(src.join("attachments")).unwrap();
        std::fs::write(src.join("attachments/chart.png"), b"png-bytes").unwrap();
        // Exporter-form front matter: one good, one missing, one unsafe, one malformed.
        std::fs::write(src.join("with-chart.md"),
            "---\ntitle: \"With chart\"\nattachment: \"attachments/chart.png\" (9 bytes, image/png)\nattachment: \"attachments/gone.pdf\" (3 bytes, application/pdf)\nattachment: \"../evil.txt\" (3 bytes, text/plain)\nattachment: not-a-record\n---\n\n![c](attachments/chart.png)\n").unwrap();
        let mut store = Store::new();
        let report = import_markdown_dir_with_attachments(&mut store, &src, &dest, 100).unwrap();
        assert_eq!(report.note_ids.len(), 1);
        assert_eq!(
            report.attachments_copied,
            vec![dest.join("attachments/chart.png")]
        );
        assert_eq!(
            report.attachments_missing,
            vec![
                "attachments/gone.pdf".to_string(),
                "../evil.txt".to_string()
            ]
        );
        assert_eq!(
            std::fs::read(dest.join("attachments/chart.png")).unwrap(),
            b"png-bytes"
        );
        assert!(!root.join("evil.txt").exists());
        let note = store.note(report.note_ids[0]).unwrap();
        // Hardening: the unsafe ../evil.txt record is reported
        // missing above and is NOT registered in the store.
        assert_eq!(note.attachments.len(), 2);
        let chart = &note.attachments[0];
        assert_eq!(chart.mime, "image/png");
        assert_eq!(
            chart.sha256_hex.as_deref(),
            Some(crate::attachments::sha256_hex(b"png-bytes").as_str())
        );
        assert!(note.attachments[1].sha256_hex.is_none());
        // Differing destination is never overwritten; size mismatch is missing.
        std::fs::write(dest.join("attachments/chart.png"), b"different!").unwrap();
        let mut store2 = Store::new();
        let again = import_markdown_dir_with_attachments(&mut store2, &src, &dest, 200).unwrap();
        assert!(again.attachments_copied.is_empty());
        assert!(again
            .attachments_missing
            .contains(&"attachments/chart.png".to_string()));
        assert_eq!(
            std::fs::read(dest.join("attachments/chart.png")).unwrap(),
            b"different!"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn import_duplicate_attachment_path_stamps_record_once() {
        let root =
            std::env::temp_dir().join(format!("crabby-notes-imp-dup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("export");
        let dest = root.join("store");
        std::fs::create_dir_all(src.join("attachments")).unwrap();
        std::fs::write(src.join("attachments/chart.png"), b"png-bytes").unwrap();
        std::fs::write(src.join("n.md"),
            "---\ntitle: \"N\"\nattachment: \"attachments/chart.png\" (9 bytes, image/png)\nattachment: \"attachments/chart.png\" (9 bytes, image/png)\n---\n\nbody\n").unwrap();
        let mut store = Store::new();
        let report = import_markdown_dir_with_attachments(&mut store, &src, &dest, 100).unwrap();
        // Duplicate recorded paths collapse to one record;
        // it is hash-stamped and the file copied once.
        let note = store.note(report.note_ids[0]).unwrap();
        assert_eq!(note.attachments.len(), 1);
        assert!(note.attachments[0].sha256_hex.is_some());
        assert_eq!(report.attachments_copied.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn import_refuses_symlinked_attachment_paths() {
        let root =
            std::env::temp_dir().join(format!("crabby-notes-imp-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("export");
        let dest = root.join("store");
        std::fs::create_dir_all(src.join("attachments")).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        // Source symlink pointing outside the import folder.
        std::fs::write(root.join("secret.txt"), b"secret").unwrap();
        std::os::unix::fs::symlink(root.join("secret.txt"), src.join("attachments/leak.txt"))
            .unwrap();
        // Destination symlink pointing outside the store root.
        std::fs::create_dir_all(dest.join("attachments")).unwrap();
        std::os::unix::fs::symlink(root.join("victim.txt"), dest.join("attachments/plant.txt"))
            .unwrap();
        std::fs::write(src.join("attachments/plant.txt"), b"planted").unwrap();
        std::fs::write(src.join("n.md"),
            "---\ntitle: \"N\"\nattachment: \"attachments/leak.txt\" (6 bytes, text/plain)\nattachment: \"attachments/plant.txt\" (7 bytes, text/plain)\n---\n\nbody\n").unwrap();
        let mut store = Store::new();
        let report = import_markdown_dir_with_attachments(&mut store, &src, &dest, 100).unwrap();
        assert!(report.attachments_copied.is_empty(), "{report:?}");
        assert_eq!(report.attachments_missing.len(), 2);
        assert!(!dest.join("attachments/leak.txt").exists());
        assert!(!root.join("victim.txt").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn store_rejects_duplicates_and_unsafe_attachments() {
        // Duplicate next-id and duplicate body are corruption.
        let dup_next = format!("{HEADER}\nnext-id\t9\nnext-id\t10\n");
        assert!(deserialize_store(&dup_next).is_err());
        let dup_body = format!(
            "{HEADER}\nnext-id\t9\nnote\t1\t-\t0\t0\t0\t1\t1\t\tT\nbody\t1\ta\nbody\t1\tb\n"
        );
        assert!(deserialize_store(&dup_body).is_err());
        // Unsafe attachment records: traversal path, bad hash,
        // bad mime, oversized recorded size, bad file name.
        for att in [
            "attachment\t1\t2\t3\ttext/plain\t-\tok.txt\t../escape.txt",
            "attachment\t1\t2\t3\ttext/plain\t-\tok.txt\t/abs.txt",
            "attachment\t1\t2\t3\ttext/plain\t-\tok.txt\tattachments\\..\\escape.txt",
            "attachment\t1\t2\t3\ttext/plain\tnot-a-hash\tok.txt\tattachments/ok.txt",
            "attachment\t1\t2\t3\tnot a mime\t-\tok.txt\tattachments/ok.txt",
            "attachment\t1\t2\t99999999999\ttext/plain\t-\tok.txt\tattachments/ok.txt",
            "attachment\t1\t2\t3\ttext/plain\t-\t../ok.txt\tattachments/ok.txt",
        ] {
            let text = format!(
                "{HEADER}\nnext-id\t9\nnote\t1\t-\t0\t0\t0\t1\t1\t\tT\nbody\t1\tx\n{att}\n"
            );
            assert!(deserialize_store(&text).is_err(), "accepted {att}");
        }
        // A well-formed attachment still loads.
        let ok = format!(
            "{HEADER}\nnext-id\t9\nnote\t1\t-\t0\t0\t0\t1\t1\t\tT\nbody\t1\tx\nattachment\t1\t2\t3\ttext/plain\t{}\tok.txt\tattachments/ok.txt\n",
            "a".repeat(64)
        );
        assert!(deserialize_store(&ok).is_ok());
        // Oversized title field is refused.
        let big_title = format!(
            "{HEADER}\nnext-id\t9\nnote\t1\t-\t0\t0\t0\t1\t1\t\t{}\nbody\t1\tx\n",
            "t".repeat(MAX_SHORT_FIELD_BYTES + 1)
        );
        assert!(deserialize_store(&big_title).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn save_store_ignores_planted_tmp_symlink_and_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("crabby-notes-save-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let victim = root.join("victim.txt");
        std::fs::write(&victim, b"victim").unwrap();
        let path = root.join("store.txt");
        // Old predictable temp name planted as a symlink, and the
        // destination itself planted as a symlink: neither may
        // be followed.
        std::os::unix::fs::symlink(&victim, root.join("store.tmp")).unwrap();
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        let store = demo_store(7);
        save_store(&store, &path).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
        assert!(
            !std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "rename replaced the planted link"
        );
        assert_eq!(load_store(&path).unwrap(), store);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn load_store_refuses_oversized_file() {
        let root =
            std::env::temp_dir().join(format!("crabby-notes-load-big-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("store.txt");
        // Sparse file past the cap: refused from metadata, not read.
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(MAX_STORE_BYTES + 1).unwrap();
        drop(f);
        assert!(load_store(&path).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn import_refuses_symlinked_and_oversized_markdown() {
        let root = std::env::temp_dir().join(format!("crabby-notes-imp-md-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("import");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(root.join("outside.md"), "# Outside\n").unwrap();
        std::os::unix::fs::symlink(root.join("outside.md"), src.join("linked.md")).unwrap();
        let mut store = Store::new();
        assert!(import_markdown_dir(&mut store, &src, 100).is_err());
        assert!(store.notes.is_empty(), "no partial import");
        std::fs::remove_file(src.join("linked.md")).unwrap();
        let f = std::fs::File::create(src.join("huge.md")).unwrap();
        f.set_len(MAX_IMPORT_MD_BYTES + 1).unwrap();
        drop(f);
        assert!(import_markdown_dir(&mut store, &src, 100).is_err());
        assert!(store.notes.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn import_attachment_over_cap_is_missing_not_copied() {
        let root =
            std::env::temp_dir().join(format!("crabby-notes-imp-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let src = root.join("import");
        let dest = root.join("store");
        std::fs::create_dir_all(src.join("attachments")).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(
            src.join("n.md"),
            format!(
                "---\ntitle: \"N\"\nattachment: \"attachments/big.bin\" ({} bytes, application/octet-stream)\n---\n\nbody\n",
                MAX_IMPORT_ATTACHMENT_BYTES + 1
            ),
        )
        .unwrap();
        let mut store = Store::new();
        let report = import_markdown_dir_with_attachments(&mut store, &src, &dest, 100).unwrap();
        assert!(report.attachments_copied.is_empty());
        assert_eq!(report.attachments_missing.len(), 1);
        assert!(!dest.join("attachments/big.bin").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn export_never_follows_symlinks_or_overwrites() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("crabby-notes-exp-sym-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store_root = root.join("store");
        let out = root.join("export");
        std::fs::create_dir_all(store_root.join("attachments")).unwrap();
        std::fs::create_dir_all(out.join("attachments")).unwrap();
        let mut store = Store::new();
        let id = store.create_note("Hello", "body\n", None, 100);
        store.add_attachment(id, "chart.png", 9, None, "attachments/chart.png", 100);
        std::fs::write(store_root.join("attachments/chart.png"), b"png-bytes").unwrap();
        // Planted symlinks: markdown destination and attachment
        // destination both point at a victim file.
        let victim = root.join("victim.txt");
        std::fs::write(&victim, b"victim").unwrap();
        std::os::unix::fs::symlink(&victim, out.join("hello.md")).unwrap();
        std::os::unix::fs::symlink(&victim, out.join("attachments/chart.png")).unwrap();
        let report = export_all_markdown_with_attachments(&store, &out, Some(&store_root)).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
        // Markdown landed at the suffixed name, private.
        assert_eq!(report.notes, vec![out.join("hello-2.md")]);
        let mode = std::fs::metadata(out.join("hello-2.md"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        // Attachment reported missing, symlink untouched.
        assert!(report.attachments_copied.is_empty());
        assert_eq!(report.attachments_missing.len(), 1);
        assert!(std::fs::symlink_metadata(out.join("attachments/chart.png"))
            .unwrap()
            .file_type()
            .is_symlink());
        // Symlinked source attachment is refused too.
        std::fs::remove_file(store_root.join("attachments/chart.png")).unwrap();
        std::os::unix::fs::symlink(&victim, store_root.join("attachments/chart.png")).unwrap();
        let out2 = root.join("export2");
        let report2 =
            export_all_markdown_with_attachments(&store, &out2, Some(&store_root)).unwrap();
        assert!(report2.attachments_copied.is_empty());
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn import_long_title_truncates_and_store_reloads() {
        let long = "t".repeat(MAX_SHORT_FIELD_BYTES + 500);
        let imported = parse_imported_markdown(&format!("# {long}\n\nbody\n"), "fallback");
        assert!(imported.title.len() <= MAX_SHORT_FIELD_BYTES);
        let mut store = Store::new();
        import_into(&mut store, imported, 100);
        let text = serialize_store(&store);
        assert!(
            deserialize_store(&text).is_ok(),
            "imported store must reload"
        );
    }

    #[cfg(unix)]
    #[test]
    fn capped_reads_refuse_fifo_and_symlink_swap_targets() {
        let root = std::env::temp_dir().join(format!("crabby-notes-fifo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let fifo = root.join("pipe.md");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        // Must refuse promptly, never block opening the FIFO.
        assert!(read_import_markdown(&fifo).is_err());
        assert!(open_regular(&fifo, true).is_err());
        // No-follow open refuses a symlink even to a regular file;
        // follow (user-chosen store path) still reads it.
        let real = root.join("real.md");
        std::fs::write(&real, "# Real\n").unwrap();
        let link = root.join("link.md");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_file_capped_follow(&link, 1024, "markdown file", false).is_err());
        assert!(read_file_capped_follow(&link, 1024, "store file", true).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn export_attachment_aggregate_budget_reports_missing() {
        // Recorded sizes alone bust the aggregate budget: the
        // files are reported missing without being copied, and
        // the notes themselves still export.
        let root =
            std::env::temp_dir().join(format!("crabby-notes-export-budget-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let out = root.join("out");
        let mut store = Store::new();
        for i in 0..5 {
            let id = store.create_note(&format!("N{i}"), "body", None, 100);
            store.add_attachment(
                id,
                "big.bin",
                MAX_EXPORT_ATTACHMENT_BYTES,
                None,
                &format!("attachments/big{i}.bin"),
                100,
            );
        }
        let report = export_all_markdown_with_attachments(&store, &out, Some(&root)).unwrap();
        assert_eq!(report.notes.len(), 5);
        // 4 x 256 MiB fits the 1 GiB budget (then missing on
        // disk); the 5th is over budget. All five are reported.
        assert_eq!(report.attachments_missing.len(), 5);
        assert!(report.attachments_copied.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn save_refuses_unloadable_store_and_keeps_existing_file() {
        let root =
            std::env::temp_dir().join(format!("crabby-notes-save-caps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("store.txt");
        let mut store = Store::new();
        let id = store.create_note("Good", "body", None, 100);
        save_store(&store, &path).unwrap();
        let before = std::fs::read(&path).unwrap();
        store.set_title(id, &"t".repeat(MAX_SHORT_FIELD_BYTES + 1), 200);
        assert!(save_store(&store, &path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(load_store(&path).is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn slugify_cases() {
        assert_eq!(slugify("Hello, World!"), "hello-world");
        assert_eq!(slugify("  --  "), "untitled-note");
        assert_eq!(slugify("Café notes"), "café-notes");
    }

    #[test]
    fn reminder_roundtrips_store_export_import_and_old_files_load() {
        let mut s = Store::new();
        let id = s.create_note("Pay rent", "body", None, 100);
        assert!(s.set_reminder(id, 1_800_000_000, 100));
        assert!(s.set_reminder_done(id, true, 100));
        let back = deserialize_store(&serialize_store(&s)).unwrap();
        assert_eq!(
            back.note(id).unwrap().reminder,
            Some(Reminder {
                at: 1_800_000_000,
                done: true,
                repeat: None,
            })
        );
        // Export/import front matter carries it too.
        let md = export_note_markdown(&s, s.note(id).unwrap());
        assert!(md.contains("reminder_at: 1800000000"), "{md}");
        let imported = parse_imported_markdown(&md, "fallback");
        assert_eq!(
            imported.reminder,
            Some(Reminder {
                at: 1_800_000_000,
                done: true,
                repeat: None,
            })
        );
        let mut s2 = Store::new();
        let id2 = import_into(&mut s2, imported, 200);
        assert_eq!(s2.note(id2).unwrap().reminder, s.note(id).unwrap().reminder);
        // Recurring reminder round-trips store + front matter;
        // a corrupt repeat record is a format error.
        let mut rep = crate::model::ReminderRepeat::new(
            crate::model::ReminderFreq::Monthly,
            1,
            1_800_000_000,
        );
        rep.remaining = Some(3);
        assert!(s.set_recurring_reminder(id, 1_800_000_000, rep, 100));
        let text = serialize_store(&s);
        assert!(text.contains("monthly:1:3:-:"), "{text}");
        let back = deserialize_store(&text).unwrap();
        assert_eq!(
            back.note(id).unwrap().reminder,
            s.note(id).unwrap().reminder
        );
        let md = export_note_markdown(&s, s.note(id).unwrap());
        assert!(md.contains("reminder_repeat: monthly:1:3:-:"), "{md}");
        assert_eq!(
            parse_imported_markdown(&md, "x").reminder,
            s.note(id).unwrap().reminder
        );
        let corrupt = text.replace("monthly:1:3", "monthly:0:3");
        assert!(deserialize_store(&corrupt).is_err());
        // Bogus front matter is dropped, not invented.
        let bad = parse_imported_markdown(
            "---\ntitle: X\nreminder_at: 99999999999\n---\n\nbody\n",
            "fallback",
        );
        assert_eq!(bad.reminder, None);
        // Duplicate / unknown / out-of-range records are format errors.
        let text = serialize_store(&s);
        let dup = format!("{text}note-reminder\t{id}\t1800000000\t0\n");
        assert!(deserialize_store(&dup).is_err());
        let unknown = format!("{text}note-reminder\t9999\t1800000000\t0\n");
        assert!(deserialize_store(&unknown).is_err());
        let range = text.replace("1800000000", "99999999999");
        assert!(deserialize_store(&range).is_err());
    }

    #[test]
    fn load_or_create_never_clobbers_existing_path() {
        let root = std::env::temp_dir().join(format!("crabby-notes-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("store.txt");
        // Absent: created empty, then loaded as-is.
        let (store, created) = load_or_create_store(&path).unwrap();
        assert!(created && store.notes.is_empty());
        let (again, created) = load_or_create_store(&path).unwrap();
        assert!(!created && again.notes.is_empty());
        // Corrupt/truncated/empty: refused, bytes untouched.
        for junk in [
            b"".as_slice(),
            b"crabby-notes-store\tv2\nnext-id\t2\nnote\t1".as_slice(),
            b"not a store\n".as_slice(),
        ] {
            std::fs::write(&path, junk).unwrap();
            assert!(load_or_create_store(&path).is_err(), "{junk:?}");
            assert_eq!(std::fs::read(&path).unwrap(), junk, "no clobber");
        }
        // A directory at the store path is refused, not replaced.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(load_or_create_store(&path).is_err());
        assert!(path.is_dir());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn load_or_create_preserves_dangling_symlink() {
        let root =
            std::env::temp_dir().join(format!("crabby-notes-open-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("store.txt");
        std::os::unix::fs::symlink(root.join("missing-target"), &path).unwrap();
        assert!(load_or_create_store(&path).is_err());
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "dangling link preserved, not replaced by an empty store"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_body_record_is_corruption_not_empty_note() {
        let text = format!(
            "{HEADER}\nnext-id\t3\nnote\t1\t-\t0\t0\t0\t1\t1\t\tT\nnote\t2\t-\t0\t0\t0\t1\t1\t\tU\nbody\t2\tx\n"
        );
        assert!(deserialize_store(&text).is_err());
    }

    #[test]
    fn save_refuses_structurally_unloadable_store_untouched() {
        let root =
            std::env::temp_dir().join(format!("crabby-notes-save-struct-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("store.txt");
        let good = demo_store(1_700_000_000);
        save_store(&good, &path).unwrap();
        let before = std::fs::read(&path).unwrap();

        // Each mutation is one the loader would reject; save
        // must refuse and leave the good file byte-identical.
        let mut bad_mime = good.clone();
        bad_mime.notes[0].attachments.push(Attachment {
            id: 900_001,
            file_name: "a.png".into(),
            mime: "not a mime".into(),
            size_bytes: 1,
            sha256_hex: Some("zz".into()),
            relative_path: "../escape.png".into(),
        });
        bad_mime.next_id = 900_002;
        let mut dup_id = good.clone();
        dup_id.notes[1].id = dup_id.notes[0].id;
        let mut dangling = good.clone();
        dangling.notes[0].notebook_id = Some(424_242);
        let mut bad_reminder = good.clone();
        bad_reminder.notes[0].reminder = Some(Reminder {
            at: i64::MAX,
            done: false,
            repeat: None,
        });
        let mut stale_next = good.clone();
        stale_next.next_id = 1;
        for bad in [bad_mime, dup_id, dangling, bad_reminder, stale_next] {
            assert!(save_store(&bad, &path).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), before);
            // And the in-memory form really is unloadable.
            assert!(deserialize_store(&serialize_store(&bad)).is_err());
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hostile_front_matter_timestamps_are_dropped_not_overflow() {
        for md in [
            "---\ncreated: \"999999999999999999-01-01T00:00:00Z\"\n---\n\nx\n",
            "---\ncreated: \"2023-02-31T00:00:00Z\"\n---\n\nx\n",
            "---\ncreated: \"2023-01-01T-5:00:00Z\"\n---\n\nx\n",
            "---\ncreated_at: 9223372036854775807\n---\n\nx\n",
            "---\nreminder: \"999999999999999999-01-01T00:00:00Z\"\n---\n\nx\n",
        ] {
            let imported = parse_imported_markdown(md, "fallback");
            assert_eq!(imported.created_at, None, "{md}");
            assert_eq!(imported.reminder, None, "{md}");
        }
        // Sane exporter form still parses exactly.
        let ok = parse_imported_markdown(
            "---\ncreated: \"2023-11-14T22:13:20Z\"\n---\n\nx\n",
            "fallback",
        );
        assert_eq!(ok.created_at, Some(1_700_000_000));
    }

    #[test]
    fn import_preflight_refuses_over_cap_without_mutating() {
        // A store already at the note cap (synthetic records,
        // no bodies needed for the preflight count check).
        let mut store = Store::new();
        let template = {
            let mut s = Store::new();
            let id = s.create_note("t", "b", None, 1);
            s.note(id).unwrap().clone()
        };
        store.notes = (0..MAX_NOTES)
            .map(|i| {
                let mut n = template.clone();
                n.id = i as u64 + 1;
                n
            })
            .collect();
        store.next_id = MAX_NOTES as u64 + 1;
        let parsed = vec![parse_imported_markdown("# One more\n", "one")];
        assert!(check_import_fits(&store, &parsed).is_err());
        assert_eq!(store.notes.len(), MAX_NOTES);
    }

    #[test]
    fn revision_attachment_id_collisions_are_rejected_not_bricked() {
        // Legit history: attachment snapshotted, then removed
        // from the note; the revision keeps the issued id and
        // round-trips.
        let mut s = Store::new();
        let a = s.create_note("A", "body", None, 10);
        let att = s
            .add_attachment(a, "x.png", 3, None, "attachments/x.png", 10)
            .unwrap();
        s.snapshot_revision(a, 11).unwrap();
        assert!(s.remove_attachment(a, att, 12));
        let back = deserialize_store(&serialize_store(&s)).unwrap();
        assert_eq!(back.revisions[0].attachments[0].id, att);

        // Colliding variants must be refused at load (and save),
        // not accepted and then brick every save after a restore.
        let b = s.create_note("B", "other", None, 13);
        let b_att = s
            .add_attachment(b, "y.png", 3, None, "attachments/y.png", 13)
            .unwrap();
        for bad_id in [a, b, b_att, s.next_id, s.next_id + 100] {
            let mut bad = s.clone();
            bad.revisions[0].attachments[0].id = bad_id;
            assert!(
                deserialize_store(&serialize_store(&bad)).is_err(),
                "revision attachment id {bad_id} accepted"
            );
        }
        // Same revision-attachment id claimed by two notes'
        // revisions is likewise a collision.
        let mut bad = s.clone();
        let mut other_rev = bad.revisions[0].clone();
        other_rev.id = bad.next_id;
        other_rev.note_id = b;
        bad.next_id += 1;
        bad.revisions.push(other_rev);
        assert!(deserialize_store(&serialize_store(&bad)).is_err());
    }

    #[test]
    fn tag_records_load_sorted_deduped_pinned() {
        // Out-of-order and duplicate note-tag/revision-tag
        // records load as one sorted, deduped list.
        let text = "crabby-notes-store\tv2\nnext-id\t3\n\
            note\t1\t-\t0\t0\t0\t100\t100\t\tTitle\n\
            body\t1\ttext\n\
            note-tag\t1\tzeta\nnote-tag\t1\talpha\n\
            note-tag\t1\tzeta\nnote-tag\t1\tmid\n\
            revision\t2\t1\t100\t-\tTitle\ttext\n\
            revision-tag\t2\tbeta\nrevision-tag\t2\talpha\n\
            revision-tag\t2\tbeta\n";
        let store = deserialize_store(text).unwrap();
        assert_eq!(store.notes[0].tags, vec!["alpha", "mid", "zeta"]);
        assert_eq!(store.revisions[0].tags, vec!["alpha", "beta"]);
        // A duplicate tag record at the cap is skipped, not
        // an error; one new tag past the cap is.
        let mut text = String::from(
            "crabby-notes-store\tv2\nnext-id\t2\n\
             note\t1\t-\t0\t0\t0\t100\t100\t\tTitle\nbody\t1\ttext\n",
        );
        for i in 0..MAX_TAGS_PER_RECORD {
            text.push_str(&format!("note-tag\t1\ttag{i:03}\n"));
        }
        text.push_str("note-tag\t1\ttag000\n");
        assert!(deserialize_store(&text).is_ok());
        text.push_str("note-tag\t1\tone-too-many\n");
        assert!(deserialize_store(&text).is_err());
    }

    #[test]
    fn front_matter_attachment_first_record_wins_pinned() {
        let imported = parse_imported_markdown(
            "---\ntitle: \"N\"\n\
             attachment: \"attachments/a.png\" (9 bytes, image/png)\n\
             attachment: \"attachments/a.png\" (99 bytes, image/jpeg)\n\
             attachment: \"attachments/b.png\" (3 bytes, image/png)\n---\n\nbody\n",
            "fallback",
        );
        assert_eq!(imported.attachments.len(), 2);
        assert_eq!(imported.attachments[0].relative_path, "attachments/a.png");
        assert_eq!(imported.attachments[0].size_bytes, 9, "first record wins");
        assert_eq!(imported.attachments[1].relative_path, "attachments/b.png");
    }

    #[test]
    fn import_preflight_notebook_case_match_pinned() {
        // Store at the notebook cap: importing into an
        // existing notebook under a case variant fits (not a
        // new notebook); a genuinely new name refuses.
        let mut store = Store::new();
        store.create_notebook("Work", 0x2f6fed);
        for i in 1..MAX_NOTEBOOKS {
            store.create_notebook(&format!("nb{i}"), 0);
        }
        assert_eq!(store.notebooks.len(), MAX_NOTEBOOKS);
        let mut existing = parse_imported_markdown("# One\n", "one");
        existing.notebook_name = Some("WORK".into());
        assert!(check_import_fits(&store, &[existing]).is_ok());
        let mut fresh = parse_imported_markdown("# Two\n", "two");
        fresh.notebook_name = Some("Brand New".into());
        assert!(check_import_fits(&store, &[fresh]).is_err());
    }

    #[test]
    fn remy_2543_store_fit_counts_every_aggregate_cap() {
        // One notebook, one note with an attachment, and a
        // snapshot revision carrying that attachment: the
        // post-apply shape folder-sync/ENEX projections
        // check. Each aggregate cap binds exactly at the
        // store's count (fits) and one below it (refuses,
        // naming the cap) — revisions and serialized bytes
        // included, not just notes/attachments.
        let mut store = Store::new();
        let nb = store.create_notebook("Work", 0x2f6fed);
        let id = store.create_note("T", "body", Some(nb), 100);
        store.add_attachment(id, "a.png", 3, None, "attachments/a.png", 100);
        store.snapshot_revision(id, 110).unwrap();
        assert_eq!(store.revisions.len(), 1);
        assert_eq!(store.revisions[0].attachments.len(), 1);
        let exact = StoreCaps {
            notebooks: 1,
            notes: 1,
            revisions: 1,
            attachments: 2, // note record + revision record
            bytes: serialize_store(&store).len() as u64,
        };
        assert!(check_store_fits_with(&store, &exact).is_ok());
        for (caps, named) in [
            (
                StoreCaps {
                    notebooks: 0,
                    ..exact
                },
                "notebooks",
            ),
            (StoreCaps { notes: 0, ..exact }, "notes"),
            (
                StoreCaps {
                    revisions: 0,
                    ..exact
                },
                "revisions",
            ),
            (
                StoreCaps {
                    attachments: 1,
                    ..exact
                },
                "attachments",
            ),
            (
                StoreCaps {
                    bytes: exact.bytes - 1,
                    ..exact
                },
                "serialized store bytes",
            ),
        ] {
            let err = check_store_fits_with(&store, &caps).unwrap_err();
            assert!(err.contains(named), "{err} does not name {named}");
        }
    }
}
