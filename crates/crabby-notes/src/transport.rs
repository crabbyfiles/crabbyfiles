//! Folder sync transport: the dumb-folder transport the sync
//! design (`SYNC_DESIGN.md`) always allowed. A sync folder
//! (local disk, USB stick, Syncthing/Dropbox-style replicated
//! folder, mounted WebDAV — anything that is a directory)
//! holds:
//!
//! ```text
//! <folder>/manifest.txt          last published manifest
//! <folder>/blobs/<hash>.note     content-addressed note blobs
//! <folder>/attachments/<path>    attachment files (best effort)
//! ```
//!
//! [`sync_with_folder`] is one full round: read the remote
//! manifest, three-way plan against the last-synced base,
//! apply pulls/deletes/conflicts locally (conflict copies,
//! never last-writer-wins), then publish the merged local
//! manifest + blobs back. Blob reads are hash-verified against
//! the manifest record before anything is applied, so a
//! corrupted or tampered folder cannot inject note content
//! that does not match its manifest. Attachment *files* copy
//! best-effort and never overwrite a differing local file;
//! missing ones are reported, not hidden.
//!
//! Honest limits: no network protocol (no WebDAV/S3 client),
//! no encryption at this layer (the folder sees note bodies —
//! use an encrypted volume/folder if that matters), and
//! concurrent syncs from two devices at the same instant are
//! last-publish-wins on `manifest.txt` (blobs are content-
//! addressed and never deleted, so the next round re-plans
//! from the surviving manifest and conflict-copies divergence
//! instead of losing it).

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use crate::model::{Attachment, Note, Store};
use crate::persist::{
    check_store_fits, place_attachment_dest, read_attachment_source, safe_attachment_rel,
};
use crate::sync::{
    apply_merge_plan, build_manifest, mint_sync_id, note_content_hash, parse_manifest, plan_merge,
    serialize_manifest, valid_device_id, valid_sync_id, ApplyReport, MergeAction, SyncError,
    SyncManifest, MAX_MANIFEST_RECORDS,
};

type Result<T> = std::result::Result<T, SyncError>;

fn err(msg: impl Into<String>) -> SyncError {
    SyncError(msg.into())
}

/// Hostile-folder bounds: a sync folder is untrusted input, so
/// manifest/blob/state reads and attachment copies are capped
/// and symlink/non-regular files are refused.
const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BLOB_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STATE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ATTACHMENT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_BLOB_TAGS: usize = 256;
const MAX_BLOB_ATTACHMENTS: usize = 256;
const MAX_FIELD_BYTES: usize = 16 * 1024;
const MAX_KNOWN_IDS: usize = 100_000;
/// Aggregate budgets for one sync round: per-file caps alone
/// let a hostile folder pull 200k x 16 MiB blobs into memory
/// (and an unsavable store) or copy unbounded attachment
/// bytes. Pulls past the budget refuse before anything is
/// applied; attachment copies past it report as missing.
const MAX_PULL_TOTAL_BYTES: u64 = 128 * 1024 * 1024;
const MAX_SYNC_ATTACHMENTS_TOTAL: usize = 10_000;
/// Most missing-attachment paths one sync round retains
/// (the attachment budget caps copies, but every
/// over-budget attachment was still cloned into the
/// missing list).
pub const MAX_MISSING_ATTACHMENT_PATHS: usize = 10_000;

fn push_missing(missing: &mut Vec<String>, path: &str) {
    if missing.len() < MAX_MISSING_ATTACHMENT_PATHS {
        missing.push(path.to_string());
    }
}
const MAX_SYNC_ATTACHMENT_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Default)]
struct AttachmentBudget {
    count: usize,
    total_bytes: u64,
}

impl AttachmentBudget {
    fn allow(&mut self, att: &Attachment) -> bool {
        self.count += 1;
        if self.count > MAX_SYNC_ATTACHMENTS_TOTAL
            || att.size_bytes > MAX_ATTACHMENT_BYTES
            || self.total_bytes.saturating_add(att.size_bytes) > MAX_SYNC_ATTACHMENT_TOTAL_BYTES
        {
            return false;
        }
        self.total_bytes = self.total_bytes.saturating_add(att.size_bytes);
        true
    }
}

fn read_bounded_text(path: &Path, cap: u64, what: &str) -> Result<String> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| err(format!("read {what} {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(err(format!(
            "{what} {} is not a regular file — refusing",
            path.display()
        )));
    }
    if meta.len() > cap {
        return Err(err(format!(
            "{what} {} is {} bytes, over the {cap}-byte cap — refusing",
            path.display(),
            meta.len()
        )));
    }
    let mut buf = Vec::new();
    // No-follow + nonblocking open: a manifest/blob/state file
    // swapped for a symlink or FIFO after the metadata check
    // above is refused at open, never followed or blocked on.
    crate::persist::open_regular(path, false)
        .and_then(|f| f.take(cap.saturating_add(1)).read_to_end(&mut buf))
        .map_err(|e| err(format!("read {what} {}: {e}", path.display())))?;
    if buf.len() as u64 > cap {
        return Err(err(format!("{what} {} grew over the cap", path.display())));
    }
    String::from_utf8(buf).map_err(|_| err(format!("{what} {} is not UTF-8", path.display())))
}

/// Copy one attachment file between roots without ever
/// escaping either root: the recorded relative path must be a
/// plain relative path (no `..`, no absolute), no symlink
/// component is followed on either side, the source must match
/// the recorded size (and SHA-256 when recorded), and an
/// existing differing destination is never overwritten.
/// Returns false (caller reports it missing) on any refusal.
fn copy_attachment(src_root: &Path, dst_root: &Path, att: &Attachment) -> bool {
    if att.size_bytes > MAX_ATTACHMENT_BYTES {
        return false;
    }
    let Some(rel) = safe_attachment_rel(&att.relative_path) else {
        return false;
    };
    let Some(bytes) = read_attachment_source(src_root, &rel, att.size_bytes) else {
        return false;
    };
    if let Some(expected) = &att.sha256_hex {
        if !expected.eq_ignore_ascii_case(&crate::attachments::sha256_hex(&bytes)) {
            return false;
        }
    }
    place_attachment_dest(dst_root, &rel, &bytes)
}

/// Per-device sync state persisted beside the store file:
/// stable device id, local-id -> sync-id map, and the
/// last-synced base manifest (the three-way merge ancestor).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncState {
    pub device_id: String,
    pub known_ids: BTreeMap<u64, String>,
    pub base: Option<SyncManifest>,
}

const STATE_HEADER: &str = "crabby-notes-sync-state\tv1";

pub fn serialize_state(state: &SyncState) -> String {
    let mut out = format!("{STATE_HEADER}\ndevice\t{}\n", esc(&state.device_id));
    for (local, sync_id) in &state.known_ids {
        out.push_str(&format!("known\t{local}\t{}\n", esc(sync_id)));
    }
    if let Some(base) = &state.base {
        out.push_str("base-begin\n");
        out.push_str(&serialize_manifest(base));
        out.push_str("base-end\n");
    }
    out
}

pub fn parse_state(text: &str) -> Result<SyncState> {
    let mut lines = text.lines();
    if lines.next() != Some(STATE_HEADER) {
        return Err(err("bad sync-state header"));
    }
    let mut state = SyncState::default();
    let mut seen_sync_ids: HashSet<String> = HashSet::new();
    let mut base_text: Option<String> = None;
    for line in lines {
        if let Some(buf) = &mut base_text {
            if line == "base-end" {
                state.base = Some(parse_manifest(buf)?);
                base_text = None;
            } else {
                buf.push_str(line);
                buf.push('\n');
            }
            continue;
        }
        let parts: Vec<&str> = line.splitn(4, '\t').collect();
        match parts.as_slice() {
            ["device", id] => {
                if !state.device_id.is_empty() {
                    return Err(err("duplicate device record in sync state"));
                }
                let id = unesc(id)?;
                if !valid_device_id(&id) {
                    return Err(err("bad device id in sync state"));
                }
                state.device_id = id;
            }
            ["known", local, sync_id] => {
                if state.known_ids.len() >= MAX_KNOWN_IDS {
                    return Err(err("too many known ids in sync state"));
                }
                let local: u64 = local.parse().map_err(|_| err("bad known local id"))?;
                let sync_id = unesc(sync_id)?;
                if !valid_sync_id(&sync_id) {
                    return Err(err("bad known sync id in sync state"));
                }
                // Two locals sharing one sync id would silently
                // collapse to a single manifest record in
                // build_manifest, dropping a note from sync.
                if !seen_sync_ids.insert(sync_id.clone()) {
                    return Err(err("duplicate known sync id in sync state"));
                }
                if state.known_ids.insert(local, sync_id).is_some() {
                    return Err(err("duplicate known local id in sync state"));
                }
            }
            ["base-begin"] => {
                if state.base.is_some() {
                    return Err(err("duplicate base manifest in sync state"));
                }
                base_text = Some(String::new());
            }
            _ => return Err(err(format!("malformed sync-state line: {line:?}"))),
        }
    }
    if base_text.is_some() {
        return Err(err("unterminated base manifest in sync state"));
    }
    // The serializer always writes a device record; a sidecar
    // without one is truncated/corrupt, not a fresh device.
    // Loading it as empty would silently reset known ids and
    // the merge base (resurrected deletes, conflict copies).
    if state.device_id.is_empty() {
        return Err(err("missing device record in sync state"));
    }
    Ok(state)
}

/// Sidecar path for a store file: `<store>.sync-state`.
pub fn state_path_for(store_path: &Path) -> PathBuf {
    let mut s = store_path.as_os_str().to_owned();
    s.push(".sync-state");
    PathBuf::from(s)
}

/// Load the sync-state sidecar. A missing sidecar is a fresh
/// device; a present-but-corrupt/unreadable one is an error —
/// silently resetting the base manifest and known ids would
/// resurrect deletes and conflict-copy the whole library, so
/// sync refuses until the user repairs or removes the file.
pub fn load_state(store_path: &Path, default_device: &str) -> Result<SyncState> {
    let path = state_path_for(store_path);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SyncState {
            device_id: default_device.to_string(),
            ..Default::default()
        }),
        Err(e) => Err(err(format!("read sync state {}: {e}", path.display()))),
        Ok(_) => {
            let text = read_bounded_text(&path, MAX_STATE_BYTES, "sync state")?;
            parse_state(&text)
                .map_err(|e| err(format!("corrupt sync state {}: {}", path.display(), e.0)))
        }
    }
}

pub fn save_state(store_path: &Path, state: &SyncState) -> Result<()> {
    let path = state_path_for(store_path);
    // Never write a sidecar the loader would refuse (invalid
    // or overlong device id from the environment, too many
    // known ids, an oversized base manifest): that bricks
    // every future sync until the user deletes the file by
    // hand. Round-trip through the parser and the size cap
    // before touching the existing file.
    let text = serialize_state(state);
    if text.len() as u64 > MAX_STATE_BYTES {
        return Err(err(format!(
            "sync state exceeds {MAX_STATE_BYTES} bytes; refusing to save an unloadable sidecar"
        )));
    }
    parse_state(&text)
        .map_err(|e| err(format!("refusing to save unloadable sync state: {}", e.0)))?;
    write_atomic(&path, text.as_bytes())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        std::fs::create_dir_all(parent)
            .map_err(|e| err(format!("create {}: {e}", parent.display())))?;
    }
    // Unique create_new temp (0600 on Unix): a hostile sync
    // folder cannot pre-plant a symlink at a predictable temp
    // name and redirect the write, and note bodies in blobs /
    // manifest / state are owner-only.
    let dir = parent
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "sync".into());
    let mut last_err = None;
    for attempt in 0..16u32 {
        let tmp = dir.join(format!(".{name}.tmp-sync-{}-{attempt}", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp) {
            Ok(mut f) => {
                let write = f.write_all(bytes).and_then(|()| f.sync_all());
                drop(f);
                if let Err(e) = write {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(err(format!("write {}: {e}", tmp.display())));
                }
                std::fs::rename(&tmp, path)
                    .map_err(|e| err(format!("rename {}: {e}", path.display())))?;
                // Fsync the parent so the rename itself is
                // durable, as save_store does; a crash must not
                // resurrect the previous manifest/state.
                #[cfg(unix)]
                if let Ok(f) = std::fs::File::open(&dir) {
                    let _ = f.sync_all();
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last_err = Some(e),
            Err(e) => return Err(err(format!("create {}: {e}", tmp.display()))),
        }
    }
    Err(err(format!(
        "cannot create temp beside {}: {}",
        path.display(),
        last_err.map(|e| e.to_string()).unwrap_or_default()
    )))
}

use foundation::text::escape_field as esc;
fn unesc(s: &str) -> Result<String> {
    foundation::text::unescape_field(s).map_err(err)
}

// ------------------------------------------------------------- blobs

const BLOB_HEADER: &str = "crabby-notes-note-blob\tv1";

/// Serialize one note as a sync blob. Header fields are
/// tab-separated/escaped; the body follows verbatim after a
/// blank line so markdown survives byte-exact.
pub fn serialize_blob(note: &Note, notebook_name: Option<&str>) -> String {
    let mut out = format!("{BLOB_HEADER}\n");
    out.push_str(&format!("title\t{}\n", esc(&note.title)));
    out.push_str(&format!("notebook\t{}\n", esc(notebook_name.unwrap_or(""))));
    for tag in &note.tags {
        out.push_str(&format!("tag\t{}\n", esc(tag)));
    }
    out.push_str(&format!(
        "flags\t{}\t{}\t{}\n",
        note.pinned as u8, note.archived as u8, note.trashed as u8
    ));
    out.push_str(&format!(
        "times\t{}\t{}\n",
        note.created_at, note.updated_at
    ));
    if let Some(r) = note.reminder {
        match r.repeat {
            Some(rep) => out.push_str(&format!(
                "reminder\t{}\t{}\t{}\n",
                r.at,
                r.done as u8,
                rep.encode()
            )),
            None => out.push_str(&format!("reminder\t{}\t{}\n", r.at, r.done as u8)),
        }
    }
    for att in &note.attachments {
        out.push_str(&format!(
            "attachment\t{}\t{}\t{}\t{}\t{}\n",
            esc(&att.file_name),
            esc(&att.mime),
            att.size_bytes,
            esc(att.sha256_hex.as_deref().unwrap_or("")),
            esc(&att.relative_path),
        ));
    }
    out.push('\n');
    out.push_str(&note.body);
    out
}

pub fn parse_blob(text: &str) -> Result<(Note, Option<String>)> {
    let (header, body) = text
        .split_once("\n\n")
        .ok_or_else(|| err("blob missing body separator"))?;
    let mut lines = header.lines();
    if lines.next() != Some(BLOB_HEADER) {
        return Err(err("bad blob header"));
    }
    let mut note = Note {
        id: 0,
        title: String::new(),
        body: body.to_string(),
        notebook_id: None,
        tags: Vec::new(),
        pinned: false,
        archived: false,
        trashed: false,
        created_at: 0,
        updated_at: 0,
        attachments: Vec::new(),
        reminder: None,
    };
    let mut notebook = None;
    // Singleton records must appear exactly once: the
    // serializer writes one of each, so a missing or duplicate
    // title/notebook/flags/times record is a corrupt or crafted
    // blob, not a note with defaulted fields. (Reminder stays
    // optional for older blobs; tags/attachments repeat.)
    let (mut seen_title, mut seen_notebook, mut seen_flags, mut seen_times) =
        (false, false, false, false);
    let flag = |v: &str| -> Result<bool> {
        match v {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(err("bad blob flag")),
        }
    };
    for line in lines {
        // Blob records carry at most 6 fields; sentinel cap
        // against tab-flood lines (see persist).
        let parts: Vec<&str> = line.splitn(7, '\t').collect();
        match parts.as_slice() {
            ["title", v] => {
                if seen_title {
                    return Err(err("duplicate blob title"));
                }
                seen_title = true;
                if v.len() > MAX_FIELD_BYTES {
                    return Err(err("blob title over cap"));
                }
                note.title = unesc(v)?;
            }
            ["notebook", v] => {
                if seen_notebook {
                    return Err(err("duplicate blob notebook"));
                }
                seen_notebook = true;
                if v.len() > MAX_FIELD_BYTES {
                    return Err(err("blob notebook over cap"));
                }
                let v = unesc(v)?;
                notebook = if v.is_empty() { None } else { Some(v) };
            }
            ["tag", v] => {
                if note.tags.len() >= MAX_BLOB_TAGS || v.len() > MAX_FIELD_BYTES {
                    return Err(err("blob tags over cap"));
                }
                note.tags.push(unesc(v)?);
            }
            ["flags", p, a, t] => {
                if seen_flags {
                    return Err(err("duplicate blob flags"));
                }
                seen_flags = true;
                note.pinned = flag(p)?;
                note.archived = flag(a)?;
                note.trashed = flag(t)?;
            }
            ["times", c, u] => {
                if seen_times {
                    return Err(err("duplicate blob times"));
                }
                seen_times = true;
                note.created_at = c.parse().map_err(|_| err("bad blob created_at"))?;
                note.updated_at = u.parse().map_err(|_| err("bad blob updated_at"))?;
            }
            ["reminder", at, done] | ["reminder", at, done, _] => {
                // Older blobs lack this line (no reminder);
                // duplicate/out-of-range is malformed, and the
                // content hash check would refuse it anyway.
                if note.reminder.is_some() {
                    return Err(err("duplicate blob reminder"));
                }
                let at: i64 = at.parse().map_err(|_| err("bad blob reminder_at"))?;
                if !crate::model::valid_reminder_at(at) {
                    return Err(err("blob reminder_at out of range"));
                }
                let repeat = match parts.as_slice() {
                    [_, _, _, encoded] => Some(
                        crate::model::ReminderRepeat::decode(encoded)
                            .filter(|rep| rep.is_valid(at))
                            .ok_or_else(|| err("bad blob reminder repeat"))?,
                    ),
                    _ => None,
                };
                note.reminder = Some(crate::model::Reminder {
                    at,
                    done: flag(done)?,
                    repeat,
                });
            }
            ["attachment", name, mime, size, sha, rel] => {
                if note.attachments.len() >= MAX_BLOB_ATTACHMENTS
                    || name.len() > MAX_FIELD_BYTES
                    || mime.len() > MAX_FIELD_BYTES
                    || sha.len() > MAX_FIELD_BYTES
                    || rel.len() > MAX_FIELD_BYTES
                {
                    return Err(err("blob attachments over cap"));
                }
                // Attachment record validity (path/mime/hash/
                // size) is enforced by validate_remote_note at
                // apply time, which strips unsafe records and
                // reports the file missing while the note still
                // pulls; rejecting the whole blob here would
                // lose the note over one bad record.
                let sha = unesc(sha)?;
                note.attachments.push(Attachment {
                    id: 0,
                    file_name: unesc(name)?,
                    mime: unesc(mime)?,
                    size_bytes: size.parse().map_err(|_| err("bad attachment size"))?,
                    sha256_hex: if sha.is_empty() { None } else { Some(sha) },
                    relative_path: unesc(rel)?,
                });
            }
            _ => {
                // Snippet only: a malformed line can be
                // blob-sized, and the error must not copy it.
                let snippet: String = line.chars().take(128).collect();
                return Err(err(format!("malformed blob line: {snippet:?}")));
            }
        }
    }
    if !(seen_title && seen_notebook && seen_flags && seen_times) {
        return Err(err("blob missing singleton record"));
    }
    note.tags.sort();
    note.tags.dedup();
    Ok((note, notebook))
}

fn blob_path(dir: &Path, hash: &str) -> PathBuf {
    dir.join("blobs").join(format!("{hash}.note"))
}

/// Publish the store's manifest + live-note blobs into `dir`.
/// Returns the published manifest. Attachment files under
/// `attach_base` copy best-effort; missing ones are returned.
pub fn publish_folder(
    store: &Store,
    known_ids: &BTreeMap<u64, String>,
    previous: Option<&SyncManifest>,
    dir: &Path,
    device_id: &str,
    now: i64,
    attach_base: Option<&Path>,
) -> Result<(SyncManifest, Vec<String>)> {
    let manifest = build_manifest(store, device_id, known_ids, previous, now);
    if manifest.records.len() > MAX_MANIFEST_RECORDS {
        return Err(err(format!(
            "manifest would exceed the {MAX_MANIFEST_RECORDS}-record cap — refusing to publish an unloadable manifest"
        )));
    }
    std::fs::create_dir_all(dir.join("blobs"))
        .map_err(|e| err(format!("create {}: {e}", dir.display())))?;
    let mut missing = Vec::new();
    let mut budget = AttachmentBudget::default();
    // Notebook names indexed once (first wins, as the
    // per-note linear find did) instead of rescanning all
    // notebooks for every published note.
    let mut notebook_names: std::collections::HashMap<u64, &str> = std::collections::HashMap::new();
    for notebook in &store.notebooks {
        notebook_names.entry(notebook.id).or_insert(&notebook.name);
    }
    for note in &store.notes {
        let sync_id = known_ids
            .get(&note.id)
            .cloned()
            .unwrap_or_else(|| mint_sync_id(device_id, note.id));
        let Some(record) = manifest.records.get(&sync_id) else {
            continue;
        };
        let notebook_name = note
            .notebook_id
            .and_then(|id| notebook_names.get(&id).copied());
        let path = blob_path(dir, &record.content_hash);
        // Skip only a real regular file already there: a planted
        // symlink/FIFO at the blob path must not suppress the
        // write (write_atomic's rename replaces it, unfollowed).
        let already = std::fs::symlink_metadata(&path)
            .map(|m| m.is_file())
            .unwrap_or(false);
        if !already {
            write_atomic(&path, serialize_blob(note, notebook_name).as_bytes())?;
        }
        if let Some(base) = attach_base {
            for att in &note.attachments {
                if !budget.allow(att) || !copy_attachment(base, &dir.join("attachments"), att) {
                    push_missing(&mut missing, &att.relative_path);
                }
            }
        }
    }
    write_atomic(
        &dir.join("manifest.txt"),
        serialize_manifest(&manifest).as_bytes(),
    )?;
    Ok((manifest, missing))
}

/// Read + hash-verify one remote blob. A blob whose content
/// does not hash to the manifest record is refused outright.
/// `remaining_budget` caps the read itself: checking the
/// pull total only after reading+parsing+hashing retained
/// a whole extra blob past the budget.
fn read_blob(dir: &Path, hash: &str, remaining_budget: u64) -> Result<(Note, Option<String>, u64)> {
    let path = blob_path(dir, hash);
    let text = read_bounded_text(&path, MAX_BLOB_BYTES.min(remaining_budget), "blob")?;
    let bytes = text.len() as u64;
    let (note, notebook) = parse_blob(&text)?;
    let actual = note_content_hash(&note, notebook.as_deref());
    if actual != hash {
        return Err(err(format!(
            "blob hash mismatch: manifest {hash}, content {actual} — refusing"
        )));
    }
    Ok((note, notebook, bytes))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderSyncReport {
    pub apply: ApplyReport,
    pub pushed: usize,
    pub push_deleted: usize,
    pub unchanged: usize,
    /// Attachment files referenced but not copied (missing on
    /// the publishing side, or already present locally).
    pub attachments_missing: Vec<String>,
}

/// One full folder-sync round against `dir`, mutating `store`
/// and `state` (known ids + new base). The caller persists
/// the store and [`save_state`] afterwards.
pub fn sync_with_folder(
    store: &mut Store,
    state: &mut SyncState,
    dir: &Path,
    now: i64,
    attach_base: Option<&Path>,
    conflict_date: &str,
) -> Result<FolderSyncReport> {
    // Preflight before mutating or publishing anything: an
    // invalid device id (e.g. overlong CRABBY_NOTES_DEVICE) or
    // a library past the sidecar/manifest caps would otherwise
    // apply locally, publish, and only then fail to persist a
    // loadable sync state.
    if !valid_device_id(&state.device_id) {
        return Err(err(
            "sync device id is empty, overlong, or contains controls — refusing",
        ));
    }
    if store.notes.len() > MAX_KNOWN_IDS || state.known_ids.len() > MAX_KNOWN_IDS {
        return Err(err(format!(
            "library exceeds the {MAX_KNOWN_IDS}-note sync-state cap — refusing before applying anything"
        )));
    }
    let base_records = state.base.as_ref().map_or(0, |b| b.records.len());
    if store.notes.len() + base_records > MAX_MANIFEST_RECORDS {
        return Err(err(format!(
            "library plus tombstones exceeds the {MAX_MANIFEST_RECORDS}-record manifest cap — refusing before applying anything"
        )));
    }
    // Mint stable ids for notes never synced before planning,
    // so local manifest ids match what apply/publish record.
    for note in &store.notes {
        state
            .known_ids
            .entry(note.id)
            .or_insert_with(|| mint_sync_id(&state.device_id, note.id));
    }
    // Only a genuinely absent manifest means "empty remote".
    // An unreadable/corrupt one must refuse: treating it as
    // empty would publish over the other device's records and
    // its next round could pull-delete its own notes.
    let manifest_path = dir.join("manifest.txt");
    let remote = match std::fs::symlink_metadata(&manifest_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SyncManifest::default(),
        Err(e) => {
            return Err(err(format!(
                "read manifest {}: {e}",
                manifest_path.display()
            )))
        }
        Ok(_) => parse_manifest(&read_bounded_text(
            &manifest_path,
            MAX_MANIFEST_BYTES,
            "manifest",
        )?)?,
    };
    let base = state.base.clone().unwrap_or_default();
    let local = build_manifest(
        store,
        &state.device_id,
        &state.known_ids,
        state.base.as_ref(),
        now,
    );
    let titles: BTreeMap<String, String> = store
        .notes
        .iter()
        .filter_map(|n| {
            state
                .known_ids
                .get(&n.id)
                .map(|sid| (sid.clone(), n.title.clone()))
        })
        .collect();
    let plan = plan_merge(&base, &local, &remote, &titles, conflict_date);

    // Fetch + verify blobs the plan needs before applying any.
    let mut remote_notes: BTreeMap<String, Note> = BTreeMap::new();
    let mut remote_notebooks: BTreeMap<String, String> = BTreeMap::new();
    let mut pull_total_bytes = 0u64;
    for action in &plan {
        let sync_id = match action {
            MergeAction::Pull(id) => Some(id),
            MergeAction::Conflict { sync_id, .. } => Some(sync_id),
            _ => None,
        };
        if let Some(sync_id) = sync_id {
            if let Some(record) = remote.records.get(sync_id) {
                if !record.deleted {
                    let remaining = MAX_PULL_TOTAL_BYTES.saturating_sub(pull_total_bytes);
                    let (note, notebook, bytes) = read_blob(dir, &record.content_hash, remaining)?;
                    pull_total_bytes = pull_total_bytes.saturating_add(bytes);
                    if pull_total_bytes > MAX_PULL_TOTAL_BYTES {
                        return Err(err(format!(
                            "sync pull exceeds {MAX_PULL_TOTAL_BYTES} bytes total — refusing before applying anything"
                        )));
                    }
                    if let Some(name) = notebook {
                        remote_notebooks.insert(sync_id.clone(), name);
                    }
                    remote_notes.insert(sync_id.clone(), note);
                }
            }
        }
    }
    // Store-fit preflight on the actual post-apply state:
    // apply the plan to a clone and check every aggregate
    // cap (notebooks/notes/revisions/attachments/
    // serialized bytes) on the result, swapping it in only
    // when it fits. An existing-plus-incoming sum cannot
    // express this apply: a pull over a known note first
    // snapshots the local note into a revision (a new
    // revision record carrying the old body/tags/
    // attachments, unless identical-to-latest or pruned)
    // and then replaces its attachments, a conflict copy
    // may dedupe to nothing, a pull-delete only trashes,
    // an invalid remote note is skipped and unsafe
    // attachment records are stripped, and a notebook name
    // may reuse an existing notebook or create one. The
    // sum undercounted snapshot revisions/bytes (applying
    // first and failing at save left an unsavable store
    // with the manifest already published) and
    // over-refused benign updates/replacements/deletes at
    // a cap by counting incoming records as pure
    // additions. On refusal the real store and known ids
    // are untouched by the apply and nothing is published.
    let mut projected_store = store.clone();
    let mut projected_known_ids = state.known_ids.clone();
    let apply = apply_merge_plan(
        &mut projected_store,
        &mut projected_known_ids,
        &plan,
        &remote_notes,
        &remote_notebooks,
        now,
    );
    if let Err(over) = check_store_fits(&projected_store) {
        return Err(err(format!(
            "sync would exceed store caps ({over}); refusing before applying anything"
        )));
    }
    *store = projected_store;
    state.known_ids = projected_known_ids;
    // Attachment files for pulled/conflict notes: copy in,
    // never overwrite a differing local file.
    let mut missing = Vec::new();
    if let Some(base_dir) = attach_base {
        let mut budget = AttachmentBudget::default();
        for note in remote_notes.values() {
            for att in &note.attachments {
                if !budget.allow(att) || !copy_attachment(&dir.join("attachments"), base_dir, att) {
                    push_missing(&mut missing, &att.relative_path);
                }
            }
        }
    }
    // Publish merged state; this manifest becomes the new base.
    for note in &store.notes {
        state
            .known_ids
            .entry(note.id)
            .or_insert_with(|| mint_sync_id(&state.device_id, note.id));
    }
    let (published, publish_missing) = publish_folder(
        store,
        &state.known_ids,
        Some(&local),
        dir,
        &state.device_id,
        now,
        attach_base,
    )?;
    missing.extend(publish_missing);
    missing.sort();
    missing.dedup();
    state.base = Some(published);
    Ok(FolderSyncReport {
        pushed: plan
            .iter()
            .filter(|a| matches!(a, MergeAction::Push(_)))
            .count(),
        push_deleted: plan
            .iter()
            .filter(|a| matches!(a, MergeAction::PushDelete(_)))
            .count(),
        unchanged: plan
            .iter()
            .filter(|a| matches!(a, MergeAction::Unchanged(_) | MergeAction::Converged(_)))
            .count(),
        apply,
        attachments_missing: missing,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-notes-transport-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn attachment_budget_is_aggregate() {
        let mut budget = AttachmentBudget::default();
        let att = |size: u64| Attachment {
            id: 0,
            file_name: "a.bin".into(),
            mime: "application/octet-stream".into(),
            size_bytes: size,
            sha256_hex: None,
            relative_path: "attachments/a.bin".into(),
        };
        for _ in 0..4 {
            assert!(budget.allow(&att(MAX_ATTACHMENT_BYTES)));
        }
        assert!(!budget.allow(&att(MAX_ATTACHMENT_BYTES)));
        assert!(!budget.allow(&att(MAX_ATTACHMENT_BYTES + 1)));
    }

    #[cfg(unix)]
    #[test]
    fn publish_replaces_planted_blob_symlink() {
        let dir = temp_dir("blob-symlink");
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"victim").unwrap();
        let mut store = Store::new();
        store.create_note("T", "body", None, 100);
        let mut state = SyncState {
            device_id: "dev".into(),
            ..Default::default()
        };
        // First sync publishes; then plant a symlink over the
        // blob and re-publish from a fresh store view.
        sync_with_folder(&mut store, &mut state, &dir, 110, None, "2026-12-18").unwrap();
        let blobs: Vec<_> = std::fs::read_dir(dir.join("blobs"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        assert_eq!(blobs.len(), 1);
        std::fs::remove_file(&blobs[0]).unwrap();
        std::os::unix::fs::symlink(&victim, &blobs[0]).unwrap();
        let mut other = Store::new();
        let mut other_state = SyncState {
            device_id: "dev2".into(),
            ..Default::default()
        };
        // Pull must refuse the symlinked blob (hash/no-follow),
        // and the victim is untouched either way.
        let _ = sync_with_folder(&mut other, &mut other_state, &dir, 120, None, "2026-12-18");
        assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
        assert!(other.notes.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn publish_folder_first_duplicate_notebook_id_wins() {
        // Pin for the indexed notebook-name lookup in
        // publish_folder (#2217 cross-review): with two
        // notebooks sharing an id (corrupt/hand-edited store),
        // the first name is the one published in the blob --
        // and it must agree with the manifest hash, which is
        // built through the same first-wins index, or
        // read_blob would refuse the published blob.
        let dir = temp_dir("dup-notebook");
        let mut store = Store::new();
        let nb = store.create_notebook("First", 0x111111);
        store.notebooks.push(crate::model::Notebook {
            id: nb,
            name: "Second".into(),
            color_rgb: 0x222222,
        });
        store.create_note("T", "body", Some(nb), 100);
        let (manifest, missing) =
            publish_folder(&store, &BTreeMap::new(), None, &dir, "dev", 110, None).unwrap();
        assert!(missing.is_empty());
        assert_eq!(manifest.records.len(), 1);
        let record = manifest.records.values().next().unwrap();
        let (_note, notebook, _bytes) =
            read_blob(&dir, &record.content_hash, MAX_PULL_TOTAL_BYTES).unwrap();
        assert_eq!(notebook.as_deref(), Some("First"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blob_and_state_round_trip() {
        let mut store = Store::new();
        let nb = store.create_notebook("Work\tNotes", 0x123456);
        let id = store.create_note("T\tle", "body\n\n---\nnot front matter\n", Some(nb), 100);
        store.add_tag(id, "sync", 100);
        let note = store.note(id).unwrap().clone();
        let text = serialize_blob(&note, Some("Work\tNotes"));
        let (back, notebook) = parse_blob(&text).unwrap();
        assert_eq!(back.title, note.title);
        assert_eq!(back.body, note.body);
        assert_eq!(back.tags, note.tags);
        assert_eq!(notebook.as_deref(), Some("Work\tNotes"));
        assert_eq!(
            note_content_hash(&back, notebook.as_deref()),
            note_content_hash(&note, Some("Work\tNotes"))
        );

        let mut state = SyncState {
            device_id: "lap\ttop".into(),
            known_ids: [(7, "lap-7".into())].into(),
            base: Some(build_manifest(
                &store,
                "lap\ttop",
                &BTreeMap::new(),
                None,
                200,
            )),
        };
        let parsed = parse_state(&serialize_state(&state)).unwrap();
        assert_eq!(parsed, state);
        state.base = None;
        assert_eq!(parse_state(&serialize_state(&state)).unwrap(), state);
        assert!(parse_state("nope\n").is_err());
    }

    #[test]
    fn parse_state_rejects_tampered_ids() {
        let ok = "crabby-notes-sync-state\tv1\ndevice\tlap\\ttop\nknown\t7\tlap-7\n";
        assert!(parse_state(ok).is_ok());
        for bad in [
            // duplicate device record
            "crabby-notes-sync-state\tv1\ndevice\ta\ndevice\tb\n",
            // empty / control-char / oversized device id
            "crabby-notes-sync-state\tv1\ndevice\t\n",
            "crabby-notes-sync-state\tv1\ndevice\ta\\nb\n",
            // traversal / grammar-invalid / empty known sync id
            "crabby-notes-sync-state\tv1\ndevice\ta\nknown\t1\t../evil\n",
            "crabby-notes-sync-state\tv1\ndevice\ta\nknown\t1\t-has space\n",
            "crabby-notes-sync-state\tv1\ndevice\ta\nknown\t1\t\n",
            // duplicate known local id, and two locals sharing a sync id
            "crabby-notes-sync-state\tv1\ndevice\ta\nknown\t1\tx-1\nknown\t1\tx-2\n",
            "crabby-notes-sync-state\tv1\ndevice\ta\nknown\t1\tx-1\nknown\t2\tx-1\n",
        ] {
            assert!(parse_state(bad).is_err(), "accepted {bad:?}");
        }
        let long_device = format!("crabby-notes-sync-state\tv1\ndevice\t{}\n", "d".repeat(257));
        assert!(parse_state(&long_device).is_err());
        let long_sync = format!(
            "crabby-notes-sync-state\tv1\ndevice\ta\nknown\t1\t{}\n",
            "s".repeat(257)
        );
        assert!(parse_state(&long_sync).is_err());
    }

    #[test]
    fn folder_sync_two_stores_pull_conflict_delete() {
        let dir = temp_dir("round");
        // Device A publishes two notes.
        let mut a = Store::new();
        let a1 = a.create_note("Shared", "from A", None, 100);
        let a2 = a.create_note("Doomed", "bye", None, 100);
        let mut state_a = SyncState {
            device_id: "laptop".into(),
            ..Default::default()
        };
        let r = sync_with_folder(&mut a, &mut state_a, &dir, 110, None, "2026-12-17").unwrap();
        assert_eq!(r.pushed, 2);

        // Device B (empty) pulls both.
        let mut b = Store::new();
        let mut state_b = SyncState {
            device_id: "phone".into(),
            ..Default::default()
        };
        let r = sync_with_folder(&mut b, &mut state_b, &dir, 120, None, "2026-12-17").unwrap();
        assert_eq!(r.apply.pulled.len(), 2);
        assert_eq!(b.notes.len(), 2);

        // Both edit Shared differently; A deletes Doomed.
        let b_shared = b.notes.iter().find(|n| n.title == "Shared").unwrap().id;
        b.notes.iter_mut().find(|n| n.id == b_shared).unwrap().body = "from B".into();
        a.notes.iter_mut().find(|n| n.id == a1).unwrap().body = "from A v2".into();
        a.trash(a2, 135);
        assert!(a.purge(a2));
        sync_with_folder(&mut a, &mut state_a, &dir, 140, None, "2026-12-17").unwrap();
        let r = sync_with_folder(&mut b, &mut state_b, &dir, 150, None, "2026-12-17").unwrap();
        // Conflict copy kept both edits; delete pulled as trash.
        assert_eq!(r.apply.conflicts.len(), 1);
        assert_eq!(r.apply.pull_deleted.len(), 1);
        let bodies: Vec<&str> = b.notes.iter().map(|n| n.body.as_str()).collect();
        assert!(bodies.contains(&"from B"));
        assert!(bodies.contains(&"from A v2"));
        assert!(
            b.notes
                .iter()
                .find(|n| n.title == "Doomed")
                .unwrap()
                .trashed
        );

        // Second round is a no-op pull-wise (conflict copy pushes).
        let r = sync_with_folder(&mut b, &mut state_b, &dir, 160, None, "2026-12-17").unwrap();
        assert!(r.apply.pulled.is_empty());
        assert!(r.apply.conflicts.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_blob_is_refused() {
        let dir = temp_dir("tamper");
        let mut a = Store::new();
        a.create_note("Real", "real body", None, 100);
        let mut state_a = SyncState {
            device_id: "laptop".into(),
            ..Default::default()
        };
        sync_with_folder(&mut a, &mut state_a, &dir, 110, None, "2026-12-17").unwrap();
        // Tamper with the blob body in the folder.
        let blob = std::fs::read_dir(dir.join("blobs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let text = std::fs::read_to_string(&blob).unwrap();
        std::fs::write(&blob, text.replace("real body", "evil body")).unwrap();
        let mut b = Store::new();
        let mut state_b = SyncState {
            device_id: "phone".into(),
            ..Default::default()
        };
        let result = sync_with_folder(&mut b, &mut state_b, &dir, 120, None, "2026-12-17");
        assert!(result.is_err());
        assert!(b.notes.is_empty(), "nothing applied from tampered blob");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn store_with_attachment(rel: &str, bytes: &[u8]) -> Store {
        let mut store = Store::new();
        let id = store.create_note("With file", "body", None, 100);
        store
            .notes
            .iter_mut()
            .find(|n| n.id == id)
            .unwrap()
            .attachments
            .push(Attachment {
                id: 0,
                file_name: "pic.bin".into(),
                mime: "application/octet-stream".into(),
                size_bytes: bytes.len() as u64,
                sha256_hex: Some(crate::attachments::sha256_hex(bytes)),
                relative_path: rel.into(),
            });
        store
    }

    #[test]
    fn hostile_attachment_path_never_escapes_roots() {
        let root = temp_dir("traversal");
        let sync_dir = root.join("sync");
        let base_a = root.join("a");
        std::fs::create_dir_all(base_a.join("attachments")).unwrap();
        std::fs::write(base_a.join("attachments/pic.bin"), b"data").unwrap();
        let mut a = store_with_attachment("attachments/pic.bin", b"data");
        let mut state_a = SyncState {
            device_id: "laptop".into(),
            ..Default::default()
        };
        sync_with_folder(
            &mut a,
            &mut state_a,
            &sync_dir,
            110,
            Some(&base_a),
            "2026-12-17",
        )
        .unwrap();
        // Tamper only the attachment path in the blob. The
        // content hash covers attachment SHA-256s, not paths,
        // so the blob still hash-verifies — path safety must
        // come from the copy itself.
        let blob = std::fs::read_dir(sync_dir.join("blobs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let text = std::fs::read_to_string(&blob).unwrap();
        std::fs::write(&blob, text.replace("attachments/pic.bin", "../../evil.bin")).unwrap();
        let base_b = root.join("b");
        std::fs::create_dir_all(&base_b).unwrap();
        let mut b = Store::new();
        let mut state_b = SyncState {
            device_id: "phone".into(),
            ..Default::default()
        };
        let r = sync_with_folder(
            &mut b,
            &mut state_b,
            &sync_dir,
            120,
            Some(&base_b),
            "2026-12-17",
        )
        .unwrap();
        assert_eq!(b.notes.len(), 1, "note itself still pulls");
        assert!(r.attachments_missing.iter().any(|m| m == "../../evil.bin"));
        assert!(
            !root.join("evil.bin").exists(),
            "nothing written outside attach base"
        );
        assert!(!base_b.join("evil.bin").exists());

        // Publish side: a local record pointing outside the
        // attach base is refused, not copied into the folder.
        std::fs::write(root.join("secret.bin"), b"data").unwrap();
        let store = store_with_attachment("../secret.bin", b"data");
        let (_m, missing) = publish_folder(
            &store,
            &BTreeMap::new(),
            None,
            &root.join("sync2"),
            "laptop",
            130,
            Some(&base_a),
        )
        .unwrap();
        assert!(missing.iter().any(|m| m == "../secret.bin"));
        assert!(!root.join("sync2/secret.bin").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_state_and_unreadable_manifest_refuse() {
        let root = temp_dir("refuse");
        let store_path = root.join("store.txt");
        std::fs::write(state_path_for(&store_path), "garbage\n").unwrap();
        assert!(
            load_state(&store_path, "dev").is_err(),
            "corrupt sidecar refuses"
        );
        std::fs::remove_file(state_path_for(&store_path)).unwrap();
        assert!(
            load_state(&store_path, "dev").is_ok(),
            "missing sidecar is fresh"
        );

        // manifest.txt present but a directory: not "empty remote".
        let sync_dir = root.join("sync");
        std::fs::create_dir_all(sync_dir.join("manifest.txt")).unwrap();
        let mut store = Store::new();
        store.create_note("Mine", "body", None, 100);
        let mut state = SyncState {
            device_id: "laptop".into(),
            ..Default::default()
        };
        assert!(
            sync_with_folder(&mut store, &mut state, &sync_dir, 110, None, "2026-12-17").is_err()
        );
        assert_eq!(store.notes.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn save_state_ignores_planted_tmp_symlink() {
        let root = temp_dir("tmp-symlink");
        let store_path = root.join("store.txt");
        let victim = root.join("victim.txt");
        std::fs::write(&victim, "keep me").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, root.join("store.txt.tmp-sync")).unwrap();
        let state = SyncState {
            device_id: "laptop".into(),
            ..Default::default()
        };
        save_state(&store_path, &state).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
        assert_eq!(load_state(&store_path, "x").unwrap().device_id, "laptop");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(state_path_for(&store_path))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn blob_field_caps() {
        let mut text = format!("{BLOB_HEADER}\ntitle\tT\n");
        for i in 0..=MAX_BLOB_TAGS {
            text.push_str(&format!("tag\tt{i}\n"));
        }
        text.push_str("\nbody");
        assert!(parse_blob(&text).is_err());
    }

    #[test]
    fn blob_carries_reminder_and_old_blobs_still_parse() {
        let mut store = Store::new();
        let id = store.create_note("Dentist", "body", None, 100);
        store.set_reminder(id, 1_800_000_000, 100);
        let note = store.note(id).unwrap().clone();
        let blob = serialize_blob(&note, None);
        let (back, _) = parse_blob(&blob).unwrap();
        assert_eq!(back.reminder, note.reminder);
        assert_eq!(
            note_content_hash(&back, None),
            note_content_hash(&note, None)
        );
        // A pre-reminder blob (no reminder line) parses with no
        // reminder and keeps its original hash.
        let mut plain = note.clone();
        plain.reminder = None;
        let old_blob = serialize_blob(&plain, None);
        assert!(!old_blob.contains("reminder"));
        let (back, _) = parse_blob(&old_blob).unwrap();
        assert_eq!(back.reminder, None);
        // Tampered reminder line breaks the hash, as it should.
        let tampered = blob.replace("1800000000", "1800003600");
        let (back, _) = parse_blob(&tampered).unwrap();
        assert_ne!(
            note_content_hash(&back, None),
            note_content_hash(&note, None)
        );
    }

    #[test]
    fn blob_singletons_and_attachment_records_are_strict() {
        let mut store = Store::new();
        let id = store.create_note("T", "body", None, 100);
        store
            .add_attachment(id, "a.png", 3, None, "attachments/a.png", 100)
            .unwrap();
        let good = serialize_blob(store.note(id).unwrap(), None);
        assert!(parse_blob(&good).is_ok());
        // Missing / duplicate singleton records are corruption,
        // not defaulted fields.
        let no_times: String = good
            .lines()
            .filter(|l| !l.starts_with("times\t"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n\nbody";
        assert!(parse_blob(&no_times).is_err(), "missing times");
        let dup_title = good.replacen("title\tT\n", "title\tT\ntitle\tU\n", 1);
        assert!(parse_blob(&dup_title).is_err(), "duplicate title");
        let bad_flag = good.replacen("flags\t0\t0\t0", "flags\tyes\t0\t0", 1);
        assert!(parse_blob(&bad_flag).is_err(), "non-0/1 flag");
        // Hostile attachment records still parse here; they are
        // stripped at apply time (validate_remote_note) so the
        // note pulls and the file reports missing — see
        // hostile_attachment_path_never_escapes_roots.
        let hostile = good.replace("attachments/a.png", "../escape.png");
        assert!(parse_blob(&hostile).is_ok());
    }

    #[test]
    fn sync_state_requires_device_and_save_never_writes_unloadable() {
        // Truncated sidecar (header only) is corrupt, not fresh.
        assert!(parse_state(&format!("{STATE_HEADER}\n")).is_err());
        let dir = temp_dir("state-save");
        let store_path = dir.join("store.txt");
        let good = SyncState {
            device_id: "laptop".into(),
            ..Default::default()
        };
        save_state(&store_path, &good).unwrap();
        let before = std::fs::read(state_path_for(&store_path)).unwrap();
        // Overlong device id (e.g. from the environment) must
        // refuse before touching the good sidecar.
        let bad = SyncState {
            device_id: "x".repeat(300),
            ..Default::default()
        };
        assert!(save_state(&store_path, &bad).is_err());
        assert_eq!(std::fs::read(state_path_for(&store_path)).unwrap(), before);
        assert_eq!(load_state(&store_path, "other").unwrap(), good);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_refuses_invalid_device_before_publishing() {
        let dir = temp_dir("bad-device");
        let mut store = Store::new();
        store.create_note("T", "body", None, 100);
        let mut state = SyncState {
            device_id: "x".repeat(300),
            ..Default::default()
        };
        assert!(sync_with_folder(&mut store, &mut state, &dir, 100, None, "2026-12-18").is_err());
        assert!(!dir.join("manifest.txt").exists(), "nothing published");
        assert!(state.known_ids.is_empty(), "nothing minted/applied");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Device A publishes one note (in notebook "Work",
    /// with `attachments` attachment records); device B
    /// pulls it. Both states carry the shared base, so a
    /// later A edit plans as a Pull update on B.
    fn remy_2543_pair(dir: &Path, attachments: usize) -> (Store, SyncState, Store, SyncState, u64) {
        let mut a = Store::new();
        let nb = a.create_notebook("Work", 0x2f6fed);
        let a_id = a.create_note("Shared", "v1", Some(nb), 100);
        for _ in 0..attachments {
            a.add_attachment(a_id, "a.png", 3, None, "attachments/a.png", 100)
                .unwrap();
        }
        let mut state_a = SyncState {
            device_id: "laptop".into(),
            ..Default::default()
        };
        sync_with_folder(&mut a, &mut state_a, dir, 110, None, "2026-12-29").unwrap();
        let mut b = Store::new();
        let mut state_b = SyncState {
            device_id: "phone".into(),
            ..Default::default()
        };
        let r = sync_with_folder(&mut b, &mut state_b, dir, 120, None, "2026-12-29").unwrap();
        assert_eq!(r.apply.pulled.len(), 1);
        assert_eq!(b.notes.len(), 1);
        assert_eq!(b.notes[0].attachments.len(), attachments);
        (a, state_a, b, state_b, a_id)
    }

    #[test]
    fn remy_2543_snapshot_revision_over_revision_cap_refuses() {
        // A pull update snapshots the local note into a new
        // revision before replacing it. At the revision cap
        // that snapshot is the record that breaks the store;
        // the old notes/notebooks/attachments-only preflight
        // let it apply (and publish) and only the save
        // refused. The projection must refuse before
        // applying or publishing anything.
        use crate::persist::MAX_REVISIONS;
        let dir = temp_dir("remy2543-snapshot");
        let (mut a, mut state_a, mut b, mut state_b, a_id) = remy_2543_pair(&dir, 1);
        let b_id = b.notes[0].id;
        // Pinned filler revisions at the cap: a snapshot
        // prune (oldest unpinned per note) cannot make room.
        b.revisions = (0..MAX_REVISIONS)
            .map(|i| crate::model::NoteRevision {
                id: 1_000_000 + i as u64,
                note_id: b_id,
                title: "old".into(),
                body: "old".into(),
                notebook_id: None,
                tags: Vec::new(),
                attachments: Vec::new(),
                saved_at: 0,
                label: None,
                pinned: true,
            })
            .collect();
        b.next_id = 1_000_000 + MAX_REVISIONS as u64 + 1;
        let base_before = state_b.base.clone();
        a.notes.iter_mut().find(|n| n.id == a_id).unwrap().body = "v2".into();
        sync_with_folder(&mut a, &mut state_a, &dir, 130, None, "2026-12-29").unwrap();
        let manifest_before = std::fs::read(dir.join("manifest.txt")).unwrap();
        let err =
            sync_with_folder(&mut b, &mut state_b, &dir, 140, None, "2026-12-29").unwrap_err();
        assert!(err.0.contains("revisions"), "{err:?}");
        assert_eq!(b.notes[0].body, "v1", "nothing applied");
        assert_eq!(b.revisions.len(), MAX_REVISIONS, "no snapshot landed");
        assert_eq!(state_b.base, base_before, "base not advanced");
        assert_eq!(
            std::fs::read(dir.join("manifest.txt")).unwrap(),
            manifest_before,
            "nothing published"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remy_2543_benign_replacement_and_delete_at_caps_fit() {
        // The mirror shape: B sits exactly at the attachment
        // and notebook caps, and A edits the shared note
        // (same notebook, same attachment count). B's newest
        // revision already snapshots the note exactly, so
        // the pull's snapshot is a no-op and the incoming
        // records simply replace the note's own: post-apply
        // totals are unchanged and the update fits.
        // Counting incoming attachments as pure additions
        // over-refused it. A following pull-delete (trash
        // only) at the same caps fits too.
        use crate::persist::{MAX_ATTACHMENTS_TOTAL, MAX_NOTEBOOKS};
        let dir = temp_dir("remy2543-benign");
        let (mut a, mut state_a, mut b, mut state_b, a_id) =
            remy_2543_pair(&dir, MAX_BLOB_ATTACHMENTS);
        let b_id = b.notes[0].id;
        for i in 1..MAX_NOTEBOOKS {
            b.create_notebook(&format!("nb{i}"), 0);
        }
        assert_eq!(b.notebooks.len(), MAX_NOTEBOOKS);
        let filler = Attachment {
            id: 1,
            file_name: "a.png".into(),
            mime: "image/png".into(),
            size_bytes: 3,
            sha256_hex: None,
            relative_path: "attachments/a.png".into(),
        };
        b.revisions.push(crate::model::NoteRevision {
            id: 9_000_000,
            note_id: b_id,
            title: "filler".into(),
            body: "filler".into(),
            notebook_id: None,
            tags: Vec::new(),
            attachments: vec![filler; MAX_ATTACHMENTS_TOTAL - 2 * MAX_BLOB_ATTACHMENTS],
            saved_at: 0,
            label: None,
            pinned: false,
        });
        // Newest revision identical to the note, so the
        // pull's pre-replace snapshot is a no-op.
        let current = b.notes[0].clone();
        b.revisions.push(crate::model::NoteRevision {
            id: 9_000_001,
            note_id: b_id,
            title: current.title,
            body: current.body,
            notebook_id: current.notebook_id,
            tags: current.tags,
            attachments: current.attachments,
            saved_at: 0,
            label: None,
            pinned: false,
        });
        b.next_id = b.next_id.max(9_000_002);
        let attachment_total = |store: &Store| -> usize {
            store
                .notes
                .iter()
                .map(|n| n.attachments.len())
                .chain(store.revisions.iter().map(|r| r.attachments.len()))
                .sum()
        };
        assert_eq!(attachment_total(&b), MAX_ATTACHMENTS_TOTAL);

        a.notes.iter_mut().find(|n| n.id == a_id).unwrap().body = "v2".into();
        sync_with_folder(&mut a, &mut state_a, &dir, 130, None, "2026-12-29").unwrap();
        let r = sync_with_folder(&mut b, &mut state_b, &dir, 140, None, "2026-12-29").unwrap();
        assert_eq!(r.apply.pulled.len(), 1);
        assert_eq!(b.notes[0].body, "v2");
        assert_eq!(
            b.notebooks.len(),
            MAX_NOTEBOOKS,
            "Work reused, none created"
        );
        assert_eq!(b.revisions.len(), 2, "snapshot was a no-op");
        assert_eq!(attachment_total(&b), MAX_ATTACHMENTS_TOTAL);

        a.trash(a_id, 150);
        assert!(a.purge(a_id));
        sync_with_folder(&mut a, &mut state_a, &dir, 160, None, "2026-12-29").unwrap();
        let r = sync_with_folder(&mut b, &mut state_b, &dir, 170, None, "2026-12-29").unwrap();
        assert_eq!(r.apply.pull_deleted.len(), 1);
        assert!(b.notes[0].trashed);
        assert_eq!(attachment_total(&b), MAX_ATTACHMENTS_TOTAL);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
