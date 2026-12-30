//! Interrupted-backup resume (chief lane 4, 2026-12-22): a
//! checkpoint journal inside the `.partial-<id>` directory so a
//! crashed, killed, or power-lost run is continued by the next
//! run instead of restarted from the first file.
//!
//! How it works:
//!
//! * Every backup run creates `checkpoint.txt` in its partial
//!   directory before ingesting, and appends one `done` record
//!   per file whose chunks are fully in the chunk store (fresh
//!   ingest or previous-snapshot reuse alike). Appends are
//!   flushed per file and `sync_all`ed in batches, so the
//!   journal on disk after a hard interruption names a prefix
//!   of the work that really landed. The checkpoint is removed
//!   before the partial is renamed into a snapshot, so a landed
//!   snapshot never contains one.
//! * The next run scans `snapshots/` for `.partial-*` real
//!   directories (never symlinks, never bundle imports) holding
//!   a parseable checkpoint whose job id and job fingerprint
//!   (sources + excludes) match the job being run. The newest
//!   such partial is adopted: the run completes into it under
//!   the interrupted run's snapshot id, appending to the same
//!   journal. Adoption also requires the exact shape a crashed
//!   run leaves -- only `checkpoint.txt` (a single-link regular
//!   file; a hard-linked journal would let the resume appends
//!   rewrite the victim sharing its inode) and a real `files/`
//!   directory at the partial root -- and the adopting run
//!   rebuilds `files/` from its fresh scan, so stale or
//!   foreign content in the partial can never ride the rename
//!   into the landed snapshot as unlisted bytes.
//! * A checkpointed file is reused without re-ingesting only
//!   when the fresh scan proves the source still has the exact
//!   size and SHA-256 the checkpoint recorded (the scan hashes
//!   every file, as always -- resume never trusts mtime), the
//!   recorded chunk lengths sum to the file size, and every
//!   recorded chunk is still present in the store. Anything
//!   else -- changed source, missing chunk, unparseable or
//!   foreign checkpoint -- falls through to normal ingest or a
//!   fresh partial. A checkpoint is never promoted to a
//!   manifest and never trusted for content the scan did not
//!   just hash.
//!
//! Honest limits: cooperative cancellation and ordinary errors
//! still remove the partial (the operator asked to stop, or the
//! run failed for a reason a retry must see fresh); resume
//! covers hard interruption. The scan still reads and hashes
//! every source file -- what resume saves is the second read
//! (chunking + chunk hashing) of every file the interrupted
//! run already ingested, which on a first or mostly-changed
//! backup is roughly half the I/O. Chunk presence is checked,
//! chunk bytes are not re-hashed on reuse (the same trust the
//! unchanged-file path already takes; `verify` hash-checks).
//! Partials that do not match this job are left untouched for
//! [`crate::list_partial_snapshots`] /
//! [`crate::discard_partial_snapshots`], never adopted or
//! deleted implicitly.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use foundation::crypto::Sha256;

use crate::dedup::ChunkRef;
use crate::{
    apply_no_follow, check_rel_path, escape, hex, invalid, is_lower_sha256_hex,
    open_regular_no_follow, parse_canonical_u64, unescape, BackupJob, FileEntry, Result,
};

/// Checkpoint journal file name inside a `.partial-` directory.
pub const CHECKPOINT_NAME: &str = "checkpoint.txt";
const CHECKPOINT_VERSION: u64 = 1;
/// Refuse to parse a checkpoint larger than this. A record is
/// ~200 bytes plus ~80 per chunk, so this covers tens of
/// millions of files; anything larger is not a journal this
/// build wrote.
pub const MAX_CHECKPOINT_BYTES: u64 = 512 * 1024 * 1024;
/// Most done records one checkpoint may carry.
pub const MAX_CHECKPOINT_FILES: usize = 4_000_000;
/// `sync_all` cadence: per-file flush, batched fsync. A power
/// loss can lose the last batch of records; those files are
/// simply re-ingested on resume (their chunks dedup), never
/// wrongly trusted.
const SYNC_EVERY_RECORDS: usize = 64;

/// One file the interrupted run finished ingesting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointFile {
    pub size: u64,
    pub modified_unix: u64,
    pub sha256_hex: String,
    pub chunks: Vec<ChunkRef>,
}

/// A parsed checkpoint journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub job_id: String,
    pub snapshot_id: String,
    pub started_unix: u64,
    pub fingerprint: String,
    pub files: BTreeMap<String, CheckpointFile>,
}

impl Checkpoint {
    pub fn total_bytes(&self) -> u64 {
        self.files
            .values()
            .fold(0u64, |acc, f| acc.saturating_add(f.size))
    }
}

/// A partial directory the next run of this job may adopt.
#[derive(Clone, Debug)]
pub struct ResumablePartial {
    pub partial_dir: PathBuf,
    pub checkpoint: Checkpoint,
}

/// Fingerprint of the job shape a checkpoint was written for:
/// job id, sources, and excludes, length-prefixed so field
/// boundaries cannot be forged by concatenation. Schedule,
/// retention, name, and signing custody do not change what a
/// snapshot contains, so they are deliberately excluded --
/// retuning them between interruption and resume still resumes.
pub fn job_fingerprint(job: &BackupJob) -> String {
    let mut hasher = Sha256::new();
    let mut field = |bytes: &[u8]| {
        hasher.update(&(bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    field(b"crabby-backup-checkpoint-fingerprint-v1");
    field(job.id.as_bytes());
    for source in &job.sources {
        field(source.display().to_string().as_bytes());
    }
    field(b"excludes");
    for pattern in &job.excludes {
        field(pattern.as_bytes());
    }
    hex(&hasher.finalize())
}

/// Identity (device + inode on unix) of a metadata record, so
/// an opened handle can be proven to be the file that was
/// checked, not a symlink target swapped in between.
fn identity_of(md: &fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((md.dev(), md.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = md;
        None
    }
}

/// A checkpoint that is a hard link to a file outside the
/// partial would let the resume writer's torn-tail truncation
/// and appends rewrite that victim through the shared inode
/// (the symlink case is refused separately; a hard link
/// passes every symlink check). The metadata pre-check sees
/// the count on Unix; the opened-handle check
/// ([`crate::file_is_single_link`]) covers Windows too.
use crate::is_single_link as single_link;

/// The partial directory itself must be a real directory:
/// writing a checkpoint through a symlinked partial would
/// truncate/append a file outside the snapshots tree.
fn require_real_partial_dir(partial_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(partial_dir) {
        Ok(md) if md.is_dir() && !md.file_type().is_symlink() => Ok(()),
        _ => invalid(format!(
            "partial directory {} is not a real directory; refusing",
            partial_dir.display()
        )),
    }
}

fn done_line(entry: &FileEntry) -> String {
    let chunks: Vec<String> = entry
        .chunks
        .iter()
        .map(|c| format!("{}:{}", c.sha256_hex, c.len))
        .collect();
    format!(
        "done\t{}\t{}\t{}\t{}\t{}\n",
        escape(&entry.rel_path),
        entry.size,
        entry.modified_unix,
        entry.sha256_hex,
        chunks.join(",")
    )
}

/// Append-only checkpoint writer for one run. Created fresh in
/// a new partial, or reopened (torn tail truncated) when
/// adopting an interrupted partial.
pub struct CheckpointWriter {
    file: fs::File,
    since_sync: usize,
}

impl CheckpointWriter {
    pub fn create(
        partial_dir: &Path,
        job: &BackupJob,
        snapshot_id: &str,
        started_unix: u64,
    ) -> Result<Self> {
        require_real_partial_dir(partial_dir)?;
        let path = partial_dir.join(CHECKPOINT_NAME);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&path)?;
        file.write_all(
            format!(
                "crabby-backup-checkpoint\t{CHECKPOINT_VERSION}\n\
                 job\t{}\n\
                 snapshot\t{}\n\
                 started\t{started_unix}\n\
                 fingerprint\t{}\n",
                escape(&job.id),
                escape(snapshot_id),
                job_fingerprint(job)
            )
            .as_bytes(),
        )?;
        file.sync_all()?;
        Ok(Self {
            file,
            since_sync: 0,
        })
    }

    /// Reopen an adopted partial's journal for appending. A
    /// torn final line (crash mid-append: bytes after the last
    /// newline) is truncated away first -- it was never a
    /// completed record, and appending after it would splice
    /// two records into one corrupt line.
    pub fn resume(partial_dir: &Path) -> Result<Self> {
        require_real_partial_dir(partial_dir)?;
        let path = partial_dir.join(CHECKPOINT_NAME);
        // Never follow a symlinked checkpoint.txt: the torn-tail
        // truncation + append below would otherwise rewrite
        // whatever file the link points at. Pre-check, open with
        // O_NOFOLLOW, then prove the handle is the checked file.
        let checked = fs::symlink_metadata(&path)?;
        if checked.file_type().is_symlink() || !checked.is_file() || !single_link(&checked) {
            return invalid(format!(
                "checkpoint {} is not a regular non-symlink single-link file; refusing to resume",
                path.display()
            ));
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true).write(true);
        apply_no_follow(&mut opts);
        let mut file = opts.open(&path)?;
        let opened = file.metadata()?;
        if !opened.is_file()
            || !crate::file_is_single_link(&file)
            || identity_of(&opened) != identity_of(&checked)
        {
            return invalid(format!(
                "checkpoint {} changed identity while opening; refusing to resume",
                path.display()
            ));
        }
        let len = opened.len();
        if len > MAX_CHECKPOINT_BYTES {
            return invalid(format!(
                "checkpoint {} is larger than {MAX_CHECKPOINT_BYTES} bytes; refusing to resume",
                path.display()
            ));
        }
        if len > 0 {
            // The torn tail is at most one record; scan back a
            // bounded window for the last newline.
            let window = len.min(1024 * 1024);
            file.seek(SeekFrom::Start(len - window))?;
            let mut buf = vec![0u8; window as usize];
            file.read_exact(&mut buf)?;
            match buf.iter().rposition(|b| *b == b'\n') {
                Some(pos) => {
                    let keep = len - window + pos as u64 + 1;
                    if keep < len {
                        file.set_len(keep)?;
                    }
                }
                None if window < len => {
                    return invalid(format!(
                        "checkpoint {} has no complete record in its last {window} bytes; refusing to resume",
                        path.display()
                    ));
                }
                None => {
                    return invalid(format!(
                        "checkpoint {} has no complete record; refusing to resume",
                        path.display()
                    ));
                }
            }
        }
        file.seek(SeekFrom::End(0))?;
        Ok(Self {
            file,
            since_sync: 0,
        })
    }

    /// Record one fully-ingested file. The entry must already
    /// carry its chunk references.
    pub fn record(&mut self, entry: &FileEntry) -> Result<()> {
        debug_assert!(!entry.chunks.is_empty());
        self.file.write_all(done_line(entry).as_bytes())?;
        self.since_sync += 1;
        if self.since_sync >= SYNC_EVERY_RECORDS {
            self.file.sync_all()?;
            self.since_sync = 0;
        }
        Ok(())
    }

    pub fn finish(self) -> Result<()> {
        self.file.sync_all()?;
        Ok(())
    }
}

/// Parse a checkpoint journal. Strict like the manifest parser
/// (canonical numbers, lowercase SHA-256, strict percent
/// escapes, no duplicate files, chunk lengths summing to the
/// file size), with one exception: a torn final line without
/// its newline is dropped, because a crash mid-append is the
/// exact case this journal exists for. A corrupt *complete*
/// line refuses the whole checkpoint.
pub fn parse_checkpoint(text: &str) -> Result<Checkpoint> {
    if text.len() as u64 > MAX_CHECKPOINT_BYTES {
        return invalid(format!(
            "checkpoint is larger than {MAX_CHECKPOINT_BYTES} bytes; refusing to parse it"
        ));
    }
    let complete = match text.rfind('\n') {
        Some(idx) => &text[..=idx],
        None => "",
    };
    let mut job_id: Option<String> = None;
    let mut snapshot_id: Option<String> = None;
    let mut started_unix: Option<u64> = None;
    let mut fingerprint: Option<String> = None;
    let mut files: BTreeMap<String, CheckpointFile> = BTreeMap::new();
    for (lineno, line) in complete.lines().enumerate() {
        let bad = |what: &str| {
            crate::BackupError::Invalid(format!("checkpoint line {}: {what}", lineno + 1))
        };
        // Bounded split: widest record is 6 fields.
        let parts: Vec<&str> = line.split('\t').take(7).collect();
        match parts[0] {
            "crabby-backup-checkpoint" => {
                if lineno != 0
                    || parts.len() != 2
                    || parse_canonical_u64(parts[1]) != Some(CHECKPOINT_VERSION)
                {
                    return Err(bad("bad checkpoint header"));
                }
            }
            "job" | "snapshot" | "fingerprint" => {
                if parts.len() != 2 {
                    return Err(bad("header record needs exactly one value"));
                }
                // Header caps before unescaping/copying:
                // ids <=256, fingerprint is 64 hex chars.
                let cap = if parts[0] == "fingerprint" { 64 } else { 256 };
                if parts[1].len() > cap * 3 {
                    return Err(bad("header value is over-long"));
                }
                let value =
                    unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?;
                if value.len() > cap {
                    return Err(bad("header value is over-long"));
                }
                let slot = match parts[0] {
                    "job" => &mut job_id,
                    "snapshot" => &mut snapshot_id,
                    _ => &mut fingerprint,
                };
                if slot.is_some() {
                    return Err(bad("duplicate header record"));
                }
                *slot = Some(value);
            }
            "started" => {
                if parts.len() != 2 || started_unix.is_some() {
                    return Err(bad("bad started record"));
                }
                started_unix =
                    Some(parse_canonical_u64(parts[1]).ok_or_else(|| bad("bad started value"))?);
            }
            "done" => {
                if files.len() >= MAX_CHECKPOINT_FILES {
                    return Err(bad("too many done records"));
                }
                if parts.len() != 6 {
                    return Err(bad("done record needs six fields"));
                }
                if parts[1].len() > 8192 * 3 {
                    return Err(bad("bad file path"));
                }
                let rel_path =
                    unescape(parts[1]).ok_or_else(|| bad("non-canonical percent escape"))?;
                check_rel_path(&rel_path).map_err(|_| bad("bad file path"))?;
                let size = parse_canonical_u64(parts[2]).ok_or_else(|| bad("bad file size"))?;
                let modified_unix =
                    parse_canonical_u64(parts[3]).ok_or_else(|| bad("bad modified time"))?;
                if !is_lower_sha256_hex(parts[4]) {
                    return Err(bad("bad file sha256"));
                }
                let mut chunks = Vec::new();
                let mut sum: u64 = 0;
                for piece in parts[5].split(',') {
                    let (hash, len) = piece
                        .split_once(':')
                        .ok_or_else(|| bad("bad chunk reference"))?;
                    if !is_lower_sha256_hex(hash) {
                        return Err(bad("bad chunk sha256"));
                    }
                    let len = parse_canonical_u64(len)
                        .and_then(|v| u32::try_from(v).ok())
                        .ok_or_else(|| bad("bad chunk length"))?;
                    if len as usize > crate::dedup::CHUNK_MAX_LEN {
                        return Err(bad("chunk length over maximum"));
                    }
                    sum = sum.saturating_add(len as u64);
                    chunks.push(ChunkRef {
                        sha256_hex: hash.to_string(),
                        len,
                    });
                }
                if chunks.is_empty() || sum != size {
                    return Err(bad("chunk lengths do not sum to file size"));
                }
                if chunks.len() > 1 && chunks.iter().any(|c| c.len == 0) {
                    return Err(bad("zero-length chunk among others"));
                }
                let file = CheckpointFile {
                    size,
                    modified_unix,
                    sha256_hex: parts[4].to_string(),
                    chunks,
                };
                if files.insert(rel_path, file).is_some() {
                    return Err(bad("duplicate done record"));
                }
            }
            _ => return Err(bad("unknown record")),
        }
    }
    let (Some(job_id), Some(snapshot_id), Some(started_unix), Some(fingerprint)) =
        (job_id, snapshot_id, started_unix, fingerprint)
    else {
        return invalid("checkpoint header is incomplete; refusing to resume from it");
    };
    if !is_lower_sha256_hex(&fingerprint) {
        return invalid("checkpoint fingerprint is malformed; refusing to resume from it");
    }
    Ok(Checkpoint {
        job_id,
        snapshot_id,
        started_unix,
        fingerprint,
        files,
    })
}

/// Load and parse the checkpoint inside one partial directory.
/// `None` when absent, not a regular file, oversize, unreadable,
/// or unparseable -- callers treat all of those as "not
/// resumable", never as a reason to delete anything.
pub fn load_checkpoint(partial_dir: &Path) -> Option<Checkpoint> {
    let path = partial_dir.join(CHECKPOINT_NAME);
    let md = fs::symlink_metadata(&path).ok()?;
    if !md.is_file()
        || md.file_type().is_symlink()
        || !single_link(&md)
        || md.len() > MAX_CHECKPOINT_BYTES
    {
        return None;
    }
    let file = open_regular_no_follow(&path).ok()?;
    if !crate::file_is_single_link(&file) || identity_of(&file.metadata().ok()?) != identity_of(&md)
    {
        return None;
    }
    // Bounded read: metadata length is a hint, not a promise --
    // a file growing (or a lying filesystem) must not turn this
    // into an unbounded allocation. One byte past the cap
    // proves oversize.
    let mut bytes = Vec::new();
    file.take(MAX_CHECKPOINT_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_CHECKPOINT_BYTES {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    parse_checkpoint(&text).ok()
}

/// Count complete `done` records in a checkpoint without
/// parsing it (listing/discard surfaces only need the count;
/// full parse allocates a map of every file). Streaming,
/// bounded by [`MAX_CHECKPOINT_BYTES`], symlink-refusing.
/// `None` when absent, not a regular file, oversize, or the
/// header line is not a checkpoint header. This counts
/// records; it does not validate them -- adoption still goes
/// through [`load_checkpoint`].
pub fn checkpoint_file_count(partial_dir: &Path) -> Option<usize> {
    let path = partial_dir.join(CHECKPOINT_NAME);
    let md = fs::symlink_metadata(&path).ok()?;
    if !md.is_file() || md.file_type().is_symlink() || md.len() > MAX_CHECKPOINT_BYTES {
        return None;
    }
    let file = open_regular_no_follow(&path).ok()?;
    if !crate::file_is_single_link(&file) || identity_of(&file.metadata().ok()?) != identity_of(&md)
    {
        return None;
    }
    let mut reader = file.take(MAX_CHECKPOINT_BYTES + 1);
    let mut buf = [0u8; 8192];
    let mut total: u64 = 0;
    let mut count: usize = 0;
    let mut first_line: Vec<u8> = Vec::new();
    let mut header_checked = false;
    let mut at_line_start = true;
    // Bytes of "done\t" matched at the current line start;
    // usize::MAX once the line is known not to be a done record.
    let mut done_match: usize = usize::MAX;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_CHECKPOINT_BYTES {
            return None;
        }
        for &b in &buf[..n] {
            if !header_checked {
                if b == b'\n' {
                    if first_line != b"crabby-backup-checkpoint\t1" {
                        return None;
                    }
                    header_checked = true;
                } else {
                    first_line.push(b);
                    if first_line.len() > 64 {
                        return None;
                    }
                }
            }
            if at_line_start {
                done_match = 0;
                at_line_start = false;
            }
            if done_match < 5 {
                if b == b"done\t"[done_match] {
                    done_match += 1;
                } else {
                    done_match = usize::MAX;
                }
            }
            if b == b'\n' {
                if done_match == 5 {
                    count += 1;
                }
                at_line_start = true;
            }
        }
    }
    header_checked.then_some(count)
}

/// Find the newest partial this job may adopt: a real
/// `.partial-<id>` directory (bundle imports excluded) whose
/// checkpoint names this job, matches the job fingerprint, and
/// whose snapshot id is not already a landed snapshot.
/// Non-matching partials are left exactly as found.
pub fn find_resumable(job: &BackupJob, snapshots_dir: &Path) -> Option<ResumablePartial> {
    // A partial a crashed run left holds exactly
    // `checkpoint.txt` and `files/` at its root (the manifest
    // and any signature are written only after the checkpoint
    // is removed, so a partial still carrying one was never
    // interrupted mid-ingest). Anything else at the root --
    // a planted `manifest.sig`, a stray file -- would ride
    // the resume rename into the landed snapshot, so such a
    // partial is foreign and never adopted. `files/` itself
    // must be a real directory when present; its contents
    // are rebuilt from the fresh scan by the adopting run
    // (see `run_backup`), so stale/foreign entries under it
    // cannot land either.
    fn partial_shape_ok(partial_dir: &Path) -> bool {
        let Ok(entries) = fs::read_dir(partial_dir) else {
            return false;
        };
        let mut seen_checkpoint = false;
        for entry in entries {
            let Ok(entry) = entry else {
                return false;
            };
            let name = entry.file_name();
            if name == CHECKPOINT_NAME {
                seen_checkpoint = true;
            } else if name == "files" {
                match fs::symlink_metadata(entry.path()) {
                    Ok(md) if md.is_dir() && !md.file_type().is_symlink() => {}
                    _ => return false,
                }
            } else {
                return false;
            }
        }
        seen_checkpoint
    }
    let fingerprint = job_fingerprint(job);
    let mut best: Option<ResumablePartial> = None;
    // Bounded scan: a snapshots dir stuffed with partials must
    // not turn every backup run into an unbounded checkpoint
    // parse. Past the cap, later partials are simply not
    // adopted this run (discard/list surfaces name them).
    let mut examined = 0usize;
    for entry in fs::read_dir(snapshots_dir).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(id) = name.strip_prefix(".partial-") else {
            continue;
        };
        // Only partial candidates count toward the cap: a job
        // with many landed snapshots must still find its
        // resumable partial.
        examined += 1;
        if examined > crate::retention_integrity::MAX_PARTIAL_SNAPSHOTS {
            break;
        }
        if id.is_empty() || id.starts_with("import-") {
            continue;
        }
        let partial_dir = entry.path();
        let Ok(md) = fs::symlink_metadata(&partial_dir) else {
            continue;
        };
        if !md.is_dir() || md.file_type().is_symlink() {
            continue;
        }
        if !partial_shape_ok(&partial_dir) {
            continue;
        }
        let Some(checkpoint) = load_checkpoint(&partial_dir) else {
            continue;
        };
        if checkpoint.job_id != job.id
            || checkpoint.fingerprint != fingerprint
            || checkpoint.snapshot_id != id
            || fs::symlink_metadata(snapshots_dir.join(id)).is_ok()
        {
            continue;
        }
        let newer = match &best {
            None => true,
            Some(current) => {
                (checkpoint.started_unix, &checkpoint.snapshot_id)
                    > (
                        current.checkpoint.started_unix,
                        &current.checkpoint.snapshot_id,
                    )
            }
        };
        if newer {
            best = Some(ResumablePartial {
                partial_dir,
                checkpoint,
            });
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{list_snapshots, run_backup, verify_snapshot};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir().join(format!(
                "crabby-backup-resume-test-{}-{tag}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn job_with_files(dir: &TempDir, files: &[(&str, &[u8])]) -> (BackupJob, PathBuf) {
        let src = dir.path().join("src");
        fs::create_dir_all(&src).unwrap();
        for (name, bytes) in files {
            fs::write(src.join(name), bytes).unwrap();
        }
        let job = BackupJob::new("Docs", vec![src.clone()], dir.path().join("dest"));
        (job, src)
    }

    /// Simulate a hard interruption: a partial directory whose
    /// checkpoint records `done` files already ingested into
    /// the job's chunk store, exactly as a killed run leaves.
    fn simulate_crash(job: &BackupJob, snapshot_id: &str, done: &[&str]) -> PathBuf {
        let snapshots = job.snapshots_dir();
        fs::create_dir_all(&snapshots).unwrap();
        let partial = snapshots.join(format!(".partial-{snapshot_id}"));
        fs::create_dir_all(partial.join("files")).unwrap();
        let scan = crate::scan_sources(job).unwrap();
        let mut writer =
            CheckpointWriter::create(&partial, job, snapshot_id, 1_700_000_000).unwrap();
        for (entry, src) in &scan.files {
            if done.contains(&entry.rel_path.as_str()) {
                let (refs, _, _, _) =
                    crate::dedup::ingest_file(&job.chunk_store_dir(), src).unwrap();
                let mut recorded = entry.clone();
                recorded.chunks = refs;
                writer.record(&recorded).unwrap();
            }
        }
        writer.finish().unwrap();
        partial
    }

    #[test]
    fn interrupted_run_resumes_and_lands_under_its_snapshot_id() {
        let dir = TempDir::new("resume");
        let (job, _src) = job_with_files(
            &dir,
            &[
                ("a.txt", b"alpha".as_slice()),
                ("b.txt", b"beta beta beta".as_slice()),
                ("empty.txt", b"".as_slice()),
            ],
        );
        let partial = simulate_crash(&job, "20231114-221320", &["0-src/a.txt", "0-src/empty.txt"]);
        let report = run_backup(&job, 1_700_100_000).unwrap();
        assert_eq!(report.snapshot_id, "20231114-221320");
        assert_eq!(
            report.resumed_from_snapshot_id.as_deref(),
            Some("20231114-221320")
        );
        assert_eq!(report.resumed_files, 2);
        assert_eq!(report.resumed_bytes, 5);
        assert!(!partial.exists(), "partial renamed into the snapshot");
        assert!(
            !report.snapshot_dir.join(CHECKPOINT_NAME).exists(),
            "landed snapshot carries no checkpoint"
        );
        assert_eq!(list_snapshots(&job).len(), 1);
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert_eq!(verify.ok, verify.checked, "{verify:?}");
        assert!(
            verify.missing.is_empty() && verify.corrupt.is_empty(),
            "{verify:?}"
        );
        // History names the resume.
        let history = crate::load_history(&job.job_dir());
        assert!(history
            .iter()
            .any(|e| e.message.contains("resumed interrupted backup")));
    }

    #[test]
    fn changed_source_and_missing_chunk_are_reingested_not_trusted() {
        let dir = TempDir::new("changed");
        let (job, src) = job_with_files(
            &dir,
            &[
                ("a.txt", b"alpha".as_slice()),
                ("b.txt", b"beta".as_slice()),
            ],
        );
        simulate_crash(&job, "20231114-221320", &["0-src/a.txt", "0-src/b.txt"]);
        // a.txt changed after the interruption (same size):
        // scan hash differs, checkpoint must not be trusted.
        fs::write(src.join("a.txt"), b"ALPHA").unwrap();
        // b.txt's chunk vanished from the store.
        let scan = crate::scan_sources(&job).unwrap();
        let b = scan
            .files
            .iter()
            .find(|(e, _)| e.rel_path == "0-src/b.txt")
            .unwrap();
        let chunk = crate::dedup::chunk_path(&job.chunk_store_dir(), &b.0.sha256_hex).unwrap();
        // Single-chunk file: chunk hash == file hash.
        fs::remove_file(&chunk).unwrap();
        let report = run_backup(&job, 1_700_100_000).unwrap();
        assert_eq!(report.resumed_files, 0);
        assert_eq!(report.snapshot_id, "20231114-221320", "still adopted");
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert_eq!(verify.ok, verify.checked, "{verify:?}");
        assert!(
            verify.missing.is_empty() && verify.corrupt.is_empty(),
            "{verify:?}"
        );
        let manifest = &report.manifest;
        assert_eq!(
            manifest.get("0-src/a.txt").unwrap().sha256_hex,
            crate::hex(&foundation::crypto::sha256(b"ALPHA"))
        );
    }

    #[test]
    fn foreign_or_corrupt_checkpoint_is_left_alone_and_run_is_fresh() {
        let dir = TempDir::new("foreign");
        let (job, _src) = job_with_files(&dir, &[("a.txt", b"alpha".as_slice())]);
        let partial = simulate_crash(&job, "20231114-221320", &["0-src/a.txt"]);
        // Job shape changed since the interruption.
        let mut changed = job.clone();
        changed.excludes.push("*.log".into());
        let report = run_backup(&changed, 1_700_100_000).unwrap();
        assert_eq!(report.resumed_from_snapshot_id, None);
        assert_ne!(report.snapshot_id, "20231114-221320");
        assert!(partial.exists(), "foreign partial untouched");
        // Corrupt a complete checkpoint line: also not adopted.
        let checkpoint = partial.join(CHECKPOINT_NAME);
        let mut text = fs::read_to_string(&checkpoint).unwrap();
        text.push_str("done\tbogus\n");
        fs::write(&checkpoint, text).unwrap();
        let report = run_backup(&job, 1_700_200_000).unwrap();
        assert_eq!(report.resumed_from_snapshot_id, None);
        assert!(partial.exists(), "corrupt partial untouched");
    }

    #[test]
    fn torn_tail_is_dropped_and_resume_continues_the_journal() {
        let dir = TempDir::new("torn");
        let (job, _src) = job_with_files(
            &dir,
            &[
                ("a.txt", b"alpha".as_slice()),
                ("b.txt", b"beta".as_slice()),
            ],
        );
        let partial = simulate_crash(&job, "20231114-221320", &["0-src/a.txt"]);
        // Crash mid-append of the next record.
        let checkpoint = partial.join(CHECKPOINT_NAME);
        let mut text = fs::read_to_string(&checkpoint).unwrap();
        text.push_str("done\t0-src/b.txt\t4\t1700");
        fs::write(&checkpoint, text).unwrap();
        let report = run_backup(&job, 1_700_100_000).unwrap();
        assert_eq!(report.resumed_files, 1, "only the complete record counts");
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert_eq!(verify.ok, verify.checked, "{verify:?}");
        assert!(
            verify.missing.is_empty() && verify.corrupt.is_empty(),
            "{verify:?}"
        );
    }

    #[test]
    fn symlinked_partial_or_checkpoint_is_never_adopted() {
        let dir = TempDir::new("symlink");
        let (job, _src) = job_with_files(&dir, &[("a.txt", b"alpha".as_slice())]);
        let partial = simulate_crash(&job, "20231114-221320", &["0-src/a.txt"]);
        // Replace the checkpoint with a symlink to a copy.
        let checkpoint = partial.join(CHECKPOINT_NAME);
        let copy = dir.path().join("checkpoint-copy.txt");
        fs::copy(&checkpoint, &copy).unwrap();
        fs::remove_file(&checkpoint).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&copy, &checkpoint).unwrap();
        #[cfg(not(unix))]
        return;
        let report = run_backup(&job, 1_700_100_000).unwrap();
        assert_eq!(report.resumed_from_snapshot_id, None);
        assert!(partial.exists());
    }

    #[test]
    #[cfg(unix)]
    fn resume_writer_refuses_symlinked_checkpoint_and_victim_is_intact() {
        let dir = TempDir::new("victim");
        let partial = dir.path().join(".partial-20231114-221320");
        fs::create_dir_all(&partial).unwrap();
        // Victim outside the partial, with a torn tail the old
        // writer would have truncated before appending.
        let victim = dir.path().join("victim.txt");
        let victim_bytes = b"important data with no trailing newline";
        fs::write(&victim, victim_bytes).unwrap();
        std::os::unix::fs::symlink(&victim, partial.join(CHECKPOINT_NAME)).unwrap();
        assert!(CheckpointWriter::resume(&partial).is_err());
        assert_eq!(fs::read(&victim).unwrap(), victim_bytes);
        assert_eq!(load_checkpoint(&partial), None);
        assert_eq!(checkpoint_file_count(&partial), None);
        // Symlinked partial dir itself is refused too.
        let link = dir.path().join(".partial-link");
        std::os::unix::fs::symlink(&partial, &link).unwrap();
        assert!(CheckpointWriter::resume(&link).is_err());
        assert_eq!(fs::read(&victim).unwrap(), victim_bytes);
    }

    #[test]
    fn checkpoint_count_streams_without_parsing_and_load_is_bounded() {
        let dir = TempDir::new("count");
        let (job, _src) = job_with_files(
            &dir,
            &[
                ("a.txt", b"alpha".as_slice()),
                ("b.txt", b"beta".as_slice()),
            ],
        );
        let partial = simulate_crash(&job, "20231114-221320", &["0-src/a.txt", "0-src/b.txt"]);
        assert_eq!(checkpoint_file_count(&partial), Some(2));
        // Torn tail does not count.
        let checkpoint = partial.join(CHECKPOINT_NAME);
        let mut text = fs::read_to_string(&checkpoint).unwrap();
        text.push_str("done\ttorn");
        fs::write(&checkpoint, &text).unwrap();
        assert_eq!(checkpoint_file_count(&partial), Some(2));
        // Oversize (sparse) checkpoint: refused by both readers
        // without reading it into memory.
        let f = fs::File::create(&checkpoint).unwrap();
        f.set_len(MAX_CHECKPOINT_BYTES + 1).unwrap();
        drop(f);
        assert_eq!(load_checkpoint(&partial), None);
        assert_eq!(checkpoint_file_count(&partial), None);
        assert!(CheckpointWriter::resume(&partial).is_err());
    }

    #[test]
    fn parse_checkpoint_rejects_forgeries() {
        let dir = TempDir::new("parse");
        let (job, _src) = job_with_files(&dir, &[("a.txt", b"alpha".as_slice())]);
        let partial = simulate_crash(&job, "20231114-221320", &["0-src/a.txt"]);
        let good = fs::read_to_string(partial.join(CHECKPOINT_NAME)).unwrap();
        assert!(parse_checkpoint(&good).is_ok());
        // Duplicate done record.
        let done = good.lines().last().unwrap().to_string();
        assert!(parse_checkpoint(&format!("{good}{done}\n")).is_err());
        // Chunk lengths not summing to size.
        assert!(parse_checkpoint(&good.replacen("\t5\t", "\t6\t", 1)).is_err());
        // Uppercase sha.
        let upper = good.replacen(
            &crate::hex(&foundation::crypto::sha256(b"alpha")),
            &crate::hex(&foundation::crypto::sha256(b"alpha")).to_uppercase(),
            1,
        );
        assert!(parse_checkpoint(&upper).is_err());
        // Unknown record, duplicate header, missing header.
        assert!(parse_checkpoint(&format!("{good}bogus\t1\n")).is_err());
        assert!(parse_checkpoint(&format!("{good}job\tdocs\n")).is_err());
        assert!(parse_checkpoint("done\t0-src/a.txt\t5\t1\t00\t00:5\n").is_err());
        // Torn tail only: header survives, partial record drops.
        let torn = format!("{good}done\tpartial");
        assert_eq!(parse_checkpoint(&torn).unwrap().files.len(), 1);
    }

    #[test]
    fn adopted_partial_stale_or_foreign_files_content_never_lands() {
        let dir = TempDir::new("stale-files");
        let (job, _src) = job_with_files(&dir, &[("a.txt", b"alpha".as_slice())]);
        let partial = simulate_crash(&job, "20231114-221320", &["0-src/a.txt"]);
        // Content a crashed run could have left for a source
        // shape that has since changed (a since-deleted empty
        // dir / link), plus foreign bytes planted in files/:
        // none of it is in the fresh scan, so none of it may
        // land in the snapshot the resume completes.
        let files = partial.join("files/0-src");
        fs::create_dir_all(files.join("gone-empty")).unwrap();
        fs::write(files.join("stowaway.txt"), b"not in the manifest").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", files.join("gone-link")).unwrap();
        let report = run_backup(&job, 1_700_100_000).unwrap();
        assert_eq!(
            report.resumed_from_snapshot_id.as_deref(),
            Some("20231114-221320"),
            "a shape-clean partial still resumes"
        );
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert!(
            verify.is_healthy(),
            "landed snapshot must verify: {verify:?}"
        );
        assert!(!report
            .snapshot_dir
            .join("files/0-src/stowaway.txt")
            .exists());
        assert!(!report.snapshot_dir.join("files/0-src/gone-empty").exists());
    }

    #[test]
    fn partial_with_foreign_root_content_is_not_adopted() {
        let dir = TempDir::new("foreign-root");
        let (job, _src) = job_with_files(&dir, &[("a.txt", b"alpha".as_slice())]);
        let partial = simulate_crash(&job, "20231114-221320", &["0-src/a.txt"]);
        // A crashed run's partial holds only checkpoint.txt and
        // files/; a planted sidecar/extra at its root must not
        // ride the resume rename into a landed snapshot.
        fs::write(partial.join("manifest.sig"), b"forged sidecar").unwrap();
        fs::write(partial.join("extra.txt"), b"foreign").unwrap();
        let report = run_backup(&job, 1_700_100_000).unwrap();
        assert_eq!(report.resumed_from_snapshot_id, None);
        assert!(partial.exists(), "foreign partial left untouched");
        assert_eq!(
            fs::read(partial.join("manifest.sig")).unwrap(),
            b"forged sidecar"
        );
        let verify = verify_snapshot(&report.snapshot_dir).unwrap();
        assert!(verify.is_healthy(), "{verify:?}");
        assert!(!report.snapshot_dir.join("manifest.sig").exists());
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn hardlinked_checkpoint_is_never_adopted_or_appended() {
        let dir = TempDir::new("hardlink");
        let (job, _src) = job_with_files(&dir, &[("a.txt", b"alpha".as_slice())]);
        let partial = simulate_crash(&job, "20231114-221320", &["0-src/a.txt"]);
        // The checkpoint name is a second name for a victim
        // file: resuming would truncate/append the journal
        // through it and corrupt the victim.
        let victim = dir.path().join("victim.txt");
        fs::hard_link(partial.join(CHECKPOINT_NAME), &victim).unwrap();
        let victim_bytes = fs::read(&victim).unwrap();
        assert_eq!(load_checkpoint(&partial), None);
        assert!(CheckpointWriter::resume(&partial).is_err());
        let report = run_backup(&job, 1_700_100_000).unwrap();
        assert_eq!(report.resumed_from_snapshot_id, None);
        assert_eq!(fs::read(&victim).unwrap(), victim_bytes);
        assert!(partial.exists(), "hardlinked partial left untouched");
    }

    #[test]
    fn fingerprint_ignores_schedule_but_tracks_sources_and_excludes() {
        let dir = TempDir::new("fingerprint");
        let (job, _src) = job_with_files(&dir, &[("a.txt", b"alpha".as_slice())]);
        let base = job_fingerprint(&job);
        let mut retuned = job.clone();
        retuned.schedule = crate::Schedule::Hourly;
        retuned.name = "Renamed".into();
        assert_eq!(job_fingerprint(&retuned), base);
        let mut excluded = job.clone();
        excluded.excludes.push("*.log".into());
        assert_ne!(job_fingerprint(&excluded), base);
        let mut sourced = job.clone();
        sourced.sources.push(dir.path().join("elsewhere"));
        assert_ne!(job_fingerprint(&sourced), base);
    }
}
