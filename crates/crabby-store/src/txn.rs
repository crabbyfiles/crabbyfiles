//! Transactional install journal + crash recovery (Leap-16).
//!
//! Installing is a multi-step mutation: stage verified bytes,
//! copy into `install/<app>/<version>/`, write the marker,
//! record the new version in `store-state.txt`. A crash (or
//! kill) between steps used to leave the persisted state and
//! the artifact tree disagreeing, discoverable only by the
//! library audit. This module makes the sequence recoverable:
//!
//! 1. [`begin_install`] writes `install-txn.txt` in the store
//!    home (atomic rename, fsync) *before* any artifact moves,
//!    naming app, from-version, to-version, and the signed
//!    entry's SHA-256/size the artifact must match.
//! 2. The caller stages + installs through the existing
//!    verified paths, then records state and saves it.
//! 3. [`commit_install`] deletes the journal. A journal that
//!    survives to the next launch means the sequence was
//!    interrupted; [`recover_installs`] reconciles:
//!    - state already records the to-version and the artifact
//!      verifies against the journal hash: committed, journal
//!      cleared (`AlreadyRecorded`).
//!    - state still records the from-version (or nothing) but
//!      the installed artifact is present and verifies against
//!      the journal hash: roll *forward* — record the install
//!      in state and save (`RolledForward`). The bytes are the
//!      signature-verified ones the journal pinned, so finishing
//!      is safe.
//!    - artifact missing/corrupt/mismatched: roll *back* —
//!      remove only the to-version artifact+marker (never the
//!      from-version), discard any staged copy, state untouched
//!      (`RolledBack`) — but only when the previous version is
//!      actually usable (artifact present and self-consistent
//!      with its installed marker). If the previous artifact
//!      is missing/corrupt too, recovery names that
//!      (`RolledBackPreviousMissing`), clears the partial
//!      install, and marks the app not installed instead of
//!      claiming a rollback to bytes that are not there.
//!    - journal malformed, or state records a third version
//!      neither from nor to: refuse, journal kept for a human
//!      (`Refused`). Nothing is guessed.
//!
//! One journal at a time across all three journal kinds
//! (single install, install batch, uninstall batch):
//! beginning or executing a transaction while any journal is
//! pending is refused, and each recovery entry point refuses
//! while a journal of another kind is pending (the GUI
//! already serializes operations; this makes the invariant
//! durable). The journal is unsigned local state like the
//! markers — it pins the hash from the signature-verified
//! manifest entry at begin time,
//! and recovery only ever rolls forward to bytes matching it.
//! Nothing here downloads, executes, or phones home.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::state::{load_state, save_state, valid_app_id, StoreState};
use crate::{hex_encode, Version, MAX_ARTIFACT_BYTES};

pub const TXN_FILE: &str = "install-txn.txt";
const HEADER: &str = "crabby-store-install-txn v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallTxn {
    pub app_id: String,
    pub from_version: Option<Version>,
    pub to_version: Version,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub started_unix: i64,
}

impl InstallTxn {
    pub fn encode(&self) -> String {
        format!(
            "{HEADER}\napp: {}\nfrom: {}\nto: {}\nsha256: {}\nsize: {}\nstarted: {}\n",
            self.app_id,
            self.from_version
                .as_ref()
                .map(|v| v.raw.as_str())
                .unwrap_or("-"),
            self.to_version.raw,
            self.sha256_hex,
            self.size_bytes,
            self.started_unix,
        )
    }
    /// Strict parse: exact header, each field once, no unknown
    /// lines, canonical hash/size/version spellings.
    pub fn decode(text: &str) -> Result<InstallTxn, String> {
        if text.len() > 4096 {
            return Err("install journal too large".into());
        }
        // Canonical shape only (chief lane 4): LF-terminated
        // records in exactly the order encode() emits. A
        // truncated final record (no trailing newline), CRLF
        // line endings, reordered/duplicated/extra fields are
        // refused, never reinterpreted as the same journal.
        if !text.ends_with('\n') || text.contains('\r') {
            return Err("install journal is not LF-terminated".into());
        }
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() != 7 || lines[0] != HEADER {
            return Err("bad install journal header or field count".into());
        }
        let mut fields = [""; 6];
        for (i, key) in ["app", "from", "to", "sha256", "size", "started"]
            .iter()
            .enumerate()
        {
            let (k, value) = lines[i + 1]
                .split_once(": ")
                .ok_or_else(|| format!("bad install journal line {:?}", lines[i + 1]))?;
            if k != *key {
                return Err(format!(
                    "install journal field {i} is {k:?}, expected {key:?}"
                ));
            }
            fields[i] = value;
        }
        let [app, from, to, sha, size, started] = fields.map(|v| Some(v.to_string()));
        let app_id = app.ok_or("install journal missing app")?;
        if !valid_app_id(&app_id) {
            return Err("install journal has invalid app id".into());
        }
        let from_raw = from.ok_or("install journal missing from")?;
        // Canonical version spellings only: Version::parse
        // trims and strips 'v', spellings encode() never emits.
        let from_version = if from_raw == "-" {
            None
        } else {
            Some(
                Version::parse(&from_raw)
                    .filter(|v| v.raw == from_raw)
                    .ok_or("bad from version")?,
            )
        };
        let to_raw = to.ok_or("install journal missing to")?;
        let to_version = Version::parse(&to_raw)
            .filter(|v| v.raw == to_raw)
            .ok_or("bad to version")?;
        if from_version.as_ref() == Some(&to_version) {
            return Err("install journal from == to".into());
        }
        let sha256_hex = sha.ok_or("install journal missing sha256")?;
        if sha256_hex.len() != 64
            || !sha256_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("install journal sha256 not canonical lowercase hex".into());
        }
        let size_bytes: u64 =
            crate::parse_canonical_u64(&size.ok_or("install journal missing size")?)
                .ok_or("bad install journal size")?;
        if size_bytes == 0 || size_bytes > MAX_ARTIFACT_BYTES {
            // Zero would let an empty file "verify" against
            // the journal pin and roll forward; no signed
            // manifest entry can carry a zero size either.
            return Err("install journal size out of range".into());
        }
        let started_unix: i64 =
            crate::parse_canonical_i64(&started.ok_or("install journal missing started")?)
                .filter(|t| *t >= 0 && *t <= crate::state::MAX_STATE_EPOCH)
                .ok_or("bad install journal started")?;
        Ok(InstallTxn {
            app_id,
            from_version,
            to_version,
            sha256_hex,
            size_bytes,
            started_unix,
        })
    }
}

pub fn txn_path(home: &Path) -> PathBuf {
    home.join(TXN_FILE)
}

/// The three journal kinds that share one store home. At most
/// one may be pending: each executor refuses while any journal
/// is present, and each recovery entry point refuses while a
/// journal of another kind is present, so two transactions can
/// never interleave mutations of the same artifact tree/state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum JournalKind {
    Install,
    InstallBatch,
    Uninstall,
}

impl JournalKind {
    fn label(self) -> &'static str {
        match self {
            JournalKind::Install => "an install",
            JournalKind::InstallBatch => "an install batch",
            JournalKind::Uninstall => "an uninstall",
        }
    }
    fn recover_hint(self) -> &'static str {
        match self {
            JournalKind::Install => "--recover-installs",
            JournalKind::InstallBatch => "--recover-install-batch",
            JournalKind::Uninstall => "--recover-uninstalls",
        }
    }
    fn path(self, home: &Path) -> PathBuf {
        match self {
            JournalKind::Install => txn_path(home),
            JournalKind::InstallBatch => crate::install_exec::install_batch_txn_path(home),
            JournalKind::Uninstall => crate::uninstall_exec::uninstall_txn_path(home),
        }
    }
}

/// Refuse while any journal other than `own` is pending
/// (`own: None` refuses while any journal at all is pending,
/// for executors beginning a new transaction). Presence is
/// `symlink_metadata`, never `exists`: a dangling symlink or a
/// directory planted at a journal path is still a pending
/// journal to resolve, not a clean home. Only `NotFound` is
/// absence; any other error propagates instead of reading as
/// "no journal".
pub(crate) fn refuse_pending_journals(home: &Path, own: Option<JournalKind>) -> Result<(), String> {
    for kind in [
        JournalKind::Install,
        JournalKind::InstallBatch,
        JournalKind::Uninstall,
    ] {
        if Some(kind) == own {
            continue;
        }
        let path = kind.path(home);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                return Err(format!(
                    "{} journal is already pending at {}; run {} first",
                    kind.label(),
                    path.display(),
                    kind.recover_hint()
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("{} journal {}: {e}", kind.label(), path.display()));
            }
        }
    }
    Ok(())
}

/// Directory-identity version equality: semantic equality plus
/// the exact raw spelling, because the raw spelling is the
/// install directory name ("1.0" and "1.0.0" are one version
/// semantically but two directories on disk). Mirrors the
/// uninstall recovery comparison.
pub(crate) fn same_version(a: &Version, b: &Version) -> bool {
    a == b && a.raw == b.raw
}

/// A caller-supplied clock outside the expressible state epoch
/// range must refuse before it is journaled or recorded.
pub(crate) fn check_now_unix(now_unix: i64) -> Result<(), String> {
    if now_unix < 0 || now_unix > crate::state::MAX_STATE_EPOCH {
        return Err(format!(
            "refusing: timestamp {now_unix} is outside the valid epoch range"
        ));
    }
    Ok(())
}

/// The pending journal, if any. Malformed is an error, never
/// silently dropped.
pub fn pending_txn(home: &Path) -> Result<Option<InstallTxn>, String> {
    let path = txn_path(home);
    // Same posture as the batch/uninstall journal readers: a
    // symlinked or non-regular journal is refused, never
    // followed, and the read is bounded.
    // Only absence is no journal. A permission/IO error must
    // not read as "clean": a fresh transaction or a recovery
    // no-op on that basis would strand or double-run a
    // pending transaction (parity with the uninstall reader).
    let meta = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("install journal {}: {e}", path.display())),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "install journal {} is not a regular file; refusing",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    crate::open_regular_nofollow(&path)
        .and_then(|f| f.take(64 * 1024 + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() > 64 * 1024 {
        return Err("install journal is oversized; refusing".into());
    }
    let text = String::from_utf8(bytes).map_err(|_| "install journal is not UTF-8")?;
    InstallTxn::decode(&text).map(Some)
}

/// Stage `bytes` in a uniquely named `create_new` temp beside
/// `path`, fsynced, and return the temp path. The caller
/// renames (replace) or hard-links (no-replace) it into place
/// and removes the temp.
fn stage_temp_unique(path: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "journal".into());
    let mut staged = None;
    for _ in 0..100 {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{stem}.tmp-{}-{n}", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(f) => {
                staged = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    let Some((tmp, mut f)) = staged else {
        return Err(format!(
            "could not create a temp file next to {}",
            path.display()
        ));
    };
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(tmp)
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Atomic replace shared by every store journal writer:
/// stage in a uniquely named `create_new` temp beside the
/// target (a symlink planted at a predictable temp name is
/// never followed or truncated), fsync, then rename (the
/// rename replaces a symlink at the target itself, never its
/// target; the remove-then-rename fallback is for Windows,
/// whose rename does not replace an existing file).
pub(crate) fn write_atomic_unique(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = stage_temp_unique(path, bytes)?;
    match fs::rename(&tmp, path) {
        Ok(()) => {}
        Err(e) => {
            let replaceable = fs::symlink_metadata(path)
                .map(|m| m.is_file() || m.file_type().is_symlink())
                .unwrap_or(false);
            if !replaceable || fs::remove_file(path).is_err() {
                let _ = fs::remove_file(&tmp);
                return Err(e.to_string());
            }
            if let Err(e2) = fs::rename(&tmp, path) {
                let _ = fs::remove_file(&tmp);
                return Err(e2.to_string());
            }
        }
    }
    sync_parent_dir(path);
    Ok(())
}

/// Atomic create that never replaces an existing file: stage
/// beside the target, then hard-link into place. The link
/// fails with `AlreadyExists` if anything (a racing
/// transaction, a planted symlink/file) is already there, so
/// two concurrent `begin_install` calls cannot both pass the
/// pending check and overwrite each other's journal — the
/// loser is refused and the winner's journal is untouched.
fn write_atomic_no_replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = stage_temp_unique(path, bytes)?;
    let linked = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    match linked {
        Ok(()) => {
            sync_parent_dir(path);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(format!(
            "{} already exists; refusing to replace it",
            path.display()
        )),
        Err(e) => Err(e.to_string()),
    }
}

/// Begin a transaction. Refuses when any journal (single
/// install, install batch, or uninstall) is already pending
/// (recover it first) and validates every field the journal
/// will pin.
pub fn begin_install(home: &Path, txn: &InstallTxn) -> Result<PathBuf, String> {
    // Round-trip through the strict parser so only canonical
    // journals ever land on disk.
    let parsed = InstallTxn::decode(&txn.encode())?;
    if parsed != *txn {
        return Err("install journal fields are not canonical".into());
    }
    refuse_pending_journals(home, None)?;
    let path = txn_path(home);
    // No-replace create closes the check-then-write race:
    // a journal that appeared after the pending check above
    // is refused, never overwritten.
    write_atomic_no_replace(&path, txn.encode().as_bytes()).map_err(|e| {
        format!("an install transaction is already pending or the journal cannot be created: {e}")
    })?;
    Ok(path)
}

/// Commit: the caller has installed the artifact *and* saved
/// state recording the to-version. Clears the journal only
/// when it matches `app_id`/`to_version`, so a stale commit
/// cannot clear someone else's transaction.
pub fn commit_install(home: &Path, app_id: &str, to_version: &Version) -> Result<bool, String> {
    match pending_txn(home)? {
        None => Ok(false),
        Some(txn) if txn.app_id == app_id && same_version(&txn.to_version, to_version) => {
            // Enforce the documented contract: state must
            // already record the to-version and the artifact
            // must verify against the journal pin, or clearing
            // the journal would destroy the only recovery
            // record for an unrecorded install.
            let recorded =
                load_state(home)?.and_then(|state| state.installed.get(&txn.app_id).cloned());
            if !recorded
                .as_ref()
                .is_some_and(|r| same_version(r, &txn.to_version))
            {
                return Err(format!(
                    "state does not record {} v{} yet; save state or recover instead of committing",
                    txn.app_id, txn.to_version
                ));
            }
            if !installed_artifact_verifies(
                home,
                &txn.app_id,
                &txn.to_version,
                &txn.sha256_hex,
                txn.size_bytes,
            ) {
                return Err(format!(
                    "{} v{} artifact does not verify against the journal pin; recover instead of committing",
                    txn.app_id, txn.to_version
                ));
            }
            fs::remove_file(txn_path(home)).map_err(|e| e.to_string())?;
            Ok(true)
        }
        Some(txn) => Err(format!(
            "pending install transaction is for {} v{}, not {app_id} v{to_version}",
            txn.app_id, txn.to_version
        )),
    }
}

/// Abort a transaction whose install failed or was
/// cancelled before anything recoverable landed (Leap-17
/// GUI wiring): clears the journal only when it matches
/// `app_id`/`to_version` *and* the to-version artifact does
/// not verify against the journal pin. If verified bytes
/// did land, abort refuses — the caller must run
/// [`recover_installs`] so the install is rolled forward
/// and recorded instead of silently forgotten.
pub fn abort_install(home: &Path, app_id: &str, to_version: &Version) -> Result<bool, String> {
    match pending_txn(home)? {
        None => Ok(false),
        Some(txn) if txn.app_id == app_id && same_version(&txn.to_version, to_version) => {
            let recorded =
                load_state(home)?.and_then(|state| state.installed.get(&txn.app_id).cloned());
            if recorded
                .as_ref()
                .is_some_and(|r| same_version(r, &txn.to_version))
            {
                return Err(format!(
                    "state already records {} v{}; recover instead of aborting",
                    txn.app_id, txn.to_version
                ));
            }
            if installed_artifact_verifies(
                home,
                &txn.app_id,
                &txn.to_version,
                &txn.sha256_hex,
                txn.size_bytes,
            ) {
                return Err(format!(
                    "{} v{} artifact already landed and verifies; recover the install instead of aborting",
                    txn.app_id, txn.to_version
                ));
            }
            fs::remove_file(txn_path(home)).map_err(|e| e.to_string())?;
            Ok(true)
        }
        Some(txn) => Err(format!(
            "pending install transaction is for {} v{}, not {app_id} v{to_version}",
            txn.app_id, txn.to_version
        )),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryOutcome {
    NoJournal,
    AlreadyRecorded,
    RolledForward,
    RolledBack,
    /// To-version did not verify and the previous version's
    /// artifact is missing/corrupt/unverifiable: partial
    /// install cleared, app marked not installed, reinstall
    /// required. Never reported as a rollback to the previous
    /// version.
    RolledBackPreviousMissing,
    Refused(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    pub outcome: RecoveryOutcome,
    pub txn: Option<InstallTxn>,
}

impl RecoveryReport {
    pub fn summary(&self) -> String {
        match (&self.outcome, &self.txn) {
            (RecoveryOutcome::NoJournal, _) => "no pending install transaction".into(),
            (RecoveryOutcome::AlreadyRecorded, Some(t)) => format!(
                "{} v{} was already recorded; journal cleared",
                t.app_id, t.to_version
            ),
            (RecoveryOutcome::RolledForward, Some(t)) => format!(
                "recovered interrupted install: {} v{} artifact verified, state recorded",
                t.app_id, t.to_version
            ),
            (RecoveryOutcome::RolledBack, Some(t)) => format!(
                "recovered interrupted install: {} v{} artifact missing/corrupt, rolled back to {}",
                t.app_id,
                t.to_version,
                t.from_version
                    .as_ref()
                    .map(|v| format!("v{v}"))
                    .unwrap_or_else(|| "not installed".into())
            ),
            (RecoveryOutcome::RolledBackPreviousMissing, Some(t)) => format!(
                "recovered interrupted install: {} v{} artifact missing/corrupt and previous {} artifact is missing/corrupt too; marked not installed, reinstall required",
                t.app_id,
                t.to_version,
                t.from_version
                    .as_ref()
                    .map(|v| format!("v{v}"))
                    .unwrap_or_else(|| "version".into())
            ),
            (RecoveryOutcome::Refused(why), _) => {
                format!("install recovery refused: {why}")
            }
            (_, None) => "install recovery: no journal".into(),
        }
    }
}

fn artifact_verifies(path: &Path, sha256_hex: &str, size: u64) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() != size {
        return false;
    }
    let Ok(mut file) = crate::open_regular_nofollow(path) else {
        return false;
    };
    // Bind verification to the opened inode and cap bytes read
    // at the expected size: a swapped/grown artifact (or a
    // symlink to /dev/zero) cannot hash forever.
    match file.metadata() {
        Ok(m) if m.is_file() && m.len() == size => {}
        _ => return false,
    }
    let mut hasher = foundation::crypto::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                if total > size {
                    return false;
                }
                hasher.update(&buf[..n]);
            }
            Err(_) => return false,
        }
    }
    if total != size {
        return false;
    }
    hex_encode(&hasher.finalize()) == sha256_hex
}

/// True when `path` exists as a real directory (not a symlink).
fn real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_dir())
        .unwrap_or(false)
}

/// Verify the installed artifact for one app+version against a
/// hash/size pin, refusing a symlinked install root, app, or
/// version directory: bytes reached through a planted symlink
/// at any ancestor component are not the store's install tree,
/// however well they hash.
fn installed_artifact_verifies(
    home: &Path,
    app_id: &str,
    version: &Version,
    sha256_hex: &str,
    size: u64,
) -> bool {
    let install_root = home.join("install");
    let app_dir = install_root.join(app_id);
    let version_dir = app_dir.join(&version.raw);
    real_dir(&install_root)
        && real_dir(&app_dir)
        && real_dir(&version_dir)
        && artifact_verifies(&version_dir.join("artifact.bin"), sha256_hex, size)
}

/// Strict `installed.txt` parse naming exactly `app_id` +
/// `version` (raw spelling included): the exact writer shape
/// (`remote::marker_text` with the installed header) — header,
/// app, version, sha256, size, source, LF-terminated, canonical
/// hash/size spellings, size in `1..=MAX_ARTIFACT_BYTES`. The
/// library/remote marker parsers are private to their modules;
/// this is the shared equivalent for the journal executors.
/// Returns the marker's pinned (sha256, size).
pub(crate) fn parse_installed_marker(
    text: &str,
    app_id: &str,
    version: &Version,
) -> Option<(String, u64)> {
    if !text.ends_with('\n') || text.contains('\r') {
        return None;
    }
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() != 6
        || lines[0] != "crabby-store-installed v1"
        || lines[1] != format!("app: {app_id}")
        || lines[2] != format!("version: {}", version.raw)
    {
        return None;
    }
    let source = lines[5].strip_prefix("source: ")?;
    if source
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return None;
    }
    let sha = lines[3].strip_prefix("sha256: ")?;
    if sha.len() != 64
        || !sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let size = lines[4]
        .strip_prefix("size: ")
        .and_then(crate::parse_canonical_u64)?;
    if size == 0 || size > MAX_ARTIFACT_BYTES {
        return None;
    }
    Some((sha.to_string(), size))
}

/// Read `dir/installed.txt` strictly: absent is `Ok(None)`, a
/// present marker must be a regular non-symlink file that
/// parses naming exactly `app_id` + `version`, anything else
/// (including a non-`NotFound` stat error) is an error. The
/// caller is responsible for ancestor-directory checks before
/// trusting the directory itself.
pub(crate) fn read_installed_marker(
    dir: &Path,
    app_id: &str,
    version: &Version,
) -> Result<Option<(String, u64)>, String> {
    let marker = dir.join("installed.txt");
    // Open no-follow/nonblocking directly: a marker swapped
    // for a symlink or FIFO after a metadata check must
    // refuse, never redirect or hang the read.
    let file = match crate::open_regular_nofollow(&marker) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("installed marker {}: {e}", marker.display())),
    };
    let mut bytes = Vec::new();
    file.take(4096 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("installed marker {}: {e}", marker.display()))?;
    if bytes.len() > 4096 {
        return Err(format!(
            "installed marker {} is oversized; refusing",
            marker.display()
        ));
    }
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("installed marker {} is not UTF-8", marker.display()))?;
    parse_installed_marker(&text, app_id, version)
        .map(Some)
        .ok_or_else(|| {
            format!(
                "installed marker {} is malformed or does not name {app_id} v{}; refusing",
                marker.display(),
                version.raw
            )
        })
}

/// Is the previous version a usable rollback target? The
/// journal pins no hash for it, so usability is marker
/// self-consistency (the same bar the library audit applies):
/// a strict `installed.txt` naming this app+version, whose
/// pinned size/SHA-256 the artifact bytes actually match, with
/// every ancestor component (install root, app, version) a
/// real directory. Missing/corrupt/markerless/symlinked all
/// fail closed.
fn previous_version_usable(home: &Path, app_id: &str, version: &Version) -> bool {
    let install_root = home.join("install");
    let app_dir = install_root.join(app_id);
    let dir = app_dir.join(&version.raw);
    if !real_dir(&install_root) || !real_dir(&app_dir) || !real_dir(&dir) {
        return false;
    }
    let Ok(Some((sha, size))) = read_installed_marker(&dir, app_id, version) else {
        return false;
    };
    installed_artifact_verifies(home, app_id, version, &sha, size)
}

/// Remove the store-written files of one app+version under
/// `home/<root>` (`install` or `stage`), refusing to follow a
/// symlinked root, app, or version component: a planted
/// ancestor symlink must never redirect deletion outside the
/// store home. Only the files the store itself writes; never
/// delete unknown files.
fn remove_artifact_files(home: &Path, root: &str, app_id: &str, version: &Version) {
    let root_dir = home.join(root);
    let app_dir = root_dir.join(app_id);
    let dir = app_dir.join(&version.raw);
    if !real_dir(&root_dir) || !real_dir(&app_dir) || !real_dir(&dir) {
        return;
    }
    for name in ["artifact.bin", "installed.txt", "staged.txt"] {
        let _ = fs::remove_file(dir.join(name));
    }
    let _ = fs::remove_dir(&dir);
}

/// Reconcile a pending journal against state + artifact tree.
/// Loads and (on roll-forward) saves state itself; returns the
/// state the caller should continue with.
pub fn recover_installs(
    home: &Path,
    now_unix: i64,
) -> Result<(RecoveryReport, Option<StoreState>), String> {
    check_now_unix(now_unix)?;
    let state = load_state(home)?;
    // Another kind of journal pending means two transactions
    // were interleaved outside the executors: recover neither
    // here, keep every journal for a human decision.
    if let Err(e) = refuse_pending_journals(home, Some(JournalKind::Install)) {
        return Ok((
            RecoveryReport {
                outcome: RecoveryOutcome::Refused(e),
                txn: None,
            },
            state,
        ));
    }
    let txn = match pending_txn(home) {
        Ok(t) => t,
        Err(e) => {
            return Ok((
                RecoveryReport {
                    outcome: RecoveryOutcome::Refused(e),
                    txn: None,
                },
                state,
            ));
        }
    };
    let Some(txn) = txn else {
        return Ok((
            RecoveryReport {
                outcome: RecoveryOutcome::NoJournal,
                txn: None,
            },
            state,
        ));
    };
    let mut state = state.unwrap_or_default();
    let recorded = state.installed.get(&txn.app_id).cloned();
    // Raw spelling included: a recorded "1.0.0" is not the
    // journal's "1.0" directory, however equal semantically.
    let recorded_is_from = match (&recorded, &txn.from_version) {
        (Some(r), Some(from)) => same_version(r, from),
        (None, None) => true,
        _ => false,
    };
    let recorded_is_to = recorded
        .as_ref()
        .is_some_and(|r| same_version(r, &txn.to_version));
    // (None, Some(from)) is drift too: the journal claims a
    // previous install state does not record. Rolling
    // "back" to it or forward past it would both invent
    // history; refuse with the journal kept.
    if (!recorded_is_from && !recorded_is_to) || (recorded.is_none() && txn.from_version.is_some())
    {
        return Ok((
            RecoveryReport {
                outcome: RecoveryOutcome::Refused(format!(
                    "state records {} {}, journal is {} -> {}; leaving both untouched",
                    txn.app_id,
                    recorded
                        .as_ref()
                        .map(|v| format!("v{}", v.raw))
                        .unwrap_or_else(|| "not installed".into()),
                    txn.from_version
                        .as_ref()
                        .map(|v| v.raw.as_str())
                        .unwrap_or("-"),
                    txn.to_version
                )),
                txn: Some(txn),
            },
            Some(state),
        ));
    }
    let verifies = installed_artifact_verifies(
        home,
        &txn.app_id,
        &txn.to_version,
        &txn.sha256_hex,
        txn.size_bytes,
    );
    if recorded_is_to && verifies {
        fs::remove_file(txn_path(home)).map_err(|e| e.to_string())?;
        return Ok((
            RecoveryReport {
                outcome: RecoveryOutcome::AlreadyRecorded,
                txn: Some(txn),
            },
            Some(state),
        ));
    }
    if verifies {
        // Bytes are exactly the pinned verified artifact and
        // state has not recorded them yet: finish the install.
        state.record_install(&txn.app_id, txn.to_version.clone(), now_unix);
        save_state(home, &state)?;
        fs::remove_file(txn_path(home)).map_err(|e| e.to_string())?;
        return Ok((
            RecoveryReport {
                outcome: RecoveryOutcome::RolledForward,
                txn: Some(txn),
            },
            Some(state),
        ));
    }
    // Missing/corrupt/mismatched: roll back the partial
    // to-version only (never the from-version files). The
    // outcome depends on whether the previous version is
    // actually there to roll back to.
    remove_artifact_files(home, "install", &txn.app_id, &txn.to_version);
    remove_artifact_files(home, "stage", &txn.app_id, &txn.to_version);
    let previous_usable = match &txn.from_version {
        None => true,
        Some(from) => previous_version_usable(home, &txn.app_id, from),
    };
    if !previous_usable {
        // Previous artifact missing/corrupt too: do not claim
        // a rollback to it, and do not leave state claiming
        // either version. Mark not installed; reinstall is
        // the honest next step. (The previous directory, if
        // any, is left for the library audit/human.)
        if recorded.is_some() {
            state.installed.remove(&txn.app_id);
            save_state(home, &state)?;
        }
        fs::remove_file(txn_path(home)).map_err(|e| e.to_string())?;
        return Ok((
            RecoveryReport {
                outcome: RecoveryOutcome::RolledBackPreviousMissing,
                txn: Some(txn),
            },
            Some(state),
        ));
    }
    if recorded_is_to {
        // State had (somehow) recorded the to-version:
        // restore the from-version record (verified usable
        // above) so state never claims bytes not there.
        match &txn.from_version {
            Some(from) => {
                state.installed.insert(txn.app_id.clone(), from.clone());
            }
            None => {
                state.installed.remove(&txn.app_id);
            }
        }
        save_state(home, &state)?;
    }
    fs::remove_file(txn_path(home)).map_err(|e| e.to_string())?;
    Ok((
        RecoveryReport {
            outcome: RecoveryOutcome::RolledBack,
            txn: Some(txn),
        },
        Some(state),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static SEQ: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = SEQ.fetch_add(1, Ordering::SeqCst);
            let dir = std::env::temp_dir()
                .join(format!("crabby-store-txn-{}-{tag}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    #[test]
    fn planted_temp_symlink_is_never_followed_and_journal_symlink_refused() {
        let tmp = TempDir::new("planted");
        let home = &tmp.0;
        let victim = home.join("victim.txt");
        fs::write(&victim, "keep me").unwrap();
        // The old predictable temp name, planted as a symlink.
        std::os::unix::fs::symlink(&victim, home.join("install-txn.txt.tmp")).unwrap();
        begin_install(home, &txn(b"artifact")).unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep me");
        assert!(pending_txn(home).unwrap().is_some());
        // A symlinked journal is refused, not followed.
        fs::remove_file(txn_path(home)).unwrap();
        std::os::unix::fs::symlink(&victim, txn_path(home)).unwrap();
        assert!(pending_txn(home).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep me");
    }

    fn txn(bytes: &[u8]) -> InstallTxn {
        InstallTxn {
            app_id: "com.crabbyfiles.files".into(),
            from_version: Some(Version::parse("0.1.3").unwrap()),
            to_version: Version::parse("0.1.4").unwrap(),
            sha256_hex: hex_encode(&foundation::crypto::sha256(bytes)),
            size_bytes: bytes.len() as u64,
            started_unix: 1_765_000_000,
        }
    }

    fn seed_state(home: &Path, version: &str) {
        let mut state = StoreState::default();
        state.record_install(
            "com.crabbyfiles.files",
            Version::parse(version).unwrap(),
            1_764_000_000,
        );
        save_state(home, &state).unwrap();
    }

    fn write_artifact(home: &Path, version: &str, bytes: &[u8]) {
        let dir = home.join("install/com.crabbyfiles.files").join(version);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("artifact.bin"), bytes).unwrap();
        // Real installed-marker shape, as remote writes it.
        fs::write(
            dir.join("installed.txt"),
            format!(
                "crabby-store-installed v1\napp: com.crabbyfiles.files\nversion: {version}\nsha256: {}\nsize: {}\nsource: test\n",
                hex_encode(&foundation::crypto::sha256(bytes)),
                bytes.len()
            ),
        )
        .unwrap();
    }

    #[test]
    fn journal_round_trip_and_strict_parse() {
        let t = txn(b"payload");
        assert_eq!(InstallTxn::decode(&t.encode()).unwrap(), t);
        assert!(InstallTxn::decode("nope").is_err());
        assert!(InstallTxn::decode(&t.encode().replace("size: 7", "size: 07x")).is_err());
        assert!(InstallTxn::decode(&format!("{}extra: 1\n", t.encode())).is_err());
        assert!(InstallTxn::decode(
            &t.encode()
                .replace(&t.sha256_hex, &t.sha256_hex.to_uppercase())
        )
        .is_err());
    }

    #[test]
    fn roll_forward_when_artifact_verifies_but_state_lags() {
        let tmp = TempDir::new("fwd");
        let home = &tmp.0;
        seed_state(home, "0.1.3");
        write_artifact(home, "0.1.3", b"old");
        begin_install(home, &txn(b"new-bytes")).unwrap();
        // Crash after artifact copy, before state save.
        write_artifact(home, "0.1.4", b"new-bytes");
        let (report, state) = recover_installs(home, 1_765_100_000).unwrap();
        assert_eq!(report.outcome, RecoveryOutcome::RolledForward);
        let state = state.unwrap();
        assert_eq!(
            state.installed["com.crabbyfiles.files"],
            Version::parse("0.1.4").unwrap()
        );
        assert!(pending_txn(home).unwrap().is_none());
        // Persisted, not just in memory.
        let loaded = load_state(home).unwrap().unwrap();
        assert_eq!(loaded.installed, state.installed);
        // Old version artifact untouched.
        assert_eq!(
            fs::read(home.join("install/com.crabbyfiles.files/0.1.3/artifact.bin")).unwrap(),
            b"old"
        );
    }

    #[test]
    fn roll_back_when_artifact_corrupt_or_missing() {
        for corrupt in [true, false] {
            let tmp = TempDir::new(if corrupt { "corrupt" } else { "missing" });
            let home = &tmp.0;
            seed_state(home, "0.1.3");
            write_artifact(home, "0.1.3", b"old");
            begin_install(home, &txn(b"new-bytes")).unwrap();
            if corrupt {
                write_artifact(home, "0.1.4", b"tampered!");
            }
            let (report, state) = recover_installs(home, 1_765_100_000).unwrap();
            assert_eq!(report.outcome, RecoveryOutcome::RolledBack);
            assert_eq!(
                state.unwrap().installed["com.crabbyfiles.files"],
                Version::parse("0.1.3").unwrap()
            );
            assert!(!home.join("install/com.crabbyfiles.files/0.1.4").exists());
            assert_eq!(
                fs::read(home.join("install/com.crabbyfiles.files/0.1.3/artifact.bin")).unwrap(),
                b"old"
            );
            assert!(pending_txn(home).unwrap().is_none());
        }
    }

    #[test]
    fn already_recorded_and_third_version_refusal_and_double_begin() {
        let tmp = TempDir::new("recorded");
        let home = &tmp.0;
        seed_state(home, "0.1.4");
        begin_install(home, &txn(b"new-bytes")).unwrap();
        assert!(
            begin_install(home, &txn(b"other")).is_err(),
            "one at a time"
        );
        write_artifact(home, "0.1.4", b"new-bytes");
        let (report, _) = recover_installs(home, 1).unwrap();
        assert_eq!(report.outcome, RecoveryOutcome::AlreadyRecorded);
        assert!(pending_txn(home).unwrap().is_none());

        // State moved to a third version: refuse, keep journal.
        seed_state(home, "0.2.0");
        begin_install(home, &txn(b"new-bytes")).unwrap();
        let (report, _) = recover_installs(home, 1).unwrap();
        assert!(matches!(report.outcome, RecoveryOutcome::Refused(_)));
        assert!(pending_txn(home).unwrap().is_some());
        // Commit only clears a matching journal.
        assert!(commit_install(
            home,
            "com.crabbyfiles.files",
            &Version::parse("9.9.9").unwrap()
        )
        .is_err());
        // Commit before state records the to-version refuses
        // and keeps the journal; after recording it clears.
        assert!(commit_install(
            home,
            "com.crabbyfiles.files",
            &Version::parse("0.1.4").unwrap()
        )
        .is_err());
        assert!(pending_txn(home).unwrap().is_some());
        seed_state(home, "0.1.4");
        assert!(commit_install(
            home,
            "com.crabbyfiles.files",
            &Version::parse("0.1.4").unwrap()
        )
        .unwrap());
    }

    #[test]
    fn no_journal_and_malformed_journal() {
        let tmp = TempDir::new("none");
        let (report, _) = recover_installs(&tmp.0, 1).unwrap();
        assert_eq!(report.outcome, RecoveryOutcome::NoJournal);
        fs::write(txn_path(&tmp.0), "garbage\n").unwrap();
        let (report, _) = recover_installs(&tmp.0, 1).unwrap();
        assert!(matches!(report.outcome, RecoveryOutcome::Refused(_)));
        assert!(txn_path(&tmp.0).exists(), "malformed journal kept");
    }

    #[test]
    fn abort_only_when_nothing_recoverable_landed() {
        let tmp = TempDir::new("abort");
        let home = &tmp.0;
        seed_state(home, "0.1.3");
        let v14 = Version::parse("0.1.4").unwrap();
        // No journal: abort is a no-op.
        assert!(!abort_install(home, "com.crabbyfiles.files", &v14).unwrap());
        begin_install(home, &txn(b"new-bytes")).unwrap();
        // Mismatched abort refuses and keeps the journal.
        assert!(abort_install(
            home,
            "com.crabbyfiles.files",
            &Version::parse("9.9.9").unwrap()
        )
        .is_err());
        assert!(pending_txn(home).unwrap().is_some());
        // Nothing landed: abort clears.
        assert!(abort_install(home, "com.crabbyfiles.files", &v14).unwrap());
        assert!(pending_txn(home).unwrap().is_none());
        // Verified bytes landed: abort refuses, recovery
        // rolls forward instead.
        begin_install(home, &txn(b"new-bytes")).unwrap();
        write_artifact(home, "0.1.4", b"new-bytes");
        assert!(abort_install(home, "com.crabbyfiles.files", &v14).is_err());
        assert!(pending_txn(home).unwrap().is_some());
        let (report, _) = recover_installs(home, 1).unwrap();
        assert_eq!(report.outcome, RecoveryOutcome::RolledForward);
    }

    #[test]
    fn journal_decode_refuses_truncation_reorder_and_crlf() {
        let t = txn(b"payload");
        let good = t.encode();
        assert!(InstallTxn::decode(&good).is_ok());
        // Every proper prefix is refused, never a partial journal.
        for cut in 0..good.len() {
            assert!(InstallTxn::decode(&good[..cut]).is_err(), "prefix {cut}");
        }
        let mut lines: Vec<&str> = good.lines().collect();
        lines.swap(1, 2);
        assert!(InstallTxn::decode(&format!("{}\n", lines.join("\n"))).is_err());
        assert!(InstallTxn::decode(&good.replace('\n', "\r\n")).is_err());
        assert!(InstallTxn::decode(&format!("{good}\n")).is_err());
        assert!(InstallTxn::decode(&good.replace("app: ", "app:")).is_err());
    }

    #[test]
    fn begin_never_overwrites_an_existing_journal_file() {
        let tmp = TempDir::new("no-replace");
        let home = &tmp.0;
        // A journal-shaped file planted after any pending
        // check must survive a begin attempt byte-for-byte.
        fs::write(txn_path(home), "planted\n").unwrap();
        assert!(begin_install(home, &txn(b"new-bytes")).is_err());
        assert_eq!(fs::read_to_string(txn_path(home)).unwrap(), "planted\n");
        // And a successful begin leaves no temp behind and a
        // second begin keeps the first journal intact.
        fs::remove_file(txn_path(home)).unwrap();
        begin_install(home, &txn(b"new-bytes")).unwrap();
        let first = fs::read_to_string(txn_path(home)).unwrap();
        assert!(begin_install(home, &txn(b"other-bytes")).is_err());
        assert_eq!(fs::read_to_string(txn_path(home)).unwrap(), first);
        let leftovers: Vec<_> = fs::read_dir(home)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
    }

    #[test]
    fn chief2141_journal_refuses_zero_size_and_absurd_start() {
        // A zero-byte artifact pin would let an empty file
        // "verify" and roll forward; a start stamp past the
        // last expressible state epoch is not writer output.
        let mut t = txn(b"");
        t.size_bytes = 0;
        assert!(InstallTxn::decode(&t.encode()).is_err());
        assert!(begin_install(&TempDir::new("zero").0, &t).is_err());
        let mut t = txn(b"payload");
        t.started_unix = crate::state::MAX_STATE_EPOCH + 1;
        assert!(InstallTxn::decode(&t.encode()).is_err());
    }

    #[test]
    fn chief2141_recovery_previous_missing_is_named_not_claimed() {
        // Interrupted update: to-version corrupt AND the
        // previous version's artifact is gone. Recovery must
        // not claim "rolled back to v0.1.3" or restore state
        // claiming bytes that are not there; it clears the
        // partial install, marks the app not installed, and
        // names the missing previous artifact.
        for recorded in ["0.1.3", "0.1.4"] {
            let tmp = TempDir::new("prev-missing");
            let home = &tmp.0;
            seed_state(home, recorded);
            begin_install(home, &txn(b"new-bytes")).unwrap();
            write_artifact(home, "0.1.4", b"tampered!");
            let (report, state) = recover_installs(home, 1_765_100_000).unwrap();
            assert_ne!(report.outcome, RecoveryOutcome::RolledBack, "{recorded}");
            assert!(
                report.summary().contains("previous"),
                "{}",
                report.summary()
            );
            assert!(
                !state
                    .unwrap()
                    .installed
                    .contains_key("com.crabbyfiles.files"),
                "{recorded}: state must not claim a missing install"
            );
            assert!(pending_txn(home).unwrap().is_none());
            assert!(!home.join("install/com.crabbyfiles.files/0.1.4").exists());
        }
        // Previous artifact present but marker/bytes disagree:
        // also not a usable rollback target.
        let tmp = TempDir::new("prev-corrupt");
        let home = &tmp.0;
        seed_state(home, "0.1.3");
        write_artifact(home, "0.1.3", b"old");
        // Corrupt the previous bytes after its marker was written.
        fs::write(
            home.join("install/com.crabbyfiles.files/0.1.3/artifact.bin"),
            b"tampered-old",
        )
        .unwrap();
        begin_install(home, &txn(b"new-bytes")).unwrap();
        let (report, state) = recover_installs(home, 1).unwrap();
        assert_ne!(report.outcome, RecoveryOutcome::RolledBack);
        assert!(!state
            .unwrap()
            .installed
            .contains_key("com.crabbyfiles.files"));
    }

    #[test]
    fn recovery_matrix_is_exhaustive_and_idempotent() {
        // recorded state x to-version artifact, from 0.1.3.
        for recorded in [None, Some("0.1.3"), Some("0.1.4"), Some("0.2.0")] {
            for artifact in ["missing", "verifies", "corrupt"] {
                let tmp = TempDir::new("matrix");
                let home = &tmp.0;
                if let Some(v) = recorded {
                    seed_state(home, v);
                }
                write_artifact(home, "0.1.3", b"old");
                begin_install(home, &txn(b"new-bytes")).unwrap();
                match artifact {
                    "verifies" => write_artifact(home, "0.1.4", b"new-bytes"),
                    "corrupt" => write_artifact(home, "0.1.4", b"tampered!"),
                    _ => {}
                }
                let (report, state) = recover_installs(home, 1_765_100_000).unwrap();
                let state = state.unwrap_or_default();
                let now = state
                    .installed
                    .get("com.crabbyfiles.files")
                    .map(|v| v.raw.as_str());
                let ctx = format!("recorded={recorded:?} artifact={artifact}");
                match (recorded, artifact) {
                    // Journal claims a from-version state does
                    // not record: drift, refuse, journal kept.
                    (None, _) => {
                        assert!(
                            matches!(report.outcome, RecoveryOutcome::Refused(_)),
                            "{ctx}"
                        );
                        assert_eq!(now, None, "{ctx}");
                        assert!(pending_txn(home).unwrap().is_some(), "{ctx} journal kept");
                    }
                    (Some("0.2.0"), _) => {
                        assert!(
                            matches!(report.outcome, RecoveryOutcome::Refused(_)),
                            "{ctx}"
                        );
                        assert_eq!(now, Some("0.2.0"), "{ctx}");
                        assert!(pending_txn(home).unwrap().is_some(), "{ctx} journal kept");
                    }
                    (Some("0.1.4"), "verifies") => {
                        assert_eq!(report.outcome, RecoveryOutcome::AlreadyRecorded, "{ctx}");
                        assert_eq!(now, Some("0.1.4"), "{ctx}");
                        assert!(pending_txn(home).unwrap().is_none(), "{ctx}");
                    }
                    (_, "verifies") => {
                        assert_eq!(report.outcome, RecoveryOutcome::RolledForward, "{ctx}");
                        assert_eq!(now, Some("0.1.4"), "{ctx}");
                        assert!(pending_txn(home).unwrap().is_none(), "{ctx}");
                    }
                    _ => {
                        assert_eq!(report.outcome, RecoveryOutcome::RolledBack, "{ctx}");
                        // State never claims bytes that are not
                        // there: recorded-to restores from,
                        // recorded-from/none is untouched.
                        let expect = match recorded {
                            Some("0.1.4") | Some("0.1.3") => Some("0.1.3"),
                            _ => None,
                        };
                        assert_eq!(now, expect, "{ctx}");
                        assert!(pending_txn(home).unwrap().is_none(), "{ctx}");
                        assert!(
                            !home.join("install/com.crabbyfiles.files/0.1.4").exists(),
                            "{ctx} partial to-version removed"
                        );
                    }
                }
                // The from-version artifact is never touched.
                assert_eq!(
                    fs::read(home.join("install/com.crabbyfiles.files/0.1.3/artifact.bin"))
                        .unwrap(),
                    b"old",
                    "{ctx}"
                );
                // Idempotent: a second recovery is a no-op,
                // except a refusal stays refused with the
                // journal kept for a human.
                let (again, _) = recover_installs(home, 1_765_100_001).unwrap();
                if recorded == Some("0.2.0") || recorded.is_none() {
                    assert!(
                        matches!(again.outcome, RecoveryOutcome::Refused(_)),
                        "{ctx}"
                    );
                } else {
                    assert_eq!(again.outcome, RecoveryOutcome::NoJournal, "{ctx}");
                }
            }
        }
    }

    #[test]
    fn cross_journal_exclusion_begin_and_recovery() {
        // A pending journal of either other kind blocks both a
        // fresh begin and this recovery, and is kept untouched.
        let others: [fn(&Path) -> PathBuf; 2] = [
            crate::install_exec::install_batch_txn_path,
            crate::uninstall_exec::uninstall_txn_path,
        ];
        for other_path in others {
            let tmp = TempDir::new("cross");
            let home = &tmp.0;
            let other = other_path(home);
            fs::write(&other, "planted\n").unwrap();
            let err = begin_install(home, &txn(b"new-bytes")).unwrap_err();
            assert!(err.contains("already pending"), "{err}");
            assert!(!txn_path(home).exists());
            let (report, _) = recover_installs(home, 1).unwrap();
            assert!(
                matches!(report.outcome, RecoveryOutcome::Refused(_)),
                "{:?}",
                report.outcome
            );
            assert_eq!(fs::read_to_string(&other).unwrap(), "planted\n");
        }
        // Own journal plus another kind: recovery refuses and
        // keeps both for a human decision.
        let tmp = TempDir::new("cross-both");
        let home = &tmp.0;
        begin_install(home, &txn(b"new-bytes")).unwrap();
        let other = crate::uninstall_exec::uninstall_txn_path(home);
        fs::write(&other, "planted\n").unwrap();
        let (report, _) = recover_installs(home, 1).unwrap();
        assert!(matches!(report.outcome, RecoveryOutcome::Refused(_)));
        assert!(txn_path(home).exists() && other.exists());
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_journal_still_counts_as_pending() {
        // exists() would call this absent; symlink_metadata
        // presence is the check.
        let tmp = TempDir::new("dangling");
        let home = &tmp.0;
        let other = crate::install_exec::install_batch_txn_path(home);
        std::os::unix::fs::symlink(home.join("no-such-target"), &other).unwrap();
        assert!(begin_install(home, &txn(b"new-bytes")).is_err());
        let (report, _) = recover_installs(home, 1).unwrap();
        assert!(matches!(report.outcome, RecoveryOutcome::Refused(_)));
    }

    #[test]
    fn journal_reader_only_notfound_is_absent() {
        // A non-NotFound stat error (home is a regular file)
        // propagates instead of reading as "no journal".
        let tmp = TempDir::new("notdir");
        let file_home = tmp.0.join("not-a-dir");
        fs::write(&file_home, "x").unwrap();
        assert!(pending_txn(&file_home).is_err());
        assert!(begin_install(&file_home, &txn(b"new-bytes")).is_err());
    }

    #[test]
    fn raw_version_spelling_is_directory_identity() {
        // "1.0" and "1.0.0" are semantically equal but name
        // different directories: commit/abort/recovery must not
        // treat one as the other.
        let tmp = TempDir::new("raw");
        let home = &tmp.0;
        let mut t = txn(b"new-bytes");
        t.from_version = Some(Version::parse("0.9.0").unwrap());
        t.to_version = Version::parse("1.0").unwrap();
        begin_install(home, &t).unwrap();
        let spelled = Version::parse("1.0.0").unwrap();
        assert!(commit_install(home, "com.crabbyfiles.files", &spelled).is_err());
        assert!(abort_install(home, "com.crabbyfiles.files", &spelled).is_err());
        assert!(pending_txn(home).unwrap().is_some());
        seed_state(home, "1.0");
        write_artifact(home, "1.0", b"new-bytes");
        assert!(commit_install(
            home,
            "com.crabbyfiles.files",
            &Version::parse("1.0").unwrap()
        )
        .unwrap());
        // Recorded at the other spelling: recovery refuses
        // rather than calling it already-recorded.
        seed_state(home, "1.0.0");
        begin_install(home, &t).unwrap();
        write_artifact(home, "1.0", b"new-bytes");
        let (report, _) = recover_installs(home, 1).unwrap();
        assert!(matches!(report.outcome, RecoveryOutcome::Refused(_)));
        assert!(pending_txn(home).unwrap().is_some());
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_symlinks_never_verify_or_delete_outside() {
        // home/install is a symlink to an outside tree holding
        // verifying bytes: recovery must not roll forward
        // through it, nor delete through it on rollback.
        let tmp = TempDir::new("ancestor-install");
        let outside = TempDir::new("ancestor-outside");
        let home = &tmp.0;
        write_artifact(&outside.0, "0.1.4", b"new-bytes");
        seed_state(home, "0.1.3");
        std::os::unix::fs::symlink(outside.0.join("install"), home.join("install")).unwrap();
        begin_install(home, &txn(b"new-bytes")).unwrap();
        let (report, state) = recover_installs(home, 1).unwrap();
        assert_ne!(report.outcome, RecoveryOutcome::RolledForward);
        assert_eq!(
            fs::read(
                outside
                    .0
                    .join("install/com.crabbyfiles.files/0.1.4/artifact.bin")
            )
            .unwrap(),
            b"new-bytes",
            "outside bytes untouched"
        );
        assert!(!state
            .unwrap()
            .installed
            .contains_key("com.crabbyfiles.files"));

        // home/stage is a symlink: rollback cleanup must not
        // delete the staged copy through it.
        let tmp = TempDir::new("ancestor-stage");
        let outside = TempDir::new("ancestor-stage-outside");
        let home = &tmp.0;
        seed_state(home, "0.1.3");
        write_artifact(home, "0.1.3", b"old");
        write_artifact(home, "0.1.4", b"tampered!");
        let staged = outside.0.join("stage/com.crabbyfiles.files/0.1.4");
        fs::create_dir_all(&staged).unwrap();
        fs::write(staged.join("artifact.bin"), b"staged-bytes").unwrap();
        fs::write(staged.join("staged.txt"), "marker").unwrap();
        std::os::unix::fs::symlink(outside.0.join("stage"), home.join("stage")).unwrap();
        begin_install(home, &txn(b"new-bytes")).unwrap();
        let (report, _) = recover_installs(home, 1).unwrap();
        assert_eq!(report.outcome, RecoveryOutcome::RolledBack);
        assert_eq!(
            fs::read(staged.join("artifact.bin")).unwrap(),
            b"staged-bytes",
            "outside staged bytes untouched"
        );
        assert!(!home.join("install/com.crabbyfiles.files/0.1.4").exists());
    }
}
