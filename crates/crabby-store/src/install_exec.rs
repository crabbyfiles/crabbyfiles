//! On-disk batch install execution (Leap-24).
//!
//! Leap-21 executed the unified resolution plan against the
//! agent state machine and Leap-23 executed batch uninstall
//! against a real store home, but installing a batch on disk
//! was still one app at a time through the GUI verified-
//! download path: a crash mid-batch left some artifacts
//! installed, state claiming none of them, and no journal
//! naming the intended set.
//!
//! This module executes a whole [`resolve_install_full`]
//! batch against a real store home from local artifact files
//! (the offline-bundle receiving side: bytes already on this
//! machine, pinned by the signature-verified manifest the
//! caller loaded):
//! - The plan is computed from the persisted state (never a
//!   caller-invented installed set) with signed + caller
//!   relations merged by the caller exactly as
//!   `--resolve-install` does. Blockers refuse before
//!   anything is touched.
//! - The whole batch is preflighted before the journal is
//!   written: exactly one artifact file per app to install
//!   (missing/duplicate/extra refuse), each a regular file
//!   whose size + SHA-256 verify against the signed entry
//!   (streaming re-hash, so a bad artifact late in the order
//!   cannot strand earlier installs), no symlinked target
//!   directories, no unknown files in a target directory, no
//!   mismatched bytes already sitting at a target, and a
//!   known disk-space shortfall refuses. A pending single-
//!   install, batch-install, or batch-uninstall journal
//!   refuses: recover first.
//! - A journal (`install-batch-txn.txt`, fingerprint-checked,
//!   atomic + fsynced) records the exact ordered install set
//!   (app, from/to versions, pinned SHA-256/size) before the
//!   first artifact moves. Execution stages + installs
//!   dependencies first through the existing verified paths
//!   ([`stage_artifact_bytes`] + [`install_staged`], which
//!   re-verify against the signed entry), records each
//!   install in memory, saves state once, clears the journal
//!   last. Already-satisfied apps need no artifact and are
//!   named in the report; skipped recommendations/optionals
//!   ride along with their reasons.
//! - [`recover_install_batch`] reconciles a surviving
//!   journal at batch granularity, mirroring the single-
//!   install journal: when every item is recorded or its
//!   installed artifact verifies against the pinned hash, it
//!   rolls forward (record the rest, save, clear). Otherwise
//!   it rolls back the unrecorded items' to-version
//!   artifacts (recorded items stay; the batch lands whole
//!   or not at all) and clears the journal. A malformed
//!   journal, a recorded version that is neither from nor
//!   to, a recorded item whose artifact no longer verifies,
//!   or unknown files in a rollback target refuse with the
//!   journal kept for a human decision.
//!
//! Nothing here downloads or executes an installer; the
//! agent facade still drives the state machine only (it has
//! no store home), and GUI batch install + bus registration
//! are still owed.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::deps::{resolve_install_full, AppRelations, ResolveAction};
use crate::preflight::available_space_bytes;
use crate::remote::{discard_staged, install_staged, stage_artifact_bytes, uninstall_artifact};
use crate::state::{load_state, save_state, valid_app_id, StoreState};
use crate::version_range::{OptionalPolicy, RangedRelation, SkippedApp};
use crate::{hex_encode, Manifest, ManifestEntry, Version, MAX_ARTIFACT_BYTES};

pub const INSTALL_BATCH_TXN_FILE: &str = "install-batch-txn.txt";
const HEADER: &str = "crabby-store-install-batch-txn v1";
pub const MAX_INSTALL_BATCH: usize = 256;
const MAX_JOURNAL_BYTES: u64 = 256 * 1024;

pub fn install_batch_txn_path(home: &Path) -> PathBuf {
    home.join(INSTALL_BATCH_TXN_FILE)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchInstallItem {
    pub app_id: String,
    pub from_version: Option<Version>,
    pub to_version: Version,
    pub sha256_hex: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallBatchTxn {
    pub started_unix: i64,
    /// Install order, dependencies first.
    pub items: Vec<BatchInstallItem>,
}

impl InstallBatchTxn {
    pub fn fingerprint(&self) -> String {
        // Bind started-unix as well as the item set (parity
        // with the uninstall journal): editing any journal
        // field must break the fingerprint. A journal written
        // before this binding fails recovery as tampered and
        // is kept for a human decision, never leniently read.
        let mut canonical = format!("started-unix\t{}\n", self.started_unix);
        for item in &self.items {
            canonical.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\n",
                item.app_id,
                item.from_version
                    .as_ref()
                    .map(|v| v.raw.as_str())
                    .unwrap_or("-"),
                item.to_version.raw,
                item.sha256_hex,
                item.size_bytes
            ));
        }
        hex_encode(&foundation::crypto::sha256(canonical.as_bytes()))
    }
    pub fn encode(&self) -> String {
        let mut out = format!(
            "{HEADER}\nstarted-unix\t{}\nfingerprint\t{}\n",
            self.started_unix,
            self.fingerprint()
        );
        for item in &self.items {
            out.push_str(&format!(
                "install\t{}\t{}\t{}\t{}\t{}\n",
                item.app_id,
                item.from_version
                    .as_ref()
                    .map(|v| v.raw.as_str())
                    .unwrap_or("-"),
                item.to_version.raw,
                item.sha256_hex,
                item.size_bytes
            ));
        }
        out
    }
    pub fn decode(text: &str) -> Result<Self, String> {
        // Refuse oversized input by name before scanning:
        // the journal loader caps reads at the same bound.
        if text.len() as u64 > MAX_JOURNAL_BYTES {
            return Err("install batch journal is too large".into());
        }
        // Canonical shape only, exactly as encode() writes it
        // (parity with the uninstall journal): LF endings, a
        // trailing newline, no blank lines, and header /
        // started-unix / fingerprint / installs in order.
        // Anything else is torn or tampered, never a lenient
        // re-parse of a journal that places and deletes files
        // on recovery.
        if !text.ends_with('\n') || text.contains('\r') {
            return Err("install batch journal is not canonical LF text".into());
        }
        let mut lines = text[..text.len() - 1].split('\n');
        if lines.next() != Some(HEADER) {
            return Err("install batch journal header is not v1".into());
        }
        let started_field = lines
            .next()
            .and_then(|l| l.strip_prefix("started-unix\t"))
            .ok_or("install batch journal missing started-unix")?;
        let started_unix: i64 = started_field
            .parse()
            .map_err(|_| "install batch journal started-unix is not a number")?;
        if started_unix < 0
            || started_unix > crate::state::MAX_STATE_EPOCH
            || started_unix.to_string() != started_field
        {
            return Err("install batch journal started-unix is not canonical".into());
        }
        let fingerprint = lines
            .next()
            .and_then(|l| l.strip_prefix("fingerprint\t"))
            .ok_or("install batch journal missing fingerprint")?
            .to_string();
        let mut items: Vec<BatchInstallItem> = Vec::new();
        // Folded-id set instead of rescanning every prior
        // item per line (quadratic on a crafted journal);
        // first-repeat error and order are unchanged.
        let mut seen_apps: std::collections::HashSet<String> = std::collections::HashSet::new();
        for line in lines {
            // Count cap during the parse, not after retaining
            // every item a crafted journal names.
            if items.len() >= MAX_INSTALL_BATCH {
                return Err("install batch journal item count out of range".into());
            }
            // Bounded split: the widest record has 6 fields.
            // Collecting every field of a tab-filled line
            // amplifies a cap-legal journal into a slice
            // vector many times its size before the field
            // count is checked.
            let fields: Vec<&str> = line.split('\t').take(7).collect();
            match fields.as_slice() {
                ["install", app, from, to, sha, size] => {
                    if !valid_app_id(app) {
                        return Err("install batch journal bad app id".into());
                    }
                    // Case-insensitive: app ids become directory
                    // names, and case variants are one app on
                    // case-insensitive filesystems.
                    if !seen_apps.insert(app.to_ascii_lowercase()) {
                        return Err("install batch journal repeats an app id".into());
                    }
                    let from_version = if *from == "-" {
                        None
                    } else {
                        Some(
                            Version::parse(from)
                                .filter(|v| v.raw == *from)
                                .ok_or("install batch journal bad version")?,
                        )
                    };
                    let to_version = Version::parse(to)
                        .filter(|v| v.raw == *to)
                        .ok_or("install batch journal bad version")?;
                    if from_version.as_ref() == Some(&to_version) {
                        return Err("install batch journal from == to".into());
                    }
                    if sha.len() != 64
                        || !sha
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return Err(
                            "install batch journal sha256 not canonical lowercase hex".into()
                        );
                    }
                    let size_bytes: u64 = size
                        .parse()
                        .map_err(|_| "install batch journal size is not a number")?;
                    if size_bytes.to_string() != *size {
                        return Err("install batch journal size is not canonical".into());
                    }
                    if size_bytes == 0 || size_bytes > MAX_ARTIFACT_BYTES {
                        // Zero would let an empty file "verify"
                        // against the journal pin and roll
                        // forward; no signed manifest entry can
                        // carry a zero size either.
                        return Err("install batch journal size out of range".into());
                    }
                    items.push(BatchInstallItem {
                        app_id: app.to_string(),
                        from_version,
                        to_version,
                        sha256_hex: sha.to_string(),
                        size_bytes,
                    });
                }
                _ => return Err("bad install batch journal line".into()),
            }
        }
        let txn = Self {
            started_unix,
            items,
        };
        if txn.items.is_empty() || txn.items.len() > MAX_INSTALL_BATCH {
            return Err("install batch journal item count out of range".into());
        }
        if fingerprint != txn.fingerprint() {
            return Err("install batch journal fingerprint mismatch (tampered or torn)".into());
        }
        Ok(txn)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstalledBatchApp {
    pub app_id: String,
    pub version: Version,
    pub action: ResolveAction,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstallBatchReport {
    pub installed: Vec<InstalledBatchApp>,
    /// Apps the plan found already satisfied (no artifact).
    pub already_satisfied: Vec<String>,
    pub skipped: Vec<SkippedApp>,
    /// Unrecorded items rolled back by recovery.
    pub rolled_back: Vec<String>,
    /// True when this report came from journal recovery.
    pub recovered: bool,
}

impl InstallBatchReport {
    pub fn summary(&self) -> String {
        format!(
            "{} app(s) installed{}, {} already satisfied, {} skipped, {} rolled back",
            self.installed.len(),
            if self.recovered { " (recovered)" } else { "" },
            self.already_satisfied.len(),
            self.skipped.len(),
            self.rolled_back.len()
        )
    }
    pub fn report_text(&self) -> String {
        let mut out = String::new();
        for app in &self.installed {
            out.push_str(&format!(
                "installed {} v{} ({})\n",
                app.app_id,
                app.version.raw,
                app.action.label()
            ));
        }
        for app in &self.already_satisfied {
            out.push_str(&format!("already satisfied: {app}\n"));
        }
        for skipped in &self.skipped {
            out.push_str(&format!(
                "skipped: {} {} ({})\n",
                skipped.kind.label(),
                skipped.app_id,
                skipped.reason
            ));
        }
        for app in &self.rolled_back {
            out.push_str(&format!("rolled back: {app}\n"));
        }
        out.push_str(&format!("{}\n", self.summary()));
        out
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    crate::txn::write_atomic_unique(path, bytes)
}

fn read_journal(home: &Path) -> Result<Option<InstallBatchTxn>, String> {
    let path = install_batch_txn_path(home);
    // Only absence is no journal; other errors propagate
    // (parity with the uninstall journal reader).
    let meta = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("install batch journal {}: {e}", path.display())),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "install batch journal {} is not a regular file; refusing",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    // Single no-follow/nonblocking open + fstat, so a
    // FIFO/symlink swapped in after the metadata check
    // refuses promptly instead of hanging recovery.
    crate::open_regular_nofollow(&path)
        .and_then(|f| f.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_JOURNAL_BYTES {
        return Err("install batch journal is oversized; refusing".into());
    }
    let text = String::from_utf8(bytes).map_err(|_| "install batch journal is not UTF-8")?;
    InstallBatchTxn::decode(&text).map(Some)
}

/// Streaming size + SHA-256 verification of one file.
fn verify_file(path: &Path, sha256_hex: &str, size: u64) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("artifact {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "artifact {} is not a regular file (symlinks refused)",
            path.display()
        ));
    }
    // Pinned size first: a wrong-sized file refuses without
    // streaming (and hashing) bytes that cannot verify.
    if meta.len() != size {
        return Err(format!(
            "artifact {} is {} bytes, signed entry pins {size}",
            path.display(),
            meta.len()
        ));
    }
    let mut file = crate::open_regular_nofollow(path).map_err(|e| e.to_string())?;
    let mut hasher = foundation::crypto::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut len = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len = len.saturating_add(n as u64);
        // The file grew after the metadata check: stop at the
        // pinned size (itself within the artifact cap for any
        // journal/manifest pin) instead of streaming unbounded.
        if len > size {
            return Err(format!(
                "artifact {} exceeds the {size} bytes the signed entry pins",
                path.display()
            ));
        }
    }
    if len != size {
        return Err(format!(
            "artifact {} is {len} bytes, signed entry pins {size}",
            path.display()
        ));
    }
    let actual = hex_encode(&hasher.finalize());
    if actual != sha256_hex.to_ascii_lowercase() {
        return Err(format!(
            "artifact {} hashes to {actual}, signed entry pins {}",
            path.display(),
            sha256_hex.to_ascii_lowercase()
        ));
    }
    Ok(())
}

/// Preflight one target directory: symlinks, unknown files,
/// and mismatched bytes already at the target refuse the
/// whole batch before anything moves. Identical bytes
/// already there (a previous verified install of the same
/// build) are fine: install overwrites them atomically.
fn preflight_target(
    home: &Path,
    app_id: &str,
    version: &Version,
    sha256_hex: &str,
    size: u64,
) -> Result<(), String> {
    // home/install itself is an ancestor component: a planted
    // symlink there must refuse before the journal, not after.
    for dir in [
        home.join("install"),
        home.join("install").join(app_id),
        home.join("install").join(app_id).join(&version.raw),
    ] {
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                return Err(format!(
                    "refusing batch: {} is not a real directory",
                    dir.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("refusing batch: {}: {e}", dir.display())),
        }
    }
    let dir = home.join("install").join(app_id).join(&version.raw);
    for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "artifact.bin" && name != "installed.txt" {
            return Err(format!(
                "refusing batch: {} holds unknown file {name:?} this store did not write; \
                 remove it deliberately first",
                dir.display()
            ));
        }
        let meta = entry.metadata().map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing batch: {} is not a regular file",
                entry.path().display()
            ));
        }
    }
    let artifact = dir.join("artifact.bin");
    match fs::symlink_metadata(&artifact) {
        Ok(_) => verify_file(&artifact, sha256_hex, size).map_err(|e| {
            format!("refusing batch: bytes already at the target do not verify ({e})")
        })?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("refusing batch: {}: {e}", artifact.display())),
    }
    Ok(())
}

fn refuse_pending_journals(home: &Path) -> Result<(), String> {
    // All three journal kinds, by symlink_metadata presence
    // (a dangling symlink at a journal path still counts).
    crate::txn::refuse_pending_journals(home, None)
}

/// Execute a dependency-aware batch install on disk from
/// local artifact files. `manifest` must be signature-
/// verified by the caller; `relations`/`ranged` are the
/// already-merged signed+caller relations (same merge
/// `--resolve-install` performs); `artifacts` maps app id to
/// the local file holding that app's signed artifact bytes.
#[allow(clippy::too_many_arguments)]
pub fn execute_install_batch(
    home: &Path,
    requested: &[String],
    manifest: &Manifest,
    relations: &[AppRelations],
    ranged: &[RangedRelation],
    policy: &OptionalPolicy,
    artifacts: &[(String, PathBuf)],
    now_unix: i64,
) -> Result<InstallBatchReport, String> {
    refuse_pending_journals(home)?;
    crate::txn::check_now_unix(now_unix)?;
    let mut state: StoreState = load_state(home)?.unwrap_or_default();
    let installed: Vec<(String, Version)> = state
        .installed
        .iter()
        .map(|(id, v)| (id.clone(), v.clone()))
        .collect();
    let full = resolve_install_full(
        requested,
        relations,
        ranged,
        &manifest.entries,
        &installed,
        policy,
    );
    if !full.can_proceed() {
        let blockers = if full.plan.blockers.is_empty() {
            "nothing to install".to_string()
        } else {
            full.plan.blockers.join("; ")
        };
        return Err(format!("install batch blocked: {blockers}"));
    }
    let already_satisfied: Vec<String> = full
        .plan
        .ordered
        .iter()
        .filter(|a| a.action == ResolveAction::AlreadySatisfied)
        .map(|a| a.app_id.clone())
        .collect();
    let to_install: Vec<_> = full
        .plan
        .ordered
        .iter()
        .filter(|a| a.action != ResolveAction::AlreadySatisfied)
        .collect();
    if to_install.len() > MAX_INSTALL_BATCH {
        return Err(format!(
            "batch of {} exceeds the {MAX_INSTALL_BATCH}-app bound",
            to_install.len()
        ));
    }
    if to_install.is_empty() {
        return Ok(InstallBatchReport {
            already_satisfied,
            skipped: full.skipped.clone(),
            ..Default::default()
        });
    }
    // Exactly one artifact per app to install. The
    // to-install id set is built once instead of
    // rescanning the batch per artifact; error order
    // (duplicate before extra, in artifact order) is
    // unchanged.
    let to_install_ids: std::collections::HashSet<&str> =
        to_install.iter().map(|a| a.app_id.as_str()).collect();
    let mut artifact_map: BTreeMap<&str, &Path> = BTreeMap::new();
    for (app_id, path) in artifacts {
        if artifact_map.insert(app_id.as_str(), path).is_some() {
            return Err(format!("duplicate artifact for {app_id}"));
        }
        if !to_install_ids.contains(app_id.as_str()) {
            return Err(format!(
                "artifact for {app_id} is not part of this batch (extra artifacts refuse)"
            ));
        }
    }
    // Preflight everything before the journal: entries,
    // artifact bytes, target directories, disk space.
    // Larger batches index the manifest once (first
    // match per app+version, as the linear `find`
    // picked) instead of rescanning every entry per
    // app; small batches keep the direct scan. Version
    // equality is by parts+prerelease, the index key.
    let entry_index: Option<
        std::collections::HashMap<(&str, [u64; 3], &[String]), &ManifestEntry>,
    > = (to_install.len() > 8).then(|| {
        let mut index = std::collections::HashMap::with_capacity(manifest.entries.len());
        for entry in &manifest.entries {
            index
                .entry((
                    entry.app_id.as_str(),
                    entry.version.parts,
                    entry.version.prerelease.as_slice(),
                ))
                .or_insert(entry);
        }
        index
    });
    let mut entries: Vec<&ManifestEntry> = Vec::new();
    for app in &to_install {
        let entry = match &entry_index {
            Some(index) => index
                .get(&(
                    app.app_id.as_str(),
                    app.version.parts,
                    app.version.prerelease.as_slice(),
                ))
                .copied(),
            None => manifest
                .entries
                .iter()
                .find(|e| e.app_id == app.app_id && e.version == app.version),
        }
        .ok_or_else(|| format!("no signed entry for {} v{}", app.app_id, app.version.raw))?;
        let path = artifact_map.get(app.app_id.as_str()).ok_or_else(|| {
            format!(
                "missing artifact for {} v{} (batch refuses whole)",
                app.app_id, app.version.raw
            )
        })?;
        verify_file(path, &entry.sha256_hex, entry.size_bytes)?;
        preflight_target(
            home,
            &app.app_id,
            &app.version,
            &entry.sha256_hex,
            entry.size_bytes,
        )?;
        entries.push(entry);
    }
    // home/stage is likewise an ancestor component: refuse a
    // planted symlink before the journal is written.
    match fs::symlink_metadata(home.join("stage")) {
        Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
            return Err(format!(
                "refusing batch: {} is not a real directory",
                home.join("stage").display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("refusing batch: stage: {e}")),
    }
    let probe = if home.exists() {
        home.to_path_buf()
    } else {
        home.ancestors()
            .find(|a| a.exists())
            .map(|a| a.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let verdict = full.plan.space_verdict(available_space_bytes(&probe));
    if verdict.blocks() {
        return Err(format!("install batch blocked: {}", verdict.detail()));
    }
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let txn = InstallBatchTxn {
        started_unix: now_unix,
        items: to_install
            .iter()
            .zip(&entries)
            .map(|(app, entry)| BatchInstallItem {
                app_id: app.app_id.clone(),
                from_version: state.installed.get(&app.app_id).cloned(),
                to_version: app.version.clone(),
                sha256_hex: entry.sha256_hex.to_ascii_lowercase(),
                size_bytes: entry.size_bytes,
            })
            .collect(),
    };
    // Round-trip through the strict parser before the journal
    // lands: a batch that cannot be read back (zero/oversized
    // entry size, non-canonical version spelling, out-of-range
    // clock) refuses here instead of stranding an unrecoverable
    // journal mid-batch.
    let encoded = txn.encode();
    match InstallBatchTxn::decode(&encoded) {
        Ok(parsed) if parsed == txn && parsed.encode() == encoded => {}
        Ok(_) => return Err("refusing batch: journal fields are not canonical".into()),
        Err(e) => return Err(format!("refusing batch: journal would not round-trip: {e}")),
    }
    write_atomic(&install_batch_txn_path(home), encoded.as_bytes())?;
    let mut installed_apps = Vec::new();
    for (app, entry) in to_install.iter().zip(&entries) {
        let path = artifact_map[app.app_id.as_str()];
        let step = (|| -> Result<(), String> {
            let mut bytes = Vec::new();
            crate::open_regular_nofollow(path)
                .and_then(|f| f.take(entry.size_bytes + 1).read_to_end(&mut bytes))
                .map_err(|e| e.to_string())?;
            stage_artifact_bytes(entry, &bytes, &home.join("stage"), "batch-install")
                .map_err(|e| e.to_string())?;
            // install_staged re-reads the staged artifact;
            // do not hold both 512 MiB copies at once.
            drop(bytes);
            install_staged(&home.join("stage"), &home.join("install"), entry)
                .map_err(|e| e.to_string())?;
            Ok(())
        })();
        if let Err(e) = step {
            return Err(format!(
                "install of {} failed ({e}); {} app(s) already landed, journal kept — \
                 run --recover-install-batch",
                app.app_id,
                installed_apps.len()
            ));
        }
        state.record_install(&app.app_id, app.version.clone(), now_unix);
        installed_apps.push(InstalledBatchApp {
            app_id: app.app_id.clone(),
            version: app.version.clone(),
            action: app.action,
        });
    }
    save_state(home, &state)?;
    fs::remove_file(install_batch_txn_path(home))
        .map_err(|e| format!("installed and state saved, but journal removal failed: {e}"))?;
    Ok(InstallBatchReport {
        installed: installed_apps,
        already_satisfied,
        skipped: full.skipped.clone(),
        rolled_back: Vec::new(),
        recovered: false,
    })
}

/// Reconcile a pending install batch journal. No journal is
/// a clean no-op report. See the module docs for the
/// roll-forward / roll-back / refuse rules.
pub fn recover_install_batch(home: &Path, now_unix: i64) -> Result<InstallBatchReport, String> {
    crate::txn::check_now_unix(now_unix)?;
    // Another kind of journal pending: recover neither, keep
    // every journal for a human decision.
    crate::txn::refuse_pending_journals(home, Some(crate::txn::JournalKind::InstallBatch))?;
    let Some(txn) = read_journal(home)? else {
        return Ok(InstallBatchReport::default());
    };
    let mut state: StoreState = load_state(home)?.unwrap_or_default();
    // Classify each item; drift refuses with journal kept.
    let mut recorded: Vec<bool> = Vec::new();
    let mut artifact_verified: Vec<bool> = Vec::new();
    for item in &txn.items {
        let current = state.installed.get(&item.app_id);
        // Raw spelling included: a recorded "1.0.0" is not the
        // journal's "1.0" directory, however equal semantically
        // (mirror of the uninstall recovery comparison).
        let is_recorded =
            current.is_some_and(|cur| crate::txn::same_version(cur, &item.to_version));
        if !is_recorded {
            match (&item.from_version, current) {
                (Some(from), Some(cur)) if crate::txn::same_version(cur, from) => {}
                (None, None) => {}
                _ => {
                    return Err(format!(
                        "recovery refused: {} is recorded at {} but the journal installs \
                         v{} from {}; journal kept for a human decision",
                        item.app_id,
                        current
                            .map(|v| format!("v{}", v.raw))
                            .unwrap_or_else(|| "nothing".into()),
                        item.to_version.raw,
                        item.from_version
                            .as_ref()
                            .map(|v| format!("v{}", v.raw))
                            .unwrap_or_else(|| "nothing".into())
                    ));
                }
            }
        }
        // Roll-forward classification: every ancestor component
        // (install root, app, version) must be a real directory
        // and the installed marker must strictly name this
        // app+version pinning the journal's hash/size. Bytes
        // reached through a planted symlink, or landed without
        // the marker the installer writes last, never roll
        // forward however well they hash.
        let install_root = home.join("install");
        let app_dir = install_root.join(&item.app_id);
        let version_dir = app_dir.join(&item.to_version.raw);
        let ancestors_real = [&install_root, &app_dir, &version_dir].iter().all(|dir| {
            fs::symlink_metadata(dir)
                .map(|m| !m.file_type().is_symlink() && m.is_dir())
                .unwrap_or(false)
        });
        let marker_matches = ancestors_real
            && matches!(
                crate::txn::read_installed_marker(&version_dir, &item.app_id, &item.to_version),
                Ok(Some((sha, size))) if sha == item.sha256_hex && size == item.size_bytes
            );
        let artifact = version_dir.join("artifact.bin");
        let verified = ancestors_real
            && marker_matches
            && verify_file(&artifact, &item.sha256_hex, item.size_bytes).is_ok();
        if is_recorded && !verified {
            return Err(format!(
                "recovery refused: {} v{} is recorded installed but its artifact/marker does \
                 not verify against the journal pin; journal kept",
                item.app_id, item.to_version.raw
            ));
        }
        recorded.push(is_recorded);
        artifact_verified.push(verified);
    }
    let all_present = recorded
        .iter()
        .zip(&artifact_verified)
        .all(|(r, v)| *r || *v);
    if all_present {
        // Roll forward: record what landed, save once, clear.
        let mut installed = Vec::new();
        let mut already = Vec::new();
        for (item, is_recorded) in txn.items.iter().zip(&recorded) {
            if *is_recorded {
                already.push(item.app_id.clone());
            } else {
                state.record_install(&item.app_id, item.to_version.clone(), now_unix);
                installed.push(InstalledBatchApp {
                    app_id: item.app_id.clone(),
                    version: item.to_version.clone(),
                    action: if item.from_version.is_some() {
                        ResolveAction::Update
                    } else {
                        ResolveAction::Install
                    },
                });
            }
        }
        save_state(home, &state)?;
        fs::remove_file(install_batch_txn_path(home))
            .map_err(|e| format!("recovered and state saved, but journal removal failed: {e}"))?;
        return Ok(InstallBatchReport {
            installed,
            already_satisfied: already,
            skipped: Vec::new(),
            rolled_back: Vec::new(),
            recovered: true,
        });
    }
    // Roll back unrecorded items: the batch lands whole or
    // not at all. Unknown files in a target refuse first.
    for (item, is_recorded) in txn.items.iter().zip(&recorded) {
        if !is_recorded {
            preflight_target_rollback(home, item)?;
        }
    }
    let mut rolled_back = Vec::new();
    let mut already = Vec::new();
    for (item, is_recorded) in txn.items.iter().zip(&recorded) {
        if *is_recorded {
            already.push(item.app_id.clone());
            continue;
        }
        uninstall_artifact(&home.join("install"), &item.app_id, &item.to_version)
            .map_err(|e| format!("rollback of {} failed ({e}); journal kept", item.app_id))?;
        let _ = discard_staged(&home.join("stage"), &item.app_id, &item.to_version);
        rolled_back.push(item.app_id.clone());
    }
    fs::remove_file(install_batch_txn_path(home))
        .map_err(|e| format!("rolled back, but journal removal failed: {e}"))?;
    Ok(InstallBatchReport {
        installed: Vec::new(),
        already_satisfied: already,
        skipped: Vec::new(),
        rolled_back,
        recovered: true,
    })
}

/// Rollback target check: unknown files / symlinks refuse,
/// but mismatched artifact bytes are exactly what rollback
/// removes, so they do not refuse here.
fn preflight_target_rollback(home: &Path, item: &BatchInstallItem) -> Result<(), String> {
    for dir in [
        home.join("install"),
        home.join("install").join(&item.app_id),
        home.join("install")
            .join(&item.app_id)
            .join(&item.to_version.raw),
    ] {
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.file_type().is_symlink() || !m.is_dir() => {
                return Err(format!(
                    "recovery refused: {} is not a real directory; journal kept",
                    dir.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(format!(
                    "recovery refused: {}: {e}; journal kept",
                    dir.display()
                ));
            }
        }
    }
    let dir = home
        .join("install")
        .join(&item.app_id)
        .join(&item.to_version.raw);
    for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name != "artifact.bin" && name != "installed.txt" {
            return Err(format!(
                "recovery refused: {} holds unknown file {name:?}; journal kept",
                dir.display()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deps::{relations_from_manifest, Dependency};

    #[test]
    fn journal_decode_bounds_echoes_and_item_count() {
        let head = format!("{HEADER}\nstarted-unix\t1\nfingerprint\tx\n");
        // A huge app field is refused without echoing it.
        let huge_app = "a".repeat(100_000);
        let text = format!(
            "{head}install\t{huge_app}\t-\t1.0.0\t{}\t1\n",
            "0".repeat(64)
        );
        let err = InstallBatchTxn::decode(&text).unwrap_err();
        assert!(err.len() < 100, "{err}");
        // A tab flood is a bad line, refused without echo.
        let text = format!("{head}{}\n", "\t".repeat(50_000));
        let err = InstallBatchTxn::decode(&text).unwrap_err();
        assert!(err.len() < 100, "{err}");
        // Item count refuses during the parse: MAX valid
        // items plus one more never reaches the fingerprint.
        let mut text = head.clone();
        for i in 0..=MAX_INSTALL_BATCH {
            text.push_str(&format!(
                "install\tapp.{i}\t-\t1.0.0\t{}\t1\n",
                "0".repeat(64)
            ));
        }
        let err = InstallBatchTxn::decode(&text).unwrap_err();
        assert!(err.contains("item count"), "{err}");
    }

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "crabby-store-install-batch-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn entry(app: &str, version: &str, bytes: &[u8], depends: &[&str]) -> ManifestEntry {
        ManifestEntry {
            app_id: app.into(),
            version: Version::parse(version).unwrap(),
            size_bytes: bytes.len() as u64,
            sha256_hex: hex_encode(&foundation::crypto::sha256(bytes)),
            url: format!("{app}.bin"),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: depends
                .iter()
                .map(|d| Dependency {
                    app_id: d.to_string(),
                    min_version: None,
                })
                .collect(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    fn manifest() -> Manifest {
        Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-18T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: vec![
                entry("app.a", "1.0.0", b"bytes-a", &[]),
                entry("app.b", "2.0.0", b"bytes-b", &["app.a"]),
                entry("app.c", "1.0.0", b"bytes-c", &[]),
            ],
        }
    }

    fn write_marker(dir: &Path, app: &str, version: &str, bytes: &[u8]) {
        fs::write(
            dir.join("installed.txt"),
            format!(
                "crabby-store-installed v1\napp: {app}\nversion: {version}\n\
                 sha256: {}\nsize: {}\nsource: test\n",
                hex_encode(&foundation::crypto::sha256(bytes)),
                bytes.len()
            ),
        )
        .unwrap();
    }

    fn artifact_files(root: &Path) -> Vec<(String, PathBuf)> {
        [
            ("app.a", &b"bytes-a"[..]),
            ("app.b", b"bytes-b"),
            ("app.c", b"bytes-c"),
        ]
        .iter()
        .map(|(app, bytes)| {
            let path = root.join(format!("{app}.bin"));
            fs::write(&path, bytes).unwrap();
            (app.to_string(), path)
        })
        .collect()
    }

    fn run_batch(
        home: &Path,
        root: &Path,
        requested: &[&str],
    ) -> Result<InstallBatchReport, String> {
        let manifest = manifest();
        let relations = relations_from_manifest(&manifest);
        let artifacts: Vec<(String, PathBuf)> = artifact_files(root)
            .into_iter()
            .filter(|(app, _)| {
                requested.contains(&app.as_str())
                    || (app == "app.a" && requested.contains(&"app.b"))
            })
            .collect();
        execute_install_batch(
            home,
            &requested.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &artifacts,
            200,
        )
    }

    #[test]
    fn proof60_install_journal_decode_parity_with_uninstall() {
        // The uninstall journal is canonical-only; the install
        // journal (which also drives file placement/deletion on
        // recovery) must not leniently re-parse torn/tampered
        // spellings, and its fingerprint must bind every field.
        let txn = InstallBatchTxn {
            started_unix: 200,
            items: vec![BatchInstallItem {
                app_id: "app.a".into(),
                from_version: None,
                to_version: Version::parse("1.0.0").unwrap(),
                sha256_hex: "a".repeat(64),
                size_bytes: 7,
            }],
        };
        let good = txn.encode();
        assert_eq!(InstallBatchTxn::decode(&good).unwrap(), txn);
        let cases: Vec<String> = vec![
            good.replace('\n', "\r\n"),
            good.trim_end_matches('\n').to_string(),
            good.replace("fingerprint\t", "\nfingerprint\t"),
            // started-unix tampered: fingerprint must bind it.
            good.replace("started-unix\t200", "started-unix\t201"),
            good.replace("started-unix\t200", "started-unix\t-1"),
            good.replace("started-unix\t200", "started-unix\t+200"),
            good.replace("started-unix\t200", "started-unix\t0200"),
            // Non-canonical size / version spellings.
            good.replace("\t7\n", "\t+7\n"),
            good.replace("\t7\n", "\t07\n"),
            good.replace("\t1.0.0\t", "\tv1.0.0\t"),
            good.replace("\t1.0.0\t", "\t 1.0.0\t"),
            // Reordered header fields.
            {
                let mut lines: Vec<&str> = good.lines().collect();
                lines.swap(1, 2);
                format!("{}\n", lines.join("\n"))
            },
            // Case-variant duplicate app id (one dir on
            // case-insensitive filesystems).
            {
                let mut dup = txn.clone();
                dup.items.push(BatchInstallItem {
                    app_id: "APP.A".into(),
                    ..txn.items[0].clone()
                });
                dup.encode()
            },
        ];
        for (i, case) in cases.iter().enumerate() {
            assert!(
                InstallBatchTxn::decode(case).is_err(),
                "case {i} must refuse: {case:?}"
            );
        }
    }

    #[test]
    fn batch_install_lands_dependencies_first_and_records_state() {
        let root = temp_home("batch");
        let home = root.join("home");
        let report = run_batch(&home, &root, &["app.b"]).unwrap();
        assert_eq!(report.installed.len(), 2);
        assert_eq!(report.installed[0].app_id, "app.a");
        assert_eq!(report.installed[1].app_id, "app.b");
        assert_eq!(
            fs::read(home.join("install/app.a/1.0.0/artifact.bin")).unwrap(),
            b"bytes-a"
        );
        assert_eq!(
            fs::read(home.join("install/app.b/2.0.0/artifact.bin")).unwrap(),
            b"bytes-b"
        );
        let state = load_state(&home).unwrap().unwrap();
        assert_eq!(state.installed.len(), 2);
        assert!(!install_batch_txn_path(&home).exists());
        // A second batch for an unrelated app leaves the first.
        let report = run_batch(&home, &root, &["app.c"]).unwrap();
        assert_eq!(report.installed.len(), 1);
        assert_eq!(load_state(&home).unwrap().unwrap().installed.len(), 3);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn large_batch_indexed_entries_and_artifact_error_order() {
        // More than eight apps: the manifest entry index
        // path. Every app installs; an extra artifact
        // and a duplicate artifact refuse in artifact
        // order, whichever comes first.
        let root = temp_home("large");
        let home = root.join("home");
        let apps: Vec<String> = (0..12).map(|i| format!("app.{i:02}")).collect();
        let manifest = Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-18T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries: apps
                .iter()
                .map(|app| entry(app, "1.0.0", format!("bytes-{app}").as_bytes(), &[]))
                .collect(),
        };
        let relations = relations_from_manifest(&manifest);
        let artifacts: Vec<(String, PathBuf)> = apps
            .iter()
            .map(|app| {
                let path = root.join(format!("{app}.bin"));
                fs::write(&path, format!("bytes-{app}")).unwrap();
                (app.clone(), path)
            })
            .collect();
        let run = |home: &Path, artifacts: &[(String, PathBuf)]| {
            execute_install_batch(
                home,
                &apps,
                &manifest,
                &relations,
                &[],
                &OptionalPolicy::new(),
                artifacts,
                200,
            )
        };
        // Extra first, duplicate second: extra refuses.
        let mut bad = vec![("app.extra".to_string(), root.join("app.00.bin"))];
        bad.extend(artifacts.iter().cloned());
        bad.push(artifacts[0].clone());
        let err = run(&home, &bad).unwrap_err();
        assert!(err.contains("app.extra is not part of this batch"), "{err}");
        // Duplicate first, extra second: duplicate refuses.
        let mut bad = artifacts.clone();
        bad.push(artifacts[0].clone());
        bad.push(("app.extra".to_string(), root.join("app.00.bin")));
        let err = run(&home, &bad).unwrap_err();
        assert_eq!(err, "duplicate artifact for app.00");
        // The clean batch installs all twelve.
        let report = run(&home, &artifacts).unwrap();
        assert_eq!(report.installed.len(), 12);
        assert_eq!(load_state(&home).unwrap().unwrap().installed.len(), 12);
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn bad_late_artifact_refuses_whole_batch_before_journal() {
        let root = temp_home("badlate");
        let home = root.join("home");
        let manifest = manifest();
        let relations = relations_from_manifest(&manifest);
        let mut artifacts = artifact_files(&root);
        artifacts.retain(|(app, _)| app != "app.c");
        // Corrupt the dependency's bytes (same length).
        fs::write(root.join("app.a.bin"), b"bytes-X").unwrap();
        let err = execute_install_batch(
            &home,
            &["app.b".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &artifacts,
            200,
        )
        .unwrap_err();
        assert!(err.contains("hashes to"), "{err}");
        assert!(!home.join("install").exists());
        assert!(!install_batch_txn_path(&home).exists());
        // Missing and extra artifacts refuse the same way.
        fs::write(root.join("app.a.bin"), b"bytes-a").unwrap();
        let err = execute_install_batch(
            &home,
            &["app.b".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &artifacts[..1],
            200,
        )
        .unwrap_err();
        assert!(err.contains("missing artifact"), "{err}");
        let mut extra = artifact_files(&root);
        let err = execute_install_batch(
            &home,
            &["app.b".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &extra,
            200,
        )
        .unwrap_err();
        assert!(err.contains("extra"), "{err}");
        extra.retain(|(app, _)| app != "app.c");
        extra.push(("app.b".into(), root.join("app.b.bin")));
        let err = execute_install_batch(
            &home,
            &["app.b".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &extra,
            200,
        )
        .unwrap_err();
        assert!(err.contains("duplicate"), "{err}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn blocked_resolution_touches_nothing() {
        let root = temp_home("blocked");
        let home = root.join("home");
        let mut manifest = manifest();
        manifest.entries.retain(|e| e.app_id != "app.a");
        let relations = relations_from_manifest(&manifest);
        let err = execute_install_batch(
            &home,
            &["app.b".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &[],
            200,
        )
        .unwrap_err();
        assert!(err.contains("blocked"), "{err}");
        assert!(!home.exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn recovery_rolls_forward_when_all_artifacts_landed() {
        let root = temp_home("rollforward");
        let home = root.join("home");
        // Simulate a crash after artifacts landed, before the
        // state save: journal + installed bytes, no state.
        let manifest = manifest();
        let items: Vec<BatchInstallItem> = manifest
            .entries
            .iter()
            .take(2)
            .map(|e| BatchInstallItem {
                app_id: e.app_id.clone(),
                from_version: None,
                to_version: e.version.clone(),
                sha256_hex: e.sha256_hex.clone(),
                size_bytes: e.size_bytes,
            })
            .collect();
        for (item, bytes) in items.iter().zip([&b"bytes-a"[..], b"bytes-b"]) {
            let dir = home
                .join("install")
                .join(&item.app_id)
                .join(&item.to_version.raw);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("artifact.bin"), bytes).unwrap();
            write_marker(&dir, &item.app_id, &item.to_version.raw, bytes);
        }
        let txn = InstallBatchTxn {
            started_unix: 150,
            items,
        };
        write_atomic(&install_batch_txn_path(&home), txn.encode().as_bytes()).unwrap();
        let report = recover_install_batch(&home, 200).unwrap();
        assert!(report.recovered);
        assert_eq!(report.installed.len(), 2);
        assert_eq!(load_state(&home).unwrap().unwrap().installed.len(), 2);
        assert!(!install_batch_txn_path(&home).exists());
        // No journal: clean no-op.
        assert_eq!(
            recover_install_batch(&home, 201).unwrap().installed.len(),
            0
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn recovery_rolls_back_partial_batch() {
        let root = temp_home("rollback");
        let home = root.join("home");
        let manifest = manifest();
        let items: Vec<BatchInstallItem> = manifest
            .entries
            .iter()
            .take(2)
            .map(|e| BatchInstallItem {
                app_id: e.app_id.clone(),
                from_version: None,
                to_version: e.version.clone(),
                sha256_hex: e.sha256_hex.clone(),
                size_bytes: e.size_bytes,
            })
            .collect();
        // Only the first artifact landed.
        let dir = home.join("install/app.a/1.0.0");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("artifact.bin"), b"bytes-a").unwrap();
        write_marker(&dir, "app.a", "1.0.0", b"bytes-a");
        let txn = InstallBatchTxn {
            started_unix: 150,
            items,
        };
        write_atomic(&install_batch_txn_path(&home), txn.encode().as_bytes()).unwrap();
        let report = recover_install_batch(&home, 200).unwrap();
        assert!(report.recovered);
        assert_eq!(report.rolled_back, vec!["app.a", "app.b"]);
        assert!(!home.join("install/app.a/1.0.0/artifact.bin").exists());
        assert!(load_state(&home).unwrap().is_none());
        assert!(!install_batch_txn_path(&home).exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn recovery_refuses_version_drift_and_tampered_journal() {
        let root = temp_home("drift");
        let home = root.join("home");
        run_batch(&home, &root, &["app.c"]).unwrap();
        let manifest = manifest();
        let e = &manifest.entries[0];
        let txn = InstallBatchTxn {
            started_unix: 150,
            items: vec![BatchInstallItem {
                app_id: "app.c".into(),
                from_version: None,
                to_version: Version::parse("1.0.0").unwrap(),
                sha256_hex: e.sha256_hex.clone(),
                size_bytes: e.size_bytes,
            }],
        };
        // app.c is recorded at the to-version but its artifact
        // is app.c bytes, not the pinned app.a hash: refuse.
        write_atomic(&install_batch_txn_path(&home), txn.encode().as_bytes()).unwrap();
        let err = recover_install_batch(&home, 200).unwrap_err();
        assert!(err.contains("recovery refused"), "{err}");
        assert!(install_batch_txn_path(&home).exists());
        // A pending journal also blocks a fresh batch.
        let err = run_batch(&home, &root, &["app.b"]).unwrap_err();
        assert!(err.contains("recover-install-batch"), "{err}");
        // Tampered journal text refuses decode.
        assert!(InstallBatchTxn::decode(&txn.encode().replace("1.0.0", "9.9.9")).is_err());
        assert!(InstallBatchTxn::decode("junk\n").is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn update_batch_and_unknown_target_file_refusal() {
        let root = temp_home("update");
        let home = root.join("home");
        run_batch(&home, &root, &["app.a"]).unwrap();
        // Unknown file at the update target refuses whole.
        let dir = home.join("install/app.a/2.0.0");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("notes.txt"), "mine").unwrap();
        let mut manifest = manifest();
        manifest.entries[0] = entry("app.a", "2.0.0", b"bytes-a2", &[]);
        let relations = relations_from_manifest(&manifest);
        fs::write(root.join("app.a.bin"), b"bytes-a2").unwrap();
        let artifacts = vec![("app.a".to_string(), root.join("app.a.bin"))];
        let err = execute_install_batch(
            &home,
            &["app.a".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &artifacts,
            300,
        )
        .unwrap_err();
        assert!(err.contains("unknown file"), "{err}");
        fs::remove_file(dir.join("notes.txt")).unwrap();
        let report = execute_install_batch(
            &home,
            &["app.a".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &artifacts,
            300,
        )
        .unwrap();
        assert_eq!(report.installed[0].action, ResolveAction::Update);
        let state = load_state(&home).unwrap().unwrap();
        assert_eq!(
            state.installed.get("app.a").map(|v| v.raw.as_str()),
            Some("2.0.0")
        );
        // The replaced version stays on disk for rollback.
        assert!(home.join("install/app.a/1.0.0/artifact.bin").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn journal_decode_bounds_negative_now_and_verify_size() {
        let item = BatchInstallItem {
            app_id: "app.a".into(),
            from_version: None,
            to_version: Version::parse("1.0.0").unwrap(),
            sha256_hex: "a".repeat(64),
            size_bytes: 7,
        };
        // Zero size refuses even with a self-consistent
        // fingerprint; started-unix is bounded by the state
        // epoch range at both ends.
        let zero = InstallBatchTxn {
            started_unix: 200,
            items: vec![BatchInstallItem {
                size_bytes: 0,
                ..item.clone()
            }],
        };
        assert!(InstallBatchTxn::decode(&zero.encode()).is_err());
        let late = InstallBatchTxn {
            started_unix: crate::state::MAX_STATE_EPOCH + 1,
            items: vec![item.clone()],
        };
        assert!(InstallBatchTxn::decode(&late.encode()).is_err());
        let at_max = InstallBatchTxn {
            started_unix: crate::state::MAX_STATE_EPOCH,
            items: vec![item],
        };
        assert_eq!(InstallBatchTxn::decode(&at_max.encode()).unwrap(), at_max);

        // A negative clock refuses before anything is created.
        let root = temp_home("negative-now");
        let home = root.join("home");
        let manifest = manifest();
        let relations = relations_from_manifest(&manifest);
        let artifacts = artifact_files(&root);
        let err = execute_install_batch(
            &home,
            &["app.c".into()],
            &manifest,
            &relations,
            &[],
            &OptionalPolicy::new(),
            &artifacts[2..],
            -1,
        )
        .unwrap_err();
        assert!(err.contains("timestamp"), "{err}");
        assert!(!home.exists());

        // verify_file refuses on pinned size from metadata,
        // before streaming.
        let path = root.join("small.bin");
        fs::write(&path, b"abc").unwrap();
        let sha = hex_encode(&foundation::crypto::sha256(b"abc"));
        assert!(verify_file(&path, &sha, 3).is_ok());
        let err = verify_file(&path, &sha, 4).unwrap_err();
        assert!(err.contains("pins 4"), "{err}");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn cross_journal_exclusion_execute_and_recovery() {
        let root = temp_home("cross");
        let home = root.join("home");
        fs::create_dir_all(&home).unwrap();
        // An uninstall journal blocks a fresh batch.
        let uninstall = crate::uninstall_exec::uninstall_txn_path(&home);
        fs::write(&uninstall, "planted\n").unwrap();
        let err = run_batch(&home, &root, &["app.c"]).unwrap_err();
        assert!(err.contains("recover-uninstalls"), "{err}");
        assert!(!install_batch_txn_path(&home).exists());
        fs::remove_file(&uninstall).unwrap();
        // A single-install journal blocks batch recovery even
        // with no batch journal of its own.
        let single = crate::txn::txn_path(&home);
        fs::write(&single, "planted\n").unwrap();
        let err = recover_install_batch(&home, 200).unwrap_err();
        assert!(err.contains("recover-installs"), "{err}");
        fs::remove_file(&single).unwrap();
        // Own journal plus another kind: recovery refuses and
        // keeps both.
        let txn = InstallBatchTxn {
            started_unix: 150,
            items: vec![BatchInstallItem {
                app_id: "app.a".into(),
                from_version: None,
                to_version: Version::parse("1.0.0").unwrap(),
                sha256_hex: hex_encode(&foundation::crypto::sha256(b"bytes-a")),
                size_bytes: 7,
            }],
        };
        write_atomic(&install_batch_txn_path(&home), txn.encode().as_bytes()).unwrap();
        fs::write(&uninstall, "planted\n").unwrap();
        assert!(recover_install_batch(&home, 200).is_err());
        assert!(install_batch_txn_path(&home).exists() && uninstall.exists());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn recovery_classification_needs_marker_and_raw_recorded() {
        // Artifact bytes verify but the marker names another
        // version: no roll-forward; the item rolls back.
        let root = temp_home("marker-classify");
        let home = root.join("home");
        let dir = home.join("install/app.a/1.0.0");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("artifact.bin"), b"bytes-a").unwrap();
        write_marker(&dir, "app.a", "9.9.9", b"bytes-a");
        let txn = InstallBatchTxn {
            started_unix: 150,
            items: vec![BatchInstallItem {
                app_id: "app.a".into(),
                from_version: None,
                to_version: Version::parse("1.0.0").unwrap(),
                sha256_hex: hex_encode(&foundation::crypto::sha256(b"bytes-a")),
                size_bytes: 7,
            }],
        };
        write_atomic(&install_batch_txn_path(&home), txn.encode().as_bytes()).unwrap();
        let report = recover_install_batch(&home, 200).unwrap();
        assert_eq!(report.rolled_back, vec!["app.a"]);
        assert!(report.installed.is_empty());
        assert!(load_state(&home).unwrap().is_none());
        let _ = fs::remove_dir_all(&root);

        // Recorded at the other raw spelling ("1.0" recorded,
        // journal installs "1.0.0"): drift, refuse, journal kept.
        let root = temp_home("raw-recorded");
        let home = root.join("home");
        let dir = home.join("install/app.a/1.0.0");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("artifact.bin"), b"bytes-a").unwrap();
        write_marker(&dir, "app.a", "1.0.0", b"bytes-a");
        let mut state = StoreState::default();
        state.record_install("app.a", Version::parse("1.0").unwrap(), 100);
        save_state(&home, &state).unwrap();
        write_atomic(&install_batch_txn_path(&home), txn.encode().as_bytes()).unwrap();
        assert!(recover_install_batch(&home, 200).is_err());
        assert!(install_batch_txn_path(&home).exists());
        assert_eq!(
            load_state(&home).unwrap().unwrap().installed["app.a"].raw,
            "1.0"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn recovery_never_rolls_forward_through_ancestor_symlink() {
        // home/install symlinks to an outside tree holding
        // verifying bytes + marker: classification must not
        // roll forward, and rollback must not delete outside.
        let root = temp_home("ancestor-classify");
        let home = root.join("home");
        let outside = root.join("outside");
        let dir = outside.join("app.a/1.0.0");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("artifact.bin"), b"bytes-a").unwrap();
        write_marker(&dir, "app.a", "1.0.0", b"bytes-a");
        fs::create_dir_all(&home).unwrap();
        std::os::unix::fs::symlink(&outside, home.join("install")).unwrap();
        let txn = InstallBatchTxn {
            started_unix: 150,
            items: vec![BatchInstallItem {
                app_id: "app.a".into(),
                from_version: None,
                to_version: Version::parse("1.0.0").unwrap(),
                sha256_hex: hex_encode(&foundation::crypto::sha256(b"bytes-a")),
                size_bytes: 7,
            }],
        };
        write_atomic(&install_batch_txn_path(&home), txn.encode().as_bytes()).unwrap();
        assert!(recover_install_batch(&home, 200).is_err());
        assert!(install_batch_txn_path(&home).exists());
        assert_eq!(fs::read(dir.join("artifact.bin")).unwrap(), b"bytes-a");
        assert!(load_state(&home).unwrap().is_none());
        let _ = fs::remove_dir_all(root);
    }
    #[test]
    fn chief1441_journal_decode_oversized_and_repeat() {
        let over = "x".repeat(MAX_JOURNAL_BYTES as usize + 1);
        assert_eq!(
            InstallBatchTxn::decode(&over).unwrap_err(),
            "install batch journal is too large"
        );
        // Case-variant repeat app id refuses by name.
        let sha = "a".repeat(64);
        let text = format!(
            "{HEADER}\nstarted-unix\t1\nfingerprint\t{}\n\
             install\tcom.example.a\t-\t1.0.0\t{sha}\t10\n\
             install\tCOM.EXAMPLE.A\t-\t2.0.0\t{sha}\t10\n",
            "b".repeat(64)
        );
        assert!(InstallBatchTxn::decode(&text)
            .unwrap_err()
            .contains("repeats"));
    }
}
