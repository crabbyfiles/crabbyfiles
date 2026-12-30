//! Installed-library integrity audit + safe space reclaim.
//!
//! The store home accumulates bytes over time: every update leaves
//! the previous version's artifact under `install/<app>/<version>/`
//! (rollback re-downloads the signed artifact, it never reads the
//! old directory), staged downloads sit under `stage/`, and a crash
//! or a tampered file can leave the persisted state claiming an
//! install whose bytes are missing or corrupt. Until now nothing
//! ever looked: the state file was trusted, old versions were kept
//! forever, and corruption surfaced only as a failed delta base or
//! a failed rollback.
//!
//! [`audit_library`] scans both roots and classifies every
//! app/version directory against the persisted [`StoreState`] and,
//! when the caller has one, a signature-verified [`Manifest`]:
//!
//! - **Current** installed artifact: re-hashed (streaming) and
//!   compared with its marker, and with the signed manifest entry
//!   for that exact app+version when present. Without a manifest
//!   entry the verdict is explicitly *self-consistent only* — the
//!   marker is unsigned, so marker+bytes agreeing proves the bytes
//!   were not changed since install, not that they are genuine.
//!   With a manifest entry, marker or bytes disagreeing with the
//!   signed size/SHA-256 is a manifest mismatch (the planted
//!   artifact + self-consistent marker case `install_staged`
//!   already refuses at install time).
//! - **Superseded** (a non-current installed version) and
//!   **orphan** (app not in the persisted installed set) artifacts
//!   are reclaimable: nothing reads them — delta bases and
//!   rollbacks use the current version or a fresh verified
//!   download, and version history lives in the state file.
//! - **Staged** artifacts are kept while they are a usable pending
//!   install; a staged copy of the already-current version is
//!   redundant, and a corrupt/incomplete stage is unusable
//!   (`install_staged` would refuse it), so both are reclaimable.
//! - A persisted install with no artifact directory at all is
//!   reported as missing, never silently trusted.
//! - Symlinked roots/app/version directories, unparseable version
//!   directories, and unknown files are reported and **never**
//!   deleted or followed.
//!
//! [`reclaim_library`] re-audits from disk (a stale report is never
//! trusted for deletion) and removes only `artifact.bin` + the
//! marker of reclaimable findings, then the version/app directory
//! if it became empty. The current install is never reclaimable,
//! even when corrupt — repairing that is an explicit
//! reinstall/uninstall decision, not a cleanup side effect.
//! Nothing here executes anything, and no telemetry is involved.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::state::StoreState;
use crate::{format_bytes, hex_encode, Manifest, ManifestEntry, Version, MAX_ARTIFACT_BYTES};

/// Global audit bounds: a planted store home must not make the
/// audit scan/hash without limit. Hitting a bound yields an
/// explicit truncation finding (see `audit_library_capped`),
/// never a silently partial report presented as complete.
pub const MAX_AUDIT_FINDINGS: usize = 65_536;
/// Total artifact bytes one audit will hash (each artifact is
/// already capped by `MAX_ARTIFACT_BYTES`).
pub const MAX_AUDIT_HASH_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_MARKER_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactLocation {
    Installed,
    Staged,
}

impl ArtifactLocation {
    pub fn label(self) -> &'static str {
        match self {
            ArtifactLocation::Installed => "installed",
            ArtifactLocation::Staged => "staged",
        }
    }
    fn root_name(self) -> &'static str {
        match self {
            ArtifactLocation::Installed => "install",
            ArtifactLocation::Staged => "stage",
        }
    }
    fn marker_name(self) -> &'static str {
        match self {
            ArtifactLocation::Installed => "installed.txt",
            ArtifactLocation::Staged => "staged.txt",
        }
    }
    fn marker_header(self) -> &'static str {
        match self {
            ArtifactLocation::Installed => "crabby-store-installed v1",
            ArtifactLocation::Staged => "crabby-store-staged v1",
        }
    }
}

/// What a finding is relative to the persisted installed set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArtifactRole {
    /// The version the state file says is installed.
    Current,
    /// Installed directory for a version that is not current.
    Superseded,
    /// Installed directory for an app the state file does not
    /// list as installed.
    Orphan,
    /// Usable staged download awaiting install; kept.
    StagedPending,
    /// Staged copy of the already-current version.
    StagedRedundant,
    /// Staged download that can never install (corrupt/incomplete).
    StagedUnusable,
    /// State claims this install; no artifact directory exists.
    MissingCurrent,
    /// Not a store artifact directory at all (symlink, unknown
    /// name, unreadable); reported, never touched.
    Unknown,
}

impl ArtifactRole {
    pub fn label(self) -> &'static str {
        match self {
            ArtifactRole::Current => "current",
            ArtifactRole::Superseded => "superseded",
            ArtifactRole::Orphan => "orphan",
            ArtifactRole::StagedPending => "staged, pending install",
            ArtifactRole::StagedRedundant => "staged copy of current version",
            ArtifactRole::StagedUnusable => "staged, unusable",
            ArtifactRole::MissingCurrent => "missing",
            ArtifactRole::Unknown => "unknown",
        }
    }
}

/// Integrity verdict for one artifact directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Integrity {
    /// Bytes + marker match the signed manifest entry exactly.
    VerifiedManifest,
    /// Bytes match the (unsigned) marker; no signed manifest entry
    /// for this app+version was available to check against.
    SelfConsistent,
    /// Bytes do not match the marker size/SHA-256.
    Corrupt(String),
    /// Marker or bytes disagree with the signed manifest entry.
    ManifestMismatch(String),
    MissingArtifact,
    MissingMarker,
    BadMarker(String),
    /// A symlink where a real directory/file belongs; not followed.
    SymlinkRefused,
    /// Unreadable or not a store artifact directory.
    Unknown(String),
}

impl Integrity {
    pub fn label(&self) -> String {
        match self {
            Integrity::VerifiedManifest => "verified against signed manifest".into(),
            Integrity::SelfConsistent => {
                "self-consistent (unsigned marker only, no signed entry to check)".into()
            }
            Integrity::Corrupt(why) => format!("corrupt: {why}"),
            Integrity::ManifestMismatch(why) => {
                format!("does not match signed manifest: {why}")
            }
            Integrity::MissingArtifact => "artifact.bin missing".into(),
            Integrity::MissingMarker => "marker missing".into(),
            Integrity::BadMarker(why) => format!("bad marker: {why}"),
            Integrity::SymlinkRefused => "symlink refused (not followed)".into(),
            Integrity::Unknown(why) => format!("unknown: {why}"),
        }
    }
    fn is_ok(&self) -> bool {
        matches!(
            self,
            Integrity::VerifiedManifest | Integrity::SelfConsistent
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LibraryFinding {
    pub location: ArtifactLocation,
    pub app_id: String,
    /// `None` only for unknown entries whose name is not a version.
    pub version: Option<Version>,
    /// Directory name as found on disk (the version string, or the
    /// unknown entry's name).
    pub entry_name: String,
    pub path: PathBuf,
    /// `artifact.bin` length on disk (0 when missing/refused).
    pub size_bytes: u64,
    pub role: ArtifactRole,
    pub integrity: Integrity,
    /// Safe for [`reclaim_library`] to remove (artifact + marker
    /// only). Never true for the current install or unknowns.
    pub reclaimable: bool,
    /// Files in the directory this module did not write; preserved
    /// by reclaim, which then leaves the directory in place.
    pub unknown_files: Vec<String>,
}

impl LibraryFinding {
    /// One honest line for CLI/GUI display.
    pub fn label(&self) -> String {
        let mut s = format!(
            "{} {} v{}: {} — {}",
            self.location.label(),
            self.app_id,
            self.entry_name,
            self.role.label(),
            self.integrity.label()
        );
        if self.size_bytes > 0 {
            s.push_str(&format!(" ({})", format_bytes(self.size_bytes)));
        }
        if self.reclaimable {
            s.push_str(" [reclaimable]");
        }
        if !self.unknown_files.is_empty() {
            s.push_str(&format!(
                " [unknown files kept: {}]",
                self.unknown_files.join(", ")
            ));
        }
        s
    }

    /// Needs a human decision: the current install is missing,
    /// corrupt, or disagrees with the signed manifest, or something
    /// unknown/symlinked sits in the store home. Reclaimable
    /// leftovers alone do not need attention.
    pub fn needs_attention(&self) -> bool {
        match self.role {
            ArtifactRole::Current | ArtifactRole::MissingCurrent => !self.integrity.is_ok(),
            ArtifactRole::Unknown => true,
            _ => matches!(self.integrity, Integrity::SymlinkRefused),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LibraryAudit {
    pub findings: Vec<LibraryFinding>,
    pub total_bytes: u64,
    pub reclaimable_bytes: u64,
}

impl LibraryAudit {
    pub fn attention_count(&self) -> usize {
        self.findings.iter().filter(|f| f.needs_attention()).count()
    }
    pub fn reclaimable_count(&self) -> usize {
        self.findings.iter().filter(|f| f.reclaimable).count()
    }
    pub fn current_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.role == ArtifactRole::Current && f.integrity.is_ok())
            .count()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} artifact(s), {} on disk; {} current verified/self-consistent, \
             {} reclaimable ({}), {} need(s) attention",
            self.findings.len(),
            format_bytes(self.total_bytes),
            self.current_count(),
            self.reclaimable_count(),
            format_bytes(self.reclaimable_bytes),
            self.attention_count(),
        )
    }
}

fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

fn sorted_entries(dir: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::new();
    let read = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in read {
        if out.len() >= 4096 {
            return Err(format!("{}: too many entries to audit", dir.display()));
        }
        let entry = entry.map_err(|e| e.to_string())?;
        out.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    out.sort();
    Ok(out)
}

fn unknown_finding(
    location: ArtifactLocation,
    app_id: &str,
    entry_name: &str,
    path: PathBuf,
    integrity: Integrity,
) -> LibraryFinding {
    LibraryFinding {
        location,
        app_id: app_id.to_string(),
        version: None,
        entry_name: entry_name.to_string(),
        path,
        size_bytes: 0,
        role: ArtifactRole::Unknown,
        integrity,
        reclaimable: false,
        unknown_files: Vec::new(),
    }
}

/// Strict marker parse (same format `remote` writes, same
/// strictness as its parser): exact header, each field at most
/// once, no unknown lines except `source:`, canonical
/// version/size/hash spellings, bounded size.
fn parse_marker(text: &str, header: &str) -> Result<(String, Version, String, u64), String> {
    // Same writer grammar as remote::parse_marker: LF
    // endings, final LF, exactly one control/format-free
    // source line. The audit must not call a marker
    // self-consistent that pending_staged would refuse.
    if !text.ends_with('\n') || text.contains('\r') {
        return Err("bad marker grammar".into());
    }
    let mut lines = text.lines();
    if lines.next() != Some(header) {
        return Err("bad header".into());
    }
    let (mut app, mut version, mut sha, mut size, mut source_seen) =
        (None, None, None, None, false);
    for line in lines {
        let slot = if let Some(v) = line.strip_prefix("app: ") {
            app.replace(v.to_string()).map(|_| ())
        } else if let Some(v) = line.strip_prefix("version: ") {
            version
                .replace(
                    Version::parse(v)
                        .filter(|parsed| parsed.raw == v)
                        .ok_or("bad version")?,
                )
                .map(|_| ())
        } else if let Some(v) = line.strip_prefix("sha256: ") {
            if v != v.to_ascii_lowercase() {
                return Err("marker sha256 is not canonical".into());
            }
            sha.replace(v.to_string()).map(|_| ())
        } else if let Some(v) = line.strip_prefix("size: ") {
            size.replace(
                crate::parse_canonical_u64(v)
                    .filter(|n| *n <= MAX_ARTIFACT_BYTES)
                    .ok_or("bad size")?,
            )
            .map(|_| ())
        } else if let Some(v) = line.strip_prefix("source: ") {
            if source_seen
                || v.chars()
                    .any(|c| c.is_control() || crate::is_format_char(c))
            {
                return Err("bad marker source".into());
            }
            source_seen = true;
            None
        } else {
            return Err(format!("unknown line {line:?}"));
        };
        if slot.is_some() {
            return Err("duplicate field".into());
        }
    }
    match (app, version, sha, size) {
        (Some(a), Some(v), Some(s), Some(n))
            if crate::state::valid_app_id(&a)
                && s.len() == 64
                && s.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            Ok((a, v, s, n))
        }
        _ => Err("incomplete marker".into()),
    }
}

/// Open once, refusing to follow a final symlink and refusing
/// to block on a FIFO/device swapped in at the path
/// (`O_NOFOLLOW | O_NONBLOCK` on Unix; std exposes no
/// constants, so the platform values are spelled out, as
/// elsewhere in the tree). The regular-file check is an
/// `fstat` on the opened handle, so the inode checked is the
/// inode read — no stat-then-open race, no FIFO hang.
fn open_regular_file(path: &Path) -> Result<fs::File, String> {
    foundation::fs::open_regular_nofollow(path).map_err(|e| e.to_string())
}

/// Bounded marker read through the same single open: at most
/// `MAX_MARKER_BYTES + 1` bytes are ever read, so an oversized
/// or non-regular marker is refused, never slurped or hung on.
fn read_marker(path: &Path) -> Result<String, String> {
    let file = open_regular_file(path)?;
    let mut buf = Vec::new();
    file.take(MAX_MARKER_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > MAX_MARKER_BYTES {
        return Err("marker too large".into());
    }
    String::from_utf8(buf).map_err(|_| "marker is not UTF-8".to_string())
}

/// Streaming SHA-256 + length, so auditing a 512 MiB artifact does
/// not load it into memory. Bounded at `MAX_ARTIFACT_BYTES + 1`
/// bytes read even if the file grows after the `fstat`.
fn hash_file(path: &Path) -> Result<(String, u64), String> {
    let file = open_regular_file(path)?;
    if file.metadata().map(|m| m.len()).unwrap_or(0) > MAX_ARTIFACT_BYTES {
        return Err("artifact exceeds the size cap; not hashed".into());
    }
    let mut limited = file.take(MAX_ARTIFACT_BYTES + 1);
    let mut hasher = foundation::crypto::Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut len = 0u64;
    loop {
        let n = limited.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len = len.saturating_add(n as u64);
        if len > MAX_ARTIFACT_BYTES {
            return Err("artifact exceeds the size cap; not hashed further".into());
        }
    }
    Ok((hex_encode(&hasher.finalize()), len))
}

/// Lazily built first-match indexes for one audit:
/// current-install version by ASCII-folded app id and
/// signed manifest entry by (folded app id, version).
/// `audit_version_dir` previously rescanned every
/// installed record and every manifest entry per
/// finding (findings are capped at
/// [`MAX_AUDIT_FINDINGS`], installed/manifest are
/// caller-sized). First-match order is preserved:
/// installed records in map order, manifest entries
/// in manifest order. Built only on first use, so an
/// audit that classifies nothing pays nothing.
struct AuditIndexes<'a> {
    state: &'a StoreState,
    manifest: Option<&'a Manifest>,
    current: std::cell::OnceCell<std::collections::HashMap<String, &'a Version>>,
    signed: std::cell::OnceCell<
        std::collections::HashMap<(String, [u64; 3], &'a [String]), &'a ManifestEntry>,
    >,
}

impl<'a> AuditIndexes<'a> {
    fn new(state: &'a StoreState, manifest: Option<&'a Manifest>) -> Self {
        Self {
            state,
            manifest,
            current: std::cell::OnceCell::new(),
            signed: std::cell::OnceCell::new(),
        }
    }
    fn current_version(&self, app_id: &str) -> Option<&'a Version> {
        self.current
            .get_or_init(|| {
                let mut index =
                    std::collections::HashMap::with_capacity(self.state.installed.len());
                for (id, version) in &self.state.installed {
                    index.entry(id.to_ascii_lowercase()).or_insert(version);
                }
                index
            })
            .get(&app_id.to_ascii_lowercase())
            .copied()
    }
    fn signed_entry(&self, app_id: &str, version: &Version) -> Option<&'a ManifestEntry> {
        let manifest = self.manifest?;
        self.signed
            .get_or_init(|| {
                let mut index = std::collections::HashMap::with_capacity(manifest.entries.len());
                for entry in &manifest.entries {
                    index
                        .entry((
                            entry.app_id.to_ascii_lowercase(),
                            entry.version.parts,
                            entry.version.prerelease.as_slice(),
                        ))
                        .or_insert(entry);
                }
                index
            })
            .get(&(
                app_id.to_ascii_lowercase(),
                version.parts,
                version.prerelease.as_slice(),
            ))
            .copied()
    }
}

fn audit_version_dir(
    location: ArtifactLocation,
    app_id: &str,
    version: &Version,
    dir: &Path,
    indexes: &AuditIndexes<'_>,
    hash_budget: &mut u64,
) -> LibraryFinding {
    let mut unknown_files = Vec::new();
    let mut artifact: Option<PathBuf> = None;
    let mut marker: Option<PathBuf> = None;
    let mut symlink = false;
    // FIFO/device/directory where artifact.bin or the marker
    // belongs: refused unread (never opened, so never hung on)
    // and never reclaimable.
    let mut non_regular = false;
    match sorted_entries(dir) {
        Ok(entries) => {
            for (name, path) in entries {
                let meta = fs::symlink_metadata(&path).ok();
                let is_symlink = meta
                    .as_ref()
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false);
                let is_regular = meta.as_ref().map(|m| m.is_file()).unwrap_or(false);
                match name.as_str() {
                    "artifact.bin" => {
                        symlink |= is_symlink;
                        non_regular |= !is_symlink && !is_regular;
                        artifact = Some(path);
                    }
                    n if n == location.marker_name() => {
                        symlink |= is_symlink;
                        non_regular |= !is_symlink && !is_regular;
                        marker = Some(path);
                    }
                    _ => unknown_files.push(name),
                }
            }
        }
        Err(e) => {
            return LibraryFinding {
                location,
                app_id: app_id.into(),
                version: Some(version.clone()),
                entry_name: version.raw.clone(),
                path: dir.to_path_buf(),
                size_bytes: 0,
                role: ArtifactRole::Unknown,
                integrity: Integrity::Unknown(e),
                reclaimable: false,
                unknown_files,
            };
        }
    }

    let size_bytes = artifact
        .as_ref()
        .and_then(|p| fs::symlink_metadata(p).ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .unwrap_or(0);

    let integrity = if symlink {
        Integrity::SymlinkRefused
    } else if non_regular {
        Integrity::Unknown(
            "artifact.bin or marker is not a regular file (FIFO/device refused, not read)".into(),
        )
    } else if artifact.is_none() {
        Integrity::MissingArtifact
    } else if marker.is_none() {
        Integrity::MissingMarker
    } else {
        let marker_path = marker.unwrap();
        let parsed = read_marker(&marker_path)
            .and_then(|text| parse_marker(&text, location.marker_header()));
        match parsed {
            Err(why) => Integrity::BadMarker(why),
            Ok((m_app, m_version, m_sha, m_size)) => {
                // App ids are directory names: a case variant is
                // the same app on case-insensitive filesystems.
                if !m_app.eq_ignore_ascii_case(app_id) || m_version != *version {
                    Integrity::BadMarker(format!(
                        "marker is for {m_app} v{m_version}, directory is {app_id} v{version}"
                    ))
                } else if size_bytes > MAX_ARTIFACT_BYTES {
                    Integrity::Corrupt(format!(
                        "artifact is {} over the size cap; not hashed",
                        format_bytes(size_bytes)
                    ))
                } else if size_bytes > *hash_budget {
                    Integrity::Unknown(format!(
                        "audit hash budget ({} total) exhausted; artifact not hashed",
                        format_bytes(MAX_AUDIT_HASH_BYTES)
                    ))
                } else {
                    *hash_budget -= size_bytes;
                    match hash_file(artifact.as_ref().unwrap()) {
                        Err(e) => Integrity::Corrupt(format!("cannot read artifact: {e}")),
                        Ok((actual_sha, actual_size)) => {
                            let signed = indexes.signed_entry(app_id, version);
                            if actual_size != m_size || actual_sha != m_sha {
                                Integrity::Corrupt(format!(
                                    "marker says {} / {m_sha}, bytes are {} / {actual_sha}",
                                    format_bytes(m_size),
                                    format_bytes(actual_size)
                                ))
                            } else if let Some(entry) = signed {
                                if entry.size_bytes != actual_size
                                    || !entry.sha256_hex.eq_ignore_ascii_case(&actual_sha)
                                {
                                    Integrity::ManifestMismatch(format!(
                                        "signed entry says {} / {}, bytes are {} / {actual_sha}",
                                        format_bytes(entry.size_bytes),
                                        entry.sha256_hex.to_ascii_lowercase(),
                                        format_bytes(actual_size)
                                    ))
                                } else {
                                    Integrity::VerifiedManifest
                                }
                            } else {
                                Integrity::SelfConsistent
                            }
                        }
                    }
                }
            }
        }
    };

    // Case-insensitive current-install match: on a
    // case-insensitive filesystem `COM.EXAMPLE.APP/1.0.0` IS the
    // current install of `com.example.app`, and classifying it
    // superseded/orphan would make reclaim delete the live
    // install. (State decode already refuses case-variant
    // duplicates, so at most one entry can match.)
    let current = indexes.current_version(app_id);
    let refused = symlink || non_regular;
    // Unknown integrity (e.g. audit hash budget exhausted, or a
    // non-regular entry that was not read) is not evidence the
    // artifact is unusable: reclaim must never delete bytes it
    // could not verify, staged or installed.
    let unverified = matches!(integrity, Integrity::Unknown(_));
    let (role, reclaimable) = match location {
        ArtifactLocation::Installed => match current {
            Some(v) if v == version => (ArtifactRole::Current, false),
            Some(_) => (ArtifactRole::Superseded, !refused && !unverified),
            None => (ArtifactRole::Orphan, !refused && !unverified),
        },
        ArtifactLocation::Staged => {
            if current == Some(version) {
                (ArtifactRole::StagedRedundant, !refused && !unverified)
            } else if integrity.is_ok() || refused || unverified {
                (ArtifactRole::StagedPending, false)
            } else {
                (ArtifactRole::StagedUnusable, true)
            }
        }
    };

    LibraryFinding {
        location,
        app_id: app_id.into(),
        version: Some(version.clone()),
        entry_name: version.raw.clone(),
        path: dir.to_path_buf(),
        size_bytes,
        role,
        integrity,
        reclaimable,
        unknown_files,
    }
}

/// Audit `<home>/install` and `<home>/stage` against the persisted
/// state and an optional signature-verified manifest. Read-only;
/// missing roots are simply empty (state-claimed installs under
/// them are still reported missing). Never follows symlinks.
///
/// Globally bounded: at most [`MAX_AUDIT_FINDINGS`] findings /
/// scanned app+version entries and [`MAX_AUDIT_HASH_BYTES`]
/// hashed. Exceeding a bound appends an explicit
/// `<audit-truncated>` unknown finding (needs attention, never
/// reclaimable) instead of silently presenting a partial scan
/// as complete; reclaim refuses to act on a truncated audit.
pub fn audit_library(home: &Path, state: &StoreState, manifest: Option<&Manifest>) -> LibraryAudit {
    audit_library_capped(
        home,
        state,
        manifest,
        MAX_AUDIT_FINDINGS,
        MAX_AUDIT_HASH_BYTES,
    )
}

fn push_capped(
    findings: &mut Vec<LibraryFinding>,
    cap: usize,
    truncated: &mut bool,
    finding: LibraryFinding,
) {
    // Reserve the last slot for the truncation finding itself.
    if findings.len() >= cap.saturating_sub(1) {
        *truncated = true;
    } else {
        findings.push(finding);
    }
}

fn audit_library_capped(
    home: &Path,
    state: &StoreState,
    manifest: Option<&Manifest>,
    cap: usize,
    hash_budget_total: u64,
) -> LibraryAudit {
    let cap = cap.max(2);
    let indexes = AuditIndexes::new(state, manifest);
    let mut findings = Vec::new();
    let mut truncated = false;
    let mut scanned: usize = 0;
    let mut hash_budget = hash_budget_total;
    'locations: for location in [ArtifactLocation::Installed, ArtifactLocation::Staged] {
        let root = home.join(location.root_name());
        let Ok(root_meta) = fs::symlink_metadata(&root) else {
            continue; // no root yet: nothing on disk to audit
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            push_capped(
                &mut findings,
                cap,
                &mut truncated,
                unknown_finding(
                    location,
                    "-",
                    location.root_name(),
                    root,
                    Integrity::SymlinkRefused,
                ),
            );
            continue;
        }
        let apps = match sorted_entries(&root) {
            Ok(apps) => apps,
            Err(e) => {
                push_capped(
                    &mut findings,
                    cap,
                    &mut truncated,
                    unknown_finding(
                        location,
                        "-",
                        location.root_name(),
                        root,
                        Integrity::Unknown(e),
                    ),
                );
                continue;
            }
        };
        for (app_id, app_dir) in apps {
            scanned = scanned.saturating_add(1);
            if scanned > cap {
                truncated = true;
                break 'locations;
            }
            let meta = fs::symlink_metadata(&app_dir).ok();
            if !safe_name(&app_id)
                || meta.as_ref().map(|m| m.file_type().is_symlink()) == Some(true)
                || meta.as_ref().map(|m| m.is_dir()) != Some(true)
            {
                push_capped(
                    &mut findings,
                    cap,
                    &mut truncated,
                    unknown_finding(
                        location,
                        &app_id,
                        &app_id,
                        app_dir,
                        if meta.map(|m| m.file_type().is_symlink()) == Some(true) {
                            Integrity::SymlinkRefused
                        } else {
                            Integrity::Unknown("not an app directory".into())
                        },
                    ),
                );
                continue;
            }
            let versions = match sorted_entries(&app_dir) {
                Ok(v) => v,
                Err(e) => {
                    push_capped(
                        &mut findings,
                        cap,
                        &mut truncated,
                        unknown_finding(location, &app_id, &app_id, app_dir, Integrity::Unknown(e)),
                    );
                    continue;
                }
            };
            for (name, dir) in versions {
                scanned = scanned.saturating_add(1);
                if scanned > cap {
                    truncated = true;
                    break 'locations;
                }
                let meta = fs::symlink_metadata(&dir).ok();
                if meta.as_ref().map(|m| m.file_type().is_symlink()) == Some(true)
                    || meta.as_ref().map(|m| m.is_dir()) != Some(true)
                {
                    push_capped(
                        &mut findings,
                        cap,
                        &mut truncated,
                        unknown_finding(
                            location,
                            &app_id,
                            &name,
                            dir,
                            if meta.map(|m| m.file_type().is_symlink()) == Some(true) {
                                Integrity::SymlinkRefused
                            } else {
                                Integrity::Unknown("not a version directory".into())
                            },
                        ),
                    );
                    continue;
                }
                // Empty version directories are residue of
                // discard_staged/uninstall (files removed, dir
                // left); they hold no bytes and are not findings.
                if sorted_entries(&dir).map(|e| e.is_empty()).unwrap_or(false) {
                    continue;
                }
                let finding = match Version::parse(&name).filter(|v| v.raw == name) {
                    Some(version) => audit_version_dir(
                        location,
                        &app_id,
                        &version,
                        &dir,
                        &indexes,
                        &mut hash_budget,
                    ),
                    None => unknown_finding(
                        location,
                        &app_id,
                        &name,
                        dir,
                        Integrity::Unknown("directory name is not a version".into()),
                    ),
                };
                push_capped(&mut findings, cap, &mut truncated, finding);
                if truncated {
                    break 'locations;
                }
            }
        }
    }

    if truncated {
        findings.push(unknown_finding(
            ArtifactLocation::Installed,
            "-",
            "<audit-truncated>",
            home.to_path_buf(),
            Integrity::Unknown(format!(
                "audit truncated at the global cap ({cap} findings/entries scanned, {} hash budget);                  this report is incomplete and reclaim will refuse it",
                format_bytes(hash_budget_total)
            )),
        ));
    } else {
        // Persisted installs with no directory at all: the state
        // file claims bytes that are not there. Case-insensitive
        // app match, like role classification. Indexed so this
        // is not findings x installed.
        let present: std::collections::HashSet<(String, [u64; 3], Vec<String>)> = findings
            .iter()
            .filter(|f| f.location == ArtifactLocation::Installed)
            .filter_map(|f| {
                f.version
                    .as_ref()
                    .map(|v| (f.app_id.to_ascii_lowercase(), v.parts, v.prerelease.clone()))
            })
            .collect();
        for (app_id, version) in &state.installed {
            let key = (
                app_id.to_ascii_lowercase(),
                version.parts,
                version.prerelease.clone(),
            );
            if !present.contains(&key) {
                push_capped(
                    &mut findings,
                    cap,
                    &mut truncated,
                    LibraryFinding {
                        location: ArtifactLocation::Installed,
                        app_id: app_id.clone(),
                        version: Some(version.clone()),
                        entry_name: version.raw.clone(),
                        path: home.join("install").join(app_id).join(&version.raw),
                        size_bytes: 0,
                        role: ArtifactRole::MissingCurrent,
                        integrity: Integrity::MissingArtifact,
                        reclaimable: false,
                        unknown_files: Vec::new(),
                    },
                );
            }
        }
        if truncated {
            findings.push(unknown_finding(
                ArtifactLocation::Installed,
                "-",
                "<audit-truncated>",
                home.to_path_buf(),
                Integrity::Unknown(format!(
                    "audit truncated at the global cap ({cap} findings); this report is incomplete"
                )),
            ));
        }
    }

    findings.sort_by(|a, b| {
        (a.location.label(), &a.app_id, &a.entry_name).cmp(&(
            b.location.label(),
            &b.app_id,
            &b.entry_name,
        ))
    });
    let total_bytes = findings
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes));
    let reclaimable_bytes = findings
        .iter()
        .filter(|f| f.reclaimable)
        .fold(0u64, |acc, f| acc.saturating_add(f.size_bytes));
    LibraryAudit {
        findings,
        total_bytes,
        reclaimable_bytes,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReclaimReport {
    /// `app vX (location)` lines actually removed.
    pub removed: Vec<String>,
    pub reclaimed_bytes: u64,
    /// Per-finding failures; reclaim continues past them and says so.
    pub failures: Vec<String>,
}

impl ReclaimReport {
    pub fn summary(&self) -> String {
        let mut s = format!(
            "reclaimed {} from {} artifact(s)",
            format_bytes(self.reclaimed_bytes),
            self.removed.len()
        );
        if !self.failures.is_empty() {
            s.push_str(&format!(
                "; {} failure(s): {}",
                self.failures.len(),
                self.failures.join("; ")
            ));
        }
        s
    }
}

/// Remove reclaimable artifacts (superseded/orphan installs,
/// redundant/unusable stages). Re-audits from disk first; removes
/// only `artifact.bin` + marker, never unknown files, symlinks, or
/// the current install. Directories are removed only when empty.
pub fn reclaim_library(
    home: &Path,
    state: &StoreState,
    manifest: Option<&Manifest>,
) -> ReclaimReport {
    let audit = audit_library(home, state, manifest);
    let mut report = ReclaimReport::default();
    // A truncated audit is an incomplete picture; never delete
    // on its basis.
    if audit
        .findings
        .iter()
        .any(|f| f.entry_name == "<audit-truncated>")
    {
        report
            .failures
            .push("audit truncated at the global cap; reclaim refused".into());
        return report;
    }
    // Folded (app id, version) index of the current
    // installs, built lazily on the first reclaimable
    // installed finding instead of rescanning every
    // installed record per finding. Version equality is
    // by parts+prerelease (`Version::cmp`), which is
    // exactly the key below; the ASCII fold matches
    // `eq_ignore_ascii_case`.
    let mut current: Option<std::collections::HashSet<(String, [u64; 3], &[String])>> = None;
    for finding in audit.findings.iter().filter(|f| f.reclaimable) {
        // Defense in depth, independent of audit classification:
        // an installed directory that case-insensitively matches
        // the current install (same app, same version) is the
        // live install on a case-insensitive filesystem and is
        // never removed, however it was classified.
        if finding.location == ArtifactLocation::Installed
            && finding.version.as_ref().is_some_and(|version| {
                current
                    .get_or_insert_with(|| {
                        state
                            .installed
                            .iter()
                            .map(|(id, v)| {
                                (id.to_ascii_lowercase(), v.parts, v.prerelease.as_slice())
                            })
                            .collect()
                    })
                    .contains(&(
                        finding.app_id.to_ascii_lowercase(),
                        version.parts,
                        version.prerelease.as_slice(),
                    ))
            })
        {
            report.failures.push(format!(
                "{} v{} ({}): matches the current install (case-insensitive), skipped",
                finding.app_id,
                finding.entry_name,
                finding.location.label()
            ));
            continue;
        }
        let label = format!(
            "{} v{} ({})",
            finding.app_id,
            finding.entry_name,
            finding.location.label()
        );
        // Re-check the directory itself right before deleting: if
        // it became a symlink since the audit, refuse.
        match fs::symlink_metadata(&finding.path) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            _ => {
                report
                    .failures
                    .push(format!("{label}: directory changed, skipped"));
                continue;
            }
        }
        let mut removed_bytes = 0u64;
        let mut failed = false;
        for name in ["artifact.bin", finding.location.marker_name()] {
            let path = finding.path.join(name);
            match fs::symlink_metadata(&path) {
                Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
                    report
                        .failures
                        .push(format!("{label}: {name} is not a regular file, skipped"));
                    failed = true;
                }
                Ok(m) => match fs::remove_file(&path) {
                    Ok(()) => {
                        if name == "artifact.bin" {
                            removed_bytes = m.len();
                        }
                    }
                    Err(e) => {
                        report.failures.push(format!("{label}: {name}: {e}"));
                        failed = true;
                    }
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    report.failures.push(format!("{label}: {name}: {e}"));
                    failed = true;
                }
            }
        }
        if !failed {
            report.removed.push(label);
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(removed_bytes);
            // Only succeeds when empty; unknown files keep it.
            let _ = fs::remove_dir(&finding.path);
            if let Some(app_dir) = finding.path.parent() {
                let _ = fs::remove_dir(app_dir);
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::{install_staged, stage_artifact_bytes};
    use crate::ManifestEntry;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    fn entry(app: &str, version: &str, bytes: &[u8]) -> ManifestEntry {
        ManifestEntry {
            app_id: app.into(),
            version: v(version),
            size_bytes: bytes.len() as u64,
            sha256_hex: hex_encode(&foundation::crypto::sha256(bytes)),
            url: "artifacts/x.bin".into(),
            release_notes: String::new(),
            deltas: Vec::new(),
            security_floor: None,
            revoked: Vec::new(),
            depends_on: Vec::new(),
            conflicts_with: Vec::new(),
            range_relations: Vec::new(),
        }
    }

    fn home(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-library-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn install(home: &Path, e: &ManifestEntry, bytes: &[u8]) {
        stage_artifact_bytes(e, bytes, &home.join("stage"), "test").unwrap();
        install_staged(&home.join("stage"), &home.join("install"), e).unwrap();
    }

    fn manifest(entries: Vec<ManifestEntry>) -> Manifest {
        Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-15T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: None,
            entries,
        }
    }

    #[test]
    fn audit_classifies_current_superseded_orphan_staged_and_missing() {
        let home = home("classify");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.3", b"old-bytes"), b"old-bytes");
        install(&home, &entry(app, "0.1.4", b"new-bytes!"), b"new-bytes!");
        install(
            &home,
            &entry("com.crabbyfiles.notes", "1.0.0", b"orphan"),
            b"orphan",
        );
        // Usable pending stage for a future version: kept.
        stage_artifact_bytes(
            &entry(app, "0.1.5", b"pending"),
            b"pending",
            &home.join("stage"),
            "test",
        )
        .unwrap();
        // Redundant stage of the current version: reclaimable.
        stage_artifact_bytes(
            &entry(app, "0.1.4", b"new-bytes!"),
            b"new-bytes!",
            &home.join("stage"),
            "test",
        )
        .unwrap();

        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        state.record_install("com.crabbyfiles.mail", v("2.0.0"), 100);

        let signed = manifest(vec![entry(app, "0.1.4", b"new-bytes!")]);
        let audit = audit_library(&home, &state, Some(&signed));
        let find = |app: &str, ver: &str, loc: ArtifactLocation| {
            audit
                .findings
                .iter()
                .find(|f| f.app_id == app && f.entry_name == ver && f.location == loc)
                .unwrap_or_else(|| panic!("no finding {app} {ver} {loc:?}: {:?}", audit.findings))
        };
        let current = find(app, "0.1.4", ArtifactLocation::Installed);
        assert_eq!(current.role, ArtifactRole::Current);
        assert_eq!(current.integrity, Integrity::VerifiedManifest);
        assert!(!current.reclaimable);

        let old = find(app, "0.1.3", ArtifactLocation::Installed);
        assert_eq!(old.role, ArtifactRole::Superseded);
        assert_eq!(old.integrity, Integrity::SelfConsistent);
        assert!(old.reclaimable);

        let orphan = find(
            "com.crabbyfiles.notes",
            "1.0.0",
            ArtifactLocation::Installed,
        );
        assert_eq!(orphan.role, ArtifactRole::Orphan);
        assert!(orphan.reclaimable);

        let pending = find(app, "0.1.5", ArtifactLocation::Staged);
        assert_eq!(pending.role, ArtifactRole::StagedPending);
        assert!(!pending.reclaimable);

        let redundant = find(app, "0.1.4", ArtifactLocation::Staged);
        assert_eq!(redundant.role, ArtifactRole::StagedRedundant);
        assert!(redundant.reclaimable);

        let missing = find("com.crabbyfiles.mail", "2.0.0", ArtifactLocation::Installed);
        assert_eq!(missing.role, ArtifactRole::MissingCurrent);
        assert!(missing.needs_attention());
        assert_eq!(audit.attention_count(), 1);
        assert_eq!(
            audit.reclaimable_bytes,
            b"old-bytes".len() as u64 + b"orphan".len() as u64 + b"new-bytes!".len() as u64
        );

        // Reclaim removes exactly the reclaimable set.
        let report = reclaim_library(&home, &state, Some(&signed));
        assert_eq!(report.removed.len(), 3, "{report:?}");
        assert_eq!(report.reclaimed_bytes, audit.reclaimable_bytes);
        assert!(report.failures.is_empty());
        assert!(home
            .join("install")
            .join(app)
            .join("0.1.4/artifact.bin")
            .is_file());
        assert!(home
            .join("stage")
            .join(app)
            .join("0.1.5/artifact.bin")
            .is_file());
        assert!(!home.join("install").join(app).join("0.1.3").exists());
        assert!(!home.join("install/com.crabbyfiles.notes").exists());
        // Second reclaim is a no-op, not an error.
        let again = reclaim_library(&home, &state, Some(&signed));
        assert_eq!(again.removed.len(), 0);
        assert_eq!(again.reclaimed_bytes, 0);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn reclaim_never_removes_case_variant_of_current_install() {
        // Hand-built state with case-variant duplicate
        // records (decode refuses these, the pub map
        // does not): the audit's first case-insensitive
        // match names 0.1.3, so 0.1.4 classifies
        // superseded -- but another record names 0.1.4
        // as a current install, and on a
        // case-insensitive filesystem that directory is
        // live. Reclaim's defense must skip it.
        let home = home("casevariant");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.3", b"old-bytes"), b"old-bytes");
        install(&home, &entry(app, "0.1.4", b"new-bytes!"), b"new-bytes!");
        let mut state = StoreState::default();
        state
            .installed
            .insert("COM.CRABBYFILES.FILES".into(), v("0.1.3"));
        state.installed.insert(app.into(), v("0.1.4"));
        // Many unrelated installed records: the guard is
        // an index lookup, not a first-match scan.
        for i in 0..50 {
            state
                .installed
                .insert(format!("com.example.app{i}"), v("1.0.0"));
        }
        let report = reclaim_library(&home, &state, None);
        assert!(
            home.join("install")
                .join(app)
                .join("0.1.4/artifact.bin")
                .is_file(),
            "{report:?}"
        );
        assert!(
            home.join("install")
                .join(app)
                .join("0.1.3/artifact.bin")
                .is_file(),
            "{report:?}"
        );
        assert!(
            report
                .failures
                .iter()
                .any(|f| f.contains("matches the current install (case-insensitive)")),
            "{report:?}"
        );
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn corrupt_current_and_planted_artifact_need_attention_never_reclaimed() {
        let home = home("corrupt");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.4", b"genuine"), b"genuine");
        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        let signed = manifest(vec![entry(app, "0.1.4", b"genuine")]);

        // Tamper bytes in place: marker no longer matches.
        let artifact = home.join("install").join(app).join("0.1.4/artifact.bin");
        fs::write(&artifact, b"tampered!").unwrap();
        let audit = audit_library(&home, &state, Some(&signed));
        let f = &audit.findings[0];
        assert!(matches!(f.integrity, Integrity::Corrupt(_)), "{f:?}");
        assert!(f.needs_attention() && !f.reclaimable);

        // Planted artifact + self-consistent marker: passes the
        // unsigned check, fails the signed manifest.
        install(&home, &entry(app, "0.1.4", b"planted"), b"planted");
        let audit = audit_library(&home, &state, Some(&signed));
        let f = &audit.findings[0];
        assert!(
            matches!(f.integrity, Integrity::ManifestMismatch(_)),
            "{f:?}"
        );
        assert!(f.needs_attention() && !f.reclaimable);
        // Without the manifest it is honestly only self-consistent.
        let audit = audit_library(&home, &state, None);
        assert_eq!(audit.findings[0].integrity, Integrity::SelfConsistent);
        assert!(audit.findings[0].label().contains("unsigned marker only"));

        // Reclaim never touches the current install, corrupt or not.
        let report = reclaim_library(&home, &state, Some(&signed));
        assert!(report.removed.is_empty());
        assert!(artifact.is_file());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn corrupt_stage_is_unusable_and_unknown_files_survive_reclaim() {
        let home = home("stage");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.3", b"old"), b"old");
        install(&home, &entry(app, "0.1.4", b"new"), b"new");
        stage_artifact_bytes(
            &entry(app, "0.1.5", b"pending"),
            b"pending",
            &home.join("stage"),
            "test",
        )
        .unwrap();
        // Corrupt the pending stage and drop an unknown file into
        // the superseded install directory.
        fs::write(
            home.join("stage").join(app).join("0.1.5/artifact.bin"),
            b"junk",
        )
        .unwrap();
        fs::write(
            home.join("install").join(app).join("0.1.3/keep-me.txt"),
            b"user data",
        )
        .unwrap();

        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        let audit = audit_library(&home, &state, None);
        let staged = audit
            .findings
            .iter()
            .find(|f| f.location == ArtifactLocation::Staged)
            .unwrap();
        assert_eq!(staged.role, ArtifactRole::StagedUnusable);
        assert!(staged.reclaimable);
        let old = audit
            .findings
            .iter()
            .find(|f| f.entry_name == "0.1.3")
            .unwrap();
        assert_eq!(old.unknown_files, vec!["keep-me.txt".to_string()]);

        let report = reclaim_library(&home, &state, None);
        assert_eq!(report.removed.len(), 2, "{report:?}");
        // Unknown file and its directory survive; our files are gone.
        let old_dir = home.join("install").join(app).join("0.1.3");
        assert!(old_dir.join("keep-me.txt").is_file());
        assert!(!old_dir.join("artifact.bin").exists());
        assert!(!home.join("stage").join(app).join("0.1.5").exists());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn symlinks_and_unknown_entries_are_reported_never_deleted() {
        let home = home("links");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.4", b"new"), b"new");
        // Unknown version directory + stray file in the install root.
        fs::create_dir_all(home.join("install").join(app).join("not-a-version")).unwrap();
        fs::write(home.join("install/stray.txt"), b"stray").unwrap();
        #[cfg(unix)]
        {
            // Symlinked version dir pointing at the real current one.
            std::os::unix::fs::symlink(
                home.join("install").join(app).join("0.1.4"),
                home.join("install").join(app).join("9.9.9"),
            )
            .unwrap();
            // Symlinked app dir in the stage root.
            let _ = fs::remove_dir_all(home.join("stage").join(app));
            std::os::unix::fs::symlink(
                home.join("install").join(app),
                home.join("stage").join(app),
            )
            .unwrap();
        }
        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        let audit = audit_library(&home, &state, None);
        // Symlink findings only exist where symlinks were created (unix);
        // on Windows the stray file alone is the attention item.
        #[cfg(unix)]
        assert!(audit.attention_count() >= 2, "{audit:?}");
        #[cfg(not(unix))]
        assert!(audit.attention_count() >= 1, "{audit:?}");
        assert!(audit.findings.iter().all(|f| !f.reclaimable), "{audit:?}");
        let report = reclaim_library(&home, &state, None);
        assert!(report.removed.is_empty(), "{report:?}");
        assert!(home.join("install/stray.txt").is_file());
        assert!(home
            .join("install")
            .join(app)
            .join("0.1.4/artifact.bin")
            .is_file());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn empty_home_audits_clean_and_missing_marker_is_named() {
        let home = home("empty");
        let state = StoreState::default();
        let audit = audit_library(&home, &state, None);
        assert!(audit.findings.is_empty());
        assert_eq!(audit.attention_count(), 0);

        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.4", b"new"), b"new");
        fs::remove_file(home.join("install").join(app).join("0.1.4/installed.txt")).unwrap();
        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        let audit = audit_library(&home, &state, None);
        assert_eq!(audit.findings[0].integrity, Integrity::MissingMarker);
        assert!(audit.findings[0].needs_attention());
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn case_variant_directory_is_the_current_install_never_reclaimed() {
        let home = home("case-variant");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.4", b"new"), b"new");
        // Same install under a case-variant directory name: on a
        // case-insensitive filesystem this IS the current
        // install, so it must classify Current (marker app id
        // is the lowercase spelling), not orphan/superseded.
        fs::rename(
            home.join("install").join(app),
            home.join("install/COM.CRABBYFILES.FILES"),
        )
        .unwrap();
        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        let audit = audit_library(&home, &state, None);
        assert_eq!(audit.findings.len(), 1, "{audit:?}");
        let f = &audit.findings[0];
        assert_eq!(f.role, ArtifactRole::Current);
        assert_eq!(f.integrity, Integrity::SelfConsistent);
        assert!(!f.reclaimable);
        let report = reclaim_library(&home, &state, None);
        assert!(report.removed.is_empty(), "{report:?}");
        assert!(home
            .join("install/COM.CRABBYFILES.FILES/0.1.4/artifact.bin")
            .is_file());
        let _ = fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn fifo_artifact_and_marker_are_refused_not_hung_on() {
        let home = home("fifo");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.3", b"old"), b"old");
        install(&home, &entry(app, "0.1.4", b"new"), b"new");
        let mkfifo = |path: &Path| {
            fs::remove_file(path).unwrap();
            assert!(std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .unwrap()
                .success());
        };
        // Superseded artifact replaced by a FIFO, current marker
        // replaced by a FIFO: audit must refuse both promptly
        // (this test completing at all is the no-hang proof)
        // and reclaim must not touch either.
        mkfifo(&home.join("install").join(app).join("0.1.3/artifact.bin"));
        mkfifo(&home.join("install").join(app).join("0.1.4/installed.txt"));
        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        let audit = audit_library(&home, &state, None);
        for f in &audit.findings {
            assert!(matches!(f.integrity, Integrity::Unknown(_)), "{f:?}");
            assert!(!f.reclaimable, "{f:?}");
        }
        assert_eq!(audit.attention_count(), 1, "{audit:?}"); // current only
        let report = reclaim_library(&home, &state, None);
        assert!(report.removed.is_empty(), "{report:?}");
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn global_cap_truncates_honestly_and_hash_budget_is_enforced() {
        let home = home("cap");
        for i in 0..6 {
            fs::create_dir_all(home.join(format!("install/com.example.app{i}/not-a-version")))
                .unwrap();
            fs::write(
                home.join(format!("install/com.example.app{i}/not-a-version/x")),
                b"x",
            )
            .unwrap();
        }
        let state = StoreState::default();
        let audit = audit_library_capped(&home, &state, None, 4, MAX_AUDIT_HASH_BYTES);
        assert!(audit.findings.len() <= 4, "{audit:?}");
        let trunc = audit
            .findings
            .iter()
            .find(|f| f.entry_name == "<audit-truncated>")
            .expect("honest truncation finding");
        assert!(trunc.needs_attention() && !trunc.reclaimable);
        let _ = fs::remove_dir_all(&home);

        // Hash budget: a current artifact over the remaining
        // budget is reported unhashed, never verified.
        let home = self::home("hash-budget");
        let app = "com.crabbyfiles.files";
        install(&home, &entry(app, "0.1.4", b"new-bytes"), b"new-bytes");
        let mut state = StoreState::default();
        state.record_install(app, v("0.1.4"), 100);
        let audit = audit_library_capped(&home, &state, None, MAX_AUDIT_FINDINGS, 0);
        let f = &audit.findings[0];
        assert_eq!(f.role, ArtifactRole::Current);
        assert!(matches!(f.integrity, Integrity::Unknown(_)), "{f:?}");
        assert!(f.needs_attention() && !f.reclaimable);
        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn marker_grammar_matches_remote_parser() {
        let good = format!(
            "crabby-store-installed v1\napp: com.example.app\nversion: 1.0.0\nsha256: {}\nsize: 3\nsource: staged\n",
            "a".repeat(64)
        );
        assert!(parse_marker(&good, "crabby-store-installed v1").is_ok());
        assert!(parse_marker(&good.replace('\n', "\r\n"), "crabby-store-installed v1").is_err());
        assert!(parse_marker(
            &format!("{good}source: again\n"),
            "crabby-store-installed v1"
        )
        .is_err());
        assert!(parse_marker(
            &good.replace("source: staged", "source: bad\u{200b}label"),
            "crabby-store-installed v1"
        )
        .is_err());
    }
}
