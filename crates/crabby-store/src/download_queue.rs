//! Download queue (Leap-33): persisted queue state with
//! pause / resume / retry and integrity states — the model
//! behind the GUI Download-queue dialog, the
//! `--download-queue` CLI and the `download_queue_list` /
//! `download_queue_apply` agent verbs (one shared entry
//! point per operation).
//!
//! Honest scope: this is queue *state*, not a fetcher.
//! Bytes move only through the existing verified-manifest
//! download path; this module records where each queued
//! download stands (queued / active / paused / verifying /
//! ready / failed / cancelled), enforces legal transitions
//! and the concurrency bound, and refuses to call anything
//! `Ready` until size *and* SHA-256 integrity are recorded
//! as verified by the caller. Nothing here downloads,
//! installs or executes. Persistence is a strict text
//! file in the store home: atomic owner-only (0600) write,
//! symlink / corrupt / oversized files refused, bounds
//! refuse rather than clamp.

use std::fs;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

pub const QUEUE_FILE: &str = "download-queue.txt";
pub const MAX_QUEUE_ENTRIES: usize = 128;
pub const MAX_QUEUE_BYTES: usize = 256 * 1024;
pub const MAX_ATTEMPTS_CAP: u32 = 10;
pub const MAX_CONCURRENT_CAP: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueState {
    Queued,
    Active,
    Paused,
    Verifying,
    Ready,
    Failed,
    Cancelled,
}

impl QueueState {
    pub fn token(&self) -> &'static str {
        match self {
            QueueState::Queued => "queued",
            QueueState::Active => "active",
            QueueState::Paused => "paused",
            QueueState::Verifying => "verifying",
            QueueState::Ready => "ready",
            QueueState::Failed => "failed",
            QueueState::Cancelled => "cancelled",
        }
    }
    pub fn parse(text: &str) -> Result<QueueState, String> {
        match text {
            "queued" => Ok(QueueState::Queued),
            "active" => Ok(QueueState::Active),
            "paused" => Ok(QueueState::Paused),
            "verifying" => Ok(QueueState::Verifying),
            "ready" => Ok(QueueState::Ready),
            "failed" => Ok(QueueState::Failed),
            "cancelled" => Ok(QueueState::Cancelled),
            other => Err(format!("unknown queue state {other:?}")),
        }
    }
    pub fn is_terminal(&self) -> bool {
        matches!(self, QueueState::Ready | QueueState::Cancelled)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegrityState {
    Unknown,
    SizeOk,
    HashOk,
    HashMismatch,
}

impl IntegrityState {
    pub fn token(&self) -> &'static str {
        match self {
            IntegrityState::Unknown => "unknown",
            IntegrityState::SizeOk => "size-ok",
            IntegrityState::HashOk => "hash-ok",
            IntegrityState::HashMismatch => "hash-mismatch",
        }
    }
    pub fn parse(text: &str) -> Result<IntegrityState, String> {
        match text {
            "unknown" => Ok(IntegrityState::Unknown),
            "size-ok" => Ok(IntegrityState::SizeOk),
            "hash-ok" => Ok(IntegrityState::HashOk),
            "hash-mismatch" => Ok(IntegrityState::HashMismatch),
            other => Err(format!("unknown integrity state {other:?}")),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueEntry {
    pub app_id: String,
    pub version: String,
    pub total_bytes: u64,
    pub downloaded_bytes: u64,
    pub state: QueueState,
    pub integrity: IntegrityState,
    pub attempts: u32,
    pub max_attempts: u32,
    pub priority: i32,
    pub enqueued_at: u64,
    pub last_error: String,
}

impl QueueEntry {
    pub fn remaining_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.downloaded_bytes)
    }
    pub fn percent(&self) -> u64 {
        if self.total_bytes == 0 {
            return 100;
        }
        // u128: saturating the u64 product first made a
        // hand-built u64::MAX/u64::MAX entry read 1%.
        u64::try_from(self.downloaded_bytes as u128 * 100 / self.total_bytes as u128)
            .unwrap_or(u64::MAX)
    }
    pub fn label(&self) -> String {
        format!(
            "{} {} [{}] {}/{} bytes ({}%), integrity {}, attempt {}/{}{}",
            self.app_id,
            self.version,
            self.state.token(),
            self.downloaded_bytes,
            self.total_bytes,
            self.percent(),
            self.integrity.token(),
            self.attempts,
            self.max_attempts,
            if self.last_error.is_empty() {
                String::new()
            } else {
                format!("; last error: {}", self.last_error)
            }
        )
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DownloadQueue {
    pub entries: Vec<QueueEntry>,
}

/// Credential-shaped free text must never persist in a
/// failure reason (echoed in labels, saved to disk). One
/// shared check for `fail`, decode, and therefore save.
fn credential_shaped(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if [
        "password=",
        "password:",
        "token=",
        "token:",
        "secret=",
        "secret:",
        "api_key=",
        "api-key=",
        "api-key:",
        "apikey=",
        "private key",
        "bearer ",
        "basic ",
        "authorization:",
        "authorization=",
        "sig=",
        "signature=",
        "x-amz-",
        "access_token",
        "refresh_token",
        "client_secret",
        "passwd=",
        "pwd=",
    ]
    .iter()
    .any(|m| lower.contains(m))
    {
        return true;
    }
    // URL userinfo or any query string: signed URLs carry
    // their credential there.
    if let Some(pos) = lower.find("://") {
        let rest = &lower[pos + 3..];
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') || rest.contains('?') {
            return true;
        }
    }
    false
}

fn valid_version(version: &str) -> bool {
    // Canonical manifest version only: "..", "+", "01.0.0"
    // are not versions a verified manifest can carry.
    crate::Version::parse(version).is_some_and(|v| v.raw == version)
}

impl DownloadQueue {
    pub fn enqueue(
        &mut self,
        app_id: &str,
        version: &str,
        total_bytes: u64,
        priority: i32,
        max_attempts: u32,
        at_unix: u64,
    ) -> Result<QueueEntry, String> {
        if !crate::state::valid_app_id(app_id) {
            return Err(format!("invalid app id {app_id:?}"));
        }
        if !valid_version(version) {
            return Err(format!("invalid version {version:?}"));
        }
        if total_bytes == 0 {
            return Err("queued download needs a non-zero expected size".into());
        }
        if total_bytes > crate::MAX_ARTIFACT_BYTES {
            return Err(format!(
                "queued download size {total_bytes} over the {} artifact limit; refusing, not clamping",
                crate::MAX_ARTIFACT_BYTES
            ));
        }
        if max_attempts == 0 || max_attempts > MAX_ATTEMPTS_CAP {
            return Err(format!(
                "max attempts {max_attempts} must be 1..={MAX_ATTEMPTS_CAP}; refusing, not clamping"
            ));
        }
        if !(-100..=100).contains(&priority) {
            return Err("queue priority must be -100..=100".into());
        }
        // Duplicate validation before any eviction: a refused
        // enqueue must not delete terminal history.
        if self
            .entries
            .iter()
            .any(|e| e.app_id.eq_ignore_ascii_case(app_id) && !e.state.is_terminal())
        {
            return Err(format!(
                "{app_id} already has a non-terminal queue entry; cancel or finish it first"
            ));
        }
        if self.entries.len() >= MAX_QUEUE_ENTRIES {
            // Terminal entries must not brick the queue forever:
            // drop the oldest finished records to make room.
            // One retain pass instead of position+remove per
            // eviction (quadratic on a hand-built over-cap
            // queue, whose pub entries bypass the decode
            // cap). Exactly the oldest `excess` terminal
            // records drop, including on the full-queue
            // error path, as the remove loop did.
            let excess = self.entries.len() - (MAX_QUEUE_ENTRIES - 1);
            let mut dropped = 0usize;
            self.entries.retain(|e| {
                if dropped < excess && e.state.is_terminal() {
                    dropped += 1;
                    false
                } else {
                    true
                }
            });
            if self.entries.len() >= MAX_QUEUE_ENTRIES {
                return Err(format!(
                    "download queue is full ({MAX_QUEUE_ENTRIES} entries)"
                ));
            }
        }
        let entry = QueueEntry {
            app_id: app_id.to_string(),
            version: version.to_string(),
            total_bytes,
            downloaded_bytes: 0,
            state: QueueState::Queued,
            integrity: IntegrityState::Unknown,
            attempts: 0,
            max_attempts,
            priority,
            enqueued_at: at_unix,
            last_error: String::new(),
        };
        self.entries.push(entry.clone());
        Ok(entry)
    }

    fn entry_mut(&mut self, app_id: &str) -> Result<&mut QueueEntry, String> {
        self.entries
            .iter_mut()
            .rev()
            .find(|e| e.app_id.eq_ignore_ascii_case(app_id) && !e.state.is_terminal())
            .ok_or_else(|| format!("no active queue entry for {app_id:?}"))
    }

    pub fn active_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| matches!(e.state, QueueState::Active | QueueState::Verifying))
            .count()
    }

    /// Start the named entry (or, with `app_id` empty, the
    /// highest-priority queued entry). Enforces the
    /// concurrency bound; counts as an attempt.
    pub fn start(&mut self, app_id: &str, max_concurrent: usize) -> Result<QueueEntry, String> {
        if max_concurrent == 0 || max_concurrent > MAX_CONCURRENT_CAP {
            return Err(format!(
                "max concurrent {max_concurrent} must be 1..={MAX_CONCURRENT_CAP}"
            ));
        }
        if self.active_count() >= max_concurrent {
            return Err(format!(
                "{} download(s) already active (bound {max_concurrent}); pause or finish one first",
                self.active_count()
            ));
        }
        let index = if app_id.is_empty() {
            self.next_index()
                .ok_or_else(|| "no queued download to start".to_string())?
        } else {
            self.entries
                .iter()
                .rposition(|e| {
                    e.app_id.eq_ignore_ascii_case(app_id) && e.state == QueueState::Queued
                })
                .ok_or_else(|| format!("{app_id:?} is not queued"))?
        };
        let entry = &mut self.entries[index];
        if entry.attempts >= entry.max_attempts {
            return Err(format!(
                "{} has used all {} attempt(s); refusing another start",
                entry.app_id, entry.max_attempts
            ));
        }
        entry.attempts += 1;
        entry.state = QueueState::Active;
        entry.last_error.clear();
        Ok(entry.clone())
    }

    fn next_index(&self) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.state == QueueState::Queued)
            .max_by(|(ai, a), (bi, b)| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| b.enqueued_at.cmp(&a.enqueued_at))
                    .then_with(|| bi.cmp(ai))
            })
            .map(|(i, _)| i)
    }

    pub fn progress(&mut self, app_id: &str, downloaded_bytes: u64) -> Result<QueueEntry, String> {
        let entry = self.entry_mut(app_id)?;
        if entry.state != QueueState::Active {
            return Err(format!(
                "{app_id} is {}; progress needs an active download",
                entry.state.token()
            ));
        }
        if downloaded_bytes < entry.downloaded_bytes {
            return Err(format!(
                "progress went backwards ({} -> {downloaded_bytes}); refusing",
                entry.downloaded_bytes
            ));
        }
        if downloaded_bytes > entry.total_bytes {
            return Err(format!(
                "progress {downloaded_bytes} exceeds the expected {} bytes; refusing, not clamping",
                entry.total_bytes
            ));
        }
        entry.downloaded_bytes = downloaded_bytes;
        if downloaded_bytes == entry.total_bytes {
            entry.state = QueueState::Verifying;
            entry.integrity = IntegrityState::SizeOk;
        }
        Ok(entry.clone())
    }

    pub fn pause(&mut self, app_id: &str) -> Result<QueueEntry, String> {
        let entry = self.entry_mut(app_id)?;
        if entry.state != QueueState::Active {
            return Err(format!(
                "{app_id} is {}; only an active download can pause",
                entry.state.token()
            ));
        }
        entry.state = QueueState::Paused;
        Ok(entry.clone())
    }

    /// Resume a paused entry, or retry a failed one while
    /// attempts remain. Lands back in `Queued`; `start`
    /// applies the concurrency bound.
    pub fn resume(&mut self, app_id: &str) -> Result<QueueEntry, String> {
        let entry = self.entry_mut(app_id)?;
        match entry.state {
            QueueState::Paused => {}
            QueueState::Failed => {
                if entry.attempts >= entry.max_attempts {
                    return Err(format!(
                        "{app_id} has used all {} attempt(s); retry refused",
                        entry.max_attempts
                    ));
                }
                entry.downloaded_bytes = 0;
                entry.integrity = IntegrityState::Unknown;
            }
            other => {
                return Err(format!(
                    "{app_id} is {}; only paused or failed downloads resume",
                    other.token()
                ))
            }
        }
        entry.state = QueueState::Queued;
        entry.last_error.clear();
        Ok(entry.clone())
    }

    pub fn cancel(&mut self, app_id: &str) -> Result<QueueEntry, String> {
        let entry = self.entry_mut(app_id)?;
        entry.state = QueueState::Cancelled;
        Ok(entry.clone())
    }

    pub fn fail(&mut self, app_id: &str, reason: &str) -> Result<QueueEntry, String> {
        if reason.trim().is_empty()
            || reason.chars().count() > 200
            || reason
                .chars()
                .any(|c| c.is_control() || crate::is_format_char(c))
        {
            return Err("failure reason must be 1..=200 chars, no control characters".into());
        }
        // Persisted and echoed back: never store credential-
        // shaped failure text.
        if credential_shaped(reason) {
            return Err("failure reason carries credential-shaped material; refusing".into());
        }
        let entry = self.entry_mut(app_id)?;
        if !matches!(
            entry.state,
            QueueState::Active | QueueState::Verifying | QueueState::Queued
        ) {
            return Err(format!(
                "{app_id} is {}; it cannot fail from there",
                entry.state.token()
            ));
        }
        entry.state = QueueState::Failed;
        entry.last_error = reason.to_string();
        Ok(entry.clone())
    }

    /// Record the caller's integrity verdict for a
    /// fully-downloaded entry. `Ready` requires hash-ok;
    /// a mismatch fails the entry and names it.
    pub fn verify(&mut self, app_id: &str, hash_ok: bool) -> Result<QueueEntry, String> {
        let entry = self.entry_mut(app_id)?;
        if entry.state != QueueState::Verifying {
            return Err(format!(
                "{app_id} is {}; integrity verification needs a complete download",
                entry.state.token()
            ));
        }
        if entry.downloaded_bytes != entry.total_bytes || entry.integrity != IntegrityState::SizeOk
        {
            return Err(format!(
                "{app_id} is not size-complete ({}/{} bytes, integrity {}); refusing to verify",
                entry.downloaded_bytes,
                entry.total_bytes,
                entry.integrity.token()
            ));
        }
        if hash_ok {
            entry.integrity = IntegrityState::HashOk;
            entry.state = QueueState::Ready;
        } else {
            entry.integrity = IntegrityState::HashMismatch;
            entry.state = QueueState::Failed;
            entry.last_error = "SHA-256 mismatch against the signed manifest".into();
        }
        Ok(entry.clone())
    }

    /// One shared action spelling for CLI / GUI / agent:
    /// `enqueue:<app>:<version>:<bytes>`, `start[:<app>]`,
    /// `pause:<app>`, `resume:<app>`, `cancel:<app>`,
    /// `progress:<app>:<bytes>`, `fail:<app>:<reason>`,
    /// `verify-ok:<app>`, `verify-bad:<app>`.
    pub fn apply(&mut self, action: &str, at_unix: u64) -> Result<QueueEntry, String> {
        let (verb, rest) = match action.split_once(':') {
            Some((v, r)) => (v, r),
            None => (action, ""),
        };
        match verb {
            "enqueue" => {
                let parts: Vec<&str> = rest.split(':').collect();
                if parts.len() != 3 {
                    return Err("enqueue needs enqueue:<app-id>:<version>:<bytes>".into());
                }
                let bytes: u64 = crate::parse_canonical_u64(parts[2])
                    .ok_or_else(|| format!("enqueue bytes {:?} is not a count", parts[2]))?;
                self.enqueue(parts[0], parts[1], bytes, 0, 3, at_unix)
            }
            "start" => self.start(rest, 2),
            "pause" => self.pause(rest),
            "resume" | "retry" => self.resume(rest),
            "cancel" => self.cancel(rest),
            "progress" => {
                let (app, bytes) = rest
                    .rsplit_once(':')
                    .ok_or("progress needs progress:<app-id>:<bytes>")?;
                let bytes: u64 = crate::parse_canonical_u64(bytes)
                    .ok_or_else(|| format!("progress bytes {bytes:?} is not a count"))?;
                self.progress(app, bytes)
            }
            "fail" => {
                let (app, reason) = rest
                    .split_once(':')
                    .ok_or("fail needs fail:<app-id>:<reason>")?;
                self.fail(app, reason)
            }
            "verify-ok" => self.verify(rest, true),
            "verify-bad" => self.verify(rest, false),
            other => Err(format!(
                "unknown queue action {other:?} (enqueue|start|pause|resume|cancel|progress|fail|verify-ok|verify-bad)"
            )),
        }
    }

    pub fn summary(&self) -> String {
        let remaining: u64 = self
            .entries
            .iter()
            .filter(|e| !e.state.is_terminal())
            .map(|e| e.remaining_bytes())
            .fold(0u64, u64::saturating_add);
        format!(
            "{} queue entr(ies), {} active, {} byte(s) remaining (state only; nothing downloads here)",
            self.entries.len(),
            self.active_count(),
            remaining
        )
    }

    /// ETA seconds for the remaining bytes at a stated rate.
    pub fn eta_secs(&self, bytes_per_sec: u64) -> Result<u64, String> {
        if bytes_per_sec == 0 {
            return Err("ETA needs a non-zero stated rate".into());
        }
        let remaining: u64 = self
            .entries
            .iter()
            .filter(|e| !e.state.is_terminal() && e.state != QueueState::Failed)
            .map(|e| e.remaining_bytes())
            .fold(0u64, u64::saturating_add);
        Ok(remaining.div_ceil(bytes_per_sec))
    }

    pub fn lines(&self, max: usize) -> Vec<String> {
        let mut out = vec![self.summary()];
        if self.entries.is_empty() {
            out.push("Download queue is empty.".into());
        }
        for entry in self.entries.iter().take(max) {
            out.push(entry.label());
        }
        if self.entries.len() > max {
            out.push(format!(
                "... and {} more entr(ies)",
                self.entries.len() - max
            ));
        }
        out.push(
            "Queue state only: bytes move through the verified-manifest download path; Ready means size and SHA-256 were verified, install is separate."
                .into(),
        );
        out
    }

    pub fn encode(&self) -> String {
        let mut out = String::from("crabby-store-download-queue v1\n");
        for e in &self.entries {
            out.push_str(&format!(
                "entry: {}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                e.app_id,
                e.version,
                e.total_bytes,
                e.downloaded_bytes,
                e.state.token(),
                e.integrity.token(),
                e.attempts,
                e.max_attempts,
                e.priority,
                e.enqueued_at,
                e.last_error.replace('%', "%25").replace('|', "%7C")
            ));
        }
        out
    }

    pub fn decode(text: &str) -> Result<DownloadQueue, String> {
        // Refuse oversized input by name before scanning:
        // the file loader caps reads at the same bound,
        // and a direct decode of unbounded text must not
        // build (or quadratically re-scan) a huge book
        // only to refuse it in validate().
        if text.len() > MAX_QUEUE_BYTES {
            return Err("download-queue file is too large".into());
        }
        let mut lines = text.lines();
        if lines.next() != Some("crabby-store-download-queue v1") {
            return Err("download-queue file has an unknown header".into());
        }
        let mut queue = DownloadQueue::default();
        for line in lines {
            let rest = line
                .strip_prefix("entry: ")
                .ok_or_else(|| format!("download-queue file has an unknown record {line:?}"))?;
            let parts: Vec<&str> = rest.split('|').collect();
            if parts.len() != 11 {
                return Err(format!("queue record {line:?} is malformed"));
            }
            if queue.entries.len() >= MAX_QUEUE_ENTRIES {
                return Err("download-queue file exceeds the entry bound".into());
            }
            let num = |i: usize| -> Result<u64, String> {
                let value: u64 = parts[i]
                    .parse()
                    .map_err(|_| format!("queue record {line:?} has a bad number"))?;
                if value.to_string() != parts[i] {
                    return Err(format!("queue record {line:?} has a bad number"));
                }
                Ok(value)
            };
            let attempts = u32::try_from(num(6)?)
                .map_err(|_| format!("queue record {line:?} has a bad number"))?;
            let max_attempts = u32::try_from(num(7)?)
                .map_err(|_| format!("queue record {line:?} has a bad number"))?;
            let entry = QueueEntry {
                app_id: parts[0].to_string(),
                version: parts[1].to_string(),
                total_bytes: num(2)?,
                downloaded_bytes: num(3)?,
                state: QueueState::parse(parts[4])?,
                integrity: IntegrityState::parse(parts[5])?,
                attempts,
                max_attempts,
                priority: parts[8]
                    .parse()
                    .map_err(|_| format!("queue record {line:?} has a bad priority"))?,
                enqueued_at: num(9)?,
                last_error: parts[10].replace("%7C", "|").replace("%25", "%"),
            };
            let complete = entry.downloaded_bytes == entry.total_bytes;
            // State / integrity / progress combos the queue's
            // own transitions can actually reach. Anything else
            // is a hand-forged record: e.g. Queued/Active/Paused
            // are never size-complete (progress to total flips
            // to Verifying) and never carry an integrity verdict;
            // SizeOk/HashMismatch only exist complete, on
            // Verifying/Failed/Cancelled; a failure always names
            // its error, and only Failed (or a Cancelled entry
            // cancelled from Failed) may carry one; states past
            // Queued have consumed an attempt.
            let combo_ok = match entry.state {
                QueueState::Queued => !complete && entry.integrity == IntegrityState::Unknown,
                QueueState::Active | QueueState::Paused => {
                    !complete && entry.integrity == IntegrityState::Unknown && entry.attempts >= 1
                }
                QueueState::Verifying => {
                    complete && entry.integrity == IntegrityState::SizeOk && entry.attempts >= 1
                }
                QueueState::Ready => {
                    complete && entry.integrity == IntegrityState::HashOk && entry.attempts >= 1
                }
                QueueState::Failed => {
                    !entry.last_error.is_empty()
                        && match entry.integrity {
                            IntegrityState::Unknown => !complete,
                            IntegrityState::SizeOk | IntegrityState::HashMismatch => complete,
                            IntegrityState::HashOk => false,
                        }
                }
                QueueState::Cancelled => match entry.integrity {
                    IntegrityState::Unknown => !complete,
                    IntegrityState::SizeOk | IntegrityState::HashMismatch => complete,
                    IntegrityState::HashOk => false,
                },
            } && (entry.last_error.is_empty()
                || matches!(entry.state, QueueState::Failed | QueueState::Cancelled));
            if !crate::state::valid_app_id(&entry.app_id)
                || !valid_version(&entry.version)
                || entry.total_bytes == 0
                || entry.total_bytes > crate::MAX_ARTIFACT_BYTES
                || entry.downloaded_bytes > entry.total_bytes
                || entry.max_attempts == 0
                || entry.max_attempts > MAX_ATTEMPTS_CAP
                || entry.attempts > entry.max_attempts
                || !(-100..=100).contains(&entry.priority)
                || entry.priority.to_string() != parts[8]
                || entry.last_error.chars().count() > 200
                || entry
                    .last_error
                    .chars()
                    .any(|c| c.is_control() || crate::is_format_char(c))
                || credential_shaped(&entry.last_error)
                || !combo_ok
            {
                return Err(format!("queue record {line:?} is invalid"));
            }
            if !entry.state.is_terminal()
                && queue
                    .entries
                    .iter()
                    .any(|e| e.app_id.eq_ignore_ascii_case(&entry.app_id) && !e.state.is_terminal())
            {
                return Err(format!(
                    "download-queue file repeats a non-terminal entry for {:?}",
                    entry.app_id
                ));
            }
            queue.entries.push(entry);
        }
        // The concurrency bound `start` enforces must also hold
        // for a persisted file: a forged queue may not resume
        // with more downloads active/verifying than the cap.
        if queue.active_count() > MAX_CONCURRENT_CAP {
            return Err(format!(
                "download-queue file has {} active/verifying entries over the {MAX_CONCURRENT_CAP} concurrency cap",
                queue.active_count()
            ));
        }
        Ok(queue)
    }
}

pub fn queue_path(home: &Path) -> PathBuf {
    home.join(QUEUE_FILE)
}

pub fn load_queue(home: &Path) -> Result<Option<DownloadQueue>, String> {
    let path = queue_path(home);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "download queue {} is not a regular non-symlink file; refusing",
            path.display()
        ));
    }
    let file = crate::open_regular_nofollow(&path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut buf = Vec::new();
    file.take(MAX_QUEUE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if buf.len() > MAX_QUEUE_BYTES {
        return Err(format!(
            "download-queue file {} is too large",
            path.display()
        ));
    }
    let text = String::from_utf8(buf)
        .map_err(|_| format!("download-queue file {} is not UTF-8", path.display()))?;
    DownloadQueue::decode(&text).map(Some)
}

pub fn save_queue(home: &Path, queue: &DownloadQueue) -> Result<PathBuf, String> {
    let encoded = queue.encode();
    match DownloadQueue::decode(&encoded) {
        Ok(round_trip) if round_trip == *queue => {}
        Ok(_) => return Err("download queue does not round-trip; refusing to save".into()),
        Err(e) => return Err(format!("download queue is invalid; refusing to save: {e}")),
    }
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    let path = queue_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "download queue {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".download-queue.tmp-{}-{}",
        std::process::id(),
        SAVE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(encoded.as_bytes()).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            #[cfg(unix)]
            if let Ok(dir) = fs::File::open(home) {
                let _ = dir.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queue_lifecycle_pause_resume_retry_and_integrity() {
        let mut q = DownloadQueue::default();
        q.apply("enqueue:com.crabbyfiles.notes:0.2.0:1000", 10)
            .unwrap();
        q.apply("enqueue:com.crabbyfiles.mail:0.2.0:2000", 11)
            .unwrap();
        assert!(q
            .apply("enqueue:com.crabbyfiles.notes:0.2.0:5", 12)
            .is_err());
        let started = q.apply("start", 12).unwrap();
        assert_eq!(started.state, QueueState::Active);
        let app = started.app_id.clone();
        assert!(q.progress(&app, started.total_bytes + 1).is_err());
        q.progress(&app, 400).unwrap();
        assert!(q.progress(&app, 399).is_err(), "backwards refuses");
        q.pause(&app).unwrap();
        assert!(q.progress(&app, 500).is_err());
        q.resume(&app).unwrap();
        q.start(&app, 2).unwrap();
        let done = q.progress(&app, started.total_bytes).unwrap();
        assert_eq!(done.state, QueueState::Verifying);
        assert_eq!(done.integrity, IntegrityState::SizeOk);
        let ready = q.verify(&app, true).unwrap();
        assert_eq!(ready.state, QueueState::Ready);
        // Hash mismatch fails and can retry while attempts remain.
        q.start("com.crabbyfiles.mail", 2).unwrap();
        q.progress("com.crabbyfiles.mail", 2000).unwrap();
        let failed = q.verify("com.crabbyfiles.mail", false).unwrap();
        assert_eq!(failed.integrity, IntegrityState::HashMismatch);
        q.resume("com.crabbyfiles.mail").unwrap();
        assert_eq!(q.entries[1].downloaded_bytes, 0);
        assert!(q.eta_secs(0).is_err());
        assert!(q.eta_secs(1000).unwrap() >= 2);
    }

    #[test]
    fn proof51_ready_requires_complete_and_decode_bounds_are_real() {
        // Ready/Verifying with zero of 100 bytes is not ready:
        // size and hash must both be recorded complete.
        for state in ["ready|hash-ok", "verifying|size-ok", "verifying|unknown"] {
            let text = format!(
                "crabby-store-download-queue v1\nentry: com.example.app|1.0.0|100|0|{state}|1|3|0|0|\n"
            );
            assert!(DownloadQueue::decode(&text).is_err(), "{state}");
        }
        // Attempts must not wrap through u32, priority keeps
        // the enqueue bound, duplicate non-terminal entries
        // and junk versions refuse.
        for bad in [
            "entry: com.example.app|1.0.0|100|0|queued|unknown|4294967297|4294967297|0|0|",
            "entry: com.example.app|1.0.0|100|0|queued|unknown|0|3|2147483647|0|",
            "entry: com.example.app|..|100|0|queued|unknown|0|3|0|0|",
            "entry: com.example.app|01.0.0|100|0|queued|unknown|0|3|0|0|",
        ] {
            let text = format!("crabby-store-download-queue v1\n{bad}\n");
            assert!(DownloadQueue::decode(&text).is_err(), "{bad}");
        }
        let dup = "crabby-store-download-queue v1\n                   entry: com.example.app|1.0.0|100|0|queued|unknown|0|3|0|0|\n                   entry: com.example.app|1.0.0|100|0|active|unknown|1|3|0|0|\n";
        assert!(DownloadQueue::decode(dup).is_err());
    }

    #[test]
    fn enqueue_duplicate_is_case_insensitive_and_size_capped() {
        let mut q = DownloadQueue::default();
        q.enqueue("com.example.app", "1.0.0", 100, 0, 3, 1).unwrap();
        assert!(
            q.enqueue("Com.Example.App", "1.0.0", 100, 0, 3, 2).is_err(),
            "case-variant duplicate queued beside the original"
        );
        assert_eq!(q.entries.len(), 1);
        // Terminal entries do not block a fresh enqueue.
        q.cancel("com.example.app").unwrap();
        q.enqueue("COM.EXAMPLE.APP", "1.0.0", 100, 0, 3, 3).unwrap();
        // Artifact size cap in enqueue and in decode; the cap
        // itself is allowed.
        let mut q = DownloadQueue::default();
        assert!(q
            .enqueue(
                "com.example.big",
                "1.0.0",
                crate::MAX_ARTIFACT_BYTES + 1,
                0,
                3,
                1
            )
            .is_err());
        q.enqueue(
            "com.example.big",
            "1.0.0",
            crate::MAX_ARTIFACT_BYTES,
            0,
            3,
            1,
        )
        .unwrap();
        assert_eq!(DownloadQueue::decode(&q.encode()).unwrap(), q);
        let forged = q.encode().replace(
            &crate::MAX_ARTIFACT_BYTES.to_string(),
            &(crate::MAX_ARTIFACT_BYTES + 1).to_string(),
        );
        assert!(DownloadQueue::decode(&forged).is_err());
    }

    #[test]
    fn decode_caps_active_and_refuses_unreachable_combos() {
        let record =
            |app: &str, downloaded: u64, state: &str, integrity: &str, attempts: u32, err: &str| {
                format!(
                "entry: {app}|1.0.0|100|{downloaded}|{state}|{integrity}|{attempts}|3|0|0|{err}\n"
            )
            };
        // More active/verifying than MAX_CONCURRENT_CAP refuses;
        // exactly the cap decodes.
        let mut text = String::from("crabby-store-download-queue v1\n");
        for n in 0..MAX_CONCURRENT_CAP {
            text.push_str(&record(
                &format!("com.example.app{n}"),
                10,
                "active",
                "unknown",
                1,
                "",
            ));
        }
        assert!(DownloadQueue::decode(&text).is_ok());
        text.push_str(&record(
            "com.example.extra",
            100,
            "verifying",
            "size-ok",
            1,
            "",
        ));
        assert!(DownloadQueue::decode(&text).is_err(), "{text}");
        // Forged state/integrity/progress combos no transition
        // reaches.
        for (downloaded, state, integrity, attempts, err) in [
            (100, "queued", "unknown", 0, ""),      // complete but queued
            (100, "active", "unknown", 1, ""),      // complete but active
            (50, "paused", "size-ok", 1, ""),       // verdict before complete
            (50, "queued", "hash-mismatch", 0, ""), // mismatch before complete
            (100, "cancelled", "hash-ok", 1, ""),   // hash-ok is Ready only
            (50, "failed", "unknown", 1, ""),       // failure without a reason
            (50, "active", "unknown", 1, "boom"),   // error on a live entry
            (50, "active", "unknown", 0, ""),       // active, no attempt spent
            (50, "ready", "hash-ok", 1, ""),        // ready but incomplete
            (100, "failed", "unknown", 1, "boom"),  // complete, no size verdict
        ] {
            let text = format!(
                "crabby-store-download-queue v1\n{}",
                record(
                    "com.example.app",
                    downloaded,
                    state,
                    integrity,
                    attempts,
                    err
                )
            );
            assert!(
                DownloadQueue::decode(&text).is_err(),
                "{state}/{integrity}/{downloaded} decoded"
            );
        }
        // Reachable combos still round-trip through the real
        // transitions, including cancel-from-failed keeping its
        // error and hash-mismatch failure.
        let mut q = DownloadQueue::default();
        q.enqueue("com.example.a", "1.0.0", 100, 0, 3, 1).unwrap();
        q.enqueue("com.example.b", "1.0.0", 100, 0, 3, 1).unwrap();
        q.enqueue("com.example.c", "1.0.0", 100, 0, 3, 1).unwrap();
        q.start("com.example.a", 2).unwrap();
        q.progress("com.example.a", 100).unwrap();
        q.verify("com.example.a", false).unwrap(); // failed/hash-mismatch
        q.cancel("com.example.a").unwrap(); // cancelled keeps error
        q.start("com.example.b", 2).unwrap();
        q.fail("com.example.b", "network gone").unwrap(); // failed/unknown partial
        q.start("com.example.c", 2).unwrap();
        q.pause("com.example.c").unwrap();
        assert_eq!(DownloadQueue::decode(&q.encode()).unwrap(), q);
    }

    #[test]
    fn encode_decode_strict_and_persistence_refusals() {
        let mut q = DownloadQueue::default();
        q.enqueue("com.crabbyfiles.notes", "0.2.0", 100, 5, 3, 1)
            .unwrap();
        assert_eq!(DownloadQueue::decode(&q.encode()).unwrap(), q);
        assert!(DownloadQueue::decode("nope\n").is_err());
        // A hand-edited Ready without hash-ok refuses.
        let forged = q.encode().replace("queued", "ready");
        assert!(DownloadQueue::decode(&forged).is_err());

        let home = std::env::temp_dir().join(format!("crabby-store-queue-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        assert_eq!(load_queue(&home).unwrap(), None);
        save_queue(&home, &q).unwrap();
        assert_eq!(load_queue(&home).unwrap(), Some(q.clone()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(queue_path(&home))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let target = home.join("elsewhere.txt");
            fs::write(&target, q.encode()).unwrap();
            fs::remove_file(queue_path(&home)).unwrap();
            std::os::unix::fs::symlink(&target, queue_path(&home)).unwrap();
            assert!(load_queue(&home).is_err());
            assert!(save_queue(&home, &q).is_err());
        }
        let _ = fs::remove_dir_all(&home);
    }
}

#[cfg(test)]
mod store3_tests {
    use super::*;
    #[test]
    fn case_variant_lookup_and_secret_fail_reason() {
        let mut q = DownloadQueue::default();
        q.enqueue("Com.Example.App", "1.0.0", 100, 0, 3, 10)
            .unwrap();
        assert!(q.fail("com.example.app", "token=abc123").is_err());
        let failed = q.fail("com.example.app", "network reset").unwrap();
        assert_eq!(failed.state, QueueState::Failed);
    }
    #[test]
    fn chief1441_decode_refuses_oversized_input_by_name() {
        // One byte over the loader bound: refused by name
        // before any header/record scanning, however the
        // payload is framed.
        let over = "x".repeat(MAX_QUEUE_BYTES + 1);
        assert_eq!(
            DownloadQueue::decode(&over).unwrap_err(),
            "download-queue file is too large"
        );
        // Exactly at the bound is not a size refusal (it
        // still fails as malformed content).
        let at = "x".repeat(MAX_QUEUE_BYTES);
        assert_ne!(
            DownloadQueue::decode(&at).unwrap_err(),
            "download-queue file is too large"
        );
    }
    #[test]
    fn chief0741_over_cap_eviction_drops_oldest_terminal_only() {
        let entry = |id: String, state: QueueState| QueueEntry {
            app_id: id,
            version: "1.0.0".into(),
            total_bytes: 100,
            downloaded_bytes: 0,
            state,
            integrity: IntegrityState::Unknown,
            attempts: 0,
            max_attempts: 3,
            priority: 0,
            enqueued_at: 0,
            last_error: String::new(),
        };
        // Hand-built over-cap queue: exactly the oldest
        // terminal records drop to make room, queued stay.
        let mut q = DownloadQueue::default();
        for i in 0..100 {
            q.entries
                .push(entry(format!("com.example.done{i}"), QueueState::Ready));
        }
        for i in 0..100 {
            q.entries
                .push(entry(format!("com.example.wait{i}"), QueueState::Queued));
        }
        q.enqueue("com.example.new", "1.0.0", 100, 0, 3, 10)
            .unwrap();
        assert_eq!(q.entries.len(), MAX_QUEUE_ENTRIES);
        assert_eq!(q.entries[0].app_id, "com.example.done73");
        assert_eq!(q.entries[27].app_id, "com.example.wait0");
        assert_eq!(q.entries.last().unwrap().app_id, "com.example.new");
        // Full of non-terminal work: error, with the few
        // terminal records already dropped as before.
        let mut q = DownloadQueue::default();
        for i in 0..10 {
            q.entries
                .push(entry(format!("com.example.done{i}"), QueueState::Cancelled));
        }
        for i in 0..190 {
            q.entries
                .push(entry(format!("com.example.wait{i}"), QueueState::Queued));
        }
        assert!(q
            .enqueue("com.example.new", "1.0.0", 100, 0, 3, 10)
            .is_err());
        assert_eq!(q.entries.len(), 190);
        assert!(q.entries.iter().all(|e| e.state == QueueState::Queued));
    }

    #[test]
    fn chief1011_percent_exact_at_u64_extremes() {
        let mut entry = QueueEntry {
            app_id: "com.example.app".into(),
            version: "1.0.0".into(),
            total_bytes: u64::MAX,
            downloaded_bytes: u64::MAX,
            state: QueueState::Active,
            integrity: IntegrityState::Unknown,
            attempts: 1,
            max_attempts: 3,
            priority: 0,
            enqueued_at: 0,
            last_error: String::new(),
        };
        assert_eq!(entry.percent(), 100);
        entry.downloaded_bytes = u64::MAX / 2;
        assert_eq!(entry.percent(), 49);
        entry.total_bytes = 1;
        entry.downloaded_bytes = u64::MAX;
        assert_eq!(entry.percent(), u64::MAX);
    }
}
