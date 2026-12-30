//! Persisted Store state: installed versions, per-app version
//! history (rollback targets), update channel, the user's
//! update policy (per-app pin/skip, global hold), the local
//! staged-rollout device id, and the anti-rollback clock
//! (newest manifest epoch ever accepted).
//!
//! The device id exists only so staged-rollout bucketing is
//! stable across restarts. It is generated locally, stored only
//! in this file, and never sent anywhere: the manifest carries
//! the wave percent, the bucket math runs on-device, and no
//! request the store makes contains it (no telemetry).
//!
//! Honesty rules:
//! - Only real, signature-verified installs are recorded here.
//!   The GUI's preview/simulated lifecycle never writes this file,
//!   so a simulated "installed" chip can never become a persisted
//!   claim after restart.
//! - Parsing is strict and fails closed: a malformed state file is
//!   an error the caller surfaces, never a silent reset to empty
//!   (which would also reset the anti-rollback clock).
//! - Saves are atomic (sibling temp + rename).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::channels::{Channel, UpdatePolicy, VersionHistory, MAX_HISTORY_RECORDS};
use crate::Version;

pub const STATE_FILE: &str = "store-state.txt";
/// Load cap for the state file; saves refuse past it rather
/// than bricking the next load.
pub const MAX_STATE_BYTES: usize = 1024 * 1024;

/// Most journal entries kept (oldest dropped first). The
/// journal is a local activity record for the user/support,
/// not an audit chain: bounded, never transmitted.
pub const MAX_JOURNAL_ENTRIES: usize = 512;

/// One recorded store activity (Leap-3 journal): a real,
/// persisted mutation only — preview/simulated lifecycle and
/// policy evaluation never journal. `app_id` is empty for
/// store-wide events (hold/policy).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalEntry {
    pub epoch: i64,
    pub kind: JournalKind,
    pub app_id: String,
    pub from_version: Option<Version>,
    pub to_version: Option<Version>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalKind {
    Installed,
    Updated,
    RolledBack,
    Uninstalled,
    Pinned,
    Unpinned,
    Skipped,
    SkipCleared,
    HoldSet,
    HoldCleared,
    PolicyCleared,
}

impl JournalKind {
    pub fn code(self) -> &'static str {
        match self {
            JournalKind::Installed => "installed",
            JournalKind::Updated => "updated",
            JournalKind::RolledBack => "rolled-back",
            JournalKind::Uninstalled => "uninstalled",
            JournalKind::Pinned => "pinned",
            JournalKind::Unpinned => "unpinned",
            JournalKind::Skipped => "skipped",
            JournalKind::SkipCleared => "skip-cleared",
            JournalKind::HoldSet => "hold-set",
            JournalKind::HoldCleared => "hold-cleared",
            JournalKind::PolicyCleared => "policy-cleared",
        }
    }
    fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "installed" => JournalKind::Installed,
            "updated" => JournalKind::Updated,
            "rolled-back" => JournalKind::RolledBack,
            "uninstalled" => JournalKind::Uninstalled,
            "pinned" => JournalKind::Pinned,
            "unpinned" => JournalKind::Unpinned,
            "skipped" => JournalKind::Skipped,
            "skip-cleared" => JournalKind::SkipCleared,
            "hold-set" => JournalKind::HoldSet,
            "hold-cleared" => JournalKind::HoldCleared,
            "policy-cleared" => JournalKind::PolicyCleared,
            _ => return None,
        })
    }
    /// i18n catalog key for the human label.
    pub fn label_key(self) -> &'static str {
        match self {
            JournalKind::Installed => "journal_installed",
            JournalKind::Updated => "journal_updated",
            JournalKind::RolledBack => "journal_rolled_back",
            JournalKind::Uninstalled => "journal_uninstalled",
            JournalKind::Pinned => "journal_pinned",
            JournalKind::Unpinned => "journal_unpinned",
            JournalKind::Skipped => "journal_skipped",
            JournalKind::SkipCleared => "journal_skip_cleared",
            JournalKind::HoldSet => "journal_hold_set",
            JournalKind::HoldCleared => "journal_hold_cleared",
            JournalKind::PolicyCleared => "journal_policy_cleared",
        }
    }
}

impl JournalEntry {
    /// One human line, e.g.
    /// `2026-12-17T23:00:00Z updated com.crabbyfiles.files 0.1.3 -> 0.1.4`
    /// (epoch rendered by the caller when a date library-free
    /// UTC stamp is wanted; here the raw epoch leads so the
    /// line is unambiguous in any locale).
    pub fn label(&self) -> String {
        let mut out = format!("{} {} {}", self.epoch, self.kind.code(), self.app_id);
        match (&self.from_version, &self.to_version) {
            (Some(from), Some(to)) => out.push_str(&format!(" {from} -> {to}")),
            (Some(from), None) => out.push_str(&format!(" {from}")),
            (None, Some(to)) => out.push_str(&format!(" {to}")),
            (None, None) => {}
        }
        out.trim_end().to_string()
    }
    fn encode(&self) -> String {
        format!(
            "journal: {}|{}|{}|{}|{}\n",
            self.epoch,
            self.kind.code(),
            self.app_id,
            self.from_version
                .as_ref()
                .map(|v| v.raw.as_str())
                .unwrap_or("-"),
            self.to_version
                .as_ref()
                .map(|v| v.raw.as_str())
                .unwrap_or("-")
        )
    }
}
const HEADER_V1: &str = "crabby-store-state v1";
/// v2 = v1 records plus a required `end: fnv1a64:<hex>`
/// trailer (see `encode`/`decode`): a truncated or torn write
/// is refused instead of loading as a shorter, plausible
/// state (which could drop installs or rewind the
/// anti-rollback clock). v1 files still load (legacy), and
/// the next save rewrites them as v2.
const HEADER_V2: &str = "crabby-store-state v2";

/// FNV-1a 64 over the encoded bytes preceding the trailer.
/// Integrity against truncation/corruption, not a signature:
/// anyone who can write the file can recompute it, exactly
/// like the records themselves.
fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreState {
    pub channel: Channel,
    /// Newest `generated-at` epoch of any manifest this device has
    /// accepted. A fetched manifest older than this is a rollback
    /// replay and is refused even if its signature verifies.
    pub last_seen_manifest_epoch: Option<i64>,
    /// SHA-256 hex of the accepted manifest at that epoch:
    /// a different manifest stamped the same second is a
    /// replay variant, refused across restarts too.
    pub last_seen_manifest_digest: Option<String>,
    pub installed: BTreeMap<String, Version>,
    pub history: BTreeMap<String, VersionHistory>,
    /// Per-app pin: offers beyond this version are held
    /// (see [`crate::channels::evaluate_offer`]). Persisted so a
    /// pin survives restart; previously the policy existed only
    /// as a pure model the GUI evaluated with defaults.
    pub pinned: BTreeMap<String, Version>,
    /// Per-app skipped version: exactly that offer is held, a
    /// later version is offered normally.
    pub skipped: BTreeMap<String, Version>,
    /// Hold all update offers until this Unix time.
    pub hold_until_unix: Option<i64>,
    /// Stable local id for staged-rollout bucketing (see module
    /// docs). `None` until first needed; old state files load
    /// without it. Not a secret, but also never transmitted.
    pub device_id: Option<String>,
    /// Local activity journal, oldest first, bounded by
    /// [`MAX_JOURNAL_ENTRIES`]. Old state files load with an
    /// empty journal.
    pub journal: Vec<JournalEntry>,
}

impl Default for StoreState {
    fn default() -> Self {
        Self {
            channel: Channel::Stable,
            last_seen_manifest_epoch: None,
            last_seen_manifest_digest: None,
            installed: BTreeMap::new(),
            history: BTreeMap::new(),
            pinned: BTreeMap::new(),
            skipped: BTreeMap::new(),
            hold_until_unix: None,
            device_id: None,
            journal: Vec::new(),
        }
    }
}

/// Device-id shape: 16..=64 chars of `[A-Za-z0-9-]` (the
/// generated form is `dev-` + 32 hex). Strict on parse like
/// every other record: a malformed id is a malformed file,
/// never a silent regeneration that would re-bucket the device
/// mid-rollout.
pub fn valid_device_id(id: &str) -> bool {
    (16..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Generate a fresh local device id. OS randomness where the
/// platform exposes it as a file (`/dev/urandom`); otherwise a
/// SHA-256 over time + pid + a process counter. Bucketing needs
/// stability and spread, not secrecy, so the fallback is honest
/// for this use and is never presented as a credential.
pub fn generate_device_id() -> String {
    let mut bytes = [0u8; 16];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read as _;
            f.read_exact(&mut bytes)
        })
        .is_ok();
    if !filled {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let material = format!(
            "crabby-store-device:{}:{}:{}",
            nanos,
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        bytes.copy_from_slice(&foundation::crypto::sha256(material.as_bytes())[..16]);
    }
    let mut id = String::with_capacity(36);
    id.push_str("dev-");
    for b in bytes {
        id.push_str(&format!("{b:02x}"));
    }
    id
}

/// App ids become directory names; same strict rule as the
/// signed manifest (reverse-DNS-ish, no separators or "..").
pub fn valid_app_id(id: &str) -> bool {
    if id.is_empty()
        || id.len() > 128
        || id.starts_with('.')
        || id.ends_with('.')
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return false;
    }
    // Same Windows reserved-device stem rule as the signed
    // manifest gate (lib::app_id_ok): ids become directory
    // names, and a planted state file must not record an
    // install into CON/COM1 that the manifest could never
    // have offered.
    let stem = id.split('.').next().unwrap_or("").to_ascii_uppercase();
    !(matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0'))
}

/// Last epoch any record here can legitimately carry:
/// 9999-12-31T23:59:59Z, the largest manifest stamp the
/// signed format expresses. Beyond it, a planted
/// last-seen/hold/journal epoch poisons the anti-rollback
/// clock (or the update hold) permanently, since no real
/// manifest can ever outrank it.
pub(crate) const MAX_STATE_EPOCH: i64 = 253_402_300_799;

/// Most apps one state map (installed/pinned/skipped) may
/// name: the signed manifest cap, so a state file cannot
/// describe installs no manifest could have offered.
const MAX_STATE_APPS: usize = 1024;

/// Most history records across all apps in one state file,
/// enforced during decode (not after building the map).
const MAX_STATE_HISTORY_TOTAL: usize = 4096;

/// `id|version` with the same app-id rule as `installed:`.
fn parse_id_version(v: &str) -> Option<(String, Version)> {
    let (id, version) = v.split_once('|')?;
    if !valid_app_id(id) {
        return None;
    }
    let version = Version::parse(version)?;
    if version.raw != v.split_once('|')?.1 {
        return None;
    }
    Some((id.to_string(), version))
}

impl StoreState {
    pub fn encode(&self) -> String {
        let mut s = format!("{HEADER_V2}\nchannel: {}\n", self.channel.name());
        if let Some(epoch) = self.last_seen_manifest_epoch {
            s.push_str(&format!("last-seen-manifest-epoch: {epoch}\n"));
        }
        if let Some(digest) = &self.last_seen_manifest_digest {
            s.push_str(&format!("last-seen-manifest-digest: {digest}\n"));
        }
        for (id, version) in &self.installed {
            s.push_str(&format!("installed: {id}|{}\n", version.raw));
        }
        for (id, history) in &self.history {
            for line in history.encode().lines() {
                s.push_str(&format!("history: {id}|{line}\n"));
            }
        }
        for (id, version) in &self.pinned {
            s.push_str(&format!("pinned: {id}|{}\n", version.raw));
        }
        for (id, version) in &self.skipped {
            s.push_str(&format!("skipped: {id}|{}\n", version.raw));
        }
        if let Some(until) = self.hold_until_unix {
            s.push_str(&format!("hold-until-unix: {until}\n"));
        }
        if let Some(device_id) = &self.device_id {
            s.push_str(&format!("device-id: {device_id}\n"));
        }
        for entry in &self.journal {
            s.push_str(&entry.encode());
        }
        let checksum = fnv1a64(s.as_bytes());
        s.push_str(&format!("end: fnv1a64:{checksum:016x}\n"));
        s
    }

    pub fn decode(text: &str) -> Result<StoreState, String> {
        if text.len() > 1024 * 1024 {
            return Err("store state: too large".into());
        }
        // Header decides the grammar: v1 is the legacy record
        // list (no trailer; accepted so pre-v2 files load, and
        // rewritten as v2 on the next save); v2 requires the
        // `end:` trailer with a matching FNV-1a checksum over
        // every preceding byte and a final LF, so truncation
        // or a torn write refuses instead of loading short.
        let (header, body) = match text.split_once('\n') {
            Some((HEADER_V1, body)) => (HEADER_V1, body),
            Some((HEADER_V2, _)) => {
                if !text.ends_with('\n') || text.contains('\r') {
                    return Err("store state: v2 must use LF endings and end with a newline".into());
                }
                let without_final_lf = &text[..text.len() - 1];
                let trailer_start = without_final_lf
                    .rfind('\n')
                    .map(|i| i + 1)
                    .ok_or("store state: v2 missing end trailer")?;
                let trailer = &without_final_lf[trailer_start..];
                let hex = trailer
                    .strip_prefix("end: fnv1a64:")
                    .ok_or("store state: v2 missing end trailer (truncated?)")?;
                if hex.len() != 16
                    || !hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err("store state: bad end trailer checksum".into());
                }
                let claimed =
                    u64::from_str_radix(hex, 16).map_err(|_| "store state: bad end trailer")?;
                if claimed != fnv1a64(text[..trailer_start].as_bytes()) {
                    return Err(
                        "store state: end trailer checksum mismatch (truncated or corrupt)".into(),
                    );
                }
                (HEADER_V2, &text[HEADER_V2.len() + 1..trailer_start])
            }
            _ => return Err("store state: bad header".into()),
        };
        let _ = header;
        let mut state = StoreState::default();
        let mut seen_channel = false;
        // Distinct-app sets (lowercased ids) checked during the
        // parse: duplicate/cap checks are O(1) per record, not
        // a rescan of every key seen so far, and caps bite
        // before the maps grow past them.
        let mut installed_seen: HashSet<String> = HashSet::new();
        let mut history_seen: HashSet<String> = HashSet::new();
        let mut pinned_seen: HashSet<String> = HashSet::new();
        let mut skipped_seen: HashSet<String> = HashSet::new();
        let mut history_total: usize = 0;
        // One exact spelling per app across all maps: a pin
        // under a case variant of the installed id would
        // otherwise miss exact policy lookup.
        let mut spelling: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let check_spelling =
            |id: &str, spelling: &mut std::collections::HashMap<String, String>| -> bool {
                match spelling.get(&id.to_ascii_lowercase()) {
                    Some(prev) => prev == id,
                    None => {
                        spelling.insert(id.to_ascii_lowercase(), id.to_string());
                        true
                    }
                }
            };
        for (i, line) in body.lines().enumerate() {
            let bad = |what: &str| format!("store state line {}: {what}", i + 2);
            if line.is_empty() {
                continue;
            }
            if let Some(v) = line.strip_prefix("channel: ") {
                if seen_channel {
                    return Err(bad("duplicate channel"));
                }
                seen_channel = true;
                state.channel = Channel::parse(v);
                if v.is_empty()
                    || v.len() > 64
                    || state.channel.name() != v
                    || v.chars()
                        .any(|c| c.is_control() || crate::is_format_char(c))
                {
                    return Err(bad("channel name is not canonical"));
                }
            } else if let Some(v) = line.strip_prefix("last-seen-manifest-epoch: ") {
                if state.last_seen_manifest_epoch.is_some() {
                    return Err(bad("duplicate last-seen-manifest-epoch"));
                }
                let epoch: i64 = v.parse().map_err(|_| bad("bad epoch"))?;
                if epoch < 0 || epoch > MAX_STATE_EPOCH || epoch.to_string() != v {
                    return Err(bad("bad epoch"));
                }
                state.last_seen_manifest_epoch = Some(epoch);
            } else if let Some(v) = line.strip_prefix("last-seen-manifest-digest: ") {
                if state.last_seen_manifest_digest.is_some() {
                    return Err(bad("duplicate last-seen-manifest-digest"));
                }
                if v.len() != 64
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(bad("bad manifest digest"));
                }
                state.last_seen_manifest_digest = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("installed: ") {
                let (id, version) = v
                    .split_once('|')
                    .ok_or_else(|| bad("installed needs id|version"))?;
                if !valid_app_id(id) {
                    return Err(bad("bad app id"));
                }
                let version = Version::parse(version).ok_or_else(|| bad("bad version"))?;
                if version.raw != v.split_once('|').map(|(_, raw)| raw).unwrap_or("") {
                    return Err(bad("version is not canonical"));
                }
                if !check_spelling(id, &mut spelling) {
                    return Err(bad("app id case variant across state maps"));
                }
                if !installed_seen.insert(id.to_ascii_lowercase()) {
                    return Err(bad("duplicate installed app"));
                }
                if installed_seen.len() > MAX_STATE_APPS {
                    return Err(bad("too many installed apps"));
                }
                state.installed.insert(id.to_string(), version);
            } else if let Some(v) = line.strip_prefix("history: ") {
                let (id, rest) = v
                    .split_once('|')
                    .ok_or_else(|| bad("history needs id|version|epoch|known-good"))?;
                if !valid_app_id(id) {
                    return Err(bad("bad app id"));
                }
                let parsed = VersionHistory::decode(&format!("{rest}\n")).map_err(|e| bad(&e))?;
                // Same exact id may repeat (one record per
                // line); a case variant is a second spelling
                // of one app and is refused. Distinct-app and
                // total-record caps bite during the parse,
                // before the map/entry list grows past them.
                if !check_spelling(id, &mut spelling) {
                    return Err(bad("app id case variant across state maps"));
                }
                if history_seen.insert(id.to_ascii_lowercase()) {
                    if history_seen.len() > MAX_STATE_APPS {
                        return Err(bad("too many history apps"));
                    }
                } else if !state.history.contains_key(id) {
                    return Err(bad("duplicate history app"));
                }
                history_total = history_total.saturating_add(parsed.entries.len());
                if history_total > MAX_STATE_HISTORY_TOTAL {
                    return Err(bad("too much history"));
                }
                // Per-app bound, checked before extending:
                // decoding one line at a time must not bypass
                // VersionHistory's own cap or its duplicate-
                // version refusal (two records for one version
                // would make the rollback target ambiguous).
                let existing = state.history.entry(id.to_string()).or_default();
                if existing.entries.len() + parsed.entries.len() > MAX_HISTORY_RECORDS {
                    return Err(bad("too much history for one app"));
                }
                if parsed.entries.iter().any(|record| {
                    existing
                        .entries
                        .iter()
                        .any(|prior| prior.version == record.version)
                }) {
                    return Err(bad("duplicate history version for one app"));
                }
                existing.entries.extend(parsed.entries);
            } else if let Some(v) = line.strip_prefix("pinned: ") {
                let (id, version) =
                    parse_id_version(v).ok_or_else(|| bad("pinned needs id|version"))?;
                if !check_spelling(&id, &mut spelling) {
                    return Err(bad("app id case variant across state maps"));
                }
                if !pinned_seen.insert(id.to_ascii_lowercase()) {
                    return Err(bad("duplicate pinned app"));
                }
                if pinned_seen.len() > MAX_STATE_APPS {
                    return Err(bad("too many pinned apps"));
                }
                state.pinned.insert(id, version);
            } else if let Some(v) = line.strip_prefix("skipped: ") {
                let (id, version) =
                    parse_id_version(v).ok_or_else(|| bad("skipped needs id|version"))?;
                if !check_spelling(&id, &mut spelling) {
                    return Err(bad("app id case variant across state maps"));
                }
                if !skipped_seen.insert(id.to_ascii_lowercase()) {
                    return Err(bad("duplicate skipped app"));
                }
                if skipped_seen.len() > MAX_STATE_APPS {
                    return Err(bad("too many skipped apps"));
                }
                state.skipped.insert(id, version);
            } else if let Some(v) = line.strip_prefix("hold-until-unix: ") {
                if state.hold_until_unix.is_some() {
                    return Err(bad("duplicate hold-until-unix"));
                }
                let until: i64 = v.parse().map_err(|_| bad("bad hold epoch"))?;
                if until < 0 || until > MAX_STATE_EPOCH || until.to_string() != v {
                    return Err(bad("bad hold epoch"));
                }
                state.hold_until_unix = Some(until);
            } else if let Some(v) = line.strip_prefix("device-id: ") {
                if state.device_id.is_some() {
                    return Err(bad("duplicate device-id"));
                }
                if !valid_device_id(v) {
                    return Err(bad("bad device-id"));
                }
                state.device_id = Some(v.to_string());
            } else if let Some(v) = line.strip_prefix("journal: ") {
                let parts: Vec<&str> = v.split('|').collect();
                if parts.len() != 5 {
                    return Err(bad("journal needs epoch|kind|app|from|to"));
                }
                let epoch: i64 = parts[0].parse().map_err(|_| bad("bad journal epoch"))?;
                if epoch <= 0 || epoch > MAX_STATE_EPOCH || epoch.to_string() != parts[0] {
                    return Err(bad("bad journal epoch"));
                }
                let kind =
                    JournalKind::from_code(parts[1]).ok_or_else(|| bad("unknown journal kind"))?;
                if !parts[2].is_empty() && !valid_app_id(parts[2]) {
                    return Err(bad("bad journal app id"));
                }
                let version = |raw: &str| -> Result<Option<Version>, String> {
                    if raw == "-" {
                        return Ok(None);
                    }
                    let parsed = Version::parse(raw).ok_or_else(|| bad("bad journal version"))?;
                    if parsed.raw != raw {
                        return Err(bad("journal version is not canonical"));
                    }
                    Ok(Some(parsed))
                };
                let from_version = version(parts[3])?;
                let to_version = version(parts[4])?;
                // Only shapes the writers mint: store-wide
                // kinds carry no app and no versions; per-app
                // kinds carry an app and the version side they
                // acted on (an "installed" with no target, or a
                // hold naming an app, is fabricated activity).
                let shape_ok = match kind {
                    JournalKind::HoldSet
                    | JournalKind::HoldCleared
                    | JournalKind::PolicyCleared => {
                        parts[2].is_empty() && from_version.is_none() && to_version.is_none()
                    }
                    JournalKind::Installed | JournalKind::Pinned | JournalKind::Skipped => {
                        !parts[2].is_empty() && from_version.is_none() && to_version.is_some()
                    }
                    JournalKind::Updated => {
                        !parts[2].is_empty()
                            && from_version.is_some()
                            && to_version.is_some()
                            && from_version != to_version
                    }
                    JournalKind::RolledBack => !parts[2].is_empty() && to_version.is_some(),
                    JournalKind::Uninstalled | JournalKind::Unpinned | JournalKind::SkipCleared => {
                        !parts[2].is_empty() && from_version.is_some() && to_version.is_none()
                    }
                };
                if !shape_ok {
                    return Err(bad("journal entry shape does not match its kind"));
                }
                if state.journal.len() >= MAX_JOURNAL_ENTRIES {
                    return Err(bad("too many journal entries"));
                }
                state.journal.push(JournalEntry {
                    epoch,
                    kind,
                    app_id: parts[2].to_string(),
                    from_version,
                    to_version,
                });
            } else {
                return Err(bad("unknown record"));
            }
        }
        if !seen_channel {
            return Err("store state: missing channel".into());
        }
        Ok(state)
    }

    fn push_journal(
        &mut self,
        epoch: i64,
        kind: JournalKind,
        app_id: &str,
        from_version: Option<Version>,
        to_version: Option<Version>,
    ) {
        // Only real timestamps journal: a caller without a clock
        // (epoch <= 0) records state, not a fake activity time.
        if epoch <= 0 || epoch > MAX_STATE_EPOCH {
            return;
        }
        self.journal.push(JournalEntry {
            epoch,
            kind,
            app_id: app_id.to_string(),
            from_version,
            to_version,
        });
        if self.journal.len() > MAX_JOURNAL_ENTRIES {
            let excess = self.journal.len() - MAX_JOURNAL_ENTRIES;
            self.journal.drain(..excess);
        }
    }

    /// Journal entries for one app, oldest first.
    pub fn journal_for(&self, app_id: &str) -> Vec<&JournalEntry> {
        self.journal.iter().filter(|e| e.app_id == app_id).collect()
    }

    /// Most recent `limit` journal entries, newest first.
    pub fn journal_recent(&self, limit: usize) -> Vec<&JournalEntry> {
        self.journal.iter().rev().take(limit).collect()
    }

    /// Counts per kind, for a one-line activity summary.
    pub fn journal_summary(&self) -> String {
        if self.journal.is_empty() {
            return "no recorded store activity".into();
        }
        let mut counts: Vec<(JournalKind, usize)> = Vec::new();
        for entry in &self.journal {
            match counts.iter_mut().find(|(k, _)| *k == entry.kind) {
                Some((_, n)) => *n += 1,
                None => counts.push((entry.kind, 1)),
            }
        }
        let parts: Vec<String> = counts
            .iter()
            .map(|(k, n)| format!("{} {}", n, k.code()))
            .collect();
        format!(
            "{} recorded action(s): {}",
            self.journal.len(),
            parts.join(", ")
        )
    }

    /// Record a verified install. The version being replaced is
    /// marked known-good in history (it was running until now),
    /// which is what makes it a legitimate rollback target; the
    /// new version starts unproven.
    pub fn record_install(&mut self, app_id: &str, version: Version, now_unix: i64) {
        if let Some(previous) = self.installed.get(app_id).cloned() {
            if previous != version {
                let history = self.history.entry(app_id.to_string()).or_default();
                if !history.entries.iter().any(|r| r.version == previous) {
                    history.record(previous, now_unix, true);
                } else {
                    for record in &mut history.entries {
                        if record.version == previous {
                            record.known_good = true;
                        }
                    }
                }
            }
        }
        self.history.entry(app_id.to_string()).or_default().record(
            version.clone(),
            now_unix,
            false,
        );
        // A skip at or below what is now installed can never
        // match a future offer again; drop it instead of
        // accumulating dead policy. A pin is kept: it still
        // bounds the next offer.
        if self
            .skipped
            .get(app_id)
            .is_some_and(|skipped| *skipped <= version)
        {
            self.skipped.remove(app_id);
        }
        let previous = self.installed.get(app_id).cloned();
        // Raw spelling is directory identity elsewhere, so a
        // semantic-equal re-record under a different spelling
        // (1.2 -> 1.2.0) is a change and must journal, not
        // silently swap the installed identity.
        if previous.as_ref() != Some(&version)
            || previous.as_ref().is_some_and(|p| p.raw != version.raw)
        {
            self.push_journal(
                now_unix,
                if previous.is_some() {
                    JournalKind::Updated
                } else {
                    JournalKind::Installed
                },
                app_id,
                previous,
                Some(version.clone()),
            );
        }
        self.installed.insert(app_id.to_string(), version);
    }

    /// Record a completed, verified rollback to `version`.
    /// Unlike [`Self::record_install`], the version being left is
    /// *not* marked known-good (the user is leaving it precisely
    /// because it misbehaved), and the target is recorded
    /// known-good (it was the known-good history entry the
    /// rollback planner selected).
    pub fn record_rollback(&mut self, app_id: &str, version: Version, now_unix: i64) {
        if let Some(previous) = self.installed.get(app_id).cloned() {
            if previous != version {
                if let Some(history) = self.history.get_mut(app_id) {
                    for record in &mut history.entries {
                        if record.version == previous {
                            record.known_good = false;
                        }
                    }
                }
            }
        }
        self.history
            .entry(app_id.to_string())
            .or_default()
            .record(version.clone(), now_unix, true);
        if self
            .skipped
            .get(app_id)
            .is_some_and(|skipped| *skipped <= version)
        {
            self.skipped.remove(app_id);
        }
        let previous = self.installed.get(app_id).cloned();
        self.push_journal(
            now_unix,
            JournalKind::RolledBack,
            app_id,
            previous,
            Some(version.clone()),
        );
        self.installed.insert(app_id.to_string(), version);
    }

    pub fn record_uninstall(&mut self, app_id: &str) -> Option<Version> {
        self.record_uninstall_at(app_id, 0)
    }

    /// [`Self::record_uninstall`] with a real timestamp for the
    /// journal.
    pub fn record_uninstall_at(&mut self, app_id: &str, now_unix: i64) -> Option<Version> {
        let removed = self.installed.remove(app_id);
        if removed.is_some() {
            // Policy for an app that is gone would silently bind
            // a later reinstall; clear it with the install. An
            // uninstall of a never-installed app must not
            // silently destroy pin/skip policy.
            self.pinned.remove(app_id);
            self.skipped.remove(app_id);
        }
        if let Some(version) = &removed {
            self.push_journal(
                now_unix,
                JournalKind::Uninstalled,
                app_id,
                Some(version.clone()),
                None,
            );
        }
        removed
    }

    /// The persisted device id, generating (but not persisting)
    /// one on first use. Callers that hold a real state file
    /// save after this so the bucket survives restart; preview
    /// callers must not persist it (see the GUI policy rules).
    pub fn ensure_device_id(&mut self) -> &str {
        if self.device_id.is_none() {
            self.device_id = Some(generate_device_id());
        }
        self.device_id.as_deref().expect("just ensured")
    }

    /// The persisted policy as the evaluator consumes it,
    /// including the local device id for rollout bucketing.
    /// The wave percent itself is publisher-set per manifest;
    /// use [`Self::update_policy_for_manifest`] when a verified
    /// manifest is in hand.
    pub fn update_policy(&self) -> UpdatePolicy {
        UpdatePolicy {
            channel: self.channel.clone(),
            pinned: self.pinned.clone(),
            skipped: self.skipped.clone(),
            hold_until_unix: self.hold_until_unix,
            rollout_percent: 100,
            device_id: self.device_id.clone().unwrap_or_default(),
        }
    }

    /// Policy for one signature-verified manifest: the user's
    /// pin/skip/hold plus the manifest's staged-rollout wave
    /// evaluated against this device's bucket.
    pub fn update_policy_for_manifest(&self, manifest: &crate::Manifest) -> UpdatePolicy {
        let mut policy = self.update_policy();
        policy.rollout_percent = manifest.effective_rollout_percent();
        policy
    }

    pub fn set_pin(&mut self, app_id: &str, version: Version) {
        self.set_pin_at(app_id, version, 0);
    }

    pub fn set_pin_at(&mut self, app_id: &str, version: Version, now_unix: i64) {
        if self.pinned.get(app_id) != Some(&version) {
            self.push_journal(
                now_unix,
                JournalKind::Pinned,
                app_id,
                None,
                Some(version.clone()),
            );
        }
        self.pinned.insert(app_id.to_string(), version);
    }

    pub fn clear_pin(&mut self, app_id: &str) -> Option<Version> {
        self.clear_pin_at(app_id, 0)
    }

    pub fn clear_pin_at(&mut self, app_id: &str, now_unix: i64) -> Option<Version> {
        let removed = self.pinned.remove(app_id);
        if let Some(version) = &removed {
            self.push_journal(
                now_unix,
                JournalKind::Unpinned,
                app_id,
                Some(version.clone()),
                None,
            );
        }
        removed
    }

    pub fn skip_version(&mut self, app_id: &str, version: Version) {
        self.skip_version_at(app_id, version, 0);
    }

    pub fn skip_version_at(&mut self, app_id: &str, version: Version, now_unix: i64) {
        if self.skipped.get(app_id) != Some(&version) {
            self.push_journal(
                now_unix,
                JournalKind::Skipped,
                app_id,
                None,
                Some(version.clone()),
            );
        }
        self.skipped.insert(app_id.to_string(), version);
    }

    pub fn clear_skip(&mut self, app_id: &str) -> Option<Version> {
        self.clear_skip_at(app_id, 0)
    }

    pub fn clear_skip_at(&mut self, app_id: &str, now_unix: i64) -> Option<Version> {
        let removed = self.skipped.remove(app_id);
        if let Some(version) = &removed {
            self.push_journal(
                now_unix,
                JournalKind::SkipCleared,
                app_id,
                Some(version.clone()),
                None,
            );
        }
        removed
    }

    /// Hold all offers for `days` from `now_unix` (clamped to
    /// 1..=90 days so a stray click cannot hold updates for
    /// years). Returns the hold expiry.
    pub fn hold_updates(&mut self, now_unix: i64, days: i64) -> i64 {
        let until = now_unix
            .saturating_add(days.clamp(1, 90) * 86_400)
            .clamp(0, MAX_STATE_EPOCH);
        self.hold_until_unix = Some(until);
        self.push_journal(now_unix, JournalKind::HoldSet, "", None, None);
        until
    }

    pub fn clear_hold(&mut self) -> Option<i64> {
        self.clear_hold_at(0)
    }

    pub fn clear_hold_at(&mut self, now_unix: i64) -> Option<i64> {
        let removed = self.hold_until_unix.take();
        if removed.is_some() {
            self.push_journal(now_unix, JournalKind::HoldCleared, "", None, None);
        }
        removed
    }

    /// True while a hold is in force at `now_unix`. An expired
    /// hold is inert for evaluation; callers may clear it.
    pub fn hold_active(&self, now_unix: i64) -> bool {
        self.hold_until_unix.is_some_and(|until| now_unix < until)
    }

    /// Clear every pin/skip/hold. Returns how many entries went.
    /// The device id is identity, not policy, and is kept:
    /// clearing it would silently re-bucket the device.
    pub fn clear_update_policy(&mut self) -> usize {
        self.clear_update_policy_at(0)
    }

    pub fn clear_update_policy_at(&mut self, now_unix: i64) -> usize {
        let n =
            self.pinned.len() + self.skipped.len() + usize::from(self.hold_until_unix.is_some());
        self.pinned.clear();
        self.skipped.clear();
        self.hold_until_unix = None;
        if n > 0 {
            self.push_journal(now_unix, JournalKind::PolicyCleared, "", None, None);
        }
        n
    }

    /// Advance the anti-rollback clock; never moves backwards.
    pub fn note_accepted_manifest(&mut self, generated_at_epoch: i64) {
        // Refuse epochs the strict decoder would reject on save:
        // a poisoned clock must not make state unpersistable.
        if !(0..=MAX_STATE_EPOCH).contains(&generated_at_epoch) {
            return;
        }
        if self
            .last_seen_manifest_epoch
            .is_some_and(|last| generated_at_epoch > last)
        {
            // Clock advanced past the digested manifest: the
            // old digest no longer names the accepted one.
            self.last_seen_manifest_digest = None;
        }
        self.last_seen_manifest_epoch = Some(
            self.last_seen_manifest_epoch
                .map(|last| last.max(generated_at_epoch))
                .unwrap_or(generated_at_epoch),
        );
    }

    /// Advance the anti-rollback clock and bind it to the
    /// accepted manifest's digest (64 lowercase hex).
    /// Fallible: a rollback epoch, a same-epoch different
    /// digest (replay variant), or a malformed epoch/digest
    /// is an error, never a silent no-op or rebind. A legacy
    /// epoch-only record binds its digest once.
    pub fn try_note_accepted_manifest_digest(
        &mut self,
        epoch: i64,
        digest: &str,
    ) -> Result<(), String> {
        if !(0..=MAX_STATE_EPOCH).contains(&epoch)
            || digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("manifest epoch/digest is malformed; refusing".into());
        }
        match self.last_seen_manifest_epoch {
            Some(last) if epoch < last => Err(format!(
                "manifest epoch {epoch} is older than the accepted {last}; refusing rollback"
            )),
            Some(last) if epoch == last => match &self.last_seen_manifest_digest {
                Some(existing) if existing != digest => Err(
                    "a different manifest with the same generated_at as the accepted manifest; refusing replay variant"
                        .into(),
                ),
                _ => {
                    self.last_seen_manifest_digest = Some(digest.to_string());
                    Ok(())
                }
            },
            _ => {
                self.last_seen_manifest_epoch = Some(epoch);
                self.last_seen_manifest_digest = Some(digest.to_string());
                Ok(())
            }
        }
    }

    /// Infallible wrapper: never rebinds, never moves back.
    pub fn note_accepted_manifest_digest(&mut self, epoch: i64, digest: &str) {
        let _ = self.try_note_accepted_manifest_digest(epoch, digest);
    }

    /// Natural rollback target for an installed app, if history
    /// has a known-good older version.
    pub fn rollback_target(&self, app_id: &str) -> Option<Version> {
        let current = self.installed.get(app_id)?;
        self.history
            .get(app_id)?
            .last_known_good_before(current)
            .map(|r| r.version.clone())
    }
}

pub fn state_path(home: &Path) -> PathBuf {
    home.join(STATE_FILE)
}

/// `Ok(None)` = no state file yet (first run / preview mode).
/// A present-but-malformed file is an error, never a reset.
pub fn load_state(home: &Path) -> Result<Option<StoreState>, String> {
    let path = state_path(home);
    // Only absence is Ok(None); single foundation open refuses
    // symlink/FIFO/non-regular (see open_regular_nofollow).
    let file = match crate::open_regular_nofollow(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    // Bounded read: a state file is small; never slurp an
    // unbounded file a tamperer planted in the store home.
    let text = {
        use std::io::Read as _;
        let mut buf = Vec::new();
        file.take(MAX_STATE_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if buf.len() > MAX_STATE_BYTES {
            return Err(format!("store state file {} is too large", path.display()));
        }
        String::from_utf8(buf)
            .map_err(|_| format!("store state file {} is not UTF-8", path.display()))?
    };
    StoreState::decode(&text).map(Some)
}

pub fn save_state(home: &Path, state: &StoreState) -> Result<PathBuf, String> {
    // Refuse to persist a state the strict decoder would not
    // read back identically: public fields must not smuggle
    // record injection (a newline in device_id minting an
    // installed: line) into the file.
    let encoded = state.encode();
    if encoded.len() > MAX_STATE_BYTES {
        return Err(format!(
            "store state encodes to {} bytes, over the {MAX_STATE_BYTES} load cap; refusing to save",
            encoded.len()
        ));
    }
    match StoreState::decode(&encoded) {
        Ok(round_trip) if round_trip == *state => {}
        Ok(_) => return Err("store state does not round-trip; refusing to save".into()),
        Err(e) => return Err(format!("store state is invalid; refusing to save: {e}")),
    }
    fs::create_dir_all(home).map_err(|e| e.to_string())?;
    // Serialize cooperating writers and re-read inside the
    // lock: a stale snapshot must not regress the
    // anti-rollback clock or rebind/erase its digest.
    let lock_path = home.join(".store-state.lock");
    let lock_file = {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
            // O_NOFOLLOW|O_NONBLOCK: a planted FIFO at the
            // lock path must refuse promptly, not block the
            // open (and every save) forever. flock semantics
            // are unaffected by O_NONBLOCK.
            #[cfg(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "dragonfly"
            ))]
            options.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW|O_NONBLOCK (BSD)
            #[cfg(not(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "dragonfly"
            )))]
            options.custom_flags(0o400_000 | 0o4_000); // O_NOFOLLOW|O_NONBLOCK (Linux)
        }
        options
            .open(&lock_path)
            .map_err(|e| format!("cannot lock store state: {e}"))?
    };
    if !lock_file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err("store state lock is not a regular file; refusing".into());
    }
    lock_file
        .lock()
        .map_err(|e| format!("cannot lock store state: {e}"))?;
    if let Some(existing) = load_state(home)? {
        match (
            existing.last_seen_manifest_epoch,
            state.last_seen_manifest_epoch,
        ) {
            (Some(old), Some(new)) if new < old => {
                return Err(format!(
                    "store state save would regress the anti-rollback clock {old} -> {new}; refusing (stale snapshot)"
                ));
            }
            (Some(old), None) => {
                return Err(format!(
                    "store state save would erase the anti-rollback clock at {old}; refusing (stale snapshot)"
                ));
            }
            (Some(old), Some(new)) if new == old => {
                if let Some(old_digest) = &existing.last_seen_manifest_digest {
                    if state.last_seen_manifest_digest.as_ref() != Some(old_digest) {
                        return Err(
                            "store state save would rebind or erase the accepted manifest digest; refusing (stale snapshot)"
                                .into(),
                        );
                    }
                }
            }
            _ => {}
        }
    }
    let path = state_path(home);
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "store state {} is not a regular non-symlink file; refusing to overwrite",
                path.display()
            ));
        }
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    static SAVE_COUNTER: AtomicU64 = AtomicU64::new(0);
    let tmp = home.join(format!(
        ".store-state.tmp-{}-{}",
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
        if let Err(e) = f.write_all(encoded.as_bytes()).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp);
            return Err(e.to_string());
        }
    }
    match fs::rename(&tmp, &path) {
        Ok(()) => {
            // Durability: sync the directory so the rename itself
            // survives a crash (interrupted-install recovery).
            #[cfg(unix)]
            if let Ok(dir) = fs::File::open(home) {
                let _ = dir.sync_all();
            }
            Ok(path)
        }
        Err(e) => {
            // Never delete the destination to force the rename:
            // a failed save must leave the previous state (and
            // its anti-rollback clock) intact.
            let _ = fs::remove_file(&tmp);
            Err(e.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn state_round_trip_and_strictness() {
        let mut state = StoreState {
            channel: Channel::Beta,
            ..Default::default()
        };
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 200);
        state.note_accepted_manifest(1_700_000_000);
        state.note_accepted_manifest(1_600_000_000); // never backwards
        assert_eq!(state.last_seen_manifest_epoch, Some(1_700_000_000));
        // Previous version became the known-good rollback target.
        assert_eq!(
            state.rollback_target("com.crabbyfiles.files"),
            Some(v("0.1.3"))
        );
        let decoded = StoreState::decode(&state.encode()).unwrap();
        assert_eq!(decoded, state);
        // Strict: unknown record, duplicate installed, bad header.
        assert!(StoreState::decode("nope\nchannel: stable\n").is_err());
        assert!(StoreState::decode("crabby-store-state v1\nchannel: stable\nbogus: 1\n").is_err());
        assert!(StoreState::decode(
            "crabby-store-state v1\nchannel: stable\ninstalled: a|1.0.0\ninstalled: a|2.0.0\n"
        )
        .is_err());
        assert!(StoreState::decode("crabby-store-state v1\ninstalled: a|1.0.0\n").is_err());
    }

    #[test]
    fn proof51_decode_rejects_case_variant_duplicates_and_epoch_zero_journal() {
        // Installed/pinned/skipped ids become directory names;
        // case variants are one app on case-insensitive
        // filesystems and must not both load.
        for bad in [
            "crabby-store-state v1\nchannel: stable\ninstalled: com.example.app|1.0.0\ninstalled: COM.EXAMPLE.APP|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\npinned: com.example.app|1.0.0\npinned: Com.Example.App|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\nskipped: com.example.app|1.0.0\nskipped: COM.EXAMPLE.APP|2.0.0\n",
            // push_journal never emits epoch 0 (no clock, no
            // entry); a hand-written one is not real activity.
            "crabby-store-state v1\nchannel: stable\njournal: 0|installed|com.example.app|-|1.0.0\n",
        ] {
            assert!(StoreState::decode(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn chief0025_store_state_reserved_ids_epoch_poison_and_journal_shape() {
        // The manifest gate refuses Windows reserved device
        // stems (ids become directory names); the persisted
        // state gate must refuse the same ids, or a planted
        // state file installs into CON/COM1 on Windows.
        for bad in ["CON", "con.app", "PRN", "AUX.x", "NUL", "COM1", "lpt9.app"] {
            assert!(!valid_app_id(bad), "{bad}");
            let text = format!("crabby-store-state v1\nchannel: stable\ninstalled: {bad}|1.0.0\n");
            assert!(StoreState::decode(&text).is_err(), "{bad}");
        }
        for good in [
            "com.example.app",
            "console.app",
            "com0.app",
            "auxiliary.app",
        ] {
            assert!(valid_app_id(good), "{good}");
        }
        // Epochs past the last manifest stamp the format can
        // express (9999-12-31T23:59:59Z) poison the
        // anti-rollback clock / hold forever: no real manifest
        // or hold the writer mints can carry them.
        for bad in [
            "crabby-store-state v1\nchannel: stable\nlast-seen-manifest-epoch: 253402300800\n",
            "crabby-store-state v1\nchannel: stable\nhold-until-unix: 999999999999999\n",
            "crabby-store-state v1\nchannel: stable\njournal: 253402300800|hold-set||-|-\n",
            // Journal rows the writer cannot mint: store-wide
            // kinds carry no app/versions, per-app kinds carry
            // an app and the version side they acted on.
            "crabby-store-state v1\nchannel: stable\njournal: 100|hold-set|com.example.app|-|1.0.0\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|policy-cleared|com.example.app|-|-\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|installed||-|1.0.0\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|installed|com.example.app|-|-\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|updated|com.example.app|-|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|updated|com.example.app|2.0.0|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|uninstalled|com.example.app|1.0.0|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|pinned|com.example.app|-|-\n",
            "crabby-store-state v1\nchannel: stable\njournal: 100|unpinned|com.example.app|-|1.0.0\n",
        ] {
            assert!(StoreState::decode(bad).is_err(), "{bad}");
        }
        // Installed set is bounded like the manifest that can
        // offer it (1024 apps), not by file size alone.
        let mut text = String::from("crabby-store-state v1\nchannel: stable\n");
        for i in 0..1025 {
            text.push_str(&format!("installed: com.example.app{i}|1.0.0\n"));
        }
        assert!(StoreState::decode(&text).is_err());
    }

    #[test]
    fn proof51_load_state_refuses_symlink_and_non_file_instead_of_reset() {
        let dir = std::env::temp_dir().join(format!("crabby-store-state51-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Absent is the only Ok(None): first run.
        assert_eq!(load_state(&dir).unwrap(), None);
        // A directory where the state file belongs is present
        // but malformed, never a silent reset of the
        // anti-rollback clock.
        fs::create_dir(state_path(&dir)).unwrap();
        assert!(load_state(&dir).is_err());
        fs::remove_dir(state_path(&dir)).unwrap();
        #[cfg(unix)]
        {
            let target = dir.join("elsewhere.txt");
            fs::write(&target, StoreState::default().encode()).unwrap();
            std::os::unix::fs::symlink(&target, state_path(&dir)).unwrap();
            assert!(load_state(&dir).is_err());
            // Saving must not clobber through the symlink either.
            assert!(save_state(&dir, &StoreState::default()).is_err());
            assert_eq!(
                fs::read_to_string(&target).unwrap(),
                StoreState::default().encode()
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proof51_save_state_refuses_record_injection() {
        let dir =
            std::env::temp_dir().join(format!("crabby-store-state51b-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut state = StoreState::default();
        state.device_id = Some("dev-aaaaaaaaaaaaaaaa\ninstalled: com.evil|9.9.9".into());
        assert!(save_state(&dir, &state).is_err());
        assert!(!state_path(&dir).exists());
        let mut state = StoreState::default();
        state
            .installed
            .insert("bad id\ninstalled: com.evil|9.9.9".into(), v("1.0.0"));
        assert!(save_state(&dir, &state).is_err());
        assert!(!state_path(&dir).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_rollback_history_marks_target_good_and_leaver_not() {
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 200);
        assert_eq!(
            state.rollback_target("com.crabbyfiles.files"),
            Some(v("0.1.3"))
        );
        state.record_rollback("com.crabbyfiles.files", v("0.1.3"), 300);
        assert_eq!(
            state.installed.get("com.crabbyfiles.files"),
            Some(&v("0.1.3"))
        );
        let history = &state.history["com.crabbyfiles.files"];
        // The version rolled back to is known-good; the version
        // left behind is not, so it never becomes a future
        // rollback target by accident.
        assert!(history
            .entries
            .iter()
            .filter(|r| r.version == v("0.1.3"))
            .all(|r| r.known_good));
        assert!(history
            .entries
            .iter()
            .filter(|r| r.version == v("0.1.4"))
            .all(|r| !r.known_good));
        assert_eq!(state.rollback_target("com.crabbyfiles.files"), None);
        // Round-trips through the strict text format.
        assert_eq!(StoreState::decode(&state.encode()).unwrap(), state);
    }

    #[test]
    fn update_policy_persists_and_old_files_still_load() {
        // Pre-policy state files (no pinned/skipped/hold lines)
        // load with empty policy, never an error.
        let old =
            StoreState::decode("crabby-store-state v1\nchannel: stable\ninstalled: a|1.0.0\n")
                .unwrap();
        assert!(old.pinned.is_empty() && old.skipped.is_empty());
        assert_eq!(old.hold_until_unix, None);

        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.set_pin("com.crabbyfiles.files", v("0.1.3"));
        state.skip_version("com.crabbyfiles.files", v("0.1.4"));
        let until = state.hold_updates(1_000, 7);
        assert_eq!(until, 1_000 + 7 * 86_400);
        assert!(state.hold_active(1_000));
        assert!(!state.hold_active(until));
        // Hold length is clamped, never years from one click.
        assert_eq!(state.hold_updates(0, 10_000), 90 * 86_400);
        state.hold_until_unix = Some(until);
        let decoded = StoreState::decode(&state.encode()).unwrap();
        assert_eq!(decoded, state);
        let policy = decoded.update_policy();
        assert_eq!(policy.pinned["com.crabbyfiles.files"], v("0.1.3"));
        assert_eq!(policy.skipped["com.crabbyfiles.files"], v("0.1.4"));
        assert_eq!(policy.hold_until_unix, Some(until));

        // Strict: duplicates and malformed policy lines fail closed.
        for bad in [
            "crabby-store-state v1\nchannel: stable\npinned: a|1.0.0\npinned: a|2.0.0\n",
            "crabby-store-state v1\nchannel: stable\nskipped: a|nope\n",
            "crabby-store-state v1\nchannel: stable\nhold-until-unix: 5\nhold-until-unix: 6\n",
            "crabby-store-state v1\nchannel: stable\nhold-until-unix: soon\n",
            "crabby-store-state v1\nchannel: stable\npinned: bad id|1.0.0\n",
        ] {
            assert!(StoreState::decode(bad).is_err(), "{bad}");
        }

        // Installing past a skip drops the dead skip, keeps the pin;
        // uninstall clears both so a reinstall starts unbound.
        state.record_install("com.crabbyfiles.files", v("0.1.5"), 200);
        assert!(state.skipped.is_empty());
        assert_eq!(state.pinned["com.crabbyfiles.files"], v("0.1.3"));
        state.skip_version("com.crabbyfiles.files", v("0.1.6"));
        state.record_uninstall("com.crabbyfiles.files");
        assert!(state.pinned.is_empty() && state.skipped.is_empty());
        assert_eq!(state.clear_update_policy(), 1); // the hold
        assert_eq!(state.clear_update_policy(), 0);
    }

    #[test]
    fn device_id_persists_strictly_and_buckets_the_wave() {
        // Pre-rollout state files load with no device id.
        let old =
            StoreState::decode("crabby-store-state v1\nchannel: stable\ninstalled: a|1.0.0\n")
                .unwrap();
        assert_eq!(old.device_id, None);

        let mut state = StoreState::default();
        let generated = state.ensure_device_id().to_string();
        assert!(valid_device_id(&generated), "{generated}");
        // Stable once ensured; a second device differs.
        assert_eq!(state.ensure_device_id(), generated);
        assert_ne!(generate_device_id(), generate_device_id());
        let decoded = StoreState::decode(&state.encode()).unwrap();
        assert_eq!(decoded.device_id.as_deref(), Some(generated.as_str()));
        assert_eq!(decoded.update_policy().device_id, generated);

        // Strict: duplicate or malformed ids fail closed rather
        // than silently re-bucketing the device mid-rollout.
        for bad in [
            "crabby-store-state v1\nchannel: stable\ndevice-id: demo-device-0001\ndevice-id: demo-device-0002\n",
            "crabby-store-state v1\nchannel: stable\ndevice-id: short\n",
            "crabby-store-state v1\nchannel: stable\ndevice-id: has space in it ok\n",
            "crabby-store-state v1\nchannel: stable\ndevice-id: under_score_id_0001\n",
        ] {
            assert!(StoreState::decode(bad).is_err(), "{bad}");
        }

        // The wave comes from the manifest, the bucket identity
        // from the state; clearing policy keeps the identity.
        state.device_id = Some("demo-device-0001".into());
        state.set_pin("com.crabbyfiles.files", v("0.1.3"));
        let manifest = crate::Manifest {
            channel: "stable".into(),
            generated_at: "2026-12-16T00:00:00Z".into(),
            expires_at: None,
            rollout_percent: Some(65),
            entries: Vec::new(),
        };
        let policy = state.update_policy_for_manifest(&manifest);
        assert_eq!(policy.rollout_percent, 65);
        assert_eq!(policy.device_id, "demo-device-0001");
        assert_eq!(state.clear_update_policy(), 1); // the pin
        assert_eq!(state.device_id.as_deref(), Some("demo-device-0001"));
    }

    #[test]
    fn v2_trailer_refuses_truncation_and_v1_legacy_still_loads() {
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 100);
        state.note_accepted_manifest(1_700_000_000);
        let encoded = state.encode();
        assert!(encoded.starts_with("crabby-store-state v2\n"), "{encoded}");
        assert!(encoded.contains("\nend: fnv1a64:"), "{encoded}");
        assert_eq!(StoreState::decode(&encoded).unwrap(), state);
        // Truncation at any point past the header refuses:
        // missing trailer, missing final LF, torn record.
        for cut in [
            encoded.len() - 1,
            encoded.len() - 10,
            encoded.find("\nend:").unwrap(),
            encoded.find("installed:").unwrap() + 5,
        ] {
            assert!(StoreState::decode(&encoded[..cut]).is_err(), "cut {cut}");
        }
        // Tampered record or checksum refuses.
        assert!(StoreState::decode(&encoded.replace("0.1.4", "0.1.5")).is_err());
        let bad_sum = format!(
            "{}end: fnv1a64:0000000000000000\n",
            &encoded[..encoded.find("end:").unwrap()]
        );
        assert!(StoreState::decode(&bad_sum).is_err());
        // A v2 header with v1 body (no trailer) is truncation,
        // not legacy.
        assert!(
            StoreState::decode("crabby-store-state v2\nchannel: stable\ninstalled: a|1.0.0\n")
                .is_err()
        );
        // Legacy v1 (no trailer) still loads, and re-encoding
        // upgrades it to v2.
        let legacy =
            StoreState::decode("crabby-store-state v1\nchannel: stable\ninstalled: a|1.0.0\n")
                .unwrap();
        assert_eq!(legacy.installed["a"], v("1.0.0"));
        assert!(legacy.encode().starts_with("crabby-store-state v2\n"));
        assert_eq!(StoreState::decode(&legacy.encode()).unwrap(), legacy);
    }

    #[test]
    fn decode_caps_history_distinct_apps_and_total_during_parse() {
        // Distinct history apps bounded like installed (1024).
        let mut text = String::from("crabby-store-state v1\nchannel: stable\n");
        for i in 0..1025 {
            text.push_str(&format!("history: com.example.app{i}|1.0.0|100|1\n"));
        }
        assert!(StoreState::decode(&text).is_err());
        // Total history records bounded (4096) even for one app.
        let mut text = String::from("crabby-store-state v1\nchannel: stable\n");
        for _ in 0..4097 {
            text.push_str("history: com.example.app|1.0.0|100|1\n");
        }
        assert!(StoreState::decode(&text).is_err());
        // Case-variant history app is a duplicate spelling.
        assert!(StoreState::decode(
            "crabby-store-state v1\nchannel: stable\nhistory: com.example.app|1.0.0|100|1\nhistory: COM.EXAMPLE.APP|1.0.0|100|1\n"
        )
        .is_err());
        // Same exact id repeating is the writer's shape.
        assert!(StoreState::decode(
            "crabby-store-state v1\nchannel: stable\nhistory: com.example.app|1.0.0|100|1\nhistory: com.example.app|1.0.1|200|0\n"
        )
        .is_ok());
    }

    #[test]
    fn decode_refuses_duplicate_or_overlong_per_app_history() {
        // VersionHistory::decode refuses duplicate versions
        // and over 64 records; decoding state one history
        // line at a time must not bypass either bound.
        assert!(StoreState::decode(
            "crabby-store-state v1\nchannel: stable\nhistory: com.example.app|1.0.0|100|1\nhistory: com.example.app|1.0.0|200|0\n"
        )
        .is_err());
        let mut text = String::from("crabby-store-state v1\nchannel: stable\n");
        for i in 0..65 {
            text.push_str(&format!("history: com.example.app|1.0.{i}|100|1\n"));
        }
        assert!(StoreState::decode(&text).is_err());
        // Exactly 64 distinct records is the writer's cap.
        let mut text = String::from("crabby-store-state v1\nchannel: stable\n");
        for i in 0..64 {
            text.push_str(&format!("history: com.example.app|1.0.{i}|100|1\n"));
        }
        assert!(StoreState::decode(&text).is_ok());
    }

    #[test]
    fn save_load_and_malformed_file_is_error_not_reset() {
        let dir = std::env::temp_dir().join(format!("crabby-store-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(load_state(&dir).unwrap(), None);
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.store", v("0.1.0"), 1);
        save_state(&dir, &state).unwrap();
        assert_eq!(load_state(&dir).unwrap(), Some(state));
        fs::write(state_path(&dir), "garbage").unwrap();
        assert!(load_state(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn decode_rejects_unsafe_ids_and_negative_epochs() {
        let bad_id = "crabby-store-state v1\nchannel: stable\ninstalled: ../evil|1.0.0\n";
        assert!(StoreState::decode(bad_id).is_err());
        let bad_epoch = "crabby-store-state v1\nchannel: stable\nlast-seen-manifest-epoch: -5\n";
        assert!(StoreState::decode(bad_epoch).is_err());
        let empty_channel = "crabby-store-state v1\nchannel: \n";
        assert!(StoreState::decode(empty_channel).is_err());
        assert!(valid_app_id("com.crabbyfiles.files"));
        assert!(!valid_app_id("com..files"));
    }

    #[test]
    fn journal_records_real_mutations_and_round_trips() {
        let mut state = StoreState::default();
        state.record_install("com.crabbyfiles.files", v("0.1.3"), 100);
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 200);
        state.record_install("com.crabbyfiles.files", v("0.1.4"), 300); // no-op, no entry
        state.set_pin_at("com.crabbyfiles.files", v("0.1.4"), 400);
        state.hold_updates(500, 7);
        state.record_rollback("com.crabbyfiles.files", v("0.1.3"), 600);
        state.record_uninstall_at("com.crabbyfiles.files", 700);
        let kinds: Vec<JournalKind> = state.journal.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            vec![
                JournalKind::Installed,
                JournalKind::Updated,
                JournalKind::Pinned,
                JournalKind::HoldSet,
                JournalKind::RolledBack,
                JournalKind::Uninstalled,
            ]
        );
        assert_eq!(state.journal[1].from_version, Some(v("0.1.3")));
        assert_eq!(state.journal_for("com.crabbyfiles.files").len(), 5);
        assert_eq!(state.journal_recent(2)[0].kind, JournalKind::Uninstalled);
        assert!(state.journal_summary().contains("6 recorded"));
        let back = StoreState::decode(&state.encode()).unwrap();
        assert_eq!(back.journal, state.journal);
        // Strict: unknown kind / bad epoch / oversized journal refuse.
        let bad = state
            .encode()
            .replace("journal: 100|installed", "journal: 100|exploded");
        assert!(StoreState::decode(&bad).is_err());
        let bad = state.encode().replace("journal: 100|", "journal: -5|");
        assert!(StoreState::decode(&bad).is_err());
        // Bounded: oldest dropped past the cap.
        let mut big = StoreState::default();
        for i in 0..(MAX_JOURNAL_ENTRIES + 10) {
            big.set_pin_at(
                "com.crabbyfiles.files",
                v(&format!("0.1.{}", i % 50 + 1)),
                1000 + i as i64,
            );
            big.clear_pin_at("com.crabbyfiles.files", 2000 + i as i64);
        }
        assert_eq!(big.journal.len(), MAX_JOURNAL_ENTRIES);
        // No-clock callers do not fabricate journal times.
        let mut quiet = StoreState::default();
        quiet.set_pin("com.crabbyfiles.files", v("0.1.3"));
        assert!(quiet.journal.is_empty());
    }
}

#[cfg(test)]
mod store3_tests {
    use super::*;
    #[test]
    fn case_variant_pin_across_maps_refused() {
        let bad = "crabby-store-state v1\nchannel: stable\ninstalled: com.example.app|1.0.0\npinned: Com.Example.App|1.0.0\n";
        assert!(StoreState::decode(bad).is_err());
        let ok = "crabby-store-state v1\nchannel: stable\ninstalled: com.example.app|1.0.0\npinned: com.example.app|1.0.0\n";
        assert!(StoreState::decode(ok).is_ok());
    }
}
