//! Windows System Restore / VSS + macOS Time Machine backends.
//!
//! Read-only enumeration only, matching this crate's safety posture:
//! nothing here creates, deletes or applies a restore point.
//!
//! - Windows: `vssadmin list shadows` (shadow copies, needs
//!   elevation) + `reagentc /info` (WinRE status).
//! - macOS: `tmutil destinationinfo`, `tmutil listbackups`
//!   (may need Full Disk Access), `tmutil status`.
//!
//! Parsers are pure and fixture-tested on Linux; execution is
//! cross-checked for `x86_64-pc-windows-gnu` / `aarch64-apple-darwin`
//! but **not yet run on real Windows/macOS hardware**. Permission
//! failures become `PermissionDenied` providers with the tool's own
//! words — never invented restore points.

use crate::{
    format_unix_utc, now_unix, redact_capped_head, sane_point_time, sanitize_text,
    unix_from_ymd_hms, RestorePoint, SnapshotKind,
};

/// Redact secrets BEFORE capping an excerpt/label: capping
/// first can leave the surviving prefix of a
/// `password=...`/userinfo value in the report and can hide
/// the key that would have triggered redaction.
fn redacted_capped(s: &str, cap_chars: usize) -> String {
    const MARKER: &str = "...[truncated]";
    // Bounded wide head only: redacting the whole input
    // first copied a fabricated multi-MB string whole
    // before the cap ever ran. `beyond` records that the
    // original continued past the cap even when redaction
    // shrinkage makes the output look complete.
    let (redacted, beyond) = redact_capped_head(s, cap_chars);
    // Sanitize before capping: escaping after the cap let
    // format-char expansion blow past it.
    let sanitized = sanitize_text(&redacted);
    if !beyond && sanitized.chars().count() <= cap_chars {
        return sanitized;
    }
    // Truncation is marked, never silent, and the marker
    // is reserved inside the cap so callers' length bound
    // still holds.
    if cap_chars == 0 {
        return String::new();
    }
    if cap_chars < MARKER.len() {
        return "\u{2026}".to_string();
    }
    let mut head: String = sanitized.chars().take(cap_chars - MARKER.len()).collect();
    // Never cut inside a sanitize escape (`\`, `\u`,
    // `\u{1b`): a severed escape reads as literal text
    // the original never contained.
    while let Some(pos) = head.rfind('\\') {
        let suffix = &head[pos + 1..];
        let incomplete = suffix.is_empty()
            || suffix == "u"
            || (suffix.starts_with("u{")
                && !suffix.ends_with('}')
                && suffix[2..].chars().all(|c| c.is_ascii_hexdigit()));
        if !incomplete {
            break;
        }
        head.truncate(pos);
    }
    format!("{head}{MARKER}")
}

/// A single tool-output line longer than this is not a field
/// line any of these tools prints; it is partial evidence,
/// refused before cloning/splitting it into field values.
const MAX_TOOL_LINE_BYTES: usize = 4096;

/// Cap parsed points: tool output is hostile-sized input.
const MAX_PARSED_POINTS: usize = 4096;
#[cfg(any(windows, target_os = "macos"))]
use crate::{Provider, ProviderKind, ProviderStatus};

// ---------- Windows parsers ----------

/// Parse a vssadmin creation time like "12/15/2026 10:00:00 AM"
/// (also accepts 24h and ISO-ish forms). Treated as UTC for sorting;
/// the label keeps the reported string.
pub fn parse_vss_creation_time(s: &str) -> Option<i64> {
    let s = s.trim();
    // ISO: 2026-12-15 10:00:00 (exact shape, exact length)
    if s.len() == 19 && s.as_bytes().get(4) == Some(&b'-') {
        if s.as_bytes().get(7) != Some(&b'-')
            || !matches!(s.as_bytes().get(10), Some(b' ') | Some(b'T'))
            || s.as_bytes().get(13) != Some(&b':')
            || s.as_bytes().get(16) != Some(&b':')
        {
            return None;
        }
        let num = |a: usize, b: usize| -> Option<i64> {
            let f = s.get(a..b)?;
            if f.bytes().all(|c| c.is_ascii_digit()) {
                f.parse().ok()
            } else {
                None
            }
        };
        return unix_from_ymd_hms(
            num(0, 4)?,
            num(5, 7)? as u32,
            num(8, 10)? as u32,
            num(11, 13)? as u32,
            num(14, 16)? as u32,
            num(17, 19)? as u32,
        );
    }
    // M/D/YYYY h:mm:ss AM|PM (extra tokens refuse)
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 2 && parts.len() != 3 {
        return None;
    }
    let (date, time) = (parts[0], parts[1]);
    let ampm = parts.get(2).copied().unwrap_or("");
    if !ampm.is_empty() && !ampm.eq_ignore_ascii_case("AM") && !ampm.eq_ignore_ascii_case("PM") {
        return None;
    }
    let dparts: Vec<&str> = date.split('/').collect();
    let tparts: Vec<&str> = time.split(':').collect();
    if dparts.len() != 3 || tparts.len() != 3 || dparts[2].len() != 4 {
        return None;
    }
    let num = |f: &str, min: usize, max: usize| -> Option<i64> {
        if f.len() >= min && f.len() <= max && f.bytes().all(|c| c.is_ascii_digit()) {
            f.parse().ok()
        } else {
            None
        }
    };
    let mo = num(dparts[0], 1, 2)? as u32;
    let d = num(dparts[1], 1, 2)? as u32;
    // Slash dates are locale-ordered: 05/12 is May 12 or
    // 5 Dec depending on the machine. Without locale
    // evidence an ambiguous date is unknown, never verified
    // as the M/D reading (the label keeps the raw string).
    if mo <= 12 && d <= 12 && mo != d {
        return None;
    }
    let y = num(dparts[2], 4, 4)?;
    let mut h = num(tparts[0], 1, 2)? as u32;
    let mi = num(tparts[1], 2, 2)? as u32;
    let sec = num(tparts[2], 2, 2)? as u32;
    if ampm.is_empty() {
        if h > 23 {
            return None;
        }
    } else {
        if !(1..=12).contains(&h) {
            return None;
        }
        if ampm.eq_ignore_ascii_case("PM") && h < 12 {
            h += 12;
        } else if ampm.eq_ignore_ascii_case("AM") && h == 12 {
            h = 0;
        }
    }
    unix_from_ymd_hms(y, mo, d, h, mi, sec)
}

fn is_guid(s: &str) -> bool {
    // The nil GUID is a placeholder, not an identity: a set,
    // copy, volume or destination claiming it binds to nothing.
    if s.bytes().all(|b| b == b'0' || b == b'-') {
        return false;
    }
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&groups)
            .all(|(len, g)| g.len() == *len && g.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// Parse `vssadmin list shadows`:
/// ```text
/// Contents of shadow copy set ID: {11111111-...}
///    Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM
///       Shadow Copy ID: {22222222-...}
///       Original Volume: (C:)\\?\Volume{...}\
///       Shadow Copy Volume: \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1
///       Originating Machine: DESKTOP-1
///       Service Machine: DESKTOP-1
///       Provider: 'Microsoft Software Shadow Copy provider 1.0'
///       Type: ClientAccessible
///       Attributes: Persistent, Client-accessible, No auto release, Differential
/// ```
/// Note: System Restore points are ClientAccessible shadow copies;
/// vssadmin does not expose the restore-point description, so the
/// label is the creation time + volume, not an invented name.
/// State for one `vssadmin list shadows` parse. A point is
/// `verified` only on a complete, canonical set block: a valid
/// set header GUID, a `Contained <n>` line whose count matches
/// the distinct copies listed, and per copy the full field
/// sequence vssadmin prints (original volume in exact
/// `(C:)\\?\Volume{GUID}\` form, shadow-copy volume, matching
/// originating/service machines, the Microsoft provider,
/// `Type: ClientAccessible`, and persistent client-accessible
/// attributes) with a sane creation time. Anything less is
/// listed unverified; duplicate shadow or set GUIDs poison
/// the earlier point too, not just the repeat.
struct VssParser {
    points: Vec<RestorePoint>,
    seen_id_index: std::collections::HashMap<String, usize>,
    set_guid_indices: std::collections::HashMap<String, Vec<usize>>,
    truncated: bool,
    partial: bool,
    // Current set.
    set_started: bool,
    set_guid: Option<String>,
    set_header_valid: bool,
    set_poison: bool,
    set_expected: Option<u32>,
    set_copies: usize,
    set_ids: std::collections::HashSet<String>,
    set_indices: Vec<usize>,
    contained_seen: bool,
    creation: Option<String>,
    creation_conflict: bool,
    // Current copy.
    copy_started: bool,
    copy_poison: bool,
    last_field: i32,
    shadow_id: Option<String>,
    original_volume: Option<String>,
    original_volume_guid: Option<String>,
    shadow_volume_ok: bool,
    originating: Option<String>,
    service: Option<String>,
    provider_ok: bool,
    kind: SnapshotKind,
    attributes_ok: bool,
    shadow_number: Option<String>,
    seen_shadow_numbers: std::collections::HashMap<String, usize>,
    listing_machine: Option<String>,
    drive_volumes: std::collections::HashMap<String, String>,
    volume_drives: std::collections::HashMap<String, String>,
    guid_roles: std::collections::HashMap<String, &'static str>,
    seen_no_copies: bool,
}

impl VssParser {
    fn new() -> Self {
        Self {
            points: Vec::new(),
            seen_id_index: std::collections::HashMap::new(),
            set_guid_indices: std::collections::HashMap::new(),
            truncated: false,
            partial: false,
            set_started: false,
            set_guid: None,
            set_header_valid: false,
            set_poison: false,
            set_expected: None,
            set_copies: 0,
            set_ids: std::collections::HashSet::new(),
            set_indices: Vec::new(),
            contained_seen: false,
            creation: None,
            creation_conflict: false,
            copy_started: false,
            copy_poison: false,
            last_field: -1,
            shadow_id: None,
            original_volume: None,
            original_volume_guid: None,
            shadow_volume_ok: false,
            originating: None,
            service: None,
            provider_ok: false,
            kind: SnapshotKind::Unknown,
            attributes_ok: false,
            shadow_number: None,
            seen_shadow_numbers: std::collections::HashMap::new(),
            listing_machine: None,
            drive_volumes: std::collections::HashMap::new(),
            volume_drives: std::collections::HashMap::new(),
            guid_roles: std::collections::HashMap::new(),
            seen_no_copies: false,
        }
    }

    fn reset_copy(&mut self) {
        self.copy_started = false;
        self.copy_poison = false;
        self.last_field = -1;
        self.shadow_id = None;
        self.original_volume = None;
        self.original_volume_guid = None;
        self.shadow_volume_ok = false;
        self.originating = None;
        self.service = None;
        self.provider_ok = false;
        self.kind = SnapshotKind::Unknown;
        self.attributes_ok = false;
        self.shadow_number = None;
    }

    fn reset_set(&mut self) {
        self.set_started = false;
        self.set_guid = None;
        self.set_header_valid = false;
        self.set_poison = false;
        self.set_expected = None;
        self.set_copies = 0;
        self.set_ids.clear();
        self.set_indices.clear();
        self.contained_seen = false;
        self.creation = None;
        self.creation_conflict = false;
        self.reset_copy();
    }

    /// Record a copy field in vssadmin's printed order;
    /// a duplicate or out-of-order field poisons the copy.
    fn field(&mut self, order: i32) -> bool {
        if !self.copy_started {
            self.partial = true;
        }
        let accepted = self.copy_started && order > self.last_field;
        if !accepted {
            // Duplicate/out-of-order: poison, and the first
            // value stands — a repeat must not overwrite the
            // volume/type already read.
            self.copy_poison = true;
            return false;
        }
        self.last_field = order;
        true
    }

    fn flush_copy(&mut self) {
        if !self.copy_started {
            return;
        }
        let Some(id) = self.shadow_id.clone().filter(|id| is_guid(id)) else {
            self.reset_copy();
            return;
        };
        let key = id.to_ascii_lowercase();
        if self.seen_id_index.contains_key(&key) {
            // Duplicate GUID: the earlier point is poisoned
            // too — the listing contradicts itself about which
            // copy this identity is.
            let first = self.seen_id_index[&key];
            self.points[first].verified = false;
            self.partial = true;
            self.set_poison = true;
            self.reset_copy();
            return;
        }
        if self.points.len() >= MAX_PARSED_POINTS {
            self.truncated = true;
            self.reset_copy();
            return;
        }
        let created_label: String =
            redacted_capped(self.creation.as_deref().unwrap_or("unknown time"), 64);
        let created_unix = self.creation.as_deref().and_then(parse_vss_creation_time);
        if self.creation.is_some() && created_unix.is_none() {
            // A creation time we cannot parse (ambiguous
            // locale date included) cannot date the inventory:
            // partial evidence, nothing verifies beside it.
            self.partial = true;
        }
        let machines_match = match (&self.originating, &self.service) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        // Duplicate shadow-device numbers: two copies cannot
        // both be HarddiskVolumeShadowCopyN; neither verifies.
        let duplicate_shadow_number = match &self.shadow_number {
            Some(n) => self.seen_shadow_numbers.contains_key(n),
            None => false,
        };
        if duplicate_shadow_number {
            self.partial = true;
            // Poison only the two copies sharing the number:
            // poisoning every earlier point made verdicts
            // depend on listing order.
            if let Some(n) = &self.shadow_number {
                if let Some(&first) = self.seen_shadow_numbers.get(n) {
                    self.points[first].verified = false;
                }
            }
        }
        // Listing-level identity: one vssadmin listing is
        // one machine, one volume GUID per drive letter,
        // and a GUID names one role. Contradictions poison
        // the whole listing (partial), order-independently.
        if let Some(machine) = &self.originating {
            let machine = machine.to_ascii_lowercase();
            match &self.listing_machine {
                None => self.listing_machine = Some(machine),
                Some(prev) if *prev != machine => self.partial = true,
                _ => {}
            }
        }
        if let (Some(drive), Some(guid)) = (&self.original_volume, &self.original_volume_guid) {
            let drive = drive.to_ascii_lowercase();
            let guid = guid.to_ascii_lowercase();
            match self.drive_volumes.get(&drive) {
                None => {
                    self.drive_volumes.insert(drive.clone(), guid.clone());
                }
                Some(prev) if *prev != guid => self.partial = true,
                _ => {}
            }
            match self.volume_drives.get(&guid) {
                None => {
                    self.volume_drives.insert(guid, drive);
                }
                Some(prev) if *prev != drive => self.partial = true,
                _ => {}
            }
        }
        for (guid, role) in [
            (self.set_guid.as_deref(), "set"),
            (Some(id.as_str()), "copy"),
            (self.original_volume_guid.as_deref(), "volume"),
        ] {
            if let Some(guid) = guid {
                let guid = guid.to_ascii_lowercase();
                match self.guid_roles.get(&guid) {
                    None => {
                        self.guid_roles.insert(guid, role);
                    }
                    Some(prev) if *prev != role => self.partial = true,
                    _ => {}
                }
            }
        }
        let verified = !duplicate_shadow_number
            && self.set_header_valid
            && !self.set_poison
            && !self.copy_poison
            && self.contained_seen
            && !self.creation_conflict
            && self.kind == SnapshotKind::System
            && self.original_volume.is_some()
            && self.shadow_volume_ok
            && self.provider_ok
            && self.attributes_ok
            && machines_match
            && created_unix
                .map(|t| sane_point_time(t, now_unix()))
                .unwrap_or(false);
        if let Some(n) = &self.shadow_number {
            self.seen_shadow_numbers
                .entry(n.clone())
                .or_insert(self.points.len());
        }
        self.seen_id_index.insert(key, self.points.len());
        self.set_indices.push(self.points.len());
        self.points.push(RestorePoint {
            id: format!("windows-restore:{id}"),
            provider_id: "windows-restore".into(),
            label: match &self.original_volume {
                Some(v) => format!("Shadow copy of {v} — {created_label}"),
                None => format!("Shadow copy — {created_label}"),
            },
            created_unix,
            created_label,
            kind: self.kind,
            size_bytes: None,
            description: "Read from vssadmin list shadows. Restore-point descriptions are not exposed by vssadmin; WinRE/System Restore is authoritative for applying.".into(),
            verified,
            tags: vec!["vss".into()],
        });
        self.reset_copy();
    }

    fn finalize_set(&mut self) {
        self.flush_copy();
        let count_ok = self
            .set_expected
            .map(|e| e as usize == self.set_copies)
            .unwrap_or(false);
        if !self.set_header_valid || self.set_poison || !count_ok || self.creation_conflict {
            for &i in &self.set_indices {
                self.points[i].verified = false;
            }
        }
        if !count_ok || self.creation_conflict {
            // The set declares copies the listing does not
            // show (or shows extra): the inventory is
            // truncated/contradictory, not a clean enumeration
            // of fewer points.
            self.partial = true;
        }
        if let Some(guid) = self.set_guid.take() {
            self.set_guid_indices
                .entry(guid)
                .or_default()
                .extend(self.set_indices.iter().copied());
        }
    }

    fn start_set(&mut self, guid: Option<String>) {
        if self.set_started {
            self.finalize_set();
        }
        self.reset_set();
        self.set_started = true;
        match guid {
            Some(guid) if is_guid(&guid) => {
                let key = guid.to_ascii_lowercase();
                if let Some(previous) = self.set_guid_indices.get(&key) {
                    // A repeated set GUID contradicts the
                    // earlier set's identity: poison both.
                    for &i in previous {
                        self.points[i].verified = false;
                    }
                    self.set_poison = true;
                }
                self.set_guid = Some(key);
                self.set_header_valid = true;
            }
            _ => {
                self.set_poison = true;
                self.partial = true;
            }
        }
    }
}

fn parse_braced_guid(rest: &str) -> Option<String> {
    let inner = rest.trim().strip_prefix('{')?.strip_suffix('}')?;
    is_guid(inner).then(|| inner.to_string())
}

/// Exact `(C:)\\?\Volume{GUID}\` original-volume shape.
fn parse_original_volume(rest: &str) -> Option<(String, String)> {
    let rest = rest.trim();
    let b = rest.as_bytes();
    if b.len() < 4 || b[0] != b'(' || !b[1].is_ascii_alphabetic() || b[2] != b':' || b[3] != b')' {
        return None;
    }
    let tail = &rest[4..];
    let guid = tail
        .strip_prefix(r"\\?\Volume{")
        .and_then(|t| t.strip_suffix(r"}\"))?;
    is_guid(guid).then(|| (rest[1..3].to_string(), guid.to_ascii_lowercase()))
}

fn shadow_volume_number(rest: &str) -> Option<String> {
    let rest = rest.trim();
    let num = rest
        .to_ascii_lowercase()
        .strip_prefix(r"\\?\globalroot\device\harddiskvolumeshadowcopy")?
        .to_string();
    (!num.is_empty()
        && num.len() <= 6
        && !num.starts_with('0')
        && num.bytes().all(|b| b.is_ascii_digit()))
    .then_some(num)
}

fn shadow_volume_ok(rest: &str) -> bool {
    let rest = rest.trim();
    let Some(num) = rest
        .to_ascii_lowercase()
        .strip_prefix(r"\\?\globalroot\device\harddiskvolumeshadowcopy")
        .map(str::to_string)
    else {
        return false;
    };
    !num.is_empty()
        && num.len() <= 6
        && !num.starts_with('0')
        && num.bytes().all(|b| b.is_ascii_digit())
}

fn machine_name_ok(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        && !value.starts_with(['-', '.'])
        && !value.ends_with(['-', '.'])
}

fn attributes_ok(rest: &str) -> bool {
    const KNOWN: [&str; 12] = [
        "Persistent",
        "Client-accessible",
        "No auto release",
        "Differential",
        "Exposed locally",
        "Exposed remotely",
        "No writers",
        "Transportable",
        "Autorecovered",
        "Plex",
        "Partial",
        "Hardware assisted",
    ];
    let tokens: Vec<&str> = rest.trim().split(", ").collect();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    tokens.iter().all(|t| KNOWN.contains(t) && seen.insert(t))
        // A Partial copy is incomplete by definition, and a
        // Transportable/remotely-exposed copy is not bound to
        // this machine: neither verifies as a local restore
        // point, however complete the rest looks.
        && !seen.contains("Partial")
        && !seen.contains("Transportable")
        && !seen.contains("Exposed remotely")
        && seen.contains("Persistent")
        && seen.contains("Client-accessible")
        && seen.contains("No auto release")
}

pub fn parse_vssadmin_shadows(text: &str) -> Vec<RestorePoint> {
    parse_vssadmin_shadows_report(text).0
}

/// Points plus whether the listing was partial/garbage:
/// success-with-garbage must not read as a clean empty
/// inventory ("Enumerated 0", no note).
pub fn parse_vssadmin_shadows_report(text: &str) -> (Vec<RestorePoint>, bool) {
    let mut parser = VssParser::new();
    if text.starts_with('\u{feff}') {
        parser.partial = true;
        parser.truncated = true;
    }
    if text.contains('\0') {
        // Embedded NUL: the output was truncated or is not
        // tool text at all; nothing in it verifies.
        parser.truncated = true;
    }
    for (n, raw_line) in text.lines().enumerate() {
        if n >= 65_536 {
            // Past the scan cap the inventory is partial: a
            // duplicate or contradiction could hide there, so
            // nothing already read stays verified.
            parser.truncated = true;
            break;
        }
        if raw_line.len() > MAX_TOOL_LINE_BYTES {
            parser.partial = true;
            parser.truncated = true;
            if parser.set_started {
                parser.set_poison = true;
            }
            if parser.copy_started {
                parser.copy_poison = true;
            }
            continue;
        }
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Contents of shadow copy set ID:") {
            parser.start_set(parse_braced_guid(rest));
            continue;
        }
        // "Contained <n> shadow copies at creation time: <t>":
        // n is a plain positive count, not free text.
        let contained = line
            .strip_prefix("Contained ")
            .and_then(|r| r.split_once(" shadow copies at creation time:"));
        if let Some((count, rest)) = contained {
            let declared = (!count.is_empty()
                && !(count.len() > 1 && count.starts_with('0'))
                && count.len() <= 6
                && count.bytes().all(|b| b.is_ascii_digit()))
            .then(|| count.parse::<u32>().ok())
            .flatten()
            .filter(|n| *n >= 1);
            if parser.copy_started || parser.set_copies > 0 {
                // A creation line after copies began is a new
                // set without its header: listed, never verified.
                parser.finalize_set();
                parser.reset_set();
                parser.set_started = true;
                parser.set_poison = true;
            }
            if !parser.set_started {
                parser.set_started = true;
                parser.set_poison = true;
                parser.partial = true;
            }
            if parser.contained_seen {
                // Repeated creation header: conflicting set
                // evidence, the time verifies nothing.
                parser.set_poison = true;
                parser.creation = None;
                parser.creation_conflict = true;
            } else {
                parser.contained_seen = true;
                match declared {
                    Some(n) => {
                        parser.set_expected = Some(n);
                        parser.creation = Some(rest.trim().to_string());
                    }
                    None => {
                        parser.set_poison = true;
                    }
                }
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("Shadow Copy ID:") {
            parser.flush_copy();
            if !parser.set_started {
                parser.set_started = true;
                parser.set_poison = true;
            }
            parser.copy_started = true;
            parser.last_field = 0;
            parser.shadow_id = parse_braced_guid(rest);
            // Declared set count must be satisfied by distinct
            // valid GUIDs: duplicate/invalid ID lines are
            // inconsistent set evidence, not copies.
            match parser.shadow_id.clone() {
                Some(id) if parser.set_ids.insert(id.to_ascii_lowercase()) => {
                    parser.set_copies += 1;
                    if parser
                        .set_guid
                        .as_deref()
                        .is_some_and(|g| g.eq_ignore_ascii_case(&id))
                    {
                        parser.copy_poison = true;
                    }
                }
                _ => {
                    parser.set_poison = true;
                    parser.partial = true;
                }
            }
            continue;
        }
        // Per-copy fields, in printed order.
        let field = [
            ("Original Volume:", 1),
            ("Shadow Copy Volume:", 2),
            ("Originating Machine:", 3),
            ("Service Machine:", 4),
            ("Provider:", 5),
            ("Type:", 6),
            ("Attributes:", 7),
        ]
        .iter()
        .find_map(|(prefix, order)| line.strip_prefix(prefix).map(|rest| (*order, rest)));
        if let Some((order, rest)) = field {
            if !parser.field(order) {
                continue;
            }
            match order {
                1 => match parse_original_volume(rest) {
                    Some((drive, guid)) => {
                        // Cross-role GUID collision: the volume
                        // cannot be its own shadow copy or set.
                        if parser
                            .shadow_id
                            .as_deref()
                            .is_some_and(|id| id.eq_ignore_ascii_case(&guid))
                            || parser
                                .set_guid
                                .as_deref()
                                .is_some_and(|g| g.eq_ignore_ascii_case(&guid))
                        {
                            parser.copy_poison = true;
                        }
                        parser.original_volume = Some(drive);
                        parser.original_volume_guid = Some(guid);
                    }
                    None => parser.copy_poison = true,
                },
                2 => {
                    parser.shadow_volume_ok = shadow_volume_ok(rest);
                    parser.shadow_number = shadow_volume_number(rest);
                }
                3 => {
                    let v = rest.trim();
                    parser.originating = machine_name_ok(v).then(|| v.to_string());
                }
                4 => {
                    let v = rest.trim();
                    parser.service = machine_name_ok(v).then(|| v.to_string());
                }
                5 => {
                    parser.provider_ok =
                        rest.trim() == "'Microsoft Software Shadow Copy provider 1.0'";
                }
                6 => {
                    parser.kind = if rest.trim() == "ClientAccessible" {
                        SnapshotKind::System
                    } else {
                        SnapshotKind::Unknown
                    };
                }
                _ => parser.attributes_ok = attributes_ok(rest),
            }
            continue;
        }
        // Unknown non-empty line: only vssadmin's own banner
        // (and its no-copies sentence) may precede the first
        // set. Anything else — an error banner above a
        // complete-looking set included — is partial evidence,
        // and inside a set it poisons the set.
        if line == "No shadow copies found." {
            parser.seen_no_copies = true;
        }
        let banner = (line.starts_with("vssadmin 1.")
            && !line.to_ascii_lowercase().contains("error"))
            || line.starts_with("(C) Copyright (C)")
            || line == "No shadow copies found.";
        if parser.set_started {
            parser.set_poison = true;
            parser.partial = true;
            if parser.copy_started {
                parser.copy_poison = true;
            }
        } else if !banner {
            parser.partial = true;
            parser.truncated = true;
        }
    }
    if parser.set_started {
        parser.finalize_set();
    } else {
        parser.flush_copy();
    }
    // "No shadow copies found" beside a complete set is
    // contradictory evidence, not a banner.
    if parser.seen_no_copies && !parser.points.is_empty() {
        parser.partial = true;
    }
    if parser.points.is_empty()
        && !parser.seen_no_copies
        && text.lines().any(|l| !l.trim().is_empty())
    {
        // Banner-only (or otherwise content-free) output is a
        // truncated listing: only the explicit no-copies
        // sentence proves a clean zero.
        parser.partial = true;
    }
    if parser.truncated || parser.partial {
        for point in &mut parser.points {
            point.verified = false;
        }
    }
    let partial = parser.truncated || parser.partial;
    (parser.points, partial)
}

#[derive(Clone, Default, PartialEq)]
pub struct ReagentcInfo {
    pub winre_enabled: Option<bool>,
    pub winre_location: Option<String>,
    /// Output exceeded the scan cap (or carried a NUL): the
    /// fields are unknown, not a clean enabled/disabled read
    /// from a truncated prefix.
    pub partial: bool,
}

impl std::fmt::Debug for ReagentcInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReagentcInfo")
            .field("winre_enabled", &self.winre_enabled)
            .field(
                "winre_location",
                &self
                    .winre_location
                    .as_deref()
                    .map(|l| redacted_capped(l, 256)),
            )
            .field("partial", &self.partial)
            .finish()
    }
}

/// Parse `reagentc /info`:
/// ```text
/// Windows Recovery Environment (Windows RE) and system reset configuration
///     Windows RE status:         Enabled
///     Windows RE location:       \\?\GLOBALROOT\device\harddisk0\partition4\Recovery\WindowsRE
/// ```
pub fn parse_reagentc_info(text: &str) -> ReagentcInfo {
    let mut info = ReagentcInfo::default();
    let mut seen_status = false;
    let mut seen_location = false;
    let mut seen_ancillary: Vec<&str> = Vec::new();
    let mut seen_header = false;
    let mut seen_information = false;
    if text.contains('\0') {
        info.partial = true;
    }
    for (n, line) in text.lines().enumerate() {
        if n >= 4096 {
            info.partial = true;
            break;
        }
        if line.len() > MAX_TOOL_LINE_BYTES {
            info.partial = true;
            continue;
        }
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Windows RE status:") {
            let v = rest.trim().to_ascii_lowercase();
            let parsed = match v.as_str() {
                "enabled" => Some(true),
                "disabled" => Some(false),
                _ => None,
            };
            if parsed.is_none() {
                // Recognized key, unparseable value: unknown
                // state, not a clean omission beside Available.
                info.partial = true;
            }
            if seen_status {
                info.partial = true;
            }
            if seen_status && info.winre_enabled != parsed {
                info.winre_enabled = None;
                info.partial = true;
            } else if !seen_status {
                info.winre_enabled = parsed;
            }
            seen_status = true;
        } else if let Some(rest) = line.strip_prefix("Windows RE location:") {
            let v = rest.trim();
            // A WinRE location ends in Recovery\\WindowsRE; any
            // other path is not a recovery store to report.
            let lower = v.to_ascii_lowercase();
            let vb = v.as_bytes();
            // Local stores only: a drive path or the
            // \\?\GLOBALROOT / \\?\Volume device forms reagentc
            // prints. A UNC/network location (\\server\share or
            // \\?\UNC\...) is not a local WinRE store, however
            // well-formed its tail looks.
            // Body after the recognised prefix: every component
            // must be a real Windows component (non-empty, no
            // ADS colon or invalid chars, no trailing dot/space
            // Windows would strip). \\?\Volume{...} needs a
            // GUID inside the braces, separator right after.
            let body: Option<&str> = if vb.len() >= 3
                && vb[0].is_ascii_alphabetic()
                && vb[1] == b':'
                && (vb[2] == b'\\' || vb[2] == b'/')
            {
                Some(&v[3..])
            } else if lower.starts_with("\\\\?\\globalroot\\") {
                Some(&v["\\\\?\\globalroot\\".len()..])
            } else if lower.starts_with("\\\\?\\volume{") {
                let guid_start = "\\\\?\\volume{".len();
                v[guid_start..].split_once('}').and_then(|(guid, rest)| {
                    (is_guid(guid) && (rest.starts_with('\\') || rest.starts_with('/')))
                        .then_some(&rest[1..])
                })
            } else {
                None
            };
            let body_ok = body.is_some_and(|body| {
                !body.is_empty()
                    && body.split(['\\', '/']).all(|part| {
                        !part.is_empty()
                            && part != "."
                            && part != ".."
                            && !part.ends_with(['.', ' '])
                            && !part.contains([':', '<', '>', '"', '|', '?', '*'])
                            && !matches!(
                                part.split('.').next().unwrap_or("").to_ascii_uppercase().as_str(),
                                "CON" | "PRN" | "AUX" | "NUL" | "COM1" | "COM2" | "COM3"
                                    | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
                                    | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6"
                                    | "LPT7" | "LPT8" | "LPT9"
                            )
                    })
                    // GLOBALROOT form must name a real device:
                    // \\?\GLOBALROOT\device\harddiskN\partitionM\...
                    // (or harddiskvolumeN), not an arbitrary
                    // \evil\Recovery\WindowsRE tail.
                    && (!lower.starts_with("\\\\?\\globalroot\\")
                        || {
                            let rest = &lower["\\\\?\\globalroot\\".len()..];
                            let parts: Vec<&str> = rest.split(['\\', '/']).collect();
                            parts.len() >= 3
                                && parts[0] == "device"
                                && ((parts[1].starts_with("harddisk")
                                    && parts[1][8..].bytes().all(|b| b.is_ascii_digit())
                                    && parts[1].len() > 8
                                    && parts[2].starts_with("partition")
                                    && parts[2][9..].bytes().all(|b| b.is_ascii_digit())
                                    && parts[2].len() > 9)
                                    || (parts[1].starts_with("harddiskvolume")
                                        && parts[1][14..].bytes().all(|b| b.is_ascii_digit())
                                        && parts[1].len() > 14))
                        })
            });
            let parsed = if body_ok
                && v.len() <= 512
                && !v
                    .chars()
                    .any(|c| c.is_control() || crate::is_format_char(c))
                && (lower.ends_with("\\recovery\\windowsre")
                    || lower.ends_with("/recovery/windowsre"))
            {
                Some(v.to_string())
            } else {
                None
            };
            if parsed.is_none() && !v.is_empty() {
                info.partial = true;
            }
            if seen_location || !seen_status {
                info.partial = true;
            }
            if seen_location && info.winre_location != parsed {
                info.winre_location = None;
                info.partial = true;
            } else if !seen_location {
                info.winre_location = parsed;
            }
            seen_location = true;
        } else if !line.is_empty() {
            // Ancillary lines are validated, not waved through:
            // BCD id is a braced GUID, image locations are
            // local paths, indexes are numbers, no duplicates.
            let ancillary = [
                "Boot Configuration Data (BCD) identifier:",
                "Recovery image location:",
                "Recovery image index:",
                "Custom image location:",
                "Custom image index:",
            ]
            .iter()
            .find(|prefix| line.starts_with(**prefix));
            match ancillary {
                Some(prefix) => {
                    if seen_ancillary.contains(prefix) {
                        info.partial = true;
                    }
                    seen_ancillary.push(prefix);
                    let v = line[prefix.len()..].trim();
                    let ok = if prefix.contains("identifier") {
                        parse_braced_guid(v).is_some()
                    } else if prefix.contains("index") {
                        !v.is_empty() && v.len() <= 6 && v.bytes().all(|b| b.is_ascii_digit())
                    } else {
                        // Local drive path only: `C:\...` with
                        // real components — no drive-relative
                        // `C:evil`, traversal, ADS colon, or
                        // control/format characters.
                        v.is_empty()
                            || (v.len() >= 3
                                && v.len() <= 512
                                && v.as_bytes()[0].is_ascii_alphabetic()
                                && v.as_bytes()[1] == b':'
                                && matches!(v.as_bytes()[2], b'\\' | b'/')
                                && !v
                                    .chars()
                                    .any(|c| c.is_control() || crate::is_format_char(c))
                                && v[3..].split(['\\', '/']).all(|part| {
                                    !part.is_empty()
                                        && part != "."
                                        && part != ".."
                                        && !part.ends_with(['.', ' '])
                                        && !part.starts_with(' ')
                                        && !part.contains([':', '<', '>', '"', '|', '?', '*'])
                                }))
                    };
                    if !ok {
                        info.partial = true;
                    }
                }
                None => {
                    if line
                        == "Windows Recovery Environment (Windows RE) and system reset configuration"
                    {
                        if seen_header {
                            info.partial = true;
                        }
                        seen_header = true;
                    } else if line == "Information:" {
                        if seen_information {
                            info.partial = true;
                        }
                        seen_information = true;
                    } else {
                        info.partial = true;
                    }
                }
            }
        }
    }
    if info.winre_enabled == Some(true) && info.winre_location.is_none() {
        // Enabled with no valid store location is unknown.
        info.partial = true;
    }
    if (!seen_status || !seen_location) && text.lines().any(|l| !l.trim().is_empty()) {
        // A fragment (status-only, location-only, or
        // garbage) is unknown: reagentc /info always prints
        // both lines, so one alone is not its evidence.
        info.partial = true;
    }
    if text.starts_with('\u{feff}') {
        info.partial = true;
    }
    if info.partial {
        // Truncated/conflicting output proves neither state.
        info.winre_enabled = None;
        info.winre_location = None;
    }
    info
}

// ---------- macOS tmutil parsers ----------

#[derive(Clone, Default, PartialEq)]
pub struct TmDestination {
    pub name: Option<String>,
    pub kind: Option<String>,
    pub mount_point: Option<String>,
    pub id: Option<String>,
    pub configured: bool,
    /// Output was truncated, or the no-destination sentinel
    /// appeared beside other content: destination state is
    /// unknown, not a clean "none configured".
    pub partial: bool,
}

impl std::fmt::Debug for TmDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Fields keep the exact identity; only rendering is
        // redacted/capped (a volume name can carry
        // `password=...`).
        f.debug_struct("TmDestination")
            .field(
                "name",
                &self.name.as_deref().map(|n| redacted_capped(n, 128)),
            )
            .field(
                "kind",
                &self.kind.as_deref().map(|k| redacted_capped(k, 64)),
            )
            .field(
                "mount_point",
                &self.mount_point.as_deref().map(|m| redacted_capped(m, 256)),
            )
            .field("id", &self.id.as_deref().map(|i| redacted_capped(i, 128)))
            .field("configured", &self.configured)
            .field("partial", &self.partial)
            .finish()
    }
}

/// Parse `tmutil destinationinfo`:
/// ```text
/// ====================================================
/// Name          : Backup
/// Kind          : Local
/// Mount Point   : /Volumes/Backup
/// ID            : 12345678-1234-1234-1234-1234567890AB
/// ```
/// or "No destinations configured".
pub fn parse_tmutil_destinationinfo(text: &str) -> TmDestination {
    // The no-destination sentinel is a whole-output verdict:
    // tmutil prints it alone. The same line beside a
    // destination block is conflicting evidence (partial /
    // unknown), never a clean "none configured" that erases
    // the block — nor may a block erase the sentinel.
    let whole = text.trim();
    if whole.eq_ignore_ascii_case("No destinations configured.")
        || whole.eq_ignore_ascii_case("No destinations configured")
    {
        return TmDestination::default();
    }
    let mut partial = text.contains('\0');
    // tmutil prints one banner-separated block per destination.
    // Fields are never assembled across blocks: complementary
    // partial blocks are not one destination. The first
    // complete coherent block is reported whole.
    let mut blocks: Vec<Vec<&str>> = vec![Vec::new()];
    for (n, line) in text.lines().enumerate() {
        if n >= 4096 {
            // Truncated inventory: a later block could
            // contradict the first, so nothing is configured
            // on a prefix read.
            partial = true;
            break;
        }
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("No destinations configured.")
            || trimmed.eq_ignore_ascii_case("No destinations configured")
        {
            partial = true;
            blocks.last_mut().unwrap().push(line);
        } else if trimmed.len() >= 20 && trimmed.bytes().all(|b| b == b'=') {
            blocks.push(Vec::new());
        } else {
            blocks.last_mut().unwrap().push(line);
        }
    }
    let mut first: Option<TmDestination> = None;
    let mut configured_blocks = 0usize;
    let mut extra_block = false;
    for block in &blocks {
        let mut dest = parse_tm_destination_block(block);
        if partial {
            dest.configured = false;
            dest.partial = true;
        }
        if dest.configured {
            configured_blocks += 1;
            if configured_blocks > 1 {
                // Multiple destinations: silently reporting
                // the first omits the rest; state is partial
                // until every destination is represented, and
                // no single destination's identity is retained
                // for a caller to bind backups to.
                return TmDestination {
                    partial: true,
                    ..TmDestination::default()
                };
            }
            if first.is_some() {
                extra_block = true;
            }
            first = Some(dest);
            continue;
        }
        if dest.name.is_some()
            || dest.kind.is_some()
            || dest.mount_point.is_some()
            || dest.id.is_some()
            || dest.partial
        {
            // A partial/stray block beside a complete one is
            // another destination's evidence: dropping it
            // presented one destination as the whole state.
            if first.is_some() {
                extra_block = true;
            } else {
                first = Some(dest);
            }
        }
    }
    let mut dest = first.unwrap_or_default();
    if extra_block {
        dest.configured = false;
        dest.partial = true;
    }
    if partial {
        dest.configured = false;
        dest.partial = true;
    }
    if !dest.configured && !dest.partial && text.lines().any(|l| !l.trim().is_empty()) {
        // Non-empty garbage with no recognized destination is
        // unknown, not "none configured".
        dest.partial = true;
    }
    if text.starts_with('\u{feff}') {
        dest.configured = false;
        dest.partial = true;
    }
    if dest.partial {
        // Partial/conflicting output proves no destination
        // identity (same posture as reagentc/status clearing
        // their fields): retaining name/mount/id invited a
        // caller to bind backups to an unproven destination.
        dest.configured = false;
        dest.name = None;
        dest.kind = None;
        dest.mount_point = None;
        dest.id = None;
    }
    dest
}

fn parse_tm_destination_block(lines: &[&str]) -> TmDestination {
    let mut dest = TmDestination::default();
    let mut ambiguous = false;
    let mut last_field = -1i32;
    let mut url_seen = false;
    let mut url_ok = false;
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        if line.len() > MAX_TOOL_LINE_BYTES {
            ambiguous = true;
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            // A non-field line inside a block is not tmutil's
            // layout; it poisons the block it sits in.
            ambiguous = true;
            continue;
        };
        let value = value.trim();
        // Fields in tmutil's printed order; a duplicate or
        // out-of-order field is conflicting evidence.
        let (order, slot) = match key.trim() {
            "Name" => (0, &mut dest.name),
            "Kind" => (1, &mut dest.kind),
            "URL" => {
                url_seen = true;
                // Host-bearing URL only: smb:// with no host
                // names no server, however well-formed.
                let host = value
                    .strip_prefix("smb://")
                    .or_else(|| value.strip_prefix("afp://"))
                    .map(|rest| rest.split('/').next().unwrap_or(""))
                    .unwrap_or("");
                let has_userinfo = host.contains('@');
                let host = host.rsplit('@').next().unwrap_or("");
                let (hostname, port_ok) = match host.rsplit_once(':') {
                    Some((h, port)) => (
                        h,
                        !port.is_empty()
                            && port.bytes().all(|b| b.is_ascii_digit())
                            && port.parse::<u32>().is_ok_and(|n| n >= 1 && n <= 65535),
                    ),
                    None => (host, true),
                };
                url_ok = !has_userinfo
                    && port_ok
                    && !hostname.is_empty()
                    && !hostname.ends_with(['.', '-'])
                    && !hostname.contains("..")
                    && hostname
                        .split('.')
                        .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'))
                    && host.len() <= 255
                    && !host.starts_with(['.', '-'])
                    && host.bytes().all(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':')
                    });
                if value.is_empty()
                    || value.len() > 512
                    || !url_ok
                    || value
                        .chars()
                        .any(|c| c.is_control() || c == ' ' || crate::is_format_char(c))
                {
                    ambiguous = true;
                }
                if last_field >= 2 {
                    ambiguous = true;
                }
                last_field = 2;
                continue;
            }
            "Mount Point" => (3, &mut dest.mount_point),
            "ID" => (4, &mut dest.id),
            _ => {
                ambiguous = true;
                continue;
            }
        };
        if order <= last_field {
            ambiguous = true;
            continue;
        }
        last_field = order;
        // An invalid value for a known key is conflicting
        // evidence, not a line to skip: skipping it left a
        // complete block configured beside its own duplicate.
        if value.is_empty()
            || value.len() > 512
            || value
                .chars()
                .any(|c| c.is_control() || crate::is_format_char(c))
        {
            ambiguous = true;
            continue;
        }
        *slot = Some(value.to_string());
    }
    if url_seen && dest.kind.as_deref() == Some("Local") {
        ambiguous = true;
    }
    if dest.kind.as_deref() == Some("Network") && !(url_seen && url_ok) {
        ambiguous = true;
    }
    // Configured needs the whole identity tmutil prints: a
    // volume name, an exact Kind, a /Volumes mount point and
    // a GUID-shaped ID, in order, with nothing else in the
    // block. A partial block assembled from stray lines is
    // not a destination.
    dest.configured = !ambiguous
        && dest
            .name
            .as_deref()
            .map(|n| {
                !n.contains(['/', ':'])
                    && n != "."
                    && n != ".."
                    && !n.starts_with('.')
                    && !n.ends_with(['.', ' '])
                    && !n.starts_with(' ')
            })
            .unwrap_or(false)
        && matches!(dest.kind.as_deref(), Some("Local") | Some("Network"))
        && dest
            .mount_point
            .as_deref()
            .map(|m| {
                m.starts_with("/Volumes/")
                    && m.split('/').count() == 3
                    && m.len() > "/Volumes/".len()
                    && !m.ends_with('/')
                    && m.split('/').skip(1).all(|part| {
                        !part.is_empty()
                            && part != "."
                            && part != ".."
                            && !part.starts_with('.')
                            && !part.contains(':')
                            && part.len() <= 255
                            && !part.ends_with(['.', ' '])
                            && !part.starts_with(' ')
                    })
                    // Name bound to mount: /Volumes/<Name>, or
                    // the collision suffix /Volumes/<Name> N.
                    && dest.name.as_deref().is_some_and(|n| {
                        let base = m.rsplit('/').next().unwrap_or("");
                        base == n
                            || base
                                .strip_prefix(n)
                                .and_then(|rest| rest.strip_prefix(' '))
                                .is_some_and(|num| {
                                    !num.is_empty()
                                        && num.len() <= 3
                                        && num.bytes().all(|b| b.is_ascii_digit())
                                })
                    })
            })
            .unwrap_or(false)
        && dest.id.as_deref().map(is_guid).unwrap_or(false);
    dest.partial = ambiguous || (url_seen && dest.kind.is_none());
    dest
}

/// Parse `tmutil listbackups` paths, e.g.
/// `/Volumes/Backup/Backups.backupdb/MyMac/2026-12-15-101500` or
/// newer APFS form `.../2026-12-15-101500.backup`.
pub fn parse_tmutil_listbackups(text: &str) -> Vec<RestorePoint> {
    parse_tmutil_listbackups_report(text).0
}

/// Points plus partial flag: garbage output is not a clean
/// empty inventory.
pub fn parse_tmutil_listbackups_report(text: &str) -> (Vec<RestorePoint>, bool) {
    parse_tmutil_listbackups_for(text, None)
}

/// Backups bound to the configured destination mount: paths
/// under any other /Volumes disk are not this destination's
/// backups, however well-formed.
pub(crate) fn parse_tmutil_listbackups_for(
    text: &str,
    mount_point: Option<&str>,
) -> (Vec<RestorePoint>, bool) {
    let mut points = Vec::new();
    // Bounded scan like every sibling parser: unbounded junk
    // lines must not be scanned (with per-line dedup work)
    // hunting for points. Past the caps the inventory is
    // partial, so nothing read stays verified — a truncated
    // listing must not present as a complete, clean one.
    let mut truncated = text.contains('\0') || text.starts_with('\u{feff}');
    let mut seen_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (n, line) in text.lines().enumerate() {
        if n >= 65_536 {
            truncated = true;
            break;
        }
        let path = line.trim();
        if path.is_empty() {
            continue;
        }
        if path.len() > 1024 {
            truncated = true;
            continue;
        }
        if points.len() >= MAX_PARSED_POINTS {
            truncated = true;
            break;
        }
        // Exact Time Machine layouts only, bound to the
        // destination mount when known:
        //   <mount>/<stamp>.backup                     (APFS)
        //   <mount>/Backups.backupdb/<machine>/<stamp> (legacy)
        // A timestamped leaf at any other depth, under a
        // hidden volume, or outside /Volumes is not a backup,
        // however well-formed its leaf looks.
        let Some(stamp) = tm_backup_stamp(path, mount_point) else {
            // A non-empty line that is not a backup path is
            // unrecognized output: the listing is partial,
            // not a clean empty/complete inventory.
            truncated = true;
            continue;
        };
        // APFS/Time Machine volumes are case- and
        // normalization-insensitive by default: a case- or
        // accent-variant spelling is the same backup, not a
        // second verified point.
        let alias_key = crate::snapshot_plan::path_alias_key(path);
        if seen_paths.contains(&alias_key) {
            truncated = true;
            continue;
        }
        // YYYY-MM-DD-HHMMSS, exact widths, ASCII digits only
        // (byte-length slicing of multibyte input would panic).
        let created_unix = (|| {
            let parts: Vec<&str> = stamp.split('-').collect();
            if parts.len() != 4 {
                return None;
            }
            let num = |f: &str, w: usize| -> Option<i64> {
                if f.len() == w && f.bytes().all(|b| b.is_ascii_digit()) {
                    f.parse().ok()
                } else {
                    None
                }
            };
            let hms = parts[3];
            if hms.len() != 6 || !hms.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            unix_from_ymd_hms(
                num(parts[0], 4)?,
                num(parts[1], 2)? as u32,
                num(parts[2], 2)? as u32,
                num(&hms[0..2], 2)? as u32,
                num(&hms[2..4], 2)? as u32,
                num(&hms[4..6], 2)? as u32,
            )
        })();
        let Some(created) = created_unix else {
            truncated = true;
            continue;
        };
        let verified = sane_point_time(created, now_unix());
        seen_paths.insert(alias_key);
        points.push(RestorePoint {
            id: format!("time-machine:{path}"),
            provider_id: "time-machine".into(),
            label: format!("Time Machine backup {}", format_unix_utc(created)),
            created_unix,
            created_label: stamp.to_string(),
            kind: SnapshotKind::Scheduled,
            size_bytes: None,
            description: "Read from tmutil listbackups. Restore via macOS Recovery / Migration Assistant; the backup disk is authoritative.".into(),
            verified,
            tags: vec!["time-machine".into()],
        });
    }
    if truncated {
        for point in &mut points {
            point.verified = false;
        }
    }
    (points, truncated)
}

/// The timestamp leaf of a path in exact Time Machine layout
/// (see above), or `None` for any other shape.
fn tm_backup_stamp<'a>(path: &'a str, mount_point: Option<&str>) -> Option<&'a str> {
    if path
        .chars()
        .any(|c| c.is_control() || crate::is_format_char(c))
    {
        return None;
    }
    let component_ok = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part.len() <= 255
            && !part.ends_with(['.', ' '])
            && !part.starts_with(' ')
            // `:` is the legacy Mac separator (Finder swaps it
            // with `/`) and `\` is no POSIX separator at all:
            // a component carrying either is not a stable
            // backup identity.
            && !part.contains([':', '\\'])
    };
    // Components below the destination mount (or below
    // /Volumes/<volume> when no mount is known).
    let rest: Vec<&str> = match mount_point {
        Some(mount) => path
            .strip_prefix(mount)?
            .strip_prefix('/')?
            .split('/')
            .collect(),
        None => {
            let parts: Vec<&str> = path.split('/').collect();
            if parts.len() < 4 || parts[0] != "" || parts[1] != "Volumes" {
                return None;
            }
            // A hidden volume (/.timemachine internals) is
            // not a destination mount tmutil reports.
            if parts[2].starts_with('.') || !component_ok(parts[2]) {
                return None;
            }
            parts[3..].to_vec()
        }
    };
    if !rest.iter().all(|part| component_ok(part)) {
        return None;
    }
    match rest.as_slice() {
        // APFS: <stamp>.backup directly under the mount.
        [leaf] => leaf.strip_suffix(".backup"),
        // Legacy: Backups.backupdb/<machine>/<stamp>[.backup].
        ["Backups.backupdb", machine, leaf]
            if *machine != "Backups.backupdb" && !machine.starts_with('.') =>
        {
            Some(leaf.strip_suffix(".backup").unwrap_or(leaf))
        }
        _ => None,
    }
}

#[derive(Clone, Default, PartialEq)]
pub struct TmStatus {
    pub running: Option<bool>,
    pub percent: Option<f64>,
    /// Destination identity the status names, when printed:
    /// a running backup for another destination must not
    /// be attributed to the configured one.
    pub destination_id: Option<String>,
    pub destination_mount_point: Option<String>,
    /// Output was truncated or self-contradictory: status is
    /// unknown, not a clean idle read from a prefix.
    pub partial: bool,
}

impl std::fmt::Debug for TmStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TmStatus")
            .field("running", &self.running)
            .field("percent", &self.percent)
            .field(
                "destination_id",
                &self
                    .destination_id
                    .as_deref()
                    .map(|i| redacted_capped(i, 128)),
            )
            .field(
                "destination_mount_point",
                &self
                    .destination_mount_point
                    .as_deref()
                    .map(|m| redacted_capped(m, 256)),
            )
            .field("partial", &self.partial)
            .finish()
    }
}

/// Parse `tmutil status` (old-style plist dict):
/// ```text
/// Backup session status:
/// {
///     ClientID = "com.apple.backupd";
///     Percent = "0.42";
///     Running = 1;
/// }
/// ```
pub fn parse_tmutil_status(text: &str) -> TmStatus {
    let mut status = TmStatus::default();
    let mut seen_running = false;
    let mut seen_percent = false;
    let mut seen_known: Vec<String> = Vec::new();
    let mut seen_dest_id = false;
    let mut seen_dest_mount = false;
    let mut raw_percent: Option<f64> = None;
    let mut seen_header = false;
    let mut seen_open_brace = false;
    let mut seen_close_brace = false;
    if text.contains('\0') {
        status.partial = true;
    }
    for (n, line) in text.lines().enumerate() {
        if n >= 4096 {
            status.partial = true;
            break;
        }
        if line.len() > MAX_TOOL_LINE_BYTES {
            status.partial = true;
            continue;
        }
        // Exactly one ';' terminator, as tmutil prints:
        // trim_end_matches(';') repaired ";;", and a missing
        // terminator was accepted. A malformed terminator
        // still counts as the key's evidence (parsed None),
        // so it poisons a duplicate instead of vanishing.
        let trimmed = line.trim();
        let (line, terminated) = match trimmed.strip_suffix(';') {
            Some(l) if !l.ends_with(';') => (l, true),
            _ => (trimmed.trim_end_matches(';'), false),
        };
        if let Some((key, value)) = line.split_once('=') {
            let raw_value = value.trim();
            let quoted = raw_value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'));
            // Old-style plist shapes tmutil prints: Running is
            // a bare integer, Percent a quoted string. The
            // opposite spelling is not tmutil evidence.
            let value = quoted.unwrap_or(raw_value);
            match key.trim() {
                "Running" => {
                    let parsed = match (terminated && quoted.is_none(), value) {
                        (true, "1") => Some(true),
                        (true, "0") => Some(false),
                        _ => None,
                    };
                    if parsed.is_none() {
                        status.partial = true;
                    }
                    if seen_running {
                        status.partial = true;
                    }
                    if seen_running && status.running != parsed {
                        status.running = None;
                        status.partial = true;
                    } else if !seen_running {
                        status.running = parsed;
                    }
                    seen_running = true;
                }
                // Strict decimal fraction in 0..=1: NaN/inf,
                // exponents, signs and out-of-range values are
                // not percents (never clamped into plausibility).
                "Percent" => {
                    let parsed = if terminated {
                        quoted.and_then(parse_percent_fraction)
                    } else {
                        None
                    };
                    if parsed.is_none() {
                        status.partial = true;
                    }
                    if seen_percent {
                        status.partial = true;
                    }
                    if seen_percent && status.percent != parsed {
                        status.percent = None;
                        status.partial = true;
                    } else if !seen_percent {
                        status.percent = parsed;
                    }
                    seen_percent = true;
                }
                "DestinationID" => {
                    let parsed = if terminated {
                        quoted.filter(|v| is_guid(v)).map(str::to_string)
                    } else {
                        None
                    };
                    if parsed.is_none() {
                        status.partial = true;
                    }
                    if seen_dest_id {
                        status.partial = true;
                    }
                    seen_dest_id = true;
                    if status.destination_id.is_some() && status.destination_id != parsed {
                        status.partial = true;
                    } else if status.destination_id.is_none() {
                        status.destination_id = parsed;
                    }
                }
                "DestinationMountPoint" => {
                    let parsed = if terminated {
                        quoted
                            .filter(|v| {
                                v.starts_with("/Volumes/")
                                    && v.split('/').count() == 3
                                    && v.len() <= 512
                                    && !v
                                        .chars()
                                        .any(|c| c.is_control() || crate::is_format_char(c))
                                    && v.rsplit('/').next().is_some_and(|part| {
                                        !part.is_empty()
                                            && part != "."
                                            && part != ".."
                                            && !part.starts_with('.')
                                            && !part.contains(':')
                                            && !part.ends_with(['.', ' '])
                                            && !part.starts_with(' ')
                                    })
                            })
                            .map(str::to_string)
                    } else {
                        None
                    };
                    if parsed.is_none() {
                        status.partial = true;
                    }
                    if seen_dest_mount {
                        status.partial = true;
                    }
                    seen_dest_mount = true;
                    if status.destination_mount_point.is_some()
                        && status.destination_mount_point != parsed
                    {
                        status.partial = true;
                    } else if status.destination_mount_point.is_none() {
                        status.destination_mount_point = parsed;
                    }
                }
                // Known tmutil keys beside Running/Percent;
                // anything else is garbage beside valid fields.
                k @ ("ClientID" | "Stopping" | "BackupPhase" | "ChangedItemCount"
                | "TimeRemaining" | "TotalBytes" | "Bytes" | "Files" | "_raw_Percent"
                | "progress") => {
                    if seen_known.iter().any(|x| x == k) || !terminated {
                        status.partial = true;
                    }
                    seen_known.push(k.to_string());
                    let ok = match k {
                        "Stopping" => matches!(value, "0" | "1") && quoted.is_none(),
                        "ChangedItemCount" | "TimeRemaining" | "TotalBytes" | "Bytes" | "Files" => {
                            !value.is_empty()
                                && value.len() <= 20
                                && value.bytes().all(|b| b.is_ascii_digit())
                        }
                        "_raw_Percent" => quoted.and_then(parse_percent_fraction).is_some(),
                        _ => {
                            !value.is_empty()
                                && value.len() <= 128
                                && value
                                    .chars()
                                    .all(|c| !c.is_control() && !crate::is_format_char(c))
                        }
                    };
                    if !ok {
                        status.partial = true;
                    }
                    if k == "_raw_Percent" {
                        raw_percent = quoted.and_then(parse_percent_fraction);
                    }
                }
                _ => {
                    status.partial = true;
                }
            }
        } else if trimmed == "Backup session status:" {
            if seen_header {
                status.partial = true;
            }
            seen_header = true;
        } else if trimmed == "{" {
            if seen_open_brace {
                status.partial = true;
            }
            seen_open_brace = true;
        } else if trimmed == "}" {
            if seen_close_brace {
                status.partial = true;
            }
            seen_close_brace = true;
        } else if !trimmed.is_empty() {
            status.partial = true;
        }
    }
    if raw_percent.is_some() && status.percent.is_some() && raw_percent != status.percent {
        // `_raw_Percent` contradicting `Percent` is partial
        // whichever order tmutil printed them in.
        status.partial = true;
    }
    if seen_percent && !seen_running {
        status.partial = true;
    }
    if status.running == Some(false) && status.percent.is_some_and(|p| p > 0.0) {
        status.partial = true;
    }
    if !seen_running && !seen_percent && text.lines().any(|l| !l.trim().is_empty()) {
        // Garbage with no Running field is unknown, not idle.
        // (Header/brace-only output likewise proves nothing.)
        status.partial = true;
    }
    if text.starts_with('\u{feff}') {
        status.partial = true;
    }
    if status.partial {
        // Truncated/conflicting output: unknown, not idle.
        status.running = None;
        status.percent = None;
        status.destination_id = None;
        status.destination_mount_point = None;
    }
    status
}

fn parse_percent_fraction(value: &str) -> Option<f64> {
    let (int, frac) = match value.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (value, None),
    };
    if int.is_empty()
        || int.len() > 2
        || (int.len() > 1 && int.starts_with('0'))
        || !int.bytes().all(|b| b.is_ascii_digit())
        || frac
            .map(|f| f.is_empty() || f.len() > 6 || !f.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or(false)
    {
        return None;
    }
    let p: f64 = value.parse().ok()?;
    if (0.0..=1.0).contains(&p) {
        Some(p)
    } else {
        None
    }
}

// ---------- execution ----------

/// Run a system tool with bounded output and a deadline.
/// Callers pass absolute system paths: a bare name would resolve
/// through PATH/cwd search order, where a planted
/// `vssadmin.exe`/`tmutil` could execute instead. Output past
/// the cap is drained and discarded (the parsers cap points
/// anyway); a tool that hangs is killed at the deadline.
#[allow(dead_code)]
fn run_capture(prog: &str, args: &[&str]) -> Result<(String, bool), String> {
    use std::io::Read;
    const CAP: usize = 4 * 1024 * 1024;
    const DEADLINE_SECS: u64 = 30;
    let mut child = std::process::Command::new(prog)
        .args(args)
        // No inherited environment/cwd: DYLD_*/PATH/DLL-search
        // steering must not reach a system tool. Absolute
        // program paths need neither.
        .env_clear()
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run {prog}: {e}"))?;
    // Drain via channel so collection is deadline-aware: a
    // grandchild inheriting the pipe must not hang the scan in
    // join() past the deadline. Total drained bytes are also
    // capped, so a detached drain thread cannot discard
    // unbounded output forever.
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        let (tx, rx) = std::sync::mpsc::channel::<(Vec<u8>, bool)>();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut truncated = false;
            let mut drained: usize = 0;
            if let Some(mut pipe) = pipe {
                let mut chunk = [0u8; 8192];
                loop {
                    match pipe.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            drained = drained.saturating_add(n);
                            if buf.len() < CAP {
                                let keep = (CAP - buf.len()).min(n);
                                buf.extend_from_slice(&chunk[..keep]);
                                if keep < n {
                                    truncated = true;
                                }
                            } else {
                                truncated = true;
                            }
                            if drained > 64 * 1024 * 1024 {
                                truncated = true;
                                break;
                            }
                        }
                    }
                }
            }
            let _ = tx.send((buf, truncated));
        });
        rx
    };
    let out_thread = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let err_thread = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(DEADLINE_SECS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{prog} {}: timed out after {DEADLINE_SECS}s",
                        args.join(" ")
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("could not wait for {prog}: {e}"));
            }
        }
    };
    let collect = |rx: std::sync::mpsc::Receiver<(Vec<u8>, bool)>| {
        // Short post-exit grace: a grandchild holding the
        // pipe must not stall collection to the full deadline
        // or discard data already read. Timeout here marks
        // truncated but keeps whatever arrived via the
        // channel's final send only if it beat the grace;
        // otherwise partial is the honest verdict.
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let grace = remaining.min(std::time::Duration::from_secs(2));
        rx.recv_timeout(grace.max(std::time::Duration::from_millis(1)))
            .unwrap_or_else(|_| (Vec::new(), true))
    };
    let (out_buf, out_truncated) = collect(out_thread);
    let invalid_utf8 =
        std::str::from_utf8(&out_buf).is_err() || out_buf.starts_with(&[0xef, 0xbb, 0xbf]);
    let stdout = String::from_utf8_lossy(&out_buf).to_string();
    if status.success() {
        // Stderr on success is partial evidence (permission
        // warnings, skipped items): never present the
        // inventory as complete beside it.
        let (err_buf, err_truncated) = collect(err_thread);
        let stderr_partial = err_truncated || err_buf.iter().any(|b| !b.is_ascii_whitespace());
        Ok((stdout, out_truncated || invalid_utf8 || stderr_partial))
    } else {
        let (err_buf, _) = collect(err_thread);
        let stderr = String::from_utf8_lossy(&err_buf).to_string();
        // Permission evidence may follow a banner or sit on
        // the other stream: classify from all lines, display
        // the permission line when there is one.
        let combined = format!("{stderr}\n{stdout}");
        let chosen = combined
            .lines()
            .find(|l| {
                let l = l.to_ascii_lowercase();
                l.contains("permission")
                    || l.contains("access denied")
                    || l.contains("administrator")
                    || l.contains("not authorized")
                    || l.contains("full disk access")
                    || l.contains("operation not permitted")
            })
            .or_else(|| combined.lines().find(|l| !l.trim().is_empty()))
            .unwrap_or("");
        let first: String = redacted_capped(chosen.trim(), 256);
        Err(format!("{prog} {}: {first}", args.join(" ")))
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn looks_like_permission_denied(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("permission")
        || lower.contains("access denied")
        || lower.contains("administrator")
        || lower.contains("not authorized")
        || lower.contains("full disk access")
        || lower.contains("operation not permitted")
}

#[cfg(windows)]
pub(crate) fn detect_windows_restore(points: &mut Vec<RestorePoint>) -> Provider {
    let (winre, winre_err) = match run_capture(r"C:\Windows\System32\reagentc.exe", &["/info"]) {
        Ok((t, truncated)) => {
            let mut info = parse_reagentc_info(&t);
            if truncated {
                info.partial = true;
                info.winre_enabled = None;
                info.winre_location = None;
            }
            (info, String::new())
        }
        Err(e) => (
            ReagentcInfo::default(),
            format!(" WinRE status could not be read ({e})."),
        ),
    };
    let winre_note_owned;
    let winre_note = match winre.winre_enabled {
        Some(true) => " WinRE is enabled (reagentc /info).",
        Some(false) => " WinRE is DISABLED (reagentc /info) — recovery boot may not work.",
        None => {
            winre_note_owned = if winre_err.is_empty() && winre.partial {
                " WinRE status is unknown (reagentc output was partial or conflicting).".into()
            } else {
                winre_err.clone()
            };
            &winre_note_owned
        }
    };
    match run_capture(r"C:\Windows\System32\vssadmin.exe", &["list", "shadows"]) {
        Ok((text, truncated)) => {
            let (mut found, listing_partial) = parse_vssadmin_shadows_report(&text);
            let truncated = truncated || listing_partial;
            if truncated {
                // Partial inventory: nothing in it is verified.
                for pt in &mut found {
                    pt.verified = false;
                }
            }
            let trunc_note = if truncated {
                " Output was partial or conflicting; inventory is partial and no point is verified."
            } else {
                ""
            };
            let count = found.len();
            points.append(&mut found);
            Provider {
                kind: ProviderKind::WindowsRestore,
                status: ProviderStatus::Available,
                detail: format!(
                    "Enumerated {count} shadow cop{} via vssadmin list shadows (unverified on hardware).{winre_note}{trunc_note}",
                    if count == 1 { "y" } else { "ies" }
                ),
                executable: Some(r"C:\Windows\System32\vssadmin.exe".into()),
                store_path: winre.winre_location,
            configs: Vec::new(),
            configs_truncated: false,
            }
        }
        Err(e) => Provider {
            kind: ProviderKind::WindowsRestore,
            status: if looks_like_permission_denied(&e) {
                ProviderStatus::PermissionDenied
            } else {
                ProviderStatus::Unknown
            },
            detail: format!(
                "Shadow copies could not be enumerated ({e}). vssadmin needs administrator rights; no points are claimed.{winre_note}"
            ),
            executable: Some(r"C:\Windows\System32\vssadmin.exe".into()),
            store_path: winre.winre_location,
        configs: Vec::new(),
        configs_truncated: false,
        },
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn detect_time_machine(points: &mut Vec<RestorePoint>) -> Provider {
    let dest = match run_capture("/usr/bin/tmutil", &["destinationinfo"]) {
        Ok((t, truncated)) => {
            let mut dest = parse_tmutil_destinationinfo(&t);
            if truncated {
                dest.partial = true;
                dest.configured = false;
            }
            dest
        }
        Err(e) => {
            // A tool failure is not "no destination configured".
            return Provider {
                kind: ProviderKind::TimeMachine,
                status: if looks_like_permission_denied(&e) {
                    ProviderStatus::PermissionDenied
                } else {
                    ProviderStatus::Unknown
                },
                detail: format!(
                    "Time Machine destination could not be read ({e}); no backups are claimed."
                ),
                executable: Some("/usr/bin/tmutil".into()),
                store_path: None,
                configs: Vec::new(),
                configs_truncated: false,
            };
        }
    };
    if !dest.configured {
        return Provider {
            kind: ProviderKind::TimeMachine,
            status: if dest.partial {
                ProviderStatus::Unknown
            } else {
                ProviderStatus::NotConfigured
            },
            detail: if dest.partial {
                "Time Machine destination state is unknown (tmutil destinationinfo output was partial or conflicting); no backups are claimed.".into()
            } else {
                "No Time Machine destination is configured (tmutil destinationinfo). No backups are claimed.".into()
            },
            executable: Some("/usr/bin/tmutil".into()),
            store_path: None,
            configs: Vec::new(),
            configs_truncated: false,
        };
    }
    let (status, status_err) = match run_capture("/usr/bin/tmutil", &["status"]) {
        Ok((t, truncated)) => {
            let mut status = parse_tmutil_status(&t);
            if truncated {
                status.partial = true;
                status.running = None;
                status.percent = None;
                status.destination_id = None;
                status.destination_mount_point = None;
            }
            // Destination binding: status naming another
            // destination (by ID or mount) is not this
            // destination's running backup.
            let id_mismatch = match (&status.destination_id, &dest.id) {
                (Some(a), Some(b)) => !a.eq_ignore_ascii_case(b),
                _ => false,
            };
            let mount_mismatch = match (&status.destination_mount_point, &dest.mount_point) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            if id_mismatch || mount_mismatch {
                status.partial = true;
                status.running = None;
                status.percent = None;
            }
            let note = if status.partial {
                " Backup status is unknown (tmutil status output was partial or conflicting)."
                    .into()
            } else {
                String::new()
            };
            (status, note)
        }
        Err(e) => (
            TmStatus::default(),
            format!(" Backup status could not be read ({e})."),
        ),
    };
    let running_note = match (status.running, status.percent) {
        (Some(true), Some(p)) => format!(" A backup is running ({:.0}%).", p * 100.0),
        (Some(true), None) => " A backup is currently running.".into(),
        _ => String::new(),
    };
    match run_capture("/usr/bin/tmutil", &["listbackups"]) {
        Ok((text, truncated)) => {
            let (mut found, listing_partial) =
                parse_tmutil_listbackups_for(&text, dest.mount_point.as_deref());
            let truncated = truncated || listing_partial;
            if truncated {
                for pt in &mut found {
                    pt.verified = false;
                }
            }
            let trunc_note = if truncated {
                " Output was partial or conflicting; inventory is partial and no backup is verified."
            } else {
                ""
            };
            let count = found.len();
            points.append(&mut found);
            Provider {
                kind: ProviderKind::TimeMachine,
                status: ProviderStatus::Available,
                detail: format!(
                    "Destination {} via tmutil; {count} backup(s) listed (unverified on hardware).{running_note}{status_err}{trunc_note}",
                    dest.name.as_deref().map(|n| redacted_capped(n, 128)).as_deref().unwrap_or("(unnamed)")
                ),
                executable: Some("/usr/bin/tmutil".into()),
                store_path: dest.mount_point,
            configs: Vec::new(),
            configs_truncated: false,
            }
        }
        Err(e) => Provider {
            kind: ProviderKind::TimeMachine,
            status: if looks_like_permission_denied(&e) {
                ProviderStatus::PermissionDenied
            } else {
                ProviderStatus::Unknown
            },
            detail: format!(
                "Time Machine destination {} is configured but backups could not be listed ({e}). Listing usually needs Full Disk Access; no backups are claimed.{running_note}",
                dest.name.as_deref().map(|n| redacted_capped(n, 128)).as_deref().unwrap_or("(unnamed)")
            ),
            executable: Some("/usr/bin/tmutil".into()),
            store_path: dest.mount_point,
        configs: Vec::new(),
        configs_truncated: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vssadmin_fixture() {
        let text = "\
vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool
(C) Copyright 2001-2013 Microsoft Corp.

Contents of shadow copy set ID: {11111111-2222-3333-4444-555555555555}
   Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM
      Shadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}
      Original Volume: (C:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\
      Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1
      Originating Machine: DESKTOP-1
      Service Machine: DESKTOP-1
      Provider: 'Microsoft Software Shadow Copy provider 1.0'
      Type: ClientAccessible
      Attributes: Persistent, Client-accessible, No auto release, Differential

Contents of shadow copy set ID: {22222222-3333-4444-5555-666666666666}
   Contained 1 shadow copies at creation time: 12/10/2026 11:30:00 PM
      Shadow Copy ID: {BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}
      Original Volume: (C:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\
      Type: ClientAccessible
";
        let points = parse_vssadmin_shadows(text);
        assert_eq!(points.len(), 2);
        assert_eq!(points[0].provider_id, "windows-restore");
        assert!(points[0].label.contains("C:"), "{}", points[0].label);
        assert!(points[0].created_unix.is_some());
        // PM handling: second point is 5 days earlier, 23:30.
        assert!(points[0].created_unix > points[1].created_unix);
        assert_eq!(
            parse_vss_creation_time("12/15/2026 12:00:00 AM"),
            unix_from_ymd_hms(2026, 12, 15, 0, 0, 0)
        );
        assert_eq!(
            parse_vss_creation_time("12/15/2026 12:00:00 PM"),
            unix_from_ymd_hms(2026, 12, 15, 12, 0, 0)
        );
        assert!(parse_vssadmin_shadows("No items found that satisfy the query.").is_empty());
        // Garbage shadow IDs / dates are not verified points.
        let garbage = "Shadow Copy ID: not-a-guid\nType: ClientAccessible\n";
        assert!(parse_vssadmin_shadows(garbage).is_empty());
        let undated = "Shadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\n";
        let pts = parse_vssadmin_shadows(undated);
        assert_eq!(pts.len(), 1);
        assert!(!pts[0].verified);
        assert_eq!(parse_vss_creation_time("2/30/2026 10:00:00 AM"), None);
        assert_eq!(parse_vss_creation_time("12/15/2026 13:00:00 PM"), None);
        assert_eq!(parse_vss_creation_time("12/15/2026 10:00:00 XM"), None);
        assert_eq!(parse_vss_creation_time("2026-02-30 10:00:00"), None);
    }

    #[test]
    fn reagentc_fixture() {
        let text = "\
Windows Recovery Environment (Windows RE) and system reset configuration
Information:

    Windows RE status:         Enabled
    Windows RE location:       \\\\?\\GLOBALROOT\\device\\harddisk0\\partition4\\Recovery\\WindowsRE
    Boot Configuration Data (BCD) identifier:  {12345678-1234-1234-1234-1234567890ab}
";
        let info = parse_reagentc_info(text);
        assert_eq!(info.winre_enabled, Some(true));
        assert!(info.winre_location.unwrap().contains("WindowsRE"));
        assert_eq!(
            parse_reagentc_info(
                "    Windows RE status:         Disabled\n    Windows RE location:       \n"
            )
            .winre_enabled,
            Some(false)
        );
    }

    #[test]
    fn tmutil_fixtures() {
        let dest = parse_tmutil_destinationinfo(
            "====================================================\nName          : Backup\nKind          : Local\nMount Point   : /Volumes/Backup\nID            : 12345678-1234-1234-1234-1234567890AB\n",
        );
        assert!(dest.configured);
        assert_eq!(dest.name.as_deref(), Some("Backup"));
        assert_eq!(dest.mount_point.as_deref(), Some("/Volumes/Backup"));
        assert!(!parse_tmutil_destinationinfo("No destinations configured.").configured);

        let points = parse_tmutil_listbackups(
            "/Volumes/Backup/Backups.backupdb/MyMac/2026-12-14-101500\n/Volumes/Backup/Backups.backupdb/MyMac/2026-12-15-101500.backup\n",
        );
        assert_eq!(points.len(), 2);
        assert!(points[1].created_unix > points[0].created_unix);
        assert_eq!(points[0].provider_id, "time-machine");

        let status = parse_tmutil_status(
            "Backup session status:\n{\n    Percent = \"0.42\";\n    Running = 1;\n}\n",
        );
        assert_eq!(status.running, Some(true));
        assert_eq!(status.percent, Some(0.42));
        assert_eq!(
            parse_tmutil_status("{\n    Running = 0;\n}").running,
            Some(false)
        );
        // Garbage backup lines skipped; percent clamped/sane.
        assert!(parse_tmutil_listbackups("garbage\nnot a path\n/Volumes/B/nope\n").is_empty());
        assert_eq!(parse_tmutil_status("Percent = \"NaN\";").percent, None);
        assert_eq!(parse_tmutil_status("Percent = \"inf\";").percent, None);
        assert_eq!(parse_tmutil_status("Percent = \"42\";").percent, None);
        assert_eq!(parse_tmutil_status("Percent = \"-1\";").percent, None);
        assert!(!parse_tmutil_destinationinfo("Name          :\nMount Point   :\n").configured);
    }
}

#[cfg(test)]
mod hostile_audit_tests {
    use super::*;

    #[test]
    fn tm_multibyte_stamp_does_not_panic() {
        assert!(parse_tmutil_listbackups(
            "/Volumes/B/Backups.backupdb/Mac/2026-12-15-\u{20ac}\u{20ac}\n"
        )
        .is_empty());
        assert!(parse_tmutil_listbackups("/tmp/2026-12-15-101500\n").is_empty());
        assert!(
            parse_tmutil_listbackups("/Volumes/B/Backups.backupdb/../2026-12-15-101500\n")
                .is_empty()
        );
    }

    #[test]
    fn conflicting_duplicates_never_upgrade() {
        // Second Type line must not upgrade a rollback shadow.
        let text = "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nOriginal Volume: (C:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\\nOriginal Volume: (D:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\\nType: DataVolumeRollback\nType: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert_eq!(pts.len(), 1);
        assert!(!pts[0].verified, "conflicting Type verifies nothing");
        assert!(!pts[0].label.contains("D:"), "{}", pts[0].label);
        // Conflicting creation headers clear the time.
        let text = "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nContained 1 shadow copies at creation time: 12/10/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert_eq!(pts.len(), 1);
        assert_eq!(pts[0].created_unix, None);
        assert!(!pts[0].verified);
        // A stray creation-time phrase in another field is ignored,
        // and GUID case does not duplicate a copy.
        let text = "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nProvider: 'x creation time: 1/1/2020 1:00:00 AM'\nType: ClientAccessible\nShadow Copy ID: {aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\nType: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert_eq!(pts.len(), 1, "same GUID, different case");
        assert!(pts[0].created_unix.is_some());
        // WinRE location must be a WindowsRE path.
        assert_eq!(
            parse_reagentc_info("Windows RE location:       C:\\evil\\payload\n").winre_location,
            None
        );
        // Destination needs Kind + /Volumes mount; .backup tree
        // outside /Volumes is not a Time Machine backup.
        assert!(!parse_tmutil_destinationinfo(
            "Name : Backup\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n"
        )
        .configured);
        assert!(!parse_tmutil_destinationinfo(
            "Name : Backup\nKind : Local\nMount Point : /tmp/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n"
        )
        .configured);
        assert!(parse_tmutil_listbackups("/tmp/Backup/2026-12-15-101500.backup\n").is_empty());
        assert_eq!(
            parse_tmutil_listbackups("/Volumes/Backup/2026-12-15-101500.backup\n").len(),
            1
        );
    }

    #[test]
    fn set_header_and_count_and_paths_strict() {
        // A new set header without its own creation line must
        // not inherit the previous set's time (verified with a
        // wrong date), and a non-numeric/zero contained count
        // is not a set header at all.
        let text = "Contents of shadow copy set ID: {11111111-2222-3333-4444-555555555555}\nContained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: ClientAccessible\nContents of shadow copy set ID: {22222222-3333-4444-5555-666666666666}\nShadow Copy ID: {BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}\nType: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert_eq!(pts.len(), 2);
        assert_eq!(pts[1].created_unix, None, "no inherited time");
        assert!(!pts[1].verified);
        for bad in ["Contained 0 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: ClientAccessible\n",
                    "Contained banana shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: ClientAccessible\n"] {
            let pts = parse_vssadmin_shadows(bad);
            assert!(pts.iter().all(|p| !p.verified), "{bad}");
        }
        // Relative/traversal WinRE and Time Machine paths are
        // not stores, however well-formed the tail looks.
        assert_eq!(
            parse_reagentc_info("Windows RE location: evil\\Recovery\\WindowsRE\n").winre_location,
            None
        );
        assert!(!parse_tmutil_destinationinfo(
            "Name : B\nKind : Local\nMount Point : /Volumes/../tmp/B\nID : 12345678-1234-1234-1234-1234567890AB\n"
        )
        .configured);
        // Empty path components do not mint a second backup.
        assert_eq!(
            parse_tmutil_listbackups(
                "/Volumes/B/2026-12-15-101500.backup\n/Volumes/B//2026-12-15-101500.backup\n"
            )
            .len(),
            1
        );
    }

    #[test]
    fn vss_and_reagentc_strict() {
        let bad = "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {{{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}}}\nType: ClientAccessible\n";
        assert!(parse_vssadmin_shadows(bad).is_empty());
        let other_type = "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: DataVolumeRollback\n";
        let pts = parse_vssadmin_shadows(other_type);
        assert_eq!(pts.len(), 1);
        assert!(!pts[0].verified);
        assert_eq!(
            parse_reagentc_info("Windows RE status: EnabledXYZ\n").winre_enabled,
            None
        );
        assert!(!parse_tmutil_destinationinfo("Name : Backup\n").configured);
    }

    #[test]
    fn tmutil_listbackups_scan_is_bounded() {
        // Every sibling parser caps lines scanned; this one
        // scanned unbounded hostile text (with a quadratic
        // dedup) hunting for points past any amount of junk.
        // Dropping points past the cap is the safe direction:
        // fewer claimed backups, never invented ones.
        let mut text = "junk\n".repeat(70_000);
        text.push_str("/Volumes/Backup/2026-12-15-101500.backup\n");
        assert!(parse_tmutil_listbackups(&text).is_empty());
    }

    #[test]
    fn proof33_tm_case_dedup_and_reagentc_local_only() {
        assert_eq!(parse_tmutil_listbackups(
            "/Volumes/Backup/2026-12-15-101500.backup\n/Volumes/backup/2026-12-15-101500.backup\n").len(), 1);
        for loc in [
            r"\\server\share\Recovery\WindowsRE",
            r"\\?\UNC\server\share\Recovery\WindowsRE",
        ] {
            let info = parse_reagentc_info(&format!("Windows RE location: {loc}\n"));
            assert_eq!(info.winre_location, None, "{loc}");
        }
        assert!(parse_reagentc_info(
            "Windows RE status: Enabled\nWindows RE location: \\\\?\\GLOBALROOT\\device\\harddisk0\\partition4\\Recovery\\WindowsRE\n"
        )
        .winre_location
        .is_some());
    }
}

#[cfg(test)]
mod proof49_tests {
    use super::*;

    #[test]
    fn proof49_tm_destination_not_assembled_across_blocks() {
        // Complementary partial blocks separated by the tmutil
        // banner are two destinations, not one assembled identity.
        let assembled = "====================================================\nName : Backup\nKind : Local\n====================================================\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n";
        assert!(!parse_tmutil_destinationinfo(assembled).configured);
        // Two complete blocks: multiple destinations are
        // partial evidence, never silently just the first.
        let two = "====================================================\nName : First\nKind : Local\nMount Point : /Volumes/First\nID : 12345678-1234-1234-1234-1234567890AB\n====================================================\nName : Second\nKind : Network\nMount Point : /Volumes/Second\nID : 87654321-4321-4321-4321-BA0987654321\n";
        let dest = parse_tmutil_destinationinfo(two);
        assert!(!dest.configured);
        assert!(dest.partial);
        // A partial block before a complete one is another
        // destination's evidence: partial, never dropped.
        let partial_first = "====================================================\nName : Stray\n====================================================\nName : Real\nKind : Local\nMount Point : /Volumes/Real\nID : 12345678-1234-1234-1234-1234567890AB\n";
        let dest = parse_tmutil_destinationinfo(partial_first);
        assert!(!dest.configured);
        assert!(dest.partial);
    }

    #[test]
    fn proof49_vss_contained_count_must_match_copies() {
        let id = |n: char| {
            format!(
                "{{{}-BBBB-CCCC-DDDD-EEEEEEEEEEEE}}",
                n.to_string().repeat(8)
            )
        };
        // Declared 1, two copies listed: set evidence is
        // inconsistent, neither copy verifies on its time.
        let extra = format!(
            "Contents of shadow copy set ID: {{11111111-2222-3333-4444-555555555555}}\nContained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {}\nType: ClientAccessible\nShadow Copy ID: {}\nType: ClientAccessible\n",
            id('A'),
            id('B')
        );
        let pts = parse_vssadmin_shadows(&extra);
        assert_eq!(pts.len(), 2);
        assert!(pts.iter().all(|p| !p.verified), "{pts:?}");
        // Declared 2, only one copy before the next set: the
        // truncated set verifies nothing; the complete next
        // set still does.
        let truncated = format!(
            "Contents of shadow copy set ID: {{11111111-2222-3333-4444-555555555555}}\nContained 2 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {}\nType: ClientAccessible\nContents of shadow copy set ID: {{22222222-3333-4444-5555-666666666666}}\nContained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {}\nType: ClientAccessible\n",
            id('A'),
            id('B')
        );
        let pts = parse_vssadmin_shadows(&truncated);
        assert_eq!(pts.len(), 2);
        assert!(!pts[0].verified, "{pts:?}");
        assert!(pts[1].created_unix.is_some());
    }

    #[test]
    fn proof49_tm_unicode_alias_is_one_backup() {
        // APFS/Time Machine volumes are normalization-insensitive
        // by default: NFC and NFD spellings are the same backup.
        let text = "/Volumes/caf\u{e9}/2026-12-15-101500.backup\n/Volumes/cafe\u{301}/2026-12-15-101500.backup\n";
        assert_eq!(parse_tmutil_listbackups(text).len(), 1);
    }
}

#[cfg(test)]
mod proof65_tests {
    use super::*;
    #[test]
    fn proof65_winmac_format_and_canonical_shapes() {
        let dest = "Name : Back\u{2061}up\nKind : Local\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n";
        assert!(!parse_tmutil_destinationinfo(dest).configured);
        assert!(
            parse_tmutil_listbackups("/Volumes/Back\u{fff9}up/2026-12-15-101500.backup\n")
                .is_empty()
        );
        assert_eq!(parse_tmutil_status("Running = \"1\";\n").running, None);
        assert_eq!(parse_tmutil_status("Percent = 0.42;\n").percent, None);
        assert_eq!(parse_tmutil_status("Percent = \"00.42\";\n").percent, None);
        // Percent without Running is partial: fields clear.
        let st = parse_tmutil_status("Percent = \"0.42\";\n");
        assert_eq!(st.percent, None);
        assert!(st.partial);
        let loc = parse_reagentc_info(
            "Windows RE location: C:\\\\evil\u{2061}\\\\Recovery\\\\WindowsRE\n",
        );
        assert_eq!(loc.winre_location, None);
    }
}

#[cfg(test)]
mod proof144_tests {
    use super::*;

    #[test]
    fn proof144_reagentc_location_shape() {
        // \\?\Volume{...} was prefix-matched with no GUID
        // check, and empty/ADS/trailing-dot components were
        // accepted in a WinRE store path.
        for loc in [
            r"\\?\Volume{garbage}\Recovery\WindowsRE",
            r"\\?\Volume{12345678-1234-1234-1234-1234567890ab}extra\Recovery\WindowsRE",
            r"C:\\evil\\Recovery\WindowsRE",
            r"C:\foo:bar\Recovery\WindowsRE",
            r"C:\foo.\Recovery\WindowsRE",
            r"C:\foo \Recovery\WindowsRE",
        ] {
            assert_eq!(
                parse_reagentc_info(&format!("Windows RE location: {loc}\n")).winre_location,
                None,
                "{loc}"
            );
        }
        assert!(parse_reagentc_info(
            "Windows RE status: Enabled\nWindows RE location: \\\\?\\Volume{12345678-1234-1234-1234-1234567890ab}\\Recovery\\WindowsRE\n"
        )
        .winre_location
        .is_some());
    }

    #[test]
    fn proof144_tm_invalid_duplicate_poisons_and_status_semicolon() {
        // A duplicate destination field with an empty/format
        // value was skipped before the ambiguity check, so a
        // complete block stayed configured beside its own
        // conflicting duplicate.
        let good = "Name : Backup\nKind : Local\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n";
        assert!(parse_tmutil_destinationinfo(good).configured);
        for dup in ["Name :\n", "Name : Bad\u{2061}\n", "Kind :\n"] {
            assert!(
                !parse_tmutil_destinationinfo(&format!("{good}{dup}")).configured,
                "{dup:?}"
            );
        }
        // tmutil prints exactly one ';' per entry:
        // trim_end_matches(';') repaired ";;" and a missing
        // terminator was accepted too.
        assert_eq!(parse_tmutil_status("Running = 1;;\n").running, None);
        assert_eq!(parse_tmutil_status("Running = 1\n").running, None);
        assert_eq!(parse_tmutil_status("Running = 1;\n").running, Some(true));
    }

    #[test]
    fn proof144_vss_volume_and_count_spelling() {
        // "((C:)" / "(C:" were repaired into volume C:, and a
        // leading-zero contained count verified a set.
        for vol in [
            "((C:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\",
            "(C:",
        ] {
            let text = format!(
                "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}}\nOriginal Volume: {vol}\nType: ClientAccessible\n"
            );
            let pts = parse_vssadmin_shadows(&text);
            assert_eq!(pts.len(), 1);
            assert!(!pts[0].label.contains("C:"), "{vol} -> {}", pts[0].label);
        }
        let text = "Contained 001 shadow copies at creation time: 12/15/2026 10:00:00 AM\nShadow Copy ID: {AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}\nType: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert!(pts.iter().all(|p| !p.verified), "{pts:?}");
    }
}

#[cfg(test)]
mod recovery2_tests {
    use super::*;

    #[test]
    fn vss_duplicate_id_does_not_satisfy_set_count() {
        let text = "Contained 2 shadow copies at creation time: 12/15/2026 10:00:00 AM\n\
            Shadow Copy ID: {11111111-1111-1111-1111-111111111111}\n\
            Original Volume: (C:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\\n\
            Type: ClientAccessible\n\
            Shadow Copy ID: {11111111-1111-1111-1111-111111111111}\n\
            Original Volume: (C:)\\\\?\\Volume{99999999-8888-7777-6666-555555555555}\\\n\
            Type: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert_eq!(pts.len(), 1);
        assert!(!pts[0].verified, "{pts:?}");
        // No original volume: not verified either.
        let text = "Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\n\
            Shadow Copy ID: {11111111-1111-1111-1111-111111111111}\n\
            Type: ClientAccessible\n";
        let pts = parse_vssadmin_shadows(text);
        assert!(pts.iter().all(|p| !p.verified), "{pts:?}");
    }

    #[test]
    fn tm_backups_bound_to_destination_mount() {
        let text = "/Volumes/Backup/Backups.backupdb/Mac/2026-12-15-101500\n\
                    /Volumes/Other/Backups.backupdb/Mac/2026-12-15-101500\n";
        let (pts, partial) = parse_tmutil_listbackups_for(text, Some("/Volumes/Backup"));
        assert!(partial, "foreign-mount line is partial evidence");
        assert_eq!(pts.len(), 1);
        assert!(pts[0].id.contains("/Volumes/Backup/"));
    }
}

#[cfg(test)]
mod resume2_tests {
    use super::*;

    fn complete_set(set: &str, copy: &str) -> String {
        format!(
            "Contents of shadow copy set ID: {{{set}}}\n\
             Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\n\
             Shadow Copy ID: {{{copy}}}\n\
             Original Volume: (C:)\\\\?\\Volume{{99999999-8888-7777-6666-555555555555}}\\\n\
             Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\n\
             Originating Machine: DESKTOP-1\n\
             Service Machine: DESKTOP-1\n\
             Provider: 'Microsoft Software Shadow Copy provider 1.0'\n\
             Type: ClientAccessible\n\
             Attributes: Persistent, Client-accessible, No auto release, Differential\n"
        )
    }

    const SET: &str = "11111111-2222-3333-4444-555555555555";
    const COPY: &str = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";

    #[test]
    fn vss_verified_needs_complete_canonical_set() {
        let pts = parse_vssadmin_shadows(&complete_set(SET, COPY));
        assert_eq!(pts.len(), 1);
        assert!(pts[0].verified, "{pts:?}");
        // Each weakening of the evidence unverifies the point.
        let good = complete_set(SET, COPY);
        for bad in [
            // No set header at all.
            good.replacen(
                &format!("Contents of shadow copy set ID: {{{SET}}}\n"),
                "",
                1,
            ),
            // Malformed set GUID.
            good.replace(SET, "not-a-guid"),
            // Wrong provider.
            good.replace(
                "Microsoft Software Shadow Copy provider 1.0",
                "Some Other Provider 9.9",
            ),
            // Attributes without Persistent / with junk token.
            good.replace("Persistent, Client-accessible", "Client-accessible"),
            good.replace("Differential", "Differential, Banana"),
            // Original volume not the exact device form.
            good.replace(
                r"(C:)\\?\Volume{99999999-8888-7777-6666-555555555555}\",
                "(C:)",
            ),
            // Shadow volume not a shadow-copy device.
            good.replace("HarddiskVolumeShadowCopy1", "HarddiskVolume1"),
            // Machines disagree.
            good.replace("Service Machine: DESKTOP-1", "Service Machine: OTHER-PC"),
            // Unknown line inside the set.
            format!("{good}Surprise: yes\n"),
            // Duplicate field.
            format!("{good}Type: ClientAccessible\n"),
        ] {
            let pts = parse_vssadmin_shadows(&bad);
            assert_eq!(pts.len(), 1, "{bad}");
            assert!(!pts[0].verified, "{bad}");
        }
    }

    #[test]
    fn vss_duplicate_guids_poison_the_earlier_point() {
        // Same shadow GUID in a second complete set: the first
        // point must not stay verified.
        let text = format!(
            "{}{}",
            complete_set(SET, COPY),
            complete_set("22222222-3333-4444-5555-666666666666", COPY)
        );
        let pts = parse_vssadmin_shadows(&text);
        assert_eq!(pts.len(), 1);
        assert!(!pts[0].verified, "{pts:?}");
        // Same set GUID reused for a different copy poisons both.
        let text = format!(
            "{}{}",
            complete_set(SET, COPY),
            complete_set(SET, "BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF")
        );
        let pts = parse_vssadmin_shadows(&text);
        assert_eq!(pts.len(), 2);
        assert!(pts.iter().all(|p| !p.verified), "{pts:?}");
    }

    #[test]
    fn tm_sentinel_is_whole_output_only() {
        let clean = parse_tmutil_destinationinfo("No destinations configured.\n");
        assert!(!clean.configured && !clean.partial);
        let block = "====================================================\nName : Backup\nKind : Local\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n";
        assert!(parse_tmutil_destinationinfo(block).configured);
        // Sentinel beside a block: conflicting, unknown.
        for text in [
            format!("No destinations configured.\n{block}"),
            format!("{block}No destinations configured.\n"),
        ] {
            let dest = parse_tmutil_destinationinfo(&text);
            assert!(!dest.configured && dest.partial, "{text}");
        }
        // Layout strictness: order, unknown lines, exact Kind.
        for bad in [
            "Kind : Local\nName : Backup\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n",
            "Name : Backup\nKind : Local\nSurprise : yes\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n",
            "Name : Backup\nKind : local\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n",
            "Name : Backup\nName : Backup\nKind : Local\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n",
        ] {
            assert!(!parse_tmutil_destinationinfo(bad).configured, "{bad}");
        }
    }

    #[test]
    fn tm_backup_layout_is_exact() {
        for good in [
            "/Volumes/Backup/2026-12-15-101500.backup\n",
            "/Volumes/Backup/Backups.backupdb/MyMac/2026-12-15-101500\n",
            "/Volumes/Backup/Backups.backupdb/MyMac/2026-12-15-101500.backup\n",
        ] {
            assert_eq!(parse_tmutil_listbackups(good).len(), 1, "{good}");
        }
        for bad in [
            // Wrong depths / extra nesting.
            "/Volumes/Backup/Sub/2026-12-15-101500.backup\n",
            "/Volumes/Backup/Backups.backupdb/MyMac/Sub/2026-12-15-101500\n",
            "/Volumes/Backup/Backups.backupdb/2026-12-15-101500\n",
            "/Volumes/Backup/MyMac/2026-12-15-101500\n",
            // Hidden internal volume.
            "/Volumes/.timemachine/2026-12-15-101500.backup\n",
            // APFS leaf without the .backup suffix at top level.
            "/Volumes/Backup/2026-12-15-101500\n",
        ] {
            assert!(parse_tmutil_listbackups(bad).is_empty(), "{bad}");
        }
    }

    #[test]
    fn parser_truncation_is_partial_not_clean_absence() {
        // reagentc: valid prefix, then past the scan cap.
        let mut text = "Windows RE status: Enabled\nWindows RE location: C:\\Recovery\\WindowsRE\n"
            .to_string();
        text.push_str(&"junk\n".repeat(5000));
        let info = parse_reagentc_info(&text);
        assert!(info.partial);
        assert_eq!(info.winre_enabled, None);
        assert_eq!(info.winre_location, None);
        // tmutil status likewise: unknown, not idle.
        let mut text = "{\n    Running = 0;\n}\n".to_string();
        text.push_str(&"junk\n".repeat(5000));
        let status = parse_tmutil_status(&text);
        assert!(status.partial);
        assert_eq!(status.running, None);
        // destinationinfo: complete block, then past the cap.
        let mut text = "Name : Backup\nKind : Local\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n".to_string();
        text.push_str(&"junk\n".repeat(5000));
        let dest = parse_tmutil_destinationinfo(&text);
        assert!(!dest.configured && dest.partial);
        // VSS: complete set, then past the scan cap — the
        // point stays listed but unverified.
        let mut text = complete_set(SET, COPY);
        text.push_str(&"\n".repeat(70_000));
        let pts = parse_vssadmin_shadows(&text);
        assert_eq!(pts.len(), 1);
        assert!(!pts[0].verified, "{pts:?}");
        // listbackups: backup, then past the scan cap.
        let mut text = "/Volumes/Backup/2026-12-15-101500.backup\n".to_string();
        text.push_str(&"junk\n".repeat(70_000));
        let pts = parse_tmutil_listbackups(&text);
        assert_eq!(pts.len(), 1);
        assert!(!pts[0].verified, "{pts:?}");
    }
}

#[cfg(test)]
mod recovery4_tests {
    use super::*;

    #[test]
    fn garbage_output_is_partial_not_clean_absence() {
        assert!(parse_tmutil_destinationinfo("garbage\nmore garbage\n").partial);
        assert!(parse_reagentc_info("garbage\n").partial);
        assert!(parse_tmutil_status("garbage\n").partial);
        // Garbage line in listbackups unverifies the listing.
        let pts = parse_tmutil_listbackups("/Volumes/Backup/2026-12-15-101500.backup\ngarbage\n");
        assert_eq!(pts.len(), 1);
        assert!(!pts[0].verified);
    }

    #[test]
    fn vss_partial_attribute_never_verifies() {
        assert!(!attributes_ok(
            "Persistent, Client-accessible, No auto release, Partial"
        ));
        assert!(!attributes_ok(
            "Persistent, Client-accessible, No auto release, Transportable"
        ));
        assert!(attributes_ok(
            "Persistent, Client-accessible, No auto release, Differential"
        ));
    }
}

#[cfg(test)]
mod recovery5_tests {
    use super::*;
    #[test]
    fn garbage_and_invalid_fields_are_partial() {
        assert!(parse_vssadmin_shadows_report("garbage\n").1);
        assert!(parse_vssadmin_shadows_report("\u{feff}Error: access denied\n").1);
        assert!(parse_tmutil_listbackups_report("garbage\n").1);
        assert!(parse_reagentc_info("Windows RE status: Banana\n").partial);
        assert!(parse_reagentc_info(
            "Windows RE status: Enabled\nWindows RE location: \\\\?\\GLOBALROOT\\evil\\Recovery\\WindowsRE\n"
        ).partial);
        assert!(
            parse_reagentc_info(
                "Windows RE status: Enabled\nWindows RE location: C:\\CON\\Recovery\\WindowsRE\n"
            )
            .partial
        );
        assert!(parse_tmutil_status("Running = 2;\n").partial);
        assert!(parse_tmutil_status("Running = 0;\nPercent = \"0.42\";\n").partial);
        assert_eq!(parse_vss_creation_time("05/12/2026 10:00:00 AM"), None);
        assert!(parse_vss_creation_time("12/15/2026 10:00:00 AM").is_some());
    }
    #[test]
    fn tm_destination_identity_bound() {
        let base = |name: &str, kind: &str, mount: &str, id: &str, extra: &str| {
            format!("Name : {name}\nKind : {kind}\n{extra}Mount Point : {mount}\nID : {id}\n")
        };
        let id = "12345678-1234-1234-1234-1234567890AB";
        assert!(
            !parse_tmutil_destinationinfo(&base("Backup", "Network", "/Volumes/Backup", id, ""))
                .configured
        );
        assert!(
            !parse_tmutil_destinationinfo(&base(
                "Backup",
                "Network",
                "/Volumes/Backup",
                id,
                "URL : smb://\n"
            ))
            .configured
        );
        assert!(
            parse_tmutil_destinationinfo(&base(
                "Backup",
                "Network",
                "/Volumes/Backup",
                id,
                "URL : smb://nas.local/Backup\n"
            ))
            .configured
        );
        assert!(
            !parse_tmutil_destinationinfo(&base("Backup", "Local", "/Volumes/Other", id, ""))
                .configured
        );
        assert!(
            !parse_tmutil_destinationinfo(&base(
                "Backup",
                "Local",
                "/Volumes/Backup",
                "00000000-0000-0000-0000-000000000000",
                ""
            ))
            .configured
        );
        assert!(
            !parse_tmutil_destinationinfo(&base(".hidden", "Local", "/Volumes/.hidden", id, ""))
                .configured
        );
        assert!(
            !parse_tmutil_destinationinfo(&base("A:B", "Local", "/Volumes/A:B", id, "")).configured
        );
        let partial_first = format!(
            "Name : Stray\n====================================================\n{}",
            base("Backup", "Local", "/Volumes/Backup", id, "")
        );
        let d = parse_tmutil_destinationinfo(&partial_first);
        assert!(!d.configured && d.partial, "{d:?}");
    }
}

#[cfg(test)]
mod recovery6_tests {
    use super::*;

    fn vss_set(set: &str, copy: &str, shadow: u32, machine: &str, volume: &str) -> String {
        format!(
            "Contents of shadow copy set ID: {{{set}}}\n   Contained 1 shadow copies at creation time: 12/15/2026 10:00:00 AM\n      Shadow Copy ID: {{{copy}}}\n      Original Volume: (C:)\\\\?\\Volume{{{volume}}}\\\n      Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy{shadow}\n      Originating Machine: {machine}\n      Service Machine: {machine}\n      Provider: 'Microsoft Software Shadow Copy provider 1.0'\n      Type: ClientAccessible\n      Attributes: Persistent, Client-accessible, No auto release, Differential\n"
        )
    }

    #[test]
    fn vss_listing_identity_and_sentinel() {
        let a = vss_set(
            "11111111-2222-3333-4444-555555555555",
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            1,
            "DESKTOP-1",
            "99999999-8888-7777-6666-555555555555",
        );
        let (points, partial) = parse_vssadmin_shadows_report(&a);
        assert!(!partial && points[0].verified, "{points:?}");
        // Sentinel beside a complete set contradicts it.
        let (points, partial) =
            parse_vssadmin_shadows_report(&format!("No shadow copies found.\n{a}"));
        assert!(partial && !points[0].verified);
        // Two machines in one listing.
        let b = vss_set(
            "22222222-3333-4444-5555-666666666666",
            "BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF",
            2,
            "OTHER-PC",
            "99999999-8888-7777-6666-555555555555",
        );
        let (points, partial) = parse_vssadmin_shadows_report(&format!("{a}{b}"));
        assert!(partial && points.iter().all(|p| !p.verified));
        // Same drive, different volume GUID.
        let c = vss_set(
            "22222222-3333-4444-5555-666666666666",
            "BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF",
            2,
            "DESKTOP-1",
            "88888888-7777-6666-5555-444444444444",
        );
        let (points, partial) = parse_vssadmin_shadows_report(&format!("{a}{c}"));
        assert!(partial && points.iter().all(|p| !p.verified));
    }

    #[test]
    fn tm_nested_mount_status_destination_and_reagentc_fragment() {
        let dest = parse_tmutil_destinationinfo(
            "Name : Backup\nKind : Local\nMount Point : /Volumes/Other/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n",
        );
        assert!(!dest.configured);
        let status = parse_tmutil_status(
            "{\n DestinationID = \"12345678-1234-1234-1234-1234567890AB\";\n DestinationMountPoint = \"/Volumes/Backup\";\n Running = 1;\n}\n",
        );
        assert_eq!(status.running, Some(true));
        assert_eq!(
            status.destination_id.as_deref(),
            Some("12345678-1234-1234-1234-1234567890AB")
        );
        assert!(parse_tmutil_status("DestinationID = garbage;;\nRunning = 1;\n").partial);
        assert!(parse_reagentc_info("Windows RE location: C:\\Recovery\\WindowsRE\n").partial);
        assert!(parse_reagentc_info("Windows RE status: Enabled\n").partial);
    }
}

#[cfg(test)]
mod recovery7_tests {
    use super::*;
    #[test]
    fn stray_and_ancillary_evidence_partial() {
        // Stray field before a set, error banner, lowercase type.
        let (_, partial) = parse_vssadmin_shadows_report("Type: ClientAccessible\n");
        assert!(partial);
        let (_, partial) = parse_vssadmin_shadows_report("vssadmin error access denied\n");
        assert!(partial);
        // reagentc ancillary garbage / duplicate status.
        let base = "Windows Recovery Environment (Windows RE) and system reset configuration\nWindows RE status: Enabled\nWindows RE location: C:\\Recovery\\WindowsRE\n";
        assert!(!parse_reagentc_info(base).partial);
        assert!(parse_reagentc_info(&format!("{base}Recovery image index: banana\n")).partial);
        assert!(parse_reagentc_info(&format!("{base}Windows RE status: Enabled\n")).partial);
        assert!(
            parse_reagentc_info(&format!(
                "{base}Boot Configuration Data (BCD) identifier: garbage\n"
            ))
            .partial
        );
        // Stray URL-only destination block.
        let dest = "Name : Backup\nKind : Local\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n====================\nURL : smb://other/share\n";
        let d = parse_tmutil_destinationinfo(dest);
        assert!(!d.configured && d.partial, "{d:?}");
        // tmutil status known-key validation + duplicate.
        assert!(parse_tmutil_status("{\nRunning = 1;\nStopping = banana;\n}\n").partial);
        assert!(parse_tmutil_status("{\nRunning = 0;\nRunning = 0;\n}\n").partial);
        assert!(
            parse_tmutil_status(
                "{\nRunning = 1;\nPercent = \"0.1\";\n_raw_Percent = \"0.9\";\n}\n"
            )
            .partial
        );
        assert!(!parse_tmutil_status("{\nRunning = 0;\nStopping = 0;\n}\n").partial);
    }
}

#[cfg(test)]
mod recovery_depth2_tests {
    use super::*;

    fn complete_set(contained: u32, creation: &str) -> String {
        format!(
            "Contents of shadow copy set ID: {{11111111-2222-3333-4444-555555555555}}\n   Contained {contained} shadow copies at creation time: {creation}\n      Shadow Copy ID: {{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}}\n      Original Volume: (C:)\\\\?\\Volume{{99999999-8888-7777-6666-555555555555}}\\\n      Shadow Copy Volume: \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\n      Originating Machine: DESKTOP-1\n      Service Machine: DESKTOP-1\n      Provider: 'Microsoft Software Shadow Copy provider 1.0'\n      Type: ClientAccessible\n      Attributes: Persistent, Client-accessible, No auto release, Differential\n"
        )
    }

    #[test]
    fn vss_count_mismatch_and_undatable_set_are_partial() {
        // Declares 2 copies, lists 1: truncated inventory,
        // not a clean enumeration of one point.
        let (points, partial) =
            parse_vssadmin_shadows_report(&complete_set(2, "12/15/2026 10:00:00 AM"));
        assert_eq!(points.len(), 1);
        assert!(partial && !points[0].verified, "{points:?}");
        // Ambiguous locale date cannot date the inventory.
        let (points, partial) =
            parse_vssadmin_shadows_report(&complete_set(1, "05/12/2026 10:00:00 AM"));
        assert!(partial && !points[0].verified, "{points:?}");
        // Banner-only output is not a clean zero; the
        // explicit no-copies sentence is.
        let (points, partial) = parse_vssadmin_shadows_report(
            "vssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool\n(C) Copyright 2001-2013 Microsoft Corp.\n",
        );
        assert!(points.is_empty() && partial);
        let (points, partial) = parse_vssadmin_shadows_report("No shadow copies found.\n");
        assert!(points.is_empty() && !partial);
        // Over-long line is partial evidence, refused whole.
        let mut text = complete_set(1, "12/15/2026 10:00:00 AM");
        text.push_str(&"x".repeat(MAX_TOOL_LINE_BYTES + 1));
        text.push('\n');
        let (points, partial) = parse_vssadmin_shadows_report(&text);
        assert!(partial && points.iter().all(|p| !p.verified));
    }

    #[test]
    fn reagentc_duplicate_header_and_ancillary_path_strict() {
        let base = "Windows Recovery Environment (Windows RE) and system reset configuration\nInformation:\nWindows RE status: Enabled\nWindows RE location: C:\\Recovery\\WindowsRE\n";
        assert!(!parse_reagentc_info(base).partial);
        assert!(parse_reagentc_info(&format!("{base}Information:\n")).partial);
        for bad in [
            "Recovery image location: C:evil\\install.wim\n",
            "Recovery image location: C:\\..\\install.wim\n",
            "Recovery image location: C:\\dir\\file.wim:ads\n",
            "Recovery image location: \\\\server\\share\\install.wim\n",
        ] {
            assert!(
                parse_reagentc_info(&format!("{base}{bad}")).partial,
                "{bad}"
            );
        }
        assert!(
            !parse_reagentc_info(&format!(
                "{base}Recovery image location: C:\\RecoveryImage\\install.wim\n"
            ))
            .partial
        );
    }

    #[test]
    fn tm_partial_destination_retains_no_identity() {
        // Complete block beside a stray block: partial, and
        // no name/mount/id survives for a caller to bind to.
        let text = "Name : Backup\nKind : Local\nMount Point : /Volumes/Backup\nID : 12345678-1234-1234-1234-1234567890AB\n====================\nName : Stray\n";
        let dest = parse_tmutil_destinationinfo(text);
        assert!(!dest.configured && dest.partial, "{dest:?}");
        assert!(dest.name.is_none() && dest.mount_point.is_none() && dest.id.is_none());
        // Two complete destinations likewise retain neither.
        let two = format!("{text}Kind : Local\nMount Point : /Volumes/Stray\nID : 12345678-1234-1234-1234-1234567890CD\n");
        let dest = parse_tmutil_destinationinfo(&two);
        assert!(!dest.configured && dest.partial, "{dest:?}");
        assert!(dest.name.is_none() && dest.mount_point.is_none() && dest.id.is_none());
    }

    #[test]
    fn tm_status_raw_percent_order_independent_and_header_exact() {
        // _raw_Percent before Percent still cross-checks.
        assert!(
            parse_tmutil_status(
                "{\nRunning = 1;\n_raw_Percent = \"0.9\";\nPercent = \"0.1\";\n}\n"
            )
            .partial
        );
        assert!(
            !parse_tmutil_status(
                "Backup session status:\n{\nRunning = 1;\n_raw_Percent = \"0.1\";\nPercent = \"0.1\";\n}\n"
            )
            .partial
        );
        // Header with trailing garbage / duplicated braces.
        assert!(
            parse_tmutil_status("Backup session status: garbage\n{\nRunning = 0;\n}\n").partial
        );
        assert!(parse_tmutil_status("{\n{\nRunning = 0;\n}\n").partial);
        assert!(parse_tmutil_status("{\nRunning = 0;\n}\n}\n").partial);
    }

    #[test]
    fn tm_backup_components_refuse_colon_and_backslash() {
        for bad in [
            "/Volumes/Ba:ckup/2026-12-15-101500.backup\n",
            "/Volumes/Backup/Backups.backupdb/My:Mac/2026-12-15-101500\n",
            "/Volumes/Backup/Backups.backupdb/My\\Mac/2026-12-15-101500\n",
        ] {
            let (points, partial) = parse_tmutil_listbackups_report(bad);
            assert!(points.is_empty() && partial, "{bad}");
        }
    }

    #[test]
    fn winmac_debug_and_labels_redact_secrets() {
        let secret = "hunter2hunter2";
        let dest = TmDestination {
            name: Some(format!("password={secret}")),
            kind: Some("Local".into()),
            mount_point: Some(format!("/Volumes/password={secret}")),
            id: Some("12345678-1234-1234-1234-1234567890AB".into()),
            configured: true,
            partial: false,
        };
        let info = ReagentcInfo {
            winre_enabled: Some(true),
            winre_location: Some(format!("C:\\password={secret}\\Recovery\\WindowsRE")),
            partial: false,
        };
        let status = TmStatus {
            running: Some(true),
            percent: Some(0.5),
            destination_id: None,
            destination_mount_point: Some(format!("/Volumes/token={secret}")),
            partial: false,
        };
        let rendered = format!("{dest:?} {info:?} {status:?}");
        assert!(!rendered.contains(secret), "{rendered}");
        // VSS creation label carrying a secret redacts too.
        let (points, _) =
            parse_vssadmin_shadows_report(&complete_set(1, &format!("password={secret}")));
        assert!(!points[0].label.contains(secret), "{}", points[0].label);
        assert!(!points[0].created_label.contains(secret));
    }

    #[test]
    fn redacted_capped_bounded_and_straddling() {
        // Huge input: output stays capped; a secret
        // straddling the cap is redacted before capping.
        let huge = format!("password : hunter2secret {}", "x".repeat(1_000_000));
        let out = redacted_capped(&huge, 128);
        assert!(
            out.chars().count() <= 128 && !out.contains("hunter2"),
            "{out}"
        );
        let s = format!("{} password%3dhunter2secret", "a ".repeat(100));
        assert!(!redacted_capped(&s, 128).contains("hunter2"));
        // Shrinkage second straddle + sanitize-expansion cap.
        let s = format!("password={} password=alpha LEAKFRAG beta", "x".repeat(4063));
        assert!(!redacted_capped(&s, 128).contains("LEAKFRAG"));
        assert!(!redacted_capped(&s, 256).contains("LEAKFRAG"));
        assert!(
            redacted_capped(&"\u{e0001}".repeat(2000), 128)
                .chars()
                .count()
                <= 128
        );
    }
}

#[cfg(test)]
mod residuals3_tests {
    use super::*;

    #[test]
    fn redacted_capped_marks_truncation_never_silent() {
        // Plain overflow: marker inside the cap.
        let out = redacted_capped(&"x".repeat(500), 128);
        assert_eq!(out.chars().count(), 128, "{out}");
        assert!(out.ends_with("...[truncated]"), "{out}");
        // Exactly at cap: whole, no marker.
        let exact = "x".repeat(128);
        assert_eq!(redacted_capped(&exact, 128), exact);
        // One past cap marks.
        assert!(redacted_capped(&"x".repeat(129), 128).ends_with("...[truncated]"));
        // Redaction shrinkage: the secret is gone and the
        // output fits, but the original ran past the cap,
        // so truncation is still marked (beyond flag).
        let shrunk = format!("password={}", "s".repeat(500));
        let out = redacted_capped(&shrunk, 128);
        assert!(!out.contains("ssss"), "{out}");
        assert!(out.ends_with("...[truncated]"), "{out}");
        assert!(out.chars().count() <= 128, "{out}");
        // Sanitize expansion past the cap marks too, and
        // the cut never lands inside a `\u{...}` escape.
        let out = redacted_capped(&"\u{e0001}".repeat(200), 128);
        assert!(out.chars().count() <= 128, "{out}");
        assert!(out.ends_with("...[truncated]"), "{out}");
        let head = out.strip_suffix("...[truncated]").unwrap();
        assert!(
            head.is_empty() || head.ends_with('}'),
            "severed escape: {out}"
        );
        // Escape straddling the reserved-marker boundary:
        // filler puts `\u{1b}` across the cut point.
        for filler in 100..128 {
            let s = format!("{}\u{1b}{}", "a".repeat(filler), "b".repeat(200));
            let out = redacted_capped(&s, 128);
            assert!(out.ends_with("...[truncated]"), "{filler}: {out}");
            let head = out.strip_suffix("...[truncated]").unwrap();
            assert!(
                !head.ends_with('\\')
                    && !head.ends_with("\\u")
                    && !(head
                        .rfind("\\u{")
                        .is_some_and(|pos| !head[pos..].contains('}'))),
                "{filler}: severed escape: {out}"
            );
        }
        // Short caps still mark, within the cap.
        assert_eq!(redacted_capped(&"x".repeat(50), 8), "\u{2026}");
        assert_eq!(redacted_capped("short", 8), "short");
    }
}

#[cfg(test)]
mod redact_migration_tests {
    use super::*;

    #[test]
    fn capped_ordinary_and_joined_tail_parity() {
        let raw = format!("host=server-01 {}", "x".repeat(500));
        assert!(redacted_capped(&raw, 300).contains("host=server-01"));
        let raw = format!("{} colleague=ZZSECRETZZ", "x".repeat(290));
        assert!(!redacted_capped(&raw, 300).contains("ZZSECRETZZ"));
        assert_eq!(redacted_capped("secret.txt", 300), "secret.txt");
    }
}
