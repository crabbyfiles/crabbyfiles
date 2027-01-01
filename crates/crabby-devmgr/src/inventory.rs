//! Device inventory depth: snapshot diffing, Windows problem-code
//! catalog, duplicate/conflict detection, driver version/date
//! assessment and safe export.
//!
//! Read-only analysis over [`Device`] lists already enumerated.
//! Remediation steps are plans: anything destructive (uninstall,
//! remove, registry edits) is labelled confirmation-required and
//! nothing here executes it.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use crate::{Category, Device, Status};

// ---------- snapshot diff ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceChange {
    pub id: String,
    pub name: String,
    /// Human field changes, e.g. `driver: i915 -> xe`.
    pub changes: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InventoryDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<DeviceChange>,
    pub unchanged: usize,
}

impl InventoryDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
    pub fn summary(&self) -> String {
        format!(
            "{} added, {} removed, {} changed, {} unchanged",
            self.added.len(),
            self.removed.len(),
            self.changed.len(),
            self.unchanged
        )
    }
}

fn clean(s: &str) -> String {
    crate::sanitize_untrusted(s, 256)
}

/// Field-by-field changes between two copies of one device,
/// including bus/location/sysfs_path and the full property set.
/// Interpolated values are sanitized + capped.
fn device_changes(prev: &Device, d: &Device) -> Vec<String> {
    // Every interpolated value is serial-redacted against both
    // records' ids (a name/location quoting the instance serial
    // must not leak through the diff).
    // Both records' sensitive values (not win-only): a Linux
    // serial/MAC quoted in name/location/property leaks otherwise.
    // Redact before the 256 cap so a straddling serial is seen.
    let redactor = crate::devices_redactor([prev, d].into_iter());
    let clean_r = |s: &str| clean(&redactor.redact(&crate::sanitize_untrusted(s, 2048)));
    let opt_r = |v: &Option<String>| {
        v.as_deref()
            .map(|s| clean_r(s))
            .unwrap_or_else(|| "(none)".into())
    };
    let mut changes = Vec::new();
    if prev.name != d.name {
        changes.push(format!(
            "name: {} -> {}",
            clean_r(&prev.name),
            clean_r(&d.name)
        ));
    }
    if prev.status != d.status {
        changes.push(format!(
            "status: {} -> {}",
            prev.status.label(),
            d.status.label()
        ));
    }
    if prev.driver != d.driver {
        changes.push(format!(
            "driver: {} -> {}",
            opt_r(&prev.driver),
            opt_r(&d.driver)
        ));
    }
    if prev.manufacturer != d.manufacturer {
        changes.push(format!(
            "manufacturer: {} -> {}",
            opt_r(&prev.manufacturer),
            opt_r(&d.manufacturer)
        ));
    }
    if prev.category != d.category {
        changes.push(format!(
            "category: {} -> {}",
            prev.category.label(),
            d.category.label()
        ));
    }
    if prev.bus != d.bus {
        changes.push(format!(
            "bus: {} -> {}",
            clean_r(&prev.bus),
            clean_r(&d.bus)
        ));
    }
    if prev.location != d.location {
        changes.push(format!(
            "location: {} -> {}",
            clean_r(&prev.location),
            clean_r(&d.location)
        ));
    }
    if prev.sysfs_path != d.sysfs_path {
        changes.push(format!(
            "sysfs_path: {} -> {}",
            opt_r(&prev.sysfs_path),
            opt_r(&d.sysfs_path)
        ));
    }
    // Full property comparison as key -> sorted values (duplicate
    // keys keep every value, so a duplicated row is a change).
    fn prop_map(d: &Device) -> BTreeMap<&str, Vec<&str>> {
        let mut m: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (k, v) in d.properties.iter().take(1024) {
            m.entry(k.as_str()).or_default().push(v.as_str());
        }
        if d.properties.len() > 1024 {
            m.entry("\u{0}properties-truncated")
                .or_default()
                .push("yes");
        }
        for vs in m.values_mut() {
            vs.sort();
        }
        m
    }
    let (pm, nm) = (prop_map(prev), prop_map(d));
    let mut keys: Vec<&str> = pm.keys().chain(nm.keys()).copied().collect();
    keys.sort();
    keys.dedup();
    let key_count = keys.len();
    for (ki, key) in keys.into_iter().enumerate() {
        let (a, b) = (pm.get(key), nm.get(key));
        if a != b {
            let show = |vs: Option<&Vec<&str>>| match vs {
                None => "(none)".to_string(),
                Some(_) if crate::is_sensitive_property(key) => "[redacted]".to_string(),
                Some(vs) => {
                    let mut shown: Vec<String> = vs.iter().take(4).map(|v| clean_r(v)).collect();
                    if vs.len() > 4 {
                        shown.push(format!("(+{} more)", vs.len() - 4));
                    }
                    shown.join(", ")
                }
            };
            changes.push(format!(
                "property {}: {} -> {}",
                clean_r(key),
                show(a),
                show(b)
            ));
        }
        if changes.len() >= 64 && ki + 1 < key_count {
            changes.push("[further changes truncated]".into());
            break;
        }
    }
    changes
}

/// Diff two enumerations by stable device id. Duplicate ids are
/// counted, not collapsed: extra copies show up as added/removed
/// entries and a `copies: X -> Y` change, and copies are compared
/// pairwise so a changed second copy is not invisible.
pub fn diff_inventories(before: &[Device], after: &[Device]) -> InventoryDiff {
    // Empty ids carry no identity: each such record is its own
    // added/removed entry, never grouped as copies of one device.
    // A mega-id groups by length+128-bit hash, never cloned whole
    // into a map key (the displayed label is capped separately).
    fn id_key(id: &str) -> String {
        if id.len() <= 2048 {
            return id.to_string();
        }
        let (mut h1, mut h2) = (0xcbf2_9ce4_8422_2325u64, 0x8422_2325_cbf2_9ce4u64);
        for b in id.bytes() {
            h1 = (h1 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
            h2 = (h2 ^ u64::from(b).rotate_left(23)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("\u{0}long-id-{}-{h1:016x}{h2:016x}", id.len())
    }
    let mut old: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for (i, d) in before.iter().enumerate() {
        let key = if d.id.is_empty() {
            format!("\u{0}empty-old-{i}")
        } else {
            id_key(&d.id)
        };
        old.entry(key).or_default().push(d);
    }
    let mut new: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for (i, d) in after.iter().enumerate() {
        let key = if d.id.is_empty() {
            format!("\u{0}empty-new-{i}")
        } else {
            id_key(&d.id)
        };
        new.entry(key).or_default().push(d);
    }
    let batch = crate::devices_redactor(before.iter().chain(after.iter()));
    let label = |d: &Device| {
        format!(
            "{} ({})",
            clean(&batch.redact(&crate::sanitize_untrusted(&d.name, 2048))),
            clean(&batch.redact_id(&d.id))
        )
    };
    let mut diff = InventoryDiff::default();
    for (id, copies) in &new {
        match old.get(id) {
            None => {
                for d in copies {
                    diff.added.push(label(d));
                }
            }
            Some(prev_copies) => {
                let mut changes = Vec::new();
                if prev_copies.len() != copies.len() {
                    changes.push(format!("copies: {} -> {}", prev_copies.len(), copies.len()));
                }
                for (i, (prev, d)) in prev_copies.iter().zip(copies.iter()).enumerate() {
                    if prev.properties.len() > 1024 || d.properties.len() > 1024 {
                        // Past the comparison cap "unchanged" would
                        // be a guess; disclose instead.
                        changes
                            .push("properties past 1024 rows not compared; change unknown".into());
                    }
                    for c in device_changes(prev, d) {
                        if prev_copies.len() > 1 || copies.len() > 1 {
                            changes.push(format!("copy {}: {c}", i + 1));
                        } else {
                            changes.push(c);
                        }
                    }
                }
                if changes.is_empty() {
                    diff.unchanged += copies.len();
                } else {
                    diff.changed.push(DeviceChange {
                        id: clean(&batch.redact_id(&copies[0].id)),
                        name: clean(
                            &batch.redact(&crate::sanitize_untrusted(&copies[0].name, 2048)),
                        ),
                        changes,
                    });
                }
            }
        }
    }
    for (id, copies) in &old {
        if !new.contains_key(id) {
            for d in copies {
                diff.removed.push(label(d));
            }
        }
    }
    diff.added.sort();
    diff.removed.sort();
    diff.changed.sort_by(|a, b| a.id.cmp(&b.id));
    diff
}

// ---------- duplicates / conflicts ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub reason: String,
    pub device_ids: Vec<String>,
}

/// Normalize for duplicate comparison: sanitize, trim, collapse
/// whitespace runs, lowercase.
fn normalize(s: &str) -> String {
    crate::sanitize_untrusted(s, 512)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Normalize a sysfs path: trim + drop trailing slashes (case is
/// significant on sysfs, so it is kept).
fn normalize_path(s: &str) -> String {
    // Lexically resolve `.`/`..`/duplicate separators so alias
    // spellings of one sysfs node group together; an overlong or
    // sanitize-changing path carries no identity (empty).
    if s.chars().take(1025).count() > 1024 || crate::sanitize_untrusted(s, 1025) != s {
        return String::new();
    }
    let t = s.trim();
    let absolute = t.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for comp in t.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                // Relative paths keep leading `..`: `../shared`
                // is not `shared`.
                if parts.last().is_some_and(|p| *p != "..") {
                    parts.pop();
                } else if !absolute {
                    parts.push("..");
                }
            }
            c => parts.push(c),
        }
    }
    let joined = parts.join("/");
    if absolute {
        format!("/{joined}")
    } else {
        joined
    }
}

/// Find likely duplicates: identical ids, identical sysfs paths, or
/// the same name+category on the same bus *at the same
/// location/sysfs path* with different ids (the classic
/// ghost/duplicate-device symptom). Two identical keyboards on
/// different ports (different location/sysfs) are not flagged,
/// and empty name/bus rows carry no identity to compare.
pub fn find_duplicates(devices: &[Device]) -> Vec<DuplicateGroup> {
    let batch = crate::devices_redactor(devices.iter());
    let mut out: Vec<DuplicateGroup> = Vec::new();
    // Exact ids only: case/control/truncation variants are
    // different identities to every action path, so grouping them
    // here would flag distinct devices (and hide which records).
    let mut by_id: BTreeMap<&str, usize> = BTreeMap::new();
    for d in devices {
        if !d.id.is_empty() {
            *by_id.entry(d.id.as_str()).or_default() += 1;
        }
    }
    for (id, n) in by_id {
        if n > 1 {
            out.push(DuplicateGroup {
                reason: format!(
                    "device id {} enumerated {n} times",
                    clean(&batch.redact_id(id))
                ),
                device_ids: vec![clean(&batch.redact_id(id))],
            });
        }
    }
    // Uniqueness is judged on raw ids: two win devices differing
    // only in serial redact to the same display id but are still
    // two claimants.
    let mut by_path: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for d in devices {
        if let Some(p) = d.sysfs_path.as_deref() {
            let p = normalize_path(p);
            if !p.is_empty() {
                by_path.entry(p).or_default().push(d);
            }
        }
    }
    for (path, claimants) in by_path {
        let mut raw: Vec<&str> = claimants.iter().map(|d| d.id.as_str()).collect();
        raw.sort();
        raw.dedup();
        if raw.len() > 1 {
            out.push(DuplicateGroup {
                reason: format!(
                    "same sysfs path {} claimed by {} devices",
                    clean(&batch.redact(&path)),
                    raw.len()
                ),
                device_ids: claimants
                    .iter()
                    .map(|d| clean(&batch.redact_id(&d.id)))
                    .collect(),
            });
        }
    }
    // (name, category, bus, location, sysfs_path), all normalized.
    let mut by_name: BTreeMap<(String, Category, String, String, String), Vec<&Device>> =
        BTreeMap::new();
    for d in devices {
        let name = normalize(&d.name);
        let bus = normalize(&d.bus);
        let location = normalize(&d.location);
        let path = d
            .sysfs_path
            .as_deref()
            .map(normalize_path)
            .unwrap_or_default();
        // Unknown location+path carries no identity: identical
        // keyboards with no location are not duplicates.
        if name.is_empty() || bus.is_empty() || (location.is_empty() && path.is_empty()) {
            continue;
        }
        by_name
            .entry((name, d.category, bus, location, path))
            .or_default()
            .push(d);
    }
    for ((name, category, bus, location, _path), claimants) in by_name {
        let mut raw: Vec<&str> = claimants.iter().map(|d| d.id.as_str()).collect();
        raw.sort();
        raw.dedup();
        let unique: Vec<String> = claimants
            .iter()
            .map(|d| clean(&batch.redact_id(&d.id)))
            .collect();
        if raw.len() > 1 {
            out.push(DuplicateGroup {
                reason: format!(
                    "{} devices named {:?} in {} on bus {}{}",
                    raw.len(),
                    clean(&batch.redact(&name)),
                    category.label(),
                    clean(&batch.redact(&bus)),
                    if location.is_empty() {
                        String::new()
                    } else {
                        format!(" at {}", clean(&batch.redact(&location)))
                    }
                ),
                device_ids: unique,
            });
        }
    }
    out.sort_by(|a, b| a.reason.cmp(&b.reason));
    out
}

// ---------- driver version / date ----------

/// Compare dotted driver versions numerically (`31.0.101.5590`).
/// Non-numeric components compare lexically after numeric ones.
/// Returns `None` when either side has no parseable component.
pub fn compare_driver_versions(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    // Strict dotted-numeric components (optional letter suffix on
    // the last): words, empty components, signs and prefixes are
    // not versions, and nothing is truncated or overflow-zeroed.
    // Input/component lengths are capped.
    fn parts(v: &str) -> Option<Vec<(String, String)>> {
        if v.is_empty() || v.len() > 128 || v.chars().any(|c| c.is_whitespace()) {
            return None;
        }
        let comps: Vec<&str> = v.split('.').collect();
        if comps.len() > 16 {
            return None;
        }
        let mut out = Vec::new();
        for (idx, comp) in comps.iter().enumerate() {
            if comp.is_empty() || comp.len() > 32 {
                return None;
            }
            let digits: String = comp.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                return None;
            }
            let suffix = &comp[digits.len()..];
            if !suffix.is_empty()
                && (idx + 1 != comps.len()
                    || suffix.len() > 16
                    || !suffix.chars().all(|c| c.is_ascii_alphabetic()))
            {
                return None;
            }
            // Canonical numeric form: strip leading zeros so
            // "01" == "1" and huge components compare by
            // (length, lex) instead of overflowing to 0.
            let canon = digits.trim_start_matches('0');
            let canon = if canon.is_empty() { "0" } else { canon };
            out.push((canon.to_string(), suffix.to_ascii_lowercase()));
        }
        Some(out)
    }
    let (pa, pb) = (parts(a)?, parts(b)?);
    // A letter suffix is a patch level between its component and
    // the next sub-version: 1.0 < 1.0a < 1.0.1 (and 1.0a < 1.0b).
    let rest_nonzero =
        |p: &[(String, String)], i: usize| p.iter().skip(i + 1).any(|(n, _)| n != "0");
    for i in 0..pa.len().max(pb.len()) {
        let x = pa
            .get(i)
            .cloned()
            .unwrap_or_else(|| ("0".into(), String::new()));
        let y = pb
            .get(i)
            .cloned()
            .unwrap_or_else(|| ("0".into(), String::new()));
        match x.0.len().cmp(&y.0.len()).then_with(|| x.0.cmp(&y.0)) {
            std::cmp::Ordering::Equal => {}
            other => return Some(other),
        }
        if x.1 != y.1 {
            if !x.1.is_empty() && !y.1.is_empty() {
                return Some(x.1.cmp(&y.1));
            }
            // One side carries the suffix. Against a plain equal
            // version the suffix is newer; against a further
            // nonzero sub-component it is older.
            let (suffix_is_x, other) = if x.1.is_empty() {
                (false, &pa)
            } else {
                (true, &pb)
            };
            let suffix_newer = !rest_nonzero(other, i);
            return Some(match (suffix_is_x, suffix_newer) {
                (true, true) | (false, false) => std::cmp::Ordering::Greater,
                _ => std::cmp::Ordering::Less,
            });
        }
    }
    Some(std::cmp::Ordering::Equal)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    foundation::time::days_from_civil(y, m, d)
}

/// Parse a driver date (`YYYY-MM-DD` or `MM/DD/YYYY`) to epoch days.
pub fn parse_driver_date(text: &str) -> Option<i64> {
    let t = text;
    // Canonical fields only: YYYY-MM-DD or MM/DD/YYYY, zero-padded,
    // no signs, and a real calendar day (Feb 31 is not a date).
    fn num(s: &str, width: usize) -> Option<i64> {
        if s.len() != width || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    }
    let (y, m, d) = if t.contains('-') {
        let f: Vec<&str> = t.split('-').collect();
        if f.len() != 3 {
            return None;
        }
        (num(f[0], 4)?, num(f[1], 2)?, num(f[2], 2)?)
    } else if t.contains('/') {
        let f: Vec<&str> = t.split('/').collect();
        if f.len() != 3 {
            return None;
        }
        (num(f[2], 4)?, num(f[0], 2)?, num(f[1], 2)?)
    } else {
        return None;
    };
    if !(1990..=2100).contains(&y) || !(1..=12).contains(&m) {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if leap {
                29
            } else {
                28
            }
        }
    };
    if d < 1 || d > dim {
        return None;
    }
    Some(days_from_civil(y, m as u32, d as u32))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverAge {
    pub device_id: String,
    pub driver: Option<String>,
    pub age_days: i64,
    pub stale: bool,
}

/// Drivers older than `stale_after_days` relative to `today_epoch_days`.
/// Only devices carrying a parseable Driver date property are judged;
/// absence of a date is reported nowhere rather than guessed.
pub fn stale_drivers(
    devices: &[Device],
    today_epoch_days: i64,
    stale_after_days: i64,
) -> Vec<DriverAge> {
    let batch = crate::devices_redactor(devices.iter());
    let mut out: Vec<DriverAge> = devices
        .iter()
        .filter_map(|d| {
            // Try every candidate key: an unparseable "Driver
            // date" must not hide a parseable "driver_date".
            // Duplicate keys poison, and two parseable candidates
            // that disagree poison too (neither is trusted).
            let mut dates: Vec<i64> = Vec::new();
            for key in ["Driver date", "driver_date"] {
                let values: Vec<&str> = d
                    .properties
                    .iter()
                    .take(1024)
                    .filter(|(k, _)| k.eq_ignore_ascii_case(key))
                    .map(|(_, v)| v.as_str())
                    .collect();
                if values.len() > 1 {
                    return None;
                }
                if let Some(days) = values.first().and_then(|v| parse_driver_date(v)) {
                    dates.push(days);
                }
            }
            dates.sort();
            dates.dedup();
            let days = match dates.as_slice() {
                [only] => *only,
                _ => return None,
            };
            let age = today_epoch_days.saturating_sub(days);
            Some(DriverAge {
                device_id: clean(&batch.redact_id(&d.id)),
                driver: d
                    .driver
                    .as_deref()
                    .map(|v| clean(&batch.redact(&crate::sanitize_untrusted(v, 2048)))),
                age_days: age,
                // A negative threshold is a broken policy, not
                // "everything is stale": nothing is judged stale.
                stale: stale_after_days >= 0 && age > stale_after_days,
            })
        })
        .filter(|a| a.stale)
        .collect();
    out.sort_by(|a, b| {
        b.age_days
            .cmp(&a.age_days)
            .then_with(|| a.device_id.cmp(&b.device_id))
    });
    out
}

// ---------- Windows problem codes (CM_PROB_*) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProblemCode {
    pub code: u32,
    pub title: &'static str,
    /// Plan-only remediation steps, safest first.
    pub steps: &'static [&'static str],
    /// True when a step removes/uninstalls or edits the registry and
    /// therefore needs explicit confirmation before anyone runs it.
    pub confirmation_required: bool,
}

/// Catalog subset of Windows Configuration Manager problem codes
/// with honest, plan-only remediation. Unknown codes return `None`
/// rather than an invented explanation.
pub fn problem_code(code: u32) -> Option<ProblemCode> {
    let (title, steps, confirm): (&str, &[&str], bool) = match code {
        1 => (
            "Device is not configured correctly",
            &[
                "Check for a driver update from the manufacturer",
                "Reinstall the driver",
            ],
            true,
        ),
        3 => (
            "Driver may be corrupted or system low on memory/resources",
            &[
                "Close memory-heavy programs and retry",
                "Reinstall the driver",
            ],
            true,
        ),
        10 => (
            "Device cannot start",
            &[
                "Check the device is seated/powered",
                "Update or reinstall the driver",
                "Check Event Viewer for the start failure detail",
            ],
            true,
        ),
        12 => (
            "Not enough free resources (IRQ/IO/memory conflict)",
            &[
                "Identify the conflicting device in resource lists",
                "Disable an unused conflicting device",
                "Update BIOS/firmware",
            ],
            true,
        ),
        14 => (
            "Device needs a restart to work properly",
            &["Restart the computer"],
            false,
        ),
        18 => (
            "Drivers need to be reinstalled",
            &["Reinstall the driver from the manufacturer package"],
            true,
        ),
        19 => (
            "Registry configuration is incomplete or damaged",
            &[
                "Uninstall the device, then scan for hardware changes",
                "Restore from a system restore point if that fails",
            ],
            true,
        ),
        21 => (
            "Windows is removing the device",
            &["Wait for removal to finish, then restart if it persists"],
            false,
        ),
        22 => ("Device is disabled", &["Enable the device"], false),
        24 => (
            "Device is not present, not working, or lacks drivers",
            &[
                "Reconnect the device",
                "Install the driver",
                "Remove the ghost entry if the device is gone for good",
            ],
            true,
        ),
        28 => (
            "Drivers are not installed",
            &["Install the driver from the manufacturer or Windows Update"],
            true,
        ),
        29 => (
            "Firmware did not provide required resources",
            &[
                "Enable the device in BIOS/UEFI setup",
                "Update BIOS/firmware",
            ],
            true,
        ),
        31 => (
            "Device is not working properly (driver could not load)",
            &["Update or reinstall the driver", "Check dependent services"],
            true,
        ),
        32 => (
            "Driver (service) is disabled",
            &["Set the driver service start type back to its default"],
            true,
        ),
        37 => (
            "Driver could not be initialised",
            &["Reinstall the driver", "Check for a newer driver version"],
            true,
        ),
        38 => (
            "Previous driver instance still in memory",
            &["Restart the computer"],
            false,
        ),
        39 => (
            "Driver could not be loaded (corrupt or missing file)",
            &["Reinstall the driver", "Run system file check"],
            true,
        ),
        40 => (
            "Registry service information is missing or invalid",
            &["Reinstall the driver"],
            true,
        ),
        41 => (
            "Driver loaded but hardware device not found",
            &[
                "Reconnect/reseat the device",
                "Remove the ghost entry and rescan",
            ],
            true,
        ),
        42 => (
            "Duplicate device detected",
            &[
                "Remove the duplicate/ghost entry, then rescan",
                "Restart the computer",
            ],
            true,
        ),
        43 => (
            "Device stopped because it reported problems",
            &[
                "Check Event Viewer for the device error",
                "Update or reinstall the driver",
                "Test the hardware on another port/machine",
            ],
            true,
        ),
        44 => (
            "Application or service shut the device down",
            &["Restart the computer", "Update the driver"],
            true,
        ),
        45 => (
            "Device is not connected",
            &[
                "Reconnect the device",
                "Remove the entry if it is gone for good",
            ],
            true,
        ),
        47 => (
            "Device prepared for safe removal but not removed",
            &["Unplug the device, or restart to bring it back"],
            false,
        ),
        48 => (
            "Driver blocked from starting (known incompatibility)",
            &["Install a newer, compatible driver version"],
            true,
        ),
        49 => (
            "System hive too large; new devices cannot start",
            &["Remove unused/ghost device entries", "Restart the computer"],
            true,
        ),
        52 => (
            "Driver digital signature cannot be verified",
            &[
                "Install a signed driver from the manufacturer",
                "Do not disable signature enforcement permanently",
            ],
            true,
        ),
        _ => return None,
    };
    Some(ProblemCode {
        code,
        title,
        steps,
        confirmation_required: confirm,
    })
}

/// Devices whose properties carry a Windows problem code, with the
/// catalog entry when known.
pub fn problem_code_devices(devices: &[Device]) -> Vec<(String, u32, Option<ProblemCode>)> {
    let batch = crate::devices_redactor(devices.iter());
    let mut out: Vec<(String, u32, Option<ProblemCode>)> = devices
        .iter()
        .filter_map(|d| {
            // One canonical parser: the loose trim+parse here used
            // to accept signed/zero-padded codes the strict
            // reported_problem_code refuses, and reject its
            // "Code 28"/hex spellings.
            let code = crate::problem::reported_problem_code(d)?;
            (code != 0).then(|| (clean(&batch.redact_id(&d.id)), code, problem_code(code)))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    out
}

// ---------- export ----------

/// Export caps: rows and per-field length, with an explicit
/// truncation marker instead of a silently shortened inventory.
pub const EXPORT_MAX_ROWS: usize = 10_000;
pub(crate) const EXPORT_MAX_FIELD: usize = 512;
pub(crate) const TRUNCATION_MARKER: &str = "\u{2026}[truncated]";

/// Strip control/bidi/format chars and cap a field, marking
/// truncation. One sanitizing pass per field (no per-char alloc).
pub(crate) fn export_field(s: &str) -> String {
    let stripped = crate::sanitize_untrusted(s, EXPORT_MAX_FIELD + 1);
    if stripped.chars().count() > EXPORT_MAX_FIELD {
        let mut out: String = stripped.chars().take(EXPORT_MAX_FIELD).collect();
        out.push_str(TRUNCATION_MARKER);
        out
    } else {
        stripped
    }
}

/// Fold a char to the ASCII alphanumeric it visually impersonates
/// (fullwidth, mathematical/circled alphanumerics, Cyrillic/Greek
/// homoglyphs incl. lowercase), lowercased. `None` for separators.
pub(crate) fn fold_alnum(c: char) -> Option<char> {
    if c.is_ascii_alphanumeric() {
        return Some(c.to_ascii_lowercase());
    }
    let cp = c as u32;
    let mapped = match cp {
        0xff21..=0xff3a => cp - 0xff21 + 0x61,
        0xff41..=0xff5a => cp - 0xff41 + 0x61,
        0xff10..=0xff19 => cp - 0xff10 + 0x30,
        0x24b6..=0x24cf => cp - 0x24b6 + 0x61,
        0x24d0..=0x24e9 => cp - 0x24d0 + 0x61,
        // Mathematical alphanumeric blocks are sequential A-Z/a-z
        // runs (a few letterlike exceptions fold approximately,
        // which only over-redacts).
        0x1d400..=0x1d433 => cp - 0x1d400 + if cp < 0x1d41a { 0x61 } else { 0x61 - 26 },
        0x1d434..=0x1d467 => cp - 0x1d434 + if cp < 0x1d44e { 0x61 } else { 0x61 - 26 },
        0x1d468..=0x1d49b => cp - 0x1d468 + if cp < 0x1d482 { 0x61 } else { 0x61 - 26 },
        0x1d49c..=0x1d4cf => cp - 0x1d49c + if cp < 0x1d4b6 { 0x61 } else { 0x61 - 26 },
        0x1d4d0..=0x1d503 => cp - 0x1d4d0 + if cp < 0x1d4ea { 0x61 } else { 0x61 - 26 },
        0x1d504..=0x1d537 => cp - 0x1d504 + if cp < 0x1d51e { 0x61 } else { 0x61 - 26 },
        0x1d538..=0x1d56b => cp - 0x1d538 + if cp < 0x1d552 { 0x61 } else { 0x61 - 26 },
        0x1d56c..=0x1d59f => cp - 0x1d56c + if cp < 0x1d586 { 0x61 } else { 0x61 - 26 },
        0x1d5a0..=0x1d5d3 => cp - 0x1d5a0 + if cp < 0x1d5ba { 0x61 } else { 0x61 - 26 },
        0x1d5d4..=0x1d607 => cp - 0x1d5d4 + if cp < 0x1d5ee { 0x61 } else { 0x61 - 26 },
        0x1d608..=0x1d63b => cp - 0x1d608 + if cp < 0x1d622 { 0x61 } else { 0x61 - 26 },
        0x1d63c..=0x1d66f => cp - 0x1d63c + if cp < 0x1d656 { 0x61 } else { 0x61 - 26 },
        0x1d670..=0x1d6a3 => cp - 0x1d670 + if cp < 0x1d68a { 0x61 } else { 0x61 - 26 },
        0x1d6a4..=0x1d6a5 => 0x61,
        0x1d7ce..=0x1d7d7 => cp - 0x1d7ce + 0x30,
        0x1d7d8..=0x1d7e1 => cp - 0x1d7d8 + 0x30,
        0x1d7e2..=0x1d7eb => cp - 0x1d7e2 + 0x30,
        0x1d7ec..=0x1d7f5 => cp - 0x1d7ec + 0x30,
        0x1d7f6..=0x1d7ff => cp - 0x1d7f6 + 0x30,
        _ => {
            return match c {
                '\u{0430}' | '\u{03b1}' | '\u{0410}' | '\u{0391}' => Some('a'),
                '\u{0432}' | '\u{0412}' => Some('b'),
                '\u{0441}' | '\u{0421}' => Some('c'),
                '\u{0435}' | '\u{0415}' | '\u{0395}' => Some('e'),
                '\u{043d}' | '\u{041d}' | '\u{03b7}' | '\u{0397}' => Some('h'),
                '\u{0456}' | '\u{0454}' | '\u{0406}' | '\u{0404}' | '\u{03b9}' | '\u{0399}' => {
                    Some('i')
                }
                '\u{043a}' | '\u{041a}' | '\u{03ba}' | '\u{039a}' => Some('k'),
                '\u{043c}' | '\u{041c}' | '\u{03bc}' => Some('m'),
                '\u{043e}' | '\u{03bf}' | '\u{041e}' | '\u{039f}' => Some('o'),
                '\u{0440}' | '\u{0420}' | '\u{03c1}' | '\u{03a1}' => Some('p'),
                '\u{0455}' | '\u{0405}' => Some('s'),
                '\u{0442}' | '\u{0422}' | '\u{03c4}' | '\u{03a4}' => Some('t'),
                '\u{0443}' | '\u{0423}' | '\u{03c5}' | '\u{03a5}' => Some('y'),
                '\u{0445}' | '\u{0425}' | '\u{03c7}' | '\u{03a7}' => Some('x'),
                '\u{03c9}' | '\u{03a9}' => Some('w'),
                '\u{0433}' => Some('r'),
                '\u{0437}' => Some('3'),
                _ => None,
            }
        }
    };
    char::from_u32(mapped).filter(|c| c.is_ascii_alphanumeric())
}

#[derive(Default)]
struct AcNode {
    next: HashMap<char, usize>,
    fail: usize,
    depth: usize,
    /// Longest pattern ending at this state (via fail links).
    out_len: usize,
}

/// Aho-Corasick over folded alphanumeric needles: one pass per
/// field regardless of needle count (the profiler/export
/// quadratic was needles x fields with an alloc per pair).
#[derive(Default)]
struct Ac {
    nodes: Vec<AcNode>,
}
impl Ac {
    fn build(patterns: &[Vec<char>], reversed: bool) -> Ac {
        let mut ac = Ac {
            nodes: vec![AcNode::default()],
        };
        for pat in patterns {
            let mut node = 0usize;
            let iter: Box<dyn Iterator<Item = &char>> = if reversed {
                Box::new(pat.iter().rev())
            } else {
                Box::new(pat.iter())
            };
            for &c in iter {
                let nxt = match ac.nodes[node].next.get(&c) {
                    Some(&n) => n,
                    None => {
                        let n = ac.nodes.len();
                        let depth = ac.nodes[node].depth + 1;
                        ac.nodes.push(AcNode {
                            depth,
                            ..Default::default()
                        });
                        ac.nodes[node].next.insert(c, n);
                        n
                    }
                };
                node = nxt;
            }
            ac.nodes[node].out_len = ac.nodes[node].out_len.max(pat.len());
        }
        // BFS fail links; propagate longest output.
        let mut queue: VecDeque<usize> = VecDeque::new();
        let root_children: Vec<usize> = ac.nodes[0].next.values().copied().collect();
        for child in root_children {
            ac.nodes[child].fail = 0;
            queue.push_back(child);
        }
        while let Some(node) = queue.pop_front() {
            let fail_out = ac.nodes[ac.nodes[node].fail].out_len;
            if fail_out > ac.nodes[node].out_len {
                ac.nodes[node].out_len = fail_out;
            }
            let children: Vec<(char, usize)> =
                ac.nodes[node].next.iter().map(|(&c, &n)| (c, n)).collect();
            for (c, child) in children {
                let mut f = ac.nodes[node].fail;
                loop {
                    if let Some(&n) = ac.nodes[f].next.get(&c) {
                        ac.nodes[child].fail = n;
                        break;
                    }
                    if f == 0 {
                        ac.nodes[child].fail = 0;
                        break;
                    }
                    f = ac.nodes[f].fail;
                }
                queue.push_back(child);
            }
        }
        ac
    }
    fn step(&self, mut node: usize, c: char) -> usize {
        loop {
            if let Some(&n) = self.nodes[node].next.get(&c) {
                return n;
            }
            if node == 0 {
                return 0;
            }
            node = self.nodes[node].fail;
        }
    }
    /// Longest suffix of the scanned text that is a proper prefix
    /// of some pattern (>=3), via the final state's fail chain.
    /// Three chars is the floor: a 1-2 char boundary fragment is
    /// indistinguishable from ordinary text, while a >=3 char
    /// fragment of a serial left by truncation still leaks.
    fn boundary_partial(&self, mut node: usize) -> usize {
        loop {
            let n = &self.nodes[node];
            if n.depth >= 3 && !n.next.is_empty() {
                return n.depth;
            }
            if node == 0 {
                return 0;
            }
            node = n.fail;
        }
    }
}

/// Value ranges of `password=...` / `token: ...` / `secret = ...`
/// style assignments (also quoted JSON keys/values, `api_key`,
/// `access_token`, `pin`/`psk`/`otp`, and `Authorization: Bearer
/// ...` / bare `Bearer ...`). The key stays visible; only the
/// assigned value is masked, whatever its shape or length -- a
/// short password is still a password.
fn secret_assignment_ranges(field: &str) -> Vec<(usize, usize)> {
    const KEYS: &[&str] = &[
        "authorization",
        "client_secret",
        "access_token",
        "auth_token",
        "api_key",
        "apikey",
        "passphrase",
        "password",
        "passwd",
        "secret",
        "token",
        "bearer",
        "basic",
        "psk",
        "pin",
        "otp",
    ];
    let bytes = field.as_bytes();
    let mut ranges = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !field.is_char_boundary(i) || (i > 0 && bytes[i - 1].is_ascii_alphanumeric()) {
            i += 1;
            continue;
        }
        let mut matched = false;
        for key in KEYS {
            let Some(head) = field[i..].get(..key.len()) else {
                continue;
            };
            if !head.eq_ignore_ascii_case(key) {
                continue;
            }
            let mut j = i + key.len();
            // Key suffixes: `token_value`, `secret-key`,
            // `passwordHash`. A lowercase/digit continuation is a
            // different word (`tokens`, `secretary`), not a key.
            match bytes.get(j) {
                Some(b'_' | b'-') | Some(b'A'..=b'Z') => {
                    while j < bytes.len()
                        && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'_' | b'-'))
                    {
                        j += 1;
                    }
                }
                Some(b) if b.is_ascii_alphanumeric() => continue,
                _ => {}
            }
            let after_key = j;
            while matches!(bytes.get(j), Some(b' ' | b'\t')) {
                j += 1;
            }
            // Closing quote of a JSON key: `"password": ...`.
            if matches!(bytes.get(j), Some(b'"' | b'\'')) {
                j += 1;
                while matches!(bytes.get(j), Some(b' ' | b'\t')) {
                    j += 1;
                }
            }
            if matches!(*key, "bearer" | "basic") {
                // Bare `Bearer <token>` / `Basic <cred>`:
                // whitespace is the separator, but `bearer=<token>`
                // / `bearer: <token>` spellings assign too and
                // previously leaked unmatched (Remy #1721).
                if matches!(bytes.get(j), Some(b'=' | b':')) {
                    j += 1;
                    if bytes.get(j) == Some(&b'=') {
                        j += 1;
                    }
                } else if j == after_key {
                    continue;
                }
            } else {
                if !matches!(bytes.get(j), Some(b'=' | b':')) {
                    continue;
                }
                j += 1;
                if bytes.get(j) == Some(&b'=') {
                    j += 1;
                }
            }
            while matches!(bytes.get(j), Some(b' ' | b'\t')) {
                j += 1;
            }
            // `Authorization: Bearer <token>` / `Basic <cred>`:
            // mask the credential, not the scheme word. Only
            // Bearer was skipped before, so a Basic credential
            // leaked whole (Remy #1721). Digest-style schemes
            // carry comma-separated params (response=..., nonce)
            // past the first token, so their whole remainder of
            // the line is masked.
            let mut mask_to_eol = false;
            if *key == "authorization" {
                let scheme_start = j;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b'-' | b'_'))
                {
                    j += 1;
                }
                let scheme = &field[scheme_start..j];
                let mut k = j;
                while matches!(bytes.get(k), Some(b' ' | b'\t')) {
                    k += 1;
                }
                // Only a known scheme word is preserved; an
                // unknown first token may itself be the
                // credential, so mask it and any remainder.
                let known_scheme = [
                    "basic",
                    "bearer",
                    "digest",
                    "negotiate",
                    "ntlm",
                    "token",
                    "apikey",
                    "api-key",
                    "hoba",
                    "mutual",
                    "oauth",
                    "aws4-hmac-sha256",
                ]
                .iter()
                .any(|h| scheme.eq_ignore_ascii_case(h));
                if known_scheme && k > j && k < bytes.len() && !matches!(bytes[k], b',' | b';') {
                    mask_to_eol = ["digest", "negotiate", "ntlm"]
                        .iter()
                        .any(|h| scheme.eq_ignore_ascii_case(h));
                    j = k;
                } else if k > j && k < bytes.len() && !matches!(bytes[k], b',' | b';') {
                    mask_to_eol = true;
                    j = scheme_start;
                } else {
                    // Single-token value: it is the credential.
                    j = scheme_start;
                }
            }
            let (start, end) = if mask_to_eol {
                let mut end = j;
                while end < bytes.len() && bytes[end] != b'\n' {
                    end += 1;
                }
                (j, end)
            } else if matches!(bytes.get(j), Some(b'"' | b'\'')) {
                let quote = bytes[j];
                let start = j + 1;
                let mut end = start;
                // An escaped quote does not close the value:
                // `password="a\"bsecret"` previously masked only
                // up to the escape and leaked the remainder.
                while end < bytes.len() && bytes[end] != quote {
                    if bytes[end] == b'\\' {
                        end += 1;
                    }
                    end += 1;
                }
                (start, end.min(bytes.len()))
            } else {
                let start = j;
                let mut end = start;
                while end < bytes.len()
                    && !bytes[end].is_ascii_whitespace()
                    && !matches!(
                        bytes[end],
                        b',' | b';' | b')' | b']' | b'}' | b'<' | b'>' | b'"' | b'\'' | b'`'
                    )
                {
                    // Escaped separator/space stays in the value.
                    if bytes[end] == b'\\' {
                        end += 1;
                    }
                    end += 1;
                }
                let mut end = end.min(bytes.len());
                // A sentence-final period is not part of the value.
                if end > start && bytes[end - 1] == b'.' {
                    end -= 1;
                }
                (start, end)
            };
            // An existing marker value stands as-is: the
            // value scan stops at `]`, so `[redacted]` reads
            // as `[redacted` here and re-masking it produced
            // `[redacted]]`. The shared pass already judged
            // any follower behind the marker.
            // Benign topic value (`passphrase=menu`,
            // `password=page`, `token=ring`) stands
            // exact like its spaced twin; a credential
            // value still masks.
            let benign_value = {
                let value = crabby_redact::supplement::folded_text(&field[start..end]);
                benign_topic_follower(&value) && !credential_segment(&value)
            };
            if end > start
                && !benign_value
                && &field[start..end] != "[redacted]"
                && !field[start..].starts_with("[redacted]")
            {
                ranges.push((start, end));
            }
            matched = true;
            break;
        }
        let _ = matched;
        i += 1;
    }
    ranges
}

/// JWT ranges: three base64url segments, header starting `eyJ`
/// (base64 of `{"`). Masked whole, signature included.
fn jwt_ranges(field: &str) -> Vec<(usize, usize)> {
    let bytes = field.as_bytes();
    let mut ranges = Vec::new();
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        let boundary = field.is_char_boundary(i)
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || matches!(bytes[i - 1], b'_' | b'-' | b'.')));
        if boundary && &bytes[i..i + 3] == b"eyJ" {
            let mut pos = i;
            let mut ok = true;
            for seg in 0..3 {
                let start = pos;
                while pos < bytes.len()
                    && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'_' | b'-'))
                {
                    pos += 1;
                }
                if pos - start < 4 {
                    ok = false;
                    break;
                }
                if seg < 2 {
                    if bytes.get(pos) == Some(&b'.') {
                        pos += 1;
                    } else {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                ranges.push((i, pos));
                i = pos;
                continue;
            }
        }
        i += 1;
    }
    ranges
}

/// `key=value`, `key: value`, JSON `"key": "value"` (and single
/// quotes), `Authorization: Bearer/Basic <cred>`, bare
/// `Bearer <cred>`, and URL userinfo (`scheme://user:pass@host`).

/// Folded alphanumeric segments of a token, shared-home
/// spelling (`bindpw&equals;plainsecret` segments as
/// `bindpw` / `plainsecret`).
fn folded_segments(token: &str) -> Vec<String> {
    segments_of_folded(&crabby_redact::supplement::folded_text(token))
}

fn segments_of_folded(folded: &str) -> Vec<String> {
    // `?` is a segment boundary (`plainsecret?y=2` judges
    // the credential segment, the query neighbour stands),
    // but a folded `?` is also the wildcard spelling of
    // unknown glyph material inside a word
    // (`p?ssword` for a non-ASCII key spelling), so the
    // whole `?`-joined run is judged as a segment too:
    // either spelling arms, neither shields the other.
    let mut segs = Vec::new();
    for run in folded.split(|c: char| !(c.is_ascii_alphanumeric() || c == '?')) {
        if run.is_empty() {
            continue;
        }
        if run.contains('?') {
            segs.extend(
                run.split('?')
                    .filter(|seg| !seg.is_empty())
                    .map(str::to_string),
            );
        }
        segs.push(run.to_string());
    }
    segs
}

/// A segment that is credential material by category:
/// a supplement key (or compound ending in one), a
/// digit-bearing generic value, or a long opaque run.
/// Ordinary prose segments (`today`, `signal`,
/// `keystone`, `banana`) are not.
fn credential_segment(seg: &str) -> bool {
    if seg.is_empty() || seg.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // A compound label whole (`operatorsid`,
    // `operatornameinfo`, `womeninfo`) is label
    // material, never credential material buried in
    // its spelling; its follower judges by label
    // category, benign twins exact.
    if metadata_agent_compound(seg) || ordinary_compound_label(seg) || ordinary_label_whole(seg) {
        return false;
    }
    // Unknown digit head in tail position
    // (`menu=hunter2`, `colleague@hunter2`,
    // `bindpw-hunter2`, `token=abc123`,
    // `colleague\menu\report2024`) is generic
    // credential material itself and masks by its
    // own category; in label position the same
    // segment is the digit compound label whole,
    // benign twins exact (`pkcs12=menu`,
    // `hunter2 page`), judged by the label-position
    // guards in every sink.
    if digit_unknown_compound_label(seg) {
        return crabby_redact::supplement::generic_credential_value(seg);
    }
    if identity_compound_label(seg) {
        // A completed credential compound in tail
        // position (`plainsecret`, `dbsecret`,
        // `clearsecret` behind `machinexyz=`, `pilot=`,
        // `colleague/`, `bindpw-`) is credential
        // material itself and masks by its own
        // category; in label position the same segment
        // is the compound label whole, benign twins
        // exact. A topic identity compound
        // (`operatorinfo`, `kinginfo`, `bananainfo`)
        // is label material whole in every position.
        return !topic_compound_label(seg)
            && crabby_redact::supplement::supplement_bare_key_word(seg);
    }
    // Hex blobs (`code=0xdeadbeef`) are local placeholder
    // material, not a credential tail.
    if seg.starts_with("0x") || (seg.len() >= 8 && seg.chars().all(|c| c.is_ascii_hexdigit())) {
        return false;
    }
    bare_key_segment(seg)
        || (seg.chars().any(|c| c.is_ascii_digit())
            && seg.chars().any(|c| c.is_ascii_alphabetic())
            && crabby_redact::supplement::generic_credential_value(seg))
        || (seg.len() >= 16
            && seg.chars().any(|c| c.is_ascii_digit())
            && seg.chars().any(|c| c.is_ascii_alphabetic()))
}

/// An alphabetic credential tail by category: a plain
/// letters-only segment the shared generic-value
/// judgement arms (`correcthorse`, `banana`, `alice`),
/// not a prose topic word (`menu`, `ring`, `rotation`).
/// In credential position (behind a marker, joined by
/// `@` with no valid email domain, badge-joined) such a
/// tail arms exactly like its digit-bearing twin
/// (`hunter2`); as an ordinary path/email segment it
/// stands (`/home/user/today`, `user@example.com`).
fn alphabetic_tail_segment(seg: &str) -> bool {
    seg.len() >= 5
        && seg.chars().all(|c| c.is_ascii_alphabetic())
        && crabby_redact::supplement::generic_credential_value(seg)
        && !crabby_redact::supplement::PROSE_WORDS.contains(&seg)
}

/// Benign topic follower by value judgement
/// (`master volume`, `login page`, `operator menu`,
/// `king home`, `bananainfo today`, `secret dark`,
/// `token light`, `password version`, `driver type`,
/// `vendor status`, `device id`, `product name`,
/// `model data`, `mouse info`, `bios hobby`,
/// `usb profile`, `cpu notes`, `domain general`,
/// `path security`, `disk window`, `volume screen`,
/// `size desktop`, `chair laptop`, `desk word`,
/// `lamp phrase`, `door summary`, `camera address`,
/// `bicycle settings`, `train config`, `plane option`,
/// `boat preference`, `ship title`, `car description`,
/// `truck location`, `bus category`, `road class`,
/// `bridge group`, `mountain team`, `forest department`,
/// `ocean company`, `beach office`, `island school`,
/// `desert hospital`, `town store`, `farm market`,
/// `garden hotel`, `park museum`): the follower
/// stands exact behind an identity label, exactly
/// like `bindpw menu`/`token ring`/`login page`; a
/// passphrase follower (`correcthorse`, `banana`,
/// `orange`, `citizenship`, `university`, `hunter`,
/// `alice`) arms.
fn benign_topic_follower(seg: &str) -> bool {
    if matches!(
        seg,
        "correcthorse"
            | "banana"
            | "orange"
            | "citizenship"
            | "university"
            | "hunter"
            | "alice"
            | "plainsecret"
            | "dbsecret"
            | "clearsecret"
            | "rawsecret"
            | "opensecret"
            | "textsecret"
            | "topsecret"
            | "address"
            | "handbook"
            | "uuid"
            | "guid"
            | "udid"
            | "imei"
            | "meid"
            | "esn"
            | "mac"
            | "serial"
    ) {
        return false;
    }
    RESIDUE_MORPHEMES.contains(&seg)
        || ORDINARY_HEADS.contains(&seg)
        || DEVICE_ROLE_STEMS.contains(&seg)
        || UNKNOWN_NOUN_HEADS.contains(&seg)
        || ordinary_exact_word(seg)
        || matches!(
            seg,
            "page"
                | "menu"
                | "home"
                | "today"
                | "dark"
                | "light"
                | "volume"
                | "level"
                | "drive"
                | "hub"
                | "boot"
                | "signature"
                | "version"
                | "versions"
                | "type"
                | "types"
                | "status"
                | "statuses"
                | "id"
                | "ids"
                | "ring"
                | "rotation"
                | "business"
                | "solution"
                | "policy"
                | "update"
                | "change"
                | "entry"
                | "reset"
                | "check"
                | "audit"
                | "hygiene"
                | "expiry"
                | "expiration"
                | "age"
                | "strength"
        )
}

/// A spaced alphabetic passphrase follower (`login
/// correcthorse`, `apikey correct-horse`): alphabetic
/// segments whose joined spelling is a generic
/// credential value, long enough that ordinary topic
/// followers stand by value judgement (`bindpw menu`,
/// `token ring`, `token count`, `password today`).
fn alphabetic_passphrase_word(joined: &str) -> bool {
    joined.len() >= 6
        && joined.chars().all(|c| c.is_ascii_alphabetic())
        && !matches!(joined, "version" | "versions")
        && !benign_topic_follower(joined)
        && crabby_redact::supplement::generic_credential_value(joined)
        && !crabby_redact::supplement::PROSE_WORDS.contains(&joined)
}

fn alphabetic_passphrase_follower(segs: &[String]) -> bool {
    !segs.is_empty()
        && segs
            .iter()
            .all(|seg| seg.len() >= 4 && seg.chars().all(|c| c.is_ascii_alphabetic()))
        && {
            let joined: String = segs.concat();
            // A metadata topic follower (`driver version`,
            // `password version`) stands like the prose
            // topic followers (`token ring`,
            // `password rotation`); a passphrase follower
            // (`correcthorse`, `banana`) arms.
            joined.len() >= 6
                && !matches!(joined.as_str(), "version" | "versions")
                && !benign_topic_follower(&joined)
                && crabby_redact::supplement::generic_credential_value(&joined)
                && !crabby_redact::supplement::PROSE_WORDS.contains(&joined.as_str())
        }
}

/// An identity label segment (`login`, `username`,
/// `userid`, `loginname`, `accountname`,
/// `emailaddress`, `db-login`): the spaced follower is
/// an identity value, judged like a credential tail
/// behind a shared key label. Compound spellings judge
/// by stem category, never a finite label or residue
/// list: an identity stem carrying any residue
/// (`logininfo`, `userinfo`, `loginx`, `logindata`)
/// and the sign-in/log-on/admin synonyms judge exactly
/// like the bare stem, in spaced, assignment and
/// property-key sinks alike. Benign topic followers
/// stand by value judgement (`login page`,
/// `username field`, `account settings`,
/// `username=menu`); a stem-prefixed ordinary compound
/// (`userguide`, `accounting`) arms a passphrase
/// follower fail-closed, pinned as a conflict.
const IDENTITY_STEMS: &[&str] = &[
    "login",
    "signin",
    "signon",
    "logon",
    "admin",
    "username",
    "user",
    "account",
    "email",
    "identity",
    "principal",
    "handle",
    // Key-label stems whose compound spellings judge
    // like the bare label (`sessionid`, `authinfo`,
    // `apiinfo`, `codeinfo`, `privateinfo`,
    // `refreshinfo`, `mfainfo`), never ordinary topic
    // compounds standing with a passphrase follower.
    // Recovery/backup are credential stems in the
    // same category (`recoveryinfo`, `backupinfo`,
    // `operatorrecovery`, `studentbackup`,
    // `passwordrecovery` judge like `recoverycode`,
    // `backupcode`, `loginrecovery` and
    // `accountbackup`), never prose residue standing
    // with a passphrase follower.
    "session",
    "auth",
    "api",
    "code",
    "private",
    "refresh",
    "mfa",
    "recovery",
    "backup",
];

/// Person-role stems carrying any residue
/// (`mailbox`, `contactinfo`, `personname`,
/// `guestbook`, `membership`, `spokesperson`): the
/// follower is a person's identity value, judged
/// exactly like an account-stem follower in spaced,
/// assignment and property-key sinks alike. The
/// secretary stem judges here too, for sink parity:
/// the property sink already treats the label as
/// sensitive by its secret material, so the display
/// sink judges the same label category
/// (`secretary=correcthorse` arms, `secretary=menu`
/// stands exact, the standalone label is never
/// mangled), plural and secretarial spellings alike.
const PERSON_STEMS: &[&str] = &[
    "mail",
    "contact",
    "person",
    "guest",
    "member",
    "human",
    "woman",
    "secretary",
    "secretari",
    // Kinship, age and person nouns outside the
    // agent morphology (`child`, `friend`,
    // `sibling`, `spouse`, `cousin`, `boy`, `girl`):
    // the same person category as `woman`/`person`/
    // `guest`/`member`, carrying any residue
    // (`childxyz`, `friendinfo`, `siblinghobby`,
    // `spouseinfo`, `cousinhobby`) in assignment,
    // spaced, colon, glued and property-key sinks
    // alike, benign twins exact. Agent-morphology
    // kinship spellings (`mother`, `father`,
    // `sister`, `brother`, `daughter`) already judge
    // by the `-er` agent category, board compounds
    // included (`motherboard`, `daughterboard` arm a
    // passphrase follower fail-closed, benign twins
    // exact, pinned as a conflict).
    "child",
    "friend",
    "sibling",
    "spouse",
    "cousin",
    "parent",
    "husband",
    "wife",
    "boy",
    "girl",
    "baby",
    "infant",
    "toddler",
    "teen",
    "youth",
    "adult",
    "relative",
    "aunt",
    "uncle",
    "niece",
    "nephew",
    "lady",
    "gentleman",
    "grandma",
    "grandpa",
    "grandchild",
    "grandson",
    "granddaughter",
    "orphan",
    "widow",
    // Person pronouns (`someone`, `anyone`, `nobody`,
    // `somebody`, `anybody`, `everyone`, `everybody`)
    // judge in the same person category, compounds
    // included (`someoneinfo`, `anybodyname`,
    // `everyoneinfo` arm, benign twins exact,
    // standalone exact, property sink agreeing).
    "someone",
    "anyone",
    "nobody",
    "somebody",
    "anybody",
    "everyone",
    "everybody",
    // Irregular plural person stem, judged by the
    // residue category in `stem_segment_matches`
    // (`menxyz`, `meninfo`, `menhobby` arm like
    // `woman`/`women`; `menu`, `menuhobby` and
    // `mental` stand ordinary).
    "men",
];

/// Device/software-role stems in this crate's domain
/// (`driver`, `vendor`, `adapter`, `server`,
/// `computer`, `manager`, `provider`, `browser`,
/// `editor`, `viewer`, `printer`, `router`,
/// `monitor`, `controller`, `processor`, `sensor`,
/// `motor`): agent-suffix spellings that name a
/// device or program, not a person, so they stay
/// ordinary metadata labels (`Driver version`,
/// `Vendor ID`, `Adapter name`, `device
/// correcthorse`, `colleague correcthorse`) while a
/// credential-shaped follower still masks by its own
/// category (`operator=plainsecret` and
/// `driver=plainsecret` alike).
const DEVICE_ROLE_STEMS: &[&str] = &[
    "driver",
    "vendor",
    "adapter",
    "server",
    "computer",
    "manager",
    "provider",
    "browser",
    "editor",
    "viewer",
    "printer",
    "scanner",
    "router",
    "monitor",
    "speaker",
    "charger",
    "controller",
    "processor",
    "connector",
    "converter",
    "receiver",
    "transmitter",
    "sensor",
    "motor",
    "heater",
    "cooler",
    "projector",
    "amplifier",
    "generator",
    "inverter",
    "transformer",
    "capacitor",
    "resistor",
    "transistor",
    "oscillator",
    "actuator",
    "emulator",
    "simulator",
    "compiler",
    "interpreter",
    "debugger",
    "reader",
    "writer",
    "player",
    "recorder",
    "meter",
    "manufacturer",
];

/// Ordinary boundary/topic heads: a person noun
/// outside the agent morphology (`pilot`, `guard`,
/// `colleague`, `representative`), or a topic head
/// (`general`, `theme`, `menu`, `host`, `product`,
/// `today`, `device`), carrying any alphabetic
/// residue is an ordinary compound label whole
/// (`generalhobby`, `pilothobby`, `driverhobby`
/// with a device head): benign twins exact, a
/// passphrase follower stands like the pinned
/// identity-label boundary, a credential-shaped
/// follower masks by its own category, and the
/// property key is not sensitive. An identity,
/// person or recovery/backup stem spelled in the
/// compound overrides the ordinary head
/// (`driverlogin`, `pilotbackup`, `generalrecovery`
/// arm like their identity twins). A fragment agent
/// spelling buried in an ordinary head (`gener` in
/// `generalhobby`, `represent` in `representative`)
/// never judges the compound identity.
const ORDINARY_HEADS: &[&str] = &[
    "pilot",
    "guard",
    "proxy",
    "delegate",
    "candidate",
    "witness",
    "beneficiary",
    "citizen",
    "representative",
    "colleague",
    "captain",
    "nurse",
    "judge",
    "clerk",
    "device",
    "theme",
    "menu",
    "host",
    "product",
    "today",
    "general",
    // Topic heads in this crate's domain (`machine`,
    // `public`, `access`, `system`, `software`,
    // `hardware`, `firmware`, `display`, `battery`,
    // `storage`, `memory`, `network`): pinned
    // ordinary compound heads exactly like
    // `general`/`device`, carrying any residue
    // (`machinexyz`, `publicxyz`, `accessxyz`,
    // `systeminfo`, `firmwareversion`,
    // `batterystatus`, `displayname`,
    // `storagecapacity`) with a passphrase follower
    // standing, benign twins exact, the property
    // key not sensitive, and a credential-shaped
    // follower masking by its own category. A
    // credential or identity stem in the compound
    // overrides the topic head (`accesskey`,
    // `publickey`, `machinepassword` arm like their
    // credential twins), and an exact identifier
    // pattern key (`machineid`, `hardwareid`) stays
    // sensitive in the property sink by its pattern.
    "machine",
    "public",
    "access",
    "system",
    "software",
    "hardware",
    "firmware",
    "display",
    "battery",
    "storage",
    "memory",
    "network",
    // Domain topic heads pinned ordinary exactly
    // like `machine`/`access`/`general`: a service,
    // privacy, safety, protection, firewall, home or
    // update compound carrying any residue stands
    // with a passphrase follower, benign twins exact,
    // the property key not sensitive, while a
    // credential residue overrides the head
    // (`servicesecret`, `privacysecret`,
    // `homesecret` arm like `generalsecret`).
    "service",
    "privacy",
    "safety",
    "protection",
    "firewall",
    "home",
    "update",
    // Device/domain topic heads in this crate's
    // domain (`modelname`, `mouseinfo`, `biosinfo`,
    // `usbinfo`, `cpuinfo`, `domaininfo`, `pathinfo`,
    // `diskinfo`, `volumeinfo`, `sizeinfo` stand like
    // `machineinfo`/`displayname`, benign twins exact,
    // the property key not sensitive, a credential
    // residue overriding the head like
    // `servicesecret`).
    "model",
    "mouse",
    "microphone",
    "webcam",
    "headset",
    "headphone",
    "earphone",
    "cable",
    "cord",
    "plug",
    "socket",
    "port",
    "slot",
    "bay",
    "drive",
    "disk",
    "volume",
    "partition",
    "path",
    "domain",
    "workgroup",
    "subnet",
    "gateway",
    "dns",
    "dhcp",
    "bluetooth",
    "wifi",
    "ethernet",
    "wireless",
    "wired",
    "usb",
    "pci",
    "pcie",
    "sata",
    "nvme",
    "scsi",
    "ide",
    "raid",
    "bios",
    "uefi",
    "chipset",
    "cpu",
    "gpu",
    "ram",
    "rom",
    "cache",
    "core",
    "thread",
    "clock",
    "hub",
    "switch",
    "modem",
    "antenna",
    "voltage",
    "current",
    "fan",
    "cooling",
    "heating",
    "pump",
    "valve",
    "relay",
    "fuse",
    "breaker",
    "button",
    "led",
    "light",
    "indicator",
    "alarm",
    "warning",
    "error",
    "condition",
    "mode",
    "snapshot",
    "filesystem",
    "format",
    "size",
    "length",
    "width",
    "height",
    "depth",
    "weight",
    "mass",
    "area",
    "diameter",
    "angle",
    "slope",
    "speed",
    "velocity",
    "acceleration",
    "force",
    "pressure",
    "torque",
    "energy",
    "resistance",
    "capacitance",
    "inductance",
    "frequency",
    "wavelength",
    "amplitude",
    "phase",
    "impedance",
    "conductance",
    "reactance",
    "susceptance",
    "admittance",
    "permittivity",
    "permeability",
    "conductivity",
    "resistivity",
    "density",
    "viscosity",
    "elasticity",
    "plasticity",
    "hardness",
    "toughness",
    "brittleness",
    "ductility",
    "malleability",
];

fn ordinary_head_segment(seg: &str) -> bool {
    ORDINARY_HEADS
        .iter()
        .chain(DEVICE_ROLE_STEMS.iter())
        .any(|head| {
            seg == *head
                || seg.strip_prefix(head).is_some_and(|residue| {
                    !residue.is_empty() && residue.bytes().all(|b| b.is_ascii_lowercase())
                })
        })
}

/// Longest ordinary, boundary, device or topic head
/// spelled at the segment head, exact or carrying an
/// alphabetic residue (`colleague` in
/// `colleaguestatus`, `machine` in `machinexyz`,
/// `general` in `generalhobby`): a stem spelling
/// buried inside or crossing that head spelling
/// (`guest` in `colleaguestatus`) is head material,
/// never an identity stem judging the compound, so
/// every sink agrees with the pinned ordinary
/// boundary (`colleaguestatus` stands in display and
/// property alike, exactly like `pilotstatus`).
fn ordinary_head_prefix_len(seg: &str) -> usize {
    ORDINARY_HEADS
        .iter()
        .chain(DEVICE_ROLE_STEMS.iter())
        .filter(|head| {
            seg.strip_prefix(**head).is_some_and(|residue| {
                residue.is_empty() || residue.bytes().all(|b| b.is_ascii_lowercase())
            })
        })
        .map(|head| head.len())
        .max()
        .unwrap_or(0)
}

/// Credential stems by category: every supplement
/// key spelling, plus the credential stems the
/// supplement key set does not carry (`vault`,
/// `passkey`, `recovery`, `backup`). A credential
/// stem carrying any alphabetic residue is the
/// compound label whole in label position
/// (`secretxyz`, `secretinfo`, `secrethobby`,
/// `passwordinfo`, `tokenxyz`, `credentialxyz`,
/// `seedxyz`, `seedwords`, `mnemonicinfo`,
/// `vaultxyz`, `seedphrase`, `mnemonicphrase`,
/// `passkeyinfo` arm a passphrase follower exactly
/// like `recoveryxyz`/`backupinfo`), benign twins
/// exact, property sink agreeing, never a finite
/// residue list. A topic residue spelling
/// (`secretinfo`, `seedphrase`, `tokenring`,
/// `secretmenu`, `keyboard`) is the topic compound
/// whole standalone; a credential-shaped residue
/// (`secretcorrecthorse`, `secretcitizenship`)
/// still splits at the stem standalone, while the
/// same segment in label position is the compound
/// label whole and arms its follower, benign twins
/// exact, exactly like `operatorcitizenship`. A
/// credential stem behind a known compound head
/// (`generalsecret`, `pilotvault`,
/// `operatorsecretinfo`, `studentpasskeyinfo`)
/// overrides the ordinary head like
/// `pilotbackup`; a completed credential compound
/// behind an unknown prefix (`plainsecret`,
/// `dbsecret`) is credential material itself and
/// still masks whole, never a label standing exact.
/// Credential stems beyond the supplement key set:
/// credential material (`cert`, `certificate`,
/// `hash`, `salt`, `cipher`, `crypt`, `encryption`,
/// `decryption`, `signing`, `biometric`,
/// `fingerprint`), credential containers (`vault`,
/// `wallet`, `keychain`, `keystore`, `keyring`,
/// `truststore`), authentication protocols (`ssh`,
/// `gpg`, `pgp`, `tls`, `ssl`, `saml`, `sso`,
/// `openid`, `kerberos`, `ldap`, `radius`, `fido`,
/// `webauthn`, `totp`, `hotp`), and the
/// credential-adjacent heads whose residue judgement
/// must not flip on the residue spelling
/// (`certificateinfo`/`certificatexyz`,
/// `encryptioninfo`/`encryptionxyz`,
/// `sharedinfo`/`sharedxyz`, `secureinfo`,
/// `trustinfo`, `verificationinfo` judge exactly
/// like `recoveryinfo`/`backupxyz` in every sink).
/// A credential stem carrying any alphabetic residue
/// is the compound label whole in label position,
/// benign twins exact, property sink agreeing,
/// never a finite residue list; the exact stem
/// label arms like `vault`/`passkey`.
const EXTRA_CREDENTIAL_STEMS: &[&str] = &[
    "vault",
    "passkey",
    "recovery",
    "backup",
    "cert",
    "certificate",
    "hash",
    "salt",
    "ssh",
    "gpg",
    "pgp",
    "tls",
    "ssl",
    "saml",
    "sso",
    "openid",
    "kerberos",
    "ldap",
    "radius",
    "fido",
    "webauthn",
    "totp",
    "hotp",
    "wallet",
    "encryption",
    "decryption",
    "crypt",
    "cipher",
    "signing",
    "biometric",
    "fingerprint",
    "thumbprint",
    "keychain",
    "keystore",
    "keyring",
    "truststore",
    "shared",
    "share",
    "sharing",
    "secure",
    "trust",
    "verification",
    "verify",
    "authentication",
    "masterkey",
    // Credential-adjacent heads whose residue
    // judgement must not flip on the residue
    // spelling (`privilegeinfo`/`privilegexyz`,
    // `rootinfo`/`rootxyz`, `primaryinfo`,
    // `secondaryinfo`, `digitalinfo`,
    // `verifiedinfo`, `masterinfo`/`masterxyz`,
    // `permissioninfo` judge exactly like
    // `recoveryinfo`/`backupxyz` in every sink,
    // benign twins exact, a single metadata residue
    // standing like `encryptiontype`).
    "privilege",
    "root",
    "primary",
    "secondary",
    "digital",
    "verified",
    "master",
    "permission",
    "sudo",
    "superuser",
    "elevated",
    "elevation",
    "validated",
    "certified",
    "approved",
    "facial",
    "retina",
    "iris",
    "voiceprint",
];

fn credential_stem(stem: &str) -> bool {
    crabby_redact::supplement::SUPPLEMENT_KEYS.contains(&stem)
        || EXTRA_CREDENTIAL_STEMS.contains(&stem)
}

/// Credential-adjacent exact labels (`restricted`,
/// `sensitive`, `locked`, `hidden`, `official`,
/// `legal`, `active`, `local`, `main`, `head`,
/// `deputy`, `executive`, `database`, `unit`,
/// `confidential`, `classified`, `internal`,
/// `personal`, `remote`, `virtual`): the exact
/// label arms a passphrase follower like `vault`,
/// benign twins exact, standalone exact, property
/// sink agreeing, and its compound spellings judge
/// by the same category whatever residue they carry
/// (`restrictedinfo`, `sensitivehobby`,
/// `lockedphrase`, `hiddenname`, `officialdata`,
/// `legalprofile`, `activenotes`, `localgeneral`,
/// `mainsummary`, `headsettings`, `deputyconfig`,
/// `executivesecurity`, `databasewindow`,
/// `unitoffice`, `confidentialrole`,
/// `classifiedcompany`, `internaldomain`,
/// `personalunit` arm, benign twins exact), never
/// flipping on the residue spelling. A single
/// metadata or prose residue is the metadata
/// boundary exactly like `secretpage`/`secretversion`
/// (`restrictedpage`, `databaseversion`,
/// `executivetype`, `deputystatus` stand, benign
/// twins exact, property key not sensitive), while
/// an `id` residue arms like `personid`
/// (`restrictedid`, `databaseid`, `executiveid`).
/// Short common spellings judge exact only, never
/// as a stem fragment inside an ordinary word
/// (`domain`, `remain`, `heading`, `headset`,
/// `locale`, `activity`, `united` stand ordinary
/// whole). The pinned topic heads (`security`,
/// `window`, `office`, `role`, `domain`, `company`,
/// `general`, `machine`, `display`, `service`,
/// `privacy`) stand unchanged.
const CATEGORY_EXACT_LABELS: &[&str] = &[
    "restricted",
    "sensitive",
    "locked",
    "hidden",
    "official",
    "legal",
    "active",
    "local",
    "main",
    "head",
    "deputy",
    "executive",
    "database",
    "unit",
    "confidential",
    "classified",
    "internal",
    "personal",
    "remote",
    "virtual",
    "protected",
    "authorized",
    "authenticated",
    "encrypted",
    "signed",
    "sealed",
    "privileged",
];

fn category_exact_label(seg: &str) -> bool {
    CATEGORY_EXACT_LABELS.contains(&seg)
}

/// Metadata or prose residue behind a category exact
/// head (`restrictedpage`, `databaseversion`,
/// `executivehome`, `deputytoday`): the pinned
/// metadata boundary exactly like `secretpage`,
/// never an identity compound arming its follower.
fn category_metadata_residue(residue: &str) -> bool {
    [
        "version",
        "type",
        "status",
        "page",
        "home",
        "today",
        "dark",
        "light",
        "rotation",
        "business",
        "solution",
        "policy",
        "update",
        "change",
        "entry",
        "reset",
        "check",
        "audit",
        "hygiene",
        "expiry",
        "expiration",
        "age",
        "strength",
        "volume",
        "level",
        "drive",
        "hub",
        "boot",
        "signature",
    ]
    .iter()
    .any(|morpheme| {
        residue.strip_prefix(morpheme).is_some_and(|tail| {
            tail.is_empty() || tail == "s" || (morpheme.ends_with('s') && tail == "es")
        })
    })
}

/// Category exact head carrying a compound residue
/// (`restrictedinfo`, `databasexyz`,
/// `executivecitizenship`, `deputyid`,
/// `officialaddress`, `legalmenu`): the compound
/// label whole in label position, benign twins
/// exact, property sink agreeing. A metadata or
/// prose residue stands by the metadata boundary
/// above; a topic residue stands exact standalone,
/// a credential-shaped residue still splits at the
/// head standalone (`restrictedcitizenship`).
fn category_compound_label(seg: &str) -> bool {
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(cached) = CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = category_compound_label_uncached(seg);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

fn category_compound_label_uncached(seg: &str) -> bool {
    if !seg.bytes().all(|b| b.is_ascii_lowercase()) || seg.len() > 2048 {
        return false;
    }
    CATEGORY_EXACT_LABELS.iter().any(|head| {
        // A longer ordinary device head spelled whole
        // at the segment head (`headsetinfo`,
        // `headphoneinfo`) is the pinned device
        // boundary like `earphoneinfo`/`mouseinfo`,
        // never the category head `head` glued to a
        // residue; the category compound itself
        // (`headinfo`, `headinginfo`) still arms.
        ordinary_head_prefix_len(seg) <= head.len()
            && seg.strip_prefix(head).is_some_and(|residue| {
                !residue.is_empty()
                && !category_metadata_residue(residue)
                // Ordinary derivation residue is the
                // ordinary word whole (`heading`,
                // `headline`, `mainline`, `mainland`,
                // `mainframe`, `maintain`, `locale`,
                // `locality`, `united`, `unity`,
                // `legally`, `officially`,
                // `personality`, `remotely`,
                // `virtually`, `headset`), never the
                // category head glued to a tail.
                && !matches!(
                    residue,
                    "dom"
                        | "ship"
                        | "hood"
                        | "ion"
                        | "en"
                        | "ing"
                        | "ess"
                        | "s"
                        | "es"
                        | "ly"
                        | "ful"
                        | "less"
                        | "ness"
                        | "ment"
                        | "ity"
                        | "ance"
                        | "ence"
                        | "able"
                        | "ible"
                        | "ous"
                        | "ive"
                        | "al"
                        | "ic"
                        | "er"
                        | "or"
                        | "est"
                        | "ish"
                        | "y"
                        | "ed"
                        | "e"
                        | "set"
                        | "line"
                        | "land"
                        | "frame"
                        | "tain"
                        | "quarters"
                        | "ize"
                        | "ization"
                )
            })
    })
}

fn category_topic_compound_label(seg: &str) -> bool {
    if !category_compound_label(seg) {
        return false;
    }
    CATEGORY_EXACT_LABELS.iter().any(|head| {
        seg.strip_prefix(head).is_some_and(|residue| {
            if residue.is_empty() || category_metadata_residue(residue) {
                return false;
            }
            let valid = residue_validity(residue);
            residue_sequence_at(residue, &valid, 0, true)
                || pinned_topic_head(residue)
                || category_exact_label(residue)
                || title_person_exact(residue)
                || credential_stem(residue)
                || matches!(
                    residue,
                    "xyz" | "quiz" | "exam" | "test" | "address" | "addresses"
                )
                || (residue.len() < 6
                    && !matches!(residue, "banana" | "orange" | "hunter" | "alice" | "secret"))
                || (ordinary_exact_word(residue)
                    && !matches!(
                        residue,
                        "banana"
                            | "orange"
                            | "citizenship"
                            | "university"
                            | "correcthorse"
                            | "hunter"
                            | "alice"
                            | "plainsecret"
                    ))
        })
    })
}

/// Short person stems (`man`, `son`, `dad`, `mom`,
/// `mum`, `kid`, `guy`, `gal`): the same person
/// category as `woman`/`child`/`friend`, judged by
/// residue category like the irregular plural `men`
/// so ordinary spellings carrying the stem as a
/// fragment stand exact (`manager`, `manual`,
/// `manifest`, `mango`, `song`, `sonar`, `sonic`,
/// `kidney`, `moment`, `galaxy`), while a fragment,
/// topic or long residue arms in every sink
/// (`manxyz`, `maninfo`, `manhobby`, `sonxyz`,
/// `soninfo`, `dadinfo`, `kidinfo`), benign twins
/// exact, the exact stem label arming like `woman`.
const SHORT_PERSON_STEMS: &[&str] = &["man", "son", "dad", "mom", "mum", "kid", "guy", "gal"];

fn short_person_exact(seg: &str) -> bool {
    SHORT_PERSON_STEMS.contains(&seg)
}

fn short_person_residue(residue: &str) -> bool {
    // Single metadata residue is the pinned metadata
    // boundary (`mantype`, `manversion` stand like
    // `operatortype`); `id` residue is identity
    // material and arms like `personid`.
    if ["type", "types", "version", "versions", "status", "statuses"].contains(&residue) {
        return false;
    }
    residue.len() >= 3
        && !residue.starts_with('u')
        && (residue
            .bytes()
            .all(|b| !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
            || RESIDUE_MORPHEMES
                .iter()
                .any(|morpheme| residue.starts_with(morpheme))
            || residue.len() >= 6)
}

fn short_person_compound_label(seg: &str) -> bool {
    if !seg.bytes().all(|b| b.is_ascii_lowercase()) || ordinary_head_segment(seg) {
        return false;
    }
    SHORT_PERSON_STEMS.iter().any(|stem| {
        if seg == *stem {
            return true;
        }
        if let Some(residue) = seg.strip_prefix(stem) {
            if short_person_residue(residue) {
                return true;
            }
        }
        // Stem behind a kinship prefix (`grandson`,
        // `stepson`, `godson`, and their compounds)
        // judges like the head spelling; a stem
        // buried in an ordinary word (`mango`,
        // `song`) never does.
        ["grand", "step", "god"].iter().any(|prefix| {
            seg.strip_prefix(prefix)
                .and_then(|rest| rest.strip_prefix(stem))
                .is_some_and(|residue| residue.is_empty() || short_person_residue(residue))
        })
    })
}

/// Topic spelling of a short person compound
/// (`maninfo`, `sonhobby`, `dadinfo`): the
/// standalone label stands exact, never a label
/// glued to its residue, exactly like `childinfo`.
fn short_person_topic_compound_label(seg: &str) -> bool {
    if !short_person_compound_label(seg) {
        return false;
    }
    let valid = residue_validity(seg);
    SHORT_PERSON_STEMS.iter().any(|stem| {
        seg.match_indices(stem).any(|(pos, _)| {
            (pos == 0 || ["grand", "step", "god"].contains(&&seg[..pos]))
                && (pos + stem.len() == seg.len()
                    || residue_sequence_at(seg, &valid, pos + stem.len(), true))
        })
    })
}

/// Title, kinship and marital person stems outside
/// the agent morphology and the tail-matching person
/// stems (`king`, `queen`, `prince`, `princess`,
/// `lord`, `sir`, `miss`, `madam`, `madame`,
/// `bride`, `groom`, `fiance`, `duke`, `duchess`,
/// `baron`, `pope`, `actor`, `actress`, `waiter`,
/// `waitress`, `hostess`, `goddess`): the same
/// person category as `woman`/`child`/`friend`,
/// judged head-only by residue category so ordinary
/// spellings carrying the stem as a fragment stand
/// exact (`working`, `parking`, `kingdom`,
/// `mission`, `missing`, `siren`, `discount`,
/// `account`, `pearl`, `lordship`, `kingship`),
/// while a topic, fragment, credential or long
/// residue arms in every sink (`kinginfo`,
/// `kingxyz`, `fiancehobby`, `queeninfo`,
/// `madameid`, `kingsecret`), benign twins exact,
/// the exact stem label arming like `woman`.
const TITLE_PERSON_STEMS: &[&str] = &[
    "king",
    "queen",
    "prince",
    "princess",
    "lord",
    "lady",
    "sir",
    "miss",
    "madam",
    "madame",
    "bride",
    "groom",
    "fiance",
    "fiancee",
    "duke",
    "duchess",
    "baron",
    "baroness",
    "countess",
    "earl",
    "pope",
    "priest",
    "priestess",
    "monk",
    "nun",
    "saint",
    "hero",
    "heroine",
    "actor",
    "actress",
    "waiter",
    "waitress",
    "hostess",
    "goddess",
    "brother",
    "sister",
    "mother",
    "father",
    "daughter",
    "son",
    "husband",
    "wife",
    "widow",
    "widower",
    "bachelor",
    "spinster",
    "emperor",
    "empress",
    "sultan",
    "sheikh",
    "bishop",
    "cardinal",
    "abbot",
    "abbess",
    "rabbi",
    "imam",
    "pastor",
    "chaplain",
    "deacon",
    "friar",
    "hermit",
    "pilgrim",
    "prophet",
    "apostle",
    "disciple",
    "martyr",
    "angel",
    "demon",
    "witch",
    "wizard",
    "warlock",
    "vampire",
    "zombie",
    "ghost",
    "spirit",
    "fairy",
    "elf",
    "dwarf",
    "giant",
    "troll",
    "ogre",
    "padre",
    "compadre",
    "senor",
    "senora",
    "senorita",
    "monsieur",
    "dame",
    "damsel",
    "maiden",
    "lass",
    "attorney",
    "solicitor",
    "barrister",
    "lad",
    "chap",
    "fellow",
    "bloke",
    "dude",
    "buddy",
    "pal",
    "mate",
    "chum",
    "crony",
    // Person and authority nouns outside the agent
    // morphology (`count`, `poet`, `colonel`,
    // `warden`, `chief`, `boss`, `slave`, `enemy`,
    // `sheriff`, `chef`, `cook`, `pupil`, `scholar`)
    // judge in the same title/person category
    // whatever residue they carry (`countinfo`,
    // `poethobby`, `colonelphrase`, `wardenname`,
    // `chiefdata`, `bossprofile`, `slavenotes`,
    // `enemyinfo` arm, benign twins exact, property
    // sink agreeing), never flipping on the residue
    // spelling. The pinned ordinary person boundary
    // (`pilot`, `guard`, `captain`, `nurse`, `judge`,
    // `clerk`, `colleague`, `citizen`, `candidate`,
    // `witness`, `beneficiary`, `delegate`, `proxy`)
    // stands in its exact topic form
    // (`nurseaddresses`, `pilotpageaddresses`); a
    // fragment residue before the topic suffix
    // (`nursesxyzaddresses`, `pilotxyzaddresses`)
    // judges identity by opening category.
    "count",
    "poet",
    "colonel",
    "warden",
    "chief",
    "boss",
    "slave",
    "enemy",
    "enemies",
    "sheriff",
    "chef",
    "cook",
    "pupil",
    "scholar",
];

fn title_person_exact(seg: &str) -> bool {
    // Plural by the shared stem-form category
    // (`wives` like `wife`, `ladies` like `lady`,
    // `enemies` like `enemy`), never singular
    // spelling alone.
    TITLE_PERSON_STEMS.contains(&seg)
        || seg
            .strip_suffix('s')
            .is_some_and(|stem| TITLE_PERSON_STEMS.contains(&stem))
        || seg
            .strip_suffix("es")
            .is_some_and(|stem| TITLE_PERSON_STEMS.contains(&stem))
        || seg.strip_suffix("ies").is_some_and(|base| {
            TITLE_PERSON_STEMS
                .iter()
                .any(|stem| stem.strip_suffix('y') == Some(base))
        })
        || seg.strip_suffix("ves").is_some_and(|base| {
            TITLE_PERSON_STEMS.iter().any(|stem| {
                stem.strip_suffix("fe").or_else(|| stem.strip_suffix('f')) == Some(base)
            })
        })
        || TITLE_PERSON_STEMS
            .iter()
            .any(|stem| irregular_plural_stem(stem) == Some(seg))
}

fn title_residue_judges(seg: &str, residue: &str) -> bool {
    // Ordinary derivation residue is the ordinary
    // word whole (`kingdom`, `kingship`, `mission`,
    // `missing`, `siren`, `lordship`), never the
    // title stem glued to a tail.
    if matches!(
        residue,
        "dom"
            | "ship"
            | "hood"
            | "ion"
            | "en"
            | "ing"
            | "ess"
            | "s"
            | "es"
            | "ly"
            | "ful"
            | "less"
            | "ness"
            | "ment"
            | "ity"
            | "ance"
            | "ence"
            | "able"
            | "ible"
            | "ous"
            | "ive"
            | "al"
            | "ic"
            | "er"
            | "or"
            | "est"
            | "ish"
            | "y"
    ) {
        return false;
    }
    if matches!(
        residue,
        "id" | "ids"
            | "sid"
            | "sids"
            | "version"
            | "versions"
            | "type"
            | "types"
            | "status"
            | "statuses"
    ) {
        return true;
    }
    if residue.len() < 3 {
        return false;
    }
    let valid = residue_validity(seg);
    let at = seg.len() - residue.len();
    residue_sequence_at(seg, &valid, at, true)
        || residue
            .bytes()
            .all(|b| !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
        || credential_stem(residue)
        || crabby_redact::supplement::SUPPLEMENT_KEYS
            .iter()
            .any(|key| residue.starts_with(key))
        || EXTRA_CREDENTIAL_STEMS
            .iter()
            .any(|stem| residue.starts_with(stem))
        || residue.len() >= 6
        || matches!(
            residue,
            "xyz" | "quiz" | "exam" | "test" | "hobby" | "info" | "name" | "data" | "bio" | "card"
        )
}

fn title_person_compound_label(seg: &str) -> bool {
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(cached) = CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = title_person_compound_label_uncached(seg);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

fn title_person_compound_label_uncached(seg: &str) -> bool {
    if !seg.bytes().all(|b| b.is_ascii_lowercase()) || ordinary_exact_word(seg) {
        return false;
    }
    // Ordinary exact head whole (`monkeybanana`,
    // `kingdominfo`, `missioninfo`, `sireninfo`,
    // `lordshipinfo`, `kingshipinfo`) judges by the
    // ordinary/unknown head category, never a title
    // fragment buried in its spelling (`monk` in
    // `monkey`, `king` in `kingdom`, `miss` in
    // `mission`, `sir` in `siren`, `lord` in
    // `lordship`).
    if title_person_exact(seg) {
        return true;
    }
    TITLE_PERSON_STEMS.iter().any(|stem| {
        if ORDINARY_EXACT_WORDS.iter().any(|head| {
            seg.len() > head.len()
                && seg.starts_with(head)
                && head.len() > stem.len()
                && seg.starts_with(stem)
        }) {
            return false;
        }
        if let Some(residue) = seg.strip_prefix(stem) {
            if title_residue_judges(seg, residue) {
                return true;
            }
        }
        // Title stem behind a kinship/rank prefix
        // (`grandduke`, `archduke`, `viceking`,
        // `godfather` by agent morphology alike).
        [
            "grand", "step", "god", "arch", "vice", "under", "over", "super", "sub", "co", "ex",
        ]
        .iter()
        .any(|prefix| {
            seg.strip_prefix(prefix)
                .and_then(|rest| rest.strip_prefix(stem))
                .is_some_and(|residue| residue.is_empty() || title_residue_judges(seg, residue))
        })
    })
}

fn title_topic_compound_label(seg: &str) -> bool {
    if !title_person_compound_label(seg) {
        return false;
    }
    if title_person_exact(seg) {
        return true;
    }
    let valid = residue_validity(seg);
    TITLE_PERSON_STEMS.iter().any(|stem| {
        seg.match_indices(stem).any(|(pos, _)| {
            (pos == 0
                || [
                    "grand", "step", "god", "arch", "vice", "under", "over", "super", "sub", "co",
                    "ex",
                ]
                .contains(&&seg[..pos]))
                && (pos + stem.len() == seg.len()
                    || residue_sequence_at(seg, &valid, pos + stem.len(), true)
                    || matches!(&seg[pos + stem.len()..], "xyz" | "quiz" | "exam" | "test"))
        })
    })
}

/// Ordinary exact spellings whose agent/credential
/// fragment spelling never judges the word whole
/// (`moment`, `management`, `manner`, `gallant`,
/// `document`, `water`, `paper`, `other`, `power`,
/// `number`, `letter`, `matter`, `river`, `silver`,
/// `happiness`, `jockey`, `kingdom`, `mission`,
/// `siren`, `notebook`, `darkness`, `business`,
/// `freedom`, `lordship`, `kingship`, `shipping`,
/// `mapping`, `opinion`, `spinach`): the exact label
/// stands with a passphrase follower, benign twins
/// exact, the property key not sensitive, exactly
/// like `manager`/`manual`/`manifest`/`mango`/
/// `galaxy`/`kidney`. A topic, fragment, credential
/// or long residue behind the same head is a
/// compound label whole and arms fail-closed
/// (`momentinfo`, `jockeyinfo`, `documentinfo`,
/// `notebookinfo`), benign twins exact, pinned
/// as a conflict; an ordinary derivation word
/// carrying a buried short pattern spelling
/// (`happinessinfo`, `opinioninfo`,
/// `shippinginfo`) stands ordinary exactly like
/// its address twin. Abstract suffix
/// morphology (`-ment`, `-ness`, `-tion`, `-sion`,
/// `-ance`, `-ence`, `-ship`, `-hood`, `-dom`,
/// `-ism`, `-ing`, `-ity`, `-ary`, `-ess`, `-age`,
/// `-ion`) judges the exact word ordinary by
/// category, identity/person/title/credential
/// stems excepted (`information`, `membership`,
/// `friendship`, `identity`, `secretary`,
/// `primary`, `goddess`, `signing`, `king` arm).
const ORDINARY_EXACT_WORDS: &[&str] = &[
    "moment",
    "management",
    "manner",
    "gallant",
    "document",
    "water",
    "paper",
    "other",
    "power",
    "number",
    "letter",
    "matter",
    "river",
    "silver",
    "butter",
    "dinner",
    "summer",
    "winter",
    "corner",
    "hammer",
    "ladder",
    "banner",
    "copper",
    "rubber",
    "pepper",
    "shoulder",
    "weather",
    "leather",
    "feather",
    "flower",
    "tower",
    "shower",
    "cover",
    "never",
    "ever",
    "over",
    "under",
    "after",
    "before",
    "figure",
    "nature",
    "picture",
    "future",
    "culture",
    "structure",
    "adventure",
    "temperature",
    "furniture",
    "happiness",
    "jockey",
    "kingdom",
    "mission",
    "missing",
    "siren",
    "notebook",
    "darkness",
    "business",
    "freedom",
    "lordship",
    "kingship",
    "shipping",
    "mapping",
    "opinion",
    "spinach",
    "monkey",
    "turkey",
    "hockey",
    "donkey",
    "honey",
    "money",
    "journey",
    "meeting",
    "morning",
    "evening",
    "string",
    "spring",
    "thing",
    "booking",
    "community",
    "address",
    "process",
    "access",
    "success",
    "witness",
    "elephant",
    "restaurant",
    "important",
    "different",
    "present",
    "recent",
    "silent",
    "violent",
    "twist",
    "exist",
    "insist",
    "resist",
    "persist",
    "coffee",
    "committee",
    "guarantee",
    "german",
    "roman",
    "ottoman",
    "sixth",
    "seventh",
    "eighth",
    "ninth",
    "tenth",
    "twelfth",
    "complex",
    "context",
    "texture",
    "mixture",
    "fixture",
    "sphinx",
    "quartz",
    "waltz",
    "blitz",
    "glitz",
    "spritz",
    "government",
    "environment",
    "development",
    "agreement",
    "kindness",
    "working",
    "parking",
    "discount",
    "pearl",
    "mental",
    "menu",
    "menuhobby",
    "manager",
    "manual",
    "manifest",
    "mango",
    "galaxy",
    "kidney",
    "song",
    "sonar",
    "sonic",
    "months",
    "glyphs",
    "banana",
    "correcthorse",
    "citizenship",
    "relationship",
    "leadership",
    "ownership",
    "partnership",
    "education",
    "operation",
    "security",
    "privacy",
    "safety",
    "protection",
    "firewall",
    "service",
    "home",
    "update",
    "name",
    "title",
    "description",
    "location",
    "profile",
    "settings",
    "file",
    "data",
    "notes",
    "window",
    "screen",
    "desktop",
    "laptop",
    "general",
    "device",
    "theme",
    "host",
    "product",
    "today",
    "machine",
    "public",
    "system",
    "software",
    "hardware",
    "firmware",
    "display",
    "battery",
    "storage",
    "memory",
    "network",
    "colleague",
    "pilot",
    "guard",
    "proxy",
    "delegate",
    "candidate",
    "beneficiary",
    "citizen",
    "representative",
    "captain",
    "nurse",
    "judge",
    "clerk",
    "signature",
    "authority",
    "library",
    "summary",
    "necessary",
    "ordinary",
    "marriage",
    "capital",
    "decode",
    "compass",
    "seedling",
    "credit",
    "signal",
    "inside",
    "footprint",
    "understanding",
    "communication",
    "organization",
    "organisation",
    "administration",
    "representation",
    "responsibility",
    "availability",
    "compatibility",
    "accessibility",
    "sustainability",
    "vulnerability",
    "functionality",
    "environmental",
    "governmental",
    "developmental",
    "characteristic",
    "international",
    "nationality",
    "village",
    "cottage",
    "luggage",
    "baggage",
    "courage",
    "voyage",
    "usage",
    "union",
    "region",
    "religion",
    "companion",
    "patient",
    "client",
    "agent",
    "artist",
    "pianist",
    "scientist",
    "list",
    "fist",
    "mist",
    "valley",
    "chimney",
    "keyboard",
    "tokenring",
    "secretmenu",
    "motherboard",
    "daughterboard",
    // Ordinary derivations and plurals beside the
    // category exact and title/person heads stand
    // exact whole (`heading`, `headline`,
    // `headquarters`, `mainline`, `mainland`,
    // `mainframe`, `maintain`, `locale`, `locality`,
    // `united`, `unity`, `legally`, `officially`,
    // `personality`, `remotely`, `virtually`,
    // `databases`, `executives`, `officials`,
    // `internals`, `units`, `deputies`, `country`,
    // `county`, `counter`, `poetry`, `poetic`,
    // `chiefly`, `bossy`, `slavery`, `cookbook`,
    // `scholarship`), never judged by the head
    // fragment buried in their spelling; a topic,
    // fragment, credential or long residue behind
    // the same head is a compound label whole and
    // arms fail-closed (`headinginfo`,
    // `databasesinfo`, `countryinfo`), benign twins
    // exact, pinned as a conflict.
    "heading",
    "headline",
    "headquarters",
    "mainline",
    "mainland",
    "mainframe",
    "maintain",
    "locale",
    "locality",
    "united",
    "unity",
    "legally",
    "officially",
    "personality",
    "remotely",
    "virtually",
    "confidentially",
    "databases",
    "executives",
    "officials",
    "internals",
    "units",
    "deputies",
    "country",
    "county",
    "counter",
    "poetry",
    "poetic",
    "chiefly",
    "bossy",
    "slavery",
    "cookbook",
    "scholarship",
    "kitchen",
    "foobar",
];

fn ordinary_exact_word(seg: &str) -> bool {
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(cached) = CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = ordinary_exact_word_uncached(seg);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

fn ordinary_exact_word_uncached(seg: &str) -> bool {
    if !seg.bytes().all(|b| b.is_ascii_lowercase()) || seg.len() < 3 {
        return false;
    }
    if identifier_exact_label(seg) || identifier_compound_label(seg) {
        return false;
    }
    if ORDINARY_EXACT_WORDS.contains(&seg) {
        // Pinned agent/credential compounds spelled
        // in the list for their exact standing only
        // where the compound category already judges
        // them (`keyboard`, `tokenring`, `secretmenu`,
        // `motherboard`, `daughterboard` arm a
        // passphrase follower); the exact word itself
        // is never an ordinary override there.
        return !matches!(
            seg,
            "keyboard"
                | "tokenring"
                | "secretmenu"
                | "motherboard"
                | "daughterboard"
                | "client"
                | "agent"
        );
    }
    // Identity, person, title and credential stems
    // exact, and agent morphology exact, arm; an
    // abstract suffix behind them is their compound
    // (`membership`, `friendship`, `information`).
    if exact_stem_label(seg, IDENTITY_STEMS)
        || exact_stem_label(seg, PERSON_STEMS)
        || title_person_exact(seg)
        || credential_stem(seg)
        || category_exact_label(seg)
        || short_person_exact(seg)
    {
        return false;
    }
    if matches!(seg, "information" | "membership" | "friendship") {
        return false;
    }
    let abstract_suffix = [
        "ment", "ness", "tion", "sion", "ance", "ence", "ship", "hood", "dom", "ism", "ing", "ity",
        "ary", "ery", "ory", "ess", "age", "ion",
    ]
    .iter()
    .find(|suffix| seg.len() > suffix.len() + 2 && seg.ends_with(**suffix));
    let Some(abstract_suffix) = abstract_suffix else {
        return false;
    };
    // A compound abstract spelling carrying a
    // category head or a complete head word plus an
    // abstract residue (`operatorcitizenship`,
    // `mancitizenship`, `bananacitizenship`,
    // `momentcitizenship`, `undersecretary`,
    // `operatorssummary`, `operatoruniversity`,
    // `bananamanagement`) is a compound label whole
    // judged by head category, never the ordinary
    // exact word whole (`citizenship`, `government`,
    // `happiness`, `shipping`, `opinion` stand).
    if seg.len() - abstract_suffix.len() > 8 {
        return false;
    }
    if IDENTITY_STEMS
        .iter()
        .chain(PERSON_STEMS.iter())
        .chain(TITLE_PERSON_STEMS.iter())
        .chain(EXTRA_CREDENTIAL_STEMS.iter())
        .any(|stem| seg.len() > stem.len() && seg.contains(stem))
    {
        return false;
    }
    // A stem-prefixed abstract compound judges by
    // its stem (`friendship`, `leadership` by agent
    // head, `membership`), plural stem forms
    // included (`peoplepage`, `babiespage`,
    // `wivespage` judge by their person stem, never
    // an ordinary `-age` derivation); an ordinary
    // derivation (`citizenship`, `relationship`,
    // `government`, `happiness`, `shipping`,
    // `opinion`) stands.
    !IDENTITY_STEMS
        .iter()
        .chain(PERSON_STEMS.iter())
        .chain(TITLE_PERSON_STEMS.iter())
        .any(|stem| opening_stem_form_len(seg, stem).is_some_and(|form_len| seg.len() > form_len))
        && !EXTRA_CREDENTIAL_STEMS
            .iter()
            .any(|stem| seg.len() > stem.len() && seg.starts_with(stem))
        && !crabby_redact::supplement::SUPPLEMENT_KEYS
            .iter()
            .any(|key| seg.len() > key.len() && seg.starts_with(key))
}

/// A completed-credential disclosure prefix
/// (`plainsecret`, `dbsecret`, `clearsecret`,
/// `rawsecret`, `opensecret`, `textsecret`,
/// `topsecret`): in label position the compound
/// label whole stands exact and arms its follower
/// like `certsecret`, benign twins exact; standalone
/// and in tail position it is credential material
/// itself and still masks whole.
fn disclosure_prefix(prefix: &str) -> bool {
    matches!(
        prefix,
        "plain"
            | "clear"
            | "raw"
            | "open"
            | "text"
            | "top"
            | "big"
            | "my"
            | "the"
            | "a"
            | "db"
            | "free"
            | "true"
            | "real"
            | "full"
            | "deep"
            | "high"
            | "low"
            | "new"
            | "old"
            | "bad"
            | "good"
            | "hard"
            | "soft"
            | "dark"
            | "long"
            | "best"
            | "x"
    )
}

/// An unknown ordinary-word compound head
/// (`orange` in `orangesecret`, `table` in
/// `tablesecret`, `banana` in `bananasecret`,
/// `apple` in `applesecret`, `purple` in
/// `purplesecret`): the compound label whole in
/// label position, benign twins exact with the
/// label preserved, exactly like `certsecret`/
/// `operatorsecret`/`generalsecret`.
fn unknown_word_head(prefix: &str) -> bool {
    prefix.len() >= 4
        && prefix.bytes().all(|b| b.is_ascii_lowercase())
        && prefix
            .bytes()
            .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
        && !disclosure_prefix(prefix)
}

/// A known compound head spelled whole as the
/// prefix of a credential stem (`certsecret`,
/// `hashsecret`, `saltsecret`, `mansecret`,
/// `sonsecret`, `walletsecret`, `operatorsecret`,
/// `generalsecret`, `childsecret`): the compound
/// label whole in label position, benign twins
/// exact with the label preserved, exactly like
/// `operatorsecret`/`generalsecret`. A completed
/// credential compound behind an unknown prefix
/// (`plainsecret`, `dbsecret`) is credential
/// material itself and still masks whole.
fn known_compound_head(prefix: &str) -> bool {
    credential_stem(prefix)
        || category_exact_label(prefix)
        || short_person_exact(prefix)
        || short_person_compound_label(prefix)
        || title_person_exact(prefix)
        || title_person_compound_label(prefix)
        || ordinary_exact_word(prefix)
        || unknown_word_head(prefix)
        || agent_suffix(prefix)
        || exact_stem_label(prefix, IDENTITY_STEMS)
        || exact_stem_label(prefix, PERSON_STEMS)
        || ORDINARY_HEADS.contains(&prefix)
        || DEVICE_ROLE_STEMS.contains(&prefix)
        || RESIDUE_MORPHEMES.contains(&prefix)
        || RESIDUE_MORPHEMES
            .iter()
            .any(|morpheme| prefix.len() > morpheme.len() && prefix.ends_with(morpheme))
        || matches!(prefix, "under" | "over" | "super" | "sub" | "co" | "vice")
}

/// Topic-spelling compound head: a known head whose
/// credential compound stands exact standalone
/// (`certsecret`, `orangesecret`, `kingsecret`,
/// `privilegesecret`, `servicesecret`), never a
/// disclosure prefix (`plainsecret`, `dbsecret`,
/// `clearsecret` mask whole standalone and in tail
/// position, label position excepted).
fn topic_compound_head(prefix: &str) -> bool {
    known_compound_head(prefix) && !disclosure_prefix(prefix)
}

/// Credential compound judgement, memoised per
/// segment like the compound classification: every
/// sink asks the same segment the same category
/// question, and a repeated-token flood judges it
/// once. Bounded cache, cleared whole at the cap.
fn credential_compound_label(seg: &str) -> bool {
    thread_local! {
        static CREDENTIAL_CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(cached) = CREDENTIAL_CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = credential_compound_label_uncached(seg);
    CREDENTIAL_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

/// Segment-aligned suffix judgement in one
/// backward pass: a suffix is aligned when it is
/// empty, an address segment carrying any residue,
/// a plural marker before an address segment, or a
/// known segment word carrying an aligned
/// remainder, so a short stem or pattern occurrence
/// judges by the segment boundary after it, never
/// by a fragment spelling inside an ordinary
/// derivation (`ningaddress` behind `pin` in
/// `spinningaddress`, `eaddress` behind `pin` in
/// `pineaddress`, `otaddress` behind `otp` in
/// `hotpotaddress`).
fn segment_aligned_suffixes(seg: &str) -> Vec<bool> {
    let mut aligned = vec![false; seg.len() + 1];
    aligned[seg.len()] = true;
    for pos in (0..seg.len()).rev() {
        let suffix = &seg[pos..];
        aligned[pos] = suffix.starts_with("address")
            || suffix.starts_with("addresses")
            // A fragment marker segment carrying an
            // aligned remainder (`xaddress` behind
            // `hostid`, `xinfo` behind `assettag`)
            // composes exactly like a known segment
            // residue.
            || (matches!(seg.as_bytes()[pos], b'x' | b'z' | b'q') && aligned[pos + 1])
            // An `id` segment whole (`sslid`,
            // `studentid`, `hostidaddress`) is
            // identity material segment-aligned
            // exactly like a known segment residue.
            || (suffix.starts_with("id")
                && (aligned[pos + 2]
                    || (seg.as_bytes().get(pos + 2) == Some(&b's') && aligned[pos + 3])))
            || suffix
                .strip_prefix('s')
                .is_some_and(|rest| rest.starts_with("address"))
            || residue_segment_words(seg.as_bytes()[pos])
                .iter()
                .any(|(word, _)| {
                    word.len() >= 3
                        && suffix.starts_with(word)
                        && (aligned[pos + word.len()]
                            || (seg.as_bytes().get(pos + word.len()) == Some(&b's')
                                && aligned[pos + word.len() + 1]))
                })
            // A passphrase word segment whole
            // (`banana` behind `key` in
            // `keyboardbanana`, `citizenship` behind
            // `operator`) composes exactly like a
            // known segment residue.
            || RESIDUE_PASSPHRASE_WORDS.iter().any(|word| {
                word.as_bytes()[0] == seg.as_bytes()[pos]
                    && suffix.starts_with(word)
                    && aligned[pos + word.len()]
            });
    }
    aligned
}

/// A short stem or pattern occurrence spelled as a
/// segment whole: segment-final, at the opening
/// carrying an aligned residue, behind a known
/// segment head or a fragment head, never buried
/// inside an ordinary word (`hap` in `happiness`,
/// `o` in `opinion`, `s` plus `ning` in
/// `spinning`).
fn short_stem_occurrence_aligned(
    seg: &str,
    start: usize,
    stem_len: usize,
    aligned_suffix: &[bool],
) -> bool {
    let end = start + stem_len;
    if !aligned_suffix[end] {
        return false;
    }
    let head = &seg[..start];
    head.is_empty()
        || matches!(&seg[end..], "" | "address" | "addresses")
        || !head
            .bytes()
            .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
        || ordinary_exact_word(head)
        || residue_segment_words(head.as_bytes()[0])
            .iter()
            .any(|(word, _)| word.len() >= 3 && head.starts_with(word))
}

fn credential_compound_label_uncached(seg: &str) -> bool {
    // Bounded label judgement: a segment past the
    // label bound is long field material judged by
    // the shape/cap stage, never a compound label,
    // so a long-token flood stays linear.
    if seg.is_empty() || seg.len() > 2048 || !seg.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    let ordinary_head = ordinary_head_prefix_len(seg);
    // Longest pinned ordinary, device or topic-morpheme
    // head spelled at the segment head (`group` in
    // `groupinfo`, `desktop` in `desktopinfo`, `pci`
    // in `pcidsshobby`): a short credential stem
    // crossing that head boundary (`pin` across
    // `group`+`info`) or buried inside its residue
    // (`ssh` inside `dss`+`hobby`) is head/residue
    // material, never a credential compound flipping
    // the pinned topic boundary on the residue
    // spelling; a credential stem spelled whole at
    // the head boundary (`groupsecret`, `pcisecret`,
    // `pcisshinfo`) still overrides the head.
    let pinned_head = RESIDUE_MORPHEMES
        .iter()
        .filter(|head| seg.starts_with(**head))
        .map(|head| head.len())
        .chain(std::iter::once(ordinary_head))
        .max()
        .unwrap_or(0);
    // The aligned-suffix pass runs only when a
    // short credential stem actually occurs, so a
    // segment flood with no short stem stays in the
    // single stem pass.
    let aligned_suffix = std::cell::OnceCell::new();
    // Longest credential stem spelled at each
    // position decides (`passkey` over `pass`,
    // `password` over `pass` in `dbpassword`, whose
    // unknown prefix makes it completed credential
    // material, never a label whole; `secretary`
    // over `secret` is a person stem compound
    // either way).
    (0..seg.len()).any(|pos| {
        if pos > 0 && pos < ordinary_head {
            return false;
        }
        let Some(stem_len) = (3..=(seg.len() - pos).min(16))
            .rev()
            .find(|stem_len| credential_stem(&seg[pos..pos + stem_len]))
        else {
            return false;
        };
        // A short credential stem fragment buried
        // inside an ordinary derivation or ordinary
        // compound prefix (`pin` in
        // `spinningaddress`, `shoppingaddress`,
        // `pineaddress`, `otp` in `hotpotaddress`)
        // is that word's material, never a
        // credential compound; a short stem spelled
        // as a segment whole (`pininfo`,
        // `devicepin`, `certinfo`, `keyboardinfo`)
        // judges by its credential category.
        if stem_len <= 4
            && !short_stem_occurrence_aligned(
                seg,
                pos,
                stem_len,
                aligned_suffix.get_or_init(|| segment_aligned_suffixes(seg)),
            )
        {
            return false;
        }
        // Credential stem buried inside an ordinary
        // exact head whole (`key` in `monkeybanana`,
        // `pin` in `happinessinfo`, `api` in
        // `capitalinfo`, `code` in `decodeinfo`,
        // `pass` in `compassinfo`, `seed` in
        // `seedlinginfo`, `cred` in `creditinfo`,
        // `sig` in `signalinfo`, `sid` in
        // `insideinfo`, `otp` in `footprintinfo`) is
        // ordinary word material, never a credential
        // compound; a credential stem behind the head
        // (`monkeysecret`, `happinesssecret`) judges
        // by its credential category.
        if stem_len <= 4 && pos < pinned_head && pos + stem_len > pinned_head {
            return false;
        }
        if stem_len <= 3 && ordinary_head > 0 && pos > ordinary_head {
            return false;
        }
        if ORDINARY_EXACT_WORDS.iter().any(|head| {
            seg.len() > head.len()
                && seg.starts_with(head)
                && pos + stem_len <= head.len()
                // A credential stem spelled whole at the
                // segment head carrying a compound
                // residue (`signatureinfo`,
                // `signaturehobby`, `keyboardinfo`,
                // `keyboarddata`, `tokenringinfo`,
                // `secretmenuinfo`) is the compound
                // label whole arming its follower,
                // benign twins exact, exactly like
                // `certinfo`/`keyboardxyz`; only a stem
                // fragment buried inside an ordinary
                // word (`key` in `monkeybanana`, `pin`
                // in `happinessinfo`) stands ordinary.
                && !(pos == 0
                    && (credential_stem(head)
                        || matches!(*head, "keyboard" | "tokenring" | "secretmenu")))
        }) {
            return false;
        }
        // Credential stem buried inside an ordinary
        // exact suffix whole behind an ordinary or
        // unknown head (`age` in `kitchenmanagement`,
        // `auth` in `kitchenauthority`, `access` in
        // `kitchenaccessibility`) is ordinary word
        // material, never a credential compound; a
        // credential stem spelled whole behind the
        // head (`kitchensecret`, `monkeysecret`)
        // judges by its credential category above.
        if ORDINARY_EXACT_WORDS.iter().any(|word| {
            seg.len() > word.len()
                && seg.ends_with(word)
                && pos + stem_len > seg.len() - word.len()
                && pos + stem_len <= seg.len()
                && ordinary_exact_word(&seg[..seg.len() - word.len()])
        }) {
            return false;
        }
        {
            let residue = &seg[pos + stem_len..];
            let prefix = &seg[..pos];
            if residue.is_empty() {
                // Credential stem behind any alphabetic
                // prefix (`generalsecret`, `pilotvault`,
                // `operatorsecret`, `loginsecret`,
                // `privilegesecret`, `orangesecret`,
                // `kingsecret`, `plainsecret`,
                // `dbsecret`) is the compound label
                // whole in label position, benign twins
                // exact with the label preserved; a
                // disclosure prefix standalone or in
                // tail position is credential material
                // itself and still masks whole, judged
                // by the topic spelling below. A buried
                // stem fragment in an ordinary word
                // (`monkey` behind `mon`, `jockey`
                // behind `joc`, `happiness` behind
                // `hap`) is ordinary word material,
                // never a compound label.
                if ordinary_exact_word(seg) {
                    return false;
                }
                return !prefix.is_empty()
                    && prefix.bytes().all(|b| b.is_ascii_lowercase())
                    && (ordinary_head == pos
                        || known_compound_head(prefix)
                        || disclosure_prefix(prefix)
                        || prefix.len() >= 2);
            }
            prefix.is_empty()
                || (prefix.bytes().all(|b| b.is_ascii_lowercase()) && !prefix_material(prefix))
        }
    })
}

/// Topic spelling of a credential compound
/// (`secretinfo`, `seedphrase`, `mnemonicphrase`,
/// `passkeyinfo`, `tokenring`, `secretmenu`,
/// `keyboard`, `generalsecret`): the standalone
/// label stands exact, never a label glued to its
/// residue. A fragment or credential-shaped
/// residue (`secretxyz`, `secretcitizenship`) is
/// not a topic spelling and still splits or stands
/// by the glued judgement.
fn credential_topic_compound_label(seg: &str) -> bool {
    if !credential_compound_label(seg) {
        return false;
    }
    let valid = residue_validity(seg);
    let ordinary_head = ordinary_head_prefix_len(seg);
    (0..seg.len()).any(|pos| {
        if pos > 0 && pos < ordinary_head {
            return false;
        }
        let Some(stem_len) = (3..=(seg.len() - pos).min(16))
            .rev()
            .find(|stem_len| credential_stem(&seg[pos..pos + stem_len]))
        else {
            return false;
        };
        if pos + stem_len == seg.len() {
            // Standalone topic spelling only behind a
            // topic compound head (`certsecret`,
            // `orangesecret`, `kingsecret` exact);
            // a disclosure prefix (`plainsecret`,
            // `dbsecret`, `clearsecret`) masks whole
            // standalone, label position excepted.
            return pos > 0 && topic_compound_head(&seg[..pos]);
        }
        residue_sequence_at(seg, &valid, pos + stem_len, true)
    })
}

/// Unknown-head fragment compound (`windowxyz`,
/// `securityxyz`, `notesxyz`, `infoxyz`): a head in
/// no pinned category carrying a fragment residue
/// with no vowel spelling fails closed in label
/// position, benign twins exact, property sink
/// agreeing, while a prose residue behind an
/// unknown head is an ordinary topic compound
/// standing exact (`windowhobby`,
/// `windowcitizenship`, `correcthorse` as a label),
/// and a pinned ordinary, device or topic head
/// carrying the same fragment stands by its pinned
/// boundary (`generalxyz`, `machinexyz`,
/// `accessxyz`, `pilotxyz`). A short fragment word
/// (`glyphs`, `months`, `nature`, `picture`,
/// `banana`, `mental`) stands ordinary whole.
fn fragment_compound_label(seg: &str) -> bool {
    if seg.len() < 5
        || seg.len() > 128
        || !seg.bytes().all(|b| b.is_ascii_lowercase())
        || ordinary_head_prefix_len(seg) > 0
        || ordinary_exact_word(seg)
        || RESIDUE_MORPHEMES.contains(&seg)
        || seg.strip_suffix("re").is_some_and(|stem| {
            stem.chars()
                .last()
                .is_some_and(|c| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u'))
        })
    {
        return false;
    }
    // The fragment residue is the trailing consonant
    // cluster behind a prose head (`windowxyz`,
    // `securityxyz`, `notesxyz`, `infoxyz`); an
    // ordinary topic compound (`encryptiontype`,
    // `windowhobby`) and a vowel-less long token
    // (`xxxx...`) are never fragment compounds, and
    // a consonant cluster buried inside an alphabetic
    // sequence (`abcdefghijklmnop`) is sequence
    // material, not a fragment residue.
    let valid = residue_validity(seg);
    if (3..seg.len())
        .any(|split| residue_sequence_at(seg, &valid, split, false) && valid[split].topic)
    {
        return false;
    }
    let cluster_start = seg
        .bytes()
        .rposition(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
        .map(|pos| pos + 1)
        .unwrap_or(0);
    let cluster = &seg[cluster_start..];
    // Long-head fragment (`windowxyz`, `securityxyz`,
    // `notesxyz`, `infoxyz`) and short-head fragment
    // carrying an `x`/`z`/`q` cluster (`kingxyz`,
    // `lordxyz`, `sirxyz`, `missxyz`, `zipxyz`,
    // `pcixyz`) judge alike; an ordinary cluster word
    // (`months`, `glyphs`, `nature`, `picture`,
    // `banana`, `mental`, `sixth`, `complex`,
    // `quartz`) stands exact whole.
    (cluster_start >= 3 && cluster.len() >= 3)
        || (cluster_start >= 2
            && cluster.len() >= 3
            && cluster.bytes().any(|b| matches!(b, b'x' | b'z' | b'q')))
        || (cluster_start == 0
            && seg.len() >= 5
            && seg.bytes().any(|b| matches!(b, b'x' | b'z' | b'q')))
}

/// Exact identifier id compound (`machineid`,
/// `hardwareid`, plural spellings
/// alike): the label whole arms its follower in
/// display exactly where the property sink judges
/// the exact identifier pattern sensitive, benign
/// twins exact, standalone exact. A topic or
/// metadata id compound with no identifier pattern
/// (`filenameid`, `hostnameid`, `operatorid`,
/// `systemid`) stands by its pinned boundary in
/// every sink.
fn identifier_id_compound(seg: &str) -> bool {
    matches!(
        seg,
        "machineid"
            | "machineids"
            | "hardwareid"
            | "hardwareids"
            | "hostid"
            | "hostids"
            | "chipid"
            | "chipids"
            | "uniqueid"
            | "uniqueids"
            | "instanceid"
            | "instanceids"
            | "uuid"
            | "guid"
            | "imei"
            | "meid"
            | "imsi"
            | "iccid"
            | "udid"
            | "bssid"
    )
}

/// A pinned ordinary, device or topic-morpheme head
/// spelled whole at the segment head (`general` in
/// `generalinfo`, `driver` in `driverhobby`,
/// `security` in `securityinfo`, `window` in
/// `windowhobby`, `notes` in `notesinfo`, `service`
/// in `serviceinfo`): its topic compound stands by
/// the pinned boundary, never an unknown-head
/// compound arming fail-closed.
fn pinned_topic_head(head: &str) -> bool {
    ORDINARY_HEADS.contains(&head)
        || DEVICE_ROLE_STEMS.contains(&head)
        || RESIDUE_MORPHEMES.contains(&head)
}

/// A head already judged identity by category
/// (`login`, `person`, `king`, `privilege`,
/// `operator`, `man`, `secret`): its compound judges
/// by that category, never the unknown-head rule.
fn category_identity_head(head: &str) -> bool {
    category_exact_label(head)
        || exact_stem_label(head, IDENTITY_STEMS)
        || exact_stem_label(head, PERSON_STEMS)
        || title_person_exact(head)
        || credential_stem(head)
        || short_person_exact(head)
        // A genuine agent head (`operator`, `artist`,
        // `analyst`) is an identity head category; a
        // short acronym spelling ending in an agent
        // suffix (`nist`, `gist`) is not, carrying a
        // topic residue as an unknown-head compound
        // arming like `iso`/`ansi`, while a device-role
        // head (`driverinfo`) stands by its pinned
        // device boundary.
        || (agent_suffix(head) && head.len() >= 5)
        || IDENTITY_STEMS
            .iter()
            .chain(PERSON_STEMS.iter())
            .any(|stem| head.starts_with(stem))
        || TITLE_PERSON_STEMS.iter().any(|stem| head.starts_with(stem))
        || EXTRA_CREDENTIAL_STEMS
            .iter()
            .any(|stem| head.starts_with(stem))
        || crabby_redact::supplement::SUPPLEMENT_KEYS
            .iter()
            .any(|key| head.starts_with(key))
}

/// Unknown-head compound label whole by head/residue
/// category: a head in no pinned ordinary, device,
/// topic-morpheme or identity category carrying a
/// topic residue sequence (`kinginfo` by title head,
/// `fiancehobby`, `privilegephrase` by credential
/// head, `dukeinfo`, `popeinfo`, `bananainfo`,
/// `appleinfo`, `orangeinfo`, `tableinfo`,
/// `momentinfo`, `jockeyinfo`, `documentinfo`,
/// `notebookinfo`), a fragment residue (`bananaxyz`,
/// `zipxyz`), a short non-prose residue
/// (`bananaquiz`, `bananaexam`), or a long
/// credential-shaped residue (`bananacitizenship`,
/// `bananauniversity`, `bananaorange`,
/// `momentcitizenship`) is the compound label whole
/// in label position, benign twins exact, property
/// sink agreeing, however the residue is spelled.
/// A pinned ordinary, device or topic-morpheme head
/// carrying the same residue stands by its pinned
/// boundary (`generalinfo`, `pilotinfo`,
/// `driverhobby`, `machineinfo`, `securityinfo`,
/// `windowhobby`, `serviceinfo`, `privacyinfo`,
/// `displayname`, `storagecapacity`, `pathname`,
/// `filenameid`, `hostnameid`), a single metadata
/// residue behind an unknown head is the metadata
/// boundary (`bananaversion`, `bananaid`), and a
/// prose or ordinary exact residue behind an unknown
/// head is an ordinary compound whole (`bananapage`,
/// `bananamanagement`, `bananadocument`). The topic
/// spelling stands exact standalone; a long
/// credential-shaped residue still splits at its
/// head standalone, exactly like
/// `operatorcitizenship`.
fn unknown_head_compound_label(seg: &str) -> bool {
    unknown_head_compound(seg).is_some()
}

fn unknown_head_topic_compound_label(seg: &str) -> bool {
    unknown_head_compound(seg).is_some_and(|(_, topic)| topic)
}

const UNKNOWN_NOUN_HEADS: &[&str] = &[
    "banana",
    "apple",
    "orange",
    "table",
    "purple",
    "giraffe",
    "zebra",
    "chair",
    "desk",
    "lamp",
    "door",
    "camera",
    "bicycle",
    "train",
    "plane",
    "boat",
    "ship",
    "car",
    "truck",
    "bus",
    "road",
    "bridge",
    "mountain",
    "forest",
    "ocean",
    "beach",
    "island",
    "desert",
    "town",
    "farm",
    "garden",
    "park",
    "school",
    "hospital",
    "store",
    "market",
    "hotel",
    "museum",
    "cinema",
    "music",
    "movie",
    "book",
    "guide",
    "hand",
    "text",
    "work",
    "year",
    "play",
    "scrap",
    "story",
    "dance",
    "game",
    "sport",
    "football",
    "tennis",
    "golf",
    "chess",
    "puzzle",
    "toy",
    "doll",
    "ball",
    "kite",
    "balloon",
    "cake",
    "bread",
    "cheese",
    "pizza",
    "pasta",
    "salad",
    "soup",
    "tea",
    "milk",
    "juice",
    "wine",
    "beer",
    "fruit",
    "vegetable",
    "carrot",
    "potato",
    "tomato",
    "onion",
    "garlic",
    "sugar",
    "chocolate",
    "candy",
    "cookie",
    "biscuit",
    "sandwich",
    "breakfast",
    "lunch",
    "supper",
    "picnic",
    "party",
    "wedding",
    "holiday",
    "vacation",
    "treasure",
    "diamond",
    "gold",
    "iron",
    "steel",
    "wood",
    "stone",
    "glass",
    "plastic",
    "cloth",
    "cotton",
    "wool",
    "silk",
    "velvet",
    "satin",
    "linen",
    "denim",
    "ceramic",
    "marble",
    "granite",
    "crystal",
    "ruby",
    "emerald",
    "sapphire",
    "topaz",
    "opal",
    "jade",
    "amber",
    "coral",
    "ivory",
    "bronze",
    "brass",
    "aluminium",
    "aluminum",
    "titanium",
    "platinum",
    "nickel",
    "zinc",
    "lead",
    "tin",
    "chrome",
    "cobalt",
    "manganese",
    "magnesium",
    "calcium",
    "potassium",
    "sodium",
    "chlorine",
    "oxygen",
    "hydrogen",
    "nitrogen",
    "carbon",
    "silicon",
    "sulfur",
    "phosphorus",
    "iodine",
    "fluorine",
    "bromine",
    "helium",
    "neon",
    "krypton",
    "xenon",
    "radon",
    "uranium",
    "plutonium",
    "radium",
    "thorium",
    "lithium",
    "beryllium",
    "boron",
    "red",
    "blue",
    "green",
    "yellow",
    "pink",
    "brown",
    "black",
    "white",
    "grey",
    "gray",
    "violet",
    "indigo",
    "turquoise",
    "magenta",
    "cyan",
    "maroon",
    "navy",
    "olive",
    "teal",
    "aqua",
    "lime",
    "salmon",
    "khaki",
    "beige",
    "lavender",
    "lilac",
    "mint",
    "peach",
    "rose",
    "dog",
    "cat",
    "horse",
    "cow",
    "pig",
    "sheep",
    "goat",
    "chicken",
    "duck",
    "goose",
    "rabbit",
    "mouse",
    "rat",
    "bear",
    "wolf",
    "fox",
    "deer",
    "lion",
    "tiger",
    "gorilla",
    "chimpanzee",
    "orangutan",
    "panda",
    "koala",
    "kangaroo",
    "hippopotamus",
    "rhinoceros",
    "crocodile",
    "alligator",
    "snake",
    "lizard",
    "turtle",
    "frog",
    "toad",
    "fish",
    "shark",
    "whale",
    "dolphin",
    "octopus",
    "squid",
    "crab",
    "lobster",
    "shrimp",
    "snail",
    "butterfly",
    "bee",
    "wasp",
    "ant",
    "spider",
    "beetle",
    "ladybug",
    "dragonfly",
    "grasshopper",
    "cricket",
    "mosquito",
    "fly",
    "moth",
    "worm",
    "caterpillar",
];

fn unknown_head_compound(seg: &str) -> Option<(usize, bool)> {
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, Option<(usize, bool)>>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(cached) = CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = unknown_head_compound_uncached(seg);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

fn unknown_head_compound_uncached(seg: &str) -> Option<(usize, bool)> {
    if seg.len() < 7
        || seg.len() > 2048
        || !seg.bytes().all(|b| b.is_ascii_lowercase())
        || ordinary_exact_word(seg)
        || ordinary_head_prefix_len(seg) > 0
    {
        return None;
    }
    let valid = residue_validity(seg);
    // Stem-crossing splits (`dbpass` + `word` in
    // `dbpassword`) are stem material, never an
    // unknown head.
    let mut stem_crossing = vec![false; seg.len() + 1];
    for stem in IDENTITY_STEMS
        .iter()
        .chain(PERSON_STEMS.iter())
        .chain(TITLE_PERSON_STEMS.iter())
        .map(|stem| *stem)
        .chain(
            crabby_redact::supplement::SUPPLEMENT_KEYS
                .iter()
                .copied()
                .chain(EXTRA_CREDENTIAL_STEMS.iter().copied()),
        )
    {
        for (pos, _) in seg.match_indices(stem) {
            for head_end in pos + 1..pos + stem.len() {
                if head_end <= seg.len() {
                    stem_crossing[head_end] = true;
                }
            }
        }
    }
    // Longest pinned ordinary, device or
    // topic-morpheme head spelled at the segment
    // head (`security` in `securitycitizenship`,
    // `data` in `databaseinfo`): a split inside that
    // spelling (`securit` + `ycitizenship`,
    // `dat` + `abaseinfo`) is head material, never
    // an unknown head, while a longer complete head
    // behind it (`database` + `info`) judges whole.
    let pinned_prefix_len = RESIDUE_MORPHEMES
        .iter()
        .chain(ORDINARY_HEADS.iter())
        .chain(DEVICE_ROLE_STEMS.iter())
        .filter(|head| seg.starts_with(**head))
        .map(|head| head.len())
        .max()
        .unwrap_or(0);
    let head_ok = |head_end: usize| {
        let head = &seg[..head_end];
        !stem_crossing[head_end]
            && head_end >= pinned_prefix_len
            && !pinned_topic_head(head)
            && !(category_identity_head(head) && !ordinary_exact_word(head))
    };
    // Topic residue sequence split first, longest
    // head (`bananainfo`, `momentinfo`, `jockeyinfo`,
    // `documentinfo`, `notebookinfo`, `appleinfo`,
    // `orangeinfo`, `tableinfo`, `giraffeinfo`):
    // topic spelling whole standalone, label position
    // arming fail-closed, benign twins exact.
    if let Some(head_end) = (2..seg.len()).rev().find(|&head_end| {
        let head = &seg[..head_end];
        let residue = &seg[head_end..];
        head_ok(head_end)
            && (head.len() >= 3
                || ordinary_exact_word(head)
                || UNKNOWN_NOUN_HEADS.contains(&head)
                || matches!(
                    head,
                    "zip"
                        | "db"
                        | "pci"
                        | "gpu"
                        | "ram"
                        | "rom"
                        | "uefi"
                        | "ssd"
                        | "hdd"
                        | "nic"
                        | "lan"
                        | "wan"
                        | "vpn"
                        | "nat"
                        | "mtu"
                        | "qos"
                        | "vlan"
                        | "wlan"
                        | "wwan"
                        | "gsm"
                        | "cdma"
                        | "lte"
                        | "gps"
                        | "nfc"
                        | "rfid"
                        | "irda"
                        | "parallel"
                        | "vga"
                        | "hdmi"
                        | "dvi"
                        | "displayport"
                        | "thunderbolt"
                        | "firewire"
                        | "esata"
                        | "iscsi"
                        | "sas"
                        | "ata"
                        | "pata"
                        | "cf"
                        | "sd"
                        | "mmc"
                        | "emmc"
                        | "ufs"
                ))
            && !single_metadata_residue(residue)
            && residue != "address"
            && residue != "addresses"
            // Abstract-suffix residue fragment
            // (`operatorstat` + `ion` in
            // `operatorstation`, `kitchenstat` + `ion`)
            // is fragment material of a longer ordinary
            // word, never a topic residue flipping the
            // compound; a complete head carrying a
            // residue sequence (`kitchenmanagement`,
            // `operatorinfo`) judges whole.
            && !(matches!(
                residue,
                "ion" | "ment" | "ness" | "tion" | "sion" | "ance" | "ence" | "ship" | "hood"
                    | "dom" | "ism" | "ing" | "ity" | "ary" | "ess" | "age" | "ation" | "mation"
                    | "istrator"
            ) && !(ordinary_exact_word(head)
                || UNKNOWN_NOUN_HEADS.contains(&head)
                || category_exact_label(head)
                || category_identity_head(head)
                || credential_stem(head)
                || exact_stem_label(head, IDENTITY_STEMS)
                || exact_stem_label(head, PERSON_STEMS)
                || title_person_exact(head)
                || short_person_exact(head)
                || agent_suffix(head)))
            && residue_sequence_at(seg, &valid, head_end, false)
            && valid[head_end].topic
    }) {
        return Some((head_end, true));
    }
    // Short fragment/non-prose residue behind a
    // complete ordinary or noun head (`bananaquiz`,
    // `momentquiz`, `jockeyexam`, `documenttest`,
    // `notebookxyz`): topic spelling whole standalone.
    if let Some(head_end) = (3..seg.len()).rev().find(|&head_end| {
        let residue = &seg[head_end..];
        head_ok(head_end) && matches!(residue, "xyz" | "quiz" | "exam" | "test")
    }) {
        return Some((head_end, true));
    }
    // Long credential-shaped residue behind a complete
    // ordinary or noun head (`bananacitizenship`,
    // `momentcitizenship`, `jockeycitizenship`,
    // `documentcitizenship`, `notebookcitizenship`,
    // `applecitizenship`, `orangecitizenship`,
    // `tablecitizenship`, `purplecitizenship`):
    // compound label whole in label position,
    // splitting at its head standalone, exactly like
    // `operatorcitizenship`. A prose or ordinary exact
    // residue is an ordinary compound whole
    // (`bananapage`, `bananamanagement`), a single
    // metadata residue is the metadata boundary
    // (`bananaversion`, `bananaid`), and an address
    // compound whole is ordinary (`pciaddress`).
    (3..seg.len())
        .rev()
        .find(|&head_end| {
            let head = &seg[..head_end];
            let residue = &seg[head_end..];
            head_ok(head_end)
                && (ordinary_exact_word(head)
                    || UNKNOWN_NOUN_HEADS.contains(&head)
                    || category_exact_label(head))
                && residue.len() >= 6
                && !single_metadata_residue(residue)
                && residue != "address"
                && residue != "addresses"
                && !ordinary_exact_word(residue)
                && !matches!(
                    residue,
                    "page"
                        | "home"
                        | "today"
                        | "dark"
                        | "light"
                        | "rotation"
                        | "business"
                        | "solution"
                        | "policy"
                        | "update"
                        | "change"
                        | "entry"
                        | "reset"
                        | "check"
                        | "audit"
                        | "hygiene"
                        | "expiry"
                        | "expiration"
                        | "age"
                        | "strength"
                        | "ring"
                )
        })
        .map(|head_end| (head_end, false))
}

/// Identity/person material spelled as the whole
/// prefix of an address compound, singular or
/// plural alike (`wivesaddress`/`wivesaddresses`,
/// `childrenaddresses`, `peopleaddresses`,
/// `usersaddresses`, `accountsaddresses`,
/// `ladiesaddresses`, `babiesaddresses`,
/// `identitiesaddresses`, `secretariesaddresses`,
/// `employeesaddresses`, `userinfoaddresses`,
/// `operatorinfoaddresses`): the plural address
/// suffix composes with the identity/person stem
/// category at the opening segment itself, exactly
/// as the singular form and the behind-head form
/// already do, never flipping the compound
/// ordinary. An ordinary address prefix
/// (`homeaddress`, `pciaddresses`,
/// `streetaddresses`, `generalhomeaddresses`,
/// `colleagueaddresses`, `pilotaddresses`,
/// `driveraddresses`, `officeaddresses`,
/// `bananaaddresses`, `menuaddresses`)
/// keeps standing whole.
///
/// Longest ordinary, device-role or ordinary-head
/// word spelled at the end of an address prefix:
/// agent morphology inside that word behind a head
/// (`generaldriver`, `generalmanager`,
/// `generalbrowser`, `generaldocument`) is the
/// pinned boundary word's material, never an agent
/// segment flipping the compound identity.
fn address_boundary_word_len(prefix: &str) -> usize {
    use std::sync::OnceLock;
    static BOUNDARY: OnceLock<(std::collections::HashSet<&'static str>, usize)> = OnceLock::new();
    let (words, max_len) = BOUNDARY.get_or_init(|| {
        let words: std::collections::HashSet<&'static str> = ORDINARY_EXACT_WORDS
            .iter()
            .chain(DEVICE_ROLE_STEMS.iter())
            .chain(ORDINARY_HEADS.iter())
            .copied()
            .filter(|word| word.len() >= 4)
            .collect();
        let max_len = words.iter().map(|word| word.len()).max().unwrap_or(0);
        (words, max_len)
    });
    // Suffix lookups by length only, so the check
    // stays bounded however long the prefix runs.
    (4..=prefix.len().min(*max_len))
        .filter(|len| words.contains(&prefix[prefix.len() - len..]))
        .max()
        .unwrap_or(0)
}

/// A boundary word spelled whole behind a known
/// head at the end of an address prefix
/// (`generaldriver`, `generalbrowser`,
/// `generaldocument`): the boundary word's
/// material, never an agent segment. A boundary
/// fragment inside a longer spelling with no
/// known head before it (`approver` by `over`,
/// `reviewer` by `viewer`) is that spelling's
/// material and never blocks its own category.
fn address_boundary_fragment(prefix: &str) -> bool {
    let boundary_len = address_boundary_word_len(prefix);
    if boundary_len == 0 {
        return false;
    }
    if boundary_len >= prefix.len() {
        return true;
    }
    let head = &prefix[..prefix.len() - boundary_len];
    residue_segment_kind(head) != 0
        || ordinary_exact_word(head)
        || ORDINARY_HEADS.contains(&head)
        || residue_sequence_parse(head).any
}

fn address_identity_prefix_opening(prefix: &str) -> bool {
    if prefix.is_empty() || ordinary_exact_word(prefix) {
        return false;
    }
    if exact_stem_label(prefix, IDENTITY_STEMS)
        || exact_stem_label(prefix, PERSON_STEMS)
        || exact_stem_label(prefix, SHORT_PERSON_STEMS)
        || title_person_exact(prefix)
    {
        return true;
    }
    // A device-role prefix (`driver`, `manager`,
    // `computer`) is the pinned ordinary metadata
    // boundary, never an agent identity prefix.
    if exact_stem_label(prefix, DEVICE_ROLE_STEMS) {
        return false;
    }
    // A device-role segment at the opening carrying
    // an ordinary residue sequence (`managerinfo`,
    // `driverhome`, `browserbanana`) is the pinned
    // ordinary compound whole, never a short-person
    // fragment inside that segment (`man` plus
    // `agerinfo`); an identity residue behind the
    // same segment (`managerwives`,
    // `driveroperator`) keeps its category.
    if DEVICE_ROLE_STEMS.iter().any(|stem| {
        prefix.strip_prefix(stem).is_some_and(|rest| {
            !rest.is_empty()
                && (residue_sequence_parse(rest).any || ordinary_exact_word(rest) || rest == "xyz")
        })
    }) {
        return false;
    }
    // A device-role or ordinary exact segment whole
    // behind an ordinary or topic head
    // (`generalmanager`, `generaldriver`,
    // `archivehome`, `handbookbrowser`) is the
    // pinned ordinary compound whole, never an
    // agent fragment inside that segment
    // (`generalman` plus `ager`); an identity head
    // carrying the same segment (`wivesmanager`)
    // keeps its opening category.
    if (prefix.len().saturating_sub(32).max(3)..prefix.len()).any(|split| {
        let (head, segment) = prefix.split_at(split);
        segment.len() >= 4
            && (exact_stem_label(segment, DEVICE_ROLE_STEMS)
                || ordinary_exact_word(segment)
                // A device-role segment carrying a
                // residue sequence behind the same
                // head (`generalmanagerinfo`,
                // `generaldriverinfo`,
                // `generalbrowserinfo`) is the same
                // ordinary compound whole.
                || DEVICE_ROLE_STEMS.iter().any(|stem| {
                    segment.strip_prefix(stem).is_some_and(|rest| {
                        !rest.is_empty()
                            && (residue_sequence_parse(rest).any
                                || ordinary_exact_word(rest)
                                || rest == "xyz")
                    })
                }))
            && (ordinary_exact_word(head)
                || residue_segment_kind(head) & (RESIDUE_SEGMENT_TOPIC | RESIDUE_SEGMENT_PROSE)
                    != 0)
            // An identity, person or agent head
            // carrying the segment keeps its opening
            // category (`secretarygeneral`,
            // `wiveshome`, `operatorhome`); a title
            // head carrying an ordinary noun segment
            // (`cookhome`, `kingarchive`) is the
            // ordinary compound whole, while a title
            // head carrying a metadata or head
            // segment (`cookgeneral`, `chiefdata`)
            // keeps its category.
            && (!exact_stem_label(head, IDENTITY_STEMS)
                && !exact_stem_label(head, PERSON_STEMS)
                && !exact_stem_label(head, SHORT_PERSON_STEMS)
                && !agent_suffix(head)
                || (title_person_exact(head)
                    && !matches!(
                        segment,
                        "info"
                            | "data"
                            | "profile"
                            | "notes"
                            | "name"
                            | "hobby"
                            | "phrase"
                            | "general"
                            | "menu"
                            | "office"
                            | "window"
                            | "security"
                            | "status"
                            | "type"
                            | "version"
                            | "id"
                    )))
    }) {
        return false;
    }
    // Agent exact label whole, plural marker
    // composing (`operators`, `employees`,
    // `students`, `teachers`); agent morphology
    // inside a boundary word behind a head
    // (`generaldriver`, `generaldocument`) is that
    // word's material, never an agent label.
    if !address_boundary_fragment(prefix)
        && (agent_suffix(prefix)
            || prefix.strip_suffix('s').is_some_and(agent_suffix)
            || prefix.strip_suffix("es").is_some_and(agent_suffix))
    {
        return true;
    }
    // Identity/person/title stem or agent head
    // carrying any residue whole before the address
    // suffix (`userinfo`, `wivesxyz`, `wivesbanana`,
    // `secretarygeneral`, `operatorxyz`, `kingxyz`,
    // `kidxyz`), judged by the opening-stem
    // category exactly as behind a page/info
    // suffix, never by residue spelling: an unknown
    // fragment, an ordinary topic word and a known
    // segment residue alike compose with the
    // opening material. An ordinary derivation
    // residue behind a title stem (`kingdom`,
    // `mission`, `lordship`), an ordinary exact
    // prefix whole (`menu`, `moment`, `gallery`,
    // `personality`) or an ordinary exact agent
    // head (`authorinfo`) keeps its pinned
    // standing, and a short-person stem carries a
    // residue by its residue category (`kidxyz`
    // arms, `gallery`/`song` stand by the ordinary
    // prefix whole).
    let derivation = |rest: &str| {
        [
            "dom", "ship", "hood", "ion", "en", "ing", "ess", "ly", "ful", "less", "ness", "ment",
            "ity", "ance", "ence", "able", "ible", "ous", "ive", "al", "ic", "er", "or", "est",
            "ish", "ry", "y",
        ]
        .iter()
        .any(|suffix| rest.starts_with(suffix))
    };
    IDENTITY_STEMS
        .iter()
        .chain(PERSON_STEMS.iter())
        .any(|stem| opening_stem_form_len(prefix, stem).is_some_and(|len| len < prefix.len()))
        || SHORT_PERSON_STEMS.iter().any(|stem| {
            opening_stem_form_len(prefix, stem).is_some_and(|len| {
                len < prefix.len()
                    && (len > stem.len()
                        || short_person_residue(&prefix[len..])
                        || (prefix.len() - len == 1
                            && !matches!(prefix.as_bytes()[len], b'a' | b'e' | b'i' | b'o' | b'u')))
            })
        })
        || TITLE_PERSON_STEMS.iter().any(|stem| {
            opening_stem_form_len(prefix, stem).is_some_and(|len| {
                // A title stem carrying an ordinary
                // noun segment whole (`cookhome`,
                // `kingarchive`, `queenpage`,
                // `lordbanana`, `chiefdriver`) is the
                // ordinary compound whole; a metadata
                // or head segment residue
                // (`chiefdata`, `bossprofile`,
                // `slavenotes`, `enemyinfo`,
                // `cookgeneral`, `cookmenu`) and any
                // unknown residue (`kingxyz`,
                // `cookxyz`) still compose with the
                // title category exactly like a person
                // opening.
                len < prefix.len()
                    && !derivation(&prefix[len..])
                    && !(prefix.len() - len >= 4
                        && (ordinary_exact_word(&prefix[len..])
                            || exact_stem_label(&prefix[len..], DEVICE_ROLE_STEMS)
                            || residue_segment_kind(&prefix[len..])
                                & (RESIDUE_SEGMENT_TOPIC | RESIDUE_SEGMENT_PROSE)
                                != 0)
                        && !matches!(
                            &prefix[len..],
                            "info"
                                | "data"
                                | "profile"
                                | "notes"
                                | "name"
                                | "hobby"
                                | "phrase"
                                | "general"
                                | "menu"
                                | "office"
                                | "window"
                                | "security"
                                | "status"
                                | "type"
                                | "version"
                                | "id"
                        ))
            })
        })
        || (5..prefix.len()).any(|split| {
            let head = &prefix[..split];
            // A complete agent spelling whole
            // (`approver`, `reviewer`, `operator`,
            // `employee`, `tutor`), never a fragment
            // spelling inside an ordinary word
            // (`stree` in `street`, whose agent stem
            // carries no vowel, `gener` in
            // `generalhome`, inside the pinned
            // ordinary head whole).
            split > ordinary_head_prefix_len(prefix)
                && agent_suffix(head)
                && [
                    "person", "people", "woman", "women", "our", "ant", "ent", "ist", "ian",
                    "yst", "man", "men", "er", "or", "ee", "re",
                ]
                .iter()
                .any(|suffix| {
                    head.strip_suffix(suffix).is_some_and(|stem| {
                        stem.bytes()
                            .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y'))
                    })
                })
                && !ordinary_exact_word(head)
                && !exact_stem_label(head, DEVICE_ROLE_STEMS)
                // Agent morphology inside a boundary
                // word behind a known head
                // (`generaldriverinfo`,
                // `generalbrowserinfo`) is that
                // word's material, never an agent
                // head carrying the residue; a boundary
                // fragment inside the agent spelling
                // itself (`approverxyz`, `reviewerxyz`)
                // never blocks the agent head. An
                // ordinary derivation residue behind
                // the agent fragment (`galler` plus `y`
                // in `gallery`, `generalstree` plus `t`
                // in `generalstreet`) is the ordinary
                // word whole, never an agent head
                // carrying a residue; a fragment marker
                // residue (`operatorx`, `approverx`)
                // still composes with the agent head.
                && !address_boundary_fragment(head)
                && !derivation(&prefix[split..])
                && !(prefix.len() - split == 1
                    && !matches!(prefix.as_bytes()[split], b'x' | b'z' | b'q'))
        })
}

/// Identity/person/agent material as a segment of
/// an address-compound prefix, at the opening
/// segment itself or behind any head segment
/// (`wivesaddresses`, `archivewivesaddresses`,
/// `cookchildrenaddresses`,
/// `generalarchivewivesaddresses`,
/// `generalemployeesaddress`,
/// `menuoperatorinfoaddresses`,
/// `handbookkidsaddresses`, `kidaddress`,
/// `manaddress`, `guyaddress`): the segment
/// category judges whole behind ordinary, compound
/// and multi-segment heads alike, singular and
/// plural, exactly as pattern containment judges
/// identifier material, so no head spelling flips
/// the compound ordinary and display, property and
/// capped sinks agree. A short-person segment
/// judges ahead of any ordinary-exact-word exit
/// for its spelling. The pinned ordinary and
/// device-role boundaries keep standing whole
/// (`homeaddresses`, `colleagueaddresses`,
/// `pilotaddresses`, `driveraddresses`,
/// `officeaddresses`, `windowaddresses`,
/// `securityaddresses`, `notesaddresses`,
/// `bananaaddresses`, `menuaddresses`,
/// `generalhomeaddresses`, `generaldriveraddresses`,
/// `handbookinstancex`, `handbookbluetoothpage`,
/// `generalmachinepage`), and a fragment spelling
/// inside a longer ordinary, device-role or
/// ordinary-head word at the prefix end
/// (`generalbrowseraddress` by `user` in
/// `browser`, `generaldocumentaddress` by the
/// agent fragment in `document`) is that word's
/// material, never a segment. A short pattern
/// fragment buried inside an ordinary derivation
/// (`shippingaddress`, `opinionaddress`,
/// `happinessaddress`, `pineaddress`,
/// `hotpotaddress`) is that word's material and
/// stands whole in every sink, judged by pattern
/// segment alignment in
/// `identifier_compound_label`, never by spelling
/// containment alone. The scan only splits off a
/// bounded final segment, so a long address
/// prefix judges in linear passes.
fn address_identity_prefix(prefix: &str) -> bool {
    if address_identity_prefix_opening(prefix) {
        return true;
    }
    if prefix.len() < 6
        || !prefix.bytes().all(|b| b.is_ascii_lowercase())
        || ordinary_exact_word(prefix)
        || exact_stem_label(prefix, DEVICE_ROLE_STEMS)
        || ORDINARY_HEADS.contains(&prefix)
    {
        return false;
    }
    // A candidate segment split inside the boundary
    // word at the prefix end, or inside a pinned
    // ordinary head at the prefix opening
    // (`gene` plus `ralmanager` in
    // `generalmanager`), is fragment material of
    // that word, never a segment behind a head.
    let boundary_word_len = address_boundary_word_len(prefix);
    let first_split = prefix
        .len()
        .saturating_sub(32)
        .max(3)
        .max(ordinary_head_prefix_len(prefix));
    // A candidate segment split inside a prose or
    // device segment occurrence in the prefix
    // (`generalman` plus `agerinfo` inside
    // `generalmanagerinfo`, `generaldoc` plus
    // `umentinfo` inside `generaldocumentinfo`) is
    // fragment material of that segment, never a
    // segment behind a head. The excluded splits
    // are marked in one bounded pass over the final
    // segment window.
    let mut excluded_split = vec![false; prefix.len() + 1];
    for pos in first_split.saturating_sub(32)..prefix.len() {
        for (word, kind) in residue_segment_words(prefix.as_bytes()[pos]) {
            if word.len() >= 4
                && kind & RESIDUE_SEGMENT_PROSE != 0
                && prefix[pos..].starts_with(word)
            {
                for split in pos + 1..(pos + word.len()).min(prefix.len()) {
                    excluded_split[split] = true;
                }
            }
        }
    }
    (first_split..prefix.len()).any(|split| {
        if split > prefix.len() - boundary_word_len || excluded_split[split] {
            return false;
        }
        let (head, segment) = prefix.split_at(split);
        // Exact identity, person, short-person or
        // title segment whole behind any head,
        // plural forms composing (`wives`, `kids`,
        // `children`, `actresses`).
        if exact_stem_label(segment, IDENTITY_STEMS)
            || exact_stem_label(segment, PERSON_STEMS)
            || exact_stem_label(segment, SHORT_PERSON_STEMS)
            || title_person_exact(segment)
        {
            return true;
        }
        // Agent segment whole, or an identity, person,
        // title, short-person or agent segment
        // carrying any residue (`employees`,
        // `operator`, `operatorinfo`, `wivesinfo`,
        // `wivesxyz`, `employeesxyz`, `kidxyz`),
        // behind any head alike (`general`, `menu`,
        // `archive`, `cook`, `handbook`,
        // `generalarchive`, `xyz`): the segment
        // category judges whole exactly like the
        // exact segment above, so no head spelling
        // flips the compound ordinary. A device-role
        // or ordinary exact segment (`driver`,
        // `manager`, `author`) is the pinned
        // boundary, never an agent segment.
        if ordinary_exact_word(segment) || exact_stem_label(segment, DEVICE_ROLE_STEMS) {
            return false;
        }
        let agent_exact = segment.len() >= 6
            && !address_boundary_fragment(segment)
            && (agent_suffix(segment)
                || segment.strip_suffix('s').is_some_and(agent_suffix)
                || segment.strip_suffix("es").is_some_and(agent_suffix));
        // The segment starts at a segment boundary:
        // a known segment head, a title or ordinary
        // head, a residue sequence head, or a short
        // fragment head (`xyz`, `qqq`, `my`) carries
        // the identity segment whole, while a split
        // inside a longer head spelling (`genera`
        // plus `ldriver` in `generaldriver`) is
        // fragment material of that head, never a
        // segment behind it.
        (agent_exact || address_identity_prefix_opening(segment))
            && (residue_segment_kind(head) != 0
                || title_person_exact(head)
                || ordinary_exact_word(head)
                || residue_sequence_parse(head).any
                || (head.len() <= 3
                    && !head
                        .bytes()
                        .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))))
    })
}

/// An address compound whose prefix is identity
/// material whole (`wivesaddresses`,
/// `userinfoaddresses`), singular and plural
/// alike, never an ordinary topic compound
/// flipping the identity judgement ordinary.
fn address_identity_compound(seg: &str) -> bool {
    seg.strip_suffix("addresses")
        .or_else(|| seg.strip_suffix("address"))
        .is_some_and(address_identity_prefix)
}

/// Person, agent or device-role opening word whole,
/// singular or plural (`clients`, `nurses`,
/// `judges`, `writers`, `readers`, `citizens`,
/// `manager`, `driver`, `kid`): the opening
/// category a fragment residue plus topic suffix
/// judges by, never a finite spelling list. Agent
/// morphology (`teacher`, `operator`, `student`,
/// `actress`, an unknown `-er` spelling) judges
/// the same; an ordinary exact agent-shaped word
/// (`water`, `document`, `government`, `centre`)
/// is ordinary material, never a person opening,
/// while a person-capable exact spelling
/// (`manager`, `client`, `patient`, `artist`,
/// `pianist`, `scientist`) keeps its category.
fn opening_person_word(word: &str) -> bool {
    if word.len() < 3 || word.len() > 18 || !word.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    use std::sync::OnceLock;
    static OPENINGS: OnceLock<std::collections::HashSet<String>> = OnceLock::new();
    let openings = OPENINGS.get_or_init(|| {
        let mut set = std::collections::HashSet::new();
        let bases = IDENTITY_STEMS
            .iter()
            .chain(PERSON_STEMS.iter())
            .chain(TITLE_PERSON_STEMS.iter())
            .chain(SHORT_PERSON_STEMS.iter())
            .chain(DEVICE_ROLE_STEMS.iter())
            .chain(
                [
                    "pilot",
                    "guard",
                    "proxy",
                    "delegate",
                    "candidate",
                    "witness",
                    "beneficiary",
                    "citizen",
                    "representative",
                    "colleague",
                    "captain",
                    "nurse",
                    "judge",
                    "clerk",
                    "client",
                ]
                .iter(),
            );
        for base in bases {
            set.insert((*base).to_string());
            set.insert(format!("{base}s"));
            set.insert(format!("{base}es"));
            if let Some(stem) = base.strip_suffix('y') {
                set.insert(format!("{stem}ies"));
            }
            if let Some(stem) = base.strip_suffix("fe").or_else(|| base.strip_suffix('f')) {
                set.insert(format!("{stem}ves"));
            }
            if let Some(plural) = irregular_plural_stem(base) {
                set.insert(plural.to_string());
            }
        }
        set.insert("men".to_string());
        set
    });
    if openings.contains(word) {
        return true;
    }
    // A fragment spelling of a longer ordinary,
    // topic or stem word (`gener` in `general`,
    // `documen` in `document`, `governmen` in
    // `government`) is that word's material, never
    // an agent opening judging the compound
    // identity; the whole opening word judges by
    // its category above.
    use std::sync::OnceLock as PrefixOnceLock;
    static PREFIXES: PrefixOnceLock<std::collections::HashSet<String>> = PrefixOnceLock::new();
    let prefixes = PREFIXES.get_or_init(|| {
        let mut set = std::collections::HashSet::new();
        for longer in ORDINARY_EXACT_WORDS
            .iter()
            .chain(ORDINARY_HEADS.iter())
            .chain(DEVICE_ROLE_STEMS.iter())
            .chain(IDENTITY_STEMS.iter())
            .chain(PERSON_STEMS.iter())
            .chain(TITLE_PERSON_STEMS.iter())
            .chain(EXTRA_CREDENTIAL_STEMS.iter())
            .chain(crabby_redact::supplement::SUPPLEMENT_KEYS.iter())
            .chain(RESIDUE_MORPHEMES.iter())
        {
            for end in 3..longer.len() {
                set.insert(longer[..end].to_string());
            }
        }
        set
    });
    if prefixes.contains(word) {
        return false;
    }
    // Feminine agent morphology (`actress`,
    // `waitress`, `princess`, plural `actresses`):
    // an ordinary `-ness` derivation (`happiness`,
    // `business`, `darkness`, `kindness`, and the
    // fragment spelling `happines` behind it) is
    // ordinary material, never a person opening.
    let ess_word = word.strip_suffix("es").unwrap_or(word);
    if ess_word.ends_with("ess")
        && !ess_word.ends_with("ness")
        && !ordinary_exact_word(ess_word)
        && !ordinary_exact_word(&format!("{ess_word}s"))
    {
        let stem = &ess_word[..ess_word.len() - 3];
        if stem.len() >= 3
            && stem
                .bytes()
                .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
        {
            return true;
        }
    }
    if !agent_suffix(word) {
        return false;
    }
    if matches!(
        word,
        "centre"
            | "theatre"
            | "fibre"
            | "metre"
            | "litre"
            | "sceptre"
            | "sabre"
            | "calibre"
            | "lustre"
            | "meagre"
            | "cadre"
    ) {
        return false;
    }
    if ordinary_exact_word(word)
        && !matches!(
            word,
            "manager"
                | "client"
                | "agent"
                | "artist"
                | "patient"
                | "pianist"
                | "scientist"
                | "captain"
                | "nurse"
                | "judge"
                | "citizen"
                | "pilot"
                | "colleague"
                | "guard"
                | "proxy"
                | "delegate"
                | "candidate"
                | "beneficiary"
                | "representative"
                | "clerk"
                | "witness"
        )
    {
        return false;
    }
    // The agent stem carries a vowel (`driv` in
    // `driver`, `teach` in `teacher`, `operat` in
    // `operator`); a fragment spelling with no
    // vowel stem is fragment material, never an
    // agent opening.
    let stem = [
        "person", "people", "woman", "women", "man", "men", "our", "ant", "ent", "ist", "ian",
        "yst", "er", "or", "ee", "re",
    ]
    .iter()
    .find_map(|suffix| word.strip_suffix(suffix))
    .unwrap_or(word);
    stem.len() >= 3
        && stem
            .bytes()
            .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
}

/// Topic suffix segment whole (`address`,
/// `addresses`, `page`, `info`, `data`,
/// `profile`, `home`, `today`, plural spellings
/// alike): the suffix a fragment residue behind a
/// person opening carries, judged by segment
/// category, never only the address spelling.
fn topic_suffix_word(word: &str) -> bool {
    if word.len() < 2 || word.len() > 16 {
        return false;
    }
    let singular = word
        .strip_suffix("ies")
        .map(|stem| format!("{stem}y"))
        .or_else(|| word.strip_suffix("es").map(str::to_string))
        .or_else(|| word.strip_suffix('s').map(str::to_string));
    use std::sync::OnceLock;
    static MORPHEMES: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    let morphemes = MORPHEMES.get_or_init(|| RESIDUE_MORPHEMES.iter().copied().collect());
    let check = |candidate: &str| {
        morphemes.contains(candidate)
            || matches!(
                candidate,
                "address"
                    | "page"
                    | "info"
                    | "data"
                    | "profile"
                    | "account"
                    | "notes"
                    | "name"
                    | "hobby"
                    | "home"
                    | "today"
                    | "status"
                    | "type"
                    | "version"
                    | "id"
                    | "summary"
                    | "settings"
                    | "menu"
                    | "office"
                    | "window"
                    | "security"
                    | "general"
                    | "phrase"
                    | "bio"
                    | "card"
                    | "field"
                    | "list"
                    | "group"
                    | "team"
                    | "family"
                    | "contact"
                    | "member"
                    | "user"
                    | "login"
                    | "admin"
                    | "secretary"
                    | "archive"
                    | "station"
                    | "instance"
                    | "quiz"
                    | "exam"
                    | "test"
                    | "news"
                    | "dark"
                    | "light"
                    | "ring"
                    | "rotation"
                    | "business"
                    | "solution"
                    | "policy"
                    | "update"
                    | "change"
                    | "entry"
                    | "reset"
                    | "check"
                    | "audit"
                    | "hygiene"
                    | "expiry"
                    | "expiration"
                    | "age"
                    | "strength"
                    | "volume"
                    | "level"
                    | "drive"
                    | "hub"
                    | "boot"
                    | "signature"
            )
    };
    check(word) || singular.as_deref().is_some_and(check)
}

/// Fragment residue segment whole (`xyz`, `x`,
/// `q`, `zz`, `asdf`, `foo`, `bar`): unknown
/// segment material carrying no topic, ordinary,
/// person or segment-sequence judgement, never a
/// known topic segment (`home`, `page`, `info`,
/// `banana`, `management`) whose compound judges
/// by that segment category, and never a single
/// derivation letter (`s` in `happines`, `g` in
/// `shippin`) spelled from an ordinary word.
fn fragment_residue_word(word: &str) -> bool {
    if word.is_empty() || word.len() > 16 || !word.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    if word.len() == 1 {
        return matches!(word, "x" | "z" | "q");
    }
    if matches!(
        word,
        "asdf" | "asdfg" | "asdfgh" | "qwerty" | "zxcv" | "zxcvbn"
    ) {
        return true;
    }
    // Fragment material whole only (`xyz`, `foo`,
    // `bar`, a consonant cluster, a fragment
    // marker spelling): an unknown remainder
    // spelling (`eyp`, `ative`, `secretinfo`,
    // `unknown`) is never fragment residue, judged
    // in one bounded pass before any segment
    // vocabulary lookup so a flood stays linear.
    if matches!(
        word,
        "ssh"
            | "gpg"
            | "pgp"
            | "tls"
            | "ssl"
            | "psk"
            | "mfa"
            | "api"
            | "key"
            | "auth"
            | "code"
            | "cert"
            | "pin"
            | "otp"
    ) {
        return false;
    }
    if word
        .bytes()
        .all(|b| !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
        || matches!(word, "foo" | "bar" | "baz" | "qux" | "abc" | "def")
    {
        return true;
    }
    if word.len() > 8 || !word.bytes().any(|b| matches!(b, b'x' | b'z' | b'q')) {
        return false;
    }
    // A credential or identity segment spelling
    // (`secret`, `password`, `user`, `login`,
    // `operator`) is identity material whole,
    // never fragment residue standing ordinary
    // behind an ordinary derivation word
    // (`shippingsecretinfo` keeps masking).
    if matches!(
        word,
        "secret"
            | "password"
            | "passwd"
            | "passphrase"
            | "token"
            | "credential"
            | "auth"
            | "code"
            | "key"
            | "api"
            | "mfa"
            | "session"
            | "account"
            | "email"
            | "identity"
            | "person"
            | "user"
            | "login"
            | "admin"
            | "member"
            | "contact"
            | "family"
            | "secretary"
            | "operator"
            | "employee"
            | "student"
            | "teacher"
            | "doctor"
            | "wife"
            | "wives"
            | "kid"
            | "child"
            | "friend"
            | "spouse"
            | "cousin"
            | "parent"
            | "husband"
            | "baby"
            | "lady"
            | "gentleman"
            | "orphan"
            | "widow"
            | "king"
            | "queen"
            | "lord"
            | "chief"
            | "count"
            | "poet"
            | "approver"
            | "reviewer"
            | "client"
            | "agent"
            | "artist"
            | "patient"
            | "nurse"
            | "judge"
            | "citizen"
            | "driver"
            | "manager"
            | "writer"
            | "reader"
            | "pilot"
            | "colleague"
            | "captain"
            | "clerk"
            | "guard"
            | "proxy"
            | "delegate"
            | "candidate"
            | "witness"
            | "beneficiary"
            | "representative"
            | "serial"
            | "uuid"
            | "guid"
            | "udid"
            | "imei"
            | "meid"
            | "hostid"
            | "chipid"
            | "uniqueid"
            | "instanceid"
            | "assettag"
            | "servicetag"
            | "fingerprint"
            | "thumbprint"
            | "bluetooth"
            | "ethernet"
            | "physical"
            | "permanent"
            | "hardware"
            | "adapter"
            | "network"
            | "wifi"
            | "macaddress"
            | "ipaddress"
            | "hunter"
            | "alice"
            | "banana"
            | "correcthorse"
            | "citizenship"
            | "university"
    ) {
        return false;
    }
    // A fragment spelling carrying a credential,
    // identity or topic segment at its head or
    // tail (`secretinfo`, `userinfo`,
    // `infoaddr`) is that segment's material,
    // never unknown fragment residue standing
    // ordinary behind a derivation word.
    if [
        "secret",
        "password",
        "passwd",
        "passphrase",
        "token",
        "credential",
        "auth",
        "code",
        "key",
        "api",
        "mfa",
        "session",
        "account",
        "email",
        "identity",
        "person",
        "user",
        "login",
        "admin",
        "member",
        "contact",
        "family",
        "secretary",
        "operator",
        "employee",
        "student",
        "teacher",
        "doctor",
        "wife",
        "wives",
        "kid",
        "child",
        "friend",
        "spouse",
        "cousin",
        "parent",
        "husband",
        "baby",
        "lady",
        "gentleman",
        "orphan",
        "widow",
        "king",
        "queen",
        "lord",
        "chief",
        "count",
        "poet",
        "approver",
        "reviewer",
        "client",
        "agent",
        "artist",
        "patient",
        "nurse",
        "judge",
        "citizen",
        "driver",
        "manager",
        "writer",
        "reader",
        "pilot",
        "colleague",
        "captain",
        "clerk",
        "guard",
        "proxy",
        "delegate",
        "candidate",
        "witness",
        "beneficiary",
        "representative",
        "serial",
        "uuid",
        "guid",
        "udid",
        "imei",
        "meid",
        "hostid",
        "chipid",
        "uniqueid",
        "instanceid",
        "assettag",
        "servicetag",
        "fingerprint",
        "thumbprint",
        "bluetooth",
        "ethernet",
        "physical",
        "permanent",
        "hardware",
        "adapter",
        "network",
        "wifi",
        "macaddress",
        "ipaddress",
        "hunter",
        "alice",
        "banana",
        "correcthorse",
        "citizenship",
        "university",
        "cert",
        "info",
        "page",
        "data",
        "profile",
        "home",
        "today",
        "address",
        "notes",
        "name",
        "hobby",
        "status",
        "type",
        "version",
        "summary",
        "settings",
        "menu",
        "office",
        "window",
        "security",
        "general",
        "phrase",
        "bio",
        "card",
        "field",
        "list",
        "group",
        "team",
        "archive",
        "station",
        "instance",
        "quiz",
        "exam",
        "test",
        "news",
        "dark",
        "light",
        "ring",
        "rotation",
        "business",
        "solution",
        "policy",
        "update",
        "change",
        "entry",
        "reset",
        "check",
        "audit",
        "hygiene",
        "expiry",
        "expiration",
        "age",
        "strength",
        "volume",
        "level",
        "drive",
        "hub",
        "boot",
        "signature",
    ]
    .iter()
    .any(|segment| {
        word.len() > segment.len() && (word.starts_with(segment) || word.ends_with(segment))
    }) {
        return false;
    }
    // A consonant cluster whole (`xyz`, `zz`,
    // `bcdf`) is fragment material however the
    // residue vocabulary spells it; an ordinary
    // derivation word (`pine`, `hotpot`,
    // `happiness`, `opinion`, `shipping`) is that
    // word's material, never fragment residue
    // behind a head (`generalpinepage`,
    // `monkeypineinfo` stand ordinary).
    if word
        .bytes()
        .all(|b| !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
    {
        return true;
    }
    // Fragment material whole (`foo`, `bar`,
    // `asdf`, a fragment-marker spelling), never
    // an unknown remainder spelling chopped from
    // an ordinary word (`eyp` in `monkeypage`,
    // `ative` in `representativehobby`) judging
    // the ordinary compound identity.
    !ordinary_fragment_word(word)
        && residue_segment_kind(word) == 0
        && !ordinary_exact_word(word)
        && !topic_suffix_word(word)
        && !opening_person_word(word)
        && !residue_sequence_parse(word).any
        && (matches!(
            word,
            "foo"
                | "bar"
                | "baz"
                | "qux"
                | "abc"
                | "def"
                | "asdf"
                | "asdfg"
                | "asdfgh"
                | "qwerty"
                | "zxcv"
                | "zxcvbn"
        ) || (word.len() <= 8 && word.bytes().any(|b| matches!(b, b'x' | b'z' | b'q'))))
}

/// Pinned ordinary head/topic segment sequence
/// whole (`general`, `archive`, `window`,
/// `office`, `network`, `device`, `machine`,
/// `handbook`, `generalhome`, `generalarchive`,
/// `archivehome`, `handbookhome`): the only
/// opening material a fragment residue before a
/// topic suffix leaves standing. A person-role
/// or device-role segment (`pilot`, `driver`,
/// `manager`, `browser`), an ordinary noun
/// opening (`banana`, `kitchen`, `houses`,
/// `cities`) and an unknown opening
/// (`mechanics`, `surgeons`, `knights`,
/// `generals`, `admirals`, `architects`) are
/// never pinned segments, so the fragment
/// compound judges identity fail-closed below
/// and the opening spelling never flips it
/// ordinary; the exact form with no fragment
/// residue (`mechanicsaddresses`,
/// `bananaaddresses`, `housesaddresses`,
/// `driveraddresses`, `nurseaddresses`) keeps
/// its pinned standing. An ordinary fragment
/// derivation segment (`pine`, `hotpot`,
/// `happiness`, `shipping`) is pinned segment
/// material exactly like its address twin.
/// The parse is one bounded pass over segment
/// lengths, linear in the prefix.
fn pinned_ordinary_segment_sequence(prefix: &str) -> bool {
    if prefix.is_empty() || prefix.len() > 2048 {
        return false;
    }
    use std::sync::OnceLock;
    static SEGMENTS: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    let segments = SEGMENTS.get_or_init(|| {
        let mut set: std::collections::HashSet<&'static str> = ORDINARY_HEADS
            .iter()
            .copied()
            .filter(|head| {
                !matches!(
                    *head,
                    "pilot"
                        | "guard"
                        | "proxy"
                        | "delegate"
                        | "candidate"
                        | "witness"
                        | "beneficiary"
                        | "citizen"
                        | "representative"
                        | "colleague"
                        | "captain"
                        | "nurse"
                        | "judge"
                        | "clerk"
                        | "menu"
                )
            })
            .collect();
        set.extend([
            "archive",
            "office",
            "window",
            "security",
            "notes",
            "settings",
            "profile",
            "data",
            "name",
            "status",
            "type",
            "version",
            "summary",
            "group",
            "team",
            "handbook",
            "street",
            "screen",
            "desktop",
            "laptop",
            "file",
            "title",
            "description",
            "location",
            "capacity",
            "language",
            "timezone",
            "postal",
            "health",
            "history",
            "image",
            "photo",
            "phone",
            "website",
            "directory",
            "folder",
        ]);
        set
    });
    let mut reachable = vec![false; prefix.len() + 1];
    reachable[0] = true;
    for pos in 0..prefix.len() {
        if !reachable[pos] {
            continue;
        }
        let end_max = (pos + 18).min(prefix.len());
        for end in pos + 2..=end_max {
            let word = &prefix[pos..end];
            if segments.contains(word)
                || (["pin", "otp", "psk", "cert"]
                    .iter()
                    .any(|pattern| word.contains(pattern))
                    && ordinary_fragment_word(word))
            {
                reachable[end] = true;
            }
        }
    }
    reachable[prefix.len()]
}

/// A complete opening spelling whole before a
/// fragment residue (`mechanics`, `banana`,
/// `kitchen`, `houses`, `clients`, `archive`,
/// `driver` in `driverxyzinfo`, never its
/// `drive` plus `rxyz` fragment spelling),
/// never a derivation stem chopped by the
/// fragment split (`winni` plus `ng` in
/// `winningaddress`, `shippi` plus `ng` in
/// `shippingaddress`) and never an opening
/// chopped by a fragment letter (`archivex`
/// plus `yz`, `generalx` plus `yz`, `pinex`
/// plus `yz`): the chopped stem is the
/// ordinary derivation or pinned opening
/// word's material and its exact twin keeps
/// standing, while a marker fragment (`xyz`,
/// `foo`, `asdf`) behind a complete opening
/// spelling judges by the pinned sequence
/// rule above. The longest complete opening
/// candidate judges whole, so no shorter
/// pinned fragment spelling inside a longer
/// opening (`drive` in `driver`, `general`
/// in `generaldriver`) flips the compound
/// ordinary.
fn fragment_opening_complete(prefix: &str, fragment: &str, known: bool) -> bool {
    if prefix.ends_with(['x', 'z', 'q']) && !known {
        return false;
    }
    // A consonant-cluster fragment with no
    // exact marker or placeholder spelling
    // (`xy` chopped from `proxyinfo`, `nyx`,
    // `yx` and `x` chopped from
    // `handbookonyxsummary`, `bcdf` behind an
    // unknown opening) judges only behind a
    // known, agent or plural opening whole
    // (`clientsbcdfaddresses`,
    // `generalbcdfaddresses`,
    // `archivebcdfaddresses`,
    // `bananabcdfaddresses`,
    // `kitchenbcdfaddresses`), never a chopped
    // unknown stem (`pro`, `handbooko`,
    // `handbookon`, `handbookony`) flipping a
    // pinned ordinary compound identity.
    if !matches!(
        fragment,
        "xyz"
            | "foo"
            | "bar"
            | "baz"
            | "qux"
            | "abc"
            | "def"
            | "asdf"
            | "asdfg"
            | "asdfgh"
            | "qwerty"
            | "zxcv"
            | "zxcvbn"
    ) && !fragment
        .bytes()
        .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
    {
        return known || agent_suffix(prefix) || prefix.ends_with('s');
    }
    if fragment.bytes().any(|b| matches!(b, b'x' | b'z' | b'q'))
        || matches!(
            fragment,
            "foo"
                | "bar"
                | "baz"
                | "qux"
                | "abc"
                | "def"
                | "asdf"
                | "asdfg"
                | "asdfgh"
                | "qwerty"
                | "zxcv"
                | "zxcvbn"
        )
    {
        // A marker letter inside the opening
        // spelling itself (`zens` chopped from
        // `citizensaddresses`, `zensxyz` chopped
        // from `citizensxyzaddresses`) is that
        // opening's material, never a fragment
        // segment behind a chopped stem (`citi`);
        // a known opening ending in the marker
        // letter (`topaz`, `quartz`, `sphinx`)
        // judges whole.
        return known || !prefix.ends_with(['i', 'x', 'y', 'z', 'q']);
    }
    // A consonant-cluster fragment with no
    // marker letter (`bcdf`, `rs` chopped from
    // `writersaddresses`, `ns` chopped from
    // `citizensaddresses`) judges only behind
    // a known, agent or plural opening whole,
    // never a vowel-ending fragment spelling
    // (`write`, `reade`, `citize`) flipping an
    // exact person plural form identity.
    known || agent_suffix(prefix) || prefix.ends_with('s')
}

/// An opening carrying a fragment residue
/// before a topic suffix is the identity
/// compound whole in every sink, address, page
/// and info suffixes alike, unless the opening
/// is a pinned ordinary head/topic segment
/// sequence whole: person, agent, device-role,
/// ordinary-noun and unknown openings alike
/// (`clientsxyzaddresses`,
/// `mechanicsxyzaddresses`,
/// `surgeonsxyzaddresses`,
/// `architectsxyzaddresses`,
/// `knightsxyzaddresses`,
/// `generalsxyzaddresses`,
/// `admiralsxyzaddresses`,
/// `bananaxyzaddresses`,
/// `monkeyxyzaddresses`,
/// `browserxyzaddresses`,
/// `documentxyzaddresses`,
/// `kitchenxyzaddresses`,
/// `gardenxyzaddresses`, `riverxyzaddresses`,
/// `mountainxyzaddresses`,
/// `tablexyzaddresses`, `chairxyzaddresses`,
/// `computerxyzaddresses`,
/// `keyboardxyzaddresses`,
/// `monitorxyzaddresses`,
/// `printerxyzaddresses`,
/// `serverxyzaddresses`,
/// `housesxyzaddresses`, `citiesxyzaddresses`,
/// `driverxyzaddresses`, `kidxyzpage`, behind
/// any head alike:
/// `generalmechanicsxyzaddresses`,
/// `handbookmechanicsxyzaddresses`,
/// `archiveclientsxyzaddresses`,
/// `generaldriverxyzaddresses`,
/// `xyzclientxyzaddresses`) judge identity
/// fail-closed, benign twins exact, a
/// passphrase follower masks label-preserved,
/// the standalone label exact, the property
/// key sensitive, so no opening spelling flips
/// the judgement ordinary. The pinned ordinary
/// boundary is disclosed and pinned benign:
/// a pinned head/topic opening
/// (`archivexyzaddresses`,
/// `windowxyzaddresses`, `officexyzaddresses`,
/// `networkxyzaddresses`, `devicexyzaddresses`,
/// `generalxyzaddresses`, `homexyzaddresses`,
/// `securityxyzaddresses`, `notesxyzaddresses`,
/// `machinexyzaddresses`, `accessxyzaddresses`,
/// `handbookxyzaddresses`,
/// `generalhomexyzaddresses`,
/// `generalarchivexyzaddresses`) and an
/// ordinary fragment derivation opening
/// (`pinexyzpage`, `hotpotxyzpage`,
/// `happinessxyzinfo`, `shippingxyzinfo`)
/// keep standing whole in every sink, and the
/// exact form with no fragment residue
/// (`mechanicsaddresses`, `bananaaddresses`,
/// `housesaddresses`, `driveraddresses`,
/// `nurseaddresses`, `kidpage`, `manpage`)
/// keeps its pinned standing. The scan windows
/// are bounded at the segment tail and the
/// pinned parse is linear, so a long-token
/// flood stays linear.
fn opening_fragment_topic_identity(seg: &str) -> bool {
    if seg.len() < 7 || seg.len() > 2048 || !seg.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    // The topic suffix segment whole at the tail
    // (`page` in `monkeypage`, never its `age`
    // fragment spelling behind a fragment opening
    // `monk` plus `eyp`): only the longest topic
    // suffix segment judges, exactly like the
    // address suffix whole.
    let suffix_start_min = seg.len().saturating_sub(16);
    let Some(suffix_start) = (suffix_start_min..seg.len().saturating_sub(1))
        .filter(|start| topic_suffix_word(&seg[*start..]))
        .min()
    else {
        return false;
    };
    // Fragment tier judges first: an exact
    // marker or placeholder fragment whole
    // (`xyz`, `foo`, `asdf`) behind its opening
    // (`driverxyzinfo`, `generalxyzinfo`,
    // `handbookasdfinstance`, `housesxyzaddresses`,
    // `generalsxyzaddresses`,
    // `operatorsxyzaddresses`) over a chopped
    // consonant-cluster spelling (`rxyz` behind
    // `drive`, `sxyz` behind `house` or
    // `general`, `sdf` behind `handbooka`), then
    // a known opening whole over a chopped
    // unknown spelling (`general` over
    // `generalb` in `generalbcdfaddresses`,
    // `archive` over `archiveb`, `banana` over
    // `bananab`, `clients` over `clientsb`),
    // then the longest opening whole.
    let mut best: Option<(u8, bool, usize, bool)> = None;
    for opening_end in suffix_start.saturating_sub(16).max(3)..suffix_start {
        let fragment = &seg[opening_end..suffix_start];
        // Fragment material whole (`xyz`, `foo`,
        // `asdf`, a consonant cluster, a marker
        // spelling carrying `xyz`), never a word
        // residue chopped from the opening
        // spelling (`izens` in
        // `citizensaddresses`, behind the chopped
        // stem `cit`): that residue is the exact
        // person plural form's material and keeps
        // standing.
        let canonical_fragment = matches!(
            fragment,
            "foo"
                | "bar"
                | "baz"
                | "qux"
                | "abc"
                | "def"
                | "asdf"
                | "asdfg"
                | "asdfgh"
                | "qwerty"
                | "zxcv"
                | "zxcvbn"
        ) || !fragment
            .bytes()
            .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
            || fragment.contains("xyz")
            || fragment.ends_with("yz")
            || (fragment.starts_with(['x', 'z', 'q'])
                && (fragment[1..]
                    .bytes()
                    .all(|b| !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
                    || matches!(
                        &fragment[1..],
                        "foo"
                            | "bar"
                            | "baz"
                            | "qux"
                            | "abc"
                            | "def"
                            | "asdf"
                            | "asdfg"
                            | "asdfgh"
                            | "qwerty"
                            | "zxcv"
                            | "zxcvbn"
                    )));
        if !canonical_fragment || !fragment_residue_word(fragment) {
            continue;
        }
        let prefix = &seg[..opening_end];
        // Pinned and known opening judgement
        // once per candidate, shared by the
        // completeness check and the candidate
        // score below, so a flood segment judges
        // each opening spelling in one pass.
        let pinned = pinned_ordinary_segment_sequence(prefix);
        let known = pinned
            || ordinary_exact_word(prefix)
            || UNKNOWN_NOUN_HEADS.contains(&prefix)
            || opening_person_word(prefix)
            || title_person_exact(prefix)
            || short_person_exact(prefix)
            || residue_segment_kind(prefix) != 0;
        if !fragment_opening_complete(prefix, fragment, known) {
            continue;
        }
        let tier = if matches!(
            fragment,
            "xyz"
                | "foo"
                | "bar"
                | "baz"
                | "qux"
                | "abc"
                | "def"
                | "asdf"
                | "asdfg"
                | "asdfgh"
                | "qwerty"
                | "zxcv"
                | "zxcvbn"
        ) {
            2
        } else if !fragment
            .bytes()
            .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
        {
            1
        } else {
            0
        };
        let candidate = (tier, known, opening_end, pinned);
        if best.is_none_or(|best| candidate > best) {
            best = Some(candidate);
        }
    }
    best.is_some_and(|(_, _, _, pinned)| !pinned)
}

/// Identifier material carrying a topic suffix
/// segment whole (`hostidinfo`,
/// `generalhostidinfo`, `assettagsinfo`,
/// `generalassettagsinfo`, `machineidinfo`,
/// `hardwareidinfo`, `instanceidinfo`,
/// `servicetaginfo`, `generalchipidinfo`,
/// `fingerprintinfo`, `serialinfo`,
/// `hostidpage`, `generalassettagspage`,
/// `hostidaddress`, `generalassettagsaddress`,
/// pluralised, fragment-carrying and behind
/// any head alike: `assettagsxyzinfo`,
/// `hostidxyzinfo`, `archiveassettagsinfo`,
/// `monkeyassettagsinfo`) is the identity
/// compound whole in every sink, info, page
/// and address suffixes alike, judged from
/// the shared sensitive-pattern category so
/// no head or suffix spelling flips it
/// ordinary while its address twin masks:
/// benign twins exact, a passphrase follower
/// masks label-preserved, the standalone
/// label exact, the property key sensitive.
/// A pattern fragment buried inside an
/// ordinary derivation (`pin` in `pineinfo`,
/// `otp` in `hotpotinfo`, `guid` in
/// `guidebookaddress`) is that word's material
/// and stands whole, and a metadata id
/// compound with no identifier pattern
/// (`deviceidinfo`, `adapteridinfo`,
/// `networkidinfo`) keeps its pinned
/// boundary. One bounded pass over pattern
/// starts, linear in the segment.
fn identifier_topic_identity(seg: &str) -> bool {
    if seg.len() < 8 || seg.len() > 2048 || !seg.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    if !(seg.len().saturating_sub(18)..seg.len().saturating_sub(1))
        .any(|start| topic_suffix_word(&seg[start..]))
    {
        return false;
    }
    let remainder_topic = |remainder: &str| {
        let mut candidates = vec![remainder];
        if let Some(stripped) = remainder.strip_prefix("es") {
            candidates.push(stripped);
        }
        if let Some(stripped) = remainder.strip_prefix('s') {
            candidates.push(stripped);
        }
        candidates.iter().any(|candidate| {
            topic_suffix_word(candidate)
                || (3..candidate.len().saturating_sub(1)).any(|split| {
                    let (first, rest) = candidate.split_at(split);
                    (fragment_residue_word(first) && topic_suffix_word(rest))
                        || (topic_suffix_word(first)
                            && (topic_suffix_word(rest) || matches!(rest, "address" | "addresses")))
                })
        })
    };
    (0..seg.len()).any(|pos| {
        let patterns: &[&str] = match seg.as_bytes()[pos] {
            b's' => &["serial", "servicetag"],
            b'a' => &["assettag", "adapteraddress", "accesskey", "activationkey"],
            b'h' => &["hardwareid", "hostid", "hwaddr", "hardwareaddress"],
            b'm' => &["machineid", "macaddress", "meid", "macaddr", "masterkey"],
            b'i' => &[
                "instancepath",
                "instanceid",
                "imei",
                "imsi",
                "iccid",
                "ipaddress",
            ],
            b'u' => &["uniqueid", "udid"],
            b'f' => &["fingerprint"],
            b't' => &["thumbprint"],
            b'c' => &["chipid", "currentaddress"],
            b'p' => &[
                "provisioningudid",
                "psid",
                "permanentaddress",
                "physicaladdress",
                "portname",
                "productkey",
            ],
            b'b' => &["bluetoothmac", "bluetoothaddress", "bssid", "bdaddr"],
            b'd' => &["devicemac", "deviceaddress", "disksignature"],
            b'e' => &[
                "ethernetaddress",
                "ethernetmac",
                "eui64",
                "eui48",
                "esn",
                "encryptionkey",
            ],
            b'w' => &["wwn", "wwpn", "wwnn", "wwid", "wifiaddress"],
            b'n' => &["nodename", "networkaddress"],
            b'l' => &["licensekey", "linkaddress"],
            b'g' => &["guid"],
            _ => &[],
        };
        patterns.iter().any(|pattern| {
            if !seg[pos..].starts_with(pattern) || !remainder_topic(&seg[pos + pattern.len()..]) {
                return false;
            }
            // The pattern segment whole at a
            // segment boundary (`hostidinfo`,
            // `generalassettagsinfo`,
            // `archiveassettagsinfo`,
            // `monkeyassettagsinfo`,
            // `xassettaginfo`, `myassettaginfo`),
            // never a pattern fragment buried
            // inside a longer opening spelling
            // (`esn` in `citizensaddresses`,
            // behind the chopped stem `citiz`):
            // that fragment is the opening word's
            // material and its exact person plural
            // form keeps standing.
            let head = &seg[..pos];
            head.is_empty()
                || head.len() <= 3
                || pinned_ordinary_segment_sequence(head)
                || ordinary_exact_word(head)
                || UNKNOWN_NOUN_HEADS.contains(&head)
                || opening_person_word(head)
                || title_person_exact(head)
                || short_person_exact(head)
                || residue_segment_kind(head) != 0
                || agent_suffix(head)
                || head.ends_with('s')
                || !head.ends_with(['i', 'x', 'z', 'q'])
        })
    })
}

/// An address compound whose prefix is an
/// opening carrying a known residue segment
/// whole (`priestsbananaaddresses`,
/// `mechanicsbananaaddresses`,
/// `surgeonshomeaddresses`,
/// `knightsbananaaddresses`,
/// `generalsbananaaddresses`,
/// `admiralsbananaaddresses`,
/// `architectsbananaaddresses`,
/// `heroesbananaaddresses`,
/// `housesbananaaddresses`,
/// `citiesbananaaddresses`,
/// `mechanicsinfoaddresses`,
/// `mechanicsgeneraladdresses`, behind any
/// head alike:
/// `generalpriestsbananaaddresses`,
/// `archivepriestsbananaaddresses`) is the
/// identity compound whole in every sink
/// unless the opening is a pinned ordinary
/// head/topic sequence (`generalbananaaddresses`,
/// `archivebananaaddresses`,
/// `generalhomeaddresses`), an ordinary exact
/// opening (`kitchenbananaaddresses`,
/// `bananabananaaddresses`) or a person or
/// device opening carrying an info or page
/// residue exact (`driverinfoaddresses`,
/// `writerinfoaddresses`, `nurseinfoaddresses`,
/// `driverpageaddresses`, `pilotpageaddresses`):
/// the residue spelling never flips the
/// judgement ordinary while its general, home
/// and banana twins mask alike
/// (`priestsgeneraladdresses`,
/// `heroesgeneraladdresses`,
/// `engineershomeaddresses`), benign twins
/// exact, a passphrase follower masks
/// label-preserved, the standalone label
/// exact, the property key sensitive. A
/// single-segment ordinary prefix
/// (`dolphinaddress`, `mountainaddress`,
/// `hotspotaddress`, `teapotaddress`,
/// `mechanicsaddresses`, `bananaaddresses`)
/// and an ordinary exact
/// prefix whole (`momentaddresses`,
/// `managementaddresses`, `galleryaddresses`,
/// `kingdomaddresses`, `personalityaddresses`,
/// `shippingaddress`, `happinessaddress`)
/// keep standing whole. The longest known
/// residue segment judges, in one bounded
/// tail pass plus the linear pinned parse.
fn address_residue_identity(seg: &str) -> bool {
    let Some(prefix) = seg
        .strip_suffix("addresses")
        .or_else(|| seg.strip_suffix("address"))
    else {
        return false;
    };
    if prefix.len() < 6
        || prefix.len() > 2048
        || !prefix.bytes().all(|b| b.is_ascii_lowercase())
        || ordinary_exact_word(prefix)
        || ordinary_fragment_word(prefix)
    {
        return false;
    }
    // Longest known residue segment at the
    // prefix tail judges whole (`banana` in
    // `priestsbanana`, never its `anana`
    // fragment spelling behind a chopped head).
    let Some(split) = (3..prefix.len().saturating_sub(1))
        .filter(|split| {
            let residue = &prefix[*split..];
            residue.len() <= 18
                && (residue_segment_kind(residue) != 0
                    || topic_suffix_word(residue)
                    || ordinary_exact_word(residue))
        })
        .min()
    else {
        return false;
    };
    let (head, residue) = prefix.split_at(split);
    if pinned_ordinary_segment_sequence(head) || ordinary_exact_word(head) {
        return false;
    }
    // A person or device opening carrying an
    // info or page residue exact keeps its
    // pinned standing; every other residue
    // spelling behind the same opening
    // (`priestsbanana`, `priestshome`,
    // `heroesgeneral`, `engineershome`) judges
    // identity exactly like its banana twin.
    if matches!(residue, "info" | "page")
        && (opening_person_word(head) || title_person_exact(head) || short_person_exact(head))
    {
        return false;
    }
    // A singular title opening carrying an
    // ordinary noun residue whole
    // (`cookhomeaddresses`, `kingarchive`,
    // `queenpage`, `lordbanana`, `chiefdriver`)
    // keeps its pinned ordinary compound
    // standing; a plural title or agent opening
    // carrying the same residue
    // (`priestsbananaaddresses`,
    // `priestshomeaddresses`,
    // `heroesgeneraladdresses`,
    // `engineershomeaddresses`) and a metadata
    // or head residue behind the singular title
    // (`cookgeneral`, `chiefdata`, `bossprofile`,
    // `slavenotes`, `enemyinfo`) judge identity
    // exactly like their banana twin.
    if TITLE_PERSON_STEMS.contains(&head)
        && !matches!(
            residue,
            "info"
                | "data"
                | "profile"
                | "notes"
                | "name"
                | "hobby"
                | "phrase"
                | "general"
                | "menu"
                | "office"
                | "window"
                | "security"
                | "status"
                | "type"
                | "version"
                | "id"
        )
    {
        return false;
    }
    true
}

/// Boundary identity by category, supplement30:
/// a known person, agent, title, category or
/// device-role opening carrying a known residue
/// segment before the address suffix
/// (`managerbananaaddresses`,
/// `executivesbananaaddresses`,
/// `deputiesbananaaddresses`,
/// `enemiesbananaaddresses`,
/// `generalsvillageaddresses`,
/// `nursesvillageaddresses`,
/// `judgesvillageaddresses`,
/// `officersvillageaddresses`,
/// `championsvillageaddresses`), a plural known
/// opening carrying an info or page residue
/// (`clientsinfoaddresses`,
/// `nursesinfoaddresses`, `judgesinfoaddresses`,
/// `writersinfoaddresses`,
/// `knightspageaddresses`, `bakerspageaddresses`,
/// `clientspageaddresses`, while the singular
/// device or ordinary-head exact form
/// `driverinfoaddresses`, `writerinfoaddresses`,
/// `nurseinfoaddresses`, `pilotpageaddresses`
/// keeps standing), and a plural known opening
/// exact before address or info
/// (`nursesaddresses`, `judgesaddresses`,
/// `writersaddresses`, `readersaddresses`,
/// `citizensaddresses`, `generalsaddresses`,
/// `generalsinfo`, exactly like
/// `bakersaddresses` and `mechanicsinfo`) judge
/// identity whole in every sink, behind any head
/// alike, benign twins exact, a passphrase
/// follower masking label-preserved, the
/// standalone label exact, the property key
/// sensitive. The disclosed exact-form boundary
/// is pinned benign: an unknown opening exact
/// before address (`mechanicsaddresses`,
/// `surgeonsaddresses`, `knightsaddresses`,
/// `admiralsaddresses`, `architectsaddresses`,
/// `housesaddresses`, `citiesaddresses`,
/// `bananaaddresses`, `kitchenaddresses`), a
/// singular device or ordinary-head exact form
/// (`driveraddresses`, `manageraddresses`), a
/// pinned ordinary sequence
/// (`generalbananaaddresses`,
/// `archivebananaaddresses`) and an ordinary
/// exact opening (`kitchenbananaaddresses`,
/// `bananabananaaddresses`) keep standing, so
/// no residue spelling (banana, village, info,
/// page, general, home) flips a known opening
/// ordinary while its twin masks. Identifier
/// material carrying a topic suffix judges the
/// same behind any head and suffix alike
/// (`patientidinfo`, `patientidaddress`,
/// `driveridinfo`, `driveridaddress`,
/// `productidinfo`, `fileidinfo`, `taxidaddress`,
/// `taxidinfo`, exactly like `useridinfo`,
/// `customeridinfo`, `itemidinfo`,
/// `folderidinfo`), while the pinned metadata id
/// boundary (`deviceidinfo`, `adapteridinfo`,
/// `networkidinfo`) keeps standing. An info
/// compound whose final segment judges identity
/// before info judges identity behind any head
/// alike (`winninginfo`, `archivewinninginfo`,
/// `generalwinninginfo`, `generaljackpotinfo`,
/// `generaldepotinfo`), while a final segment
/// standing before info (`generalinfo`,
/// `generalpineinfo`, `generalshippinginfo`)
/// keeps standing, so the head spelling never
/// flips the fragment judgement. Supplement30
/// closes the head and residue neighbours of
/// that judgement by category, benign twins
/// exact, every sink agreeing label-preserved:
/// a complete head segment whole (`browser`,
/// `document`, `notebook`, `kitchen`,
/// `computer`, `keyboard`, `printer`, `server`,
/// `router`, `monitor`, `speaker`, `charger`,
/// `adapter`, `weather`, `money`, `station`,
/// `restaurant`, `library`, `river`, `village`)
/// carrying a final segment that judges
/// identity before info (`winning`, `jackpot`,
/// `depot`) judges identity exactly like its
/// `general`/`archive`/`office`/`handbook`/
/// `security`/`window`/`network`/`device`/
/// `home`/`banana` twins, never standing or
/// mangling the label while the follower leaks
/// (`keyboardwinninginfo`); a plural known
/// person opening carrying any complete residue
/// segment before address (`judgesmeadowaddresses`
/// exactly like its `generals`/`nurses` harbor,
/// `officers`/`deputies` forest,
/// `champions`/`enemies` castle and
/// `executives`/`directors` meadow twins)
/// judges identity whatever the residue
/// spelling. The disclosed singular exact-form
/// boundary is pinned benign in full: a singular
/// known ordinary-head or device-role person
/// opening exact before info or address
/// (`nurseinfo`, `writerinfo`, `judgeinfo`,
/// `nurseaddress`, `writeraddress`,
/// `judgeaddress`, with the pinned
/// `pilotinfo`/`guardinfo`/`citizeninfo`/
/// `driverinfo` and `colleagueaddresses`/
/// `pilotaddresses`/`driveraddresses`/
/// `manageraddresses` twins) keep standing,
/// while an agent, title or unknown singular
/// opening exact before info, address or page
/// (`clientinfo`, `clientaddress`,
/// `championaddress`, `mechanicaddress`,
/// `knightaddress`, `officerinfo`,
/// `championinfo`, `priestinfo`, `bakerinfo`,
/// `mechanicinfo`, `knightinfo`,
/// `officeraddress`, `priestaddress`,
/// `bakeraddress`) judge identity; an unknown
/// plural opening carrying an unknown residue
/// (`mechanicsmeadowaddresses`,
/// `housesmeadowaddresses`,
/// `knightsmeadowaddresses`) likewise keeps
/// standing, while its known-residue twin
/// (`mechanicsbananaaddresses`,
/// `housesbananaaddresses`,
/// `knightsbananaaddresses`) judges identity.
/// Bounded
/// split scans over segment tails only, linear
/// in the segment; the info recursion judges a
/// strictly shorter final segment.
fn supplement30_boundary_identity(seg: &str) -> bool {
    if seg.len() < 8 || seg.len() > 2048 || !seg.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    fn plural_bases(word: &str) -> Vec<String> {
        let mut bases = Vec::new();
        if let Some(base) = word.strip_suffix("ies") {
            bases.push(format!("{base}y"));
        }
        if let Some(base) = word.strip_suffix("ves") {
            bases.push(format!("{base}fe"));
            bases.push(format!("{base}f"));
        }
        if let Some(base) = word.strip_suffix("es") {
            bases.push(base.to_string());
        }
        if let Some(base) = word.strip_suffix('s') {
            bases.push(base.to_string());
        }
        bases
    }
    fn category_plural(word: &str) -> bool {
        plural_bases(word)
            .iter()
            .any(|base| category_exact_label(base))
    }
    fn person_plural(word: &str) -> bool {
        // Plural known opening whole: person, agent,
        // title, category and person-capable
        // ordinary-head spellings alike, never an
        // unknown plural opening exact form.
        (word.ends_with('s')
            && (opening_person_word(word)
                || title_person_exact(word)
                || category_plural(word)
                || plural_bases(word).iter().any(|base| {
                    matches!(
                        base.as_str(),
                        "general"
                            | "pilot"
                            | "guard"
                            | "proxy"
                            | "delegate"
                            | "candidate"
                            | "witness"
                            | "beneficiary"
                            | "citizen"
                            | "representative"
                            | "colleague"
                            | "captain"
                            | "nurse"
                            | "judge"
                            | "clerk"
                            | "champion"
                            | "companion"
                    )
                })))
            || matches!(word, "women" | "people" | "children" | "men" | "gentlemen")
    }
    fn person_opening(word: &str) -> bool {
        opening_person_word(word)
            || title_person_exact(word)
            || short_person_exact(word)
            || category_exact_label(word)
            || category_plural(word)
            || person_plural(word)
    }
    fn known_segment(word: &str) -> bool {
        residue_segment_kind(word) != 0
            || topic_suffix_word(word)
            || ORDINARY_EXACT_WORDS.contains(&word)
            || UNKNOWN_NOUN_HEADS.contains(&word)
            || ORDINARY_HEADS.contains(&word)
            || DEVICE_ROLE_STEMS.contains(&word)
    }
    // Identifier opening plus id plus topic suffix,
    // behind any head alike.
    for suffix in [
        "addresses",
        "address",
        "info",
        "page",
        "data",
        "profile",
        "account",
        "name",
        "status",
        "type",
        "version",
        "summary",
        "notes",
        "settings",
        "home",
        "today",
    ] {
        if let Some(prefix) = seg.strip_suffix(suffix) {
            if let Some(opening) = prefix.strip_suffix("id") {
                if opening.len() >= 3
                    && !matches!(
                        opening,
                        "device"
                            | "adapter"
                            | "network"
                            | "system"
                            | "filename"
                            | "hostname"
                            | "home"
                            | "same"
                            | "operator"
                            | "general"
                            | "security"
                            | "window"
                            | "banana"
                            | "moment"
                            | "document"
                            | "notebook"
                    )
                {
                    // Opening whole, or a known final
                    // segment behind any head; a chopped
                    // fragment spelling (`val` in
                    // `validinfo`) never judges.
                    let opening_known = known_segment(opening)
                        || person_plural(opening)
                        || (3..opening.len().saturating_sub(1)).any(|split| {
                            let (head, final_segment) = opening.split_at(split);
                            known_segment(final_segment)
                                && (pinned_ordinary_segment_sequence(head)
                                    || known_segment(head)
                                    || head.len() <= 3)
                        });
                    // Pinned metadata id behind a pinned
                    // head keeps standing
                    // (`generaldeviceidinfo`).
                    let metadata_tail = [
                        "device", "adapter", "network", "system", "filename", "hostname",
                    ]
                    .iter()
                    .any(|tail| {
                        opening.strip_suffix(tail).is_some_and(|head| {
                            head.is_empty() || pinned_ordinary_segment_sequence(head)
                        })
                    });
                    if opening_known && !metadata_tail {
                        return true;
                    }
                }
            }
        }
    }
    // Address opening and residue category.
    if let Some(prefix) = seg
        .strip_suffix("addresses")
        .or_else(|| seg.strip_suffix("address"))
    {
        if person_plural(prefix) {
            return true;
        }
        // Pinned ordinary sequence or ordinary exact
        // prefix whole (`generalstreet`,
        // `generalhome`, `moment`, `management`)
        // and a fragment residue behind a pinned
        // head (`accessxyz`, `generalxyz`,
        // `archivexyz`) keep standing, never a
        // chopped plural spelling inside the pinned
        // sequence (`generals` plus `treet`,
        // `access` as a plural opening) flipping
        // the compound identity.
        if pinned_ordinary_segment_sequence(prefix) {
            return false;
        }
        // Longest fragment head judges whole
        // (`access` plus `xyz`, never `nurse` plus
        // `sxyz` inside `nursesxyz` or `general`
        // plus `sxyz` inside `generalsxyz`).
        if let Some(split) = (3..prefix.len().saturating_sub(1)).rev().find(|split| {
            matches!(
                &prefix[*split..],
                "xyz"
                    | "foo"
                    | "bar"
                    | "baz"
                    | "qux"
                    | "abc"
                    | "def"
                    | "asdf"
                    | "asdfg"
                    | "asdfgh"
                    | "qwerty"
                    | "zxcv"
                    | "zxcvbn"
            )
        }) {
            let head = &prefix[..split];
            if pinned_ordinary_segment_sequence(head)
                || ORDINARY_HEADS.contains(&head)
                || DEVICE_ROLE_STEMS.contains(&head)
            {
                return false;
            }
        }
        // Plural known person opening whole carrying
        // any complete residue segment at the prefix
        // tail (`judgesmeadow`, behind any complete
        // head alike), whatever the residue spelling:
        // the opening category judges, never a finite
        // residue vocabulary (`banana`/`village`/
        // `harbor`/`forest`/`castle` masking while
        // `meadow` stands). Person and residue are
        // segment words whole, so only the bounded
        // tail can match and the scan stays linear.
        let tail_start = prefix.len().saturating_sub(42);
        for person_start in tail_start..prefix.len().saturating_sub(5) {
            let before = &prefix[..person_start];
            if !(before.is_empty()
                || pinned_ordinary_segment_sequence(before)
                || known_segment(before)
                || ordinary_exact_word(before))
            {
                continue;
            }
            for split in person_start + 3..prefix.len().saturating_sub(2) {
                let person = &prefix[person_start..split];
                let residue = &prefix[split..];
                if person.len() > 18 || residue.len() > 24 {
                    continue;
                }
                // Plural opening whole (`judges`,
                // `officers`, `directors`, `mechanics`,
                // `houses`) carrying a residue segment
                // judges identity fail-closed exactly
                // like its known-residue twin, while
                // its exact form with no residue and a
                // pinned plural topic sequence keep
                // standing.
                let plural_opening = person_plural(person)
                    || (person.len() >= 5
                        && person.ends_with('s')
                        && person
                            .bytes()
                            .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
                        && !pinned_ordinary_segment_sequence(person)
                        && plural_bases(person).iter().any(|base| {
                            opening_person_word(base)
                                || title_person_exact(base)
                                || category_exact_label(base)
                                || ORDINARY_HEADS.contains(&base.as_str())
                                || DEVICE_ROLE_STEMS.contains(&base.as_str())
                                || UNKNOWN_NOUN_HEADS.contains(&base.as_str())
                                || ORDINARY_EXACT_WORDS.contains(&base.as_str())
                        }));
                if plural_opening {
                    return true;
                }
            }
        }
        // Opening segment plus known residue segment
        // at the prefix tail, behind any head alike:
        // the longest residue segment judges, so a
        // chopped residue spelling never flips it.
        for split in 3..prefix.len().saturating_sub(1) {
            let (head, residue) = prefix.split_at(split);
            if residue.len() > 18 || !known_segment(residue) {
                continue;
            }
            // Plural opening whole carrying a known
            // residue segment (`knightspage`,
            // `housesbanana`, `citiesbanana`,
            // `mechanicsinfo`) judges identity
            // whatever the opening spelling, while
            // its exact form with no residue
            // (`knightsaddresses`,
            // `mechanicsaddresses`) and a pinned
            // plural topic sequence keep standing.
            if head.len() >= 5
                && head.ends_with('s')
                && head
                    .bytes()
                    .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
                && !pinned_ordinary_segment_sequence(head)
            {
                return true;
            }
            // Person segment whole at the head tail,
            // behind an empty, pinned or unknown head.
            for person_start in 0..head.len().saturating_sub(2) {
                let person = &head[person_start..];
                if person.len() > 18 || !person_opening(person) {
                    continue;
                }
                let before = &head[..person_start];
                if !(before.is_empty()
                    || pinned_ordinary_segment_sequence(before)
                    || known_segment(before))
                {
                    continue;
                }
                // Singular device or ordinary-head
                // opening carrying an info or page
                // residue exact keeps standing; a
                // plural opening, and every other
                // residue spelling behind a known
                // opening, judges identity.
                if matches!(residue, "info" | "page")
                    && !person_plural(person)
                    && (DEVICE_ROLE_STEMS.contains(&person)
                        || ORDINARY_HEADS.contains(&person)
                        || opening_person_word(person))
                    && before.is_empty()
                {
                    return false;
                }
                // Singular title opening carrying an
                // ordinary noun residue keeps its
                // pinned standing (`cookhomeaddresses`).
                if before.is_empty()
                    && TITLE_PERSON_STEMS.contains(&person)
                    && !person_plural(person)
                    && !matches!(
                        residue,
                        "info"
                            | "data"
                            | "profile"
                            | "notes"
                            | "name"
                            | "general"
                            | "menu"
                            | "office"
                            | "window"
                            | "security"
                            | "status"
                            | "type"
                            | "version"
                            | "id"
                    )
                {
                    return false;
                }
                return true;
            }
        }
        return false;
    }
    // Info final-segment category behind any head.
    if let Some(prefix) = seg.strip_suffix("info") {
        if person_plural(prefix) {
            return true;
        }
        if pinned_ordinary_segment_sequence(prefix) {
            return false;
        }
        // A complete segment whole before info
        // (`document`, `notebook`, `keyboard`,
        // `browser`, `river`) judges by its own
        // category below, never by a chopped final
        // segment spelling inside it.
        if known_segment(prefix) {
            return false;
        }
        // Final segment whole at the prefix tail,
        // behind a complete head segment whole
        // whatever its spelling (`browserwinning`,
        // `documentjackpot`, `keyboardwinning`,
        // `villagewinning` exactly like
        // `generalwinning`): the final segment
        // judgement before info judges the compound,
        // so no head spelling flips it ordinary or
        // mangles the label while the follower
        // leaks. Final segment and head are segment
        // words whole, so only bounded final lengths
        // can match and the scan stays linear; a
        // final segment standing before info
        // (`pine`, `shipping`, `happiness`) and a
        // chopped head or final spelling never
        // judges.
        for final_len in 4..=18.min(prefix.len().saturating_sub(3)) {
            let split = prefix.len() - final_len;
            let (head, final_segment) = prefix.split_at(split);
            if matches!(final_segment, "id" | "ids" | "sid" | "sids")
                || pinned_ordinary_segment_sequence(final_segment)
                || ORDINARY_HEADS.contains(&final_segment)
                || DEVICE_ROLE_STEMS.contains(&final_segment)
                || ordinary_fragment_word(final_segment)
            {
                continue;
            }
            let head_complete = pinned_ordinary_segment_sequence(head)
                || known_segment(head)
                || ordinary_exact_word(head)
                || residue_sequence_parse(head).any
                || (head.len() <= 3
                    && !head
                        .bytes()
                        .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u')));
            if !head_complete {
                continue;
            }
            if identity_compound_label(&format!("{final_segment}info")) {
                return true;
            }
        }
    }
    false
}

/// Category and suffix judgement, supplement31:
/// a singular person, agent or unknown opening
/// exact before a topic suffix judges identity
/// whole in every sink, info, address, addresses
/// and page suffixes alike (`readerinfo` and
/// `editorinfo` exactly like `authorinfo`;
/// `patientaddress`, `corporaladdress`,
/// `admiraladdress`, `marshaladdress`,
/// `detectiveaddress`, `paramedicaddress`,
/// `surgeonaddress`, `architectaddress`,
/// `villainaddress`, `pirateaddress`,
/// `vikingaddress`, `athleteaddress` and
/// `artistaddress` exactly like `doctoraddress`,
/// `coloneladdress`, `sheriffaddress`,
/// `firefighteraddress`, `heroaddress` and
/// `poetaddress`), behind a complete head alike
/// (`generalpatientaddress`,
/// `browserreaderinfo`). An identity final
/// segment judges alike across suffixes
/// (`winningaddress`, `winningaddresses`,
/// `winningpage`, `generalwinningaddresses`,
/// `generalwinningpage` and `officerpage`
/// exactly like `winninginfo`,
/// `generalwinninginfo`, `officerinfo`,
/// `customerpage` and `friendpage`), so no
/// suffix spelling flips the final segment
/// ordinary. The disclosed benign boundary is
/// pinned exact: a known ordinary, device,
/// topic or fragment opening or final segment
/// (`bananaaddress`, `kitchenpage`,
/// `houseaddress`, `dolphinaddress`,
/// `mountainpage`, `hotspotaddress`,
/// `teapotpage`, `shippinginfo`,
/// `warehouseshippinginfo` exactly like
/// `generalshippinginfo` and
/// `browsershippinginfo`), a pinned singular
/// ordinary-head or device-role opening
/// (`nurseinfo`, `writerinfo`, `judgeinfo`,
/// `nurseaddress`, `writeraddress`,
/// `judgeaddress`, `pilotinfo`, `guardinfo`,
/// `citizeninfo`, `driverinfo`,
/// `colleagueaddresses`, `pilotaddresses`,
/// `driveraddresses`, `manageraddresses`), a
/// pinned ordinary sequence
/// (`generalbananaaddresses`,
/// `archivebananaaddresses`,
/// `bananabananaaddresses`,
/// `kitchenbananaaddresses`,
/// `driverinfoaddresses`,
/// `writerinfoaddresses`,
/// `nurseinfoaddresses`,
/// `pilotpageaddresses`, `cookhomeaddresses`)
/// and an unknown plural opening exact or
/// carrying an unknown residue
/// (`mechanicsaddresses`, `housesaddresses`,
/// `mechanicsmeadowaddresses`,
/// `housesmeadowaddresses`,
/// `knightsmeadowaddresses`) keep standing,
/// benign twins exact, a passphrase follower
/// standing, the property key not sensitive.
/// Bounded split scans over segment tails only,
/// linear in the segment; the final-segment
/// recursion judges a strictly shorter compound.
fn supplement31_category_suffix_identity(seg: &str) -> bool {
    if seg.len() < 8 || seg.len() > 2048 || !seg.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    fn person_override(word: &str) -> bool {
        matches!(
            word,
            "patient"
                | "artist"
                | "companion"
                | "client"
                | "agent"
                | "pianist"
                | "scientist"
                | "reader"
                | "editor"
                | "author"
        ) || exact_stem_label(word, PERSON_STEMS)
            || title_person_exact(word)
            || short_person_exact(word)
            || exact_stem_label(word, IDENTITY_STEMS)
    }
    fn known_stand(word: &str) -> bool {
        !person_override(word)
            && (pinned_ordinary_segment_sequence(word)
                || (ORDINARY_EXACT_WORDS.contains(&word)
                    && !matches!(
                        word,
                        "keyboard"
                            | "tokenring"
                            | "secretmenu"
                            | "motherboard"
                            | "daughterboard"
                            | "client"
                            | "agent"
                    ))
                || UNKNOWN_NOUN_HEADS.contains(&word)
                || ORDINARY_HEADS.contains(&word)
                || DEVICE_ROLE_STEMS.contains(&word)
                || topic_suffix_word(word)
                || ordinary_fragment_word(word)
                || matches!(
                    word,
                    "house"
                        | "warehouse"
                        | "hotspot"
                        | "teapot"
                        | "gallery"
                        | "beginning"
                        | "cabin"
                        | "raisin"
                        | "vitamin"
                        | "protein"
                        | "curtain"
                        | "fountain"
                        | "bargain"
                        | "remain"
                        | "explain"
                        | "penguin"
                        | "nist"
                        | "pci"
                        | "fips"
                        | "soc"
                        | "hipaa"
                        | "gdpr"
                        | "main"
                        | "alice"
                )
                || residue_segment_kind(word) != 0)
    }
    fn singular_identity(word: &str) -> bool {
        if word.len() < 4
            || word.len() > 18
            || word.ends_with('s')
            || !word
                .bytes()
                .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
        {
            return false;
        }
        if person_override(word) || agent_suffix(word) && !known_stand(word) {
            return true;
        }
        // Unknown singular opening exact: no known
        // ordinary, device, topic, fragment or
        // residue segment spelling whole, so the
        // person category cannot flip on whether
        // the opening happens to be listed.
        !known_stand(word)
    }
    for suffix in ["addresses", "address", "page", "info"] {
        let Some(prefix) = seg.strip_suffix(suffix) else {
            continue;
        };
        if prefix.len() < 4 {
            continue;
        }
        if known_stand(prefix) {
            return false;
        }
        // Credential or category head carrying the
        // page suffix is the metadata boundary
        // (`masterpage`, `secretpage`,
        // `restrictedpage` stand exactly like
        // `secretversion`); a person final segment
        // (`officerpage`, `customerpage`,
        // `friendpage`) still judges identity.
        if suffix == "page"
            && (credential_stem(prefix) || category_exact_label(prefix))
            && !exact_stem_label(prefix, PERSON_STEMS)
            && !title_person_exact(prefix)
            && !short_person_exact(prefix)
        {
            return false;
        }
        // Pinned metadata id boundary whole or
        // behind a complete head (`deviceidinfo`,
        // `generaldeviceidinfo`) stands exactly
        // like its address twin; identifier id
        // material (`patientidinfo`,
        // `driveridinfo`) keeps masking above.
        if let Some(opening) = prefix.strip_suffix("id") {
            let metadata_opening = matches!(
                opening,
                "device"
                    | "adapter"
                    | "network"
                    | "system"
                    | "filename"
                    | "hostname"
                    | "home"
                    | "same"
                    | "general"
                    | "security"
                    | "window"
                    | "banana"
                    | "moment"
                    | "document"
                    | "notebook"
            ) || [
                "device", "adapter", "network", "system", "filename", "hostname",
            ]
            .iter()
            .any(|tail| {
                opening
                    .strip_suffix(tail)
                    .is_some_and(|head| known_stand(head))
            });
            if metadata_opening {
                return false;
            }
        }
        // Pinned or known head carrying a fragment
        // residue or a known topic compound final
        // segment stands whole (`handbookxyz`,
        // `homexyz`, `archivexyz`, `handbookx`,
        // `generaldriverinfo` exactly like
        // `driverinfoaddresses`); an identity final
        // segment behind the same head still judges
        // below.
        for split in 3..=32.min(prefix.len().saturating_sub(1)) {
            let (head, residue) = prefix.split_at(split);
            if residue.len() > 16 {
                continue;
            }
            if !(pinned_ordinary_segment_sequence(head) || known_stand(head)) {
                continue;
            }
            let fragment_residue = matches!(
                residue,
                "x" | "z"
                    | "q"
                    | "xyz"
                    | "foo"
                    | "bar"
                    | "baz"
                    | "qux"
                    | "abc"
                    | "def"
                    | "asdf"
                    | "asdfg"
                    | "asdfgh"
                    | "qwerty"
                    | "zxcv"
                    | "zxcvbn"
            ) || ((2..=8).contains(&residue.len())
                && (!residue
                    .bytes()
                    .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
                    || (fragment_residue_word(residue)
                        && residue.bytes().any(|b| matches!(b, b'x' | b'z' | b'q')))));
            if fragment_residue {
                return false;
            }
            // Known compound final segment whole
            // (`driverinfo`, `writerinfo`,
            // `nurseinfo`, `pilotpage`) behind a
            // complete head stands like the final
            // segment alone.
            for final_split in 3..residue.len() {
                let (final_head, final_tail) = residue.split_at(final_split);
                if known_stand(final_head)
                    && (topic_suffix_word(final_tail) || known_stand(final_tail))
                {
                    return false;
                }
            }
        }
        // Compound prefix whole: a complete head
        // carrying a known ordinary final segment
        // stands (`generalbanana`, `browsernurse`,
        // `warehouse` plus `shipping` in the
        // ordinary fragment parse), while a
        // complete head carrying an identity final
        // segment judges by that final segment
        // across every suffix (`generalwinning`,
        // `browserpatient`, `keyboardwinning`).
        // Shortest final segment behind the longest
        // complete head judges whole (`driver` plus
        // `info`, never `drive` plus `rinfo` chopped
        // from the device spelling; `general` plus
        // `winning`, never a chopped head spelling).
        for final_len in 4..=18.min(prefix.len().saturating_sub(3)) {
            let split = prefix.len() - final_len;
            let (head, final_segment) = prefix.split_at(split);
            let head_complete = known_stand(head)
                || title_person_exact(head)
                || short_person_exact(head)
                || ordinary_exact_word(head)
                || UNKNOWN_NOUN_HEADS.contains(&head)
                || matches!(head, "keyboard" | "tokenring" | "secretmenu" | "warehouse");
            if !head_complete {
                continue;
            }
            // Chopped plural head spelling (`house`
            // plus `smeadow` in `housesmeadow`) is
            // the unknown plural opening plus unknown
            // residue boundary, never an identity
            // final segment; a person residue behind
            // the plural spelling still judges.
            if let Some(residue) = final_segment.strip_prefix('s') {
                if residue.len() >= 4 && !person_override(residue) && !agent_suffix(residue) {
                    return false;
                }
            }
            // Category or credential final segment
            // carrying the page suffix behind a
            // complete head is the metadata boundary
            // (`handbookheadpage`,
            // `handbookmainpage` stand exactly like
            // `masterpage`); a person final segment
            // (`handbookofficerpage`) still judges.
            if suffix == "page"
                && (category_exact_label(final_segment) || credential_stem(final_segment))
                && !person_override(final_segment)
            {
                return false;
            }
            if singular_identity(final_segment)
                || (!known_stand(final_segment)
                    && identity_compound_label(&format!("{final_segment}info")))
            {
                return true;
            }
            if known_stand(final_segment) {
                return false;
            }
        }
        // Unknown plural opening exact or carrying
        // an unknown residue keeps its disclosed
        // standing (`mechanicsmeadow`,
        // `housesmeadow`); a known person plural
        // is judged by the boundary above.
        if prefix.ends_with('s')
            || (5..prefix.len().saturating_sub(3)).any(|split| {
                let (head, residue) = prefix.split_at(split);
                head.len() >= 5
                    && head.ends_with('s')
                    && residue.len() >= 4
                    && !person_override(residue)
                    && !agent_suffix(residue)
            })
        {
            return false;
        }
        if singular_identity(prefix) {
            return true;
        }
    }
    false
}

/// Ordinary final-segment compound whole,
/// supplement30: a complete head segment whole
/// carrying a final segment whose topic-suffix
/// compound stands ordinary (`browsernursepage`
/// exactly like `nursepage`) is the ordinary
/// compound whole in every sink, benign twins
/// exact, never a fragment spelling buried in
/// the head (`key` in `keyboard`) mangling the
/// label while its follower leaks or stands by
/// sink. A final segment judging identity
/// before the suffix (`winninginfo`,
/// `clientinfo`) keeps its identity judgement
/// above. Bounded final lengths only, linear in
/// the segment; the recursion judges a strictly
/// shorter final compound.
fn supplement30_ordinary_final_segment(seg: &str) -> bool {
    if seg.len() < 11 || seg.len() > 2048 || !seg.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    for suffix in ["addresses", "address", "page", "info"] {
        let Some(prefix) = seg.strip_suffix(suffix) else {
            continue;
        };
        if prefix.len() < 7 {
            continue;
        }
        for final_len in 4..=18.min(prefix.len().saturating_sub(3)) {
            let split = prefix.len() - final_len;
            let (head, final_segment) = prefix.split_at(split);
            // Complete ordinary, device or pinned
            // topic head whole only (`keyboard`,
            // `browser`, `general`, `archive`): an
            // identity, person or unknown head
            // (`monkey`, `clients`, `user`) keeps
            // its identity judgement, never an
            // ordinary final segment flipping it.
            let head_complete = pinned_ordinary_segment_sequence(head)
                || matches!(head, "keyboard" | "tokenring" | "secretmenu")
                || ORDINARY_HEADS.contains(&head)
                || DEVICE_ROLE_STEMS.contains(&head);
            // Final segment whole only (`winning`,
            // `pine`, `nurse`): a compound final
            // spelling (`portnames`, `identities`,
            // `xyz`) keeps its own judgement.
            let final_complete = !exact_stem_label(final_segment, IDENTITY_STEMS)
                && !exact_stem_label(final_segment, PERSON_STEMS)
                && !title_person_exact(final_segment)
                && !short_person_exact(final_segment)
                && !category_exact_label(final_segment)
                && !credential_stem(final_segment)
                && !matches!(
                    final_segment,
                    "instance"
                        | "portname"
                        | "hostname"
                        | "filename"
                        | "username"
                        | "nodename"
                        | "servicetag"
                        | "assettag"
                        | "fingerprint"
                        | "thumbprint"
                        | "serial"
                        | "macaddress"
                        | "ipaddress"
                        | "bluetooth"
                        | "ethernet"
                        | "physical"
                        | "permanent"
                        | "hardware"
                        | "adapter"
                        | "network"
                        | "wifi"
                )
                && !final_segment.ends_with("name")
                && !final_segment.ends_with("id")
                && !final_segment.ends_with("tag")
                && !final_segment.ends_with("mac")
                && (ORDINARY_EXACT_WORDS.contains(&final_segment)
                    || UNKNOWN_NOUN_HEADS.contains(&final_segment)
                    || ORDINARY_HEADS.contains(&final_segment)
                    || DEVICE_ROLE_STEMS.contains(&final_segment)
                    || ordinary_exact_word(final_segment)
                    || ordinary_fragment_word(final_segment)
                    || (matches!(head, "keyboard" | "tokenring" | "secretmenu")
                        && identity_compound_label(&format!("{final_segment}info"))));
            if !head_complete || !final_complete {
                continue;
            }
            let final_class = compound_class(&format!("{final_segment}{suffix}"));
            if !final_class.identity_compound
                && !final_class.identity_label
                && (final_class.ordinary || final_class.topic_compound)
            {
                return true;
            }
        }
    }
    false
}

/// Ordinary derivation word carrying a short
/// sensitive pattern spelling buried inside it
/// (`pine`, `pines`, `hotpot`, `happiness`,
/// `opinion`, `shipping`, `mapping`, `spinning`,
/// `pineapple`, `hotpotato`, `footpath`): the
/// pattern letters are that word's material,
/// never a segment-aligned pattern judging the
/// compound identity (`pininfo`, `spininfo`,
/// `logininfo`, `admininfo` keep masking). A
/// credential or identity segment spelling
/// inside the candidate (`shippingsecret`,
/// `pineuser`) is identity material, never an
/// ordinary derivation word.
fn ordinary_fragment_word(word: &str) -> bool {
    if word.len() < 4 || word.len() > 16 || !word.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    const EXCLUDED: &[&str] = &[
        "secret",
        "password",
        "passwd",
        "passphrase",
        "token",
        "credential",
        "auth",
        "code",
        "api",
        "mfa",
        "session",
        "account",
        "email",
        "identity",
        "person",
        "user",
        "login",
        "admin",
        "member",
        "contact",
        "family",
        "secretary",
        "operator",
        "employee",
        "student",
        "teacher",
        "doctor",
        "wife",
        "wives",
        "kid",
        "child",
        "friend",
        "spouse",
        "cousin",
        "parent",
        "husband",
        "baby",
        "lady",
        "gentleman",
        "orphan",
        "widow",
        "king",
        "queen",
        "lord",
        "chief",
        "count",
        "poet",
        "approver",
        "reviewer",
        "client",
        "agent",
        "artist",
        "patient",
        "nurse",
        "judge",
        "citizen",
        "driver",
        "manager",
        "writer",
        "reader",
        "pilot",
        "colleague",
        "captain",
        "clerk",
        "guard",
        "proxy",
        "delegate",
        "candidate",
        "witness",
        "beneficiary",
        "representative",
        "serial",
        "uuid",
        "guid",
        "udid",
        "imei",
        "meid",
        "hostid",
        "chipid",
        "uniqueid",
        "instanceid",
        "assettag",
        "servicetag",
        "fingerprint",
        "thumbprint",
        "bluetooth",
        "ethernet",
        "physical",
        "permanent",
        "hardware",
        "adapter",
        "network",
        "wifi",
        "macaddress",
        "ipaddress",
        "key",
        "hunter",
        "alice",
        "banana",
        "correcthorse",
        "citizenship",
        "university",
        "certificate",
        "certify",
        "certified",
        "certification",
    ];
    if EXCLUDED.iter().any(|stem| word.contains(stem)) {
        return false;
    }
    ["pin", "otp", "psk", "cert"].iter().any(|pattern| {
        word.match_indices(pattern).any(|(start, _)| {
            let residue = &word[start + pattern.len()..];
            !residue.is_empty()
                && (*pattern != "cert" || residue.starts_with("ain"))
                && !topic_suffix_word(residue)
                && (residue == "g"
                    || residue
                        .bytes()
                        .next()
                        .is_some_and(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
                    || [
                        "ing", "ness", "ion", "ment", "tion", "sion", "ance", "ence", "ity", "ive",
                        "ous", "ally", "ly", "ful", "less", "able", "ible", "al", "ic", "er", "or",
                        "est", "ish", "age", "ure", "ory", "ary", "ery", "ify", "ise", "ize",
                        "ate", "en",
                    ]
                    .iter()
                    .any(|suffix| residue.ends_with(suffix)))
                && !(start == 0
                    && residue != "g"
                    && residue
                        .bytes()
                        .all(|b| !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u')))
        })
    })
}

/// Ordinary fragment compound whole: an ordinary
/// derivation word carrying a buried short
/// pattern spelling, alone or behind a known
/// head and before a topic suffix, fragment
/// residue included (`pineinfo`, `hotpotinfo`,
/// `happinessinfo`, `opinioninfo`,
/// `mappinginfo`, `pinepage`, `hotpotpage`,
/// `pinedata`, `pinexyzpage`,
/// `generalpinepage`, `archivehotpotinfo`,
/// `monkeypineinfo`, `monkeyshippinginfo`),
/// judged ordinary in every sink exactly like
/// its address twin (`pineaddress`,
/// `hotpotaddress`, `happinessaddress`,
/// `opinionaddress`): benign and passphrase
/// followers stand exact, the standalone label
/// is never mangled, the property key is not
/// sensitive, the capped sink agrees. A
/// segment-aligned pattern (`pininfo`,
/// `spininfo`) and an identity or credential
/// segment in the compound
/// (`shippingsecretinfo`, `pineuserinfo`) keep
/// masking. The segment parse is a bounded
/// linear pass over segment lengths.
fn ordinary_fragment_compound(seg: &str) -> bool {
    if seg.len() < 4 || seg.len() > 2048 || !seg.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    if !["pin", "otp", "psk", "cert"]
        .iter()
        .any(|pattern| seg.contains(pattern))
    {
        return false;
    }
    // A segment-aligned pattern whole
    // (`pininfo`, `spininfo`, `otpinfo`,
    // `certinfo`) never parses as an ordinary
    // derivation word segment in the parse below,
    // so it keeps masking; a pattern spelling
    // crossing an ordinary derivation word and
    // its topic suffix (`otp` across
    // `hotpot` plus `page` in
    // `generalhotpotpage`) is that word's
    // material, never a segment-aligned pattern
    // flipping the compound identity.
    const IDENTITY_SEGMENTS: &[&str] = &[
        "user",
        "login",
        "admin",
        "member",
        "membership",
        "contact",
        "family",
        "secretary",
        "spouse",
        "friend",
        "guest",
        "person",
        "identity",
        "account",
        "email",
        "handle",
        "session",
        "backup",
        "recovery",
        "passport",
        "permission",
        "author",
        "employer",
        "occupation",
        "pronoun",
        "race",
        "ethnicity",
        "gender",
        "birthday",
        "medical",
        "disability",
        "nationality",
        "religion",
        "client",
        "agent",
        "artist",
        "patient",
        "secret",
        "cert",
        "password",
        "token",
        "credential",
        "auth",
        "code",
        "key",
        "api",
        "mfa",
        "serial",
        "mac",
        "esn",
        "wwn",
        "uuid",
        "guid",
        "udid",
        "imei",
        "meid",
        "bluetooth",
        "ethernet",
        "physical",
        "permanent",
        "hardware",
        "adapter",
        "network",
        "wifi",
        "ip",
        "link",
        "hostid",
        "chipid",
        "uniqueid",
        "instanceid",
        "assettag",
        "servicetag",
        "fingerprint",
        "thumbprint",
        "operator",
        "employee",
        "student",
        "teacher",
        "doctor",
        "wife",
        "wives",
        "kid",
        "child",
        "cousin",
        "parent",
        "husband",
        "baby",
        "lady",
        "gentleman",
        "orphan",
        "widow",
        "king",
        "queen",
        "lord",
        "chief",
        "count",
        "poet",
        "approver",
        "reviewer",
        "nurse",
        "judge",
        "citizen",
        "driver",
        "manager",
        "writer",
        "reader",
        "pilot",
        "colleague",
        "captain",
        "clerk",
        "guard",
        "proxy",
        "delegate",
        "candidate",
        "witness",
        "beneficiary",
        "representative",
    ];
    use std::sync::OnceLock;
    static IDENTITY_SET: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    let identity_segments =
        IDENTITY_SET.get_or_init(|| IDENTITY_SEGMENTS.iter().copied().collect());
    let mut reachable = vec![false; seg.len() + 1];
    let mut reachable_fragment = vec![false; seg.len() + 1];
    reachable[0] = true;
    for pos in 0..seg.len() {
        if !reachable[pos] && !reachable_fragment[pos] {
            continue;
        }
        let end_max = (pos + 16).min(seg.len());
        for end in pos + 1..=end_max {
            let word = &seg[pos..end];
            // A complete unknown head segment whole
            // (`warehouse` in `warehouseshippinginfo`,
            // exactly like the known `general` and
            // `browser` heads) carries an ordinary
            // fragment final segment ordinary; an
            // identity segment head (`client`,
            // `patient`, `author`) never parses
            // ordinary here.
            let unknown_head = pos == 0
                && word.len() >= 4
                && word
                    .bytes()
                    .any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
                && !identity_segments.contains(word)
                && !exact_stem_label(word, IDENTITY_STEMS)
                && !exact_stem_label(word, PERSON_STEMS)
                && !title_person_exact(word)
                && !short_person_exact(word)
                && !category_exact_label(word)
                && !credential_stem(word);
            let known = !identity_segments.contains(word)
                && ((residue_segment_kind(word) != 0 || topic_suffix_word(word))
                    || unknown_head
                    || (pos > 0 && matches!(word, "s" | "es")));
            // A fragment segment in the ordinary
            // parse is fragment material whole
            // (`xyz`, `foo`, `bar`, `asdf`, a
            // consonant cluster, a fragment-marker
            // spelling), never an unknown remainder
            // spelling chopped from an identity
            // segment (`se` plus `cret` in
            // `shippingsecretinfo`, `us` plus
            // `erin` in `pineuserinfo`) standing an
            // identity compound ordinary.
            let fragment_segment = pos > 0
                && fragment_residue_word(word)
                && (word
                    .bytes()
                    .all(|b| !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
                    || matches!(
                        word,
                        "foo"
                            | "bar"
                            | "baz"
                            | "qux"
                            | "abc"
                            | "def"
                            | "asdf"
                            | "asdfg"
                            | "asdfgh"
                            | "qwerty"
                            | "zxcv"
                            | "zxcvbn"
                    )
                    || (word.len() <= 8 && word.bytes().any(|b| matches!(b, b'x' | b'z' | b'q'))));
            if known || fragment_segment {
                reachable[end] = true;
                if reachable_fragment[pos] {
                    reachable_fragment[end] = true;
                }
            }
            if ordinary_fragment_word(word) {
                reachable[end] = true;
                reachable_fragment[end] = true;
            }
        }
    }
    reachable_fragment[seg.len()]
}

/// Ordinary unknown-head compound whole: an unknown
/// head carrying a prose or ordinary exact residue
/// (`bananapage`, `bananamanagement`,
/// `bananadocument`, `bananaupdate`), or an address
/// compound whole (`pciaddress`): benign twins
/// exact, a passphrase follower standing, the
/// property key not sensitive, exactly like
/// `generalhobby`.
fn unknown_head_ordinary_compound_label(seg: &str) -> bool {
    // Agent exact label whole (`approver`,
    // `reviewer`, `operator`, `student`) is identity
    // material, never an ordinary compound flipping
    // on a fragment split inside its spelling
    // (`appr` + `over` in `approver`).
    if seg.len() <= 13 && agent_suffix(seg) && !ordinary_exact_word(seg) {
        return false;
    }
    if seg.len() < 7
        || seg.len() > 2048
        || !seg.bytes().all(|b| b.is_ascii_lowercase())
        || ordinary_head_prefix_len(seg) > 0
        || unknown_head_compound_label(seg)
        // An identifier address compound, singular or
        // plural (`bluetoothaddress`,
        // `bluetoothaddresses`, `macaddresses`), is
        // identity material whole, never an ordinary
        // address compound standing exact.
        || identifier_compound_label(seg)
    {
        return false;
    }
    if let Some(prefix) = seg
        .strip_suffix("addresses")
        .or_else(|| seg.strip_suffix("address"))
    {
        // An identity/person opening prefix
        // (`wivesaddresses`, `childrenaddresses`,
        // `usersaddresses`) is identity material
        // whole, singular and plural alike; an
        // ordinary prefix (`homeaddresses`,
        // `pciaddresses`) stands whole.
        return !prefix.is_empty() && !address_identity_prefix(prefix);
    }
    (3..seg.len()).any(|head_end| {
        let head = &seg[..head_end];
        let residue = &seg[head_end..];
        // Complete head whole only: a three-letter
        // fragment head (`app` + `rover` in
        // `approver`) is fragment material of an agent
        // spelling, never an unknown head; a short
        // acronym head (`zipmanagement`,
        // `dbmanagement`, `pcimanagement`) judges by
        // its acronym category.
        ((head.len() >= 4 && head.bytes().any(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u')))
            || matches!(
                head,
                "zip"
                    | "db"
                    | "pci"
                    | "gpu"
                    | "ram"
                    | "rom"
                    | "ssd"
                    | "hdd"
                    | "nic"
                    | "lan"
                    | "wan"
                    | "vpn"
                    | "nat"
                    | "mtu"
                    | "qos"
                    | "gsm"
                    | "lte"
                    | "gps"
                    | "nfc"
                    | "irda"
                    | "vga"
                    | "dvi"
                    | "sas"
                    | "ata"
                    | "cf"
                    | "sd"
                    | "mmc"
                    | "ufs"
            ))
            && !pinned_topic_head(head)
            && !(category_identity_head(head) && !ordinary_exact_word(head))
            && !category_exact_label(head)
            // Fragment head spelled from a category,
            // title, person, identity, credential or
            // agent head plus fragment material
            // (`restrictedciti` + `zenship`,
            // `operatorciti` + `zenship`,
            // `countciti` + `zenship`,
            // `databaseciti` + `zenship`) is that
            // head carrying a passphrase residue
            // whole, never an ordinary compound
            // flipping on the split spelling.
            && !(!ordinary_exact_word(head)
                && !UNKNOWN_NOUN_HEADS.contains(&head)
                && (CATEGORY_EXACT_LABELS
                    .iter()
                    .chain(TITLE_PERSON_STEMS.iter())
                    .chain(PERSON_STEMS.iter())
                    .chain(IDENTITY_STEMS.iter())
                    .chain(EXTRA_CREDENTIAL_STEMS.iter())
                    .chain(crabby_redact::supplement::SUPPLEMENT_KEYS.iter())
                    .any(|stem| head.len() > stem.len() && head.starts_with(stem))
                    || (5..head.len()).any(|split| {
                        agent_suffix(&head[..split]) && !ordinary_exact_word(&head[..split])
                    })))
            // Listed ordinary residue whole only: an
            // abstract-suffix fragment spelling
            // (`trictedcitizenship`, `zenship`,
            // `chenmanagement`) is fragment material
            // of a longer word, never an ordinary
            // residue flipping the compound.
            && (ORDINARY_EXACT_WORDS.contains(&residue)
                && !matches!(
                    residue,
                    "banana"
                        | "orange"
                        | "citizenship"
                        | "university"
                        | "correcthorse"
                        | "hunter"
                        | "alice"
                        | "plainsecret"
                        | "address"
                        | "handbook"
                )
                || matches!(
                    residue,
                    "page"
                        | "home"
                        | "today"
                        | "dark"
                        | "light"
                        | "rotation"
                        | "business"
                        | "solution"
                        | "policy"
                        | "update"
                        | "change"
                        | "entry"
                        | "reset"
                        | "check"
                        | "audit"
                        | "hygiene"
                        | "expiry"
                        | "expiration"
                        | "age"
                        | "strength"
                ))
    })
}

/// Single metadata residue behind any head by
/// category, uniform in every sink: `version`,
/// `type` or `status` behind an ordinary, device,
/// topic-morpheme, unknown, agent or credential
/// head stands (`securityversion`, `windowversion`,
/// `generalversion`, `operatorversion`,
/// `sharedversion`, `encryptiontype`,
/// `bananaversion`, `momentversion`), and `id`
/// behind an ordinary, device, topic-morpheme,
/// unknown or agent head stands (`homeid`, `sameid`,
/// `deviceid`, `adapterid`, `networkid`,
/// `systemid`, `filenameid`, `hostnameid`,
/// `bananaid`, `operatorid`), benign twins exact, a
/// passphrase follower standing, a credential-shaped
/// follower masking by its own category, the
/// property key not sensitive. An identity, person
/// or title head carrying any single metadata
/// residue is identity material whole (`loginversion`,
/// `personid`, `kingversion`, `madameid`), a
/// credential head carrying `id` arms like
/// `personid` (`privilegeid`, `masterid`,
/// `encryptionid`), the `-ant`/`-ent` id compound
/// arms (`studentid`, `clientid`), and an exact
/// identifier id pattern arms (`machineid`,
/// `hardwareid`, `hostid`, `chipid`).
fn metadata_compound_label(seg: &str) -> bool {
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(cached) = CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = metadata_compound_label_uncached(seg);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

fn metadata_compound_label_uncached(seg: &str) -> bool {
    if !seg.bytes().all(|b| b.is_ascii_lowercase()) || seg.len() < 5 {
        return false;
    }
    if identifier_id_compound(seg) {
        return false;
    }
    (3..seg.len()).any(|head_end| {
        let head = &seg[..head_end];
        let residue = &seg[head_end..];
        if !single_metadata_residue(residue) {
            return false;
        }
        // Identity compound head (`operatorinfo` in
        // `operatorinfoid`, `bananainfo` in
        // `bananainfoid`, `kinginfo` in `kinginfoid`,
        // `logininfo` in `loginfoid`, `secretinfo` in
        // `secretinfoid`) arms its metadata residue
        // whole, never the metadata boundary; an
        // ordinary compound head (`generalinfo` in
        // `generalinfoid`, `securityinfo` in
        // `securityinfoid`) stands by its pinned
        // boundary.
        if identity_compound_label(head) || identity_label_segment(head) {
            return false;
        }
        let id_residue = matches!(residue, "id" | "ids" | "sid" | "sids");
        // Identity, person and title heads arm any
        // single metadata residue whole.
        if exact_stem_label(head, IDENTITY_STEMS)
            || exact_stem_label(head, PERSON_STEMS)
            || title_person_exact(head)
            || short_person_exact(head)
            || IDENTITY_STEMS
                .iter()
                .chain(PERSON_STEMS.iter())
                .any(|stem| head == *stem)
        {
            return false;
        }
        // Credential or category exact head carrying
        // `id` arms; carrying
        // `version`/`type`/`status` stands metadata.
        if id_residue
            && (credential_stem(head)
                || category_exact_label(head)
                || EXTRA_CREDENTIAL_STEMS.iter().any(|stem| head == *stem)
                || crabby_redact::supplement::SUPPLEMENT_KEYS
                    .iter()
                    .any(|key| head == *key))
        {
            return false;
        }
        // `-ant`/`-ent` agent carrying `id` arms.
        if id_residue && (head.ends_with("ant") || head.ends_with("ent")) {
            return false;
        }
        // Identifier material in the head
        // (`deviceinstanceid`, `serialid`, `assetid`,
        // `uniqueid`, `chipid`, `hostid`,
        // `machineid`, `hardwareid`) arms by its
        // identifier pattern, never the metadata
        // boundary.
        if id_residue
            && [
                "instance",
                "serial",
                "signature",
                "unique",
                "chip",
                "machine",
                "hardware",
                "asset",
                "uuid",
                "guid",
                "imei",
                "meid",
                "imsi",
                "iccid",
                "udid",
                "bssid",
                "mac",
                "bluetooth",
                "ethernet",
                "wifi",
                "ip",
                "physical",
                "permanent",
                "current",
                "address",
            ]
            .iter()
            .any(|stem| head.ends_with(stem) || head == *stem)
            && !matches!(
                head,
                "device"
                    | "adapter"
                    | "network"
                    | "system"
                    | "file"
                    | "host"
                    | "home"
                    | "same"
                    | "operator"
                    | "general"
                    | "security"
                    | "window"
                    | "banana"
                    | "moment"
                    | "jockey"
                    | "document"
                    | "notebook"
            )
        {
            return false;
        }
        true
    })
}

/// Digit-carrying credential label by category: an
/// authentication protocol stem carrying a digit
/// (`2fa`, `u2f`, `fido2`, `webauthn2`, `totp2`,
/// `mfa2`, `sso2`, `saml2`, `oauth2`, `openid2`,
/// `kerberos5`) and its compound spellings
/// (`2fainfo`, `oauth2info`, `saml2info`,
/// `oauth2token`) is the compound label whole in
/// label position, benign twins exact with the label
/// preserved, a passphrase follower arming in
/// assignment, spaced and colon forms alike, the
/// property key sensitive, the topic spelling exact
/// standalone. A digit protocol compound carrying
/// a residue (`tls13info`, `tls13xyz`, `ssl3info`,
/// `tls12data`) judges in the same auth category
/// whatever residue it carries, benign twins exact,
/// a single metadata residue standing like
/// `tlsversion`; only the bare protocol version
/// (`tls13`, `ssl3`) is an ordinary compound whole.
/// An algorithm/version label (`sha256`, `rsa2048`,
/// `aes256`, `x509info`, `md5info`) is an ordinary
/// compound whole: benign twins exact, a passphrase
/// follower standing, the property key not
/// sensitive, standalone exact; a credential
/// residue behind it (`sha256secret`) arms by its
/// credential category. A short digit label (`5g`,
/// `4k`, `g5`, `a1`) judges by the same unknown
/// digit category, never collapsing benign twins.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DigitCompound {
    Auth,
    Algorithm,
    // Digit head in no pinned auth or algorithm
    // category (`pkcs12`, `soc2`, `hipaa2info`,
    // `gdpr2info`, `pci2info`, `fips140`,
    // `nist800info`, and the next compliance, model
    // or version spelling alike): the compound label
    // whole in label position, benign twins exact
    // with the label preserved, a passphrase follower
    // arming in assignment, spaced and colon forms
    // alike, the property key sensitive, the topic
    // spelling exact standalone, exactly like an
    // auth digit label. In tail position the same
    // spelling is generic credential material
    // (`menu=hunter2` masks), judged by
    // `credential_segment` above. Ordinary digit
    // spellings carrying the label category
    // (`windows11`, `office365`, `model123`,
    // `thinkpadx1`, `usb3`, `eth0`, `report2024`)
    // arm fail-closed in label position, benign
    // twins exact, pinned as a conflict; an
    // algorithm label (`sha256`, `x509info`,
    // `aes256info`, `rsa2048info`, `md5info`,
    // `tls13`, `ssl3`) stands ordinary exact.
    Unknown,
}

const DIGIT_ALGORITHM_STEMS: &[&str] = &[
    "sha", "md", "rsa", "aes", "tls", "ssl", "bcrypt", "argon", "pbkdf", "scrypt", "dsa", "ecdsa",
    "ed", "x", "chacha", "des", "blowfish", "camellia",
];

/// Cache key for a segment judgement: the segment
/// whole up to the label bound, past it length plus
/// a 128-bit hash, so a long digit tail judges whole
/// and memoises without caching its bytes whole or
/// re-judging it per sink.
fn segment_cache_key(seg: &str) -> String {
    if seg.len() <= 2048 {
        return seg.to_string();
    }
    let (mut h1, mut h2) = (0xcbf2_9ce4_8422_2325u64, 0x8422_2325_cbf2_9ce4u64);
    for b in seg.bytes() {
        h1 = (h1 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        h2 = (h2 ^ u64::from(b).rotate_left(23)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("\u{0}long-segment-{}-{h1:016x}{h2:016x}", seg.len())
}

fn digit_compound(seg: &str) -> Option<(DigitCompound, bool)> {
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, Option<(DigitCompound, bool)>>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    let key = segment_cache_key(seg);
    if let Some(cached) = CACHE.with(|cache| cache.borrow().get(key.as_str()).copied()) {
        return cached;
    }
    // A long digit tail judges whole however long it
    // runs inside the scan bound, in one linear pass.
    let judged = digit_compound_uncached(seg);
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(key, judged);
    });
    judged
}

fn digit_compound_uncached(seg: &str) -> Option<(DigitCompound, bool)> {
    if seg.len() < 2
        || !seg.bytes().all(|b| b.is_ascii_alphanumeric())
        || !seg.bytes().any(|b| b.is_ascii_digit())
        || !seg.bytes().any(|b| b.is_ascii_alphabetic())
    {
        return None;
    }
    const AUTH_STEMS: &[&str] = &[
        "fa", "fido", "webauthn", "totp", "hotp", "mfa", "sso", "saml", "oauth", "openid",
        "kerberos", "ldap", "radius", "ssh", "gpg", "pgp",
    ];
    const ALGORITHM_STEMS: &[&str] = DIGIT_ALGORITHM_STEMS;
    // Auth stem with a digit prefix or suffix,
    // carrying an optional alphabetic residue.
    for stem in AUTH_STEMS {
        for (pos, _) in seg.match_indices(stem) {
            let before = &seg[..pos];
            let after = &seg[pos + stem.len()..];
            let digit_before = !before.is_empty() && before.bytes().all(|b| b.is_ascii_digit());
            let digit_after_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
            if !digit_before && digit_after_len == 0 {
                continue;
            }
            if !before.is_empty() && !digit_before {
                continue;
            }
            let residue = &after[digit_after_len..];
            if residue.bytes().all(|b| b.is_ascii_lowercase()) {
                let topic = residue.is_empty()
                    || {
                        let valid = residue_validity(residue);
                        residue_sequence_at(residue, &valid, 0, true)
                    }
                    || matches!(residue, "xyz" | "quiz" | "exam" | "test");
                return Some((DigitCompound::Auth, topic));
            }
        }
    }
    if seg == "u2f" || seg.starts_with("u2f") {
        let residue = &seg[3..];
        if residue.bytes().all(|b| b.is_ascii_lowercase()) {
            let topic = residue.is_empty() || {
                let valid = residue_validity(residue);
                residue_sequence_at(residue, &valid, 0, true)
            };
            return Some((DigitCompound::Auth, topic));
        }
    }
    // Digit protocol compound carrying a residue
    // (`tls13info`, `tls13xyz`, `ssl3info`,
    // `tls12data`, `tls13id`): auth category whole in
    // every form, benign twins exact, topic spelling
    // exact standalone, exactly like `tlsinfo`/
    // `oauth2info`; the bare version (`tls13`,
    // `ssl3`) and a single metadata residue
    // (`tls13version`, `tls13page`) stand by the
    // algorithm/metadata boundary below.
    for stem in ["tls", "ssl"] {
        if let Some(after) = seg.strip_prefix(stem) {
            let digit_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digit_len > 0 {
                let residue = &after[digit_len..];
                if !residue.is_empty()
                    && residue.bytes().all(|b| b.is_ascii_lowercase())
                    && !matches!(
                        residue,
                        "version"
                            | "versions"
                            | "type"
                            | "types"
                            | "status"
                            | "statuses"
                            | "page"
                            | "home"
                            | "today"
                            | "dark"
                            | "light"
                            | "rotation"
                            | "business"
                            | "solution"
                            | "policy"
                            | "update"
                            | "change"
                            | "entry"
                            | "reset"
                            | "check"
                            | "audit"
                            | "hygiene"
                            | "expiry"
                            | "expiration"
                            | "age"
                            | "strength"
                            | "volume"
                            | "level"
                            | "drive"
                            | "hub"
                            | "boot"
                    )
                {
                    let topic =
                        {
                            let valid = residue_validity(residue);
                            residue_sequence_at(residue, &valid, 0, true)
                        } || matches!(residue, "xyz" | "quiz" | "exam" | "test" | "id" | "ids");
                    return Some((DigitCompound::Auth, topic));
                }
            }
        }
    }
    for stem in ALGORITHM_STEMS {
        // Algorithm stem with a digit suffix
        // (`sha256`, `tls13`) or digit prefix
        // (`3des`), carrying an optional residue.
        let after = seg.strip_prefix(stem).or_else(|| {
            let digit_len = seg.bytes().take_while(|b| b.is_ascii_digit()).count();
            (digit_len > 0)
                .then(|| seg[digit_len..].strip_prefix(stem))
                .flatten()
        });
        if let Some(after) = after {
            let digit_len = after.bytes().take_while(|b| b.is_ascii_digit()).count();
            let digit_prefix = seg.bytes().next().is_some_and(|b| b.is_ascii_digit());
            if digit_len == 0 && !digit_prefix {
                continue;
            }
            let residue = &after[digit_len..];
            if !residue.bytes().all(|b| b.is_ascii_lowercase()) {
                continue;
            }
            // Credential residue behind an algorithm
            // label (`sha256secret`, `tls13token`) is
            // the compound label whole arming its
            // follower, benign twins exact, topic
            // spelling exact standalone, exactly like
            // `certsecret`.
            if credential_stem(residue)
                || crabby_redact::supplement::SUPPLEMENT_KEYS
                    .iter()
                    .any(|key| residue.starts_with(key))
                || EXTRA_CREDENTIAL_STEMS
                    .iter()
                    .any(|stem| residue.starts_with(stem))
            {
                return Some((DigitCompound::Auth, true));
            }
            if residue.is_empty()
                || single_metadata_residue(residue)
                || ordinary_exact_word(residue)
                || {
                    let valid = residue_validity(residue);
                    residue_sequence_at(residue, &valid, 0, true)
                }
            {
                return Some((DigitCompound::Algorithm, true));
            }
            // Long generic residue behind an algorithm
            // label (`sha256citizenship`) is an
            // ordinary compound whole in label
            // position, standalone exact, exactly like
            // `generalcitizenship`.
            return Some((DigitCompound::Algorithm, true));
        }
    }
    // Unknown digit head by category, never a finite
    // compliance or model list: the trailing
    // alphabetic residue behind the last digit
    // decides the topic spelling (`pkcs12info`,
    // `soc2hobby`, `fips140name` topic exact
    // standalone; `pkcs12citizenship`,
    // `pkcs12correcthorse` split at the digit head
    // standalone, label position whole), a credential
    // residue arms like `certsecret`
    // (`pkcs12secret`), and every other digit
    // spelling is the label whole in label position.
    let residue_start = seg
        .bytes()
        .rposition(|b| b.is_ascii_digit())
        .map(|pos| pos + 1)
        .unwrap_or(seg.len());
    let residue = &seg[residue_start..];
    if credential_stem(residue)
        || category_exact_label(residue)
        || crabby_redact::supplement::SUPPLEMENT_KEYS
            .iter()
            .any(|key| residue.starts_with(key))
        || EXTRA_CREDENTIAL_STEMS
            .iter()
            .any(|stem| residue.starts_with(stem))
    {
        return Some((DigitCompound::Auth, true));
    }
    let topic = residue.is_empty()
        || matches!(residue, "xyz" | "quiz" | "exam" | "test")
        || {
            let valid = residue_validity(residue);
            residue_sequence_at(residue, &valid, 0, true)
        }
        || matches!(
            residue,
            "page"
                | "home"
                | "today"
                | "dark"
                | "light"
                | "rotation"
                | "business"
                | "solution"
                | "policy"
                | "update"
                | "change"
                | "entry"
                | "reset"
                | "check"
                | "audit"
                | "hygiene"
                | "expiry"
                | "expiration"
                | "age"
                | "strength"
                | "ring"
                | "volume"
                | "level"
                | "drive"
                | "hub"
                | "boot"
                | "signature"
                | "address"
                | "addresses"
        )
        || (residue.len() < 6
            && !matches!(residue, "banana" | "orange" | "hunter" | "alice" | "secret"))
        || (ordinary_exact_word(residue)
            && !matches!(
                residue,
                "banana"
                    | "orange"
                    | "citizenship"
                    | "university"
                    | "correcthorse"
                    | "hunter"
                    | "alice"
                    | "plainsecret"
            ));
    Some((DigitCompound::Unknown, topic))
}

fn digit_auth_compound_label(seg: &str) -> bool {
    matches!(
        digit_compound(seg),
        Some((DigitCompound::Auth, _) | (DigitCompound::Unknown, _))
    )
}

fn digit_unknown_compound_label(seg: &str) -> bool {
    matches!(digit_compound(seg), Some((DigitCompound::Unknown, _)))
}

fn digit_algorithm_compound_label(seg: &str) -> bool {
    matches!(digit_compound(seg), Some((DigitCompound::Algorithm, _)))
}

fn single_metadata_residue(residue: &str) -> bool {
    // The plural marker of the carrying label
    // (`operatorsversion`, `operatorsstatus`) and the
    // `status` morpheme itself both start with `s`;
    // judge the residue whole and marker-stripped
    // alike, never stripping the morpheme's own `s`.
    [residue, residue.strip_prefix('s').unwrap_or(residue)]
        .iter()
        .any(|rest| {
            ["version", "id", "type", "status"].iter().any(|morpheme| {
                rest.strip_prefix(morpheme).is_some_and(|tail| {
                    tail.is_empty() || tail == "s" || (morpheme.ends_with('s') && tail == "es")
                })
            })
        })
}

/// An agent-noun person role by morphology
/// (`operator`, `owner`, `customer`, `employee`,
/// `student`, `visitor`, `caller`, `sender`,
/// `author`, `creator`, `signer`, `approver`,
/// `reviewer`, `assignee`, and the next neighbour
/// alike: `supervisor`, `technician`, `librarian`,
/// `attendant`, `participant`, `resident`,
/// `assistant`, `consultant`, `specialist`,
/// `analyst`, `chairman`), exact or carrying an
/// identity residue (`operatorinfo`, `ownerinfo`,
/// `customername`, `employeeprofile`). Any other
/// residue (`operatorversion`, `operatorid`,
/// `operatortype`, `operatorstatus`) is a metadata
/// label boundary, pinned: the bare role arms its
/// passphrase follower, the metadata compound stands
/// like `Driver version`/`Vendor ID`, and a
/// credential-shaped follower masks either way by
/// its own category. Judged by suffix category,
/// never a finite role list, and never by a suffix
/// buried inside an ordinary word
/// (`correcthorse` is a tail, not a role label). The
/// `ess` spelling is deliberately not an agent suffix
/// here: in device fields it is abstract/metadata noun
/// material (`address`, `business`, `process`), so
/// `PCI address` stays an ordinary label and a
/// feminine agent noun stands like `colleague`, pinned
/// as the identity-label boundary. The boundary is
/// explicit and uniform in every sink: identity stems,
/// person stems and this agent-noun morphology judge,
/// and a person noun outside that morphology (`pilot`,
/// `guard`, `proxy`, `delegate`, `candidate`,
/// `witness`, `beneficiary`, `citizen`,
/// `representative`, `colleague`, `captain`, `nurse`,
/// `judge`, `clerk`, and their `info` compounds) is an
/// ordinary metadata label exactly like `device` or
/// `name`: a passphrase follower stands in assignment,
/// spaced, colon and glued forms, benign topic twins
/// stand exact, the property key is not sensitive, and
/// a credential-shaped follower (`plainsecret`,
/// `hunter2`) still masks by its own category either
/// way. Spelling variants judge by the same category,
/// never by locale: British `-our` is the `-or`
/// suffix (`neighbour` like `neighbor`, and abstract
/// `-our` nouns arm fail-closed exactly like their
/// `-or` twins `colour`/`color`, `favour`/`favor`),
/// consonant-plus-`-re`
/// (`-tre`/`-bre`/`-gre`/`-vre`/`-dre`) is the `-er` suffix
/// (`centre`/`center`, `theatre`/`theater`,
/// `fibre`/`fiber`), `-men` is the plural of `-man`
/// (`chairmen` like `chairman`), and plural and
/// identity residue compose by category, never a
/// finite single-residue list: a plural agent
/// carrying a residue (`operatorsinfo`,
/// `neighboursdata`, `employeesinfo`), a singular
/// agent carrying a plural residue (`operatornames`,
/// `operatorinfos`), and residue sequences
/// (`operatorinfoname`, `neighboursnamesdata`) judge
/// exactly like the singular compound, while the
/// metadata-residue boundary composes too
/// (`operatorsversion` stands like
/// `operatorversion`). Person-stem plurals judge by
/// the same category as the singular stem, irregular
/// spelling included (`women` like `woman`, `people`
/// like `person`, `identities` like `identity`,
/// `secretaries` like `secretary`).
/// A topic/metadata field morpheme sequence: the
/// residue a compound label carries in its topic
/// spelling (`operatorinfo`, `operatornotes`,
/// `secretarygeneral`, `operatorssummary` as plural
/// agent plus summary residue). Compound judgement
/// itself is by head category, never this finite
/// vocabulary: an identity, person, agent or
/// recovery/backup head carrying any alphabetic
/// residue is an identity compound label whole in
/// label position (`operatorcitizenship`,
/// `operatoruniversity`, `operatorschool`,
/// `operatorposition`, `operatormnemonic`,
/// `operatorhobby`, `operatorprivacy`,
/// `operatoreducation`, `operatorexam`,
/// `operatorquiz`, `operatorxyz` alike), benign
/// twins exact, property sink agreeing, however
/// long the residue runs; an ordinary, boundary,
/// device or topic head carrying any alphabetic
/// residue is an ordinary compound label whole
/// (`generalhobby`, `pilothobby`, `driverhobby`),
/// benign twins exact, a passphrase follower
/// standing like the pinned identity-label
/// boundary. The morpheme vocabulary only decides
/// the topic spelling a standalone glued tail
/// splits behind (`operatorinfocorrecthorse` keeps
/// `operatorinfo`, `generalnotescorrecthorse` keeps
/// `generalnotes`); a standalone segment whose
/// residue is itself a credential tail still splits
/// at its label head (`operatorcitizenship` alone
/// is `operator` glued to a passphrase tail, exactly
/// like `operatororange` and
/// `operatorcorrecthorse`), while the same segment
/// in label position (assignment, colon, spaced
/// follower, path, property key) is the compound
/// label whole and arms its follower. A single
/// metadata morpheme alone (`id`, `version`,
/// `type`, `status`, plural spellings included) is
/// the pinned metadata boundary behind an agent
/// head (`operatorid`, `operatorsversion` stand);
/// in a sequence with a topic morpheme, or as a
/// sequence of metadata morphemes, it composes into
/// the compound label (`operatorinfoid`,
/// `operatorversioninfo`, `operatoridversion` arm),
/// and behind an identity, person or
/// recovery/backup stem it is identity material
/// whole (`loginid`, `personid`, `recoveryid`,
/// `backupid`).
const RESIDUE_MORPHEMES: &[&str] = &[
    "about",
    "access",
    "account",
    "activity",
    "address",
    "admin",
    "age",
    "alert",
    "alias",
    "amount",
    "answer",
    "application",
    "ation",
    "author",
    "avatar",
    "backup",
    "balance",
    "bank",
    "bio",
    "biography",
    "board",
    "birthday",
    "billing",
    "calendar",
    "capacity",
    "card",
    "case",
    "category",
    "certificate",
    "city",
    "class",
    "code",
    "comment",
    "company",
    "config",
    "contact",
    "country",
    "credit",
    "data",
    "date",
    "debit",
    "department",
    "description",
    "detail",
    "device",
    "diagnosis",
    "directory",
    "disability",
    "document",
    "education",
    "email",
    "emergency",
    "employer",
    "enrollment",
    "ethnicity",
    "event",
    "family",
    "feedback",
    "field",
    "file",
    "folder",
    "form",
    "friend",
    "gender",
    "general",
    "grade",
    "group",
    "guest",
    "handbook",
    "handle",
    "health",
    "history",
    "hobby",
    "homepage",
    "identity",
    "image",
    "income",
    "info",
    "information",
    "insurance",
    "invoice",
    "istrator",
    "issue",
    "job",
    "language",
    "level",
    "licence",
    "license",
    "link",
    "list",
    "location",
    "log",
    "login",
    "mail",
    "mation",
    "medical",
    "member",
    "membership",
    "menu",
    "message",
    "name",
    "nationality",
    "network",
    "note",
    "notes",
    "notification",
    "number",
    "occupation",
    "office",
    "operation",
    "option",
    "order",
    "organisation",
    "organization",
    "owner",
    "parent",
    "partner",
    "passport",
    "payment",
    "permission",
    "person",
    "phone",
    "photo",
    "phrase",
    "picture",
    "postal",
    "preference",
    "profile",
    "project",
    "pronoun",
    "question",
    "race",
    "rating",
    "record",
    "recovery",
    "registration",
    "religion",
    "reminder",
    "report",
    "request",
    "resource",
    "response",
    "review",
    "ring",
    "role",
    "salary",
    "schedule",
    "score",
    "secretary",
    "security",
    "selection",
    "session",
    "settings",
    "shipping",
    "signature",
    "spouse",
    "state",
    "street",
    "subscription",
    "summary",
    "support",
    "survey",
    "task",
    "tax",
    "team",
    "ticket",
    "time",
    "timezone",
    "title",
    "treatment",
    "url",
    "user",
    "value",
    "view",
    "visa",
    "website",
    "window",
    "screen",
    "desktop",
    "laptop",
    "word",
    "words",
    "zip",
    // Metadata morphemes: a single one alone behind an
    // agent head is the pinned metadata boundary, in
    // sequence it composes (see above).
    "id",
    "status",
    "type",
    "version",
];

fn metadata_morpheme(morpheme: &str) -> bool {
    matches!(morpheme, "id" | "status" | "type" | "version")
}

/// Residue morphemes by first byte, built once, so a
/// residue scan judges only morphemes that can spell
/// at each position and stays linear on a flood.
fn residue_morphemes_at(first: u8) -> &'static [&'static str] {
    use std::sync::OnceLock;
    static GROUPS: OnceLock<std::collections::HashMap<u8, Vec<&'static str>>> = OnceLock::new();
    let groups = GROUPS.get_or_init(|| {
        let mut groups: std::collections::HashMap<u8, Vec<&'static str>> =
            std::collections::HashMap::new();
        for morpheme in RESIDUE_MORPHEMES {
            groups
                .entry(morpheme.as_bytes()[0])
                .or_default()
                .push(morpheme);
        }
        groups
    });
    groups.get(&first).map(Vec::as_slice).unwrap_or(&[])
}

/// Residue-sequence validity for every suffix of a
/// segment, computed once in one backward pass, so a
/// long residue sequence judges in linear time and no
/// length bound shields its follower or mangles its
/// benign twin. Each entry records whether the suffix
/// parses as a morpheme sequence to the segment end,
/// whether some parse carries a topic morpheme, and
/// whether some parse carries at least two morphemes.
#[derive(Clone, Copy, Default)]
struct ResidueValidity {
    any: bool,
    topic: bool,
    multi: bool,
}

fn residue_validity(seg: &str) -> Vec<ResidueValidity> {
    let bytes = seg.as_bytes();
    let mut valid = vec![ResidueValidity::default(); seg.len() + 1];
    if !bytes.iter().all(|b| b.is_ascii_lowercase()) {
        return valid;
    }
    for pos in (0..seg.len()).rev() {
        let mut entry = ResidueValidity::default();
        for morpheme in residue_morphemes_at(bytes[pos]) {
            // Morpheme spelling at this position, plus
            // its `-y` to `-ies` plural spelling
            // (`summaries`, `categories`).
            let mut ends = [usize::MAX; 2];
            if seg[pos..].starts_with(morpheme) {
                ends[0] = pos + morpheme.len();
            }
            if let Some(base) = morpheme.strip_suffix('y') {
                if seg[pos..].starts_with(base) && seg[pos + base.len()..].starts_with("ies") {
                    ends[1] = pos + base.len() + 3;
                }
            }
            for end in ends {
                if end == usize::MAX {
                    continue;
                }
                // Optional plural marker of this
                // morpheme (`names`, `infos`,
                // `addresses`), composing with whatever
                // residue follows; the marker is
                // optional in the parse, so a following
                // morpheme starting with `s`
                // (`summary`, `settings`) still parses.
                let mut nexts = [end, usize::MAX, usize::MAX];
                if bytes.get(end) == Some(&b's') {
                    nexts[1] = end + 1;
                    if morpheme.ends_with('s') && seg[end..].starts_with("es") {
                        nexts[2] = end + 2;
                    }
                }
                for next in nexts {
                    if next == usize::MAX {
                        continue;
                    }
                    if next == seg.len() {
                        entry.any = true;
                        entry.topic |= !metadata_morpheme(morpheme);
                    } else if valid[next].any {
                        entry.any = true;
                        entry.multi = true;
                        entry.topic |= !metadata_morpheme(morpheme) || valid[next].topic;
                    }
                }
            }
        }
        valid[pos] = entry;
    }
    valid
}

/// Does the residue starting at `pos` judge as a
/// compound-label residue sequence, optionally
/// preceded by the plural marker of the carrying
/// label (`sinfo` and `snotes` behind `operator`,
/// `ssummary` behind `operator`)? A single metadata
/// morpheme alone judges only where the caller allows
/// it (identity/person stem head, `-ant`/`-ent` agent
/// head carrying `id`); behind any other agent head
/// it is the pinned metadata boundary.
fn residue_sequence_at(
    seg: &str,
    valid: &[ResidueValidity],
    pos: usize,
    allow_single_metadata: bool,
) -> bool {
    let entry = valid.get(pos).copied().unwrap_or_default();
    if entry.any && (entry.topic || entry.multi || allow_single_metadata) {
        return true;
    }
    // Plural marker of the carrying label.
    if seg.as_bytes().get(pos) == Some(&b's') {
        let entry = valid.get(pos + 1).copied().unwrap_or_default();
        return entry.any && (entry.topic || entry.multi || allow_single_metadata);
    }
    false
}

/// Every end position a residue sequence starting at
/// any of the given compound-head ends can reach, for
/// a compound label glued to a credential tail
/// (`operatorsinfocorrecthorse`, and the same
/// compound however long its residue sequence runs):
/// the label prefix ends where the sequence ends, the
/// tail behind it judges by tail category. One
/// forward pass over morpheme boundaries, linear in
/// the segment however many heads start a sequence.
fn residue_sequence_ends_from(seg: &str, starts: &[(usize, bool)]) -> Vec<usize> {
    let bytes = seg.as_bytes();
    if !bytes.iter().all(|b| b.is_ascii_lowercase()) {
        return Vec::new();
    }
    // Reachable boundary flags: topic parse, multi
    // parse, allow-single-metadata start, reached by
    // at least one morpheme.
    #[derive(Clone, Copy, Default)]
    struct Reach {
        topic: bool,
        multi: bool,
        allow_single: bool,
        via_morpheme: bool,
        started: bool,
    }
    let mut reach = vec![Reach::default(); seg.len() + 1];
    for &(pos, allow_single) in starts {
        if pos > seg.len() {
            continue;
        }
        reach[pos].started = true;
        reach[pos].allow_single |= allow_single;
        // Plural marker of the carrying label.
        if bytes.get(pos) == Some(&b's') && pos + 1 <= seg.len() {
            reach[pos + 1].started = true;
            reach[pos + 1].allow_single |= allow_single;
        }
    }
    let mut ends = Vec::new();
    for cursor in 0..seg.len() {
        let state = reach[cursor];
        if !state.started && !state.via_morpheme {
            continue;
        }
        if state.via_morpheme && (state.topic || state.multi || state.allow_single) {
            ends.push(cursor);
        }
        for morpheme in residue_morphemes_at(bytes[cursor]) {
            let mut spellings = [usize::MAX; 2];
            if seg[cursor..].starts_with(morpheme) {
                spellings[0] = cursor + morpheme.len();
            }
            if let Some(base) = morpheme.strip_suffix('y') {
                if seg[cursor..].starts_with(base) && seg[cursor + base.len()..].starts_with("ies")
                {
                    spellings[1] = cursor + base.len() + 3;
                }
            }
            for end in spellings {
                if end == usize::MAX {
                    continue;
                }
                let mut nexts = [end, usize::MAX, usize::MAX];
                if bytes.get(end) == Some(&b's') {
                    nexts[1] = end + 1;
                    if morpheme.ends_with('s') && seg[end..].starts_with("es") {
                        nexts[2] = end + 2;
                    }
                }
                for next in nexts {
                    if next == usize::MAX || next > seg.len() {
                        continue;
                    }
                    let slot = &mut reach[next];
                    slot.topic |= state.topic || !metadata_morpheme(morpheme);
                    slot.multi |= state.via_morpheme;
                    slot.allow_single |= state.allow_single;
                    slot.via_morpheme = true;
                    if next == seg.len() && (slot.topic || slot.multi || slot.allow_single) {
                        ends.push(next);
                    }
                }
            }
        }
    }
    ends.sort_unstable();
    ends.dedup();
    ends
}

/// The irregular plural spelling of a stem, where the
/// plural is not the stem plus a marker (`women`,
/// `people`); regular plurals already judge by the
/// stem prefix (`users`, `members`, `operators`).
fn irregular_plural_stem(stem: &str) -> Option<&'static str> {
    match stem {
        "woman" => Some("women"),
        "person" => Some("people"),
        "child" => Some("children"),
        "grandchild" => Some("grandchildren"),
        "gentleman" => Some("gentlemen"),
        _ => None,
    }
}

/// A stem spelled at the head or tail of a segment,
/// singular or plural by category: the stem itself,
/// its irregular plural (`women`, `people`), or its
/// `-y` to `-ies` plural (`identities`,
/// `secretaries`), carrying whatever residue
/// follows or precedes it.
fn stem_segment_matches(seg: &str, stem: &str) -> bool {
    if stem == "men" {
        // Irregular plural person stem by residue
        // category (`menxyz`, `meninfo`, `menhobby`,
        // `menname`, `mencorrecthorse` arm like
        // `women` compounds; `menu`, `menuhobby`,
        // `mental` and `manager` stand ordinary, the
        // `u` residue spelling is the menu word, never
        // the person stem).
        if seg == "men" {
            return true;
        }
        if let Some(residue) = seg.strip_prefix("men") {
            return residue.len() >= 3
                && !residue.starts_with('u')
                && (residue
                    .bytes()
                    .all(|b| !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
                    || RESIDUE_MORPHEMES
                        .iter()
                        .any(|morpheme| residue.starts_with(morpheme))
                    || residue.len() >= 6);
        }
        return seg.len() > 3 && seg.ends_with("men");
    }
    if seg.starts_with(stem) || (seg.len() > stem.len() && seg.ends_with(stem)) {
        return true;
    }
    if let Some(plural) = irregular_plural_stem(stem) {
        if seg.starts_with(plural) || (seg.len() > plural.len() && seg.ends_with(plural)) {
            return true;
        }
    }
    // Plural forms by the shared stem-form category:
    // `-ies` (`identities`, `secretaries`), `-ves`
    // (`wives` like `wife`), and irregular plurals
    // (`women`, `people`, `children`, `gentlemen`),
    // residue included (`wivespage`, `wiveshome`,
    // `childreninfo`), at the head or tail alike,
    // judged without allocating stem forms so a
    // distinct-segment flood stays linear.
    if let Some(plural) = irregular_plural_stem(stem) {
        if seg.starts_with(plural) || (seg.len() > plural.len() && seg.ends_with(plural)) {
            return true;
        }
    }
    if let Some(base) = stem.strip_suffix('y') {
        if seg
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with("ies"))
            || (seg.len() > base.len() + 3
                && seg.ends_with("ies")
                && seg[..seg.len() - 3].ends_with(base))
        {
            return true;
        }
    }
    if let Some(base) = stem.strip_suffix("fe").or_else(|| stem.strip_suffix('f')) {
        if seg
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with("ves"))
            || (seg.len() > base.len() + 3
                && seg.ends_with("ves")
                && seg[..seg.len() - 3].ends_with(base))
        {
            return true;
        }
    }
    false
}

/// A stem spelled whole as a label, singular or
/// plural (`woman`/`women`, `person`/`people`,
/// `identity`/`identities`, `secretary`/
/// `secretaries`): the exact label a glued tail
/// splits behind, never a fragment of it.
fn exact_stem_label(label: &str, stems: &[&str]) -> bool {
    stems
        .iter()
        .any(|stem| opening_stem_form_len(label, stem) == Some(label.len()))
}

fn agent_suffix(agent: &str) -> bool {
    const AGENT_SUFFIXES: &[&str] = &[
        "er", "or", "our", "ant", "ent", "ist", "ian", "yst", "person", "people",
    ];
    // `-ee` agent noun stem ends in a consonant
    // (`employee`, `assignee`, `trustee`, `referee`,
    // `trainee`, `nominee`, `attendee`); a vowel stem
    // spelling (`stree` in `streetaddress`,
    // `guarantee`) is ordinary word material, never
    // an agent head.
    let ee_variant = agent.strip_suffix("ee").is_some_and(|stem| {
        stem.chars()
            .last()
            .is_some_and(|c| c.is_ascii_alphabetic() && !matches!(c, 'a' | 'e' | 'i' | 'o' | 'u'))
    });
    // British consonant-plus-`-re` spelling of the
    // `-er` suffix (`centre`, `theatre`, `fibre`): the
    // vowel-plus-`-re` ordinary ending (`before`,
    // `figure`, `nature`) never judges.
    // Consonant-plus-`-re` agent spelling only where
    // the whole head is the `-er` twin spelling
    // (`centre`, `theatre`, `fibre`, and compounds
    // spelled with them); a fragment spelling inside
    // a feminine agent noun (`actre` in `actressinfo`,
    // `waitre` in `waitressinfo`) is title material,
    // never an agent head splitting the compound.
    let re_variant = agent.len() >= 5
        && [
            "centre", "theatre", "fibre", "metre", "litre", "sceptre", "sabre", "calibre",
            "lustre", "meagre", "ogre", "padre", "compadre", "cadre",
        ]
        .iter()
        .any(|ending| agent == *ending || agent.ends_with(ending));
    AGENT_SUFFIXES.iter().any(|suffix| agent.ends_with(suffix))
        || ee_variant
        || re_variant
        || (agent.len() >= 6
            && (agent.ends_with("man")
                || agent.ends_with("men")
                || agent.ends_with("woman")
                || agent.ends_with("women")))
}

fn agent_role_topic_segment(seg: &str) -> bool {
    // Ordinary exact or unknown-head ordinary
    // compound whole (`management`,
    // `kitchenmanagement`, `kitchenpatient`,
    // `kitchenartist`) stands ordinary, never an
    // agent fragment buried in its spelling
    // (`kitchenman` + `agement`, `patient`, `artist`).
    if ordinary_exact_word(seg) || unknown_head_ordinary_compound_label(seg) {
        return false;
    }
    if seg.len() >= 6
        && (seg.ends_with("man")
            || seg.ends_with("men")
            || seg.ends_with("woman")
            || seg.ends_with("women"))
    {
        return true;
    }
    // Residue validity for every suffix in one pass,
    // so a long residue sequence behind the agent head
    // judges exactly like the short compound, with no
    // length bound shielding its follower.
    let valid = residue_validity(seg);
    (5..=seg.len()).any(|split| {
        let (agent, residue) = seg.split_at(split);
        if !agent_suffix(agent) {
            return false;
        }
        if residue.is_empty() || residue == "s" {
            return true;
        }
        // `-ant`/`-ent` agent carrying `id` is an
        // identity key compound (`studentid`,
        // `assistantid`, `presidentid`, `agentid`,
        // `residentid`, plural spellings `studentsid`,
        // `studentids`, `agentsid` alike), judged
        // exactly like `clientid` in every sink; the
        // other agent spellings carrying a single
        // metadata residue stay the pinned metadata
        // boundary (`operatorid`, `employeeid`,
        // `analystid`, `spokespersonid` stand).
        let ant_ent_id = (agent.ends_with("ant") || agent.ends_with("ent"))
            && matches!(residue, "id" | "ids" | "sid" | "sids");
        ant_ent_id || residue_sequence_at(seg, &valid, split, false)
    })
}

/// Agent head carrying any alphabetic residue by
/// category (`operatorcitizenship`, `operatorhobby`,
/// `studentbackup`, `teacherhobby`), except a
/// single metadata residue, which is the pinned
/// metadata boundary (`operatorversion`,
/// `operatorid` stand), and except an ordinary,
/// boundary or device head, whose fragment agent
/// spelling never judges the compound identity
/// (`generalhobby`, `representative`, `driverhobby`
/// stand). The `-ant`/`-ent` agent carrying `id`
/// is an identity key compound, not metadata.
fn agent_role_segment(seg: &str) -> bool {
    if ordinary_head_segment(seg)
        || ordinary_exact_word(seg)
        || unknown_head_ordinary_compound_label(seg)
    {
        return false;
    }
    if seg.len() >= 6
        && (seg.ends_with("man")
            || seg.ends_with("men")
            || seg.ends_with("woman")
            || seg.ends_with("women"))
    {
        return true;
    }
    (5..=seg.len()).any(|split| {
        let (agent, residue) = seg.split_at(split);
        if !agent_suffix(agent) {
            return false;
        }
        if residue.is_empty() || residue == "s" {
            return true;
        }
        if !residue.bytes().all(|b| b.is_ascii_lowercase()) {
            return false;
        }
        let ant_ent_id = (agent.ends_with("ant") || agent.ends_with("ent"))
            && matches!(residue, "id" | "ids" | "sid" | "sids");
        // A one/two-letter residue is fragment material
        // of the agent spelling itself (`befor` + `e`
        // in `before`, `figur` + `e` in `figure`,
        // `natur` + `e` in `nature`: vowel-plus-`-re`
        // ordinary words, never agent labels), except
        // the `-ant`/`-ent` id compound above.
        ant_ent_id || (residue.len() >= 3 && !single_metadata_residue(residue))
    })
}

/// Identifier exact label (`serial`, `mac`, `esn`,
/// `uuid`, `guid`, `udid`, `imei`, `meid`,
/// `address`): arms a passphrase follower, benign
/// twins exact, standalone exact, property sink
/// sensitive, exactly like an identity label whole.
fn identifier_exact_label(seg: &str) -> bool {
    matches!(
        seg,
        "serial"
            | "mac"
            | "esn"
            | "uuid"
            | "guid"
            | "udid"
            | "imei"
            | "meid"
            | "address"
            | "addresses"
    )
}

/// Sensitive property patterns, the single source
/// of identifier/credential material category shared
/// by the property sink (`is_sensitive_property`)
/// and the display judgement
/// (`identifier_compound_label`): material the
/// property sink judges sensitive by pattern
/// containment in an address compound judges
/// identity whole in display alike, behind ordinary
/// and compound heads, singular and plural,
/// pluralised, segment-carrying and buried
/// spellings included, so the sinks cannot diverge
/// on the next pattern spelling.
pub(crate) const SENSITIVE_PROPERTY_PATTERNS: &[&str] = &[
    "serial",
    "macaddress",
    "bluetoothmac",
    "devicemac",
    "ethernetaddress",
    "uniqueid",
    "uuid",
    "guid",
    "provisioningudid",
    "udid",
    "bluetoothaddress",
    "assettag",
    "servicetag",
    "instancepath",
    "instanceid",
    "hardwareid",
    "imei",
    "meid",
    "eui64",
    "bssid",
    "wwn",
    "ethernetmac",
    "physicaladdress",
    "imsi",
    "iccid",
    "wwpn",
    "wwnn",
    "esn",
    "password",
    "passwd",
    "passphrase",
    "token",
    "secret",
    "apikey",
    "privatekey",
    "credential",
    "authkey",
    "wwid",
    "machineid",
    "hostid",
    "chipid",
    "psid",
    "eui48",
    "macaddr",
    "hwaddr",
    "permanentaddress",
    "currentaddress",
    "deviceaddress",
    "wifiaddress",
    "ipaddress",
    "nodename",
    "portname",
    "disksignature",
    "fingerprint",
    "thumbprint",
    "hardwareaddress",
    "adapteraddress",
    "networkaddress",
    "linkaddress",
    "bdaddr",
    "productkey",
    "licensekey",
    "activationkey",
    "accesskey",
    "encryptionkey",
    "masterkey",
    // pin/psk/otp anywhere in the key (`device_pin`,
    // `PIN code`, `otpCode`), not only as the exact key.
    "pin",
    "psk",
    "otp",
    // Shared supplement union keys: a property naming
    // one of these carries credential material whole,
    // like the joined/spaced forms the shared pass arms.
    "bindpw",
    "oauthcode",
    "authenticate",
    "mnemonic",
    "sessionid",
    "cookie",
    "csrf",
    "jwt",
];

/// Identifier compound label whole (`macaddress`,
/// `bluetoothaddress`, `hardwareuuid`,
/// `provisioningudid`, `physicalpath`,
/// `serialnumber`, `instanceid`, `uniqueid`):
/// identity topic compound arming its follower,
/// benign twins exact, standalone exact, property
/// sink sensitive. The address compound judges by
/// category, singular and plural alike
/// (`bluetoothaddresses`, `adapteraddresses`,
/// `macaddresses` exactly like their singular
/// twins), and identifier material in it is the
/// same containment category the property rule
/// carries (`assettagaddress`, `hostidaddress`,
/// `fingerprintaddress`, `bluetoothmacaddress`,
/// `instancepathaddress`, and the pluralised,
/// segment-carrying and buried neighbours
/// `assettagsaddress`, `assettaginfoaddress`,
/// `xassettagaddress`, `myassettagaddress`),
/// judged from the shared pattern source so
/// display, property and capped sinks agree behind
/// ordinary and compound heads alike, never by
/// exact prefix spelling alone. Pattern material
/// judges by segment alignment, never by spelling
/// containment alone: a pattern segment whole, a
/// pluralised or segment-carrying pattern, and a
/// buried distinctive pattern judge identity
/// whole, while a short pattern fragment buried
/// inside an ordinary derivation or ordinary
/// compound prefix (`pin` in `shippingaddress`,
/// `happinessaddress`, `pineaddress`, `otp` in
/// `hotpotaddress`, `guid` in `guidebookaddress`)
/// is that word's material and stands whole in
/// every sink. An address segment carrying a
/// residue (`assettagsaddressx`,
/// `generalassettagaddressx`) judges exactly like
/// its standalone and behind-head twins. An
/// ordinary address compound
/// (`pciaddress`, `homeaddress`, `streetaddress`,
/// plural spellings alike) and a metadata id
/// compound (`productid`, `vendorid`, `adapterid`,
/// `networkid`, `homeid`, `operatorid`) stand by
/// their pinned boundary.
pub(crate) fn identifier_compound_label(seg: &str) -> bool {
    thread_local! {
        static IDENTIFIER_CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(cached) = IDENTIFIER_CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = identifier_compound_label_uncached(seg);
    IDENTIFIER_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

fn identifier_compound_label_uncached(seg: &str) -> bool {
    if !seg.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    let address_prefix = seg
        .strip_suffix("addresses")
        .or_else(|| seg.strip_suffix("address"))
        .filter(|prefix| !prefix.is_empty())
        .or_else(|| {
            seg.find("addresses")
                .or_else(|| seg.find("address"))
                .filter(|pos| *pos > 0)
                .map(|pos| &seg[..pos])
        });
    // The aligned-suffix pass runs only when a
    // pattern occurrence actually needs it, so a
    // segment flood with no pattern material stays
    // in the single pattern pass.
    let aligned_suffix = std::cell::OnceCell::new();
    let pattern_aligned = |pattern: &str| {
        seg.match_indices(pattern).any(|(start, _)| {
            let end = start + pattern.len();
            if pattern.len() > 4 {
                pattern.ends_with("address")
                    || pattern.ends_with("addresses")
                    || aligned_suffix.get_or_init(|| segment_aligned_suffixes(seg))[end]
            } else {
                short_stem_occurrence_aligned(
                    seg,
                    start,
                    pattern.len(),
                    aligned_suffix.get_or_init(|| segment_aligned_suffixes(seg)),
                )
            }
        })
    };
    let address_head = address_prefix.is_some_and(|prefix| {
        [
            "mac",
            "esn",
            "wwn",
            "wwpn",
            "macaddr",
            "hwaddr",
            "bdaddr",
            "bluetooth",
            "adapter",
            "network",
            "device",
            "wifi",
            "ip",
            "physical",
            "ethernet",
            "hardware",
            "link",
            "permanent",
            "current",
        ]
        .contains(&prefix)
            || SENSITIVE_PROPERTY_PATTERNS.contains(&prefix)
            // Pattern material by segment alignment,
            // the same category the property address
            // rule carries: a pluralised,
            // segment-carrying or buried pattern
            // spelling (`assettagsaddress`,
            // `assettaginfoaddress`,
            // `xassettagaddress`,
            // `generalhostidsaddress`,
            // `handbookxhostidaddress`) judges
            // identity whole in display exactly where
            // the property sink judges it sensitive,
            // behind ordinary and compound heads
            // alike, while a fragment spelling inside
            // an ordinary derivation
            // (`shippingaddress`, `happinessaddress`,
            // `pineaddress`, `hotpotaddress`) stands
            // whole. One bounded pass over the shared
            // pattern list, linear in the segment.
            || SENSITIVE_PROPERTY_PATTERNS
                .iter()
                .any(|pattern| pattern_aligned(pattern))
    });
    let identifier_residue = [
        "hardware",
        "provisioning",
        "unique",
        "instance",
        "serial",
        "mac",
        "bluetooth",
        "adapter",
        "network",
        "wifi",
        "ethernet",
        "physical",
        "permanent",
        "current",
        "link",
    ]
    .iter()
    .any(|head| {
        seg.strip_prefix(head).is_some_and(|residue| {
            // Plural marker composes (`hardwareuuids`
            // like `hardwareuuid`).
            let residue = residue
                .strip_suffix("es")
                .or_else(|| residue.strip_suffix('s'))
                .unwrap_or(residue);
            matches!(
                residue,
                "uuid"
                    | "guid"
                    | "udid"
                    | "imei"
                    | "meid"
                    | "esn"
                    | "mac"
                    | "path"
                    | "number"
                    | "id"
            )
        })
    });
    address_head || identifier_residue
}

fn identity_label_segment_uncached(seg: &str) -> bool {
    // Ordinary exact spellings stand whole
    // (`moment`, `management`, `manner`, `gallant`,
    // `document`, `jockey`, `happiness`, `kingdom`,
    // `mission`, `siren`, `notebook`), never judged
    // by an agent or credential fragment spelling
    // buried in the word.
    if identifier_exact_label(seg) || identifier_compound_label(seg) {
        return true;
    }
    if ordinary_exact_word(seg) {
        return false;
    }
    // No bare `name` stem: `name`/`productname`/
    // `hostname` are ordinary metadata labels, while
    // `username`/`loginname` judge by their identity
    // stem plus whatever residue follows it.
    if IDENTITY_STEMS
        .iter()
        .any(|stem| stem_segment_matches(seg, stem))
    {
        return true;
    }
    if PERSON_STEMS
        .iter()
        .any(|stem| stem_segment_matches(seg, stem))
    {
        return true;
    }
    if title_person_compound_label(seg)
        || unknown_head_compound_label(seg)
        || digit_auth_compound_label(seg)
    {
        return true;
    }
    // Credential-stem compound and unknown-head
    // fragment compound labels whole
    // (`secretinfo`, `seedphrase`, `passkeyxyz`,
    // `windowxyz`, `securityxyz`), and an exact
    // credential stem label the supplement key set
    // does not carry (`vault`, `passkey`), judge
    // exactly like the recovery/backup and identity
    // compounds above, overriding an ordinary head
    // spelling in the compound (`generalsecret`,
    // `accesskey`) like `pilotbackup`.
    if credential_compound_label(seg)
        || fragment_compound_label(seg)
        || identifier_id_compound(seg)
        || credential_stem(seg)
        || category_exact_label(seg)
        || short_person_compound_label(seg)
    {
        return true;
    }
    if ordinary_head_segment(seg) {
        return false;
    }
    if category_compound_label(seg) {
        return true;
    }
    agent_role_segment(seg) || identity_compound_label_uncached(seg)
}

/// An identity label compound whole (`employeeprofile`,
/// `logininfo`, `emailaddress`, `humanresources`,
/// `operatorsinfo`, `womeninfo`, `secretariesinfo`):
/// an identity/person stem or agent role carrying an
/// identity residue composition, never a label glued
/// to a credential tail (`logincorrecthorse` carries
/// no identity residue and still splits).
/// Agent role carrying a metadata residue, plural
/// spelling included (`operatorversion`,
/// `operatorsversion`, `neighboursversion`,
/// `operatorsid`): the pinned metadata boundary
/// label whole, never an agent glued to a credential
/// tail, and never an identity label arming its
/// follower either. The `-ant`/`-ent` agent spellings
/// are excluded: their `id` compounds are identity
/// keys (`clientid`, `studentid`), judged by the
/// foundation category like their spaced twins.
fn metadata_agent_compound_uncached(
    seg: &str,
    identity_label: bool,
    identity_compound: bool,
) -> bool {
    // An identity label or compound whole is never
    // the metadata boundary (`personid`,
    // `administratorid`, `studentsid` arm like their
    // display twins, property sink agreeing).
    if identity_label || identity_compound {
        return false;
    }
    (5..seg.len()).any(|split| {
        let (agent, residue) = seg.split_at(split);
        // Metadata agent spellings: every agent suffix
        // except `-ant`/`-ent` carrying `id`, which is
        // an identity key compound above; `-ant`/`-ent`
        // carrying `version`/`type`/`status` stays the
        // metadata boundary (`studentversion` stands
        // like `operatorversion`).
        let metadata_agent = [
            "er", "or", "our", "ee", "ist", "ian", "yst", "person", "people",
        ]
        .iter()
        .any(|suffix| agent.ends_with(suffix))
            || (agent.len() >= 5
                && [
                    "centre", "theatre", "fibre", "metre", "litre", "sceptre", "sabre", "calibre",
                    "lustre", "meagre", "ogre", "padre", "compadre", "cadre",
                ]
                .iter()
                .any(|ending| agent == *ending || agent.ends_with(ending)))
            || (agent.len() >= 6
                && (agent.ends_with("man")
                    || agent.ends_with("men")
                    || agent.ends_with("woman")
                    || agent.ends_with("women")))
            || agent.ends_with("ant")
            || agent.ends_with("ent");
        // `-ant`/`-ent` carrying `id` is an identity
        // key compound, never the metadata boundary.
        let ant_ent_id = (agent.ends_with("ant") || agent.ends_with("ent"))
            && matches!(residue, "id" | "ids" | "sid" | "sids");
        metadata_agent && !ant_ent_id && single_metadata_residue(residue)
    })
}

/// Credential or short person head carrying a
/// single metadata residue (`encryptiontype`,
/// `certificatetype`, `sharedversion`,
/// `mantype`): the pinned metadata boundary label
/// whole exactly like `operatorversion`/
/// `operatortype`, benign twins exact, a passphrase
/// follower standing, a credential-shaped follower
/// masking by its own category, the property key
/// not sensitive (`Encryption type` is a device
/// property, not credential material). The `id`
/// residue is identity material behind these heads
/// (`encryptionid`, `certificateid`, `manid` arm
/// like `personid`), never the metadata boundary.
fn metadata_credential_compound_uncached(seg: &str) -> bool {
    if !seg.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    let metadata_residue = |residue: &str| {
        [
            "type",
            "version",
            "status",
            "page",
            "home",
            "today",
            "dark",
            "light",
            "rotation",
            "business",
            "solution",
            "policy",
            "update",
            "change",
            "entry",
            "reset",
            "check",
            "audit",
            "hygiene",
            "expiry",
            "expiration",
            "age",
            "strength",
            "volume",
            "level",
            "drive",
            "hub",
            "boot",
            "signature",
        ]
        .iter()
        .any(|morpheme| {
            residue.strip_prefix(morpheme).is_some_and(|tail| {
                tail.is_empty() || tail == "s" || (morpheme.ends_with('s') && tail == "es")
            })
        })
    };
    EXTRA_CREDENTIAL_STEMS
        .iter()
        .chain(SHORT_PERSON_STEMS.iter())
        .chain(CATEGORY_EXACT_LABELS.iter())
        .chain(crabby_redact::supplement::SUPPLEMENT_KEYS.iter())
        .any(|stem| {
            *stem != "pass"
                && seg.strip_prefix(stem).is_some_and(|residue| {
                    metadata_residue(residue)
                        || residue.strip_prefix('s').is_some_and(metadata_residue)
                        || ((*stem == "master" || SHORT_PERSON_STEMS.contains(stem))
                            && matches!(residue, "menu" | "menus" | "ring" | "rings"))
                })
        })
}

/// A supplement bare key segment, compound label
/// whole excepted: a key spelling buried in a
/// compound label (`sid` in `operatorsid` and
/// `studentsid`, `secret` in `secretarygeneral`) is
/// label material, never a key arming or masking the
/// label itself, exactly like the singular compound
/// twin; the follower judges by label category.
fn bare_key_segment(seg: &str) -> bool {
    // Memoised per segment, bounded cache: every
    // sink asks the same segment the same key
    // question, and a repeated-token flood judges
    // it once.
    thread_local! {
        static BARE_KEY_CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if seg.is_empty() || seg.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(cached) = BARE_KEY_CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = crabby_redact::supplement::supplement_bare_key_word(seg)
        && !category_exact_label(seg)
        && !identity_compound_label(seg)
        && !metadata_agent_compound(seg)
        && !ordinary_compound_label(seg);
    BARE_KEY_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

/// Credential or key material in a compound prefix
/// (`plainsecretary`, `passwordsecretary`,
/// `hunter2secretary`), judged directly with no
/// compound recursion, so compound classification
/// stays linear on a flood.
fn prefix_material(prefix: &str) -> bool {
    exact_key_segment(prefix)
        || crabby_redact::supplement::supplement_bare_key_word(prefix)
        || (prefix.chars().any(|c| c.is_ascii_digit())
            && prefix.chars().any(|c| c.is_ascii_alphabetic())
            && crabby_redact::supplement::generic_credential_value(prefix))
        || (prefix.len() >= 16
            && prefix.chars().any(|c| c.is_ascii_digit())
            && prefix.chars().any(|c| c.is_ascii_alphabetic()))
}

/// Stem spellings of an identity/person stem: the
/// stem itself, its irregular plural (`women`,
/// `people`, `children`, `gentlemen`), its `-y` to
/// `-ies` plural (`identities`, `secretaries`), and
/// its `-fe`/`-f` to `-ves` plural (`wives` like
/// `wife`), judged in every sink by this shared
/// category, never only behind a compound head.
fn stem_forms(stem: &str) -> Vec<String> {
    let mut forms = vec![stem.to_string()];
    if let Some(plural) = irregular_plural_stem(stem) {
        forms.push(plural.to_string());
    }
    if let Some(base) = stem.strip_suffix('y') {
        forms.push(format!("{base}ies"));
    }
    if let Some(base) = stem.strip_suffix("fe").or_else(|| stem.strip_suffix('f')) {
        forms.push(format!("{base}ves"));
    }
    forms
}

fn identity_topic_compound_label_uncached(seg: &str) -> bool {
    if ordinary_exact_word(seg) {
        return false;
    }
    // Category exact label whole (`confidential`,
    // `internal`, `personal`, `restricted`) is the
    // topic label exact standalone, never a label
    // glued to a fragment residue buried in its
    // spelling (`confident` + `ial`, `person` + `al`).
    if category_exact_label(seg) {
        return true;
    }
    // Identity head carrying a prose topic residue
    // (`loginpage`, `operatorpage`, `kingpage`,
    // `secretarypage`, `childpage`, `loginmenu`,
    // `operatorhome`, `kingtoday`, `logindark`,
    // `operatorlight`, `loginring`, `operatorrotation`)
    // is the topic compound whole standalone, label
    // position arming its follower, benign twins
    // exact, exactly like `logininfo`.
    if identity_compound_label_uncached(seg)
        && [
            "page",
            "menu",
            "home",
            "today",
            "dark",
            "light",
            "ring",
            "rotation",
            "business",
            "solution",
            "policy",
            "update",
            "change",
            "entry",
            "reset",
            "check",
            "audit",
            "hygiene",
            "expiry",
            "expiration",
            "age",
            "strength",
            "volume",
            "level",
            "drive",
            "hub",
            "boot",
            "signature",
        ]
        .iter()
        .any(|residue| seg.len() > residue.len() && seg.ends_with(residue))
    {
        return true;
    }
    if identifier_exact_label(seg) || identifier_compound_label(seg) || identifier_id_compound(seg)
    {
        return true;
    }
    if identity_compound_label_uncached(seg)
        && UNKNOWN_NOUN_HEADS
            .iter()
            .copied()
            .chain(["exam", "quiz", "test"])
            .chain(ORDINARY_EXACT_WORDS.iter().copied())
            .filter(|noun| {
                !matches!(
                    *noun,
                    "banana"
                        | "orange"
                        | "citizenship"
                        | "university"
                        | "correcthorse"
                        | "hunter"
                        | "alice"
                        | "plainsecret"
                        | "ship"
                        | "hood"
                        | "dom"
                        | "ness"
                        | "ment"
                        | "tion"
                        | "sion"
                        | "ance"
                        | "ence"
                        | "ism"
                        | "ity"
                        | "age"
                        | "ion"
                        | "horse"
                        | "relationship"
                        | "leadership"
                        | "ownership"
                        | "partnership"
                        | "education"
                        | "operation"
                        | "school"
                        | "college"
                        | "library"
                        | "hospital"
                        | "airport"
                        | "station"
                        | "market"
                        | "position"
                )
            })
            .any(|noun| {
                seg.strip_suffix(noun).is_some_and(|head| {
                    head.len() >= 3
                        && (agent_suffix(head)
                            || exact_stem_label(head, IDENTITY_STEMS)
                            || exact_stem_label(head, PERSON_STEMS)
                            || title_person_exact(head)
                            || credential_stem(head)
                            || short_person_exact(head))
                })
            })
    {
        return true;
    }
    if credential_topic_compound_label(seg)
        || category_topic_compound_label(seg)
        || short_person_topic_compound_label(seg)
        || title_topic_compound_label(seg)
        || unknown_head_topic_compound_label(seg)
        || fragment_compound_label(seg)
        || matches!(
            digit_compound(seg),
            Some((DigitCompound::Auth, true) | (DigitCompound::Unknown, true))
        )
    {
        return true;
    }
    // Device-role head compound is an ordinary label
    // (`driverinfo`, `drivergeneral` stand like
    // `Driver version`), unless an identity/person
    // stem itself spells in the compound
    // (`driverlogin` judges by its identity stem).
    let device_head = DEVICE_ROLE_STEMS.iter().any(|stem| seg.starts_with(stem));
    if !device_head && agent_role_topic_segment(seg) {
        return true;
    }
    let valid = residue_validity(seg);
    IDENTITY_STEMS
        .iter()
        .chain(PERSON_STEMS.iter())
        .any(|stem| {
            stem_forms(stem).iter().any(|form| {
                seg.match_indices(form.as_str()).any(|(pos, _)| {
                    // A stem spelling buried inside or
                    // crossing a pinned ordinary head
                    // spelling (`guest` in
                    // `colleaguestatus`) is head
                    // material, never an identity stem.
                    if pos > 0 && pos < ordinary_head_prefix_len(seg) {
                        return false;
                    }
                    let residue_at = pos + form.len();
                    // Stem whole, or carrying a residue
                    // sequence (`secretarygeneral`,
                    // `undersecretaries`, `womeninfo`,
                    // `loginnameid`, `personid`): the label
                    // whole, never a label glued to a
                    // credential tail
                    // (`secretarycorrecthorse` carries no
                    // residue sequence and still splits).
                    // An agent role noun spelled with a
                    // person stem (`spokesperson`,
                    // `chairwoman`) carrying a single
                    // metadata residue is the metadata
                    // boundary (`spokespersonid` stands
                    // like `operatorid`), never identity
                    // material by the stem buried in its
                    // spelling; a topic residue arms it
                    // (`spokespersoninfo`), and the bare
                    // stem compound arms (`personid`,
                    // `undersecretaryid`).
                    let agent_role_noun = pos > 0
                        && matches!(form.as_str(), "person" | "people" | "woman" | "women")
                        && agent_suffix(&seg[..residue_at]);
                    if residue_at != seg.len()
                        && !residue_sequence_at(seg, &valid, residue_at, !agent_role_noun)
                    {
                        return false;
                    }
                    let prefix = &seg[..pos];
                    // Ordinary prefix (`undersecretary`,
                    // `spokeswoman`, `dbusername`): the
                    // label whole. A credential or key
                    // prefix (`plainsecretary`) is not a
                    // label compound and still judges.
                    prefix.is_empty()
                        || (prefix.chars().all(|c| c.is_ascii_alphabetic())
                            && !prefix_material(prefix))
                })
            })
        })
}

/// Identity compound label by head category: an
/// agent head, or an identity, person or
/// recovery/backup stem spelled in the segment,
/// carrying any alphabetic residue whole in label
/// position (`operatorcitizenship`,
/// `operatorhobby`, `secretaryhobby`,
/// `recoveryinfo`, `backupinfo`,
/// `operatorrecoveryinfo`, `passwordrecovery`),
/// benign twins exact, property sink agreeing.
/// A standalone segment whose residue is a
/// credential tail still splits at its head in
/// the glued judgement; the compound category
/// decides label position, never shields a glued
/// tail. An agent role noun spelled with a person
/// stem carrying a single metadata residue stays
/// the metadata boundary (`spokespersonid`,
/// `chairwomanid` stand like `operatorid`).
fn identity_compound_label_uncached(seg: &str) -> bool {
    if seg.is_empty() || ordinary_exact_word(seg) {
        return false;
    }
    if digit_auth_compound_label(seg) {
        return true;
    }
    if !seg.bytes().all(|b| b.is_ascii_lowercase()) {
        return false;
    }
    if identifier_compound_label(seg)
        || agent_role_segment(seg)
        || category_compound_label(seg)
        || credential_compound_label(seg)
        || fragment_compound_label(seg)
        || identifier_id_compound(seg)
        || short_person_compound_label(seg)
        || title_person_compound_label(seg)
        || unknown_head_compound_label(seg)
    {
        return true;
    }
    IDENTITY_STEMS
        .iter()
        .chain(PERSON_STEMS.iter())
        .any(|stem| {
            stem_forms(stem).iter().any(|form| {
                seg.match_indices(form.as_str()).any(|(pos, _)| {
                    if pos > 0 && pos < ordinary_head_prefix_len(seg) {
                        return false;
                    }
                    // The irregular plural person stem
                    // judges by residue category wherever
                    // it spells (`menxyz`, `meninfo`,
                    // `generalmen` arm; `menu`, `mental`
                    // stand ordinary whole).
                    if form.as_str() == "men" {
                        let residue = &seg[pos + form.len()..];
                        let residue_judges = residue.is_empty()
                            || (residue.len() >= 3
                                && !residue.starts_with('u')
                                && (residue
                                    .bytes()
                                    .all(|b| !matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
                                    || RESIDUE_MORPHEMES
                                        .iter()
                                        .any(|morpheme| residue.starts_with(morpheme))
                                    || residue.len() >= 6));
                        if !residue_judges {
                            return false;
                        }
                    }
                    let residue_at = pos + form.len();
                    let agent_role_noun = pos > 0
                        && matches!(form.as_str(), "person" | "people" | "woman" | "women")
                        && agent_suffix(&seg[..residue_at]);
                    if agent_role_noun
                        && residue_at != seg.len()
                        && single_metadata_residue(&seg[residue_at..])
                    {
                        return false;
                    }
                    let prefix = &seg[..pos];
                    prefix.is_empty()
                        || matches!(*stem, "recovery" | "backup")
                        || !prefix_material(prefix)
                })
            })
        })
}

/// An ordinary compound label whole: a topic field
/// head (`generalnotes`, `generalinfo`,
/// `notesgeneral`, `filenameid`) or a boundary or
/// device-role head (`pilotgeneral`,
/// `colleaguegeneral`, `drivergeneral`,
/// `devicenotes`) carrying a residue sequence. The
/// label stands exact in every sink, benign twins
/// exact, a passphrase follower stands like the
/// pinned identity-label boundary, and a
/// credential-shaped follower masks by its own
/// category; the compound is never mangled by a
/// fragment agent spelling buried in its head
/// (`gener` in `generalnotes`).
fn ordinary_topic_compound_label_uncached(seg: &str, identity_compound: bool) -> bool {
    if identity_compound || seg.len() > 2048 {
        return false;
    }
    if ordinary_exact_word(seg)
        || digit_algorithm_compound_label(seg)
        || metadata_compound_label(seg)
        || unknown_head_ordinary_compound_label(seg)
    {
        return true;
    }
    let valid = residue_validity(seg);
    // A pinned ordinary, device or topic-morpheme
    // head carrying a residue sequence is an ordinary
    // topic compound whole (`generalnotes`,
    // `securityinfo`, `windowhobby`, `displayname`,
    // `storagecapacity`, `pathname`, `filenameid`,
    // `hostnameid`, `serviceinfo`, `privacyinfo`),
    // benign twins exact, a passphrase follower
    // standing. An unknown head carrying the same
    // topic residue is an identity compound whole
    // arming fail-closed (`bananainfo`, `appleinfo`,
    // `momentinfo`), judged above, never ordinary
    // topic here.
    RESIDUE_MORPHEMES
        .iter()
        .filter(|morpheme| seg.starts_with(**morpheme))
        .map(|morpheme| morpheme.len())
        .chain(
            ORDINARY_HEADS
                .iter()
                .chain(DEVICE_ROLE_STEMS.iter())
                .filter(|head| seg.starts_with(**head))
                .map(|head| head.len()),
        )
        .any(|head_end| head_end < seg.len() && residue_sequence_at(seg, &valid, head_end, true))
}

/// Ordinary compound label by head category: an
/// ordinary, boundary, device or topic head
/// carrying any alphabetic residue whole
/// (`generalhobby`, `pilothobby`, `driverhobby`,
/// `colleaguehobby`), or a topic head carrying a
/// residue sequence (`generalnotes`, `notesinfo`,
/// `filenameid`). Benign twins exact, a passphrase
/// follower stands, a credential-shaped follower
/// masks by its own category, and the property
/// key is not sensitive. An identity, person or
/// recovery/backup stem in the compound overrides
/// the ordinary head (`pilotbackup`,
/// `generalrecovery` are identity compounds).
fn ordinary_compound_label_uncached(
    seg: &str,
    identity_compound: bool,
    topic_ordinary: bool,
    exact_key_head: bool,
) -> bool {
    if identity_compound || exact_key_head {
        return false;
    }
    if ordinary_exact_word(seg)
        || digit_algorithm_compound_label(seg)
        || metadata_compound_label(seg)
        || unknown_head_ordinary_compound_label(seg)
    {
        return true;
    }
    topic_ordinary
        || (seg.bytes().all(|b| b.is_ascii_lowercase())
            && (ORDINARY_HEADS
                .iter()
                .chain(DEVICE_ROLE_STEMS.iter())
                .chain(RESIDUE_MORPHEMES.iter())
                .any(|head| {
                    seg.strip_prefix(head).is_some_and(|residue| {
                        !residue.is_empty()
                            // Credential or identifier material
                            // behind an ordinary head
                            // (`productkey`, `licensekey`,
                            // `deviceinstanceid`) is never an
                            // ordinary compound standing exact;
                            // it judges by its credential
                            // category in every sink, benign
                            // twins exact.
                            && !crabby_redact::supplement::supplement_bare_key_word(residue)
                            && !crabby_redact::supplement::SUPPLEMENT_KEYS
                                .iter()
                                .any(|key| residue.starts_with(key))
                            && !IDENTITY_STEMS
                                .iter()
                                .chain(PERSON_STEMS.iter())
                                .chain(TITLE_PERSON_STEMS.iter())
                                .chain(SHORT_PERSON_STEMS.iter())
                                .any(|stem| residue.starts_with(stem))
                            && !EXTRA_CREDENTIAL_STEMS
                                .iter()
                                .any(|stem| residue.starts_with(stem))
                            && !["instance", "serial", "signature"]
                                .iter()
                                .any(|stem| residue.starts_with(stem))
                    })
                })
                // An address compound whole (`pciaddress`,
                // `homeaddress`, `streetaddress`) is an
                // ordinary label; an identity stem
                // compound (`emailaddress`,
                // `recoveryaddress`) judged identity
                // above, and a pattern address identifier
                // (`macaddress`, `adapteraddress`) stays
                // sensitive in the property sink by its
                // pattern, never by this category.
                || (seg
                    .strip_suffix("addresses")
                    .or_else(|| seg.strip_suffix("address"))
                    .is_some_and(|prefix| {
                        !prefix.is_empty() && !address_identity_prefix(prefix)
                    })
                    && !identifier_compound_label(seg))))
}

/// Ordinary/topic residue sequence behind a compound
/// head whole, judged by head and residue category
/// through every segment of the sequence, never a
/// finite topic-pair vocabulary: a buried-fragment
/// compound head (`monkey` by `monk`/`key`,
/// `cookbook` by `cook`, `guidebook` by `guid`)
/// carrying a topic, noun, fragment or multi-segment
/// ordinary/topic residue (`monkeyinfopage`,
/// `monkeyxyzid`, `monkeypagepage`, `monkeysinfo`,
/// `monkeybooks`, `cookbookinfopage`,
/// `guidebookess`) is the identity compound label
/// whole in every sink, benign twins exact, a
/// passphrase follower masking behind the preserved
/// label, the property key sensitive, the standalone
/// label exact. A pinned ordinary head (`general`,
/// `window`, `security`, `handbook`, `notebook`,
/// `banana`) carrying the same residue sequence
/// (`generalnotesguide`, `handbooknotesmusic`,
/// `handbookdetailsguide`, `bananainfopage`) is the
/// ordinary topic compound whole in every sink,
/// benign twins exact, a passphrase follower
/// standing, the property key not sensitive, the
/// standalone label exact; an identity judgement
/// already reached by another category (unknown
/// head, title, credential) still wins over the
/// ordinary residue judgement. A single prose
/// residue (`monkeypage`, `cookbooktoday`,
/// `guidebookpage`) stands ordinary behind either
/// head, a single metadata residue keeps the
/// metadata boundary, and a passphrase residue
/// (`monkeybanana`, `monkeycitizenship`,
/// `monkeycorrecthorse`) keeps its existing tail
/// judgement, never a residue sequence whole. The
/// sequence parse is one backward pass over segment
/// words by category (topic morpheme, noun, ordinary
/// head, ordinary exact word, prose follower,
/// fragment), plural and `-ess` markers composing,
/// plus a structural known-segment prefix or suffix
/// carrying an alphabetic remainder whole however
/// the unlisted segment is spelled
/// (`monkeyinfogarden`, `monkeynewspage`,
/// `handbooknotesasdf`), so the next ordinary/topic
/// pair judges alike and a repeated sequence stays
/// linear inside the scan bound.
const RESIDUE_SEGMENT_TOPIC: u8 = 1;
const RESIDUE_SEGMENT_PROSE: u8 = 2;
const RESIDUE_SEGMENT_METADATA: u8 = 4;

const RESIDUE_PASSPHRASE_WORDS: &[&str] = &[
    "correcthorse",
    "banana",
    "orange",
    "citizenship",
    "university",
    "hunter",
    "alice",
    "plainsecret",
    "dbsecret",
    "clearsecret",
    "rawsecret",
    "opensecret",
    "textsecret",
    "topsecret",
];

fn residue_segment_words(first: u8) -> &'static [(&'static str, u8)] {
    use std::sync::OnceLock;
    static GROUPS: OnceLock<std::collections::HashMap<u8, Vec<(&'static str, u8)>>> =
        OnceLock::new();
    let groups = GROUPS.get_or_init(|| {
        let mut groups: std::collections::HashMap<u8, Vec<(&'static str, u8)>> =
            std::collections::HashMap::new();
        let mut add = |word: &'static str, kind: u8| {
            if word.is_empty() || RESIDUE_PASSPHRASE_WORDS.contains(&word) {
                return;
            }
            let group = groups.entry(word.as_bytes()[0]).or_default();
            if let Some(slot) = group.iter_mut().find(|(existing, _)| *existing == word) {
                slot.1 |= kind;
            } else {
                group.push((word, kind));
            }
        };
        for word in RESIDUE_MORPHEMES {
            add(
                word,
                if metadata_morpheme(word) {
                    RESIDUE_SEGMENT_METADATA
                } else {
                    RESIDUE_SEGMENT_TOPIC
                },
            );
        }
        for word in UNKNOWN_NOUN_HEADS {
            add(word, RESIDUE_SEGMENT_TOPIC);
        }
        for word in ORDINARY_HEADS.iter().chain(DEVICE_ROLE_STEMS.iter()) {
            add(word, RESIDUE_SEGMENT_PROSE);
        }
        for word in ORDINARY_EXACT_WORDS {
            if !matches!(
                *word,
                "keyboard"
                    | "tokenring"
                    | "secretmenu"
                    | "motherboard"
                    | "daughterboard"
                    | "client"
                    | "agent"
            ) {
                add(word, RESIDUE_SEGMENT_PROSE);
            }
        }
        for word in [
            "page",
            "home",
            "menu",
            "today",
            "news",
            "dark",
            "light",
            "ring",
            "rotation",
            "business",
            "solution",
            "policy",
            "update",
            "change",
            "entry",
            "reset",
            "check",
            "audit",
            "hygiene",
            "expiry",
            "expiration",
            "age",
            "strength",
            "volume",
            "level",
            "drive",
            "hub",
            "boot",
            "signature",
        ] {
            add(word, RESIDUE_SEGMENT_PROSE);
        }
        for word in [
            "xyz", "quiz", "exam", "test", "ess", "archive", "station", "instance",
        ] {
            add(word, RESIDUE_SEGMENT_TOPIC);
        }
        groups
    });
    groups.get(&first).map(Vec::as_slice).unwrap_or(&[])
}

/// Segment word kind by word, built once, so a
/// structural prefix/suffix or single-segment
/// residue judges in one lookup.
fn residue_segment_kind(word: &str) -> u8 {
    use std::sync::OnceLock;
    static KINDS: OnceLock<std::collections::HashMap<&'static str, u8>> = OnceLock::new();
    let kinds = KINDS.get_or_init(|| {
        let mut kinds: std::collections::HashMap<&'static str, u8> =
            std::collections::HashMap::new();
        let mut add = |word: &'static str, kind: u8| {
            if !RESIDUE_PASSPHRASE_WORDS.contains(&word) {
                *kinds.entry(word).or_default() |= kind;
            }
        };
        for word in RESIDUE_MORPHEMES {
            add(
                word,
                if metadata_morpheme(word) {
                    RESIDUE_SEGMENT_METADATA
                } else {
                    RESIDUE_SEGMENT_TOPIC
                },
            );
        }
        for word in UNKNOWN_NOUN_HEADS {
            add(word, RESIDUE_SEGMENT_TOPIC);
        }
        for word in ORDINARY_HEADS.iter().chain(DEVICE_ROLE_STEMS.iter()) {
            add(word, RESIDUE_SEGMENT_PROSE);
        }
        for word in ORDINARY_EXACT_WORDS {
            if !matches!(
                *word,
                "keyboard"
                    | "tokenring"
                    | "secretmenu"
                    | "motherboard"
                    | "daughterboard"
                    | "client"
                    | "agent"
            ) {
                add(word, RESIDUE_SEGMENT_PROSE);
            }
        }
        for word in [
            "page",
            "home",
            "menu",
            "today",
            "news",
            "dark",
            "light",
            "ring",
            "rotation",
            "business",
            "solution",
            "policy",
            "update",
            "change",
            "entry",
            "reset",
            "check",
            "audit",
            "hygiene",
            "expiry",
            "expiration",
            "age",
            "strength",
            "volume",
            "level",
            "drive",
            "hub",
            "boot",
            "signature",
        ] {
            add(word, RESIDUE_SEGMENT_PROSE);
        }
        for word in [
            "xyz", "quiz", "exam", "test", "ess", "archive", "station", "instance",
        ] {
            add(word, RESIDUE_SEGMENT_TOPIC);
        }
        kinds
    });
    kinds.get(word).copied().unwrap_or(0)
}

#[derive(Clone, Copy, Default)]
struct ResidueSequence {
    any: bool,
    topic: bool,
    multi: bool,
    prose_single: bool,
    metadata_single: bool,
}

fn residue_sequence_parse(residue: &str) -> ResidueSequence {
    // Single segment residue whole in one lookup,
    // plural marker composing (`books`, `details`).
    let singular = residue
        .strip_suffix("ies")
        .map(|stem| format!("{stem}y"))
        .or_else(|| residue.strip_suffix("es").map(str::to_string))
        .or_else(|| residue.strip_suffix('s').map(str::to_string));
    let kind = residue_segment_kind(residue)
        .max(singular.as_deref().map(residue_segment_kind).unwrap_or(0));
    if kind != 0 {
        return ResidueSequence {
            any: true,
            topic: kind & RESIDUE_SEGMENT_TOPIC != 0,
            multi: false,
            prose_single: kind == RESIDUE_SEGMENT_PROSE,
            metadata_single: kind == RESIDUE_SEGMENT_METADATA,
        };
    }
    let bytes = residue.as_bytes();
    let mut valid = vec![ResidueSequence::default(); residue.len() + 1];
    for pos in (0..residue.len()).rev() {
        let mut entry = ResidueSequence::default();
        for &(word, kind) in residue_segment_words(bytes[pos]) {
            let mut ends = [usize::MAX; 2];
            if residue[pos..].starts_with(word) {
                ends[0] = pos + word.len();
            }
            if let Some(base) = word.strip_suffix('y') {
                if residue[pos..].starts_with(base)
                    && residue[pos + base.len()..].starts_with("ies")
                {
                    ends[1] = pos + base.len() + 3;
                }
            }
            for end in ends {
                if end == usize::MAX {
                    continue;
                }
                let mut nexts = [end, usize::MAX, usize::MAX];
                if bytes.get(end) == Some(&b's') {
                    nexts[1] = end + 1;
                    if word.ends_with('s') && residue[end..].starts_with("es") {
                        nexts[2] = end + 2;
                    }
                }
                for next in nexts {
                    if next == usize::MAX {
                        continue;
                    }
                    if next == residue.len() {
                        entry.any = true;
                        entry.topic |= kind & RESIDUE_SEGMENT_TOPIC != 0;
                        entry.prose_single |= kind == RESIDUE_SEGMENT_PROSE;
                        entry.metadata_single |= kind == RESIDUE_SEGMENT_METADATA;
                    } else if valid[next].any {
                        entry.any = true;
                        entry.multi = true;
                        entry.topic |= kind & RESIDUE_SEGMENT_TOPIC != 0 || valid[next].topic;
                    }
                }
            }
        }
        valid[pos] = entry;
    }
    valid[0]
}

/// A strong credential tail spelling at the end of
/// a residue (`correcthorse`, the `*secret`
/// compounds): the residue sequence never shields
/// it whole. A weak passphrase segment inside a
/// longer residue sequence (`bananapage`,
/// `infobanana`, `alicepage`) is ordinary/topic
/// segment material whole by head category, exactly
/// like any other segment pair.
fn residue_strong_tail(residue: &str) -> bool {
    [
        "correcthorse",
        "plainsecret",
        "dbsecret",
        "clearsecret",
        "rawsecret",
        "opensecret",
        "textsecret",
        "topsecret",
    ]
    .iter()
    .any(|word| residue.ends_with(word))
}

fn residue_sequence_structural(residue: &str) -> bool {
    // Known segment prefix carrying an alphabetic
    // remainder whole however short the remainder
    // (`info` plus any ordinary/topic spelling,
    // `id` plus `x`, `notes` plus any spelling):
    // a two-segment sequence judges whole by
    // category, never by a remainder-length bound
    // the next short segment falls out of. Segment
    // words are list words whole, so only bounded
    // prefix lengths can match.
    let prefix = (2..=16.min(residue.len().saturating_sub(1))).any(|len| {
        let word = &residue[..len];
        residue_segment_kind(word) != 0
            || word
                .strip_suffix("ies")
                .is_some_and(|stem| residue_segment_kind(&format!("{stem}y")) != 0)
    });
    if prefix {
        return true;
    }
    // Alphabetic prefix however short carrying a
    // known segment suffix whole (`x` plus
    // `summary`, `zz` plus `library`, any
    // ordinary/topic spelling plus
    // `page`/`info`/`guide`/`music`), bounded
    // suffix lengths alike.
    (2..=16.min(residue.len().saturating_sub(1))).any(|suffix_len| {
        let suffix = &residue[residue.len() - suffix_len..];
        residue_segment_kind(suffix) != 0
            || suffix
                .strip_suffix('s')
                .is_some_and(|singular| residue_segment_kind(singular) != 0)
    })
}

const RESIDUE_WORD_MORPHEME: u8 = 1;
const RESIDUE_WORD_NOUN: u8 = 2;
const RESIDUE_WORD_PINNED_HEAD: u8 = 4;
const RESIDUE_WORD_ORDINARY_EXACT: u8 = 8;
const RESIDUE_WORD_TITLE: u8 = 16;

/// List-word category flags by word, built once, so
/// a compound-head candidate judges in one lookup
/// however many splits a segment carries and a
/// distinct-segment flood stays linear.
fn residue_word_flags(word: &str) -> u8 {
    use std::sync::OnceLock;
    static FLAGS: OnceLock<std::collections::HashMap<&'static str, u8>> = OnceLock::new();
    let flags = FLAGS.get_or_init(|| {
        let mut flags: std::collections::HashMap<&'static str, u8> =
            std::collections::HashMap::new();
        let mut add = |word: &'static str, flag: u8| {
            *flags.entry(word).or_default() |= flag;
        };
        for word in RESIDUE_MORPHEMES {
            add(word, RESIDUE_WORD_MORPHEME);
        }
        for word in UNKNOWN_NOUN_HEADS {
            add(word, RESIDUE_WORD_NOUN);
        }
        for word in ORDINARY_HEADS.iter().chain(DEVICE_ROLE_STEMS.iter()) {
            add(word, RESIDUE_WORD_PINNED_HEAD);
        }
        for word in ORDINARY_EXACT_WORDS {
            add(word, RESIDUE_WORD_ORDINARY_EXACT);
        }
        for word in TITLE_PERSON_STEMS {
            add(word, RESIDUE_WORD_TITLE);
        }
        flags
    });
    flags.get(word).copied().unwrap_or(0)
}

/// Modifier-plus-noun compound head whole
/// (`guidebook`, `handbook`, `cookbook`,
/// `notebook`, `textbook`), by modifier/residue
/// category like `ordinary_label_whole`, without
/// the identity/glued judgement of the head itself.
fn residue_compound_head_parse(head: &str) -> bool {
    (3..head.len().saturating_sub(2)).any(|split| {
        let (modifier, residue) = head.split_at(split);
        if residue.len() > 24 {
            return false;
        }
        let residue_singular = residue
            .strip_suffix("ies")
            .map(|stem| format!("{stem}y"))
            .or_else(|| residue.strip_suffix("es").map(str::to_string))
            .or_else(|| residue.strip_suffix('s').map(str::to_string))
            .unwrap_or_else(|| residue.to_string());
        (residue_segment_kind(modifier) != 0
            || residue_word_flags(modifier) & RESIDUE_WORD_TITLE != 0)
            && residue_word_flags(&residue_singular)
                & (RESIDUE_WORD_NOUN | RESIDUE_WORD_ORDINARY_EXACT | RESIDUE_WORD_MORPHEME)
                != 0
            && !matches!(
                residue_singular.as_str(),
                "ship"
                    | "hood"
                    | "dom"
                    | "ness"
                    | "ment"
                    | "tion"
                    | "sion"
                    | "ance"
                    | "ence"
                    | "ism"
                    | "ing"
                    | "ity"
                    | "ary"
                    | "ess"
                    | "age"
                    | "ion"
                    | "correcthorse"
                    | "hunter"
                    | "alice"
                    | "plainsecret"
                    | "address"
                    | "handbook"
                    | "uuid"
                    | "guid"
                    | "udid"
                    | "imei"
                    | "meid"
                    | "esn"
                    | "mac"
                    | "serial"
            )
    })
}

/// Fragment label spelling buried in a compound
/// head whole (`monk`/`key` in `monkey`, `cook` in
/// `cookbook`, `guid` in `guidebook`, `son` in
/// `songbook`, `guest` in `guestbook`): the head
/// judges by that fragment category once it carries
/// a residue sequence, never mangled at the
/// fragment in any sink.
fn residue_buried_fragment_head(head: &str) -> bool {
    use std::sync::OnceLock;
    static PREFIX_STEMS: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    static SUFFIX_STEMS: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    let prefix_stems = PREFIX_STEMS.get_or_init(|| {
        TITLE_PERSON_STEMS
            .iter()
            .chain(SHORT_PERSON_STEMS.iter())
            .chain(IDENTITY_STEMS.iter())
            .chain(PERSON_STEMS.iter())
            .chain(EXTRA_CREDENTIAL_STEMS.iter())
            .chain(crabby_redact::supplement::SUPPLEMENT_KEYS.iter())
            .copied()
            .chain([
                "guid", "uuid", "udid", "imei", "meid", "esn", "mac", "serial",
            ])
            .collect()
    });
    let suffix_stems = SUFFIX_STEMS.get_or_init(|| {
        EXTRA_CREDENTIAL_STEMS
            .iter()
            .chain(crabby_redact::supplement::SUPPLEMENT_KEYS.iter())
            .copied()
            .collect()
    });
    (2..head.len()).any(|len| prefix_stems.contains(&head[..len]))
        || (2..head.len()).any(|len| suffix_stems.contains(&head[head.len() - len..]))
}

/// Compound head category for a residue sequence:
/// `Some(true)` buried-fragment identity head,
/// `Some(false)` pinned ordinary head, with whether
/// the head is itself a modifier-plus-noun compound
/// whole. Plural head judged like its singular twin
/// (`monkeys`, `cookbooks`, `guidebooks`,
/// `handbooks`, `notebooks`).
fn residue_compound_head_kind(head: &str) -> Option<(bool, bool, bool)> {
    let mut candidates: Vec<String> = Vec::new();
    if let Some(stem) = head.strip_suffix("ies") {
        candidates.push(format!("{stem}y"));
    }
    if let Some(stem) = head.strip_suffix("es") {
        candidates.push(stem.to_string());
    }
    if let Some(stem) = head.strip_suffix('s') {
        candidates.push(stem.to_string());
    }
    candidates.push(head.to_string());
    candidates.iter().find_map(|candidate| {
        let flags = residue_word_flags(candidate);
        let ordinary_exact = flags & RESIDUE_WORD_ORDINARY_EXACT != 0
            || (candidate.len() > 5
                && [
                    "ment", "ness", "tion", "sion", "ance", "ence", "ship", "hood", "dom", "ism",
                    "ing", "ity", "ary", "ess", "age", "ion",
                ]
                .iter()
                .any(|suffix| candidate.ends_with(suffix))
                && ordinary_exact_word(candidate));
        let list_whole = ordinary_exact
            || flags & (RESIDUE_WORD_MORPHEME | RESIDUE_WORD_PINNED_HEAD | RESIDUE_WORD_NOUN) != 0;
        // Modifier-plus-noun parse only where the head
        // is not already a list word whole, or is a
        // noun compound whose `-ess` judgement needs
        // the parse (`cookbook`, `guidebook`).
        let compound_parse =
            (!list_whole || candidate.ends_with("book")) && residue_compound_head_parse(candidate);
        let compound_whole = compound_parse || list_whole;
        if !compound_whole {
            return None;
        }
        let buried = residue_buried_fragment_head(candidate);
        let pinned = flags & (RESIDUE_WORD_MORPHEME | RESIDUE_WORD_PINNED_HEAD | RESIDUE_WORD_NOUN)
            != 0
            || (ordinary_exact && !buried);
        let noun_head = flags & RESIDUE_WORD_NOUN != 0
            && flags & (RESIDUE_WORD_MORPHEME | RESIDUE_WORD_PINNED_HEAD) == 0;
        if pinned {
            Some((false, compound_parse, noun_head))
        } else if buried {
            Some((true, compound_parse, noun_head))
        } else {
            None
        }
    })
}

/// Residue-sequence compound judgement: `Some(true)`
/// identity compound whole, `Some(false)` ordinary
/// topic compound whole, `None` no residue-sequence
/// judgement. Head candidates are list-word or
/// modifier-plus-noun compound heads whole, bounded
/// in length; the residue sequence behind the head
/// judges whole however long it runs.
fn residue_sequence_compound(seg: &str) -> Option<(bool, bool, bool)> {
    // Memoised per segment like the compound class:
    // every sink asks the same segment the same
    // residue question, and a flood repeating one
    // token judges it once. Bounded cache, cleared
    // whole at the cap, so a distinct-segment flood
    // stays linear too.
    thread_local! {
        static RESIDUE_CACHE: std::cell::RefCell<
            std::collections::HashMap<String, Option<(bool, bool, bool)>>,
        > = std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(cached) = RESIDUE_CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = residue_sequence_compound_uncached(seg);
    RESIDUE_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

/// Longest identity/person/credential stem spelling
/// (plural forms included, `identities` for
/// `identity`) spelled at the segment head, judged
/// without allocating stem forms so a distinct-
/// segment flood stays linear.
fn longest_identity_stem_prefix(seg: &str) -> usize {
    IDENTITY_STEMS
        .iter()
        .chain(PERSON_STEMS.iter())
        .chain(TITLE_PERSON_STEMS.iter())
        .chain(SHORT_PERSON_STEMS.iter())
        .chain(EXTRA_CREDENTIAL_STEMS.iter())
        .chain(crabby_redact::supplement::SUPPLEMENT_KEYS.iter())
        .chain(CATEGORY_EXACT_LABELS.iter())
        .filter_map(|stem| {
            if seg.len() > stem.len() && seg.starts_with(stem) {
                Some(stem.len())
            } else if let Some(base) = stem.strip_suffix('y') {
                (seg.len() > base.len() + 3
                    && seg.starts_with(base)
                    && seg[base.len()..].starts_with("ies"))
                .then_some(base.len() + 3)
            } else if let Some(plural) = irregular_plural_stem(stem) {
                (seg.len() > plural.len() && seg.starts_with(plural)).then_some(plural.len())
            } else {
                None
            }
        })
        .max()
        .unwrap_or(0)
}

/// Length of the stem form spelled at the residue
/// head, singular or plural by category: the stem
/// itself, its `-s`/`-es` plural, its `-y` to
/// `-ies` plural (`identities`, `babies`,
/// `secretaries`), its `-fe`/`-f` to `-ves` plural
/// (`wives`), and its irregular plural (`women`,
/// `people`, `children`, `gentlemen`), judged
/// without allocating stem forms so a
/// distinct-segment flood stays linear. A plural
/// opening segment judges exactly like its
/// singular twin, never by singular spelling.
fn opening_stem_form_len(residue: &str, stem: &str) -> Option<usize> {
    let mut best = None;
    let mut consider = |len: usize| {
        if best.is_none_or(|current| len > current) {
            best = Some(len);
        }
    };
    if residue.starts_with(stem) {
        consider(stem.len());
        let rest = &residue[stem.len()..];
        if rest.starts_with('s') {
            consider(stem.len() + 1);
        }
        if rest.starts_with("es") {
            consider(stem.len() + 2);
        }
    }
    if let Some(plural) = irregular_plural_stem(stem) {
        if residue.starts_with(plural) {
            consider(plural.len());
        }
    }
    if let Some(base) = stem.strip_suffix('y') {
        if residue
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with("ies"))
        {
            consider(base.len() + 3);
        }
    }
    if let Some(base) = stem.strip_suffix("fe").or_else(|| stem.strip_suffix('f')) {
        if residue
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with("ves"))
        {
            consider(base.len() + 3);
        }
    }
    if stem == "child" && residue.starts_with("children") {
        consider("children".len());
    }
    if let Some(base) = stem.strip_suffix("man") {
        if residue
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with("men"))
        {
            consider(base.len() + 3);
        }
    }
    best
}

fn residue_sequence_compound_uncached(seg: &str) -> Option<(bool, bool, bool)> {
    if seg.len() < 7 || !seg.bytes().all(|b| b.is_ascii_lowercase()) {
        return None;
    }
    // A passphrase segment as the whole residue
    // (`monkeycitizenship`, `monkeyalice`,
    // `monkeybanana`, `handbookcorrecthorse`) or a
    // strong credential tail at the residue end
    // (`monkeyinfocorrecthorse`) keeps its existing
    // tail judgement in every sink, never a residue
    // sequence whole shielding the tail segment.
    // The same segment inside a longer residue
    // sequence (`monkeybananapage`,
    // `generalinfobanana`, `monkeyalicepage`) is
    // segment material whole by head category in
    // the candidate loop below.
    // Ordinary exact word whole (`management`,
    // `monkey`, `cookbook`, `notebook`) is never a
    // compound head carrying a residue sequence;
    // its pinned boundary stands in every sink.
    if ordinary_exact_word(seg) {
        return None;
    }
    // Candidate compound heads whole only: a list
    // word spelled at the segment head, or a
    // modifier-plus-noun compound head spelled
    // there, plural marker composing. Every other
    // split is fragment material, never a compound
    // head carrying a residue sequence, so a
    // distinct-segment flood judges only the
    // candidate heads in one bounded pass.
    let mut candidate_ends: Vec<usize> = Vec::new();
    for &(word, _) in residue_segment_words(seg.as_bytes()[0]) {
        if word.len() >= 3 && seg.len() > word.len() + 2 && seg.starts_with(word) {
            candidate_ends.push(word.len());
            // Modifier-plus-noun compound head whole
            // (`guidebook`, `handbook`, `monkeyinfo`)
            // spelled at the segment head.
            let rest = &seg[word.len()..];
            for &(noun, _) in residue_segment_words(rest.as_bytes()[0]) {
                if noun.len() >= 3
                    && seg.len() >= word.len() + noun.len() + 3
                    && rest.starts_with(noun)
                {
                    candidate_ends.push(word.len() + noun.len());
                }
            }
        }
    }
    let mut plural_ends: Vec<usize> = Vec::new();
    for &end in &candidate_ends {
        if seg.as_bytes().get(end) == Some(&b's') && seg.len() > end + 3 {
            plural_ends.push(end + 1);
        }
        if seg[end..].starts_with("es") && seg.len() > end + 4 {
            plural_ends.push(end + 2);
        }
    }
    candidate_ends.extend(plural_ends);
    candidate_ends.sort_unstable();
    candidate_ends.dedup();
    let mut ordinary = false;
    let mut ordinary_multi = false;
    let mut ordinary_pinned_multi = false;
    // A fragment ordinary head inside a longer
    // identity stem spelling (`log` in `loginname`)
    // never flips the identity compound ordinary;
    // the pinned ordinary head whole (`handbook`,
    // `general`) judges by its own category.
    // Judged lazily only for a pinned ordinary
    // multi-segment candidate below: most segments
    // never reach that judgement, and a flood
    // repeating one token judges it once through
    // the residue cache above.
    let mut identity_stem_prefix_len: Option<usize> = None;
    // A pinned ordinary multi-segment judgement
    // never flips an identity compound whole
    // (`information`, `driverbackup`, `loginsinfo`):
    // the longest candidate head spelling is itself
    // an identity compound head there, while a
    // longer ordinary compound head
    // (`generaldata`, `handbookinfo`) is the same
    // pinned ordinary category whole.
    let max_head_end = candidate_ends.iter().copied().max().unwrap_or(0);
    let mut max_identity_head: Option<bool> = None;
    for head_end in candidate_ends {
        let (head, residue) = seg.split_at(head_end);
        if residue.len() < 3
            || RESIDUE_PASSPHRASE_WORDS.contains(&residue)
            || residue_strong_tail(residue)
            // A candidate head cutting into an exact
            // passphrase word at the segment tail
            // (`monkeycitizens` + `hip`) is a fragment
            // spelling inside that word, never a
            // compound head judging its residue whole;
            // the exact residue behind the whole head
            // (`monkey` + `citizenship`) keeps its
            // pinned ordinary judgement.
            || RESIDUE_PASSPHRASE_WORDS.iter().any(|word| {
                seg.len() > word.len()
                    && seg.ends_with(word)
                    && head_end > seg.len() - word.len()
            })
        {
            continue;
        }
        let Some((identity_head, compound_parse, noun_head)) = residue_compound_head_kind(head)
        else {
            continue;
        };
        // Identifier or identity material opening the
        // residue behind an ordinary head
        // (`generalinstancex`, `generalserialinfo`,
        // `generaluserpage`, `handbookuserasdf`)
        // judges identity whole by that opening
        // segment category through every following
        // segment, benign twins exact, a passphrase
        // follower masking behind the preserved label,
        // the property key sensitive, standalone exact:
        // never an ordinary topic compound standing
        // exact over the pattern, and never truncated
        // at a fragment spelling buried in the head.
        // The same spelling as a later segment of a
        // residue sequence behind an ordinary opening
        // segment (`generalinfoinstance`,
        // `handbooknotesinstance`) is sequence material
        // whole by head category, exactly like its
        // `infopage` twin in every sink. A modifier-
        // plus-noun compound head whole
        // (`handbookinstancex`) keeps its ordinary
        // judgement over identifier material alone;
        // an identity or person stem opening the
        // residue overrides even that head. The stem
        // judges by category including its plural
        // forms (`generalidentitiespage`,
        // `generalpeoplepage`, `generalwomenpage`,
        // `generalbabiespage` exactly like their
        // singular twins), never by singular spelling
        // alone. An identifier address compound
        // opening the residue (`generalmacaddress`,
        // `generalesnaddress`,
        // `handbookbluetoothaddress`) judges identity
        // whole behind compound heads alike, exactly
        // where the property address pattern already
        // judges it sensitive, so display, property
        // and capped sinks agree on the same label.
        if !identity_head
            && (IDENTITY_STEMS
                .iter()
                .chain(PERSON_STEMS.iter())
                .any(|stem| {
                    // The stem form spells the opening
                    // segment whole, never a fragment
                    // inside a longer ordinary segment
                    // word (`auth` in `authorpage`, `men`
                    // in `menupage`).
                    opening_stem_form_len(residue, stem).is_some_and(|form_len| {
                        // Single metadata residue behind a
                        // noun or compound head is the pinned
                        // metadata boundary (`chairwomanid`,
                        // `spokespersonid`), never identity
                        // opening material overriding it.
                        !((noun_head || compound_parse)
                            && matches!(
                                &residue[form_len..],
                                "id" | "ids" | "type" | "types" | "version" | "versions"
                                    | "status" | "statuses"
                            ))
                            && !ordinary_exact_word(residue)
                            && !residue_segment_words(residue.as_bytes()[0]).iter().any(
                                |(word, _)| word.len() > form_len && residue.starts_with(word),
                            )
                    })
                })
                || identifier_compound_label(residue)
                // Identifier pattern material spanning
                // the head/residue split itself
                // (`servicetagsaddress` by `servicetag`,
                // `machineidaddress` by `machineid`)
                // judges identity whole by the same
                // containment category, never an
                // ordinary residue sequence over the
                // pattern the property sink carries.
                || identifier_compound_label(seg)
                // Strong identifier material opening the
                // residue judges identity whole even
                // behind a compound head
                // (`handbookserialx` standalone exact,
                // never a glued identifier split), the
                // same identifier stems the property
                // patterns and exact-label judgement
                // already carry (`mac`, `esn`, `wwn`,
                // `hwaddr`, `bdaddr`).
                || [
                    "serial",
                    "signature",
                    "uuid",
                    "guid",
                    "imei",
                    "meid",
                    "imsi",
                    "iccid",
                    "udid",
                    "bssid",
                    "mac",
                    "esn",
                    "wwn",
                    "wwpn",
                    "wwnn",
                    "wwid",
                    "macaddr",
                    "hwaddr",
                    "bdaddr",
                ]
                .iter()
                .any(|stem| {
                    // Stem spells the opening segment
                    // whole, never a fragment inside a
                    // longer ordinary segment word
                    // (`guid` in `guide`, `mac` in
                    // `machine`).
                    residue.starts_with(stem)
                        && !residue_segment_words(residue.as_bytes()[0])
                            .iter()
                            .any(|(word, _)| word.len() > stem.len() && residue.starts_with(word))
                })
                || (!compound_parse
                    && !noun_head
                    // Plural fragment head carrying an
                    // identifier segment as a later
                    // sequence segment (`generalsinstance`)
                    // stands ordinary like its
                    // `generalinfoinstance` twin.
                    && !head.ends_with('s')
                    && ["instance", "bluetooth", "ethernet", "physical", "permanent"]
                        .iter()
                        .any(|stem| residue.starts_with(stem))))
        {
            return Some((true, true, true));
        }
        // Abstract derivation residue (`ment` in
        // `management`, `ness`, `tion`, `ship`) is
        // ordinary word material whole, never a
        // residue sequence flipping the head category;
        // `-ess` behind a compound head judges below.
        if matches!(
            residue,
            "ment"
                | "ness"
                | "tion"
                | "sion"
                | "ance"
                | "ence"
                | "ship"
                | "hood"
                | "dom"
                | "ism"
                | "ing"
                | "ity"
                | "ary"
                | "age"
                | "ion"
        ) {
            ordinary = true;
            continue;
        }
        if residue == "ess" {
            if identity_head && compound_parse {
                return Some((true, false, true));
            }
            ordinary = true;
            continue;
        }
        // A credential segment opening or closing the
        // residue (`vaultinfo` in `generalvaultinfo`,
        // `dsskey` in `pcidsskey`) is credential
        // compound material whole, never an ordinary
        // residue sequence flipping the compound
        // category ordinary.
        if !identity_head
            && EXTRA_CREDENTIAL_STEMS
                .iter()
                .chain(crabby_redact::supplement::SUPPLEMENT_KEYS.iter())
                .any(|stem| {
                    stem.len() >= 3
                        && residue.len() > stem.len()
                        && (residue.starts_with(stem) || residue.ends_with(stem))
                })
        {
            continue;
        }
        let sequence = residue_sequence_parse(residue);
        if sequence.metadata_single && !sequence.multi {
            continue;
        }
        if sequence.prose_single && !sequence.topic && !sequence.multi {
            ordinary = true;
            continue;
        }
        if sequence.any && (sequence.topic || sequence.multi) {
            // A long ordinary noun remainder
            // (`garden`, `infogarden`) keeps its
            // pinned standalone split, never a topic
            // compound standing exact standalone.
            let sequence_multi = sequence.multi && !residue.ends_with("garden");
            if identity_head {
                return Some((
                    true,
                    sequence_multi,
                    (sequence_multi
                        || (sequence.topic
                            && (compound_parse
                                || IDENTITY_STEMS
                                    .iter()
                                    .chain(PERSON_STEMS.iter())
                                    .chain(EXTRA_CREDENTIAL_STEMS.iter())
                                    .chain(crabby_redact::supplement::SUPPLEMENT_KEYS.iter())
                                    .any(|stem| {
                                        stem.len() >= 3
                                            && head.len() > stem.len()
                                            && head[1..].contains(stem)
                                    }))))
                        && !residue.ends_with("garden"),
                ));
            }
            // Noun head carrying a single noun residue
            // (`guidebook`, `bananabook`, `bananaguide`)
            // is the ordinary compound whole itself,
            // never an ordinary topic compound
            // overriding its pinned property boundary.
            if !(noun_head && !sequence.multi) {
                ordinary = true;
                ordinary_multi |= sequence_multi;
                if sequence_multi
                    && !noun_head
                    && (ordinary_exact_word(head)
                        || compound_parse
                        || ORDINARY_HEADS.contains(&head)
                        || DEVICE_ROLE_STEMS.contains(&head))
                    && head_end
                        >= *identity_stem_prefix_len
                            .get_or_insert_with(|| longest_identity_stem_prefix(seg))
                    && !*max_identity_head.get_or_insert_with(|| {
                        max_head_end < seg.len()
                            && (identity_compound_label_uncached(&seg[..max_head_end])
                                || identity_label_segment_uncached(&seg[..max_head_end]))
                    })
                {
                    ordinary_pinned_multi = true;
                }
            }
            continue;
        }
        // Structural sequence: a known segment
        // carrying an alphabetic remainder whole is a
        // multi-segment sequence however long it runs.
        // A single prose or metadata residue whole
        // (`page`, `news`, `id`) judged by its pinned
        // category above, never split into a fragment
        // plus a known suffix spelling.
        if residue_sequence_structural(residue) {
            // A multi-segment sequence stands exact
            // standalone like its topic twin; a long
            // ordinary noun remainder (`infogarden`)
            // keeps its pinned standalone split.
            // A fragment abstract derivation residue
            // (`rmation` in `information`) is ordinary
            // word material whole, never a multi-segment
            // sequence flipping the compound category.
            let abstract_fragment = ["tion", "sion"].iter().any(|suffix| {
                residue.len() > suffix.len()
                    && residue.len() - suffix.len() <= 3
                    && residue.ends_with(suffix)
            });
            let multi = !residue.ends_with("garden") && !abstract_fragment;
            if identity_head {
                return Some((true, multi, multi));
            }
            ordinary = true;
            ordinary_multi |= multi;
            if multi
                && !noun_head
                && (ordinary_exact_word(head)
                    || compound_parse
                    || ORDINARY_HEADS.contains(&head)
                    || DEVICE_ROLE_STEMS.contains(&head))
                && head_end
                    >= *identity_stem_prefix_len
                        .get_or_insert_with(|| longest_identity_stem_prefix(seg))
                && !*max_identity_head.get_or_insert_with(|| {
                    max_head_end < seg.len()
                        && (identity_compound_label_uncached(&seg[..max_head_end])
                            || identity_label_segment_uncached(&seg[..max_head_end]))
                })
            {
                ordinary_pinned_multi = true;
            }
            continue;
        }
        // Any remaining alphabetic residue behind a
        // compound head whole (`monkeyblog`,
        // `monkeyinstance`, `cookbookesx`,
        // `generalesx`, `bananablog`): judged whole
        // by head category through every segment,
        // never a finite residue spelling, segment
        // pair or residue-length list the next
        // unlisted pair falls out of. A prose or
        // metadata single residue (`monkeynews`,
        // `monkeyid`) stands by its pinned category
        // above, and an exact passphrase or strong
        // tail residue never reaches here.
        if identity_head {
            return Some((true, true, true));
        }
        // A passphrase segment opening a residue that
        // no ordinary sequence parse or structural
        // segment suffix judges whole
        // (`generalbananapixel`, `generalbananaasdf`)
        // judges identity whole by that opening
        // segment category, exactly like its
        // identity-opening twin above; the same
        // segment carrying an ordinary sequence
        // (`generalbananapage`, `generalbananaarchive`)
        // stood ordinary whole above.
        // A weak passphrase segment carrying another
        // weak passphrase segment
        // (`handbookbananabanana`,
        // `handbookhunterbanana`) is ordinary sequence
        // material whole, exactly like its
        // `bananapage` twin, standalone exact.
        if !noun_head
            && RESIDUE_PASSPHRASE_WORDS.iter().any(|word| {
                residue.len() > word.len()
                    && residue.starts_with(word)
                    && matches!(
                        &residue[word.len()..],
                        "banana" | "orange" | "citizenship" | "university" | "hunter" | "alice"
                    )
            })
        {
            ordinary = true;
            ordinary_multi = true;
            ordinary_pinned_multi = true;
            continue;
        }
        if !noun_head
            && RESIDUE_PASSPHRASE_WORDS
                .iter()
                .any(|word| residue.len() > word.len() && residue.starts_with(word))
        {
            return Some((true, true, true));
        }
        if !noun_head {
            ordinary = true;
        }
    }
    ordinary.then_some((false, ordinary_multi, ordinary_pinned_multi))
}

/// Compound-label classification of a segment,
/// memoised per segment: every sink asks the same
/// segment the same category question, and a flood
/// repeating one token judges it once. Bounded
/// cache, cleared whole at the cap, so a
/// distinct-segment flood stays linear too.
#[derive(Clone, Copy, Default)]
struct CompoundClass {
    identity_compound: bool,
    metadata: bool,
    ordinary: bool,
    identity_label: bool,
    topic_compound: bool,
}

fn compound_class(seg: &str) -> CompoundClass {
    thread_local! {
        static CLASS_CACHE: std::cell::RefCell<std::collections::HashMap<String, CompoundClass>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    let key = segment_cache_key(seg);
    if let Some(cached) = CLASS_CACHE.with(|cache| cache.borrow().get(key.as_str()).copied()) {
        return cached;
    }
    // A digit-only segment is never a compound
    // label; the shape/cap stage judges it. A long
    // compound judges whole however long its digit
    // tail or residue sequence runs inside the scan
    // bound, in linear passes, memoised by hash.
    // A digit-bearing segment whose alphabetic head
    // carries no identity, person, credential, agent
    // or ordinary label spelling (`pci1234`) is
    // likewise never a compound label, while a
    // label-headed digit compound
    // (`operatorhunter2`, `studentid123`) judges by
    // its head category below.
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return CompoundClass::default();
    }
    if seg.bytes().any(|b| b.is_ascii_digit()) && digit_compound(seg).is_none() {
        let head_len = seg
            .bytes()
            .position(|b| !b.is_ascii_alphabetic())
            .unwrap_or(seg.len());
        let head = &seg[..head_len];
        let label_head = !head.is_empty()
            && (agent_suffix(head)
                || IDENTITY_STEMS
                    .iter()
                    .chain(PERSON_STEMS.iter())
                    .any(|stem| head.starts_with(stem) || stem.starts_with(head))
                || crabby_redact::supplement::SUPPLEMENT_KEYS
                    .iter()
                    .any(|key| head.starts_with(key) || key.starts_with(head))
                || EXTRA_CREDENTIAL_STEMS
                    .iter()
                    .any(|stem| head.starts_with(stem) || stem.starts_with(head))
                || SHORT_PERSON_STEMS
                    .iter()
                    .any(|stem| head.starts_with(stem) || stem.starts_with(head))
                || TITLE_PERSON_STEMS
                    .iter()
                    .any(|stem| head.starts_with(stem) || stem.starts_with(head))
                || ORDINARY_HEADS
                    .iter()
                    .chain(DEVICE_ROLE_STEMS.iter())
                    .any(|ordinary| head.starts_with(ordinary)));
        if !label_head {
            return CompoundClass::default();
        }
    }
    // Metadata boundary candidate first: a fragment
    // agent spelling inside a metadata compound
    // (`spokesper` in `spokespersonid`, `operatorver`
    // in `operatorversion`) never judges the compound
    // identity. An identity, person or recovery/backup
    // stem compound (`personid`, `administratorid`,
    // `secretaryid`, `recoveryid`) and the
    // `-ant`/`-ent` id compound (`studentid`) override
    // the metadata candidate in every sink.
    let metadata_candidate = metadata_agent_compound_uncached(seg, false, false)
        || metadata_credential_compound_uncached(seg)
        || metadata_compound_label(seg);
    let stem_identity = IDENTITY_STEMS
        .iter()
        .chain(PERSON_STEMS.iter())
        .any(|stem| stem_segment_matches(seg, stem))
        || short_person_compound_label(seg)
        || title_person_compound_label(seg)
        || identifier_id_compound(seg)
        || identifier_exact_label(seg)
        || identifier_compound_label(seg)
        || ((seg.ends_with("antid")
            || seg.ends_with("entid")
            || seg.ends_with("antsid")
            || seg.ends_with("entsid")
            || seg.ends_with("antids")
            || seg.ends_with("entids")
            || seg.ends_with("antsids")
            || seg.ends_with("entsids"))
            && agent_role_segment(seg));
    // Ordinary/topic residue sequence behind a
    // compound head whole, judged by head category
    // through every segment (`monkeyinfopage`
    // identity, `handbooknotesguide` ordinary):
    // the same judgement in display, property,
    // capped and standalone sinks, never a finite
    // topic-pair vocabulary.
    let residue_compound = residue_sequence_compound(seg);
    let existing_topic_identity =
        identity_topic_compound_label_uncached(seg) && (!metadata_candidate || stem_identity);
    let topic_identity = existing_topic_identity || matches!(residue_compound, Some((true, _, _)));
    // An exact supplement key head carrying a residue
    // (`passwordcorrecthorse`, `bindpwcorrecthorse`,
    // `sessioncorrecthorse`, `authcorrecthorse`) is a
    // credential compound label whole in label
    // position, benign follower exact, exactly like
    // `operatorcitizenship`; only a glued standalone
    // segment splits at the key head.
    // A topic compound (`passwordinfo`, `tokenring`,
    // `secretmenu`, `sessioninfo`), a recovery/backup
    // stem spelled behind the key head
    // (`passwordrecovery`, `passwordbackup`), and a
    // longer identity/person stem head spelling over
    // the key fragment (`secretarycorrecthorse` over
    // `secret`) judge by their compound category
    // whole, benign twins exact.
    // A credential-stem compound label whole
    // (`secretinfo`, `seedphrase`, `passkeyxyz`,
    // `secretcorrecthorse` in label position) judges
    // by its compound category, benign twins exact,
    // exactly like `operatorcitizenship`; only a
    // glued standalone segment still splits at the
    // stem. The exact-key-head split below therefore
    // never overrides a credential compound label.
    let exact_key_head = !topic_identity
        && !credential_compound_label(seg)
        && !title_person_compound_label(seg)
        && !unknown_head_compound_label(seg)
        && !digit_auth_compound_label(seg)
        && crabby_redact::supplement::SUPPLEMENT_KEYS
            .iter()
            .filter(|key| seg.len() > key.len() && seg.starts_with(**key))
            .max_by_key(|key| key.len())
            .is_some_and(|key| {
                seg[key.len()..].bytes().all(|b| b.is_ascii_lowercase())
                    && alphabetic_passphrase_word(&seg[key.len()..])
                    && !seg[key.len()..].starts_with("recovery")
                    && !seg[key.len()..].starts_with("backup")
                    && !IDENTITY_STEMS
                        .iter()
                        .chain(PERSON_STEMS.iter())
                        .any(|stem| {
                            stem_forms(stem).iter().any(|form| {
                                form.len() > key.len() && seg.starts_with(form.as_str())
                            })
                        })
            });
    // An agent, identity, person or credential
    // compound whole (`operatoruniversityinfo`,
    // `secretarycitizenship`, `childcitizenship`)
    // never judges ordinary topic by a residue
    // sequence spelled at its tail; a fragment
    // compound (`windowhobby`, `infohobby`) still
    // judges ordinary topic by its topic residue.
    let topic_ordinary = ordinary_topic_compound_label_uncached(
        seg,
        topic_identity
            || (identity_compound_label_uncached(seg)
                && !fragment_compound_label(seg)
                && !unknown_head_ordinary_compound_label(seg)),
    );
    // An ordinary topic compound whole
    // (`streetaddress`, `generalnotes`,
    // `securityhobby`, `displayname`, `windowhobby`)
    // never judges identity by a fragment spelling
    // buried in its head or residue; an identity,
    // person, credential or agent topic compound
    // (`emailaddress`, `secretarygeneral`,
    // `recoveryinfo`, `secretinfo`, `childinfo`)
    // judged topic identity above and never reaches
    // here.
    let ordinary_topic_precedence = topic_ordinary
        && (!stem_identity || unknown_head_ordinary_compound_label(seg))
        && !credential_compound_label(seg)
        && !identifier_id_compound(seg)
        && !unknown_head_compound_label(seg)
        && !digit_auth_compound_label(seg)
        && !ordinary_exact_word(seg)
        && !matches!(residue_compound, Some((true, _, _)))
        // An identity/person opening prefix carrying
        // the plural address suffix
        // (`wivesaddresses`, `employeesaddresses`,
        // `userinfoaddresses`) composes exactly like
        // its singular twin, never flipping ordinary
        // topic by the plural spelling.
        && !address_identity_compound(seg);
    let existing_identity_compound = identity_compound_label_uncached(seg)
        && (!metadata_candidate || stem_identity)
        && !exact_key_head
        && !ordinary_topic_precedence;
    let existing_identity_label = identity_label_segment_uncached(seg)
        && (!metadata_candidate || stem_identity)
        && !exact_key_head
        && !ordinary_topic_precedence;
    // An identity judgement already reached by
    // another category (`songbooks` standalone mask,
    // `pcidsskey` arming, `banananotesguide`
    // identity) keeps its pinned boundary: the
    // residue-sequence judgement never flips it
    // ordinary or topic-exact standalone.
    let existing_identity = existing_topic_identity
        || existing_identity_compound
        || existing_identity_label
        || stem_identity;
    // An ordinary residue sequence behind a pinned
    // ordinary head (`generaldatapixel`,
    // `generalinfobanana`) judges ordinary whole in
    // every sink: a fragment identity-compound
    // spelling buried in the residue never flips
    // the property sink sensitive while display
    // stands exact. An identity label, topic or
    // stem judgement (`textbookinfopage`,
    // `handbookxyz`) keeps its pinned boundary.
    let residue_ordinary_wins = matches!(residue_compound, Some((false, true, _)))
        && (!existing_identity || matches!(residue_compound, Some((false, true, true))));
    // An identity/person/agent segment in an address
    // compound, standalone or behind any head
    // (`kidaddress`, `archivewivesaddresses`,
    // `generalemployeesaddress`), is the identity
    // compound whole in every sink, never an
    // ordinary residue sequence flipping it
    // standing while the property sink disagrees.
    let address_identity = address_identity_compound(seg);
    // An ordinary exact prefix carrying the address
    // suffix (`momentaddresses`,
    // `managementaddresses`, `kingdomaddresses`,
    // `personalityaddresses`, `shippingaddress`)
    // is the ordinary address compound whole in
    // every sink: a fragment stem spelling buried
    // in the ordinary derivation (`mom` in
    // `moment`, `king` in `kingdom`, `pin` in
    // `shipping`) never flips it identity, exactly
    // like the ordinary exact word whole. An
    // identity or identifier address compound
    // judged above keeps its category.
    let address_ordinary_prefix = !address_identity
        && !identifier_compound_label(seg)
        && seg
            .strip_suffix("addresses")
            .or_else(|| seg.strip_suffix("address"))
            .is_some_and(|prefix| {
                !prefix.is_empty()
                    && (ordinary_exact_word(prefix)
                        // An ordinary derivation segment
                        // behind a pinned ordinary head
                        // or an ordinary exact opening
                        // (`archiveshippingaddresses`,
                        // `generalhappinessaddresses`,
                        // `kitchenbananaaddresses`,
                        // `bananabananaaddresses`)
                        // stands exactly like the ordinary
                        // prefix whole; the same segment
                        // behind an unknown, person or
                        // ordinary-noun opening with no
                        // pinned sequence
                        // (`priestsbananaaddresses`,
                        // `mechanicsbananaaddresses`,
                        // `housesbananaaddresses`) is
                        // the address residue identity
                        // compound below, never an
                        // ordinary prefix flipping it
                        // standing.
                        || (prefix.len().saturating_sub(32).max(3)..prefix.len()).any(|split| {
                            ordinary_exact_word(&prefix[split..])
                                && (pinned_ordinary_segment_sequence(&prefix[..split])
                                    || ordinary_exact_word(&prefix[..split]))
                        }))
            });
    // A person, agent or device-role opening
    // carrying a fragment residue before a topic
    // suffix (`clientsxyzaddresses`,
    // `driverxyzinfo`, `kidxyzpage`) is the
    // identity compound whole in every sink,
    // address, page and info suffixes alike; an
    // ordinary fragment compound (`pineinfo`,
    // `hotpotinfo`, `happinessinfo`,
    // `opinioninfo`) is the ordinary compound
    // whole in every sink exactly like its
    // address twin, never a benign label mangled
    // while its follower leaks or a property key
    // disagreeing with display.
    let ordinary_fragment = ordinary_fragment_compound(seg);
    let opening_identity = !ordinary_fragment && opening_fragment_topic_identity(seg);
    // Identifier material carrying a topic
    // suffix (`hostidinfo`,
    // `generalassettagsinfo`, `machineidinfo`)
    // and an address opening carrying a known
    // residue segment (`priestsbananaaddresses`,
    // `mechanicsbananaaddresses`) judge identity
    // whole in every sink exactly like their
    // address and general twins, never a head,
    // suffix or residue spelling flipping them
    // ordinary; an ordinary fragment compound
    // (`pineinfo`, `hotpotinfo`) keeps standing
    // by the precedence above.
    let identifier_topic = !ordinary_fragment && identifier_topic_identity(seg);
    let address_residue = !ordinary_fragment && address_residue_identity(seg);
    let boundary_identity = !ordinary_fragment
        && (supplement30_boundary_identity(seg) || supplement31_category_suffix_identity(seg));
    let ordinary_final = !boundary_identity && supplement30_ordinary_final_segment(seg);
    let identity_compound = boundary_identity
        || (!ordinary_fragment
            && !ordinary_final
            && !address_ordinary_prefix
            && (opening_identity
                || identifier_topic
                || address_residue
                || address_identity
                || (existing_identity_compound && !residue_ordinary_wins)
                || matches!(residue_compound, Some((true, _, _)))));
    let identity_label = boundary_identity
        || (!ordinary_fragment
            && !ordinary_final
            && !address_ordinary_prefix
            && (opening_identity
                || identifier_topic
                || address_residue
                || address_identity
                || (existing_identity_label && !residue_ordinary_wins)
                || matches!(residue_compound, Some((true, _, _)))));
    let metadata = metadata_candidate && !identity_compound && !identity_label;
    let ordinary = !boundary_identity
        && (ordinary_fragment
            || ordinary_final
            || address_ordinary_prefix
            || (!identity_compound
                && (ordinary_compound_label_uncached(
                    seg,
                    identity_compound,
                    topic_ordinary,
                    exact_key_head,
                ) || (matches!(residue_compound, Some((false, _, _)))
                    && (!existing_identity || residue_ordinary_wins)))));
    let class = CompoundClass {
        identity_compound,
        metadata,
        ordinary,
        identity_label,
        topic_compound: existing_topic_identity
            || topic_ordinary
            || metadata
            || ordinary_exact_word(seg)
            || digit_algorithm_compound_label(seg)
            || matches!(
                residue_compound,
                Some((true, _, true)) | Some((false, true, true))
            )
            || (ordinary && unknown_head_ordinary_compound_label(seg))
            || address_ordinary_prefix
            || opening_identity
            || identifier_topic
            || address_residue
            || boundary_identity
            || ordinary_fragment
            || ordinary_final
            // An identity/person opening prefix
            // carrying the plural address suffix
            // (`wivesaddresses`) is the topic
            // compound whole standalone exactly like
            // its singular twin, never a label glued
            // to a credential tail.
            || address_identity_compound(seg),
    };
    CLASS_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(key, class);
    });
    class
}

pub(crate) fn identity_label_segment(seg: &str) -> bool {
    compound_class(seg).identity_label
}

pub(crate) fn identity_compound_label(seg: &str) -> bool {
    compound_class(seg).identity_compound
}

pub(crate) fn metadata_agent_compound(seg: &str) -> bool {
    compound_class(seg).metadata
}

pub(crate) fn ordinary_compound_label(seg: &str) -> bool {
    compound_class(seg).ordinary
}

/// Ordinary fragment compound whole
/// (`generalhappinessaddress`, `pineaddress`,
/// `hotpotaddress`): the property sink judges
/// the buried pattern spelling ordinary exactly
/// like display, never identifier material by
/// segment alignment alone.
pub(crate) fn ordinary_fragment_compound_label(seg: &str) -> bool {
    ordinary_fragment_compound(seg)
}

/// Topic-spelling compound label whole (`operatorinfo`,
/// `secretarygeneral`, `generalnotes`, `studentid`):
/// the standalone label stands exact, never a label
/// glued to its residue. A category compound whose
/// residue is a credential tail (`operatorcitizenship`
/// alone) is not a topic compound and still splits.
pub(crate) fn topic_compound_label(seg: &str) -> bool {
    compound_class(seg).topic_compound
}

/// Compound label category in label position:
/// identity, metadata or ordinary compound whole,
/// benign twins exact, the follower judging by
/// head category in every sink.
pub(crate) fn compound_label_category(seg: &str) -> bool {
    let class = compound_class(seg);
    class.identity_compound || class.metadata || class.ordinary
}

/// Ordinary compound label whole by modifier/residue
/// category (`guidebook`, `guidebooks`, `notebook`,
/// `handbook`, `textbook`, `cookbook`, `storybook`,
/// `monkeybanana`): a benign modifier head carrying
/// a noun or topic residue, plural residue judged
/// like its singular twin, is label material whole
/// in label position however its letters are spelled
/// (entity, percent and plain twins alike), benign
/// follower exact and a passphrase follower standing
/// exactly like the plain twin. An identity compound
/// (`songbooks`, `passbook`, `guestbook`) judges by
/// its identity category instead, an abstract
/// derivation (`citizenship`) is never a noun
/// compound whole, and a passphrase compound
/// (`correcthorse`) carries no benign modifier head.
pub(crate) fn ordinary_label_whole(seg: &str) -> bool {
    if seg.len() < 7
        || !seg.bytes().all(|b| b.is_ascii_lowercase())
        || identity_label_segment(seg)
        || glued_label_tail_split(seg).is_some()
    {
        return false;
    }
    // Modifier and residue are list words whole, so
    // only splits spelling both within list-word
    // length can match; a long segment judges in
    // one bounded pass, never a quadratic split scan.
    (3..=24.min(seg.len().saturating_sub(3))).any(|split| {
        let (head, residue) = seg.split_at(split);
        if residue.len() > 24 {
            return false;
        }
        let residue_singular = residue
            .strip_suffix("ies")
            .map(|stem| format!("{stem}y"))
            .or_else(|| residue.strip_suffix("es").map(str::to_string))
            .or_else(|| residue.strip_suffix('s').map(str::to_string))
            .unwrap_or_else(|| residue.to_string());
        (benign_topic_follower(head) || title_person_exact(head))
            && !(category_identity_head(head)
                && !title_person_exact(head)
                && !ordinary_exact_word(head))
            && (UNKNOWN_NOUN_HEADS.contains(&residue_singular.as_str())
                || ORDINARY_EXACT_WORDS.contains(&residue_singular.as_str())
                || RESIDUE_MORPHEMES.contains(&residue_singular.as_str()))
            && !matches!(
                residue_singular.as_str(),
                "ship"
                    | "hood"
                    | "dom"
                    | "ness"
                    | "ment"
                    | "tion"
                    | "sion"
                    | "ance"
                    | "ence"
                    | "ism"
                    | "ing"
                    | "ity"
                    | "ary"
                    | "ess"
                    | "age"
                    | "ion"
                    | "correcthorse"
                    | "hunter"
                    | "alice"
                    | "plainsecret"
                    | "address"
                    | "handbook"
                    | "uuid"
                    | "guid"
                    | "udid"
                    | "imei"
                    | "meid"
                    | "esn"
                    | "mac"
                    | "serial"
            )
    })
}

/// An exact label segment whole (`operator`,
/// `neighbour`, `customer`, `student`, `client`,
/// `spokesperson`, `secretary`, `login`, `recovery`,
/// `backup`, `colleague`, `pilot`, `driver`,
/// `general`, an exact supplement key): label
/// material in tail position, never a credential
/// tail shielding itself. A category compound whose
/// residue is a credential tail (`correcthorse`
/// judged by its fragment agent spelling,
/// `operatorcitizenship` behind a key segment) is
/// not an exact label; in label position the
/// compound category above preserves it whole, and
/// standalone it still splits at its head.
fn exact_label_segment(seg: &str) -> bool {
    // Memoised per segment, bounded cache: every sink
    // asks the same segment the same label question,
    // and a repeated-token flood judges it once.
    thread_local! {
        static EXACT_LABEL_CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(cached) = EXACT_LABEL_CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = exact_label_segment_uncached(seg);
    EXACT_LABEL_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

fn exact_label_segment_uncached(seg: &str) -> bool {
    identifier_exact_label(seg)
        || identifier_compound_label(seg)
        || exact_key_segment(seg)
        || credential_stem(seg)
        || category_exact_label(seg)
        || category_topic_compound_label(seg)
        || credential_compound_label(seg)
        || fragment_compound_label(seg)
        || bare_key_segment(seg)
        || agent_suffix(seg)
        || IDENTITY_STEMS
            .iter()
            .chain(PERSON_STEMS.iter())
            .any(|stem| stem_segment_matches(seg, stem))
        || short_person_exact(seg)
        || title_person_exact(seg)
        || ordinary_exact_word(seg)
        || digit_compound(seg).is_some()
        || unknown_head_topic_compound_label(seg)
        || title_topic_compound_label(seg)
        || ORDINARY_HEADS
            .iter()
            .chain(DEVICE_ROLE_STEMS.iter())
            .any(|head| seg == *head)
}

/// An exact head segment whole (`operator`,
/// `secretary`, `recovery`, `student`, `login`,
/// `api`, an exact supplement key, an ordinary
/// head): the head spelling of a separated compound
/// label (`operator-citizenship`,
/// `secretary-general`, `recovery-info`), never a
/// compound label carrying its residue
/// (`operatorinfo`, `secretarygeneral`,
/// `recoveryinfo`).
fn head_segment(seg: &str) -> bool {
    exact_key_segment(seg)
        || credential_stem(seg)
        || category_exact_label(seg)
        || exact_stem_label(seg, IDENTITY_STEMS)
        || exact_stem_label(seg, PERSON_STEMS)
        || short_person_exact(seg)
        || title_person_exact(seg)
        || ordinary_exact_word(seg)
        || digit_compound(seg).is_some()
        || matches!(
            seg,
            "sha"
                | "md"
                | "rsa"
                | "aes"
                | "tls"
                | "ssl"
                | "fido"
                | "webauthn"
                | "totp"
                | "hotp"
                | "mfa"
                | "sso"
                | "saml"
                | "oauth"
                | "openid"
                | "kerberos"
                | "fa"
                | "u2f"
                | "2fa"
                | "bcrypt"
                | "argon"
                | "pbkdf"
                | "scrypt"
        )
        || agent_suffix(seg)
        || ORDINARY_HEADS
            .iter()
            .chain(DEVICE_ROLE_STEMS.iter())
            .chain(RESIDUE_MORPHEMES.iter())
            .any(|head| seg == *head)
}

/// An ordinary label segment whole (`before`,
/// `figure`, `nature`, `picture`, `colleague`,
/// `pciaddress`, `generalhobby`, `operatorversion`):
/// label material in tail position, never a
/// credential tail, and never arming its follower
/// either. A passphrase tail spelling
/// (`correcthorse`) and an identity compound
/// (`operatorcitizenship`, `operatorhobby`) are
/// not ordinary labels.
fn ordinary_label_segment(seg: &str) -> bool {
    if ordinary_head_segment(seg)
        || ordinary_compound_label(seg)
        || ordinary_label_whole(seg)
        || metadata_agent_compound(seg)
        || ordinary_exact_word(seg)
        || digit_algorithm_compound_label(seg)
        || unknown_head_ordinary_compound_label(seg)
    {
        return true;
    }
    if seg.len() < 3
        || !seg.bytes().all(|b| b.is_ascii_lowercase())
        || identity_label_segment(seg)
        || compound_label_category(seg)
        || exact_key_segment(seg)
        || bare_key_segment(seg)
    {
        return false;
    }
    // Vowel-plus-`-re` ordinary word (`before`,
    // `figure`, `nature`, `picture`, `future`,
    // `culture`, `structure`) or an exact topic
    // field word (`education`, `operation`,
    // `security`, `notes`, `info`, `file`, `data`,
    // `profile`): ordinary label material whole,
    // never a passphrase tail (`correcthorse` is
    // neither and masks in tail position).
    let vowel_re = seg.strip_suffix("re").is_some_and(|stem| {
        stem.chars()
            .last()
            .is_some_and(|c| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u'))
    });
    vowel_re || RESIDUE_MORPHEMES.contains(&seg)
}

/// Every prefix end of a segment that spells a
/// compound label whole (identity, metadata or
/// ordinary), for a compound label glued to a
/// credential tail however long its residue sequence
/// runs (`operatorsinfocorrecthorse`,
/// `studentidcorrecthorse`,
/// `generalnotescorrecthorse`): the label prefix
/// stands, the tail behind it masks by tail
/// category, exactly like the short compound twin.
pub(crate) fn compound_label_prefix_ends(seg: &str) -> Vec<usize> {
    compound_label_prefix_ends_class(seg, false)
}

/// An identity compound label prefix reaching the
/// end of a truncated property key, however long its
/// residue sequence runs past the cap: the key fails
/// closed sensitive exactly like the short compound.
pub(crate) fn identity_compound_prefix_near(seg: &str) -> bool {
    identity_compound_label(seg)
        || identity_label_segment(seg)
        || compound_label_prefix_ends_class(seg, true)
            .into_iter()
            .any(|end| end + 16 >= seg.len())
}

fn compound_label_prefix_ends_class(seg: &str, identity_only: bool) -> Vec<usize> {
    let mut starts: Vec<(usize, bool)> = Vec::new();
    let mut ends = Vec::new();
    // Agent head carrying a residue sequence, an
    // `-ant`/`-ent` head carrying `id`, or a metadata
    // head carrying a single metadata residue.
    for split in 5..seg.len() {
        let agent = &seg[..split];
        if agent_suffix(agent) {
            starts.push((split, false));
            if agent.ends_with("ant") || agent.ends_with("ent") {
                for residue in ["id", "ids", "sid", "sids"] {
                    if seg[split..].starts_with(residue) {
                        ends.push(split + residue.len());
                    }
                }
            }
            if identity_only {
                continue;
            }
            let rest = seg[split..].strip_prefix('s').unwrap_or(&seg[split..]);
            let rest_at = seg.len() - rest.len();
            for morpheme in ["version", "id", "type", "status"] {
                if rest.starts_with(morpheme) {
                    ends.push(rest_at + morpheme.len());
                    if rest[morpheme.len()..].starts_with('s') {
                        ends.push(rest_at + morpheme.len() + 1);
                    }
                }
            }
        }
    }
    // Identity/person stem, with an ordinary prefix,
    // carrying a residue sequence.
    for stem in IDENTITY_STEMS.iter().chain(PERSON_STEMS.iter()) {
        // Stem spellings without allocation: the stem,
        // its irregular plural, and its `-ies` plural
        // (`identities`, `secretaries`).
        let mut forms: Vec<(&str, usize)> = vec![(stem, stem.len())];
        if let Some(plural) = irregular_plural_stem(stem) {
            forms.push((plural, plural.len()));
        }
        if let Some(base) = stem.strip_suffix('y') {
            forms.push((base, base.len() + 3));
        }
        for (form, form_len) in forms {
            for (pos, _) in seg.match_indices(form) {
                if form_len > form.len() && !seg[pos + form.len()..].starts_with("ies") {
                    continue;
                }
                let prefix = &seg[..pos];
                if !(prefix.is_empty()
                    || (prefix.chars().all(|c| c.is_ascii_alphabetic())
                        && !prefix_material(prefix)))
                {
                    continue;
                }
                starts.push((pos + form_len, true));
            }
        }
    }
    // Credential stem carrying a residue sequence
    // (`secretinfo`, `seedphrase`, `passkeyinfo`
    // glued to a credential tail keeps the compound
    // label whole), behind an ordinary prefix alike
    // (`plainsecretinfo`, `operatorsecretinfo`).
    for stem in crabby_redact::supplement::SUPPLEMENT_KEYS
        .iter()
        .copied()
        .chain(EXTRA_CREDENTIAL_STEMS.iter().copied())
        .chain(SHORT_PERSON_STEMS.iter().copied())
    {
        for (pos, _) in seg.match_indices(stem) {
            let prefix = &seg[..pos];
            if !(prefix.is_empty()
                || (prefix.chars().all(|c| c.is_ascii_alphabetic()) && !prefix_material(prefix)))
            {
                continue;
            }
            starts.push((pos + stem.len(), true));
        }
    }
    // Title person stem carrying a residue sequence
    // (`kinginfo`, `fiancehobby`, `madameid` glued to
    // a credential tail keeps the compound label
    // whole), and an unknown-head compound head
    // carrying a long credential-shaped residue
    // (`bananacitizenship`, `momentcitizenship`,
    // `jockeycitizenship` split at the head
    // standalone, label position whole).
    for stem in TITLE_PERSON_STEMS {
        if seg.starts_with(stem) && stem.len() < seg.len() {
            starts.push((stem.len(), true));
            ends.push(stem.len());
        }
    }
    // Category exact head carrying a residue sequence
    // (`restrictedinfo`, `databaseinfo` glued to a
    // credential tail keeps the compound label
    // whole), and a category head carrying a long
    // credential-shaped residue
    // (`restrictedcitizenship` splits at the head
    // standalone, label position whole).
    for stem in CATEGORY_EXACT_LABELS {
        if seg.starts_with(stem) && stem.len() < seg.len() {
            starts.push((stem.len(), true));
            ends.push(stem.len());
        }
    }
    // Ordinary compound head carrying a credential
    // fragment (`keyboardcitizenship`,
    // `tokenringcitizenship`, `secretmenucitizenship`)
    // splits at the head standalone, label position
    // whole, exactly like a category head.
    for stem in ["keyboard", "tokenring", "secretmenu"] {
        if seg.starts_with(stem) && stem.len() < seg.len() {
            starts.push((stem.len(), true));
            ends.push(stem.len());
        }
    }
    if let Some((head_end, topic)) = unknown_head_compound(seg) {
        if !topic {
            ends.push(head_end);
        }
        starts.push((head_end, true));
    }
    // Digit label head (`oauth2` in
    // `oauth2citizenship`, `2fa` in `2facitizenship`,
    // `pkcs12` in `pkcs12citizenship`) split
    // standalone, label position whole; a digit
    // prefix inside the digit run (`pkcs1` in
    // `pkcs12info`, `fips14` in `fips140info`) or
    // carrying a fragment residue (`pkcs12c` in
    // `pkcs12citizenship`) is head material, never
    // the split point, and a topic residue sequence
    // behind the digit head (`oauth2info`,
    // `pkcs12info` glued to a tail) keeps the
    // compound label whole.
    if digit_auth_compound_label(seg) {
        // Boundary ends only, judged in one pass
        // however long the digit tail or however many
        // digit/topic segments repeat: an alphanumeric
        // prefix carrying a letter and ending in a
        // digit is a digit compound whole, and only
        // an algorithm spelling stands ordinary, so
        // no prefix is re-judged whole per boundary.
        let bytes = seg.as_bytes();
        let mut alpha_seen = false;
        for end in 2..seg.len() {
            alpha_seen |= bytes[end - 2].is_ascii_alphabetic();
            if !alpha_seen || !bytes[end - 1].is_ascii_digit() || !bytes[end].is_ascii_alphabetic()
            {
                continue;
            }
            let prefix = &seg[..end];
            let algorithm_candidate = DIGIT_ALGORITHM_STEMS.iter().any(|stem| {
                prefix.starts_with(stem)
                    || prefix
                        .trim_start_matches(|c: char| c.is_ascii_digit())
                        .starts_with(stem)
            });
            if !algorithm_candidate || digit_auth_compound_label(prefix) {
                ends.push(end);
                starts.push((end, true));
            }
        }
    }
    // Ordinary topic/boundary/device head carrying a
    // residue sequence.
    if !identity_only {
        for head in RESIDUE_MORPHEMES
            .iter()
            .chain(ORDINARY_HEADS.iter())
            .chain(DEVICE_ROLE_STEMS.iter())
        {
            if seg.starts_with(head) && head.len() < seg.len() {
                starts.push((head.len(), true));
            }
        }
    }
    ends.extend(residue_sequence_ends_from(seg, &starts));
    ends.retain(|&end| end > 0 && end < seg.len());
    ends.sort_unstable();
    ends.dedup();
    ends
}

/// Shared foundation key category for a spaced label the
/// supplement key set does not carry (`api`, `private`,
/// `refresh`, `code`, `clientid`, `mfa`): the foundation
/// engine itself judges the assignment spelling, so the
/// spaced spelling arms exactly where its assignment
/// twin arms and ordinary labels stand (`device
/// correcthorse`, `colleague correcthorse`). Bounded:
/// only a short label segment and the passphrase
/// follower are judged, once per token pair.
pub(crate) fn foundation_label_category(seg: &str, follower: &str) -> bool {
    // A metadata or ordinary compound label
    // (`operatorsid`, `generalhobby`) never arms its
    // follower, whatever key spelling its plural
    // form buries, like the singular twin; the
    // foundation generic assignment judgement must
    // not override the pinned compound boundary.
    if seg.len() > 32
        || follower.len() > 64
        || metadata_agent_compound(seg)
        || ordinary_compound_label(seg)
        || ordinary_exact_word(seg)
        || digit_algorithm_compound_label(seg)
    {
        return false;
    }
    let judged = crabby_redact::redact(&format!("{seg}={follower}"));
    !judged.contains(follower) && (judged.contains("[redacted]") || judged.contains("<redacted>"))
}

/// A label segment in any shared category: supplement
/// key, identity label, or foundation key. The same
/// category arms a spaced follower, a joined tail
/// (`login=correcthorse`, `login%20correcthorse`,
/// `api:correcthorse` in userinfo), a path segment
/// behind it (`/login/correcthorse`) and a property
/// key, whatever joiner spelling carries it; ordinary
/// labels (`device`, `colleague`, `theme`) never arm.
fn label_segment_category(seg: &str, tail: &str) -> bool {
    bare_key_segment(seg) || identity_label_segment(seg) || foundation_label_category(seg, tail)
}

/// A label segment directly joined to an alphabetic
/// passphrase tail segment, by category: the segment
/// before the tail, or the concatenated label segments
/// before it (`client-id=correcthorse` judges as
/// `clientid`, `db-login=correcthorse` as `dblogin`),
/// bounded so a separator flood stays linear. Benign
/// assignments keep standing (`monkey=banana`,
/// `theme=dark`, `host=server`, `login=menu`).
fn label_tail_pair(segs: &[String]) -> bool {
    // Identifier phrase whole (`MAC Address`,
    // `Hardware UUID`, `Bluetooth Address`,
    // `Provisioning UDID`) stands exact like its
    // joined compound twin; an identity label
    // follower (`email address`,
    // `employee handbook`) still arms.
    if segs.len() >= 2
        && matches!(
            segs.last().map(String::as_str),
            Some(
                "address"
                    | "uuid"
                    | "guid"
                    | "udid"
                    | "imei"
                    | "meid"
                    | "esn"
                    | "mac"
                    | "path"
                    | "id"
                    | "number"
            )
        )
        && identifier_compound_label(&segs.concat())
    {
        return false;
    }
    // Concatenated compound label judged at the first
    // and last passphrase tail only, however long its
    // residue sequence runs
    // (`operator-info-info-...-correcthorse` judges
    // exactly like `operatorinfo=correcthorse`), so a
    // separator flood stays linear.
    let passphrase: Vec<usize> = segs
        .iter()
        .enumerate()
        .filter(|(idx, tail)| {
            *idx > 0 && alphabetic_passphrase_follower(std::slice::from_ref(tail))
        })
        .map(|(idx, _)| idx)
        .collect();
    for (order, &idx) in passphrase.iter().enumerate() {
        let tail = &segs[idx];
        if label_segment_category(&segs[idx - 1], tail) {
            return true;
        }
        if order == 0 || order + 1 == passphrase.len() {
            let label: String = segs[..idx].concat();
            if label_segment_category(&label, tail) {
                return true;
            }
        }
    }
    false
}

/// A glued label-plus-tail segment
/// (`passwordcorrecthorse`, `logincorrecthorse`,
/// `apicorrecthorse`, `passwordhunter2`,
/// `password123456`, `passwordabc123`,
/// `passwordcorrecthorse2`): the label prefix judges
/// by the same shared category as its joined/spaced
/// twin (`password=correcthorse`,
/// `password hunter2`, `password-hunter2`), so the
/// display sink is never weaker than the foundation
/// judgement it routes through, which masks the tail
/// of the key spellings. The tail judges by the same
/// category whatever shape it takes: an alphabetic
/// passphrase, a mixed digit-bearing generic value,
/// or a long digit-only tail. A short digit suffix
/// is version/model material, not a tail
/// (`password2024`, `sha256`, `rsa2048`, `oauth2`
/// stand exact), and a benign glued compound whose
/// remainder carries digits arms fail-closed,
/// pinned as a conflict (`keyboard123`,
/// `tokenring123`, `loginpage123`). Returns the
/// label length in characters. The longest exact
/// label prefix decides (`usernamecorrecthorse`
/// keeps `username`, not `user`; `passphrase` and
/// `passwordmenu` are whole label/topic compounds,
/// never `pass` glued to a generic residue, and
/// `emailaddress` is an identity label compound,
/// never `email` glued to a tail): a remainder that
/// is prose, metadata residue or too short stands
/// exact (`secretmenu`, `tokenring`, `keyboard`,
/// `secretary`, `loginpage`, `accountsettings`,
/// `logininfo`), a credential remainder masks.
/// Bounded: one alphanumeric segment inside the
/// callers' scan window, exact label prefixes of at
/// most 16 characters, a compound label prefix
/// however long its residue sequence runs, foundation
/// judgement only when no exact label prefix decides.
pub(crate) fn glued_label_tail_split(seg: &str) -> Option<usize> {
    if seg.len() < 8
        || !seg.chars().all(|c| c.is_ascii_alphanumeric())
        || !seg.chars().any(|c| c.is_ascii_alphabetic())
    {
        return None;
    }
    // Memoised per segment: a flood repeating one
    // token judges it once, however many sinks ask.
    // Bounded cache, cleared whole at the cap, so a
    // distinct-segment flood stays linear too.
    thread_local! {
        static GLUED_CACHE: std::cell::RefCell<std::collections::HashMap<String, Option<usize>>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(cached) = GLUED_CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = glued_label_tail_split_uncached(seg);
    GLUED_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

fn glued_label_tail_split_uncached(seg: &str) -> Option<usize> {
    // A topic compound label whole is a label, never
    // a label glued to its residue
    // (`employeeprofile correcthorse` arms the
    // follower, it does not mask `profile`;
    // `secretarygeneral`, `generalnotes`,
    // `recoveryinfo` and `studentid` stand exact).
    // A category compound whose residue is itself a
    // credential tail (`operatorcitizenship` alone,
    // `secretarycitizenship` alone) still splits at
    // its head standalone; in label position the
    // same segment is the compound label whole and
    // arms its follower, benign twins exact.
    if seg.chars().all(|c| c.is_ascii_alphabetic()) && topic_compound_label(seg) {
        return None;
    }
    // A residue-sequence compound carrying a digit
    // suffix (`monkeyinfopage123`,
    // `generalinfobanana123`) stands exact
    // standalone exactly like its undigitised twin,
    // never split at a fragment spelling buried in
    // its head; a bare compound head carrying a
    // digit suffix (`monkey123`, `guidebook123`)
    // keeps its pinned standalone split.
    {
        let alpha_len = seg.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
        if alpha_len > 0
            && alpha_len < seg.len()
            && seg[alpha_len..].bytes().all(|b| b.is_ascii_digit())
            && matches!(
                residue_sequence_compound(&seg[..alpha_len]),
                Some((true, true, _)) | Some((false, true, true))
            )
        {
            return None;
        }
    }
    // Plural compound whole judges exactly like its
    // singular twin (`guidebooks` like `guidebook`,
    // `songbooks` like `songbook`, `notebooks`,
    // `handbooks`, `textbooks`, `cookbooks` alike):
    // a fragment label spelling buried in the
    // singular (`guid` in `guidebook`, `son` in
    // `songbook`) never mangles the plural in any
    // form, and a passphrase follower judges behind
    // the whole plural exactly as behind the
    // singular. Judged by category, never a finite
    // plural spelling list: the singular form
    // (`-s`, `-es`, `-ies` to `-y`) is itself a
    // segment that does not split, so a plural
    // carrying a credential tail whose singular
    // splits (`operatorcorrecthorses`)
    // still splits at its label.
    if seg.chars().all(|c| c.is_ascii_alphabetic()) && seg.len() >= 8 {
        let singular = if let Some(stem) = seg.strip_suffix("ies") {
            Some(format!("{stem}y"))
        } else if let Some(stem) = seg.strip_suffix("es") {
            Some(stem.to_string())
        } else if seg.ends_with('s') && !seg.ends_with("ss") {
            Some(seg[..seg.len() - 1].to_string())
        } else {
            None
        };
        if let Some(singular) = singular {
            if singular.len() >= 4 && glued_label_tail_split(&singular).is_none() {
                return None;
            }
        }
    }
    // Digit topic compound label whole carrying an
    // alphabetic residue (`oauth2info`, `tls13info`,
    // `general2info`, `document2info`, `camera2info`,
    // `report2024info`, `pkcs12info`, `5ginfo`): the
    // label whole standalone and in spaced benign
    // position, never split by a fragment agent
    // spelling inside its head (`gener` in
    // `general2info`, `documen` in `document2info`,
    // `camer` in `camera2info`). A complete identity,
    // credential or agent head glued to a digit
    // credential tail (`password123info`,
    // `operatorhunter2info`, `child2info`,
    // `cert2info`) still splits at its head
    // standalone, label position whole.
    if let Some((kind, true)) = digit_compound(seg) {
        let residue_start = seg
            .bytes()
            .rposition(|b| b.is_ascii_digit())
            .map(|pos| pos + 1)
            .unwrap_or(seg.len());
        if residue_start < seg.len() {
            if kind != DigitCompound::Unknown {
                return None;
            }
            let head_len = seg
                .bytes()
                .position(|b| b.is_ascii_digit())
                .unwrap_or(seg.len());
            let head = &seg[..head_len];
            let complete_identity_head = exact_key_segment(head)
                || credential_stem(head)
                || category_exact_label(head)
                || short_person_exact(head)
                || title_person_exact(head)
                || exact_stem_label(head, IDENTITY_STEMS)
                || exact_stem_label(head, PERSON_STEMS)
                || (agent_suffix(head)
                    && !ordinary_exact_word(head)
                    && !ORDINARY_HEADS.contains(&head)
                    && !DEVICE_ROLE_STEMS.contains(&head));
            if !complete_identity_head {
                return None;
            }
        }
    }
    // An ordinary compound label whole stands exact
    // standalone (`generalhobby`, `generalcorrecthorse`,
    // `pilotcorrecthorse`, `drivercorrecthorse`,
    // `managercitizenship`, `manageruniversity`,
    // `managerorange`, `colleaguecorrecthorse`,
    // `securitycitizenship`, `windowcitizenship`,
    // `bananapage`, `bananamanagement`), never split
    // by a fragment spelling buried in its head
    // (`manage` in `managercitizenship`); a topic
    // compound prefix glued to a credential tail
    // (`generalnotescorrecthorse`) still splits at
    // the topic compound below.
    if seg.chars().all(|c| c.is_ascii_alphabetic())
        && (ordinary_compound_label(seg) || ordinary_exact_word(seg))
        && !compound_label_prefix_ends(seg).iter().any(|&end| {
            end < seg.len()
                && !matches!(
                    &seg[end..],
                    "id" | "ids"
                        | "version"
                        | "versions"
                        | "type"
                        | "types"
                        | "status"
                        | "statuses"
                )
                && topic_compound_label(&seg[..end])
                && ((ordinary_compound_label(&seg[..end]) || metadata_agent_compound(&seg[..end]))
                    && !ordinary_exact_word(&seg[..end]))
        })
    {
        return None;
    }
    // Ordinary exact head carrying a long passphrase
    // residue whole (`monkeybanana`, `kitchenbanana`,
    // `bananacitizenship`, `momentcitizenship`,
    // `kingdombanana`, `countrybanana`) stands exact
    // standalone, never split by a fragment stem
    // buried in the head (`monk` in `monkeybanana`,
    // `king` in `kingdombanana`, `count` in
    // `countrybanana`); label position stands by the
    // same boundary, benign twins exact.
    if seg.chars().all(|c| c.is_ascii_alphabetic())
        && ORDINARY_EXACT_WORDS.iter().any(|head| {
            seg.strip_prefix(head).is_some_and(|residue| {
                matches!(
                    residue,
                    "banana"
                        | "orange"
                        | "citizenship"
                        | "university"
                        | "correcthorse"
                        | "hunter"
                        | "alice"
                        | "plainsecret"
                        | "address"
                        | "handbook"
                )
            })
        })
    {
        return None;
    }
    // Exact label whole (`passphrase`, `certificate`,
    // `authorization`, `password2024` short digit
    // suffix) is never a fragment label glued to its
    // residue (`pass` + `phrase`, `cert` +
    // `ificate`, `auth` + `orization`, `pass` +
    // `word2024`); a compound label whole carrying a
    // credential residue (`operatorcitizenship`,
    // `passwordcorrecthorse`) still splits at its
    // head standalone.
    if exact_key_segment(seg)
        || credential_stem(seg)
        || category_exact_label(seg)
        || exact_stem_label(seg, IDENTITY_STEMS)
        || exact_stem_label(seg, PERSON_STEMS)
        || title_person_exact(seg)
        || short_person_exact(seg)
        || crabby_redact::supplement::SUPPLEMENT_KEYS
            .iter()
            .any(|key| {
                seg.strip_prefix(key).is_some_and(|tail| {
                    !tail.is_empty() && tail.len() < 6 && tail.bytes().all(|b| b.is_ascii_digit())
                })
            })
    {
        return None;
    }
    // Tail category, whatever shape the tail takes:
    // an alphabetic passphrase (`correcthorse`), a
    // mixed digit-bearing generic value (`hunter2`,
    // `abc123`, `correcthorse2`), or a long digit-only
    // tail (`123456`). A short digit suffix stands as
    // version/model material (`2024`, `256`, `2048`).
    let tail_is_credential = |tail: &str| {
        // A long alphanumeric tail is credential
        // material by category in one bounded check:
        // digit, alphabetic and mixed spellings all
        // judge credential past prose-word length, so
        // an entity-spelled long segment never
        // rescans its tail per candidate split.
        if tail.len() > 16 {
            return true;
        }
        if tail.chars().all(|c| c.is_ascii_digit()) {
            return tail.len() >= 6;
        }
        if tail.chars().all(|c| c.is_ascii_alphabetic()) {
            return tail.len() >= 6
                && crabby_redact::supplement::generic_credential_value(tail)
                && !crabby_redact::supplement::PROSE_WORDS.contains(&tail)
                && !matches!(tail, "address" | "handle" | "version" | "versions");
        }
        tail.len() >= 2
            && crabby_redact::supplement::generic_credential_value(tail)
            && !crabby_redact::supplement::PROSE_WORDS.contains(&tail)
    };
    // Longest exact label prefix: supplement key or
    // identity/person stem spelled whole at the
    // segment head, singular or plural (`women`,
    // `people`, `secretaries` split whole, never a
    // fragment), alphabetic label material only.
    let compound_ends = compound_label_prefix_ends(seg);
    // A fragment agent spelling inside a credential
    // tail (`neighbourcor` in `neighbourcorrecthorse`,
    // `operatorcor` in `operatorcorrecthorse`,
    // `operatoror` in `operatororange`,
    // `operatoruniver` in `operatoruniversity`) never
    // decides the split or the standing residue where
    // a shorter exact label head carries the whole
    // tail (`neighbour`, `operator`); where no shorter
    // exact head exists (`educationcor` in
    // `educationcorrecthorse`) the fragment split
    // stands fail-closed. A generic fragment label
    // (`pciadd` in `pciaddress`) is never a foundation
    // label either: discovery labels are exact label,
    // topic compound or bare key material whole.
    let shorter_label = |label_len: usize| {
        // Shorter exact/topic/bare labels are list
        // spellings whole, bounded in length; a
        // longer compound label prefix is already a
        // compound end judged in one pass above.
        // Scanning every prefix of a long segment
        // (an entity-spelled repeated letter carrying
        // a passphrase tail) was quadratic.
        compound_ends
            .iter()
            .any(|&short| short >= 2 && short < label_len && tail_is_credential(&seg[short..]))
            || (2..label_len.min(33)).any(|short| {
                let label = &seg[..short];
                tail_is_credential(&seg[short..])
                    && (exact_label_segment(label)
                        || topic_compound_label(label)
                        || crabby_redact::supplement::supplement_bare_key_word(label))
            })
    };
    let fragment_r = |label: &str, tail: &str| {
        label.ends_with('r') && tail.starts_with('r') && shorter_label(label.len())
    };
    // A short person stem buried in an ordinary or
    // device head spelling (`manufacturer`, `manager`,
    // `manual`) is head material, never a glued label
    // splitting the head whole.
    let short_fragment = |label: &str, tail: &str| {
        short_person_exact(label)
            && (tail.starts_with('u') || ordinary_head_prefix_len(seg) > label.len())
    };
    let exact_prefix = (2..=seg.len().min(16)).rev().find(|&label_len| {
        let label = &seg[..label_len];
        label.chars().all(|c| c.is_ascii_alphabetic())
            && (exact_key_segment(label)
                || credential_stem(label)
                || category_exact_label(label)
                || short_person_exact(label)
                || title_person_exact(label)
                || exact_stem_label(label, IDENTITY_STEMS)
                || exact_stem_label(label, PERSON_STEMS))
            // The menu word is never the irregular
            // plural person stem glued to a tail
            // (`menuhobby` stands ordinary whole,
            // `mencorrecthorse` splits at `men`), and a
            // short person stem buried in an ordinary
            // or device head spelling (`manufacturer`,
            // `manager`, `manual`) never splits the
            // head whole either.
            && !(label == "men" && seg[label_len..].starts_with('u'))
            // Exact stem fragment buried in an ordinary
            // exact head whole (`monk` in
            // `monkeybanana`, `king` in `kingdombanana`,
            // `count` in `countrybanana`, `poet` in
            // `poetrybanana`) is head material, never a
            // glued label splitting the head whole.
            && !ORDINARY_EXACT_WORDS.iter().any(|head| {
                seg.len() > head.len() && seg.starts_with(head) && label_len < head.len()
            })
            && !short_fragment(label, &seg[label_len..])
            && tail_is_credential(&seg[label_len..])
    });
    if let Some(label_len) = exact_prefix {
        let tail = &seg[label_len..];
        // A compound label prefix longer than the exact
        // stem decides over the stem fragment
        // (`secretarygeneralcorrecthorse` keeps
        // `secretarygeneral`, never `secretary` glued
        // to `generalcorrecthorse`), however long its
        // residue sequence runs.
        if let Some(compound_len) = compound_ends
            .iter()
            .copied()
            .filter(|&end| {
                (end > label_len || (end < label_len && label_len - end <= 2))
                    && tail_is_credential(&seg[end..])
            })
            .max_by_key(|&end| {
                if end > label_len {
                    end
                } else {
                    usize::MAX - (label_len - end)
                }
            })
        {
            return Some(compound_len);
        }
        return (!tail.is_empty() && tail_is_credential(tail)).then_some(label_len);
    }
    // Compound label prefix glued to a credential
    // tail (`operatorsinfocorrecthorse`,
    // `studentidcorrecthorse`,
    // `generalnotescorrecthorse`, and the same
    // compound however long its residue sequence
    // runs): the longest compound label prefix
    // decides, the tail masks by tail category.
    if let Some(compound_len) = compound_ends
        .iter()
        .copied()
        .filter(|&end| tail_is_credential(&seg[end..]))
        .max()
    {
        return Some(compound_len);
    }
    // An ordinary compound label whole stands exact
    // standalone (`generalhobby`, `generalcorrecthorse`,
    // `pilotcorrecthorse`, `drivercorrecthorse`,
    // `representativecorrecthorse` like
    // `colleaguecorrecthorse`); a topic compound
    // prefix glued to a credential tail above
    // (`generalnotescorrecthorse`,
    // `pilotnotescorrecthorse`) still splits at the
    // topic compound.
    if seg.chars().all(|c| c.is_ascii_alphabetic()) && ordinary_compound_label(seg) {
        return None;
    }
    // Category compound whose residue is prose, topic
    // or too short stands exact standalone
    // (`operatorhobby`, `operatorprivacy`,
    // `operatoreducation`, `operatorexam`,
    // `operatorquiz`, `operatorxyz`, `spokespersonhobby`,
    // `undersecretaryhobby`); only a credential-shaped
    // residue splits at its head standalone
    // (`operatorcitizenship`, `operatororange`).
    if seg.chars().all(|c| c.is_ascii_alphabetic()) && identity_compound_label(seg) {
        let ordinary_head = ordinary_head_segment(seg);
        let agent_residue_standing = !ordinary_head
            && (5..seg.len()).any(|split| {
                let (agent, residue) = seg.split_at(split);
                agent_suffix(agent)
                    && !(agent.ends_with('r') && shorter_label(split))
                    && residue.len() >= 3
                    && !single_metadata_residue(residue)
                    && !tail_is_credential(residue)
            });
        let stem_residue_standing = SHORT_PERSON_STEMS.iter().any(|stem| {
            seg.strip_prefix(stem)
                .is_some_and(|residue| residue.len() >= 3 && !tail_is_credential(residue))
        }) || IDENTITY_STEMS.iter().chain(PERSON_STEMS.iter()).any(
            |stem| {
                stem_forms(stem).iter().any(|form| {
                    seg.match_indices(form.as_str()).any(|(pos, _)| {
                        let residue = &seg[pos + form.len()..];
                        residue.len() >= 3
                            && !tail_is_credential(residue)
                            && (pos == 0
                                || matches!(*stem, "recovery" | "backup")
                                || !prefix_material(&seg[..pos]))
                    })
                })
            },
        );
        if agent_residue_standing || stem_residue_standing {
            return None;
        }
    }
    // Discovery prefixes keep a credential-length tail:
    // a short digit tail (`password123456`,
    // `passworda1`) is found by the exact label prefix
    // above, while a discovered label must not be a
    // fragment of the tail word itself
    // (`operatorhunter2` splits at `operator`, never
    // `operato` + `rhunter2`).
    let max_label = (seg.len() - 6).min(16);
    // Foundation key label prefix (`api`, `code`,
    // `private`, `clientid` glued to a tail), judged
    // by the foundation engine itself per prefix: the
    // label must judge as a key with a passphrase
    // follower, not merely carry a credential tail
    // (the foundation masks a digit tail behind any
    // generic label, so the tail alone proves nothing
    // about the label). Memoised above, so a repeated
    // flood token pays the scan once.
    if let Some(label_len) = (2..=max_label).rev().find(|&label_len| {
        let (label, tail) = seg.split_at(label_len);
        label.chars().all(|c| c.is_ascii_alphabetic())
            && tail_is_credential(tail)
            // A fragment compound spelling (`operatorcitiz`
            // in `operatorcitizenship`, `operatorp` in
            // `operatorprivacy`) is never the foundation
            // label; the head category decides the split
            // (`operator[redacted]`), benign compound
            // twins exact. A topic compound label
            // (`information`) still judges by foundation.
            && !(identity_compound_label(label) && !topic_compound_label(label))
            && (exact_label_segment(label)
                || topic_compound_label(label)
                || crabby_redact::supplement::supplement_bare_key_word(label))
            && !fragment_r(label, tail)
            && !short_fragment(label, tail)
            && foundation_label_category(label, "correcthorse")
    }) {
        return Some(label_len);
    }
    // Compound label prefix (`dbpassword`, `totp`,
    // `plainsecret`, `operator` glued to a tail),
    // unless the whole segment is itself the label. An
    // identity candidate whose final letter repeats as
    // the tail's first letter is a fragment of the
    // tail word, not a label (`colleaguecorrecthorse`
    // never splits `colleaguecor` + `recthorse`); a
    // genuine role label glued to such a fragment tail
    // stands, pinned as the fragment boundary.
    let candidate = (2..=max_label).rev().find(|&label_len| {
        let (label, tail) = seg.split_at(label_len);
        label.chars().all(|c| c.is_ascii_alphabetic())
            && tail_is_credential(tail)
            && (crabby_redact::supplement::supplement_bare_key_word(label)
                || (identity_label_segment(label)
                    && exact_label_segment(label)
                    // A fragment compound prefix alone
                    // (`abcdefgh` in an alphabetic
                    // sequence) is sequence material,
                    // never a discovered glued label;
                    // the fragment label whole judges
                    // in label position instead.
                    && !fragment_compound_label(label)
                    && !fragment_r(label, tail)
                    && !short_fragment(label, tail)
                    && !(compound_label_category(label)
                        && !topic_compound_label(label)
                        && (2..label_len).any(|short| {
                            (exact_label_segment(&seg[..short])
                                || topic_compound_label(&seg[..short])
                                || credential_compound_label(&seg[..short]))
                                && tail_is_credential(&seg[short..])
                        }))))
    });
    // Digit topic label whole (`pkcs12`, `soc2`,
    // `hunter2`, `windows11`, `password2024`,
    // `sha256`) stands exact standalone, never a
    // label glued to its digit residue; a completed
    // label glued to a digit credential tail
    // (`plainsecrethunter2`, `operatorhunter2`,
    // `passwordhunter2`, `bananahunter2`) still
    // splits at its label above.
    if candidate.is_none() && digit_compound(seg).is_some_and(|(_, topic)| topic) {
        return None;
    }
    if candidate.is_some()
        && seg.chars().all(|c| c.is_ascii_alphabetic())
        && (exact_key_segment(seg) || foundation_label_category(seg, "correcthorse"))
    {
        return None;
    }
    candidate
}

fn glued_label_tail_segment(seg: &str) -> bool {
    glued_label_tail_split(seg).is_some()
}

/// Glued digit-bearing credential tail segment
/// (`passwordhunter2`, `operatorhunter2info`,
/// `plainsecrethunter2`, `passwordcorrecthorse2`):
/// the tail masks even before a benign spaced
/// follower, exactly like its standalone twin
/// (`passwordhunter2 menu` keeps `password`, masks
/// the tail), never label-whole exact. A digit
/// residue label (`tls13secret`, `oauth2key`,
/// `kerberos5key`), a digit suffix of any length
/// behind a topic/device head (`headset1`,
/// `headset123`, `tokenring10`, `tokenring123`,
/// `secretmenu123`, `keyboard123`), an ordinary
/// compound carrying a digit suffix of any length
/// whole (`monkey10`, `monkey123`, `monkey2024`,
/// `secretary100`, `cookiecutter123`, `keyhole123`,
/// `masterkey123`, `monkeybanana123`), and the same
/// compound carrying a digit-plus-residue tail
/// (`cookiecutter1info`, `author10info`,
/// `monkey123info`) are label material whole in
/// label position, benign twins exact, exactly like
/// their assignment and colon twins; the standalone
/// segment still splits at its buried fragment. The
/// ordinary compound judges by category, never a
/// finite digit-tail spelling or digit-count list:
/// the alphabetic whole is a compound/topic/exact
/// label and does not end in a passphrase tail
/// spelling (`passwordhunter2`, `operatorhunter2`,
/// `passwordcorrecthorse2`, `operatorhunter2info`
/// still split).
fn glued_digit_tail_segment(seg: &str) -> bool {
    // Memoised per segment, bounded cache, like the
    // glued split it judges from.
    thread_local! {
        static GLUED_DIGIT_CACHE: std::cell::RefCell<std::collections::HashMap<String, bool>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    if let Some(cached) = GLUED_DIGIT_CACHE.with(|cache| cache.borrow().get(seg).copied()) {
        return cached;
    }
    let judged = glued_digit_tail_segment_uncached(seg);
    GLUED_DIGIT_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if cache.len() >= 8192 {
            cache.clear();
        }
        cache.insert(seg.to_string(), judged);
    });
    judged
}

fn glued_digit_tail_segment_uncached(seg: &str) -> bool {
    let Some(split) = glued_label_tail_split(seg) else {
        return false;
    };
    let tail = &seg[split..];
    if !tail.bytes().any(|b| b.is_ascii_digit())
        || tail.bytes().next().is_some_and(|b| b.is_ascii_digit())
    {
        return false;
    }
    let alpha_len = tail.bytes().take_while(|b| b.is_ascii_alphabetic()).count();
    let alpha = &tail[..alpha_len];
    let rest = &tail[alpha_len..];
    if rest.bytes().all(|b| b.is_ascii_digit()) {
        // Topic/device word plus a digit suffix of
        // any length is label material (`ring10`,
        // `ring123`, `menu123`, `set123`,
        // `board123`); a credential word plus any
        // digit suffix (`hunter2`, `correcthorse2`)
        // is a glued credential tail.
        // Ordinary compound whole plus a digit
        // suffix of any length (`monkey10`,
        // `monkey123`, `monkey2024`, `secretary100`,
        // `secretarial123`, `cookiecutter123`,
        // `userland123`, `passerby123`,
        // `authorship123`, `secretive123`,
        // `tokenism123`, `keyhole123`, `masterkey123`,
        // `passkey123`, `guidebook123`, `songbook123`,
        // `keystone123`, `passage123`, `passport123`,
        // `author123`, and the next ordinary
        // neighbour alike) is label material whole
        // in label position, benign follower exact,
        // exactly like its assignment/colon twins
        // and its undigitised spaced twin; a buried
        // fragment stem (`monk`, `secret`, `cook`,
        // `son`, `auth`) never mangles the benign
        // spaced label, whatever the digit count.
        // Judged by category: the segment whole is
        // a compound label category and does not
        // end in a passphrase tail spelling, so a
        // completed label glued to a digit
        // credential tail (`passwordhunter2`,
        // `operatorhunter2`, `secretaryhunter2`,
        // `passwordcorrecthorse2`) still splits.
        let alpha_whole = &seg[..seg.len() - rest.len()];
        // A passphrase tail word inside the alphabetic
        // whole (`monkeyhunter123`, `monkeyalice123`,
        // `guidebookhunter123`) is compound segment
        // material whole where the glued split is a
        // fragment spelling buried in the head
        // (`monk`, `guid`), benign spaced label exact
        // like its assignment twin; a completed label
        // glued at the tail-word boundary
        // (`passwordhunter123`, `operatorhunter2`)
        // still splits at its label.
        let fragment_split = ["hunter", "correcthorse", "plainsecret", "alice"]
            .iter()
            .find(|tail_word| alpha_whole.ends_with(**tail_word))
            .is_none_or(|tail_word| {
                // A digit suffix of any length, single
                // digit included (`monkeyalice1`,
                // `monkeyhunter1`), behind the compound
                // whole is label material exactly like
                // its two- and three-digit twins; only
                // the exact credential tail spelling
                // `hunter2` (`monkeyhunter2`) still
                // splits at the buried fragment.
                !(*tail_word == "hunter" && rest == "2")
                    && split < alpha_whole.len() - tail_word.len()
            });
        let ordinary_digit_whole = alpha_whole
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphabetic())
            && fragment_split
            && compound_label_category(seg);
        return !(ordinary_digit_whole
            || benign_topic_follower(alpha)
            || RESIDUE_MORPHEMES.contains(&alpha)
            || ORDINARY_HEADS.contains(&alpha)
            || DEVICE_ROLE_STEMS.contains(&alpha)
            || matches!(alpha, "set" | "board" | "ring" | "menu" | "phone"));
    }
    // Digit-plus-residue compound whole
    // (`cookiecutter1info`, `cookiecutter10info`,
    // `author1info`, `author10info`,
    // `monkey123info`, `secretary123info`, and the
    // next ordinary neighbour alike), through
    // repeated digit/topic segments however they
    // compose (`cookiecutter1info1`,
    // `cookiecutter123info456`,
    // `secretary1info1info`, `password1info1info`,
    // `secret1info1info`), is label material whole
    // in label position, benign follower exact,
    // exactly like its assignment and colon twins
    // and its undigitised compound twin
    // (`cookiecutterinfo`, `authorinfo`); a buried
    // fragment stem never mangles the benign spaced
    // label. Judged by category in one pass: the
    // segment whole is a compound label category
    // and the alphabetic head before the first digit
    // run does not end in a passphrase tail
    // spelling, so a completed label glued to a
    // digit credential tail carrying a residue
    // (`operatorhunter2info`, `passwordhunter2info`,
    // `plainsecrethunter2info`) still splits.
    let digit_at = seg.bytes().position(|b| b.is_ascii_digit());
    if let Some(digit_at) = digit_at {
        let head = &seg[..digit_at];
        let has_residue = seg[digit_at..].bytes().any(|b| b.is_ascii_alphabetic());
        let digit_run = seg[digit_at..]
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        // Fragment split inside the head carrying a
        // passphrase segment (`monkeyhunter123info`)
        // judges whole like its digit-suffix twin; a
        // completed label at the tail-word boundary
        // (`operatorhunter2info`) still splits.
        let fragment_split = ["hunter", "correcthorse", "plainsecret", "alice"]
            .iter()
            .find(|tail_word| head.ends_with(**tail_word))
            .is_none_or(|tail_word| {
                // Single-digit run included, exactly
                // like the digit-suffix twin above; only
                // the exact `hunter2` tail spelling
                // still splits.
                !(*tail_word == "hunter"
                    && digit_run == 1
                    && seg.as_bytes().get(digit_at) == Some(&b'2'))
                    && split < head.len() - tail_word.len()
            });
        if has_residue
            && !head.is_empty()
            && head.bytes().all(|b| b.is_ascii_alphabetic())
            && fragment_split
            && compound_label_category(seg)
        {
            return false;
        }
    }
    true
}

/// Push a glued segment with its tail masked and its
/// label spelling preserved, whatever script spells
/// the label (`password[redacted]`, fullwidth label
/// twin alike).
fn push_glued_masked(out: &mut String, part: &str, label_chars: usize) {
    let label_end = part
        .char_indices()
        .nth(label_chars)
        .map(|(at, _)| at)
        .unwrap_or(part.len());
    out.push_str(&part[..label_end]);
    out.push_str("[redacted]");
}

fn key_segment(token: &str) -> bool {
    folded_segments(token)
        .iter()
        .any(|seg| bare_key_segment(seg))
}

/// Identity shapes (UUID, IP, MAC, email, filesystem
/// path) the local stage either placeholderises or
/// leaves exact. The shape alone must never shield key
/// or credential material inside it
/// (`bindpw@plainsecret`, `/bindpw/plainsecret`): shape
/// tokens gate whenever they carry such material, and
/// stand exact only when they are ordinary
/// (`user@example.com`, `/home/user/today`).
fn local_shape_token(token: &str) -> bool {
    local_shape_token_segs(token, &folded_segments(token))
}

fn local_shape_token_segs(token: &str, segs: &[String]) -> bool {
    let core = token.trim_matches(|c: char| {
        matches!(
            c,
            ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`'
        )
    });
    if core.starts_with("\\\\")
        || core.starts_with("~/")
        || core.starts_with('/')
        || (core.len() >= 3
            && core.as_bytes()[1] == b':'
            && matches!(core.as_bytes()[2], b'\\' | b'/'))
    {
        return true;
    }
    if core.len() == 36
        && core.chars().filter(|c| *c == '-').count() == 4
        && core.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return true;
    }
    if core.contains('@') && !core.contains("://") {
        return true;
    }
    // IP / MAC: every segment short hex/numeric.
    segs.len() >= 3
        && segs
            .iter()
            .all(|seg| seg.len() <= 4 && seg.chars().all(|c| c.is_ascii_hexdigit()))
        && core
            .chars()
            .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '-'))
}

fn exact_key_segment(seg: &str) -> bool {
    crabby_redact::supplement::SUPPLEMENT_KEYS.contains(&seg)
}

/// A label piece whose last segment is an exact supplement
/// key and whose earlier segments are ordinary
/// (`bindpw`, `db-bindpw`): it arms the segment behind a
/// path separator. A completed credential compound
/// (`plainsecret`, `menu-plainsecret`) and a topic compound
/// (`secret-menu`) do not.
fn label_piece(piece: &str) -> bool {
    let segs = folded_segments(piece);
    segs.last().is_some_and(|seg| exact_key_segment(seg))
        && segs[..segs.len() - 1]
            .iter()
            .all(|seg| exact_key_segment(seg) || !credential_segment(seg))
}

/// Valid email domain run in a token: `(at, domain
/// start, domain end)` byte spans. The domain run ends
/// at a query/fragment/path/list neighbour, so a benign
/// neighbour behind a valid domain stands with it
/// (`user@example.com?y=2`, `user@example.com/today`)
/// exactly like the bare email, while a tail with no
/// valid domain (`colleague@correcthorse?y=2`) still
/// masks and restores its neighbour.
fn email_domain_run(token: &str) -> Option<(usize, usize, usize)> {
    let at = token.find('@')?;
    let local = token[..at].trim_start_matches(|c: char| {
        matches!(
            c,
            ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | '`'
        )
    });
    if local.is_empty() || local.contains('@') {
        return None;
    }
    let start = at + 1;
    let end = token[start..]
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.')))
        .map(|rel| start + rel)
        .unwrap_or(token.len());
    let domain = &token[start..end];
    if domain.contains('.')
        && !domain.starts_with(['.', '-'])
        && !domain.ends_with(['.', '-'])
        && !domain.contains("..")
        && domain
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
    {
        Some((at, start, end))
    } else {
        None
    }
}

fn valid_email_domain(token: &str) -> bool {
    email_domain_run(token).is_some()
}

/// Key or credential material inside a shape token, by
/// category: a supplement key segment anywhere
/// (`bindpw@...`, `/bindpw/...`, `.../plainsecret`), or a
/// credential tail joined by `@` with no valid email
/// domain behind it (`colleague@hunter2`). A generic
/// digit-bearing segment alone is ordinary filename /
/// username material in a path or valid email
/// (`/var/log/app2024.log`, `user2024@example.com`) and
/// does not gate the shape on its own.
/// Byte spans of planted/local `[redacted]` markers in
/// a token: the marker segment itself is never masked
/// again (`bindpw@[redacted]` stands, never
/// `bindpw@[[redacted]]`), while a tail behind the
/// marker arms by category.
fn marker_spans(token: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = token[from..].find("[redacted]") {
        let start = from + rel;
        spans.push((start, start + "[redacted]".len()));
        from = start + "[redacted]".len();
    }
    spans
}

fn shape_material_segs(token: &str, segs: &[String]) -> bool {
    if segs.iter().any(|seg| bare_key_segment(seg)) {
        return true;
    }
    // Identity/foundation label joined to a passphrase
    // tail inside a shape (`/login/correcthorse`):
    // material like its key-label twin, while an
    // ordinary path segment behind an identity word
    // stands (`/home/user/today`).
    if label_tail_pair(segs) {
        return true;
    }
    // Glued label-plus-tail segment inside a shape
    // (`/passwordcorrecthorse`,
    // `passwordcorrecthorse@example.com`): material
    // like its joined twin, benign domain/path
    // neighbours exact.
    if segs.iter().any(|seg| glued_label_tail_segment(seg)) {
        return true;
    }
    token.contains('@')
        && !valid_email_domain(token)
        && segs.iter().any(|seg| {
            (credential_segment(seg) && !seg.chars().all(|c| c.is_ascii_hexdigit()))
                || alphabetic_tail_segment(seg)
        })
}

/// Judge a shape token segment by segment: credential
/// segments mask, an exact key segment arms the segment
/// behind a path separator (`/bindpw/today`), and every
/// ordinary segment and delimiter stands exact, so
/// every sink (display, export, audit, search) agrees
/// that no credential survives while benign emails and
/// paths are byte-exact.
fn shape_token_judged(token: &str) -> String {
    let segs = folded_segments(token);
    let has_exact_key = segs.iter().any(|seg| exact_key_segment(seg));
    let has_identity = segs.iter().any(|seg| identity_label_segment(seg));
    let spans = marker_spans(token);
    let domain_run = email_domain_run(token);
    let valid_email = domain_run.is_some();
    let at_joined = token.contains('@') && !valid_email;
    let at_pos = token.find('@');
    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    let mut pos = 0usize;
    let mut arm_next = false;
    // An identity/foundation label arming a passphrase
    // path component (`/login/correct-horse`) masks the
    // whole component, not only its first segment.
    let mut arm_component = false;
    let mut prev_folded: Option<String> = None;
    let mut prev_joiner: Option<char> = None;
    while !rest.is_empty() {
        let seg_len = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '?'))
            .unwrap_or(rest.len());
        let seg = &rest[..seg_len];
        // A valid email domain segment stands exact
        // (`password@example.com`); an alphabetic tail
        // in the local part behind a key segment, or
        // joined by `@` with no valid domain
        // (`colleague@correcthorse`), arms like its
        // digit-bearing twin.
        let in_domain = domain_run.is_some_and(|(at, _, end)| pos > at && pos < end);
        let after_at = at_pos.is_some_and(|at| pos > at);
        let in_marker = spans.iter().any(|&(start, end)| pos >= start && pos < end);
        // `?` is a segment boundary inside the run
        // (`bindpw@plainsecret?y=2` masks the credential
        // segment, the query neighbour stands exact),
        // while the whole run still judges as one segment
        // when no part does (`hunter?2`).
        let part_mask = |part: &str, armed: bool| {
            let part_folded = crabby_redact::supplement::folded_text(part);
            // Compound label segment in label position
            // (`/operatorcitizenship/correcthorse`,
            // `operatorcitizenship@example.com`,
            // `/generalhobby/menu`): the label whole
            // stands exact, the following segment
            // judges by head category; a final compound
            // segment standalone still splits at its
            // head (`/operatorcitizenship`).
            // Glued digit credential tail in email
            // local part (`passwordhunter2@example.com`,
            // `operatorhunter2@example.com`) splits at
            // its head; an alphabetic passphrase tail
            // label whole (`passwordcorrecthorse@`,
            // `operatorcitizenship@`) stands exact.
            let label_position = (compound_label_category(&part_folded)
                || ordinary_label_whole(&part_folded)
                || bare_key_segment(&part_folded)
                || exact_label_segment(&part_folded))
                && !glued_digit_tail_segment(&part_folded)
                && (token[pos + seg_len..].chars().any(|c| c.is_alphanumeric())
                    || (seg.len() > part.len() && seg.contains('?')))
                && match (&prev_folded, prev_joiner) {
                    (None, _) => true,
                    // Path segment label whole before a
                    // benign segment (`/tls13secret/page`,
                    // `/menu/oauth2key/page`,
                    // `/pcidsskey/page`), exactly like
                    // its topic-residue twin
                    // (`/tls13info/page`); a key-armed
                    // segment still masks whole below.
                    (Some(_), Some('/' | '\\')) => true,
                    (Some(prev), Some(joiner)) => {
                        matches!(joiner, '-' | '_' | '.')
                            && (ordinary_compound_label(prev)
                                || metadata_agent_compound(prev)
                                || (exact_label_segment(prev)
                                    && !identity_label_segment(prev)
                                    && !exact_key_segment(prev)))
                    }
                    _ => false,
                };
            // Label material stands exact only in label
            // position (first segment, or a segment
            // before a following segment); the same
            // spelling in final tail position behind a
            // key/badge/@ joiner masks like its
            // passphrase twin (`colleague@today`,
            // `bindpw-today`), benign short neighbours
            // exact either way.
            let label_material =
                pos == 0 || token[pos + seg_len..].chars().any(|c| c.is_alphanumeric());
            !part.is_empty()
                && !in_marker
                && (armed
                    || (!label_position
                        && ((!in_domain
                        && credential_segment(&part_folded)
                        // A wildcard-only segment is foreign
                        // prose material (a Japanese device
                        // name folds to `?????`), not a
                        // credential segment, unless armed
                        // above by a key path segment.
                        && !part_folded.chars().all(|c| c == '?')
                        && !exact_key_segment(&part_folded)
                        && !part_folded.chars().all(|c| c.is_ascii_hexdigit())
                        && (bare_key_segment(&part_folded)
                            || has_exact_key
                            || at_joined))
                            || (!in_domain
                                && alphabetic_tail_segment(&part_folded)
                                && !exact_key_segment(&part_folded)
                                && !(label_material
                                    && (exact_label_segment(&part_folded)
                                        || ordinary_label_segment(&part_folded)
                                        || topic_compound_label(&part_folded)
                                        || metadata_agent_compound(&part_folded)
                                        || ordinary_compound_label(&part_folded)))
                                && (has_exact_key
                                    || (at_joined && after_at)
                                    || arm_component
                                    || (has_identity
                                        && alphabetic_passphrase_follower(
                                            std::slice::from_ref(&part_folded),
                                        ))))
                            || (!in_domain && glued_label_tail_segment(&part_folded)))))
        };
        let parts: Vec<&str> = seg.split('?').collect();
        let masks: Vec<bool> = parts
            .iter()
            .enumerate()
            .map(|(idx, part)| part_mask(part, arm_next && idx == 0))
            .collect();
        if !seg.is_empty() && !masks.iter().any(|mask| *mask) && part_mask(seg, false) {
            out.push_str("[redacted]");
        } else {
            for (idx, part) in parts.iter().enumerate() {
                if idx > 0 {
                    out.push('?');
                }
                if masks[idx] {
                    // A glued label-plus-tail segment
                    // keeps its label, masks its tail
                    // (`/password[redacted]`).
                    let part_folded = crabby_redact::supplement::folded_text(part);
                    match glued_label_tail_split(&part_folded) {
                        Some(label_chars) if !in_domain => {
                            push_glued_masked(&mut out, part, label_chars)
                        }
                        _ => out.push_str("[redacted]"),
                    }
                } else {
                    out.push_str(part);
                }
            }
        }
        rest = &rest[seg_len..];
        pos += seg_len;
        if let Some(delim) = rest.chars().next() {
            pos += delim.len_utf8();
            // Only a path separator behind an exact key
            // segment arms the next segment outright; an
            // identity/foundation label arms a passphrase
            // component behind it (`/login/correcthorse`),
            // while `@`, `-` and other joiners keep
            // topic/identity neighbours exact
            // (`password@example.com`, `/secret-menu`,
            // `/home/user/today`).
            let last = parts.last().copied().unwrap_or("");
            let last_folded = crabby_redact::supplement::folded_text(last);
            let path_delim = matches!(delim, '/' | '\\');
            let next_run = &rest[delim.len_utf8()..];
            let next_len = next_run
                .find(|c: char| !(c.is_alphanumeric() || c == '?'))
                .unwrap_or(next_run.len());
            let next_folded = crabby_redact::supplement::folded_text(&next_run[..next_len]);
            let identity_arm = path_delim
                && alphabetic_passphrase_follower(std::slice::from_ref(&next_folded))
                && label_segment_category(&last_folded, &next_folded);
            arm_next = path_delim && (exact_key_segment(&last_folded) || identity_arm);
            if path_delim {
                arm_component = identity_arm && !exact_key_segment(&last_folded);
            }
            if !last_folded.is_empty() {
                prev_folded = Some(last_folded);
            }
            prev_joiner = Some(delim);
            out.push(delim);
            rest = &rest[delim.len_utf8()..];
        }
    }
    out
}

/// Does this single token carry material the shared
/// supplement judgement must see? Ordinary prose,
/// assignments and paths stand exact through the local
/// stage alone; only key-carrying, marker-carrying,
/// auth, URL and joined-credential tokens gate.
fn gated_token(token: &str) -> bool {
    let folded = crabby_redact::supplement::folded_text(token);
    let segs = segments_of_folded(&folded);
    gated_folded(token, &folded, &segs)
}

/// Gate judgement on an already-folded token, so the
/// shared pass folds each token exactly once.
fn gated_folded(token: &str, folded: &str, segs: &[String]) -> bool {
    let alignment = alignment_judged(token, folded);
    gated_aligned(token, folded, segs, alignment.as_ref())
}

/// Gate judgement with the token's alignment judgement
/// already computed once by the caller, so an encoded
/// flood token is aligned a single time per sink pass.
fn gated_aligned(token: &str, folded: &str, segs: &[String], alignment: Option<&String>) -> bool {
    // Encoded/compat joiner spelling (`colleague%40...`,
    // fullwidth `@`, `colleague&#64;...`): the folded
    // spelling alone cannot judge it, because the plain
    // joiner twin may be a benign identifier/assignment
    // joiner (`colleague-correcthorse`,
    // `monkey=banana`) while the obfuscated spelling is
    // badge material. Alignment gates it, benign encoded
    // neighbours included, so the shared judgement
    // returns them byte-exact instead of mangling them
    // (`user%40example.com`); a nested spelling the
    // alignment cannot reproduce gates on its folded
    // tail segment, fail-closed.
    if alignment.is_some() {
        return true;
    }
    if obfuscated_fallback_tail(segs) && obfuscation_material(token) {
        return true;
    }
    // Device-id tokens (`win:USB\\VID_05AC\\[redacted]`,
    // serial already needle-masked) are owned by the local
    // win/needle stage; the shared pass must not collapse
    // the id structure. A key segment inside still gates.
    if folded.starts_with("win:") && !segs.iter().any(|seg| bare_key_segment(seg)) {
        return false;
    }
    if folded.contains("[redacted]") {
        return true;
    }
    if folded.contains("://") {
        return true;
    }
    if local_shape_token_segs(token, segs) {
        return shape_material_segs(token, segs);
    }
    // Exact credential stem standalone (`passkey`,
    // `vault`) is a label exact, like `password`.
    if segs.len() == 1 && credential_stem(&segs[0]) && folded == segs[0] {
        return false;
    }
    // Exact credential stem label with a benign
    // assignment value (`passkey=menu`, `vault=menu`)
    // stands label-whole through the local stage,
    // exactly like its exact supplement-key twin
    // (`password=menu`); the shared home judges the
    // `pass` prefix glued and would mask the label.
    // A passphrase or credential value still gates.
    if segs.len() == 2
        && credential_stem(&segs[0])
        && !exact_key_segment(&segs[0])
        && segs[1].bytes().all(|b| b.is_ascii_lowercase())
        && !alphabetic_passphrase_follower(std::slice::from_ref(&segs[1]))
        && !credential_segment(&segs[1])
        && (folded == format!("{}={}", segs[0], segs[1])
            || folded == format!("{}:{}", segs[0], segs[1]))
    {
        return false;
    }
    if segs.iter().any(|seg| bare_key_segment(seg)) {
        return true;
    }
    // A standalone identity compound whose residue is
    // credential material (`plainsecret`, `dbsecret`,
    // `clearsecret`, `bananacitizenship`,
    // `operatorcitizenship`) gates whole; in label
    // position the same segment is the compound label
    // whole, benign twins exact.
    if segs.len() == 1
        && folded == segs[0]
        && identity_compound_label(&segs[0])
        && !topic_compound_label(&segs[0])
    {
        return true;
    }
    // Glued label-plus-passphrase-tail segment
    // (`passwordcorrecthorse`, `logincorrecthorse`):
    // gates like its joined/spaced twin, benign glued
    // compounds standing by tail value judgement.
    if segs.iter().any(|seg| glued_label_tail_segment(seg)) {
        return true;
    }
    // Joined credential tail: a joiner between segments
    // and a credential segment among them
    // (`colleague#plainsecret`, `colleague\menu\hunter2`,
    // `menu=hunter2`). A bare prose word never gates.
    if segs.len() >= 2 && segs.iter().any(|seg| credential_segment(seg)) {
        return true;
    }
    // Label joined to an alphabetic passphrase tail by
    // any joiner spelling (`login=correcthorse`,
    // `login:correcthorse`, `login%20correcthorse`,
    // `api=correcthorse`): the assignment/encoded twin
    // of the spaced form arms exactly where the spaced
    // form arms, and ordinary assignments stand
    // (`monkey=banana`, `theme=dark`, `login=menu`).
    if segs.len() >= 2 && label_tail_pair(segs) {
        return true;
    }
    // Badge-joined alphabetic tail (`colleague#correcthorse`):
    // a badge joiner (not an identifier, path, assignment,
    // query or list joiner, so `monkey=banana`,
    // `colleague-correcthorse` and `/home/user/today`
    // never gate) joining an alphabetic credential tail
    // gates for the shared judgement, exactly like its
    // digit-bearing twin.
    segs.len() >= 2 && segs.iter().any(|seg| alphabetic_tail_segment(seg)) && badge_joiner(folded)
}

/// A badge joiner glyph in folded spelling: any
/// non-alphanumeric material that is not an identifier,
/// path, assignment, query, list or userinfo joiner.
/// An alphabetic tail behind badge material arms like
/// its digit-bearing twin (`colleague+correcthorse`
/// like `colleague+hunter2`), whatever glyph spells it.
fn badge_joiner(folded: &str) -> bool {
    folded.chars().any(badge_char)
}

fn badge_char(c: char) -> bool {
    !c.is_alphanumeric()
        && !c.is_whitespace()
        && !matches!(
            c,
            '=' | ':' | '/' | '@' | '?' | '&' | ';' | ',' | '|' | '-' | '_' | '.'
        )
}

/// Encoded-spelling judgement, span-aware.
///
/// The folded spelling of a token loses *how* a joiner
/// was spelled: `colleague@correcthorse` and
/// `colleague%40correcthorse` fold alike, but the plain
/// `@` token is a shape token judged segment by segment
/// while the encoded spelling is not, so the alphabetic
/// tail stood whole behind every encoded, entity,
/// escape, fullwidth or Unicode-dash joiner spelling
/// (`%40`, `&#64;`, `&commat;`, `\u0040`, fullwidth
/// `@`, `%2D`, fullwidth/U+2010 hyphen) even though its
/// plain, digit-bearing and `plainsecret` twins mask.
/// An obfuscated joiner spelling is badge material by
/// category, whatever glyph it spells: the segment
/// behind it judges exactly like a badge-joined tail,
/// and a benign segment behind it (`user%40example.com`
/// valid domain, `secret%2Dmenu`, `theme%3Ddark`,
/// `api%2Ffoo%2Fbar`) stands byte-exact, joiner spelling
/// preserved. The same alignment judges an encoded
/// letter inside a segment (`colleague%63orrecthorse`)
/// and a label whose tail joiner is encoded
/// (`login%3Dcorrecthorse` like `login=correcthorse`
/// like `login correcthorse`).
///
/// Alignment is one left-to-right scan decoding each
/// spelling once (percent, entity, backslash escape,
/// nested introducers included, so double-encoded
/// `%2540` and `&amp;#64;` judge as the `@` they spell)
/// and folding each plain character once; it is used
/// only when the folded units reproduce the shared
/// folded spelling exactly, otherwise the caller falls
/// back to segment masking. Bounded by the callers'
/// 8192-char scan window, linear in the token.
struct AlignUnit {
    start: usize,
    end: usize,
    folded: String,
    encoded: bool,
    obfuscated_joiner: bool,
    segment: bool,
}

fn hex_digit(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

/// Percent spelling at the head of `rest`: `%HH`, or a
/// percent-encoded UTF-8 sequence (`%EF%BC%A0`).
fn percent_spelling_at(rest: &str) -> Option<(char, usize)> {
    let bytes = rest.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'%' {
        return None;
    }
    let byte_at = |at: usize| -> Option<u8> {
        if bytes.get(at) != Some(&b'%') {
            return None;
        }
        let hi = hex_digit(*bytes.get(at + 1)?)?;
        let lo = hex_digit(*bytes.get(at + 2)?)?;
        Some((hi * 16 + lo) as u8)
    };
    let first = byte_at(0)?;
    if first < 0x80 {
        return Some((char::from(first), 3));
    }
    let mut buf = [0u8; 4];
    buf[0] = first;
    for n in 2..=4usize {
        buf[n - 1] = byte_at(3 * (n - 1))?;
        if let Ok(text) = std::str::from_utf8(&buf[..n]) {
            let mut chars = text.chars();
            if let (Some(c), None) = (chars.next(), chars.next()) {
                return Some((c, 3 * n));
            }
        }
    }
    None
}

/// Entity body after the `&`: `#64;`, `#x40;`, `commat;`.
/// A named entity judges as the shared fold spells it,
/// so no local entity table can drift from the shared
/// home; an unknown name folds to a separator there and
/// judges as one here, fail-closed. A numeric entity
/// judges by category whether or not the terminating
/// semicolon is present, like the HTML spelling
/// (`&#64correcthorse` spells the `@` joiner its
/// terminated twin spells, `user&#64example.com`
/// stands exact like `user@example.com`); the legacy
/// semicolon-less named form is judged in
/// `encoded_spelling_at` through the shared home.
fn entity_body_at(rest: &str) -> Option<(char, usize)> {
    let bytes = rest.as_bytes();
    if bytes.first() == Some(&b'#') {
        let (digits, radix, start) = if matches!(bytes.get(1), Some(b'x' | b'X')) {
            (bytes.get(2..)?, 16, 2)
        } else {
            (bytes.get(1..)?, 10, 1)
        };
        let mut value: u32 = 0;
        let mut count = 0usize;
        for &b in digits {
            let Some(digit) = hex_digit(b).filter(|d| *d < radix) else {
                break;
            };
            // Leading zeros and an over-range value are
            // boundary material, never a spelling that
            // expires the judgement; the digit run is
            // consumed whole, bounded, so a digit flood
            // stays linear.
            value = value
                .checked_mul(radix)
                .and_then(|v| v.checked_add(digit))
                .unwrap_or(0x11_0000);
            count += 1;
            if count > 32 {
                return None;
            }
        }
        if count == 0 {
            return None;
        }
        let semi = usize::from(bytes.get(start + count) == Some(&b';'));
        let c = char::from_u32(value).unwrap_or(' ');
        return Some((c, start + count + semi));
    }
    let name_len = rest
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric())
        .count();
    if name_len < 2
        || !rest.as_bytes()[0].is_ascii_alphabetic()
        || bytes.get(name_len) != Some(&b';')
    {
        return None;
    }
    let spelling = &rest[..name_len + 1];
    let folded = crabby_redact::supplement::folded_text(&format!("&{spelling}"));
    let mut chars = folded.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => Some((c, name_len + 1)),
        _ => None,
    }
}

/// Escape body after the backslash: `u0040`, `u{40}`,
/// `x40`.
fn escape_body_at(rest: &str) -> Option<(char, usize)> {
    let bytes = rest.as_bytes();
    let (start, count) = match bytes.first() {
        Some(b'u') if bytes.get(1) == Some(&b'{') => {
            let hex_len = bytes[2..]
                .iter()
                .take_while(|b| hex_digit(**b).is_some())
                .count();
            if hex_len == 0 || hex_len > 6 || bytes.get(2 + hex_len) != Some(&b'}') {
                return None;
            }
            let value = bytes[2..2 + hex_len]
                .iter()
                .fold(0u32, |acc, b| acc * 16 + hex_digit(*b).unwrap_or(0));
            return char::from_u32(value).map(|c| (c, 2 + hex_len + 1));
        }
        Some(b'u') => (1, 4),
        Some(b'x') => (1, 2),
        _ => return None,
    };
    let digits = bytes.get(start..start + count)?;
    if digits.iter().any(|b| hex_digit(*b).is_none()) {
        return None;
    }
    let value = digits
        .iter()
        .fold(0u32, |acc, b| acc * 16 + hex_digit(*b).unwrap_or(0));
    char::from_u32(value).map(|c| (c, start + count))
}

/// One encoded spelling at the head of `rest`, nested
/// introducers decoded through (`%2540`, `&amp;#64;`,
/// `&#37;40` all spell `@`): each nesting layer
/// consumes raw characters, so the scan stays linear
/// however deep the spelling nests.
fn encoded_spelling_at(rest: &str) -> Option<(char, usize)> {
    let bytes = rest.as_bytes();
    let (mut c, mut consumed) = match bytes.first() {
        Some(b'%') => percent_spelling_at(rest)?,
        Some(b'&') => match entity_body_at(&rest[1..]) {
            Some((c, n)) => (c, n + 1),
            // Legacy semicolon-less named entity
            // (`&commatcorrecthorse`, `&hyphencorrecthorse`,
            // `&equalscorrecthorse`, `&ampcorrecthorse`,
            // `&solcorrecthorse`): the joiner judges by
            // category whether or not the terminating
            // semicolon is present, through the shared
            // home's legacy table, so no local entity
            // list can drift. Only known names decode;
            // an unknown `&word` stays decoration plus
            // the word itself (`fish&chips` exact), and
            // the benign twin stands exact
            // (`user&commatexample.com`).
            None => {
                let (c, consumed) = crabby_redact::supplement::legacy_named_entity_at(rest)?;
                if rest[consumed..].starts_with(';') {
                    return None;
                }
                (c, consumed)
            }
        },
        Some(b'\\') => {
            let (c, n) = escape_body_at(&rest[1..])?;
            (c, n + 1)
        }
        _ => return None,
    };
    loop {
        let tail = &rest[consumed..];
        let next = match c {
            '%' => {
                let tail_bytes = tail.as_bytes();
                if tail_bytes.len() >= 2 {
                    match (hex_digit(tail_bytes[0]), hex_digit(tail_bytes[1])) {
                        (Some(hi), Some(lo)) if hi * 16 + lo < 0x80 => {
                            Some((char::from((hi * 16 + lo) as u8), 2))
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            }
            '&' => entity_body_at(tail),
            '\\' => escape_body_at(tail),
            _ => None,
        };
        match next {
            Some((nc, n)) => {
                c = nc;
                consumed += n;
            }
            None => break,
        }
    }
    Some((c, consumed))
}

/// Folded spelling of one decoded/plain character,
/// shared-home spelling.
fn folded_char(c: char) -> String {
    if c.is_ascii() && !c.is_control() {
        c.to_ascii_lowercase().to_string()
    } else {
        crabby_redact::supplement::folded_text(&c.to_string())
    }
}

fn unit_is_segment(folded: &str) -> bool {
    !folded.is_empty()
        && folded
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '?')
}

/// Segment material by category for one alignment
/// unit: a plain `?` is a query boundary, not segment
/// material (`...correcthorse?y=2` restores its
/// neighbour), and a compat/encoded spelling of a
/// joiner glyph is joiner material whatever glyph it
/// spells — the fullwidth question mark
/// (`colleague？correcthorse`) judges exactly like
/// its encoded/entity/small-form twins
/// (`colleague%3Fcorrecthorse`, `colleague&#63;...`,
/// `colleague&quest;...`), never folded into the
/// query-boundary exemption by a glyph list. A
/// non-ASCII letter folding to the wildcard `?` stays
/// segment material.
fn unit_segment_material(decoded: char, folded: &str, encoded: bool, plain_ascii: bool) -> bool {
    unit_is_segment(folded)
        && !(folded == "?" && (encoded || plain_ascii || !decoded.is_alphanumeric()))
}

/// Does this token carry encoded/compat joiner material
/// at all? One scan, no allocation beyond the fold of
/// each non-ASCII character.
fn obfuscation_material(token: &str) -> bool {
    let mut pos = 0usize;
    while pos < token.len() {
        let rest = &token[pos..];
        if encoded_spelling_at(rest).is_some() {
            return true;
        }
        let c = rest.chars().next().unwrap_or('\0');
        if !c.is_ascii() && !unit_segment_material(c, &folded_char(c), false, false) {
            return true;
        }
        pos += c.len_utf8();
    }
    false
}

/// A folded credential/alphabetic segment an obfuscated
/// spelling could be shielding, for the fallback when
/// alignment cannot reproduce the shared fold (a nested
/// spelling whose body is itself encoded,
/// `%26%2364%3B`): gate and segment-mask fail-closed.
fn obfuscated_fallback_tail(segs: &[String]) -> bool {
    segs.iter().any(|seg| {
        (alphabetic_tail_segment(seg) || credential_segment(seg)) && !exact_key_segment(seg)
    })
}

/// Benign folded email (`user@example.com`, query or
/// path neighbour behind the domain included) whose
/// local part carries no credential segment: an encoded
/// spelling of it stands exact however deep the
/// encoding nests.
fn benign_folded_email(folded: &str) -> bool {
    let Some((at, _, domain_end)) = email_domain_run(folded) else {
        return false;
    };
    let remainder = &folded[domain_end..];
    !remainder.contains('@')
        && !segments_of_folded(remainder)
            .iter()
            .any(|seg| credential_segment(seg) && !exact_key_segment(seg))
        && !segments_of_folded(&folded[..at])
            .iter()
            .any(|seg| credential_segment(seg) && !exact_key_segment(seg))
}

/// Span-aware judgement of a token carrying encoded or
/// compat joiner material; `None` when the token
/// carries none, or the alignment cannot reproduce the
/// shared folded spelling (caller falls back).
fn alignment_judged(token: &str, folded: &str) -> Option<String> {
    // Fast path: plain ASCII with no spelling marker.
    if token.is_ascii() && !token.contains(['%', '&', '\\']) {
        return None;
    }
    let mut units: Vec<AlignUnit> = Vec::new();
    let mut decoded_token = String::with_capacity(token.len());
    let mut pos = 0usize;
    while pos < token.len() {
        let rest = &token[pos..];
        let (decoded, folded_unit, consumed, encoded, plain_ascii) =
            if let Some((c, consumed)) = encoded_spelling_at(rest) {
                (c, folded_char(c), consumed, true, false)
            } else {
                let c = rest.chars().next().unwrap_or('\0');
                (c, folded_char(c), c.len_utf8(), false, c.is_ascii())
            };
        decoded_token.push(decoded);
        let segment = unit_segment_material(decoded, &folded_unit, encoded, plain_ascii);
        let obfuscated_joiner = (encoded || !plain_ascii) && !segment;
        units.push(AlignUnit {
            start: pos,
            end: pos + consumed,
            folded: folded_unit,
            encoded,
            obfuscated_joiner,
            segment,
        });
        pos += consumed;
    }
    if !units.iter().any(|u| u.encoded || u.obfuscated_joiner) {
        return None;
    }
    let aligned: String = units.iter().map(|u| u.folded.as_str()).collect();
    // The shared fold decodes some spellings one layer
    // shallower than the alignment (`&#37;40` folds to
    // `%40`, alignment spells the `@` it encodes), and
    // the legacy semicolon-less named entity
    // (`&commatcorrecthorse`) decodes only in the
    // alignment, so either spelling of the same
    // judgement aligns: the folded token, its refold,
    // or the fold of the decoded spelling.
    if aligned != folded
        && aligned != crabby_redact::supplement::folded_text(folded)
        && aligned != crabby_redact::supplement::folded_text(&decoded_token)
    {
        return None;
    }
    // Segments: maximal segment-material unit runs. A
    // combining/format unit folds empty/sentinel and
    // breaks the segment, so a tail behind it judges as
    // a joined tail even though the folded spelling
    // merges the word (`colleague` + U+0301 +
    // `correcthorse`).
    struct AlignSeg {
        start: usize,
        end: usize,
        folded: String,
        first_unit: usize,
        last_unit: usize,
        encoded_start: Option<usize>,
    }
    let mut segs: Vec<AlignSeg> = Vec::new();
    for (idx, unit) in units.iter().enumerate() {
        if !unit.segment {
            continue;
        }
        match segs.last_mut() {
            Some(seg) if seg.end == unit.start => {
                seg.end = unit.end;
                seg.last_unit = idx;
                seg.folded.push_str(&unit.folded);
                if unit.encoded && seg.encoded_start.is_none() {
                    seg.encoded_start = Some(unit.start);
                }
            }
            _ => segs.push(AlignSeg {
                start: unit.start,
                end: unit.end,
                folded: unit.folded.clone(),
                first_unit: idx,
                last_unit: idx,
                encoded_start: unit.encoded.then_some(unit.start),
            }),
        }
    }
    // Joiner material before each segment, by category:
    // folded spelling, obfuscated spelling present,
    // badge glyph present, `@` present.
    struct Joiner {
        folded: String,
        obfuscated: bool,
        badge: bool,
        at: bool,
    }
    let joiners: Vec<Joiner> = segs
        .iter()
        .enumerate()
        .map(|(idx, seg)| {
            let from = if idx == 0 {
                0
            } else {
                segs[idx - 1].last_unit + 1
            };
            let material = &units[from..seg.first_unit];
            Joiner {
                folded: material.iter().map(|u| u.folded.as_str()).collect(),
                obfuscated: material.iter().any(|u| u.obfuscated_joiner),
                badge: material
                    .iter()
                    .flat_map(|u| u.folded.chars())
                    .any(badge_char),
                at: material.iter().any(|u| u.folded.contains('@')),
            }
        })
        .collect();
    // Valid email domain runs behind an `@` joiner,
    // whatever spelling carries it and whatever benign
    // query/fragment/path neighbour follows the domain:
    // domain segments stand exact
    // (`user%40example.com`, `user＠example.com?y=2`),
    // a credential local segment still masks
    // (`plainsecret%40example.com`).
    let mut domain = vec![false; segs.len()];
    for idx in 0..segs.len() {
        if !joiners[idx].at {
            continue;
        }
        let mut end = idx;
        let mut dotted = false;
        while end + 1 < segs.len() && matches!(joiners[end + 1].folded.as_str(), "." | "-") {
            dotted |= joiners[end + 1].folded == ".";
            end += 1;
        }
        let last = &segs[end].folded;
        if dotted
            && last.len() >= 2
            && last.chars().all(|c| c.is_ascii_alphabetic())
            && segs[idx..=end]
                .iter()
                .all(|seg| seg.folded.chars().all(|c| c.is_ascii_alphanumeric()))
        {
            for slot in &mut domain[idx..=end] {
                *slot = true;
            }
        }
    }
    let mut masks: Vec<(usize, usize)> = Vec::new();
    let mut prev_masked = false;
    let mut marker_before = false;
    let mut prefix = String::new();
    let mut prefix_too_long = false;
    for (idx, seg) in segs.iter().enumerate() {
        let is_marker = seg.folded == "redacted"
            && token[..seg.start].ends_with('[')
            && token[seg.end..].starts_with(']');
        if is_marker {
            marker_before = true;
            prev_masked = false;
        } else if domain[idx] {
            prev_masked = false;
        } else {
            let tail = alphabetic_tail_segment(&seg.folded);
            let cred = credential_segment(&seg.folded);
            let passphrase = alphabetic_passphrase_follower(std::slice::from_ref(&seg.folded));
            let exact_key = exact_key_segment(&seg.folded);
            // A compound tail behind a masked segment
            // (`colleague%40correct-horse`) masks whole;
            // a topic continuation (`...-menu`) stands.
            let continuation = prev_masked
                && matches!(joiners[idx].folded.as_str(), "-" | "_" | ".")
                && (tail || cred || passphrase);
            // Badge material alone does not arm the
            // first segment: leading placement punctuation
            // (`(colleague%40correcthorse)`) decorates the
            // label segment, it does not join a tail to
            // it. An obfuscated/`@` joiner with no label
            // segment (`%40correcthorse`) still arms.
            let joiner_context = joiners[idx].obfuscated
                || (joiners[idx].badge && idx > 0)
                || joiners[idx].at
                || marker_before
                || continuation;
            // Label category judges only when the joiner
            // spelling has not already armed the tail, so
            // an encoded-joiner flood never re-judges the
            // label through the foundation engine per token.
            let label_context = !joiner_context
                && idx > 0
                && passphrase
                && (label_segment_category(&segs[idx - 1].folded, &seg.folded)
                    || (!prefix_too_long && label_segment_category(&prefix, &seg.folded)));
            let context = joiner_context || label_context;
            // Wildcard-letter tail (`correct?orse`, a
            // non-ASCII letter the fold cannot pin)
            // behind an obfuscated/badge/marker joiner
            // masks like its alphabetic twin.
            let wildcard_tail = seg.folded.len() >= 4 && seg.folded.contains('?');
            // Compound label segment in label position
            // (`operatorcitizenship%3Dcorrecthorse`,
            // `generalhobby%3Dmenu`,
            // `recoveryinfo%40example.com`): the label
            // whole stands exact, the following segment
            // judges by joiner/head category; a final
            // compound segment standalone still judges
            // as a glued tail.
            let label_position = idx == 0
                && idx + 1 < segs.len()
                && (topic_compound_label(&seg.folded)
                    || ordinary_compound_label(&seg.folded)
                    || ordinary_label_whole(&seg.folded)
                    || metadata_agent_compound(&seg.folded)
                    || identity_compound_label(&seg.folded)
                    || exact_label_segment(&seg.folded))
                && (!credential_segment(&seg.folded)
                    || digit_unknown_compound_label(&seg.folded)
                    || topic_compound_label(&seg.folded)
                    // Credential/digit residue label whole
                    // before a spaced, assignment, path,
                    // list or identifier neighbour
                    // (`tls13secret%20page`,
                    // `oauth2key%3Dmenu`,
                    // `pcidsskey%2Fpage`): the encoded
                    // label judges whole exactly like
                    // its literal spaced/assignment twin,
                    // benign neighbour exact, a
                    // passphrase neighbour masking behind
                    // the preserved label. A badge or
                    // userinfo joiner still arms/masks
                    // by its own category.
                    || (joiners[idx + 1].folded.chars().all(|c| {
                        matches!(
                            c,
                            ' ' | '=' | ':' | '/' | '-' | '_' | '.' | ',' | ';' | '|'
                        )
                    }) && (!glued_digit_tail_segment(&seg.folded)
                        || joiners[idx + 1]
                            .folded
                            .chars()
                            .all(|c| matches!(c, '=' | ':')))))
                && (!glued_digit_tail_segment(&seg.folded)
                    || joiners[idx + 1]
                        .folded
                        .chars()
                        .all(|c| matches!(c, '=' | ':')))
                && !(joiners[idx + 1].at
                    && domain[idx + 1]
                    && identity_compound_label(&seg.folded)
                    && !topic_compound_label(&seg.folded));
            if !label_position
                && ((cred && !exact_key)
                    || (idx == 0
                        && idx + 1 < segs.len()
                        && joiners[idx + 1].at
                        && domain[idx + 1]
                        && identity_compound_label(&seg.folded)
                        && !topic_compound_label(&seg.folded))
                    || ((tail || wildcard_tail) && context && !exact_key)
                    || glued_label_tail_segment(&seg.folded))
            {
                // Glued digit credential tail masks
                // only its tail, label kept
                // (`passwordhunter2%20page` like its
                // literal spaced twin); a completed
                // credential compound masks whole.
                if glued_digit_tail_segment(&seg.folded) {
                    if let Some(split) = glued_label_tail_split(&seg.folded) {
                        masks.push((seg.start + split, seg.end));
                    } else {
                        masks.push((seg.start, seg.end));
                    }
                } else {
                    masks.push((seg.start, seg.end));
                }
                prev_masked = true;
            } else if let Some(encoded_start) = seg.encoded_start {
                // Encoded letter inside a segment
                // (`colleague%63orrecthorse`): the tail
                // from the encoded spelling masks, unless
                // the segment is the label for the next
                // segment (`log%69n=correcthorse` keeps
                // its label, masks its tail above) or an
                // ordinary compound label whole judged
                // exactly like its plain twin
                // (`guidebooks` entity-spelled stands
                // whole, benign and passphrase alike).
                let labels_next = segs.get(idx + 1).is_some_and(|next| {
                    label_segment_category(&seg.folded, &next.folded)
                        || identity_label_segment(&seg.folded)
                });
                if (tail || cred)
                    && !exact_key
                    && !labels_next
                    && !ordinary_label_whole(&seg.folded)
                {
                    masks.push((encoded_start, seg.end));
                    prev_masked = true;
                } else {
                    prev_masked = false;
                }
            } else {
                prev_masked = false;
            }
        }
        if !prefix_too_long {
            if prefix.len() + seg.folded.len() <= 32 {
                prefix.push_str(&seg.folded);
            } else {
                prefix_too_long = true;
            }
        }
    }
    let mut out = String::with_capacity(token.len());
    let mut pos = 0usize;
    for (start, end) in masks {
        out.push_str(&token[pos..start]);
        out.push_str("[redacted]");
        pos = end;
    }
    out.push_str(&token[pos..]);
    Some(out)
}

/// A token ending in joiner material awaiting its tail
/// (`colleague%40 correcthorse`, `colleague＠
/// correcthorse`, `colleague@ correcthorse`,
/// `monkey%3D banana`): the spaced follower judges like
/// the joined tail, benign topic followers standing by
/// value judgement (`secret%2D menu`, `user%40
/// example.com`). A plain identifier/assignment joiner
/// (`colleague- correcthorse`, `colleague=
/// correcthorse`) is not badge material and does not
/// arm a generic label's follower.
/// Folded name segments spelling a trailing chain of
/// unterminated legacy named entities
/// (`colleague&commat`, `login&equals`,
/// `colleague&commat&equals`): joiner material by
/// category whether or not the terminating semicolon
/// is present, exactly like the terminated, numeric,
/// percent and literal twins (`colleague&commat;`,
/// `colleague&#64`, `colleague%40`, `colleague@`).
/// The name segments are joiner spelling, never a
/// credential tail segment shielding the follower.
/// One left-to-right scan, linear in the token; an
/// unknown `&word` (`fish&chips`, `colleague&menu`)
/// is decoration plus the word itself.
fn trailing_legacy_joiner_segs(token: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut pos = 0usize;
    while pos < token.len() {
        let rest = &token[pos..];
        if rest.starts_with('&') {
            if let Some((decoded, consumed)) =
                crabby_redact::supplement::legacy_named_entity_at(rest)
            {
                if !rest[consumed..].starts_with(';')
                    && !unit_segment_material(decoded, &folded_char(decoded), true, false)
                {
                    names.push(rest[1..consumed].to_ascii_lowercase());
                    pos += consumed;
                    continue;
                }
            }
        }
        names.clear();
        if let Some((_, consumed)) = encoded_spelling_at(rest) {
            pos += consumed;
        } else {
            pos += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    names
}

fn trailing_joiner_arm(token: &str, folded: &str) -> bool {
    let Some(last) = folded.chars().last() else {
        return false;
    };
    if last.is_ascii_alphanumeric() {
        // A spaced unterminated legacy named-entity
        // joiner (`colleague&commat correcthorse`,
        // `login&equals correcthorse`) arms its
        // follower like its terminated/numeric/percent/
        // literal twins, even though the folded
        // spelling ends in the entity name; a benign
        // follower stands by value judgement
        // (`colleague&commat menu`).
        return !trailing_legacy_joiner_segs(token).is_empty();
    }
    if last == '@' || badge_char(last) {
        return true;
    }
    if token.is_ascii() && !token.contains(['%', '&', '\\']) {
        // A plain trailing `?` is a query boundary and
        // does not arm its follower; an encoded/compat
        // spelling of it (`colleague%3F correcthorse`,
        // `colleague？ correcthorse`) is joiner material
        // like every other encoded joiner spelling.
        return false;
    }
    // Encoded/compat spelling of an identifier,
    // assignment, path or list joiner at the token tail
    // (`%2D`, `%3D`, fullwidth hyphen, fullwidth
    // question mark): scan units once, the last unit
    // decides.
    let mut pos = 0usize;
    let mut trailing = false;
    while pos < token.len() {
        let rest = &token[pos..];
        if let Some((c, consumed)) = encoded_spelling_at(rest) {
            trailing = !unit_segment_material(c, &folded_char(c), true, false);
            pos += consumed;
        } else {
            let c = rest.chars().next().unwrap_or('\0');
            trailing = !c.is_ascii() && !unit_segment_material(c, &folded_char(c), false, false);
            pos += c.len_utf8();
        }
    }
    trailing
}

/// Byte index of the delimiter starting a benign list
/// tail behind a gated token (`bindpw-plainsecret,y=2`
/// keeps `y=2` exact): the earliest delimiter whose item
/// is an ordinary assignment and whose whole remaining
/// tail carries no credential segment, so benign
/// neighbours re-attach verbatim however many there are.
/// Each list item is judged exactly once, in one pass:
/// recursing on the head for every ordinary item (and
/// re-folding the whole remaining head each time) was
/// quadratic on a benign-tailed token
/// (`bindpw-plainsecret` + `,y=2` repeated), in every
/// sink.
fn ordinary_tail_split(token: &str) -> Option<usize> {
    let delims: Vec<usize> = token
        .char_indices()
        .filter(|(_, c)| matches!(c, ',' | '|' | '&' | ';' | '?' | '#'))
        .map(|(at, _)| at)
        .collect();
    if delims.is_empty() {
        return None;
    }
    // Per item: (ordinary assignment head, carries a
    // credential segment anywhere in the item).
    let mut items: Vec<(bool, bool)> = Vec::with_capacity(delims.len());
    for (idx, &at) in delims.iter().enumerate() {
        let end = delims.get(idx + 1).copied().unwrap_or(token.len());
        let item = &token[at + 1..end];
        let item_segs = folded_segments(item);
        // A benign query/fragment neighbour behind a
        // credential (`bindpw-plainsecret?y=2`,
        // `bindpw-plainsecret#y=2`,
        // `bindpw-plainsecret?today`) restores exact like
        // its `@` and list twins: an ordinary assignment
        // item, or a short/prose query/fragment item,
        // whose whole remaining tail carries no
        // credential or passphrase segment. A credential
        // query/fragment item (`#correcthorse`) is not
        // ordinary and masks with the head.
        let ordinary = item.split_once('=').is_some_and(|(name, value)| {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                && !key_segment(name)
                && !folded_segments(value).iter().any(|seg| {
                    credential_segment(seg) || alphabetic_passphrase_follower(&[seg.clone()])
                })
        }) || (matches!(token[at..].chars().next(), Some('?' | '#'))
            && item_segs.len() == 1
            && !alphabetic_passphrase_follower(&item_segs));
        // Benign assignment label segment
        // (`pkcs12=menu`, `hunter2=menu`,
        // `windows11=menu` behind a credential) is
        // label material whole, never a credential
        // segment eating the benign neighbour; a
        // credential value behind it still masks.
        let cred_any = item_segs.iter().enumerate().any(|(idx, seg)| {
            !(idx == 0 && ordinary && item.contains(['=', ':']))
                && (credential_segment(seg)
                    || alphabetic_passphrase_follower(&[seg.clone()])
                    || glued_label_tail_segment(seg))
        });
        items.push((ordinary, cred_any));
    }
    let mut tail_cred_free = true;
    let mut split = None;
    for (idx, &(ordinary, cred_any)) in items.iter().enumerate().rev() {
        tail_cred_free &= !cred_any;
        if tail_cred_free && ordinary {
            split = Some(delims[idx]);
        }
    }
    split
}

/// Judge a gated token: a benign list tail re-attaches
/// verbatim behind the judged credential prefix, judged
/// once however long the tail is.
fn shared_token(token: &str) -> String {
    let folded = crabby_redact::supplement::folded_text(token);
    let alignment = alignment_judged(token, &folded);
    shared_token_aligned(token, &folded, alignment.as_ref())
}

fn shared_token_aligned(token: &str, folded: &str, alignment: Option<&String>) -> String {
    // Benign follower behind an exact or compound
    // label (`passphrase=menu`, `kinginfo=menu`,
    // `moment=menu`, `sha256=menu`) stands exact like
    // its spaced twin in every sink; a credential
    // follower still masks.
    {
        let token_segs = segments_of_folded(folded);
        if token_segs.len() >= 2
            && folded.contains(['=', ':'])
            && benign_topic_follower(token_segs.last().unwrap())
            && !credential_segment(token_segs.last().unwrap())
            && (exact_label_segment(&token_segs[0])
                || compound_label_category(&token_segs[0])
                || ordinary_label_whole(&token_segs[0])
                || ordinary_exact_word(&token_segs[0]))
            && !token_segs[1..token_segs.len() - 1].iter().any(|seg| {
                credential_segment(seg)
                    || alphabetic_tail_segment(seg)
                    || glued_label_tail_segment(seg)
            })
        {
            return token.to_string();
        }
    }
    // Encoded/compat joiner spelling judges span-aware
    // first, preserving the joiner spelling and benign
    // neighbours (`colleague%40[redacted]?y=2`,
    // `user%40example.com` exact); a nested spelling the
    // alignment cannot reproduce segment-masks
    // fail-closed, benign folded email excepted.
    // A benign email whose `@` is itself encoded in a
    // nested spelling (`user%26%2364%3Bexample.com`)
    // stands exact like its plain twin; a credential
    // local part or tail behind the domain does not.
    // Only a folded spelling still carrying an encoded
    // layer can be a nested benign email; a plain folded
    // email already judged exact by alignment above.
    if folded.contains(['%', '&', '\\'])
        && obfuscation_material(token)
        && (benign_folded_email(folded)
            || benign_folded_email(&crabby_redact::supplement::folded_text(folded)))
    {
        return token.to_string();
    }
    if let Some(judged) = alignment {
        return judged.clone();
    }
    if obfuscation_material(token) && obfuscated_fallback_tail(&segments_of_folded(folded)) {
        if benign_folded_email(folded) {
            return token.to_string();
        }
        return segment_masked(token);
    }
    if local_shape_token(token) {
        return shape_token_judged(token);
    }
    if let Some(split) = ordinary_tail_split(token) {
        // Label whole before a benign query/fragment/
        // list neighbour (`tls13secret#page`,
        // `oauth2key?page`, `pcidsskey#today`,
        // `operatorcitizenship#page`): the head label
        // judges whole, never standalone-split, benign
        // neighbour exact; a separated credential tail
        // head (`bindpw-plainsecret#y=2`) still judges
        // its tail.
        let head = &token[..split];
        let head_segs = folded_segments(head);
        if head_segs.len() == 1
            && crabby_redact::supplement::folded_text(head)
                .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                == head_segs[0]
            && !glued_digit_tail_segment(&head_segs[0])
            && (compound_label_category(&head_segs[0])
                || ordinary_label_whole(&head_segs[0])
                || bare_key_segment(&head_segs[0])
                || exact_label_segment(&head_segs[0]))
        {
            return token.to_string();
        }
        return format!("{}{}", shared_token_core(&token[..split]), &token[split..]);
    }
    shared_token_core(token)
}

fn shared_token_core(token: &str) -> String {
    // A compound label whole in label position
    // (`operatornameinfo`, `operatorcitizenship=menu`,
    // `operatorhobby=correcthorse`, `operatorsid`,
    // `generalhobby=correcthorse`) is a label, never
    // a label glued
    // to a credential tail: where the shared token
    // stage would mask inside the label itself (a
    // residue spelling arming material behind it, or
    // a key spelling buried in the plural metadata
    // compound), judge the token with a label spelling
    // of the same category the shared stage preserves
    // and restore the original label, so the follower
    // judges exactly like its singular-compound twin:
    // an identity compound arms its passphrase
    // follower, a metadata compound stands with it,
    // benign twins exact, and a credential-shaped
    // follower masks either way by its own category.
    // Label segment of the token (`operatorcitizenship`,
    // `operatorhobby`, `generalhobby`), judged as the
    // compound label whole where a tail, assignment or
    // other joiner material follows it in the token.
    // A standalone category
    // compound whose residue is a credential tail
    // (`operatorcitizenship` alone) is not substituted
    // and still splits at its head; a topic compound
    // whole (`secretarygeneral`, `generalnotes`,
    // `studentid`) stands exact either way.
    let label_len = token
        .find(|c: char| !c.is_alphanumeric())
        .unwrap_or(token.len());
    if label_len > 0 {
        let label = &token[..label_len];
        let folded_label = crabby_redact::supplement::folded_text(label);
        let label_position = label_len < token.len() || topic_compound_label(&folded_label);
        // Label whole in label position whatever
        // residue it carries (`tls13secret#page`,
        // `oauth2key#correcthorse`,
        // `operatorcitizenship#page`,
        // `pcidsskey#correcthorse`): substitute a
        // same-category label the shared stage
        // preserves and restore the original whole,
        // benign neighbour exact, credential follower
        // masking behind the preserved label; the
        // standalone segment still splits at its head.
        let substitute = if !label_position
            || label_len >= token.len()
            || (glued_digit_tail_segment(&folded_label)
                && !matches!(token[label_len..].chars().next(), Some('=' | ':')))
        {
            None
        } else if identity_compound_label(&folded_label) {
            Some("operatorinfo")
        } else if metadata_agent_compound(&folded_label)
            || ordinary_compound_label(&folded_label)
            || ordinary_label_whole(&folded_label)
        {
            Some("menu")
        } else if exact_label_segment(&folded_label) || bare_key_segment(&folded_label) {
            Some("operatorinfo")
        } else {
            None
        };
        if let Some(substitute) = substitute {
            if label != substitute {
                let substituted = format!("{substitute}{}", &token[label_len..]);
                let judged = shared_token_core(&substituted);
                return judged.replacen(substitute, label, 1);
            }
        }
    }
    // The local marker is the shared marker spelling here,
    // and supplement_token mangles it (`[redacted]]`): a
    // marker token with no credential segment beyond the
    // marker stands exact, one carrying material judges
    // segment by segment.
    if token.contains("[redacted]") {
        let rest = token.replace("[redacted]", " ");
        let tail = token
            .split_once("[redacted]")
            .map(|(_, tail)| tail)
            .unwrap_or("");
        if !folded_segments(&rest)
            .iter()
            .any(|seg| credential_segment(seg) && !exact_key_segment(seg))
            && !folded_segments(tail)
                .iter()
                .any(|seg| alphabetic_tail_segment(seg))
        {
            return token.to_string();
        }
        return segment_masked(token);
    }
    let judged = crabby_redact::supplement::supplement_token(token)
        .replace("[redacted]]", "[redacted]")
        .replace("[[redacted]", "[redacted]");
    // A partial shared judgement must not shield a
    // credential or alphabetic passphrase segment it
    // left standing (`bindpw-plainsecret,y=2,plainsecret`
    // judged only the tail value, a label-joined
    // alphabetic tail judged only in part): fall
    // through to segment masking whenever such material
    // remains, label and marker segments excepted.
    let shielded = folded_segments(&judged)
        .iter()
        .enumerate()
        .any(|(idx, seg)| {
            (credential_segment(seg) || alphabetic_tail_segment(seg))
                && !exact_key_segment(seg)
                && (idx > 0 && crabby_redact::supplement::supplement_bare_key_word(seg)
                    || (!exact_label_segment(seg)
                        && !topic_compound_label(seg)
                        && !metadata_agent_compound(seg)
                        && !ordinary_compound_label(seg)))
                && !(seg == "redacted" && judged.contains("[redacted]"))
        });
    if judged != token && !shielded {
        // Benign follower behind an exact or compound
        // label (`passphrase=menu`, `kinginfo=menu`,
        // `moment=menu`) stands exact like its spaced
        // twin; the shared judgement masking the
        // benign follower alone never shields it.
        let token_segs = folded_segments(token);
        if token_segs.len() >= 2
            && token.contains(['=', ':'])
            && benign_topic_follower(token_segs.last().unwrap())
            && !credential_segment(token_segs.last().unwrap())
            && (exact_label_segment(&token_segs[0])
                || compound_label_category(&token_segs[0])
                || ordinary_label_whole(&token_segs[0])
                || ordinary_exact_word(&token_segs[0]))
            && !token_segs[1..token_segs.len() - 1].iter().any(|seg| {
                credential_segment(seg)
                    || alphabetic_tail_segment(seg)
                    || glued_label_tail_segment(seg)
            })
        {
            return token.to_string();
        }
        return judged;
    }
    segment_masked(&judged)
}

/// Mask credential segments themselves, label and benign
/// segments exact: joiner spellings the shared token
/// stage leaves standing (`bindpw/plainsecret`) and
/// credential segments a partial judgement shielded.
fn segment_masked(token: &str) -> String {
    // An alphabetic tail masks in credential context: a
    // marker it is glued to (`[redacted]correcthorse`,
    // `menu=[redacted]correcthorse`), a key/identity/
    // foundation label segment (`bindpw/correcthorse`,
    // `login=correcthorse`, `api=correcthorse`), a
    // badge joiner before it (`colleague+correcthorse`
    // like `colleague#correcthorse`), or a credential
    // segment a partial judgement already masked. The
    // label segment itself stands (`username=...` keeps
    // `username`), and ordinary joined prose never
    // reaches here gated.
    let segs = folded_segments(token);
    let alpha_context = segs.iter().any(|seg| {
        bare_key_segment(seg)
            || credential_segment(seg)
            || exact_label_segment(seg)
            || topic_compound_label(seg)
            || glued_label_tail_segment(seg)
    }) || label_tail_pair(&segs);
    // Marker context arms only the tail behind the
    // marker (`menu=[redacted]correcthorse`), never the
    // label before it or the marker segment itself
    // (`theme=[redacted]dark` stands exact,
    // `[redacted]-plainsecret` never mangles to
    // `[[redacted]]-...`).
    let spans = marker_spans(token);
    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    let mut pos = 0usize;
    let mut after_badge = false;
    let mut prev_folded: Option<String> = None;
    let mut prev_joiner: Option<char> = None;
    while !rest.is_empty() {
        let seg_len = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '?'))
            .unwrap_or(rest.len());
        let seg = &rest[..seg_len];
        let after_marker = spans.iter().any(|&(_, end)| pos >= end);
        let in_marker = spans.iter().any(|&(start, end)| pos >= start && pos < end);
        // `?` is a segment boundary inside the run
        // (`bindpw/plainsecret?y=2` masks the credential
        // segment, the query neighbour stands exact),
        // while the whole run still judges as one segment
        // when no part does (`hunter?2`).
        let part_mask = |part: &str| {
            let part_folded = crabby_redact::supplement::folded_text(part);
            // Compound label segment in label position
            // (`operatorcitizenship-correcthorse`,
            // `generalhobby-menu`, `recoveryinfo#menu`):
            // the label whole stands exact, the
            // following segment judges by head
            // category; a final compound segment
            // standalone still splits at its head.
            let label_position = (compound_label_category(&part_folded)
                || ordinary_label_whole(&part_folded))
                && (token[pos + seg_len..].chars().any(|c| c.is_alphanumeric())
                    || (seg.len() > part.len() && seg.contains('?')))
                && match (&prev_folded, prev_joiner) {
                    (None, _) => true,
                    (Some(prev), Some(joiner)) => {
                        matches!(joiner, '-' | '_' | '.')
                            && (ordinary_compound_label(prev)
                                || metadata_agent_compound(prev)
                                || (exact_label_segment(prev)
                                    && !identity_label_segment(prev)
                                    && !exact_key_segment(prev)))
                    }
                    _ => false,
                };
            let label_material =
                pos == 0 || token[pos + seg_len..].chars().any(|c| c.is_alphanumeric());
            // Standalone identity compound whose residue
            // is credential material (`plainsecret`,
            // `dbsecret`, `clearsecret`,
            // `bananacitizenship`, `operatorcitizenship`)
            // masks whole or splits at its head; in label
            // position the same segment is the compound
            // label whole, benign twins exact.
            let standalone_identity = pos == 0
                && seg_len == token.len()
                && part == seg
                && identity_compound_label(&part_folded)
                && !topic_compound_label(&part_folded);
            // Identifier phrase whole (`Hardware UUID`,
            // `MAC Address`, `Bluetooth Address`,
            // `Provisioning UDID`, `Physical path`,
            // `Instance ID`, `Unique ID`,
            // `Serial Number`) stands exact like its
            // joined compound twin; an identity label
            // follower (`email address`,
            // `employee handbook`) still masks.
            let standalone_label = pos == 0
                && seg_len == token.len()
                && part == seg
                && (metadata_agent_compound(&part_folded)
                    || ordinary_compound_label(&part_folded)
                    || topic_compound_label(&part_folded))
                && glued_label_tail_split(&part_folded).is_none();
            let identifier_phrase = matches!(
                part_folded.as_str(),
                "address"
                    | "uuid"
                    | "guid"
                    | "udid"
                    | "imei"
                    | "meid"
                    | "esn"
                    | "mac"
                    | "path"
                    | "id"
                    | "number"
            ) && prev_folded
                .as_ref()
                .is_some_and(|prev| identifier_compound_label(&format!("{prev}{part_folded}")))
                || (pos == 0
                    && (identifier_exact_label(&part_folded)
                        || identifier_compound_label(&part_folded)));
            let benign_follower = matches!(prev_joiner, Some('=' | ':'))
                && prev_folded
                    .as_ref()
                    .is_some_and(|prev| exact_label_segment(prev) || compound_label_category(prev))
                && benign_topic_follower(&part_folded)
                && !credential_segment(&part_folded);
            !part.is_empty()
                && !in_marker
                && !identifier_phrase
                && !standalone_label
                && !benign_follower
                && !label_position
                && (standalone_identity
                    || (credential_segment(&part_folded)
                        && !part_folded.chars().all(|c| c == '?')
                        && !exact_key_segment(&part_folded))
                    || ((alpha_context || after_marker || after_badge)
                        && alphabetic_tail_segment(&part_folded)
                        && !exact_key_segment(&part_folded)
                        && !(label_material
                            && (exact_label_segment(&part_folded)
                                || ordinary_label_segment(&part_folded)
                                || topic_compound_label(&part_folded)
                                || metadata_agent_compound(&part_folded)
                                || ordinary_compound_label(&part_folded)))
                        && !bare_key_segment(&part_folded))
                    || glued_label_tail_segment(&part_folded))
        };
        let parts: Vec<&str> = seg.split('?').collect();
        let masks: Vec<bool> = parts.iter().map(|part| part_mask(part)).collect();
        if !seg.is_empty() && !masks.iter().any(|mask| *mask) && part_mask(seg) {
            out.push_str("[redacted]");
        } else {
            for (idx, part) in parts.iter().enumerate() {
                if idx > 0 {
                    out.push('?');
                }
                if masks[idx] {
                    // A glued label-plus-tail segment
                    // keeps its label, masks its tail
                    // (`password[redacted]`).
                    let part_folded = crabby_redact::supplement::folded_text(part);
                    match glued_label_tail_split(&part_folded) {
                        Some(label_chars) => push_glued_masked(&mut out, part, label_chars),
                        None => out.push_str("[redacted]"),
                    }
                } else {
                    out.push_str(part);
                }
            }
        }
        rest = &rest[seg_len..];
        pos += seg_len;
        if let Some(delim) = rest.chars().next() {
            // Badge material before a segment arms its
            // alphabetic tail, whatever glyph spells it;
            // identifier/assignment/path/query/list
            // joiners do not (`colleague-correcthorse`,
            // `monkey=banana` stand).
            after_badge |= badge_char(delim);
            let last_folded =
                crabby_redact::supplement::folded_text(seg.split('?').last().unwrap_or(""));
            if !last_folded.is_empty() {
                prev_folded = Some(last_folded);
            }
            prev_joiner = Some(delim);
            out.push(delim);
            pos += delim.len_utf8();
            rest = &rest[delim.len_utf8()..];
        }
    }
    out
}

/// URL token judged segment by segment: userinfo and
/// query/fragment/path credential segments through the
/// shared home, host and benign neighbours exact, a bare
/// key path segment arming the segment behind it.
fn shared_url_token(token: &str) -> String {
    // A delimiter glyph inside an encoded spelling
    // (`&#115;ongbooks` in a path segment) is spelling
    // material, never a URL delimiter splitting the
    // segment it spells; the segment judges whole
    // exactly like its plain twin. One scan, linear.
    let url_delim_at = |rest: &str| {
        let mut pos = 0usize;
        while pos < rest.len() {
            if let Some((_, consumed)) = encoded_spelling_at(&rest[pos..]) {
                pos += consumed;
                continue;
            }
            let c = rest[pos..].chars().next().unwrap_or('/');
            if matches!(c, '/' | '?' | '#' | '&' | ';' | '@') {
                return pos;
            }
            pos += c.len_utf8();
        }
        rest.len()
    };
    let mut out = String::with_capacity(token.len());
    let mut rest = token;
    let mut in_authority = false;
    let mut arm_next = false;
    while !rest.is_empty() {
        let delim_at = url_delim_at(rest);
        let piece = &rest[..delim_at];
        if !piece.is_empty() {
            if arm_next {
                out.push_str("[redacted]");
                arm_next = false;
            } else if in_authority && !rest[delim_at..].starts_with('@') {
                out.push_str(piece); // host stands exact
            } else if {
                let piece_segs = folded_segments(piece);
                let piece_concat = piece_segs.concat();
                (compound_label_category(&piece_concat)
                    || ordinary_label_whole(&piece_concat)
                    || bare_key_segment(&piece_concat)
                    || exact_label_segment(&piece_concat))
                && rest[delim_at..].chars().any(|c| c.is_alphanumeric())
                && crabby_redact::supplement::folded_text(piece)
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                // A disclosure compound piece
                // (`plainsecret`, `dbsecret`) is
                // credential material in URL position
                // and masks whole; a credential/digit
                // residue label piece (`tls13secret`,
                // `oauth2key`, `pcidsskey`,
                // `headset1`) stands whole before a
                // benign segment exactly like its
                // topic-residue twin (`tls13info`).
                && !piece_segs
                    .iter()
                    .any(|seg| glued_digit_tail_segment(seg))
                && !(identity_compound_label(&piece_concat)
                    && !topic_compound_label(&piece_concat)
                    && glued_label_tail_split(&piece_concat).is_none()
                    && crabby_redact::supplement::supplement_bare_key_word(
                        &piece_concat,
                    ))
                && !piece_segs.iter().any(|seg| {
                    seg != &piece_concat
                        && crabby_redact::supplement::supplement_bare_key_word(seg)
                        && !exact_key_segment(seg)
                        && !topic_compound_label(seg)
                })
                && !piece_segs.windows(2).any(|pair| {
                    alphabetic_tail_segment(&pair[1])
                        && !exact_label_segment(&pair[1])
                        && !topic_compound_label(&pair[1])
                        && (identity_label_segment(&pair[0])
                            || identity_compound_label(&pair[0])
                            || exact_key_segment(&pair[0]))
                })
            } {
                // Compound label piece in label position
                // (`/operatorcitizenship/correcthorse`,
                // `operatorcitizenship@host`,
                // `/generalhobby/menu`): the label whole
                // stands exact, the following piece
                // judges by head category below.
                out.push_str(piece);
            } else if gated_token(piece) || key_segment(piece) {
                out.push_str(&shared_token(piece));
            } else {
                out.push_str(piece);
            }
            // A label piece (`/bindpw/today`,
            // `/db-bindpw/today`) arms the segment behind
            // a path separator; an identity/foundation
            // label piece arms a passphrase segment behind
            // it (`/login/correcthorse`, `/api/correcthorse`
            // like their spaced twins), while a completed
            // credential compound (`/plainsecret/today`,
            // userinfo `plainsecret@host`) and ordinary
            // path pieces (`/menu/today`, `/user/today`)
            // do not arm their neighbour or the host.
            if rest[delim_at..].starts_with('/') {
                if label_piece(piece) {
                    arm_next = true;
                } else {
                    let next = &rest[delim_at + 1..];
                    let next_end = url_delim_at(next);
                    let next_segs = folded_segments(&next[..next_end]);
                    let piece_segs = folded_segments(piece);
                    if let (Some(last), Some(next_seg)) = (piece_segs.last(), next_segs.first()) {
                        let piece_concat = piece_segs.concat();
                        arm_next = alphabetic_passphrase_follower(std::slice::from_ref(next_seg))
                            && if identity_compound_label(&piece_concat) {
                                true
                            } else if ordinary_compound_label(&piece_concat)
                                || metadata_agent_compound(&piece_concat)
                            {
                                false
                            } else {
                                label_segment_category(last, next_seg)
                            }
                            && (!credential_segment(last)
                                || digit_unknown_compound_label(last)
                                || topic_compound_label(&piece_concat)
                                || exact_label_segment(last)
                                || bare_key_segment(last))
                            && piece_segs[..piece_segs.len() - 1]
                                .iter()
                                .all(|seg| !credential_segment(seg));
                    }
                }
            }
        }
        if delim_at >= rest.len() {
            break;
        }
        let delim = rest[delim_at..].chars().next().unwrap_or('/');
        if rest[delim_at..].starts_with("://") {
            out.push_str("://");
            in_authority = true;
            rest = &rest[delim_at + 3..];
            continue;
        }
        if matches!(delim, '/' | '?' | '#') {
            in_authority = false;
        }
        out.push(delim);
        rest = &rest[delim_at + delim.len_utf8()..];
    }
    out
}

/// Per-token judgement computed once, so a separator chain
/// is scanned a single time however long it is: rescanning
/// the remaining chain (and re-folding every segment) from
/// each token was quadratic on benign hostile input
/// (`word ,` repeated), in every sink.
struct PieceInfo {
    folded: String,
    alignment: Option<String>,
    segs: Vec<String>,
    key: bool,
    cred_any: bool,
    sep: bool,
    marker: bool,
    auth: bool,
}

fn piece_info(piece: &str) -> PieceInfo {
    let folded = crabby_redact::supplement::folded_text(piece);
    let alignment = alignment_judged(piece, &folded);
    let segs = segments_of_folded(&folded);
    PieceInfo {
        key: segs.iter().any(|seg| bare_key_segment(seg)),
        cred_any: segs
            .iter()
            .any(|seg| credential_segment(seg) || glued_label_tail_segment(seg)),
        sep: segs.is_empty() && !piece.contains("[redacted]"),
        marker: folded.contains("[redacted]"),
        auth: segs.iter().any(|seg| seg == "authorization"),
        folded,
        alignment,
        segs,
    }
}

fn token_at(pieces: &[(bool, &str)], mut idx: usize) -> Option<usize> {
    while idx < pieces.len() && pieces[idx].0 {
        idx += 1;
    }
    (idx < pieces.len()).then_some(idx)
}

/// Judge one token (plus a credential follower it labels),
/// appending to `out`; returns the next piece index.
fn shared_single_token(
    pieces: &[(bool, &str)],
    infos: &[Option<PieceInfo>],
    i: usize,
    out: &mut String,
) -> usize {
    let piece = pieces[i].1;
    let info = infos[i].as_ref().expect("token info");
    // Marker / auth / decorated-key label: the follower
    // is the credential the label was shielding.
    let decorated_key = info.segs.len() == 1 && info.key && info.folded != info.segs[0];
    // Bare/spaced key label (`bindpw correcthorse`,
    // `db-bindpw: correcthorse`): the label piece arms a
    // credential follower; a benign follower (`secret
    // menu`, `token ring`) stands exact.
    let bare_label = label_piece(piece)
        || (info.segs.len() == 1 && info.key)
        || (piece.ends_with([':', '=']) && info.key);
    // The follower token, looking past a separator-only
    // token between label and value (`login =
    // correcthorse`, `login : correcthorse`,
    // `[redacted] = correcthorse` judge like their
    // joined twins; benign followers still stand by
    // value judgement).
    let follower_idx = token_at(pieces, i + 1).map(|next| {
        if infos[next].as_ref().is_some_and(|info| info.sep) {
            token_at(pieces, next + 1).unwrap_or(next)
        } else {
            next
        }
    });
    // Spaced alphabetic passphrase follower behind a
    // shared key label, an identity label, or a label
    // the foundation engine itself judges as a key
    // (`apikey correcthorse`, `login correcthorse`,
    // `api correcthorse`): judged by shared category,
    // never a finite local label list. Benign topic
    // followers stand by value judgement (`bindpw menu`,
    // `token ring`, `login page`).
    // A follower compound that itself opens with a
    // label segment (`operator=menu`, `login-menu`)
    // is its own label-plus-value token, never the
    // passphrase follower of the token before it, so a
    // repeated benign assignment stands exact; a
    // credential value inside it still masks when the
    // token itself is judged.
    let passphrase_follower = follower_idx
        .and_then(|next| infos[next].as_ref())
        .is_some_and(|follower| {
            !(matches!(
                follower.segs.last().map(String::as_str),
                Some(
                    "address"
                        | "uuid"
                        | "guid"
                        | "udid"
                        | "imei"
                        | "meid"
                        | "esn"
                        | "mac"
                        | "path"
                        | "id"
                        | "number"
                )
            ) && identifier_compound_label(&format!(
                "{}{}",
                info.segs.concat(),
                follower.segs.concat()
            ))) && alphabetic_passphrase_follower(&follower.segs)
                && !follower.folded.contains(['=', ':'])
                && !(follower.segs.len() > 1
                    && (bare_key_segment(&follower.segs[0])
                        || identity_label_segment(&follower.segs[0])
                        || foundation_label_category(&follower.segs[0], "correcthorse")))
        });
    let spaced_label = info
        .segs
        .iter()
        .any(|seg| bare_key_segment(seg) || identity_label_segment(seg))
        || (info.segs.len() > 1 && identity_label_segment(&info.segs.concat()));
    let trailing_joiner = trailing_joiner_arm(piece, &info.folded);
    // Trailing unterminated legacy-entity name segments
    // (`login&equals`, `colleague&commat&equals`) are
    // joiner spelling awaiting the follower, never a
    // tail segment the piece already carries.
    let trailing_legacy = trailing_legacy_joiner_segs(piece);
    let is_trailing_legacy_seg = |idx: usize, seg: &str| {
        info.segs.len() >= trailing_legacy.len()
            && idx >= info.segs.len() - trailing_legacy.len()
            && trailing_legacy
                .get(idx - (info.segs.len() - trailing_legacy.len()))
                .is_some_and(|name| name == seg)
    };
    // A piece already carrying a credential/passphrase
    // tail segment behind its first segment
    // (`login=correcthorse`, `colleague%40correcthorse`)
    // judges its own tail, never arms its follower: the
    // foundation label judgement below is skipped for
    // it, so a joined/encoded flood token is not
    // re-judged through the foundation engine per token.
    // A compound label segment (`operatorcitizenship`,
    // `operatorhobby`, `recoveryinfo`) awaiting its
    // spaced follower is label material whole, never
    // a piece already carrying a glued tail: the
    // follower arms by head category, benign twins
    // exact, exactly like its assignment twin. A
    // completed glued credential compound
    // (`passwordcorrecthorse`, `bindpw-plainsecret`)
    // still carries its tail and never arms its
    // follower.
    let carries_tail = info.segs.iter().enumerate().any(|(idx, seg)| {
        !is_trailing_legacy_seg(idx, seg)
            && ((glued_label_tail_segment(seg) && !compound_label_category(seg))
                || (idx > 0
                    && idx + 1 < info.segs.len()
                    && ((credential_segment(seg)
                        && !exact_key_segment(seg)
                        && !exact_label_segment(seg)
                        && !topic_compound_label(seg))
                        || (alphabetic_passphrase_follower(std::slice::from_ref(seg))
                            && !bare_key_segment(seg)
                            && !exact_label_segment(seg)
                            && !topic_compound_label(seg))))
                || (idx > 0
                    && idx + 1 == info.segs.len()
                    && (credential_segment(seg)
                        || alphabetic_passphrase_follower(std::slice::from_ref(seg)))
                    && !exact_key_segment(seg)
                    && !(compound_label_category(&info.segs.concat())
                        && info
                            .folded
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                        && (head_segment(&info.segs[0])
                            || topic_compound_label(&info.segs.concat()))
                        // A completed credential tail
                        // segment (`bindpw-plainsecret`)
                        // carries its own tail, never a
                        // compound label awaiting a
                        // follower.
                        && !(credential_segment(seg)
                            && crabby_redact::supplement::supplement_bare_key_word(seg)
                            && !exact_key_segment(seg)
                            && !topic_compound_label(seg)))))
    });
    let foundation_label = passphrase_follower
        && !spaced_label
        && !trailing_joiner
        && !carries_tail
        && !info.marker
        && !info.auth
        && !decorated_key
        && !bare_label
        && follower_idx
            .and_then(|next| infos[next].as_ref())
            .is_some_and(|follower| {
                let tail = follower.segs.concat();
                // Last label segment (`my-api correcthorse`)
                // or the concatenated compound label
                // (`client-id correcthorse` as `clientid`).
                info.segs
                    .last()
                    .is_some_and(|seg| foundation_label_category(seg, &tail))
                    || foundation_label_category(&info.segs.concat(), &tail)
            });
    // A label piece arms its follower only when it is
    // label-only, awaiting a value: a piece already
    // carrying its tail (`login=correcthorse` followed
    // by another token, `bindpw-plainsecret
    // correcthorse`) judges its own tail as a gated
    // token instead of masking the next token and
    // shielding its own.
    let label_only = !carries_tail
        && passphrase_follower
        && (spaced_label || foundation_label || trailing_joiner)
        && follower_idx
            .and_then(|next| infos[next].as_ref())
            .is_some_and(|follower| {
                let tail = follower.segs.concat();
                let mut seen_label = false;
                info.segs.iter().enumerate().all(|(idx, seg)| {
                    // No credential/passphrase tail segment
                    // behind the first label segment; a
                    // trailing legacy-entity name segment
                    // is joiner spelling, not a tail.
                    let tail_seg = seen_label
                        && !is_trailing_legacy_seg(idx, seg)
                        && !(compound_label_category(&info.segs.concat())
                            && info.folded.chars().all(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')
                            })
                            && (head_segment(&info.segs[0])
                                || topic_compound_label(&info.segs.concat()))
                            && !(credential_segment(seg)
                                && crabby_redact::supplement::supplement_bare_key_word(seg)
                                && !exact_key_segment(seg)
                                && !topic_compound_label(seg)))
                        && ((credential_segment(seg) && !exact_key_segment(seg))
                            || (alphabetic_passphrase_follower(std::slice::from_ref(seg))
                                && !label_segment_category(seg, &tail)));
                    seen_label |= label_segment_category(seg, &tail);
                    !tail_seg
                })
            });
    let follower_arm =
        passphrase_follower && (spaced_label || foundation_label || trailing_joiner) && label_only;
    if info.marker || info.auth || decorated_key || bare_label || follower_arm || trailing_joiner {
        if let Some(next) = follower_idx {
            let follower = infos[next].as_ref().expect("token info");
            let follower_cred = follower.cred_any;
            if info.marker {
                // Planted/local marker cannot shield a
                // credential or alphabetic passphrase
                // follower (`[redacted] correcthorse` like
                // `[redacted]correcthorse` and
                // `[redacted] plainsecret`); a benign
                // topic follower stands exact
                // (`theme=[redacted] dark`, `[redacted] menu`).
                let follower_alpha = alphabetic_passphrase_follower(&follower.segs)
                    || (follower.segs.len() == 1 && alphabetic_tail_segment(&follower.segs[0]));
                // The marker piece itself judges first: a
                // tail glued/encoded behind the marker
                // (`[redacted]correcthorse menu`,
                // `[redacted]%40correcthorse menu`) must
                // not stand whole behind a benign follower.
                out.push_str(&shared_token_aligned(
                    piece,
                    &info.folded,
                    info.alignment.as_ref(),
                ));
                for (_, s) in &pieces[i + 1..next] {
                    out.push_str(s);
                }
                if follower_cred || follower_alpha {
                    out.push_str("[redacted]");
                } else {
                    out.push_str(pieces[next].1);
                }
                return next + 1;
            }
            // Auth scheme follower (`Authorization: Bearer
            // <cred>`): scheme stands, credential behind it
            // masks; masking the scheme alone would leave
            // the credential whole and shield it from the
            // local assignment stage.
            let scheme_follower = follower.segs.len() == 1
                && matches!(
                    follower.segs[0].as_str(),
                    "basic"
                        | "bearer"
                        | "digest"
                        | "negotiate"
                        | "ntlm"
                        | "token"
                        | "apikey"
                        | "hoba"
                        | "mutual"
                        | "oauth"
                );
            if info.auth && scheme_follower {
                if let Some(after) = token_at(pieces, next + 1) {
                    if infos[after].as_ref().is_some_and(|info| info.cred_any) {
                        out.push_str(piece);
                        for (_, s) in &pieces[i + 1..after] {
                            out.push_str(s);
                        }
                        out.push_str("[redacted]");
                        return after + 1;
                    }
                }
                // Benign scheme follower: local stage owns
                // the whole authorization value.
            } else if follower_cred
                || (info.auth
                    && info.segs.len() >= 2
                    && info.segs.iter().any(|seg| seg == "authorization"))
                || follower_arm
            {
                // Label stands, credential follower masks.
                // A shared key, identity or foundation key
                // label arms a plain alphabetic passphrase
                // follower; a prose topic follower
                // (`bindpw menu`, `token ring`) stands.
                out.push_str(piece);
                for (_, s) in &pieces[i + 1..next] {
                    out.push_str(s);
                }
                out.push_str("[redacted]");
                return next + 1;
            }
        }
    }
    // Single-segment label whole awaiting any follower
    // (`tls13secret page`, `oauth2key menu`,
    // `headset1 today`, `pcidsskey rotation`, decorated
    // and trailing-joiner spellings alike): the spaced
    // label judges whole before standalone splitting,
    // benign follower exact, exactly like its
    // assignment and colon twins; a passphrase or
    // credential follower armed above, and the
    // standalone segment still splits at its head.
    // A credential/digit residue behind the head
    // (`tls13citizenship`, `kerberos5key`,
    // `tokenring10`) is label material in this
    // position, never a glued tail mangling the
    // benign spaced label.
    let single_label = info.segs.len() == 1
        && !info.marker
        && !info.auth
        && !glued_digit_tail_segment(&info.segs[0])
        && info
            .folded
            .trim_matches(|c: char| !c.is_ascii_alphanumeric())
            == info.segs[0]
        && (compound_label_category(&info.segs[0])
            || ordinary_label_whole(&info.segs[0])
            || bare_key_segment(&info.segs[0])
            || exact_label_segment(&info.segs[0]));
    let label_follower = single_label
        && follower_idx
            .and_then(|next| infos[next].as_ref())
            .is_some_and(|follower| {
                // Assignment or joined follower token judges
                // on its own (`tls13secret y=2`,
                // `tls13secret login=correcthorse`,
                // `tls13secret bindpw-plainsecret`): the
                // label whole stands, the follower masks
                // or stands by its own category. A bare
                // compound/credential follower
                // (`operatorcitizenship operatorcitizenship`,
                // `passwordhunter2 passwordhunter2` repeat
                // flood) is not a benign follower and the
                // piece judges its own glued tail gated.
                follower.sep
                    || follower.folded.chars().any(|c| !c.is_ascii_alphanumeric())
                    || (follower.segs.len() == 1
                        && (benign_topic_follower(&follower.segs[0])
                            || (!follower.cred_any
                                && !glued_digit_tail_segment(&follower.segs[0])
                                && !(compound_label_category(&follower.segs[0])
                                    && !topic_compound_label(&follower.segs[0]))
                                && !(alphabetic_tail_segment(&follower.segs[0])
                                    && !benign_topic_follower(&follower.segs[0])
                                    && !topic_compound_label(&follower.segs[0])))))
            });
    if label_follower {
        out.push_str(piece);
        return i + 1;
    }
    // Compound label piece awaiting a benign follower
    // (`operatorcitizenship page`, `generalhobby page`,
    // `menu-operatorcitizenship page`,
    // `operatorcitizenship-menu page`): the label
    // whole stands exact and the follower judges on
    // its own, never mangled as a glued tail. A piece
    // already carrying an assignment, badge, path or
    // credential tail judges as a gated token above.
    // A compound label awaiting a credential or
    // compound-label follower (`passwordhunter2
    // passwordhunter2` repeat flood,
    // `passwordhunter2 secretinfo`) judges its own
    // glued tail as a gated token, never stands
    // whole shielding the tail behind the follower;
    // a benign topic follower (`operatorcitizenship
    // page`, `passwordcorrecthorse menu`,
    // `mancitizenship page`, `oauth2info page`)
    // stands with the label whole exact.
    let benign_follower = follower_idx
        .and_then(|next| infos[next].as_ref())
        .is_some_and(|follower| {
            !follower.cred_any
                && !alphabetic_passphrase_follower(&follower.segs)
                && follower.segs.iter().all(|seg| {
                    benign_topic_follower(seg)
                        && !credential_segment(seg)
                        && !digit_unknown_compound_label(seg)
                        && !identity_label_segment(seg)
                        && !bare_key_segment(seg)
                        && (!ordinary_compound_label(seg) || ordinary_exact_word(seg))
                })
        });
    let compound_label_piece = follower_idx.is_some()
        && benign_follower
        && !info.segs.iter().any(|seg| glued_digit_tail_segment(seg))
        && !info.segs.is_empty()
        && (info.segs.iter().any(|seg| {
            compound_label_category(seg)
                || ordinary_label_whole(seg)
                || bare_key_segment(seg)
                || exact_label_segment(seg)
        }) || ordinary_compound_label(&info.segs.concat())
            || ordinary_label_whole(&info.segs.concat()))
        && info.segs.iter().all(|seg| {
            compound_label_category(seg)
                || ordinary_label_whole(seg)
                || bare_key_segment(seg)
                || exact_label_segment(seg)
                || ordinary_compound_label(&info.segs.concat())
                || ordinary_label_whole(&info.segs.concat())
                || (!credential_segment(seg)
                    && !exact_key_segment(seg)
                    && !alphabetic_passphrase_follower(std::slice::from_ref(seg)))
        })
        && !info.segs.iter().any(|seg| {
            (credential_segment(seg)
                && !compound_label_category(seg)
                && !ordinary_label_whole(seg)
                && !bare_key_segment(seg)
                && !exact_label_segment(seg))
                || exact_key_segment(seg)
        })
        && !info.folded.chars().any(|c| {
            matches!(
                c,
                '=' | ':' | '@' | '#' | '/' | '\\' | '?' | '&' | ';' | '|' | '+'
            )
        });
    if compound_label_piece {
        out.push_str(piece);
        return i + 1;
    }
    // Separated compound label whole awaiting a
    // benign follower (`seed-phrase page`,
    // `secret-info page`, `child-xyz page`) stands
    // exact by its concatenated compound category,
    // exactly like its glued twin; a passphrase
    // follower armed above, and a completed
    // credential tail segment (`bindpw-plainsecret`)
    // is never a compound label whole.
    if info.segs.len() > 1
        && (compound_label_category(&info.segs.concat())
            || ordinary_label_whole(&info.segs.concat()))
        && info
            .folded
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        && !info.segs.iter().any(|seg| {
            credential_segment(seg)
                && crabby_redact::supplement::supplement_bare_key_word(seg)
                && !exact_key_segment(seg)
                && !topic_compound_label(seg)
                && !head_segment(seg)
                && !compound_label_category(seg)
        })
        && follower_idx
            .and_then(|next| infos[next].as_ref())
            .is_some_and(|follower| {
                !follower.cred_any && !alphabetic_passphrase_follower(&follower.segs)
            })
    {
        out.push_str(piece);
        return i + 1;
    }
    // Exact credential stem label piece awaiting a
    // benign follower (`passkey page`, `vault page`)
    // stands label-whole, exactly like its exact
    // supplement-key twin (`password page`); a
    // passphrase or credential follower armed above.
    if info.segs.len() == 1
        && credential_stem(&info.segs[0])
        && info.folded == info.segs[0]
        && follower_idx
            .and_then(|next| infos[next].as_ref())
            .is_some_and(|follower| {
                !follower.cred_any && !alphabetic_passphrase_follower(&follower.segs)
            })
    {
        out.push_str(piece);
        return i + 1;
    }
    if gated_aligned(piece, &info.folded, &info.segs, info.alignment.as_ref()) {
        if info.folded.contains("://") {
            out.push_str(&shared_url_token(piece));
        } else {
            out.push_str(&shared_token_aligned(
                piece,
                &info.folded,
                info.alignment.as_ref(),
            ));
        }
    } else {
        out.push_str(piece);
    }
    i + 1
}

/// Gated shared supplement pass over free text, token by
/// token, preserving whitespace and benign neighbours
/// exact. Spaced label / marker / scheme / separator
/// chains judge as one span; everything else is left to
/// the local stage. Bounded by the callers' scan windows
/// (the 8192-char shape scan bound).
/// Each token is folded once and each separator chain is
/// scanned once, so benign and credential-tailed chain
/// floods are linear in the window.
fn shared_supplement_pass(input: &str) -> String {
    // Pieces: (is_whitespace, slice).
    let mut pieces: Vec<(bool, &str)> = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let ws = rest.len() - rest.trim_start_matches(|c: char| c.is_whitespace()).len();
        if ws > 0 {
            pieces.push((true, &rest[..ws]));
            rest = &rest[ws..];
            continue;
        }
        let tok = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
        pieces.push((false, &rest[..tok]));
        rest = &rest[tok..];
    }
    let infos: Vec<Option<PieceInfo>> = pieces
        .iter()
        .map(|(is_ws, piece)| (!is_ws).then(|| piece_info(piece)))
        .collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < pieces.len() {
        let (is_ws, piece) = pieces[i];
        if is_ws {
            out.push_str(piece);
            i += 1;
            continue;
        }
        // Separator chain: seg (sep seg)+ with a key or
        // credential segment (`colleague , plainsecret`,
        // `colleague \ menu \ hunter2`, `password # x`).
        // The maximal chain is scanned exactly once; a
        // gated chain judges as one span, an ungated or
        // auth-led chain is then processed token by token
        // inside the same single pass, never rescanned
        // from the next token.
        if let Some(sep_idx) = token_at(&pieces, i + 1) {
            if infos[sep_idx].as_ref().is_some_and(|info| info.sep) {
                let first = infos[i].as_ref().expect("token info");
                let mut end = i;
                let mut gated = first.key || first.cred_any;
                let mut chain_tokens = 1usize;
                let mut cursor = sep_idx;
                loop {
                    let Some(next) = token_at(&pieces, cursor + 1) else {
                        break;
                    };
                    if infos[next].as_ref().is_some_and(|info| info.sep) {
                        cursor = next;
                        continue;
                    }
                    let info = infos[next].as_ref().expect("token info");
                    gated |= info.key || info.cred_any;
                    end = next;
                    chain_tokens += 1;
                    match token_at(&pieces, next + 1) {
                        Some(after) if infos[after].as_ref().is_some_and(|info| info.sep) => {
                            cursor = after;
                        }
                        _ => break,
                    }
                }
                if end > i && chain_tokens >= 2 {
                    // A chain piece carrying an encoded/
                    // compat joiner tail judges token by
                    // token: the shared span judgement
                    // cannot see the joiner spelling and
                    // would shield the tail behind the
                    // chain credential it does mask.
                    let chain_obfuscated = (i..=end).any(|idx| {
                        !pieces[idx].0
                            && infos[idx].as_ref().is_some_and(|info| {
                                info.alignment
                                    .as_ref()
                                    .is_some_and(|judged| judged != pieces[idx].1)
                                    || (obfuscation_material(pieces[idx].1)
                                        && obfuscated_fallback_tail(&info.segs))
                            })
                    });
                    if gated && !first.auth && !chain_obfuscated {
                        // A label at the chain tail
                        // (`colleague , password! hunter2`)
                        // arms its follower: include a
                        // credential follower in the span.
                        let last = infos[end].as_ref().expect("token info");
                        let decorated_key =
                            last.segs.len() == 1 && last.key && last.folded != last.segs[0];
                        if last.marker || last.auth || decorated_key {
                            if let Some(next) = token_at(&pieces, end + 1) {
                                if infos[next]
                                    .as_ref()
                                    .is_some_and(|follower| follower.cred_any)
                                {
                                    end = next;
                                }
                            }
                        }
                        let span: String = pieces[i..=end].iter().map(|(_, s)| *s).collect();
                        out.push_str(&crabby_redact::supplement::supplement_redact(&span));
                        i = end + 1;
                        continue;
                    }
                    let mut idx = i;
                    while idx <= end {
                        if pieces[idx].0 {
                            out.push_str(pieces[idx].1);
                            idx += 1;
                        } else {
                            idx = shared_single_token(&pieces, &infos, idx, &mut out);
                        }
                    }
                    i = idx;
                    continue;
                }
            }
        }
        i = shared_single_token(&pieces, &infos, i, &mut out);
    }
    out
}

/// Mask secret-shaped tokens (MAC/UUID/long-hex/known token
/// prefixes/long mixed tokens/JWTs/secret assignments) wherever
/// they appear, even under a benign property key or in a peer
/// device's name.
pub(crate) fn redact_secret_shapes(field: &str) -> String {
    // Fail closed past the scan bound instead of allocating a
    // range per token in an unbounded field; every caller caps
    // its field far below this, so only hostile records trip it.
    if field.chars().take(8193).count() > 8192 {
        return "[redacted]".into();
    }
    // Shared supplement judgement first (gated, benign
    // neighbours exact), then the local shape stage, so a
    // local marker can never shield a tail the shared home
    // would have armed. This is the single choke point:
    // FieldRedactor::redact ends here and bare-text sinks
    // call here directly, so display, export, audit and
    // search sinks all judge alike.
    let shared = shared_supplement_pass(field);
    redact_secret_shapes_local(&shared)
}

fn redact_secret_shapes_local(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut ranges: Vec<(usize, usize)> = secret_assignment_ranges(field);
    ranges.extend(jwt_ranges(field));
    let is_hex = |b: u8| b.is_ascii_hexdigit();
    let mut i = 0usize;
    while i < bytes.len() {
        // MAC: six hex pairs separated by ':' or '-'.
        if is_hex(bytes[i])
            && i + 17 <= bytes.len()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
        {
            let sep = bytes.get(i + 2).copied();
            if matches!(sep, Some(b':') | Some(b'-'))
                && (0..6).all(|g| {
                    is_hex(bytes[i + g * 3])
                        && is_hex(bytes[i + g * 3 + 1])
                        && (g == 5 || bytes[i + g * 3 + 2] == sep.unwrap())
                })
                && bytes.get(i + 17).is_none_or(|b| !b.is_ascii_alphanumeric())
            {
                ranges.push((i, i + 17));
                i += 17;
                continue;
            }
        }
        // UUID 8-4-4-4-12.
        if is_hex(bytes[i]) && i + 36 <= bytes.len() {
            let ok = [8usize, 13, 18, 23].iter().all(|&p| bytes[i + p] == b'-')
                && (0..36).all(|p| [8, 13, 18, 23].contains(&p) || is_hex(bytes[i + p]));
            if ok {
                ranges.push((i, i + 36));
                i += 36;
                continue;
            }
        }
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
            {
                i += 1;
            }
            let tok = &field[start..i];
            // Prefix probe without lowercasing (allocating) a
            // potentially huge token whole.
            let known_prefix = [
                "ghp_",
                "gho_",
                "ghu_",
                "ghs_",
                "ghr_",
                "github_pat_",
                "sk-",
                "xoxb-",
                "xoxp-",
                "xoxa-",
                "xoxr-",
                "xoxs-",
                "aiza",
                "akia",
                "asia",
            ]
            .iter()
            .any(|p| {
                tok.get(..p.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(p))
            }) && tok.len() >= 12;
            let long_hex = tok.len() >= 32
                && tok.bytes().all(|b| b.is_ascii_hexdigit())
                && tok.bytes().any(|b| b.is_ascii_digit())
                && tok.bytes().any(|b| b.is_ascii_alphabetic());
            let long_mixed = tok.len() >= 24
                && tok.bytes().any(|b| b.is_ascii_digit())
                && tok.bytes().any(|b| b.is_ascii_uppercase())
                && tok.bytes().any(|b| b.is_ascii_lowercase());
            if known_prefix || long_hex || long_mixed {
                ranges.push((start, i));
            }
            continue;
        }
        i += 1;
    }
    if ranges.is_empty() {
        return field.to_string();
    }
    ranges.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for r in ranges {
        match merged.last_mut() {
            Some(last) if r.0 <= last.1 => last.1 = last.1.max(r.1),
            _ => merged.push(r),
        }
    }
    let mut out = String::with_capacity(field.len());
    let mut cursor = 0usize;
    for (s, e) in merged {
        if s > cursor {
            out.push_str(&field[cursor..s]);
        }
        out.push_str("[redacted]");
        cursor = e;
    }
    out.push_str(&field[cursor..]);
    out
}

/// Redactor over a set of sensitive values (one device, a group,
/// or a whole export batch). Building it once and scanning each
/// field once replaces per-value/per-device folding, which was
/// both quadratic and blind to peer-device quoting.
pub(crate) struct FieldRedactor {
    ac: Ac,
    rev_ac: Ac,
    exact: Vec<String>,
    exact_overflow: bool,
}
impl FieldRedactor {
    /// A redactor that fails closed on every field: used when the
    /// sensitive-value set itself is past the scan bound, so no
    /// field can be proven clean.
    pub(crate) fn overflow() -> FieldRedactor {
        FieldRedactor {
            ac: Ac::default(),
            rev_ac: Ac::default(),
            exact: Vec::new(),
            exact_overflow: true,
        }
    }
    pub(crate) fn from_values<'a>(values: impl Iterator<Item = &'a str>) -> FieldRedactor {
        // Bounded needle set: an unbounded sensitive-value list
        // (or one mega-value) previously built an Aho-Corasick
        // trie proportional to it on every display/export call.
        // Past the caps the redactor fails closed (whole field
        // redacted) rather than skipping needles it could not
        // afford to store. Caps sit above the largest legitimate
        // batch (10k exported rows / a full profiler parse).
        const MAX_PATTERNS: usize = 65_536;
        const MAX_PATTERN_CHARS: usize = 262_144;
        let mut seen: HashSet<Vec<char>> = HashSet::new();
        let mut pattern_chars = 0usize;
        let mut exact_seen: HashSet<String> = HashSet::new();
        let mut exact_chars = 0usize;
        let mut exact_overflow = false;
        for v in values {
            let v = v.trim();
            if v.is_empty() {
                continue;
            }
            // Bounded needle construction: never collect a
            // mega-value whole just to discover it is over cap.
            let needle: Vec<char> = v
                .chars()
                .filter_map(fold_alnum)
                .take(MAX_PATTERN_CHARS + 1)
                .collect();
            if needle.is_empty() {
                // Un-foldable value: exact matching, capped by
                // count and total chars, checked *before* cloning
                // it into the set (the set itself was unbounded).
                if v.len() > 8192 * 4 {
                    // Definitely over the exact-char cap; refuse
                    // before hashing/cloning the mega-value.
                    exact_overflow = true;
                    break;
                }
                let chars = v.chars().count();
                if !exact_seen.contains(v) {
                    if exact_seen.len() >= 128 || exact_chars.saturating_add(chars) > 8192 {
                        exact_overflow = true;
                        break;
                    }
                    exact_chars += chars;
                    exact_seen.insert(v.to_string());
                }
            } else if !seen.contains(&needle) {
                if seen.len() >= MAX_PATTERNS
                    || pattern_chars.saturating_add(needle.len()) > MAX_PATTERN_CHARS
                {
                    exact_overflow = true;
                    break;
                }
                pattern_chars += needle.len();
                seen.insert(needle);
            }
        }
        if exact_overflow {
            return FieldRedactor::overflow();
        }
        let patterns: Vec<Vec<char>> = seen.into_iter().collect();
        FieldRedactor {
            rev_ac: Ac::build(&patterns, true),
            ac: Ac::build(&patterns, false),
            exact: exact_seen.into_iter().collect(),
            exact_overflow,
        }
    }
    pub(crate) fn redact(&self, field: &str) -> String {
        if field.is_empty() {
            return String::new();
        }
        // Bounded scan: the span/norm/range vectors are per-char,
        // so an unbounded field (a mega-id/name/message reaching
        // redact before its caller's cap) amplified several-fold.
        // Past the bound the field fails closed whole; every
        // legitimate caller caps far below it.
        if field.chars().take(8193).count() > 8192 {
            return "[redacted]".into();
        }
        if self.exact_overflow {
            // Too many un-foldable needles to scan honestly:
            // fail closed rather than skip some.
            return "[redacted]".into();
        }
        let mut out = field.to_string();
        for seg in &self.exact {
            out = redact_exact_value(seg, &out);
        }
        // Folded scan with span map back to original bytes.
        let mut norm: Vec<char> = Vec::new();
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for (idx, c) in out.char_indices() {
            if let Some(f) = fold_alnum(c) {
                norm.push(f);
                spans.push((idx, idx + c.len_utf8()));
            }
        }
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut state = 0usize;
        for (pos, &c) in norm.iter().enumerate() {
            state = self.ac.step(state, c);
            // A full needle redacts wherever it appears, even a
            // short (<4 char) one embedded in a longer token
            // (`XA1Y` quoting serial `A1`): standalone-only
            // matching left exactly that leak. A >=8 char prefix
            // fragment of a longer needle (state depth) redacts
            // too, wherever it appears.
            let depth = self.ac.nodes[state].depth;
            let len = self.ac.nodes[state]
                .out_len
                .max(if depth >= 8 { depth } else { 0 });
            if len > 0 && len <= pos + 1 {
                ranges.push((pos + 1 - len, pos + 1));
            }
        }
        // Truncation partials at either boundary (>=3 chars).
        let suffix_partial = self.ac.boundary_partial(state);
        if suffix_partial >= 3 && suffix_partial <= norm.len() {
            ranges.push((norm.len() - suffix_partial, norm.len()));
        }
        // Reverse scan: a >=8 char suffix fragment of a needle,
        // wherever it appears, plus the start-boundary partial.
        let mut rstate = 0usize;
        for (rev_pos, &c) in norm.iter().rev().enumerate() {
            rstate = self.rev_ac.step(rstate, c);
            let depth = self.rev_ac.nodes[rstate].depth;
            let len = self.rev_ac.nodes[rstate]
                .out_len
                .max(if depth >= 8 { depth } else { 0 });
            let start = norm.len() - 1 - rev_pos;
            if len > 0 && start + len <= norm.len() {
                ranges.push((start, start + len));
            }
        }
        let prefix_partial = self.rev_ac.boundary_partial(rstate);
        if prefix_partial >= 3 && prefix_partial <= norm.len() {
            ranges.push((0, prefix_partial));
        }
        if !ranges.is_empty() {
            ranges.sort_unstable();
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for r in ranges {
                match merged.last_mut() {
                    Some(last) if r.0 <= last.1 => last.1 = last.1.max(r.1),
                    _ => merged.push(r),
                }
            }
            let mut built = String::with_capacity(out.len());
            let mut cursor = 0usize;
            for (a, b) in merged {
                let (s, e) = (spans[a].0, spans[b - 1].1);
                if s > cursor {
                    built.push_str(&out[cursor..s]);
                }
                built.push_str("[redacted]");
                cursor = e;
            }
            built.push_str(&out[cursor..]);
            out = built;
        }
        redact_secret_shapes(&out)
    }
    /// Redact a device id: win instance segment masked whole,
    /// then every needle/shape in the remainder.
    pub(crate) fn redact_id(&self, id: &str) -> String {
        if id.chars().take(8193).count() > 8192 {
            return "[redacted]".into();
        }
        if win_serial_segment(id).is_some() {
            let trimmed = id.trim_end_matches(['\\', '/']);
            let masked = match trimmed.rfind(['\\', '/']) {
                Some(idx) => format!("{}{}[redacted]", &trimmed[..idx], &trimmed[idx..idx + 1]),
                None => "win:[redacted]".into(),
            };
            return self.redact(&masked);
        }
        self.redact(id)
    }
}

fn redact_exact_value(seg: &str, field: &str) -> String {
    let mut out = field.replace(seg, "[redacted]");
    // Boundary partials, longest first. Slice the segment at
    // precomputed char boundaries instead of collecting a fresh
    // prefix/suffix String per length (quadratic in segment
    // length, repeated for every exported field), and never try
    // a partial longer than the field it must fit inside.
    let seg_chars = seg.chars().count();
    let max_k = seg_chars
        .saturating_sub(1)
        .min(out.chars().take(seg_chars).count());
    if seg_chars >= 4 && max_k >= 3 {
        // Only the boundary windows a partial can occupy:
        // prefix bounds for k <= max_k, suffix starts likewise.
        let prefix_bounds: Vec<usize> =
            seg.char_indices().map(|(i, _)| i).take(max_k + 1).collect();
        let suffix_starts: Vec<usize> = seg
            .char_indices()
            .map(|(i, _)| i)
            .skip(seg_chars - max_k)
            .collect();
        for k in (3..=max_k).rev() {
            if let Some(head) = out.strip_suffix(&seg[..prefix_bounds[k]]) {
                out = format!("{head}[redacted]");
                break;
            }
            if let Some(tail) = out.strip_prefix(&seg[suffix_starts[max_k - k]..]) {
                out = format!("[redacted]{tail}");
                break;
            }
        }
    }
    out
}

/// The instance-serial segment of a `win:` id (after the last
/// backslash; the whole remainder when there is none).
pub(crate) fn win_serial_segment(id: &str) -> Option<&str> {
    let rest = if id.len() >= 4 && id.is_char_boundary(4) && id[..4].eq_ignore_ascii_case("win:") {
        &id[4..]
    } else {
        return None;
    };
    // Last non-empty segment: a trailing separator must not make
    // the serial invisible to redaction. Both `\\` and `/` split:
    // an id respelled with forward slashes (`win:USB/VID/SERIAL`)
    // carries the same serial in its last segment.
    rest.rsplit(['\\', '/']).find(|seg| !seg.is_empty())
}

/// Redact the win: instance serial from an exported id/name/field:
/// the id's last segment becomes `[redacted]`, and any occurrence
/// of that segment in other fields (a name that fell back to the
/// instance id, a location quoting it) is replaced too. Matching
/// is alphanumeric-normalized, so format chars or separator
/// respellings (`SECRET\u{200b}123`, `SECRET 123`, `AA-BB-..` for
/// `aa:bb:..`) cannot slip the serial past, and a partial serial
/// left at a truncation boundary is redacted too.
pub(crate) fn redact_win_field(device_id: &str, field: &str) -> String {
    if field.chars().take(8193).count() > 8192 {
        return "[redacted]".into();
    }
    let Some(seg) = win_serial_segment(device_id) else {
        return field.to_string();
    };
    if field == device_id {
        let trimmed = field.trim_end_matches(['\\', '/']);
        let masked = match trimmed.rfind(['\\', '/']) {
            Some(i) => format!("{}{}[redacted]", &trimmed[..i], &trimmed[i..i + 1]),
            None => "win:[redacted]".into(),
        };
        // The serial may also appear in an earlier segment
        // (`win:SECRET\\VID\\SECRET`): scan the masked form too.
        return redact_value_occurrences(seg, &masked);
    }
    redact_value_occurrences(seg, field)
}

/// Redact every occurrence of one sensitive value from a field,
/// alphanumeric-normalized, including a >=3-char partial left at
/// either boundary by truncation. Non-ASCII values (no ASCII
/// alphanumeric needle) are matched as exact text, plus a
/// boundary partial, instead of passing through unchanged.
pub(crate) fn redact_value_occurrences(seg: &str, field: &str) -> String {
    FieldRedactor::from_values(std::iter::once(seg)).redact(field)
}
fn csv_cell(s: &str) -> String {
    // Strip control/bidi/format chars first: they spoof identity
    // in a spreadsheet and importers strip them before deciding a
    // cell is a formula, so the formula probe runs on the
    // stripped text (leading whitespace incl. NBSP looked past;
    // `|` starts a formula in some importers too).
    let stripped = export_field(s);
    let guarded = if stripped.trim_start().starts_with(['=', '+', '-', '@', '|']) {
        format!("'{stripped}")
    } else {
        stripped
    };
    if guarded.contains([',', '"', ';'])
        || guarded.starts_with(char::is_whitespace)
        || guarded.ends_with(char::is_whitespace)
    {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

/// True for chars JSON output must escape rather than emit raw:
/// controls, DEL, and the bidi/format set `sanitize_untrusted`
/// strips. Predicate only — no per-char allocation.
fn json_needs_escape(c: char) -> bool {
    (c as u32) < 0x20
        || c == '\u{7f}'
        || (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
        )
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if json_needs_escape(c) => {
                // Astral chars need a UTF-16 surrogate pair; a
                // 5+-hex-digit \u escape is invalid JSON.
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

pub fn export_inventory_csv(devices: &[Device]) -> String {
    let batch = crate::devices_redactor(devices.iter());
    let mut out = String::from("id,name,category,status,manufacturer,driver,bus,location\n");
    for d in devices.iter().take(EXPORT_MAX_ROWS) {
        // Redact before truncation: truncating first left a
        // serial prefix followed by the marker, which neither
        // full nor boundary-partial matching could see.
        let f = |v: &str| {
            csv_cell(&export_field(
                &batch.redact(&crate::sanitize_untrusted(v, 2048)),
            ))
        };
        let fid = |v: &str| csv_cell(&export_field(&batch.redact_id(v)));
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            fid(&d.id),
            f(&d.name),
            csv_cell(d.category.label()),
            csv_cell(d.status.label()),
            f(d.manufacturer.as_deref().unwrap_or("")),
            f(d.driver.as_deref().unwrap_or("")),
            f(&d.bus),
            f(&d.location)
        ));
    }
    if devices.len() > EXPORT_MAX_ROWS {
        out.push_str(&format!(
            "# truncated: omitted {} rows\n",
            devices.len() - EXPORT_MAX_ROWS
        ));
    }
    out
}

pub fn export_inventory_json(devices: &[Device]) -> String {
    let batch = crate::devices_redactor(devices.iter());
    let mut out = String::from("[\n");
    let capped: Vec<&Device> = devices.iter().take(EXPORT_MAX_ROWS).collect();
    let truncated = devices.len() > EXPORT_MAX_ROWS;
    for (i, d) in capped.iter().enumerate() {
        let f = |v: &str| {
            json_escape(&export_field(
                &batch.redact(&crate::sanitize_untrusted(v, 2048)),
            ))
        };
        let fid = |v: &str| json_escape(&export_field(&batch.redact_id(v)));
        out.push_str(&format!(
            "  {{\"id\": \"{}\", \"name\": \"{}\", \"category\": \"{}\", \"status\": \"{}\", \"manufacturer\": {}, \"driver\": {}, \"bus\": \"{}\", \"location\": \"{}\"}}{}\n",
            fid(&d.id),
            f(&d.name),
            json_escape(d.category.label()),
            json_escape(d.status.label()),
            d.manufacturer
                .as_ref()
                .map(|m| format!("\"{}\"", f(m)))
                .unwrap_or_else(|| "null".into()),
            d.driver
                .as_ref()
                .map(|m| format!("\"{}\"", f(m)))
                .unwrap_or_else(|| "null".into()),
            f(&d.bus),
            f(&d.location),
            if i + 1 == capped.len() && !truncated {
                ""
            } else {
                ","
            }
        ));
    }
    if truncated {
        out.push_str(&format!(
            "  {{\"truncated\": true, \"omitted\": {}}}\n",
            devices.len() - EXPORT_MAX_ROWS
        ));
    }
    out.push_str("]\n");
    out
}

/// Count devices by status, for an inventory header line.
pub fn status_counts(devices: &[Device]) -> [(Status, usize); 4] {
    let mut counts = [
        (Status::Working, 0),
        (Status::NoDriver, 0),
        (Status::Disabled, 0),
        (Status::Unknown, 0),
    ];
    for d in devices {
        for (status, n) in counts.iter_mut() {
            if *status == d.status {
                *n += 1;
            }
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering;

    fn dev(id: &str, name: &str, driver: Option<&str>, status: Status) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: driver.map(str::to_string),
            bus: "pci".into(),
            location: "PCI bus 0".into(),
            sysfs_path: Some(format!("/sys/{id}")),
            properties: Vec::new(),
        }
    }

    #[test]
    fn diff_added_removed_changed() {
        let before = vec![
            dev("pci:1", "NIC", Some("e1000e"), Status::Working),
            dev("pci:2", "Old Wi-Fi", Some("iwlwifi"), Status::Working),
            dev("pci:3", "GPU", Some("i915"), Status::Working),
        ];
        let mut gpu = dev("pci:3", "GPU", Some("xe"), Status::Working);
        gpu.properties = vec![("Driver version".into(), "2.0".into())];
        let after = vec![
            dev("pci:1", "NIC", Some("e1000e"), Status::Working),
            gpu,
            dev("usb:1", "Webcam", None, Status::NoDriver),
        ];
        let diff = diff_inventories(&before, &after);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.changed.len(), 1);
        assert!(diff.changed[0]
            .changes
            .iter()
            .any(|c| c.contains("i915 -> xe")));
        assert!(diff_inventories(&before, &before).is_empty());
    }

    #[test]
    fn duplicates_by_id_path_and_name() {
        let mut a = dev("pci:1", "NIC", None, Status::Working);
        let b = dev("pci:1", "NIC", None, Status::Working);
        let mut c = dev("pci:2", "NIC", None, Status::Working);
        c.sysfs_path = a.sysfs_path.clone();
        a.sysfs_path = Some("/sys/shared".into());
        c.sysfs_path = Some("/sys/shared".into());
        let groups = find_duplicates(&[a, b, c]);
        assert!(groups.iter().any(|g| g.reason.contains("enumerated")));
        assert!(groups.iter().any(|g| g.reason.contains("sysfs path")));
        assert!(groups.iter().any(|g| g.reason.contains("named")));
        // Same name, different bus: not a duplicate.
        let mut usb = dev("usb:9", "NIC", None, Status::Working);
        usb.bus = "usb".into();
        usb.sysfs_path = Some("/sys/usb9".into());
        let pci = dev("pci:9", "NIC", None, Status::Working);
        assert!(find_duplicates(&[usb, pci]).is_empty());
    }

    #[test]
    fn driver_versions_and_dates() {
        assert_eq!(
            compare_driver_versions("31.0.101.5590", "31.0.101.4502"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_driver_versions("1.2", "1.2.0"),
            Some(Ordering::Equal)
        );
        assert_eq!(compare_driver_versions("2.0", "10.0"), Some(Ordering::Less));
        assert_eq!(compare_driver_versions("", "1.0"), None);

        let today = parse_driver_date("2026-12-18").unwrap();
        assert_eq!(parse_driver_date("12/18/2026"), Some(today));
        assert_eq!(parse_driver_date("2026-13-01"), None);
        let mut old = dev("pci:1", "NIC", Some("e1000e"), Status::Working);
        old.properties = vec![("Driver date".into(), "2020-01-01".into())];
        let mut fresh = dev("pci:2", "GPU", Some("xe"), Status::Working);
        fresh.properties = vec![("Driver date".into(), "2026-12-01".into())];
        let stale = stale_drivers(&[old, fresh], today, 730);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].device_id, "pci:1");
        assert!(stale[0].age_days > 2000);
    }

    #[test]
    fn problem_codes_catalog() {
        let c43 = problem_code(43).unwrap();
        assert!(c43.title.contains("stopped"));
        assert!(c43.confirmation_required);
        assert!(!problem_code(22).unwrap().confirmation_required);
        assert!(problem_code(999).is_none());
        assert!(problem_code(0).is_none());

        let mut d = dev("pci:1", "NIC", None, Status::Unknown);
        d.properties = vec![("Problem code".into(), "43".into())];
        let found = problem_code_devices(&[d]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, 43);
        assert!(found[0].2.is_some());
    }

    #[test]
    fn proof116_problem_code_devices_canonical_parity() {
        // Same spellings reported_problem_code accepts/refuses; a
        // signed or zero-padded code is a different writer.
        for (raw, want) in [
            ("43", Some(43)),
            ("Code 28", Some(28)),
            ("0x1c", Some(28)),
            ("+43", None),
            ("043", None),
            ("43 ", Some(43)),
            ("0", None),
        ] {
            let mut d = dev("pci:1", "NIC", None, Status::Unknown);
            d.properties = vec![("Problem code".into(), raw.into())];
            let found = problem_code_devices(&[d]);
            assert_eq!(found.first().map(|f| f.1), want, "{raw:?}");
        }
    }

    #[test]
    fn export_escapes_and_guards() {
        let mut d = dev(
            "pci:1",
            "=HYPERLINK(\"x\")",
            Some("drv,\"q\""),
            Status::Working,
        );
        d.manufacturer = None;
        let csv = export_inventory_csv(&[d.clone()]);
        assert!(csv.contains("'=HYPERLINK"), "{csv}");
        let json = export_inventory_json(&[d]);
        assert!(json.contains("\\\"x\\\""), "{json}");
        assert!(json.contains("\"manufacturer\": null"));
        assert_eq!(
            status_counts(&[dev("a", "A", None, Status::Working)])[0].1,
            1
        );
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    use std::cmp::Ordering;
    #[test]
    fn proof55_version_compare_strict() {
        assert_eq!(compare_driver_versions("abc", "1.0"), None);
        assert_eq!(compare_driver_versions("1..2", "1.2"), None);
        assert_eq!(compare_driver_versions("01", "1"), Some(Ordering::Equal));
        assert_eq!(
            compare_driver_versions("99999999999999999999999", "1"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_driver_versions("1.2.3.4.5.6.7.8.9", "1.2.3.4.5.6.7.8.0"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_driver_versions("v1.2", "1.2"), None);
    }
    #[test]
    fn proof55_driver_date_calendar_strict() {
        for bad in [
            "2026-02-31",
            "2026-04-31",
            "2023-02-29",
            "+2026-01-01",
            "2026-1-1",
            "01/32/2026",
            "2/30/2026",
        ] {
            assert_eq!(parse_driver_date(bad), None, "{bad}");
        }
        assert!(parse_driver_date("2024-02-29").is_some());
    }
}

#[cfg(test)]
mod proof72_tests {
    use super::*;
    #[test]
    fn proof72_version_shape_and_stale_threshold() {
        assert_eq!(compare_driver_versions("1-2", "1.2"), None);
        assert_eq!(compare_driver_versions("1_2", "1.2"), None);
        assert_eq!(compare_driver_versions(" 1.2", "1.2"), None);
        assert_eq!(compare_driver_versions("1.2 ", "1.2"), None);
        assert_eq!(parse_driver_date(" 2026-01-01"), None);
        let today = parse_driver_date("2026-12-18").unwrap();
        let mut fresh = dev72("pci:2", "2026-12-01");
        assert!(stale_drivers(&[fresh.clone()], today, -1).is_empty());
        fresh.properties = vec![("Driver date".into(), "2027-01-01".into())];
        assert!(stale_drivers(&[fresh], today, -100).is_empty());
    }
    fn dev72(id: &str, date: &str) -> Device {
        let mut d = crate::Device {
            id: id.into(),
            name: "GPU".into(),
            category: Category::Display,
            status: Status::Working,
            manufacturer: None,
            driver: Some("xe".into()),
            location: String::new(),
            bus: "pci".into(),
            sysfs_path: None,
            properties: vec![("Driver date".into(), date.into())],
        };
        d.properties[0].1 = date.into();
        d
    }
}

#[cfg(test)]
mod proof143_tests {
    use super::*;
    fn dev(name: &str) -> Device {
        Device {
            id: "pci:1".into(),
            name: name.into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("e1000e".into()),
            bus: "pci".into(),
            location: "PCI 0".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }
    #[test]
    fn proof143_inventory_export_formula_and_json_spoof_guards() {
        // Control/bidi/format chars are stripped from CSV cells;
        // the formula guard runs on the stripped text.
        for name in [
            " =cmd",
            "\t=cmd",
            "\u{a0}=cmd",
            "\u{200b}=cmd",
            "|cmd",
            "a\rb",
            " pad ",
        ] {
            let csv = export_inventory_csv(&[dev(name)]);
            let row = csv.lines().nth(1).unwrap();
            assert!(
                !row.chars().any(|c| c.is_control() || c == '\u{200b}'),
                "{name:?} -> {row:?}"
            );
            if name.contains("=cmd") || name == "|cmd" {
                assert!(row.contains('\''), "{name:?} -> {row:?}");
            }
            assert!(
                !row.contains(", =cmd") && !row.contains(",\t=cmd"),
                "{row:?}"
            );
        }
        assert!(export_inventory_csv(&[dev("a\rb")]).contains(",ab,"));
        // Export fields strip control/bidi/format chars before
        // escaping, so the JSON name is inert plain text.
        let json = export_inventory_json(&[dev("a\u{202e}b\u{2028}c\u{7f}d")]);
        assert!(json.contains("\"name\": \"abcd\""), "{json}");
        assert!(!json.contains('\u{202e}'));
        // Astral format chars escape as a surrogate pair, never a
        // 5-hex-digit \u sequence.
        assert_eq!(json_escape("\u{1bca0}"), "\\ud82f\\udca0");
    }
}

#[cfg(test)]
mod resume2_tests {
    use super::*;
    use std::cmp::Ordering;

    fn dev(id: &str, name: &str) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Usb,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: "usb".into(),
            location: "Port 1".into(),
            sysfs_path: Some(format!("/sys/{id}")),
            properties: vec![],
        }
    }

    #[test]
    fn diff_counts_duplicates_and_compares_all_fields() {
        let a = dev("usb:1", "Keyboard");
        // Duplicate copy appears: counted, not collapsed.
        let diff = diff_inventories(&[a.clone()], &[a.clone(), a.clone()]);
        assert_eq!(diff.unchanged, 0);
        assert_eq!(diff.changed.len(), 1, "{diff:?}");
        assert!(diff.changed[0]
            .changes
            .iter()
            .any(|c| c == "copies: 1 -> 2"));
        // Duplicate added/removed copies each counted.
        let diff = diff_inventories(&[], &[a.clone(), a.clone()]);
        assert_eq!(diff.added.len(), 2);
        let diff = diff_inventories(&[a.clone(), a.clone()], &[]);
        assert_eq!(diff.removed.len(), 2);
        // bus/location/sysfs/properties changes are seen.
        let mut b = a.clone();
        b.bus = "usb3".into();
        b.location = "Port 2".into();
        b.sysfs_path = Some("/sys/other".into());
        b.properties = vec![("Firmware".into(), "2.0".into())];
        let diff = diff_inventories(&[a.clone()], &[b]);
        let changes = &diff.changed[0].changes;
        for want in [
            "bus: usb -> usb3",
            "location: Port 1 -> Port 2",
            "sysfs_path:",
            "property Firmware: (none) -> 2.0",
        ] {
            assert!(
                changes.iter().any(|c| c.contains(want)),
                "{want} in {changes:?}"
            );
        }
        // Interpolated strings are sanitized.
        let mut evil = a.clone();
        evil.name = "Key\u{202e}board".into();
        let diff = diff_inventories(&[], &[evil]);
        assert!(!diff.added[0].contains('\u{202e}'), "{:?}", diff.added);
    }

    #[test]
    fn duplicates_location_sysfs_normalize_and_empty_skip() {
        // Two identical keyboards on different ports: not flagged.
        let mut k1 = dev("usb:1", "Keyboard");
        let mut k2 = dev("usb:2", "Keyboard");
        k2.location = "Port 2".into();
        assert!(find_duplicates(&[k1.clone(), k2.clone()]).is_empty());
        // Same location+sysfs (normalized): flagged.
        k2.location = " port  1 ".into();
        k2.sysfs_path = Some("/sys/usb:1/".into());
        k1.name = " KEYBOARD ".into();
        k1.bus = "USB".into();
        let groups = find_duplicates(&[k1, k2]);
        assert!(
            groups.iter().any(|g| g.reason.contains("named")),
            "{groups:?}"
        );
        // Empty name/bus carry no identity.
        let mut e1 = dev("usb:3", "");
        let mut e2 = dev("usb:4", "  ");
        e1.sysfs_path = None;
        e2.sysfs_path = None;
        assert!(find_duplicates(&[e1, e2]).is_empty());
        let mut e1 = dev("usb:5", "Keyboard");
        let mut e2 = dev("usb:6", "Keyboard");
        e1.bus = String::new();
        e2.bus = " ".into();
        e1.sysfs_path = None;
        e2.sysfs_path = None;
        assert!(find_duplicates(&[e1, e2]).is_empty());
    }

    #[test]
    fn stale_driver_candidates_and_duplicate_poison() {
        let today = parse_driver_date("2026-12-18").unwrap();
        // Unparseable first key, parseable second: still judged.
        let mut d = dev("pci:1", "NIC");
        d.properties = vec![
            ("Driver date".into(), "not-a-date".into()),
            ("driver_date".into(), "2020-01-01".into()),
        ];
        assert_eq!(stale_drivers(&[d.clone()], today, 730).len(), 1);
        // Duplicate key poisons even when identical.
        d.properties = vec![
            ("Driver date".into(), "2020-01-01".into()),
            ("Driver date".into(), "2020-01-01".into()),
        ];
        assert!(stale_drivers(&[d.clone()], today, 730).is_empty());
        // Two parseable candidates disagreeing poison.
        d.properties = vec![
            ("Driver date".into(), "2020-01-01".into()),
            ("driver_date".into(), "2021-01-01".into()),
        ];
        assert!(stale_drivers(&[d], today, 730).is_empty());
    }

    #[test]
    fn version_suffix_ordering_and_caps() {
        assert_eq!(
            compare_driver_versions("1.0a", "1.0.1"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_driver_versions("1.0.1", "1.0a"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_driver_versions("1.0a", "1.0"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_driver_versions("1.0a", "1.0b"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_driver_versions("1.0a", "1.0.0"),
            Some(Ordering::Greater)
        );
        // Caps: oversized input/component/suffix are not versions.
        assert_eq!(compare_driver_versions(&"1".repeat(200), "1.0"), None);
        assert_eq!(
            compare_driver_versions(&format!("1.{}", "2".repeat(40)), "1.0"),
            None
        );
        assert_eq!(
            compare_driver_versions(&format!("1.0{}", "a".repeat(20)), "1.0"),
            None
        );
    }

    #[test]
    fn export_caps_redaction_and_confirmation() {
        // win: instance serial redacted from id and name.
        let mut w = dev("win:USB\\VID_05AC\\SECRET123", "SECRET123");
        w.location = "Port SECRET123".into();
        let csv = export_inventory_csv(&[w.clone()]);
        assert!(!csv.contains("SECRET123"), "{csv}");
        assert!(csv.contains("win:USB\\VID_05AC\\[redacted]"), "{csv}");
        let json = export_inventory_json(&[w]);
        assert!(!json.contains("SECRET123"), "{json}");
        // Field cap with truncation marker (CSV + JSON).
        let long = dev("usb:1", &"x".repeat(600));
        let csv = export_inventory_csv(&[long.clone()]);
        assert!(csv.contains("[truncated]"), "{csv}");
        assert!(!csv.contains(&"x".repeat(600)));
        let json = export_inventory_json(&[long]);
        assert!(json.contains("[truncated]"), "{json}");
        // Row cap with truncation marker.
        let many: Vec<Device> = (0..EXPORT_MAX_ROWS + 3)
            .map(|i| dev(&format!("usb:{i}"), "Keyboard"))
            .collect();
        let csv = export_inventory_csv(&many);
        assert!(csv.contains("# truncated: omitted 3 rows"), "csv tail");
        assert_eq!(csv.lines().count(), EXPORT_MAX_ROWS + 2);
        let json = export_inventory_json(&many);
        assert!(
            json.contains("\"truncated\": true, \"omitted\": 3"),
            "json tail"
        );
        // Consequential remediation plans require confirmation.
        for code in [28, 29, 44, 48, 52] {
            assert!(
                problem_code(code).unwrap().confirmation_required,
                "code {code}"
            );
        }
    }
}

#[cfg(test)]
mod devmgr4_tests {
    use super::*;
    fn dev(id: &str, name: &str) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Usb,
            status: Status::Working,
            manufacturer: None,
            driver: None,
            bus: "usb".into(),
            location: "Port secret123".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }
    #[test]
    fn redaction_survives_format_chars_case_and_trailing_slash() {
        let d = dev("win:USB\\VID\\SECRET123\\", "SECRET\u{200b}123");
        let csv = export_inventory_csv(&[d.clone()]);
        assert!(!csv.contains("SECRET123"), "{csv}");
        assert!(!csv.to_ascii_lowercase().contains("secret123"), "{csv}");
        let json = export_inventory_json(&[d]);
        assert!(!json.to_ascii_lowercase().contains("secret123"), "{json}");
        assert_eq!(
            redact_win_field("win:A\\B\\A1B", "Port A1B here"),
            "Port [redacted] here"
        );
    }
    #[test]
    fn duplicate_ids_are_exact() {
        let groups = find_duplicates(&[dev("pci:ABC", "x"), dev("pci:abc", "y")]);
        assert!(
            groups.iter().all(|g| !g.reason.contains("enumerated")),
            "{groups:?}"
        );
    }
}

#[cfg(test)]
mod devmgr6_tests {
    use super::*;
    fn dev(id: &str, name: &str) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: "pci".into(),
            location: "slot SECRET123".into(),
            sysfs_path: Some("/sys/SECRET123".into()),
            properties: vec![("Serial".into(), "SECRET123".into())],
        }
    }
    #[test]
    fn export_redacts_before_truncation_and_json_has_location() {
        let serial = "S".repeat(100);
        let mut d = dev(
            &format!("win:PCI\\VID_1\\{serial}"),
            &format!("{}{serial}", "x".repeat(450)),
        );
        d.properties.clear();
        d.location = "slot".into();
        d.sysfs_path = None;
        let csv = export_inventory_csv(&[d.clone()]);
        assert!(!csv.contains(&"S".repeat(20)), "{csv}");
        let json = export_inventory_json(&[d]);
        assert!(json.contains("\"location\""), "{json}");
        assert!(!json.contains("SECRET123"), "{json}");
    }
    #[test]
    fn redact_edges() {
        // Serial in an earlier segment too.
        let out = redact_win_field(
            "win:SECRET123\\VID\\SECRET123",
            "win:SECRET123\\VID\\SECRET123",
        );
        assert!(!out.contains("SECRET123"), "{out}");
        // Non-ASCII serial exact + partial.
        assert_eq!(
            redact_win_field("win:PCI\\éééé", "name éééé x"),
            "name [redacted] x"
        );
        // Full plus truncated partial copy.
        let out = redact_win_field("win:PCI\\SECRET123", "SECRET123 and SECRE");
        assert!(!out.contains("SECRE"), "{out}");
    }
    #[test]
    fn duplicate_reasons_redact_serials() {
        let a = dev("usb:1", "SECRET123");
        let mut b = dev("usb:2", "SECRET123");
        b.sysfs_path = a.sysfs_path.clone();
        let groups = find_duplicates(&[a, b]);
        assert!(!groups.is_empty());
        for g in &groups {
            assert!(!g.reason.contains("SECRET123"), "{}", g.reason);
        }
    }
}

#[cfg(test)]
mod depth_audit_tests {
    use super::*;

    fn dev(id: &str, name: &str) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Usb,
            status: Status::Working,
            manufacturer: None,
            driver: None,
            bus: "usb".into(),
            location: "Port 1".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }

    #[test]
    fn redactor_needle_set_is_capped_and_fails_closed() {
        // One mega-value: bounded construction, whole-field refusal
        // instead of a trie proportional to the value.
        let mega = "A".repeat(300_000);
        let r = FieldRedactor::from_values(std::iter::once(mega.as_str()));
        assert_eq!(r.redact("ordinary field"), "[redacted]");
        // Many distinct values past the pattern-char cap likewise.
        let many: Vec<String> = (0..30_000).map(|i| format!("SERIAL{i:08}XYZ")).collect();
        let r = FieldRedactor::from_values(many.iter().map(|v| v.as_str()));
        assert_eq!(r.redact("ordinary field"), "[redacted]");
        // A normal set still redacts only the needle.
        let r = FieldRedactor::from_values(std::iter::once("SECRET123"));
        assert_eq!(r.redact("hub SECRET123 here"), "hub [redacted] here");
    }

    #[test]
    fn redact_unbounded_field_fails_closed() {
        let r = FieldRedactor::from_values(std::iter::once("SECRET123"));
        assert_eq!(r.redact(&"x".repeat(9_000)), "[redacted]");
        assert_eq!(r.redact_id(&"x".repeat(9_000)), "[redacted]");
        assert_eq!(redact_secret_shapes(&"x".repeat(9_000)), "[redacted]");
        // Known-prefix token still masked without a lowercase copy.
        assert_eq!(
            redact_secret_shapes("tok GHP_abcdefghijklmnop end"),
            "tok [redacted] end"
        );
    }

    #[test]
    fn exact_partial_redaction_still_works_for_long_segment() {
        // Long un-foldable segment: boundary partials at either
        // end redact, unrelated short fields pass through.
        let seg = "漢".repeat(4_000);
        let r = FieldRedactor::from_values(std::iter::once(seg.as_str()));
        assert_eq!(r.redact("plain field"), "plain field");
        let tail_partial = format!("name {}", "漢".repeat(10));
        assert_eq!(r.redact(&tail_partial), "name [redacted]");
        let head_partial = format!("{} name", "漢".repeat(10));
        assert_eq!(r.redact(&head_partial), "[redacted] name");
    }

    #[test]
    fn diff_mega_ids_group_without_cloning_or_leaking() {
        let id = format!("usb:{}", "x".repeat(5_000));
        let before = vec![dev(&id, "Hub")];
        let after = vec![dev(&id, "Hub renamed")];
        let diff = diff_inventories(&before, &after);
        assert_eq!(diff.changed.len(), 1, "{diff:?}");
        assert!(diff.changed[0].id.chars().count() <= 256);
        assert_eq!(diff_inventories(&before, &before).unchanged, 1);
    }
}

#[cfg(test)]
mod reapply_tests {
    use super::*;

    #[test]
    fn secret_shapes_jwt_assignments_and_long_mixed_24() {
        // JWT masked whole.
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123";
        let out = redact_secret_shapes(&format!("auth {jwt} end"));
        assert!(!out.contains("eyJ"), "{out}");
        assert!(!out.contains("signaturepart"), "{out}");
        // Assignments mask the value whatever its shape/length.
        for (input, leaked) in [
            ("password=hunter2", "hunter2"),
            ("password: hunter2", "hunter2"),
            ("\"password\": \"hunter2\"", "hunter2"),
            ("token = abc123", "abc123"),
            ("secret: xyz-789", "xyz-789"),
            ("api_key=keyvalue1", "keyvalue1"),
            ("access_token=tokvalue1", "tokvalue1"),
            ("pin=1234", "1234"),
            ("Authorization: Bearer bearervalue1", "bearervalue1"),
            ("Bearer bearervalue2", "bearervalue2"),
        ] {
            let out = redact_secret_shapes(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
            assert!(out.contains("[redacted]"), "{input} -> {out}");
        }
        // Ordinary prose mentioning the words is not an assignment.
        assert_eq!(
            redact_secret_shapes("token count is secret"),
            "token count is secret"
        );
        // Long mixed token at 24 chars (was 40).
        let tok = "AbC123dEf456GhI789jKl012";
        assert_eq!(tok.len(), 24);
        let out = redact_secret_shapes(&format!("note {tok} end"));
        assert!(!out.contains(tok), "{out}");
    }

    #[test]
    fn auth_schemes_bearer_assignment_and_escaped_quotes() {
        for (input, leaked) in [
            // Basic credential after the scheme word.
            ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Authorization=Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            // Digest params past the first token.
            (
                "Authorization: Digest username=\"u\", response=\"respsecret\"",
                "respsecret",
            ),
            // Unknown scheme: first token may be the credential.
            ("Authorization: abcsecret trailing", "abcsecret"),
            // bearer= / bearer: assignment spellings.
            ("bearer=tokvalue9", "tokvalue9"),
            ("bearer: tokvalue9", "tokvalue9"),
            ("bearer = tokvalue9", "tokvalue9"),
            // Escaped quote does not end the quoted value.
            ("password=\"a\\\"bsecret\" tail", "bsecret"),
            ("password='a\\'bsecret' tail", "bsecret"),
            // Escaped space stays inside an unquoted value.
            ("password=a\\ bsecret tail", "bsecret"),
        ] {
            let out = redact_secret_shapes(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
            assert!(out.contains("[redacted]"), "{input} -> {out}");
        }
        // Scheme word stays visible, trailing prose preserved.
        assert_eq!(
            redact_secret_shapes("Authorization: Basic dXNlcjpwYXNz end"),
            "Authorization: Basic [redacted] end"
        );
        assert_eq!(
            redact_secret_shapes("Authorization: Bearer bearervalue1 end"),
            "Authorization: Bearer [redacted] end"
        );
    }

    #[test]
    fn short_needle_redacts_embedded_anywhere() {
        for needle in ["A1", "X9Z", "7"] {
            let r = FieldRedactor::from_values(std::iter::once(needle));
            let field = format!("pre{needle}post");
            let out = r.redact(&field);
            assert!(!out.contains(needle), "{needle} in {field} -> {out}");
        }
        // Respelled short serial embedded too.
        let r = FieldRedactor::from_values(std::iter::once("A-1"));
        assert!(!r.redact("XA1Y").contains("A1"));
    }

    #[test]
    fn win_id_forward_slash_split_and_fragments() {
        // Forward-slash respelling: serial is the last segment.
        assert_eq!(
            win_serial_segment("win:USB/VID_1/SECRET123"),
            Some("SECRET123")
        );
        let out = redact_win_field("win:USB/VID_1/SECRET123", "win:USB/VID_1/SECRET123");
        assert_eq!(out, "win:USB/VID_1/[redacted]");
        let out = redact_win_field("win:USB/VID_1/SECRET123", "hub SECRET123 here");
        assert!(!out.contains("SECRET123"), "{out}");
        // >=8-char prefix/suffix fragments in the middle redact.
        let r = FieldRedactor::from_values(std::iter::once("SECRET123456"));
        assert!(!r.redact("hub SECRET12 here").contains("SECRET12"));
        assert!(!r.redact("hub ET123456 here").contains("ET123456"));
        // 3-char truncation fragments at either boundary redact.
        assert!(!r.redact("hub SEC").contains("SEC"));
        assert!(!r.redact("456 hub").contains("456"));
        // Split respelling still folds.
        assert!(!r.redact("hub SEC RET-123 456 here").contains("RET"));
    }
}

#[cfg(test)]
mod supplement_tests {
    use super::*;

    #[test]
    fn supplement_union_joined_marker_auth_url_arm() {
        for (input, leaked) in [
            ("bindpw=plainsecret", "plainsecret"),
            ("bindpw: plainsecret", "plainsecret"),
            ("bindpw correcthorse", "correcthorse"),
            ("db-bindpw: correcthorse", "correcthorse"),
            ("oauthcode=plainsecret", "plainsecret"),
            ("colleague#plainsecret", "plainsecret"),
            ("colleague/plainsecret", "plainsecret"),
            ("bindpw/plainsecret", "plainsecret"),
            ("bindpw@plainsecret", "plainsecret"),
            ("colleague@plainsecret", "plainsecret"),
            ("/bindpw/plainsecret", "plainsecret"),
            ("/bindpw/today", "today"),
            ("menu=[redacted] plainsecret", "plainsecret"),
            ("[redacted] plainsecret", "plainsecret"),
            ("colleague , plainsecret", "plainsecret"),
            ("colleague \\ menu \\ hunter2", "hunter2"),
            ("password! hunter2", "hunter2"),
            ("{password} hunter2", "hunter2"),
            ("--authorization=Custom-123 plainsecret", "plainsecret"),
            ("Authorization:Custom-123 plainsecret", "plainsecret"),
            ("Authorization: Bearer bearervalue1 end", "bearervalue1"),
            ("https://menu-plainsecret@host/x", "plainsecret"),
            ("https://host/x?bindpw=plainsecret&page=2", "plainsecret"),
            ("bindpw-plainsecret,y=2", "plainsecret"),
            ("bindpw&equals;plainsecret", "plainsecret"),
        ] {
            let out = redact_secret_shapes(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
            assert!(out.contains("[redacted]"), "{input} -> {out}");
            assert!(!out.contains("[redacted]]"), "{input} -> {out}");
        }
        // Benign list/query neighbours restore exact.
        assert!(redact_secret_shapes("bindpw-plainsecret,y=2").ends_with(",y=2"));
        assert!(
            redact_secret_shapes("https://host/x?bindpw=plainsecret&page=2").ends_with("&page=2")
        );
        assert_eq!(
            redact_secret_shapes("Authorization: Bearer bearervalue1 end"),
            "Authorization: Bearer [redacted] end"
        );
    }

    #[test]
    fn supplement_benign_neighbours_exact() {
        for input in [
            "monkey=banana",
            "secret-menu",
            "password-reset",
            "token-ring",
            "api/foo/bar",
            "fish & chips",
            "/home/user/today",
            "/var/log/app2024.log",
            "user@example.com",
            "user2024@example.com",
            "password@example.com",
            "theme=[redacted] dark",
            "[redacted] menu",
            "bindpw menu",
            "token count is secret",
            "colleague , today",
            "https://host/menu/today",
            "win:USB\\VID_05AC\\[redacted]",
            "Hub",
            "Port 1",
        ] {
            assert_eq!(redact_secret_shapes(input), input, "{input}");
        }
    }

    #[test]
    fn supplement_benign_conflicts_flagged_armed() {
        // Documented fail-closed conflicts: digit-bearing
        // chain segment and generic assignment carrying a
        // credential tail arm; bare-key path segment arms
        // its neighbour (pinned above).
        for input in ["colleague\\menu\\report2024", "menu=hunter2"] {
            let out = redact_secret_shapes(input);
            assert!(out.contains("[redacted]"), "{input} -> {out}");
        }
    }

    #[test]
    fn supplement2_shared_category_benign_pinned() {
        // Spaced alphabetic passphrase follower arms behind
        // every shared key, identity and foundation key
        // label category, not a finite local label list.
        for label in [
            "bindpw",
            "session",
            "apikey",
            "passphrase",
            "privatekey",
            "credential",
            "auth",
            "login",
            "username",
            "totp",
            "password",
            "token",
            "secret",
            "user",
            "account",
            "email",
            "userid",
            "loginname",
            "accountname",
            "emailaddress",
            "db-login",
            "user-name",
            "api",
            "private",
            "refresh",
            "code",
            "clientid",
            "mfa",
            "twofactor",
        ] {
            let input = format!("{label} correcthorse");
            let out = redact_secret_shapes(&input);
            assert!(!out.contains("correcthorse"), "{input} -> {out}");
            assert!(out.contains("[redacted]"), "{input} -> {out}");
            assert!(out.starts_with(label), "{input} -> {out}");
        }
        // Compound passphrase follower, same category.
        for input in [
            "login correct-horse",
            "bindpw correct-horse",
            "apikey correct-horse",
            "login banana",
        ] {
            let out = redact_secret_shapes(input);
            assert!(
                !out.contains("correct") && !out.contains("banana"),
                "{input} -> {out}"
            );
        }
        // Alphabetic tail in @-joined and marker-glued
        // forms arms like its digit/plainsecret twins.
        for (input, leaked) in [
            ("colleague@correcthorse", "correcthorse"),
            ("bindpw@correcthorse", "correcthorse"),
            ("menu@correcthorse", "correcthorse"),
            ("colleague@banana", "banana"),
            ("colleague@correct-horse", "correct"),
            ("bindpw/correcthorse", "correcthorse"),
            ("colleague#correcthorse", "correcthorse"),
            ("[redacted]correcthorse", "correcthorse"),
            ("menu=[redacted]correcthorse", "correcthorse"),
            ("[redacted]banana", "banana"),
        ] {
            let out = redact_secret_shapes(input);
            assert!(!out.contains(leaked), "{input} -> {out}");
            assert!(out.contains("[redacted]"), "{input} -> {out}");
        }
        assert_eq!(
            redact_secret_shapes("menu=[redacted]correcthorse"),
            "menu=[redacted][redacted]"
        );
        assert_eq!(
            redact_secret_shapes("colleague@correcthorse"),
            "colleague@[redacted]"
        );
        assert_eq!(
            redact_secret_shapes("login correcthorse"),
            "login [redacted]"
        );
        // Joined, encoded and spaced-separator spellings
        // of the same label category arm like the spaced
        // form, whatever joiner carries the tail.
        for input in [
            "login=correcthorse",
            "username=correcthorse",
            "login:correcthorse",
            "user=correcthorse",
            "account=correcthorse",
            "email=correcthorse",
            "api=correcthorse",
            "code=correcthorse",
            "mfa=correcthorse",
            "clientid=correcthorse",
            "client-id=correcthorse",
            "client-id correcthorse",
            "private=correcthorse",
            "refresh=correcthorse",
            "login%20correcthorse",
            "login&#32;correcthorse",
            "login&equals;correcthorse",
            "login\\u0020correcthorse",
            "login = correcthorse",
            "login : correcthorse",
            "login= correcthorse",
            "ｌｏｇｉｎ correcthorse",
            "login ｃｏｒｒｅｃｔｈｏｒｓｅ",
            "api-key correcthorse",
            "db-login correcthorse",
            "login CorrectHorse",
            "login CORRECTHORSE",
            "colleague@CorrectHorse",
            "[redacted]CorrectHorse",
        ] {
            let out = redact_secret_shapes(input);
            assert!(
                !out.to_ascii_lowercase().contains("correcthorse"),
                "{input} -> {out}"
            );
            assert!(out.contains("[redacted]"), "{input} -> {out}");
        }
        assert_eq!(
            redact_secret_shapes("username=correcthorse"),
            "username=[redacted]"
        );
        // A piece already carrying its tail judges its
        // own tail, never masks the next token instead
        // and shields its own.
        for input in [
            "login=correcthorse banana",
            "login=correcthorse login=correcthorse",
            "bindpw-plainsecret correcthorse",
        ] {
            let out = redact_secret_shapes(input);
            assert!(
                !out.contains("plainsecret")
                    && out.matches("[redacted]").count() >= 1
                    && !out.starts_with("login=correcthorse")
                    && !out.starts_with("bindpw-plainsecret"),
                "{input} -> {out}"
            );
        }
        // Marker-spaced and badge-joined alphabetic tails
        // arm like their glued/digit twins; the marker
        // itself is never re-masked or mangled.
        for input in [
            "[redacted] correcthorse",
            "[redacted] banana",
            "[redacted] alice",
            "menu=[redacted] correcthorse",
            "[redacted] correct-horse",
            "colleague+correcthorse",
            "colleague~correcthorse",
            "colleague!correcthorse",
            "colleague%correcthorse",
            "colleague(correcthorse)",
        ] {
            let out = redact_secret_shapes(input);
            assert!(
                !out.contains("correcthorse") && !out.contains("banana") && !out.contains("alice"),
                "{input} -> {out}"
            );
        }
        for (input, expected) in [
            ("[redacted]-plainsecret", "[redacted]-[redacted]"),
            ("menu=[redacted]-plainsecret", "menu=[redacted]-[redacted]"),
            ("bindpw@[redacted]", "bindpw@[redacted]"),
            ("/bindpw/[redacted]", "/bindpw/[redacted]"),
            (
                "https://login:correcthorse@host/x",
                "https://login:[redacted]@host/x",
            ),
            (
                "https://host/login/correcthorse",
                "https://host/login/[redacted]",
            ),
            (
                "https://host/x?login=correcthorse&page=2",
                "https://host/x?login=[redacted]&page=2",
            ),
            ("/login/correcthorse", "/login/[redacted]"),
            ("bindpw-plainsecret#y=2", "bindpw-[redacted]#y=2"),
            ("bindpw-plainsecret#today", "bindpw-[redacted]#today"),
            (
                "bindpw-plainsecret#correcthorse",
                "bindpw-[redacted]#[redacted]",
            ),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Benign query neighbour restores exact, like its
        // @ and list twins.
        assert_eq!(
            redact_secret_shapes("bindpw-plainsecret?y=2"),
            "bindpw-[redacted]?y=2"
        );
        assert_eq!(
            redact_secret_shapes("bindpw@plainsecret?y=2"),
            "bindpw@[redacted]?y=2"
        );
        assert!(
            redact_secret_shapes("bindpw-plainsecret?today").ends_with("?today"),
            "query neighbour lost"
        );
        assert!(
            redact_secret_shapes("colleague-plainsecret?y=2").ends_with("?y=2"),
            "query neighbour lost"
        );
        // Benign neighbours exact: prose topic followers,
        // valid emails, ordinary labels and paths.
        for input in [
            "bindpw menu",
            "token ring",
            "token count is secret",
            "password today",
            "login menu",
            "username menu",
            "login page",
            "username field",
            "account settings",
            "auth failed",
            "device correcthorse",
            "colleague correcthorse",
            "user@example.com",
            "password@example.com",
            "colleague@correcthorse.com",
            "menu@today.com",
            "[redacted]menu",
            "theme=[redacted]dark",
            "monkey=banana",
            "secret-menu",
            "/home/user/today",
            "https://host/menu/today",
            "https://host/user/today",
            "https://host/x?menu=correcthorse&page=2",
            "login=menu",
            "login = menu",
            "theme=dark",
            "host=server",
            "name=correcthorse",
            "colleague-correcthorse",
            "colleague=correcthorse",
            "colleague/correcthorse",
            "login alice",
            "[redacted] menu",
        ] {
            assert_eq!(redact_secret_shapes(input), input, "{input}");
        }
        // Documented fail-closed conflicts: an identity
        // label's ordinary noun follower, an alphabetic
        // tail in @/marker position, and a badge-joined
        // alphabetic segment arm.
        for input in [
            "email address",
            "colleague@today",
            "[redacted]today",
            "fish+chips",
        ] {
            let out = redact_secret_shapes(input);
            assert!(out.contains("[redacted]"), "{input} -> {out}");
        }
    }

    #[test]
    fn supplement3_encoded_joiner_identity_category_benign_pinned() {
        // Encoded/fullwidth/entity/escape joiner spelling
        // is badge material by category: an alphabetic
        // tail behind it masks exactly like its plain,
        // digit-bearing and plainsecret twins, whatever
        // joiner glyph the spelling encodes, and the
        // joiner spelling itself is preserved.
        for (input, expected) in [
            ("colleague%40correcthorse", "colleague%40[redacted]"),
            ("colleague＠correcthorse", "colleague＠[redacted]"),
            ("colleague&#64;correcthorse", "colleague&#64;[redacted]"),
            (
                "colleague&commat;correcthorse",
                "colleague&commat;[redacted]",
            ),
            ("colleague%2Dcorrecthorse", "colleague%2D[redacted]"),
            ("colleague－correcthorse", "colleague－[redacted]"),
            (
                "colleague\u{2010}correcthorse",
                "colleague\u{2010}[redacted]",
            ),
            ("colleague%40plainsecret", "colleague%40[redacted]"),
            ("colleague%40hunter2", "colleague%40[redacted]"),
            ("colleague@correcthorse", "colleague@[redacted]"),
            // Other joiner spellings, same category:
            // percent-encoded identifier/assignment/path/
            // list joiners, double-encoded and nested
            // spellings, entity hex, backslash escapes,
            // Unicode dashes and compat joiners,
            // combining/zero-width joiners.
            ("colleague%5Fcorrecthorse", "colleague%5F[redacted]"),
            ("colleague%2Fcorrecthorse", "colleague%2F[redacted]"),
            ("colleague%3Dcorrecthorse", "colleague%3D[redacted]"),
            ("colleague%3Acorrecthorse", "colleague%3A[redacted]"),
            ("colleague%7Ccorrecthorse", "colleague%7C[redacted]"),
            ("colleague%26correcthorse", "colleague%26[redacted]"),
            ("colleague%3Bcorrecthorse", "colleague%3B[redacted]"),
            ("colleague%2Ccorrecthorse", "colleague%2C[redacted]"),
            ("colleague%2Ecorrecthorse", "colleague%2E[redacted]"),
            ("colleague%2540correcthorse", "colleague%2540[redacted]"),
            ("colleague%252Dcorrecthorse", "colleague%252D[redacted]"),
            ("colleague&#x40;correcthorse", "colleague&#x40;[redacted]"),
            (
                "colleague&amp;#64;correcthorse",
                "colleague&amp;#64;[redacted]",
            ),
            ("colleague&#37;40correcthorse", "colleague&#37;40[redacted]"),
            (
                "colleague%26%2364%3Bcorrecthorse",
                "colleague%26%2364%3B[redacted]",
            ),
            ("colleague\\u0040correcthorse", "colleague\\u0040[redacted]"),
            ("colleague\\u{40}correcthorse", "colleague\\u{40}[redacted]"),
            ("colleague\\x40correcthorse", "colleague\\x40[redacted]"),
            (
                "colleague\u{2011}correcthorse",
                "colleague\u{2011}[redacted]",
            ),
            (
                "colleague\u{2013}correcthorse",
                "colleague\u{2013}[redacted]",
            ),
            (
                "colleague\u{2014}correcthorse",
                "colleague\u{2014}[redacted]",
            ),
            (
                "colleague\u{2212}correcthorse",
                "colleague\u{2212}[redacted]",
            ),
            (
                "colleague\u{ff0e}correcthorse",
                "colleague\u{ff0e}[redacted]",
            ),
            (
                "colleague\u{ff3f}correcthorse",
                "colleague\u{ff3f}[redacted]",
            ),
            (
                "colleague\u{200b}correcthorse",
                "colleague\u{200b}[redacted]",
            ),
            ("colleague\u{301}correcthorse", "colleague\u{301}[redacted]"),
            ("colleague%40banana", "colleague%40[redacted]"),
            ("colleague%40alice", "colleague%40[redacted]"),
            ("colleague%40today", "colleague%40[redacted]"),
            (
                "colleague%40correct-horse",
                "colleague%40[redacted]-[redacted]",
            ),
            (
                "colleague%40correcthorse-menu",
                "colleague%40[redacted]-menu",
            ),
            // Marker-glued encoded joiners, and a marker
            // piece carrying its tail behind a benign
            // spaced follower.
            ("[redacted]%40correcthorse", "[redacted]%40[redacted]"),
            ("[redacted]＠correcthorse", "[redacted]＠[redacted]"),
            ("[redacted]&#64;correcthorse", "[redacted]&#64;[redacted]"),
            (
                "[redacted]%40correcthorse menu",
                "[redacted]%40[redacted] menu",
            ),
            ("[redacted]correcthorse menu", "[redacted][redacted] menu"),
            // Query/fragment neighbours behind an encoded
            // joiner restore exact; a credential fragment
            // masks with the tail.
            ("colleague%40correcthorse?y=2", "colleague%40[redacted]?y=2"),
            ("colleague%40correcthorse#y=2", "colleague%40[redacted]#y=2"),
            (
                "colleague%40correcthorse?today",
                "colleague%40[redacted]?today",
            ),
            (
                "colleague%40correcthorse#correcthorse",
                "colleague%40[redacted]#[redacted]",
            ),
            ("bindpw%2Dplainsecret?y=2", "bindpw%2D[redacted]?y=2"),
            // Encoded letter inside the tail segment, and
            // a fullwidth tail behind a plain/encoded
            // joiner (the latter once panicked in the
            // local JWT scan).
            ("colleague%63orrecthorse", "colleague[redacted]"),
            ("colleague@%63orrecthorse", "colleague@[redacted]"),
            ("colleague@ｃｏｒｒｅｃｔｈｏｒｓｅ", "colleague@[redacted]"),
            ("colleague%40ｃorrecthorse", "colleague%40[redacted]"),
            // Path/URL/query pieces carrying an encoded
            // joiner judge like the bare token, host and
            // benign neighbours exact.
            (
                "https://host/colleague%40correcthorse",
                "https://host/colleague%40[redacted]",
            ),
            (
                "https://host/x?colleague%40correcthorse&page=2",
                "https://host/x?colleague%40[redacted]&page=2",
            ),
            ("/colleague%40correcthorse", "/colleague%40[redacted]"),
            (
                "colleague%40correcthorse/today",
                "colleague%40[redacted]/today",
            ),
            (
                "colleague%40correcthorse , plainsecret",
                "colleague%40[redacted] , [redacted]",
            ),
            (
                "colleague%40menu#correcthorse",
                "colleague%40menu#[redacted]",
            ),
            ("plainsecret%40example.com", "[redacted]%40example.com"),
            // Trailing joiner awaiting a spaced tail, and
            // placement punctuation around the token.
            ("colleague%40 correcthorse", "colleague%40 [redacted]"),
            ("colleague＠ correcthorse", "colleague＠ [redacted]"),
            ("colleague&#64; correcthorse", "colleague&#64; [redacted]"),
            ("colleague@ correcthorse", "colleague@ [redacted]"),
            ("%40 correcthorse", "%40 [redacted]"),
            ("monkey%3D banana", "monkey%3D [redacted]"),
            ("(colleague%40correcthorse)", "(colleague%40[redacted])"),
            ("\"colleague%40correcthorse\"", "\"colleague%40[redacted]\""),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Identity label category judges consistently
        // across spaced, assignment, colon, encoded-
        // separator and fullwidth label/tail spellings,
        // like the shared key assignment twins.
        for (input, expected) in [
            ("login correcthorse", "login [redacted]"),
            ("username correcthorse", "username [redacted]"),
            ("login=correcthorse", "login=[redacted]"),
            ("login = correcthorse", "login = [redacted]"),
            ("login:correcthorse", "login:[redacted]"),
            ("username=correcthorse", "username=[redacted]"),
            ("username = correcthorse", "username = [redacted]"),
            ("username:correcthorse", "username:[redacted]"),
            ("bindpw=correcthorse", "bindpw=[redacted]"),
            ("session=correcthorse", "session=[redacted]"),
            ("auth=correcthorse", "auth=[redacted]"),
            ("login=plainsecret", "login=[redacted]"),
            ("user=correcthorse", "user=[redacted]"),
            ("account=correcthorse", "account=[redacted]"),
            ("email=correcthorse", "email=[redacted]"),
            ("userid=correcthorse", "userid=[redacted]"),
            ("user-id=correcthorse", "user-id=[redacted]"),
            ("loginname=correcthorse", "loginname=[redacted]"),
            ("accountname=correcthorse", "accountname=[redacted]"),
            ("emailaddress=correcthorse", "emailaddress=[redacted]"),
            ("login%3Dcorrecthorse", "login%3D[redacted]"),
            ("login%3Acorrecthorse", "login%3A[redacted]"),
            ("login&#61;correcthorse", "login&#61;[redacted]"),
            ("login&equals;correcthorse", "login&equals;[redacted]"),
            ("login&colon;correcthorse", "login&colon;[redacted]"),
            ("login＝correcthorse", "login＝[redacted]"),
            ("login：correcthorse", "login：[redacted]"),
            ("ｌｏｇｉｎ=correcthorse", "ｌｏｇｉｎ=[redacted]"),
            ("login=ｃｏｒｒｅｃｔｈｏｒｓｅ", "login=[redacted]"),
            ("username%20correcthorse", "username%20[redacted]"),
            ("login%20correcthorse", "login%20[redacted]"),
            ("log%69n=correcthorse", "log%69n=[redacted]"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        let apikey = redact_secret_shapes("apikey=correcthorse");
        assert!(!apikey.contains("correcthorse"), "{apikey}");
        // Benign neighbours exact, encoded spellings
        // included: valid email domain behind any `@`
        // spelling, topic tail behind an encoded joiner,
        // ordinary assignment/path neighbours.
        for input in [
            "user%40example.com",
            "user＠example.com",
            "password%40example.com",
            "bindpw%40example.com",
            "colleague%40correcthorse.com",
            "colleague&#64;example.com",
            "user&#64;example.com",
            "user%26%2364%3Bexample.com",
            "user%40example.com?y=2",
            "user@example.com?y=2",
            "user@example.com#today",
            "user@example.com/today",
            "colleague%40menu",
            "colleague%2Dmenu",
            "secret%2Dmenu",
            "theme%3Ddark",
            "host%3Dserver",
            "api%2Ffoo%2Fbar",
            "[redacted]%40menu",
            "theme=[redacted]%40dark",
            "username=menu",
            "login=menu",
            "user=menu",
            "monkey=banana",
            "secret-menu",
            "api/foo/bar",
            "/home/user/today",
            "theme=[redacted] dark",
            "https://host/menu/today",
            "user@example.com",
            "password@example.com",
            "bindpw menu",
            "token ring",
            "colleague-correcthorse",
            "colleague=correcthorse",
            "colleague/correcthorse",
            "login alice",
            "secret%2D menu",
            "user%40 example.com",
            "colleague%40 menu",
            "colleague- correcthorse",
            "colleague= correcthorse",
            "café",
            "\u{30ad}\u{30fc}\u{30dc}\u{30fc}\u{30c9}",
        ] {
            assert_eq!(redact_secret_shapes(input), input, "{input}");
        }
        // Documented fail-closed pins: an encoded
        // assignment/space joiner arms its alphabetic
        // tail even where the plain twin stands
        // (`monkey=banana`, `login alice`), and a
        // compound credential segment behind an
        // unknown prefix (`dbpassword`, `plainsecret`)
        // collapses before a benign follower while
        // exact key labels (`totp`, `otp`, `pin`,
        // `psk`, `apikey`) stand with theirs, the
        // label preserved whole.
        for (input, expected) in [
            ("monkey%3Dbanana", "monkey%3D[redacted]"),
            ("login%20alice", "login%20[redacted]"),
            ("totp menu", "totp menu"),
            ("totp today", "totp today"),
            ("dbpassword menu", "dbpassword menu"),
            ("plainsecret menu", "plainsecret menu"),
            ("otp menu", "otp menu"),
            ("pin menu", "pin menu"),
            ("psk menu", "psk menu"),
            ("apikey menu", "apikey menu"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
    }

    #[test]
    fn supplement4_entity_identity_glued_category_benign_pinned() {
        // Compat/encoded question-mark joiner judges by
        // category like every other joiner spelling; a
        // plain question mark stays a query boundary.
        for (input, expected) in [
            ("colleague？correcthorse", "colleague？[redacted]"),
            ("colleague%3Fcorrecthorse", "colleague%3F[redacted]"),
            ("colleague&#63;correcthorse", "colleague&#63;[redacted]"),
            ("colleague&quest;correcthorse", "colleague&quest;[redacted]"),
            (
                "colleague\u{fe56}correcthorse",
                "colleague\u{fe56}[redacted]",
            ),
            ("colleague？menu", "colleague？menu"),
            ("colleague？ correcthorse", "colleague？ [redacted]"),
            ("colleague%3F correcthorse", "colleague%3F [redacted]"),
            ("colleague?correcthorse", "colleague?correcthorse"),
            ("colleague? correcthorse", "colleague? correcthorse"),
            ("https://host/x?correcthorse", "https://host/x?correcthorse"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Unterminated entity joiner judges by category
        // whether or not the semicolon is present,
        // numeric and legacy named alike; benign
        // encoded-email twins stand exact.
        for (input, expected) in [
            ("colleague&#64correcthorse", "colleague&#64[redacted]"),
            ("colleague&commatcorrecthorse", "colleague&commat[redacted]"),
            // Hex digits consume greedily like the HTML
            // spelling (`&#x40c` is the joiner, the tail
            // behind it masks whole).
            ("colleague&#x40correcthorse", "colleague&#x40c[redacted]"),
            ("colleague&hyphencorrecthorse", "colleague&hyphen[redacted]"),
            ("colleague&#45correcthorse", "colleague&#45[redacted]"),
            ("colleague&equalscorrecthorse", "colleague&equals[redacted]"),
            ("colleague&ampcorrecthorse", "colleague&amp[redacted]"),
            ("colleague&solcorrecthorse", "colleague&sol[redacted]"),
            ("colleague&#47correcthorse", "colleague&#47[redacted]"),
            ("login&equalscorrecthorse", "login&equals[redacted]"),
            ("login&#61correcthorse", "login&#61[redacted]"),
            ("colleague&#64menu", "colleague&#64menu"),
            ("user&#64example.com", "user&#64example.com"),
            ("user&#x40today.com", "user&#x40today.com"),
            ("user&commatexample.com", "user&commatexample.com"),
            ("user@example.com", "user@example.com"),
            ("fish&chips", "fish&chips"),
            ("colleague&menu", "colleague&menu"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Identity judgement is stem-generative, never a
        // finite residue/synonym list, across spaced,
        // assignment and colon forms; benign topic
        // followers stand by value judgement. A
        // stem-prefixed ordinary compound arms a
        // passphrase follower fail-closed, pinned.
        for (input, expected) in [
            ("signin=correcthorse", "signin=[redacted]"),
            ("signon=correcthorse", "signon=[redacted]"),
            ("logon=correcthorse", "logon=[redacted]"),
            ("admin=correcthorse", "admin=[redacted]"),
            ("signin correcthorse", "signin [redacted]"),
            ("logon correcthorse", "logon [redacted]"),
            ("admin correcthorse", "admin [redacted]"),
            ("sign-in correcthorse", "sign-in [redacted]"),
            ("sign-on=correcthorse", "sign-on=[redacted]"),
            ("log-on correcthorse", "log-on [redacted]"),
            ("logininfo=correcthorse", "logininfo=[redacted]"),
            ("userinfo=correcthorse", "userinfo=[redacted]"),
            ("accountinfo=correcthorse", "accountinfo=[redacted]"),
            ("loginx=correcthorse", "loginx=[redacted]"),
            ("logindata=correcthorse", "logindata=[redacted]"),
            ("loginvalue=correcthorse", "loginvalue=[redacted]"),
            ("loginfield=correcthorse", "loginfield=[redacted]"),
            ("usernameinfo=correcthorse", "usernameinfo=[redacted]"),
            ("accountdata=correcthorse", "accountdata=[redacted]"),
            ("emailinfo=correcthorse", "emailinfo=[redacted]"),
            ("logininfo correcthorse", "logininfo [redacted]"),
            ("userinfo:correcthorse", "userinfo:[redacted]"),
            ("signin=menu", "signin=menu"),
            ("admin menu", "admin menu"),
            ("logininfo=menu", "logininfo=menu"),
            ("username=menu", "username=menu"),
            ("login page", "login page"),
            ("username field", "username field"),
            ("account settings", "account settings"),
            ("product name", "product name"),
            ("driver version", "driver version"),
            ("vendor id", "vendor id"),
            ("manufacturer correcthorse", "manufacturer correcthorse"),
            ("master volume", "master volume"),
            ("pci address", "pci address"),
            ("userguide correcthorse", "userguide [redacted]"),
            ("accounting correcthorse", "accounting [redacted]"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Glued label-plus-tail judges like its joined/
        // spaced twin in the shared home, label kept,
        // tail masked; benign glued compounds stand by
        // tail value judgement.
        for (input, expected) in [
            ("passwordcorrecthorse", "password[redacted]"),
            ("secretcorrecthorse", "secret[redacted]"),
            ("tokencorrecthorse", "token[redacted]"),
            ("apikeycorrecthorse", "apikey[redacted]"),
            ("sessioncorrecthorse", "session[redacted]"),
            ("authcorrecthorse", "auth[redacted]"),
            ("bindpwcorrecthorse", "bindpw[redacted]"),
            ("logincorrecthorse", "login[redacted]"),
            ("usernamecorrecthorse", "username[redacted]"),
            ("signincorrecthorse", "signin[redacted]"),
            ("admincorrecthorse", "admin[redacted]"),
            ("apicorrecthorse", "api[redacted]"),
            ("passphrasecorrecthorse", "passphrase[redacted]"),
            ("passphrase correcthorse", "passphrase [redacted]"),
            ("passwordcorrecthorse menu", "passwordcorrecthorse menu"),
            ("/passwordcorrecthorse", "/password[redacted]"),
            (
                "passwordcorrecthorse@example.com",
                "passwordcorrecthorse@example.com",
            ),
            ("passwordmenu", "passwordmenu"),
            ("secretmenu", "secretmenu"),
            ("tokenring", "tokenring"),
            ("keyboard", "keyboard"),
            ("secretary", "secretary"),
            ("loginpage", "loginpage"),
            ("accountsettings", "accountsettings"),
            ("monkeybanana", "monkeybanana"),
            ("colleaguecorrecthorse", "colleaguecorrecthorse"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
    }

    #[test]
    fn supplement5_spaced_glued_identity_category_benign_pinned() {
        // Spaced unterminated legacy named-entity joiner
        // arms its follower by category, like its
        // terminated/numeric/percent/literal twins;
        // benign spaced twins stand exact.
        for (input, expected) in [
            (
                "colleague&commat correcthorse",
                "colleague&commat [redacted]",
            ),
            (
                "colleague&hyphen correcthorse",
                "colleague&hyphen [redacted]",
            ),
            (
                "colleague&equals correcthorse",
                "colleague&equals [redacted]",
            ),
            ("login&equals correcthorse", "login&equals [redacted]"),
            (
                "colleague&commat&equals correcthorse",
                "colleague&commat&equals [redacted]",
            ),
            (
                "login&commat&equals correcthorse",
                "login&commat&equals [redacted]",
            ),
            ("colleague&amp correcthorse", "colleague&amp [redacted]"),
            ("colleague&sol correcthorse", "colleague&sol [redacted]"),
            (
                "colleague&commat; correcthorse",
                "colleague&commat; [redacted]",
            ),
            ("colleague&#64 correcthorse", "colleague&#64 [redacted]"),
            ("colleague%40 correcthorse", "colleague%40 [redacted]"),
            ("colleague@ correcthorse", "colleague@ [redacted]"),
            ("colleague&commat menu", "colleague&commat menu"),
            ("login&equals menu", "login&equals menu"),
            ("colleague&hyphen menu", "colleague&hyphen menu"),
            ("user&commat example.com", "user&commat example.com"),
            ("fish&chips correcthorse", "fish&chips correcthorse"),
            ("colleague&menu correcthorse", "colleague&menu correcthorse"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Glued digit-bearing tail judges like its
        // joined/spaced twin, label kept, tail masked;
        // short digit suffixes and benign glued
        // compounds stand exact, digit-carrying benign
        // compounds arm fail-closed, pinned.
        for (input, expected) in [
            ("passwordhunter2", "password[redacted]"),
            ("secrethunter2", "secret[redacted]"),
            ("tokenhunter2", "token[redacted]"),
            ("bindpwhunter2", "bindpw[redacted]"),
            ("password123456", "password[redacted]"),
            ("passwordabc123", "password[redacted]"),
            ("passwordcorrecthorse2", "password[redacted]"),
            ("sessionhunter2", "session[redacted]"),
            ("authhunter2", "auth[redacted]"),
            ("loginhunter2", "login[redacted]"),
            ("usernamehunter2", "username[redacted]"),
            ("operatorhunter2", "operator[redacted]"),
            ("apihunter2", "api[redacted]"),
            ("api123456", "api[redacted]"),
            ("totphunter2", "totp[redacted]"),
            ("dbpasswordhunter2", "dbpassword[redacted]"),
            ("passwordhunter2 menu", "password[redacted] menu"),
            ("/passwordhunter2", "/password[redacted]"),
            (
                "passwordhunter2@example.com",
                "password[redacted]@example.com",
            ),
            ("password2024", "password2024"),
            ("sha256", "sha256"),
            ("rsa2048", "rsa2048"),
            ("oauth2", "oauth2"),
            ("passwordmenu", "passwordmenu"),
            ("secretmenu", "secretmenu"),
            ("tokenring", "tokenring"),
            ("keyboard", "keyboard"),
            ("secretary", "secretary"),
            ("loginpage", "loginpage"),
            ("accountsettings", "accountsettings"),
            ("monkeybanana", "monkeybanana"),
            ("colleaguecorrecthorse", "colleaguecorrecthorse"),
            ("passwordversion", "passwordversion"),
            ("operatorversion", "operatorversion"),
            ("employeeprofile", "employeeprofile"),
            ("device2024", "device2024"),
            ("tokenring123", "token[redacted]"),
            ("loginpage123", "login[redacted]"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Identity judgement is person-role category,
        // never a finite synonym list: account stems,
        // person stems and agent-noun morphology arm a
        // passphrase follower in assignment and spaced
        // forms alike, like the plainsecret follower;
        // benign topic twins and device-role labels
        // stand exact, metadata-residue compounds are
        // the pinned boundary.
        for label in [
            "operator",
            "owner",
            "mailbox",
            "contact",
            "person",
            "member",
            "customer",
            "employee",
            "student",
            "guest",
            "visitor",
            "caller",
            "sender",
            "author",
            "creator",
            "signer",
            "approver",
            "reviewer",
            "assignee",
            "operatorinfo",
            "ownerinfo",
            "supervisor",
            "technician",
            "librarian",
            "attendant",
            "participant",
            "resident",
            "assistant",
            "consultant",
            "specialist",
            "analyst",
            "chairman",
            "spokesperson",
            "customername",
            "employeeprofile",
            "employeehandbook",
            "humanresources",
            "loginprofile",
            "operatorprofile",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains("[redacted]"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            let plain = format!("{label}=plainsecret");
            assert!(
                !redact_secret_shapes(&plain).contains("plainsecret"),
                "{plain}"
            );
        }
        for (input, expected) in [
            ("operator=menu", "operator=menu"),
            ("owner menu", "owner menu"),
            ("contact=menu", "contact=menu"),
            ("person name", "person name"),
            ("member login", "member login"),
            ("customer service", "customer service"),
            ("employee handbook", "employee [redacted]"),
            ("driver version", "driver version"),
            ("vendor id", "vendor id"),
            ("manufacturer correcthorse", "manufacturer correcthorse"),
            ("master volume", "master volume"),
            ("product name", "product name"),
            ("pci address", "pci address"),
            ("device correcthorse", "device correcthorse"),
            ("colleague correcthorse", "colleague correcthorse"),
            ("colleague=correcthorse", "colleague=correcthorse"),
            ("driver=correcthorse", "driver=correcthorse"),
            ("vendor correcthorse", "vendor correcthorse"),
            ("manager correcthorse", "manager correcthorse"),
            (
                "operatorversion=correcthorse",
                "operatorversion=correcthorse",
            ),
            ("operatorid=correcthorse", "operatorid=correcthorse"),
            ("monkey=banana", "monkey=banana"),
            ("host=server", "host=server"),
            ("name=correcthorse", "name=correcthorse"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
    }

    #[test]
    fn supplement6_identity_boundary_uniform_benign_pinned() {
        // Explicit identity-label boundary, uniform in
        // every sink: a person noun outside identity
        // stems, person stems and agent-noun morphology
        // is an ordinary metadata label like `device`
        // or `name`. A passphrase follower stands in
        // assignment, spaced, colon, glued and `info`
        // compound forms, benign topic twins stand
        // exact, the property key is not sensitive, and
        // a credential-shaped follower still masks by
        // its own category either way.
        for label in [
            "pilot",
            "guard",
            "proxy",
            "delegate",
            "candidate",
            "witness",
            "beneficiary",
            "citizen",
            "representative",
            "pilotinfo",
            "guardinfo",
            "proxyinfo",
            "delegateinfo",
            "citizeninfo",
            "colleague",
            "captain",
            "nurse",
            "judge",
            "clerk",
            "device",
            "name",
            "driver",
            "vendor",
            "manager",
            "editor",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label} menu"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=plainsecret"),
                format!("{label} plainsecret"),
                format!("{label}:plainsecret"),
                format!("{label}=hunter2"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("plainsecret"), "{input} -> {out}");
                assert!(!out.contains("hunter2"), "{input} -> {out}");
                assert!(out.contains("[redacted]"), "{input} -> {out}");
            }
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees with boundary"
            );
        }
        for (input, expected) in [
            ("pilotcorrecthorse", "pilotcorrecthorse"),
            ("guardcorrecthorse", "guardcorrecthorse"),
            ("proxycorrecthorse", "proxycorrecthorse"),
            ("pilotinfo=correcthorse", "pilotinfo=correcthorse"),
            ("guardinfo correcthorse", "guardinfo correcthorse"),
            ("proxyinfo:correcthorse", "proxyinfo:correcthorse"),
            ("pilot=menu", "pilot=menu"),
            ("guard page", "guard page"),
            ("proxy=menu", "proxy=menu"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Spelling variants judge by the same category,
        // never by locale: British `-our` like `-or`,
        // consonant-plus-`-re` like `-er`, `-men` like
        // `-man`, plural `-s` like the singular, in
        // assignment, spaced, colon, glued, compound
        // and property-key sinks alike. Benign topic
        // twins stand exact; abstract `-our`/`-or`
        // nouns arm fail-closed in both spellings,
        // pinned as the conflict.
        for label in [
            "neighbour",
            "neighbor",
            "neighbourinfo",
            "neighborinfo",
            "neighbours",
            "neighbors",
            "operators",
            "employees",
            "chairman",
            "chairmen",
            "centre",
            "center",
            "theatre",
            "theater",
            "fibre",
            "fiber",
            "colour",
            "color",
            "favour",
            "favor",
            "honour",
            "honor",
            "behaviour",
            "behavior",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains("[redacted]"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [format!("{label}=menu"), format!("{label} page")] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with spelling category"
            );
        }
        for (input, expected) in [
            ("neighbourcorrecthorse", "neighbour[redacted]"),
            ("neighborcorrecthorse", "neighbor[redacted]"),
            ("neighbour=menu", "neighbour=menu"),
            ("neighbor page", "neighbor page"),
            // Metadata-residue compound boundary holds in
            // both spellings, like `operatorversion`.
            (
                "neighbourversion=correcthorse",
                "neighbourversion=correcthorse",
            ),
            (
                "neighborversion=correcthorse",
                "neighborversion=correcthorse",
            ),
            // Vowel-plus-`-re` ordinary ending never
            // judges, in either locale.
            ("before=correcthorse", "before=correcthorse"),
            ("figure correcthorse", "figure correcthorse"),
            ("nature=correcthorse", "nature=correcthorse"),
            ("pci address", "pci address"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        assert!(!crate::is_sensitive_property("neighbourversion"));
        assert!(!crate::is_sensitive_property("neighborversion"));
    }

    #[test]
    fn supplement7_plural_residue_secretary_parity_benign_pinned() {
        // Plural and identity residue compose by
        // category, never a finite single-residue list:
        // a plural agent carrying a residue, a singular
        // agent carrying a plural residue, and residue
        // sequences judge exactly like the singular
        // compound, in assignment, spaced, colon and
        // property-key sinks alike. Benign topic twins
        // stand exact and the metadata-residue boundary
        // still stands in plural spelling too.
        for label in [
            "operatorsinfo",
            "neighboursinfo",
            "employeesinfo",
            "operatorsdata",
            "neighboursdata",
            "employeesdata",
            "operatorsname",
            "operatornames",
            "operatorinfos",
            "neighbourinfos",
            "operatorsnames",
            "operatorsinfos",
            "employeesprofiles",
            "neighboursnamesdata",
            "operatorinfoname",
            "operatornameinfo",
            "chairmeninfo",
            "chairwomeninfo",
            "loginsinfo",
            "identitiesinfo",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains("[redacted]"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [format!("{label}=menu"), format!("{label} page")] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with plural residue category"
            );
        }
        // Person-stem plurals judge by the same category
        // as the singular stem, irregular spelling
        // included (`women` like `woman`, `people` like
        // `person`, `identities` like `identity`), with
        // residue compounds and benign twins exact.
        for label in [
            "woman",
            "women",
            "womeninfo",
            "womeninfos",
            "person",
            "people",
            "peopleinfo",
            "identity",
            "identities",
            "chairwoman",
            "chairwomen",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains("[redacted]"), "{input} -> {out}");
            }
            for input in [format!("{label}=menu"), format!("{label} page")] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with person-stem plural"
            );
        }
        // Secretary parity across sinks: the property
        // sink already judges the label sensitive by its
        // secret material, so the display sink judges
        // the same label category in assignment, spaced,
        // colon, glued, plural and compound forms.
        // Benign topic twins stand exact; the standalone
        // label itself is never mangled.
        for label in [
            "secretary",
            "secretaries",
            "secretaryinfo",
            "secretariesinfo",
            "secretarial",
            "undersecretary",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains("[redacted]"), "{input} -> {out}");
            }
            for input in [format!("{label}=menu"), format!("{label} page")] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with secretary parity"
            );
        }
        for (input, expected) in [
            ("secretary", "secretary"),
            ("secretaries", "secretaries"),
            ("secretarycorrecthorse", "secretary[redacted]"),
            ("secretariescorrecthorse", "secretaries[redacted]"),
            ("womencorrecthorse", "women[redacted]"),
            ("peoplecorrecthorse", "people[redacted]"),
            ("operatorsinfocorrecthorse", "operatorsinfo[redacted]"),
            ("operatorsinfo=menu", "operatorsinfo=menu"),
            ("women=menu", "women=menu"),
            ("secretary=menu", "secretary=menu"),
            // Metadata-residue boundary composes too:
            // plural spelling of a metadata compound
            // still stands, like the singular.
            (
                "operatorsversion=correcthorse",
                "operatorsversion=correcthorse",
            ),
            (
                "neighboursversion=correcthorse",
                "neighboursversion=correcthorse",
            ),
            ("operatorid=correcthorse", "operatorid=correcthorse"),
            ("operatorsid=correcthorse", "operatorsid=correcthorse"),
            ("operatorsid=plainsecret", "operatorsid=[redacted]"),
            (
                "operatorsversion=plainsecret",
                "operatorsversion=[redacted]",
            ),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        assert!(!crate::is_sensitive_property("operatorsversion"));
        assert!(!crate::is_sensitive_property("neighboursversion"));
        assert!(!crate::is_sensitive_property("operatorsid"));
    }

    #[test]
    fn supplement8_compound_residue_agent_id_benign_pinned() {
        // Compound label whole in every form: a spaced
        // follower behind a compound label judges
        // exactly like its assignment and colon twins,
        // benign twins stand exact, the standalone
        // label is never mangled, and the property sink
        // agrees (`undersecretaries`,
        // `secretarygeneral`, `operatorsnotes`,
        // `operatorssummary`, `information`).
        for label in [
            "undersecretaries",
            "secretarygeneral",
            "operatorsnotes",
            "operatorssummary",
            "information",
            "undersecretarygeneral",
            "undersecretariesinfo",
            "secretariesgeneral",
            "operatorgeneral",
            "operatorgeneralinfo",
            "informationinfo",
            "informationnotes",
            "residentnotes",
            "assistantnotes",
            "presidentnotes",
            "spokespersonnotes",
            "assigneenotes",
            "studentsnotes",
            "agentsnotes",
            "clientsnotes",
            "spokespeopleinfo",
            "spokespeoplenotes",
            "spokespeoplegeneral",
            "loginnameid",
            "administratorid",
            "personid",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains("[redacted]"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with compound label"
            );
        }
        // Residue judgement by head category, pinned
        // uniform in every sink: an agent head
        // carrying any alphabetic residue arms its
        // follower whole in label position
        // (`operatorbio`, `operatorcard`,
        // `operatorfile`, `operatornotes`,
        // `operatorxyz` and the next residue neighbour
        // alike), however long the residue runs, with
        // benign twins exact and the property sink
        // agreeing. A standalone segment whose residue
        // is itself a credential tail still splits at
        // its head (`operatororange` masks its
        // residue, pinned like
        // `operatorcorrecthorse`), while a short,
        // prose or topic residue stands exact
        // standalone (`operatorxyz`, `operatorapple`,
        // `operatorreview`, `operatorrequest`).
        for label in [
            "operatorbio",
            "operatorcard",
            "operatorfile",
            "operatornotes",
            "operatorphoto",
            "operatorphone",
            "operatoravatar",
            "operatorwebsite",
            "operatorbirthday",
            "operatordocument",
            "operatornumber",
            "operatorproject",
            "operatorevent",
            "operatordevice",
            "operatornetwork",
            "operatorquestion",
            "operatormembership",
            "operatorhealth",
            "operatorfamily",
            "operatorfriend",
            "studentnotes",
            "agentnotes",
            "clientnotes",
            "tenantnotes",
            "applicantnotes",
            "participantnotes",
            "consultantnotes",
            "specialistnotes",
            "analystnotes",
            "librariannotes",
            "chairmannotes",
            "employeenotes",
            "operatorinfoid",
            "studentinfoid",
            "operatornotesid",
            "operatorversioninfo",
            "operatorinfoversion",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with residue category"
            );
        }
        for label in [
            "operatorxyz",
            "operatorapple",
            "operatortitle",
            "operatorrole",
            "operatorgroup",
            "operatorimage",
            "operatortask",
            "operatorlevel",
            "operatorscore",
            "operatorreview",
            "operatorrequest",
        ] {
            // Compound category neighbours: the label
            // whole arms its follower in assignment,
            // spaced and colon forms, benign twins
            // exact, property sink agreeing; standalone
            // a credential-shaped residue splits at the
            // head and a short residue stands exact.
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [format!("{label}=menu"), format!("{label} page")] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with compound category"
            );
        }
        for (input, expected) in [
            ("operatorxyz=correcthorse", "operatorxyz=[redacted]"),
            ("operatorxyz correcthorse", "operatorxyz [redacted]"),
            ("operatorxyz", "operatorxyz"),
            ("operatorapple", "operatorapple"),
            ("operatorreview", "operatorreview"),
            ("operatorrequest", "operatorrequest"),
            ("operatorxyz=menu", "operatorxyz=menu"),
            ("operatorxyz=plainsecret", "operatorxyz=[redacted]"),
            ("operatororange", "operator[redacted]"),
            ("generalinfo=correcthorse", "generalinfo=correcthorse"),
            ("generalinfo correcthorse", "generalinfo correcthorse"),
            ("generalinfo=menu", "generalinfo=menu"),
            ("generalinfo=plainsecret", "generalinfo=[redacted]"),
            ("generalnotes=correcthorse", "generalnotes=correcthorse"),
            ("generalnotes correcthorse", "generalnotes correcthorse"),
            ("generalnotes=menu", "generalnotes=menu"),
            ("notesinfo=correcthorse", "notesinfo=correcthorse"),
            ("education=correcthorse", "education=correcthorse"),
            ("operation=correcthorse", "operation=correcthorse"),
            ("pilotgeneral=correcthorse", "pilotgeneral=correcthorse"),
            (
                "colleaguegeneral correcthorse",
                "colleaguegeneral correcthorse",
            ),
            ("drivergeneral=correcthorse", "drivergeneral=correcthorse"),
            ("devicenotes correcthorse", "devicenotes correcthorse"),
            ("filenameid=correcthorse", "filenameid=correcthorse"),
            ("hostnameid=correcthorse", "hostnameid=correcthorse"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        for label in [
            "generalinfo",
            "generalnotes",
            "notesinfo",
            "education",
            "operation",
            "pilotgeneral",
            "filenameid",
            "hostnameid",
        ] {
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees with ordinary compound"
            );
        }
        // Long residue sequences judge exactly like
        // the short compound, with no length bound
        // shielding the follower or mangling the
        // benign twin, in assignment, spaced, glued,
        // separated and property-key sinks alike.
        for label in [
            format!("operator{}", "info".repeat(15)),
            format!("operator{}", "info".repeat(17)),
            format!("operator{}", "info".repeat(30)),
            format!("operator{}", "namesdata".repeat(15)),
            format!("operator{}", "namesdata".repeat(30)),
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.starts_with(&label), "{input} -> {out}");
            }
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                label.clone(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(&label),
                "{label} property sink disagrees with long residue"
            );
            let glued = format!("{label}correcthorse");
            assert_eq!(
                redact_secret_shapes(&glued),
                format!("{label}[redacted]"),
                "{glued}"
            );
        }
        let separated = format!("operator{}", "-info".repeat(30));
        for input in [
            format!("{separated}=correcthorse"),
            format!("{separated} correcthorse"),
        ] {
            let out = redact_secret_shapes(&input);
            assert!(!out.contains("correcthorse"), "{input} -> {out}");
            assert!(out.starts_with(&separated), "{input} -> {out}");
        }
        assert_eq!(
            redact_secret_shapes(&format!("{separated}=menu")),
            format!("{separated}=menu")
        );
        // `-ant`/`-ent` agent carrying `id` is an
        // identity key compound in every sink, plural
        // spellings included, benign twins exact; the
        // other agent spellings carrying a single
        // metadata residue stay the pinned metadata
        // boundary, and `-ant`/`-ent` carrying
        // `version` stands with them.
        for label in [
            "studentid",
            "assistantid",
            "presidentid",
            "agentid",
            "residentid",
            "clientid",
            "tenantid",
            "applicantid",
            "participantid",
            "consultantid",
            "attendantid",
            "patientid",
            "studentsid",
            "studentids",
            "studentsids",
            "agentsid",
            "agentids",
            "clientsid",
            "residentsid",
            "assistantsid",
            "presidentsid",
            "tenantsid",
            "applicantsid",
            "participantsid",
            "consultantsid",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with agent-id category"
            );
        }
        for label in [
            "operatorid",
            "operatorsid",
            "employeeid",
            "employeesid",
            "analystid",
            "librarianid",
            "chairmanid",
            "spokespersonid",
            "spokespeoplesid",
            "neighbourid",
            "neighboursid",
            "ownerid",
            "customerid",
            "assigneeid",
            "technicianid",
            "specialistid",
            "trusteeid",
            "subscriberid",
            "pilotid",
            "driverid",
            "vendorid",
            "managerid",
            "editorid",
            "colleagueid",
            "deviceid",
            "studentversion",
            "operatorversion",
            "operatorsversion",
            "centreid",
            "centreversion",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            let plain = format!("{label}=plainsecret");
            assert_eq!(
                redact_secret_shapes(&plain),
                format!("{label}=[redacted]"),
                "{plain}"
            );
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees with metadata boundary"
            );
        }
        // Glued, encoded, fullwidth and path twins of
        // the compound and agent-id labels judge like
        // their spaced twins, benign neighbours exact.
        for (input, expected) in [
            ("operatorinfocorrecthorse", "operatorinfo[redacted]"),
            ("operatorsinfocorrecthorse", "operatorsinfo[redacted]"),
            ("studentidcorrecthorse", "studentid[redacted]"),
            ("generalnotescorrecthorse", "generalnotes[redacted]"),
            ("secretarygeneralcorrecthorse", "secretarygeneral[redacted]"),
            ("informationcorrecthorse", "information[redacted]"),
            ("undersecretariescorrecthorse", "undersecretaries[redacted]"),
            ("operatorversioncorrecthorse", "operatorversion[redacted]"),
            ("generalinfocorrecthorse", "generalinfo[redacted]"),
            ("operatornotescorrecthorse", "operatornotes[redacted]"),
            ("loginnameidcorrecthorse", "loginnameid[redacted]"),
            ("/operatorinfo/correcthorse", "/operatorinfo/[redacted]"),
            ("/studentid/correcthorse", "/studentid/[redacted]"),
            ("/generalnotes/correcthorse", "/generalnotes/correcthorse"),
            ("operatorbio%3Dcorrecthorse", "operatorbio%3D[redacted]"),
            ("studentid%3Dcorrecthorse", "studentid%3D[redacted]"),
            ("information%3Dcorrecthorse", "information%3D[redacted]"),
            (
                "undersecretaries%3Dcorrecthorse",
                "undersecretaries%3D[redacted]",
            ),
            ("generalinfo%3Dmenu", "generalinfo%3Dmenu"),
            (
                "operatorbio&equals;correcthorse",
                "operatorbio&equals;[redacted]",
            ),
            (
                "studentid&equals;correcthorse",
                "studentid&equals;[redacted]",
            ),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
    }

    #[test]
    fn supplement9_compound_category_recovery_backup_benign_pinned() {
        // Compound judgement by head category, never a
        // finite residue vocabulary: an identity,
        // person, agent or recovery/backup head
        // carrying any alphabetic residue is the
        // compound label whole in label position
        // (assignment, spaced, colon), benign twins
        // exact, property sink agreeing, however the
        // residue is spelled. A standalone segment
        // whose residue is itself a credential tail
        // still splits at its head; a short, prose or
        // topic residue stands exact standalone.
        for label in [
            "operatorcitizenship",
            "operatoruniversity",
            "operatorschool",
            "operatorposition",
            "operatormnemonic",
            "operatorcitizenshipinfo",
            "operatoruniversityinfo",
            "operatorschoolinfo",
            "operatorpositioninfo",
            "operatormnemonicinfo",
            "operatorhobby",
            "operatorprivacy",
            "operatoreducation",
            "operatorexam",
            "operatorquiz",
            "operatorxyz",
            "operatorapple",
            "operatorzebra",
            "operatormango",
            "operatorwindow",
            "operatororange",
            "operatorbanana",
            "operatorcollege",
            "operatorlibrary",
            "operatorhospital",
            "operatorairport",
            "operatorstation",
            "operatormarket",
            "operatorrecovery",
            "operatorbackup",
            "recoveryinfo",
            "backupinfo",
            "operatorrecoveryinfo",
            "operatorbackupinfo",
            "studentbackup",
            "studentrecovery",
            "passwordrecovery",
            "passwordbackup",
            "passwordrecoveryinfo",
            "recovery",
            "backup",
            "recoverycode",
            "backupcode",
            "loginrecovery",
            "loginbackup",
            "accountrecovery",
            "accountbackup",
            "generalrecovery",
            "generalbackup",
            "pilotbackup",
            "pilotrecovery",
            "driverbackup",
            "driverrecovery",
            "colleaguebackup",
            "colleaguerecovery",
            "secretaryhobby",
            "secretarycitizenship",
            "loginhobby",
            "logincitizenship",
            "womenhobby",
            "peoplehobby",
            "contacthobby",
            "guesthobby",
            "memberhobby",
            "mailhobby",
            "spokespersonhobby",
            "chairwomanhobby",
            "operatorgeneral",
            "operatorstatusinfo",
            "operatorversionhobby",
            "recoveryversion",
            "backupid",
            "recoveryid",
            "personid",
            "administratorid",
            "secretaryid",
            "loginid",
            "studentid",
            "assistantid",
            "presidentid",
            "agentid",
            "residentid",
            "clientid",
            "tenantid",
            "applicantid",
            "participantid",
            "consultantid",
            "patientid",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=plainsecret"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                if input.ends_with("=plainsecret") {
                    assert_eq!(out, format!("{label}=[redacted]"), "{input}");
                }
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [format!("{label}=menu"), format!("{label} page")] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with compound category"
            );
        }
        // Ordinary, boundary, device and topic heads
        // carrying any alphabetic residue are the
        // ordinary compound label whole: a passphrase
        // follower stands like the pinned identity
        // boundary, benign twins exact, property key
        // not sensitive, and a credential-shaped
        // follower masks by its own category. A
        // recovery/backup stem in the compound
        // overrides the ordinary head above.
        for label in [
            "generalhobby",
            "pilothobby",
            "driverhobby",
            "colleaguehobby",
            "representativehobby",
            "candidatehobby",
            "generalcorrecthorse",
            "pilotcorrecthorse",
            "drivercorrecthorse",
            "colleaguecorrecthorse",
            "representativecorrecthorse",
            "generaloperator",
            "themeoperator",
            "generalnotes",
            "notesinfo",
            "education",
            "operation",
            "securityhobby",
            "noteshobby",
            "infohobby",
            "filehobby",
            "datahobby",
            "profilehobby",
            "pciaddress",
            "homeaddress",
            "generalinfo",
            "pilotgeneral",
            "colleaguegeneral",
            "drivergeneral",
            "devicenotes",
            "filenameid",
            "hostnameid",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            let out = redact_secret_shapes(&format!("{label}=plainsecret"));
            assert_eq!(out, format!("{label}=[redacted]"), "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees with ordinary compound"
            );
        }
        // Single metadata residue behind an agent head
        // is the pinned metadata boundary in every
        // sink; an identity, person or recovery/backup
        // stem compound and the `-ant`/`-ent` id
        // compound above override it.
        for label in [
            "operatorversion",
            "operatorid",
            "operatorstatus",
            "operatortype",
            "studentversion",
            "spokespersonid",
            "chairwomanid",
            "centreid",
            "neighbourid",
            "employeeid",
            "analystid",
            "operatorsid",
            "operatorsversion",
            "neighbourversion",
            "centreversion",
            "studenttype",
            "studentstatus",
            "operatorversions",
            "operatorids",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            let out = redact_secret_shapes(&format!("{label}=plainsecret"));
            assert_eq!(out, format!("{label}=[redacted]"), "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees with metadata boundary"
            );
        }
        // Standalone glued judgement: topic, short and
        // prose residue compounds stand exact; a
        // credential-shaped residue splits at its
        // head; a compound label glued to a credential
        // tail keeps the compound label whole. An
        // exact supplement key head carrying a residue
        // is a credential compound label whole in
        // label position, benign follower exact; only
        // a glued standalone segment splits at the
        // key head.
        for (input, expected) in [
            ("operatorinfo", "operatorinfo"),
            ("secretarygeneral", "secretarygeneral"),
            ("generalnotes", "generalnotes"),
            ("studentid", "studentid"),
            ("recoveryinfo", "recoveryinfo"),
            ("backupinfo", "backupinfo"),
            ("information", "information"),
            ("undersecretaries", "undersecretaries"),
            ("operatorhobby", "operatorhobby"),
            ("operatorexam", "operatorexam"),
            ("operatorquiz", "operatorquiz"),
            ("operatorxyz", "operatorxyz"),
            ("operatorapple", "operatorapple"),
            ("operatorzebra", "operatorzebra"),
            ("operatormango", "operatormango"),
            ("spokespersonhobby", "spokespersonhobby"),
            ("undersecretaryhobby", "undersecretaryhobby"),
            ("operatorreview", "operatorreview"),
            ("operatorrequest", "operatorrequest"),
            ("operatoreducation", "operatoreducation"),
            ("generalhobby", "generalhobby"),
            ("generalcorrecthorse", "generalcorrecthorse"),
            ("pilotcorrecthorse", "pilotcorrecthorse"),
            ("drivercorrecthorse", "drivercorrecthorse"),
            ("representativecorrecthorse", "representativecorrecthorse"),
            ("colleaguecorrecthorse", "colleaguecorrecthorse"),
            ("securityhobby", "securityhobby"),
            ("noteshobby", "noteshobby"),
            ("infohobby", "infohobby"),
            ("filehobby", "filehobby"),
            ("datahobby", "datahobby"),
            ("profilehobby", "profilehobby"),
            ("pciaddress", "pciaddress"),
            ("passwordrecovery", "passwordrecovery"),
            ("passwordbackup", "passwordbackup"),
            ("recovery", "recovery"),
            ("backup", "backup"),
            ("before", "before"),
            ("figure", "figure"),
            ("nature", "nature"),
            ("education", "education"),
            ("operation", "operation"),
            ("operatorcitizenship", "operator[redacted]"),
            ("operatoruniversity", "operator[redacted]"),
            ("operatorschool", "operator[redacted]"),
            ("operatorposition", "operator[redacted]"),
            ("operatormnemonic", "operatormnemonic"),
            ("operatorprivacy", "operatorprivacy"),
            ("operatororange", "operator[redacted]"),
            ("operatorbanana", "operator[redacted]"),
            ("operatorwindow", "operatorwindow"),
            ("operatorcollege", "operator[redacted]"),
            ("operatorlibrary", "operator[redacted]"),
            ("operatorhospital", "operator[redacted]"),
            ("operatorairport", "operator[redacted]"),
            ("operatorstation", "operator[redacted]"),
            ("operatormarket", "operator[redacted]"),
            ("secretarycitizenship", "secretary[redacted]"),
            ("logincitizenship", "login[redacted]"),
            ("recoverycitizenship", "recovery[redacted]"),
            ("backupcitizenship", "backup[redacted]"),
            ("neighbourcitizenship", "neighbour[redacted]"),
            ("passwordcorrecthorse", "password[redacted]"),
            ("passwordcorrecthorse menu", "passwordcorrecthorse menu"),
            ("bindpwcorrecthorse", "bindpw[redacted]"),
            ("secretcorrecthorse", "secret[redacted]"),
            ("tokencorrecthorse", "token[redacted]"),
            ("apikeycorrecthorse", "apikey[redacted]"),
            ("sessioncorrecthorse", "session[redacted]"),
            ("authcorrecthorse", "auth[redacted]"),
            ("operatorinfocorrecthorse", "operatorinfo[redacted]"),
            ("generalnotescorrecthorse", "generalnotes[redacted]"),
            ("secretarygeneralcorrecthorse", "secretarygeneral[redacted]"),
            ("operatorrecoverycorrecthorse", "operatorrecovery[redacted]"),
            ("recoveryinfocorrecthorse", "recoveryinfo[redacted]"),
            ("backupinfocorrecthorse", "backupinfo[redacted]"),
            ("informationcorrecthorse", "information[redacted]"),
            ("undersecretariescorrecthorse", "undersecretaries[redacted]"),
            ("operatorversioncorrecthorse", "operatorversion[redacted]"),
            ("generalinfocorrecthorse", "generalinfo[redacted]"),
            ("operatornotescorrecthorse", "operatornotes[redacted]"),
            ("loginnameidcorrecthorse", "loginnameid[redacted]"),
            ("neighbourcorrecthorse", "neighbour[redacted]"),
            ("operatorhunter2", "operator[redacted]"),
            ("dbpasswordhunter2", "dbpassword[redacted]"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Encoded, entity, path, email, badge, joined,
        // list and URL twins judge by the same head
        // category, benign neighbours exact. An encoded
        // assignment joiner arms its tail where the
        // plain ordinary spelling stands, pinned as a
        // fail-closed conflict.
        for (input, expected) in [
            (
                "operatorcitizenship%3Dcorrecthorse",
                "operatorcitizenship%3D[redacted]",
            ),
            ("operatorcitizenship%3Dmenu", "operatorcitizenship%3Dmenu"),
            ("operatorhobby%3Dcorrecthorse", "operatorhobby%3D[redacted]"),
            ("generalhobby%3Dcorrecthorse", "generalhobby%3D[redacted]"),
            ("generalhobby%3Dmenu", "generalhobby%3Dmenu"),
            ("recoveryinfo%3Dcorrecthorse", "recoveryinfo%3D[redacted]"),
            (
                "operatorcitizenship&equals;correcthorse",
                "operatorcitizenship&equals;[redacted]",
            ),
            (
                "operatorcitizenship&equals;menu",
                "operatorcitizenship&equals;menu",
            ),
            (
                "generalhobby&equals;correcthorse",
                "generalhobby&equals;[redacted]",
            ),
            (
                "recoveryinfo&equals;correcthorse",
                "recoveryinfo&equals;[redacted]",
            ),
            (
                "/operatorcitizenship/correcthorse",
                "/operatorcitizenship/[redacted]",
            ),
            ("/operatorcitizenship/menu", "/operatorcitizenship/menu"),
            ("/operatorhobby/correcthorse", "/operatorhobby/[redacted]"),
            ("/generalhobby/correcthorse", "/generalhobby/correcthorse"),
            ("/generalhobby/menu", "/generalhobby/menu"),
            ("/recoveryinfo/correcthorse", "/recoveryinfo/[redacted]"),
            (
                "operatorcitizenship@example.com",
                "operatorcitizenship@example.com",
            ),
            ("generalhobby@example.com", "generalhobby@example.com"),
            ("recoveryinfo@example.com", "recoveryinfo@example.com"),
            (
                "operatorcitizenship@correcthorse",
                "operatorcitizenship@[redacted]",
            ),
            ("generalhobby@correcthorse", "generalhobby@[redacted]"),
            ("recoveryinfo@correcthorse", "recoveryinfo@[redacted]"),
            ("colleague@correcthorse", "colleague@[redacted]"),
            ("colleague@today", "colleague@[redacted]"),
            ("before@correcthorse", "before@[redacted]"),
            (
                "operatorcitizenship-correcthorse",
                "operatorcitizenship-[redacted]",
            ),
            ("operatorcitizenship-menu", "operatorcitizenship-menu"),
            ("generalhobby-correcthorse", "generalhobby-correcthorse"),
            ("generalhobby-menu", "generalhobby-menu"),
            ("recoveryinfo-correcthorse", "recoveryinfo-[redacted]"),
            (
                "operatorcitizenship#correcthorse",
                "operatorcitizenship#[redacted]",
            ),
            (
                "operatorcitizenship,correcthorse",
                "operatorcitizenship,[redacted]",
            ),
            ("operatorcitizenship,menu", "operatorcitizenship,menu"),
            ("generalhobby,correcthorse", "generalhobby,correcthorse"),
            ("recoveryinfo,correcthorse", "recoveryinfo,[redacted]"),
            (
                "https://host/operatorcitizenship/correcthorse",
                "https://host/operatorcitizenship/[redacted]",
            ),
            (
                "https://host/operatorcitizenship/menu",
                "https://host/operatorcitizenship/menu",
            ),
            (
                "https://host/generalhobby/correcthorse",
                "https://host/generalhobby/correcthorse",
            ),
            (
                "https://host/generalhobby/menu",
                "https://host/generalhobby/menu",
            ),
            (
                "https://host/recoveryinfo/correcthorse",
                "https://host/recoveryinfo/[redacted]",
            ),
            (
                "https://operatorcitizenship@host/x",
                "https://operatorcitizenship@host/x",
            ),
            ("https://generalhobby@host/x", "https://generalhobby@host/x"),
            ("https://recoveryinfo@host/x", "https://recoveryinfo@host/x"),
            (
                "https://menu-plainsecret@host/x",
                "https://menu-[redacted]@host/x",
            ),
            (
                "https://login:correcthorse@host/x",
                "https://login:[redacted]@host/x",
            ),
            (
                "https://host/x?colleague%40correcthorse&page=2",
                "https://host/x?colleague%40[redacted]&page=2",
            ),
            (
                "operatorcitizenship=correcthorse,page=2",
                "operatorcitizenship=[redacted],page=2",
            ),
            (
                "generalhobby=plainsecret,page=2",
                "generalhobby=[redacted],page=2",
            ),
            (
                "recoveryinfo=correcthorse,page=2",
                "recoveryinfo=[redacted],page=2",
            ),
            // Separated compound spellings judge by the
            // concatenated head category: an identity
            // separated label arms its follower, an
            // ordinary separated label stands with it,
            // benign twins exact.
            (
                "operator-citizenship correcthorse",
                "operator-citizenship [redacted]",
            ),
            ("operator-citizenship page", "operator-citizenship page"),
            (
                "secretary-general correcthorse",
                "secretary-general [redacted]",
            ),
            ("recovery-info correcthorse", "recovery-info [redacted]"),
            ("recovery-info page", "recovery-info page"),
            ("general-hobby correcthorse", "general-hobby correcthorse"),
            ("general-hobby page", "general-hobby page"),
            ("security-hobby correcthorse", "security-hobby correcthorse"),
            ("security-hobby page", "security-hobby page"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
    }

    #[test]
    fn supplement10_credential_phrase_person_sink_benign_pinned() {
        // Credential-stem compound heads judge by the
        // same category as recovery/backup, whatever
        // residue they carry: assignment, spaced and
        // colon forms arm a passphrase follower with
        // the label preserved, benign twins exact,
        // standalone exact, property sink agreeing.
        // Phrase compounds (`seedphrase`,
        // `mnemonicphrase`, `passkeyinfo`) judge the
        // compound label whole in the spaced form like
        // the assignment form, benign twins exact,
        // never mangled at the stem.
        for label in [
            "secretxyz",
            "secretinfo",
            "secrethobby",
            "passwordxyz",
            "passwordinfo",
            "tokenxyz",
            "credentialxyz",
            "seedxyz",
            "seedinfo",
            "seedwords",
            "mnemonicxyz",
            "mnemonicinfo",
            "vaultxyz",
            "vaultinfo",
            "seedphrase",
            "mnemonicphrase",
            "passkeyxyz",
            "passkeyinfo",
            "secretmenu",
            "tokenring",
            "passwordmenu",
            "keyboard",
            "passage",
            "vault",
            "passkey",
            "generalsecret",
            "accesskey",
            "publickey",
            "operatorsecretinfo",
            "plainsecretinfo",
            "generalvaultinfo",
            "pilotseedinfo",
            "apikeyxyz",
            "privatekeyinfo",
            "passphraseinfo",
            "passcodexyz",
            "bindpwxyz",
            "cookieinfo",
            "bearerxyz",
            "oauthxyz",
            "jwtinfo",
            "pskinfo",
            "otpinfo",
            "pininfo",
            "credinfo",
            // Agent-morphology board compounds arm
            // fail-closed, benign twins exact, pinned
            // as a conflict.
            "motherboard",
            "daughterboard",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=plainsecret"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                if input.ends_with("=plainsecret") {
                    assert_eq!(out, format!("{label}=[redacted]"), "{input}");
                }
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with credential category"
            );
        }
        // Person heads outside the agent morphology
        // judge by the person category carrying any
        // residue, exactly like woman/person/guest/
        // member compounds, in every sink; the
        // irregular plural stem judges by residue
        // category (`menxyz`, `meninfo`, `menhobby`
        // arm, `menu`/`mental` stand below).
        for label in [
            "childxyz",
            "friendxyz",
            "siblingxyz",
            "spousexyz",
            "menxyz",
            "childhobby",
            "friendinfo",
            "siblinginfo",
            "spouseinfo",
            "meninfo",
            "menhobby",
            "boyxyz",
            "girlxyz",
            "cousinhobby",
            "parentinfo",
            "husbandinfo",
            "wifeinfo",
            "babyinfo",
            "youthinfo",
            "auntinfo",
            "uncleinfo",
            "ladyinfo",
            "gentlemaninfo",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=plainsecret"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                if input.ends_with("=plainsecret") {
                    assert_eq!(out, format!("{label}=[redacted]"), "{input}");
                }
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with person category"
            );
        }
        // Pinned ordinary topic boundary, uniform in
        // every sink: topic heads (`machine`,
        // `public`, `access`, `system`, `firmware`,
        // `battery`, `display`, `storage`) and
        // ordinary/boundary/device heads carrying any
        // residue stand with a passphrase follower,
        // benign twins exact, property key not
        // sensitive, a credential-shaped follower
        // masking by its own category. A stem spelling
        // buried in an ordinary head (`guest` in
        // `colleaguestatus`) never judges the compound
        // identity in any sink. An unknown head
        // carrying a prose residue is an ordinary
        // topic compound standing exact
        // (`windowhobby`, `windowcitizenship`); the
        // same unknown head carrying a fragment
        // residue fails closed above (`windowxyz`,
        // `securityxyz`, `notesxyz` in the credential
        // list spirit, pinned in the twins below).
        for label in [
            "machinexyz",
            "publicxyz",
            "accessxyz",
            "systemxyz",
            "firmwareversion",
            "batterystatus",
            "displayname",
            "storagecapacity",
            "windowhobby",
            "securityhobby",
            "notesinfo",
            "generalxyz",
            "pilotxyz",
            "colleaguestatus",
            "pilotstatus",
            "driverstatus",
            "generalstatus",
            "devicestatus",
            "menu",
            "menuhobby",
            "mental",
            "manager",
            "manual",
            "kidney",
            "glyphs",
            "months",
            "nature",
            "picture",
            "banana",
            "correcthorse",
            "windowcitizenship",
            "filenameid",
            "hostnameid",
            "deviceid",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            let out = redact_secret_shapes(&format!("{label}=plainsecret"));
            assert_eq!(out, format!("{label}=[redacted]"), "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees with ordinary boundary"
            );
        }
        // Exact identifier pattern compounds arm in
        // display exactly where the property sink
        // judges them sensitive, benign twins exact.
        for label in ["machineid", "hardwareid"] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with identifier category"
            );
        }
        // Encoded, entity, path, email, separated,
        // list and URL twins judge by the same head
        // category, benign neighbours exact; a glued
        // compound label keeps the label whole behind
        // its credential tail, and a completed
        // credential compound still masks its own
        // tail segment, never its follower instead.
        for (input, expected) in [
            ("secretinfo%3Dcorrecthorse", "secretinfo%3D[redacted]"),
            ("secretinfo%3Dmenu", "secretinfo%3Dmenu"),
            (
                "seedphrase&equals;correcthorse",
                "seedphrase&equals;[redacted]",
            ),
            ("passkeyinfo&equals;menu", "passkeyinfo&equals;menu"),
            ("/secretinfo/correcthorse", "/secretinfo/[redacted]"),
            ("/seedphrase/menu", "/seedphrase/menu"),
            ("secretinfo@example.com", "secretinfo@example.com"),
            ("seedphrase@correcthorse", "seedphrase@[redacted]"),
            ("secret-info correcthorse", "secret-info [redacted]"),
            ("seed-phrase page", "seed-phrase page"),
            ("passkey-info correcthorse", "passkey-info [redacted]"),
            ("child-xyz correcthorse", "child-xyz [redacted]"),
            ("window-xyz correcthorse", "window-xyz [redacted]"),
            ("machine-xyz correcthorse", "machine-xyz correcthorse"),
            ("access-xyz page", "access-xyz page"),
            (
                "colleague-status correcthorse",
                "colleague-status correcthorse",
            ),
            (
                "secretinfo=correcthorse,page=2",
                "secretinfo=[redacted],page=2",
            ),
            ("childxyz=correcthorse,page=2", "childxyz=[redacted],page=2"),
            (
                "machinexyz=plainsecret,page=2",
                "machinexyz=[redacted],page=2",
            ),
            (
                "https://host/secretinfo/correcthorse",
                "https://host/secretinfo/[redacted]",
            ),
            ("https://secretinfo@host/x", "https://secretinfo@host/x"),
            ("secretinfocorrecthorse", "secretinfo[redacted]"),
            ("seedphrasecorrecthorse", "seedphrase[redacted]"),
            ("passkeyinfocorrecthorse", "passkeyinfo[redacted]"),
            ("childinfocorrecthorse", "childinfo[redacted]"),
            ("secretcitizenship", "secret[redacted]"),
            ("secretcitizenship=menu", "secretcitizenship=menu"),
            ("childcitizenship", "child[redacted]"),
            ("passwordcorrecthorse", "password[redacted]"),
            ("passwordcorrecthorse menu", "passwordcorrecthorse menu"),
            (
                "passwordcorrecthorse@example.com",
                "passwordcorrecthorse@example.com",
            ),
            ("dbpassword menu", "dbpassword menu"),
            ("plainsecret menu", "plainsecret menu"),
            ("monkey=banana", "monkey=banana"),
            ("monkeybanana", "monkeybanana"),
            ("windowxyz=correcthorse", "windowxyz=[redacted]"),
            ("windowxyz=menu", "windowxyz=menu"),
            ("securityxyz correcthorse", "securityxyz [redacted]"),
            ("notesxyz:correcthorse", "notesxyz:[redacted]"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        let out = redact_secret_shapes("bindpw-plainsecret correcthorse");
        assert!(
            !out.contains("plainsecret") && !out.starts_with("bindpw-plainsecret"),
            "bindpw-plainsecret correcthorse -> {out}"
        );
        for label in ["windowxyz", "securityxyz", "notesxyz"] {
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with fragment category"
            );
        }
    }

    #[test]
    fn supplement11_category_heads_residue_benign_label_pinned() {
        // Person and credential heads outside the
        // earlier pinned lists judge by category,
        // whatever residue they carry: short person
        // stems (`man`, `son`, `dad`, `kid`) like
        // `men`/`woman`/`child`, credential material
        // and protocol stems (`cert`, `hash`, `salt`,
        // `ssh`, `gpg`, `pgp`, `tls`, `ssl`, `saml`,
        // `sso`, `wallet`) like `signature`/`cipher`/
        // `oauth`, and longer credential-adjacent
        // heads (`certificate`, `encryption`,
        // `shared`) whose judgement no longer flips
        // on whether the residue is in the morpheme
        // vocabulary (`certificateinfo` like
        // `certificatexyz`, `encryptionhobby` like
        // `encryptionqqq`, `sharedphrase` like
        // `sharedxyz`). Assignment, spaced and colon
        // forms arm a passphrase follower with the
        // label preserved, benign twins exact,
        // standalone exact, property sink agreeing.
        for label in [
            "manxyz",
            "maninfo",
            "manhobby",
            "mancitizenship",
            "sonxyz",
            "soninfo",
            "dadxyz",
            "dadinfo",
            "kidxyz",
            "kidinfo",
            "guyinfo",
            "grandsoninfo",
            "stepsoninfo",
            "orphaninfo",
            "widowinfo",
            "man",
            "son",
            "certxyz",
            "certinfo",
            "certhobby",
            "certphrase",
            "hashxyz",
            "hashinfo",
            "saltxyz",
            "saltinfo",
            "sshxyz",
            "sshinfo",
            "gpgxyz",
            "gpginfo",
            "pgpxyz",
            "tlsxyz",
            "tlsinfo",
            "sslxyz",
            "samlxyz",
            "ssoxyz",
            "walletxyz",
            "walletinfo",
            "cert",
            "hash",
            "wallet",
            "certificateinfo",
            "certificatehobby",
            "certificatephrase",
            "certificatedata",
            "certificatecitizenship",
            "certificatexyz",
            "certificate",
            "encryptioninfo",
            "encryptionhobby",
            "encryptionphrase",
            "encryptioncitizenship",
            "encryptionxyz",
            "encryption",
            "decryptioninfo",
            "sharedinfo",
            "sharedhobby",
            "sharedphrase",
            "sharedxyz",
            "shared",
            "sharinginfo",
            "shareinfo",
            "secureinfo",
            "trustinfo",
            "verificationinfo",
            "verifyinfo",
            "authenticationinfo",
            "biometricinfo",
            "fingerprintinfo",
            "keychaininfo",
            "keystoreinfo",
            "keyringinfo",
            "truststoreinfo",
            "kerberosinfo",
            "ldapinfo",
            "openidinfo",
            "radiusinfo",
            "fidoxyz",
            "webauthninfo",
            "totpinfo",
            "hotpinfo",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=plainsecret"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                if input.ends_with("=plainsecret") {
                    assert_eq!(out, format!("{label}=[redacted]"), "{input}");
                }
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [format!("{label}=menu"), format!("{label} page")] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            // Standalone topic/fragment compound exact;
            // a credential-shaped residue splits at the
            // head standalone (`mancitizenship`,
            // `certificatecitizenship`), exactly like
            // `childcitizenship`/`secretcitizenship`,
            // while label position above preserves the
            // compound label whole.
            let standalone = redact_secret_shapes(label);
            assert!(
                standalone == label || standalone.ends_with("[redacted]"),
                "{label} -> {standalone}"
            );
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with head category"
            );
        }
        // Benign compound labels carrying a credential
        // residue behind a known head judge whole like
        // their twins, never collapsing to a bare
        // marker with the label destroyed
        // (`certsecret=menu`, `hashsecret=menu`,
        // `saltsecret=menu`, `mansecret=menu`,
        // `sonsecret=menu`, `walletsecret=menu` exact
        // like `operatorsecret=menu`/
        // `generalsecret=menu`/`childsecret=menu`/
        // `secretxyz=menu`), spaced benign twins and
        // the standalone label exact alike, a
        // passphrase follower arming behind the whole
        // label. A completed credential compound
        // behind an unknown prefix (`plainsecret`,
        // `dbsecret`) still masks whole, pinned as
        // the disclosed fail-closed boundary.
        for label in [
            "certsecret",
            "hashsecret",
            "saltsecret",
            "mansecret",
            "sonsecret",
            "walletsecret",
            "dadsecret",
            "kidsecret",
            "windowsecret",
            "screensecret",
            "securitysecret",
            "operatorinfosecret",
            "secretsecret",
            "passwordsecret",
            "certificatesecret",
            "operatorsecret",
            "generalsecret",
            "childsecret",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with compound category"
            );
        }
        for (input, expected) in [
            ("plainsecret=menu", "plainsecret=menu"),
            ("dbsecret page", "dbsecret page"),
            ("plainsecret", "[redacted]"),
            // Ordinary spellings carrying a short person
            // stem as a fragment stand exact in every
            // sink (`manager`, `manual`, `manifest`,
            // `mango`, `song`, `sonar`, `sonic`,
            // `kidney`, `galaxy`), exactly like
            // `menu`/`mental`; the pinned ordinary and
            // topic boundaries stand unchanged
            // (`securityinfo`, `securityhobby`,
            // `windowhobby`, `generalhobby`,
            // `pilotinfo`, `machineinfo`).
            ("manager=correcthorse", "manager=correcthorse"),
            ("manual correcthorse", "manual correcthorse"),
            ("manifest=correcthorse", "manifest=correcthorse"),
            ("mango=correcthorse", "mango=correcthorse"),
            ("song=correcthorse", "song=correcthorse"),
            ("sonar correcthorse", "sonar correcthorse"),
            ("sonic=correcthorse", "sonic=correcthorse"),
            ("kidney=correcthorse", "kidney=correcthorse"),
            ("galaxy correcthorse", "galaxy correcthorse"),
            ("securityinfo=correcthorse", "securityinfo=correcthorse"),
            ("securityhobby correcthorse", "securityhobby correcthorse"),
            ("windowhobby=correcthorse", "windowhobby=correcthorse"),
            ("generalhobby correcthorse", "generalhobby correcthorse"),
            ("pilotinfo=correcthorse", "pilotinfo=correcthorse"),
            ("machineinfo correcthorse", "machineinfo correcthorse"),
            ("encryptiontype=correcthorse", "encryptiontype=correcthorse"),
            (
                "certificatetype correcthorse",
                "certificatetype correcthorse",
            ),
            ("sharedversion=correcthorse", "sharedversion=correcthorse"),
            ("mantype correcthorse", "mantype correcthorse"),
            ("encryptiontype=plainsecret", "encryptiontype=[redacted]"),
            ("monkey=banana", "monkey=banana"),
            // Encoded, entity, path, email, separated,
            // list and URL twins judge by the same head
            // category, benign neighbours exact.
            ("cert-info correcthorse", "cert-info [redacted]"),
            ("man-info correcthorse", "man-info [redacted]"),
            ("certificate-info page", "certificate-info page"),
            ("shared-info correcthorse", "shared-info [redacted]"),
            ("encryption-info page", "encryption-info page"),
            ("certsecret%3Dmenu", "certsecret%3Dmenu"),
            ("mansecret&equals;menu", "mansecret&equals;menu"),
            ("/certsecret/menu", "/certsecret/menu"),
            ("/maninfo/correcthorse", "/maninfo/[redacted]"),
            ("certsecret@example.com", "certsecret@example.com"),
            ("maninfo@correcthorse", "maninfo@[redacted]"),
            ("certinfo=correcthorse,page=2", "certinfo=[redacted],page=2"),
            (
                "https://host/certinfo/correcthorse",
                "https://host/certinfo/[redacted]",
            ),
            ("certinfo%3Dcorrecthorse", "certinfo%3D[redacted]"),
            ("maninfo%20correcthorse", "maninfo%20[redacted]"),
            ("maninfocorrecthorse", "maninfo[redacted]"),
            ("certinfocorrecthorse", "certinfo[redacted]"),
            ("certificateinfocorrecthorse", "certificateinfo[redacted]"),
            ("sharedinfocorrecthorse", "sharedinfo[redacted]"),
            ("mancorrecthorse", "man[redacted]"),
            ("certcorrecthorse", "cert[redacted]"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        for label in [
            "manager",
            "manual",
            "manifest",
            "mango",
            "song",
            "sonar",
            "sonic",
            "kidney",
            "galaxy",
            "securityinfo",
            "securityhobby",
            "windowhobby",
            "generalhobby",
            "pilotinfo",
            "machineinfo",
            "encryptiontype",
            "certificatetype",
            "sharedversion",
            "mantype",
        ] {
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees with ordinary boundary"
            );
        }
    }

    #[test]
    fn supplement12_category_heads_residue_benign_label_sink_digit_pinned() {
        // Title/person and credential-adjacent heads
        // outside the earlier lists judge by category
        // whatever residue they carry, benign labels
        // behind any head preserve whole, ordinary
        // exact spellings and the uniform metadata
        // boundary stand, every sink agrees, and
        // digit-carrying auth labels arm like their
        // alphabetic twins while algorithm labels
        // stand ordinary.
        for label in [
            "kingxyz",
            "kinginfo",
            "kinghobby",
            "lordxyz",
            "lordinfo",
            "sirxyz",
            "sirinfo",
            "missxyz",
            "missinfo",
            "brotherinfo",
            "sisterinfo",
            "queenxyz",
            "fianceinfo",
            "fiancehobby",
            "brideinfo",
            "groominfo",
            "queeninfo",
            "queenhobby",
            "princeinfo",
            "princessinfo",
            "madaminfo",
            "madameinfo",
            "fiancexyz",
            "dukeinfo",
            "popeinfo",
            "actressinfo",
            "waitressinfo",
            "hostessinfo",
            "goddessinfo",
            "privilegeinfo",
            "privilegephrase",
            "rootinfo",
            "primaryinfo",
            "secondaryinfo",
            "digitalinfo",
            "verifiedinfo",
            "privilegexyz",
            "rootxyz",
            "masterxyz",
            "masterinfo",
            "masterphrase",
            "masterkeyinfo",
            "admininfo",
            "permissioninfo",
            "bananainfo",
            "appleinfo",
            "orangeinfo",
            "operatorapple",
            "operatorexam",
            "operatorquiz",
            "operatormango",
            "operatorprivacy",
            "operatorsecurity",
            "operatorwindow",
            "operatormnemonic",
            "employeehandbook",
            "hostid",
            "madameid",
            "personid",
            "machineid",
            "hardwareid",
            "instanceid",
            "uniqueid",
            "serialnumber",
            "macaddress",
            "hardwareuuid",
            "bluetoothaddress",
            "provisioningudid",
            "physicalpath",
            "serial",
            "mac",
            "esn",
            "uuid",
            "guid",
            "udid",
            "imei",
            "meid",
            "address",
            "passphrase",
            "certificate",
            "authorization",
            "secretmenu",
            "passwordmenu",
            "tokenmenu",
            "privilegemenu",
            "rootmenu",
            "primarymenu",
            "secondarymenu",
            "digitalmenu",
            "verifiedmenu",
            "permissionmenu",
            "2fa",
            "2fainfo",
            "oauth2",
            "oauth2info",
            "saml2",
            "saml2info",
            "fido2",
            "u2f",
            "webauthn2",
            "totp2",
            "mfa2",
            "sso2",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=plainsecret"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                if input.ends_with("=plainsecret") {
                    assert_eq!(out, format!("{label}=[redacted]"), "{input}");
                }
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [format!("{label}=menu"), format!("{label} page")] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            let standalone = redact_secret_shapes(label);
            assert!(
                standalone == label || standalone.ends_with("[redacted]"),
                "{label} -> {standalone}"
            );
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with category head"
            );
        }
        // Benign compound labels behind any head
        // preserve whole in label position, spaced
        // benign twins exact, a passphrase follower
        // arming behind the whole label; a disclosure
        // compound standalone is credential material
        // itself and masks whole, pinned disclosed.
        for label in [
            "privilegesecret",
            "rootsecret",
            "primarysecret",
            "digitalsecret",
            "servicesecret",
            "orangesecret",
            "fiancesecret",
            "kingsecret",
            "privacysecret",
            "safetysecret",
            "homesecret",
            "certsecret",
            "operatorsecret",
            "generalsecret",
            "childsecret",
            "plainsecret",
            "dbsecret",
            "clearsecret",
            "rawsecret",
            "opensecret",
            "textsecret",
            "topsecret",
            "dbpassword",
            "plainpassword",
        ] {
            for input in [format!("{label}=menu"), format!("{label} page")] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with benign label category"
            );
        }
        // Ordinary exact spellings, the uniform
        // metadata boundary and algorithm labels stand
        // exact in every sink, benign twins exact, a
        // credential follower masking by its own
        // category.
        for label in [
            "moment",
            "management",
            "manner",
            "gallant",
            "jockey",
            "document",
            "notebook",
            "kingdom",
            "mission",
            "siren",
            "manager",
            "manual",
            "manifest",
            "mango",
            "galaxy",
            "kidney",
            "securityversion",
            "windowversion",
            "sharedversion",
            "encryptiontype",
            "generalversion",
            "operatorversion",
            "securityinfo",
            "homeid",
            "operatorid",
            "productid",
            "vendorid",
            "pciaddress",
            "driverversion",
            "vendordeviceid",
            "linkstate",
            "mastermenu",
            "masterpage",
            "mastervolume",
            "secretpage",
            "passwordpage",
            "tokenpage",
            "privilegepage",
            "rootpage",
            "primarypage",
            "secondarypage",
            "digitalpage",
            "verifiedpage",
            "permissionpage",
            "sha256",
            "rsa2048",
            "aes256",
            "tls13",
            "ssl3",
            "managercitizenship",
            "managerorange",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(
                redact_secret_shapes(&format!("{label}=plainsecret")),
                format!("{label}=[redacted]"),
                "{label}=plainsecret"
            );
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees with ordinary boundary"
            );
        }
        for (input, expected) in [
            ("plainsecret=menu", "plainsecret=menu"),
            ("dbsecret page", "dbsecret page"),
            ("plainsecret", "[redacted]"),
            ("dbpassword menu", "dbpassword menu"),
            ("plainsecret menu", "plainsecret menu"),
            ("master volume", "master volume"),
            ("master correcthorse", "master [redacted]"),
            ("email address", "email [redacted]"),
            ("employee handbook", "employee [redacted]"),
            ("Serial Number", "Serial Number"),
            ("MAC Address", "MAC Address"),
            ("Hardware UUID", "Hardware UUID"),
            ("Product ID", "Product ID"),
            ("Vendor ID", "Vendor ID"),
            ("Bluetooth Address", "Bluetooth Address"),
            ("Provisioning UDID", "Provisioning UDID"),
            ("Physical path", "Physical path"),
            ("Instance ID", "Instance ID"),
            ("Unique ID", "Unique ID"),
            ("PCI address", "PCI address"),
            ("Driver version", "Driver version"),
            ("Vendor / device ID", "Vendor / device ID"),
            ("Link state", "Link state"),
            ("Address", "Address"),
            ("password2024", "password2024"),
            ("operatorcitizenship", "operator[redacted]"),
            ("operatorbanana", "operator[redacted]"),
            ("operatororange", "operator[redacted]"),
            ("operatoruniversity", "operator[redacted]"),
            ("operatorcorrecthorse", "operator[redacted]"),
            ("plainsecrethunter2", "plainsecret[redacted]"),
            ("generalnotescorrecthorse", "generalnotes[redacted]"),
            // Encoded, entity, separated, path, email,
            // list and URL twins judge by the same
            // category, benign neighbours exact.
            ("king-info correcthorse", "king-info [redacted]"),
            ("privilege-info page", "privilege-info page"),
            ("kingsecret%3Dmenu", "kingsecret%3Dmenu"),
            ("orangesecret&equals;menu", "orangesecret&equals;menu"),
            ("/kingsecret/menu", "/kingsecret/menu"),
            ("/kinginfo/correcthorse", "/kinginfo/[redacted]"),
            ("kingsecret@example.com", "kingsecret@example.com"),
            ("plainsecret%40example.com", "[redacted]%40example.com"),
            (
                "operatorcitizenship%40example.com",
                "[redacted]%40example.com",
            ),
            ("kinginfo@correcthorse", "kinginfo@[redacted]"),
            ("kinginfo=correcthorse,page=2", "kinginfo=[redacted],page=2"),
            (
                "https://host/kinginfo/correcthorse",
                "https://host/kinginfo/[redacted]",
            ),
            ("kinginfo%3Dcorrecthorse", "kinginfo%3D[redacted]"),
            ("madameid%20correcthorse", "madameid%20[redacted]"),
            ("2fa%3Dcorrecthorse", "2fa%3D[redacted]"),
            ("oauth2info%20correcthorse", "oauth2info%20[redacted]"),
            ("kinginfocorrecthorse", "kinginfo[redacted]"),
            ("privilegeinfocorrecthorse", "privilegeinfo[redacted]"),
            ("masterinfocorrecthorse", "masterinfo[redacted]"),
            ("bananainfocorrecthorse", "bananainfo[redacted]"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        for key in [
            "Address",
            "address",
            "Physical path",
            "physical_path",
            "Serial_Number",
            "MAC-Address",
            "Bluetooth Address",
            "Unique ID",
            "Instance ID",
            "Hardware UUID",
            "Provisioning UDID",
        ] {
            assert!(crate::is_sensitive_property(key), "{key:?}");
        }
        for key in [
            "PCI address",
            "Driver version",
            "Vendor / device ID",
            "Link state",
            "Product ID",
            "Vendor ID",
            "Master menu",
            "Master volume",
            "Security version",
            "Window version",
            "Home ID",
        ] {
            assert!(!crate::is_sensitive_property(key), "{key:?}");
        }
    }

    #[test]
    fn supplement13_category_digit_person_authority_credential_heads_residue_benign_pinned() {
        // Digit, person/authority and
        // credential-adjacent heads outside the earlier
        // lists judge by category whatever residue they
        // carry, benign labels preserve whole in every
        // form, the property sink agrees, and the
        // pinned ordinary/topic and algorithm
        // boundaries stand exact. Unknown-head topic
        // compounds arm fail-closed (`kitcheninfo`,
        // `foobarinfo`), benign twins exact, pinned as
        // a conflict; ordinary digit spellings arm
        // fail-closed in label position (`windows11`,
        // `office365`, `model123`, `usb3`, `eth0`),
        // benign twins exact, pinned as a conflict.
        for label in [
            "pkcs12",
            "pkcs12info",
            "soc2",
            "soc2info",
            "hipaa2info",
            "gdpr2info",
            "pci2info",
            "fips140",
            "fips140info",
            "nist800info",
            "iso27001",
            "hunter2",
            "abc123",
            "report2024",
            "windows11",
            "office365",
            "model123",
            "thinkpadx1",
            "usb3",
            "eth0",
            "nic2",
            "secret123",
            "token123",
            "password123",
            "user2024",
            "app2024",
            "countinfo",
            "poetinfo",
            "colonelinfo",
            "wardeninfo",
            "chiefinfo",
            "bossinfo",
            "slaveinfo",
            "enemyinfo",
            "counthobby",
            "poetphrase",
            "colonelname",
            "wardendata",
            "chiefprofile",
            "bossnotes",
            "slavegeneral",
            "enemysummary",
            "count",
            "poet",
            "colonel",
            "warden",
            "chief",
            "boss",
            "slave",
            "enemy",
            "sheriff",
            "chef",
            "cook",
            "pupil",
            "scholar",
            "someone",
            "anyone",
            "nobody",
            "somebody",
            "anybody",
            "everyone",
            "everybody",
            "someoneinfo",
            "anybodyname",
            "everyoneinfo",
            "restrictedinfo",
            "sensitiveinfo",
            "lockedinfo",
            "hiddeninfo",
            "officialinfo",
            "legalinfo",
            "activeinfo",
            "localinfo",
            "maininfo",
            "headinfo",
            "deputyinfo",
            "executiveinfo",
            "databaseinfo",
            "unitinfo",
            "restrictedhobby",
            "sensitivephrase",
            "lockedname",
            "hiddendata",
            "officialprofile",
            "legalnotes",
            "activegeneral",
            "localsummary",
            "mainsettings",
            "headconfig",
            "deputyrole",
            "executivecompany",
            "databasedomain",
            "unitsecurity",
            "restricted",
            "sensitive",
            "locked",
            "hidden",
            "official",
            "legal",
            "active",
            "local",
            "main",
            "head",
            "deputy",
            "executive",
            "database",
            "unit",
            "confidential",
            "classified",
            "internal",
            "personal",
            "remote",
            "virtual",
            "kitcheninfo",
            "foobarinfo",
            "kitchenname",
            "foobarhobby",
            "kitchenxyz",
            "restrictedid",
            "databaseid",
            "executiveid",
            "countid",
            "countversion",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=plainsecret"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [format!("{label}=menu"), format!("{label} page")] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with category head"
            );
        }
        // Pinned ordinary/topic heads, algorithm
        // labels, ordinary exact spellings and the
        // metadata boundary stand exact in every sink,
        // benign twins exact, a credential follower
        // masking by its own category.
        for label in [
            "officeinfo",
            "windowinfo",
            "securityinfo",
            "roleinfo",
            "domaininfo",
            "companyinfo",
            "generalinfo",
            "pilotinfo",
            "driverinfo",
            "machineinfo",
            "displayname",
            "filename",
            "hostname",
            "pathname",
            "profileinfo",
            "settingsinfo",
            "configinfo",
            "serviceinfo",
            "privacyinfo",
            "sha256",
            "sha256info",
            "x509info",
            "aes256info",
            "rsa2048info",
            "md5info",
            "tls13",
            "ssl3",
            "kitchen",
            "foobar",
            "kitchenpage",
            "kitchenmanagement",
            "kitchenbanana",
            "kitchencitizenship",
            "kitchenversion",
            "kitchenid",
            "restrictedpage",
            "restrictedversion",
            "databaseversion",
            "executivetype",
            "deputystatus",
            "heading",
            "headline",
            "mainline",
            "locale",
            "united",
            "unity",
            "databases",
            "executives",
            "officials",
            "country",
            "county",
            "poetry",
            "cookbook",
            "scholarship",
            "discount",
            "kingdom",
            "mission",
            "siren",
            "notebook",
            "manager",
            "manual",
            "mango",
            "galaxy",
            "kidney",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(
                redact_secret_shapes(&format!("{label}=plainsecret")),
                format!("{label}=[redacted]"),
                "{label}=plainsecret"
            );
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees with ordinary boundary"
            );
        }
        for (input, expected) in [
            // Digit label in tail position is generic
            // credential material; benign email, path
            // and spaced neighbours stand exact.
            ("menu=hunter2", "menu=[redacted]"),
            ("colleague@hunter2", "colleague@[redacted]"),
            ("bindpw-hunter2", "bindpw-[redacted]"),
            ("[redacted] hunter2", "[redacted] [redacted]"),
            ("passwordhunter2", "password[redacted]"),
            ("operatorhunter2", "operator[redacted]"),
            ("passwordabc123", "password[redacted]"),
            ("user2024@example.com", "user2024@example.com"),
            ("/var/log/app2024.log", "/var/log/app2024.log"),
            ("bus usb3", "bus usb3"),
            ("pkcs12@example.com", "pkcs12@example.com"),
            ("/pkcs12/menu", "/pkcs12/menu"),
            ("/pkcs12/correcthorse", "/pkcs12/[redacted]"),
            ("https://host/pkcs12/menu", "https://host/pkcs12/menu"),
            (
                "https://host/pkcs12/correcthorse",
                "https://host/pkcs12/[redacted]",
            ),
            (
                "bindpw-plainsecret,pkcs12=menu",
                "bindpw-[redacted],pkcs12=menu",
            ),
            (
                "bindpw-plainsecret?pkcs12=menu",
                "bindpw-[redacted]?pkcs12=menu",
            ),
            // Encoded, separated, path, email, list and
            // URL twins judge by the same category,
            // benign neighbours exact.
            ("count-info correcthorse", "count-info [redacted]"),
            ("restricted-info page", "restricted-info page"),
            ("pkcs12%3Dmenu", "pkcs12%3Dmenu"),
            ("pkcs12%3Dcorrecthorse", "pkcs12%3D[redacted]"),
            ("countinfo%20correcthorse", "countinfo%20[redacted]"),
            (
                "restrictedinfo%40example.com",
                "restrictedinfo%40example.com",
            ),
            ("/countinfo/correcthorse", "/countinfo/[redacted]"),
            ("/restrictedinfo/menu", "/restrictedinfo/menu"),
            (
                "kitcheninfo=correcthorse,page=2",
                "kitcheninfo=[redacted],page=2",
            ),
            // Long credential-shaped residue splits at
            // the category head standalone, label
            // position whole; pinned topic compounds
            // stand exact whole, and an unknown-head
            // long residue stands exact standalone while
            // its label position arms, pinned disclosed.
            ("restrictedcitizenship", "restricted[redacted]"),
            ("countcitizenship", "count[redacted]"),
            ("databasecitizenship", "database[redacted]"),
            ("pkcs12citizenship", "pkcs12[redacted]"),
            ("restrictedbanana", "restricted[redacted]"),
            ("countbanana", "count[redacted]"),
            ("pkcs12banana", "pkcs12[redacted]"),
            ("securitycitizenship", "securitycitizenship"),
            ("windowcitizenship", "windowcitizenship"),
            ("generalcitizenship", "generalcitizenship"),
            ("machinecitizenship", "machinecitizenship"),
            ("kitchencitizenship", "kitchencitizenship"),
            ("kitchenbanana", "kitchenbanana"),
            ("kitchenbanana=correcthorse", "kitchenbanana=correcthorse"),
            ("kitchenbanana=menu", "kitchenbanana=menu"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        for key in [
            "PKCS12",
            "SOC2 info",
            "HIPAA2 info",
            "GDPR2 info",
            "PCI2 info",
            "FIPS140",
            "NIST800 info",
            "Count info",
            "Poet info",
            "Colonel info",
            "Warden info",
            "Chief info",
            "Boss info",
            "Slave info",
            "Enemy info",
            "Restricted info",
            "Sensitive info",
            "Locked info",
            "Hidden info",
            "Official info",
            "Legal info",
            "Active info",
            "Local info",
            "Main info",
            "Head info",
            "Deputy info",
            "Executive info",
            "Database info",
            "Unit info",
            "Kitchen info",
            "Foobar info",
        ] {
            assert!(crate::is_sensitive_property(key), "{key:?}");
        }
        for key in [
            "Security info",
            "Window info",
            "Office info",
            "Role info",
            "Domain info",
            "Company info",
            "General info",
            "Pilot info",
            "Driver info",
            "Machine info",
            "Display name",
            "File name",
            "Host name",
            "Path name",
            "Profile info",
            "Settings info",
            "Config info",
            "Service info",
            "Privacy info",
            "SHA256",
            "X509 info",
            "AES256 info",
            "RSA2048 info",
            "MD5 info",
            "TLS13",
            "SSL3",
            "Kitchen",
            "Foobar",
            "Kitchen page",
            "Restricted page",
            "Database version",
        ] {
            assert!(!crate::is_sensitive_property(key), "{key:?}");
        }
    }

    #[test]
    fn supplement14_category_digit_device_heads_residue_benign_pinned() {
        // Digit protocol compounds, short digit labels,
        // ordinary device heads carrying a credential
        // fragment, digit-suffixed ordinary compounds,
        // credential-adjacent and standards heads judge
        // by category whatever residue they carry:
        // benign labels preserve whole in assignment,
        // spaced and colon forms, a passphrase follower
        // arms label-preserved, the topic spelling
        // stands exact standalone, and the property
        // sink agrees. Pinned ordinary/topic, device,
        // algorithm and metadata boundaries stand exact
        // in every sink, benign twins exact, a
        // credential follower masking by its own
        // category: topic-morpheme heads
        // (`stateinfo`, `teaminfo`, `familyinfo`,
        // `organizationinfo`, `phoneinfo`, `imageinfo`,
        // `groupinfo`, `desktopinfo`, `laptopinfo`)
        // stand with a topic residue and arm only a
        // fragment residue (`statexyz`, `groupxyz`)
        // fail-closed like `windowxyz`/`securityxyz`;
        // the pci ordinary head compound (`pcidssinfo`,
        // `pcidssxyz`, `pcidsshobby`) stands whole
        // like `pciinfo`, a credential residue behind
        // it (`pcisecret`, `pcidsssecret`) arming.
        for label in [
            "tls13info",
            "tls13xyz",
            "tls12info",
            "tls10info",
            "tls11info",
            "tls11hobby",
            "tls12data",
            "tls13name",
            "tls13general",
            "ssl3info",
            "ssl2info",
            "ssl3hobby",
            "tls13id",
            "ssl3id",
            "tlsinfo",
            "sslinfo",
            "tlsxyz",
            "sslxyz",
            "tlsid",
            "sslid",
            "5g",
            "4g",
            "4k",
            "8k",
            "6g",
            "5k",
            "g5",
            "a1",
            "1080p",
            "720p",
            "5ginfo",
            "5gxyz",
            "4ginfo",
            "keyboardinfo",
            "keyboardhobby",
            "keyboarddata",
            "keyboardnotes",
            "keyboardstatus",
            "keyboardid",
            "keyboardpage",
            "keyboardmenu",
            "keyboardhome",
            "keyboardname",
            "keyboardgeneral",
            "keyboardprofile",
            "keyboardsettings",
            "keyboardconfig",
            "keyboardsecurity",
            "keyboardwindow",
            "keyboardoffice",
            "keyboard",
            "keyboardxyz",
            "tokenringinfo",
            "secretmenuinfo",
            "general2info",
            "document2info",
            "camera2info",
            "report2024info",
            "moment2info",
            "manager2info",
            "machine2info",
            "general2page",
            "general2version",
            "document2page",
            "camera2page",
            "oauth2info",
            "oauth2id",
            "oauth2version",
            "signatureinfo",
            "signaturehobby",
            "signaturedata",
            "signaturename",
            "signatureprofile",
            "signaturegeneral",
            "signaturegeneralinfo",
            "signaturexyz",
            "signatureid",
            "signaturemenu",
            "nistinfo",
            "nisthobby",
            "nistdata",
            "nistname",
            "nistgeneral",
            "nistxyz",
            "gistinfo",
            "isoinfo",
            "ansiinfo",
            "fipsinfo",
            "statexyz",
            "teamxyz",
            "familyxyz",
            "organizationxyz",
            "phonexyz",
            "imagexyz",
            "groupxyz",
            "desktopxyz",
            "laptopxyz",
            "groupsecret",
            "desktopsecret",
            "laptopsecret",
            "pcisecret",
            "pcisshinfo",
            "pcidsssecret",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=plainsecret"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.starts_with(label), "{input} -> {out}");
            }
            for input in [format!("{label}=menu"), format!("{label} page")] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with category head"
            );
        }
        for label in [
            "tls13",
            "ssl3",
            "sha256info",
            "x509info",
            "aes256info",
            "rsa2048info",
            "md5info",
            "x1",
            "argon2info",
            "pbkdf2info",
            "tls13version",
            "tls13status",
            "tls13type",
            "tls13page",
            "tls13home",
            "ssl3version",
            "ssl3page",
            "tlsversion",
            "sslversion",
            "tlspage",
            "sslpage",
            "mouseinfo",
            "headsetinfo",
            "headsethobby",
            "headsetdata",
            "headsetxyz",
            "headsetpage",
            "headsetstatus",
            "headsetid",
            "headphoneinfo",
            "headphonexyz",
            "earphoneinfo",
            "printerinfo",
            "monitorinfo",
            "speakerinfo",
            "webcaminfo",
            "microphoneinfo",
            "generalinfo",
            "signatureversion",
            "signaturestatus",
            "signaturetype",
            "signaturepage",
            "signaturehome",
            "pcidssinfo",
            "pcidssxyz",
            "pcidsshobby",
            "pcidssdata",
            "pcidssname",
            "pcidssgeneral",
            "pcidsspage",
            "pcidssversion",
            "pcidssid",
            "pciinfo",
            "stateinfo",
            "statehobby",
            "statedata",
            "statepage",
            "stateversion",
            "stateid",
            "teaminfo",
            "teamhobby",
            "teamdata",
            "familyinfo",
            "familyhobby",
            "familydata",
            "organizationinfo",
            "organizationhobby",
            "organizationdata",
            "phoneinfo",
            "phonehobby",
            "phonedata",
            "imageinfo",
            "imagehobby",
            "imagedata",
            "groupinfo",
            "grouphobby",
            "groupdata",
            "grouppage",
            "groupversion",
            "groupid",
            "desktopinfo",
            "desktophobby",
            "desktopdata",
            "desktoppage",
            "laptopinfo",
            "laptophobby",
            "laptopdata",
            "nistpage",
            "nistversion",
            "nistid",
            "officeinfo",
            "windowinfo",
            "securityinfo",
            "roleinfo",
            "domaininfo",
            "companyinfo",
        ] {
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}=menu"),
                format!("{label} page"),
                label.to_string(),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(
                redact_secret_shapes(&format!("{label}=plainsecret")),
                format!("{label}=[redacted]"),
                "{label}=plainsecret"
            );
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees with ordinary boundary"
            );
        }
        for (input, expected) in [
            // Credential-shaped residue behind a category
            // head splits standalone, label position
            // whole; benign neighbours exact.
            ("keyboardcitizenship", "[redacted]"),
            ("keyboardbanana", "[redacted]"),
            (
                "keyboardcitizenship=correcthorse",
                "keyboardcitizenship=[redacted]",
            ),
            ("keyboardcitizenship=menu", "keyboardcitizenship=menu"),
            ("signaturecitizenship", "[redacted]"),
            ("signaturecitizenship=menu", "signaturecitizenship=menu"),
            ("tls13citizenship", "tls[redacted]"),
            ("tls13citizenship=menu", "tls13citizenship=menu"),
            ("password123info", "password[redacted]"),
            ("child2info", "child[redacted]"),
            ("keyboard123", "key[redacted]"),
            // Encoded, separated, path, email, list and
            // URL twins judge by the same category,
            // benign neighbours exact.
            ("tls13-info correcthorse", "tls13-info [redacted]"),
            ("tls13-info page", "tls13-info page"),
            ("keyboard-info correcthorse", "keyboard-info [redacted]"),
            ("signature-info correcthorse", "signature-info [redacted]"),
            ("signature-info page", "signature-info page"),
            ("state-info correcthorse", "state-info correcthorse"),
            ("group-info correcthorse", "group-info correcthorse"),
            ("nist-info correcthorse", "nist-info [redacted]"),
            ("pcidss-info correcthorse", "pcidss-info correcthorse"),
            ("5g%3Dmenu", "5g%3Dmenu"),
            ("5g%3Dcorrecthorse", "5g%3D[redacted]"),
            ("tls13info%20correcthorse", "tls13info%20[redacted]"),
            ("keyboardinfo%40example.com", "keyboardinfo%40example.com"),
            ("/keyboardinfo/correcthorse", "/keyboardinfo/[redacted]"),
            ("/stateinfo/menu", "/stateinfo/menu"),
            ("https://host/tls13info/menu", "https://host/tls13info/menu"),
            (
                "https://host/tls13info/correcthorse",
                "https://host/tls13info/[redacted]",
            ),
            (
                "bindpw-plainsecret,tls13info=menu",
                "bindpw-[redacted],tls13info=menu",
            ),
            (
                "bindpw-plainsecret?keyboardinfo=menu",
                "bindpw-[redacted]?keyboardinfo=menu",
            ),
            ("menu=5g", "menu=[redacted]"),
            ("colleague@5g", "colleague@[redacted]"),
            ("5g@example.com", "5g@example.com"),
            ("/5g/menu", "/5g/menu"),
            ("/5g/correcthorse", "/5g/[redacted]"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        for key in [
            "TLS13 info",
            "SSL3 info",
            "5G",
            "4K",
            "Keyboard info",
            "General2 info",
            "Document2 info",
            "Camera2 info",
            "Signature info",
            "NIST info",
            "State xyz",
            "Group xyz",
            "Desktop xyz",
        ] {
            assert!(crate::is_sensitive_property(key), "{key:?}");
        }
        for key in [
            "TLS13",
            "SSL3",
            "SHA256 info",
            "TLS13 version",
            "Mouse info",
            "Headset info",
            "Headphone info",
            "Signature version",
            "PCIDSS info",
            "State info",
            "Group info",
            "Desktop info",
            "Laptop info",
            "NIST page",
            "NIST version",
        ] {
            assert!(!crate::is_sensitive_property(key), "{key:?}");
        }
    }

    #[test]
    fn supplement15_spaced_label_whole_benign_exact_pinned() {
        // Benign spaced labels carrying a credential or
        // digit residue judge whole before standalone
        // splitting, exactly like their assignment and
        // colon twins: benign follower exact in every
        // form, passphrase follower masking behind the
        // preserved label, property sink agreeing, and
        // the standalone segment still splitting at
        // its head pinned. Encoded, separated,
        // decorated, path, URL, fragment, query and
        // list twins judge by the same label category,
        // benign neighbours exact.
        for (label, standalone) in [
            ("tls13secret", "tls[redacted]"),
            ("tls13password", "tls[redacted]"),
            ("tls13key", "tls[redacted]"),
            ("tls13citizenship", "tls[redacted]"),
            ("ssl3secret", "ssl[redacted]"),
            ("oauth2key", "oauth[redacted]"),
            ("saml2key", "saml[redacted]"),
            ("kerberos5key", "kerberos[redacted]"),
            ("headset1", "head[redacted]"),
            ("headphone1", "head[redacted]"),
            ("keyboard1", "key[redacted]"),
            ("tokenring10", "token[redacted]"),
            ("secretmenu10", "secret[redacted]"),
            ("pcidsskey", "[redacted]"),
            ("tls13banana", "tls[redacted]"),
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label} menu"),
                format!("{label} today"),
                format!("{label} report"),
                format!("{label}:menu"),
                format!("{label}: page"),
                format!("{label}= page"),
                format!("{{{label}}} page"),
                format!("{label}, page"),
                format!("{label}%20page"),
                format!("{label}%3Dmenu"),
                format!("{label}&#32;page"),
                format!("/{label}/page"),
                format!("/menu/{label}/page"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label}?page"),
                format!("{label}?y=2"),
                format!("{label},page"),
                format!("{label};page"),
                format!("{label}|page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("{label}%3Dcorrecthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), standalone, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with spaced label"
            );
        }
        for (input, expected) in [
            ("tls13-secret page", "tls13-secret page"),
            ("oauth2-key page", "oauth2-key page"),
            ("headset-1 page", "headset-1 page"),
            ("pcidss-key page", "pcidss-key page"),
            ("tls13info page", "tls13info page"),
            ("tls13code page", "tls13code page"),
            ("headsetinfo page", "headsetinfo page"),
            ("headsetinfo correcthorse", "headsetinfo correcthorse"),
            ("keyboardinfo page", "keyboardinfo page"),
            ("pcidsssecret page", "pcidsssecret page"),
            ("tls13 page", "tls13 page"),
            ("tls13 correcthorse", "tls13 correcthorse"),
            ("sha256 page", "sha256 page"),
            (
                "bindpw-plainsecret,tls13secret=menu",
                "bindpw-[redacted],tls13secret=menu",
            ),
            (
                "bindpw-plainsecret?tls13secret=menu",
                "bindpw-[redacted]?tls13secret=menu",
            ),
            (
                "bindpw-plainsecret tls13secret page",
                "bindpw-[redacted] tls13secret page",
            ),
            ("menu=tls13secret", "menu=[redacted]"),
            // Glued digit credential tail masks before a
            // benign follower in every sink, label kept,
            // benign neighbour exact; assignment label
            // whole stands exact.
            ("passwordhunter2 menu", "password[redacted] menu"),
            ("passwordhunter2 page", "password[redacted] page"),
            ("passwordhunter2%20page", "password[redacted]%20page"),
            ("/passwordhunter2/page", "/password[redacted]/page"),
            (
                "https://host/passwordhunter2/page",
                "https://host/password[redacted]/page",
            ),
            ("passwordhunter2#page", "password[redacted]#page"),
            ("keyboard123 page", "keyboard123 page"),
            ("tokenring123 page", "tokenring123 page"),
            ("operatorhunter2info page", "operator[redacted] page"),
            ("plainsecrethunter2 page", "plainsecret[redacted] page"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
    }

    #[test]
    fn supplement17_digit_tail_plural_whole_pins_linear() {
        // Ordinary compounds carrying a digit tail of
        // any length, and a digit-plus-residue tail,
        // judge whole before standalone splitting,
        // exactly like their assignment, colon and
        // undigitised spaced twins: benign follower
        // exact in every form, passphrase follower
        // masking behind the preserved label,
        // property sink agreeing, and the standalone
        // segment still splitting at its buried
        // fragment pinned. Judged by category, never
        // a finite digit-tail spelling or digit-count
        // list: the next ordinary neighbour alike.
        for (label, standalone) in [
            ("monkey100", "monk[redacted]"),
            ("monkey123", "monk[redacted]"),
            ("monkey999", "monk[redacted]"),
            ("monkey2024", "monk[redacted]"),
            ("secretary100", "secret[redacted]"),
            ("secretarial123", "secretari[redacted]"),
            ("cookiecutter123", "cook[redacted]"),
            ("userland123", "user[redacted]"),
            ("passerby123", "pass[redacted]"),
            ("authorship123", "auth[redacted]"),
            ("secretive123", "secret[redacted]"),
            ("tokenism123", "token[redacted]"),
            ("keyhole123", "key[redacted]"),
            ("keypoint123", "key[redacted]"),
            ("keyless123", "key[redacted]"),
            ("masterkey123", "master[redacted]"),
            ("passkey123", "pass[redacted]"),
            ("guidebook123", "guid[redacted]"),
            ("songbook123", "son[redacted]"),
            ("keystone123", "key[redacted]"),
            ("passage123", "pass[redacted]"),
            ("passport123", "pass[redacted]"),
            ("passbook123", "pass[redacted]"),
            ("keyboard123", "key[redacted]"),
            ("headset123", "head[redacted]"),
            ("tokenring123", "token[redacted]"),
            ("secretmenu123", "secret[redacted]"),
            ("author123", "auth[redacted]"),
            ("cookiecutter1info", "cook[redacted]"),
            ("cookiecutter10info", "cook[redacted]"),
            ("author1info", "auth[redacted]"),
            ("author10info", "auth[redacted]"),
            ("secretary123info", "secretary[redacted]"),
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label} menu"),
                format!("{label} today"),
                format!("{label}:menu"),
                format!("{label}: page"),
                format!("{label}= page"),
                format!("{{{label}}} page"),
                format!("{label}, page"),
                format!("{label}%20page"),
                format!("{label}%3Dmenu"),
                format!("{label}&#32;page"),
                format!("/{label}/page"),
                format!("/menu/{label}/page"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label}?page"),
                format!("{label}?y=2"),
                format!("{label},page"),
                format!("{label};page"),
                format!("{label}|page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("{label}%3Dcorrecthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), standalone, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with spaced label"
            );
        }
        // Plural compound whole judges exactly like
        // its singular twin in every form: benign
        // follower exact, passphrase follower judging
        // behind the whole plural as behind the
        // singular (`guidebooks`/`notebooks` ordinary
        // follower stands, `songbooks` identity
        // compound follower masks), property sink
        // agreeing with the singular. A fragment
        // label spelling buried in the singular
        // (`guid`, `son`) never mangles the plural.
        for (label, standalone, passphrase_masks, sensitive) in [
            ("guidebooks", "guidebooks", false, true),
            ("songbooks", "[redacted]", true, true),
            ("notebooks", "notebooks", false, false),
            ("handbooks", "handbooks", false, false),
            ("textbooks", "textbooks", false, false),
            ("cookbooks", "cookbooks", false, false),
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label} menu"),
                format!("{label}:menu"),
                format!("{label}: page"),
                format!("{label}%20page"),
                format!("{label}%3Dmenu"),
                format!("/{label}/page"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label}?y=2"),
                format!("{label},page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            let out = redact_secret_shapes(&format!("{label} correcthorse"));
            if passphrase_masks {
                assert_eq!(out, format!("{label} [redacted]"), "{label}");
            } else {
                assert_eq!(out, format!("{label} correcthorse"), "{label}");
            }
            assert_eq!(redact_secret_shapes(label), standalone, "{label}");
            assert_eq!(
                crate::is_sensitive_property(label),
                sensitive,
                "{label} property sink disagrees with singular twin"
            );
        }
        for (input, expected) in [
            // Singular and neighbouring digit twins
            // exact, exactly like the digit-tail and
            // plural wholes above.
            ("guidebook page", "guidebook page"),
            ("guidebook correcthorse", "guidebook correcthorse"),
            ("songbook page", "songbook page"),
            ("monkey12 page", "monkey12 page"),
            ("general100 page", "general100 page"),
            ("banana100 page", "banana100 page"),
            ("hockey100 page", "hockey100 page"),
            ("donkey100 page", "donkey100 page"),
            ("turkey100 page", "turkey100 page"),
            ("monkey1info page", "monkey1info page"),
            ("secretary1info page", "secretary1info page"),
            ("general1info page", "general1info page"),
            ("monkey123info page", "monkey123info page"),
            (
                "bindpw-plainsecret,monkey123=menu",
                "bindpw-[redacted],monkey123=menu",
            ),
            (
                "bindpw-plainsecret monkey123 page",
                "bindpw-[redacted] monkey123 page",
            ),
            (
                "bindpw-plainsecret guidebooks page",
                "bindpw-[redacted] guidebooks page",
            ),
            ("menu=monkey123", "menu=[redacted]"),
            // A completed label glued to a digit
            // credential tail, with or without a
            // residue behind the digit, still splits
            // before a benign follower, label kept,
            // benign neighbour exact; never
            // label-whole exact.
            ("passwordhunter2 page", "password[redacted] page"),
            ("operatorhunter2 page", "operator[redacted] page"),
            ("passwordcorrecthorse2 page", "password[redacted] page"),
            ("operatorhunter2info page", "operator[redacted] page"),
            ("passwordhunter2info page", "password[redacted] page"),
            ("plainsecrethunter2info page", "plainsecret[redacted] page"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
    }

    #[test]
    fn supplement18_whole_length_repeated_entity_pins_linear() {
        // A digit tail of any length, repeated
        // digit/topic segments, and an entity-spelled
        // compound judge whole in label position
        // exactly like their short, single-segment and
        // plain twins: benign follower exact in every
        // form, passphrase follower judging behind the
        // preserved label, property sink agreeing, and
        // the standalone segment still splitting at
        // its buried fragment pinned. Judged by
        // category, never a bounded label scan or a
        // finite tail spelling list.
        let digit64 = "1".repeat(64);
        let labels: Vec<(String, &str)> = vec![
            (format!("guidebook{}", "1".repeat(56)), "guid[redacted]"),
            (format!("monkey{digit64}"), "monk[redacted]"),
            (format!("author{digit64}"), "auth[redacted]"),
            (format!("general{digit64}"), "gener[redacted]"),
            (format!("password{digit64}"), "password[redacted]"),
            ("cookiecutter1info1".into(), "cook[redacted]"),
            ("cookiecutter1info12".into(), "cook[redacted]"),
            ("cookiecutter1info123".into(), "cook[redacted]"),
            ("cookiecutter123info456".into(), "cook[redacted]"),
            ("cookiecutter1data1".into(), "cook[redacted]"),
            ("cookiecutter1hobby1".into(), "cook[redacted]"),
            ("cookiecutter1xyz1".into(), "cook[redacted]"),
            ("cookiecutter1menu1".into(), "cook[redacted]"),
            ("cookiecutter1page1".into(), "cook[redacted]"),
            ("cookiecutter1version1".into(), "cook[redacted]"),
            ("cookiecutter1status1".into(), "cook[redacted]"),
            ("cookiecutter1id1".into(), "cook[redacted]"),
            ("cookiecutter1secret1".into(), "cook[redacted]"),
            ("cookiecutter1key1".into(), "cook[redacted]"),
            ("secretary1info1info".into(), "secretary1[redacted]"),
            ("author1info1info".into(), "author1[redacted]"),
            ("passkey1info1info".into(), "passkey1[redacted]"),
            ("operator1info1info".into(), "operator1[redacted]"),
            ("masterkey1info1info".into(), "masterkey1[redacted]"),
            ("password1info1info".into(), "password1[redacted]"),
            ("secret1info1info".into(), "secret1[redacted]"),
            ("secretary123info123info".into(), "secretary123[redacted]"),
            ("author123info123info".into(), "author123[redacted]"),
            ("cookiecutter1info1info1".into(), "cook[redacted]"),
            ("monkey1info1info1".into(), "monkey1info1[redacted]"),
        ];
        for (label, standalone) in &labels {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label} menu"),
                format!("{label} today"),
                format!("{label}:menu"),
                format!("{label}: page"),
                format!("{label}= page"),
                format!("{{{label}}} page"),
                format!("{label}, page"),
                format!("{label}%20page"),
                format!("{label}%3Dmenu"),
                format!("{label}&#32;page"),
                format!("/{label}/page"),
                format!("/menu/{label}/page"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label}?page"),
                format!("{label}?y=2"),
                format!("{label},page"),
                format!("{label};page"),
                format!("{label}|page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("{label}%3Dcorrecthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label.as_str()), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), *standalone, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with spaced label"
            );
        }
        // The digit tail judges whole however long it
        // runs inside the scan bound, benign and
        // passphrase twins alike.
        for digits in [65usize, 128, 1000, 8000] {
            let label = format!("monkey{}", "1".repeat(digits));
            assert_eq!(
                redact_secret_shapes(&format!("{label} page")),
                format!("{label} page")
            );
            assert_eq!(
                redact_secret_shapes(&format!("{label} correcthorse")),
                format!("{label} [redacted]")
            );
            assert_eq!(
                redact_secret_shapes(&format!("{label}=menu")),
                format!("{label}=menu")
            );
            assert_eq!(
                redact_secret_shapes(&format!("{label}=correcthorse")),
                format!("{label}=[redacted]")
            );
        }
        // Entity-spelled compound whole judges exactly
        // like its plain twin in every form, benign
        // and passphrase alike: an ordinary plural
        // follower stands, an identity plural follower
        // masks behind the preserved label, and the
        // standalone spelling judges like the plain
        // standalone segment.
        for (label, plain, standalone, passphrase_masks, sensitive) in [
            (
                "&#103;uidebooks",
                "guidebooks",
                "&#103;uidebooks",
                false,
                true,
            ),
            ("&#103;uidebook", "guidebook", "&#103;uidebook", false, true),
            (
                "guidebook&#115;",
                "guidebooks",
                "guidebook&#115;",
                false,
                true,
            ),
            ("guideboo&#107;", "guidebook", "guideboo&#107;", false, true),
            (
                "&#x67;uidebooks",
                "guidebooks",
                "&#x67;uidebooks",
                false,
                true,
            ),
            ("%67uidebooks", "guidebooks", "%67uidebooks", false, true),
            (
                "gui&#100;ebooks",
                "guidebooks",
                "gui&#100;ebooks",
                false,
                true,
            ),
            ("&#115;ongbooks", "songbooks", "[redacted]", true, true),
            (
                "&#110;otebooks",
                "notebooks",
                "&#110;otebooks",
                false,
                false,
            ),
            (
                "&#104;andbooks",
                "handbooks",
                "&#104;andbooks",
                false,
                false,
            ),
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label} menu"),
                format!("{label}:menu"),
                format!("{label}: page"),
                format!("{label}%20page"),
                format!("{label}%3Dmenu"),
                format!("/{label}/page"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label}?y=2"),
                format!("{label},page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("https://host/{label}/correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                if passphrase_masks {
                    assert!(!out.contains("correcthorse"), "{input} -> {out}");
                    assert!(out.contains(label), "{input} -> {out}");
                } else {
                    assert_eq!(out, input, "{plain} twin follower must stand");
                }
            }
            // An encoded or badge joiner arms its tail
            // by joiner category, plain and entity
            // twins alike, label preserved.
            for input in [
                format!("{label}%20correcthorse"),
                format!("{label}%3Dcorrecthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), standalone, "{label}");
            assert_eq!(
                crate::is_sensitive_property(plain),
                sensitive,
                "{plain} property sink disagrees with plain twin"
            );
        }
        for (input, expected) in [
            // Neighbouring entity and repeated twins
            // exact, exactly like the wholes above.
            ("&#109;onkey123 page", "&#109;onkey123 page"),
            ("&#97;uthor123 page", "&#97;uthor123 page"),
            ("&#112;assword123 page", "&#112;assword123 page"),
            ("&#103;uidebooks123 page", "&#103;uidebooks123 page"),
            (
                "&#103;uidebooks123 correcthorse",
                "&#103;uidebooks123 [redacted]",
            ),
            ("&#99;ookiecutter1info1 page", "&#99;ookiecutter1info1 page"),
            (
                "bindpw-plainsecret,cookiecutter1info1=menu",
                "bindpw-[redacted],cookiecutter1info1=menu",
            ),
            (
                "bindpw-plainsecret cookiecutter1info1 page",
                "bindpw-[redacted] cookiecutter1info1 page",
            ),
            (
                "bindpw-plainsecret &#103;uidebooks page",
                "bindpw-[redacted] &#103;uidebooks page",
            ),
            ("menu=cookiecutter1info1", "menu=[redacted]"),
            // A completed label glued to a digit
            // credential tail, repeated residue or not,
            // still splits before a benign follower,
            // label kept, benign neighbour exact; never
            // label-whole exact.
            ("passwordhunter2 page", "password[redacted] page"),
            ("operatorhunter2info page", "operator[redacted] page"),
            ("passwordhunter2info page", "password[redacted] page"),
            ("plainsecrethunter2info page", "plainsecret[redacted] page"),
            ("monkeycorrecthorse1 page", "monkeycorrecthorse1 page"),
            (
                "monkeycorrecthorse1 correcthorse",
                "monkeycorrecthorse1 [redacted]",
            ),
            ("monkeyhunter2 page", "monk[redacted] page"),
            // A credential residue segment behind a
            // digit segment is compound label material
            // whole, exactly like `cookiecutter1secret1`.
            ("cookiecutter1hunter2 page", "cookiecutter1hunter2 page"),
            (
                "cookiecutter1hunter2 correcthorse",
                "cookiecutter1hunter2 [redacted]",
            ),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
    }

    #[test]
    fn supplement16_ordinary_digit_whole_benign_exact_pinned() {
        // Ordinary compounds carrying a short digit
        // suffix judge whole before standalone
        // splitting, exactly like their assignment,
        // colon and undigitised spaced twins: benign
        // follower exact in every form, passphrase
        // follower masking behind the preserved
        // label, property sink agreeing, and the
        // standalone segment still splitting at its
        // buried fragment pinned. Judged by
        // category, never a finite digit-tail list:
        // the next ordinary neighbour alike.
        for (label, standalone) in [
            ("monkey10", "monk[redacted]"),
            ("monkey99", "monk[redacted]"),
            ("secretary1", "secret[redacted]"),
            ("secretary10", "secret[redacted]"),
            ("secretarial1", "secretari[redacted]"),
            ("cookiecutter1", "cook[redacted]"),
            ("userland1", "user[redacted]"),
            ("passerby1", "pass[redacted]"),
            ("authorship1", "auth[redacted]"),
            ("secretive1", "secret[redacted]"),
            ("tokenism1", "token[redacted]"),
            ("keyhole1", "key[redacted]"),
            ("keypoint1", "key[redacted]"),
            ("keyless1", "key[redacted]"),
            ("masterkey1", "master[redacted]"),
            ("passkey1", "pass[redacted]"),
            ("guidebook1", "guid[redacted]"),
            ("songbook1", "son[redacted]"),
            ("monkeybanana1", "monk[redacted]"),
            ("monkeybanana10", "monk[redacted]"),
            ("monkeyinfo1", "monk[redacted]"),
            ("monkeyinfo10", "monk[redacted]"),
            ("oauth2key10", "oauth2[redacted]"),
            ("saml2key10", "saml2[redacted]"),
            ("kerberos5key10", "kerberos5[redacted]"),
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label} menu"),
                format!("{label} today"),
                format!("{label} report"),
                format!("{label}:menu"),
                format!("{label}: page"),
                format!("{label}= page"),
                format!("{{{label}}} page"),
                format!("{label}, page"),
                format!("{label}%20page"),
                format!("{label}%3Dmenu"),
                format!("{label}&#32;page"),
                format!("/{label}/page"),
                format!("/menu/{label}/page"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label}?page"),
                format!("{label}?y=2"),
                format!("{label},page"),
                format!("{label};page"),
                format!("{label}|page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("{label}%3Dcorrecthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), standalone, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with spaced label"
            );
        }
        for (input, expected) in [
            // Undigitised and neighbouring digit twins
            // exact, exactly like the ordinary digit
            // whole above.
            ("monkey page", "monkey page"),
            ("secretary page", "secretary page"),
            ("monkeybanana page", "monkeybanana page"),
            ("hockey1 page", "hockey1 page"),
            ("donkey2 page", "donkey2 page"),
            ("turkey10 page", "turkey10 page"),
            ("keystone1 page", "keystone1 page"),
            ("passage1 page", "passage1 page"),
            ("passport1 page", "passport1 page"),
            ("monkey-10 page", "monkey-10 page"),
            ("secretary-1 page", "secretary-1 page"),
            (
                "bindpw-plainsecret,monkey10=menu",
                "bindpw-[redacted],monkey10=menu",
            ),
            (
                "bindpw-plainsecret monkey10 page",
                "bindpw-[redacted] monkey10 page",
            ),
            ("menu=monkey10", "menu=[redacted]"),
            // A completed label glued to a digit
            // credential tail still splits before a
            // benign follower, label kept, benign
            // neighbour exact; never label-whole
            // exact. An ordinary compound carrying a
            // long digit suffix judges whole, benign
            // follower exact, whatever the digit
            // count.
            ("passwordhunter2 page", "password[redacted] page"),
            ("operatorhunter2 page", "operator[redacted] page"),
            ("secretaryhunter2 page", "secretary[redacted] page"),
            ("keyhunter2 page", "key[redacted] page"),
            ("monkeycorrecthorse1 page", "monkeycorrecthorse1 page"),
            (
                "monkeycorrecthorse1 correcthorse",
                "monkeycorrecthorse1 [redacted]",
            ),
            ("monkeyhunter2 page", "monk[redacted] page"),
            ("passwordcorrecthorse2 page", "password[redacted] page"),
            ("plainsecrethunter2 page", "plainsecret[redacted] page"),
            ("keyboard123 page", "keyboard123 page"),
            ("tokenring123 page", "tokenring123 page"),
            ("monkey123 page", "monkey123 page"),
            ("secretary123 page", "secretary123 page"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
    }

    #[test]
    fn supplement19_residue_sequence_whole_sinks_pins_linear() {
        // A two-segment ordinary/topic residue behind
        // a buried-fragment compound head judges whole
        // by head/residue category through every
        // segment, never a finite topic-pair
        // vocabulary: benign follower exact in every
        // form, passphrase follower masking behind the
        // preserved label, property and capped sinks
        // agreeing, standalone label exact. The same
        // residue sequence behind a pinned ordinary
        // head judges ordinary whole in every sink:
        // benign exact, passphrase follower standing,
        // property key not sensitive, standalone
        // exact, assignment never splitting the
        // residue sequence at a fragment spelling.
        for label in [
            "monkeyinfopage",
            "monkeydatapage",
            "monkeyxyzpage",
            "monkeyxyzid",
            "monkeypagepage",
            "monkeyidpage",
            "monkeyhobbypage",
            "monkeynotespage",
            "monkeytodaypage",
            "monkeysinfo",
            "monkeyspage",
            "monkeybooks",
            "monkeybookpage",
            "monkeyprofilepage",
            "monkeydetailspage",
            "monkeysummarypage",
            "monkeyguidepage",
            "monkeynewspage",
            "monkeyblogpage",
            "monkeyshoppage",
            "monkeymusicpage",
            "monkeyvideopage",
            "monkeyphotopage",
            "monkeyfilepage",
            "monkeynamepage",
            "monkeyviewpage",
            "monkeyhelppage",
            "cookbookinfopage",
            "cookbookdatapage",
            "cookbookxyzpage",
            "cookbooksinfo",
            "guidebookess",
            "guidebooksess",
            // Neighbouring residue segments and heads
            // alike by category, never the next
            // unlisted pair leaking.
            "monkeybook",
            "monkeyguide",
            "monkeymusic",
            "monkeyblog",
            "monkeyshop",
            "monkeyvideo",
            "monkeyhelp",
            "monkeyzebra",
            "monkeyapple",
            "monkeyinfoasdf",
            "cookbookguide",
            "cookbookmusic",
            "cookbookess",
            "songbookinfopage",
            "guestbookinfopage",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label} menu"),
                format!("{label} today"),
                format!("{label}:menu"),
                format!("{label}: page"),
                format!("{label}= page"),
                format!("{{{label}}} page"),
                format!("{label}, page"),
                format!("{label}%20page"),
                format!("{label}%3Dmenu"),
                format!("{label}&#32;page"),
                format!("/{label}/page"),
                format!("/menu/{label}/page"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label}?page"),
                format!("{label}?y=2"),
                format!("{label},page"),
                format!("{label};page"),
                format!("{label}|page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("{label}%3Dcorrecthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees with spaced label"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} page"), 512),
                format!("{label} page"),
                "{label} capped sink disagrees with display sink"
            );
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert!(
                !capped.contains("correcthorse"),
                "{label} capped -> {capped}"
            );
            assert!(capped.contains(label), "{label} capped -> {capped}");
        }
        for label in [
            "handbooknotesguide",
            "handbooknotesmusic",
            "handbookdetailsguide",
            "handbookdetailsmusic",
            "generalnotesguide",
            "windownotesguide",
            "securitynotesguide",
            "handbookinfopage",
            "handbookdatapage",
            "handbookxyzpage",
            "handbookpagepage",
            "bananainfopage",
            "appleinfopage",
            "tableinfopage",
            "notebookinfopage",
            "generalinfopage",
            "windowinfopage",
            "securityinfopage",
            "monkeypage",
            "monkeytoday",
            "monkeynews",
            "monkeybanana",
            "monkeyess",
            "cookbookpage",
            "cookbooktoday",
            "guidebookpage",
            "handbooknotes",
            "handbookguide",
            "handbookmusic",
            "handbookess",
            "notebookess",
            "bananaess",
            "generalbook",
            "windowbook",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label} menu"),
                format!("{label}:menu"),
                format!("{label}: page"),
                format!("{label}%20page"),
                format!("{label}%3Dmenu"),
                format!("/{label}/page"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label}?y=2"),
                format!("{label},page"),
                // Passphrase follower stands behind the
                // ordinary residue-sequence compound
                // whole in assignment, spaced and colon
                // forms alike, exactly like the single
                // residue twin.
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            // An encoded or badge joiner arms its tail
            // by joiner category, ordinary label
            // preserved, exactly like the plain twin.
            for input in [
                format!("{label}%20correcthorse"),
                format!("{label}%3Dcorrecthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees with ordinary label"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped sink disagrees with display sink"
            );
        }
        for (input, expected) in [
            // Entity-spelled residue-sequence compound
            // judges exactly like its plain twin.
            ("&#109;onkeyinfopage page", "&#109;onkeyinfopage page"),
            (
                "&#109;onkeyinfopage correcthorse",
                "&#109;onkeyinfopage [redacted]",
            ),
            ("&#99;ookbookinfopage page", "&#99;ookbookinfopage page"),
            (
                "&#99;ookbookinfopage correcthorse",
                "&#99;ookbookinfopage [redacted]",
            ),
            (
                "&#104;andbooknotesguide page",
                "&#104;andbooknotesguide page",
            ),
            (
                "&#104;andbooknotesguide correcthorse",
                "&#104;andbooknotesguide correcthorse",
            ),
            (
                "bindpw-plainsecret,monkeyinfopage=menu",
                "bindpw-[redacted],monkeyinfopage=menu",
            ),
            (
                "bindpw-plainsecret handbooknotesguide page",
                "bindpw-[redacted] handbooknotesguide page",
            ),
            ("menu=monkeyinfopage", "menu=monkeyinfopage"),
            // A completed label glued to a credential
            // tail still splits before a benign
            // follower, label kept, benign neighbour
            // exact; never residue-sequence exact.
            ("passwordhunter2 page", "password[redacted] page"),
            ("operatorhunter2info page", "operator[redacted] page"),
            ("monkeycorrecthorse1 page", "monkeycorrecthorse1 page"),
            (
                "monkeycorrecthorse1 correcthorse",
                "monkeycorrecthorse1 [redacted]",
            ),
            ("monkeyhunter2 page", "monk[redacted] page"),
            ("monkeycorrecthorse page", "monkeycorrecthorse page"),
            (
                "monkeycorrecthorse correcthorse",
                "monkeycorrecthorse [redacted]",
            ),
            ("monkeyinfocorrecthorse", "monkeyinfo[redacted]"),
            ("handbookcorrecthorse", "handbookcor[redacted]"),
            // Bare compound heads keep their pinned
            // boundary: ordinary plural follower
            // stands, property sink as pinned.
            ("guidebook correcthorse", "guidebook correcthorse"),
            ("guidebooks correcthorse", "guidebooks correcthorse"),
            ("handbook correcthorse", "handbook correcthorse"),
            ("cookbook correcthorse", "cookbook correcthorse"),
            ("monkey correcthorse", "monkey correcthorse"),
            // Long ordinary residue behind a buried
            // head keeps its existing standalone split,
            // benign label exact, passphrase masking.
            ("monkeygarden page", "monkeygarden page"),
            ("monkeygarden correcthorse", "monkeygarden [redacted]"),
            ("monkeygarden", "monkey[redacted]"),
            ("monkeyinfogarden page", "monkeyinfogarden page"),
            (
                "monkeyinfogarden correcthorse",
                "monkeyinfogarden [redacted]",
            ),
            ("monkeyinfogarden", "monkeyinfo[redacted]"),
            ("bananabook correcthorse", "bananabook correcthorse"),
            ("bananamusic correcthorse", "bananamusic correcthorse"),
            ("applebook correcthorse", "applebook correcthorse"),
            // Passphrase residue behind an ordinary
            // exact head keeps its pinned boundary in
            // spaced and assignment forms alike.
            (
                "monkeycitizenship correcthorse",
                "monkeycitizenship correcthorse",
            ),
            (
                "monkeycitizenship=correcthorse",
                "monkeycitizenship=correcthorse",
            ),
            ("monkeyalice correcthorse", "monkeyalice correcthorse"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        assert!(crate::is_sensitive_property("guidebook"));
        assert!(!crate::is_sensitive_property("handbook"));
        assert!(!crate::is_sensitive_property("cookbook"));
        assert!(!crate::is_sensitive_property("monkey"));
        // Repeated residue sequence judges whole
        // however long it runs inside the scan bound,
        // benign and passphrase twins alike, in one
        // linear pass.
        for repeats in [2usize, 20, 50] {
            let identity = format!("monkey{}", "infopage".repeat(repeats));
            assert_eq!(
                redact_secret_shapes(&format!("{identity} page")),
                format!("{identity} page")
            );
            assert_eq!(
                redact_secret_shapes(&format!("{identity} correcthorse")),
                format!("{identity} [redacted]")
            );
            let ordinary = format!("handbook{}", "notesguide".repeat(repeats));
            assert_eq!(
                redact_secret_shapes(&format!("{ordinary} page")),
                format!("{ordinary} page")
            );
            assert_eq!(
                redact_secret_shapes(&format!("{ordinary} correcthorse")),
                format!("{ordinary} correcthorse")
            );
            assert_eq!(
                redact_secret_shapes(&format!("{ordinary}=correcthorse")),
                format!("{ordinary}=correcthorse")
            );
        }
    }

    #[test]
    fn supplement20_residue_whole_linear_pins() {
        // A two-segment residue sequence behind a
        // buried-fragment head judges whole by
        // category through every segment, short or
        // unlisted first segment and summary, library,
        // instance or ring second segment alike:
        // benign exact in every form, passphrase
        // masking behind the preserved label, property
        // and capped sinks agreeing, standalone exact.
        for label in [
            "monkeyxsummary",
            "monkeyxlibrary",
            "monkeyxinstance",
            "monkeyqsummary",
            "monkeyzzsummary",
            "monkeyzzlibrary",
            "monkeyzzring",
            "monkeyasdfinstance",
            "monkeyabcinstance",
            "monkeyonyxinstance",
            "monkeysinstance",
            "monkeyesinstance",
            "monkeymaininstance",
            "monkeyheadinstance",
            "monkeyunitinstance",
            "monkeybananapage",
            "monkeybananaess",
            "monkeybananaring",
            "monkeyalicepage",
            "monkeyalicestation",
            "monkeyaliceess",
            "cookbookidx",
            "cookbookidq",
            "cookbookesx",
            "cookbookesq",
            "cookbookasdfinstance",
            "cookbooksinstance",
            "cookbookbananapage",
            "monkeyinstance",
            "guidebookxsummary",
            "songbookxsummary",
            "guestbookxsummary",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("{label}%20page"),
                format!("{label}%3Dmenu"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label},page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} page"), 512),
                format!("{label} page"),
                "{label} capped sink disagrees"
            );
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert!(
                !capped.contains("correcthorse"),
                "{label} capped -> {capped}"
            );
            assert!(capped.contains(label), "{label} capped -> {capped}");
        }
        // The same residue sequence behind a pinned
        // ordinary head judges ordinary whole in every
        // sink, passphrase segment inside the sequence
        // and identifier spelling as a later segment
        // alike; display, property and capped agree.
        for label in [
            "generalinfobanana",
            "generalinfoinstance",
            "handbookinfobanana",
            "handbookinfoinstance",
            "handbooknotesbanana",
            "handbooknotesinstance",
            "generaldatapixel",
            "generalxsummary",
            "handbookasdfinstance",
            "generalbananapage",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}%20correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped sink disagrees"
            );
        }
        // Generative pair sweep by head category,
        // never the next unlisted segment pair.
        for (head, identity) in [
            ("monkey", true),
            ("cookbook", true),
            ("guidebook", true),
            ("handbook", false),
            ("general", false),
        ] {
            for first in [
                "x", "q", "zz", "asdf", "onyx", "s", "es", "main", "head", "unit", "banana",
                "alice", "info", "notes", "data",
            ] {
                for second in [
                    "summary", "library", "instance", "ring", "page", "ess", "station", "guide",
                    "music", "banana",
                ] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    assert_eq!(
                        redact_secret_shapes(&format!("{label}=menu")),
                        format!("{label}=menu"),
                        "{label} assignment benign"
                    );
                    assert_eq!(redact_secret_shapes(&label), label, "{label} standalone");
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        identity,
                        "{label} property"
                    );
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let assigned = redact_secret_shapes(&format!("{label}=correcthorse"));
                    if identity {
                        assert_eq!(spaced, format!("{label} [redacted]"), "{label} spaced");
                        assert_eq!(assigned, format!("{label}=[redacted]"), "{label} assigned");
                    } else {
                        assert_eq!(spaced, format!("{label} correcthorse"), "{label} spaced");
                        assert_eq!(
                            assigned,
                            format!("{label}=correcthorse"),
                            "{label} assigned"
                        );
                    }
                }
            }
        }
        // Entity and fullwidth twins judge whole like
        // the plain twin, benign and passphrase alike.
        for (input, expected) in [
            ("&#109;onkeyxsummary page", "&#109;onkeyxsummary page"),
            (
                "&#109;onkeyxsummary correcthorse",
                "&#109;onkeyxsummary [redacted]",
            ),
            (
                "ｍｏｎｋｅｙｘｓｕｍｍａｒｙ page",
                "ｍｏｎｋｅｙｘｓｕｍｍａｒｙ page",
            ),
            (
                "ｍｏｎｋｅｙｘｓｕｍｍａｒｙ correcthorse",
                "ｍｏｎｋｅｙｘｓｕｍｍａｒｙ [redacted]",
            ),
            // Digit suffix behind a residue compound
            // stands exact standalone like its
            // undigitised twin; a fragment split inside
            // the head carrying a passphrase segment
            // never mangles the benign spaced label,
            // while a completed label at the tail-word
            // boundary and the single-digit credential
            // tail spelling still split.
            ("monkeyinfopage123", "monkeyinfopage123"),
            ("monkeyinfopage123 page", "monkeyinfopage123 page"),
            (
                "monkeyinfopage123 correcthorse",
                "monkeyinfopage123 [redacted]",
            ),
            ("generalinfobanana123", "generalinfobanana123"),
            ("monkeyhunter123 page", "monkeyhunter123 page"),
            ("monkeyhunter123 correcthorse", "monkeyhunter123 [redacted]"),
            ("monkeyalice123 page", "monkeyalice123 page"),
            ("monkeyalice123 correcthorse", "monkeyalice123 [redacted]"),
            ("monkeyhunter123info page", "monkeyhunter123info page"),
            ("monkeycorrecthorse1 page", "monkeycorrecthorse1 page"),
            (
                "monkeycorrecthorse1 correcthorse",
                "monkeycorrecthorse1 [redacted]",
            ),
            ("monkeyhunter2 page", "monk[redacted] page"),
            ("passwordhunter123 page", "password[redacted] page"),
            ("operatorhunter123 page", "operator[redacted] page"),
            ("monkey123", "monk[redacted]"),
            ("guidebook123", "guid[redacted]"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
    }

    #[test]
    fn supplement21_residue_whole_sinks_pins_linear() {
        // An identifier, identity or passphrase segment
        // opening the residue behind a pinned ordinary
        // head judges identity whole by category through
        // every following segment, exactly like its
        // recovery/secret twin: benign exact, passphrase
        // follower masking behind the preserved label,
        // property sensitive, standalone and capped
        // sinks agreeing, never truncated at a fragment
        // spelling buried in the head. The same segment
        // as a later sequence segment behind an ordinary
        // opening segment stands ordinary whole.
        for label in [
            "generalinstance",
            "generalinstancex",
            "generalinstanceq",
            "generalinstancebanana",
            "generalinstancevelvet",
            "generalinstancesummary",
            "generalinstancepage",
            "generalinstanceinfo",
            "generalinstancearchive",
            "generalinstancesummarypage",
            "generalinstanceinstancepage",
            "generalserialx",
            "generaluserasdf",
            "generaluserpage",
            "generalusersummary",
            "generaluserinstance",
            "generalbananapixel",
            "generalbananaasdf",
            "monkeyinstancex",
            "cookbookinstancex",
            "handbookuserasdf",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label},page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} page"), 512),
                format!("{label} page"),
                "{label} capped sink disagrees"
            );
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert!(
                !capped.contains("correcthorse"),
                "{label} capped -> {capped}"
            );
            assert!(capped.contains(label), "{label} capped -> {capped}");
        }
        // Entity and fullwidth twins judge whole like
        // the plain identity twin.
        for (input, expected) in [
            ("&#103;eneralinstancex page", "&#103;eneralinstancex page"),
            (
                "&#103;eneralinstancex correcthorse",
                "&#103;eneralinstancex [redacted]",
            ),
            (
                "&#103;eneralinstancex=correcthorse",
                "&#103;eneralinstancex=[redacted]",
            ),
            (
                "ｇｅｎｅｒａｌｉｎｓｔａｎｃｅｘ page",
                "ｇｅｎｅｒａｌｉｎｓｔａｎｃｅｘ page",
            ),
            (
                "ｇｅｎｅｒａｌｉｎｓｔａｎｃｅｘ correcthorse",
                "ｇｅｎｅｒａｌｉｎｓｔａｎｃｅｘ [redacted]",
            ),
            (
                "ｇｅｎｅｒａｌｉｎｓｔａｎｃｅｘ=correcthorse",
                "ｇｅｎｅｒａｌｉｎｓｔａｎｃｅｘ=[redacted]",
            ),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Ordinary opening segment twins stand whole in
        // every sink, passphrase follower standing.
        for label in [
            "generalarchivex",
            "generalsummaryx",
            "generallibraryx",
            "generalstationx",
            "generalringx",
            "handbookinstancex",
            "handbookinstancebanana",
            "generalbananaarchive",
            "generalbananapage",
            "generaldatapixel",
            "generalinfoinstance",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped sink disagrees"
            );
        }
        // A single-digit suffix behind a compound whole
        // carrying a passphrase segment is label
        // material whole exactly like its two- and
        // three-digit twins, benign follower exact in
        // every form and the passphrase follower
        // masking label-preserved; only the exact
        // credential tail spelling `hunter2` and a
        // completed label at the tail-word boundary
        // still split.
        for label in [
            "monkeyalice1",
            "monkeyhunter1",
            "cookbookalice1",
            "generalalice1",
            "monkeyalice9",
            "monkeyhunter9",
            "guidebookalice1",
            "monkeyvelvet1",
        ] {
            for input in [
                format!("{label} page"),
                format!("{label} today"),
                format!("{label} menu"),
                format!("{label}=menu"),
                format!("{label}:menu"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label} correcthorse"),
                format!("{label}=correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
        }
        for (input, expected) in [
            ("&#109;onkeyalice1 page", "&#109;onkeyalice1 page"),
            (
                "&#109;onkeyalice1 correcthorse",
                "&#109;onkeyalice1 [redacted]",
            ),
            ("monkeycorrecthorse1 page", "monkeycorrecthorse1 page"),
            (
                "monkeycorrecthorse1 correcthorse",
                "monkeycorrecthorse1 [redacted]",
            ),
            ("monkeyhunter2 page", "monk[redacted] page"),
            ("passwordalice1 page", "password[redacted] page"),
            ("operatorhunter1 page", "operator[redacted] page"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Generative sweep by opening-segment category:
        // identity opening segments judge identity whole
        // behind ordinary and buried-fragment heads
        // alike through every second segment; an
        // ordinary opening segment stands ordinary.
        for (head, first, identity) in [
            ("general", "instance", true),
            ("general", "user", true),
            ("general", "serial", true),
            ("general", "banana", false),
            ("general", "info", false),
            ("monkey", "instance", true),
            ("monkey", "user", true),
            ("monkey", "banana", true),
        ] {
            for second in ["x", "page", "summary", "archive", "instance"] {
                if first == "banana" && matches!(second, "instance" | "x") {
                    continue;
                }
                let label = format!("{head}{first}{second}");
                assert_eq!(
                    redact_secret_shapes(&format!("{label} page")),
                    format!("{label} page"),
                    "{label} benign"
                );
                assert_eq!(redact_secret_shapes(&label), label, "{label} standalone");
                assert_eq!(
                    crate::is_sensitive_property(&label),
                    identity,
                    "{label} property"
                );
                let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                if identity {
                    assert_eq!(spaced, format!("{label} [redacted]"), "{label} spaced");
                } else {
                    assert_eq!(spaced, format!("{label} correcthorse"), "{label} spaced");
                }
            }
        }
        // Sink-agreement sweep: whatever direction a
        // head/opening-segment category judges, benign
        // and standalone forms stand exact and the
        // assignment, spaced and property sinks agree
        // whole, never a truncated label or a spaced
        // leak behind it.
        for head in ["general", "handbook", "monkey"] {
            for first in [
                "instance",
                "user",
                "serial",
                "banana",
                "info",
                "data",
                "notes",
                "x",
                "asdf",
                "account",
                "email",
                "session",
                "auth",
                "code",
                "private",
                "child",
                "guest",
                "member",
                "mail",
                "contact",
                "person",
                "identity",
                "login",
                "admin",
                "handle",
                "principal",
                "recovery",
                "backup",
                "alice",
                "hunter",
                "archive",
                "summary",
            ] {
                for second in [
                    "x", "page", "summary", "archive", "instance", "asdf", "info", "ring", "guide",
                    "music", "banana",
                ] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    assert_eq!(redact_secret_shapes(&label), label, "{label} standalone");
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let assigned = redact_secret_shapes(&format!("{label}=correcthorse"));
                    let masks = spaced == format!("{label} [redacted]");
                    assert!(
                        masks || spaced == format!("{label} correcthorse"),
                        "{label} spaced -> {spaced}"
                    );
                    assert_eq!(
                        assigned,
                        if masks {
                            format!("{label}=[redacted]")
                        } else {
                            format!("{label}=correcthorse")
                        },
                        "{label} assignment disagrees"
                    );
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        masks,
                        "{label} property disagrees"
                    );
                }
            }
        }
    }

    #[test]
    fn supplement22_plural_identifier_sinks_pins() {
        // A plural identity/person opening segment
        // (`identities`, `people`, `women`, `babies`)
        // judges identity whole behind an ordinary or
        // compound head exactly like its singular twin,
        // by stem category including `-ies`, irregular
        // and `-s` forms, never by singular spelling.
        // Identifier material opening the residue
        // (`macaddress`, `esnaddress`,
        // `bluetoothaddress` behind a compound head)
        // judges identity whole in every sink alike,
        // exactly where the property address pattern
        // already judges it sensitive.
        for label in [
            "generalidentitypage",
            "generalidentitiespage",
            "generalpersonpage",
            "generalpeoplepage",
            "generalwomanpage",
            "generalwomenpage",
            "generalbabypage",
            "generalbabiespage",
            "generalsecretariespage",
            "generalladiespage",
            "generalwivespage",
            "generalchildrenpage",
            "generalgentlemenpage",
            "generaluserspage",
            "generalaccountsinfo",
            "handbookidentitiespage",
            "handbookpeoplepage",
            "generalidentitiesinfo",
            "generalpeopleinfo",
            "generalmacaddress",
            "generalesnaddress",
            "generalbluetoothaddress",
            "handbookbluetoothaddress",
            "handbookethernetaddress",
            "handbookphysicaladdress",
            "handbookpermanentaddress",
            "handbookmacaddress",
            "handbookesnaddress",
            "generalmacpage",
            "generalesnpage",
            "generalwwnpage",
            "generalhwaddrpage",
            "generalbdaddrpage",
            "handbookmacpage",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label},page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} page"), 512),
                format!("{label} page"),
                "{label} capped sink disagrees"
            );
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert!(
                !capped.contains("correcthorse"),
                "{label} capped -> {capped}"
            );
            assert!(capped.contains(label), "{label} capped -> {capped}");
        }
        // Entity and fullwidth twins judge whole like
        // the plain plural twin.
        for (input, expected) in [
            (
                "&#103;eneralidentitiespage page",
                "&#103;eneralidentitiespage page",
            ),
            (
                "&#103;eneralidentitiespage correcthorse",
                "&#103;eneralidentitiespage [redacted]",
            ),
            (
                "ｇｅｎｅｒａｌｐｅｏｐｌｅｐａｇｅ correcthorse",
                "ｇｅｎｅｒａｌｐｅｏｐｌｅｐａｇｅ [redacted]",
            ),
            (
                "&#103;eneralmacaddress correcthorse",
                "&#103;eneralmacaddress [redacted]",
            ),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Ordinary neighbours stand whole in every
        // sink: a fragment identifier spelling inside
        // a longer ordinary word (`mac` in `machine`),
        // an ordinary address compound, and the pinned
        // weak-identifier compound-head boundary.
        for label in [
            "generalmachinepage",
            "generalhomeaddress",
            "generalstreetaddress",
            "generalpciaddress",
            "handbookinstancex",
            "handbookbluetoothpage",
            "generalarchivepage",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped sink disagrees"
            );
        }
        // Sink-agreement sweep over plural and
        // identifier opening segments behind ordinary,
        // compound and buried-fragment heads alike.
        for head in ["general", "handbook", "monkey"] {
            for first in [
                "identities",
                "people",
                "women",
                "babies",
                "users",
                "mac",
                "esn",
                "wwn",
                "bluetooth",
                "archive",
                "info",
            ] {
                for second in ["page", "info", "address", "x"] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    assert_eq!(redact_secret_shapes(&label), label, "{label} standalone");
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let assigned = redact_secret_shapes(&format!("{label}=correcthorse"));
                    let masks = spaced == format!("{label} [redacted]");
                    assert!(
                        masks || spaced == format!("{label} correcthorse"),
                        "{label} spaced -> {spaced}"
                    );
                    assert_eq!(
                        assigned,
                        if masks {
                            format!("{label}=[redacted]")
                        } else {
                            format!("{label}=correcthorse")
                        },
                        "{label} assignment disagrees"
                    );
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        masks,
                        "{label} property disagrees"
                    );
                }
            }
        }
    }

    #[test]
    fn supplement23_plural_address_identifier_stem_sinks_pins() {
        // The address compound judges by category
        // including its plural form, standalone and
        // behind ordinary and compound heads alike;
        // identifier material opening it is the same
        // category the property patterns carry, from
        // the shared pattern source; and the `-ves`
        // plural stem judges as the opening segment
        // itself, not only behind a head.
        for label in [
            "bluetoothaddresses",
            "adapteraddresses",
            "macaddresses",
            "generaladapteraddresses",
            "generalipaddresses",
            "generalwifiaddresses",
            "generalnetworkaddresses",
            "generalhardwareaddresses",
            "generallinkaddresses",
            "generalbluetoothaddresses",
            "handbookbluetoothaddresses",
            "handbookethernetaddresses",
            "handbookphysicaladdresses",
            "handbookpermanentaddresses",
            "handbookmacaddresses",
            "generalassettagaddress",
            "generalservicetagaddress",
            "generalhostidaddress",
            "generalchipidaddress",
            "generalpsidaddress",
            "generalnodenameaddress",
            "generalportnameaddress",
            "generalfingerprintaddress",
            "generalthumbprintaddress",
            "generaldisksignatureaddress",
            "generaluniqueidaddress",
            "generalhardwareidaddress",
            "generalmachineidaddress",
            "handbookbluetoothmacaddress",
            "handbookdevicemacaddress",
            "handbookethernetmacaddress",
            "handbookinstancepathaddress",
            "handbookassettagaddress",
            "assettagaddress",
            "fingerprintaddress",
            "bluetoothmacaddress",
            "generalassettagaddresses",
            "generalbluetoothmacaddresses",
            "wivespage",
            "wiveshome",
            "wivestoday",
            "wifepage",
            "childrenpage",
            "gentlemenpage",
            "wives",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label},page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} page"), 512),
                format!("{label} page"),
                "{label} capped sink disagrees"
            );
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert!(
                !capped.contains("correcthorse"),
                "{label} capped -> {capped}"
            );
            assert!(capped.contains(label), "{label} capped -> {capped}");
        }
        // Bare plural exact label arms in label
        // position like its singular twin.
        for input in [
            "addresses=correcthorse",
            "addresses correcthorse",
            "addresses:correcthorse",
        ] {
            let out = redact_secret_shapes(input);
            assert!(!out.contains("correcthorse"), "{input} -> {out}");
            assert!(out.contains("addresses"), "{input} -> {out}");
        }
        assert_eq!(redact_secret_shapes("addresses page"), "addresses page");
        assert_eq!(redact_secret_shapes("addresses"), "addresses");
        assert!(crate::is_sensitive_property("addresses"));
        for (input, expected) in [
            (
                "&#103;eneralassettagaddress correcthorse",
                "&#103;eneralassettagaddress [redacted]",
            ),
            (
                "&#98;luetoothaddresses correcthorse",
                "&#98;luetoothaddresses [redacted]",
            ),
            (
                "ｗｉｖｅｓｐａｇｅ correcthorse",
                "ｗｉｖｅｓｐａｇｅ [redacted]",
            ),
            ("wivespage page", "wivespage page"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Ordinary address compounds, plural spellings
        // alike, stand whole in every sink.
        for label in [
            "pciaddresses",
            "homeaddresses",
            "streetaddresses",
            "generalhomeaddresses",
            "generalstreetaddresses",
            "generalpciaddresses",
            "generalmachinepage",
            "handbookinstancex",
            "handbookbluetoothpage",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped sink disagrees"
            );
        }
        // Sink-agreement sweep over plural-address,
        // pattern-material and plural-stem opening
        // segments behind ordinary, compound and
        // buried-fragment heads alike.
        for head in ["general", "handbook", "monkey"] {
            for first in [
                "bluetooth",
                "adapter",
                "mac",
                "assettag",
                "hostid",
                "fingerprint",
                "bluetoothmac",
                "instancepath",
                "home",
                "pci",
                "archive",
                "wives",
                "children",
            ] {
                for second in ["address", "addresses", "page", "info"] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    assert_eq!(redact_secret_shapes(&label), label, "{label} standalone");
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let assigned = redact_secret_shapes(&format!("{label}=correcthorse"));
                    let masks = spaced == format!("{label} [redacted]");
                    assert!(
                        masks || spaced == format!("{label} correcthorse"),
                        "{label} spaced -> {spaced}"
                    );
                    assert_eq!(
                        assigned,
                        if masks {
                            format!("{label}=[redacted]")
                        } else {
                            format!("{label}=correcthorse")
                        },
                        "{label} assignment disagrees"
                    );
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        masks,
                        "{label} property disagrees"
                    );
                }
            }
        }
    }

    #[test]

    fn supplement25_segment_agent_short_person_boundary_pins() {
        // Identity/person material in an address
        // compound judges by segment category behind
        // any head, agent material composes behind
        // ordinary and compound heads, and the
        // short-person stem category judges ahead of
        // any ordinary-exact-word exit, singular and
        // plural alike, in every sink.
        for label in [
            "archivewivesaddresses",
            "archivechildrenaddresses",
            "archiveladiesaddresses",
            "archivebabiesaddresses",
            "archiveidentitiesaddresses",
            "archivegrandchildrenaddresses",
            "archiveaccountsaddresses",
            "archivekidsaddresses",
            "archivewifeaddresses",
            "archivechildaddresses",
            "archiveladyaddresses",
            "archivebabyaddresses",
            "archiveidentityaddresses",
            "cookwivesaddresses",
            "cookchildrenaddresses",
            "cookladiesaddresses",
            "cookbabiesaddresses",
            "cookgrandchildrenaddresses",
            "cookkidsaddress",
            "cookkidsaddresses",
            "cookwifeaddresses",
            "cookchildaddresses",
            "cookladyaddresses",
            "cookbabyaddresses",
            "generalarchivewivesaddresses",
            "generalarchiveusersaddresses",
            "generalarchivepeopleaddresses",
            "generalarchiveuserinfoaddresses",
            "generalcookwivesaddresses",
            "archiveusersaddresses",
            "archivepeopleaddresses",
            "archiveuserinfoaddresses",
            "archiveemployeesaddresses",
            "archiveoperatorinfoaddresses",
            "cookusersaddresses",
            "kitchenwivesaddresses",
            "bananawivesaddresses",
            "handbookwivesaddresses",
            "generalwivesaddresses",
            "archivewivesinfoaddresses",
            "archivechildreninfoaddresses",
            "xyzwivesaddresses",
            "xyzkidsaddresses",
            "generalemployeesaddress",
            "generalemployeesaddresses",
            "generaloperatorsaddress",
            "generaloperatorsaddresses",
            "generalstudentsaddress",
            "generalstudentsaddresses",
            "generalactressesaddress",
            "generalactressesaddresses",
            "generaloperatorinfoaddress",
            "generaloperatorinfoaddresses",
            "generalemployeeaddress",
            "generalemployeeaddresses",
            "generaloperatoraddress",
            "generaloperatoraddresses",
            "generalkidsaddress",
            "generalkidsaddresses",
            "menuoperatorinfoaddresses",
            "homeemployeesaddresses",
            "windowoperatorsaddress",
            "securityemployeesaddress",
            "notesstudentsaddress",
            "stationoperatoraddress",
            "instanceemployeeaddress",
            "handbookactressesaddresses",
            "handbookkidsaddresses",
            "archiveemployeesaddress",
            "cookoperatoraddress",
            "kitchenemployeesaddresses",
            "xyzemployeesaddresses",
            "xyzoperatoraddress",
            "xyzoperatorinfoaddress",
            "generalteacheraddress",
            "generalworkersaddresses",
            "kidaddress",
            "kidsaddress",
            "manaddress",
            "guyaddress",
            "guysaddress",
            "galsaddress",
            "dadaddress",
            "dadsaddress",
            "momaddress",
            "momsaddress",
            "mumaddress",
            "mumsaddress",
            "kidsaddresses",
            "menaddresses",
            "galaddress",
            "sonaddress",
            "sonsaddress",
            "kidaddresses",
            "manaddresses",
            "guyaddresses",
            "dadaddresses",
            "momaddresses",
            "mumaddresses",
            "sonaddresses",
            "galaddresses",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label},page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} page"), 512),
                format!("{label} page"),
                "{label} capped sink disagrees"
            );
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert!(
                !capped.contains("correcthorse"),
                "{label} capped -> {capped}"
            );
            assert!(capped.contains(label), "{label} capped -> {capped}");
        }
        for (input, expected) in [
            (
                "&#97;rchivewivesaddresses correcthorse",
                "&#97;rchivewivesaddresses [redacted]",
            ),
            (
                "ｇｅｎｅｒａｌｅｍｐｌｏｙｅｅｓａｄｄｒｅｓｓ correcthorse",
                "ｇｅｎｅｒａｌｅｍｐｌｏｙｅｅｓａｄｄｒｅｓｓ [redacted]",
            ),
            ("archivewivesaddresses page", "archivewivesaddresses page"),
            ("kidaddress page", "kidaddress page"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Ordinary address compounds and the pinned
        // ordinary person/device/topic boundary,
        // behind heads alike, stand whole in every
        // sink.
        for label in [
            "homeaddresses",
            "pciaddresses",
            "streetaddresses",
            "generalhomeaddresses",
            "generalpciaddresses",
            "generalstreetaddresses",
            "colleagueaddresses",
            "pilotaddresses",
            "driveraddresses",
            "officeaddresses",
            "windowaddresses",
            "securityaddresses",
            "notesaddresses",
            "bananaaddresses",
            "menuaddresses",
            "handbookinstancex",
            "handbookbluetoothpage",
            "generalmachinepage",
            "generaldriveraddresses",
            "generalmanageraddresses",
            "generalbrowseraddress",
            "generaldocumentaddress",
            "generaldriverinfoaddress",
            "generalbrowserinfoaddress",
            "generalmanagerinfoaddress",
            "archivehomeaddresses",
            "cookhomeaddresses",
            "generalarchivehomeaddresses",
            "archivebananaaddresses",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped sink disagrees"
            );
        }
        // Sink-agreement sweep over identity, agent,
        // short-person and ordinary segments behind
        // ordinary, compound, multi-segment and
        // unknown heads and standalone alike.
        for head in [
            "general",
            "handbook",
            "monkey",
            "archive",
            "cook",
            "generalarchive",
            "xyz",
            "",
        ] {
            for first in [
                "wives",
                "users",
                "employees",
                "operatorinfo",
                "kids",
                "home",
                "pci",
                "archive",
                "driver",
            ] {
                for second in ["address", "addresses"] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    assert_eq!(redact_secret_shapes(&label), label, "{label} standalone");
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let assigned = redact_secret_shapes(&format!("{label}=correcthorse"));
                    let masks = spaced == format!("{label} [redacted]");
                    assert!(
                        masks || spaced == format!("{label} correcthorse"),
                        "{label} spaced -> {spaced}"
                    );
                    assert_eq!(
                        assigned,
                        if masks {
                            format!("{label}=[redacted]")
                        } else {
                            format!("{label}=correcthorse")
                        },
                        "{label} assignment disagrees"
                    );
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        masks,
                        "{label} property disagrees"
                    );
                    let capped =
                        crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
                    assert_eq!(
                        capped,
                        if masks {
                            format!("{label} [redacted]")
                        } else {
                            format!("{label} correcthorse")
                        },
                        "{label} capped disagrees"
                    );
                }
            }
        }
    }

    #[test]
    fn supplement24_containment_plural_stem_sinks_pins() {
        // Identifier material in an address compound
        // judges by the same pattern-containment
        // category the property rule carries,
        // pluralised, segment-carrying and buried
        // spellings included, behind ordinary and
        // compound heads alike; and the plural
        // address suffix composes with the
        // identity/person stem category at the
        // opening segment itself, standalone exactly
        // like its singular and behind-head twins.
        for label in [
            "generalassettagsaddress",
            "generalassettagsaddresses",
            "generalhostidsaddress",
            "generaluniqueidsaddress",
            "generalhardwareidsaddress",
            "generalnodenamesaddress",
            "generalportnamesaddress",
            "generaldisksignaturesaddress",
            "generalchipidsaddress",
            "generalpsidsaddress",
            "generalmachineidsaddress",
            "handbookassettagsaddress",
            "assettagsaddress",
            "generalassettaginfoaddress",
            "generalhostidinfoaddress",
            "generaluniqueidinfoaddress",
            "handbookassettaginfoaddress",
            "generalassettagxaddress",
            "generalhostidxaddress",
            "generalxassettagaddress",
            "generalmyassettagaddress",
            "handbookxhostidaddress",
            "assettaginfoaddresses",
            "xhostidaddresses",
            "generalfingerprintinfoaddress",
            "handbookuniqueidsaddresses",
            "servicetagsaddress",
            "generalservicetaginfoaddress",
            "servicetagaddress",
            "machineidaddress",
            "machineidsaddresses",
            "hardwareidaddress",
            "uniqueidaddress",
            "instancepathaddress",
            "bluetoothmacaddress",
            "ethernetmacaddress",
            "fingerprintaddress",
            "wivesaddresses",
            "childrenaddresses",
            "peopleaddresses",
            "usersaddresses",
            "accountsaddresses",
            "ladiesaddresses",
            "babiesaddresses",
            "identitiesaddresses",
            "secretariesaddresses",
            "womenaddresses",
            "gentlemenaddresses",
            "grandchildrenaddresses",
            "employeesaddresses",
            "operatorsaddresses",
            "studentsaddresses",
            "actressesaddresses",
            "menaddresses",
            "kidsaddresses",
            "userinfoaddresses",
            "operatorinfoaddresses",
            "secretarygeneraladdresses",
            "kinginfoaddresses",
            "wifeaddresses",
            "childaddresses",
            "personaddresses",
            "ladyaddresses",
            "babyaddresses",
            "identityaddresses",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label},page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} page"), 512),
                format!("{label} page"),
                "{label} capped sink disagrees"
            );
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert!(
                !capped.contains("correcthorse"),
                "{label} capped -> {capped}"
            );
            assert!(capped.contains(label), "{label} capped -> {capped}");
        }
        for (input, expected) in [
            (
                "&#103;eneralassettagsaddress correcthorse",
                "&#103;eneralassettagsaddress [redacted]",
            ),
            (
                "&#119;ivesaddresses correcthorse",
                "&#119;ivesaddresses [redacted]",
            ),
            (
                "ｗｉｖｅｓａｄｄｒｅｓｓｅｓ correcthorse",
                "ｗｉｖｅｓａｄｄｒｅｓｓｅｓ [redacted]",
            ),
            ("wivesaddresses page", "wivesaddresses page"),
            ("homeaddresses correcthorse", "homeaddresses correcthorse"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Ordinary address compounds and pinned
        // ordinary person/device/topic prefixes,
        // plural spellings alike, stand whole in
        // every sink.
        for label in [
            "homeaddresses",
            "pciaddresses",
            "streetaddresses",
            "generalhomeaddresses",
            "generalpciaddresses",
            "generalstreetaddresses",
            "colleagueaddresses",
            "pilotaddresses",
            "driveraddresses",
            "officeaddresses",
            "windowaddresses",
            "securityaddresses",
            "notesaddresses",
            "bananaaddresses",
            "menuaddresses",
            "handbookinstancex",
            "handbookbluetoothpage",
            "generalmachinepage",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped sink disagrees"
            );
        }
        // Sink-agreement sweep over containment,
        // plural-stem and ordinary opening segments
        // behind ordinary, compound and
        // buried-fragment heads and standalone alike.
        for head in ["general", "handbook", "monkey", ""] {
            for first in [
                "assettags",
                "hostidinfo",
                "xassettag",
                "wives",
                "users",
                "employees",
                "home",
                "pci",
                "archive",
            ] {
                for second in ["address", "addresses", "page", "info"] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    assert_eq!(redact_secret_shapes(&label), label, "{label} standalone");
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let assigned = redact_secret_shapes(&format!("{label}=correcthorse"));
                    let masks = spaced == format!("{label} [redacted]");
                    assert!(
                        masks || spaced == format!("{label} correcthorse"),
                        "{label} spaced -> {spaced}"
                    );
                    assert_eq!(
                        assigned,
                        if masks {
                            format!("{label}=[redacted]")
                        } else {
                            format!("{label}=correcthorse")
                        },
                        "{label} assignment disagrees"
                    );
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        masks,
                        "{label} property disagrees"
                    );
                }
            }
        }
    }

    #[test]
    fn supplement26_opening_residue_ordinary_boundary_pins() {
        // Identity, person, agent, title and
        // short-person opening material carrying any
        // residue before the address suffix judges
        // whole by category, standalone and behind
        // any head exactly as behind a page/info
        // suffix; the residue spelling never flips
        // the judgement ordinary.
        for label in [
            "wivesxaddresses",
            "wivesxyzaddresses",
            "childrenxyzaddresses",
            "peoplexyzaddresses",
            "usersxyzaddresses",
            "employeesxyzaddresses",
            "womenxaddresses",
            "menxaddresses",
            "kidsxaddresses",
            "babiesxaddresses",
            "ladiesxaddresses",
            "operatorsxaddresses",
            "studentsxaddresses",
            "actressesxaddresses",
            "grandchildrenxaddresses",
            "gentlemenxaddresses",
            "wivesxaddress",
            "userxaddress",
            "childxaddress",
            "personxaddress",
            "wivesinfoaddresses",
            "wivesdataaddresses",
            "secretaryxaddresses",
            "identitiesxaddresses",
            "wiveshomeaddresses",
            "wivesarchiveaddresses",
            "wivespageaddresses",
            "wivesbananaaddresses",
            "wivesdriveraddresses",
            "wivescolleagueaddresses",
            "wivespilotaddresses",
            "wivesgeneraladdresses",
            "wivesmenuaddresses",
            "wivesofficeaddresses",
            "wiveswindowaddresses",
            "wivessecurityaddresses",
            "wivesnotesaddresses",
            "archivewivesxaddresses",
            "cookwivesxaddresses",
            "xyzwivesxaddresses",
            "generalarchivewivesxaddresses",
            "archivewivesxyzaddresses",
            "archivekidxyzaddresses",
            "generalemployeesxyzaddresses",
            "xyzemployeesxyzaddresses",
            "generalwivesxaddresses",
            "kidxyzaddresses",
            "manxyzaddresses",
            "guyxyzaddresses",
            "dadxyzaddresses",
            "sonxyzaddresses",
            "galxyzaddresses",
            "momxyzaddresses",
            "kingxyzaddresses",
            "queenxyzaddresses",
            "lordxyzaddresses",
            "chiefxyzaddresses",
            "countxyzaddresses",
            "poetxyzaddresses",
            "approverxyzaddresses",
            "reviewerxyzaddresses",
            "teacherxyzaddresses",
            "workerxyzaddresses",
            "authorxyzaddresses",
            // Identifier material carrying an address
            // segment plus residue judges whole behind
            // a head exactly like the standalone form.
            "assettagsaddressx",
            "assettagaddressx",
            "generalassettagsaddressx",
            "generalassettagaddressx",
            "handbookassettagaddressxyz",
            "xyzassettagsaddressesx",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label},page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} page"), 512),
                format!("{label} page"),
                "{label} capped sink disagrees"
            );
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert!(
                !capped.contains("correcthorse"),
                "{label} capped -> {capped}"
            );
            assert!(capped.contains(label), "{label} capped -> {capped}");
        }
        for (input, expected) in [
            (
                "&#119;ivesxyzaddresses correcthorse",
                "&#119;ivesxyzaddresses [redacted]",
            ),
            (
                "ｗｉｖｅｓｘｙｚａｄｄｒｅｓｓｅｓ correcthorse",
                "ｗｉｖｅｓｘｙｚａｄｄｒｅｓｓｅｓ [redacted]",
            ),
            ("wivesxyzaddresses page", "wivesxyzaddresses page"),
            ("kidxyzaddresses page", "kidxyzaddresses page"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Ordinary fragment neighbours: a short
        // pattern spelling buried inside an ordinary
        // derivation or ordinary compound prefix is
        // that word's material, never identifier
        // material flipping the address compound
        // identity, in every sink; ordinary openings
        // keep standing behind heads alike.
        for label in [
            "happinessaddress",
            "spinningaddress",
            "toppingaddress",
            "pineaddress",
            "pinesaddress",
            "hotpotaddress",
            "stoppingaddress",
            "hoppingaddress",
            "choppingaddress",
            "shippingaddress",
            "shippingaddresses",
            "opinionaddress",
            "opinionaddresses",
            "mappingaddress",
            "shoppingaddresses",
            "droppingaddress",
            "shippinginfo",
            "homeaddresses",
            "pciaddresses",
            "streetaddresses",
            "colleagueaddresses",
            "pilotaddresses",
            "driveraddresses",
            "officeaddresses",
            "bananaaddresses",
            "menuaddresses",
            "generalhomeaddresses",
            "archivehomeaddresses",
            "momentaddresses",
            "managementaddresses",
            "galleryaddresses",
            "songaddresses",
            "kingdomaddresses",
            "personalityaddresses",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped sink disagrees"
            );
        }
        // Sink-agreement sweep over identity-plus-
        // residue and ordinary openings behind
        // ordinary, compound, multi-segment and
        // unknown heads and standalone alike.
        for head in [
            "general",
            "handbook",
            "monkey",
            "archive",
            "cook",
            "generalarchive",
            "xyz",
            "",
        ] {
            for first in [
                "wivesxyz",
                "wivesx",
                "employeesxyz",
                "kidxyz",
                "assettags",
                "home",
                "pci",
                "archive",
                "driver",
                "happiness",
                "shipping",
            ] {
                for second in ["address", "addresses"] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    assert_eq!(redact_secret_shapes(&label), label, "{label} standalone");
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let assigned = redact_secret_shapes(&format!("{label}=correcthorse"));
                    let masks = spaced == format!("{label} [redacted]");
                    assert!(
                        masks || spaced == format!("{label} correcthorse"),
                        "{label} spaced -> {spaced}"
                    );
                    assert_eq!(
                        assigned,
                        if masks {
                            format!("{label}=[redacted]")
                        } else {
                            format!("{label}=correcthorse")
                        },
                        "{label} assignment disagrees"
                    );
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        masks,
                        "{label} property disagrees"
                    );
                    let capped =
                        crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
                    assert_eq!(
                        capped,
                        if masks {
                            format!("{label} [redacted]")
                        } else {
                            format!("{label} correcthorse")
                        },
                        "{label} capped disagrees"
                    );
                }
            }
        }
    }

    #[test]
    fn supplement27_opening_category_ordinary_boundary_pins() {
        // Person, agent and device-role opening
        // material carrying a fragment residue
        // before a topic suffix judges whole by
        // category, standalone and behind any head,
        // address, page and info suffixes alike;
        // the opening spelling never flips the
        // judgement ordinary, benign twins exact.
        for label in [
            "clientsxyzaddresses",
            "nursesxyzaddresses",
            "judgesxyzaddresses",
            "writersxyzaddresses",
            "readersxyzaddresses",
            "citizensxyzaddresses",
            "managerxyzaddresses",
            "driverxyzaddresses",
            "doctorsxyzaddresses",
            "kidxyzpage",
            "wivesxyzpage",
            "clientxyzaddresses",
            "nursexyzaddresses",
            "judgexyzaddresses",
            "writerxyzaddresses",
            "readerxyzaddresses",
            "citizenxyzaddresses",
            "generaldriverxyzaddresses",
            "generalclientsxyzaddresses",
            "archiveclientsxyzaddresses",
            "monkeymanagerxyzaddresses",
            "archivewriterxyzaddresses",
            "cookreaderxyzaddresses",
            "xyzclientxyzaddresses",
            "generalnursexyzaddresses",
            "handbookdriverxyzaddresses",
            "clientsxyzpage",
            "clientsxyzinfo",
            "nursesxyzinfo",
            "nursesxyzpage",
            "judgesxyzpage",
            "citizensxyzpage",
            "writersxyzpage",
            "readersxyzpage",
            "managerxyzpage",
            "managerxyzinfo",
            "driverxyzinfo",
            "driverxyzpage",
            "nursexyzpage",
            "judgexyzpage",
            "citizenxyzpage",
            "writerxyzpage",
            "readerxyzinfo",
            "kidxyzinfo",
            "kidsxyzpage",
            "manxyzpage",
            "guyxyzpage",
            "dadxyzpage",
            "galxyzpage",
            "momxyzpage",
            "mumxyzpage",
            "sonxyzpage",
            "actressxyzinfo",
            "actressesxyzinfo",
            "pianistxyzinfo",
            "scientistxyzinfo",
            "vendorxyzinfo",
            "serverxyzinfo",
            "computerxyzinfo",
            "browserxyzinfo",
            "editorxyzinfo",
            "viewerxyzinfo",
            "adapterxyzinfo",
            "providerxyzinfo",
            "captainxyzaddresses",
            "clerkxyzaddresses",
            "guardxyzaddresses",
            "proxyxyzaddresses",
            "candidatexyzaddresses",
            "witnessxyzaddresses",
            "beneficiaryxyzaddresses",
            "representativexyzaddresses",
            "delegatexyzaddresses",
            "pilotxyzaddresses",
            "colleaguexyzaddresses",
            "driverfooaddresses",
            "kidfoopage",
            "pininfo",
            "otpinfo",
            "pskinfo",
            "spininfo",
            "skininfo",
            "logininfo",
            "admininfo",
            "shippingsecretinfo",
            "happinesssecret",
            "pinesecret",
            "opinionsecret",
            "hotpotsecret",
            "pineuserinfo",
            "shippinguserinfo",
            "happinessuserinfo",
            "certificateinfo",
            "concertinfo",
            "certinfo",
            "clientsaddresses",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label},page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} page"), 512),
                format!("{label} page"),
                "{label} capped sink disagrees"
            );
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert!(
                !capped.contains("correcthorse"),
                "{label} capped -> {capped}"
            );
            assert!(capped.contains(label), "{label} capped -> {capped}");
        }
        for (input, expected) in [
            (
                "&#99;lientsxyzaddresses correcthorse",
                "&#99;lientsxyzaddresses [redacted]",
            ),
            (
                "ｃｌｉｅｎｔｓｘｙｚａｄｄｒｅｓｓｅｓ correcthorse",
                "ｃｌｉｅｎｔｓｘｙｚａｄｄｒｅｓｓｅｓ [redacted]",
            ),
            ("kidxyzpage page", "kidxyzpage page"),
            ("driverxyzinfo page", "driverxyzinfo page"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Ordinary boundary and ordinary fragment
        // neighbours: the exact topic form with no
        // fragment residue, an ordinary opening
        // carrying the fragment, and an ordinary
        // derivation word carrying a buried short
        // pattern spelling before any topic suffix
        // stand whole in every sink exactly like
        // the address twin, benign label never
        // mangled, passphrase follower standing,
        // property key not sensitive.
        for label in [
            "driveraddresses",
            "manageraddresses",
            "kidpage",
            "manpage",
            "driverinfoaddresses",
            "writerinfoaddresses",
            "nurseinfoaddresses",
            "driverpageaddresses",
            "pilotpageaddresses",
            "homepageaddresses",
            "homexyzaddresses",
            "archivexyzaddresses",
            "generalxyzaddresses",
            "officexyzaddresses",
            "windowxyzaddresses",
            "securityxyzaddresses",
            "notesxyzaddresses",
            "pineinfo",
            "hotpotinfo",
            "happinessinfo",
            "opinioninfo",
            "shippinginfo",
            "pinesinfo",
            "pinepage",
            "hotpotpage",
            "happinesspage",
            "opinionpage",
            "shippingpage",
            "pinedata",
            "hotpotdata",
            "happinessdata",
            "opiniondata",
            "pineprofile",
            "pinehome",
            "pinetoday",
            "pinexyzpage",
            "hotpotxyzpage",
            "happinessxyzinfo",
            "opinionxyzinfo",
            "generalhappinessinfo",
            "archiveopinioninfo",
            "monkeyshippinginfo",
            "generalpinepage",
            "archivehotpotinfo",
            "monkeypineinfo",
            "pinexyzinfo",
            "hotpotxyzinfo",
            "mappinginfo",
            "shoppinginfo",
            "droppinginfo",
            "spinninginfo",
            "toppinginfo",
            "stoppinginfo",
            "hoppinginfo",
            "choppinginfo",
            "clippinginfo",
            "footpathinfo",
            "spinachinfo",
            "certaininfo",
            "certainpage",
            "pine",
            "hotpot",
            "pineappleinfo",
            "pineconeinfo",
            "pinetreeinfo",
            "hotpotatoinfo",
            "pinexyz",
            "hotpotxyz",
            "generalpine",
            "monkeypine",
            "archivehotpot",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped sink disagrees"
            );
        }
        for (input, expected) in [
            ("&#112;ineinfo correcthorse", "&#112;ineinfo correcthorse"),
            (
                "ｈｏｔｐｏｔｉｎｆｏ correcthorse",
                "ｈｏｔｐｏｔｉｎｆｏ correcthorse",
            ),
            ("happinessinfo correcthorse", "happinessinfo correcthorse"),
            ("opinioninfo correcthorse", "opinioninfo correcthorse"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Sink-agreement sweep over person opening
        // plus fragment, ordinary opening and
        // ordinary fragment first segments behind
        // ordinary, compound, multi-segment and
        // unknown heads and standalone alike,
        // address, page and info suffixes alike.
        for head in [
            "general",
            "handbook",
            "monkey",
            "archive",
            "cook",
            "generalarchive",
            "xyz",
            "",
        ] {
            for first in [
                "clientsxyz",
                "nursesxyz",
                "driverxyz",
                "kidxyz",
                "pilotxyz",
                "happiness",
                "shipping",
                "pine",
                "hotpot",
            ] {
                for second in ["address", "addresses", "page", "info"] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    assert_eq!(redact_secret_shapes(&label), label, "{label} standalone");
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let assigned = redact_secret_shapes(&format!("{label}=correcthorse"));
                    let masks = spaced == format!("{label} [redacted]");
                    assert!(
                        masks || spaced == format!("{label} correcthorse"),
                        "{label} spaced -> {spaced}"
                    );
                    assert_eq!(
                        assigned,
                        if masks {
                            format!("{label}=[redacted]")
                        } else {
                            format!("{label}=correcthorse")
                        },
                        "{label} assignment disagrees"
                    );
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        masks,
                        "{label} property disagrees"
                    );
                    let capped =
                        crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
                    assert_eq!(
                        capped,
                        if masks {
                            format!("{label} [redacted]")
                        } else {
                            format!("{label} correcthorse")
                        },
                        "{label} capped disagrees"
                    );
                }
            }
        }
    }

    #[test]
    fn supplement_floods_linear_bounded() {
        let start = std::time::Instant::now();
        let benign = "word , ".repeat(1100);
        let out = redact_secret_shapes(&benign);
        assert_eq!(out, benign);
        let tailed = format!("{}plainsecret", "word , ".repeat(800));
        let out = redact_secret_shapes(&tailed);
        assert!(!out.contains("plainsecret"), "tail leaked");
        let list = format!("bindpw-plainsecret{}", ",y=2".repeat(1600));
        let out = redact_secret_shapes(&list);
        assert!(!out.contains("plainsecret"), "list tail leaked");
        assert!(out.ends_with(",y=2"), "benign neighbour lost");
        let marker = "[redacted] ".repeat(700);
        let out = redact_secret_shapes(&marker);
        assert!(!out.contains("[redacted]]"), "marker mangled");
        let spaced = "login correcthorse ".repeat(400);
        let out = redact_secret_shapes(&spaced);
        assert!(!out.contains("correcthorse"), "spaced tail leaked");
        let at_tail = "colleague@correcthorse ".repeat(400);
        let out = redact_secret_shapes(&at_tail);
        assert!(!out.contains("correcthorse"), "@ tail leaked");
        let query = format!("bindpw-plainsecret?y=2{}", "&y=2".repeat(1600));
        let out = redact_secret_shapes(&query);
        assert!(!out.contains("plainsecret"), "query tail leaked");
        assert!(out.ends_with("&y=2"), "query neighbour lost");
        let joined = "login=correcthorse ".repeat(400);
        let out = redact_secret_shapes(&joined);
        assert!(!out.contains("correcthorse"), "joined tail leaked");
        let marker_spaced = "[redacted] correcthorse ".repeat(300);
        let out = redact_secret_shapes(&marker_spaced);
        assert!(!out.contains("correcthorse"), "marker tail leaked");
        let fragment = format!("bindpw-plainsecret#y=2{}", "&y=2".repeat(1600));
        let out = redact_secret_shapes(&fragment);
        assert!(!out.contains("plainsecret"), "fragment tail leaked");
        assert!(out.ends_with("&y=2"), "fragment neighbour lost");
        // Encoded-joiner floods judge in the same single
        // pass, benign encoded neighbours exact.
        let encoded = "colleague%40correcthorse ".repeat(150);
        let out = redact_secret_shapes(&encoded);
        assert!(!out.contains("correcthorse"), "encoded tail leaked");
        let double_encoded = "colleague%2540correcthorse ".repeat(125);
        let out = redact_secret_shapes(&double_encoded);
        assert!(!out.contains("correcthorse"), "double-encoded tail leaked");
        let entity = "colleague&#64;correcthorse ".repeat(125);
        let out = redact_secret_shapes(&entity);
        assert!(!out.contains("correcthorse"), "entity tail leaked");
        let benign_encoded = "user%40example.com ".repeat(150);
        let out = redact_secret_shapes(&benign_encoded);
        assert_eq!(out, benign_encoded, "benign encoded neighbour lost");
        let segment_flood = format!("{}correcthorse", "a%40".repeat(750));
        let out = redact_secret_shapes(&segment_flood);
        assert!(!out.contains("correcthorse"), "segment flood tail leaked");
        let identity_encoded = "login%3Dcorrecthorse ".repeat(150);
        let out = redact_secret_shapes(&identity_encoded);
        assert!(!out.contains("correcthorse"), "identity tail leaked");
        // Compat-joiner, unterminated-entity, identity
        // stem and glued-tail floods judge in the same
        // single pass, benign twins exact.
        let compat = "colleague？correcthorse ".repeat(150);
        let out = redact_secret_shapes(&compat);
        assert!(!out.contains("correcthorse"), "compat tail leaked");
        let unterminated = "colleague&#64correcthorse ".repeat(125);
        let out = redact_secret_shapes(&unterminated);
        assert!(!out.contains("correcthorse"), "unterminated tail leaked");
        let legacy = "colleague&commatcorrecthorse ".repeat(125);
        let out = redact_secret_shapes(&legacy);
        assert!(!out.contains("correcthorse"), "legacy tail leaked");
        let benign_legacy = "user&commatexample.com ".repeat(125);
        let out = redact_secret_shapes(&benign_legacy);
        assert_eq!(out, benign_legacy, "benign legacy neighbour lost");
        let identity_stem = "logininfo=correcthorse ".repeat(150);
        let out = redact_secret_shapes(&identity_stem);
        assert!(!out.contains("correcthorse"), "identity stem tail leaked");
        // Credential compound labels whole in label
        // position judge in the same single pass,
        // benign follower exact; the standalone glued
        // segment still splits at its stem.
        let glued = "secretinfo=correcthorse ".repeat(200);
        let out = redact_secret_shapes(&glued);
        assert!(!out.contains("correcthorse"), "glued tail leaked");
        let benign_glued_label = "secretinfo=menu ".repeat(200);
        let out = redact_secret_shapes(&benign_glued_label);
        assert_eq!(out, benign_glued_label, "benign glued compound lost");
        assert_eq!(
            redact_secret_shapes("passwordcorrecthorse"),
            "password[redacted]"
        );
        let benign_glued = "passwordmenu=menu ".repeat(200);
        let out = redact_secret_shapes(&benign_glued);
        assert_eq!(out, benign_glued, "benign glued neighbour lost");
        // Spaced legacy-entity, glued digit-tail and
        // person-role identity floods judge in the same
        // single pass, benign twins exact.
        let spaced_legacy = "colleague&commat correcthorse ".repeat(125);
        let out = redact_secret_shapes(&spaced_legacy);
        assert!(!out.contains("correcthorse"), "spaced legacy tail leaked");
        let benign_spaced_legacy = "colleague&commat menu ".repeat(125);
        let out = redact_secret_shapes(&benign_spaced_legacy);
        assert_eq!(out, benign_spaced_legacy, "benign spaced legacy lost");
        let glued_digit = "passwordhunter2 ".repeat(200);
        let out = redact_secret_shapes(&glued_digit);
        assert!(!out.contains("hunter2"), "glued digit tail leaked");
        let identity_role = "operator=correcthorse ".repeat(150);
        let out = redact_secret_shapes(&identity_role);
        assert!(!out.contains("correcthorse"), "identity role tail leaked");
        let benign_role = "operator=menu ".repeat(150);
        let out = redact_secret_shapes(&benign_role);
        assert_eq!(out, benign_role, "benign identity role lost");
        // Identity-boundary floods judge in the same
        // single pass: outside-morphology labels stand
        // exact, spelling-variant labels arm, benign
        // twins exact.
        let boundary = "pilot=correcthorse ".repeat(150);
        let out = redact_secret_shapes(&boundary);
        assert_eq!(out, boundary, "boundary label lost");
        let spelling = "neighbour=correcthorse ".repeat(150);
        let out = redact_secret_shapes(&spelling);
        assert!(!out.contains("correcthorse"), "spelling tail leaked");
        let benign_spelling = "neighbour=menu ".repeat(150);
        let out = redact_secret_shapes(&benign_spelling);
        assert_eq!(out, benign_spelling, "benign spelling twin lost");
        // Plural-residue, person-stem plural and
        // secretary floods judge in the same single
        // pass, benign twins exact.
        for (flood, benign) in [
            ("operatorsinfo=correcthorse ", "operatorsinfo=menu "),
            ("women=correcthorse ", "women=menu "),
            ("secretary=correcthorse ", "secretary=menu "),
        ] {
            let armed = flood.repeat(20);
            let out = redact_secret_shapes(&armed);
            assert!(!out.contains("correcthorse"), "plural tail leaked");
            let benign = benign.repeat(20);
            let out = redact_secret_shapes(&benign);
            assert_eq!(out, benign, "benign plural twin lost");
        }
        // Compound residue, agent-id and long residue
        // floods judge in the same single pass, benign
        // twins exact.
        for (flood, benign) in [
            ("undersecretaries=correcthorse ", "undersecretaries=menu "),
            ("information correcthorse ", "information page "),
            ("operatorbio=correcthorse ", "operatorbio=menu "),
            ("studentid=correcthorse ", "studentid=menu "),
            ("studentsid correcthorse ", "studentsid page "),
            ("generalnotes=plainsecret ", "generalnotes=menu "),
            (
                "operatorcitizenship=correcthorse ",
                "operatorcitizenship=menu ",
            ),
            ("operatorhobby correcthorse ", "operatorhobby page "),
            ("recoveryinfo=correcthorse ", "recoveryinfo=menu "),
            ("operatorrecovery correcthorse ", "operatorrecovery page "),
            ("generalhobby=plainsecret ", "generalhobby=menu "),
            ("securityhobby=plainsecret ", "securityhobby=menu "),
        ] {
            let armed = flood.repeat(60);
            let out = redact_secret_shapes(&armed);
            assert!(
                !out.contains("correcthorse") && !out.contains("plainsecret"),
                "compound tail leaked"
            );
            let benign = benign.repeat(60);
            let out = redact_secret_shapes(&benign);
            assert_eq!(out, benign, "benign compound twin lost");
        }
        // Credential-stem, phrase, person, fragment
        // and pinned topic floods judge in the same
        // single pass, benign twins exact; topic
        // boundary labels stand with a passphrase
        // follower and mask a credential follower.
        for (flood, benign) in [
            ("secretinfo=correcthorse ", "secretinfo=menu "),
            ("seedphrase correcthorse ", "seedphrase page "),
            ("passkeyinfo=correcthorse ", "passkeyinfo=menu "),
            ("childxyz=correcthorse ", "childxyz=menu "),
            ("meninfo correcthorse ", "meninfo page "),
            ("windowxyz=correcthorse ", "windowxyz=menu "),
            ("machinexyz=plainsecret ", "machinexyz=menu "),
            ("accessxyz=plainsecret ", "accessxyz=page "),
            ("colleaguestatus=plainsecret ", "colleaguestatus=menu "),
        ] {
            let armed = flood.repeat(60);
            let out = redact_secret_shapes(&armed);
            assert!(
                !out.contains("correcthorse") && !out.contains("plainsecret"),
                "credential compound tail leaked"
            );
            let benign = benign.repeat(60);
            let out = redact_secret_shapes(&benign);
            assert_eq!(out, benign, "benign credential compound twin lost");
        }
        for (flood, benign) in [
            ("maninfo=correcthorse ", "maninfo=menu "),
            ("certinfo correcthorse ", "certinfo page "),
            ("certificateinfo=correcthorse ", "certificateinfo=menu "),
            ("encryptionhobby correcthorse ", "encryptionhobby page "),
            ("sharedinfo=correcthorse ", "sharedinfo=menu "),
            ("certsecret=plainsecret ", "certsecret=menu "),
            ("mansecret correcthorse ", "mansecret page "),
            ("walletsecret=plainsecret ", "walletsecret=menu "),
            ("manager=plainsecret ", "manager=menu "),
        ] {
            let armed = flood.repeat(60);
            let out = redact_secret_shapes(&armed);
            assert!(
                !out.contains("correcthorse") && !out.contains("plainsecret"),
                "category head tail leaked"
            );
            let benign = benign.repeat(60);
            let out = redact_secret_shapes(&benign);
            assert_eq!(out, benign, "benign category head twin lost");
        }
        // Category-head, benign-label, ordinary,
        // metadata, identifier and digit floods judge
        // in the same single pass, benign twins exact.
        for (flood, benign) in [
            ("kinginfo=correcthorse ", "kinginfo=menu "),
            ("privilegeinfo correcthorse ", "privilegeinfo page "),
            ("masterinfo=correcthorse ", "masterinfo=menu "),
            ("kingsecret=correcthorse ", "kingsecret=menu "),
            ("orangesecret correcthorse ", "orangesecret page "),
            ("plainsecret=correcthorse ", "plainsecret=menu "),
            ("dbpassword correcthorse ", "dbpassword page "),
            ("madameid=correcthorse ", "madameid=menu "),
            ("2fa correcthorse ", "2fa page "),
            ("oauth2info=correcthorse ", "oauth2info=menu "),
            ("secretmenu correcthorse ", "secretmenu page "),
            ("passwordmenu=correcthorse ", "passwordmenu=menu "),
            ("macaddress correcthorse ", "macaddress page "),
            ("hardwareuuid=correcthorse ", "hardwareuuid=menu "),
            ("operatorapple correcthorse ", "operatorapple page "),
            ("employeehandbook=correcthorse ", "employeehandbook=menu "),
        ] {
            let armed = flood.repeat(60);
            let out = redact_secret_shapes(&armed);
            assert!(
                !out.contains("correcthorse"),
                "category flood tail leaked: {flood} -> {out}"
            );
            let benign = benign.repeat(60);
            let out = redact_secret_shapes(&benign);
            assert_eq!(out, benign, "benign category flood twin lost");
        }
        for (flood, benign) in [
            ("moment=plainsecret ", "moment=menu "),
            ("jockey correcthorse ", "jockey page "),
            ("securityversion=plainsecret ", "securityversion=menu "),
            ("homeid correcthorse ", "homeid page "),
            ("sha256=plainsecret ", "sha256=menu "),
            ("mastermenu=plainsecret ", "mastermenu=menu "),
        ] {
            let armed = flood.repeat(60);
            let out = redact_secret_shapes(&armed);
            assert!(!out.contains("plainsecret"), "ordinary flood tail leaked");
            let benign = benign.repeat(60);
            let out = redact_secret_shapes(&benign);
            assert_eq!(out, benign, "benign ordinary flood twin lost");
        }
        // Digit, person/authority, credential-adjacent
        // and unknown-head floods judge in the same
        // single pass, benign twins exact; pinned
        // topic and algorithm labels stand with a
        // passphrase follower.
        for (flood, benign) in [
            ("pkcs12=correcthorse ", "pkcs12=menu "),
            ("soc2info correcthorse ", "soc2info page "),
            ("countinfo=correcthorse ", "countinfo=menu "),
            ("restrictedinfo correcthorse ", "restrictedinfo page "),
            ("kitcheninfo=correcthorse ", "kitcheninfo=menu "),
            ("databaseinfo=correcthorse ", "databaseinfo=menu "),
            ("hunter2 correcthorse ", "hunter2 page "),
        ] {
            let armed = flood.repeat(60);
            let out = redact_secret_shapes(&armed);
            assert!(
                !out.contains("correcthorse"),
                "category digit flood tail leaked: {flood} -> {out}"
            );
            let benign = benign.repeat(60);
            let out = redact_secret_shapes(&benign);
            assert_eq!(out, benign, "benign category digit flood twin lost");
        }
        for (flood, benign) in [
            ("tls13info=correcthorse ", "tls13info=menu "),
            ("ssl3info correcthorse ", "ssl3info page "),
            ("5g=correcthorse ", "5g=menu "),
            ("keyboardinfo=correcthorse ", "keyboardinfo=menu "),
            ("general2info correcthorse ", "general2info page "),
            ("signatureinfo=correcthorse ", "signatureinfo=menu "),
            ("nistinfo correcthorse ", "nistinfo page "),
            ("statexyz=correcthorse ", "statexyz=menu "),
        ] {
            let armed = flood.repeat(60);
            let out = redact_secret_shapes(&armed);
            assert!(
                !out.contains("correcthorse"),
                "category digit/device flood tail leaked: {flood} -> {out}"
            );
            let benign = benign.repeat(60);
            let out = redact_secret_shapes(&benign);
            assert_eq!(out, benign, "benign category digit/device flood twin lost");
        }
        for stand in [
            "securityinfo=correcthorse ",
            "sha256=correcthorse ",
            "kitchenpage=correcthorse ",
            "tls13=correcthorse ",
            "stateinfo=correcthorse ",
            "groupinfo=correcthorse ",
            "pcidssinfo=correcthorse ",
            "headsetinfo=correcthorse ",
        ] {
            let flood = stand.repeat(60);
            let out = redact_secret_shapes(&flood);
            assert_eq!(out, flood, "pinned boundary flood lost");
        }
        let topic_stand = "machinexyz=correcthorse ".repeat(60);
        let out = redact_secret_shapes(&topic_stand);
        assert_eq!(out, topic_stand, "pinned topic boundary lost");
        // Spaced label whole floods judge in the same
        // single pass, benign twins exact, standalone
        // splitting pinned.
        for (flood, benign) in [
            ("tls13secret correcthorse ", "tls13secret page "),
            ("oauth2key correcthorse ", "oauth2key page "),
            ("headset1 correcthorse ", "headset1 page "),
            ("pcidsskey correcthorse ", "pcidsskey page "),
            ("tls13secret%20correcthorse ", "tls13secret%20page "),
            ("tls13secret#correcthorse ", "tls13secret#page "),
            ("monkey10 correcthorse ", "monkey10 page "),
            ("secretary1 correcthorse ", "secretary1 page "),
            ("monkey10%20correcthorse ", "monkey10%20page "),
            ("monkey10#correcthorse ", "monkey10#page "),
            ("monkey123 correcthorse ", "monkey123 page "),
            ("secretary100 correcthorse ", "secretary100 page "),
            ("keyboard123 correcthorse ", "keyboard123 page "),
            ("cookiecutter1info correcthorse ", "cookiecutter1info page "),
            ("author10info correcthorse ", "author10info page "),
            ("monkey123%20correcthorse ", "monkey123%20page "),
            ("monkey123#correcthorse ", "monkey123#page "),
            ("songbooks correcthorse ", "songbooks page "),
        ] {
            let armed = flood.repeat(60);
            let out = redact_secret_shapes(&armed);
            assert!(
                !out.contains("correcthorse"),
                "spaced label flood tail leaked: {flood} -> {out}"
            );
            let benign = benign.repeat(60);
            let out = redact_secret_shapes(&benign);
            assert_eq!(out, benign, "benign spaced label flood twin lost");
        }
        // Whole-length digit tail, repeated
        // digit/topic and entity-spelled compound
        // floods judge in the same single pass, benign
        // twins exact, an ordinary entity follower
        // standing like its plain twin.
        for (flood, benign) in [
            (
                "cookiecutter1info1 correcthorse ",
                "cookiecutter1info1 page ",
            ),
            (
                "secretary1info1info correcthorse ",
                "secretary1info1info page ",
            ),
            ("&#115;ongbooks correcthorse ", "&#115;ongbooks page "),
        ] {
            let armed = flood.repeat(60);
            let out = redact_secret_shapes(&armed);
            assert!(
                !out.contains("correcthorse"),
                "whole-length flood tail leaked: {flood} -> {out}"
            );
            let benign = benign.repeat(60);
            let out = redact_secret_shapes(&benign);
            assert_eq!(out, benign, "benign whole-length flood twin lost");
        }
        // Residue-sequence compound floods judge in
        // one bounded pass: identity residue arms,
        // ordinary residue stands exact, repeated
        // residue sequence stays linear.
        for label in ["monkeyinfopage", "guidebookess"] {
            let armed = format!("{label} correcthorse ").repeat(20);
            assert_eq!(
                redact_secret_shapes(&armed),
                format!("{label} [redacted] ").repeat(20),
                "{label} flood"
            );
            let benign = format!("{label} page ").repeat(20);
            assert_eq!(
                redact_secret_shapes(&benign),
                benign,
                "{label} benign flood"
            );
        }
        let ordinary = "handbooknotesguide correcthorse ".repeat(20);
        assert_eq!(
            redact_secret_shapes(&ordinary),
            ordinary,
            "handbooknotesguide flood"
        );
        let repeated_identity = format!("monkey{} correcthorse", "infopage".repeat(20));
        assert_eq!(
            redact_secret_shapes(&repeated_identity),
            format!("monkey{} [redacted]", "infopage".repeat(20)),
            "repeated residue identity flood"
        );
        let repeated_ordinary = format!("handbook{} correcthorse", "notesguide".repeat(20));
        assert_eq!(
            redact_secret_shapes(&repeated_ordinary),
            repeated_ordinary,
            "repeated residue ordinary flood"
        );
        let entity_ordinary = "&#103;uidebooks correcthorse ".repeat(60);
        assert_eq!(redact_secret_shapes(&entity_ordinary), entity_ordinary);
        let long_digit = format!("monkey{} correcthorse", "1".repeat(8000));
        let out = redact_secret_shapes(&long_digit);
        assert!(!out.contains("correcthorse"), "long digit tail leaked");
        let long_digit_benign = format!("monkey{} page", "1".repeat(8000));
        assert_eq!(redact_secret_shapes(&long_digit_benign), long_digit_benign);
        let repeated_topic = format!("cookiecutter{} correcthorse", "1info".repeat(1000));
        let out = redact_secret_shapes(&repeated_topic);
        assert!(!out.contains("correcthorse"), "repeated topic tail leaked");
        let repeated_benign = format!("cookiecutter{} page", "1info".repeat(1000));
        assert_eq!(redact_secret_shapes(&repeated_benign), repeated_benign);
        let long_label = format!("operator{}=correcthorse ", "info".repeat(30));
        let long_flood = long_label.repeat(20);
        let out = redact_secret_shapes(&long_flood);
        assert!(!out.contains("correcthorse"), "long residue tail leaked");
        let long_benign = format!("operator{}=menu ", "info".repeat(30)).repeat(20);
        let out = redact_secret_shapes(&long_benign);
        assert_eq!(out, long_benign, "benign long residue twin lost");
        // Entity-spelled repeated letter carrying a
        // passphrase tail judges in one linear pass
        // inside the scan bound, benign twin alike;
        // the glued-tail scan never rescans every
        // prefix of the long segment.
        let entity_armed = format!("{}correcthorse", "&#109;".repeat(800));
        let out = redact_secret_shapes(&entity_armed);
        assert!(!out.contains("correcthorse"), "entity flood tail leaked");
        let entity_benign = format!("{} page", "&#109;".repeat(800));
        let out = redact_secret_shapes(&entity_benign);
        assert!(out.ends_with(" page"), "entity benign neighbour lost");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(5),
            "floods not linear: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn supplement28_opening_residue_boundary_pins() {
        // Opening, residue and identifier
        // boundary judged by category in every
        // sink, benign twins exact: a fragment
        // residue before a topic suffix masks
        // fail-closed for person, agent,
        // device-role, ordinary-noun and unknown
        // openings alike unless the opening is a
        // pinned ordinary head/topic segment
        // sequence whole; an address opening
        // carrying a known residue segment masks
        // unless pinned, ordinary exact, or a
        // person/device info/page exact form; an
        // identifier pattern carrying a topic
        // suffix masks behind any head, info,
        // page and address alike; and the info
        // suffix is the identity-topic suffix
        // for an unknown opening fail-closed
        // while its page and address twins and
        // the ordinary fragment derivation twins
        // stand whole, disclosed and pinned
        // benign below.
        for label in [
            "mechanicsxyzaddresses",
            "surgeonsxyzaddresses",
            "architectsxyzaddresses",
            "knightsxyzaddresses",
            "knightxyzaddresses",
            "generalsxyzaddresses",
            "admiralsxyzaddresses",
            "bananaxyzaddresses",
            "monkeyxyzaddresses",
            "browserxyzaddresses",
            "documentxyzaddresses",
            "kitchenxyzaddresses",
            "gardenxyzaddresses",
            "riverxyzaddresses",
            "mountainxyzaddresses",
            "tablexyzaddresses",
            "chairxyzaddresses",
            "computerxyzaddresses",
            "keyboardxyzaddresses",
            "monitorxyzaddresses",
            "printerxyzaddresses",
            "serverxyzaddresses",
            "housesxyzaddresses",
            "citiesxyzaddresses",
            "priestsbananaaddresses",
            "heroesgeneraladdresses",
            "engineershomeaddresses",
            "priestshomeaddresses",
            "mechanicsbananaaddresses",
            "surgeonshomeaddresses",
            "knightsbananaaddresses",
            "generalsbananaaddresses",
            "admiralsbananaaddresses",
            "architectsbananaaddresses",
            "heroesbananaaddresses",
            "bakersbananaaddresses",
            "housesbananaaddresses",
            "citiesbananaaddresses",
            "mechanicsinfoaddresses",
            "mechanicsgeneraladdresses",
            "generalpriestsbananaaddresses",
            "archivepriestsbananaaddresses",
            "winninginfo",
            "jackpotinfo",
            "companioninfo",
            "championinfo",
            "dolphininfo",
            "mountaininfo",
            "hotspotinfo",
            "teapotinfo",
            "depotinfo",
            "hostidinfo",
            "fingerprintinfo",
            "serialinfo",
            "generalassettagsinfo",
            "assettagsinfo",
            "generalhostidinfo",
            "archiveassettagsinfo",
            "hostidpage",
            "generalassettagspage",
            "hostidaddress",
            "generalassettagsaddress",
            "chipidinfo",
            "uniqueidinfo",
            "machineidinfo",
            "hardwareidinfo",
            "instanceidinfo",
            "servicetaginfo",
            "thumbprintinfo",
            "generalchipidinfo",
            "generalserialinfo",
            "generalfingerprintinfo",
            "beginninginfo",
            "cabininfo",
            "raisininfo",
            "vitamininfo",
            "proteininfo",
            "curtaininfo",
            "fountaininfo",
            "bargaininfo",
            "remaininfo",
            "explaininfo",
            "penguininfo",
            "archivewinninginfo",
            "monkeywinninginfo",
            "hostidxyzinfo",
            "assettagsxyzinfo",
            "generalassettagsxyzinfo",
            "winningxyzaddress",
            "jackpotxyzinfo",
            "depotxyzinfo",
            "hostidxyzaddress",
            "notebookxyzaddresses",
            "guidebookxyzaddresses",
            "textbookxyzaddresses",
            "cookbookxyzaddresses",
            "storybookxyzaddresses",
            "generalnetworkxyzaddresses",
            "stationxyzaddresses",
            "instancexyzaddresses",
            "menuxyzaddresses",
            "familyxyzaddresses",
            "archiveclientsxyzaddresses",
            "generalmechanicsxyzaddresses",
            "handbookmechanicsxyzaddresses",
            "monkeybananaxyzaddresses",
            "generalbananaxyzaddresses",
            "archivebananaxyzaddresses",
            "generalhousesxyzaddresses",
            "generalcitiesxyzaddresses",
            "plumbersxyzaddresses",
            "carpentersxyzaddresses",
            "bakersxyzaddresses",
            "farmersxyzaddresses",
            "soldiersxyzaddresses",
            "sailorsxyzaddresses",
            "actorsxyzaddresses",
            "singersxyzaddresses",
            "dancersxyzaddresses",
            "paintersxyzaddresses",
            "librariansxyzaddresses",
            "historiansxyzaddresses",
            "physiciansxyzaddresses",
            "magiciansxyzaddresses",
            "techniciansxyzaddresses",
            "politiciansxyzaddresses",
            "musiciansxyzaddresses",
            "electriciansxyzaddresses",
            "colonelsxyzaddresses",
            "captainsxyzaddresses",
            "majorsxyzaddresses",
            "sergeantsxyzaddresses",
            "corporalsxyzaddresses",
            "privatesxyzaddresses",
            "officersxyzaddresses",
            "dukesxyzaddresses",
            "baronsxyzaddresses",
            "lordsxyzaddresses",
            "princesxyzaddresses",
            "saintsxyzaddresses",
            "monksxyzaddresses",
            "bishopsxyzaddresses",
            "popesxyzaddresses",
            "applesxyzaddresses",
            "orangesxyzaddresses",
            "schoolsxyzaddresses",
            "villagesxyzaddresses",
            "forestsxyzaddresses",
            "oceansxyzaddresses",
            "desertsxyzaddresses",
            "islandsxyzaddresses",
            "bananainfo",
            "kitcheninfo",
            "gardeninfo",
            "tableinfo",
            "chairinfo",
            "houseinfo",
            "schoolinfo",
            "appleinfo",
            "orangeinfo",
            "forestinfo",
            "oceaninfo",
            "mechanicsinfo",
            "surgeonsinfo",
            "knightsinfo",
            "monkeyinfo",
            "documentinfo",
            "keyboardinfo",
            "riverinfo",
            "archiveinfo",
            "clientsbcdfaddresses",
            "bananabcdfaddresses",
            "kitchenbcdfaddresses",
            "driverfooaddresses",
            "kidfoopage",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("https://host/{label}/page"),
                format!("{label}#page"),
                format!("{label},page"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
                format!("https://host/{label}/correcthorse"),
                format!("{label}#correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} page"), 512),
                format!("{label} page"),
                "{label} capped sink disagrees"
            );
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert!(
                !capped.contains("correcthorse"),
                "{label} capped -> {capped}"
            );
            assert!(capped.contains(label), "{label} capped -> {capped}");
        }
        for (input, expected) in [
            (
                "&#109;echanicsxyzaddresses correcthorse",
                "&#109;echanicsxyzaddresses [redacted]",
            ),
            (
                "ｍｅｃｈａｎｉｃｓｘｙｚａｄｄｒｅｓｓｅｓ correcthorse",
                "ｍｅｃｈａｎｉｃｓｘｙｚａｄｄｒｅｓｓｅｓ [redacted]",
            ),
            (
                "&#112;riestsbananaaddresses correcthorse",
                "&#112;riestsbananaaddresses [redacted]",
            ),
            ("&#104;ostidinfo correcthorse", "&#104;ostidinfo [redacted]"),
            (
                "&#119;inninginfo correcthorse",
                "&#119;inninginfo [redacted]",
            ),
            (
                "&#119;inningaddress correcthorse",
                "&#119;inningaddress [redacted]",
            ),
            (
                "&#97;rchivexyzaddresses correcthorse",
                "&#97;rchivexyzaddresses correcthorse",
            ),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Pinned ordinary boundary, exact forms
        // with no fragment residue, ordinary
        // fragment derivation twins, page and
        // address twins of the info boundary and
        // metadata id twins stand whole in every
        // sink, benign label never mangled,
        // passphrase follower standing, property
        // key not sensitive.
        for label in [
            "archivexyzaddresses",
            "windowxyzaddresses",
            "officexyzaddresses",
            "networkxyzaddresses",
            "devicexyzaddresses",
            "generalxyzaddresses",
            "homexyzaddresses",
            "securityxyzaddresses",
            "notesxyzaddresses",
            "bananabananaaddresses",
            "kitchenbananaaddresses",
            "archivebananaaddresses",
            "generalbananaaddresses",
            "dolphinaddress",
            "mountainaddress",
            "hotspotaddress",
            "teapotaddress",
            "dolphinpage",
            "mountainpage",
            "shippinginfo",
            "pineinfo",
            "hotpotinfo",
            "happinessinfo",
            "opinioninfo",
            "deviceidinfo",
            "adapteridinfo",
            "networkidinfo",
            "bananaaddresses",
            "kitchenaddresses",
            "mechanicsaddresses",
            "surgeonsaddresses",
            "knightsaddresses",
            "admiralsaddresses",
            "architectsaddresses",
            "housesaddresses",
            "citiesaddresses",
            "driveraddresses",
            "manageraddresses",
            "kidpage",
            "manpage",
            "driverinfoaddresses",
            "writerinfoaddresses",
            "nurseinfoaddresses",
            "driverpageaddresses",
            "pilotpageaddresses",
            "homepageaddresses",
            "beginningaddress",
            "cabinaddress",
            "raisinaddress",
            "vitaminaddress",
            "proteinaddress",
            "curtainaddress",
            "fountainaddress",
            "bargainaddress",
            "remainaddress",
            "explainaddress",
            "penguinaddress",
            "machinexyzaddresses",
            "accessxyzaddresses",
            "systemxyzaddresses",
            "publicxyzaddresses",
            "servicexyzaddresses",
            "privacyxyzaddresses",
            "modelxyzaddresses",
            "mousexyzaddresses",
            "diskxyzaddresses",
            "volumexyzaddresses",
            "pathxyzaddresses",
            "domainxyzaddresses",
            "bluetoothxyzaddresses",
            "wifixyzaddresses",
            "usbxyzaddresses",
            "biosxyzaddresses",
            "cpuxyzaddresses",
            "themexyzaddresses",
            "hostxyzaddresses",
            "productxyzaddresses",
            "todayxyzaddresses",
            "handbookxyzaddresses",
            "generalhomexyzaddresses",
            "generalarchivexyzaddresses",
            "archivehomexyzaddresses",
            "handbookhomexyzaddresses",
            "generalwindowxyzaddresses",
            "generalofficexyzaddresses",
            "generaldevicexyzaddresses",
            "settingsxyzaddresses",
            "profilexyzaddresses",
            "dataxyzaddresses",
            "namexyzaddresses",
            "statusxyzaddresses",
            "typexyzaddresses",
            "versionxyzaddresses",
            "summaryxyzaddresses",
            "groupxyzaddresses",
            "teamxyzaddresses",
            "bananapage",
            "kitchenpage",
            "houseaddress",
            "generalinfo",
            "windowinfo",
            "officeinfo",
            "networkinfo",
            "deviceinfo",
            "homeinfo",
            "securityinfo",
            "notesinfo",
            "browserinfo",
            "computerinfo",
            "monitorinfo",
            "serverinfo",
            "printerinfo",
            "pinexyzpage",
            "hotpotxyzpage",
            "happinessxyzinfo",
            "shippingxyzinfo",
            "generalbcdfaddresses",
            "archivebcdfaddresses",
            "generalfooaddresses",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(
                !crate::is_sensitive_property(label),
                "{label} property sink disagrees"
            );
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped sink disagrees"
            );
        }
        // Sink-agreement sweep over opening,
        // residue, identifier, info-boundary and
        // ordinary fragment first segments behind
        // ordinary, compound, multi-segment and
        // unknown heads and standalone alike,
        // address, page and info suffixes alike.
        for head in [
            "general",
            "handbook",
            "monkey",
            "archive",
            "cook",
            "generalarchive",
            "xyz",
            "",
        ] {
            for first in [
                "mechanicsxyz",
                "priestsbanana",
                "winning",
                "hostid",
                "assettags",
                "happiness",
                "shipping",
                "pine",
                "hotpot",
            ] {
                for second in ["address", "addresses", "page", "info"] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let assigned = redact_secret_shapes(&format!("{label}=correcthorse"));
                    let masks = spaced == format!("{label} [redacted]");
                    assert!(
                        masks || spaced == format!("{label} correcthorse"),
                        "{label} spaced -> {spaced}"
                    );
                    assert_eq!(
                        assigned,
                        if masks {
                            format!("{label}=[redacted]")
                        } else {
                            format!("{label}=correcthorse")
                        },
                        "{label} assignment disagrees"
                    );
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        masks,
                        "{label} property disagrees"
                    );
                    let capped =
                        crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
                    assert_eq!(
                        capped,
                        if masks {
                            format!("{label} [redacted]")
                        } else {
                            format!("{label} correcthorse")
                        },
                        "{label} capped disagrees"
                    );
                }
            }
        }
    }

    #[test]
    fn supplement29_boundary_category_benign_pins() {
        for label in [
            "managerbananaaddresses",
            "executivesbananaaddresses",
            "deputiesbananaaddresses",
            "enemiesbananaaddresses",
            "generalsvillageaddresses",
            "nursesvillageaddresses",
            "judgesvillageaddresses",
            "officersvillageaddresses",
            "championsvillageaddresses",
            "clientsinfoaddresses",
            "nursesinfoaddresses",
            "judgesinfoaddresses",
            "writersinfoaddresses",
            "knightspageaddresses",
            "bakerspageaddresses",
            "clientspageaddresses",
            "nursesaddresses",
            "generalsinfo",
            "patientidinfo",
            "patientidaddress",
            "driveridinfo",
            "driveridaddress",
            "productidinfo",
            "fileidinfo",
            "taxidaddress",
            "taxidinfo",
            "winninginfo",
            "archivewinninginfo",
            "generalwinninginfo",
            "generalmanagerbananaaddresses",
            "archivemanagerbananaaddresses",
            "generalnursesvillageaddresses",
            "handbookknightspageaddresses",
            "generalpatientidinfo",
            "monkeypatientidaddress",
            "generaldriveridinfo",
            "generalproductidinfo",
            "generalfileidinfo",
            "generaltaxidaddress",
            "useridinfo",
            "customeridinfo",
            "itemidinfo",
            "folderidinfo",
            "bakersaddresses",
            "mechanicsinfo",
            "handbookwinninginfo",
            "monkeywinninginfo",
            "xyzwinninginfo",
            "generalarchivewinninginfo",
            "generalbananainfo",
            "judgesaddresses",
            "writersaddresses",
            "readersaddresses",
            "citizensaddresses",
            "generalsaddresses",
            "generaljackpotinfo",
            "generaldepotinfo",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(crate::is_sensitive_property(label), "{label} property");
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert!(
                !capped.contains("correcthorse"),
                "{label} capped -> {capped}"
            );
            assert!(capped.contains(label), "{label} capped -> {capped}");
        }
        for label in [
            "generalbananaaddresses",
            "archivebananaaddresses",
            "bananabananaaddresses",
            "kitchenbananaaddresses",
            "mechanicsaddresses",
            "bananaaddresses",
            "driveraddresses",
            "deviceidinfo",
            "adapteridinfo",
            "networkidinfo",
            "generalinfo",
            "shippinginfo",
            "pineinfo",
            "driverinfoaddresses",
            "writerinfoaddresses",
            "nurseinfoaddresses",
            "pilotpageaddresses",
            "cookhomeaddresses",
            "generaldeviceidinfo",
            "generaladapteridinfo",
            "housesaddresses",
            "citiesaddresses",
            "manageraddresses",
            "generalpineinfo",
            "generalshippinginfo",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(!crate::is_sensitive_property(label), "{label} property");
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped"
            );
        }
        for (input, expected) in [
            (
                "&#109;anagerbananaaddresses correcthorse",
                "&#109;anagerbananaaddresses [redacted]",
            ),
            (
                "&#112;atientidinfo correcthorse",
                "&#112;atientidinfo [redacted]",
            ),
            (
                "&#103;eneralwinninginfo correcthorse",
                "&#103;eneralwinninginfo [redacted]",
            ),
            (
                "ｇｅｎｅｒａｌｗｉｎｎｉｎｇｉｎｆｏ correcthorse",
                "ｇｅｎｅｒａｌｗｉｎｎｉｎｇｉｎｆｏ [redacted]",
            ),
            (
                "&#119;inningaddress correcthorse",
                "&#119;inningaddress [redacted]",
            ),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Sink-agreement sweep behind ordinary,
        // compound, unknown and empty heads alike.
        for head in [
            "general", "handbook", "monkey", "archive", "cook", "xyz", "",
        ] {
            for first in [
                "managerbanana",
                "nursesvillage",
                "knightspage",
                "patientid",
                "driverid",
                "winning",
                "happiness",
                "pine",
            ] {
                for second in ["address", "addresses", "page", "info"] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let masks = spaced == format!("{label} [redacted]");
                    assert!(
                        masks || spaced == format!("{label} correcthorse"),
                        "{label} spaced -> {spaced}"
                    );
                    assert_eq!(
                        redact_secret_shapes(&format!("{label}=correcthorse")),
                        if masks {
                            format!("{label}=[redacted]")
                        } else {
                            format!("{label}=correcthorse")
                        },
                        "{label} assignment disagrees"
                    );
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        masks,
                        "{label} property disagrees"
                    );
                    assert_eq!(
                        crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                        spaced,
                        "{label} capped disagrees"
                    );
                }
            }
        }
    }

    #[test]
    fn supplement30_final_segment_sinks_category_benign_pins() {
        for label in [
            "browserwinninginfo",
            "documentwinninginfo",
            "notebookwinninginfo",
            "kitchenwinninginfo",
            "computerwinninginfo",
            "printerwinninginfo",
            "serverwinninginfo",
            "routerwinninginfo",
            "monitorwinninginfo",
            "speakerwinninginfo",
            "chargerwinninginfo",
            "adapterwinninginfo",
            "weatherwinninginfo",
            "moneywinninginfo",
            "stationwinninginfo",
            "restaurantwinninginfo",
            "librarywinninginfo",
            "riverwinninginfo",
            "villagewinninginfo",
            "generalwinninginfo",
            "archivewinninginfo",
            "officewinninginfo",
            "handbookwinninginfo",
            "securitywinninginfo",
            "windowwinninginfo",
            "networkwinninginfo",
            "devicewinninginfo",
            "homewinninginfo",
            "bananawinninginfo",
            "browserjackpotinfo",
            "documentjackpotinfo",
            "kitchenjackpotinfo",
            "computerjackpotinfo",
            "serverjackpotinfo",
            "generaljackpotinfo",
            "browserdepotinfo",
            "documentdepotinfo",
            "notebookdepotinfo",
            "computerdepotinfo",
            "serverdepotinfo",
            "generaldepotinfo",
            "keyboardwinninginfo",
            "judgesmeadowaddresses",
            "generalsmeadowaddresses",
            "nursesmeadowaddresses",
            "officersmeadowaddresses",
            "deputiesmeadowaddresses",
            "championsmeadowaddresses",
            "enemiesmeadowaddresses",
            "executivesmeadowaddresses",
            "directorsmeadowaddresses",
            "generalsbananaaddresses",
            "nursesbananaaddresses",
            "judgesbananaaddresses",
            "generaljudgesmeadowaddresses",
            "archivejudgesmeadowaddresses",
            "clientinfo",
            "officerinfo",
            "championinfo",
            "priestinfo",
            "bakerinfo",
            "mechanicinfo",
            "knightinfo",
            "officeraddress",
            "priestaddress",
            "bakeraddress",
            "documentinfo",
            "notebookinfo",
            "keyboardinfo",
            "riverinfo",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(crate::is_sensitive_property(label), "{label} property");
            let capped = crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512);
            assert_eq!(capped, format!("{label} [redacted]"), "{label} capped");
        }
        for label in [
            "generalinfo",
            "generalpineinfo",
            "generalshippinginfo",
            "shippinginfo",
            "pineinfo",
            "happinessinfo",
            "browserinfo",
            "nurseinfo",
            "writerinfo",
            "judgeinfo",
            "nurseaddress",
            "writeraddress",
            "judgeaddress",
            "pilotinfo",
            "guardinfo",
            "citizeninfo",
            "driverinfo",
            "colleagueaddresses",
            "pilotaddresses",
            "driveraddresses",
            "manageraddresses",
            "driverinfoaddresses",
            "writerinfoaddresses",
            "nurseinfoaddresses",
            "pilotpageaddresses",
            "cookhomeaddresses",
            "generalbananaaddresses",
            "archivebananaaddresses",
            "bananabananaaddresses",
            "kitchenbananaaddresses",
            "mechanicsaddresses",
            "bananaaddresses",
            "mechanicsmeadowaddresses",
            "housesmeadowaddresses",
            "knightsmeadowaddresses",
            "deviceidinfo",
            "adapteridinfo",
            "networkidinfo",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(!crate::is_sensitive_property(label), "{label} property");
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped"
            );
        }
        for (input, expected) in [
            (
                "&#98;rowserwinninginfo correcthorse",
                "&#98;rowserwinninginfo [redacted]",
            ),
            (
                "&#107;eyboardwinninginfo correcthorse",
                "&#107;eyboardwinninginfo [redacted]",
            ),
            (
                "&#106;udgesmeadowaddresses correcthorse",
                "&#106;udgesmeadowaddresses [redacted]",
            ),
            (
                "ｂｒｏｗｓｅｒｗｉｎｎｉｎｇｉｎｆｏ correcthorse",
                "ｂｒｏｗｓｅｒｗｉｎｎｉｎｇｉｎｆｏ [redacted]",
            ),
            (
                "&#119;inningaddress correcthorse",
                "&#119;inningaddress [redacted]",
            ),
            ("&#110;urseinfo correcthorse", "&#110;urseinfo correcthorse"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Sink-agreement sweep behind complete,
        // ordinary, compound, unknown and empty
        // heads alike: label preserved whole, benign
        // follower exact, every sink agreeing.
        for head in [
            "browser", "document", "notebook", "kitchen", "computer", "keyboard", "server",
            "river", "village", "general", "handbook", "monkey", "archive", "cook", "xyz", "",
        ] {
            for first in [
                "winning",
                "jackpot",
                "depot",
                "judgesmeadow",
                "nurse",
                "client",
                "happiness",
                "pine",
            ] {
                for second in ["address", "addresses", "page", "info"] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let masks = spaced == format!("{label} [redacted]");
                    assert!(
                        masks || spaced == format!("{label} correcthorse"),
                        "{label} spaced -> {spaced}"
                    );
                    assert_eq!(
                        redact_secret_shapes(&format!("{label}=correcthorse")),
                        if masks {
                            format!("{label}=[redacted]")
                        } else {
                            format!("{label}=correcthorse")
                        },
                        "{label} assignment disagrees"
                    );
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        masks,
                        "{label} property disagrees"
                    );
                    assert_eq!(
                        crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                        spaced,
                        "{label} capped disagrees"
                    );
                }
            }
        }
    }

    #[test]
    fn supplement31_category_suffix_shipping_benign_pins() {
        for label in [
            "readerinfo",
            "editorinfo",
            "authorinfo",
            "patientaddress",
            "corporaladdress",
            "admiraladdress",
            "marshaladdress",
            "detectiveaddress",
            "paramedicaddress",
            "surgeonaddress",
            "architectaddress",
            "villainaddress",
            "pirateaddress",
            "vikingaddress",
            "athleteaddress",
            "artistaddress",
            "doctoraddress",
            "coloneladdress",
            "sergeantaddress",
            "sheriffaddress",
            "inspectoraddress",
            "firefighteraddress",
            "engineeraddress",
            "heroaddress",
            "wizardaddress",
            "cowboyaddress",
            "runneraddress",
            "poetaddress",
            "winninginfo",
            "generalwinninginfo",
            "winningaddress",
            "winningaddresses",
            "winningpage",
            "generalwinningaddresses",
            "generalwinningpage",
            "browserwinningaddress",
            "keyboardwinningpage",
            "jackpotaddress",
            "jackpotpage",
            "depotaddress",
            "depotpage",
            "companionaddress",
            "championaddress",
            "clientaddress",
            "mechanicaddress",
            "knightaddress",
            "officerinfo",
            "officeraddress",
            "officerpage",
            "customerpage",
            "friendpage",
            "generalpatientaddress",
            "browserreaderinfo",
            "generalreaderinfo",
            "warehousepatientaddress",
            "patientinfo",
            "patientpage",
            "readeraddress",
            "editorpage",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}:menu"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            for input in [
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
                format!("{label}:correcthorse"),
                format!("{label}%20correcthorse"),
            ] {
                let out = redact_secret_shapes(&input);
                assert!(!out.contains("correcthorse"), "{input} -> {out}");
                assert!(out.contains(label), "{input} -> {out}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(crate::is_sensitive_property(label), "{label} property");
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} [redacted]"),
                "{label} capped"
            );
        }
        for label in [
            "warehouseshippinginfo",
            "generalshippinginfo",
            "browsershippinginfo",
            "shippinginfo",
            "warehouseshippingaddress",
            "warehouseshippingpage",
            "generalpineinfo",
            "warehousepineinfo",
            "warehousehappinessinfo",
            "bananaaddress",
            "kitchenpage",
            "houseaddress",
            "dolphinaddress",
            "mountainpage",
            "hotspotaddress",
            "teapotpage",
            "nurseinfo",
            "writerinfo",
            "judgeinfo",
            "nurseaddress",
            "writeraddress",
            "judgeaddress",
            "pilotinfo",
            "guardinfo",
            "citizeninfo",
            "driverinfo",
            "colleagueaddresses",
            "pilotaddresses",
            "driveraddresses",
            "manageraddresses",
            "generalbananaaddresses",
            "archivebananaaddresses",
            "bananabananaaddresses",
            "kitchenbananaaddresses",
            "driverinfoaddresses",
            "writerinfoaddresses",
            "nurseinfoaddresses",
            "pilotpageaddresses",
            "cookhomeaddresses",
            "mechanicsaddresses",
            "housesaddresses",
            "mechanicsmeadowaddresses",
            "housesmeadowaddresses",
            "knightsmeadowaddresses",
            "deviceidinfo",
            "adapteridinfo",
            "networkidinfo",
            "browserinfo",
            "generalinfo",
        ] {
            for input in [
                format!("{label}=menu"),
                format!("{label} page"),
                format!("{label}=correcthorse"),
                format!("{label} correcthorse"),
            ] {
                assert_eq!(redact_secret_shapes(&input), input, "{input}");
            }
            assert_eq!(redact_secret_shapes(label), label, "{label}");
            assert!(!crate::is_sensitive_property(label), "{label} property");
            assert_eq!(
                crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                format!("{label} correcthorse"),
                "{label} capped"
            );
        }
        for (input, expected) in [
            ("&#114;eaderinfo correcthorse", "&#114;eaderinfo [redacted]"),
            (
                "&#112;atientaddress correcthorse",
                "&#112;atientaddress [redacted]",
            ),
            (
                "&#119;inningpage correcthorse",
                "&#119;inningpage [redacted]",
            ),
            (
                "ｗｉｎｎｉｎｇａｄｄｒｅｓｓ correcthorse",
                "ｗｉｎｎｉｎｇａｄｄｒｅｓｓ [redacted]",
            ),
            (
                "&#119;arehouseshippinginfo correcthorse",
                "&#119;arehouseshippinginfo correcthorse",
            ),
            ("&#110;urseinfo correcthorse", "&#110;urseinfo correcthorse"),
        ] {
            assert_eq!(redact_secret_shapes(input), expected, "{input}");
        }
        // Sink-agreement sweep behind complete,
        // ordinary, compound, unknown and empty
        // heads alike, every suffix alike.
        for head in [
            "browser",
            "document",
            "warehouse",
            "keyboard",
            "general",
            "handbook",
            "monkey",
            "archive",
            "cook",
            "xyz",
            "",
        ] {
            for first in [
                "winning", "patient", "reader", "officer", "shipping", "pine", "nurse", "banana",
            ] {
                for second in ["address", "addresses", "page", "info"] {
                    let label = format!("{head}{first}{second}");
                    assert_eq!(
                        redact_secret_shapes(&format!("{label} page")),
                        format!("{label} page"),
                        "{label} benign"
                    );
                    let spaced = redact_secret_shapes(&format!("{label} correcthorse"));
                    let masks = spaced == format!("{label} [redacted]");
                    assert!(
                        masks || spaced == format!("{label} correcthorse"),
                        "{label} spaced -> {spaced}"
                    );
                    assert_eq!(
                        redact_secret_shapes(&format!("{label}=correcthorse")),
                        if masks {
                            format!("{label}=[redacted]")
                        } else {
                            format!("{label}=correcthorse")
                        },
                        "{label} assignment disagrees"
                    );
                    assert_eq!(
                        crate::is_sensitive_property(&label),
                        masks,
                        "{label} property disagrees"
                    );
                    assert_eq!(
                        crate::redact_bare_text_capped(&format!("{label} correcthorse"), 512),
                        spaced,
                        "{label} capped disagrees"
                    );
                }
            }
        }
    }
}
