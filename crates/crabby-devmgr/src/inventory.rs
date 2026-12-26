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
    let mut old: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for (i, d) in before.iter().enumerate() {
        let key = if d.id.is_empty() {
            format!("\u{0}empty-old-{i}")
        } else {
            d.id.clone()
        };
        old.entry(key).or_default().push(d);
    }
    let mut new: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for (i, d) in after.iter().enumerate() {
        let key = if d.id.is_empty() {
            format!("\u{0}empty-new-{i}")
        } else {
            d.id.clone()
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
    if s.chars().count() > 1024 || crate::sanitize_untrusted(s, 1025) != s {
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
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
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
pub(crate) const EXPORT_MAX_ROWS: usize = 10_000;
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
    /// of some pattern (>=4), via the final state's fail chain.
    fn boundary_partial(&self, mut node: usize) -> usize {
        loop {
            let n = &self.nodes[node];
            if n.depth >= 4 && !n.next.is_empty() {
                return n.depth;
            }
            if node == 0 {
                return 0;
            }
            node = n.fail;
        }
    }
}

/// Mask secret-shaped tokens (MAC/UUID/long-hex/known token
/// prefixes/long mixed tokens) wherever they appear, even under
/// a benign property key or in a peer device's name.
pub(crate) fn redact_secret_shapes(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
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
            let lower = tok.to_ascii_lowercase();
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
            .any(|p| lower.starts_with(p))
                && tok.len() >= 12;
            let long_hex = tok.len() >= 32
                && tok.bytes().all(|b| b.is_ascii_hexdigit())
                && tok.bytes().any(|b| b.is_ascii_digit())
                && tok.bytes().any(|b| b.is_ascii_alphabetic());
            let long_mixed = tok.len() >= 40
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
    let mut out = String::with_capacity(field.len());
    let mut cursor = 0usize;
    for (s, e) in ranges {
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
    pub(crate) fn from_values<'a>(values: impl Iterator<Item = &'a str>) -> FieldRedactor {
        let mut seen: HashSet<Vec<char>> = HashSet::new();
        let mut patterns: Vec<Vec<char>> = Vec::new();
        let mut exact_seen: HashSet<String> = HashSet::new();
        let mut exact: Vec<String> = Vec::new();
        let mut exact_chars = 0usize;
        let mut exact_overflow = false;
        for v in values {
            let v = v.trim();
            if v.is_empty() {
                continue;
            }
            let needle: Vec<char> = v.chars().filter_map(fold_alnum).collect();
            if needle.is_empty() {
                if exact_seen.insert(v.to_string()) {
                    exact_chars += v.chars().count();
                    if exact.len() >= 128 || exact_chars > 8192 {
                        exact_overflow = true;
                    } else {
                        exact.push(v.to_string());
                    }
                }
            } else if seen.insert(needle.clone()) {
                patterns.push(needle);
            }
        }
        FieldRedactor {
            rev_ac: Ac::build(&patterns, true),
            ac: Ac::build(&patterns, false),
            exact,
            exact_overflow,
        }
    }
    pub(crate) fn redact(&self, field: &str) -> String {
        if field.is_empty() {
            return String::new();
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
            let len = self.ac.nodes[state].out_len;
            if len > 0 && len <= pos + 1 {
                let start = pos + 1 - len;
                let standalone = len >= 4 || {
                    let (s, e) = (spans[start].0, spans[pos].1);
                    let before_ok = out[..s]
                        .chars()
                        .next_back()
                        .is_none_or(|ch| fold_alnum(ch).is_none());
                    let after_ok = out[e..]
                        .chars()
                        .next()
                        .is_none_or(|ch| fold_alnum(ch).is_none());
                    before_ok && after_ok
                };
                if standalone {
                    ranges.push((start, pos + 1));
                }
            }
        }
        // Truncation partials at either boundary (>=4 chars).
        let suffix_partial = self.ac.boundary_partial(state);
        if suffix_partial >= 4 && suffix_partial <= norm.len() {
            ranges.push((norm.len() - suffix_partial, norm.len()));
        }
        let mut rstate = 0usize;
        for &c in norm.iter().rev() {
            rstate = self.rev_ac.step(rstate, c);
        }
        let prefix_partial = self.rev_ac.boundary_partial(rstate);
        if prefix_partial >= 4 && prefix_partial <= norm.len() {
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
        if win_serial_segment(id).is_some() {
            let trimmed = id.trim_end_matches('\\');
            let masked = match trimmed.rfind('\\') {
                Some(idx) => format!("{}\\[redacted]", &trimmed[..idx]),
                None => "win:[redacted]".into(),
            };
            return self.redact(&masked);
        }
        self.redact(id)
    }
}

fn redact_exact_value(seg: &str, field: &str) -> String {
    let mut out = field.replace(seg, "[redacted]");
    let seg_chars: Vec<char> = seg.chars().collect();
    if seg_chars.len() >= 4 {
        for k in (4..seg_chars.len()).rev() {
            let prefix: String = seg_chars[..k].iter().collect();
            if let Some(head) = out.strip_suffix(&prefix) {
                out = format!("{head}[redacted]");
                break;
            }
            let suffix: String = seg_chars[seg_chars.len() - k..].iter().collect();
            if let Some(tail) = out.strip_prefix(&suffix) {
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
    // Last non-empty segment: a trailing backslash must not make
    // the serial invisible to redaction.
    rest.rsplit('\\').find(|seg| !seg.is_empty())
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
    let Some(seg) = win_serial_segment(device_id) else {
        return field.to_string();
    };
    if field == device_id {
        let trimmed = field.trim_end_matches('\\');
        let masked = match trimmed.rfind('\\') {
            Some(i) => format!("{}\\[redacted]", &trimmed[..i]),
            None => "win:[redacted]".into(),
        };
        // The serial may also appear in an earlier segment
        // (`win:SECRET\\VID\\SECRET`): scan the masked form too.
        return redact_value_occurrences(seg, &masked);
    }
    redact_value_occurrences(seg, field)
}

/// Redact every occurrence of one sensitive value from a field,
/// alphanumeric-normalized, including a >=4-char partial left at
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
