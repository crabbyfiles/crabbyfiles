//! Windows drive-letter + macOS `diskutil` backends.
//!
//! Windows enumerates logical drives through direct FFI declarations
//! against `kernel32` (`GetLogicalDrives`, `GetDriveTypeW`,
//! `GetVolumeInformationW`, `GetDiskFreeSpaceExW`; no crates, no C
//! compiled). That is a *volume* view: physical-disk layout via
//! `IOCTL_DISK_GET_DRIVE_LAYOUT` (which needs an elevated handle to
//! `\\.\PhysicalDriveN`) is not read yet, and the snapshot note says
//! so instead of implying a partition map we did not measure.
//!
//! macOS parses `diskutil list` + `diskutil info <id>` (the supported
//! unprivileged inventory tool).
//!
//! Both are cross-checked for `x86_64-pc-windows-gnu` /
//! `aarch64-apple-darwin` and parser-tested on Linux, but **not yet
//! run on real Windows/macOS hardware**.

use crate::{Disk, DiskKind, DiskSnapshot, Health, Partition, Usage, Volume};

// ---------- Windows model (pure builder, fixture-tested) ----------

#[derive(Clone, Default, PartialEq)]
pub struct WindowsVolume {
    /// Drive letter with colon, e.g. "C:".
    pub letter: String,
    pub label: String,
    pub filesystem: String,
    /// GetDriveTypeW code: 2 removable, 3 fixed, 4 remote, 5 CD-ROM,
    /// 6 RAM disk, 0/1 unknown/no root.
    pub drive_type: u32,
    pub usage: Option<Usage>,
    pub serial: Option<u32>,
    /// OS-reported read-only volume state (`FILE_READ_ONLY_VOLUME`
    /// from `GetVolumeInformationW`): `Some(true)` read-only,
    /// `Some(false)` writable, `None` unmeasured. Drive type
    /// alone never proves writable (write-protected removable
    /// media is still type 2).
    pub read_only: Option<bool>,
}

/// A free-text field that is itself a bare secret key word
/// (`password`, `--token`, `secret:`): on its own it is not
/// credential material, but it turns a credential-shaped
/// sibling field into its value when the two are stored /
/// printed together.
fn bare_secret_field(s: &str) -> bool {
    // Multiword fields arm like single tokens (Remy
    // #2525): `my password` beside a plain sibling.
    crate::bare_key_field(s)
}

/// Whether a sibling free-text field is judged beside a
/// bare secret key: plain values count (Remy #2523),
/// judged by the shared generic plain judgement, so
/// `plainsecret` / `NTFS` / `/Volumes/Data` beside a
/// `password` label are its apparent value, while prose
/// values (`menu`) and validated shapes stand. Without a
/// bare-key sibling nothing here condemns a field:
/// `My Passport` / `NTFS` is untouched.
fn credential_sibling_field(s: &str) -> bool {
    crate::plain_sibling_value_judged(s)
}

/// Cross-field redaction for storage/snapshot construction:
/// when one free-text field is a bare secret key word, a
/// plain-judged sibling is stored as `[redacted]` rather than
/// as the key's apparent value. Innocent pairs
/// (`My Passport` / `NTFS`) are untouched: neither is a bare
/// key, and `NTFS` is not credential-shaped.
fn redact_credential_sibling(key_bare: bool, field: &mut Option<String>) {
    if key_bare && field.as_deref().is_some_and(credential_sibling_field) {
        *field = Some("[redacted]".to_string());
    }
}

/// Debug rendering of a free-text field whose sibling may be
/// a bare secret key word (see [`redact_credential_sibling`]).
fn debug_cross_redacted(key_bare: bool, value: &str) -> String {
    if key_bare && credential_sibling_field(value) {
        "[redacted]".to_string()
    } else {
        crate::debug_redacted(value)
    }
}

fn debug_cross_redacted_opt(key_bare: bool, value: &Option<String>) -> Option<String> {
    value.as_deref().map(|v| debug_cross_redacted(key_bare, v))
}

/// Identity sibling (letter/identifier/uuid) beside a bare
/// secret key: judged whatever its shape.
fn debug_cross_forced(key_bare: bool, value: &str) -> String {
    if key_bare && !value.trim().is_empty() {
        "[redacted]".to_string()
    } else {
        crate::debug_redacted(value)
    }
}

fn debug_cross_forced_opt(key_bare: bool, value: &Option<String>) -> Option<String> {
    value.as_deref().map(|v| debug_cross_forced(key_bare, v))
}

/// Manual Debug: derived Debug would print a hand-built
/// label/filesystem verbatim, secret shapes included. A bare
/// secret key in one field also redacts a credential-shaped
/// sibling, which per-field redaction alone would leave as
/// the key's apparent value.
impl std::fmt::Debug for WindowsVolume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label_bare = bare_secret_field(&self.label);
        let filesystem_bare = bare_secret_field(&self.filesystem);
        let letter_bare = bare_secret_field(&self.letter);
        f.debug_struct("WindowsVolume")
            .field(
                "letter",
                &debug_cross_forced(label_bare || filesystem_bare, &self.letter),
            )
            .field(
                "label",
                &debug_cross_redacted(filesystem_bare || letter_bare, &self.label),
            )
            .field(
                "filesystem",
                &debug_cross_redacted(label_bare || letter_bare, &self.filesystem),
            )
            .field("drive_type", &self.drive_type)
            .field("usage", &self.usage)
            .field("serial", &self.serial)
            .field("read_only", &self.read_only)
            .finish()
    }
}

pub fn windows_drive_kind(drive_type: u32) -> DiskKind {
    match drive_type {
        // GetDriveTypeW: 2 removable, 3 fixed, 5 CD-ROM.
        2 | 3 | 5 => DiskKind::Physical,
        4 => DiskKind::Virtual, // network drive
        6 => DiskKind::Loop,    // RAM disk: not physical capacity
        // 0/1 unknown/no-root and anything else: not physical
        // capacity we measured (proof131).
        _ => DiskKind::Unknown,
    }
}

/// Canonical identity text: no padding, no non-space whitespace,
/// no format/control characters repaired away by sanitizing.
fn clean_text(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && !s.contains("  ")
        && s.chars().all(|c| !c.is_whitespace() || c == ' ')
        && crate::sanitize_untrusted(s, 513) == s
}

fn valid_usage(u: Usage) -> Option<Usage> {
    // Available (free usable by this user) can never exceed free,
    // and neither can exceed total; anything else is not a
    // measurement.
    (u.total_bytes > 0
        && u.free_bytes <= u.total_bytes
        && u.available_bytes <= u.total_bytes
        && u.available_bytes <= u.free_bytes)
        .then_some(u)
}

/// `disk<N>` / `disk<N>s<M>` with canonical decimal numbers.
fn disk_identifier(s: &str, partition: bool) -> bool {
    let Some(rest) = s.strip_prefix("disk") else {
        return false;
    };
    let (disk, slice) = match rest.split_once('s') {
        Some((d, m)) => (d, Some(m)),
        None => (rest, None),
    };
    let canon = |n: &str| {
        !n.is_empty()
            && n.bytes().all(|b| b.is_ascii_digit())
            && (n.len() == 1 || !n.starts_with('0'))
            && n.parse::<u32>().is_ok()
    };
    canon(disk) && slice.map_or(!partition, |m| canon(m) && m != "0")
}

/// Build a snapshot from enumerated Windows volumes. Each drive letter
/// becomes one Disk with a single Partition (the volume itself); the
/// note is explicit that this is not a physical partition layout.
pub fn snapshot_from_windows_volumes(mut volumes: Vec<WindowsVolume>) -> DiskSnapshot {
    // Only 26 drive letters exist; a hand-built list far beyond
    // that is hostile input, and the duplicate/serial scans are
    // quadratic in its length. Consider a bounded prefix and
    // count the rest as dropped (reported below).
    let overflow_dropped = volumes.len().saturating_sub(4096);
    volumes.truncate(4096);
    let mut disks = Vec::new();
    let mut vols = Vec::new();
    let mut warnings = Vec::new();
    let mut dropped = overflow_dropped;
    // A 32-bit serial claimed by two letters is not an identity.
    let mut serial_counts: Vec<(u32, usize)> = Vec::new();
    // Only rows that will be accepted (valid letter, first
    // occurrence) can claim a serial: a dropped row must not
    // poison the identity of a kept one.
    let mut accepted_letters: Vec<&str> = Vec::new();
    for v in &volumes {
        let letter_ok = v.letter.len() == 2
            && v.letter.as_bytes()[0].is_ascii_uppercase()
            && v.letter.as_bytes()[1] == b':';
        if !letter_ok || accepted_letters.contains(&v.letter.as_str()) {
            continue;
        }
        accepted_letters.push(v.letter.as_str());
        if let Some(s) = v.serial.filter(|s| *s != 0) {
            match serial_counts.iter_mut().find(|(k, _)| *k == s) {
                Some((_, c)) => *c += 1,
                None => serial_counts.push((s, 1)),
            }
        }
    }
    for v in volumes {
        // Exact `X:` letter, first occurrence wins (proof131).
        let letter_ok = v.letter.len() == 2
            && v.letter.as_bytes()[0].is_ascii_uppercase()
            && v.letter.as_bytes()[1] == b':';
        if !letter_ok
            || disks
                .iter()
                .any(|d: &Disk| d.partitions.iter().any(|p| p.name == v.letter))
        {
            dropped += 1;
            continue;
        }
        let mount = format!("{}\\", v.letter);
        let usage = v.usage.and_then(valid_usage);
        let size = usage.map(|u| u.total_bytes).unwrap_or(0);
        // Bare-key judgement on the original fields, before
        // per-field redaction can rewrite the key spelling
        // (`password&#37;2e` redacts alone to
        // `password&#37;[redacted]`, which no longer cores
        // to the key — Remy #2530).
        // A label dropped as unclean (format/tag
        // material, `pass\u{fe0f}word`,
        // `password\u{e0026}quot`, Remy #2542) still
        // arms its sibling: assembly judgement runs
        // on the original field, never gated on the
        // field surviving storage.
        let label_bare = bare_secret_field(&v.label);
        let filesystem_bare = bare_secret_field(&v.filesystem);
        let mut label = clean_text(&v.label).then(|| crate::redact_display_text(&v.label, 512));
        let mut filesystem =
            clean_text(&v.filesystem).then(|| crate::redact_display_text(&v.filesystem, 512));
        // Cross-field: a bare secret key as the label turns a
        // credential-shaped filesystem into its apparent
        // value in the stored snapshot (and vice versa);
        // per-field redaction alone leaves both halves.
        redact_credential_sibling(filesystem_bare, &mut label);
        redact_credential_sibling(label_bare, &mut filesystem);
        // Writable requires both a writable-capable type
        // (removable 2, fixed 3) and OS evidence the volume is
        // not read-only; CD-ROM, remote, RAM, unknown/no-root,
        // unrecognised types, and unmeasured state fail closed.
        let read_only = !(matches!(v.drive_type, 2 | 3) && v.read_only == Some(false));
        let serial_uuid = v
            .serial
            .filter(|s| *s != 0)
            .filter(|s| {
                serial_counts
                    .iter()
                    .find(|(k, _)| k == s)
                    .is_some_and(|(_, c)| *c == 1)
            })
            .map(|s| format!("{s:08X}"));
        disks.push(Disk {
            // Distinct from the partition/volume id (`C:`): the
            // same name for both made every Windows target
            // ambiguous and refused all actions.
            name: format!("{} (volume)", v.letter),
            kind: windows_drive_kind(v.drive_type),
            // The volume label is not a hardware model.
            model: None,
            vendor: None,
            mapper_name: None,
            size_bytes: size,
            removable: v.drive_type == 2,
            read_only,
            rotational: None,
            partitions: vec![Partition {
                name: v.letter.clone(),
                parent: v.letter.clone(),
                number: None,
                size_bytes: size,
                start_sector: None,
                filesystem: filesystem.clone(),
                label: label.clone(),
                uuid: serial_uuid.clone(),
                mount_points: vec![mount.clone()],
                usage,
                read_only,
            }],
            mount_points: Vec::new(),
            filesystem: filesystem.clone(),
            label,
            uuid: serial_uuid,
            usage,
            health: Health::Unknown("SMART/NVMe health logs are not read yet".into()),
        });
        vols.push(Volume {
            source: mount.clone(),
            mount_point: mount,
            filesystem: filesystem.unwrap_or_default(),
            options: String::new(),
            read_only,
            usage,
        });
    }
    if dropped > 0 {
        warnings.push(format!(
            "{dropped} Windows volume row(s) dropped (invalid or duplicate drive letter)"
        ));
    }
    if disks.is_empty() {
        warnings.push("Windows enumeration parsed zero disks".into());
    }
    DiskSnapshot {
        captured_at: crate::now_unix_secs(),
        disks,
        volumes: vols,
        shadowed_mount_points: Vec::new(),
        note: "Windows drive-letter volumes via kernel32 FFI (unverified on hardware). \
               Physical disk/partition layout (IOCTL_DISK_GET_DRIVE_LAYOUT, needs elevation) \
               is not read yet, so each letter is shown as one volume."
            .into(),
        warnings,
    }
}

// ---------- macOS diskutil parsers ----------

/// Parse a diskutil size token pair like `500.3 GB` / `524.3 MB` /
/// `1024 B`. diskutil uses decimal (SI) units.
pub fn parse_diskutil_size(number: &str, unit: &str) -> Option<u64> {
    // ASCII padding only: NBSP/format padding is not diskutil.
    let number = number.trim_matches(|c| c == ' ' || c == '\t');
    // diskutil marks whole-disk sizes with `*` and synthesized
    // container sizes with `+`; both are size prefixes, not signs.
    let number = number
        .strip_prefix('*')
        .or_else(|| number.strip_prefix('+'))
        .unwrap_or(number);
    // diskutil prints plain decimal (no sign/exponent/NaN/inf);
    // anything else is a different writer, not a size.
    let (int, frac) = match number.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (number, None),
    };
    if int.is_empty()
        || int.len() > 15
        || !int.bytes().all(|b| b.is_ascii_digit())
        || (int.len() > 1 && int.starts_with('0'))
        || frac
            .is_some_and(|f| f.is_empty() || f.len() > 6 || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let value: f64 = number.parse().ok()?;
    let mult: f64 = match unit.trim_matches(|c| c == ' ' || c == '\t') {
        "B" => 1.0,
        "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        "PB" => 1e15,
        _ => return None,
    };
    let bytes = (value * mult).round();
    // u64::MAX as f64 is 2^64, so a >= check is required: the
    // saturating cast would otherwise mint u64::MAX for a size
    // that does not fit.
    if !bytes.is_finite() || bytes < 0.0 || bytes >= 18_446_744_073_709_551_616.0 {
        return None;
    }
    Some(bytes as u64)
}

/// Parse `diskutil list` into disks with partitions. Sizes are the
/// printed (rounded, decimal) values; `diskutil info` refines usage
/// for mounted volumes in [`snapshot_from_diskutil`].
///
/// Fail-closed context handling: a garbage or blank line (indented
/// or not) poisons the current disk context, so following rows
/// cannot attach to a disk they may not belong to; only a fresh
/// canonical `/dev/diskN (...):` header re-establishes context.
/// Row numbers within a disk must strictly increase.
pub fn parse_diskutil_list(text: &str) -> Vec<Disk> {
    let mut disks: Vec<Disk> = Vec::new();
    // Current disk index; None after a non-canonical header or a
    // garbage/blank line so its rows cannot attach to the previous
    // disk (proof131).
    let mut current: Option<usize> = None;
    let mut whole_row_seen: Vec<bool> = Vec::new();
    let mut last_row: Option<u32> = None;
    // Duplicate checks as sets: scanning every disk/partition
    // per hostile row is quadratic in the line cap.
    let mut disk_names: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut partition_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut partition_numbers: std::collections::HashSet<(usize, u32)> =
        std::collections::HashSet::new();
    for raw in text.lines().take(65_536) {
        if raw.len() > 8192 {
            // An overlong line is not diskutil output; poison the
            // context instead of tokenising/joining megabytes.
            current = None;
            last_row = None;
            continue;
        }
        if raw.is_empty() || raw.trim_matches(' ').is_empty() {
            // Blank (or blank-indented) line: separator at best,
            // context poison either way. A following header
            // re-establishes context; bare rows after a blank do
            // not attach to the previous disk.
            current = None;
            last_row = None;
            continue;
        }
        if raw.starts_with("/dev/") {
            // Exact "/dev/disk0 (internal, physical):" header with a
            // known descriptor; duplicates cannot rewrite identity.
            let parsed = (|| {
                let body = raw.strip_prefix("/dev/")?.strip_suffix(':')?;
                let (name, desc) = body.split_once(" (")?;
                let desc = desc.strip_suffix(')')?;
                if !disk_identifier(name, false) || name[4..].contains('s') {
                    return None;
                }
                let (kind, removable) = match desc {
                    "internal, physical" => (DiskKind::Physical, false),
                    "external, physical" => (DiskKind::Physical, true),
                    "internal, virtual" => (DiskKind::Virtual, false),
                    "external, virtual" => (DiskKind::Virtual, true),
                    "synthesized" | "disk image" => (DiskKind::Virtual, false),
                    _ => return None,
                };
                Some((name.to_string(), kind, removable))
            })();
            last_row = None;
            current = match parsed {
                Some((name, kind, removable))
                    if !disk_names.contains(&name) && disks.len() < 1024 =>
                {
                    disk_names.insert(name.clone());
                    disks.push(Disk {
                        name,
                        kind,
                        model: None,
                        vendor: None,
                        mapper_name: None,
                        size_bytes: 0,
                        removable,
                        read_only: true, // unmeasured until a single matching info proves writable
                        rotational: None,
                        partitions: Vec::new(),
                        mount_points: Vec::new(),
                        filesystem: None,
                        label: None,
                        uuid: None,
                        usage: None,
                        health: Health::Unknown("SMART/NVMe health logs are not read yet".into()),
                    });
                    whole_row_seen.push(false);
                    Some(disks.len() - 1)
                }
                _ => None,
            };
            continue;
        }
        // Partition rows are indented three spaces:
        // "   0:      GUID_partition_scheme   *500.3 GB   disk0"
        // Anything else while a disk context is open is garbage
        // and poisons it; garbage with no context is just skipped.
        let Some(idx) = current else { continue };
        let Some(line) = raw.strip_prefix("   ") else {
            current = None;
            last_row = None;
            continue;
        };
        // Column header row, exactly as diskutil prints it.
        if let Some(rest) = line.strip_prefix("#:") {
            let tokens: Vec<&str> = rest.split(' ').filter(|t| !t.is_empty()).collect();
            if tokens == ["TYPE", "NAME", "SIZE", "IDENTIFIER"] && last_row.is_none() {
                continue;
            }
            current = None;
            last_row = None;
            continue;
        }
        let parsed_row = (|| {
            let (num, rest) = line.split_once(':')?;
            // diskutil prints plain row numbers; "+1"/"01" are another
            // writer and must not mint rows (incl. the whole-disk row).
            if num.is_empty()
                || !num.bytes().all(|b| b.is_ascii_digit())
                || (num.len() > 1 && num.starts_with('0'))
            {
                return None;
            }
            let number = num.parse::<u32>().ok()?;
            // Row numbers must strictly increase within a disk.
            if last_row.is_some_and(|last| number <= last) {
                return None;
            }
            // ASCII-space columns only; format/NBSP/tab-bearing rows and
            // trailing padding are not diskutil output.
            if rest.is_empty()
                || !rest.starts_with(' ')
                || rest.ends_with(' ')
                || rest.chars().any(|c| c.is_whitespace() && c != ' ')
                || crate::sanitize_untrusted(rest, rest.chars().count() + 1) != rest
            {
                return None;
            }
            let tokens: Vec<&str> = rest.split(' ').filter(|t| !t.is_empty()).collect();
            if tokens.len() < 4 {
                return None;
            }
            let identifier = tokens[tokens.len() - 1];
            let size = parse_diskutil_size(tokens[tokens.len() - 3], tokens[tokens.len() - 2])
                .filter(|n| *n > 0)?;
            let type_and_name = tokens[..tokens.len() - 3].join(" ");
            // Redact the joined type+name before splitting it:
            // a bare secret key as the type with a
            // credential-shaped name (or a secret shape
            // straddling the split) is only recognisable
            // across the join; splitting first and redacting
            // each field alone leaves both halves. Innocent
            // rows (`EFI System`, `Microsoft Basic Data
            // My Passport`) survive: `Basic` only redacts a
            // credential-shaped next token. The split fields
            // are still clean-checked below.
            let type_and_name = crate::redact_display_text(&type_and_name, 512);
            const MULTIWORD_TYPES: &[&str] = &[
                "Microsoft Basic Data",
                "Microsoft Reserved",
                "Windows Recovery",
                "Linux Filesystem",
                "Linux Swap",
                "Linux LVM",
                "Apple Boot",
                "Apple RAID",
                "Apple Core Storage",
                "Free Space",
            ];
            let (fs_type, label) = match MULTIWORD_TYPES.iter().find(|t| {
                type_and_name == **t
                    || type_and_name
                        .strip_prefix(*t)
                        .is_some_and(|rest| rest.starts_with(' '))
            }) {
                Some(t) => (
                    t.to_string(),
                    type_and_name[t.len()..]
                        .strip_prefix(' ')
                        .map(str::to_string),
                ),
                None => match type_and_name.split_once(' ') {
                    Some((t, n)) => (t.to_string(), Some(n.to_string())),
                    None => (type_and_name.clone(), None),
                },
            };
            if !clean_text(&fs_type) || label.as_deref().is_some_and(|l| l != "-" && !clean_text(l))
            {
                return None;
            }
            Some((number, identifier.to_string(), size, fs_type, label))
        })();
        let Some((number, identifier, size, fs_type, label)) = parsed_row else {
            // Garbage indented line poisons the disk context.
            current = None;
            last_row = None;
            continue;
        };
        last_row = Some(number);
        if fs_type == "Free Space" && identifier == "-" {
            // Unallocated region, not a partition: diskutil
            // prints identifier "-". Skip it without poisoning
            // the disk context for following rows.
            continue;
        }
        let disk = &mut disks[idx];
        if number == 0 {
            // Whole-disk row (partition scheme): sets disk size,
            // once, for this disk's own identifier only.
            if whole_row_seen[idx] || identifier != disk.name {
                current = None;
                last_row = None;
                continue;
            }
            whole_row_seen[idx] = true;
            disk.size_bytes = size;
            // The scheme row's name is not a hardware model.
            continue;
        }
        if !disk_identifier(&identifier, true)
            || !identifier.starts_with(&disk.name)
            || identifier[disk.name.len()..].strip_prefix('s').is_none()
            || partition_ids.contains(&identifier)
            || partition_numbers.contains(&(idx, number))
            || disk.partitions.len() >= 1024
        {
            current = None;
            last_row = None;
            continue;
        }
        partition_ids.insert(identifier.clone());
        partition_numbers.insert((idx, number));
        // Bare-key judgement on the original fields, before
        // per-field redaction rewrites the key spelling
        // (Remy #2530, as in the Windows snapshot builder).
        let filesystem_bare = bare_secret_field(&fs_type);
        let label_bare = label
            .as_deref()
            .filter(|l| *l != "-")
            .is_some_and(bare_secret_field);
        let mut filesystem = Some(crate::redact_display_text(&fs_type, 512));
        let mut label = label
            .filter(|l| l != "-")
            .map(|l| crate::redact_display_text(&l, 512));
        // Cross-field in the reverse order too (credential
        // type, bare-key label), which joined redaction
        // before the split cannot see.
        redact_credential_sibling(label_bare, &mut filesystem);
        redact_credential_sibling(filesystem_bare, &mut label);
        disk.partitions.push(Partition {
            name: identifier,
            parent: disk.name.clone(),
            number: Some(number),
            size_bytes: size,
            start_sector: None,
            filesystem,
            label,
            uuid: None,
            mount_points: Vec::new(),
            usage: None,
            read_only: true, // unmeasured until a single matching info proves writable
        });
    }
    // Disks whose whole-disk row was absent: sum partitions.
    for disk in &mut disks {
        if disk.size_bytes == 0 {
            disk.size_bytes = disk
                .partitions
                .iter()
                .fold(0u64, |a, p| a.saturating_add(p.size_bytes));
        }
    }
    disks
}

#[derive(Clone, Default, PartialEq)]
pub struct DiskutilInfo {
    pub identifier: String,
    pub volume_name: Option<String>,
    pub mount_point: Option<String>,
    pub filesystem: Option<String>,
    pub total_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub uuid: Option<String>,
    pub read_only: bool,
}

/// Manual Debug: derived Debug would print a hand-built
/// volume name/mount point/filesystem verbatim, secret
/// shapes included. A bare secret key in one free-text field
/// also redacts plain-judged siblings, which per-field
/// redaction alone would leave as the key's apparent value.
impl std::fmt::Debug for DiskutilInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name_bare = self.volume_name.as_deref().is_some_and(bare_secret_field);
        let mount_bare = self.mount_point.as_deref().is_some_and(bare_secret_field);
        let filesystem_bare = self.filesystem.as_deref().is_some_and(bare_secret_field);
        let identifier_bare = bare_secret_field(&self.identifier);
        f.debug_struct("DiskutilInfo")
            .field(
                "identifier",
                &debug_cross_forced(name_bare || mount_bare || filesystem_bare, &self.identifier),
            )
            .field(
                "volume_name",
                &debug_cross_redacted_opt(
                    mount_bare || filesystem_bare || identifier_bare,
                    &self.volume_name,
                ),
            )
            .field(
                "mount_point",
                &debug_cross_redacted_opt(
                    name_bare || filesystem_bare || identifier_bare,
                    &self.mount_point,
                ),
            )
            .field(
                "filesystem",
                &debug_cross_redacted_opt(
                    name_bare || mount_bare || identifier_bare,
                    &self.filesystem,
                ),
            )
            .field("total_bytes", &self.total_bytes)
            .field("free_bytes", &self.free_bytes)
            .field(
                "uuid",
                &debug_cross_forced_opt(name_bare || mount_bare || filesystem_bare, &self.uuid),
            )
            .field("read_only", &self.read_only)
            .finish()
    }
}

/// Extract the exact byte count from a diskutil size field like
/// "500.3 GB (500277792768 Bytes) (exactly 977105064 512-Byte-Units)".
/// The whole field must have that shape (proof131): leading junk or
/// trailing text mints no byte count.
fn exact_bytes(value: &str) -> Option<u64> {
    let (printed, rest) = value.split_once(" (")?;
    let (num, unit) = printed.split_once(' ')?;
    let printed_bytes = parse_diskutil_size(num, unit)?;
    let (grouped, tail) = rest.split_once(" Bytes)")?;
    let units = if tail.is_empty() {
        None
    } else {
        let units = tail
            .strip_prefix(" (exactly ")?
            .strip_suffix(" 512-Byte-Units)")?;
        Some(crate::canonical_u64(units)?)
    };
    // Grouping, when present, must be exact thousands groups with
    // no leading zero; `1,00,0` / `01,000` are not 1000.
    if grouped.contains(',') {
        let groups: Vec<&str> = grouped.split(',').collect();
        if groups[0].is_empty()
            || groups[0].len() > 3
            || groups[0].starts_with('0')
            || groups[1..].iter().any(|g| g.len() != 3)
            || !grouped.bytes().all(|b| b.is_ascii_digit() || b == b',')
        {
            return None;
        }
    }
    let exact = crate::canonical_u64(&grouped.replace(',', ""))?;
    // Cross-check all three representations. The 512-byte-unit
    // count must reproduce the exact bytes precisely, and the
    // printed rounded size must agree with the exact bytes to
    // within half a unit of its last printed decimal place
    // (500.3 GB may stand for 500277792768 bytes; 1 GB may not
    // stand for 1000 bytes).
    if let Some(units) = units {
        if units.checked_mul(512)? != exact {
            return None;
        }
    }
    let mult: f64 = match unit {
        "B" => 1.0,
        "KB" => 1e3,
        "MB" => 1e6,
        "GB" => 1e9,
        "TB" => 1e12,
        "PB" => 1e15,
        _ => return None,
    };
    let digits = num
        .strip_prefix('*')
        .or_else(|| num.strip_prefix('+'))
        .unwrap_or(num);
    let decimals = digits.split_once('.').map_or(0, |(_, f)| f.len());
    let step = mult / 10f64.powi(decimals as i32);
    if (printed_bytes as f64 - exact as f64).abs() > step / 2.0 + 1.0 {
        return None;
    }
    Some(exact)
}

fn clean_value(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && s.chars().all(|c| !c.is_whitespace() || c == ' ')
        && crate::sanitize_untrusted(s, 513) == s
}

fn canonical_uuid(s: &str) -> bool {
    // Length first: splitting a hand-built megabyte string
    // into groups is work a 36-char identity never needs.
    if s.len() != 36 {
        return false;
    }
    // The all-zero UUID is "no UUID reported", not an identity.
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&groups)
            .all(|(len, g)| g.len() == *len && g.bytes().all(|b| b.is_ascii_hexdigit()))
        && s.bytes().any(|b| b != b'0' && b != b'-')
}

fn canonical_mount(s: &str) -> bool {
    clean_value(s)
        && s.starts_with('/')
        && (s == "/" || !s.ends_with('/'))
        && !s.contains("//")
        && s.split('/').all(|part| part != "." && part != "..")
}

/// Parse `diskutil info disk0s2` key: value output.
///
/// Read-only state fails closed: `read_only` is true unless a
/// canonical `Read-Only Media: No` / `Read-Only Volume: No` was
/// seen and no read-only mention was non-canonical, conflicting,
/// or `Yes`. Missing, duplicated-with-conflict, or malformed
/// read-only rows are unknown, and unknown is represented as
/// read-only rather than writable.
pub fn parse_diskutil_info(text: &str) -> DiskutilInfo {
    let mut info = DiskutilInfo {
        read_only: true,
        ..Default::default()
    };
    let mut seen: Vec<String> = Vec::new();
    // Read-only evidence: canonical No per distinct key, any
    // canonical Yes, and poison from any non-canonical or
    // conflicting mention.
    let mut ro_no: Vec<&'static str> = Vec::new();
    let mut ro_yes = false;
    let mut ro_poison = false;
    if text.lines().take(513).count() > 512 {
        // A conflicting read-only row past the cap must not be
        // invisible: truncated info never mints writable.
        ro_poison = true;
    }
    for raw in text.lines().take(512) {
        if raw.len() > 8192 {
            // Overlong line: not diskutil output. It could be a
            // read-only row in a shape we refuse to scan, so the
            // read-only state fails closed.
            ro_poison = true;
            continue;
        }
        // Any line that presents itself as a read-only row but is
        // not in canonical shape poisons the read-only state,
        // wherever it appears and whatever canonical rows say.
        let trimmed = raw.trim_start_matches(|c: char| c.is_whitespace());
        let lower = trimmed.to_ascii_lowercase();
        let presents_read_only = lower.starts_with("read-only")
            || lower.starts_with("read only")
            || lower.contains("read-only")
            || lower.contains("read only");
        // Canonical shape (proof131): three-space indent with the
        // value aligned at column 30, or the unindented `Key: value`
        // shorthand. Padded keys, tabs, and unspaced separators are
        // another writer.
        let (indent, line) = match raw.strip_prefix("   ") {
            Some(line) => (3, line),
            None if raw.starts_with(|c: char| c.is_whitespace()) => {
                if presents_read_only {
                    ro_poison = true;
                }
                continue;
            }
            None => (0, raw),
        };
        let Some((key, rest)) = line.split_once(':') else {
            if presents_read_only {
                ro_poison = true;
            }
            continue;
        };
        if !rest.starts_with(' ') {
            if presents_read_only {
                ro_poison = true;
            }
            continue;
        }
        let spaces = rest.len() - rest.trim_start_matches(' ').len();
        // Single-space shorthand, or alignment padding bringing the
        // value to the diskutil column (~30); 2-space padding is
        // neither.
        if spaces != 1 && indent + key.len() + 1 + spaces < 27 {
            if presents_read_only {
                ro_poison = true;
            }
            continue;
        }
        let value = rest.trim_start_matches(' ');
        if !clean_text(key) || value.is_empty() || value.ends_with(' ') {
            if presents_read_only {
                ro_poison = true;
            }
            continue;
        }
        if matches!(key, "Read-Only Media" | "Read-Only Volume") {
            // Exact Yes/No only; anything else is unknown and
            // fails closed. A duplicate of the same key with a
            // conflicting value poisons; Media and Volume are
            // distinct facts and either Yes wins.
            let slot: &'static str = if key == "Read-Only Media" {
                "Read-Only Media"
            } else {
                "Read-Only Volume"
            };
            match value {
                "No" => {
                    if ro_yes && seen.iter().any(|s| s == slot) {
                        ro_poison = true;
                    }
                    if !ro_no.contains(&slot) {
                        ro_no.push(slot);
                    }
                }
                "Yes" => {
                    if ro_no.contains(&slot) {
                        ro_poison = true;
                    }
                    ro_yes = true;
                }
                _ => ro_poison = true,
            }
            if !seen.iter().any(|s| s == slot) {
                seen.push(slot.to_string());
            }
            continue;
        }
        if presents_read_only {
            // A read-only-looking key that is not one of the two
            // canonical keys (wrong case, "Read Only", extra
            // words) is a non-canonical mention.
            ro_poison = true;
            continue;
        }
        // First wins per slot (total/free/uuid aliases share one):
        // an appended duplicate cannot rewrite identity.
        let slot = match key {
            "Volume Total Space" | "Disk Size" => "total",
            "Volume Free Space" | "Container Free Space" => "free",
            "Volume UUID" | "Disk / Partition UUID" => "uuid",
            other => other,
        };
        if seen.iter().any(|s| s == slot) {
            continue;
        }
        seen.push(slot.to_string());
        match key {
            "Device Identifier" if disk_identifier(value, false) => {
                info.identifier = value.to_string()
            }
            "Volume Name" if value != "Not applicable (no file system)" && clean_value(value) => {
                info.volume_name = Some(crate::redact_display_text(value, 512))
            }
            "Mount Point" if canonical_mount(value) => {
                info.mount_point = Some(crate::redact_display_text(value, 512))
            }
            // "None" is diskutil's no-filesystem sentinel, not
            // a filesystem personality.
            "File System Personality" if value != "None" && clean_value(value) => {
                info.filesystem = Some(crate::redact_display_text(value, 512))
            }
            "Volume Total Space" | "Disk Size" => {
                info.total_bytes = exact_bytes(value);
            }
            "Volume Free Space" | "Container Free Space" => {
                info.free_bytes = exact_bytes(value);
            }
            "Volume UUID" | "Disk / Partition UUID" if canonical_uuid(value) => {
                info.uuid = Some(value.to_string());
            }
            _ => {}
        }
    }
    // Cross-field: a bare secret key as the volume name
    // turns a plain-judged mount point / filesystem
    // into its apparent value in the stored info (and any
    // bare-key sibling does the same to the others);
    // per-field redaction alone leaves both halves.
    let name_bare = info.volume_name.as_deref().is_some_and(bare_secret_field);
    let mount_bare = info.mount_point.as_deref().is_some_and(bare_secret_field);
    let filesystem_bare = info.filesystem.as_deref().is_some_and(bare_secret_field);
    redact_credential_sibling(mount_bare || filesystem_bare, &mut info.volume_name);
    redact_credential_sibling(name_bare || filesystem_bare, &mut info.mount_point);
    redact_credential_sibling(name_bare || mount_bare, &mut info.filesystem);
    if name_bare || mount_bare || filesystem_bare {
        // Identity sibling judged in storage too: a uuid
        // beside a bare secret key is not stored as its
        // apparent value. The identifier is retained for
        // matching and judged in Debug.
        info.uuid = None;
    }
    info.read_only = ro_poison || ro_yes || ro_no.is_empty();
    info
}

/// Assemble a macOS snapshot from `diskutil list` text plus per-device
/// `diskutil info` texts. Pure.
///
/// Duplicate mount points or UUIDs across infos poison those
/// claims (neither side is trusted) and are reported in
/// `warnings`; an all-zero UUID is rejected; zero parsed disks
/// is warned rather than presented as an empty-but-healthy Mac.
pub fn parse_diskutil_list_checked(text: &str) -> (Vec<Disk>, bool) {
    let disks = parse_diskutil_list(text);
    let complete = text.lines().count() <= 65_536
        && disks.len() < 1024
        && disks.iter().all(|d| d.partitions.len() < 1024);
    (disks, complete)
}
pub fn snapshot_from_diskutil(list_text: &str, infos: &[DiskutilInfo]) -> DiskSnapshot {
    // Bounded consideration: the sampler caps info attempts at
    // 64; a hand-built slice orders of magnitude larger would
    // make the per-partition claim scans quadratic. Excess infos
    // are ignored and reported, never silently trusted.
    let infos_overflow = infos.len().saturating_sub(4096);
    let infos = &infos[..infos.len().min(4096)];
    // Cross-field redaction for hand-built infos (parsed ones
    // already had it at storage): a bare secret key as the
    // volume name turns a plain-judged mount point /
    // filesystem into its apparent value in the snapshot,
    // its warnings, and its volumes. Applying it to an owned
    // copy up front keeps every downstream use (claims,
    // duplicate warnings, partition/disk/volume fields)
    // consistent; a redacted mount (`[redacted]`) is then simply
    // non-canonical and untrusted, as any other bad mount.
    let infos_owned: Vec<DiskutilInfo> = infos
        .iter()
        .cloned()
        .map(|mut info| {
            let name_bare = info.volume_name.as_deref().is_some_and(bare_secret_field);
            let mount_bare = info.mount_point.as_deref().is_some_and(bare_secret_field);
            let filesystem_bare = info.filesystem.as_deref().is_some_and(bare_secret_field);
            redact_credential_sibling(mount_bare || filesystem_bare, &mut info.volume_name);
            redact_credential_sibling(name_bare || filesystem_bare, &mut info.mount_point);
            redact_credential_sibling(name_bare || mount_bare, &mut info.filesystem);
            if name_bare || mount_bare || filesystem_bare {
                info.uuid = None;
            }
            info
        })
        .collect();
    let infos: &[DiskutilInfo] = &infos_owned;
    let (mut disks, list_complete) = parse_diskutil_list_checked(list_text);
    let mut volumes = Vec::new();
    let mut warnings = Vec::new();
    if disks.is_empty() {
        warnings.push(
            "diskutil list parsed zero disks; enumeration may have failed or changed format".into(),
        );
    }
    if !list_complete {
        warnings.push(format!(
            "{} diskutil list was truncated at a parser cap; enumeration is incomplete",
            crate::MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX
        ));
    }
    // Poison sets: mount points / UUIDs claimed by more than one
    // distinct device identifier.
    let mut mount_claims: Vec<(String, &str)> = Vec::new();
    let mut uuid_claims: Vec<(String, &str)> = Vec::new();
    for info in infos {
        // Claims from an unidentified info poison nothing.
        if info.identifier.is_empty() {
            continue;
        }
        // Only a canonical mount can claim/poison a mount
        // point; a hand-built non-canonical (or huge) string
        // is not evidence about any real mount.
        if let Some(mount) = info.mount_point.as_deref().filter(|m| canonical_mount(m)) {
            mount_claims.push((mount.to_string(), info.identifier.as_str()));
        }
        if let Some(uuid) = info.uuid.as_deref() {
            if canonical_uuid(uuid) {
                // UUID identity is case-insensitive.
                uuid_claims.push((uuid.to_ascii_lowercase(), info.identifier.as_str()));
            }
        }
    }
    if infos_overflow > 0 {
        warnings.push(format!(
            "{infos_overflow} diskutil info record(s) past the 4096 cap ignored; mount/read-only state may be unmeasured"
        ));
    }
    // Precompute duplicated claim values once: scanning every
    // claim for every partition is quadratic on crafted input.
    // Mount points compare case-insensitively here exactly as
    // the previous per-partition scan did (macOS volumes are
    // commonly case-insensitive; erring toward "duplicated"
    // only withholds trust).
    let duplicated_values = |claims: &[(String, &str)]| -> std::collections::HashSet<String> {
        let mut by_value: std::collections::HashMap<String, std::collections::HashSet<&str>> =
            std::collections::HashMap::new();
        for (value, id) in claims {
            by_value
                .entry(value.to_ascii_lowercase())
                .or_default()
                .insert(id);
        }
        by_value
            .into_iter()
            .filter(|(_, ids)| ids.len() > 1)
            .map(|(value, _)| value)
            .collect()
    };
    let duplicated_mounts = duplicated_values(&mount_claims);
    let duplicated_uuids = duplicated_values(&uuid_claims);
    let duplicated = |set: &std::collections::HashSet<String>, value: &str| {
        set.contains(&value.to_ascii_lowercase())
    };
    let mut warned_mounts: Vec<String> = Vec::new();
    let mut warned_uuids: Vec<String> = Vec::new();
    let mut warned_invalid_uuid = false;
    let mut unmeasured: Vec<String> = Vec::new();
    // Identifier -> (claim count, first info): scanning every
    // info for every partition is quadratic on crafted input
    // (65k list rows x 4096 infos).
    let mut info_by_id: std::collections::HashMap<&str, (usize, &DiskutilInfo)> =
        std::collections::HashMap::new();
    for info in infos {
        let entry = info_by_id
            .entry(info.identifier.as_str())
            .or_insert((0, info));
        entry.0 += 1;
    }
    let single_info = |name: &str| -> Option<&DiskutilInfo> {
        match info_by_id.get(name) {
            Some((1, info)) => Some(info),
            _ => None,
        }
    };
    for disk in &mut disks {
        for part in &mut disk.partitions {
            // Duplicate infos for one identifier poison it.
            let Some(info) = single_info(&part.name) else {
                unmeasured.push(part.name.clone());
                continue;
            };
            if let Some(total) = info.total_bytes.filter(|n| *n > 0) {
                part.size_bytes = total;
            }
            // Hand-built infos are revalidated like parsed ones:
            // control/bidi/huge filesystem or label text is dropped.
            if let Some(fs) = info.filesystem.as_deref().filter(|f| clean_value(f)) {
                part.filesystem = Some(crate::redact_display_text(fs, 512));
            }
            if let Some(label) = info.volume_name.as_deref().filter(|l| clean_value(l)) {
                part.label = Some(crate::redact_display_text(label, 512));
            }
            part.uuid = match info.uuid.as_deref() {
                Some(uuid) if canonical_uuid(uuid) && !duplicated(&duplicated_uuids, uuid) => {
                    Some(uuid.to_string())
                }
                Some(uuid) if canonical_uuid(uuid) => {
                    if !warned_uuids.iter().any(|w| w == uuid) {
                        warned_uuids.push(uuid.to_string());
                        warnings.push(format!(
                            "duplicate UUID {uuid} claimed by multiple devices; UUID not trusted"
                        ));
                    }
                    None
                }
                Some(_) => {
                    // Never echo a non-canonical UUID: hand-built
                    // text can be huge, control-bearing, or
                    // secret-shaped, and warnings print raw.
                    if !warned_invalid_uuid {
                        warned_invalid_uuid = true;
                        warnings.push("invalid UUID claimed by a device; UUID not trusted".into());
                    }
                    None
                }
                None => None,
            };
            part.read_only = info.read_only;
            // Final stored pair cross-field: the label may
            // come from the list row and the filesystem from
            // info (or vice versa), so neither source's own
            // cross-field pass saw both halves.
            let label_bare = part.label.as_deref().is_some_and(bare_secret_field);
            let filesystem_bare = part.filesystem.as_deref().is_some_and(bare_secret_field);
            redact_credential_sibling(filesystem_bare, &mut part.label);
            redact_credential_sibling(label_bare, &mut part.filesystem);
            if let (Some(total), Some(free)) = (info.total_bytes, info.free_bytes) {
                part.usage = valid_usage(Usage {
                    total_bytes: total,
                    free_bytes: free,
                    available_bytes: free,
                });
            }
            if let Some(mount) = &info.mount_point {
                if !canonical_mount(mount) {
                    warnings.push(format!(
                        "non-canonical mount point for {} not trusted",
                        part.name
                    ));
                    warnings.push(format!(
                        "{}{} mount point non-canonical",
                        crate::MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX,
                        part.name
                    ));
                } else {
                    if duplicated(&duplicated_mounts, mount) {
                        if !warned_mounts.iter().any(|w| w == mount) {
                            warned_mounts.push(mount.clone());
                            let shown = crate::redact_display_text(mount, 512);
                            warnings.push(format!(
                                "duplicate mount point {shown} claimed by multiple devices; mount not trusted"
                            ));
                            warnings.push(format!(
                                "{}duplicate mount point {shown}",
                                crate::MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX
                            ));
                        }
                        continue;
                    }
                    let mount = crate::redact_display_text(mount, 512);
                    part.mount_points = vec![mount.clone()];
                    volumes.push(Volume {
                        source: format!("/dev/{}", part.name),
                        mount_point: mount,
                        filesystem: part.filesystem.clone().unwrap_or_default(),
                        options: String::new(),
                        read_only: info.read_only,
                        usage: part.usage,
                    });
                }
            }
        }
        if let Some(info) = single_info(&disk.name) {
            if let Some(total) = info.total_bytes.filter(|n| *n > 0) {
                disk.size_bytes = total;
            }
            disk.read_only = info.read_only;
            if disk.partitions.is_empty() {
                if let Some(fs) = info.filesystem.as_deref().filter(|f| clean_value(f)) {
                    disk.filesystem = Some(crate::redact_display_text(fs, 512));
                }
                if let Some(label) = info.volume_name.as_deref().filter(|l| clean_value(l)) {
                    disk.label = Some(crate::redact_display_text(label, 512));
                }
                let label_bare = disk.label.as_deref().is_some_and(bare_secret_field);
                let filesystem_bare = disk.filesystem.as_deref().is_some_and(bare_secret_field);
                redact_credential_sibling(filesystem_bare, &mut disk.label);
                redact_credential_sibling(label_bare, &mut disk.filesystem);
                if let Some(uuid) = info
                    .uuid
                    .as_deref()
                    .filter(|u| canonical_uuid(u) && !duplicated(&duplicated_uuids, u))
                {
                    disk.uuid = Some(uuid.to_string());
                }
                if let (Some(total), Some(free)) = (info.total_bytes, info.free_bytes) {
                    disk.usage = valid_usage(Usage {
                        total_bytes: total,
                        free_bytes: free,
                        available_bytes: free,
                    });
                }
                if let Some(mount) = &info.mount_point {
                    if canonical_mount(mount) && !duplicated(&duplicated_mounts, mount) {
                        let mount = crate::redact_display_text(mount, 512);
                        disk.mount_points = vec![mount.clone()];
                        volumes.push(Volume {
                            source: format!("/dev/{}", disk.name),
                            mount_point: mount,
                            filesystem: disk.filesystem.clone().unwrap_or_default(),
                            options: String::new(),
                            read_only: info.read_only,
                            usage: disk.usage,
                        });
                    } else {
                        warnings.push(format!(
                            "{}{} whole-disk mount untrusted",
                            crate::MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX,
                            disk.name
                        ));
                    }
                }
            }
        }
    }
    if !unmeasured.is_empty() {
        // Aggregated: one warning pair per partition would let
        // a hostile 65k-row list mint 130k warning strings.
        let shown = unmeasured
            .iter()
            .take(8)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let more = if unmeasured.len() > 8 {
            format!(" and {} more", unmeasured.len() - 8)
        } else {
            String::new()
        };
        warnings.push(format!(
            "no single diskutil info for {} partition(s) ({shown}{more}); mount/read-only state is unmeasured (shown read-only)",
            unmeasured.len()
        ));
        warnings.push(format!(
            "{}mount state unmeasured for {} partition(s)",
            crate::MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX,
            unmeasured.len()
        ));
    }
    for disk in &disks {
        // Physical partitions cannot exceed the disk (APFS
        // synthesized volumes can, by thin provisioning, so
        // virtual disks are exempt). Slack covers printed-size
        // rounding: ~0.1 GB per row plus 2% of the disk.
        if disk.kind == DiskKind::Physical && disk.size_bytes > 0 && !disk.partitions.is_empty() {
            let sum = disk
                .partitions
                .iter()
                .fold(0u64, |a, p| a.saturating_add(p.size_bytes));
            let slack =
                disk.size_bytes / 50 + (disk.partitions.len() as u64).saturating_mul(100_000_000);
            if sum > disk.size_bytes.saturating_add(slack) {
                warnings.push(format!(
                    "partition sizes on {} sum to {sum} bytes, exceeding the {}-byte disk; sizes are inconsistent",
                    disk.name, disk.size_bytes
                ));
            }
        }
    }
    volumes.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    DiskSnapshot {
        captured_at: crate::now_unix_secs(),
        disks,
        volumes,
        shadowed_mount_points: Vec::new(),
        note: "macOS disks via diskutil list/info (unverified on hardware).".into(),
        warnings,
    }
}

// ---------- execution ----------

/// diskutil output must be UTF-8; lossy conversion would repair
/// corrupt bytes into plausible-looking names/mount points.
#[cfg(any(target_os = "macos", test))]
fn utf8_output(bytes: Vec<u8>) -> Option<String> {
    String::from_utf8(bytes).ok()
}

#[cfg(target_os = "macos")]
pub(crate) fn sample_macos() -> DiskSnapshot {
    let run = |args: &[&str]| -> Option<String> {
        let out = crate::run_bounded_cmd(
            "/usr/sbin/diskutil",
            args,
            std::time::Duration::from_secs(15),
            4 * 1024 * 1024,
        )
        .ok()?;
        // Truncated output is a partial device list: parsing it
        // as complete could hide the very disk a confirmation
        // names. Refuse it like a failed run.
        if out.success() && !out.truncated {
            utf8_output(out.stdout)
        } else {
            None
        }
    };
    let Some(list) = run(&["list"]) else {
        return DiskSnapshot {
            captured_at: crate::now_unix_secs(),
            note: "macOS disk enumeration failed: `diskutil list` could not be run. \
                   No disks are shown rather than guessed."
                .into(),
            ..Default::default()
        };
    };
    // Refine with per-partition info (bounded: real Macs have a
    // handful of partitions; cap defensively).
    let disks = parse_diskutil_list(&list);
    let mut infos = Vec::new();
    let mut skipped = 0usize;
    // Cap attempts (not just successes) and total time: a list
    // naming thousands of devices whose info hangs must not
    // serialise into hours of 15s subprocesses.
    let mut attempts = 0usize;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    for disk in &disks {
        for name in std::iter::once(&disk.name).chain(disk.partitions.iter().map(|part| &part.name))
        {
            if attempts >= 64 || std::time::Instant::now() >= deadline {
                skipped += 1;
                continue;
            }
            attempts += 1;
            match run(&["info", name]) {
                Some(text) => {
                    let info = parse_diskutil_info(&text);
                    // Bind response to request: device numbers are
                    // reused on eject/attach between list and info,
                    // so a response naming another identifier must
                    // not refine this device.
                    if info.identifier == *name {
                        infos.push(info);
                    } else {
                        skipped += 1;
                    }
                }
                None => skipped += 1,
            }
        }
    }
    let mut snap = snapshot_from_diskutil(&list, &infos);
    if snap.disks.is_empty() && !snap.warnings.iter().any(|w| w.contains("zero disks")) {
        snap.warnings
            .push("diskutil list parsed zero disks; no disks are shown rather than guessed".into());
    }
    if skipped > 0 {
        snap.warnings.push(format!(
            "{skipped} diskutil info result(s) missing, capped, truncated, or mismatched; mount/read-only state for those devices is unmeasured"
        ));
    }
    snap
}

#[cfg(windows)]
mod ffi {
    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLogicalDrives() -> u32;
        pub fn GetDriveTypeW(root_path: *const u16) -> u32;
        pub fn GetVolumeInformationW(
            root_path: *const u16,
            volume_name: *mut u16,
            volume_name_size: u32,
            serial: *mut u32,
            max_component_len: *mut u32,
            fs_flags: *mut u32,
            fs_name: *mut u16,
            fs_name_size: u32,
        ) -> i32;
        pub fn GetDiskFreeSpaceExW(
            directory: *const u16,
            free_available: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

#[cfg(any(windows, test))]
fn wide_to_string(buf: &[u16]) -> String {
    // No NUL terminator in the buffer: the value was truncated
    // or corrupt, and the full buffer is not the label.
    let Some(len) = buf.iter().position(|&c| c == 0) else {
        return String::new();
    };
    // Strict: unpaired surrogates are corrupt identity, not a
    // repaired label containing U+FFFD.
    String::from_utf16(&buf[..len]).unwrap_or_default()
}

#[cfg(windows)]
pub(crate) fn sample_windows() -> DiskSnapshot {
    let mask = unsafe { ffi::GetLogicalDrives() };
    let mut volumes = Vec::new();
    for i in 0..26u32 {
        if mask & (1u32 << i) == 0 {
            continue;
        }
        let letter = format!("{}:", (b'A' + i as u8) as char);
        let root = wide(&format!("{letter}\\"));
        let drive_type = unsafe { ffi::GetDriveTypeW(root.as_ptr()) };
        let mut name_buf = [0u16; 261];
        let mut fs_buf = [0u16; 261];
        let mut serial: u32 = 0;
        let mut fs_flags: u32 = 0;
        let ok = unsafe {
            ffi::GetVolumeInformationW(
                root.as_ptr(),
                name_buf.as_mut_ptr(),
                name_buf.len() as u32,
                &mut serial,
                std::ptr::null_mut(),
                &mut fs_flags,
                fs_buf.as_mut_ptr(),
                fs_buf.len() as u32,
            )
        };
        // An empty optical/removable drive fails volume info; still
        // list the letter with unknown label/filesystem and
        // unmeasured read-only state.
        // FILE_READ_ONLY_VOLUME: the volume is read-only.
        const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;
        let (label, filesystem, serial, read_only) = if ok != 0 {
            (
                wide_to_string(&name_buf),
                wide_to_string(&fs_buf),
                Some(serial),
                Some(fs_flags & FILE_READ_ONLY_VOLUME != 0),
            )
        } else {
            (String::new(), String::new(), None, None)
        };
        let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
        let usage = if unsafe {
            ffi::GetDiskFreeSpaceExW(root.as_ptr(), &mut avail, &mut total, &mut free)
        } != 0
            && total > 0
        {
            Some(Usage {
                total_bytes: total,
                free_bytes: free,
                available_bytes: avail,
            })
        } else {
            None
        };
        volumes.push(WindowsVolume {
            letter,
            label,
            filesystem,
            drive_type,
            usage,
            serial,
            read_only,
        });
    }
    if volumes.is_empty() {
        return DiskSnapshot {
            captured_at: crate::now_unix_secs(),
            note:
                "Windows disk enumeration found no logical drives (GetLogicalDrives returned 0). \
                   No disks are shown rather than guessed."
                    .into(),
            ..Default::default()
        };
    }
    snapshot_from_windows_volumes(volumes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_snapshot_fixture() {
        let snap = snapshot_from_windows_volumes(vec![
            WindowsVolume {
                letter: "C:".into(),
                label: "Windows".into(),
                filesystem: "NTFS".into(),
                drive_type: 3,
                usage: Some(Usage {
                    total_bytes: 500_000_000_000,
                    free_bytes: 200_000_000_000,
                    available_bytes: 200_000_000_000,
                }),
                serial: Some(0x1A2B_3C4D),
                read_only: Some(false),
            },
            WindowsVolume {
                letter: "D:".into(),
                label: String::new(),
                filesystem: "exFAT".into(),
                drive_type: 2,
                usage: None,
                serial: None,
                read_only: Some(false),
            },
            WindowsVolume {
                letter: "Z:".into(),
                label: "share".into(),
                filesystem: "NTFS".into(),
                drive_type: 4,
                usage: None,
                serial: None,
                read_only: None,
            },
        ]);
        assert_eq!(snap.disks.len(), 3);
        assert_eq!(snap.disks[0].kind, DiskKind::Physical);
        assert_eq!(
            snap.disks[0].partitions[0].label.as_deref(),
            Some("Windows")
        );
        assert_eq!(
            snap.disks[0].partitions[0].uuid.as_deref(),
            Some("1A2B3C4D")
        );
        assert!(snap.disks[1].removable);
        assert_eq!(snap.disks[2].kind, DiskKind::Virtual);
        assert_eq!(snap.volumes.len(), 3);
        assert_eq!(snap.volumes[0].mount_point, r"C:\");
        assert!(snap.note.contains("not read yet"));
    }

    const DISKUTIL_LIST: &str = "\
/dev/disk0 (internal, physical):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      GUID_partition_scheme                        *500.3 GB   disk0
   1:             Apple_APFS_ISC Container disk1         524.3 MB   disk0s1
   2:                 Apple_APFS Container disk3         494.4 GB   disk0s2
   3:        Apple_APFS_Recovery Container disk2         5.4 GB     disk0s3

/dev/disk3 (synthesized):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      APFS Container Scheme -                      +494.4 GB   disk3
   1:                APFS Volume Macintosh HD            15.1 GB    disk3s1
   2:                APFS Volume Macintosh HD - Data     400.0 GB   disk3s5
";

    #[test]
    fn diskutil_list_fixture() {
        let disks = parse_diskutil_list(DISKUTIL_LIST);
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[0].name, "disk0");
        assert_eq!(disks[0].kind, DiskKind::Physical);
        assert_eq!(disks[0].size_bytes, 500_300_000_000);
        assert_eq!(disks[0].partitions.len(), 3);
        assert_eq!(disks[0].partitions[1].name, "disk0s2");
        assert_eq!(
            disks[0].partitions[1].filesystem.as_deref(),
            Some("Apple_APFS")
        );
        assert_eq!(disks[1].kind, DiskKind::Virtual);
        assert_eq!(
            disks[1].partitions[1].label.as_deref(),
            Some("Volume Macintosh HD - Data")
        );
        assert_eq!(parse_diskutil_size("524.3", "MB"), Some(524_300_000));
        assert_eq!(parse_diskutil_size("*500.3", "GB"), Some(500_300_000_000));
    }

    #[test]
    fn proof116_diskutil_row_number_canonical() {
        // diskutil prints plain row numbers; +1/01 are another writer
        // and must not mint partition rows (or the whole-disk row).
        for bad in ["+1", "01", "+0", "00"] {
            let text = format!(
                "/dev/disk0 (internal, physical):\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n   {bad}:             Apple_APFS Container disk3         494.4 GB   disk0s2\n"
            );
            let disks = parse_diskutil_list(&text);
            assert_eq!(disks.len(), 1, "{bad}");
            assert!(
                disks[0].partitions.is_empty(),
                "{bad}: {:?}",
                disks[0].partitions
            );
            assert_eq!(disks[0].size_bytes, 500_300_000_000, "{bad}");
        }
    }

    #[test]
    fn diskutil_info_and_snapshot_fixture() {
        let info_text = "\
   Device Identifier:         disk3s5
   Device Node:               /dev/disk3s5
   Volume Name:               Macintosh HD - Data
   Mount Point:               /System/Volumes/Data
   File System Personality:   APFS
   Volume Total Space:        494.4 GB (494384795648 Bytes) (exactly 965595304 512-Byte-Units)
   Volume Free Space:         100.0 GB (100000000000 Bytes) (exactly 195312500 512-Byte-Units)
   Volume UUID:               12345678-1234-1234-1234-1234567890AB
   Read-Only Volume:          No
";
        let info = parse_diskutil_info(info_text);
        assert_eq!(info.identifier, "disk3s5");
        assert_eq!(info.mount_point.as_deref(), Some("/System/Volumes/Data"));
        assert_eq!(info.total_bytes, Some(494_384_795_648));
        assert_eq!(info.free_bytes, Some(100_000_000_000));

        let snap = snapshot_from_diskutil(DISKUTIL_LIST, &[info]);
        assert_eq!(snap.volumes.len(), 1);
        assert_eq!(snap.volumes[0].mount_point, "/System/Volumes/Data");
        assert_eq!(snap.volumes[0].filesystem, "APFS");
        let (_, part) = snap.find_partition("disk3s5").unwrap();
        assert_eq!(part.label.as_deref(), Some("Macintosh HD - Data"));
        assert!(part.is_mounted());
        assert_eq!(part.usage.unwrap().used_bytes(), 394_384_795_648);
    }
}

#[cfg(test)]
mod proof39_tests {
    use super::*;
    #[test]
    fn proof39_diskutil_strict() {
        assert_eq!(parse_diskutil_size("NaN", "GB"), None);
        assert_eq!(parse_diskutil_size("inf", "GB"), None);
        assert_eq!(parse_diskutil_size("-5", "GB"), None);
        assert_eq!(parse_diskutil_size("1e3", "GB"), None);
        assert_eq!(parse_diskutil_size("999999999999999999", "PB"), None);
        assert_eq!(parse_diskutil_size("500.3", "GB"), Some(500_300_000_000));
        // Duplicate identity keys: first wins, appended cannot rewrite.
        let info = parse_diskutil_info("Device Identifier: disk0s1\nDevice Identifier: disk9s9\nVolume Name: Data\nVolume Name: Evil\nRead-Only Volume: No\nRead-Only Volume: Yes\nVolume Total Space: 1.0 KB (1000 Bytes)\nVolume Total Space: 9.0 KB (9000 Bytes)\n");
        assert_eq!(info.identifier, "disk0s1");
        assert_eq!(info.volume_name.as_deref(), Some("Data"));
        // Duplicate conflicting read-only rows fail closed.
        assert!(info.read_only);
        assert_eq!(info.total_bytes, Some(1000));
        // Exact bytes: malformed grouping refused, not reinterpreted.
        assert_eq!(
            parse_diskutil_info("Disk Size: 1 GB (1,00,0 Bytes)\n").total_bytes,
            None
        );
        assert_eq!(
            parse_diskutil_info("Disk Size: 1.0 KB (1,000 Bytes)\n").total_bytes,
            Some(1000)
        );
    }
}

#[cfg(test)]
mod proof131_tests {
    use super::*;

    #[test]
    fn proof131_diskutil_list_canonical() {
        for bad_header in [
            "/dev/disk0 (internal, physical)",
            "/dev/disk0: (internal, physical):",
            "/dev/ disk0 (internal, physical):",
            "/dev/disk0;evil (internal, physical):",
            " /dev/disk0 (internal, physical):",
            "/dev/disk0 (internal, physical): ",
            "/dev/disk0 (not external, synthesized-ish):",
            "/dev/disk00 (internal, physical):",
            "/dev/disk0s1 (internal, physical):",
        ] {
            let text = format!(
                "{bad_header}\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n"
            );
            assert!(parse_diskutil_list(&text).is_empty(), "{bad_header:?}");
        }
        // Duplicate header cannot rewrite kind/removable.
        let dup = parse_diskutil_list(
            "/dev/disk0 (internal, physical):\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n\n/dev/disk0 (external, synthesized):\n   0:      GUID_partition_scheme                        *9.9 GB   disk0\n",
        );
        assert_eq!(dup.len(), 1);
        assert_eq!(dup[0].kind, DiskKind::Physical);
        assert!(!dup[0].removable);
        assert_eq!(dup[0].size_bytes, 500_300_000_000);
        // Rows: foreign identifier, duplicate number/identifier,
        // unparseable or zero size, second whole-disk row, and
        // format-bearing label mint no partition / rewrite no size.
        for bad_row in [
            "   1:             Apple_APFS Container disk3         494.4 GB   disk9s2",
            "   1:             Apple_APFS Container disk3         494.4 GB   disk0s02",
            "   1:             Apple_APFS Container disk3         bogus GB   disk0s2",
            "   1:             Apple_APFS Container disk3         0 B   disk0s2",
            "   0:      GUID_partition_scheme                        *9.9 GB   disk0",
            "   1:             Apple_APFS Container\u{202e}disk3         494.4 GB   disk0s2",
        ] {
            let text = format!(
                "/dev/disk0 (internal, physical):\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n{bad_row}\n"
            );
            let disks = parse_diskutil_list(&text);
            assert_eq!(disks.len(), 1, "{bad_row:?}");
            assert!(
                disks[0].partitions.is_empty(),
                "{bad_row:?}: {:?}",
                disks[0].partitions
            );
            assert_eq!(disks[0].size_bytes, 500_300_000_000, "{bad_row:?}");
        }
        let dup_rows = parse_diskutil_list(
            "/dev/disk0 (internal, physical):\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n   1:             Apple_APFS Container disk3         494.4 GB   disk0s2\n   1:             Apple_APFS Other                     1.0 GB   disk0s3\n   2:             Apple_APFS Other                     1.0 GB   disk0s2\n",
        );
        assert_eq!(dup_rows[0].partitions.len(), 1);
    }

    #[test]
    fn proof131_diskutil_info_canonical() {
        // Alias read-only keys are distinct facts: either Yes wins.
        let ro = parse_diskutil_info("Read-Only Media: No\nRead-Only Volume: Yes\n");
        assert!(ro.read_only);
        // Non-canonical Yes is unknown, hence fail-closed read-only.
        for bad in ["yes", "YES", "Yes ", "Yes (locked)", "Maybe"] {
            let info = parse_diskutil_info(&format!("Read-Only Volume: {bad}\n"));
            assert!(info.read_only, "{bad:?}");
        }
        assert!(!parse_diskutil_info("Read-Only Volume: No\n").read_only);
        // Padded keys / unspaced separator / padded values refused.
        for bad in [
            "Device Identifier : disk0s1\n",
            "Device Identifier:disk0s1\n",
            "Device Identifier:\tdisk0s1\n",
            "Device Identifier:  disk0s1\n",
            "\tDevice Identifier: disk0s1\n",
            "Device Identifier: disk0s1 \n",
            "Device Identifier: disk0s01\n",
            "Device Identifier: sda1\n",
        ] {
            assert_eq!(parse_diskutil_info(bad).identifier, "", "{bad:?}");
        }
        // Exact-bytes field needs its printed-size prefix and
        // canonical grouping; leading junk mints nothing.
        for bad in [
            "Disk Size: (1000 Bytes)\n",
            "Disk Size: junk (1000 Bytes)\n",
            "Disk Size: 1 GB (01,000 Bytes)\n",
            "Disk Size: 1 GB (0,001 Bytes)\n",
            "Disk Size: 1 GB (1000 Bytes) trailing\n",
        ] {
            assert_eq!(parse_diskutil_info(bad).total_bytes, None, "{bad:?}");
        }
        assert_eq!(
            parse_diskutil_info(
                "Disk Size: 1.0 GB (1,000,000,000 Bytes) (exactly 1953125 512-Byte-Units)\n"
            )
            .total_bytes,
            Some(1_000_000_000)
        );
        // Mount / UUID / name identity is exact, not sanitized.
        for bad_mount in [
            "/Volumes/Data ",
            "/Volumes//Data",
            "/Volumes/../etc",
            "/Volumes/Da\u{202e}ta",
            "Volumes/Data",
        ] {
            let info = parse_diskutil_info(&format!("Mount Point: {bad_mount}\n"));
            assert_eq!(info.mount_point, None, "{bad_mount:?}");
        }
        assert_eq!(
            parse_diskutil_info("Mount Point: /\n")
                .mount_point
                .as_deref(),
            Some("/")
        );
        for bad_uuid in [
            "12345678-1234-1234-1234-1234567890ab ",
            "not-a-uuid",
            "123456781234123412341234567890AB",
        ] {
            assert_eq!(
                parse_diskutil_info(&format!("Volume UUID: {bad_uuid}\n")).uuid,
                None,
                "{bad_uuid:?}"
            );
        }
        assert_eq!(
            parse_diskutil_info("Volume Name: Da\u{200b}ta\n").volume_name,
            None
        );
        // free > total mints no usage; duplicate infos poison.
        let list = "/dev/disk0 (internal, physical):\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n   1:             Apple_APFS Container disk3         494.4 GB   disk0s2\n";
        let info = parse_diskutil_info(
            "Device Identifier: disk0s2\nMount Point: /Volumes/Data\nFile System Personality: APFS\nVolume Total Space: 1.0 GB (1000000000 Bytes)\nVolume Free Space: 2.0 GB (2000000000 Bytes)\n",
        );
        let snap = snapshot_from_diskutil(list, std::slice::from_ref(&info));
        assert_eq!(snap.volumes.len(), 1);
        assert_eq!(snap.volumes[0].usage, None);
        let snap_dup = snapshot_from_diskutil(list, &[info.clone(), info]);
        assert!(snap_dup.volumes.is_empty());
    }

    #[test]
    fn proof131_windows_volume_identity() {
        let vol = |letter: &str, drive_type: u32| WindowsVolume {
            letter: letter.into(),
            label: "Data".into(),
            filesystem: "NTFS".into(),
            drive_type,
            usage: Some(Usage {
                total_bytes: 100,
                free_bytes: 200,
                available_bytes: 200,
            }),
            serial: None,
            read_only: Some(false),
        };
        // Unknown drive types are not physical; free>total no usage.
        let snap = snapshot_from_windows_volumes(vec![vol("C:", 99)]);
        assert_eq!(snap.disks[0].kind, DiskKind::Unknown);
        assert_eq!(snap.volumes[0].usage, None);
        // Invalid / duplicate letters mint one disk at most.
        let snap = snapshot_from_windows_volumes(vec![
            vol("c:", 3),
            vol("CC:", 3),
            vol("1:", 3),
            vol("D:", 3),
            vol("D:", 2),
        ]);
        assert_eq!(snap.disks.len(), 1);
        assert_eq!(snap.disks[0].name, "D: (volume)");
        assert_eq!(snap.disks[0].partitions[0].name, "D:");
        assert!(!snap.disks[0].removable);
    }
}

#[cfg(test)]
mod audit_disk3_tests {
    use super::*;

    #[test]
    fn windows_model_serial_cdrom_and_available() {
        let snap = snapshot_from_windows_volumes(vec![
            WindowsVolume {
                letter: "C:".into(),
                label: "Windows".into(),
                filesystem: "NTFS".into(),
                drive_type: 3,
                usage: Some(Usage {
                    total_bytes: 1000,
                    free_bytes: 400,
                    available_bytes: 500, // available > free: rejected
                }),
                serial: Some(0),
                read_only: Some(false),
            },
            WindowsVolume {
                letter: "D:".into(),
                label: "Install Disc".into(),
                filesystem: "UDF".into(),
                drive_type: 5, // CD-ROM
                usage: Some(Usage {
                    total_bytes: 1000,
                    free_bytes: 0,
                    available_bytes: 0,
                }),
                serial: Some(0xABCD),
                read_only: Some(true),
            },
        ]);
        // Label is not a model; serial 0 mints no UUID; the
        // available>free usage is rejected.
        assert_eq!(snap.disks[0].model, None);
        assert_eq!(
            snap.disks[0].partitions[0].label.as_deref(),
            Some("Windows")
        );
        assert_eq!(snap.disks[0].partitions[0].uuid, None);
        assert_eq!(snap.disks[0].usage, None);
        assert_eq!(snap.volumes[0].usage, None);
        // CD-ROM is read-only at disk, partition and volume level.
        assert!(snap.disks[1].read_only);
        assert!(snap.disks[1].partitions[0].read_only);
        assert!(snap.volumes[1].read_only);
        assert_eq!(
            snap.disks[1].partitions[0].uuid.as_deref(),
            Some("0000ABCD")
        );
    }

    #[test]
    fn diskutil_read_only_fail_closed() {
        // Missing read-only rows: unknown, represented read-only.
        assert!(parse_diskutil_info("Device Identifier: disk0s1\n").read_only);
        assert!(parse_diskutil_info("").read_only);
        // Canonical No (either key) is writable.
        assert!(!parse_diskutil_info("Read-Only Volume: No\n").read_only);
        assert!(!parse_diskutil_info("Read-Only Media: No\n").read_only);
        assert!(!parse_diskutil_info("Read-Only Media: No\nRead-Only Volume: No\n").read_only);
        // Duplicate conflicting, in either order, fails closed.
        assert!(parse_diskutil_info("Read-Only Volume: No\nRead-Only Volume: Yes\n").read_only);
        assert!(parse_diskutil_info("Read-Only Volume: Yes\nRead-Only Volume: No\n").read_only);
        // Non-canonical mentions poison even beside a canonical No.
        for bad in [
            "Read-Only Volume: No\nread-only volume: No\n",
            "Read-Only Volume: No\nRead Only Volume: No\n",
            "Read-Only Volume: No\nRead-Only Volume : No\n",
            "Read-Only Volume: No\nRead-Only Volume:  No\n",
            "Read-Only Volume: No\n\tRead-Only Volume: No\n",
            "Read-Only Volume: No\nRead-Only Volume: maybe\n",
            "Read-Only Volume: No\nRead-Only Firmware: No\n",
        ] {
            assert!(parse_diskutil_info(bad).read_only, "{bad:?}");
        }
    }

    #[test]
    fn diskutil_size_cross_checks_and_zero_uuid() {
        // Printed vs exact mismatch rejected.
        assert_eq!(
            parse_diskutil_info("Disk Size: 1 GB (1000 Bytes)\n").total_bytes,
            None
        );
        assert_eq!(
            parse_diskutil_info("Disk Size: 500.3 GB (1000 Bytes)\n").total_bytes,
            None
        );
        // Units must reproduce exact bytes.
        assert_eq!(
            parse_diskutil_info(
                "Disk Size: 1.0 GB (1000000000 Bytes) (exactly 1953126 512-Byte-Units)\n"
            )
            .total_bytes,
            None
        );
        assert_eq!(
            parse_diskutil_info(
                "Disk Size: 1.0 GB (1000000000 Bytes) (exactly 1953125 512-Byte-Units)\n"
            )
            .total_bytes,
            Some(1_000_000_000)
        );
        // Rounded printed size within half a last-place unit.
        assert_eq!(
            parse_diskutil_info(
                "Disk Size: 500.3 GB (500277792768 Bytes) (exactly 977105064 512-Byte-Units)\n"
            )
            .total_bytes,
            Some(500_277_792_768)
        );
        // All-zero UUID rejected.
        assert_eq!(
            parse_diskutil_info("Volume UUID: 00000000-0000-0000-0000-000000000000\n").uuid,
            None
        );
        // +size prefix accepted (synthesized containers).
        assert_eq!(parse_diskutil_size("+494.4", "GB"), Some(494_400_000_000));
    }

    const LIST: &str = "\
/dev/disk0 (internal, physical):
   #:                       TYPE NAME                    SIZE       IDENTIFIER
   0:      GUID_partition_scheme                        *500.3 GB   disk0
   1:             Apple_APFS_ISC Container disk1         524.3 MB   disk0s1
   2:                 Apple_APFS Container disk3         494.4 GB   disk0s2
";

    #[test]
    fn diskutil_list_poison_and_row_order() {
        let disks = parse_diskutil_list(LIST);
        assert_eq!(disks[0].partitions.len(), 2);
        // Garbage indented line poisons: the following valid row
        // must not attach to disk0.
        let poisoned = LIST.replace("   2:", "   garbage line here\n   2:");
        let disks = parse_diskutil_list(&poisoned);
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].partitions.len(), 1, "{:?}", disks[0].partitions);
        // Blank indented line poisons likewise.
        let poisoned = LIST.replace("   2:", "   \n   2:");
        assert_eq!(parse_diskutil_list(&poisoned)[0].partitions.len(), 1);
        // Blank line then bare rows: no attachment to previous disk.
        let poisoned = LIST.replace("   2:", "\n   2:");
        assert_eq!(parse_diskutil_list(&poisoned)[0].partitions.len(), 1);
        // Row numbers must increase: 2 then 1 poisons at the 1.
        let out_of_order = "\
/dev/disk0 (internal, physical):
   0:      GUID_partition_scheme                        *500.3 GB   disk0
   2:                 Apple_APFS Container disk3         494.4 GB   disk0s2
   1:             Apple_APFS_ISC Container disk1         524.3 MB   disk0s1
   3:        Apple_APFS_Recovery Container disk2         5.4 GB     disk0s3
";
        let disks = parse_diskutil_list(out_of_order);
        assert_eq!(disks[0].partitions.len(), 1);
        assert_eq!(disks[0].partitions[0].name, "disk0s2");
        // A fresh header after garbage re-establishes context, and
        // the +size whole-disk row sets the synthesized size.
        let recovered = format!(
            "{LIST}   garbage\n/dev/disk3 (synthesized):\n   0:      APFS Container Scheme -                      +494.4 GB   disk3\n   1:                APFS Volume Macintosh HD            15.1 GB    disk3s1\n"
        );
        let disks = parse_diskutil_list(&recovered);
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[1].size_bytes, 494_400_000_000);
        assert_eq!(disks[1].partitions.len(), 1);
    }

    #[test]
    fn diskutil_snapshot_duplicate_mount_uuid_and_zero_disks() {
        let list = "\
/dev/disk0 (internal, physical):
   0:      GUID_partition_scheme                        *500.3 GB   disk0
   1:                 Apple_APFS Container disk3         494.4 GB   disk0s2
   2:                 Apple_APFS Container disk4         10.0 GB    disk0s3
";
        let info = |id: &str, uuid: &str| {
            parse_diskutil_info(&format!(
                "Device Identifier: {id}\nMount Point: /Volumes/Data\nFile System Personality: APFS\nVolume UUID: {uuid}\nRead-Only Volume: No\n"
            ))
        };
        // Same mount point claimed by two devices: neither volume
        // is trusted, and the snapshot warns.
        let snap = snapshot_from_diskutil(
            list,
            &[
                info("disk0s2", "11111111-1111-1111-1111-111111111111"),
                info("disk0s3", "22222222-2222-2222-2222-222222222222"),
            ],
        );
        assert!(snap.volumes.is_empty(), "{:?}", snap.volumes);
        assert!(
            snap.warnings.iter().any(|w| w.contains("mount point")),
            "{:?}",
            snap.warnings
        );
        // Same UUID claimed by two devices: UUID poisoned.
        let mut a = info("disk0s2", "11111111-1111-1111-1111-111111111111");
        let mut b = info("disk0s3", "11111111-1111-1111-1111-111111111111");
        a.mount_point = Some("/Volumes/A".into());
        b.mount_point = Some("/Volumes/B".into());
        let snap = snapshot_from_diskutil(list, &[a, b]);
        assert_eq!(snap.volumes.len(), 2);
        for disk in &snap.disks {
            for part in &disk.partitions {
                assert_eq!(part.uuid, None, "{}", part.name);
            }
        }
        assert!(
            snap.warnings.iter().any(|w| w.contains("UUID")),
            "{:?}",
            snap.warnings
        );
        // Zero disks parsed warns.
        let snap = snapshot_from_diskutil("garbage\n", &[]);
        assert!(snap.disks.is_empty());
        assert!(
            snap.warnings.iter().any(|w| w.contains("zero disks")),
            "{:?}",
            snap.warnings
        );
        // Non-UTF8 diskutil output is refused, not lossy-repaired.
        assert_eq!(utf8_output(vec![0xff, 0xfe]), None);
        assert_eq!(utf8_output(b"disk0".to_vec()).as_deref(), Some("disk0"));
    }
}

#[cfg(test)]
mod disk4_winmac_tests {
    use super::*;
    const LIST: &str = "/dev/disk0 (internal, physical):\n   #:                       TYPE NAME                    SIZE       IDENTIFIER\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n   1:                        EFI EFI                     314.6 MB   disk0s1\n   2:                 Apple_APFS Container disk1         500.0 GB   disk0s2\n";
    #[test]
    fn list_only_snapshot_read_only_unmeasured() {
        let snap = snapshot_from_diskutil(LIST, &[]);
        assert_eq!(snap.disks.len(), 1);
        assert!(snap.disks[0].read_only);
        assert!(snap.disks[0].partitions.iter().all(|p| p.read_only));
        assert!(snap.warnings.iter().any(|w| w.contains("unmeasured")));
    }
    #[test]
    fn hand_built_info_revalidated() {
        let info = DiskutilInfo {
            identifier: "disk0s2".into(),
            volume_name: Some("Bad\u{202e}Name".into()),
            mount_point: Some("../../etc".into()),
            filesystem: Some("APFS".into()),
            total_bytes: Some(1000),
            free_bytes: Some(500),
            uuid: None,
            read_only: false,
        };
        let snap = snapshot_from_diskutil(LIST, &[info]);
        let part = &snap.disks[0].partitions[1];
        assert!(part.mount_points.is_empty());
        assert!(snap.volumes.is_empty());
        assert_ne!(part.label.as_deref(), Some("Bad\u{202e}Name"));
    }
    #[test]
    fn windows_unknown_type_read_only_and_warnings() {
        let mk = |letter: &str, ty: u32, serial: u32| WindowsVolume {
            letter: letter.into(),
            drive_type: ty,
            label: "Data".into(),
            filesystem: "NTFS".into(),
            serial: Some(serial),
            usage: Some(Usage {
                total_bytes: 1000,
                free_bytes: 500,
                available_bytes: 500,
            }),
            read_only: Some(false),
        };
        let snap =
            snapshot_from_windows_volumes(vec![mk("C:", 0, 7), mk("D:", 3, 7), mk("bad", 3, 9)]);
        assert!(snap.disks[0].read_only);
        assert!(!snap.disks[1].read_only);
        // Duplicate serial poisoned on both.
        assert!(snap.disks.iter().all(|d| d.partitions[0].uuid.is_none()));
        assert!(snap.warnings.iter().any(|w| w.contains("dropped")));
        let empty = snapshot_from_windows_volumes(vec![]);
        assert!(empty.warnings.iter().any(|w| w.contains("zero disks")));
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    #[test]
    fn overlong_diskutil_lines_fail_closed() {
        let list = format!(
            "/dev/disk0 (internal, physical):\n{}\n   1:  Apple_APFS  Data  10.0 GB  disk0s1\n",
            " ".repeat(9000)
        );
        let disks = parse_diskutil_list(&list);
        assert_eq!(disks.len(), 1);
        assert!(
            disks[0].partitions.is_empty(),
            "row after overlong line must not attach"
        );

        let info = parse_diskutil_info(&format!(
            "Device Identifier: disk0s1\nRead-Only Media: No\n{}\n",
            "x".repeat(9000)
        ));
        assert!(info.read_only, "overlong line must not mint writable");
    }

    #[test]
    fn windows_volume_overflow_is_dropped_and_reported() {
        let volumes: Vec<WindowsVolume> = (0..5000)
            .map(|_| WindowsVolume {
                letter: "bad".into(),
                ..Default::default()
            })
            .collect();
        let snap = snapshot_from_windows_volumes(volumes);
        assert!(snap
            .warnings
            .iter()
            .any(|w| w.contains("5000 Windows volume")));
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    fn win(letter: &str, ty: u32, read_only: Option<bool>) -> WindowsVolume {
        WindowsVolume {
            letter: letter.into(),
            label: "Data".into(),
            filesystem: "NTFS".into(),
            drive_type: ty,
            usage: None,
            serial: None,
            read_only,
        }
    }

    #[test]
    fn windows_writable_requires_os_evidence() {
        // Drive type alone does not prove writable.
        let snap = snapshot_from_windows_volumes(vec![
            win("C:", 3, None),
            win("D:", 2, Some(true)),  // write-protected removable
            win("E:", 3, Some(false)), // measured writable
            win("F:", 5, Some(false)), // CD-ROM type stays read-only
        ]);
        let ro: Vec<bool> = snap.disks.iter().map(|d| d.read_only).collect();
        assert_eq!(ro, [true, true, false, true]);
        assert!(snap.volumes[..2].iter().all(|v| v.read_only));
        assert!(!snap.volumes[2].read_only);
    }

    #[test]
    fn windows_dropped_row_cannot_poison_serial() {
        let mut bad = win("c:", 3, Some(false));
        bad.serial = Some(7);
        let mut good = win("D:", 3, Some(false));
        good.serial = Some(7);
        let snap = snapshot_from_windows_volumes(vec![bad, good]);
        assert_eq!(snap.disks.len(), 1);
        assert_eq!(
            snap.disks[0].partitions[0].uuid.as_deref(),
            Some("00000007")
        );
    }

    #[test]
    fn windows_label_and_filesystem_redacted() {
        let mut v = win("C:", 3, Some(false));
        v.label = "password=hunter2".into();
        v.filesystem = "password=hunter2".into();
        let snap = snapshot_from_windows_volumes(vec![v]);
        let disk = &snap.disks[0];
        assert!(!disk.label.as_deref().unwrap_or("").contains("hunter2"));
        assert!(!disk.filesystem.as_deref().unwrap_or("").contains("hunter2"));
        assert!(!snap.volumes[0].filesystem.contains("hunter2"));
    }

    #[test]
    fn diskutil_free_space_row_and_no_model_fabrication() {
        let list = "\
/dev/disk0 (internal, physical):
   0:      GUID_partition_scheme SchemeName              *500.3 GB   disk0
   1:                        EFI EFI                     314.6 MB   disk0s1
   2:                  Free Space                        10.0 GB   -
   3:                 Apple_APFS Container disk3         494.4 GB   disk0s2
";
        let disks = parse_diskutil_list(list);
        assert_eq!(disks.len(), 1);
        // Scheme-row name is not a hardware model.
        assert_eq!(disks[0].model, None);
        // Free Space row skipped; the following row still attaches.
        let names: Vec<&str> = disks[0]
            .partitions
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(names, ["disk0s1", "disk0s2"]);
    }

    #[test]
    fn diskutil_text_redacted_and_none_filesystem() {
        let list = "\
/dev/disk0 (internal, physical):
   0:      GUID_partition_scheme                        *500.3 GB   disk0
   1:      password=hunter2 password=hunter2             10.0 GB    disk0s1
";
        let disks = parse_diskutil_list(list);
        let part = &disks[0].partitions[0];
        assert!(!part.filesystem.as_deref().unwrap_or("").contains("hunter2"));
        assert!(!part.label.as_deref().unwrap_or("").contains("hunter2"));
        let info =
            parse_diskutil_info("Volume Name: password=hunter2\nFile System Personality: None\n");
        assert!(!info
            .volume_name
            .as_deref()
            .unwrap_or("")
            .contains("hunter2"));
        assert_eq!(info.filesystem, None);
    }

    #[test]
    fn snapshot_warnings_do_not_echo_hostile_text() {
        let list = "\
/dev/disk0 (internal, physical):
   0:      GUID_partition_scheme                        *500.3 GB   disk0
   1:                 Apple_APFS Container disk3         494.4 GB   disk0s2
   2:                 Apple_APFS Container disk4         10.0 GB    disk0s3
";
        let mk = |id: &str| DiskutilInfo {
            identifier: id.into(),
            mount_point: Some("/Volumes/password=hunter2".into()),
            uuid: Some("password=hunter2\u{202e}".repeat(100)),
            read_only: false,
            ..Default::default()
        };
        let snap = snapshot_from_diskutil(list, &[mk("disk0s2"), mk("disk0s3")]);
        assert!(snap.volumes.is_empty());
        for w in &snap.warnings {
            assert!(!w.contains("hunter2"), "{w}");
            assert!(w.len() < 512, "{w}");
        }
    }

    #[test]
    fn snapshot_unmeasured_aggregated_and_size_inconsistency() {
        let list = "\
/dev/disk0 (internal, physical):
   0:      GUID_partition_scheme                        *10.0 GB    disk0
   1:                 Apple_APFS Container disk3         900.0 GB   disk0s2
   2:                 Apple_APFS Container disk4         10.0 GB    disk0s3
   3:                 Apple_APFS Container disk5         10.0 GB    disk0s4
";
        let snap = snapshot_from_diskutil(list, &[]);
        assert!(
            snap.warnings
                .iter()
                .any(|w| w.contains("3 partition(s)") && w.contains("unmeasured")),
            "{:?}",
            snap.warnings
        );
        assert!(
            snap.warnings.iter().any(|w| w.contains("exceeding")),
            "{:?}",
            snap.warnings
        );
        // Warning count stays bounded regardless of row count.
        assert!(snap.warnings.len() <= 6, "{:?}", snap.warnings);
    }

    #[test]
    fn debug_and_stored_labels_redact_bearer_shapes() {
        // Derived Debug printed hand-built labels verbatim and
        // stored labels used path-only redaction, which leaked
        // Bearer/Basic and note:password= shapes.
        let mut v = win("C:", 3, Some(false));
        v.label = "Bearer hunter2secret".into();
        v.filesystem = "note:password=hunter2secret".into();
        assert!(!format!("{v:?}").contains("hunter2"));
        let snap = snapshot_from_windows_volumes(vec![v]);
        assert!(!snap.disks[0]
            .label
            .as_deref()
            .unwrap_or("")
            .contains("hunter2"));
        assert!(!snap.disks[0]
            .filesystem
            .as_deref()
            .unwrap_or("")
            .contains("hunter2"));
        let info = DiskutilInfo {
            identifier: "disk0s1".into(),
            volume_name: Some("Basic hunter2secret".into()),
            mount_point: Some("/Volumes/Bearer hunter2secret".into()),
            filesystem: Some("password%3Dhunter2secret".into()),
            ..Default::default()
        };
        assert!(!format!("{info:?}").contains("hunter2"));
    }

    #[test]
    fn wide_string_unterminated_is_unknown() {
        assert_eq!(wide_to_string(&[b'A' as u16, b'B' as u16]), "");
        assert_eq!(wide_to_string(&[b'A' as u16, 0, b'B' as u16]), "A");
        assert_eq!(wide_to_string(&[]), "");
    }
}
