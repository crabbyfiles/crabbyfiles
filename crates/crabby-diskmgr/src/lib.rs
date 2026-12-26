//! Crabby Disk Management core: disks, partitions, mounted volumes,
//! capacity/usage, guarded actions, an audit log, and a semantic
//! agent API. Pure std plus the workspace UI-engine crates for the
//! binary; no new dependencies, no C code compiled, no frameworks.
//!
//! Linux discovery reads `/proc/partitions`, `/proc/mounts` and
//! `/sys/block` directly, labels/UUIDs come from `/dev/disk/by-*`
//! symlinks, and per-mount usage comes from `statvfs(2)`. std has no
//! statvfs wrapper, so that one call goes through a direct FFI
//! declaration of the libc symbol (the same approach the platform
//! crate uses for OS APIs; no `libc` crate, nothing compiled).
//! Windows enumerates drive-letter volumes via kernel32 FFI and
//! macOS parses `diskutil list/info` (see `winmac`); both are
//! cross-checked and parser-tested but not yet run on real hardware,
//! and the Windows view is volumes, not a physical partition layout.
//!
//! Safety model: destructive actions (format, create/delete/resize
//! partition) are described, risk-labelled and confirmation-gated,
//! but execution is disabled by default and currently returns
//! `NotImplemented` even after a correct typed confirmation. That is
//! deliberate: this tool must never be one misclick away from wiping
//! a disk. Mount/unmount, filesystem check (UDisks2 `Check`, never
//! `Repair`) and label change (UDisks2 `SetLabel`) are the actions
//! that can run; they refuse system mounts where relevant and go
//! through udisks2 so polkit, not this process, decides whether
//! the user may do it.

use std::collections::HashMap;

pub mod analytics;
pub mod health;
pub mod opplan;
pub mod table;
pub use health::{
    assess_gpt_image, parse_ata_smart, parse_nvme_health_log, partition_gaps, smart_attribute_name,
    AtaSmart, GptAssessment, GptRecovery, HealthAssessment, HealthVerdict, LayoutGap, NvmeHealth,
    SmartAttribute,
};
pub use opplan::{
    align_down, align_up, alignment_sectors, analyze_layout, analyze_layout_with_options,
    bytes_for_sectors, cross_check_table_vs_disk, plan_create, plan_create_with_options,
    plan_delete, plan_matches_table, plan_resize, sector_size_valid, sectors_for_bytes,
    table_fingerprint, table_partition, AlignmentIssue, CreateRequest, CrossCheckEntry,
    CrossCheckReport, DeleteRequest, Fragmentation, FreeGap, GapPosition, LayoutAnalysis,
    LayoutOptions, MatchStatus, OperationPlan, OutOfBounds, OutOfBoundsKind, PartitionFlags,
    PartitionOverlap, PlanIssue, PlanKind, PlanStep, PlanStepKind, PreviewKind, PreviewRange,
    ReservedRegion, ResizeRequest, SectorRange, TableKind, TableLimits, UsedRange,
    DEFAULT_ALIGNMENT_BYTES, GPT_DEFAULT_ENTRY_COUNT, GPT_ENTRY_BYTES, GPT_MAX_NAME_UTF16_UNITS,
    MBR_MAX_ADDRESSABLE_SECTORS, MBR_MAX_PRIMARY_PARTITIONS,
};
pub use table::{
    guid_string, label, label_filled, next_locale, normalize_locale, parse_fstab,
    parse_partition_table, probe_partition_table, read_fstab, read_fstab_checked, DiskPrefs,
    FstabEntry, PartitionTable, TablePartition, LABEL_KEYS, LOCALES,
};

pub use analytics::{
    capacity_summary, filesystem_mix, filter_volumes, human_rate, parse_diskstats, parse_mountinfo,
    sample_disk_io, sample_mountinfo, sort_volumes, CapacitySummary, DiskIo, DiskIoRate, IoTracker,
    MountInfo, RingBuffer, VolumeSort,
};

mod winmac;
pub use winmac::{
    parse_diskutil_info, parse_diskutil_list, parse_diskutil_size, snapshot_from_diskutil,
    snapshot_from_windows_volumes, windows_drive_kind, DiskutilInfo, WindowsVolume,
};

// ---------- model ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskKind {
    /// SATA/NVMe/USB mass storage (sd*, nvme*, mmcblk*, hd*).
    Physical,
    /// Virtio / Xen virtual disk (vd*, xvd*).
    Virtual,
    /// Persistent memory (pmem*).
    PersistentMemory,
    /// Device-mapper target (dm-*): LVM, LUKS, multipath.
    DeviceMapper,
    /// Loop device (loop*), usually a mounted image file.
    Loop,
    Unknown,
}

impl DiskKind {
    pub fn label(self) -> &'static str {
        match self {
            DiskKind::Physical => "Physical disk",
            DiskKind::Virtual => "Virtual disk",
            DiskKind::PersistentMemory => "Persistent memory",
            DiskKind::DeviceMapper => "Device mapper",
            DiskKind::Loop => "Loop device",
            DiskKind::Unknown => "Disk",
        }
    }
    /// Display order: real disks first, plumbing last.
    fn rank(self) -> u8 {
        match self {
            DiskKind::Physical => 0,
            DiskKind::Virtual => 1,
            DiskKind::PersistentMemory => 2,
            DiskKind::DeviceMapper => 3,
            DiskKind::Unknown => 4,
            DiskKind::Loop => 5,
        }
    }
}

/// Real kernel health *signals* read from sysfs. This is explicitly
/// NOT a SMART / NVMe health-log verdict: it is the device state the
/// kernel reports (`device/state` for SCSI, `/sys/class/nvme/*/state`
/// for NVMe controllers), firmware/transport when sysfs exposes
/// them, and the block layer's completed-I/O counters
/// (`/sys/block/<dev>/stat`). A device can be failing SMART while
/// these look fine, so nothing here ever claims "Healthy".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthSignals {
    /// Kernel device/controller state, e.g. `running` (SCSI) or
    /// `live` (NVMe). `None` when sysfs exposes no state file
    /// (virtio, loop, device-mapper).
    pub device_state: Option<String>,
    /// NVMe firmware revision (`firmware_rev`), when present.
    pub firmware: Option<String>,
    /// NVMe transport (`pcie`, `rdma`, `tcp`, ...), when present.
    pub transport: Option<String>,
    /// Completed reads/writes and in-flight I/Os from the block
    /// layer stat file. `None` when that file is unreadable.
    pub reads_completed: Option<u64>,
    pub writes_completed: Option<u64>,
    pub io_in_progress: Option<u64>,
}

impl HealthSignals {
    /// Why this device needs attention, when the kernel state says
    /// so. Normal states (`running`, `live`) return `None`; states
    /// like `offline`, `blocked`, `dead` or `deleting` are real
    /// kernel-reported trouble, not a guess.
    pub fn attention(&self) -> Option<String> {
        let state = self.device_state.as_deref()?;
        match state {
            "running" | "live" => None,
            other => Some(format!("kernel reports device state {other:?}")),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.device_state.is_none()
            && self.firmware.is_none()
            && self.transport.is_none()
            && self.reads_completed.is_none()
            && self.writes_completed.is_none()
            && self.io_in_progress.is_none()
    }
    /// One-line summary, always labelled as signals, not SMART.
    pub fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(s) = &self.device_state {
            parts.push(format!("state {s}"));
        }
        if let Some(f) = &self.firmware {
            parts.push(format!("firmware {f}"));
        }
        if let Some(t) = &self.transport {
            parts.push(format!("transport {t}"));
        }
        if let (Some(r), Some(w)) = (self.reads_completed, self.writes_completed) {
            parts.push(format!("{r} reads / {w} writes completed"));
        }
        if let Some(n) = self.io_in_progress {
            if n > 0 {
                parts.push(format!("{n} I/O in flight"));
            }
        }
        if parts.is_empty() {
            "no kernel signals readable".into()
        } else {
            parts.join(", ")
        }
    }
}

/// Parse `/sys/block/<dev>/stat`: whitespace counters
/// (reads completed, reads merged, sectors read, ms reading,
/// writes completed, writes merged, sectors written, ms writing,
/// I/Os in progress, ...). Returns (reads, writes, in_progress).
/// Writer-canonical unsigned decimal: digits only, no sign, no
/// leading zeros (kernel/sysfs never emit them; `+1`/`001` in a
/// fixture is a different writer and must not be reinterpreted).
pub(crate) fn canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

pub(crate) fn clean_device_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s != "."
        && s != ".."
        && !s.contains(['/', '\\'])
        && !s.chars().any(|c| c.is_whitespace())
        && sanitize_untrusted(s, 129) == s
}

/// Device-mapper names are a single component under
/// `/dev/mapper/` (LVM doubles literal hyphens; slashes and
/// dot components never occur).
pub(crate) fn clean_mapper_name(s: &str) -> bool {
    clean_device_name(s) && !s.starts_with('-') && !s.starts_with('.')
}

/// A mount source we may hand to `udisksctl -b`: exactly
/// `/dev/<kernel-name>` or `/dev/mapper/<mapper-name>`, no
/// traversal, no option-shaped tail.
pub(crate) fn clean_block_source(source: &str) -> bool {
    if let Some(rest) = source.strip_prefix("/dev/mapper/") {
        // `control` is the device-mapper control node, not a volume.
        return clean_mapper_name(rest) && rest != "control";
    }
    match source.strip_prefix("/dev/") {
        Some(rest) => {
            clean_device_name(rest)
                && !rest.starts_with('-')
                && !rest.starts_with('.')
                && !rest.starts_with("tty")
                && !rest.starts_with("pts")
                && !matches!(
                    rest,
                    "mapper"
                        | "null"
                        | "zero"
                        | "full"
                        | "random"
                        | "urandom"
                        | "loop-control"
                        | "ptmx"
                        | "tty"
                        | "console"
                        | "mem"
                        | "kmem"
                        | "kvm"
                        | "fuse"
                        | "stdin"
                        | "stdout"
                        | "stderr"
                        | "shm"
                        | "fd"
                        | "core"
                        | "port"
                        | "input"
                        | "autofs"
                        | "btrfs-control"
                )
        }
        None => false,
    }
}

/// Option keys whose values are credential material. Broad on
/// purpose: mount options are retained in public structs/Debug
/// and printed by CLI modes, so a missed key leaks a secret.
pub(crate) fn secret_option_key(key: &str) -> bool {
    // Percent-encoded spellings (`p%61ssword`) must not evade.
    let raw = key.as_bytes();
    let mut decoded = String::with_capacity(key.len());
    let mut i = 0;
    while i < raw.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && hex(raw[i + 1]).is_some()
            && hex(raw[i + 2]).is_some()
        {
            let v = (hex(raw[i + 1]).unwrap() * 16 + hex(raw[i + 2]).unwrap()) as u8;
            decoded.push(v as char);
            i += 3;
        } else {
            decoded.push(raw[i] as char);
            i += 1;
        }
    }
    let k = decoded.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "passphrase",
        "pass",
        "pwd",
        "secret",
        "token",
        "credential",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "auth",
        "key",
        "username",
        "user",
        "cred",
        "bearer",
        "session",
        "cookie",
        "signature",
        "jwt",
        "sig",
        "otp",
        "pin",
        "bindpw",
        "oauth",
        "psk",
        "private",
        "identityfile",
    ]
    .iter()
    .any(|needle| k.contains(needle))
}

/// Redact secret-looking `key=value` / `key:value` mount options.
/// A value containing a comma splits into fragments in the raw
/// record; the fragment after a secret value is also redacted
/// when it is not itself a recognisable `key=` token, since it
/// may be the tail of the secret.
pub(crate) fn redact_mount_options(s: &str) -> String {
    // Recognised non-secret options terminate a secret tail: a
    // comma inside a secret value splits it into fragments, and
    // every fragment until a known-safe option may be secret
    // material (`password=a,b,c` must not leak `c`).
    fn known_safe(t: &str) -> bool {
        // Resumption requires a validated value shape, not just
        // a known key: a secret tail shaped `uid=SECRET` or
        // `comment=SECRET` must stay redacted. Free-form options
        // (comment, subvol, context, x-systemd.*) never resume.
        let (key_raw, value) = match t.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (t, None),
        };
        let key = key_raw.to_ascii_lowercase();
        let numeric = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
        match key.as_str() {
            "rw" | "ro" | "defaults" | "nofail" | "relatime" | "noatime" | "atime"
            | "strictatime" | "nodiratime" | "nosuid" | "suid" | "nodev" | "dev" | "noexec"
            | "exec" | "sync" | "async" | "dirsync" | "mand" | "nomand" | "soft" | "hard"
            | "intr" | "nointr" | "autodefrag" | "discard" | "nodiscard" | "ssd" | "nossd"
            | "user_xattr" | "acl" | "noacl" | "noauto" | "auto" | "_netdev" | "x-gvfs-show" => {
                value.is_none()
            }
            "uid" | "gid" | "umask" | "fmask" | "dmask" | "codepage" | "actimeo" | "timeo"
            | "retrans" | "rsize" | "wsize" | "port" | "mountport" | "subvolid"
            | "minorversion" => value.is_some_and(numeric),
            "vers" | "nfsvers" => value.is_some_and(|v| {
                !v.is_empty()
                    && v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                    && v.bytes().next().is_some_and(|b| b.is_ascii_digit())
            }),
            "iocharset" => value.is_some_and(|v| {
                !v.is_empty()
                    && v.len() <= 32
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            }),
            "cache" => matches!(value, Some("loose" | "strict" | "none")),
            "proto" => matches!(value, Some("tcp" | "udp" | "rdma")),
            "compress" => value.is_some_and(|v| {
                matches!(
                    v.split(':').next(),
                    Some("zlib" | "lzo" | "zstd" | "no" | "none")
                ) && v
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'-'))
            }),
            "space_cache" => matches!(value, None | Some("v1" | "v2")),
            _ => false,
        }
    }
    let mut out: Vec<String> = Vec::new();
    let mut in_secret_tail = false;
    for t in s.split(',') {
        let kv = t.split_once('=').or_else(|| t.split_once(':'));
        if let Some((k, _)) = kv {
            if secret_option_key(k)
                || matches!(k.to_ascii_lowercase().as_str(), "comment" | "x-comment")
            {
                let sep = if t.contains('=') { '=' } else { ':' };
                out.push(format!("{k}{sep}***"));
                in_secret_tail = true;
                continue;
            }
        }
        if in_secret_tail && !known_safe(t) {
            if !t.is_empty() {
                out.push("***".to_string());
            } else {
                out.push(t.to_string());
            }
            continue;
        }
        in_secret_tail = false;
        out.push(t.to_string());
    }
    out.join(",")
}

/// Redact userinfo and secret query/fragment parameters from a
/// mount source (`//user:pass@host/share?token=...`).
pub(crate) fn redact_mount_source(source: &str) -> String {
    let mut s = source.to_string();
    let authority_start = if let Some(i) = s.find("://") {
        Some(i + 3)
    } else if s.starts_with("//") {
        Some(2)
    } else {
        None
    };
    if let Some(start) = authority_start {
        let rest = s[start..].to_string();
        let authority_end = rest.find('/').unwrap_or(rest.len());
        if let Some(at) = rest[..authority_end].rfind('@') {
            s = format!("{}***{}", &s[..start], &rest[at..]);
        }
    } else if s.starts_with('/')
        && !s.starts_with("//")
        && s[1..].split('/').next().is_some_and(|seg| {
            seg.contains('@') && seg.split('@').next().is_some_and(|u| u.contains(':'))
        })
    {
        if let Some(at) = s.find('@') {
            s = format!("/***{}", &s[at..]);
        }
    } else if !s.starts_with('/') {
        if let Some(at) = s.rfind('@') {
            // scp-style `user:pass@host/share` and
            // `host/user:pass@other`: userinfo is the segment
            // after the last slash before '@' when it carries a
            // colon; a plain `user@host` is also redacted.
            let seg_start = s[..at].rfind('/').map(|i| i + 1).unwrap_or(0);
            if seg_start == 0 || s[seg_start..at].contains(':') {
                s = format!("{}***{}", &s[..seg_start], &s[at..]);
            }
        }
    }
    // Query/fragment/`;`-parameter secrets: after the first
    // secret parameter the remainder is its possible tail
    // (`token=abc&x=TAIL`, `token=abc&&TAIL`) and is dropped
    // whole — no resumption at a later key=value, however
    // innocent it looks. Non-secret parameters before the
    // secret are kept.
    {
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if matches!(bytes[i], b'?' | b'#' | b'&' | b';') {
                let param_start = i + 1;
                let param_end = s[param_start..]
                    .find(['&', ';', '#'])
                    .map(|j| param_start + j)
                    .unwrap_or(s.len());
                let param = &s[param_start..param_end];
                let kv = param.split_once('=').or_else(|| param.split_once(':'));
                if let Some((k, _)) = kv {
                    if secret_option_key(k) {
                        let sep = if param.contains('=') { '=' } else { ':' };
                        s = format!("{}{k}{sep}***", &s[..param_start]);
                        break;
                    }
                }
            }
            i += 1;
        }
    }
    // Secret key=value in a path segment of the source
    // (`//server/share/password=...`) is not a query parameter.
    redact_path_secrets(&s)
}

/// Redact `key=secret` / `key:secret` segments embedded in a
/// path or label (`/mnt/password=hunter2`), segment by segment.
pub(crate) fn redact_path_secrets(path: &str) -> String {
    path.split('/')
        .map(|seg| {
            // Percent-encoded separator (`password%3Dsecret`) and
            // userinfo-shaped segment (`alice:secret@host`) must
            // not evade: decode %3D/%3A for detection, and any
            // `x:y@` segment is credential-shaped.
            let lower = seg.to_ascii_lowercase();
            for enc in ["%3d", "%3a"] {
                if let Some(i) = lower.find(enc) {
                    let k = &seg[..i];
                    if secret_option_key(k) {
                        return format!("{k}***");
                    }
                }
            }
            if let Some(at) = seg.rfind('@') {
                if seg[..at].contains(':') {
                    return format!("***{}", &seg[at..]);
                }
            }
            let kv = seg.split_once('=').or_else(|| seg.split_once(':'));
            match kv {
                Some((k, _)) if secret_option_key(k) => {
                    let sep = if seg.contains('=') { '=' } else { ':' };
                    format!("{k}{sep}***")
                }
                _ => seg.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub fn parse_block_stat(text: &str) -> Option<(u64, u64, u64)> {
    // Kernel shape only (proof168, cf. diskstats proof143):
    // one line, ASCII-space column padding, optional one
    // trailing LF; tab/NBSP/CR/trailing space/second line
    // mint nothing.
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.is_empty() || text.ends_with(' ') || text.chars().any(|c| c != ' ' && c.is_whitespace())
    {
        return None;
    }
    let f: Vec<u64> = text
        .split(' ')
        .filter(|x| !x.is_empty())
        .map(canonical_u64)
        .collect::<Option<Vec<u64>>>()?;
    if !(9..=17).contains(&f.len()) {
        return None;
    }
    Some((f[0], f[4], f[8]))
}

/// Assemble health signals from the raw sysfs strings the sampler
/// read. Pure, so the attention logic is fixture-tested.
pub fn health_signals_from_parts(
    device_state: Option<String>,
    firmware: Option<String>,
    transport: Option<String>,
    block_stat: Option<&str>,
) -> HealthSignals {
    let (reads_completed, writes_completed, io_in_progress) = match block_stat {
        Some(text) => match parse_block_stat(text) {
            Some((r, w, n)) => (Some(r), Some(w), Some(n)),
            None => (None, None, None),
        },
        None => (None, None, None),
    };
    HealthSignals {
        device_state,
        firmware,
        transport,
        reads_completed,
        writes_completed,
        io_in_progress,
    }
}

/// Drive health. There is deliberately no "Healthy" variant: SMART /
/// NVMe health logs are not read (they need privileged ioctls), so
/// the best this tool can honestly show is real kernel signals
/// ([`Health::Signals`]) or `Unknown` with the reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Health {
    Unknown(String),
    Signals(HealthSignals),
}

impl Health {
    pub fn label(&self) -> String {
        match self {
            Health::Unknown(why) => format!("Health unknown ({why})"),
            Health::Signals(s) => match s.attention() {
                Some(why) => format!(
                    "Needs attention: {why} (kernel signals; SMART/NVMe health log not read)"
                ),
                None => format!("Kernel signals only, no SMART verdict: {}", s.summary()),
            },
        }
    }
    pub fn short_label(&self) -> &'static str {
        match self {
            Health::Unknown(_) => "Unknown",
            Health::Signals(s) if s.attention().is_some() => "Attention",
            Health::Signals(_) => "Signals only",
        }
    }
    pub fn needs_attention(&self) -> bool {
        matches!(self, Health::Signals(s) if s.attention().is_some())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub total_bytes: u64,
    /// Free including blocks reserved for root.
    pub free_bytes: u64,
    /// Free usable by an unprivileged user (what bars should show).
    pub available_bytes: u64,
}

impl Usage {
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.free_bytes)
    }
    pub fn used_pct(&self) -> f32 {
        pct(self.used_bytes(), self.total_bytes)
    }
    pub fn free_pct(&self) -> f32 {
        pct(self.available_bytes, self.total_bytes)
    }
    /// Near-full volumes get warning colours in the UI.
    pub fn pressure(&self) -> Pressure {
        let p = self.used_pct();
        if p >= 95.0 {
            Pressure::Critical
        } else if p >= 85.0 {
            Pressure::Warning
        } else {
            Pressure::Normal
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pressure {
    Normal,
    Warning,
    Critical,
}

fn pct(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 / whole as f64 * 100.0) as f32
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Partition {
    /// Kernel name, e.g. `nvme0n1p2`, `sda1`, `vdc1`.
    pub name: String,
    /// Parent disk kernel name.
    pub parent: String,
    pub number: Option<u32>,
    pub size_bytes: u64,
    /// Start offset in 512-byte sectors when sysfs reports it.
    pub start_sector: Option<u64>,
    /// Filesystem type when known (from a mount); `None` for an
    /// unmounted partition rather than guessing via blkid/root.
    pub filesystem: Option<String>,
    pub label: Option<String>,
    pub uuid: Option<String>,
    pub mount_points: Vec<String>,
    /// Usage of the first mount point, when mounted.
    pub usage: Option<Usage>,
    pub read_only: bool,
}

impl Partition {
    pub fn device_path(&self) -> String {
        format!("/dev/{}", self.name)
    }
    pub fn is_mounted(&self) -> bool {
        !self.mount_points.is_empty()
    }
    pub fn has_system_mount(&self) -> bool {
        self.mount_points.iter().any(|m| is_system_mount(m))
    }
    pub fn display_name(&self) -> String {
        match &self.label {
            Some(l) if !l.is_empty() => format!("{} ({})", l, self.name),
            _ => self.name.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Disk {
    /// Kernel name, e.g. `nvme0n1`, `sda`, `vdc`, `dm-1`.
    pub name: String,
    pub kind: DiskKind,
    pub model: Option<String>,
    pub vendor: Option<String>,
    /// Device-mapper name (`/sys/block/dm-*/dm/name`), e.g. an LVM LV.
    pub mapper_name: Option<String>,
    pub size_bytes: u64,
    pub removable: bool,
    pub read_only: bool,
    /// `Some(true)` spinning, `Some(false)` solid-state, `None` unknown.
    pub rotational: Option<bool>,
    pub partitions: Vec<Partition>,
    /// Mounts of the whole device (no partition table), if any.
    pub mount_points: Vec<String>,
    pub filesystem: Option<String>,
    /// Whole-device filesystem label/UUID (partition-less
    /// filesystems, by-label/by-uuid), when known.
    pub label: Option<String>,
    pub uuid: Option<String>,
    pub usage: Option<Usage>,
    pub health: Health,
}

impl Disk {
    pub fn device_path(&self) -> String {
        match &self.mapper_name {
            // A mapper name is one path component; anything with a
            // separator/dotdot would point udisksctl at a different
            // device than the snapshot named. Fall back to the
            // kernel name rather than minting an escaping path.
            Some(n) if clean_mapper_name(n) => format!("/dev/mapper/{n}"),
            _ => format!("/dev/{}", self.name),
        }
    }
    pub fn display_name(&self) -> String {
        if let Some(m) = &self.mapper_name {
            return format!("{m} ({})", self.name);
        }
        match &self.model {
            Some(m) if !m.is_empty() => format!("{m} ({})", self.name),
            _ => self.name.clone(),
        }
    }
    pub fn media_label(&self) -> &'static str {
        match self.rotational {
            Some(true) => "HDD (rotational)",
            Some(false) => "SSD / flash",
            None => "Media type unknown",
        }
    }
    /// Bytes not covered by any partition (alignment, free space,
    /// or a filesystem directly on the device).
    pub fn unallocated_bytes(&self) -> u64 {
        let used: u64 = self
            .partitions
            .iter()
            .fold(0u64, |a, p| a.saturating_add(p.size_bytes));
        self.size_bytes.saturating_sub(used)
    }
    pub fn is_mounted(&self) -> bool {
        !self.mount_points.is_empty() || self.partitions.iter().any(|p| p.is_mounted())
    }
    pub fn has_system_mount(&self) -> bool {
        self.mount_points.iter().any(|m| is_system_mount(m))
            || self.partitions.iter().any(|p| p.has_system_mount())
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Volume {
    /// Mount source as reported, e.g. `/dev/mapper/rv`, `overlay`.
    pub source: String,
    pub mount_point: String,
    pub filesystem: String,
    pub options: String,
    pub read_only: bool,
    pub usage: Option<Usage>,
}

impl Volume {
    pub fn is_system(&self) -> bool {
        is_system_mount(&self.mount_point)
    }
    /// Pseudo filesystems (proc, sysfs, cgroup, ...) are not volumes
    /// a disk tool should list.
    pub fn is_pseudo(&self) -> bool {
        is_pseudo_fs(&self.filesystem)
    }
}

/// Warning prefix marking a snapshot whose mount knowledge is
/// incomplete (mount table unreadable, truncated, over the line
/// cap, or containing records that could not be parsed). Such a
/// snapshot must never be read as "everything not listed is
/// unmounted": mutations fail closed while it is present. The
/// marker rides in `warnings` so the snapshot struct shape (and
/// every existing constructor/host) is unchanged.
pub const MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX: &str = "mount-knowledge-incomplete:";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiskSnapshot {
    /// Unix seconds when this snapshot was captured (0 = unknown,
    /// e.g. a hand-built fixture). See `freshness_label`.
    pub captured_at: i64,
    pub disks: Vec<Disk>,
    /// Non-pseudo mounted volumes, de-duplicated by mount point
    /// (topmost mount wins for display; shadowed/stacked and
    /// file-bind mounts are still retained on the owning
    /// partition/disk `mount_points`).
    pub volumes: Vec<Volume>,
    /// Mount points where a block-device mount is shadowed by a
    /// later stacked mount (not the visible top layer): unmount
    /// by device cannot name that layer and must refuse.
    pub shadowed_mount_points: Vec<String>,
    /// Honest platform note (e.g. why the list is empty off Linux).
    pub note: String,
    pub warnings: Vec<String>,
}

impl DiskSnapshot {
    /// False when the mount table could not be read completely:
    /// absence of a mount point then means "unknown", never
    /// "unmounted", and mutations must fail closed.
    pub fn mount_knowledge_complete(&self) -> bool {
        !self
            .warnings
            .iter()
            .any(|w| w.starts_with(MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX))
    }
    /// Mark mount knowledge incomplete (idempotent per reason).
    pub fn mark_mount_knowledge_incomplete(&mut self, reason: &str) {
        let warning = format!("{MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX} {reason}");
        if !self.warnings.contains(&warning) {
            self.warnings.push(warning);
        }
    }
    pub fn freshness_label(&self, now: i64, max_age_secs: i64) -> String {
        freshness_label(self.captured_at, now, max_age_secs)
    }
    pub fn total_capacity_bytes(&self) -> u64 {
        // Device-mapper/loop devices usually re-present space that is
        // already counted on a physical/virtual disk; only sum the
        // underlying disks to avoid double counting.
        self.disks
            .iter()
            .filter(|d| {
                matches!(
                    d.kind,
                    DiskKind::Physical | DiskKind::Virtual | DiskKind::PersistentMemory
                )
            })
            .fold(0u64, |a, d| a.saturating_add(d.size_bytes))
    }
    pub fn partition_count(&self) -> usize {
        self.disks.iter().map(|d| d.partitions.len()).sum()
    }
    pub fn mounted_volume_count(&self) -> usize {
        self.volumes.len()
    }
    /// Usage of the volume mounted at `path`, if present.
    pub fn usage_at(&self, path: &str) -> Option<Usage> {
        self.volumes
            .iter()
            .find(|v| v.mount_point == path)
            .and_then(|v| v.usage)
    }
    pub fn find_disk(&self, id: &str) -> Option<&Disk> {
        self.disks.iter().find(|d| d.name == id)
    }
    pub fn find_partition(&self, id: &str) -> Option<(&Disk, &Partition)> {
        self.disks
            .iter()
            .find_map(|d| d.partitions.iter().find(|p| p.name == id).map(|p| (d, p)))
    }
}

// ---------- classification helpers ----------

pub fn classify_disk(name: &str) -> DiskKind {
    if name.starts_with("dm-") {
        DiskKind::DeviceMapper
    } else if name.starts_with("loop") {
        DiskKind::Loop
    } else if name.starts_with("pmem") {
        DiskKind::PersistentMemory
    } else if name.starts_with("vd") || name.starts_with("xvd") {
        DiskKind::Virtual
    } else if name.starts_with("sd")
        || name.starts_with("hd")
        || name.starts_with("nvme")
        || name.starts_with("mmcblk")
        || name.starts_with("sr")
    {
        DiskKind::Physical
    } else {
        DiskKind::Unknown
    }
}

/// Parent disk of a partition kernel name:
/// `sda1 -> sda`, `nvme0n1p2 -> nvme0n1`, `mmcblk0p1 -> mmcblk0`,
/// `pmem0p1 -> pmem0`, `vdc1 -> vdc`, `loop0p1 -> loop0`.
/// Whole disks and dm devices return `None`.
pub fn parent_disk_name(partition: &str) -> Option<String> {
    if partition.starts_with("dm-") {
        return None;
    }
    // Whole-disk families whose names end in digits: sr0, md0,
    // zram0 are disks, not partitions of sr/md/zram.
    for prefix in ["sr", "md", "zram"] {
        if let Some(rest) = partition.strip_prefix(prefix) {
            if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
    }
    // Kernel partition numbers start at 1 and never carry leading
    // zeros; "sda0"/"sda01" are not partitions of sda.
    fn canonical_part_num(num: &str) -> bool {
        !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) && !num.starts_with('0')
    }
    fn digits(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }
    // Names whose disk part ends in a digit use a `p` separator,
    // with a per-family disk grammar: nvme<ctl>n<ns>, the rest
    // <prefix><digits>. "nvmen1p1"/"mmcblk0n1p1" name no disk.
    for prefix in ["nvme", "mmcblk", "pmem", "loop", "nbd", "ram"] {
        if let Some(rest) = partition.strip_prefix(prefix) {
            if let Some(idx) = rest.rfind('p') {
                let (disk_rest, num) = rest.split_at(idx);
                let num = &num[1..];
                let disk_ok = if prefix == "nvme" {
                    match disk_rest.split_once('n') {
                        Some((ctl, ns)) => digits(ctl) && digits(ns),
                        None => false,
                    }
                } else {
                    digits(disk_rest)
                };
                if disk_ok && canonical_part_num(num) {
                    return Some(format!("{prefix}{disk_rest}"));
                }
            }
            return None;
        }
    }
    // sd/vd/hd/xvd style: trailing digits are the partition number.
    let trimmed = partition.trim_end_matches(|c: char| c.is_ascii_digit());
    if trimmed.len() < partition.len()
        && trimmed.chars().all(|c| c.is_ascii_alphabetic())
        && !trimmed.is_empty()
        && canonical_part_num(&partition[trimmed.len()..])
    {
        return Some(trimmed.to_string());
    }
    None
}

pub fn partition_number(partition: &str) -> Option<u32> {
    let parent = parent_disk_name(partition)?;
    let rest = &partition[parent.len()..];
    let rest = rest.strip_prefix('p').unwrap_or(rest);
    rest.parse().ok()
}

/// Escape a mount point/source for display: tab/newline (legal in
/// mount points, octal-escaped by the kernel) and other control
/// or format characters must not break lines or spoof the UI.
/// The stored value stays exact; only rendering is escaped.
pub fn escape_mount_display(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\t' => out.push_str("\\011"),
            '\n' => out.push_str("\\012"),
            '\r' => out.push_str("\\015"),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() || is_format_spoof(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Join mount points for display, escaped (see above).
pub fn display_mounts(mounts: &[String]) -> String {
    mounts
        .iter()
        .map(|m| escape_mount_display(m))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Mount points whose unmount/format must always be refused.
/// Whole subtrees count: a separate filesystem on `/home/alice`,
/// `/var/lib/docker`, `/root/data` or `/efi/...` is system state
/// just as much as the parent mount. Removable-media locations
/// are the exception and are never system mounts.
pub fn is_system_mount(path: &str) -> bool {
    if path.split('/').any(|c| c == "." || c == "..") {
        return true;
    }
    // Windows system trees, any drive; missing SystemRoot must
    // not fail open for the conventional system drive.
    {
        let b = path.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            let rest = path[2..].replace('\\', "/").to_ascii_lowercase();
            if rest.is_empty() || rest == "/" {
                return is_windows_system_mount(&format!("{}:\\", &path[..1]))
                    || path[..1].eq_ignore_ascii_case("C");
            }
            return [
                "/windows",
                "/users",
                "/program files",
                "/program files (x86)",
                "/programdata",
            ]
            .iter()
            .any(|p| rest == *p || rest.starts_with(&format!("{p}/")));
        }
    }
    // Collapse duplicate slashes (`//opt` is `/opt`), compare
    // case-insensitively (case-insensitive volumes; failing
    // closed on `/OPT` only refuses an unmount).
    let mut collapsed = String::with_capacity(path.len());
    let mut prev_slash = false;
    for c in path.chars() {
        if c == '/' {
            if prev_slash {
                continue;
            }
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        collapsed.push(c);
    }
    let lowered = collapsed.to_ascii_lowercase();
    let path = lowered.as_str();
    for removable in ["/run/media", "/media", "/mnt"] {
        if path == removable
            || path
                .strip_prefix(removable)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return false;
        }
    }
    const SYSTEM: &[&str] = &[
        "/",
        "/boot",
        "/boot/efi",
        "/efi",
        "/usr",
        "/var",
        "/etc",
        "/home",
        "/root",
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/opt",
        "/srv",
        "/snap",
        "/nix",
        "/gnu",
        "/ostree",
        "/sysroot",
        "/data",
        "/system",
        "/vendor",
        "/apex",
        "/product",
        "/library",
        "/users",
        "/private",
    ];
    SYSTEM
        .iter()
        .any(|p| path == *p || (*p != "/" && path.starts_with(&format!("{p}/"))))
}

/// on every OS; the env lookup only applies on Windows builds.
pub fn is_windows_system_mount(path: &str) -> bool {
    let bytes = path.as_bytes();
    let is_drive_root = bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if !is_drive_root {
        return false;
    }
    #[cfg(windows)]
    {
        if let Ok(root) = std::env::var("SystemRoot") {
            return root
                .get(..2)
                .map(|drive| drive.eq_ignore_ascii_case(&path[..2]))
                .unwrap_or_else(|| path[..1].eq_ignore_ascii_case("C"));
        }
    }
    // Off Windows (tests, previews) treat C: as the system drive.
    path[..1].eq_ignore_ascii_case("C")
}

pub fn is_pseudo_fs(fs: &str) -> bool {
    matches!(
        fs,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "securityfs"
            | "debugfs"
            | "tracefs"
            | "configfs"
            | "fusectl"
            | "mqueue"
            | "hugetlbfs"
            | "binfmt_misc"
            | "autofs"
            | "bpf"
            | "nsfs"
            | "ramfs"
            | "efivarfs"
            | "selinuxfs"
            | "rpc_pipefs"
            | "fuse.portal"
    )
}

// ---------- parsers (pure, unit-tested) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcPartition {
    pub major: u32,
    pub minor: u32,
    pub size_bytes: u64,
    pub name: String,
}

/// Parse `/proc/partitions`. `#blocks` is in 1 KiB units.
pub fn parse_proc_partitions(text: &str) -> Vec<ProcPartition> {
    let mut out: Vec<ProcPartition> = Vec::new();
    for line in text.split('\n').take(8192) {
        if line.len() > 4096 {
            continue;
        }
        // Kernel shape only (proof168): ASCII spaces (leading
        // padding is the kernel's column alignment), no tab/
        // NBSP/CR/trailing padding.
        if line.ends_with(' ') || line.chars().any(|c| c != ' ' && c.is_whitespace()) {
            continue;
        }
        let f: Vec<&str> = line.split(' ').filter(|x| !x.is_empty()).collect();
        if f.len() != 4 {
            continue;
        }
        let (Some(major), Some(minor), Some(blocks)) = (
            canonical_u64(f[0]).and_then(|v| u32::try_from(v).ok()),
            canonical_u64(f[1]).and_then(|v| u32::try_from(v).ok()),
            canonical_u64(f[2]),
        ) else {
            continue; // header line / non-canonical
        };
        let Some(size_bytes) = blocks.checked_mul(1024) else {
            continue;
        };
        if !clean_device_name(f[3])
            || out
                .iter()
                .any(|p| p.name == f[3] || (p.major, p.minor) == (major, minor))
        {
            continue;
        }
        out.push(ProcPartition {
            major,
            minor,
            size_bytes,
            name: f[3].to_string(),
        });
    }
    out
}

/// `/proc/mounts` escapes space/tab/newline/backslash as octal.
pub fn unescape_mount_field(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let v = (bytes[i + 1] - b'0') as u32 * 64
                + (bytes[i + 2] - b'0') as u32 * 8
                + (bytes[i + 3] - b'0') as u32;
            // Kernel escapes only space/tab/newline/backslash.
            // Any other octal (\057 slash, \000 NUL, ...) stays
            // literal: decoding it would mint a path the record
            // never named.
            if matches!(v, 0o040 | 0o011 | 0o012 | 0o134) {
                out.push(v as u8);
            } else {
                out.extend_from_slice(&bytes[i..i + 4]);
            }
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Maximum `/proc/mounts` records parsed; more than this means
/// mount knowledge is incomplete, not silently truncated.
pub const MAX_MOUNT_RECORDS: usize = 8192;

/// A mount source/point field as the kernel reports it: tab and
/// newline are legal (octal-escaped in the record) and are
/// retained exactly; other control/format characters are not a
/// kernel mount field and refuse the record.
fn clean_mount_field(s: &str) -> bool {
    s.len() <= 4096
        && s.chars()
            .all(|c| c == '\t' || c == '\n' || (!c.is_control() && !is_format_spoof(c)))
}

/// Parse `/proc/mounts` (source target fstype options dump pass).
/// Stacked/shadowed mounts are all retained, in kernel order
/// (last on a point is the visible one); callers that display
/// volumes de-duplicate, but device mount state must see every
/// layer. Use [`parse_proc_mounts_checked`] when completeness
/// matters (it always does before a mutation).
pub fn parse_proc_mounts(text: &str) -> Vec<Volume> {
    parse_proc_mounts_checked(text).0
}

/// Like [`parse_proc_mounts`], plus whether the table was read
/// completely: `false` when there were more than
/// [`MAX_MOUNT_RECORDS`] lines or any non-empty line could not
/// be parsed (a skipped record could be the mount that makes a
/// target a system mount, so skipping is never "unmounted").
pub fn parse_proc_mounts_checked(text: &str) -> (Vec<Volume>, bool) {
    let mut out = Vec::new();
    let mut complete = true;
    let mut lines = text.split('\n');
    // One trailing empty segment is the final newline, not a record.
    let mut seen = 0usize;
    for line in lines.by_ref() {
        if line.is_empty() {
            continue;
        }
        seen += 1;
        if seen > MAX_MOUNT_RECORDS {
            complete = false;
            break;
        }
        // Kernel shape only (proof168): single ASCII spaces, no
        // leading/trailing padding, tab/NBSP/CR mint no record.
        // (Escaped \011/\012 inside a field are fine: they are
        // backslash sequences in the record, decoded below.)
        if line.starts_with(' ')
            || line.ends_with(' ')
            || line.contains("  ")
            || line.chars().any(|c| c != ' ' && c.is_whitespace())
        {
            complete = false;
            continue;
        }
        let f: Vec<&str> = line.split(' ').collect();
        if line.len() > 16384
            || f.len() != 6
            || f[2].len() > 64
            || f[3].len() > 4096
            || f[3].split(',').count() > 128
            || canonical_u64(f[4]).is_none_or(|v| v > 1)
            || canonical_u64(f[5]).is_none_or(|v| v > 2)
            || f[2].is_empty()
            || !f[2]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            || f[3].split(',').any(|o| o.is_empty())
        {
            complete = false;
            continue;
        }
        let source = unescape_mount_field(f[0]);
        let mount_point = unescape_mount_field(f[1]);
        if source.is_empty()
            || !mount_point.starts_with('/')
            || mount_point.contains("//")
            || (mount_point.len() > 1 && mount_point.ends_with('/'))
            || mount_point.split('/').any(|c| c == "." || c == "..")
            || !clean_mount_field(&source)
            || !clean_mount_field(&mount_point)
        {
            complete = false;
            continue;
        }
        let options = f[3].to_string();
        // Last ro/rw wins, as the kernel applies options in order;
        // an earlier `ro` must not mask a later `rw` (or vice versa).
        let read_only = options
            .split(',')
            .filter(|o| matches!(*o, "ro" | "rw"))
            .last()
            == Some("ro");
        // Stacked mounts are retained in order: the last mount on
        // a point is the visible volume, but a shadowed earlier
        // mount is still a mount of its device (it reappears when
        // the top layer unmounts, and it may be a system mount).
        out.push(Volume {
            // Options/source can carry credentials; never retain
            // them verbatim in a public struct.
            source: redact_mount_source(&source),
            mount_point,
            filesystem: f[2].to_string(),
            options: redact_mount_options(&options),
            read_only,
            usage: None,
        });
    }
    // An empty/blank table is a failed read, not proof nothing
    // is mounted: a running system always has mounts.
    if seen == 0 {
        complete = false;
    }
    (out, complete)
}

/// sysfs `size` files count 512-byte sectors regardless of the
/// device's logical block size.
pub fn parse_sysfs_sectors(text: &str) -> Option<u64> {
    canonical_u64(text.trim_end_matches(['\n', '\r']))?.checked_mul(512)
}

pub fn parse_sysfs_bool(text: &str) -> Option<bool> {
    // sysfs writes exactly "1\n"/"0\n"; Unicode padding, spaces
    // or signs are a different writer, not a boolean.
    match text {
        "1" | "1\n" | "1\r\n" => Some(true),
        "0" | "0\n" | "0\r\n" => Some(false),
        _ => None,
    }
}

/// Clean a sysfs model/vendor string (trailing spaces are common).
pub fn clean_sysfs_string(text: &str) -> Option<String> {
    let s = sanitize_untrusted(text.trim().trim_matches('\0').trim(), 512);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

// ---------- sampling ----------

/// Read the live system. Linux: `/proc` + `/sys/block` + statvfs.
/// Windows: drive-letter volumes via kernel32 FFI. macOS:
/// `diskutil list/info`. Elsewhere: empty snapshot with an honest
/// note rather than invented disks.
pub fn sample_disks() -> DiskSnapshot {
    #[cfg(target_os = "linux")]
    {
        sample_linux()
    }
    #[cfg(target_os = "windows")]
    {
        winmac::sample_windows()
    }
    #[cfg(target_os = "macos")]
    {
        winmac::sample_macos()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        DiskSnapshot {
            captured_at: now_unix_secs(),
            note: "Disk enumeration is not implemented on this platform yet.".into(),
            ..Default::default()
        }
    }
}

/// Raw per-device facts gathered from sysfs, kept separate from
/// assembly so assembly is unit-testable without a real machine.
#[derive(Clone, Debug, Default)]
pub struct RawDevice {
    pub name: String,
    pub size_bytes: u64,
    pub model: Option<String>,
    pub vendor: Option<String>,
    pub mapper_name: Option<String>,
    pub removable: bool,
    pub read_only: bool,
    pub rotational: Option<bool>,
    /// Kernel health signals from sysfs, when any were readable.
    pub health_signals: Option<HealthSignals>,
    pub partitions: Vec<RawPartition>,
}

#[derive(Clone, Debug, Default)]
pub struct RawPartition {
    pub name: String,
    pub size_bytes: u64,
    pub start_sector: Option<u64>,
    pub read_only: bool,
}

/// Assemble a snapshot from raw devices + mounts + label/uuid maps +
/// a usage lookup. Pure: the Linux sampler feeds it real data, tests
/// feed it fixtures.
pub fn assemble_snapshot(
    devices: Vec<RawDevice>,
    mounts: Vec<Volume>,
    labels: &HashMap<String, String>,
    uuids: &HashMap<String, String>,
    usage_for: &dyn Fn(&str) -> Option<Usage>,
) -> DiskSnapshot {
    let mut warnings: Vec<String> = Vec::new();
    // Attach usage to every mount first; attribution below uses
    // the full list, display volumes are de-duplicated from it.
    let mut mounts = mounts;
    // Hand-built volumes get the same credential redaction as
    // parsed ones before they can reach display/JSON/audit.
    for v in &mut mounts {
        v.source = redact_mount_source(&v.source);
        v.options = redact_mount_options(&v.options);
        v.mount_point = redact_path_secrets(&v.mount_point);
    }
    // Usage once per distinct mount point (stacked/bind mounts
    // share the point; a stale network mount must not be probed
    // once per layer), and never for pseudo filesystems.
    let mut usage_by_point: HashMap<String, Option<Usage>> = HashMap::new();
    for v in &mut mounts {
        if v.usage.is_none() && !v.is_pseudo() {
            v.usage = *usage_by_point
                .entry(v.mount_point.clone())
                .or_insert_with(|| usage_for(&v.mount_point));
        }
    }
    // A block mount that is not the last mount on its point is
    // shadowed by the stacked layer above it.
    let mut shadowed_mount_points: Vec<String> = Vec::new();
    for (i, v) in mounts.iter().enumerate() {
        if clean_block_source(&v.source)
            && mounts[i + 1..]
                .iter()
                .any(|o| o.mount_point == v.mount_point)
            && !shadowed_mount_points.contains(&v.mount_point)
        {
            shadowed_mount_points.push(v.mount_point.clone());
        }
    }
    // Volumes for display: drop pseudo filesystems and single-file
    // bind mounts (/etc/hosts and friends are not volumes), and
    // de-duplicate mount points keeping the last (topmost) layer.
    // Shadowed and file-bind mounts are NOT dropped from device
    // mount state: attribution below reads `mounts`, not `volumes`.
    let mut by_mount: HashMap<String, Volume> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for v in &mounts {
        if v.is_pseudo() {
            continue;
        }
        if std::fs::metadata(&v.mount_point).is_ok_and(|m| m.is_file()) {
            continue;
        }
        if !by_mount.contains_key(&v.mount_point) {
            order.push(v.mount_point.clone());
        }
        by_mount.insert(v.mount_point.clone(), v.clone());
    }
    let mut volumes: Vec<Volume> = order.iter().filter_map(|m| by_mount.remove(m)).collect();
    volumes.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));

    // Index mounts by the kernel device they came from, resolving
    // /dev/<name> and /dev/mapper/<mapper-name> spellings. A
    // mapper name claimed by two devices is ambiguous: attribute
    // its mounts to neither (first/last-wins could mark the wrong
    // device mounted — or, worse, the right one unmounted).
    let mut mapper_to_kernel: HashMap<String, String> = HashMap::new();
    let mut ambiguous_mappers: Vec<String> = Vec::new();
    for d in &devices {
        if let Some(m) = &d.mapper_name {
            match mapper_to_kernel.get(m) {
                Some(existing) if existing != &d.name => {
                    if !ambiguous_mappers.contains(m) {
                        ambiguous_mappers.push(m.clone());
                    }
                }
                _ => {
                    mapper_to_kernel.insert(m.clone(), d.name.clone());
                }
            }
        }
    }
    for m in &ambiguous_mappers {
        mapper_to_kernel.remove(m);
        warnings.push(format!(
            "{MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX} duplicate mapper name {m:?} \
             claimed by multiple devices; its mounts are not attributed"
        ));
    }
    let mut mounts_by_device: HashMap<String, Vec<&Volume>> = HashMap::new();
    for v in &mounts {
        if let Some(kernel) = kernel_name_for_source(&v.source, &mapper_to_kernel) {
            mounts_by_device.entry(kernel).or_default().push(v);
        }
    }

    // A block-device mount that cannot be attributed to a known
    // device (`/dev/root`, `/dev/disk/by-uuid/...`, mapper name
    // unreadable) must not read as "everything else unmounted":
    // mount knowledge is incomplete and mutations fail closed.
    {
        let known: std::collections::HashSet<&str> = devices
            .iter()
            .flat_map(|d| {
                std::iter::once(d.name.as_str()).chain(d.partitions.iter().map(|p| p.name.as_str()))
            })
            .collect();
        for v in &mounts {
            if v.is_pseudo() {
                continue;
            }
            let by_id = v
                .source
                .strip_prefix("/dev/disk/by-uuid/")
                .and_then(|u| uuids.iter().find(|(_, v)| v.as_str() == u))
                .or_else(|| {
                    v.source
                        .strip_prefix("/dev/disk/by-label/")
                        .and_then(|l| labels.iter().find(|(_, v)| v.as_str() == l))
                })
                .map(|(k, _)| k.clone());
            let attributed = kernel_name_for_source(&v.source, &mapper_to_kernel)
                .or(by_id)
                .is_some_and(|k| known.contains(k.as_str()));
            let block_like = v.source.starts_with("/dev/")
                && !matches!(
                    v.source.as_str(),
                    "/dev/null" | "/dev/zero" | "/dev/full" | "/dev/random" | "/dev/urandom"
                );
            if block_like && !attributed {
                warnings.push(format!(
                    "{MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX} mount {} from {} \
                     could not be attributed to a known device",
                    redact_path_secrets(&v.mount_point),
                    redact_mount_source(&v.source)
                ));
            }
        }
    }

    // Distinct mount points per device, kernel order preserved.
    let distinct_points = |ms: Option<&Vec<&Volume>>| -> Vec<String> {
        let mut pts: Vec<String> = Vec::new();
        if let Some(ms) = ms {
            for v in ms {
                if !pts.contains(&v.mount_point) {
                    pts.push(v.mount_point.clone());
                }
            }
        }
        pts
    };

    let mut disks: Vec<Disk> = Vec::new();
    for dev in devices {
        if dev.size_bytes == 0 {
            // Empty loop/ram slots are noise, but a zero-size
            // device carrying partitions or mounts is unknown
            // state, not noise.
            if !dev.partitions.is_empty() || mounts_by_device.contains_key(&dev.name) {
                warnings.push(format!(
                    "{MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX} device {} reports \
                     zero size but has partitions or mounts",
                    dev.name
                ));
            }
            continue;
        }
        let kind = classify_disk(&dev.name);
        let mut partitions: Vec<Partition> = dev
            .partitions
            .iter()
            .map(|rp| {
                let ms = mounts_by_device.get(&rp.name);
                Partition {
                    name: rp.name.clone(),
                    parent: dev.name.clone(),
                    number: partition_number(&rp.name),
                    size_bytes: rp.size_bytes,
                    start_sector: rp.start_sector,
                    // Topmost (last) mount describes the visible fs.
                    filesystem: ms.and_then(|m| m.last()).map(|v| v.filesystem.clone()),
                    label: labels.get(&rp.name).cloned(),
                    uuid: uuids.get(&rp.name).cloned(),
                    mount_points: distinct_points(ms),
                    usage: ms.and_then(|m| m.last()).and_then(|v| v.usage),
                    read_only: rp.read_only,
                }
            })
            .collect();
        partitions.sort_by_key(|p| p.number.unwrap_or(u32::MAX));

        let own = mounts_by_device.get(&dev.name);
        disks.push(Disk {
            name: dev.name.clone(),
            kind,
            model: dev.model,
            vendor: dev.vendor,
            mapper_name: dev.mapper_name,
            size_bytes: dev.size_bytes,
            removable: dev.removable,
            read_only: dev.read_only,
            rotational: dev.rotational,
            partitions,
            mount_points: distinct_points(own),
            filesystem: own.and_then(|m| m.last()).map(|v| v.filesystem.clone()),
            label: labels.get(&dev.name).cloned(),
            uuid: uuids.get(&dev.name).cloned(),
            usage: own.and_then(|m| m.last()).and_then(|v| v.usage),
            health: match dev.health_signals {
                Some(sig) if !sig.is_empty() => Health::Signals(sig),
                _ => Health::Unknown(
                    "no kernel health signals readable; SMART/NVMe health logs are not read".into(),
                ),
            },
        });
    }
    disks.sort_by(|a, b| {
        a.kind
            .rank()
            .cmp(&b.kind.rank())
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.name.cmp(&b.name))
    });

    DiskSnapshot {
        captured_at: now_unix_secs(),
        disks,
        volumes,
        shadowed_mount_points,
        note: String::new(),
        warnings,
    }
}

/// `/dev/sda1` -> `sda1`; `/dev/mapper/vg-lv` -> kernel `dm-N` via
/// the mapper map; anything else (overlay, tmpfs, network) -> None.
pub fn kernel_name_for_source(
    source: &str,
    mapper_to_kernel: &HashMap<String, String>,
) -> Option<String> {
    if let Some(rest) = source.strip_prefix("/dev/mapper/") {
        return mapper_to_kernel.get(rest).cloned();
    }
    let rest = source.strip_prefix("/dev/")?;
    if rest.contains('/') {
        return None;
    }
    Some(rest.to_string())
}

#[cfg(target_os = "linux")]
fn sample_linux() -> DiskSnapshot {
    // Mount knowledge must be complete or explicitly incomplete:
    // unreadable, byte-truncated (cap+1 probe), over the record
    // cap, or unparseable records all fail mutations closed
    // instead of reading as "unmounted". File-bind mounts are
    // kept here; assembly excludes them from display volumes but
    // retains them in device mount state.
    let mut incomplete_reasons: Vec<String> = Vec::new();
    let mounts =
        match read_bounded_text_checked(std::path::Path::new("/proc/mounts"), 4 * 1024 * 1024) {
            Some((text, truncated)) => {
                if truncated {
                    incomplete_reasons.push("/proc/mounts exceeds the 4 MiB read cap".into());
                }
                let (mounts, complete) = parse_proc_mounts_checked(&text);
                if !complete {
                    incomplete_reasons.push(format!(
                        "/proc/mounts has more than {MAX_MOUNT_RECORDS} records or \
                     records that could not be parsed"
                    ));
                }
                mounts
            }
            None => {
                incomplete_reasons.push("/proc/mounts is unreadable".into());
                Vec::new()
            }
        };
    let (labels, labels_truncated) = read_disk_by("label");
    let (uuids, uuids_truncated) = read_disk_by("uuid");
    if labels_truncated || uuids_truncated {
        incomplete_reasons.push(
            "/dev/disk/by-label or by-uuid listing was truncated, unreadable, or ambiguous".into(),
        );
    }

    let mut devices = Vec::new();
    let mut warnings = Vec::new();
    match std::fs::read_dir("/sys/block") {
        Ok(rd) => {
            let mut count = 0usize;
            for entry in rd {
                count += 1;
                if count > 8192 {
                    incomplete_reasons.push("/sys/block has more than 8192 entries".into());
                    break;
                }
                let entry = match entry {
                    Ok(e) => e,
                    Err(_) => {
                        incomplete_reasons.push("/sys/block enumeration hit a read error".into());
                        continue;
                    }
                };
                let name = entry.file_name().to_string_lossy().into_owned();
                if !clean_device_name(&name) {
                    incomplete_reasons.push(format!(
                        "/sys/block entry {name:?} is not a clean device name"
                    ));
                    continue;
                }
                let (device, mut reasons) = read_sysfs_device(&name);
                incomplete_reasons.append(&mut reasons);
                devices.push(device);
            }
        }
        Err(e) => {
            // Fall back to /proc/partitions: sizes and names only.
            warnings.push(format!(
                "/sys/block unreadable ({e}); using /proc/partitions"
            ));
            match read_bounded_text_checked(
                std::path::Path::new("/proc/partitions"),
                4 * 1024 * 1024,
            ) {
                Some((text, truncated)) => {
                    if truncated {
                        incomplete_reasons
                            .push("/proc/partitions exceeds the 4 MiB read cap".into());
                    }
                    devices = devices_from_proc_partitions(&parse_proc_partitions(&text));
                }
                None => incomplete_reasons.push("/proc/partitions is unreadable".into()),
            }
        }
    }

    let mut snap = assemble_snapshot(devices, mounts, &labels, &uuids, &|mp| statvfs_usage(mp));
    snap.warnings.extend(warnings);
    for reason in incomplete_reasons {
        snap.mark_mount_knowledge_incomplete(&reason);
    }
    if snap.disks.is_empty() {
        snap.note = "No block devices found under /sys/block.".into();
    }
    snap
}

/// Group a flat /proc/partitions list into disks + partitions.
pub fn devices_from_proc_partitions(parts: &[ProcPartition]) -> Vec<RawDevice> {
    let mut disks: Vec<RawDevice> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for p in parts {
        if parent_disk_name(&p.name).is_none() {
            index.insert(p.name.clone(), disks.len());
            disks.push(RawDevice {
                name: p.name.clone(),
                size_bytes: p.size_bytes,
                ..Default::default()
            });
        }
    }
    for p in parts {
        if let Some(parent) = parent_disk_name(&p.name) {
            if let Some(&i) = index.get(&parent) {
                disks[i].partitions.push(RawPartition {
                    name: p.name.clone(),
                    size_bytes: p.size_bytes,
                    start_sector: None,
                    read_only: false,
                });
            }
        }
    }
    disks
}

#[cfg(target_os = "linux")]
fn read_sysfs_device(name: &str) -> (RawDevice, Vec<String>) {
    let base = format!("/sys/block/{name}");
    let read =
        |rel: &str| read_bounded_text(std::path::Path::new(&format!("{base}/{rel}")), 64 * 1024);
    let mut incomplete: Vec<String> = Vec::new();
    let mut partitions = Vec::new();
    match std::fs::read_dir(&base) {
        Ok(rd) => {
            let mut seen = 0usize;
            for entry in rd {
                seen += 1;
                if seen > 8192 {
                    incomplete.push(format!(
                        "/sys/block/{name} has more than 8192 entries; partition list truncated"
                    ));
                    break;
                }
                let entry = match entry {
                    Ok(e) => e,
                    Err(_) => {
                        incomplete.push(format!("/sys/block/{name} enumeration hit a read error"));
                        continue;
                    }
                };
                let pname = entry.file_name().to_string_lossy().into_owned();
                if !clean_device_name(&pname) {
                    continue;
                }
                // Partition subdirs are named <disk><n> / <disk>p<n> and
                // contain a `partition` file; that file is the reliable
                // test (holders/slaves/power etc. do not have one).
                let pbase = format!("{base}/{pname}");
                if !std::path::Path::new(&format!("{pbase}/partition")).exists() {
                    continue;
                }
                if parent_disk_name(&pname).as_deref() != Some(name) {
                    incomplete.push(format!(
                        "partition {pname} under /sys/block/{name} does not belong to that disk"
                    ));
                    continue;
                }
                let pread = |rel: &str| {
                    read_bounded_text(std::path::Path::new(&format!("{pbase}/{rel}")), 64 * 1024)
                };
                let size_bytes = pread("size").and_then(|s| parse_sysfs_sectors(&s));
                let start_sector = pread("start").and_then(|s| s.trim().parse().ok());
                let read_only = pread("ro").and_then(|s| parse_sysfs_bool(&s));
                if size_bytes.is_none() || start_sector.is_none() || read_only.is_none() {
                    incomplete.push(format!(
                        "partition {pname} size/start/read-only state unreadable"
                    ));
                }
                partitions.push(RawPartition {
                    name: pname,
                    size_bytes: size_bytes.unwrap_or(0),
                    start_sector,
                    read_only: read_only.unwrap_or(true),
                });
            }
        }
        Err(_) => incomplete.push(format!("/sys/block/{name} is unreadable")),
    }
    let size_bytes = read("size").and_then(|s| parse_sysfs_sectors(&s));
    let removable = read("removable").and_then(|s| parse_sysfs_bool(&s));
    let read_only = read("ro").and_then(|s| parse_sysfs_bool(&s));
    if size_bytes.is_none() || removable.is_none() || read_only.is_none() {
        incomplete.push(format!(
            "device {name} size/removable/read-only state unreadable"
        ));
    }
    (
        RawDevice {
            name: name.to_string(),
            size_bytes: size_bytes.unwrap_or(0),
            model: read("device/model").and_then(|s| clean_sysfs_string(&s)),
            vendor: read("device/vendor").and_then(|s| clean_sysfs_string(&s)),
            mapper_name: read("dm/name")
                .and_then(|s| clean_sysfs_string(&s))
                .filter(|s| clean_mapper_name(s)),
            removable: removable.unwrap_or(false),
            read_only: read_only.unwrap_or(true),
            rotational: read("queue/rotational").and_then(|s| parse_sysfs_bool(&s)),
            health_signals: Some(read_health_signals(name, &read)),
            partitions,
        },
        incomplete,
    )
}

/// Kernel health signals for one block device: SCSI `device/state`,
/// NVMe controller state/firmware/transport from
/// `/sys/class/nvme/nvme<N>/`, and block-layer I/O counters.
/// Read-only sysfs; missing files simply leave fields `None`.
#[cfg(target_os = "linux")]
fn read_health_signals(name: &str, read: &dyn Fn(&str) -> Option<String>) -> HealthSignals {
    let mut state = read("device/state").and_then(|s| clean_sysfs_string(&s));
    let mut firmware = None;
    let mut transport = None;
    // nvme0n1 -> controller nvme0 (namespaces share the controller).
    if let Some(ctrl) = nvme_controller_name(name) {
        let cread = |rel: &str| {
            read_bounded_text(
                std::path::Path::new(&format!("/sys/class/nvme/{ctrl}/{rel}")),
                64 * 1024,
            )
            .and_then(|s| clean_sysfs_string(&s))
        };
        if state.is_none() {
            state = cread("state");
        }
        firmware = cread("firmware_rev");
        transport = cread("transport");
    }
    health_signals_from_parts(state, firmware, transport, read("stat").as_deref())
}

/// `nvme0n1` -> `nvme0`; anything else -> `None`.
pub fn nvme_controller_name(name: &str) -> Option<String> {
    let rest = name.strip_prefix("nvme")?;
    let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 || !rest[digits..].starts_with('n') {
        return None;
    }
    Some(format!("nvme{}", &rest[..digits]))
}

/// Reverse map kernel name -> label/uuid from /dev/disk/by-<kind>
/// symlinks (targets look like `../../sda1`).
#[cfg(target_os = "linux")]
fn read_disk_by(kind: &str) -> (HashMap<String, String>, bool) {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut poisoned: Vec<String> = Vec::new();
    let mut incomplete = false;
    let dir = format!("/dev/disk/by-{kind}");
    match std::fs::read_dir(&dir) {
        Ok(rd) => {
            let mut count = 0usize;
            for entry in rd {
                count += 1;
                if count > 8192 {
                    incomplete = true;
                    break;
                }
                let entry = match entry {
                    Ok(e) => e,
                    Err(_) => {
                        incomplete = true;
                        continue;
                    }
                };
                let raw_name = entry.file_name();
                let lossy = raw_name.to_string_lossy();
                let value = sanitize_untrusted(&lossy, 256);
                if value != lossy.as_ref() {
                    // Sanitisation altered identity: absence of
                    // the true label/uuid is unknown, not clean.
                    incomplete = true;
                }
                if value.is_empty() {
                    incomplete = true;
                    continue;
                }
                match std::fs::read_link(entry.path()) {
                    Ok(target) => {
                        // Only canonical spellings mint identity:
                        // `../../sda1` or `/dev/sda1`, never an
                        // arbitrary path whose tail looks like a
                        // kernel name.
                        let text = target.to_string_lossy();
                        let kernel = text
                            .strip_prefix("../../")
                            .or_else(|| text.strip_prefix("/dev/"))
                            .filter(|k| clean_device_name(k));
                        match kernel {
                            Some(kernel) => {
                                let kernel = kernel.to_string();
                                match map.get(&kernel) {
                                    Some(existing) if existing != &value => {
                                        // Duplicate claim: poison
                                        // rather than first-wins.
                                        map.remove(&kernel);
                                        if !poisoned.contains(&kernel) {
                                            poisoned.push(kernel);
                                        }
                                        incomplete = true;
                                    }
                                    Some(_) => {}
                                    None => {
                                        if poisoned.contains(&kernel) {
                                            incomplete = true;
                                        } else {
                                            map.insert(kernel, value);
                                        }
                                    }
                                }
                            }
                            None => incomplete = true,
                        }
                    }
                    Err(_) => incomplete = true,
                }
            }
        }
        Err(_) => incomplete = true,
    }
    if map.is_empty() {
        // An absent/empty by-label (or by-uuid) listing is
        // unknown identity, never proof of "no labels".
        incomplete = true;
    }
    (map, incomplete)
}

/// Usage of a mounted path via statvfs(2). Linux only; other
/// platforms return `None` until their enumerators land.
pub fn statvfs_usage(path: &str) -> Option<Usage> {
    #[cfg(target_os = "linux")]
    {
        statvfs_linux(path)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

#[cfg(target_os = "linux")]
fn statvfs_linux(path: &str) -> Option<Usage> {
    use std::ffi::CString;
    // glibc/musl `struct statvfs` begins with unsigned-long fields:
    // f_bsize, f_frsize, f_blocks, f_bfree, f_bavail, f_files, ...
    // Only those first five are read; the buffer is oversized so
    // either libc's full struct fits.
    #[repr(C)]
    struct Statvfs {
        fields: [u64; 16],
    }
    extern "C" {
        fn statvfs(path: *const std::os::raw::c_char, buf: *mut Statvfs) -> i32;
    }
    let cpath = CString::new(path).ok()?;
    let mut buf = Statvfs { fields: [0; 16] };
    let rc = unsafe { statvfs(cpath.as_ptr(), &mut buf) };
    if rc != 0 {
        return None;
    }
    let frsize = if buf.fields[1] > 0 {
        buf.fields[1]
    } else {
        buf.fields[0]
    };
    if frsize == 0 {
        return None;
    }
    Some(Usage {
        total_bytes: buf.fields[2].saturating_mul(frsize),
        free_bytes: buf.fields[3].saturating_mul(frsize),
        available_bytes: buf.fields[4].saturating_mul(frsize),
    })
}

// ---------- formatting + partition map ----------

/// Binary units, labelled honestly (GiB, not GB).
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    // Rounding must not mint "1024 KiB": promote instead.
    if v >= 1023.5 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// One slice of the graphical partition map.
#[derive(Clone, Debug, PartialEq)]
pub struct MapSegment {
    /// Partition name, or `None` for unallocated space.
    pub partition: Option<String>,
    pub label: String,
    pub size_bytes: u64,
    /// Fraction of the disk width, 0.0..=1.0. Tiny partitions keep
    /// a minimum visible sliver; fractions are renormalised.
    pub fraction: f32,
}

pub fn partition_map(disk: &Disk) -> Vec<MapSegment> {
    if disk.size_bytes == 0 {
        return Vec::new();
    }
    let mut segs: Vec<MapSegment> = disk
        .partitions
        .iter()
        .map(|p| MapSegment {
            partition: Some(p.name.clone()),
            label: p.display_name(),
            size_bytes: p.size_bytes,
            fraction: (p.size_bytes as f64 / disk.size_bytes as f64) as f32,
        })
        .collect();
    let unalloc = disk.unallocated_bytes();
    // Only draw unallocated when it is more than alignment noise,
    // or when there are no partitions at all.
    if unalloc > 4 * 1024 * 1024 || segs.is_empty() {
        segs.push(MapSegment {
            partition: None,
            label: if segs.is_empty() && disk.filesystem.is_some() {
                format!(
                    "Whole-device filesystem ({})",
                    disk.filesystem.as_deref().unwrap_or("")
                )
            } else {
                "Unallocated".into()
            },
            size_bytes: unalloc.max(
                disk.size_bytes.saturating_sub(
                    disk.partitions
                        .iter()
                        .fold(0u64, |a, p| a.saturating_add(p.size_bytes)),
                ),
            ),
            fraction: (unalloc as f64 / disk.size_bytes as f64) as f32,
        });
    }
    // Minimum visible sliver, then renormalise to sum to 1.
    for s in &mut segs {
        s.fraction = s.fraction.max(0.012);
    }
    let total: f32 = segs.iter().map(|s| s.fraction).sum();
    if total > 0.0 {
        for s in &mut segs {
            s.fraction /= total;
        }
    }
    segs
}

// ---------- actions, permissions, audit ----------

/// Master switch for destructive execution. While this is `false`
/// (the shipped default), format/partition/delete/resize can be
/// described, planned and confirmation-checked, but never run.
/// Flipping it is a deliberate future decision that must land with
/// real platform implementations and tests on sacrificial media.
pub const DESTRUCTIVE_ACTIONS_ENABLED: bool = false;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    Refresh,
    Mount,
    Unmount,
    CheckFilesystem,
    ChangeLabel,
    Format,
    CreatePartition,
    DeletePartition,
    ResizePartition,
}

impl ActionKind {
    pub fn label(self) -> &'static str {
        match self {
            ActionKind::Refresh => "Refresh",
            ActionKind::Mount => "Mount",
            ActionKind::Unmount => "Unmount",
            ActionKind::CheckFilesystem => "Check filesystem",
            ActionKind::ChangeLabel => "Change label",
            ActionKind::Format => "Format",
            ActionKind::CreatePartition => "Create partition",
            ActionKind::DeletePartition => "Delete partition",
            ActionKind::ResizePartition => "Resize partition",
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            ActionKind::Refresh => "refresh",
            ActionKind::Mount => "mount",
            ActionKind::Unmount => "unmount",
            ActionKind::CheckFilesystem => "check_filesystem",
            ActionKind::ChangeLabel => "change_label",
            ActionKind::Format => "format",
            ActionKind::CreatePartition => "create_partition",
            ActionKind::DeletePartition => "delete_partition",
            ActionKind::ResizePartition => "resize_partition",
        }
    }
    pub fn risk(self) -> Risk {
        match self {
            ActionKind::Refresh => Risk::ReadOnly,
            ActionKind::Mount | ActionKind::Unmount => Risk::Safe,
            ActionKind::CheckFilesystem | ActionKind::ChangeLabel => Risk::Caution,
            ActionKind::Format
            | ActionKind::CreatePartition
            | ActionKind::DeletePartition
            | ActionKind::ResizePartition => Risk::Destructive,
        }
    }
    pub fn is_destructive(self) -> bool {
        self.risk() == Risk::Destructive
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    ReadOnly,
    /// Reversible, no data loss (mount/unmount).
    Safe,
    /// Writes metadata; needs care but is not data-destroying.
    Caution,
    /// Destroys data on the target. Always gated.
    Destructive,
}

impl Risk {
    pub fn label(self) -> &'static str {
        match self {
            Risk::ReadOnly => "Read-only",
            Risk::Safe => "Safe",
            Risk::Caution => "Caution",
            Risk::Destructive => "DANGEROUS - destroys data",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Permission {
    Allowed,
    /// Allowed after an explicit confirmation step.
    RequiresConfirmation,
    /// Refused for this target (system mount, read-only, ...).
    Denied(String),
    /// Described for honesty, but not implemented / disabled.
    NotImplemented(String),
}

impl Permission {
    pub fn is_runnable(&self) -> bool {
        matches!(self, Permission::Allowed | Permission::RequiresConfirmation)
    }
    pub fn label(&self) -> String {
        match self {
            Permission::Allowed => "Allowed".into(),
            Permission::RequiresConfirmation => "Requires confirmation".into(),
            Permission::Denied(why) => format!("Denied: {why}"),
            Permission::NotImplemented(why) => format!("Not implemented: {why}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionDescriptor {
    pub kind: ActionKind,
    pub target_id: String,
    pub risk: Risk,
    pub permission: Permission,
    /// Destructive actions require typing the exact target name.
    pub requires_typed_confirmation: bool,
    pub explanation: String,
}

fn destructive_descriptor(
    kind: ActionKind,
    target_id: &str,
    blocked: Option<String>,
) -> ActionDescriptor {
    let permission = match blocked {
        Some(why) => Permission::Denied(why),
        None => Permission::NotImplemented(
            "destructive actions are disabled by default in Crabby Disk Management".into(),
        ),
    };
    ActionDescriptor {
        kind,
        target_id: target_id.to_string(),
        risk: kind.risk(),
        permission,
        requires_typed_confirmation: true,
        explanation: format!(
            "{} {} would permanently destroy data. It is gated behind a typed \
             confirmation and is not executed by this build.",
            kind.label(),
            target_id
        ),
    }
}

/// Every action that could apply to a partition, with permissions
/// evaluated against its current state.
pub fn actions_for_partition(disk: &Disk, part: &Partition) -> Vec<ActionDescriptor> {
    let mut out = Vec::new();
    // A sibling of a system mount (ESP/recovery beside `/`) is
    // part of the running system disk: mount/check/relabel and
    // destructive actions are denied, not just for the partition
    // that itself holds the system mount.
    // Narrowed: a plain data partition beside `/` stays usable;
    // a boot-like sibling (vfat/ESP/recovery-labelled) does not.
    let boot_like = part
        .filesystem
        .as_deref()
        .is_some_and(|f| matches!(f, "vfat" | "fat" | "fat32" | "efi"))
        || part.label.as_deref().is_some_and(|l| {
            let l = l.to_ascii_lowercase();
            ["efi", "boot", "recovery", "system reserved", "esp"]
                .iter()
                .any(|k| l.contains(k))
        });
    let disk_system = disk.has_system_mount() && boot_like;
    // Mount / unmount: the only runnable mutations.
    if part.is_mounted() {
        let distinct: std::collections::HashSet<&String> = part.mount_points.iter().collect();
        let perm = if part.has_system_mount() {
            Permission::Denied(format!(
                "{} is a system mount and must stay mounted",
                display_mounts(&part.mount_points)
            ))
        } else if distinct.len() > 1 {
            // udisksctl unmount -b names a device, not a mount
            // point: with several mounts it cannot say which one
            // the user meant, so refuse rather than guess.
            Permission::Denied(format!(
                "{} is mounted at {} places ({}); unmount cannot name one mount point",
                part.name,
                distinct.len(),
                display_mounts(&part.mount_points)
            ))
        } else {
            Permission::RequiresConfirmation
        };
        out.push(ActionDescriptor {
            kind: ActionKind::Unmount,
            target_id: part.name.clone(),
            risk: Risk::Safe,
            permission: perm,
            requires_typed_confirmation: false,
            explanation: format!(
                "Unmount {} from {} via udisksctl (polkit decides). Open files will block it.",
                part.device_path(),
                display_mounts(&part.mount_points)
            ),
        });
    } else {
        let perm = if disk_system {
            Permission::Denied(format!(
                "{} is on a disk holding a system mount; its partitions are not mounted from here",
                part.name
            ))
        } else {
            Permission::RequiresConfirmation
        };
        out.push(ActionDescriptor {
            kind: ActionKind::Mount,
            target_id: part.name.clone(),
            risk: Risk::Safe,
            permission: perm,
            requires_typed_confirmation: false,
            explanation: format!(
                "Mount {} via udisksctl (polkit decides, mount point chosen by udisks).",
                part.device_path()
            ),
        });
    }
    out.push(ActionDescriptor {
        kind: ActionKind::CheckFilesystem,
        target_id: part.name.clone(),
        risk: Risk::Caution,
        permission: if disk_system {
            Permission::Denied(format!(
                "{} is on a disk holding a system mount; it is not checked from here",
                part.name
            ))
        } else if part.is_mounted() {
            Permission::Denied(format!(
                "{} is mounted; unmount it before a filesystem check",
                part.name
            ))
        } else {
            Permission::RequiresConfirmation
        },
        requires_typed_confirmation: false,
        explanation: format!(
            "Read-only filesystem consistency check of {} via UDisks2 Check (polkit decides). Repair is never run automatically.",
            part.device_path()
        ),
    });
    out.push(ActionDescriptor {
        kind: ActionKind::ChangeLabel,
        target_id: part.name.clone(),
        risk: Risk::Caution,
        permission: if disk_system {
            Permission::Denied(format!(
                "{} is on a disk holding a system mount; its label is not renamed from here",
                part.name
            ))
        } else if disk.read_only || part.read_only {
            Permission::Denied(format!("{} is read-only", part.name))
        } else if part.is_mounted() {
            // Several filesystems refuse/corrupt on online label
            // change; UDisks would surface that inconsistently.
            Permission::Denied(format!(
                "{} is mounted ({}); unmount it before renaming its label",
                part.name,
                display_mounts(&part.mount_points)
            ))
        } else if part.has_system_mount() {
            Permission::Denied(format!(
                "{} holds a system mount ({}); its label is not renamed from here",
                part.name,
                display_mounts(&part.mount_points)
            ))
        } else if label_limit_bytes(part.filesystem.as_deref()).is_none() {
            // Without a known filesystem the label rules (length,
            // illegal characters) cannot be checked; fail closed.
            Permission::Denied(format!(
                "filesystem of {} is unknown; label rules cannot be verified",
                part.name
            ))
        } else {
            Permission::RequiresConfirmation
        },
        requires_typed_confirmation: false,
        explanation: format!(
            "Rename the filesystem label of {} via UDisks2 SetLabel (polkit decides).",
            part.device_path()
        ),
    });
    let blocked = if disk_system {
        Some(format!("{} is on a disk holding a system mount", part.name))
    } else if part.has_system_mount() {
        Some(format!(
            "{} holds a system mount ({})",
            part.name,
            display_mounts(&part.mount_points)
        ))
    } else if part.is_mounted() {
        // A mounted data partition is not a destructive target:
        // flipping DESTRUCTIVE_ACTIONS_ENABLED must not make
        // format/delete/resize of a live filesystem merely
        // confirmation-gated.
        Some(format!(
            "{} is mounted ({}); unmount it before any destructive action",
            part.name,
            display_mounts(&part.mount_points)
        ))
    } else if disk.read_only || part.read_only {
        Some(format!("{} is read-only", part.name))
    } else {
        None
    };
    for kind in [
        ActionKind::Format,
        ActionKind::DeletePartition,
        ActionKind::ResizePartition,
    ] {
        out.push(destructive_descriptor(kind, &part.name, blocked.clone()));
    }
    out
}

/// Actions for a whole disk (also used for partition-less devices
/// such as device-mapper volumes).
pub fn actions_for_disk(disk: &Disk) -> Vec<ActionDescriptor> {
    let mut out = Vec::new();
    if disk.partitions.is_empty() {
        // Whole-device filesystem: mount/unmount like a partition.
        let pseudo = Partition {
            name: disk.name.clone(),
            parent: disk.name.clone(),
            size_bytes: disk.size_bytes,
            filesystem: disk.filesystem.clone(),
            mount_points: disk.mount_points.clone(),
            usage: disk.usage,
            read_only: disk.read_only,
            ..Default::default()
        };
        out.extend(actions_for_partition(disk, &pseudo));
        return out;
    }
    let blocked = if disk.has_system_mount() {
        Some(format!(
            "{} holds a system mount and cannot be repartitioned",
            disk.name
        ))
    } else if disk.is_mounted() {
        Some(format!(
            "{} has mounted filesystems; unmount them before repartitioning",
            disk.name
        ))
    } else if disk.read_only {
        Some(format!("{} is read-only", disk.name))
    } else {
        None
    };
    out.push(destructive_descriptor(
        ActionKind::CreatePartition,
        &disk.name,
        blocked.clone(),
    ));
    out.push(destructive_descriptor(
        ActionKind::Format,
        &disk.name,
        blocked,
    ));
    out
}

/// Actions for a mounted volume (by mount point).
pub fn actions_for_volume(volume: &Volume) -> Vec<ActionDescriptor> {
    let perm = if volume.is_system() {
        Permission::Denied(format!(
            "{} is a system mount and must stay mounted",
            escape_mount_display(&redact_path_secrets(&volume.mount_point))
        ))
    } else if !clean_block_source(&volume.source) {
        Permission::Denied(format!(
            "{} is not a plain block-device mount (source {})",
            escape_mount_display(&redact_path_secrets(&volume.mount_point)),
            escape_mount_display(&redact_mount_source(&volume.source))
        ))
    } else {
        Permission::RequiresConfirmation
    };
    vec![ActionDescriptor {
        kind: ActionKind::Unmount,
        target_id: volume.mount_point.clone(),
        risk: Risk::Safe,
        permission: perm,
        requires_typed_confirmation: false,
        explanation: format!(
            "Unmount {} ({}) via udisksctl (polkit decides).",
            escape_mount_display(&redact_path_secrets(&volume.mount_point)),
            escape_mount_display(&redact_mount_source(&volume.source))
        ),
    }]
}

#[derive(Clone, Debug, PartialEq)]
pub struct ActionRequest {
    pub kind: ActionKind,
    pub target_id: String,
    /// Exact target name typed by the user (destructive actions).
    pub typed_confirmation: Option<String>,
    /// Confirmation dialog was accepted (safe/caution actions).
    pub confirmed: bool,
    /// Plan only; never execute. Always honoured.
    pub dry_run: bool,
    /// Who is asking: "gui", "cli", or an agent identifier.
    pub actor: String,
    /// Proposed label for ChangeLabel; validated at plan time
    /// against the filesystem's real limits.
    pub new_label: Option<String>,
    /// Identity captured when the user/agent confirmed (from
    /// `ActionPlan::identity` or `capture_target_identity`).
    /// When set, execution refuses if the current snapshot no
    /// longer matches it — a confirmation never carries over a
    /// refresh onto a swapped device.
    pub expected_identity: Option<TargetIdentity>,
}

impl ActionRequest {
    pub fn new(kind: ActionKind, target_id: &str, actor: &str) -> Self {
        Self {
            kind,
            target_id: target_id.to_string(),
            typed_confirmation: None,
            confirmed: false,
            dry_run: false,
            actor: actor.to_string(),
            new_label: None,
            expected_identity: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionError {
    UnknownTarget(String),
    Denied(String),
    ConfirmationRequired(String),
    TypedConfirmationMismatch { expected: String },
    NotImplemented(String),
    ExecutionFailed(String),
}

impl std::fmt::Display for ActionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActionError::UnknownTarget(id) => write!(f, "unknown disk/partition/volume: {id}"),
            ActionError::Denied(why) => write!(f, "denied: {why}"),
            ActionError::ConfirmationRequired(what) => {
                write!(f, "confirmation required: {what}")
            }
            ActionError::TypedConfirmationMismatch { expected } => {
                write!(f, "typed confirmation must exactly match {expected:?}")
            }
            ActionError::NotImplemented(why) => write!(f, "not implemented: {why}"),
            ActionError::ExecutionFailed(why) => write!(f, "execution failed: {why}"),
        }
    }
}
impl std::error::Error for ActionError {}

/// A concrete, inspectable plan. Agents and the GUI show this before
/// anything runs; `argv` is empty for actions with no command.
#[derive(Clone, Debug, PartialEq)]
pub struct ActionPlan {
    pub descriptor: ActionDescriptor,
    pub argv: Vec<String>,
    pub summary: String,
    pub transport: PlanTransport,
    /// Target identity at plan time; pass it back as
    /// `ActionRequest::expected_identity` on execute so the
    /// confirmation is bound to this exact device/state.
    pub identity: Option<TargetIdentity>,
}
/// How a planned action actually runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanTransport {
    /// External command argv (udisksctl mount/unmount).
    Argv,
    /// UDisks2 `Filesystem.SetLabel` on the system bus (polkit
    /// decides), with the exact object path and label.
    UdisksSetLabel { object_path: String, label: String },
    /// UDisks2 `Filesystem.Check` (read-only consistency check;
    /// polkit decides). Never Repair: fixing is a separate,
    /// explicitly destructive-adjacent decision.
    UdisksCheck { object_path: String },
}

/// UDisks2 block-device object path for a kernel device name:
/// `/org/freedesktop/UDisks2/block_devices/<escaped>` where
/// every non-alphanumeric byte is `_XX` hex (dm-0 -> dm_2d0).
/// Refuses names that could escape the block_devices subtree.
pub fn udisks_block_object_path(device_name: &str) -> Option<String> {
    if device_name.is_empty()
        || device_name.len() > 128
        || !device_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || device_name.starts_with('.')
        || device_name.contains("..")
    {
        return None;
    }
    let mut out = String::from("/org/freedesktop/UDisks2/block_devices/");
    for b in device_name.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b as char);
        } else {
            out.push_str(&format!("_{b:02x}"));
        }
    }
    Some(out)
}

/// Byte limit for a filesystem label, or `None` when the
/// filesystem is unknown/unrecognised — then label rules cannot
/// be verified and a label change must be refused, not guessed.
pub fn label_limit_bytes(filesystem: Option<&str>) -> Option<usize> {
    match filesystem.map(|f| f.to_ascii_lowercase()).as_deref() {
        Some("vfat" | "fat" | "fat12" | "fat16" | "fat32") => Some(11),
        // exFAT volume labels hold 11 UTF-16 code units.
        Some("exfat") => Some(11),
        Some("ext2" | "ext3" | "ext4") => Some(16),
        Some("xfs") => Some(12),
        Some("ntfs") => Some(32),
        Some("btrfs") => Some(256),
        Some("f2fs") => Some(512),
        Some("jfs" | "reiserfs") => Some(16),
        Some("nilfs2") => Some(80),
        _ => None,
    }
}

fn is_fat_or_ntfs(filesystem: Option<&str>) -> bool {
    matches!(
        filesystem.map(|f| f.to_ascii_lowercase()).as_deref(),
        Some("vfat" | "fat" | "fat12" | "fat16" | "fat32" | "exfat" | "ntfs")
    )
}

/// Validate a proposed filesystem label against the target
/// filesystem's real limits. Returns the trimmed label. Unknown
/// filesystems are refused: their rules cannot be verified.
pub fn validate_label(filesystem: Option<&str>, label: &str) -> Result<String, String> {
    let Some(max_bytes) = label_limit_bytes(filesystem) else {
        return Err(format!(
            "filesystem {} is unknown; refusing to change its label \
             without verified label rules",
            filesystem.unwrap_or("(unknown)")
        ));
    };
    let label = label.trim();
    if label.is_empty() {
        return Err("label must not be empty".into());
    }
    if label == "." || label == ".." {
        return Err("label must not be \".\" or \"..\"".into());
    }
    if label.starts_with('-') {
        // Option-shaped labels are refused everywhere: some tool
        // in the chain will eventually parse one as a flag.
        return Err("label must not start with '-'".into());
    }
    if label
        .chars()
        .any(|c| c.is_control() || c == '/' || c == '\\' || is_format_spoof(c))
    {
        return Err("label contains control, format, or path characters".into());
    }
    if is_fat_or_ntfs(filesystem) {
        if let Some(c) = label
            .chars()
            .find(|c| matches!(c, '*' | '?' | '<' | '>' | '|' | ':' | '"'))
        {
            return Err(format!("label contains {c:?}, illegal in FAT/NTFS labels"));
        }
        if label.ends_with('.') {
            return Err("FAT/NTFS labels must not end with '.'".into());
        }
        // Windows reserved device names, with or without an
        // extension ("CON", "con.txt", "LPT1" ...).
        let stem = label.split('.').next().unwrap_or(label);
        let upper = stem.to_ascii_uppercase();
        let reserved = matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (upper.len() == 4
                && (upper.starts_with("COM") || upper.starts_with("LPT"))
                && upper.as_bytes()[3].is_ascii_digit());
        if reserved {
            return Err(format!("{stem:?} is a reserved device name"));
        }
    }
    // exFAT/NTFS limits are UTF-16 code units, not bytes:
    // a valid non-ASCII label must not be refused for its
    // UTF-8 length.
    let utf16_fs = matches!(
        filesystem.map(|f| f.to_ascii_lowercase()).as_deref(),
        Some("exfat" | "ntfs")
    );
    let measured = if utf16_fs {
        label.encode_utf16().count()
    } else {
        label.len()
    };
    if measured > max_bytes {
        return Err(format!(
            "label is {measured} {}; {} allows at most {max_bytes}",
            if utf16_fs {
                "UTF-16 code units"
            } else {
                "bytes"
            },
            filesystem.unwrap_or("this filesystem")
        ));
    }
    Ok(label.to_string())
}

/// Classify a UDisks2 Filesystem reply by its exact expected
/// shape: `Check` returns exactly one Bool, `SetLabel` returns
/// nothing. Anything else is a failure, never a success — a
/// reply we cannot interpret proves nothing about the device.
#[cfg(unix)]
fn udisks_reply_outcome(
    method: &str,
    label: Option<&str>,
    reply: &[platform::dbus::Value],
) -> Result<String, ActionError> {
    use platform::dbus::Value as V;
    match (method, reply) {
        ("Check", [V::Bool(true)]) => {
            Ok("Filesystem check passed (UDisks2 Check: consistent)".into())
        }
        ("Check", [V::Bool(false)]) => Err(ActionError::ExecutionFailed(
            "filesystem check reported inconsistencies (UDisks2 Check returned false); \
             repair is not run automatically"
                .into(),
        )),
        ("SetLabel", []) => Ok(format!(
            "Label set to {:?} via UDisks2",
            label.unwrap_or_default()
        )),
        _ => Err(ActionError::ExecutionFailed(format!(
            "UDisks2 {method} returned an unexpected reply shape ({} value(s)); \
             treating it as failure",
            reply.len()
        ))),
    }
}

#[cfg(unix)]
fn run_udisks_filesystem_call(
    object_path: &str,
    method: &str,
    label: Option<&str>,
) -> Result<String, ActionError> {
    use platform::dbus::Value as V;
    use std::time::Duration;
    // Always the default system bus address. The
    // DBUS_SYSTEM_BUS_ADDRESS environment override is ignored on
    // purpose: an inherited environment must not be able to
    // redirect privileged filesystem calls to a fake bus that
    // answers "success".
    let addresses = vec![platform::dbus_client::BusAddress::UnixPath(
        "/run/dbus/system_bus_socket".into(),
    )];
    let mut conn = platform::dbus_client::Connection::connect_any(&addresses).map_err(|e| {
        ActionError::ExecutionFailed(format!(
            "no system bus for UDisks2 ({e}); is dbus/udisks2 installed?"
        ))
    })?;
    let options = V::dict("s", "v", Vec::new());
    let args: Vec<V> = match label {
        Some(label) => vec![V::String(label.to_string()), options],
        None => vec![options],
    };
    // Check can take minutes on large filesystems; SetLabel is
    // quick but may wait on polkit auth.
    let timeout = if method == "Check" {
        Duration::from_secs(1800)
    } else {
        Duration::from_secs(120)
    };
    let reply = conn
        .call_timeout(
            Some("org.freedesktop.UDisks2"),
            object_path,
            Some("org.freedesktop.UDisks2.Filesystem"),
            method,
            &args,
            timeout,
        )
        .map_err(|e| ActionError::ExecutionFailed(format!("UDisks2 {method} failed: {e}")))?;
    udisks_reply_outcome(method, label, &reply)
}

#[cfg(not(unix))]
fn run_udisks_filesystem_call(
    _object_path: &str,
    method: &str,
    _label: Option<&str>,
) -> Result<String, ActionError> {
    Err(ActionError::NotImplemented(format!(
        "UDisks2 {method} is Linux-only in this build"
    )))
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub seq: u64,
    pub unix_time: u64,
    pub actor: String,
    pub action: String,
    pub target_id: String,
    pub outcome: String,
    pub detail: String,
}

/// Append-only in-memory audit log. Every plan/execute attempt,
/// including refusals, is recorded.
#[derive(Clone, Debug, Default)]
pub struct AuditLog {
    entries: Vec<AuditEntry>,
    dropped: u64,
    next_seq: u64,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn record(
        &mut self,
        actor: &str,
        action: &str,
        target_id: &str,
        outcome: &str,
        detail: &str,
    ) -> &AuditEntry {
        let seq = self.next_seq.saturating_add(1);
        self.next_seq = seq;
        let unix_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.entries.push(AuditEntry {
            seq,
            unix_time,
            actor: cap_audit_field(actor),
            action: cap_audit_field(action),
            target_id: cap_audit_field(target_id),
            outcome: cap_audit_field(outcome),
            detail: cap_audit_field(detail),
        });
        while self.entries.len() > AUDIT_CAP {
            // Evict oldest "planned" first: a flood of plans
            // must not erase executed/refused records.
            let idx = self
                .entries
                .iter()
                .position(|e| e.outcome == "planned")
                .unwrap_or(0);
            self.entries.remove(idx);
            self.dropped = self.dropped.saturating_add(1);
        }
        self.entries.last().unwrap()
    }
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }
    /// Older entries dropped by the retention cap (seq stays monotonic).
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .entries
            .iter()
            .map(|e| {
                format!(
                    "{{\"seq\":{},\"unix_time\":{},\"actor\":{},\"action\":{},\"target\":{},\"outcome\":{},\"detail\":{}}}",
                    e.seq,
                    e.unix_time,
                    json_str(&e.actor),
                    json_str(&e.action),
                    json_str(&e.target_id),
                    json_str(&e.outcome),
                    json_str(&e.detail),
                )
            })
            .collect();
        // Object, not a bare array: the dropped count is part of
        // the audit record, so a truncated log cannot masquerade
        // as a complete one.
        format!(
            "{{\"dropped\":{},\"entries\":[{}]}}",
            self.dropped,
            items.join(",")
        )
    }
}

/// Identity of a confirmed target, captured from the snapshot the
/// user/agent confirmed against. Kernel names are reused on
/// hotplug (`sdb1` removed, a different stick inserted as `sdb1`),
/// so a name alone must never carry a confirmation to execution:
/// `execute` re-samples immediately before running and refuses if
/// any identity field drifted. Usage/health counters are excluded
/// (they change legitimately); size/model/label/UUID/mount state
/// are not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetIdentity {
    pub target_id: String,
    /// "disk" | "partition" | "volume"
    pub target_kind: &'static str,
    pub parent: Option<String>,
    pub size_bytes: u64,
    pub model: Option<String>,
    pub vendor: Option<String>,
    pub mapper_name: Option<String>,
    pub removable: Option<bool>,
    pub read_only: bool,
    pub number: Option<u32>,
    pub start_sector: Option<u64>,
    pub filesystem: Option<String>,
    pub label: Option<String>,
    pub uuid: Option<String>,
    /// Sorted mount points at confirmation time.
    pub mount_points: Vec<String>,
    /// Volume mount source (volumes only).
    pub source: Option<String>,
    /// Partition layout fingerprint (disks only): one
    /// length-prefixed-field entry per partition, sorted. Fields
    /// are length-prefixed so values containing the separator
    /// (a label `a:b` vs label `a` + uuid `b:...`) can never
    /// collide into the same fingerprint. A repartitioned or
    /// relabelled disk under the same kernel name is a different
    /// target.
    pub layout: Vec<String>,
    /// Parent disk size + layout fingerprint (partitions and
    /// partition-backed volumes): a cloned partition on a
    /// larger/differently-laid-out disk is a different target.
    pub parent_size_bytes: Option<u64>,
    pub parent_layout: Vec<String>,
}

fn sorted_mounts(m: &[String]) -> Vec<String> {
    let mut v = m.to_vec();
    v.sort();
    v.dedup();
    v
}

/// Length-prefixed field encoding for fingerprints: `len:value`,
/// with `None` as `-` (distinct from `Some("")` = `0:`).
fn lp_field(v: Option<&str>) -> String {
    match v {
        Some(s) => format!("{}:{}", s.len(), s),
        None => "-".to_string(),
    }
}

fn layout_fingerprint(disk: &Disk) -> Vec<String> {
    let mut v: Vec<String> = disk
        .partitions
        .iter()
        .map(|p| {
            let mounts = sorted_mounts(&p.mount_points);
            let mut entry = String::new();
            for field in [
                lp_field(Some(&p.name)),
                lp_field(Some(&p.size_bytes.to_string())),
                lp_field(p.start_sector.map(|n| n.to_string()).as_deref()),
                lp_field(p.number.map(|n| n.to_string()).as_deref()),
                lp_field(p.filesystem.as_deref()),
                lp_field(p.label.as_deref()),
                lp_field(p.uuid.as_deref()),
                lp_field(Some(if p.read_only { "ro" } else { "rw" })),
                lp_field(Some(&mounts.len().to_string())),
            ] {
                entry.push_str(&field);
                entry.push('|');
            }
            for m in &mounts {
                entry.push_str(&lp_field(Some(m)));
                entry.push('|');
            }
            entry
        })
        .collect();
    v.sort();
    v
}

/// Capture the identity of `id` in `snapshot`. Ambiguous ids
/// (matching more than one disk/partition/volume) and unknown ids
/// are errors, never first-wins.
pub fn capture_target_identity(
    snapshot: &DiskSnapshot,
    id: &str,
) -> Result<TargetIdentity, ActionError> {
    let disk_hits: Vec<&Disk> = snapshot.disks.iter().filter(|d| d.name == id).collect();
    let part_hits: Vec<(&Disk, &Partition)> = snapshot
        .disks
        .iter()
        .flat_map(|d| d.partitions.iter().map(move |p| (d, p)))
        .filter(|(_, p)| p.name == id)
        .collect();
    let vol_hits: Vec<&Volume> = snapshot
        .volumes
        .iter()
        .filter(|v| v.mount_point == id)
        .collect();
    if disk_hits.len() + part_hits.len() + vol_hits.len() > 1 {
        return Err(ActionError::Denied(format!(
            "target {id:?} is ambiguous in this snapshot; refusing to guess"
        )));
    }
    if let Some((disk, part)) = part_hits.first() {
        return Ok(TargetIdentity {
            target_id: id.to_string(),
            target_kind: "partition",
            parent: Some(disk.name.clone()),
            size_bytes: part.size_bytes,
            model: disk.model.clone(),
            vendor: disk.vendor.clone(),
            mapper_name: disk.mapper_name.clone(),
            removable: Some(disk.removable),
            read_only: disk.read_only || part.read_only,
            number: part.number,
            start_sector: part.start_sector,
            filesystem: part.filesystem.clone(),
            label: part.label.clone(),
            uuid: part.uuid.clone(),
            mount_points: sorted_mounts(&part.mount_points),
            source: None,
            layout: Vec::new(),
            parent_size_bytes: Some(disk.size_bytes),
            parent_layout: layout_fingerprint(disk),
        });
    }
    if let Some(disk) = disk_hits.first() {
        return Ok(TargetIdentity {
            target_id: id.to_string(),
            target_kind: "disk",
            parent: None,
            size_bytes: disk.size_bytes,
            model: disk.model.clone(),
            vendor: disk.vendor.clone(),
            mapper_name: disk.mapper_name.clone(),
            removable: Some(disk.removable),
            read_only: disk.read_only,
            number: u32::try_from(disk.partitions.len()).ok(),
            start_sector: None,
            filesystem: disk.filesystem.clone(),
            // Label/UUID where the model carries them: a
            // single-partition disk's filesystem identity. (A
            // partition-less device's label/uuid are not in the
            // snapshot model; its layout/mount/model fields still
            // bind the confirmation.)
            label: disk
                .label
                .clone()
                .or_else(|| match disk.partitions.as_slice() {
                    [only] => only.label.clone(),
                    _ => None,
                }),
            uuid: disk
                .uuid
                .clone()
                .or_else(|| match disk.partitions.as_slice() {
                    [only] => only.uuid.clone(),
                    _ => None,
                }),
            mount_points: sorted_mounts(
                &disk
                    .mount_points
                    .iter()
                    .cloned()
                    .chain(
                        disk.partitions
                            .iter()
                            .flat_map(|p| p.mount_points.iter().cloned()),
                    )
                    .collect::<Vec<_>>(),
            ),
            source: None,
            layout: layout_fingerprint(disk),
            parent_size_bytes: None,
            parent_layout: Vec::new(),
        });
    }
    if let Some(v) = vol_hits.first() {
        // Bind the volume to its device where the snapshot can:
        // a unique partition/disk mounted here from this source
        // contributes size/model/label/UUID. Several matches
        // (stacked mounts, duplicate mapper names) are ambiguous
        // and refuse; no match leaves those fields unknown.
        let part_matches: Vec<(&Disk, &Partition)> = snapshot
            .disks
            .iter()
            .flat_map(|d| d.partitions.iter().map(move |p| (d, p)))
            .filter(|(_, p)| {
                p.mount_points.contains(&v.mount_point) && v.source == format!("/dev/{}", p.name)
            })
            .collect();
        let disk_matches: Vec<&Disk> = snapshot
            .disks
            .iter()
            .filter(|d| {
                d.mount_points.contains(&v.mount_point)
                    && (v.source == d.device_path() || v.source == format!("/dev/{}", d.name))
            })
            .collect();
        if part_matches.len() + disk_matches.len() > 1 {
            return Err(ActionError::Denied(format!(
                "volume {id:?} matches multiple devices in this snapshot; refusing to guess"
            )));
        }
        let (
            parent,
            size_bytes,
            model,
            vendor,
            mapper_name,
            removable,
            label,
            uuid,
            parent_size_bytes,
            parent_layout,
        ) = if let Some((disk, part)) = part_matches.first() {
            (
                Some(disk.name.clone()),
                part.size_bytes,
                disk.model.clone(),
                disk.vendor.clone(),
                disk.mapper_name.clone(),
                Some(disk.removable),
                part.label.clone(),
                part.uuid.clone(),
                Some(disk.size_bytes),
                layout_fingerprint(disk),
            )
        } else if let Some(disk) = disk_matches.first() {
            (
                None,
                disk.size_bytes,
                disk.model.clone(),
                disk.vendor.clone(),
                disk.mapper_name.clone(),
                Some(disk.removable),
                disk.label
                    .clone()
                    .or_else(|| match disk.partitions.as_slice() {
                        [only] => only.label.clone(),
                        _ => None,
                    }),
                disk.uuid
                    .clone()
                    .or_else(|| match disk.partitions.as_slice() {
                        [only] => only.uuid.clone(),
                        _ => None,
                    }),
                None,
                Vec::new(),
            )
        } else {
            (
                None,
                0,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Vec::new(),
            )
        };
        return Ok(TargetIdentity {
            target_id: id.to_string(),
            target_kind: "volume",
            parent,
            size_bytes,
            model,
            vendor,
            mapper_name,
            removable,
            read_only: v.read_only,
            number: None,
            start_sector: None,
            filesystem: Some(v.filesystem.clone()),
            label,
            uuid,
            mount_points: vec![v.mount_point.clone()],
            source: Some(redact_mount_source(&v.source)),
            layout: Vec::new(),
            parent_size_bytes,
            parent_layout,
        });
    }
    Err(ActionError::UnknownTarget(id.to_string()))
}

/// Verify `expected` still names the same target in a fresh
/// snapshot. Any drift — device swapped under the same kernel
/// name, resized, relabelled, mounted/unmounted since
/// confirmation, volume remounted from another source — is a
/// refusal; the caller must re-confirm against current state.
pub fn verify_target_identity(
    expected: &TargetIdentity,
    fresh: &DiskSnapshot,
) -> Result<(), ActionError> {
    let now = capture_target_identity(fresh, &expected.target_id).map_err(|e| match e {
        ActionError::UnknownTarget(id) => ActionError::Denied(format!(
            "target {id:?} disappeared since confirmation; refusing to act on a stale snapshot"
        )),
        other => other,
    })?;
    if &now == expected {
        return Ok(());
    }
    let mut drift: Vec<&str> = Vec::new();
    if now.target_kind != expected.target_kind {
        drift.push("kind");
    }
    if now.parent != expected.parent {
        drift.push("parent disk");
    }
    if now.size_bytes != expected.size_bytes {
        drift.push("size");
    }
    if now.model != expected.model {
        drift.push("model");
    }
    if now.vendor != expected.vendor {
        drift.push("vendor");
    }
    if now.mapper_name != expected.mapper_name {
        drift.push("mapper name");
    }
    if now.removable != expected.removable {
        drift.push("removable");
    }
    if now.read_only != expected.read_only {
        drift.push("read-only state");
    }
    if now.number != expected.number {
        drift.push("partition number/count");
    }
    if now.start_sector != expected.start_sector {
        drift.push("start sector");
    }
    if now.filesystem != expected.filesystem {
        drift.push("filesystem");
    }
    if now.label != expected.label {
        drift.push("label");
    }
    if now.uuid != expected.uuid {
        drift.push("uuid");
    }
    if now.mount_points != expected.mount_points {
        drift.push("mount state");
    }
    if now.source != expected.source {
        drift.push("mount source");
    }
    if now.layout != expected.layout {
        drift.push("partition layout");
    }
    if now.parent_size_bytes != expected.parent_size_bytes {
        drift.push("parent disk size");
    }
    if now.parent_layout != expected.parent_layout {
        drift.push("parent disk layout");
    }
    Err(ActionError::Denied(format!(
        "target {:?} changed since confirmation ({}); refusing to act on a stale snapshot — refresh and re-confirm",
        expected.target_id,
        drift.join(", ")
    )))
}

// ---------- semantic agent API ----------

/// Stateful facade for agents and the GUI: one snapshot, one audit
/// log, list/get/usage/actions/plan/execute with permissions.
pub struct DiskManager {
    pub snapshot: DiskSnapshot,
    pub audit: AuditLog,
}

impl Default for DiskManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DiskManager {
    pub fn new() -> Self {
        Self {
            snapshot: sample_disks(),
            audit: AuditLog::new(),
        }
    }
    pub fn with_snapshot(snapshot: DiskSnapshot) -> Self {
        Self {
            snapshot,
            audit: AuditLog::new(),
        }
    }
    pub fn refresh(&mut self) {
        self.snapshot = sample_disks();
        self.audit
            .record("system", "refresh", "", "ok", "snapshot refreshed");
    }
    /// One-line health/pressure summary for agents and CLI.
    pub fn health_summary(&self) -> String {
        let disks = self.snapshot.disks.len();
        let parts = self.snapshot.partition_count();
        let vols = self.snapshot.mounted_volume_count();
        let attention = self
            .snapshot
            .disks
            .iter()
            .filter(|d| d.health.needs_attention())
            .count();
        let incomplete = if self.snapshot.mount_knowledge_complete() {
            ""
        } else {
            ", mount knowledge incomplete (mutations refused)"
        };
        format!(
            "{disks} disks, {parts} partitions, {vols} mounted volumes, \
             {attention} needing attention{incomplete}"
        )
    }
    pub fn list_disks(&self) -> &[Disk] {
        &self.snapshot.disks
    }
    pub fn get_disk(&self, id: &str) -> Option<&Disk> {
        self.snapshot.find_disk(id)
    }
    pub fn get_partition(&self, id: &str) -> Option<(&Disk, &Partition)> {
        self.snapshot.find_partition(id)
    }
    pub fn list_volumes(&self) -> &[Volume] {
        &self.snapshot.volumes
    }
    /// Usage by partition name, disk name, or mount point.
    pub fn usage_for(&self, id: &str) -> Option<Usage> {
        if let Some((_, p)) = self.get_partition(id) {
            return p.usage;
        }
        if let Some(d) = self.get_disk(id) {
            return d.usage;
        }
        self.snapshot.usage_at(id)
    }
    /// Reason every mutation on `id` must fail closed, if any:
    /// incomplete mount knowledge (absence of a mount is unknown,
    /// not unmounted) or a duplicate mapper name (the device
    /// path cannot be attributed to one device).
    fn mutation_block_reason(&self, id: &str) -> Option<String> {
        if !self.snapshot.mount_knowledge_complete() {
            let detail = self
                .snapshot
                .warnings
                .iter()
                .find(|w| w.starts_with(MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX))
                .cloned()
                .unwrap_or_default();
            return Some(format!(
                "mount knowledge is incomplete ({detail}); refusing to treat \
                 unlisted mounts as unmounted"
            ));
        }
        let mapper_of_target: Option<&str> = if let Some((disk, _)) = self.get_partition(id) {
            disk.mapper_name.as_deref()
        } else if let Some(disk) = self.get_disk(id) {
            disk.mapper_name.as_deref()
        } else if let Some(v) = self.snapshot.volumes.iter().find(|v| v.mount_point == id) {
            v.source.strip_prefix("/dev/mapper/")
        } else {
            None
        };
        if let Some(mapper) = mapper_of_target {
            let claims = self
                .snapshot
                .disks
                .iter()
                .filter(|d| d.mapper_name.as_deref() == Some(mapper))
                .count();
            if claims > 1 {
                return Some(format!(
                    "mapper name {mapper:?} is claimed by {claims} devices; \
                     refusing ambiguous attribution"
                ));
            }
        }
        None
    }

    /// Reason an unmount of `id` cannot name one mount: the
    /// device is mounted at several points, or several devices
    /// are stacked on the point (udisksctl -b names a device,
    /// never a mount point or a layer).
    fn unmount_block_reason(&self, id: &str) -> Option<String> {
        // Shadowed by a stacked mount: the device mount is not
        // the visible layer, and udisksctl -b cannot name a layer.
        let target_points: Vec<String> = if let Some((_, part)) = self.get_partition(id) {
            part.mount_points.clone()
        } else if let Some(disk) = self.get_disk(id) {
            disk.mount_points.clone()
        } else {
            Vec::new()
        };
        if let Some(point) = target_points
            .iter()
            .find(|pt| self.snapshot.shadowed_mount_points.contains(pt))
        {
            return Some(format!(
                "{} is shadowed by a stacked mount on {}; unmount cannot name one layer",
                id,
                escape_mount_display(point)
            ));
        }
        if let Some((_, part)) = self.get_partition(id) {
            let distinct: std::collections::HashSet<&String> = part.mount_points.iter().collect();
            if distinct.len() > 1 {
                return Some(format!(
                    "{} is mounted at {} places ({}); unmount cannot name one mount point",
                    part.name,
                    distinct.len(),
                    display_mounts(&part.mount_points)
                ));
            }
            if let Some(point) = part.mount_points.first() {
                let others = self
                    .snapshot
                    .disks
                    .iter()
                    .flat_map(|d| {
                        d.partitions
                            .iter()
                            .filter(|p| p.name != part.name)
                            .map(|p| p.mount_points.contains(point))
                            .chain(std::iter::once(d.mount_points.contains(point)))
                    })
                    .filter(|hit| *hit)
                    .count();
                if others > 0 {
                    return Some(format!(
                        "{} is stacked with another device on {}; \
                         unmount cannot name one layer",
                        part.name,
                        escape_mount_display(point)
                    ));
                }
            }
            return None;
        }
        if let Some(disk) = self.get_disk(id) {
            let distinct: std::collections::HashSet<&String> = disk.mount_points.iter().collect();
            if distinct.len() > 1 {
                return Some(format!(
                    "{} is mounted at {} places ({}); unmount cannot name one mount point",
                    disk.name,
                    distinct.len(),
                    display_mounts(&disk.mount_points)
                ));
            }
            return None;
        }
        if let Some(v) = self.snapshot.volumes.iter().find(|v| v.mount_point == id) {
            let same_source_points: std::collections::HashSet<&String> = self
                .snapshot
                .volumes
                .iter()
                .filter(|o| o.source == v.source)
                .map(|o| &o.mount_point)
                .collect();
            if same_source_points.len() > 1 {
                return Some(format!(
                    "{} is mounted at {} places; unmount cannot name one mount point",
                    escape_mount_display(&v.source),
                    same_source_points.len()
                ));
            }
            // Device-side state sees shadowed/file-bind mounts the
            // de-duplicated volume list does not.
            let device_points: Vec<&Vec<String>> = self
                .snapshot
                .disks
                .iter()
                .flat_map(|d| {
                    d.partitions
                        .iter()
                        .map(|p| &p.mount_points)
                        .chain(std::iter::once(&d.mount_points))
                })
                .filter(|pts| pts.contains(&v.mount_point))
                .collect();
            if device_points
                .iter()
                .any(|pts| pts.iter().collect::<std::collections::HashSet<_>>().len() > 1)
            {
                return Some(format!(
                    "the device at {} has multiple mount points; \
                     unmount cannot name one mount point",
                    escape_mount_display(&v.mount_point)
                ));
            }
            if device_points.len() > 1 {
                return Some(format!(
                    "multiple devices are stacked on {}; unmount cannot name one layer",
                    escape_mount_display(&v.mount_point)
                ));
            }
        }
        None
    }

    /// Actions for a disk, partition, or mount point id.
    pub fn actions_for(&self, id: &str) -> Result<Vec<ActionDescriptor>, ActionError> {
        // Wrong-target guard: an id naming more than one disk,
        // partition, or volume (or both a disk and a partition)
        // is ambiguous; first-wins could mount/unmount/label a
        // different device than the caller meant.
        let disk_hits = self.snapshot.disks.iter().filter(|d| d.name == id).count();
        let part_hits = self
            .snapshot
            .disks
            .iter()
            .flat_map(|d| &d.partitions)
            .filter(|p| p.name == id)
            .count();
        let vol_hits = self
            .snapshot
            .volumes
            .iter()
            .filter(|v| v.mount_point == id)
            .count();
        if disk_hits + part_hits + vol_hits > 1 {
            return Err(ActionError::Denied(format!(
                "target {id:?} is ambiguous in this snapshot ({disk_hits} disk(s), \
                 {part_hits} partition(s), {vol_hits} volume(s)); refusing to guess"
            )));
        }
        let mut actions = if let Some((disk, part)) = self.get_partition(id) {
            actions_for_partition(disk, part)
        } else if let Some(disk) = self.get_disk(id) {
            actions_for_disk(disk)
        } else if let Some(v) = self.snapshot.volumes.iter().find(|v| v.mount_point == id) {
            actions_for_volume(v)
        } else {
            return Err(ActionError::UnknownTarget(id.to_string()));
        };
        if let Some(reason) = self.mutation_block_reason(id) {
            for a in &mut actions {
                if a.kind != ActionKind::Refresh {
                    a.permission = Permission::Denied(reason.clone());
                }
            }
        } else if let Some(reason) = self.unmount_block_reason(id) {
            for a in &mut actions {
                if a.kind == ActionKind::Unmount {
                    a.permission = Permission::Denied(reason.clone());
                }
            }
        }
        Ok(actions)
    }

    /// Validate a request and return its plan without running it.
    pub fn plan(&mut self, req: &ActionRequest) -> Result<ActionPlan, ActionError> {
        let result = self.plan_inner(req);
        match &result {
            Ok(plan) => {
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "planned",
                    &plan.summary,
                );
            }
            Err(e) => {
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "refused",
                    &e.to_string(),
                );
            }
        }
        result
    }

    fn plan_inner(&self, req: &ActionRequest) -> Result<ActionPlan, ActionError> {
        if req.kind == ActionKind::Refresh {
            return Ok(ActionPlan {
                descriptor: ActionDescriptor {
                    kind: ActionKind::Refresh,
                    target_id: req.target_id.clone(),
                    risk: Risk::ReadOnly,
                    permission: Permission::Allowed,
                    requires_typed_confirmation: false,
                    explanation: "Re-read disks, partitions and mounts.".into(),
                },
                argv: Vec::new(),
                summary: "Refresh disk snapshot".into(),
                transport: PlanTransport::Argv,
                identity: None,
            });
        }
        // Fail closed before anything else: incomplete mount
        // knowledge / ambiguous mapper / unnameable unmount.
        if let Some(reason) = self.mutation_block_reason(&req.target_id) {
            return Err(ActionError::Denied(reason));
        }
        if req.kind == ActionKind::Unmount {
            if let Some(reason) = self.unmount_block_reason(&req.target_id) {
                return Err(ActionError::Denied(reason));
            }
        }
        let descriptor = self
            .actions_for(&req.target_id)?
            .into_iter()
            .find(|a| a.kind == req.kind)
            .ok_or_else(|| {
                ActionError::Denied(format!(
                    "{} does not apply to {}",
                    req.kind.label(),
                    req.target_id
                ))
            })?;

        match &descriptor.permission {
            Permission::Denied(why) => return Err(ActionError::Denied(why.clone())),
            Permission::NotImplemented(why) => {
                // Destructive actions still demand the typed
                // confirmation first, so the gate is exercised and
                // audited exactly as it would be if enabled.
                if descriptor.requires_typed_confirmation {
                    check_typed_confirmation(req)?;
                }
                return Err(ActionError::NotImplemented(why.clone()));
            }
            Permission::Allowed | Permission::RequiresConfirmation => {}
        }
        if descriptor.requires_typed_confirmation {
            check_typed_confirmation(req)?;
        }
        // Planning never requires confirmation: the concrete
        // plan (argv/transport/identity) is what the user/agent
        // confirms against. `execute` enforces `confirmed`.

        let device = self.device_path_for(&req.target_id);
        // UDisks object paths are keyed by KERNEL name (dm-1 ->
        // dm_2d1), never by mapper name: deriving it from the
        // device-path tail sent Check/SetLabel for a mapper
        // volume to a nonexistent (or another device's) object.
        // Partition/disk target ids are kernel names by
        // construction; volumes only unmount (argv path below).
        let device_name = req.target_id.clone();
        if matches!(req.kind, ActionKind::Mount | ActionKind::Unmount)
            && !clean_block_source(&device)
        {
            return Err(ActionError::Denied(format!(
                "refusing implausible block-device path {device:?}"
            )));
        }
        let (argv, transport, summary) = match req.kind {
            ActionKind::Mount | ActionKind::Unmount => {
                let argv = vec![
                    "udisksctl".into(),
                    if req.kind == ActionKind::Mount {
                        "mount".into()
                    } else {
                        "unmount".into()
                    },
                    "-b".into(),
                    device.clone(),
                ];
                let summary = argv.join(" ");
                (argv, PlanTransport::Argv, summary)
            }
            ActionKind::CheckFilesystem => {
                let object_path = udisks_block_object_path(&device_name).ok_or_else(|| {
                    ActionError::Denied(format!("implausible device name {device_name:?}"))
                })?;
                let summary =
                    format!("UDisks2 Filesystem.Check on {object_path} ({device}, read-only)");
                (
                    Vec::new(),
                    PlanTransport::UdisksCheck { object_path },
                    summary,
                )
            }
            ActionKind::ChangeLabel => {
                let filesystem = self
                    .get_partition(&req.target_id)
                    .and_then(|(_, p)| p.filesystem.clone())
                    .or_else(|| {
                        self.get_disk(&req.target_id)
                            .and_then(|d| d.filesystem.clone())
                    });
                let raw = req
                    .new_label
                    .as_deref()
                    .ok_or_else(|| ActionError::Denied("change_label needs a new_label".into()))?;
                let label =
                    validate_label(filesystem.as_deref(), raw).map_err(ActionError::Denied)?;
                let object_path = udisks_block_object_path(&device_name).ok_or_else(|| {
                    ActionError::Denied(format!("implausible device name {device_name:?}"))
                })?;
                let summary =
                    format!("UDisks2 Filesystem.SetLabel({label:?}) on {object_path} ({device})");
                (
                    Vec::new(),
                    PlanTransport::UdisksSetLabel { object_path, label },
                    summary,
                )
            }
            _ => (
                Vec::new(),
                PlanTransport::Argv,
                format!("{} {}", req.kind.label(), req.target_id),
            ),
        };
        let identity = capture_target_identity(&self.snapshot, &req.target_id).ok();
        Ok(ActionPlan {
            summary,
            descriptor,
            argv,
            transport,
            identity,
        })
    }

    fn device_path_for(&self, id: &str) -> String {
        if let Some((_, p)) = self.get_partition(id) {
            return p.device_path();
        }
        if let Some(d) = self.get_disk(id) {
            return d.device_path();
        }
        if let Some(v) = self.snapshot.volumes.iter().find(|v| v.mount_point == id) {
            return v.source.clone();
        }
        format!("/dev/{id}")
    }

    /// Execute a request. Mount/unmount (udisksctl), filesystem
    /// check and label change (UDisks2 D-Bus) can run, all
    /// polkit-gated; everything else is refused by `plan` before
    /// this point, and destructive actions additionally hit the
    /// `DESTRUCTIVE_ACTIONS_ENABLED` gate.
    pub fn execute(&mut self, req: &ActionRequest) -> Result<String, ActionError> {
        self.execute_with_sampler(req, sample_disks)
    }

    /// `execute` with an injectable sampler (tests). The sampler
    /// is called immediately before the action runs: identity
    /// captured from the confirmed snapshot must still match the
    /// fresh sample, and the plan is rebuilt against that fresh
    /// sample, so mount/system/read-only state is re-checked at
    /// execution time — not only when the dialog opened.
    pub fn execute_with_sampler(
        &mut self,
        req: &ActionRequest,
        sampler: impl Fn() -> DiskSnapshot,
    ) -> Result<String, ActionError> {
        if req.kind.is_destructive() && !DESTRUCTIVE_ACTIONS_ENABLED {
            // Still run the full gate (permissions + typed
            // confirmation) so refusals are precise and audited.
            let _ = self.plan(req)?;
            let err =
                ActionError::NotImplemented("destructive actions are disabled by default".into());
            self.audit.record(
                &req.actor,
                req.kind.id(),
                &req.target_id,
                "refused",
                &err.to_string(),
            );
            return Err(err);
        }
        // Confirmation is enforced at execute, not plan: the
        // caller confirms the concrete plan first.
        if req.kind != ActionKind::Refresh && !req.confirmed && !req.kind.is_destructive() {
            let actions = self.actions_for(&req.target_id)?;
            if actions
                .iter()
                .any(|a| a.kind == req.kind && a.permission == Permission::RequiresConfirmation)
            {
                let err = ActionError::ConfirmationRequired(format!(
                    "{} {}",
                    req.kind.label(),
                    req.target_id
                ));
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "refused",
                    &err.to_string(),
                );
                return Err(err);
            }
        }
        // A confirmation bound to an identity (plan/GUI dialog)
        // must still match the current snapshot: refresh + swap
        // cannot carry it onto a different device.
        if let Some(expected) = &req.expected_identity {
            if expected.target_id != req.target_id {
                let err = ActionError::Denied(
                    "expected identity names a different target than the request".into(),
                );
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "refused",
                    &err.to_string(),
                );
                return Err(err);
            }
            if let Err(e) = verify_target_identity(expected, &self.snapshot) {
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "refused",
                    &e.to_string(),
                );
                return Err(e);
            }
        }
        // Identity confirmed against the current snapshot, before
        // any re-sample replaces it. Unknown/ambiguous targets
        // are audited like every other refused attempt.
        let expected_identity = if req.kind == ActionKind::Refresh {
            None
        } else {
            match capture_target_identity(&self.snapshot, &req.target_id) {
                Ok(identity) => Some(identity),
                Err(e) => {
                    self.audit.record(
                        &req.actor,
                        req.kind.id(),
                        &req.target_id,
                        "refused",
                        &e.to_string(),
                    );
                    return Err(e);
                }
            }
        };
        // Identity binding is not opt-in for real execution: a
        // confirmation captured against an earlier snapshot must
        // name the exact device it was given for. Dry runs and
        // refresh stay unbound.
        if req.kind != ActionKind::Refresh && !req.dry_run && req.expected_identity.is_none() {
            let err = ActionError::Denied(
                "execution requires expected_identity captured at confirmation time".into(),
            );
            self.audit.record(
                &req.actor,
                req.kind.id(),
                &req.target_id,
                "refused",
                &err.to_string(),
            );
            return Err(err);
        }
        let plan = self.plan(req)?;
        if req.dry_run {
            self.audit.record(
                &req.actor,
                req.kind.id(),
                &req.target_id,
                "dry_run",
                &plan.summary,
            );
            return Ok(format!("Dry run, nothing executed: {}", plan.summary));
        }
        if req.kind == ActionKind::Refresh {
            self.snapshot = sampler();
            self.audit
                .record("system", "refresh", "", "ok", "snapshot refreshed");
            return Ok("Disk snapshot refreshed".into());
        }
        // TOCTOU recheck: re-sample now, verify the confirmed
        // target is still the same device in the same state, and
        // re-plan against fresh state. A swapped device under the
        // same kernel name, a since-mounted filesystem, or a
        // since-system-mounted volume refuses here.
        let fresh = sampler();
        if let Some(expected) = &expected_identity {
            if let Err(e) = verify_target_identity(expected, &fresh) {
                self.snapshot = fresh;
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "refused",
                    &e.to_string(),
                );
                return Err(e);
            }
        }
        self.snapshot = fresh;
        let plan = match self.plan_inner(req) {
            Ok(plan) => plan,
            Err(e) => {
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "refused",
                    &format!("execution-time recheck: {e}"),
                );
                return Err(e);
            }
        };
        // Confirmation is re-enforced against the fresh plan: a
        // stale snapshot where the action was Denied must not let
        // an unconfirmed request become runnable after re-sample.
        if !req.confirmed
            && !req.kind.is_destructive()
            && plan.descriptor.permission == Permission::RequiresConfirmation
        {
            let err = ActionError::ConfirmationRequired(format!(
                "{} {}",
                req.kind.label(),
                req.target_id
            ));
            self.audit.record(
                &req.actor,
                req.kind.id(),
                &req.target_id,
                "refused",
                &err.to_string(),
            );
            return Err(err);
        }
        let result = match &plan.transport {
            PlanTransport::UdisksSetLabel { object_path, label } => {
                run_udisks_filesystem_call(object_path, "SetLabel", Some(label))
            }
            PlanTransport::UdisksCheck { object_path } => {
                run_udisks_filesystem_call(object_path, "Check", None)
            }
            PlanTransport::Argv if plan.argv.is_empty() => {
                let err = ActionError::NotImplemented(format!(
                    "{} has no executable implementation yet",
                    req.kind.label()
                ));
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "refused",
                    &err.to_string(),
                );
                return Err(err);
            }
            PlanTransport::Argv => run_argv(&plan.argv),
        };
        match result {
            Ok(out) => {
                self.audit
                    .record(&req.actor, req.kind.id(), &req.target_id, "executed", &out);
                self.snapshot = sampler();
                Ok(out)
            }
            Err(e) => {
                self.audit.record(
                    &req.actor,
                    req.kind.id(),
                    &req.target_id,
                    "failed",
                    &e.to_string(),
                );
                Err(e)
            }
        }
    }
}

fn check_typed_confirmation(req: &ActionRequest) -> Result<(), ActionError> {
    match &req.typed_confirmation {
        Some(t) if t == &req.target_id => Ok(()),
        _ => Err(ActionError::TypedConfirmationMismatch {
            expected: req.target_id.clone(),
        }),
    }
}

/// Cap + sanitize subprocess output before it reaches a status
/// line, an audit entry, or an agent: control/bidi/format
/// characters are stripped (newline/tab kept), length is capped
/// with an explicit marker.
fn sanitize_subprocess_output(bytes: &[u8]) -> String {
    const CAP: usize = 8192;
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    let mut truncated = false;
    for c in text.chars() {
        if c == '\n' || c == '\t' || (!c.is_control() && !is_format_spoof(c)) {
            if out.chars().count() >= CAP {
                truncated = true;
                break;
            }
            out.push(c);
        }
    }
    let mut out = out.trim().to_string();
    // Helper stderr can echo credentials (`password=...`):
    // redact secret key=value tokens before any sink.
    out = out
        .lines()
        .map(|line| {
            line.split(' ')
                .map(|t| redact_path_secrets(t))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n");
    if truncated {
        out.push_str("\n[output capped]");
    }
    out
}

fn run_argv(argv: &[String]) -> Result<String, ActionError> {
    let (prog, args) = argv.split_first().expect("argv checked non-empty");
    // udisksctl may wait on polkit auth: generous deadline, bounded
    // drained output, pinned PATH/cleared env (session bus kept).
    match run_bounded_cmd(prog, args, std::time::Duration::from_secs(120), 64 * 1024) {
        Ok(o) if o.timed_out => Err(ActionError::ExecutionFailed(format!(
            "{prog} timed out after 120s{}",
            if o.truncated {
                " (output was truncated)"
            } else {
                ""
            }
        ))),
        Ok(o) if o.status.success() => {
            let out = sanitize_subprocess_output(&o.stdout);
            let mut result = if out.is_empty() {
                format!("{} succeeded", argv.join(" "))
            } else {
                out
            };
            if o.truncated {
                // Surface truncation: the visible output is not
                // the whole of what the helper said.
                result.push_str("\n[helper output truncated at 64 KiB]");
            }
            Ok(result)
        }
        Ok(o) => {
            let err = sanitize_subprocess_output(&o.stderr);
            let out = sanitize_subprocess_output(&o.stdout);
            let mut msg = if !err.is_empty() {
                err
            } else if !out.is_empty() {
                out
            } else {
                format!("{} exited with {}", prog, o.status)
            };
            if o.truncated {
                msg.push_str("\n[helper output truncated at 64 KiB]");
            }
            Err(ActionError::ExecutionFailed(msg))
        }
        Err(e) => Err(ActionError::ExecutionFailed(format!(
            "could not run {prog} ({e}); is udisks2 installed?"
        ))),
    }
}

// ---------- JSON (hand-rolled, no serde dependency) ----------

pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // C0, DEL, C1, line/paragraph separators, and the
            // bidi/format-spoof set are escaped: raw, they break
            // log lines and let a label impersonate another
            // string in terminals and JSON viewers.
            c if (c as u32) < 0x20
                || (0x7f..=0x9f).contains(&(c as u32))
                || matches!(c, '\u{2028}' | '\u{2029}')
                || is_format_spoof(c) =>
            {
                let n = c as u32;
                if n <= 0xffff {
                    out.push_str(&format!("\\u{n:04x}"));
                } else {
                    // JSON \u escapes are UTF-16 code units.
                    let v = n - 0x1_0000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(v: &Option<String>) -> String {
    match v {
        Some(s) => json_str(s),
        None => "null".into(),
    }
}

fn json_usage(u: &Option<Usage>) -> String {
    match u {
        Some(u) => format!(
            "{{\"total_bytes\":{},\"used_bytes\":{},\"free_bytes\":{},\"available_bytes\":{},\"used_pct\":{:.1}}}",
            u.total_bytes,
            u.used_bytes(),
            u.free_bytes,
            u.available_bytes,
            u.used_pct()
        ),
        None => "null".into(),
    }
}

fn json_str_list(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_str(s)).collect();
    format!("[{}]", inner.join(","))
}

pub fn snapshot_to_json(snap: &DiskSnapshot) -> String {
    let disks: Vec<String> = snap
        .disks
        .iter()
        .map(|d| {
            let parts: Vec<String> = d
                .partitions
                .iter()
                .map(|p| {
                    format!(
                        "{{\"name\":{},\"device\":{},\"number\":{},\"size_bytes\":{},\"filesystem\":{},\"label\":{},\"uuid\":{},\"mount_points\":{},\"usage\":{},\"read_only\":{}}}",
                        json_str(&p.name),
                        json_str(&p.device_path()),
                        p.number.map(|n| n.to_string()).unwrap_or_else(|| "null".into()),
                        p.size_bytes,
                        json_opt_str(&p.filesystem),
                        json_opt_str(&p.label.as_deref().map(redact_path_secrets)),
                        json_opt_str(&p.uuid),
                        json_str_list(&p.mount_points.iter().map(|m| redact_path_secrets(m)).collect::<Vec<_>>()),
                        json_usage(&p.usage),
                        p.read_only,
                    )
                })
                .collect();
            format!(
                "{{\"name\":{},\"device\":{},\"kind\":{},\"model\":{},\"vendor\":{},\"mapper_name\":{},\"size_bytes\":{},\"unallocated_bytes\":{},\"removable\":{},\"read_only\":{},\"rotational\":{},\"filesystem\":{},\"mount_points\":{},\"usage\":{},\"health\":{},\"partitions\":[{}]}}",
                json_str(&d.name),
                json_str(&d.device_path()),
                json_str(d.kind.label()),
                json_opt_str(&d.model.as_deref().map(redact_path_secrets)),
                json_opt_str(&d.vendor.as_deref().map(redact_path_secrets)),
                json_opt_str(&d.mapper_name.as_deref().map(redact_path_secrets)),
                d.size_bytes,
                d.unallocated_bytes(),
                d.removable,
                d.read_only,
                d.rotational.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
                json_opt_str(&d.filesystem),
                json_str_list(&d.mount_points.iter().map(|m| redact_path_secrets(m)).collect::<Vec<_>>()),
                json_usage(&d.usage),
                json_str(&d.health.label()),
                parts.join(","),
            )
        })
        .collect();
    let volumes: Vec<String> = snap
        .volumes
        .iter()
        .map(|v| {
            format!(
                "{{\"source\":{},\"mount_point\":{},\"filesystem\":{},\"read_only\":{},\"system\":{},\"usage\":{}}}",
                json_str(&redact_mount_source(&v.source)),
                json_str(&redact_path_secrets(&v.mount_point)),
                json_str(&v.filesystem),
                v.read_only,
                v.is_system(),
                json_usage(&v.usage),
            )
        })
        .collect();
    format!(
        "{{\"captured_at\":{},\"note\":{},\"warnings\":{},\"mount_knowledge_complete\":{},\"total_capacity_bytes\":{},\"disks\":[{}],\"volumes\":[{}]}}",
        snap.captured_at,
        json_str(&redact_path_secrets(&snap.note)),
        json_str_list(&snap.warnings.iter().map(|w| redact_path_secrets(w)).collect::<Vec<_>>()),
        snap.mount_knowledge_complete(),
        snap.total_capacity_bytes(),
        disks.join(","),
        volumes.join(","),
    )
}

pub fn actions_to_json(actions: &[ActionDescriptor]) -> String {
    let items: Vec<String> = actions
        .iter()
        .map(|a| {
            format!(
                "{{\"action\":{},\"target\":{},\"risk\":{},\"permission\":{},\"runnable\":{},\"requires_typed_confirmation\":{},\"explanation\":{}}}",
                json_str(a.kind.id()),
                json_str(&a.target_id),
                json_str(a.risk.label()),
                json_str(&a.permission.label()),
                a.permission.is_runnable(),
                a.requires_typed_confirmation,
                json_str(&a.explanation),
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

// ---------- CLI ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeChoice {
    Light,
    Dark,
    Glass,
}

// ---------- chunk3 hardening helpers (argv/render/audit/subprocess) ----------

/// Collect argv as UTF-8 strings. `std::env::args()` panics on a
/// non-UTF8 argument; a usage error is the honest refusal.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

/// Refuse a render destination that is not a new `.png` file, or
/// is written through a symlink: the file must not already exist
/// and every existing parent component must be plain (macOS
/// canonical /tmp, /var, /etc links exempt).
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    // A render destination is a new .png file: anything else
    // (other extensions, an existing file, a hard link to a
    // victim) is refused rather than clobbered.
    let is_png = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("png"));
    if !is_png {
        return Err(format!(
            "refusing render destination without a .png extension: {}",
            path.display()
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if meta.nlink() != 1 {
                return Err(format!(
                    "refusing hard-linked render destination {} ({} links)",
                    path.display(),
                    meta.nlink()
                ));
            }
        }
        return Err(format!(
            "refusing to overwrite existing render destination {}",
            path.display()
        ));
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    let canonical = std::fs::canonicalize(dir).unwrap_or_default();
                    let exempt = matches!(dir.to_str(), Some("/tmp" | "/var" | "/etc"))
                        && canonical
                            .to_str()
                            .map(|c| c.starts_with("/private/"))
                            .unwrap_or(false);
                    if !exempt {
                        return Err(format!(
                            "refusing symlinked render parent {}",
                            dir.display()
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        dir.display()
                    ));
                }
            }
            // Missing component: keep walking up. Breaking here
            // let `link/newdir/out.png` (link -> victim) create
            // victim/newdir via create_dir_all before the second
            // check refused the file.
            Err(_) => {}
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Write a render PNG through the destination guard; errors,
/// never panics. The destination must be a new `.png` file:
/// bytes go to an O_EXCL temp file (mode 0600 on unix) in the
/// same directory and are linked into place without clobbering,
/// so a failed or raced write leaves no partial destination and
/// never overwrites an existing file.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    if png.len() > 64 * 1024 * 1024 {
        return Err(format!(
            "refusing oversized render PNG ({} bytes)",
            png.len()
        ));
    }
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    let parent = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    std::fs::create_dir_all(&parent).map_err(|e| format!("create render parent: {e}"))?;
    check_render_destination(dest)?;

    // Unique temp name in the destination directory (same
    // filesystem, so the final link is atomic). O_EXCL creation
    // means a pre-planted symlink at the temp name is refused,
    // never followed.
    static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut temp_path = None;
    let mut temp_file = None;
    for _ in 0..64 {
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = parent.join(format!(
            ".crabby-diskmgr-render-{}-{seq}-{nanos}.tmp",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                temp_path = Some(candidate);
                temp_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("write screenshot png: {e}")),
        }
    }
    let (temp_path, mut f) = match (temp_path, temp_file) {
        (Some(p), Some(f)) => (p, f),
        _ => return Err("write screenshot png: could not create a temp file".into()),
    };
    let cleanup = |f: std::fs::File| {
        drop(f);
        let _ = std::fs::remove_file(&temp_path);
    };
    // The handle must be a plain single-link regular file.
    let meta_ok = f.metadata().is_ok_and(|m| {
        m.is_file() && {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt as _;
                m.nlink() == 1
            }
            #[cfg(not(unix))]
            {
                true
            }
        }
    });
    if !meta_ok {
        cleanup(f);
        return Err("refusing non-regular render temp file".into());
    }
    use std::io::Write as _;
    if let Err(e) = f.write_all(png).and_then(|()| f.sync_all()) {
        cleanup(f);
        return Err(format!("write screenshot png: {e}"));
    }
    drop(f);
    // Link into place: hard-link creation fails if the
    // destination appeared since the check, so nothing is ever
    // clobbered. Then drop the temp name (back to one link).
    match std::fs::hard_link(&temp_path, dest) {
        Ok(()) => {
            let _ = std::fs::remove_file(&temp_path);
            Ok(())
        }
        Err(e) => {
            let _ = std::fs::remove_file(&temp_path);
            Err(format!(
                "refusing to overwrite render destination {}: {e}",
                dest.display()
            ))
        }
    }
}

/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Canonical extended invisible/format set (proof103): labels and
/// partition names are identities a human reads back, so a
/// format-spoof spelling must refuse, not ride through an
/// is_control-only check.
pub(crate) fn is_format_spoof(c: char) -> bool {
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
}

/// Strip control/bidi-override chars and cap length for untrusted
/// strings (device names, audit fields, partition names, ...).
#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| {
            !c.is_control()
                && (*c as u32 & 0xffff) < 0xfffe
                && !matches!(
                    c,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                )
        })
        .take(max_chars)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    let clean = sanitize_untrusted(text, AUDIT_FIELD_CAP + 1);
    if clean.chars().count() > AUDIT_FIELD_CAP {
        let mut out: String = clean
            .chars()
            .take(AUDIT_FIELD_CAP.saturating_sub(12))
            .collect();
        out.push_str("…[truncated]");
        out
    } else {
        clean
    }
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    if captured_at <= 0 || now < captured_at {
        None
    } else {
        Some(now - captured_at)
    }
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    match snapshot_age_secs(captured_at, now) {
        Some(age) => age > max_age_secs.max(0),
        None => true,
    }
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    match snapshot_age_secs(captured_at, now) {
        None => "capture time unknown".to_string(),
        Some(age) => {
            let human = if age < 60 {
                format!("{age}s")
            } else if age < 3600 {
                format!("{}m", age / 60)
            } else {
                format!("{}h", age / 3600)
            };
            if age > max_age_secs.max(0) {
                format!("stale ({human} old)")
            } else {
                format!("captured {human} ago")
            }
        }
    }
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking on unix so a FIFO swap cannot hang us, refuses
/// non-regular files, retains at most `cap` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // O_NONBLOCK raw value (no libc dep): Linux/Android
        // 0o4000, macOS/BSD 0x0004. The Linux value is
        // O_EXCL on macOS, so a FIFO would block the open.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let nonblock = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let nonblock = 0x0004;
        opts.custom_flags(nonblock);
    }
    let mut f = opts.open(path).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub fn read_bounded_text(path: &std::path::Path, cap: usize) -> Option<String> {
    read_bounded_bytes(path, cap).map(|b| String::from_utf8_lossy(&b).into_owned())
}

/// Like [`read_bounded_text`], plus whether the file was longer
/// than `cap` (probed by reading cap+1 bytes): truncated input
/// must be reported as incomplete, never parsed as whole.
pub fn read_bounded_text_checked(path: &std::path::Path, cap: usize) -> Option<(String, bool)> {
    let mut buf = read_bounded_bytes(path, cap.saturating_add(1))?;
    let truncated = buf.len() > cap;
    buf.truncate(cap);
    Some((String::from_utf8_lossy(&buf).into_owned(), truncated))
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
#[derive(Debug)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status.success()
    }
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

#[allow(dead_code)]
fn drain_capped<R: std::io::Read + Send + 'static>(
    mut pipe: R,
    cap: usize,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(kept.len());
                    if room > 0 {
                        kept.extend_from_slice(&chunk[..n.min(room)]);
                    }
                    if n > room {
                        truncated = true;
                    }
                    // Keep draining past the cap: a spewing child
                    // must never block on a full pipe (deadlock /
                    // false timeout).
                }
                Err(_) => break,
            }
        }
        let _ = tx.send((kept, truncated));
    });
    rx
}

/// A candidate helper binary is trusted only when its canonical
/// path is a root-owned, non-group/world-writable, executable
/// regular file. A symlink into a user-writable location fails.
#[cfg(unix)]
fn trusted_prog_file(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    let canonical = std::fs::canonicalize(path).ok()?;
    let meta = std::fs::metadata(&canonical).ok()?;
    if !(meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0 && meta.mode() & 0o111 != 0)
    {
        return None;
    }
    // Every ancestor must be root-owned and not group/world
    // writable, or the binary can be swapped between check and
    // exec through a writable parent.
    let mut dir = canonical.parent();
    while let Some(d) = dir {
        let m = std::fs::metadata(d).ok()?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return None;
        }
        dir = d.parent();
    }
    Some(canonical)
}

/// Resolve a bare program name in trusted system dirs only.
/// The child PATH is pinned, but `Command::new("udisksctl")`
/// resolution must not depend on the parent's PATH either: a
/// planted `~/bin/udisksctl` must never be the binary that
/// talks to polkit. `/usr/local` is deliberately not searched
/// (locally installed, often user-writable on dev machines),
/// and every candidate must be a root-owned, non-writable
/// canonical executable. Absolute paths get the same check;
/// relative paths with separators are refused.
#[cfg(not(windows))]
fn resolve_trusted_prog(prog: &str) -> std::io::Result<std::path::PathBuf> {
    let path = std::path::Path::new(prog);
    if path.is_absolute() {
        #[cfg(unix)]
        if let Some(trusted) = trusted_prog_file(path) {
            return Ok(trusted);
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("refusing untrusted absolute program path {prog:?}"),
        ));
    }
    if prog.contains('/') || prog.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing relative program path {prog:?}"),
        ));
    }
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let cand = std::path::Path::new(dir).join(prog);
        #[cfg(unix)]
        if let Some(trusted) = trusted_prog_file(&cand) {
            return Ok(trusted);
        }
        #[cfg(not(unix))]
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!("{prog} not found as a trusted binary in system directories"),
    ))
}

/// Run a tool with pinned PATH, cleared environment (small allowlist
/// passthrough for session buses / display / Windows system vars),
/// stdin closed, stdout+stderr drained on threads with byte caps,
/// and a deadline kill. Never a shell.
#[allow(dead_code)]
pub(crate) fn run_bounded_cmd<S: AsRef<std::ffi::OsStr>>(
    prog: &str,
    args: &[S],
    timeout: std::time::Duration,
    cap: usize,
) -> std::io::Result<BoundedOutput> {
    #[cfg(not(windows))]
    let resolved = resolve_trusted_prog(prog)?;
    #[cfg(windows)]
    let resolved = std::path::PathBuf::from(prog);
    let mut cmd = std::process::Command::new(&resolved);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    cmd.env("PATH", r"C:\Windows\System32;C:\Windows");
    #[cfg(not(windows))]
    cmd.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("LANG", "C");
    // Session vars are shape-validated, not passed blindly: a
    // fake session bus / runtime dir must not steer the helper
    // (the direct D-Bus path already ignores bus-address env).
    fn env_ok(key: &str, v: &str) -> bool {
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        match key {
            "DBUS_SESSION_BUS_ADDRESS" => {
                // unix:path=/run/user/<uid>/bus[,guid=...] only.
                let Some(rest) = v.strip_prefix("unix:path=/run/user/") else {
                    return false;
                };
                let (uid, tail) = match rest.split_once('/') {
                    Some(pair) => pair,
                    None => return false,
                };
                digits(uid)
                    && (tail == "bus"
                        || tail.strip_prefix("bus,guid=").is_some_and(|g| {
                            g.len() == 32 && g.bytes().all(|b| b.is_ascii_hexdigit())
                        }))
            }
            "XDG_RUNTIME_DIR" => v.strip_prefix("/run/user/").is_some_and(|uid| digits(uid)),
            "HOME" => v.starts_with('/') && !v.contains("..") && v.len() <= 4096,
            "DISPLAY" => {
                let d = v.strip_prefix(':').unwrap_or(v);
                let (num, screen) = match d.split_once('.') {
                    Some(pair) => pair,
                    None => (d, "0"),
                };
                digits(num) && digits(screen)
            }
            "WAYLAND_DISPLAY" => {
                !v.is_empty()
                    && v.len() <= 64
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    && !v.contains("..")
            }
            "XAUTHORITY" => {
                (v.starts_with("/run/user/") || v.starts_with("/home/") || v.starts_with("/root/"))
                    && !v.contains("..")
                    && v.len() <= 4096
            }
            _ => v.len() <= 4096 && !v.chars().any(|c| c.is_control()),
        }
    }
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "HOME",
        "DISPLAY",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "SystemRoot",
        "SystemDrive",
        "TEMP",
        "TMP",
    ] {
        if let Ok(v) = std::env::var(key) {
            if env_ok(key, &v) {
                cmd.env(key, v);
            }
        }
    }
    let mut child = cmd.spawn()?;
    let out_thread = child.stdout.take().map(|p| drain_capped(p, cap));
    let err_thread = child.stderr.take().map(|p| drain_capped(p, cap));
    let deadline = std::time::Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait()?;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(e);
            }
        }
    };
    // Bounded join: a grandchild inheriting the pipes (daemonised
    // helper, polkit agent) must not hang us past the deadline.
    // A held pipe reports truncated with what we have (nothing).
    let collect = |rx: Option<std::sync::mpsc::Receiver<(Vec<u8>, bool)>>| match rx {
        Some(rx) => rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap_or_else(|_| (Vec::new(), true)),
        None => (Vec::new(), false),
    };
    let (stdout, t1) = collect(out_thread);
    let (stderr, t2) = collect(err_thread);
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2,
    })
}

#[cfg(test)]
mod chunk3_guard_tests {
    use super::*;
    #[test]
    fn non_utf8_arg_refused_not_panicked() {
        assert!(utf8_args([std::ffi::OsString::from("--help")].into_iter()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt as _;
            let bad = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert!(utf8_args([bad].into_iter()).is_err());
        }
    }
    #[test]
    fn symlinked_render_destination_and_parent_refused_victim_intact() {
        let base = std::env::temp_dir().join(format!(
            "crabby-chunk3-render-{}-{}",
            std::process::id(),
            module_path!().replace("::", "-")
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("real/victim.png"), b"keep").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(base.join("real/victim.png"), base.join("link.png"))
                .unwrap();
            std::os::unix::fs::symlink(base.join("real"), base.join("linkdir")).unwrap();
            assert!(write_render_png(base.join("link.png").to_str().unwrap(), b"evil").is_err());
            assert!(
                write_render_png(base.join("linkdir/new.png").to_str().unwrap(), b"evil").is_err()
            );
            assert_eq!(
                std::fs::read(base.join("real/victim.png")).unwrap(),
                b"keep"
            );
        }
        assert!(write_render_png(base.join("real/new.png").to_str().unwrap(), b"png").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn freshness_labels() {
        assert_eq!(freshness_label(0, 100, 30), "capture time unknown");
        assert_eq!(freshness_label(95, 100, 30), "captured 5s ago");
        assert!(freshness_label(0 + 10, 1000, 30).starts_with("stale"));
        assert!(snapshot_is_stale(0, 100, 30));
        assert!(!snapshot_is_stale(95, 100, 30));
    }
    #[test]
    fn mapper_udisks_object_uses_kernel_name_not_mapper_name() {
        let disk = Disk {
            name: "dm-0".into(),
            kind: DiskKind::DeviceMapper,
            model: None,
            vendor: None,
            mapper_name: Some("vg0-home".into()),
            size_bytes: 1 << 30,
            removable: false,
            read_only: false,
            rotational: Some(false),
            partitions: Vec::new(),
            mount_points: Vec::new(),
            filesystem: Some("ext4".into()),
            usage: None,
            label: None,
            uuid: None,
            health: Health::Unknown("fixture".into()),
        };
        assert_eq!(disk.device_path(), "/dev/mapper/vg0-home");
        let mut mgr = DiskManager::with_snapshot(DiskSnapshot {
            disks: vec![disk],
            ..Default::default()
        });
        let mut req = ActionRequest::new(ActionKind::CheckFilesystem, "dm-0", "test");
        req.confirmed = true;
        let plan = mgr.plan(&req).unwrap();
        assert_eq!(
            plan.transport,
            PlanTransport::UdisksCheck {
                object_path: "/org/freedesktop/UDisks2/block_devices/dm_2d0".into()
            }
        );
        // Escaping mapper names never mint a path.
        let mut bad = mgr.snapshot.disks[0].clone();
        bad.mapper_name = Some("../../dev/sda".into());
        assert_eq!(bad.device_path(), "/dev/dm-0");
        assert!(!clean_block_source("/dev/../dev/sda"));
        assert!(!clean_block_source("/dev/mapper/../../sda"));
        assert!(!clean_block_source("/dev/--help"));
        assert!(clean_block_source("/dev/mapper/vg0-home"));
        assert!(clean_block_source("/dev/nvme0n1p2"));
    }

    #[test]
    fn ambiguous_target_and_mounted_label_refused() {
        let mut snap = DiskSnapshot::default();
        let mk = |name: &str| Disk {
            name: name.into(),
            kind: DiskKind::Physical,
            model: None,
            vendor: None,
            mapper_name: None,
            size_bytes: 1 << 30,
            removable: false,
            read_only: false,
            rotational: None,
            partitions: vec![Partition {
                name: "sda1".into(),
                parent: name.into(),
                mount_points: vec!["/run/media/x".into()],
                filesystem: Some("ext4".into()),
                ..Default::default()
            }],
            mount_points: Vec::new(),
            filesystem: None,
            usage: None,
            label: None,
            uuid: None,
            health: Health::Unknown("fixture".into()),
        };
        snap.disks = vec![mk("sda"), mk("sdb")];
        let mut mgr = DiskManager::with_snapshot(snap);
        // Same partition name on two disks: refuse, never first-wins.
        assert!(matches!(
            mgr.actions_for("sda1"),
            Err(ActionError::Denied(_))
        ));
        // Mounted label rename denied even when unambiguous.
        mgr.snapshot.disks.truncate(1);
        let mut req = ActionRequest::new(ActionKind::ChangeLabel, "sda1", "test");
        req.confirmed = true;
        req.new_label = Some("DATA".into());
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));
        // Traversal volume source denied for unmount.
        let vol = Volume {
            source: "/dev/../dev/sda1".into(),
            mount_point: "/run/media/x".into(),
            filesystem: "ext4".into(),
            ..Default::default()
        };
        assert!(matches!(
            actions_for_volume(&vol)[0].permission,
            Permission::Denied(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn bounded_cmd_pipe_holding_grandchild_does_not_hang() {
        let started = std::time::Instant::now();
        let out = run_bounded_cmd(
            "sh",
            &["-c", "(sleep 10 >&2 &) ; echo done"],
            std::time::Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(8));
        assert!(out.truncated);
        // Relative program paths refused; bare names resolve trusted.
        assert!(run_bounded_cmd(
            "./sh",
            &["-c", "true"],
            std::time::Duration::from_secs(5),
            1024
        )
        .is_err());
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_drains_stderr_spew_and_caps() {
        // ~200KB to stderr: must not deadlock/false-timeout.
        let out = run_bounded_cmd(
            "sh",
            &[
                "-c",
                "i=0; while [ $i -lt 3000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx >&2; i=$((i+1)); done; echo done",
            ],
            std::time::Duration::from_secs(20),
            4096,
        )
        .unwrap();
        assert!(!out.timed_out, "stderr spew false-timed-out");
        assert!(out.success());
        assert!(out.stderr.len() <= 4096 && out.truncated);
        assert!(out.stdout_text().contains("done"));
    }
    #[cfg(unix)]
    #[test]
    fn bounded_cmd_deadline_kills() {
        let out = run_bounded_cmd(
            "sleep",
            &["30"],
            std::time::Duration::from_millis(200),
            1024,
        )
        .unwrap();
        assert!(out.timed_out && !out.success());
    }
}

#[cfg(test)]
mod chunk3_args_tests {
    #[test]
    fn duplicate_and_boolean_value_flags_refused() {
        for bad in [
            vec!["--once", "--once"],
            vec!["--fstab=x"],
            vec!["--render", "a.png", "--render=b.png"],
            vec!["--render", "--once"],
            vec!["--render="],
        ] {
            let v: Vec<String> = bad.iter().map(|s| s.to_string()).collect();
            assert!(super::parse_args(v.into_iter()).is_err(), "{bad:?}");
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Args {
    pub theme: Option<ThemeChoice>,
    pub render: Option<String>,
    pub once: bool,
    pub json: bool,
    pub actions_for: Option<String>,
    pub locale: Option<String>,
    pub table_for: Option<String>,
    pub fstab: bool,
    pub help: bool,
}

pub fn parse_args<I: Iterator<Item = String>>(it: I) -> Result<Args, String> {
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {v:?}")),
            None => Ok(()),
        }
    }
    fn take_value<I: Iterator<Item = String>>(
        inline: Option<String>,
        it: &mut std::iter::Peekable<I>,
        name: &str,
    ) -> Result<String, String> {
        let v = match inline {
            Some(v) => v,
            None => match it.peek() {
                Some(n) if !n.starts_with("--") => it.next().unwrap(),
                _ => return Err(format!("{name} needs a value")),
            },
        };
        if v.is_empty() {
            return Err(format!("{name} needs a non-empty value"));
        }
        // Separate values get the same length cap as inline
        // `--flag=value` arguments (which the main loop caps).
        if v.len() > 8192 {
            return Err(format!("{name} value is oversized"));
        }
        Ok(v)
    }
    let mut a = Args::default();
    let mut seen: Vec<&'static str> = Vec::new();
    let mut it = it.peekable();
    while let Some(arg) = it.next() {
        if arg.len() > 8192 {
            return Err("argument is oversized".into());
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        // Duplicate flags (any spelling) are refused.
        let canon: &'static str = match key.as_str() {
            "--help" | "-h" => "--help",
            "--once" => "--once",
            "--json" => "--json",
            "--fstab" => "--fstab",
            "--theme" => "--theme",
            "--render" => "--render",
            "--locale" => "--locale",
            "--table" => "--table",
            "--actions" => "--actions",
            _ => "",
        };
        if !canon.is_empty() {
            if seen.contains(&canon) {
                return Err(format!("{canon} given more than once"));
            }
            seen.push(canon);
        }
        match key.as_str() {
            "--help" | "-h" => {
                no_value(&inline, "--help")?;
                a.help = true;
            }
            "--once" => {
                no_value(&inline, "--once")?;
                a.once = true;
            }
            "--json" => {
                no_value(&inline, "--json")?;
                a.json = true;
            }
            "--fstab" => {
                no_value(&inline, "--fstab")?;
                a.fstab = true;
            }
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme = Some(parse_theme(&v).ok_or(format!("unknown theme {v:?}"))?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                if !["en", "fr", "de", "es"].contains(&v.as_str()) {
                    return Err(format!("--locale needs en|fr|de|es, got {v:?}"));
                }
                a.locale = Some(v);
            }
            "--table" => a.table_for = Some(take_value(inline, &mut it, "--table")?),
            "--actions" => a.actions_for = Some(take_value(inline, &mut it, "--actions")?),
            other => return Err(format!("unknown argument {other:?} (try --help)")),
        }
    }
    // Primary modes are mutually exclusive: silently picking one
    // of --json/--render/--fstab/--table/--actions/--once/--help
    // would hide that the caller asked for two different things.
    // (--theme/--locale are modifiers, not modes.)
    let modes: Vec<&str> = [
        (a.help, "--help"),
        (a.once, "--once"),
        (a.json, "--json"),
        (a.fstab, "--fstab"),
        (a.render.is_some(), "--render"),
        (a.table_for.is_some(), "--table"),
        (a.actions_for.is_some(), "--actions"),
    ]
    .into_iter()
    .filter(|(on, _)| *on)
    .map(|(_, name)| name)
    .collect();
    if modes.len() > 1 {
        return Err(format!(
            "{} are mutually exclusive; give only one primary mode",
            modes.join(" and ")
        ));
    }
    Ok(a)
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

pub const HELP: &str = "\
Crabby Disk Management - disks, partitions and volumes on the Crabby UI engine

Usage: crabby-diskmgr [--theme light|dark|glass] [--render out.png]
                      [--once] [--json] [--actions <id>] [--locale en|fr|de|es]
                      [--table <device-or-image>] [--fstab]

  --theme <name>   Start in Light, Dark or Glass (default: glass;
                   env CRABBY_DISKMGR_THEME works too)
  --render <path>  Render one frame headlessly to a PNG and exit
                   (env CRABBY_DISKMGR_RENDER works too)
  --once           Print a one-shot disk/partition table and exit
  --json           Print the semantic snapshot as JSON and exit
  --actions <id>   Print actions + permissions for a disk, partition
                   or mount point as JSON and exit
  --locale <code>  en/fr/de/es GUI chrome locale (persisted; the header
                   language button cycles it live)
  --table <path>   Read-only GPT/MBR partition-table probe, exit
  --fstab          Print parsed /etc/fstab entries, exit
  --help           This text

Safety: format / create / delete / resize partition are described
and confirmation-gated but DISABLED in this build - they never
execute. Mount/unmount go through udisksctl (polkit decides) and
refuse system mounts.
";
// ---------- PNG writer (no dependencies; same encoder as
// crabby-task-manager, kept per-crate until it moves into render) ----------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += x as u32;
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    (b << 16) | a
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Encode an ARGB framebuffer (`0xAARRGGBB` pixels) as an RGB PNG.
/// Per-row filter choice (None/Sub/Up by signed-byte cost) + a small
/// fixed-Huffman DEFLATE compressor: screenshot-sized output with
/// zero dependencies, readable by every PNG decoder.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    // Checked dimensions/caps/exact pixel count: zero, huge, or
    // mismatched input is an empty vec, never a panic or an
    // unbounded allocation.
    const MAX_DIM: u32 = 16_384;
    const MAX_PIXELS: usize = 32 * 1024 * 1024;
    if width == 0 || height == 0 || width > MAX_DIM || height > MAX_DIM {
        return Vec::new();
    }
    let (w, h) = (width as usize, height as usize);
    let Some(pixel_count) = w.checked_mul(h) else {
        return Vec::new();
    };
    if pixel_count > MAX_PIXELS || pixels.len() != pixel_count {
        return Vec::new();
    }
    let Some(stride) = w.checked_mul(3) else {
        return Vec::new();
    };
    let Some(raw_len) = h.checked_mul(stride + 1) else {
        return Vec::new();
    };
    let mut raw = Vec::with_capacity(raw_len);
    let mut prev = vec![0u8; stride];
    for y in 0..h {
        let mut row = vec![0u8; stride];
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            row[x * 3] = ((px >> 16) & 0xff) as u8;
            row[x * 3 + 1] = ((px >> 8) & 0xff) as u8;
            row[x * 3 + 2] = (px & 0xff) as u8;
        }
        // Candidate filters; cost = sum of |signed byte| (standard heuristic).
        let cost = |f: &[u8]| {
            f.iter()
                .map(|b| (*b as i8).unsigned_abs() as u32)
                .sum::<u32>()
        };
        let sub: Vec<u8> = (0..stride)
            .map(|i| row[i].wrapping_sub(if i >= 3 { row[i - 3] } else { 0 }))
            .collect();
        let up: Vec<u8> = (0..stride).map(|i| row[i].wrapping_sub(prev[i])).collect();
        let (kind, data) = [(0u8, &row), (1, &sub), (2, &up)]
            .into_iter()
            .min_by_key(|(_, f)| cost(f))
            .unwrap();
        raw.push(kind);
        raw.extend_from_slice(data);
        prev = row;
    }
    let mut zlib = vec![0x78, 0x9c];
    zlib.extend_from_slice(&deflate_fixed(&raw));
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

// Fixed-Huffman DEFLATE (RFC 1951 §3.2.6) with greedy LZ77 over a
// hash-chain of 3-byte sequences. One block; window 32 KiB.
struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    nbits: u32,
}
impl BitWriter {
    fn bits(&mut self, value: u32, n: u32) {
        self.acc |= value << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }
    /// Huffman codes are written most-significant-bit first.
    fn code(&mut self, code: u32, n: u32) {
        self.bits(code.reverse_bits() >> (32 - n), n);
    }
    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 {
            self.out.push((self.acc & 0xff) as u8);
        }
        self.out
    }
}

fn lit_code(sym: u16) -> (u32, u32) {
    match sym {
        0..=143 => (0x30 + sym as u32, 8),
        144..=255 => (0x190 + (sym as u32 - 144), 9),
        256..=279 => (sym as u32 - 256, 7),
        _ => (0xc0 + (sym as u32 - 280), 8),
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter {
        out: Vec::with_capacity(data.len() / 4 + 16),
        acc: 0,
        nbits: 0,
    };
    bw.bits(1, 1); // BFINAL
    bw.bits(0b01, 2); // BTYPE = fixed Huffman

    const HASH_BITS: u32 = 15;
    let hash = |i: usize| -> usize {
        let v = (data[i] as u32) << 16 | (data[i + 1] as u32) << 8 | data[i + 2] as u32;
        ((v.wrapping_mul(0x9e37_79b1)) >> (32 - HASH_BITS)) as usize
    };
    let mut head = vec![usize::MAX; 1 << HASH_BITS];
    let mut prev = vec![usize::MAX; data.len()];

    let mut i = 0;
    while i < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 3 <= data.len() {
            let mut cand = head[hash(i)];
            let mut tries = 0;
            while cand != usize::MAX && i - cand <= 32_768 && tries < 8 {
                let max = (data.len() - i).min(258);
                let mut len = 0;
                while len < max && data[cand + len] == data[i + len] {
                    len += 1;
                }
                if len >= 3 && len > best_len {
                    best_len = len;
                    best_dist = i - cand;
                    if len >= max {
                        break;
                    }
                }
                cand = prev[cand];
                tries += 1;
            }
        }
        if best_len >= 3 {
            // Length symbol.
            let li = (0..29)
                .rev()
                .find(|&k| best_len >= LEN_BASE[k] as usize)
                .unwrap();
            let (code, n) = lit_code(257 + li as u16);
            bw.code(code, n);
            if LEN_EXTRA[li] > 0 {
                bw.bits((best_len - LEN_BASE[li] as usize) as u32, LEN_EXTRA[li]);
            }
            let di = (0..30)
                .rev()
                .find(|&k| best_dist >= DIST_BASE[k] as usize)
                .unwrap();
            bw.code(di as u32, 5);
            if DIST_EXTRA[di] > 0 {
                bw.bits((best_dist - DIST_BASE[di] as usize) as u32, DIST_EXTRA[di]);
            }
            // Index every position we skip so later matches stay good.
            for j in i..(i + best_len).min(data.len().saturating_sub(2)) {
                let hh = hash(j);
                prev[j] = head[hh];
                head[hh] = j;
            }
            i += best_len;
        } else {
            let (code, n) = lit_code(data[i] as u16);
            bw.code(code, n);
            if i + 3 <= data.len() {
                let hh = hash(i);
                prev[i] = head[hh];
                head[hh] = i;
            }
            i += 1;
        }
    }
    let (code, n) = lit_code(256);
    bw.code(code, n);
    bw.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn fixture() -> DiskSnapshot {
        let devices = vec![
            RawDevice {
                name: "nvme0n1".into(),
                size_bytes: 512 * GIB,
                model: Some("Example NVMe 512".into()),
                rotational: Some(false),
                partitions: vec![
                    RawPartition {
                        name: "nvme0n1p1".into(),
                        size_bytes: GIB,
                        start_sector: Some(2048),
                        read_only: false,
                    },
                    RawPartition {
                        name: "nvme0n1p2".into(),
                        size_bytes: 400 * GIB,
                        start_sector: Some(2_099_200),
                        read_only: false,
                    },
                    RawPartition {
                        name: "nvme0n1p3".into(),
                        size_bytes: 100 * GIB,
                        start_sector: None,
                        read_only: false,
                    },
                ],
                ..Default::default()
            },
            RawDevice {
                name: "sdb".into(),
                size_bytes: 64 * GIB,
                removable: true,
                rotational: Some(false),
                partitions: vec![RawPartition {
                    name: "sdb1".into(),
                    size_bytes: 63 * GIB,
                    start_sector: Some(2048),
                    read_only: false,
                }],
                ..Default::default()
            },
            RawDevice {
                name: "dm-0".into(),
                size_bytes: 100 * GIB,
                mapper_name: Some("vg0-home".into()),
                ..Default::default()
            },
            RawDevice {
                name: "loop0".into(),
                size_bytes: 0, // empty slot: must be dropped
                ..Default::default()
            },
        ];
        let mounts = parse_proc_mounts(
            "/dev/nvme0n1p1 /boot/efi vfat rw,relatime 0 0\n\
             /dev/nvme0n1p2 / ext4 rw,relatime 0 0\n\
             /dev/mapper/vg0-home /home btrfs rw,noatime 0 0\n\
             /dev/sdb1 /run/media/user/USB\\040Stick exfat rw 0 0\n\
             proc /proc proc rw 0 0\n\
             sysfs /sys sysfs ro 0 0\n\
             tmpfs /run tmpfs rw,nosuid 0 0\n",
        );
        let labels: HashMap<String, String> = [
            ("nvme0n1p2".to_string(), "rootfs".to_string()),
            ("sdb1".to_string(), "USB Stick".to_string()),
        ]
        .into_iter()
        .collect();
        let uuids: HashMap<String, String> = [("nvme0n1p2".to_string(), "aaaa-bbbb".to_string())]
            .into_iter()
            .collect();
        assemble_snapshot(devices, mounts, &labels, &uuids, &|mp| match mp {
            "/" => Some(Usage {
                total_bytes: 400 * GIB,
                free_bytes: 100 * GIB,
                available_bytes: 90 * GIB,
            }),
            "/home" => Some(Usage {
                total_bytes: 100 * GIB,
                free_bytes: 4 * GIB,
                available_bytes: 4 * GIB,
            }),
            _ => None,
        })
    }

    #[test]
    fn parent_and_number_parsing() {
        assert_eq!(parent_disk_name("sda1").as_deref(), Some("sda"));
        assert_eq!(parent_disk_name("sda").as_deref(), None);
        assert_eq!(parent_disk_name("nvme0n1p2").as_deref(), Some("nvme0n1"));
        assert_eq!(parent_disk_name("nvme0n1").as_deref(), None);
        assert_eq!(parent_disk_name("mmcblk0p1").as_deref(), Some("mmcblk0"));
        assert_eq!(parent_disk_name("pmem0p4").as_deref(), Some("pmem0"));
        assert_eq!(parent_disk_name("vdc1").as_deref(), Some("vdc"));
        assert_eq!(parent_disk_name("loop0p1").as_deref(), Some("loop0"));
        assert_eq!(parent_disk_name("dm-1").as_deref(), None);
        assert_eq!(partition_number("nvme0n1p12"), Some(12));
        assert_eq!(partition_number("sdb3"), Some(3));
        assert_eq!(partition_number("sdb"), None);
        assert_eq!(classify_disk("nvme0n1"), DiskKind::Physical);
        assert_eq!(classify_disk("vdc"), DiskKind::Virtual);
        assert_eq!(classify_disk("dm-0"), DiskKind::DeviceMapper);
        assert_eq!(classify_disk("loop0"), DiskKind::Loop);
    }

    #[test]
    fn proof116_partition_names_canonical() {
        // Kernel partition numbers start at 1 and never carry
        // leading zeros; disk-part grammar is per-family.
        for bad in [
            "sda0",
            "sda01",
            "nvme0n1p0",
            "nvme0n1p01",
            "nvmen1p1",
            "nvme0np1",
            "nvme0n1n2p1",
            "nvme0p1",
            "mmcblk0n1p1",
            "mmcblkp1",
            "loop0p0",
            "pmem0p01",
        ] {
            assert_eq!(parent_disk_name(bad), None, "{bad}");
            assert_eq!(partition_number(bad), None, "{bad}");
        }
        assert_eq!(partition_number("nvme10n2p3"), Some(3));
        assert_eq!(partition_number("mmcblk1p12"), Some(12));
        assert_eq!(partition_number("sdaa10"), Some(10));
    }

    #[test]
    fn proc_parsers() {
        let parts = parse_proc_partitions(
            "major minor  #blocks  name\n\n 259        0  500107608 nvme0n1\n 259        1    1048576 nvme0n1p1\n",
        );
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].size_bytes, 500_107_608 * 1024);
        let devs = devices_from_proc_partitions(&parts);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].partitions.len(), 1);
        assert_eq!(devs[0].partitions[0].name, "nvme0n1p1");

        let mounts = parse_proc_mounts(
            "/dev/sdb1 /run/media/user/My\\040Disk exfat ro,nosuid 0 0\nbad line\n",
        );
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].mount_point, "/run/media/user/My Disk");
        assert!(mounts[0].read_only);
        assert_eq!(unescape_mount_field("a\\011b\\134c"), "a\tb\\c");

        assert_eq!(parse_sysfs_sectors("2048\n"), Some(2048 * 512));
        assert_eq!(parse_sysfs_sectors("junk"), None);
        assert_eq!(parse_sysfs_bool("1\n"), Some(true));
        assert_eq!(parse_sysfs_bool("0"), Some(false));
        assert_eq!(parse_sysfs_bool(""), None);
        assert_eq!(
            clean_sysfs_string("Samsung SSD 970   \n").as_deref(),
            Some("Samsung SSD 970")
        );
        assert_eq!(clean_sysfs_string("  \n"), None);
    }

    #[test]
    fn assembly_merges_mounts_labels_and_usage() {
        let snap = fixture();
        // Empty loop dropped; physical disks before device-mapper.
        let names: Vec<&str> = snap.disks.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["nvme0n1", "sdb", "dm-0"]);
        // Pseudo filesystems filtered; tmpfs /run is a real volume.
        assert!(snap.volumes.iter().all(|v| v.filesystem != "proc"));
        assert!(snap.volumes.iter().any(|v| v.mount_point == "/run"));

        let (disk, root) = snap.find_partition("nvme0n1p2").unwrap();
        assert_eq!(disk.name, "nvme0n1");
        assert_eq!(root.filesystem.as_deref(), Some("ext4"));
        assert_eq!(root.label.as_deref(), Some("rootfs"));
        assert_eq!(root.uuid.as_deref(), Some("aaaa-bbbb"));
        assert_eq!(root.mount_points, vec!["/".to_string()]);
        assert!(root.has_system_mount());
        assert_eq!(root.usage.unwrap().used_pct(), 75.0);

        let (_, unmounted) = snap.find_partition("nvme0n1p3").unwrap();
        assert!(!unmounted.is_mounted());
        assert_eq!(unmounted.filesystem, None, "no guessing unmounted fs");

        // Mapper source resolves to the dm device.
        let dm = snap.find_disk("dm-0").unwrap();
        assert_eq!(dm.mount_points, vec!["/home".to_string()]);
        assert_eq!(dm.filesystem.as_deref(), Some("btrfs"));
        assert_eq!(dm.device_path(), "/dev/mapper/vg0-home");
        assert_eq!(dm.usage.unwrap().pressure(), Pressure::Critical);

        // Total capacity counts underlying disks only (no dm double).
        assert_eq!(snap.total_capacity_bytes(), (512 + 64) * GIB);
        assert_eq!(snap.partition_count(), 4);
        assert_eq!(snap.usage_at("/").unwrap().available_bytes, 90 * GIB);
        // 512 - (1 + 400 + 100) = 11 GiB unallocated.
        assert_eq!(
            snap.find_disk("nvme0n1").unwrap().unallocated_bytes(),
            11 * GIB
        );
    }

    #[test]
    fn partition_map_fractions() {
        let snap = fixture();
        let disk = snap.find_disk("nvme0n1").unwrap();
        let segs = partition_map(disk);
        assert_eq!(segs.len(), 4); // 3 partitions + unallocated
        assert_eq!(segs[3].partition, None);
        let sum: f32 = segs.iter().map(|s| s.fraction).sum();
        assert!((sum - 1.0).abs() < 0.001, "fractions sum {sum}");
        assert!(segs.iter().all(|s| s.fraction >= 0.01));
        // Whole-device filesystem (dm-0): single segment.
        let segs = partition_map(snap.find_disk("dm-0").unwrap());
        assert_eq!(segs.len(), 1);
        assert!(segs[0].label.contains("Whole-device"));
    }

    #[test]
    fn usage_and_formatting() {
        let u = Usage {
            total_bytes: 200,
            free_bytes: 50,
            available_bytes: 40,
        };
        assert_eq!(u.used_bytes(), 150);
        assert_eq!(u.used_pct(), 75.0);
        assert_eq!(u.free_pct(), 20.0);
        assert_eq!(Usage::default().used_pct(), 0.0);
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1536), "1.5 KiB");
        assert_eq!(human_bytes(512 * GIB), "512 GiB");
        assert_eq!(human_bytes(2 * 1024 * GIB), "2.0 TiB");
        assert!(is_system_mount("/"));
        assert!(is_system_mount("/boot/efi"));
        assert!(is_system_mount("/home"));
        assert!(!is_system_mount("/run/media/user/USB"));
        assert!(!is_system_mount("/mnt/data"));
        assert!(is_pseudo_fs("proc") && !is_pseudo_fs("ext4"));
    }

    #[test]
    fn destructive_actions_are_gated_and_never_execute() {
        assert!(!DESTRUCTIVE_ACTIONS_ENABLED);
        let mut mgr = DiskManager::with_snapshot(fixture());

        // System partition: denied outright, even with typed name.
        let mut req = ActionRequest::new(ActionKind::Format, "nvme0n1p2", "test");
        req.typed_confirmation = Some("nvme0n1p2".into());
        assert!(matches!(mgr.execute(&req), Err(ActionError::Denied(_))));

        // Non-system partition: typed confirmation is demanded first.
        let req = ActionRequest::new(ActionKind::DeletePartition, "nvme0n1p3", "test");
        assert!(matches!(
            mgr.execute(&req),
            Err(ActionError::TypedConfirmationMismatch { .. })
        ));
        // Wrong typed name: still refused.
        let mut req = ActionRequest::new(ActionKind::DeletePartition, "nvme0n1p3", "test");
        req.typed_confirmation = Some("nvme0n1p2".into());
        assert!(matches!(
            mgr.execute(&req),
            Err(ActionError::TypedConfirmationMismatch { .. })
        ));
        // Correct typed name: gate passes, execution still disabled.
        let mut req = ActionRequest::new(ActionKind::DeletePartition, "nvme0n1p3", "test");
        req.typed_confirmation = Some("nvme0n1p3".into());
        assert!(matches!(
            mgr.execute(&req),
            Err(ActionError::NotImplemented(_))
        ));

        // Descriptors advertise the gate honestly.
        let actions = mgr.actions_for("nvme0n1p3").unwrap();
        let del = actions
            .iter()
            .find(|a| a.kind == ActionKind::DeletePartition)
            .unwrap();
        assert_eq!(del.risk, Risk::Destructive);
        assert!(del.requires_typed_confirmation);
        assert!(!del.permission.is_runnable());

        // Every attempt above was audited.
        assert!(mgr.audit.entries().len() >= 4);
        assert!(mgr
            .audit
            .entries()
            .iter()
            .all(|e| e.actor == "test" || e.actor == "system"));
        assert!(mgr.audit.to_json().contains("\"outcome\":\"refused\""));
    }

    #[test]
    fn check_and_label_plans_via_udisks2() {
        let mut mgr = DiskManager::with_snapshot(fixture());
        // Mounted partition: check denied; unmounted: UDisks2 plan.
        let mut req = ActionRequest::new(ActionKind::CheckFilesystem, "sdb1", "test");
        req.confirmed = true;
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));
        let mut req = ActionRequest::new(ActionKind::CheckFilesystem, "nvme0n1p3", "test");
        req.confirmed = true;
        req.dry_run = true;
        let plan = mgr.plan(&req).unwrap();
        assert_eq!(
            plan.transport,
            PlanTransport::UdisksCheck {
                object_path: "/org/freedesktop/UDisks2/block_devices/nvme0n1p3".into()
            }
        );
        assert!(mgr.execute(&req).unwrap().contains("Dry run"));
        // Label: needs new_label, validated per filesystem.
        let mut req = ActionRequest::new(ActionKind::ChangeLabel, "nvme0n1p3", "test");
        req.confirmed = true;
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));
        req.new_label = Some("  DATA  ".into());
        // Unknown filesystem: label rules cannot be verified.
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));
        for d in &mut mgr.snapshot.disks {
            for part in &mut d.partitions {
                if part.name == "nvme0n1p3" {
                    part.filesystem = Some("ext4".into());
                }
            }
        }
        let plan = mgr.plan(&req).unwrap();
        assert!(matches!(
            plan.transport,
            PlanTransport::UdisksSetLabel { ref label, .. } if label == "DATA"
        ));
        req.new_label = Some("bad/label".into());
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));
        // Object-path escaping + hostile names.
        assert_eq!(
            udisks_block_object_path("dm-0").unwrap(),
            "/org/freedesktop/UDisks2/block_devices/dm_2d0"
        );
        assert!(udisks_block_object_path("../etc").is_none());
        assert!(udisks_block_object_path("sda1;rm").is_none());
        // Per-filesystem label caps.
        assert!(validate_label(Some("vfat"), "TOOLONG LABEL!").is_err());
        assert!(validate_label(Some("ext4"), "0123456789abcdef").is_ok());
        assert!(validate_label(Some("ext4"), "0123456789abcdefg").is_err());
        assert!(validate_label(None, "").is_err());
    }

    #[test]
    fn mount_unmount_plans_and_system_refusal() {
        let mut mgr = DiskManager::with_snapshot(fixture());

        // Unmounting / is denied; unmounting the USB stick plans
        // an udisksctl command but needs confirmation first.
        let mut req = ActionRequest::new(ActionKind::Unmount, "nvme0n1p2", "agent:test");
        req.confirmed = true;
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));

        // Planning is confirmation-free (the plan is what gets
        // confirmed); executing unconfirmed refuses.
        let req = ActionRequest::new(ActionKind::Unmount, "sdb1", "agent:test");
        assert!(mgr.plan(&req).is_ok());
        assert!(matches!(
            mgr.execute(&req),
            Err(ActionError::ConfirmationRequired(_))
        ));
        let mut req = ActionRequest::new(ActionKind::Unmount, "sdb1", "agent:test");
        req.confirmed = true;
        req.dry_run = true;
        let plan = mgr.plan(&req).unwrap();
        assert_eq!(plan.argv, vec!["udisksctl", "unmount", "-b", "/dev/sdb1"]);
        let out = mgr.execute(&req).unwrap();
        assert!(out.contains("Dry run"), "{out}");

        // Mount plan for the unmounted partition.
        let mut req = ActionRequest::new(ActionKind::Mount, "nvme0n1p3", "agent:test");
        req.confirmed = true;
        let plan = mgr.plan(&req).unwrap();
        assert_eq!(
            plan.argv,
            vec!["udisksctl", "mount", "-b", "/dev/nvme0n1p3"]
        );

        // Volume-level actions by mount point.
        let actions = mgr.actions_for("/").unwrap();
        assert!(matches!(actions[0].permission, Permission::Denied(_)));
        let actions = mgr.actions_for("/run/media/user/USB Stick").unwrap();
        assert!(actions[0].permission.is_runnable());

        // Unknown target and inapplicable action.
        assert!(matches!(
            mgr.actions_for("nope0"),
            Err(ActionError::UnknownTarget(_))
        ));
        let req = ActionRequest::new(ActionKind::CreatePartition, "sdb1", "agent:test");
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));
        // usage_for resolves partition, disk and mount point ids.
        assert!(mgr.usage_for("nvme0n1p2").is_some());
        assert!(mgr.usage_for("dm-0").is_some());
        assert!(mgr.usage_for("/home").is_some());
        assert!(mgr.usage_for("sdb1").is_none());
    }

    #[test]
    fn json_snapshot_and_actions() {
        let snap = fixture();
        let json = snapshot_to_json(&snap);
        assert!(json.contains("\"name\":\"nvme0n1\""));
        assert!(json.contains("\"label\":\"rootfs\""));
        assert!(json.contains("\"health\":\"Health unknown"));
        assert!(json.contains("\"total_capacity_bytes\":"));
        assert_eq!(json_str("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        let mgr = DiskManager::with_snapshot(snap);
        let json = actions_to_json(&mgr.actions_for("sdb1").unwrap());
        assert!(json.contains("\"action\":\"unmount\""));
        assert!(json.contains("\"action\":\"format\""));
        assert!(json.contains("DANGEROUS"));
    }

    #[test]
    fn args_parsing() {
        let a = parse_args(["--theme", "dark", "--once"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert!(a.once);
        let a = parse_args(["--render=/tmp/x.png"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.render.as_deref(), Some("/tmp/x.png"));
        // Primary modes are mutually exclusive.
        assert!(parse_args(
            ["--render=/tmp/x.png", "--json"]
                .into_iter()
                .map(String::from)
        )
        .is_err());
        let a = parse_args(["--actions", "sda1"].into_iter().map(String::from)).unwrap();
        assert_eq!(a.actions_for.as_deref(), Some("sda1"));
        assert!(parse_args(["--nope"].into_iter().map(String::from)).is_err());
        assert!(parse_args(["--theme", "neon"].into_iter().map(String::from)).is_err());
    }

    #[test]
    fn health_signals_parse_and_attention() {
        // Real /sys/block/<dev>/stat shape (17 counters).
        let stat =
            "  309721 0 5820128 473032 254679 0 4807104 900000 3 1200000 1700000 0 0 0 0 0 0";
        assert_eq!(parse_block_stat(stat), Some((309721, 254679, 3)));
        assert_eq!(parse_block_stat("1 2 3"), None);
        assert_eq!(parse_block_stat("a b c d e f g h i"), None);

        let ok = health_signals_from_parts(
            Some("live".into()),
            Some("2B2QEXM7".into()),
            Some("pcie".into()),
            Some(stat),
        );
        assert!(ok.attention().is_none());
        let label = Health::Signals(ok).label();
        assert!(label.contains("no SMART verdict"), "{label}");
        assert!(label.contains("firmware 2B2QEXM7"), "{label}");
        assert!(!label.contains("Healthy"), "{label}");

        // Kernel-reported trouble is surfaced, not smoothed over.
        for state in ["offline", "blocked", "dead", "deleting"] {
            let sig = health_signals_from_parts(Some(state.into()), None, None, None);
            let h = Health::Signals(sig);
            assert!(h.needs_attention(), "{state}");
            assert_eq!(h.short_label(), "Attention");
            assert!(h.label().contains(state), "{}", h.label());
        }
        assert_eq!(nvme_controller_name("nvme0n1"), Some("nvme0".into()));
        assert_eq!(nvme_controller_name("nvme12n3p1"), Some("nvme12".into()));
        assert_eq!(nvme_controller_name("sda"), None);
        assert_eq!(nvme_controller_name("nvmen1"), None);
    }

    #[test]
    fn png_encoder_roundtrip() {
        let mut px = vec![0xff16_2c47u32; 200 * 120];
        for (i, p) in px.iter_mut().enumerate() {
            if i % 200 < 8 || (i / 200) % 20 == 0 {
                *p = 0xfff0_6423;
            }
        }
        let png = encode_png_argb(&px, 200, 120);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        let decoded = render::decode_image(&png).expect("decode own png");
        assert_eq!((decoded.width, decoded.height), (200, 120));
        assert_eq!(decoded.pixels, px);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn live_sample_smoke() {
        let snap = sample_disks();
        assert!(!snap.disks.is_empty(), "expected block devices: {snap:?}");
        assert!(snap.disks.iter().all(|d| d.size_bytes > 0));
        // Root/home usage via statvfs should resolve in this VM.
        let usage = statvfs_usage("/").expect("statvfs /");
        assert!(usage.total_bytes > 0);
        assert!(usage.available_bytes <= usage.total_bytes);
        // Health is kernel signals or honest Unknown, never a
        // fabricated SMART verdict (there is no such variant).
        assert!(matches!(
            snap.disks[0].health,
            Health::Unknown(_) | Health::Signals(_)
        ));
        assert!(!snap.disks[0].health.label().contains("Healthy"));
    }

    #[test]
    fn execute_revalidates_identity_against_fresh_sample() {
        // Confirmed unmount of sdb1; fresh sample shows a different
        // stick under the same kernel name (size/label changed).
        // Execution must refuse, never run udisksctl on the swap.
        let mut mgr = DiskManager::with_snapshot(fixture());
        let mut req = ActionRequest::new(ActionKind::Unmount, "sdb1", "test");
        req.confirmed = true;
        req.expected_identity = capture_target_identity(&mgr.snapshot, "sdb1").ok();
        let swapped = {
            let mut snap = fixture();
            let disk = snap.disks.iter_mut().find(|d| d.name == "sdb").unwrap();
            disk.size_bytes = 32 * GIB;
            disk.partitions[0].size_bytes = 31 * GIB;
            disk.partitions[0].label = Some("OTHER".into());
            snap
        };
        let err = mgr
            .execute_with_sampler(&req, move || swapped.clone())
            .unwrap_err();
        assert!(matches!(err, ActionError::Denied(_)), "{err}");
        assert!(
            err.to_string().contains("changed since confirmation"),
            "{err}"
        );

        // Mount state drift: confirmed check on unmounted
        // nvme0n1p3, fresh sample has it mounted.
        let mut mgr = DiskManager::with_snapshot(fixture());
        let mut req = ActionRequest::new(ActionKind::CheckFilesystem, "nvme0n1p3", "test");
        req.confirmed = true;
        req.expected_identity = capture_target_identity(&mgr.snapshot, "nvme0n1p3").ok();
        let mounted = {
            let mut snap = fixture();
            for d in &mut snap.disks {
                for part in &mut d.partitions {
                    if part.name == "nvme0n1p3" {
                        part.mount_points = vec!["/mnt/data".into()];
                    }
                }
            }
            snap
        };
        let err = mgr
            .execute_with_sampler(&req, move || mounted.clone())
            .unwrap_err();
        assert!(err.to_string().contains("mount state"), "{err}");

        // Target disappeared entirely.
        let mut mgr = DiskManager::with_snapshot(fixture());
        let mut req = ActionRequest::new(ActionKind::Unmount, "sdb1", "test");
        req.confirmed = true;
        req.expected_identity = capture_target_identity(&mgr.snapshot, "sdb1").ok();
        let err = mgr
            .execute_with_sampler(&req, DiskSnapshot::default)
            .unwrap_err();
        assert!(err.to_string().contains("disappeared"), "{err}");

        // Identity capture/verify round-trip and ambiguity.
        let snap = fixture();
        let id = capture_target_identity(&snap, "sdb1").unwrap();
        assert!(verify_target_identity(&id, &snap).is_ok());
        let disk_id = capture_target_identity(&snap, "sdb").unwrap();
        assert!(!disk_id.layout.is_empty());
        let mut dup = fixture();
        dup.disks.push(dup.disks[1].clone());
        assert!(capture_target_identity(&dup, "sdb1").is_err());
    }

    #[test]
    fn mounted_partition_destructive_descriptors_denied() {
        let mgr = DiskManager::with_snapshot(fixture());
        // sdb1 is mounted (non-system): destructive kinds denied,
        // not merely NotImplemented.
        let actions = mgr.actions_for("sdb1").unwrap();
        for kind in [
            ActionKind::Format,
            ActionKind::DeletePartition,
            ActionKind::ResizePartition,
        ] {
            let a = actions.iter().find(|a| a.kind == kind).unwrap();
            assert!(
                matches!(a.permission, Permission::Denied(_)),
                "{kind:?} on mounted partition: {:?}",
                a.permission
            );
        }
        // Whole disk with mounted partitions likewise.
        let actions = mgr.actions_for("sdb").unwrap();
        assert!(actions
            .iter()
            .filter(|a| a.kind.is_destructive())
            .all(|a| matches!(a.permission, Permission::Denied(_))));
    }
}

#[cfg(test)]
mod chunk3_audit_tests {
    use super::*;
    #[test]
    fn audit_cap_dropped_and_monotonic_seq() {
        let mut log = AuditLog::new();
        let long = "y".repeat(5000);
        for _ in 0..(AUDIT_CAP + 5) {
            log.record(&long, "act", "tgt", "ok", &long);
        }
        assert_eq!(log.entries().len(), AUDIT_CAP);
        assert_eq!(log.dropped(), 5);
        assert_eq!(log.entries()[0].seq, 6);
        assert_eq!(log.entries().last().unwrap().seq, (AUDIT_CAP + 5) as u64);
        assert!(log.entries()[0].detail.chars().count() <= AUDIT_FIELD_CAP);
    }
}

#[cfg(test)]
mod chunk3_defect_tests {
    use super::*;
    #[test]
    fn capacity_sums_saturate() {
        let mk = |name: &str, size: u64| Disk {
            name: name.into(),
            kind: DiskKind::Physical,
            model: None,
            vendor: None,
            mapper_name: None,
            size_bytes: size,
            removable: false,
            read_only: false,
            rotational: None,
            partitions: vec![],
            mount_points: vec![],
            filesystem: None,
            usage: None,
            label: None,
            uuid: None,
            health: Health::Unknown("x".into()),
        };
        let snap = DiskSnapshot {
            captured_at: 100,
            disks: vec![mk("sda", u64::MAX), mk("sdb", u64::MAX)],
            volumes: vec![],
            shadowed_mount_points: Vec::new(),
            note: String::new(),
            warnings: vec![],
        };
        assert_eq!(snap.total_capacity_bytes(), u64::MAX);
        assert!(snap.freshness_label(105, 30).contains("5s"));
    }
}

#[cfg(test)]
mod proof39_tests {
    use super::*;
    #[test]
    fn proof39_canonical_numbers_and_octal_identity() {
        assert_eq!(parse_block_stat("+1 0 0 0 2 0 0 0 3"), None);
        assert_eq!(parse_block_stat("001 0 0 0 2 0 0 0 3"), None);
        assert_eq!(parse_sysfs_sectors("+001\n"), None);
        assert_eq!(parse_sysfs_sectors("18446744073709551615"), None);
        // Only kernel escapes decode; \057 must not mint a slash.
        assert_eq!(unescape_mount_field(r"/mnt/\057etc"), r"/mnt/\057etc");
        assert_eq!(unescape_mount_field(r"a\000b"), r"a\000b");
        assert_eq!(unescape_mount_field(r"a\040b"), "a b");
    }
    #[test]
    fn proof39_mounts_and_partitions_strict() {
        assert!(parse_proc_mounts("/dev/sda1 / ext4 ro,rw 0 1\n")
            .first()
            .is_some_and(|v| !v.read_only));
        assert!(parse_proc_mounts("/dev/sda1 / ext4 rw,ro 0 1\n")
            .first()
            .is_some_and(|v| v.read_only));
        assert!(parse_proc_mounts("/dev/sda1 / ext4 rw\n").is_empty());
        assert!(parse_proc_mounts("/dev/sda1 / ext4 rw 0 1 extra\n").is_empty());
        assert!(parse_proc_mounts("/dev/sda1 relative ext4 rw 0 1\n").is_empty());
        let p = parse_proc_partitions("8 0 100 sda\n8 0 100 sda\n8 1 99999999999999999999 sda1\n8 2 100 ../evil\n+8 3 100 sda3\n");
        assert_eq!(p.len(), 1);
        assert_eq!(
            sanitize_untrusted("a\u{200b}b\u{2060}c\u{00ad}d\u{061c}e", 99),
            "abcde"
        );
    }
}

#[cfg(test)]
mod proof90_tests {
    use super::*;
    #[test]
    fn proof90_sysfs_bool_and_diskutil_size_strict() {
        assert_eq!(parse_sysfs_bool("1\n"), Some(true));
        assert_eq!(parse_sysfs_bool("0"), Some(false));
        for bad in ["\u{a0}1", "1 ", " 1\n", "1\n\n", "+1", "01"] {
            assert_eq!(parse_sysfs_bool(bad), None, "{bad:?}");
        }
        assert_eq!(parse_diskutil_size("500.3", "GB"), Some(500_300_000_000));
        assert_eq!(parse_diskutil_size("\u{a0}500.3", "GB"), None);
        assert_eq!(parse_diskutil_size("500.3", "\u{a0}GB"), None);
        assert_eq!(parse_diskutil_size("18446.744074", "PB"), None);
    }
    #[test]
    fn proof90_fstab_and_mounts_strict() {
        assert!(table::parse_fstab("UUID=x / ext4;rm defaults 0 1\n").is_empty());
        assert!(table::parse_fstab("UUID=x / ext4 defaults,defaults 0 1\n").is_empty());
        assert!(table::parse_fstab("UUID=x /mnt/../etc ext4 defaults 0 1\n").is_empty());
        assert!(table::parse_fstab("UUID=x // ext4 defaults 0 1\n").is_empty());
        assert_eq!(table::parse_fstab("UUID=x / ext4 defaults 0 1\n").len(), 1);
        // Stacked mounts are retained in kernel order (last is
        // the visible layer); device state must see both.
        let m = parse_proc_mounts("/dev/sda1 / ext4 ro 0 1\n/dev/sdb1 / ext4 rw 0 1\n");
        assert_eq!(m.len(), 2, "{m:?}");
        assert_eq!(m[1].source, "/dev/sdb1");
        assert!(!m[1].read_only);
    }
}

#[cfg(test)]
mod proof103_tests {
    use super::*;
    #[test]
    fn proof103_validate_label_format_spoof_refused() {
        for c in ['\u{034f}', '\u{202e}', '\u{180b}', '\u{fffc}', '\u{e0001}'] {
            assert!(
                validate_label(Some("ext4"), &format!("DATA{c}")).is_err(),
                "U+{:04X}",
                c as u32
            );
        }
        assert!(validate_label(Some("ext4"), "DATA").is_ok());
    }
}

#[cfg(test)]
mod proof109_tests {
    use super::*;
    #[test]
    fn proof109_canonical_parity_extra_format_set() {
        for c in [
            '\u{13430}',
            '\u{1343f}',
            '\u{fdd0}',
            '\u{fdef}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{fffe}',
            '\u{ffff}',
            '\u{1fffe}',
            '\u{10ffff}',
        ] {
            assert!(is_format_spoof(c), "{c:?}");
            assert_eq!(sanitize_untrusted(&format!("a{c}b"), 80), "ab");
        }
    }
}

#[cfg(test)]
mod proof168_tests {
    use super::*;
    #[test]
    fn proof168_kernel_shape_exact() {
        // block stat: single ASCII spaces, optional one trailing LF only.
        assert_eq!(parse_block_stat("1 0 0 0 2 0 0 0 3\n"), Some((1, 2, 3)));
        assert_eq!(parse_block_stat("  1 0 0 0 2 0 0 0 3"), Some((1, 2, 3)));
        for bad in [
            "1\t0 0 0 2 0 0 0 3",
            "1\u{00a0}0 0 0 2 0 0 0 3",
            "1 0 0 0 2 0 0 0 3 ",
            "1 0 0 0 2 0 0 0 3\r\n",
            "1 0 0 0 2 0 0 0 3\n4 0 0 0 5 0 0 0 6\n",
            "1 0 0 0 2 0 0 0 3\n\n",
        ] {
            assert_eq!(parse_block_stat(bad), None, "{bad:?}");
        }
        // proc partitions/mounts: tab/NBSP/CR separators mint no record.
        assert_eq!(
            parse_proc_partitions("   8        0     100 sda\n").len(),
            1
        );
        for bad in [
            "8\t0 100 sda\n",
            "8\u{00a0}0 100 sda\n",
            "8 0 100 sda\r\n",
            "8 0 100 sda \n",
        ] {
            assert!(parse_proc_partitions(bad).is_empty(), "{bad:?}");
        }
        assert_eq!(parse_proc_mounts("/dev/sda1 / ext4 rw 0 1\n").len(), 1);
        for bad in [
            "/dev/sda1\t/ ext4 rw 0 1\n",
            "/dev/sda1\u{00a0}/ ext4 rw 0 1\n",
            "/dev/sda1 / ext4 rw 0 1\r\n",
            "/dev/sda1  / ext4 rw 0 1\n",
            " /dev/sda1 / ext4 rw 0 1\n",
        ] {
            assert!(parse_proc_mounts(bad).is_empty(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod audit_disk3_lib_tests {
    use super::*;

    fn disk(name: &str, mapper: Option<&str>, parts: Vec<Partition>) -> Disk {
        Disk {
            name: name.into(),
            kind: classify_disk(name),
            model: None,
            vendor: None,
            mapper_name: mapper.map(str::to_string),
            size_bytes: 1 << 30,
            removable: false,
            read_only: false,
            rotational: None,
            partitions: parts,
            mount_points: Vec::new(),
            filesystem: None,
            usage: None,
            label: None,
            uuid: None,
            health: Health::Unknown("fixture".into()),
        }
    }

    fn part(name: &str, parent: &str, mounts: &[&str]) -> Partition {
        Partition {
            name: name.into(),
            parent: parent.into(),
            size_bytes: 1 << 29,
            filesystem: Some("ext4".into()),
            mount_points: mounts.iter().map(|m| m.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn mount_knowledge_incomplete_fails_closed() {
        // Over the record cap, and unparseable records: incomplete.
        let many = "/dev/sda1 /mnt/x ext4 rw 0 0\n".repeat(MAX_MOUNT_RECORDS + 1);
        let (_, complete) = parse_proc_mounts_checked(&many);
        assert!(!complete);
        let (_, complete) = parse_proc_mounts_checked("/dev/sda1 / ext4 rw 0 1\nnot a record\n");
        assert!(!complete);
        let (_, complete) = parse_proc_mounts_checked("/dev/sda1 / ext4 rw 0 1\n");
        assert!(complete);

        // Tab/newline mount points are retained exactly, escaped
        // only for display.
        let (mounts, complete) =
            parse_proc_mounts_checked("/dev/sdb1 /run/media/a\\011b\\012c ext4 rw 0 0\n");
        assert!(complete);
        assert_eq!(mounts[0].mount_point, "/run/media/a\tb\nc");
        assert_eq!(
            escape_mount_display(&mounts[0].mount_point),
            "/run/media/a\\011b\\012c"
        );

        // Incomplete snapshot: every mutation denied, never
        // read as "unmounted".
        let mut snap = DiskSnapshot {
            disks: vec![disk("sdb", None, vec![part("sdb1", "sdb", &[])])],
            ..Default::default()
        };
        snap.mark_mount_knowledge_incomplete("/proc/mounts is unreadable");
        assert!(!snap.mount_knowledge_complete());
        assert!(snapshot_to_json(&snap).contains("\"mount_knowledge_complete\":false"));
        let mut mgr = DiskManager::with_snapshot(snap);
        for kind in [
            ActionKind::Mount,
            ActionKind::Unmount,
            ActionKind::CheckFilesystem,
            ActionKind::ChangeLabel,
        ] {
            let mut req = ActionRequest::new(kind, "sdb1", "test");
            req.confirmed = true;
            req.new_label = Some("DATA".into());
            assert!(
                matches!(mgr.plan(&req), Err(ActionError::Denied(_))),
                "{kind:?} must fail closed"
            );
        }
        assert!(mgr
            .actions_for("sdb1")
            .unwrap()
            .iter()
            .all(|a| !a.permission.is_runnable()));

        // Fresh sample turning incomplete refuses execution.
        let good = DiskSnapshot {
            disks: vec![disk(
                "sdb",
                None,
                vec![part("sdb1", "sdb", &["/run/media/x"])],
            )],
            ..Default::default()
        };
        let mut mgr = DiskManager::with_snapshot(good.clone());
        let mut req = ActionRequest::new(ActionKind::Unmount, "sdb1", "test");
        req.confirmed = true;
        req.expected_identity = capture_target_identity(&mgr.snapshot, "sdb1").ok();
        let err = mgr
            .execute_with_sampler(&req, || {
                let mut s = good.clone();
                s.mark_mount_knowledge_incomplete("truncated");
                s
            })
            .unwrap_err();
        assert!(err.to_string().contains("incomplete"), "{err}");
    }

    #[test]
    fn bounded_read_detects_truncation_cap_plus_one() {
        let dir = std::env::temp_dir().join(format!("crabby-disk3-bounded-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mounts");
        std::fs::write(&path, "12345").unwrap();
        assert_eq!(
            read_bounded_text_checked(&path, 5),
            Some(("12345".into(), false))
        );
        assert_eq!(
            read_bounded_text_checked(&path, 4),
            Some(("1234".into(), true))
        );
        assert_eq!(read_bounded_text_checked(&dir.join("nope"), 4), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stacked_and_file_bind_mounts_retained_in_device_state() {
        let devices = vec![
            RawDevice {
                name: "sda".into(),
                size_bytes: 1 << 30,
                partitions: vec![RawPartition {
                    name: "sda1".into(),
                    size_bytes: 1 << 29,
                    start_sector: None,
                    read_only: false,
                }],
                ..Default::default()
            },
            RawDevice {
                name: "sdb".into(),
                size_bytes: 1 << 30,
                partitions: vec![RawPartition {
                    name: "sdb1".into(),
                    size_bytes: 1 << 29,
                    start_sector: None,
                    read_only: false,
                }],
                ..Default::default()
            },
        ];
        // sda1 shadowed under sdb1 on /data, plus a file-bind of
        // sda1 on a real file (this crate's Cargo.toml).
        let file_bind = format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR"));
        let mounts = parse_proc_mounts(&format!(
            "/dev/sda1 /data ext4 rw 0 0\n\
             /dev/sdb1 /data ext4 rw 0 0\n\
             /dev/sda1 {file_bind} ext4 rw 0 0\n"
        ));
        let snap = assemble_snapshot(devices, mounts, &HashMap::new(), &HashMap::new(), &|_| None);
        let (_, a) = snap.find_partition("sda1").unwrap();
        assert!(a.mount_points.contains(&"/data".to_string()), "{a:?}");
        assert!(a.mount_points.contains(&file_bind), "{a:?}");
        // Display volumes: topmost /data only, no file-bind row.
        assert_eq!(snap.volumes.len(), 1);
        assert_eq!(snap.volumes[0].source, "/dev/sdb1");
    }

    #[test]
    fn layout_fingerprint_length_prefixed_no_colon_collision() {
        let mk = |label: &str, uuid: &str| {
            let mut p = part("sda1", "sda", &[]);
            p.label = Some(label.into());
            p.uuid = Some(uuid.into());
            DiskSnapshot {
                disks: vec![disk("sda", None, vec![p])],
                ..Default::default()
            }
        };
        // Colon-joined these would collide: "a:b" + "c" vs "a" + "b:c".
        let one = capture_target_identity(&mk("a:b", "c"), "sda").unwrap();
        let two = capture_target_identity(&mk("a", "b:c"), "sda").unwrap();
        assert_ne!(one.layout, two.layout);
        assert_eq!(one.label.as_deref(), Some("a:b"));
        assert_eq!(one.uuid.as_deref(), Some("c"));
        // Volume identity binds label/uuid via its device.
        let mut p = part("sdb1", "sdb", &["/run/media/x"]);
        p.label = Some("USB".into());
        p.uuid = Some("1234-ABCD".into());
        let snap = DiskSnapshot {
            disks: vec![disk("sdb", None, vec![p])],
            volumes: vec![Volume {
                source: "/dev/sdb1".into(),
                mount_point: "/run/media/x".into(),
                filesystem: "exfat".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let vol = capture_target_identity(&snap, "/run/media/x").unwrap();
        assert_eq!(vol.label.as_deref(), Some("USB"));
        assert_eq!(vol.uuid.as_deref(), Some("1234-ABCD"));
        assert_eq!(vol.parent.as_deref(), Some("sdb"));
    }

    #[test]
    fn unmount_refused_for_multiple_mount_points() {
        let snap = DiskSnapshot {
            disks: vec![disk(
                "sdb",
                None,
                vec![part("sdb1", "sdb", &["/run/media/a", "/mnt/b"])],
            )],
            volumes: vec![
                Volume {
                    source: "/dev/sdb1".into(),
                    mount_point: "/run/media/a".into(),
                    filesystem: "ext4".into(),
                    ..Default::default()
                },
                Volume {
                    source: "/dev/sdb1".into(),
                    mount_point: "/mnt/b".into(),
                    filesystem: "ext4".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let mut mgr = DiskManager::with_snapshot(snap);
        for target in ["sdb1", "/run/media/a"] {
            let mut req = ActionRequest::new(ActionKind::Unmount, target, "test");
            req.confirmed = true;
            assert!(
                matches!(mgr.plan(&req), Err(ActionError::Denied(_))),
                "{target}"
            );
            assert!(mgr
                .actions_for(target)
                .unwrap()
                .iter()
                .find(|a| a.kind == ActionKind::Unmount)
                .is_some_and(|a| matches!(a.permission, Permission::Denied(_))));
        }
    }

    #[cfg(unix)]
    #[test]
    fn udisks_reply_exact_shape_only() {
        use platform::dbus::Value as V;
        assert!(udisks_reply_outcome("Check", None, &[V::Bool(true)]).is_ok());
        assert!(udisks_reply_outcome("Check", None, &[V::Bool(false)]).is_err());
        // Non-Bool / extra values / empty: failure, not success.
        assert!(udisks_reply_outcome("Check", None, &[V::UInt32(1)]).is_err());
        assert!(udisks_reply_outcome("Check", None, &[V::Bool(true), V::Bool(true)]).is_err());
        assert!(udisks_reply_outcome("Check", None, &[]).is_err());
        assert!(udisks_reply_outcome("SetLabel", Some("DATA"), &[]).is_ok());
        assert!(udisks_reply_outcome("SetLabel", Some("DATA"), &[V::Bool(true)]).is_err());
        assert!(udisks_reply_outcome("Repair", None, &[]).is_err());
    }

    #[test]
    fn render_png_no_clobber_png_only_mode_0600() {
        let base = std::env::temp_dir().join(format!("crabby-disk3-render-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let dest = base.join("shot.png");
        assert!(write_render_png(dest.to_str().unwrap(), b"png-bytes").is_ok());
        assert_eq!(std::fs::read(&dest).unwrap(), b"png-bytes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let meta = std::fs::metadata(&dest).unwrap();
            assert_eq!(meta.mode() & 0o777, 0o600);
            assert_eq!(meta.nlink(), 1);
        }
        // Existing destination refused, bytes intact, no temp left.
        assert!(write_render_png(dest.to_str().unwrap(), b"evil").is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), b"png-bytes");
        // Non-.png refused.
        assert!(write_render_png(base.join("shot.txt").to_str().unwrap(), b"x").is_err());
        assert!(write_render_png(base.join("shot").to_str().unwrap(), b"x").is_err());
        #[cfg(unix)]
        {
            // Hard-linked destination refused; victim intact.
            let victim = base.join("victim.png");
            std::fs::write(&victim, b"keep").unwrap();
            let linked = base.join("linked.png");
            std::fs::hard_link(&victim, &linked).unwrap();
            assert!(write_render_png(linked.to_str().unwrap(), b"evil").is_err());
            assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        }
        let leftovers: Vec<_> = std::fs::read_dir(&base)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cli_modes_mutually_exclusive_and_values_capped() {
        let parse = |v: &[&str]| parse_args(v.iter().map(|s| s.to_string()));
        for combo in [
            vec!["--json", "--once"],
            vec!["--json", "--render", "x.png"],
            vec!["--fstab", "--table", "/dev/sda"],
            vec!["--actions", "sda1", "--once"],
            vec!["--help", "--json"],
            vec!["--help", "--render", "x.png"],
            vec!["--table", "/dev/sda", "--actions", "sda1"],
        ] {
            assert!(parse(&combo).is_err(), "{combo:?}");
        }
        // Modifiers still combine with one mode.
        assert!(parse(&["--theme", "dark", "--locale", "fr", "--json"]).is_ok());
        // Separate flag values are length-capped like inline ones.
        let big = "x".repeat(8193);
        assert!(parse_args(["--render".to_string(), big.clone()].into_iter()).is_err());
        assert!(parse_args([format!("--render={big}")].into_iter()).is_err());
        assert!(parse_args(["--actions".to_string(), big].into_iter()).is_err());
    }

    #[test]
    fn png_encoder_checked_and_partition_map_saturates() {
        assert!(encode_png_argb(&[], 0, 10).is_empty());
        assert!(encode_png_argb(&[], 10, 0).is_empty());
        assert!(encode_png_argb(&[], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[0xff000000], 2, 1).is_empty());
        assert!(encode_png_argb(&[0xff000000; 3], 2, 1).is_empty());
        assert!(!encode_png_argb(&[0xff000000; 2], 2, 1).is_empty());
        let mut d = disk(
            "sda",
            None,
            vec![part("sda1", "sda", &[]), part("sda2", "sda", &[])],
        );
        d.size_bytes = u64::MAX;
        d.partitions[0].size_bytes = u64::MAX;
        d.partitions[1].size_bytes = u64::MAX;
        let segs = partition_map(&d);
        assert!(segs.iter().all(|s| s.fraction.is_finite()));
    }

    #[test]
    fn duplicate_mapper_ambiguous_and_system_subtrees() {
        let devices = vec![
            RawDevice {
                name: "dm-0".into(),
                size_bytes: 1 << 30,
                mapper_name: Some("vg-home".into()),
                ..Default::default()
            },
            RawDevice {
                name: "dm-1".into(),
                size_bytes: 1 << 30,
                mapper_name: Some("vg-home".into()),
                ..Default::default()
            },
        ];
        let mounts = parse_proc_mounts("/dev/mapper/vg-home /home ext4 rw 0 0\n");
        let snap = assemble_snapshot(devices, mounts, &HashMap::new(), &HashMap::new(), &|_| None);
        // Attributed to neither; warning recorded.
        assert!(snap.disks.iter().all(|d| d.mount_points.is_empty()));
        assert!(snap.warnings.iter().any(|w| w.contains("duplicate mapper")));
        let mut mgr = DiskManager::with_snapshot(snap);
        let mut req = ActionRequest::new(ActionKind::Mount, "dm-0", "test");
        req.confirmed = true;
        assert!(matches!(mgr.plan(&req), Err(ActionError::Denied(_))));

        for sys in [
            "/home/alice",
            "/var/lib/docker",
            "/root/data",
            "/efi/boot",
            "/home",
            "/var",
        ] {
            assert!(is_system_mount(sys), "{sys}");
        }
        for removable in [
            "/run/media/user/USB",
            "/media/usb",
            "/mnt/data",
            "/media",
            "/mnt",
        ] {
            assert!(!is_system_mount(removable), "{removable}");
        }
        // Prefix boundary: /home2 is not /home.
        assert!(!is_system_mount("/home2/alice"));
        assert!(!is_system_mount("/var2/lib"));
    }

    #[test]
    fn label_validation_fat_ntfs_reserved_unknown() {
        for c in ['*', '?', '<', '>', '|', ':', '"'] {
            assert!(
                validate_label(Some("vfat"), &format!("DA{c}TA")).is_err(),
                "{c}"
            );
            assert!(
                validate_label(Some("ntfs"), &format!("DA{c}TA")).is_err(),
                "{c}"
            );
        }
        for reserved in ["CON", "con.txt", "PRN", "AUX", "NUL", "COM1", "lpt9"] {
            assert!(
                validate_label(Some("ntfs"), reserved).is_err(),
                "{reserved}"
            );
        }
        for bad in [".", "..", "-DATA"] {
            assert!(validate_label(Some("ext4"), bad).is_err(), "{bad}");
            assert!(validate_label(Some("vfat"), bad).is_err(), "{bad}");
        }
        // Unknown filesystem refused outright.
        assert!(validate_label(None, "DATA").is_err());
        assert!(validate_label(Some("mysteryfs"), "DATA").is_err());
        assert!(validate_label(Some("ext4"), "DATA").is_ok());
        assert!(validate_label(Some("ntfs"), "My Disk").is_ok());
    }

    #[test]
    fn audit_unknown_and_ambiguous_execute_recorded_dropped_in_json() {
        let mut mgr = DiskManager::with_snapshot(DiskSnapshot::default());
        let mut req = ActionRequest::new(ActionKind::Mount, "nope0", "test");
        req.confirmed = true;
        assert!(matches!(
            mgr.execute_with_sampler(&req, DiskSnapshot::default),
            Err(ActionError::UnknownTarget(_))
        ));
        assert_eq!(mgr.audit.entries().len(), 1);
        assert_eq!(mgr.audit.entries()[0].outcome, "refused");

        let snap = DiskSnapshot {
            disks: vec![
                disk("sda", None, vec![part("sda1", "sda", &[])]),
                disk("sdb", None, vec![part("sda1", "sdb", &[])]),
            ],
            ..Default::default()
        };
        let mut mgr = DiskManager::with_snapshot(snap);
        let mut req = ActionRequest::new(ActionKind::Mount, "sda1", "test");
        req.confirmed = true;
        assert!(mgr
            .execute_with_sampler(&req, DiskSnapshot::default)
            .is_err());
        assert_eq!(mgr.audit.entries().len(), 1);

        let mut log = AuditLog::new();
        for _ in 0..(AUDIT_CAP + 3) {
            log.record("a", "mount", "sda1", "refused", "x");
        }
        let json = log.to_json();
        assert!(json.contains("\"dropped\":3"), "{json:.80}");
        assert!(json.contains("\"entries\":["));
    }

    #[test]
    fn json_str_escapes_del_c1_separators_bidi() {
        let s = json_str("a\u{7f}b\u{85}c\u{2028}d\u{2029}e\u{202e}f\u{2066}g\u{61c}h");
        for raw in [
            '\u{7f}', '\u{85}', '\u{2028}', '\u{2029}', '\u{202e}', '\u{2066}', '\u{61c}',
        ] {
            assert!(!s.contains(raw), "{s:?}");
        }
        assert!(s.contains("\\u007f") && s.contains("\\u0085"));
        assert!(s.contains("\\u2028") && s.contains("\\u2029") && s.contains("\\u202e"));
        // Astral format char escapes as a surrogate pair.
        assert!(json_str("\u{e0001}").contains("\\udb40\\udc01"));
    }

    #[cfg(unix)]
    #[test]
    fn trusted_helper_no_usr_local_and_output_sanitized() {
        // A binary that exists only in /usr/local/bin must not
        // resolve through the trusted search.
        for name in ["clang", "lld", "wasm-ld"] {
            let local = format!("/usr/local/bin/{name}");
            let in_system = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
                .iter()
                .any(|d| std::path::Path::new(&format!("{d}/{name}")).exists());
            if std::path::Path::new(&local).exists() && !in_system {
                assert!(resolve_trusted_prog(name).is_err(), "{name}");
            }
        }
        // Sanitized, capped subprocess output.
        let dirty = sanitize_subprocess_output(b"ok\x1b[31mred\xe2\x80\xaeevil\n");
        assert!(
            !dirty.contains('\x1b') && !dirty.contains('\u{202e}'),
            "{dirty:?}"
        );
        let big = sanitize_subprocess_output(&vec![b'x'; 100_000]);
        assert!(big.chars().count() <= 8192 + 32 && big.contains("capped"));
        // Truncation is surfaced in the run_argv result.
        let out = run_argv(&[
            "sh".into(),
            "-c".into(),
            "i=0; while [ $i -lt 5000 ]; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; i=$((i+1)); done"
                .into(),
        ])
        .unwrap();
        assert!(out.contains("truncated"), "{:.120}", out);
    }
}

#[cfg(test)]
mod disk4_lib_tests {
    use super::*;
    #[test]
    fn empty_mount_table_is_incomplete_and_secrets_redacted() {
        assert!(!parse_proc_mounts_checked("").1);
        assert!(!parse_proc_mounts_checked("\n\n").1);
        let (vols, complete) = parse_proc_mounts_checked(
            "//alice:hunter2@server/share?token=abc123 /mnt/share cifs rw,username=alice,password=pw,def,uid=1000 0 0\n",
        );
        assert!(complete);
        let v = &vols[0];
        for secret in ["hunter2", "abc123", "alice", "pw", "def"] {
            assert!(!v.source.contains(secret), "source {}", v.source);
            assert!(!v.options.contains(secret), "options {}", v.options);
        }
        assert!(v.options.contains("uid=1000"));
    }
    #[test]
    fn system_mount_dot_spelling_and_reserved_sources() {
        assert!(is_system_mount("/media/../etc"));
        assert!(is_system_mount("/mnt/../home"));
        assert!(!is_system_mount("/media/alice/stick"));
        assert!(!clean_block_source("/dev/mapper/control"));
        assert!(!clean_block_source("/dev/null"));
        assert!(!clean_block_source("/dev/mapper"));
        assert!(clean_block_source("/dev/sda1"));
        assert!(clean_block_source("/dev/mapper/vg-root"));
    }
    #[cfg(unix)]
    #[test]
    fn render_refuses_symlinked_ancestor_above_missing_dir() {
        let base = std::env::temp_dir().join(format!("disk4-render-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("victim")).unwrap();
        std::os::unix::fs::symlink(base.join("victim"), base.join("link")).unwrap();
        let dest = base.join("link/newdir/out.png");
        assert!(write_render_png(dest.to_str().unwrap(), b"png").is_err());
        assert!(
            !base.join("victim/newdir").exists(),
            "must not create through symlink"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod disk5_tests {
    use super::*;

    #[test]
    fn redaction_multi_fragment_and_fstab_secrets() {
        assert_eq!(
            redact_mount_options("password=a,b,c,rw"),
            "password=***,***,***,rw"
        );
        assert_eq!(
            redact_mount_options("rw,credentials=/etc/cred,uid=1000"),
            "rw,credentials=***,uid=1000"
        );
        assert_eq!(
            redact_mount_source("//user:pass@host/share?token=a&b&x=1;session=s;t"),
            "//***@host/share?token=***"
        );
        assert_eq!(
            redact_mount_source("bob:secretpw@host:/export"),
            "***@host:/export"
        );
        let entries = crate::table::parse_fstab(
            "//user:pass@host/share /mnt/share cifs password=hunter2,uid=1000 0 0\n",
        );
        assert_eq!(entries.len(), 1);
        let debug = format!("{:?}", entries[0]);
        assert!(
            !debug.contains("hunter2") && !debug.contains("pass@"),
            "{debug}"
        );
    }

    #[test]
    fn shadowed_mount_unmount_refused_and_identity_bound() {
        let devices = vec![RawDevice {
            name: "sdb".into(),
            size_bytes: 64 << 30,
            removable: true,
            partitions: vec![RawPartition {
                name: "sdb1".into(),
                size_bytes: 63 << 30,
                start_sector: Some(2048),
                read_only: false,
            }],
            ..Default::default()
        }];
        let mounts =
            parse_proc_mounts("/dev/sdb1 /mnt/data ext4 rw 0 0\ntmpfs /mnt/data tmpfs rw 0 0\n");
        let snap = assemble_snapshot(devices, mounts, &HashMap::new(), &HashMap::new(), &|_| None);
        assert_eq!(snap.shadowed_mount_points, vec!["/mnt/data".to_string()]);
        let mut mgr = DiskManager::with_snapshot(snap);
        let actions = mgr.actions_for("sdb1").unwrap();
        let unmount = actions
            .iter()
            .find(|a| a.kind == ActionKind::Unmount)
            .unwrap();
        assert!(matches!(unmount.permission, Permission::Denied(_)));

        // Plan carries identity; execute with a stale bound
        // identity (device swapped after refresh) refuses.
        let devices2 = vec![RawDevice {
            name: "sdb".into(),
            size_bytes: 32 << 30,
            removable: true,
            partitions: vec![RawPartition {
                name: "sdb1".into(),
                size_bytes: 31 << 30,
                start_sector: Some(2048),
                read_only: false,
            }],
            ..Default::default()
        }];
        let snap2 = assemble_snapshot(
            devices2,
            parse_proc_mounts("/dev/sdb1 /mnt/data ext4 rw 0 0\n"),
            &HashMap::new(),
            &HashMap::new(),
            &|_| None,
        );
        let identity = capture_target_identity(&snap2, "sdb1").unwrap();
        let mut req = ActionRequest::new(ActionKind::Unmount, "sdb1", "test");
        req.confirmed = true;
        req.dry_run = true;
        req.expected_identity = Some(identity);
        // mgr snapshot is the 64 GiB device: bound identity is stale.
        assert!(matches!(mgr.execute(&req), Err(ActionError::Denied(_))));
    }

    #[test]
    fn whole_disk_families_system_mounts_and_human_bytes() {
        assert_eq!(parent_disk_name("sr0"), None);
        assert_eq!(parent_disk_name("md0"), None);
        assert_eq!(parent_disk_name("zram1"), None);
        assert_eq!(parent_disk_name("sda1").as_deref(), Some("sda"));
        assert!(is_system_mount("/opt/app"));
        assert!(is_system_mount("/srv/data"));
        assert!(is_system_mount("/System/Library"));
        assert!(!is_system_mount("/media/user/USB"));
        assert_eq!(human_bytes(1024 * 1024 - 1), "1.0 MiB");
        // exFAT label limit is UTF-16 units: 11 two-byte chars pass.
        assert!(validate_label(Some("exfat"), "ééééééééééé").is_ok());
        assert!(validate_label(Some("exfat"), "éééééééééééé").is_err());
    }

    #[test]
    fn windows_target_unambiguous_and_macos_incomplete() {
        let snap = crate::winmac::snapshot_from_windows_volumes(vec![WindowsVolume {
            letter: "D:".into(),
            label: "Data".into(),
            filesystem: "NTFS".into(),
            drive_type: 3,
            usage: Some(Usage {
                total_bytes: 1000,
                free_bytes: 500,
                available_bytes: 500,
            }),
            serial: Some(7),
        }]);
        let mgr = DiskManager::with_snapshot(snap);
        assert!(mgr.actions_for("D:").is_ok());
        assert!(capture_target_identity(&mgr.snapshot, "D:").is_ok());

        let list = "/dev/disk0 (internal, physical):\n   #:                       TYPE NAME                    SIZE       IDENTIFIER\n   0:      GUID_partition_scheme                        *500.3 GB   disk0\n   1:                        EFI EFI                     314.6 MB   disk0s1\n   2:       Microsoft Basic Data BOOTCAMP                 50.0 GB   disk0s2\n";
        let disks = parse_diskutil_list(list);
        assert_eq!(
            disks[0].partitions[1].filesystem.as_deref(),
            Some("Microsoft Basic Data")
        );
        assert_eq!(disks[0].partitions[1].label.as_deref(), Some("BOOTCAMP"));
        let snap = snapshot_from_diskutil(list, &[]);
        assert!(!snap.mount_knowledge_complete());
    }

    #[test]
    fn health_and_planner_bounds() {
        let mut d = vec![0u8; 512];
        d[3] = 100;
        d[4] = 10;
        d[6] = 1; // endurance group warning, not reserved
        d[216] = 9; // thermal transition counter, not reserved
        let h = crate::health::parse_nvme_health_log(&d).unwrap();
        assert!(!h.reserved_nonzero);
        assert_eq!(h.endurance_group_warning, 1);
        assert_ne!(h.assessment().verdict, crate::health::HealthVerdict::Ok);
    }
}

#[cfg(test)]
mod disk6_tests {
    use super::*;

    #[test]
    fn query_tail_and_option_resumption_redaction() {
        // No resumption after a secret query parameter.
        assert_eq!(
            redact_mount_source("//host/share?token=abc&x=TAIL"),
            "//host/share?token=***"
        );
        assert_eq!(
            redact_mount_source("//host/share?token=abc&&TAIL"),
            "//host/share?token=***"
        );
        assert_eq!(
            redact_mount_source("//host/share;password=hunter2"),
            "//host/share;password=***"
        );
        assert_eq!(
            redact_mount_source("//host/share?token:abc&x=1"),
            "//host/share?token:***"
        );
        assert_eq!(
            redact_mount_source("//host/share?sig=abc&x=1"),
            "//host/share?sig=***"
        );
        assert_eq!(
            redact_mount_source("/user:pass@host/share"),
            "/***@host/share"
        );
        // Known-safe key with secret-shaped value does not resume.
        assert_eq!(
            redact_mount_options("password=abc,uid=TAIL,rw"),
            "password=***,***,rw"
        );
        assert_eq!(
            redact_mount_options("password=abc,comment=TAIL,rw"),
            "password=***,comment=***,rw"
        );
        assert_eq!(
            redact_mount_options("p%61ssword=hunter2,rw"),
            "p%61ssword=***,rw"
        );
        assert_eq!(
            redact_path_secrets("/mnt/password=hunter2"),
            "/mnt/password=***"
        );
    }

    #[test]
    fn system_mount_spellings() {
        assert!(is_system_mount("//opt/app"));
        assert!(is_system_mount("/OPT/app"));
        assert!(is_system_mount("/srv/data"));
        assert!(is_system_mount("/nix/store"));
        assert!(is_system_mount(r"C:\Windows\System32"));
        assert!(is_system_mount(r"D:\Users\alice"));
        assert!(is_system_mount("C:"));
        assert!(!is_system_mount("/media/user/USB"));
        assert!(!is_system_mount("/opt2/app"));
    }

    #[test]
    fn unattributed_block_mount_incomplete() {
        let devices = vec![RawDevice {
            name: "sdb".into(),
            size_bytes: 64 << 30,
            removable: true,
            partitions: vec![RawPartition {
                name: "sdb1".into(),
                size_bytes: 63 << 30,
                start_sector: Some(2048),
                read_only: false,
            }],
            ..Default::default()
        }];
        let mounts =
            parse_proc_mounts("/dev/root / ext4 rw 0 0\n/dev/sdb1 /mnt/data ext4 rw 0 0\n");
        let snap = assemble_snapshot(devices, mounts, &HashMap::new(), &HashMap::new(), &|_| None);
        assert!(!snap.mount_knowledge_complete(), "{:?}", snap.warnings);
    }

    #[test]
    fn execute_requires_identity_and_fresh_confirmation() {
        let devices = vec![RawDevice {
            name: "sdb".into(),
            size_bytes: 64 << 30,
            removable: true,
            partitions: vec![RawPartition {
                name: "sdb1".into(),
                size_bytes: 63 << 30,
                start_sector: Some(2048),
                read_only: false,
            }],
            ..Default::default()
        }];
        let mounts = parse_proc_mounts("/dev/sdb1 /mnt/data ext4 rw 0 0\n");
        let snap = assemble_snapshot(devices, mounts, &HashMap::new(), &HashMap::new(), &|_| None);
        // No identity: refused even when confirmed.
        let mut mgr = DiskManager::with_snapshot(snap.clone());
        let mut req = ActionRequest::new(ActionKind::Unmount, "sdb1", "test");
        req.confirmed = true;
        let err = mgr.execute_with_sampler(&req, || snap.clone()).unwrap_err();
        assert!(err.to_string().contains("expected_identity"), "{err}");
        // Identity bound but unconfirmed: fresh plan requires
        // confirmation, refused before any helper runs.
        let mut mgr = DiskManager::with_snapshot(snap.clone());
        let mut req = ActionRequest::new(ActionKind::Unmount, "sdb1", "test");
        req.expected_identity = capture_target_identity(&snap, "sdb1").ok();
        let err = mgr.execute_with_sampler(&req, || snap.clone()).unwrap_err();
        assert!(matches!(err, ActionError::ConfirmationRequired(_)), "{err}");
    }

    #[test]
    fn fstab_and_analytics_checked() {
        let (_, complete) =
            crate::table::parse_fstab_checked("/dev/sda1 / ext4 rw 0 1\ngarbage line\n");
        assert!(!complete);
        let (_, complete) = crate::table::parse_fstab_checked("/dev/sda1 / ext4 rw 0 1\n");
        assert!(complete);
        let (_, complete) = crate::analytics::parse_mountinfo_checked("junk\n");
        assert!(!complete);
    }
}

#[cfg(test)]
mod disk7_tests {
    use super::*;
    #[test]
    fn disk7_redaction_and_block_source() {
        assert!(!redact_path_secrets("/mnt/password%3Dhunter2").contains("hunter2"));
        assert!(!redact_path_secrets("/mnt/alice:hunter2@host").contains("hunter2"));
        assert!(!redact_mount_source("//server/share/password=hunter2").contains("hunter2"));
        assert!(
            !redact_mount_options("oauth=hunter2,psk=hunter2,private=hunter2").contains("hunter2")
        );
        for bad in [
            "/dev/mem",
            "/dev/kvm",
            "/dev/fuse",
            "/dev/stdin",
            "/dev/.hidden",
            "/dev/ttyS0",
        ] {
            assert!(!clean_block_source(bad), "{bad}");
        }
        assert!(clean_block_source("/dev/sda1"));
        let snap = DiskSnapshot {
            note: "password=hunter2".into(),
            warnings: vec!["token=hunter2".into()],
            ..Default::default()
        };
        assert!(!snapshot_to_json(&snap).contains("hunter2"));
    }
    #[test]
    fn disk7_boot_sibling_denied_data_allowed() {
        let root = Partition {
            name: "sda2".into(),
            parent: "sda".into(),
            mount_points: vec!["/".into()],
            ..Default::default()
        };
        let esp = Partition {
            name: "sda1".into(),
            parent: "sda".into(),
            filesystem: Some("vfat".into()),
            label: Some("EFI".into()),
            ..Default::default()
        };
        let data = Partition {
            name: "sda3".into(),
            parent: "sda".into(),
            filesystem: Some("ext4".into()),
            ..Default::default()
        };
        let disk = Disk {
            name: "sda".into(),
            kind: DiskKind::Physical,
            model: None,
            vendor: None,
            mapper_name: None,
            size_bytes: 1 << 30,
            removable: false,
            read_only: false,
            rotational: None,
            partitions: vec![esp.clone(), root, data.clone()],
            mount_points: vec![],
            filesystem: None,
            label: None,
            uuid: None,
            usage: None,
            health: Health::Unknown("x".into()),
        };
        for a in actions_for_partition(&disk, &esp) {
            assert!(!a.permission.is_runnable(), "{:?}", a.kind);
        }
        assert!(actions_for_partition(&disk, &data)
            .iter()
            .any(|a| a.kind == ActionKind::Mount && a.permission.is_runnable()));
    }
    #[test]
    fn disk7_tracker_alias_and_health() {
        use crate::analytics::{DiskIo, IoTracker, RingBuffer};
        let mut r = RingBuffer::new(usize::MAX);
        for _ in 0..20_000 {
            r.push(1.0);
        }
        assert!(r.len() <= 10_000);
        let mk = |name: &str, major: u32, minor: u32, sectors: u64| DiskIo {
            name: name.into(),
            major,
            minor,
            sectors_read: sectors,
            ..Default::default()
        };
        let mut t = IoTracker::new();
        t.update(&[mk("sda", 8, 0, 0)], 1.0);
        t.update(
            &[
                mk("sda", 8, 0, 2048),
                mk("sdb", 8, 0, 2048),
                mk("sdc", 0, 0, 9999),
            ],
            1.0,
        );
        // 2048 sectors * 512 = 1 MiB counted once, not per alias.
        assert_eq!(t.total_read_bps(), 1_048_576.0);
        let before = t.read_history.len();
        t.update(&[], 1.0);
        assert_eq!(t.read_history.len(), before);
    }
}
