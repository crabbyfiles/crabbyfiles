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

use crabby_suite_ui::png::BitWriter;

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
    bind_plan_to_disk, bytes_for_sectors, cross_check_table_vs_disk, disk_identity_fingerprint,
    plan_create, plan_create_with_options, plan_delete, plan_fingerprint, plan_matches_disk,
    plan_matches_table, plan_resize, sector_size_valid, sectors_for_bytes, table_fingerprint,
    table_partition, AlignmentIssue, CreateRequest, CrossCheckEntry, CrossCheckReport,
    DeleteRequest, Fragmentation, FreeGap, GapPosition, LayoutAnalysis, LayoutOptions, MatchStatus,
    OperationPlan, OutOfBounds, OutOfBoundsKind, PartitionFlags, PartitionOverlap, PlanIssue,
    PlanKind, PlanStep, PlanStepKind, PreviewKind, PreviewRange, ReservedRegion, ResizeRequest,
    SectorRange, TableKind, TableLimits, UsedRange, DEFAULT_ALIGNMENT_BYTES,
    GPT_DEFAULT_ENTRY_COUNT, GPT_ENTRY_BYTES, GPT_MAX_NAME_UTF16_UNITS,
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
#[derive(Clone, Default, PartialEq, Eq)]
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
            other => Some(format!(
                "kernel reports device state {:?}",
                display_safe(other)
            )),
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
            parts.push(format!("state {}", display_safe(s)));
        }
        if let Some(f) = &self.firmware {
            parts.push(format!("firmware {}", display_safe(f)));
        }
        if let Some(t) = &self.transport {
            parts.push(format!("transport {}", display_safe(t)));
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

fn supplement_is_format_char(c: char) -> bool {
    // Private-use material (Unicode category Co) has no
    // standard identity a reader can verify, and the
    // foundation strips it for judgement: diskmgr
    // treats it as format material in every sink, so a
    // private-use badge attached to a label
    // (`colleague\u{e000} …`) judges before sanitizing
    // can strip it into a bare label, benign private-use
    // text stands exact in display, sanitizers escape
    // it, and labels refuse it — display, contains,
    // capped, and label agree, where the glyph alone
    // diverged by sink.
    foundation::text::is_format_char(c)
        || matches!(c,
            '\u{e000}'..='\u{f8ff}'
            | '\u{f0000}'..='\u{ffffd}'
            | '\u{100000}'..='\u{10fffd}')
}

fn supplement_sanitize_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || supplement_is_format_char(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

/// Generic secret redaction: shared `crabby-redact` foundation
/// plus the supplement below (badge/segment/entity/encoded-ws
/// classes), then the diskmgr domain layer (mount source /
/// options / path) in `redact_secret_tokens`.
#[doc(hidden)]
pub fn redact_secret_text(s: &str) -> String {
    redact_secret_tokens(s)
}

/// Diskmgr-specific extra keys on top of the shared
/// foundation set: the old local engine treated these as
/// secret keys, the foundation does not list them all.
const REDACT_EXTRA_KEYS: &[&str] = &[
    "oauthcode",
    "authenticate",
    "bindpw",
    "psk",
    "seed",
    "mnemonic",
    "cred",
    "oauth",
];

fn foundation_redactor() -> crabby_redact::Redactor {
    crabby_redact::Redactor::with_extra_keys(REDACT_EXTRA_KEYS)
}

/// Secret-key names the supplement judges by segment shape.
/// The foundation owns the general engine; this list only
/// drives the diskmgr residuals below (joined `-_.+`
/// forms, non-ASCII-folded key spellings, URL/path context),
/// where a segment naming one of these keys joins a tail.
const SUPPLEMENT_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "token",
    "secret",
    "apikey",
    "credential",
    "credentials",
    "authorization",
    "authenticate",
    "auth",
    "pin",
    "otp",
    "pwd",
    "cookie",
    "bearer",
    "basic",
    "digest",
    "negotiate",
    "ntlm",
    "cnonce",
    "nonce",
    "opaque",
    "response",
    "session",
    "csrf",
    "xsrf",
    "signature",
    "sig",
    "sid",
    "jwt",
    "key",
    "secretkey",
    "bindpw",
    "psk",
    "seed",
    "mnemonic",
    "cred",
    "oauth",
    "pass",
    "accesskey",
    "privatekey",
    "clientsecret",
    "accesstoken",
    "refreshtoken",
    "sessionid",
    "authcode",
    "oauthcode",
    "sshkey",
    "signingkey",
];

/// Combining-mark material: Unicode mark category
/// (Mn/Me/Mc), judged by category ranges like the
/// sentence-punctuation table, never a block list.
/// A mark drops out of the fold wherever it sits, so
/// a decomposed spelling judges as its precomposed
/// form (`e\u{301}bcd.` is `ébcd.`, a pointed or
/// vowel-signed spelling is its base letters), and a
/// mark attached to a core letter makes that core
/// wildcard-bearing in `wildcard_bearing_core`.
fn combining_mark_char(c: char) -> bool {
    if c.is_ascii() {
        return false;
    }
    const RANGES: &[(u32, u32)] = &[
        (0x300, 0x36f),
        (0x483, 0x489),
        (0x591, 0x5bd),
        (0x5bf, 0x5bf),
        (0x5c1, 0x5c2),
        (0x5c4, 0x5c5),
        (0x5c7, 0x5c7),
        (0x610, 0x61a),
        (0x64b, 0x65f),
        (0x670, 0x670),
        (0x6d6, 0x6dc),
        (0x6df, 0x6e4),
        (0x6e7, 0x6e8),
        (0x6ea, 0x6ed),
        (0x711, 0x711),
        (0x730, 0x74a),
        (0x7a6, 0x7b0),
        (0x7eb, 0x7f3),
        (0x7fd, 0x7fd),
        (0x816, 0x819),
        (0x81b, 0x823),
        (0x825, 0x827),
        (0x829, 0x82d),
        (0x859, 0x85b),
        (0x898, 0x89f),
        (0x8ca, 0x8e1),
        (0x8e3, 0x903),
        (0x93a, 0x93c),
        (0x93e, 0x94f),
        (0x951, 0x957),
        (0x962, 0x963),
        (0x981, 0x983),
        (0x9bc, 0x9bc),
        (0x9be, 0x9c4),
        (0x9c7, 0x9c8),
        (0x9cb, 0x9cd),
        (0x9d7, 0x9d7),
        (0x9e2, 0x9e3),
        (0x9fe, 0x9fe),
        (0xa01, 0xa03),
        (0xa3c, 0xa3c),
        (0xa3e, 0xa42),
        (0xa47, 0xa48),
        (0xa4b, 0xa4d),
        (0xa51, 0xa51),
        (0xa70, 0xa71),
        (0xa75, 0xa75),
        (0xa81, 0xa83),
        (0xabc, 0xabc),
        (0xabe, 0xac5),
        (0xac7, 0xac9),
        (0xacb, 0xacd),
        (0xae2, 0xae3),
        (0xafa, 0xaff),
        (0xb01, 0xb03),
        (0xb3c, 0xb3c),
        (0xb3e, 0xb44),
        (0xb47, 0xb48),
        (0xb4b, 0xb4d),
        (0xb55, 0xb57),
        (0xb62, 0xb63),
        (0xb82, 0xb82),
        (0xbbe, 0xbc2),
        (0xbc6, 0xbc8),
        (0xbca, 0xbcd),
        (0xbd7, 0xbd7),
        (0xc00, 0xc04),
        (0xc3c, 0xc3c),
        (0xc3e, 0xc44),
        (0xc46, 0xc48),
        (0xc4a, 0xc4d),
        (0xc55, 0xc56),
        (0xc62, 0xc63),
        (0xc81, 0xc83),
        (0xcbc, 0xcbc),
        (0xcbe, 0xcc4),
        (0xcc6, 0xcc8),
        (0xcca, 0xccd),
        (0xcd5, 0xcd6),
        (0xce2, 0xce3),
        (0xcf3, 0xcf3),
        (0xd00, 0xd03),
        (0xd3b, 0xd3c),
        (0xd3e, 0xd44),
        (0xd46, 0xd48),
        (0xd4a, 0xd4d),
        (0xd57, 0xd57),
        (0xd62, 0xd63),
        (0xd81, 0xd83),
        (0xdca, 0xdca),
        (0xdcf, 0xdd4),
        (0xdd6, 0xdd6),
        (0xdd8, 0xddf),
        (0xdf2, 0xdf3),
        (0xe31, 0xe31),
        (0xe34, 0xe3a),
        (0xe47, 0xe4e),
        (0xeb1, 0xeb1),
        (0xeb4, 0xebc),
        (0xec8, 0xece),
        (0xf18, 0xf19),
        (0xf35, 0xf35),
        (0xf37, 0xf37),
        (0xf39, 0xf39),
        (0xf3e, 0xf3f),
        (0xf71, 0xf84),
        (0xf86, 0xf87),
        (0xf8d, 0xf97),
        (0xf99, 0xfbc),
        (0xfc6, 0xfc6),
        (0x102b, 0x103e),
        (0x1056, 0x1059),
        (0x105e, 0x1060),
        (0x1062, 0x1064),
        (0x1067, 0x106d),
        (0x1071, 0x1074),
        (0x1082, 0x108d),
        (0x108f, 0x108f),
        (0x109a, 0x109d),
        (0x135d, 0x135f),
        (0x1712, 0x1715),
        (0x1732, 0x1734),
        (0x1752, 0x1753),
        (0x1772, 0x1773),
        (0x17b4, 0x17d3),
        (0x17dd, 0x17dd),
        (0x180b, 0x180d),
        (0x180f, 0x180f),
        (0x1885, 0x1886),
        (0x18a9, 0x18a9),
        (0x1920, 0x192b),
        (0x1930, 0x193b),
        (0x1a17, 0x1a1b),
        (0x1a55, 0x1a5e),
        (0x1a60, 0x1a7c),
        (0x1a7f, 0x1a7f),
        (0x1ab0, 0x1ace),
        (0x1b00, 0x1b04),
        (0x1b34, 0x1b44),
        (0x1b6b, 0x1b73),
        (0x1b80, 0x1b82),
        (0x1ba1, 0x1bad),
        (0x1be6, 0x1bf3),
        (0x1c24, 0x1c37),
        (0x1cd0, 0x1cd2),
        (0x1cd4, 0x1ce8),
        (0x1ced, 0x1ced),
        (0x1cf4, 0x1cf4),
        (0x1cf7, 0x1cf9),
        (0x1dc0, 0x1dff),
        (0x20d0, 0x20f0),
        (0x2cef, 0x2cf1),
        (0x2d7f, 0x2d7f),
        (0x2de0, 0x2dff),
        (0x302a, 0x302f),
        (0x3099, 0x309a),
        (0xa66f, 0xa672),
        (0xa674, 0xa67d),
        (0xa69e, 0xa69f),
        (0xa6f0, 0xa6f1),
        (0xa802, 0xa802),
        (0xa806, 0xa806),
        (0xa80b, 0xa80b),
        (0xa823, 0xa827),
        (0xa82c, 0xa82c),
        (0xa880, 0xa881),
        (0xa8b4, 0xa8c5),
        (0xa8e0, 0xa8f1),
        (0xa8ff, 0xa8ff),
        (0xa926, 0xa92d),
        (0xa947, 0xa953),
        (0xa980, 0xa983),
        (0xa9b3, 0xa9c0),
        (0xa9e5, 0xa9e5),
        (0xaa29, 0xaa36),
        (0xaa43, 0xaa43),
        (0xaa4c, 0xaa4d),
        (0xaa7b, 0xaa7d),
        (0xaab0, 0xaab0),
        (0xaab2, 0xaab4),
        (0xaab7, 0xaab8),
        (0xaabe, 0xaabf),
        (0xaac1, 0xaac1),
        (0xaaeb, 0xaaef),
        (0xaaf5, 0xaaf6),
        (0xabe3, 0xabea),
        (0xabec, 0xabed),
        (0xfb1e, 0xfb1e),
        (0xfe00, 0xfe0f),
        (0xfe20, 0xfe2f),
        (0x101fd, 0x101fd),
        (0x102e0, 0x102e0),
        (0x10376, 0x1037a),
        (0x10a01, 0x10a03),
        (0x10a05, 0x10a06),
        (0x10a0c, 0x10a0f),
        (0x10a38, 0x10a3a),
        (0x10a3f, 0x10a3f),
        (0x10ae5, 0x10ae6),
        (0x10d24, 0x10d27),
        (0x10eab, 0x10eac),
        (0x10efd, 0x10eff),
        (0x10f46, 0x10f50),
        (0x10f82, 0x10f85),
        (0x11000, 0x11002),
        (0x11038, 0x11046),
        (0x11070, 0x11070),
        (0x11073, 0x11074),
        (0x1107f, 0x11082),
        (0x110b0, 0x110ba),
        (0x110c2, 0x110c2),
        (0x11100, 0x11102),
        (0x11127, 0x11134),
        (0x11145, 0x11146),
        (0x11173, 0x11173),
        (0x11180, 0x11182),
        (0x111b3, 0x111c0),
        (0x111c9, 0x111cc),
        (0x111ce, 0x111cf),
        (0x1122c, 0x11237),
        (0x1123e, 0x1123e),
        (0x11241, 0x11241),
        (0x112df, 0x112ea),
        (0x11300, 0x11303),
        (0x1133b, 0x1133c),
        (0x1133e, 0x11344),
        (0x11347, 0x11348),
        (0x1134b, 0x1134d),
        (0x11357, 0x11357),
        (0x11362, 0x11363),
        (0x11366, 0x1136c),
        (0x11370, 0x11374),
        (0x11435, 0x11446),
        (0x1145e, 0x1145e),
        (0x114b0, 0x114c3),
        (0x115af, 0x115b5),
        (0x115b8, 0x115c0),
        (0x115dc, 0x115dd),
        (0x11630, 0x11640),
        (0x116ab, 0x116b7),
        (0x1171d, 0x1172b),
        (0x1182c, 0x1183a),
        (0x11930, 0x11935),
        (0x11937, 0x11938),
        (0x1193b, 0x1193e),
        (0x11940, 0x11940),
        (0x11942, 0x11943),
        (0x119d1, 0x119d7),
        (0x119da, 0x119e0),
        (0x119e4, 0x119e4),
        (0x11a01, 0x11a0a),
        (0x11a33, 0x11a39),
        (0x11a3b, 0x11a3e),
        (0x11a47, 0x11a47),
        (0x11a51, 0x11a5b),
        (0x11a8a, 0x11a99),
        (0x11c2f, 0x11c36),
        (0x11c38, 0x11c3f),
        (0x11c92, 0x11ca7),
        (0x11ca9, 0x11cb6),
        (0x11d31, 0x11d36),
        (0x11d3a, 0x11d3a),
        (0x11d3c, 0x11d3d),
        (0x11d3f, 0x11d45),
        (0x11d47, 0x11d47),
        (0x11d8a, 0x11d8e),
        (0x11d90, 0x11d91),
        (0x11d93, 0x11d97),
        (0x11ef3, 0x11ef6),
        (0x11f00, 0x11f01),
        (0x11f03, 0x11f03),
        (0x11f34, 0x11f3a),
        (0x11f3e, 0x11f42),
        (0x13440, 0x13440),
        (0x13447, 0x13455),
        (0x16af0, 0x16af4),
        (0x16b30, 0x16b36),
        (0x16f4f, 0x16f4f),
        (0x16f51, 0x16f87),
        (0x16f8f, 0x16f92),
        (0x16fe4, 0x16fe4),
        (0x16ff0, 0x16ff1),
        (0x1bc9d, 0x1bc9e),
        (0x1cf00, 0x1cf2d),
        (0x1cf30, 0x1cf46),
        (0x1d165, 0x1d169),
        (0x1d16d, 0x1d172),
        (0x1d17b, 0x1d182),
        (0x1d185, 0x1d18b),
        (0x1d1aa, 0x1d1ad),
        (0x1d242, 0x1d244),
        (0x1da00, 0x1da36),
        (0x1da3b, 0x1da6c),
        (0x1da75, 0x1da75),
        (0x1da84, 0x1da84),
        (0x1da9b, 0x1da9f),
        (0x1daa1, 0x1daaf),
        (0x1e000, 0x1e006),
        (0x1e008, 0x1e018),
        (0x1e01b, 0x1e021),
        (0x1e023, 0x1e024),
        (0x1e026, 0x1e02a),
        (0x1e08f, 0x1e08f),
        (0x1e130, 0x1e136),
        (0x1e2ae, 0x1e2ae),
        (0x1e2ec, 0x1e2ef),
        (0x1e4ec, 0x1e4ef),
        (0x1e8d0, 0x1e8d6),
        (0x1e944, 0x1e94a),
        (0xe0100, 0xe01ef),
    ];
    let value = c as u32;
    RANGES
        .binary_search_by(|&(lo, hi)| {
            if value < lo {
                std::cmp::Ordering::Greater
            } else if value > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Enclosing-mark material (Unicode category Me:
/// enclosing circle/square/diamond/keycap and kin):
/// a mark that turns its base character into a badge,
/// never letter decoration. It survives the fold as
/// badge material (`colleague\u{20e3} …` arms like
/// `colleague★ …`), where dropping it with the other
/// combining marks glued the badge into a bare label
/// whose follower stood as prose. Non-enclosing marks
/// (Mn/Mc: accents, vowel signs) remain letter
/// decoration and drop out below; variation selectors
/// are judged by position (`variation_selector_char`).
fn enclosing_mark_char(c: char) -> bool {
    matches!(c,
        '\u{488}'..='\u{489}'
        | '\u{1abe}'
        | '\u{20dd}'..='\u{20e0}'
        | '\u{20e2}'..='\u{20e4}'
        | '\u{a670}'..='\u{a672}')
}

/// Variation-selector material: a mark that selects a
/// glyph variant of its base character. Inside a word
/// it is letter decoration like any combining mark
/// (`e\u{fe0f}bcd.` is the wildcard core `ébcd.`,
/// `pass\u{fe0f}word` is `password`), so it drops out
/// of the fold; at a label boundary or glued between
/// label and value it is badge material like an
/// enclosing mark (`colleague\u{fe0f} …`,
/// `\u{fe0f}colleague …`, `colleague\u{fe0f}hunterx`
/// arm / judge like `colleague\u{20e3} …`), judged
/// on the decoded spelling before any sanitizer
/// strips it — dropping it everywhere let the VS
/// badge expire the label in display/capped while
/// the label sink refused it as format material.
fn variation_selector_char(c: char) -> bool {
    matches!(c,
        '\u{180b}'..='\u{180d}'
        | '\u{180f}'
        | '\u{fe00}'..='\u{fe0f}'
        | '\u{e0100}'..='\u{e01ef}')
}

/// Tag character spelling ASCII (`\u{e0020}`..
/// `\u{e007e}` are the tag spellings of space..
/// `~`, Remy #2542): invisible material whose
/// judgement identity is the ASCII it spells.
fn tag_ascii_char(c: char) -> Option<char> {
    let n = c as u32;
    (0xe0020..=0xe007e)
        .contains(&n)
        .then(|| char::from_u32(n - 0xe0000).unwrap_or(c))
}

/// Low-line joiner material: the underscore's
/// compatibility kin (presentation/small dashed and
/// vertical low lines, undertie and kin), spelling
/// the compound join (`api\u{fe4d}key` is
/// `api_key`, Remy #2542), judged by the joiner
/// category, not the ASCII byte.
fn low_line_joiner_char(c: char) -> bool {
    matches!(
        c,
        '\u{2cd}'
            | '\u{2017}'
            | '\u{203f}'
            | '\u{2040}'
            | '\u{2054}'
            | '\u{fe33}'
            | '\u{fe34}'
            | '\u{fe4d}'..='\u{fe4f}' | '\u{ff3f}'
    )
}

/// Hyphen-kin compound joiner material: the dash
/// category spellings of the compound hyphen
/// (presentation/small vertical forms, the
/// general-punctuation dash run, minus and
/// hyphen-bullet kin, Remy #2546), spelling the
/// same compound join as ASCII `-` (`api\u{2013}key`
/// is `api-key`), judged by the joiner category,
/// not the ASCII byte. The low-line category above
/// spells the underscore join; both compound joins
/// arm the bare-key field judgement alike.
fn hyphen_joiner_char(c: char) -> bool {
    matches!(
        c,
        '\u{58a}'
            | '\u{1806}'
            | '\u{2010}'..='\u{2015}'
            | '\u{2043}'
            | '\u{2212}'
            | '\u{2796}'
            | '\u{2e17}'
            | '\u{2e3a}'..='\u{2e3b}'
            | '\u{2e40}'
            | '\u{fe31}'..='\u{fe32}'
            | '\u{fe58}'
            | '\u{fe63}'
    )
}

/// Fold one character for supplement key judgement:
/// foundation folding (fullwidth/math/circled/homoglyph),
/// combining marks and format characters drop out, and any
/// other non-ASCII alphabetic character becomes a wildcard
/// letter (`?`): a key spelled with accented or otherwise
/// non-ASCII letters (`pässword`, `passwörd`) names the
/// same credential as its ASCII spelling, whatever glyph
/// was chosen — judgement by category, not a glyph list.
/// Enclosing marks are the exception: badge material,
/// kept as themselves.
fn supplement_fold(c: char) -> Option<char> {
    // Tag characters spell ASCII invisibly
    // (`\u{e0070}` is `p`, `\u{e0026}` is `&`,
    // Remy #2542): judgement sees the material they
    // spell, never a format sentinel that expires
    // the key. Low-line joiners spell the compound
    // underscore (`api\u{fe4d}key` / `api\u{fe33}key`
    // are `api_key`).
    if let Some(ascii) = tag_ascii_char(c) {
        return Some(ascii.to_ascii_lowercase());
    }
    if low_line_joiner_char(c) {
        return Some('_');
    }
    if hyphen_joiner_char(c) {
        return Some('-');
    }
    if enclosing_mark_char(c) {
        return Some(c);
    }
    if combining_mark_char(c) {
        return None;
    }
    if supplement_is_format_char(c) || (c.is_control() && !c.is_whitespace()) {
        // Format/control material between a key and its
        // tail is separator material (`token<ZWSP>secret`),
        // never a join that glues key and value into one
        // unjudged segment.
        return Some('\u{1}');
    }
    if matches!(c, '\u{2018}'..='\u{201f}') {
        // Curly quotes are non-ASCII badge/placement
        // material (`colleague“ …` arms like
        // `colleague« …`, paired `“results”` stands):
        // folding them to ASCII quotes erased that
        // class, like fullwidth percent below.
        return Some(c);
    }
    if c == '％' {
        // Fullwidth percent is non-ASCII separator
        // material (assignment class, like modifier
        // colon): folding it to ASCII `%` erased that
        // class and `ab％<secret>` stood while the
        // encoded-equals spelling judged. ASCII `%`
        // keeps its own bare-join class.
        return Some(c);
    }
    if matches!(c, '\u{2100}'..='\u{214f}') {
        // Letterlike symbols (`ℵ`, `ℂ`, `ℹ`, `№`) are
        // symbol material whatever letter category
        // some carry: folding them to a wildcard or
        // ASCII letter glued an attached badge into
        // the label core (`colleagueℵ …` stood where
        // `colleague★ …` judges).
        return Some(c);
    }
    let folded = crabby_redact::fold_char(c);
    if folded.is_ascii_alphanumeric() {
        Some(folded.to_ascii_lowercase())
    } else if folded.is_ascii() {
        // Folded separator spelling (`：`, `＝`, `％`):
        // keep its ASCII separator class.
        Some(folded)
    } else if matches!(c,
        '\u{2b0}'..='\u{2ff}'
        | '\u{1d2c}'..='\u{1d6a}'
        | '\u{a700}'..='\u{a71f}'
        | '\u{a788}'..='\u{a78a}')
    {
        // Spacing modifier letters (`ː`, `˸`, `꞉`, `꞊`)
        // are separator material, not script letters:
        // the wildcard-letter fold glued
        // `colleagueː<secret>` into one unjudged segment.
        Some(c)
    } else if c.is_alphabetic() {
        Some('?')
    } else {
        Some(folded)
    }
}

/// Fold preserving letter case, for generic value
/// judgement (`ZZAB` is credential-shaped, `menu` is
/// not; the key fold lowercases both).
fn supplement_fold_preserve_case(c: char) -> Option<char> {
    let folded = supplement_fold(c)?;
    if folded.is_ascii_alphabetic()
        && (c.is_uppercase() || crabby_redact::fold_char(c).is_ascii_uppercase())
    {
        Some(folded.to_ascii_uppercase())
    } else {
        Some(folded)
    }
}

/// Named separator/whitespace entities and the
/// character each spells (lowercase name). Shared by
/// the semicolon form in `encoded_char_at` and the
/// legacy semicolon-less form in bare-key judgement
/// (`password&quot`, `&quotpassword&quot`,
/// `password&sol` spell the same decoration as the
/// `;`-closed spellings, Remy #2530).
const NAMED_ENTITIES: &[(&str, char)] = &[
    ("nbsp", '\u{a0}'),
    ("nonbreakingspace", '\u{a0}'),
    ("ensp", '\u{2002}'),
    ("emsp", '\u{2003}'),
    ("emsp13", '\u{2004}'),
    ("threeperemspace", '\u{2004}'),
    ("emsp14", '\u{2005}'),
    ("fourperemspace", '\u{2005}'),
    ("sixperemspace", '\u{2006}'),
    ("numsp", '\u{2007}'),
    ("puncsp", '\u{2008}'),
    ("thinsp", '\u{2009}'),
    ("thinspace", '\u{2009}'),
    ("hairsp", '\u{200a}'),
    ("verythinspace", '\u{200a}'),
    ("mediumspace", '\u{205f}'),
    ("thickspace", '\u{205f}'),
    ("tab", '\t'),
    ("newline", '\n'),
    ("equals", '='),
    ("colon", ':'),
    ("percnt", '%'),
    ("sol", '/'),
    ("plus", '+'),
    ("hyphen", '-'),
    ("dash", '-'),
    ("period", '.'),
    ("lowbar", '_'),
    ("num", '#'),
    ("verbar", '|'),
    ("vert", '|'),
    ("tilde", '~'),
    ("commat", '@'),
    ("semi", ';'),
    ("quest", '?'),
    ("amp", '&'),
    ("comma", ','),
    ("lpar", '('),
    ("rpar", ')'),
    ("lsqb", '['),
    ("rsqb", ']'),
    ("lcub", '{'),
    ("rcub", '}'),
    ("quot", '"'),
    ("apos", '\''),
    ("bsol", '\\'),
    ("dollar", '$'),
    ("ast", '*'),
    ("excl", '!'),
    ("grave", '`'),
    ("circ", '^'),
    ("lt", '<'),
    ("gt", '>'),
];

fn named_entity_char(lowercase_body: &str) -> Option<char> {
    NAMED_ENTITIES
        .iter()
        .find(|(name, _)| *name == lowercase_body)
        .map(|(_, c)| *c)
}

/// HTML legacy semicolon-less symbol names outside
/// the separator/whitespace table (`&copy`, `&reg`,
/// `&deg`, `&middot`, `&sect`, `&para`, `&laquo`,
/// `&times`, `&divide`, `&plusmn`, `&micro`,
/// `&pound`, `&yen`, `&cent` and kin, Remy #2534):
/// the semicolon spellings already judge as boundary
/// material in `encoded_char_at`, so the legacy
/// spellings must not expire the bare key either.
/// Together with the Latin-1 letter grammar below
/// and the separator table above this is the whole
/// HTML semicolon-less named-reference set.
const LEGACY_SYMBOL_ENTITIES: &[&str] = &[
    "iexcl", "cent", "pound", "curren", "yen", "brvbar", "sect", "uml", "copy", "ordf", "laquo",
    "not", "shy", "reg", "macr", "deg", "plusmn", "sup1", "sup2", "sup3", "acute", "micro", "para",
    "middot", "cedil", "ordm", "raquo", "frac14", "frac12", "frac34", "iquest", "times", "divide",
];

/// A legacy Latin-1 letter entity name, by its
/// grammar rather than a name list: a base letter
/// plus the accent/form suffix HTML spells it with
/// (`eacute`, `Agrave`, `ccedil`, `ntilde`,
/// `oslash`, `aring`, `yuml`), plus the four
/// letter names with no base+suffix shape
/// (`aelig`, `eth`, `thorn`, `szlig`). Names HTML
/// never spells legacy (`etilde`, `oelig`) do not
/// decode. `lowercase_name` is already folded.
fn legacy_latin1_entity_name(lowercase_name: &str) -> bool {
    if matches!(lowercase_name, "aelig" | "eth" | "thorn" | "szlig") {
        return true;
    }
    let Some((base, suffix)) = lowercase_name.split_at_checked(1) else {
        return false;
    };
    match suffix {
        "grave" | "acute" | "circ" | "uml" => {
            matches!(base, "a" | "e" | "i" | "o" | "u")
                || (base == "y" && matches!(suffix, "acute" | "uml"))
        }
        "tilde" => matches!(base, "a" | "n" | "o"),
        "ring" => base == "a",
        "cedil" => base == "c",
        "slash" => base == "o",
        _ => false,
    }
}

/// Legacy semicolon-less named entity at the head of
/// `rest` (`&quotpassword`, `password&sol`,
/// `password&copy`, `password&eacute`): the longest
/// known name spelling the decoration, whatever
/// follows it. Only known names decode — an unknown
/// `&word` is decoration plus the word itself
/// (`&password` still cores to the key,
/// `password&menu` / `fish&chips` keep their segment
/// class), never an entity run that eats the word.
/// Separator/whitespace names decode to the
/// character they spell; the rest of the legacy set
/// is boundary material, exactly like its semicolon
/// spelling in `encoded_char_at` — an entity-spelled
/// letter (`&eacute` for é) must not glue itself to
/// the key core and expire the judgement the
/// `&eacute;` spelling already arms.
fn legacy_named_entity_at(rest: &str) -> Option<(char, usize)> {
    let after_amp = rest.strip_prefix('&')?;
    let named = NAMED_ENTITIES
        .iter()
        .filter(|(name, _)| {
            after_amp
                .get(..name.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(name))
        })
        .max_by_key(|(name, _)| name.len())
        .map(|(name, c)| (*c, name.len() + 1));
    // Legacy symbol/Latin-1 names run at most six
    // bytes (`middot`, `plusmn`, `frac12`, `aacute`);
    // the longest known prefix wins, as in HTML
    // (`&notit` spells `&not` + `it`).
    let legacy_len = (3..=6usize)
        .filter(|len| {
            after_amp.get(..*len).is_some_and(|p| {
                let lower = p.to_ascii_lowercase();
                LEGACY_SYMBOL_ENTITIES.contains(&lower.as_str())
                    || legacy_latin1_entity_name(&lower)
            })
        })
        .max()
        .map(|len| len + 1);
    match (named, legacy_len) {
        (Some(named), Some(legacy)) if legacy > named.1 => Some((' ', legacy)),
        (Some(named), _) => Some(named),
        (None, Some(legacy)) => Some((' ', legacy)),
        (None, None) => None,
    }
}

/// Grammar material folded before parsing (Remy
/// #2542): an encoding spelling's introducer,
/// grammar letters and hex digits judge by the
/// material they spell, whatever compatibility
/// spelling carries them — fullwidth/small/tag
/// introducers (`﹨U002E`, `\u{e0026}quot`), styled
/// hex digits and marker (`&#xᶠᵉ⁶⁰;`, `&#ˣfe60;`,
/// `%ᴱᶠ…`), the `%u` form, and backslash grammar
/// variants (`\ᵘfe60`, `\U0000fe60`, `\u{0000fe60}`,
/// `\X2e`) decode like their ASCII spellings, at
/// every layer. A styled glyph in a grammar slot
/// whose identity no block arithmetic pins is
/// wildcard grammar material: the cluster is
/// encoded decoration and decodes to a boundary,
/// fail-closed, never a segment expiring the key.
fn grammar_fold_char(c: char) -> char {
    tag_ascii_char(c).unwrap_or_else(|| fold_fullwidth(c))
}

/// One grammar hex digit: `Some(Some(v))` a digit
/// whose value judgement pins (ASCII, compatibility
/// and tag spellings, super/subscript digits by
/// block arithmetic), `Some(None)` styled wildcard
/// hex material, `None` not hex material.
/// A digit glyph whose value judgement pins, by
/// digit-block arithmetic (super/subscript, circled
/// and kin): `\u{2465}` is the digit 6 in a decimal
/// entity spelling (`&#\u{2465}\u{2464}\u{2460}\u{2461}\u{24ea};`
/// is `&#65120;`, Remy #2546), never wildcard
/// grammar material and never a marker letter.
fn grammar_digit_value(c: char) -> Option<u32> {
    let folded = grammar_fold_char(c);
    if folded.is_ascii_digit() {
        return folded.to_digit(10);
    }
    let n = c as u32;
    // Decimal digit blocks by block arithmetic: each
    // script's digit run is ten glyphs from its zero
    // (Arabic-Indic, Devanagari, Bengali, Thai and
    // kin, Remy #2551), so a decimal entity spelled
    // in any of them is the entity its ASCII spelling
    // is. The block starts are the digit category's
    // own layout, not a spelling list; a digit glyph
    // outside them still judges as wildcard digit
    // material below, fail-closed.
    const DECIMAL_DIGIT_BLOCKS: &[u32] = &[
        0x0660, 0x06f0, 0x07c0, 0x0966, 0x09e6, 0x0a66, 0x0ae6, 0x0b66, 0x0be6, 0x0c66, 0x0ce6,
        0x0d66, 0x0e50, 0x0ed0, 0x0f20, 0x1040, 0x1090, 0x17e0, 0x1810, 0x1946, 0x19d0, 0x1a80,
        0x1a90, 0x1b50, 0x1bb0, 0x1c40, 0x1c50, 0xa620, 0xa8d0, 0xa900, 0xa9d0, 0xa9f0, 0xaa50,
        0xabf0, 0x104a0, 0x10d30, 0x11066, 0x110f0, 0x11136, 0x111d0, 0x112f0, 0x11450, 0x114d0,
        0x11650, 0x116c0, 0x11730, 0x118e0, 0x11950, 0x11c50, 0x11d50, 0x11da0, 0x11f50, 0x16a60,
        0x16ac0, 0x16b50, 0x1d7ce, 0x1e140, 0x1e2f0, 0x1e4f0, 0x1e950, 0x1fbf0,
    ];
    if let Some(start) = DECIMAL_DIGIT_BLOCKS
        .iter()
        .find(|start| (0..10).contains(&(n.wrapping_sub(**start))))
    {
        return Some(n - start);
    }
    match c {
        '\u{2070}' => Some(0),
        '\u{b9}' => Some(1),
        '\u{b2}' => Some(2),
        '\u{b3}' => Some(3),
        '\u{2074}'..='\u{2079}' => Some(n - 0x2074 + 4),
        '\u{2080}'..='\u{2089}' => Some(n - 0x2080),
        // Enclosed digit forms by position: circled,
        // parenthesised, dingbat circled and kin
        // (`&#\u{2476}\u{247b};` is `&#38;`).
        '\u{2460}'..='\u{2473}' => Some(n - 0x2460 + 1),
        '\u{2474}'..='\u{2487}' => Some(n - 0x2474 + 1),
        '\u{2488}'..='\u{249b}' => Some(n - 0x2488 + 1),
        '\u{24ea}' => Some(0),
        '\u{24f5}'..='\u{24fd}' => Some(n - 0x24f5 + 1),
        '\u{24ff}' => Some(0),
        '\u{2776}'..='\u{277e}' => Some(n - 0x2776 + 1),
        '\u{2780}'..='\u{2788}' => Some(n - 0x2780 + 1),
        '\u{278a}'..='\u{2792}' => Some(n - 0x278a + 1),
        _ => None,
    }
}

/// Digit material by category, pinned or not: any
/// numeric glyph in a grammar digit slot is a digit
/// spelling, never a segment expiring the key. A
/// value judgement does not pin (a fraction, a
/// numeral form outside the blocks above) is
/// wildcard digit material and its cluster decodes
/// to a boundary, fail-closed.
fn grammar_digit_material(c: char) -> bool {
    grammar_digit_value(c).is_some() || c.is_numeric()
}

fn grammar_hex_digit(c: char) -> Option<Option<u32>> {
    let folded = grammar_fold_char(c);
    if folded.is_ascii_hexdigit() {
        return folded.to_digit(16).map(Some);
    }
    if let Some(d) = grammar_digit_value(c) {
        return Some(Some(d));
    }
    (styled_letter_glyph(c) || grammar_digit_material(c)).then_some(None)
}

/// A grammar letter slot (`x`/`u` marker) spelled
/// ASCII, compatibility, tag, or styled-wildcard.
fn grammar_letter_at(rest: &str, expected: char) -> Option<usize> {
    grammar_letter_kind(rest, expected).map(|(len, _)| len)
}

/// Grammar letter slot with exactness: an exact
/// folded spelling (`x`/`X`/`ｘ`) pins the slot; a
/// styled glyph is wildcard material that could
/// spell either marker, judged by the tail shape
/// its caller sees (`\ᵘfe60` is the `u` form by
/// its four-digit tail, `\ˣ2e` the `x` form).
fn grammar_letter_kind(rest: &str, expected: char) -> Option<(usize, bool)> {
    let c = rest.chars().next()?;
    let folded = grammar_fold_char(c);
    if folded.eq_ignore_ascii_case(&expected) {
        Some((c.len_utf8(), true))
    } else if styled_letter_glyph(c) && !grammar_digit_material(c) {
        // A digit glyph is digit material, never a
        // wildcard marker: consuming `\u{2465}` as the
        // hex marker spelled the circled decimal
        // entity as a hex CJK glyph and expired the
        // field judgement (Remy #2546).
        Some((c.len_utf8(), false))
    } else {
        None
    }
}

/// Bounded grammar hex run at the head of `rest`:
/// digit values (`None` per wildcard digit) and
/// bytes consumed. At most `max` digits are taken,
/// so a digit flood is consumed by its caller in
/// bounded pieces and stays linear.
fn grammar_hex_run(rest: &str, max: usize) -> (Vec<Option<u32>>, usize) {
    let mut digits = Vec::new();
    let mut consumed = 0usize;
    for c in rest.chars() {
        if digits.len() >= max {
            break;
        }
        let Some(digit) = grammar_hex_digit(c) else {
            break;
        };
        digits.push(digit);
        consumed += c.len_utf8();
    }
    (digits, consumed)
}

/// Value of a grammar hex run, `None` when a
/// wildcard digit or overflow leaves it unpinned
/// (the cluster then decodes to a boundary).
fn grammar_hex_value(digits: &[Option<u32>]) -> Option<u32> {
    digits.iter().try_fold(0u32, |acc, digit| {
        acc.checked_mul(16)?.checked_add((*digit)?)
    })
}

/// Semicolon closing an entity spelling, in any
/// compatibility spelling.
fn grammar_semicolon_at(rest: &str) -> usize {
    rest.chars()
        .next()
        .filter(|c| grammar_fold_char(*c) == ';')
        .map_or(0, char::len_utf8)
}

/// An encoded character spelling at the head of `rest`:
/// percent-encoding (layered, UTF-8 sequences included),
/// HTML numeric/named entities, and backslash escapes
/// (`\u003d`, `\u{3d}`, `\x3d`). Encoded separator
/// spellings judge as the separator they spell
/// (`ab%3d<secret>`, `ab&#61;<secret>`,
/// `ab\u003d<secret>` leaked while `ab%3a<secret>`
/// judged through the foundation): judgement by the
/// decoded category, not the spelling list: an encoded
/// percent spells the percent character itself, with
/// its bare-join class (`100%25off` stands), while the
/// fullwidth percent glyph carries the non-ASCII
/// separator class. A named entity outside the decoded
/// table (`&numsp;`, `&MediumSpace;`, `&copy;`, any
/// `&name;` run) is boundary material, never an ordinary
/// alpha core: the finite whitespace-entity list let the
/// unlisted spellings disarm a badge segment chain
/// (`colleague★+a&numsp;hunterx` stood where
/// `colleague★+a&nbsp;hunterx` judged), so the entity
/// run itself carries the boundary class, whatever name
/// spells it. Bounded scans only: a flood of partial
/// spellings stays linear (each `&` scans its own name
/// run once, and a decoded run is consumed whole).
fn encoded_char_at(rest: &str) -> Option<(char, usize)> {
    let first = rest.chars().next()?;
    // Introducer folded before parsing (Remy #2542):
    // fullwidth/small/tag spellings of `%`/`&`/`\`
    // introduce the same encoded material.
    let introducer = grammar_fold_char(first);
    if !matches!(introducer, '%' | '&' | '\\') {
        return None;
    }
    let base = first.len_utf8();
    let tail = &rest[base..];
    let decoded = match introducer {
        '%' => {
            // `%uXXXX` form (and `%u0000XXXX`): the
            // grammar letter folds like any other.
            if let Some((u_len, true)) = grammar_letter_kind(tail, 'u') {
                let (digits, used) = grammar_hex_run(&tail[u_len..], 8);
                if digits.len() >= 4 {
                    let take = if digits.len() >= 8 && grammar_hex_value(&digits[..4]) == Some(0) {
                        8
                    } else {
                        4
                    };
                    let consumed_digits: usize =
                        tail[u_len..].chars().take(take).map(char::len_utf8).sum();
                    let _ = used;
                    let c = grammar_hex_value(&digits[..take])
                        .and_then(char::from_u32)
                        .unwrap_or(' ');
                    return Some((c, base + u_len + consumed_digits));
                }
                return None;
            }
            // `%xXX` form and styled-marker spellings
            // (`%x26`, `\u{fe6a}x26`, `%\u{2e3}26` spell
            // `&`, Remy #2546): the percent grammar
            // carries the same marker forms as the
            // backslash grammar, folded before parsing.
            // A wildcard marker is judged by its tail:
            // four hex digits the `u` form, two the
            // `x` form.
            if let Some((marker_len, exact)) = grammar_letter_kind(tail, 'x') {
                let after = &tail[marker_len..];
                let (digits, _) = grammar_hex_run(after, 8);
                let take = if exact {
                    if digits.len() >= 2 {
                        Some(2)
                    } else {
                        None
                    }
                } else if digits.len() >= 4 {
                    Some(4)
                } else if digits.len() == 2 {
                    Some(2)
                } else {
                    None
                };
                if let Some(take) = take {
                    let used: usize = after.chars().take(take).map(char::len_utf8).sum();
                    let c = grammar_hex_value(&digits[..take])
                        .and_then(char::from_u32)
                        .unwrap_or(' ');
                    return Some((c, base + marker_len + used));
                }
                if exact {
                    return None;
                }
            }
            // Percent byte through any number of
            // encoding layers (`%3d`, `%253d` spell
            // `=`), grammar digits folded: a wildcard
            // digit makes the cluster boundary
            // material (`%ᴱᶠ…`).
            let mut pos = 0usize;
            let byte = loop {
                let (pair, used) = grammar_hex_run(&tail[pos..], 2);
                if pair.len() < 2 {
                    return None;
                }
                let value = grammar_hex_value(&pair);
                pos += used;
                match value {
                    Some(0x25) => {
                        // Layered spelling only when a
                        // further hex pair follows.
                        let (next, _) = grammar_hex_run(&tail[pos..], 2);
                        if next.len() == 2 {
                            continue;
                        }
                        break 0x25u8;
                    }
                    Some(v) => break v as u8,
                    None => return Some((' ', base + pos)),
                }
            };
            let mut consumed = base + pos;
            if byte.is_ascii() {
                (byte as char, consumed)
            } else {
                // Percent-encoded UTF-8 (`%EF%BC%9D` is
                // the fullwidth equals): gather the
                // continuation bytes, decode one char.
                // An invalid sequence is boundary
                // material, consumed one spelling at a
                // time (`%B9%A0` after a wildcard pair).
                let mut buf = vec![byte];
                while buf.len() < 4 {
                    let Some(next_first) = rest[consumed..].chars().next() else {
                        break;
                    };
                    if grammar_fold_char(next_first) != '%' {
                        break;
                    }
                    let after = &rest[consumed + next_first.len_utf8()..];
                    let (pair, used) = grammar_hex_run(after, 2);
                    match grammar_hex_value(&pair) {
                        Some(v @ 0x80..0xc0) if pair.len() == 2 => {
                            buf.push(v as u8);
                            consumed += next_first.len_utf8() + used;
                        }
                        _ => break,
                    }
                }
                match std::str::from_utf8(&buf) {
                    Ok(text) => {
                        let mut chars = text.chars();
                        match (chars.next(), chars.next()) {
                            (Some(c), None) => (c, consumed),
                            _ => (' ', base + pos),
                        }
                    }
                    Err(_) => (' ', base + pos),
                }
            }
        }
        '&' => {
            // Numeric entity, semicolon optional like
            // the HTML spelling (`&#32hunterx`,
            // `&#x20hunterx` spell the spaced phrase);
            // hash, marker and digits fold before
            // parsing (`&#ˣfe60;`, `&#xᶠᵉ⁶⁰;`, Remy
            // #2542); an unparseable numeric run closed
            // by `;` is boundary material like any
            // entity run.
            let hash_len = tail
                .chars()
                .next()
                .filter(|c| grammar_fold_char(*c) == '#')
                .map_or(0, char::len_utf8);
            if hash_len > 0 {
                let after_hash = &tail[hash_len..];
                let (digits, used, radix) = if let Some(x_len) = grammar_letter_at(after_hash, 'x')
                {
                    let (digits, used) = grammar_hex_run(&after_hash[x_len..], 16);
                    (digits, x_len + used, 16u32)
                } else {
                    // Decimal digits, grammar-folded
                    // (styled digits are wildcard
                    // material like hex).
                    let mut digits = Vec::new();
                    let mut used = 0usize;
                    for c in after_hash.chars() {
                        if digits.len() >= 16 {
                            break;
                        }
                        let folded = grammar_fold_char(c);
                        if let Some(d) = grammar_digit_value(c) {
                            digits.push(Some(d));
                        } else if grammar_hex_digit(c).is_some() && !folded.is_ascii_alphabetic() {
                            digits.push(None);
                        } else {
                            break;
                        }
                        used += c.len_utf8();
                    }
                    (digits, used, 10u32)
                };
                if digits.is_empty() {
                    let run: usize = after_hash
                        .chars()
                        .take_while(|c| {
                            c.is_ascii_alphanumeric()
                                || styled_letter_glyph(*c)
                                || grammar_fold_char(*c).is_ascii_alphanumeric()
                        })
                        .map(char::len_utf8)
                        .sum();
                    if run > 0 && grammar_semicolon_at(&after_hash[run..]) > 0 {
                        return Some((
                            ' ',
                            base + hash_len + run + grammar_semicolon_at(&after_hash[run..]),
                        ));
                    }
                    return None;
                }
                let mut consumed = base + hash_len + used;
                consumed += grammar_semicolon_at(&rest[consumed..]);
                let value = digits.iter().try_fold(0u32, |acc, digit| {
                    acc.checked_mul(radix)?.checked_add((*digit)?)
                });
                let c = value.and_then(char::from_u32).unwrap_or(' ');
                return Some((c, consumed));
            }
            // Styled entity name (`&ᵠᵘᵒᵗ`, `&qᵘot;`):
            // the name spelled in styled letters is
            // the encoded decoration its ASCII
            // spelling is (Remy #2539), judged by
            // skeleton against the entity vocabulary,
            // semicolon optional like the legacy form.
            if let Some(name_len) = styled_entity_name_at(tail) {
                let mut consumed = base + name_len;
                consumed += grammar_semicolon_at(&rest[consumed..]);
                return Some((' ', consumed));
            }
            // Named entity run: `&` + name + `;`, any
            // name length, name letters grammar-folded
            // (`&ｑｕｏｔ;`); an unlisted name is
            // boundary material, not a core.
            let mut name = String::new();
            let mut name_len = 0usize;
            for c in tail.chars() {
                let folded = grammar_fold_char(c);
                if !folded.is_ascii_alphanumeric() {
                    break;
                }
                name.push(folded);
                name_len += c.len_utf8();
            }
            if name_len == 0 || grammar_semicolon_at(&tail[name_len..]) == 0 {
                // Legacy whitespace spelling without the
                // semicolon (`&nbsphunterx` in text
                // decodes `&nbsp` + tail).
                if name
                    .get(..4)
                    .is_some_and(|p| p.eq_ignore_ascii_case("nbsp"))
                {
                    let consumed: usize = tail.chars().take(4).map(char::len_utf8).sum();
                    return Some(('\u{a0}', base + consumed));
                }
                return None;
            }
            let semi = grammar_semicolon_at(&tail[name_len..]);
            let c = if name.len() > 20 {
                ' '
            } else {
                named_entity_char(&name.to_ascii_lowercase()).unwrap_or(' ')
            };
            (c, base + name_len + semi)
        }
        '\\' => {
            // Backslash grammar variants (Remy #2542):
            // `\x2e`/`\X2e`, `\u002e`/`\ᵘfe60`/
            // `\U0000fe60`/`\u{0000fe60}` decode like
            // the canonical spelling, grammar folded.
            let x_kind = grammar_letter_kind(tail, 'x');
            let u_kind = grammar_letter_kind(tail, 'u');
            // Wildcard marker slot: a braced or
            // four-digit tail is the `u` form, a
            // two-digit tail the `x` form.
            let wildcard_u = matches!(x_kind, Some((_, false)))
                && tail.chars().nth(1).is_some_and(|c| {
                    c == '{'
                        || grammar_hex_run(
                            &tail[tail.chars().next().map_or(0, char::len_utf8)..],
                            4,
                        )
                        .0
                        .len()
                            >= 4
                });
            if let Some(x_len) = x_kind
                .filter(|(_, exact)| *exact || !wildcard_u)
                .map(|(len, _)| len)
            {
                let after = &tail[x_len..];
                // `\x{...}` braced form.
                if let Some(braced) = after.strip_prefix('{') {
                    let (digits, used) = grammar_hex_run(braced, 16);
                    if !digits.is_empty() && braced[used..].starts_with('}') {
                        let c = grammar_hex_value(&digits)
                            .and_then(char::from_u32)
                            .unwrap_or(' ');
                        return Some((c, base + x_len + 1 + used + 1));
                    }
                    return None;
                }
                let (pair, used) = grammar_hex_run(after, 2);
                if pair.len() < 2 {
                    return None;
                }
                let c = grammar_hex_value(&pair).map_or(' ', |v| v as u8 as char);
                (c, base + x_len + used)
            } else if let Some(u_len) = u_kind.map(|(len, _)| len) {
                let after = &tail[u_len..];
                if let Some(braced) = after.strip_prefix('{') {
                    let (digits, used) = grammar_hex_run(braced, 16);
                    if digits.is_empty() || !braced[used..].starts_with('}') {
                        return None;
                    }
                    let c = grammar_hex_value(&digits)
                        .and_then(char::from_u32)
                        .unwrap_or(' ');
                    (c, base + u_len + 1 + used + 1)
                } else {
                    let (digits, _) = grammar_hex_run(after, 8);
                    if digits.len() < 4 {
                        return None;
                    }
                    // Eight-digit form only when the
                    // high half is zero (`\U0000fe60`);
                    // otherwise four digits spell the
                    // char and the tail is its own
                    // material (`\ufe60quot`).
                    let take = if digits.len() >= 8 && grammar_hex_value(&digits[..4]) == Some(0) {
                        8
                    } else {
                        4
                    };
                    let used: usize = after.chars().take(take).map(char::len_utf8).sum();
                    let c = grammar_hex_value(&digits[..take])
                        .and_then(char::from_u32)
                        .unwrap_or(' ');
                    (c, base + u_len + used)
                }
            } else {
                return None;
            }
        }
        _ => return None,
    };
    Some(decoded)
}

/// Folded view of a token with original byte spans:
/// (byte start, byte end, folded char) per judged
/// character. Encoded spellings collapse to the
/// character they spell, spanning the whole spelling,
/// so prefix-keeping redaction keeps the original
/// spelling through the separator. Combining marks
/// drop out, as in `supplement_fold`.
fn fold_view(tok: &str, preserve_case: bool) -> Vec<(usize, usize, char)> {
    decoded_view(tok)
        .into_iter()
        .filter_map(|(start, end, c)| {
            let folded = if preserve_case {
                supplement_fold_preserve_case(c)
            } else {
                supplement_fold(c)
            };
            folded.map(|f| (start, end, f))
        })
        .collect()
}

/// Decoded view of a token with original byte spans:
/// (byte start, byte end, decoded char) per judged
/// character, before folding. Encoded spellings
/// collapse to the character they spell, spanning
/// the whole spelling.
fn decoded_view(tok: &str) -> Vec<(usize, usize, char)> {
    let mut view = Vec::with_capacity(tok.len());
    let mut pos = 0usize;
    while pos < tok.len() {
        let rest = &tok[pos..];
        let (c, consumed) = match encoded_char_at(rest) {
            Some((decoded, used)) => (decoded, used),
            None => {
                let c = rest.chars().next().unwrap_or('\0');
                (c, c.len_utf8())
            }
        };
        view.push((pos, pos + consumed, c));
        pos += consumed;
    }
    view
}

/// Folded text of a token (decoded spellings judged as
/// what they spell), for label/word judgement.
fn folded_text(tok: &str) -> String {
    fold_view(tok, false).iter().map(|(_, _, c)| *c).collect()
}

/// Decoded characters of a token spelling, before
/// folding: encoded spellings judge as the character
/// they spell (`%C3%A9bcd.` is `ébcd.`).
fn decoded_chars(tok: &str) -> Vec<char> {
    decoded_view(tok).into_iter().map(|(_, _, c)| c).collect()
}

/// A variation-selector badge at a label boundary:
/// a VS run leading a core word
/// (`\u{fe0f}colleague …`) or trailing one
/// (`colleague\u{fe0f} …`, `host\u{fe0f} …`), on
/// the decoded spelling (encoded VS included).
/// The fold drops the selector as letter
/// decoration, so the boundary badge is judged
/// here, like the enclosing-mark badge the fold
/// keeps; a VS inside a word or after a symbol
/// (`❤\u{fe0f} …`) is decoration, not a badge.
/// An adjacent join/mark run does not expire the
/// badge (`\u{fe0f}+colleague …`,
/// `colleague\u{fe0f}+ …`,
/// `colleague\u{301}\u{fe0f} …` judge like
/// `★+colleague …` / `colleague★+ …`): once badge
/// material arms a label, the run after it is a
/// trailing segment, never a position table. A
/// selector segment token carrying join/badge
/// material but no core (`\u{fe0f}+ …`,
/// `host \u{fe0f}: …`) is the same badge in
/// token-split spelling, like `★+ …`; a lone
/// selector or a terminator spelling
/// (`\u{fe0f}. …`) is decoration, like `★. …`.
fn vs_boundary_badge(tok: &str) -> bool {
    // Fast path: a spelling with no selector and no
    // encoded-character marker carries no badge
    // (symbol floods stay allocation-free here).
    if !tok.contains(['%', '&', '\\']) && !tok.chars().any(variation_selector_char) {
        return false;
    }
    let chars = decoded_chars(tok);
    if !chars.iter().any(|c| variation_selector_char(*c)) {
        return false;
    }
    let first_core = chars.iter().position(|c| c.is_alphanumeric());
    let last_core = chars.iter().rposition(|c| c.is_alphanumeric());
    match (first_core, last_core) {
        (Some(first), Some(last)) => {
            // Badge material in the leading run before
            // the first core or the trailing run after
            // the last core, whatever join/mark material
            // spells the rest of the run; a selector
            // between cores is internal decoration.
            chars[..first].iter().any(|c| variation_selector_char(*c))
                || chars[last + 1..]
                    .iter()
                    .any(|c| variation_selector_char(*c))
        }
        _ => chars.iter().any(|c| {
            !variation_selector_char(*c)
                && !combining_mark_char(*c)
                && !terminator_comma_char(*c)
                && !c.is_whitespace()
        }),
    }
}

/// A label token ending in a badge-armed short
/// segment (`colleague★+a …`, `colleague★+123 …`,
/// `menu#+a …`, `colleague\u{fe0f}+a …`): the badge
/// already armed the label, and the segment core at
/// the token's tail is the same trailing segment as
/// the spaced segment token (`colleague★ +a …`), so
/// the spaced follower is judged like the glued
/// value (`colleague★+a+hunterx`). Segment cores
/// chain to the token's end, whatever join spells
/// either side of each; an ordinary or
/// credential-shaped core after the badge is the
/// value itself and disarms the tail
/// (`colleague★+menu …`, `colleague★+a+menu …`
/// stand by value judgement), symbol ornament on a
/// decorated prose core stands (`menu★+a today`,
/// `data★+a …`), and an ANSI escape tail
/// (`a<ESC>[31 …`) is escape material, not a badge
/// segment. Decoded whitespace inside the spelling
/// (`colleague★+a%20…`, `colleague★%20+a …`) is a
/// token boundary like literal whitespace, never
/// material the chain can spin on: the supplement
/// pass splits on it, and this judgement sees
/// through the same boundary (segment cores chain
/// across it, an ordinary core after it disarms, a
/// chain ending in it awaits the next token). Every
/// chain iteration strictly advances or breaks — an
/// empty core can never re-enter the loop.
fn badge_segment_tail(tok: &str) -> bool {
    // Fast path: no badge-join material, selector, or
    // encoded-character marker carries no badge tail
    // (plain-word floods stay allocation-free here).
    if !tok.contains(['%', '&', '\\'])
        && !tok
            .chars()
            .any(|c| badge_join_char(c) || variation_selector_char(c))
    {
        return false;
    }
    // Badge spelling, on the folded token.
    {
        let preserve = fold_view(tok, true);
        let pchars: Vec<char> = preserve.iter().map(|(_, _, c)| *c).collect();
        let mut idx = 0usize;
        while idx < pchars.len() {
            if !badge_join_char(pchars[idx]) {
                idx += 1;
                continue;
            }
            let badge_start = idx;
            while idx < pchars.len() && badge_join_char(pchars[idx]) {
                idx += 1;
            }
            let badge_end = idx;
            // The join run after the badge includes
            // decoded whitespace (`colleague★%20+a …`
            // like `colleague★ +a …`): an encoded
            // boundary is a boundary, never a wall the
            // chain stops at and spins on.
            while idx < pchars.len() && !label_core_char(pchars[idx]) {
                idx += 1;
            }
            if badge_start == 0
                || idx >= pchars.len()
                || !pchars[..badge_start].iter().any(|c| label_core_char(*c))
            {
                continue;
            }
            // Chain segment cores to the token's end,
            // across join and decoded-whitespace runs
            // alike (`colleague★+a%20+b …` like the
            // spaced segment tokens); a non-segment
            // core is the value and disarms this split
            // (`colleague★+a%20menu …`), a credential
            // core is judged by the glued judgement.
            // Strict progress: an empty core breaks,
            // never re-enters.
            let first_core_start = idx;
            let mut segments = 0usize;
            let mut tail = false;
            loop {
                let core_start = idx;
                while idx < pchars.len() && label_core_char(pchars[idx]) {
                    idx += 1;
                }
                if idx == core_start || !segment_shaped_core(&pchars[core_start..idx]) {
                    break;
                }
                segments += 1;
                while idx < pchars.len() && !label_core_char(pchars[idx]) {
                    idx += 1;
                }
                if idx >= pchars.len() {
                    tail = true;
                    break;
                }
            }
            if !tail || segments == 0 {
                continue;
            }
            // ANSI escape tail, as in the glued
            // judgement: sentinel alone before a
            // bracketed digit segment.
            if pchars[badge_start..badge_end].iter().all(|c| *c == '\u{1}')
                && pchars.get(badge_end) == Some(&'[')
                && pchars[first_core_start].is_ascii_digit()
            {
                continue;
            }
            let symbol_only = pchars[badge_start..]
                .iter()
                .filter(|c| !label_core_char(**c))
                .all(|c| symbol_badge_char(*c) || !badge_join_char(*c));
            if symbol_only {
                let label_lower: String = pchars[..badge_start]
                    .iter()
                    .collect::<String>()
                    .to_ascii_lowercase();
                let label_chars: Vec<char> = label_lower.chars().collect();
                let metadata_or_key = core_runs(&label_chars).iter().any(|run| {
                    let run: String = run.iter().collect();
                    METADATA_KEYS.contains(&run.as_str()) || supplement_bare_key_word(&run)
                });
                if !metadata_or_key && prose_decorated_core(&label_lower) {
                    continue;
                }
            }
            return true;
        }
    }
    // Variation-selector spelling, on the decoded
    // token: the fold drops the selector, so a
    // selector between cores is internal decoration
    // to the boundary judgement — but a segment core
    // after it is the badge-armed tail above
    // (`colleague\u{fe0f}+a …` like
    // `colleague★+a …`); a value core after it
    // (`pass\u{fe0f}word …`,
    // `colleague\u{fe0f}+menu …`) stands.
    if tok.contains(['%', '&', '\\']) || tok.chars().any(variation_selector_char) {
        let dchars = decoded_chars(tok);
        let mut idx = 0usize;
        while idx < dchars.len() {
            if !variation_selector_char(dchars[idx]) {
                idx += 1;
                continue;
            }
            let mut badge_start = idx;
            while badge_start > 0
                && !dchars[badge_start - 1].is_alphanumeric()
                && !dchars[badge_start - 1].is_whitespace()
            {
                badge_start -= 1;
            }
            // Decoded whitespace in the run after the
            // selector is a boundary the chain sees
            // through, like the badge spelling above
            // (`colleague\u{fe0f}+a%20…`); strict
            // progress, an empty core breaks.
            while idx < dchars.len() && !dchars[idx].is_alphanumeric() {
                idx += 1;
            }
            if badge_start == 0
                || idx >= dchars.len()
                || !dchars[..badge_start].iter().any(|c| c.is_alphanumeric())
            {
                continue;
            }
            let mut segments = 0usize;
            let mut tail = false;
            loop {
                let core_start = idx;
                while idx < dchars.len() && dchars[idx].is_alphanumeric() {
                    idx += 1;
                }
                if idx == core_start {
                    break;
                }
                let core: Vec<char> = dchars[core_start..idx]
                    .iter()
                    .filter_map(|c| supplement_fold_preserve_case(*c))
                    .collect();
                if !segment_shaped_core(&core) {
                    break;
                }
                segments += 1;
                while idx < dchars.len() && !dchars[idx].is_alphanumeric() {
                    idx += 1;
                }
                if idx >= dchars.len() {
                    tail = true;
                    break;
                }
            }
            if !tail || segments == 0 {
                continue;
            }
            let symbol_only = dchars[badge_start..]
                .iter()
                .filter(|c| !c.is_alphanumeric())
                .all(|c| {
                    variation_selector_char(*c)
                        || combining_mark_char(*c)
                        || supplement_fold(*c)
                            .is_some_and(|f| symbol_badge_char(f) || !badge_join_char(f))
                });
            if symbol_only {
                let label_lower: String = dchars[..badge_start]
                    .iter()
                    .filter_map(|c| supplement_fold(*c))
                    .collect();
                let label_chars: Vec<char> = label_lower.chars().collect();
                let metadata_or_key = core_runs(&label_chars).iter().any(|run| {
                    let run: String = run.iter().collect();
                    METADATA_KEYS.contains(&run.as_str()) || supplement_bare_key_word(&run)
                });
                if !metadata_or_key && prose_decorated_core(&label_lower) {
                    continue;
                }
            }
            return true;
        }
    }
    false
}

/// Is a decoded character a wildcard letter — a
/// non-ASCII letter whose identity the fold cannot
/// pin to one ASCII letter (`é` in `ébcd.`, a Greek
/// or CJK letter), rather than a compatibility
/// spelling of an ASCII letter (fullwidth, circled,
/// mathematical alphanumeric) or a spacing modifier
/// letter carrying separator class? A wildcard-
/// bearing core is credential material at any length
/// in the segment slot, like its `?`-spelled form
/// (`?abcd`, `abcd?`): the fold's diacritic table
/// (`é` → `e`) is for key matching, and letting it
/// also turn a decorated core into an ordinary
/// 4-char word (`ébcd.` standing where `?bcd.`
/// judges) was a length-table expiry. The cost is
/// foreign-prose over-redaction in that slot only
/// (`colleague café. …` judges; `café menu`,
/// `café=menu` stand by their own judgements).
fn wildcard_letter_char(c: char) -> bool {
    !c.is_ascii()
        && c.is_alphabetic()
        && !matches!(c,
            '\u{2b0}'..='\u{2ff}'
            | '\u{1d2c}'..='\u{1d6a}'
            | '\u{a700}'..='\u{a71f}'
            | '\u{a788}'..='\u{a78a}'
            | '\u{24b6}'..='\u{24e9}'
            | '\u{ff21}'..='\u{ff3a}'
            | '\u{ff41}'..='\u{ff5a}'
            | '\u{1d400}'..='\u{1d6a5}')
}

/// Is a folded character label core material — an
/// alphanumeric or wildcard letter the fold pinned
/// the label's identity to? Symbol/emoji, private-use
/// (folded to the format sentinel), and enclosing-mark
/// material after the last core character is a
/// trailing badge segment in spaced-label judgement
/// (`colleague★ …`, `host🔑 …`,
/// `colleague\u{e000} …`, `colleague\u{20e3} …`
/// arm like `colleague# …`), never part of the core
/// a plain follower stands behind; leading/internal
/// symbol material and a symbol-only label keep their
/// identity (`★ab …`, `🔑 …` are bare labels,
/// `🔑: …` awaits its value).
fn label_core_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '?'
}

/// Is a folded character label material — part of a
/// label's identity rather than separator material?
/// Alphanumeric and wildcard letters, plus symbol/
/// emoji material (`🔑=…`, `★=…`, `★ab=…` leaked
/// whole while `ab★=…` judged: the label scan knew
/// only ASCII/wildcard material). Separator blocks
/// (modifier letters, general/CJK punctuation, math
/// operators carrying the colon class) are not
/// material; every other non-ASCII character is.
/// Sentence punctuation in any script (`。`, `«»`,
/// `、`) is separator material, never label identity:
/// a prose word it decorates (`results。`,
/// `«results»`) is the same word as its ASCII-
/// punctuated spelling (`results.`, `"results"`).
/// Trailing symbol material after a core is judged
/// as a badge segment in the spaced-label pass (see
/// `label_core_char`); this predicate still names
/// the material a joined label carries.
fn label_material_char(c: char) -> bool {
    if c.is_ascii_alphanumeric() || c == '?' {
        return true;
    }
    if c.is_ascii() || c.is_whitespace() || c.is_control() || sentence_punctuation_char(c) {
        return false;
    }
    !matches!(c,
        '\u{a1}'..='\u{bf}'
        | '\u{2b0}'..='\u{2ff}'
        | '\u{2000}'..='\u{206f}'
        | '\u{2200}'..='\u{22ff}'
        | '\u{1d2c}'..='\u{1d6a}'
        | '\u{a700}'..='\u{a71f}'
        | '\u{a788}'..='\u{a78a}'
        | '\u{3000}'..='\u{303f}'
        | '\u{fe10}'..='\u{fe6f}'
        | '\u{ff01}'..='\u{ff0f}'
        | '\u{ff1a}'..='\u{ff20}'
        | '\u{ff3b}'..='\u{ff40}'
        | '\u{ff5b}'..='\u{ff65}')
}

/// Is a folded character assignment-class separator
/// material (`=`, `:`, fullwidth percent, or a
/// colon-like spelling: modifier/fullwidth/math
/// punctuation)? Judged by category — non-ASCII
/// punctuation between label and value carries the
/// colon class wherever it sits (firewall lesson);
/// slash/at and the ASCII compound joins (`+`, `%`,
/// `~`, `#`, `|`) keep their own classes, and symbol
/// material is label material, not a separator.
fn assignment_separator_char(c: char) -> bool {
    matches!(c, '=' | ':' | '％' | '\u{2a74}')
        || matches!(c, '\u{2b0}'..='\u{2ff}' | '\u{1d2c}'..='\u{1d6a}' | '\u{a700}'..='\u{a71f}' | '\u{a788}'..='\u{a78a}')
        // Sentence punctuation joined between label and
        // value carries the separator class in any
        // script (`colleague。…`, `colleague«…`,
        // `colleague⸮…` judge like `colleague:…`); a
        // trailing sentence mark after a prose word is
        // not an assignment awaiting a value (spaced-
        // label judgement below), and slash/at
        // spellings keep their path/userinfo class.
        || (sentence_punctuation_char(c)
            && !c.is_ascii()
            && !matches!(c, '⁄' | '／' | '∕' | '＠'))
        || (!c.is_ascii()
            && !c.is_alphanumeric()
            && !c.is_whitespace()
            && !label_material_char(c)
            && !matches!(c, '⁄' | '／' | '∕' | '＠'))
}

/// Placement material around a separator or value
/// (brackets, quotes, sentence punctuation in any
/// script, control/format sentinel): it neither
/// joins nor separates by itself.
fn placement_char(c: char) -> bool {
    // `?` is a wildcard letter in folded spelling
    // (`同事:` folds to `??:`), never placement
    // material trimming a label core.
    c.is_control() || (c != '?' && sentence_punctuation_char(c))
}

/// Does a folded label carry label material anywhere
/// (compound labels judge by their whole spelling;
/// separator-only prefixes are not labels)?
fn label_has_material(label: &str) -> bool {
    label.chars().any(label_material_char)
}

/// Does a folded segment name a secret key? Exact match,
/// wildcard letters matching any key letter, or a compound
/// segment ending in a key name (`dbpassword`, `xpin`,
/// `myotp`, a long qualifier before `password`): judgement
/// by suffix category at any key/qualifier length, on
/// chars — a folded segment may still carry multibyte
/// separator material (`y∷a123` as a label word), and
/// byte-slicing it by key length panicked inside a char.
fn supplement_key_segment(folded: &str) -> bool {
    let chars: Vec<char> = folded.chars().collect();
    if chars.is_empty() {
        return false;
    }
    SUPPLEMENT_KEYS.iter().any(|key| {
        let key_chars: Vec<char> = key.chars().collect();
        chars.len() >= key_chars.len()
            && chars[chars.len() - key_chars.len()..]
                .iter()
                .zip(key_chars.iter())
                .all(|(a, b)| *a == '?' || a == b)
    })
}

/// Bare words whose secret-key suffix is prose, not a
/// key (`monkey business`, `author notes`): the word
/// stands by follower shape, never exempting a
/// credential-shaped follower whole.
const PROSE_EXCEPTION_WORDS: &[&str] =
    &["monkey", "turnkey", "hockey", "donkey", "turkey", "author"];

/// Bare-word key judgement for a label's first word:
/// compound suffixes count (`xpin <secret>`,
/// `dbpassword <secret>` refuse), but a prose-exception
/// word is not a credential label by itself. The joined
/// spelling (`monkey-<secret>`) keeps the fail-closed
/// joined judgement through `supplement_key_segment`.
fn supplement_bare_key_word(folded: &str) -> bool {
    !PROSE_EXCEPTION_WORDS.contains(&folded) && supplement_key_segment(folded)
}

/// Is a folded character a pure assignment spelling —
/// an equals/colon glyph itself (ASCII, fullwidth
/// percent, modifier-letter colon/equals, math ratio/
/// proportion/colon-equals, presentation/small colon/
/// equals) rather than separator material in the same
/// blocks (`˂`, `˃`, `∀`, tone marks, variation
/// selectors) or quote/badge/general punctuation
/// (`»`, `·`, `“`, `›`)? The broad assignment category
/// above judges generic labels joined by any non-ASCII
/// punctuation; the exact-metadata exemption is the
/// narrow documented chief call, so only the pinned
/// pure spellings keep it: a metadata key followed by
/// any other separator token (`host ˂: …`, `host ∀: …`,
/// `host»: …`, `host·=…`) carries a trailing segment
/// and is a generic label, like `host-: …`, never the
/// exact key. Benign values still stand by value
/// judgement either way.
fn pure_assignment_char(c: char) -> bool {
    matches!(
        c,
        '=' | ':'
            | '％'
            | '\u{2d0}'
            | '\u{2f8}'
            | '\u{a789}'
            | '\u{a78a}'
            | '\u{2236}'
            | '\u{2237}'
            | '\u{2254}'
            | '\u{2255}'
            | '\u{2a74}'
            | '\u{fe13}'
            | '\u{fe30}'
            | '\u{fe55}'
            | '\u{fe66}'
    )
}

/// Is a separator run a pure assignment spelling?
/// Placement material after the assignment separator
/// is value placement (`host=[…]`, the pinned metadata
/// spelling); placement or quote/badge material before
/// it is a label segment (`host]=…`, `host»=…`).
fn pure_assignment_run(run: &[char]) -> bool {
    let mut seen_pure = false;
    for c in run {
        if pure_assignment_char(*c) {
            seen_pure = true;
        } else if !(seen_pure && placement_char(*c)) {
            return false;
        }
    }
    seen_pure
}

/// Generic plain-value judgement shared by joined and
/// spaced labels, whatever the label script/shape: a
/// non-prose alphanumeric value is credential material
/// when long (any plain value), short identity-shaped
/// (2–3 chars, `alice:bb` / `colleague=bb`), or
/// mixed/upper-case at 4 chars (`a1b2`, `ZZAB`).
/// Ordinary 4-char words (`menu`, `pass`) and prose
/// values (`paris`, `rotation`) stand by value
/// judgement, not by label script.
///
/// The plain core of a generic value: leading separator/
/// placement material (`colleague=-<secret>`,
/// `colleague=[<secret>]`) is not part of the value,
/// but a slash/at lead is path/userinfo shape, judged
/// by its own classes, never stripped into a value.
fn generic_value_core(value: &str) -> String {
    value
        .trim_start_matches(|c: char| {
            !c.is_ascii_alphanumeric() && c != '?' && !matches!(c, '/' | '@' | '／' | '＠')
        })
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '?')
        .collect()
}

/// Judgement statistics of one plain core segment:
/// length, alpha/digit/upper-or-wildcard presence, and
/// prose-word standing. Computed once per segment so
/// a separator-chain token (`=-`×n before a value)
/// judges every split in linear time, never rescanning
/// the separator run or the core per split.
#[derive(Clone, Copy, Default)]
struct CoreStats {
    len: usize,
    has_alpha: bool,
    has_digit: bool,
    has_upper: bool,
    prose: bool,
}

fn core_stats(chars: &[char]) -> CoreStats {
    let mut stats = CoreStats {
        len: chars.len(),
        ..CoreStats::default()
    };
    for c in chars {
        stats.has_alpha |= c.is_ascii_alphabetic() || *c == '?';
        stats.has_digit |= c.is_ascii_digit();
        stats.has_upper |= c.is_ascii_uppercase() || *c == '?';
    }
    if stats.len <= 16 {
        // Prose standing is case-insensitive: a badge
        // value (`protected) · SAMPLE DATA`) is the same
        // prose word as its lowercase spelling, in every
        // sink — joined `colleague=SAMPLE` already stood
        // through ordinary-value protection.
        let core: String = chars.iter().collect::<String>().to_ascii_lowercase();
        stats.prose = supplement_tail_is_prose(&core);
    }
    stats
}

fn generic_credential_stats(stats: CoreStats) -> bool {
    if stats.len < 2 || stats.prose || !stats.has_alpha {
        return false;
    }
    stats.len >= 5 || stats.len <= 3 || (stats.len == 4 && (stats.has_digit || stats.has_upper))
}

fn generic_credential_value(value: &str) -> bool {
    let core = generic_value_core(value);
    generic_credential_stats(core_stats(&core.chars().collect::<Vec<_>>()))
}

/// Credential judgement for a chained assignment split
/// (a later separator in the same token, or a label
/// already carrying one: `colleague:host=<secret>`,
/// `host=server=<secret>`): the value must be
/// credential-shaped beyond short-identity length, so
/// benign chains keep standing (`theme=dark=1a`,
/// `a:b:c`) while a long tail cannot hide behind an
/// earlier innocent split.
fn chained_credential_value(value: &str) -> bool {
    generic_credential_value(value) && generic_value_core(value).len() >= 4
}

fn chained_credential_stats(stats: CoreStats) -> bool {
    generic_credential_stats(stats) && stats.len >= 4
}

/// Prose words that keep a joined/assignment form
/// innocent (`password-rotation`, `secret.txt`,
/// `token-ring`): a tail naming a topic, not a value.
/// Anything else joined to a secret key is credential
/// material (fail closed; benign over-redaction of an
/// unlisted prose word is the documented chief-call
/// cost, a leaked tail is not).
const PROSE_WORDS: &[&str] = &[
    "rotation",
    "business",
    "solution",
    "policy",
    "update",
    "change",
    "manager",
    "entry",
    "ring",
    "reset",
    "recovery",
    "check",
    "audit",
    "hygiene",
    "expiry",
    "expiration",
    "age",
    "strength",
    "txt",
    "md",
    "json",
    "yaml",
    "toml",
    "csv",
    "pdf",
    "png",
    "jpg",
    "zip",
    "tar",
    "token",
    "education",
    "file",
    "files",
    "dir",
    "path",
    "name",
    "id",
    "type",
    "status",
    "mode",
    "list",
    "info",
    "help",
    "guide",
    "docs",
    "documentation",
    "history",
    "log",
    "logs",
    "backup",
    "restore",
    "snapshot",
    "point",
    "points",
    "provider",
    "service",
    "system",
    "user",
    "users",
    "account",
    "login",
    "auth",
    "security",
    "privacy",
    "settings",
    "config",
    "configuration",
    "management",
    "administration",
    "admin",
    "support",
    "center",
    "centre",
    "page",
    "pages",
    "form",
    "field",
    "fields",
    "input",
    "prompt",
    "dialog",
    "window",
    "screen",
    "view",
    "display",
    "text",
    "label",
    "title",
    "description",
    "detail",
    "details",
    "summary",
    "note",
    "notes",
    "comment",
    "message",
    "error",
    "warning",
    "alert",
    "notice",
    "event",
    "events",
    "record",
    "records",
    "data",
    "metadata",
    "value",
    "values",
    "key",
    "keys",
    "code",
    "codes",
    "hash",
    "digest",
    "signature",
    "certificate",
    "cert",
    "keyring",
    "report",
    "reports",
    "findings",
    "failed",
    "failure",
    "received",
    "required",
    "available",
    "present",
    "missing",
    "invalid",
    "expired",
    "locked",
    "enabled",
    "disabled",
    "active",
    "inactive",
    "pending",
    "complete",
    "completed",
    "live",
    "quiet",
    "splash",
    "sample",
    "demo",
    "dark",
    "light",
    "glass",
    "points",
    "backup",
    "startup",
    "drive",
    "home",
    "root",
    "host",
    "server",
    "client",
    "local",
    "remote",
    "public",
    "private",
    "internal",
    "external",
    "default",
    "custom",
    "manual",
    "automatic",
    "true",
    "false",
    "weekly",
    "paris",
    "menu",
    "daily",
    "monthly",
    "yearly",
    "hourly",
];

fn supplement_tail_is_prose(tail: &str) -> bool {
    let segments: Vec<&str> = tail
        .split(|c: char| matches!(c, '-' | '_' | '.' | '+' | '/'))
        .filter(|seg| !seg.is_empty())
        .collect();
    !segments.is_empty()
        && segments
            .iter()
            .all(|seg| seg.chars().all(|c| c.is_ascii_alphabetic()) && PROSE_WORDS.contains(seg))
}

/// Segment material in a token between a label and its
/// value: symbol/emoji material, a digit, or any
/// separator material — sentence/placement punctuation
/// and the wildcard/question glyph included (`a,`,
/// `a.`, `(a)`, `?` are segments when their core is
/// segment-shaped; excluding that material class let
/// a punctuation-decorated short core shield the
/// follower where the same core decorated by symbol
/// material judged). Assignment material counts only
/// in the segment-token judgement, where it sits
/// leading or internal in the label part (`:a`, `＝a`
/// spelled `=a`, `％a`); an assignment pair itself is
/// judged by the joined assignment judgement, never
/// as a credential segment token (`colleague:host` is
/// a chained label, not a value). Whether a decorated
/// core is a segment, a credential value, or a
/// decorated prose word is judged by core shape in
/// `segment_token` / `credential_segment_token`, never
/// by the decorating glyph class alone.
fn segment_material_char(c: char, assignment_counts: bool) -> bool {
    if c.is_ascii_digit() {
        return true;
    }
    if c.is_ascii_alphabetic() {
        return false;
    }
    if assignment_separator_char(c) {
        return assignment_counts;
    }
    true
}

/// Sentence/placement punctuation material: the
/// decoration ordinary prose carries (`results.`,
/// `ext4,`, `(demo)`), in any script — judged by
/// Unicode punctuation category (dash, bracket,
/// quote, and other punctuation; connector
/// punctuation like `‿` is a join, not sentence
/// material, and symbol/math material `★`, `©`,
/// `∀`, `˂` is strong segment material, never
/// sentence punctuation). An ASCII-only list let
/// non-ASCII sentence punctuation (`results。`,
/// `«results»`, `results、`) judge a prose word as
/// a credential segment where `results.` /
/// `"results"` stand. It is segment material like
/// any other separator class, but a core decorated
/// only by it (and digits/wildcards) is judged by
/// core shape — a short identity, upper-case, or
/// wildcard-bearing core (`ab.`, `ab。`, `«ab»`,
/// `ZZAB.`, `?abcd`, `ébcd.`) is credential
/// material, a plain prose-shaped word (`results.`,
/// `results。`, `«results»`, `menu.`, `ext4,`)
/// stands.
fn sentence_punctuation_char(c: char) -> bool {
    if c.is_ascii() {
        return matches!(
            c,
            '.' | ',' | ';' | '!' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\''
        );
    }
    // Non-ASCII punctuation-category ranges (dash,
    // bracket, quote, and other punctuation),
    // binary-searched: a linear range scan per
    // character made symbol-token floods quadratic
    // in constant factor.
    const RANGES: &[(u32, u32)] = &[
        (0xa1, 0xa1),
        (0xa7, 0xa7),
        (0xab, 0xab),
        (0xb6, 0xb7),
        (0xbb, 0xbb),
        (0xbf, 0xbf),
        (0x37e, 0x37e),
        (0x387, 0x387),
        (0x55a, 0x55f),
        (0x589, 0x58a),
        (0x5be, 0x5be),
        (0x5c0, 0x5c0),
        (0x5c3, 0x5c3),
        (0x5c6, 0x5c6),
        (0x5f3, 0x5f4),
        (0x609, 0x60a),
        (0x60c, 0x60d),
        (0x61b, 0x61b),
        (0x61d, 0x61f),
        (0x66a, 0x66d),
        (0x6d4, 0x6d4),
        (0x700, 0x70d),
        (0x7f7, 0x7f9),
        (0x830, 0x83e),
        (0x85e, 0x85e),
        (0x964, 0x965),
        (0x970, 0x970),
        (0x9fd, 0x9fd),
        (0xa76, 0xa76),
        (0xaf0, 0xaf0),
        (0xc77, 0xc77),
        (0xc84, 0xc84),
        (0xdf4, 0xdf4),
        (0xe4f, 0xe4f),
        (0xe5a, 0xe5b),
        (0xf04, 0xf12),
        (0xf14, 0xf14),
        (0xf3a, 0xf3d),
        (0xf85, 0xf85),
        (0xfd0, 0xfd4),
        (0xfd9, 0xfda),
        (0x104a, 0x104f),
        (0x10fb, 0x10fb),
        (0x1360, 0x1368),
        (0x1400, 0x1400),
        (0x166e, 0x166e),
        (0x169b, 0x169c),
        (0x16eb, 0x16ed),
        (0x1735, 0x1736),
        (0x17d4, 0x17d6),
        (0x17d8, 0x17da),
        (0x1800, 0x180a),
        (0x1944, 0x1945),
        (0x1a1e, 0x1a1f),
        (0x1aa0, 0x1aa6),
        (0x1aa8, 0x1aad),
        (0x1b5a, 0x1b60),
        (0x1b7d, 0x1b7e),
        (0x1bfc, 0x1bff),
        (0x1c3b, 0x1c3f),
        (0x1c7e, 0x1c7f),
        (0x1cc0, 0x1cc7),
        (0x1cd3, 0x1cd3),
        (0x2010, 0x2027),
        (0x2030, 0x203e),
        (0x2041, 0x2043),
        (0x2045, 0x2051),
        (0x2053, 0x2053),
        (0x2055, 0x205e),
        (0x207d, 0x207e),
        (0x208d, 0x208e),
        (0x2308, 0x230b),
        (0x2329, 0x232a),
        (0x2768, 0x2775),
        (0x27c5, 0x27c6),
        (0x27e6, 0x27ef),
        (0x2983, 0x2998),
        (0x29d8, 0x29db),
        (0x29fc, 0x29fd),
        (0x2cf9, 0x2cfc),
        (0x2cfe, 0x2cff),
        (0x2d70, 0x2d70),
        (0x2e00, 0x2e2e),
        (0x2e30, 0x2e4f),
        (0x2e52, 0x2e5d),
        (0x3001, 0x3003),
        (0x3008, 0x3011),
        (0x3014, 0x301f),
        (0x3030, 0x3030),
        (0x303d, 0x303d),
        (0x30a0, 0x30a0),
        (0x30fb, 0x30fb),
        (0xa4fe, 0xa4ff),
        (0xa60d, 0xa60f),
        (0xa673, 0xa673),
        (0xa67e, 0xa67e),
        (0xa6f2, 0xa6f7),
        (0xa874, 0xa877),
        (0xa8ce, 0xa8cf),
        (0xa8f8, 0xa8fa),
        (0xa8fc, 0xa8fc),
        (0xa92e, 0xa92f),
        (0xa95f, 0xa95f),
        (0xa9c1, 0xa9cd),
        (0xa9de, 0xa9df),
        (0xaa5c, 0xaa5f),
        (0xaade, 0xaadf),
        (0xaaf0, 0xaaf1),
        (0xabeb, 0xabeb),
        (0xfd3e, 0xfd3f),
        (0xfe10, 0xfe19),
        (0xfe30, 0xfe32),
        (0xfe35, 0xfe4c),
        (0xfe50, 0xfe52),
        (0xfe54, 0xfe61),
        (0xfe63, 0xfe63),
        (0xfe68, 0xfe68),
        (0xfe6a, 0xfe6b),
        (0xff01, 0xff03),
        (0xff05, 0xff0a),
        (0xff0c, 0xff0f),
        (0xff1a, 0xff1b),
        (0xff1f, 0xff20),
        (0xff3b, 0xff3d),
        (0xff5b, 0xff5b),
        (0xff5d, 0xff5d),
        (0xff5f, 0xff65),
        (0x10100, 0x10102),
        (0x1039f, 0x1039f),
        (0x103d0, 0x103d0),
        (0x1056f, 0x1056f),
        (0x10857, 0x10857),
        (0x1091f, 0x1091f),
        (0x1093f, 0x1093f),
        (0x10a50, 0x10a58),
        (0x10a7f, 0x10a7f),
        (0x10af0, 0x10af6),
        (0x10b39, 0x10b3f),
        (0x10b99, 0x10b9c),
        (0x10ead, 0x10ead),
        (0x10f55, 0x10f59),
        (0x10f86, 0x10f89),
        (0x11047, 0x1104d),
        (0x110bb, 0x110bc),
        (0x110be, 0x110c1),
        (0x11140, 0x11143),
        (0x11174, 0x11175),
        (0x111c5, 0x111c8),
        (0x111cd, 0x111cd),
        (0x111db, 0x111db),
        (0x111dd, 0x111df),
        (0x11238, 0x1123d),
        (0x112a9, 0x112a9),
        (0x1144b, 0x1144f),
        (0x1145a, 0x1145b),
        (0x1145d, 0x1145d),
        (0x114c6, 0x114c6),
        (0x115c1, 0x115d7),
        (0x11641, 0x11643),
        (0x11660, 0x1166c),
        (0x116b9, 0x116b9),
        (0x1173c, 0x1173e),
        (0x1183b, 0x1183b),
        (0x11944, 0x11946),
        (0x119e2, 0x119e2),
        (0x11a3f, 0x11a46),
        (0x11a9a, 0x11a9c),
        (0x11a9e, 0x11aa2),
        (0x11b00, 0x11b09),
        (0x11c41, 0x11c45),
        (0x11c70, 0x11c71),
        (0x11ef7, 0x11ef8),
        (0x11f43, 0x11f4f),
        (0x11fff, 0x11fff),
        (0x12470, 0x12474),
        (0x12ff1, 0x12ff2),
        (0x16a6e, 0x16a6f),
        (0x16af5, 0x16af5),
        (0x16b37, 0x16b3b),
        (0x16b44, 0x16b44),
        (0x16e97, 0x16e9a),
        (0x16fe2, 0x16fe2),
        (0x1bc9f, 0x1bc9f),
        (0x1da87, 0x1da8b),
        (0x1e95e, 0x1e95f),
    ];
    let value = c as u32;
    RANGES
        .binary_search_by(|&(lo, hi)| {
            if value < lo {
                std::cmp::Ordering::Greater
            } else if value > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Sentence terminator/comma material: full stop,
/// comma, semicolon, danda, and non-inverted
/// question/exclamation marks in any script
/// (`。`, `、`, `։`, `।`, `،`, `؛`, `؟`), judged
/// by Unicode punctuation name category ranges
/// like the sentence-punctuation table. A trailing
/// terminator/comma after a word is prose
/// punctuation (`results。 …`, `colleague、 …`
/// stand), never an assignment awaiting a value.
/// Opening/inverted marks (`¡`, `¿`, `«`) and
/// apostrophe/emphasis marks that double as badge
/// material in trailing position (`՝`, `׳`) are
/// not terminators: unpaired, they are a trailing
/// segment (below).
fn terminator_comma_char(c: char) -> bool {
    const RANGES: &[(u32, u32)] = &[
        (0x21, 0x21),
        (0x2c, 0x2c),
        (0x2e, 0x2e),
        (0x3b, 0x3b),
        (0x3f, 0x3f),
        (0x37e, 0x37e),
        (0x55c, 0x55c),
        (0x55e, 0x55e),
        (0x589, 0x589),
        (0x5c3, 0x5c3),
        (0x60c, 0x60c),
        (0x61b, 0x61b),
        (0x61d, 0x61d),
        (0x61f, 0x61f),
        (0x6d4, 0x6d4),
        (0x700, 0x702),
        (0x7f8, 0x7f9),
        (0x964, 0x965),
        (0xf0d, 0xf0e),
        (0xf11, 0xf11),
        (0x104a, 0x104b),
        (0x1362, 0x1364),
        (0x1367, 0x1367),
        (0x166e, 0x166e),
        (0x17d4, 0x17d5),
        (0x1802, 0x1803),
        (0x1808, 0x1809),
        (0x1944, 0x1945),
        (0x203c, 0x203c),
        (0x2047, 0x2049),
        (0x2cf9, 0x2cfb),
        (0x2cfe, 0x2cfe),
        (0x2e3c, 0x2e3c),
        (0x2e49, 0x2e49),
        (0x2e4c, 0x2e4c),
        (0x2e53, 0x2e54),
        (0x3001, 0x3002),
        (0xa4fe, 0xa4ff),
        (0xa60d, 0xa60f),
        (0xa6f3, 0xa6f3),
        (0xa6f5, 0xa6f7),
        (0xa8ce, 0xa8cf),
        (0xaa5d, 0xaa5f),
        (0xfe10, 0xfe12),
        (0xfe14, 0xfe16),
        (0xfe50, 0xfe52),
        (0xfe54, 0xfe54),
        (0xfe56, 0xfe57),
        (0xff01, 0xff01),
        (0xff0c, 0xff0c),
        (0xff0e, 0xff0e),
        (0xff1b, 0xff1b),
        (0xff1f, 0xff1f),
        (0xff61, 0xff61),
        (0xff64, 0xff64),
        (0x10a56, 0x10a57),
        (0x11047, 0x11048),
        (0x110c0, 0x110c1),
        (0x11141, 0x11143),
        (0x111c5, 0x111c6),
        (0x11238, 0x11239),
        (0x1144b, 0x1144d),
        (0x1145a, 0x1145a),
        (0x115c2, 0x115c3),
        (0x11641, 0x11642),
        (0x11944, 0x11944),
        (0x11c41, 0x11c42),
        (0x11f43, 0x11f44),
        (0x16a6e, 0x16a6f),
        (0x16af5, 0x16af5),
        (0x16e97, 0x16e98),
        (0x1bc9f, 0x1bc9f),
        (0x1da87, 0x1da89),
    ];
    let value = c as u32;
    RANGES
        .binary_search_by(|&(lo, hi)| {
            if value < lo {
                std::cmp::Ordering::Greater
            } else if value > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Badge material in a label's trailing segment:
/// any punctuation/symbol material that is not a
/// terminator/comma, in any script — quote, dash,
/// bullet, bracket, editorial, and opening marks
/// (`»`, `«`, `·`, `›`, `•`, `—`, `【】`, `¡`,
/// `¿`, `§`, `¶`, `٪`, `՝`, `׳`), the ASCII /
/// fullwidth-folded spellings of the same class
/// (`#`, `%`, `+`, `-`, `/`, `@`, `^`, `_`, `"`,
/// brackets, `＃`, `％` apart as pure assignment),
/// and symbol/emoji, private-use, and enclosing-mark
/// material attached after the label core
/// (`colleague★ …`, `host🔑 …`, `colleague™ …`,
/// `colleague\u{e000} …`, `colleague\u{20e3} …`).
/// A trailing badge segment after a label
/// (`host» …`, `host« …`, `colleague§ …`,
/// `host· …`, `colleague# …`, `host% …`,
/// `colleague★ …`) is a trailing segment arming
/// its follower, like `host»: …` and the separate
/// segment token (`colleague ★ …`); a paired
/// quote/bracket around a prose word
/// (`«results»`, `【results】`, `"results"`,
/// `point(s) are …`) is placement, judged by the
/// word, so a sentence-punctuation badge paired
/// with leading sentence placement or an internal
/// opening bracket does not arm, while a
/// non-sentence badge arms even after a leading
/// quote (`"colleague# …`) and an unpaired closing
/// badge arms (`colleague) …`). Badge judged only
/// over non-ASCII sentence punctuation let every
/// ASCII badge expire the label (`colleague# …`
/// stood where `colleague« …` judges), and badge
/// judged only over punctuation let every attached
/// symbol badge expire it (`colleague★ …` stood
/// where `colleague ★ …` judges), so badge is
/// judged generatively over the whole material
/// class: pure assignment spellings and
/// non-sentence assignment separators arm outright,
/// everything else arms unless it is
/// terminator/comma prose punctuation, paired
/// placement, or symbol ornament on a decorated
/// prose core (below).
fn badge_material_char(c: char, paired_placement: bool) -> bool {
    pure_assignment_char(c)
        || (assignment_separator_char(c) && !sentence_punctuation_char(c))
        || (!terminator_comma_char(c) && !(paired_placement && sentence_punctuation_char(c)))
}

/// Symbol-badge material in a trailing segment:
/// symbol/emoji, private-use (the format sentinel
/// it folds to), enclosing-mark, and kin material
/// the label scan carries as identity — everything
/// in the suffix after the last core character that
/// is label material without being core, plus the
/// format sentinel. Punctuation badge material
/// (`#`, `»`, `:`) is not symbol ornament: it arms
/// even on a prose core (`menu# …`, `menu» …`,
/// `menu:★ …` judge), where a symbol suffix on a
/// decorated prose word is ornament (`menu★ …`,
/// `results★ …` stand like `★menu …`).
fn symbol_badge_char(c: char) -> bool {
    c == '\u{1}' || (label_material_char(c) && !label_core_char(c))
}

/// Badge material joining a label to a glued value
/// (`colleague★hunterx`, `colleague#hunterx`,
/// `colleague«hunterx`, `colleague🔑hunterx`):
/// badge material of any category that is not an
/// assignment separator (judged by the joined
/// assignment judgement), a compound join
/// (`colleague+hunterx`, `colleague-hunterx`,
/// `colleague_hunterx` keep their compound-word
/// class), a path/userinfo join (`colleague/…`,
/// `colleague@…`), or terminator/comma prose
/// punctuation (`colleague.hunterx` is a decorated
/// word, like `results.`), an apostrophe
/// (`o'clock`, `don't` are contractions, never a
/// label glued to a value), a conjunction join
/// (`fish&amp;chips`), whitespace spelled encoded
/// (`hello%20world` is two words), or opening
/// placement around the value (`host=[…]` is the
/// pinned metadata spelling, `SUM(A1)` a formula,
/// `colleague"hunterx` a quoted value; the closing
/// badge `colleague)hunterx` / `colleague»hunterx`
/// is a trailing segment glued to the value). A
/// badge joining label
/// to value judges like the same badge trailing
/// the label before a spaced value
/// (`colleague★ hunterx`); judging only the spaced
/// spelling let the glued spelling stand whole.
fn badge_join_char(c: char) -> bool {
    !label_core_char(c)
        && !c.is_whitespace()
        && badge_material_char(c, false)
        && !assignment_separator_char(c)
        && !matches!(
            c,
            '-' | '_'
                | '+'
                | '/'
                | '%'
                | '~'
                | '|'
                | '@'
                | '&'
                | '('
                | '['
                | '{'
                | '<'
                | '"'
                | '\''
                | '\u{2019}'
        )
}

/// Badge material leading a label (`★colleague …`,
/// `#colleague …`, `«colleague …`,
/// `🔑colleague …`): badge material of any
/// category that is not a compound/path/userinfo/
/// conjunction join leading an ordinary segment
/// (`+menu …`, `/.snapshots …`, `@colleague …`,
/// `~colleague …`, `_colleague …` keep their
/// segment class; they arm only through a trailing
/// assignment separator, `+host: …`), and not
/// whitespace spelled encoded. Opening placement
/// unpaired (`(colleague …`, `"colleague …`) is a
/// leading badge segment; paired placement and
/// symbol ornament on a prose core stand by the
/// caller's judgement.
fn leading_badge_char(c: char, paired_placement: bool) -> bool {
    !label_core_char(c)
        && !c.is_whitespace()
        && badge_material_char(c, paired_placement)
        && !matches!(
            c,
            '-' | '_' | '+' | '/' | '%' | '~' | '|' | '@' | '&' | '^' | '\\'
        )
}

/// Split a token's preserve-case folded chars into the
/// part before a trailing assignment/placement run
/// and that run. The run is the token's assignment
/// spelling (`★abc:`, `ab:`), never part of the core;
/// placement material in it (`ab)`, `ab):`) is still
/// decoration of the core and counts as segment
/// material, where trimming it whole let a
/// placement-decorated core shield its follower.
fn segment_token_parts(chars: &[char]) -> (&[char], &[char]) {
    let mut end = chars.len();
    while end > 0 && (assignment_separator_char(chars[end - 1]) || placement_char(chars[end - 1])) {
        end -= 1;
    }
    (&chars[..end], &chars[end..])
}

/// Alphanumeric core runs of a folded token part, in
/// order (wildcard letters count as letters).
fn core_runs(chars: &[char]) -> Vec<&[char]> {
    let mut runs = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i].is_ascii_alphanumeric() || chars[i] == '?' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '?') {
                i += 1;
            }
            runs.push(&chars[start..i]);
        } else {
            i += 1;
        }
    }
    runs
}

/// A decorated prose core: every core run is a prose
/// word or a single-letter segment beside one
/// (`menu★`, `results★`, `point(s)★`, `menu-a★`,
/// `results-menu★` are decorated ordinary words,
/// like `★menu` / `.menu` in segment position, and
/// a symbol suffix on them is ornament, never a
/// label awaiting its value). A non-prose core
/// (`colleague★`, `abcd★`, `café★`, `well★`) is a
/// label the badge arms, and a metadata or secret-key
/// core (`host★`, `theme★`, `key★`, `token★`) is a
/// label by definition however prose-shaped its
/// spelling — the caller overrides those. A lone
/// single-letter core (`a★`, `x★`) is a short label,
/// never decorated prose.
fn prose_decorated_core(label_part: &str) -> bool {
    // Allocation-free run scan: this runs per
    // symbol-badged token, floods included.
    let mut any_prose = false;
    let mut run_start: Option<usize> = None;
    let mut check_run = |run: &str| -> bool {
        if run.len() <= 1 {
            return true;
        }
        let prose = run.bytes().all(|b| b.is_ascii_alphabetic()) && PROSE_WORDS.contains(&run);
        any_prose |= prose;
        prose
    };
    for (idx, c) in label_part.char_indices() {
        if label_core_char(c) {
            run_start.get_or_insert(idx);
        } else if let Some(start) = run_start.take() {
            if !check_run(&label_part[start..idx]) {
                return false;
            }
        }
    }
    if let Some(start) = run_start {
        if !check_run(&label_part[start..]) {
            return false;
        }
    }
    any_prose
}

/// An ordinary alphabetic run: a prose word, or a plain
/// 4-char lowercase word (`menu`, `well`, `data`) —
/// the value judgement's ordinary category. A token
/// whose core run is ordinary is a decorated ordinary
/// word (`★menu`, `.menu`, `menu.a`, `well-known`,
/// `point(s)`), never a segment arming the next
/// token; an ordinary run after a short segment core
/// joined by sentence punctuation (`a.menu`,
/// `a.data`, `1.menu`) does not disarm it — the
/// short segment already armed, and letting any
/// ordinary run anywhere in the token expire the
/// chain let `a.menu` shield its follower where
/// `.a` / `a.` / `a.bcd` judge. A compound join
/// makes the ordinary run part of the token's core
/// (`a-menu`, `x-host`, `a-b-menu` stand as compound
/// words, like `well-known`).
fn ordinary_alpha_run(run: &[char]) -> bool {
    if !run.iter().all(|c| c.is_ascii_alphabetic() || *c == '?')
        || run.iter().any(|c| c.is_ascii_uppercase())
    {
        return false;
    }
    if run.len() == 4 {
        return true;
    }
    let word: String = run.iter().collect::<String>().to_ascii_lowercase();
    supplement_tail_is_prose(&word)
}

/// A segment token between a label and its value
/// (`colleague ★ …`, `host 🔑 …`, `host +a …`,
/// `host 1 …`, `host »a …`, `colleague .a …`,
/// `colleague: ? …`, `colleague a.menu …`,
/// `colleague 1.menu …`): segment material with no
/// value-shaped core — the first core run is empty, a
/// single character, or digit-only. An ordinary run
/// disarms only when it is the token's core
/// (`.menu`, `★menu`, `menu.a`, `well-known`, and
/// compound-joined `a-menu` / `x-host` stand); after
/// a short segment core joined by sentence
/// punctuation (`a.menu`, `a.bcde`, `a.data`,
/// `1.menu`) it is a second run the segment already
/// armed past, never a shield.
/// Judgement is by material/value
/// category, never by glyph class or a trailing colon:
/// the same token with a colon (`host ★: …`) already
/// judged as a label awaiting its value, and ASCII/
/// badge separator tokens (`host + …`, `host » …`)
/// already armed as separator-only tokens. Sentence/
/// placement punctuation and `?` are segment material
/// like any other class (`colleague: .a …`,
/// `colleague ? …`, `colleague: hunterx ? …` keep
/// arming), judged by the short core they decorate,
/// never excluded by glyph. A plain alphabetic word
/// (`colleague menu …`, `colleague a …`) carries no
/// segment material and does not arm; benign
/// followers stand by value judgement
/// (`colleague ★ menu`, `colleague . menu`).
/// A segment-shaped core (`a`, `1`, `123`, `?`): the
/// first core of a segment token, with no
/// value-shaped core of its own. Judged by core shape
/// alone, like `segment_token`'s first run — a short
/// segment a badge already armed past must not expire
/// the chain before the value core behind it
/// (`colleague★+a+hunterx` like `colleague★ +a
/// hunterx`), where an ordinary core disarms it
/// (`colleague★+menu+hunterx`).
fn segment_shaped_core(chars: &[char]) -> bool {
    chars.len() <= 1 || chars.iter().all(|c| c.is_ascii_digit())
}

fn segment_token(chars: &[char]) -> bool {
    let (part, trailing) = segment_token_parts(chars);
    // Trailing sentence punctuation is decoration of
    // the core (`a。`, `a、`, `a»`), like placement
    // material (`a)`): trimming it whole let a short
    // core spelled with a non-ASCII sentence mark
    // shield its follower where `a.` arms.
    let material = part.iter().any(|c| segment_material_char(*c, true))
        || trailing.iter().any(|c| {
            (placement_char(*c) || sentence_punctuation_char(*c)) && !pure_assignment_char(*c)
        });
    if !material {
        return false;
    }
    let runs = core_runs(part);
    let first_segment_shaped = match runs.first() {
        None => true,
        Some(run) => run.len() <= 1 || run.iter().all(|c| c.is_ascii_digit()),
    };
    if !first_segment_shaped || runs.first().is_some_and(|run| ordinary_alpha_run(run)) {
        return false;
    }
    // Compound-joined ordinary word (`a-menu`,
    // `x-host`, `a-b-menu`, `1-menu`): every join in
    // the token is a compound join and a later run is
    // ordinary, so the ordinary run is part of the
    // token's core. A sentence-punctuation join
    // (`a.menu`, `a。menu`) is segment material the
    // short core already armed past.
    let compound_ordinary = runs.len() > 1
        && runs[1..].iter().any(|run| ordinary_alpha_run(run))
        && part
            .iter()
            .filter(|c| !(c.is_ascii_alphanumeric() || **c == '?'))
            .all(|c| matches!(c, '-' | '_' | '+' | '/' | '%' | '~' | '#' | '|' | '@'));
    !compound_ordinary
}

/// Is a token's plain core wildcard-bearing — a `?`
/// core letter, or a decoded non-ASCII letter the
/// fold pinned to an ASCII letter for key matching
/// (`ébcd.` folds to the ordinary-looking `ebcd`)?
fn wildcard_bearing_core(folded_preserve: &str, tok: &str) -> bool {
    if generic_value_core(folded_preserve).contains('?') {
        return true;
    }
    // Fast path: a plain ASCII spelling with no
    // encoded-character marker carries no wildcard
    // letter (an encoded spelling `%C3%A9…` still
    // decodes and judges as what it spells).
    if tok.is_ascii() && !tok.contains(['%', '&', '\\']) {
        return false;
    }
    // A combining mark attached to a core letter is
    // wildcard material like the precomposed letter
    // it composes (`e\u{301}bcd.` is `ébcd.`): the
    // fold drops the mark, so the folded core is the
    // ordinary-looking `ebcd`, and asking only for a
    // non-ASCII alphabetic letter let the decomposed
    // spelling stand where the precomposed spelling
    // judges. Judgement is normalization-invariant,
    // over the whole mark category the fold drops,
    // encoded spellings included (`e%CC%81bcd.`).
    let mut attached_letter = false;
    for c in decoded_chars(tok) {
        if combining_mark_char(c) {
            if attached_letter {
                return true;
            }
        } else {
            if wildcard_letter_char(c) {
                return true;
            }
            attached_letter = c.is_alphabetic();
        }
    }
    false
}

/// A credential-shaped segment token (`colleague ★abc
/// …`, `colleague abc★ …`, `colleague a1 …`,
/// `colleague ab-cd …`, `colleague ab. …`,
/// `host abc. …`, `colleague (ab) …`): segment
/// material joined to a credential-shaped first core,
/// judged as the value itself after a bare/metadata
/// label, like the leading-separator spelling
/// (`colleague +ab …`) already was. A plain
/// alphabetic credential word after a bare label
/// (`colleague hunterx …`) carries no segment
/// material and stands as prose. A core decorated
/// only by sentence/placement punctuation, digits,
/// or wildcards is judged by core shape: a short
/// identity core (`ab.`, `abc.`, `?a`, `ab1.`,
/// `ab。`, `«ab»`), an upper-case core (`ZZAB.`), or
/// a wildcard-bearing core at any length (`?abcd`,
/// `abcd?`, `?bcd.`, `ébcd.`, `bécd.`) is credential
/// material — counting only ASCII upper-case beyond
/// the initial letter let a wildcard core judge at
/// length ≤3 and stand at length ≥4 — while a plain
/// prose-shaped word or alphanumeric identifier
/// (`the report shows results.`, `results。`,
/// `«results»`, `filesystem is ext4,`,
/// `provider snapper123`, `colleague .menu …`,
/// `colleague abcd. …`) stands. Assignment/path/
/// userinfo material is its own judgement class
/// (`https://[::1]:8080/path`, `host=server-01`,
/// `ab/cd` stand after a bare label); sentence
/// punctuation carrying assignment class joined
/// (`«ab»`, `ab。`) is decoration, not an assignment
/// pair.
fn credential_segment_token(chars: &[char], folded_preserve: &str, tok: &str) -> bool {
    let (part, trailing) = segment_token_parts(chars);
    if part.iter().any(|c| {
        (assignment_separator_char(*c) && !sentence_punctuation_char(*c)) || matches!(c, '/' | '@')
    }) {
        return false;
    }
    let material: Vec<char> = part
        .iter()
        .copied()
        .filter(|c| segment_material_char(*c, false) || sentence_punctuation_char(*c))
        .chain(
            trailing
                .iter()
                .copied()
                .filter(|c| placement_char(*c) || sentence_punctuation_char(*c)),
        )
        .collect();
    if material.is_empty() {
        return false;
    }
    let core = generic_value_core(folded_preserve);
    let wildcard_bearing = wildcard_bearing_core(folded_preserve, tok);
    if !generic_credential_value(folded_preserve)
        && !(wildcard_bearing
            && core.len() >= 4
            && !core_stats(&core.chars().collect::<Vec<_>>()).prose)
    {
        return false;
    }
    let strong_material = material
        .iter()
        .any(|c| !c.is_ascii_digit() && !sentence_punctuation_char(*c));
    if strong_material {
        return true;
    }
    // Punctuation/digit/wildcard decoration only: the
    // core shape decides, as above. A wildcard-bearing
    // core is credential material at any length. An
    // upper-case core is credential material
    // (`ZZAB.`), a title-case prose word is not
    // (`Btrfs.`, `Paris.` stand): upper-case beyond
    // the initial letter decides. A mixed digit core
    // is credential material (`a1b2.`) unless it is a
    // plain alphanumeric identifier, letters then a
    // digit suffix (`ext4,`, `snapper123` stand).
    if wildcard_bearing || core.len() <= 3 {
        return true;
    }
    let identifier = core
        .find(|c: char| c.is_ascii_digit())
        .is_some_and(|split| {
            split > 0
                && core[..split].chars().all(|c| c.is_ascii_alphabetic())
                && core[split..].chars().all(|c| c.is_ascii_digit())
        });
    !identifier
        && (core.chars().any(|c| c.is_ascii_digit())
            || core.chars().skip(1).any(|c| c.is_ascii_uppercase()))
}

/// A token in preserve-case folded spelling, whole:
/// segment judgement splits off the trailing
/// assignment/placement run itself
/// (`segment_token_parts`), so placement decoration
/// is never trimmed away before it can judge.
fn token_preserve_chars(tok: &str) -> Vec<char> {
    fold_view(tok, true).iter().map(|(_, _, c)| *c).collect()
}

/// Is a token a separator/segment token for aside
/// judgement: separator-only or a segment token? An
/// aside guard skips it like a separator token
/// (`(--demo) ★ it is …`); a credential segment token
/// is a value, never skipped.
fn separator_segment_token(tok: &str) -> bool {
    !label_has_material(&folded_text(tok)) || segment_token(&token_preserve_chars(tok))
}

/// Is a token a separator/segment/credential-segment
/// token for whitespace judgement? Whitespace category
/// before it does not disarm the label
/// (`colleague\n★ …`, `colleague\n+a …`,
/// `colleague\n★abc …` judge like their space
/// spellings). An assignment separator glued to its
/// value is the same trailing segment in joined
/// spelling (`colleague\n:…`, `colleague%0a:…`,
/// `colleague\n+:…` judge like `colleague :…`):
/// whitespace before the separator is not a
/// judgement boundary, whatever side of it the
/// value sits.
fn whitespace_segment_token(tok: &str) -> bool {
    if separator_segment_token(tok) {
        return true;
    }
    let preserve_chars = token_preserve_chars(tok);
    if let Some(first_core) = preserve_chars.iter().position(|c| label_core_char(*c)) {
        if first_core > 0
            && preserve_chars[..first_core]
                .iter()
                .any(|c| assignment_separator_char(*c))
        {
            return true;
        }
    }
    let preserve: String = preserve_chars.iter().collect();
    credential_segment_token(&preserve_chars, &preserve, tok)
}

/// One supplement pass over a single whitespace-delimited
/// token: redact the tail of a secret-key segment joined
/// by `-_.+` (the joins the foundation treats as prose),
/// in URL/path context or with a credential-shaped tail,
/// and of a non-ASCII-folded key segment joined by any
/// separator. The kept prefix is the original spelling up
/// to and including the separator run; everything from
/// the tail on is replaced, so a prefix carrying earlier
/// material (`https://user:pass@host/password-secret`)
/// cannot shield the joined tail (the old `prefix_clean`
/// expiry), and the foundation pass still judges the
/// prefix itself.
fn supplement_token(tok: &str) -> String {
    // Folded view with original byte spans; encoded
    // spellings judge as the character they spell.
    let view = fold_view(tok, false);
    let text: String = view.iter().map(|(_, _, c)| *c).collect();
    let chars: Vec<char> = text.chars().collect();
    let url_context = tok.contains(['/', '@', '?', '#', '&', ';']) || tok.contains("://");
    // Generic assignment/identity judgement (services /
    // firewall lesson): a label joined by an assignment
    // separator to a credential-shaped plain value
    // (`colleague=hunterx`, `alice:bb`, `café=ZZSECRETZZ`,
    // `colleague1=…`, `colleague-x=…`, `colleagueː…`,
    // `colleague=…/path`) is a credential pair, not
    // config — whatever the label script/shape or the
    // separator spelling. The label is the whole prefix
    // before the separator, judged generatively over
    // compound-separator category: `x+host=…`, `x/host=…`,
    // `x%host=…`, `x~host=…`, encoded joins
    // (`x%2dhost=…`), symbol material (`🔑=…`, `★ab=…`),
    // and trailing empty segments (`host-=…`, `host.=…`)
    // are generic labels, never the exact-metadata
    // exemption a segment or a trimmed label would
    // inherit. Every assignment split in the token is
    // judged (a chained tail cannot hide behind an
    // earlier innocent split); metadata keys and prose/
    // ordinary values stand by value judgement (see
    // `protect_ordinary_assignments`).
    {
        let preserve = fold_view(tok, true);
        let preserve_chars: Vec<char> = preserve.iter().map(|(_, _, c)| *c).collect();
        // Core-run statistics and next-core/barrier
        // lookups, precomputed once: judging each split
        // by rescanning its separator run and value core
        // is quadratic on a separator-chain flood
        // (`=-`×n before one long value).
        let n = preserve_chars.len();
        let mut run_stats: Vec<Option<CoreStats>> = vec![None; n];
        let mut core_starts: Vec<usize> = Vec::new();
        {
            let mut i = 0usize;
            while i < n {
                if preserve_chars[i].is_ascii_alphanumeric() || preserve_chars[i] == '?' {
                    let start = i;
                    while i < n
                        && (preserve_chars[i].is_ascii_alphanumeric() || preserve_chars[i] == '?')
                    {
                        i += 1;
                    }
                    run_stats[start] = Some(core_stats(&preserve_chars[start..i]));
                    core_starts.push(start);
                } else {
                    i += 1;
                }
            }
        }
        let mut next_core: Vec<Option<usize>> = vec![None; n + 1];
        for i in (0..n).rev() {
            next_core[i] = if preserve_chars[i].is_ascii_alphanumeric() || preserve_chars[i] == '?'
            {
                Some(i)
            } else {
                next_core[i + 1]
            };
        }
        let mut barrier_prefix: Vec<usize> = vec![0; n + 1];
        for i in 0..n {
            barrier_prefix[i + 1] = barrier_prefix[i]
                + usize::from(matches!(preserve_chars[i], '/' | '@' | '／' | '＠'));
        }
        // Final core of a short-segment chain, per core
        // start, precomputed right to left: a segment
        // core after an assignment separator
        // (`colleague«+a+hunterx`, `colleague:+a+hunterx`
        // like `colleague: +a hunterx`) does not expire
        // the pair before the value behind it, an
        // ordinary core disarms it
        // (`colleague:a+menu+hunterx`), a slash/at
        // barrier keeps its path/userinfo class
        // (`colleague:a/hunterx`), and a second
        // assignment separator in the join is a chained
        // split judged by chained value shape, never a
        // segment hop (`backup:x,"=cmd`, `a:b:c` stand;
        // the later split itself still judges a long
        // tail). Judging each split by rescanning its
        // segment chain is quadratic on a segment-chain
        // flood.
        let mut assignment_prefix: Vec<usize> = vec![0; n + 1];
        for i in 0..n {
            assignment_prefix[i + 1] =
                assignment_prefix[i] + usize::from(assignment_separator_char(chars[i]));
        }
        let mut final_core: Vec<Option<usize>> = vec![None; n];
        for &start in core_starts.iter().rev() {
            let stats = run_stats[start].unwrap_or_default();
            let segment = stats.len <= 1 || (stats.has_digit && !stats.has_alpha);
            let end = start + stats.len;
            final_core[start] = if segment {
                match next_core[end] {
                    Some(next)
                        if barrier_prefix[next] == barrier_prefix[end]
                            && assignment_prefix[next] == assignment_prefix[end] =>
                    {
                        final_core[next].or(Some(next))
                    }
                    _ => Some(start),
                }
            } else {
                Some(start)
            };
        }
        let mut seen_assignment = false;
        let mut label_material = false;
        let mut idx = 0usize;
        while idx < chars.len() {
            if !assignment_separator_char(chars[idx]) {
                label_material |= label_material_char(chars[idx]);
                idx += 1;
                continue;
            }
            // Separator run: assignment material plus
            // placement (`colleague:=[…]`), never the
            // compound joins — `https://…` keeps its
            // slash class and is not a generic pair.
            let sep_start = idx;
            while idx < chars.len()
                && (assignment_separator_char(chars[idx]) || placement_char(chars[idx]))
            {
                idx += 1;
            }
            // Value core statistics via the precomputed
            // next-core lookup; a slash/at barrier before
            // the core is path/userinfo shape, no value.
            let stats = match next_core.get(idx).copied().flatten() {
                Some(start) if barrier_prefix[start] == barrier_prefix[idx] => {
                    let start = final_core[start].unwrap_or(start);
                    run_stats[start].unwrap_or_default()
                }
                _ => CoreStats::default(),
            };
            // Metadata exemption is exact whole-label
            // only, joined by a pure assignment spelling:
            // a compound containing a metadata segment, a
            // label minus trailing segment punctuation, or
            // quote/badge/placement material before the
            // assignment separator (`host»=…`, `host)=…`)
            // is a generic label.
            let metadata_key = pure_assignment_run(&chars[sep_start..idx])
                && METADATA_KEYS.iter().any(|key| {
                    key.len() == sep_start
                        && key
                            .chars()
                            .zip(chars[..sep_start].iter())
                            .all(|(a, b)| a == *b)
                });
            let credential = if seen_assignment {
                chained_credential_stats(stats)
            } else {
                generic_credential_stats(stats)
            };
            if !metadata_key && label_material && credential {
                let byte = view.get(idx).map(|(b, _, _)| *b).unwrap_or(tok.len());
                return format!("{}[redacted]", &tok[..byte]);
            }
            // A leading separator run (`:ab=bb`, `»ab=bb`)
            // is an empty leading segment, not an earlier
            // assignment split: only a split after label
            // material chains the next one.
            seen_assignment |= label_material;
        }
    }
    // Glued badge judgement: a badge joining a label
    // to a credential-shaped value in one token
    // (`colleague★hunterx`, `host★hunterx`,
    // `ab★hunterx`, `colleague#hunterx`,
    // `colleague«hunterx`, `colleague🔑hunterx`,
    // `colleague\u{e000}hunterx`,
    // `colleague\u{20e3}hunterx`,
    // `colleague\u{fe0f}hunterx`) judges like the
    // same badge trailing the label before a spaced
    // value (`colleague★ hunterx`) or an assignment
    // separator joining the pair (`colleague:hunterx`):
    // badge position / join spelling never expires
    // the label. Every badge split is judged (a
    // later split cannot hide behind an ordinary
    // earlier value: `colleague★menu★hunterx`), and
    // a join / terminator / opening run after the
    // badge is part of the same split
    // (`colleague★+hunterx`, `colleague★.hunterx`,
    // `colleague★(hunterx` judge like
    // `colleague+★hunterx`): once badge material
    // arms a label, the run after it must not
    // disarm it before the value core. Symbol
    // ornament on a decorated prose core stands
    // (`menu★today`, `menu★+today`, `data★hunterx`,
    // a prose word split by the badge `me★nu`), a
    // metadata or secret-key core arms
    // (`host★hunterx`, `key★hunterx`), punctuation
    // badge material arms even on prose
    // (`menu#today`, `menu#+today`), and an ordinary
    // value stands by value judgement
    // (`colleague★menu`, `colleague★+menu`).
    // Fast path: a plain ASCII token with no badge-join
    // material and no encoded-character marker carries
    // no glued badge (floods stay linear without a
    // per-token fold).
    let glued_possible = (tok.contains(['%', '&', '\\'])
        || tok.chars().any(|c| c.is_alphanumeric() || c == '?'))
        && (!tok.is_ascii() || tok.contains(['%', '&', '\\']) || tok.chars().any(badge_join_char));
    if glued_possible {
        let preserve = fold_view(tok, true);
        let pchars: Vec<char> = preserve.iter().map(|(_, _, c)| *c).collect();
        let mut idx = 0usize;
        while idx < pchars.len() {
            if !badge_join_char(pchars[idx]) {
                idx += 1;
                continue;
            }
            let badge_start = idx;
            while idx < pchars.len() && badge_join_char(pchars[idx]) {
                idx += 1;
            }
            let badge_end = idx;
            // A join / terminator / opening run after the
            // badge does not disarm it before the value
            // core (`colleague★+hunterx`,
            // `colleague★.hunterx`,
            // `colleague★(hunterx`,
            // `colleague#+hunterx`, encoded
            // `colleague★%2Bhunterx` judge like the
            // spaced trailing segment `colleague★+
            // hunterx` and the reverse order
            // `colleague+★hunterx`): the value is judged
            // after the whole badge+join run, never by
            // which side of the badge the join sits. The
            // compound/path join exemption is the join's
            // alone (`colleague+hunterx`,
            // `colleague/hunterx` stand); a badge before
            // it is a trailing segment glued through it.
            // Decoded whitespace in the run is the same
            // boundary spelled encoded
            // (`colleague★%20hunterx`,
            // `colleague★+%20hunterx` judge like
            // `colleague★ hunterx`; the supplement pass
            // splits on it, this judgement agrees for a
            // token judged whole).
            while idx < pchars.len() && !label_core_char(pchars[idx]) {
                idx += 1;
            }
            if badge_start == 0
                || idx >= pchars.len()
                || !pchars[..badge_start].iter().any(|c| label_core_char(*c))
            {
                continue;
            }
            // A short segment between the badge+join
            // run and the value does not expire the
            // chain (`colleague★+a+hunterx`,
            // `colleague★+123+hunterx`,
            // `colleague★.a.hunterx` judge like the
            // spaced segment token `colleague★ +a
            // hunterx` and the credential-shaped
            // segment `colleague★+ab+hunterx`): segment
            // cores chain, whatever join spells either
            // side of each, and the value is judged
            // after the whole chain. An ordinary core
            // disarms (`colleague★+menu+hunterx`,
            // `colleague★+a+menu+hunterx` stand by value
            // judgement, like the pinned
            // `colleague★+menu` follower standing).
            // Decoded whitespace after a segment core
            // terminates the segment, not the chain:
            // the follower after it is judged like the
            // spaced spelling (`colleague★+a%20hunterx`
            // like `colleague★+a hunterx`,
            // `colleague★+a%20menu` stands). Strict
            // progress: a join run that advances
            // nothing breaks.
            let first_value_start = idx;
            let mut value_start = idx;
            while idx < pchars.len() && label_core_char(pchars[idx]) {
                idx += 1;
            }
            let mut value = &pchars[value_start..idx];
            while !generic_credential_stats(core_stats(value)) && segment_shaped_core(value) {
                let mut next = idx;
                while next < pchars.len() && !label_core_char(pchars[next]) {
                    next += 1;
                }
                if next == idx || next >= pchars.len() {
                    break;
                }
                idx = next;
                value_start = idx;
                while idx < pchars.len() && label_core_char(pchars[idx]) {
                    idx += 1;
                }
                value = &pchars[value_start..idx];
            }
            if !generic_credential_stats(core_stats(value)) {
                continue;
            }
            // An escape sequence is not a badge+join
            // pair: a format/control sentinel alone
            // before a bracketed digit-led core
            // (`a<ESC>[31mb`) is ANSI material the
            // sanitizer escapes at display, never a
            // label glued to a value. The exemption is
            // that shape only — a private-use badge
            // before an alphabetic value
            // (`colleague\u{e000}[hunterx`) still judges.
            if pchars[badge_start..badge_end].iter().all(|c| *c == '\u{1}')
                && pchars.get(badge_end) == Some(&'[')
                && pchars[first_value_start].is_ascii_digit()
            {
                continue;
            }
            // The label is the badge's own word: a
            // decoded-whitespace boundary before it
            // (`colleague★%20menu★today` like the
            // spaced phrase) starts a new label, the
            // earlier phrase is not its ornament
            // judgement.
            let label_start = pchars[..badge_start]
                .iter()
                .rposition(|c| c.is_whitespace())
                .map(|pos| pos + 1)
                .unwrap_or(0);
            let label_lower: String = pchars[label_start..badge_start]
                .iter()
                .collect::<String>()
                .to_ascii_lowercase();
            // Symbol ornament is the whole badge+join
            // run, segment chain included: a punctuation
            // badge anywhere in it (`menu★#today`,
            // `menu#+today`, `menu★+a#+hunterx`) arms
            // even on prose, where symbol material
            // joined by a compound/terminator/opening
            // run (`menu★+today`, `menu★.today`,
            // `menu★+a+hunterx`) is ornament on the
            // decorated prose core.
            let symbol_only = pchars[badge_start..value_start]
                .iter()
                .filter(|c| !label_core_char(**c))
                .all(|c| symbol_badge_char(*c) || !badge_join_char(*c));
            if symbol_only {
                let label_chars: Vec<char> = label_lower.chars().collect();
                let label_runs = core_runs(&label_chars)
                    .iter()
                    .map(|run| run.iter().collect::<String>())
                    .collect::<Vec<_>>();
                let metadata_or_key = label_runs.iter().any(|run| {
                    METADATA_KEYS.contains(&run.as_str()) || supplement_bare_key_word(run)
                });
                // A prose word split by the badge
                // (`me★nu`) is the decorated word, not
                // a label glued to a short value.
                let combined: String = label_runs
                    .iter()
                    .flat_map(|run| run.chars())
                    .chain(value.iter().map(|c| c.to_ascii_lowercase()))
                    .collect();
                if !metadata_or_key
                    && (prose_decorated_core(&label_lower)
                        || PROSE_WORDS.contains(&combined.as_str()))
                {
                    continue;
                }
            }
            let byte = preserve[value_start].0;
            return format!("{}[redacted]", &tok[..byte]);
        }
        // Variation-selector glued spelling: the fold
        // drops the selector as letter decoration, so
        // the split is judged on the decoded spelling
        // (`colleague\u{fe0f}hunterx` like
        // `colleague★hunterx`; `me\u{fe0f}nu` is the
        // decorated prose word, `menu\u{fe0f}today`
        // symbol ornament on a prose core). An adjacent
        // join/mark run does not expire the selector
        // badge (`colleague\u{fe0f}+hunterx`,
        // `colleague+\u{fe0f}hunterx`,
        // `colleague\u{301}\u{fe0f}hunterx`,
        // `colleague\u{fe0f}\u{301}hunterx` judge like
        // `colleague★+hunterx`): the split is the whole
        // non-core run carrying the selector, judged
        // by the label before it and the value after
        // it, never by the selector's exact position
        // in the run.
        if !tok.is_ascii() || tok.contains(['%', '&', '\\']) {
            let decoded = decoded_view(tok);
            let dchars: Vec<char> = decoded.iter().map(|(_, _, c)| *c).collect();
            let mut idx = 0usize;
            while idx < dchars.len() {
                if !variation_selector_char(dchars[idx]) {
                    idx += 1;
                    continue;
                }
                let mut badge_start = idx;
                while badge_start > 0
                    && !dchars[badge_start - 1].is_alphanumeric()
                    && !dchars[badge_start - 1].is_whitespace()
                {
                    badge_start -= 1;
                }
                // Decoded whitespace in the selector
                // run is the same boundary spelled
                // encoded (`colleague\u{fe0f}%20hunterx`
                // like the spaced spelling).
                while idx < dchars.len() && !dchars[idx].is_alphanumeric() {
                    idx += 1;
                }
                if badge_start == 0
                    || idx >= dchars.len()
                    || !dchars[..badge_start].iter().any(|c| c.is_alphanumeric())
                {
                    continue;
                }
                // A short segment after the selector
                // run chains like the badge spelling
                // (`colleague\u{fe0f}+a+hunterx` like
                // `colleague★+a+hunterx`): the value is
                // judged after the whole segment chain,
                // an ordinary core disarms it, and
                // decoded whitespace after a segment
                // core terminates the segment, not the
                // chain (`colleague\u{fe0f}+a%20hunterx`
                // like the spaced follower). Strict
                // progress: a join run that advances
                // nothing breaks.
                let mut value_start = idx;
                while idx < dchars.len() && dchars[idx].is_alphanumeric() {
                    idx += 1;
                }
                let mut value: Vec<char> = dchars[value_start..idx]
                    .iter()
                    .filter_map(|c| supplement_fold_preserve_case(*c))
                    .collect();
                while !generic_credential_stats(core_stats(&value)) && segment_shaped_core(&value) {
                    let mut next = idx;
                    while next < dchars.len() && !dchars[next].is_alphanumeric() {
                        next += 1;
                    }
                    if next == idx || next >= dchars.len() {
                        break;
                    }
                    idx = next;
                    value_start = idx;
                    while idx < dchars.len() && dchars[idx].is_alphanumeric() {
                        idx += 1;
                    }
                    value = dchars[value_start..idx]
                        .iter()
                        .filter_map(|c| supplement_fold_preserve_case(*c))
                        .collect();
                }
                if !generic_credential_stats(core_stats(&value)) {
                    continue;
                }
                // The label is the selector's own word,
                // as in the badge spelling above.
                let label_start = dchars[..badge_start]
                    .iter()
                    .rposition(|c| c.is_whitespace())
                    .map(|pos| pos + 1)
                    .unwrap_or(0);
                let label_lower: String = dchars[label_start..badge_start]
                    .iter()
                    .filter_map(|c| supplement_fold(*c))
                    .collect();
                let label_chars: Vec<char> = label_lower.chars().collect();
                let label_runs = core_runs(&label_chars)
                    .iter()
                    .map(|run| run.iter().collect::<String>())
                    .collect::<Vec<_>>();
                let metadata_or_key = label_runs.iter().any(|run| {
                    METADATA_KEYS.contains(&run.as_str()) || supplement_bare_key_word(run)
                });
                let combined: String = label_runs
                    .iter()
                    .flat_map(|run| run.chars())
                    .chain(value.iter().map(|c| c.to_ascii_lowercase()))
                    .collect();
                // Symbol ornament is the whole run,
                // segment chain included: a punctuation
                // badge beside the selector
                // (`menu\u{fe0f}#today`,
                // `menu\u{fe0f}+a#+hunterx`) arms even on
                // prose, where selector/mark material
                // joined by a compound/terminator run
                // (`menu\u{fe0f}+today`,
                // `menu\u{fe0f}+a+hunterx`) is ornament.
                let symbol_only = dchars[badge_start..value_start]
                    .iter()
                    .filter(|c| !c.is_alphanumeric())
                    .all(|c| {
                        variation_selector_char(*c)
                            || combining_mark_char(*c)
                            || supplement_fold(*c)
                                .is_some_and(|f| symbol_badge_char(f) || !badge_join_char(f))
                    });
                if symbol_only
                    && !metadata_or_key
                    && (prose_decorated_core(&label_lower)
                        || PROSE_WORDS.contains(&combined.as_str()))
                {
                    continue;
                }
                let byte = decoded[value_start].0;
                return format!("{}[redacted]", &tok[..byte]);
            }
        }
    }
    // Segment boundaries: alphanumeric runs (wildcards
    // count as letters) separated by punctuation runs.
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'?') {
            i += 1;
            continue;
        }
        let seg_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'?') {
            i += 1;
        }
        let segment = &text[seg_start..i];
        if !supplement_key_segment(segment) {
            continue;
        }
        // Separator run after the segment.
        let sep_start = i;
        while i < bytes.len() && !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'?') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let seps = &text[sep_start..i];
        let tail = &text[i..];
        let joined_join = seps
            .chars()
            .all(|c| matches!(c, '-' | '_' | '.' | '+' | '\u{1}'));
        let nonascii_key = segment.contains('?');
        if !joined_join && !nonascii_key {
            // Ordinary separator joins are the foundation's
            // judgement; only the prose joins and folded
            // key spellings are supplement residuals.
            continue;
        }
        if joined_join
            && supplement_tail_is_prose(tail)
            && (!url_context
                || tail
                    .split(['-', '_', '.', '+'])
                    .all(|seg| seg.is_empty() || PROSE_WORDS.contains(&seg)))
        {
            continue;
        }
        // Keep original prefix through the separator run.
        let keep_chars = text[..i].chars().count();
        let byte = view
            .get(keep_chars)
            .map(|(b, _, _)| *b)
            .unwrap_or(tok.len());
        return format!("{}[redacted]", &tok[..byte]);
    }
    tok.to_string()
}

/// A token carrying a planted marker in credential
/// position (`password=[redacted]`, `user:[redacted]@host`):
/// the following tokens on the line are the continuation
/// the marker was shielding, not prose.
fn supplement_marker_credential(tok: &str) -> bool {
    let folded = folded_text(tok);
    if !folded.contains("[redacted]") {
        return false;
    }
    let before = folded.split("[redacted]").next().unwrap_or("");
    folded.contains('@')
        || folded.contains("://")
        || before
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
            .any(supplement_key_segment)
}

/// A token ending in an auth scheme joined by an
/// assignment separator (`Authorization=Digest`,
/// `auth:Bearer`, badge-decorated
/// `Authorization=Digest★`): the credential follows
/// as the next token, however ordinary it looks.
fn supplement_scheme_awaiting(tok: &str) -> bool {
    let folded = folded_text(tok);
    let folded = folded.trim_end_matches(|c: char| !label_core_char(c));
    let Some((before, last)) =
        folded.rsplit_once(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
    else {
        return false;
    };
    !before.is_empty() && matches!(last, "digest" | "negotiate" | "ntlm" | "bearer" | "basic")
}

/// Supplement pass over free text: token by token,
/// preserving whitespace exactly. Bounded by the
/// foundation scan bound; callers needing a cap use
/// `redact_capped_head` for the window discipline.
fn supplement_redact(text: &str) -> String {
    supplement_redact_bounded(text, crabby_redact::MAX_SCAN_CHARS)
}

fn supplement_redact_bounded(text: &str, bound: usize) -> String {
    let bounded: String = text.chars().take(bound).collect();
    // Pieces: (is_whitespace, has_newline, slice),
    // preserving exact spacing; lookahead judges bare
    // scheme context. Encoded whitespace is a token
    // boundary like literal whitespace
    // (`colleague★+a%20hunterx`, `&#32;`, `\u0020`,
    // `&nbsp;` spell the spaced phrase): splitting
    // only on literal whitespace left the decoded
    // boundary inside one token, where the badge
    // segment chain stopped at it — and spun on it.
    // The original spelling is preserved in the
    // whitespace piece; an encoded newline resets
    // like a literal one. Scanning consumes each
    // encoded spelling whole, so a flood of partial
    // spellings stays linear.
    let mut pieces: Vec<(bool, bool, &str)> = Vec::new();
    let mut rest = bounded.as_str();
    while !rest.is_empty() {
        let mut ws_len = 0usize;
        let mut has_newline = false;
        while ws_len < rest.len() {
            let tail = &rest[ws_len..];
            if let Some((c, used)) = encoded_char_at(tail).filter(|(c, _)| c.is_whitespace()) {
                has_newline |= matches!(c, '\n' | '\r');
                ws_len += used;
                continue;
            }
            let c = tail.chars().next().unwrap_or('\0');
            if !c.is_whitespace() {
                break;
            }
            has_newline |= matches!(c, '\n' | '\r');
            ws_len += c.len_utf8();
        }
        if ws_len > 0 {
            pieces.push((true, has_newline, &rest[..ws_len]));
            rest = &rest[ws_len..];
            continue;
        }
        let mut tok_len = 0usize;
        while tok_len < rest.len() {
            let tail = &rest[tok_len..];
            if let Some((c, used)) = encoded_char_at(tail) {
                if c.is_whitespace() {
                    break;
                }
                tok_len += used;
                continue;
            }
            let c = tail.chars().next().unwrap_or('\0');
            if c.is_whitespace() {
                break;
            }
            tok_len += c.len_utf8();
        }
        pieces.push((false, false, &rest[..tok_len]));
        rest = &rest[tok_len..];
    }
    // A token's core word, minus leading/trailing
    // badge material of any category (`Authorization★`,
    // `Digest★`, `monkey★` are the same words as their
    // bare spellings; trimming only non-material
    // suffixes glued a symbol badge to the word).
    let folded_word = |tok: &str| -> String {
        folded_text(tok)
            .trim_matches(|c: char| !label_core_char(c))
            .to_string()
    };
    let mut out = String::with_capacity(bounded.len());
    let mut redact_rest_of_line = false;
    let mut prev_auth_context = false;
    let mut prev_ordinary_label = false;
    let mut prev_ordinary_chain = false;
    let mut prev_bare_label = false;
    let mut prev_bare_chain = false;
    let mut prev_bare_metadata_label = false;
    let mut prev_metadata_awaiting = false;
    let mut prev_separator_token = false;
    let mut prev_follower_label = false;
    let mut prev_sample_label = false;
    for (idx, (is_ws, has_newline, piece)) in pieces.iter().enumerate() {
        if *is_ws {
            if *has_newline {
                redact_rest_of_line = false;
                // Whitespace category before a separator/
                // segment token is not a judgement
                // boundary: `colleague\n: …`, `host\n+:
                // …`, `colleague\n★ …`, and `colleague
                // +\n: …` judge like their space/tab
                // spellings, and a separator/segment
                // token before a label (`+\n host: …`,
                // `★\n host: …`) keeps its leading-
                // segment standing. A label already
                // carrying its assignment separator
                // awaits its value across the line break
                // too (`colleague:\n…`, `colleague: \n
                // …`, `ab:\r…` judge like every other
                // whitespace spelling in the value slot;
                // exact metadata `host:\n…` keeps its
                // exemption). A newline before a plain
                // value token still resets bare-label and
                // credential-follower arming
                // (`colleague\n…`, `colleague: hunterx\n…`
                // stand on the next line).
                let next_is_separator = pieces
                    .get(idx + 1)
                    .filter(|(ws, _, _)| !ws)
                    .is_some_and(|(_, _, tok)| whitespace_segment_token(tok));
                if !next_is_separator && !prev_separator_token {
                    prev_auth_context = false;
                    prev_bare_label = false;
                    prev_bare_chain = false;
                    prev_bare_metadata_label = false;
                    prev_metadata_awaiting = false;
                    prev_separator_token = false;
                    prev_follower_label = false;
                    prev_sample_label = false;
                }
            }
            out.push_str(piece);
            continue;
        }
        let tok = *piece;
        if redact_rest_of_line {
            out.push_str("[redacted]");
            continue;
        }
        let mut redacted = supplement_token(tok);
        let mut judged_credential = false;
        // Spaced generic label (`colleague: hunterx`,
        // `colleague = hunterx`, `café: ZZSECRETZZ`):
        // non-metadata label awaiting a plain
        // credential-shaped value, same value judgement
        // as the joined spelling. A credential-shaped
        // value judged here keeps the chain armed for
        // its follower (`colleague: hunterx <secret>`,
        // `colleague: alice:bb <secret>` redact the
        // follower too, like `password: hunterx
        // <secret>` redacts the rest); an ordinary
        // value disarms (`colleague: menu <secret>`
        // stands by value judgement).
        if prev_ordinary_label || prev_follower_label {
            let folded_tok: String = fold_view(tok, true).iter().map(|(_, _, c)| *c).collect();
            let credential = if prev_ordinary_label && prev_ordinary_chain {
                chained_credential_value(&folded_tok)
            } else {
                generic_credential_value(&folded_tok)
            };
            if credential {
                redacted = "[redacted]".to_string();
                judged_credential = true;
            }
        }
        // Separator segment joined to the value token
        // (`colleague +:…`, `host +…`, `colleague :…`):
        // the same separator-token judgement in joined
        // spelling. A generic bare label judges any
        // leading separator run; an exact-metadata label
        // awaiting its value judges only a non-pure run
        // (`host =…` / `host :…` keep the exemption,
        // `host +…` / `host +:…` carry a trailing
        // segment). A token that is itself a label
        // awaiting a value (`»colleague: …` after a bare
        // label) is not a value: its leading run carries
        // no assignment separator and it ends in one.
        if redacted == tok && (prev_bare_label || prev_metadata_awaiting) {
            let folded_preserve: Vec<char> =
                fold_view(tok, true).iter().map(|(_, _, c)| *c).collect();
            if let Some(first_material) =
                folded_preserve.iter().position(|c| label_material_char(*c))
            {
                if first_material > 0 {
                    let leading = &folded_preserve[..first_material];
                    let label_awaiting_shape =
                        !leading.iter().any(|c| assignment_separator_char(*c))
                            && folded_preserve.last().is_some_and(|c| {
                                assignment_separator_char(*c) || placement_char(*c)
                            });
                    // A leading run of sentence
                    // punctuation alone is quote/bracket
                    // placement around a prose word
                    // (`colleague «results» …`,
                    // `host 【results】 …`), never a
                    // separator segment joined to a
                    // value; a short/credential core it
                    // wraps (`«ab»`) judges through the
                    // credential-segment judgement below.
                    let judged = if leading.iter().all(|c| sentence_punctuation_char(*c)) {
                        false
                    } else if prev_bare_label {
                        true
                    } else {
                        !pure_assignment_run(leading)
                    };
                    if judged && !label_awaiting_shape {
                        let folded_tok: String = folded_preserve.iter().collect();
                        let credential = if prev_bare_label && prev_bare_chain {
                            chained_credential_value(&folded_tok)
                        } else {
                            generic_credential_value(&folded_tok)
                        };
                        if credential {
                            redacted = "[redacted]".to_string();
                            judged_credential = true;
                        }
                    }
                }
            }
        }
        // Credential-shaped segment token after a bare/
        // metadata/awaiting label or a judged value
        // (`colleague ★abc …`, `host abc★ …`,
        // `host: a1 …`, `colleague: ébcd. …` and its
        // decomposed spelling `colleague: e\u{301}bcd.
        // …`): segment
        // material joined to a credential core is the
        // value itself, judged like the leading-
        // separator spelling, and its follower stays
        // armed. A segment token with no value-shaped
        // core (`colleague ★ …`, `host 1 …`) arms the
        // next token instead (state below).
        if redacted == tok
            && (prev_bare_label
                || prev_bare_metadata_label
                || prev_metadata_awaiting
                || prev_ordinary_label
                || prev_follower_label)
        {
            let folded_preserve: String = fold_view(tok, true).iter().map(|(_, _, c)| *c).collect();
            if credential_segment_token(&token_preserve_chars(tok), &folded_preserve, tok) {
                // A wildcard-bearing core (`ébcd.`) is
                // credential material at any length in
                // this slot even where the generic value
                // judgement reads its folded spelling as
                // an ordinary 4-char word.
                let wildcard_credential = wildcard_bearing_core(&folded_preserve, tok)
                    && generic_value_core(&folded_preserve).len() >= 4;
                let credential = if prev_bare_label && prev_bare_chain {
                    chained_credential_value(&folded_preserve) || wildcard_credential
                } else {
                    generic_credential_value(&folded_preserve) || wildcard_credential
                };
                if credential {
                    redacted = "[redacted]".to_string();
                    judged_credential = true;
                }
            }
        }
        let word = folded_word(tok);
        let next_tok = pieces[idx + 1..]
            .iter()
            .find(|(ws, _, _)| !ws)
            .map(|(_, _, tok)| *tok);
        let next_credential_shaped = next_tok.is_some_and(|next| {
            next.chars().any(|c| c.is_ascii_digit())
                || next.contains(['=', ',', '"', '\''])
                || next.chars().count() > 12
        });
        if supplement_marker_credential(tok)
            || supplement_scheme_awaiting(tok)
            // `Authorization: Digest <secret>`: scheme word
            // in auth context awaits its credential even
            // when the following word is not parameter
            // shaped; bare `Digest <secret>` likewise when
            // the next token is credential-shaped, while
            // prose (`Digest report`) stands.
            || (matches!(
                word.as_str(),
                "digest" | "negotiate" | "ntlm" | "bearer" | "basic"
            ) && (prev_auth_context
                || (matches!(word.as_str(), "digest" | "negotiate" | "ntlm")
                    && next_credential_shaped)))
        {
            redact_rest_of_line = true;
        }
        // Label awaiting a spaced value: the whole token
        // is the label, judged generatively over
        // compound-separator category and label material
        // (`x+host: …`, `x/host: …`, `host-: …`, `🔑: …`,
        // `ab％ …`, encoded `ab%3d …`), joined to a
        // trailing assignment separator, or a bare label
        // followed by a separator token (`x+host = …`,
        // `host- = …`, `🔑 = …`). A leading separator
        // segment is the same empty-segment class as a
        // trailing one (`+host: …`, `/ab: …`, `%2dhost:
        // …`, `«host»: …`, `(host): …`, a separator token
        // before the label `+ host = …`): the label is
        // its whole spelling, never the material core a
        // separator run would trim it to. Exact
        // whole-label metadata joined by a pure
        // assignment spelling stands by key (`host: …`,
        // `host꞉ …`); quote/badge/placement material
        // before the separator (`host»: …`, `host): …`)
        // is a trailing segment, not the exact key.
        // Ordinary values stand by value judgement
        // above. A label already carrying an assignment
        // split after its material is a chain
        // (`theme=dark: 1a` stands, a long tail judges);
        // a leading separator run is not a split
        // (`:ab: bb` judges like `ab: bb`). A
        // separator-only token after the label is a
        // trailing segment in token-split spelling
        // whatever its category (`host +: …`,
        // `colleague - …`), and whitespace category
        // before that token or the assignment separator
        // (`colleague\n: …`) does not disarm the label.
        let folded_tok = folded_text(tok);
        let folded_chars: Vec<char> = folded_tok.chars().collect();
        // The label's trailing segment is its whole
        // suffix after the last core character, whatever
        // category spells it: trimming only assignment/
        // placement material glued an ASCII badge to
        // the label (`colleague# …`, `colleague% …`,
        // fullwidth `colleague＃ …` folded to the same
        // spelling), degrading it to a bare label whose
        // plain follower stood as prose, where the
        // non-ASCII badge (`colleague« …`) arms; and
        // trimming only non-material suffixes glued a
        // symbol/private-use/enclosing badge the same
        // way (`colleague★ …`, `host🔑 …`,
        // `colleague\u{e000} …`,
        // `colleague\u{20e3} …` stood where the
        // separate segment token `colleague ★ …`
        // judges). A symbol-only label keeps its
        // identity (`🔑 …` is a bare label, `🔑: …`
        // awaits its value); a leading badge segment
        // arms like a trailing one (below), and a
        // badge glued to a value judges in
        // `supplement_token` (`ab★cd` is a label glued
        // to a short value, not a bare label).
        let has_core = folded_chars.iter().any(|c| label_core_char(*c));
        let mut label_end = folded_chars.len();
        if has_core {
            while label_end > 0 && !label_core_char(folded_chars[label_end - 1]) {
                label_end -= 1;
            }
        } else {
            while label_end > 0 && !label_material_char(folded_chars[label_end - 1]) {
                label_end -= 1;
            }
        }
        let trailing_run = &folded_chars[label_end..];
        // A trailing sentence terminator/comma is not
        // an assignment awaiting a value (`results。
        // …`, `colleague、 …` are prose words, like
        // `results. …`), whatever script spells it,
        // and a paired quote/bracket around a prose
        // word (`«results» …`, `【results】 …`,
        // `"results" …`) is placement; only a pure
        // assignment spelling (`host︰ …`, `host％ …`),
        // a non-sentence assignment separator
        // (`host»: …`, `host꞉ …`), or an unpaired
        // trailing badge segment arms the spaced
        // label. Badge is judged generatively over
        // the whole punctuation/symbol material class,
        // ASCII, fullwidth-folded, symbol/emoji,
        // private-use, and enclosing-mark included
        // (`host» …`, `colleague» …`, `host· …`,
        // `colleague# …`, `host% …`, `colleague" …`,
        // `colleague★ …`, `host🔑 …`,
        // `colleague\u{e000} …`,
        // `colleague\u{20e3} …`): any non-terminator
        // material in the trailing segment arms its
        // follower, with benign followers standing by
        // value judgement (`colleague★ menu`). A
        // sentence-punctuation badge paired with
        // leading sentence placement or an internal
        // opening bracket (`point(s) are …`) stands
        // as placement; a non-sentence badge arms
        // even after a leading quote
        // (`"colleague# …`), and an unpaired closing
        // badge arms (`colleague) …`). Symbol ornament
        // on a decorated prose core stands as the
        // ordinary word it decorates (`menu★ today`,
        // `results★ …`, `colleague menu★ …` like
        // `★menu …`), unless the core is a metadata
        // or secret-key label (`host★ …`, `theme★ …`,
        // `key★ …` arm) or the trailing segment also
        // carries punctuation/assignment badge
        // material (`menu# …`, `menu»★ …`,
        // `menu:★ …` judge). Joined sentence
        // punctuation between label and value
        // (`colleague。…`) keeps its separator class
        // in the joined judgement.
        let label_part: String = folded_chars[..label_end].iter().collect();
        let paired_placement = folded_chars
            .first()
            .is_some_and(|c| sentence_punctuation_char(*c))
            || (trailing_run
                .iter()
                .any(|c| sentence_punctuation_char(*c) && !terminator_comma_char(*c))
                && [
                    ('(', ')'),
                    ('[', ']'),
                    ('{', '}'),
                    ('«', '»'),
                    ('‹', '›'),
                    ('“', '”'),
                    ('‘', '’'),
                    ('"', '"'),
                    ('\'', '\''),
                ]
                .iter()
                .any(|(open, close)| label_part.contains(*open) && trailing_run.contains(close)));
        let core_word = label_part.trim_start_matches(|c: char| !label_core_char(c));
        let symbol_ornament = !trailing_run.is_empty()
            && trailing_run.iter().all(|c| {
                symbol_badge_char(*c)
                    || terminator_comma_char(*c)
                    || (paired_placement && sentence_punctuation_char(*c))
            })
            && !METADATA_KEYS.contains(&core_word)
            && !supplement_bare_key_word(core_word)
            && prose_decorated_core(&label_part);
        // A leading badge segment arms like a trailing
        // one (`★colleague …`, `★★colleague …`,
        // `#colleague …`, `«colleague …`,
        // `🔑colleague …`, `★host …`, `★ab …` like
        // `colleague★ …`): badge judgement is
        // position-generative, never trailing-only.
        // Symbol ornament on a decorated prose core
        // stands in leading position too (`★menu
        // today`, `★data …` like `menu★ today`), a
        // metadata or secret-key core arms (`★host
        // …`, `★key …`), punctuation badge material
        // arms even on prose (`#menu …` like `menu#
        // …`), paired placement stands (`«results»
        // …`, `"results" …`, `(results) …`), and a
        // leading terminator/comma is prose placement
        // (`.colleague …` like `colleague. …`).
        // Benign followers stand by value judgement
        // (`★colleague menu`).
        let leading_end = if has_core {
            folded_chars
                .iter()
                .position(|c| label_core_char(*c))
                .unwrap_or(0)
        } else {
            0
        };
        let leading_run = &folded_chars[..leading_end];
        let leading_paired = !leading_run.is_empty()
            && leading_run.iter().all(|c| sentence_punctuation_char(*c))
            && trailing_run
                .iter()
                .any(|c| sentence_punctuation_char(*c) && !terminator_comma_char(*c));
        let leading_ornament = !leading_run.is_empty()
            && leading_run.iter().all(|c| {
                symbol_badge_char(*c)
                    || terminator_comma_char(*c)
                    || (leading_paired && sentence_punctuation_char(*c))
            })
            && !METADATA_KEYS.contains(&core_word)
            && !supplement_bare_key_word(core_word)
            && prose_decorated_core(&label_part);
        let leading_badge = has_core
            && !leading_ornament
            && leading_run
                .iter()
                .any(|c| leading_badge_char(*c, leading_paired));
        // A variation-selector badge at either label
        // boundary arms like an enclosing-mark badge
        // (`colleague\u{fe0f} …`, `host\u{fe0f} …`,
        // `\u{fe0f}colleague …` like
        // `colleague\u{20e3} …`), judged on the
        // decoded spelling before a sanitizer strips
        // it; symbol ornament on a decorated prose
        // core stands (`menu\u{fe0f} today`,
        // `\u{fe0f}menu today`), a metadata or
        // secret-key core arms.
        let vs_badge = vs_boundary_badge(tok);
        let vs_ornament = vs_badge
            && !METADATA_KEYS.contains(&core_word)
            && !supplement_bare_key_word(core_word)
            && prose_decorated_core(&label_part);
        // A badge-armed short segment at the token's
        // tail (`colleague★+a …`,
        // `colleague\u{fe0f}+a …`) awaits its spaced
        // value like the glued spelling
        // (`colleague★+a+hunterx`) and the spaced
        // segment token (`colleague★ +a …`).
        let trailing_assignment = (!symbol_ornament
            && trailing_run
                .iter()
                .any(|c| badge_material_char(*c, paired_placement)))
            || leading_badge
            || (vs_badge && !vs_ornament)
            || badge_segment_tail(tok);
        // Exact-metadata standing is standalone only: a
        // separator/segment token before the label
        // (`★ host: …`, `1 host: …`), a generic label
        // already awaiting its value (`colleague:
        // host: …`), or a judged credential value
        // before it (`colleague: hunterx host: …`)
        // makes it a chain segment, never the exempt
        // key. A plain word before it (`report host:
        // …`) keeps the documented whitespace-joined
        // standing.
        let exact_metadata = METADATA_KEYS.contains(&label_part.as_str())
            && trailing_run.iter().all(|c| pure_assignment_char(*c))
            && !vs_badge
            && !prev_separator_token
            && !prev_ordinary_label
            && !prev_follower_label;
        // A placement-wrapped aside followed by a prose
        // sentence (`Sample data (--demo): it is not
        // measured`) is composed prose, not a label
        // awaiting its value; the same wrapped label
        // before a credential-shaped value (`(host):
        // ZZSECRETZZ`, `(ab): bb`) judges. The sentence
        // guard is value-shape only: at least three
        // lowercase alphabetic words on the line.
        let wrapped_aside = folded_chars.first().is_some_and(|c| placement_char(*c))
            && (trailing_run.iter().any(|c| placement_char(*c))
                || label_part
                    .chars()
                    .skip_while(|c| !label_material_char(*c))
                    .any(placement_char));
        // A sample/demo data label before a prose
        // sentence (`Sample data: no snapper binary,
        // config or …`) is composed prose like the
        // wrapped aside, not a generic label awaiting a
        // credential value; a credential-shaped
        // follower (`Sample data: ZZSECRETZZ …`) is not
        // a sentence and judges.
        let sample_data_label = prev_sample_label && label_part == "data" && trailing_assignment;
        let aside_sentence = (wrapped_aside || sample_data_label) && {
            let mut words = 0usize;
            let mut skipped_separator = trailing_assignment;
            let mut sentence = true;
            for (offset, (ws, has_newline, piece)) in pieces[idx + 1..].iter().enumerate() {
                if *ws {
                    if *has_newline {
                        // Whitespace before the separator/
                        // segment token (`(--demo)\n: it is
                        // …`, `(--demo)\n★ it is …`) is the
                        // same aside spelling, as is a line
                        // break after the separator before
                        // the sentence (`(--demo):\n it is
                        // …`): the guard is the prose
                        // sentence shape, and a credential
                        // follower across the break is not
                        // a sentence and judges.
                        let next_is_separator = skipped_separator
                            || pieces
                                .get(idx + 2 + offset)
                                .filter(|(ws, _, _)| !ws)
                                .is_some_and(|(_, _, tok)| separator_segment_token(tok));
                        if !next_is_separator {
                            break;
                        }
                    }
                    continue;
                }
                if words == 0 && separator_segment_token(piece) {
                    // Bare wrapped label: separator/segment
                    // tokens (`(--demo) : …`, `(--demo) +
                    // …`, `(--demo) ★ …`, repeated alike)
                    // precede the value.
                    skipped_separator = true;
                    continue;
                }
                if !skipped_separator {
                    sentence = false;
                    break;
                }
                let word = piece.trim_matches(|c: char| {
                    matches!(
                        c,
                        '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '"' | '\''
                    )
                });
                if word.is_empty() || !word.chars().all(|c| c.is_alphabetic() && c.is_lowercase()) {
                    sentence = false;
                    break;
                }
                words += 1;
                if words >= 3 {
                    break;
                }
            }
            sentence && words >= 3
        };
        // A selector segment token (`\u{fe0f}+ …`,
        // `host \u{fe0f}: …`) carries no folded label
        // material — the fold drops the selector — so
        // its badge standing is the label material,
        // like the symbol segment token (`★+ …`) the
        // folded spelling keeps.
        let label_ordinary =
            (label_has_material(&label_part) || vs_badge) && !exact_metadata && !aside_sentence;
        let label_chain = {
            let mut seen_material = false;
            let mut chain = false;
            for c in label_part.chars() {
                if label_material_char(c) {
                    seen_material = true;
                } else if seen_material && assignment_separator_char(c) {
                    chain = true;
                }
            }
            chain
        };
        // A separator-only token between label and
        // assignment/value is a trailing segment in
        // token-split spelling, whatever its separator
        // category (`host +: …`, `host - …`,
        // `colleague + = …`, `host %2b: …`, runs and
        // repeated tokens alike): a generic bare label
        // arms on any of them, an exact-metadata label
        // awaiting its value arms on a non-pure one
        // (`host » …`, `host + …`, `host = + …`,
        // `host ˂: …`, `host ∀: …`), and a label
        // already awaiting its value keeps arming
        // through them (`colleague: + …`). A pure
        // assignment token (`host = …`, `host ꞉ …`)
        // keeps the metadata exemption. A segment
        // token with material but no value-shaped core
        // (`colleague ★ …`, `host 🔑 …`, `host +a …`,
        // `host 1 …`, `host »a …`, `colleague .a …`,
        // `colleague ? …`) is the same trailing
        // segment without a trailing colon, whatever
        // its material class — sentence/placement
        // punctuation and `?` included: it arms after
        // a bare/metadata label and keeps arming after
        // a label awaiting its value or a judged
        // credential value (`colleague: ★ …`,
        // `host: ★ …`, `colleague: hunterx ★ …`,
        // `colleague: hunterx ? …`), with an ordinary
        // follower after it still disarming
        // (`colleague: hunterx . menu …`).
        let separator_only = !label_has_material(&folded_tok);
        let pure_separator = separator_only && pure_assignment_run(&folded_chars);
        let nonpure_separator = separator_only && !pure_separator;
        let preserve_chars: Vec<char> = fold_view(tok, true).iter().map(|(_, _, c)| *c).collect();
        let segment = segment_token(&preserve_chars);
        let credential_segment = credential_segment_token(
            &preserve_chars,
            &preserve_chars.iter().collect::<String>(),
            tok,
        );
        let segment_arm = segment
            && (prev_bare_label
                || prev_bare_metadata_label
                || prev_metadata_awaiting
                || prev_ordinary_label
                || prev_follower_label);
        let keep_awaiting = (separator_only || segment) && prev_ordinary_label;
        let awaiting_chain = if label_ordinary && trailing_assignment {
            label_chain
        } else if prev_bare_label && (separator_only || segment) {
            prev_bare_chain
        } else {
            prev_ordinary_chain
        };
        prev_ordinary_label = (label_ordinary && trailing_assignment)
            || (prev_bare_label && separator_only)
            || ((prev_bare_metadata_label || prev_metadata_awaiting) && nonpure_separator)
            || keep_awaiting
            || segment_arm;
        prev_ordinary_chain = prev_ordinary_label && awaiting_chain;
        prev_metadata_awaiting = exact_metadata
            || ((prev_bare_metadata_label || prev_metadata_awaiting) && pure_separator);
        // A bare label ends in label material or any
        // separator segment (`host* = …`, `host, = …`,
        // `host) = …`, `+host = …`): the separator token
        // that follows is the assignment, and the value
        // stands or judges by value judgement (badge
        // prose `protected) · SAMPLE DATA` stands by
        // prose value, not by label shape).
        prev_bare_label = label_ordinary && !trailing_assignment;
        prev_bare_chain = label_chain;
        prev_bare_metadata_label = exact_metadata && !trailing_assignment;
        prev_sample_label =
            exact_metadata && !trailing_assignment && matches!(word.as_str(), "sample" | "demo");
        // A separator/segment token before a label is a
        // leading empty segment for that label
        // (`+ host: …`, `- host = …`, encoded `%2d
        // host: …`, `★ host: …`, `1 host: …`,
        // `★abc host: …`): exact-metadata standing
        // does not survive it.
        prev_separator_token = separator_only || segment || credential_segment;
        // A judged credential value keeps the chain
        // armed for its follower, however it was judged
        // (`colleague: hunterx <secret>`,
        // `colleague=hunterx <secret>`, `alice:bb
        // <secret>`, `password-hunterx <secret>`): the
        // follower judges by generic value judgement,
        // an ordinary follower disarms, and a separator/
        // segment token converts the arming back to a
        // label awaiting its value above. A newline
        // before a plain follower resets it (whitespace
        // handling above).
        prev_follower_label = judged_credential || redacted != tok;
        // Auth context survives a separator/segment
        // token (`Authorization + Digest …`,
        // `Authorization ★ Digest …`,
        // `Authorization\n: Digest …`): the scheme word
        // after it still awaits its credential.
        prev_auth_context = matches!(
            word.as_str(),
            "authorization" | "authenticate" | "wwwauthenticate" | "proxyauthorization"
        ) || supplement_scheme_awaiting(tok)
            || (prev_auth_context && (separator_only || segment));
        out.push_str(&redacted);
    }
    if text.chars().nth(bound).is_some() {
        out.push('\u{2026}');
    }
    out
}

/// Supplement-judge a capped wide head whole, masking
/// every changed token length-preservingly (common
/// prefix kept, remainder digit filler): a generic
/// secret straddling the cap (`colleague: ZZSECRETZZ`
/// at cap 24) is judged on its whole value before the
/// window is emitted, so no secret fragment renders,
/// and offsets of ordinary material after it do not
/// shift (no shrinkage pull-in).
fn supplement_masked_wide(wide: &str) -> String {
    let supplemented = supplement_redact_bounded(wide, wide.chars().count());
    if supplemented == wide {
        return wide.to_string();
    }
    let split = |text: &str| -> Vec<(bool, String)> {
        let mut pieces = Vec::new();
        let mut rest = text;
        while !rest.is_empty() {
            let ws_len = rest.len() - rest.trim_start().len();
            if ws_len > 0 {
                pieces.push((true, rest[..ws_len].to_string()));
                rest = &rest[ws_len..];
                continue;
            }
            let tok_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
            pieces.push((false, rest[..tok_len].to_string()));
            rest = &rest[tok_len..];
        }
        pieces
    };
    let original = split(wide);
    let judged = split(&supplemented);
    if original.len() != judged.len() {
        return supplemented;
    }
    let mut out = String::with_capacity(wide.len());
    for ((is_ws, tok), (_, judged_tok)) in original.iter().zip(judged.iter()) {
        if *is_ws || tok == judged_tok {
            out.push_str(tok);
            continue;
        }
        let common = tok
            .chars()
            .zip(judged_tok.chars())
            .take_while(|(a, b)| a == b)
            .count();
        out.extend(tok.chars().take(common));
        out.extend(std::iter::repeat_n(
            '9',
            tok.chars().count().saturating_sub(common),
        ));
    }
    out
}

/// Ordinary metadata keys whose assignment values are
/// identifiers, not credentials (`UUID=1234-ABCD`,
/// `LABEL=Crabby`, `host=server-01`): the foundation's
/// generic-assignment judgement over-redacts these, and
/// recovery roots/ids must render. Documented metadata
/// exemption, same chief-call class as the firewall
/// metadata-percent exemption: a secret-key name or a
/// secret-shaped value is never protected.
const METADATA_KEYS: &[&str] = &[
    "uuid",
    "label",
    "id",
    "name",
    "host",
    "hostname",
    "path",
    "version",
    "locale",
    "theme",
    "section",
    "provider",
    "status",
    "mode",
    "root",
    "device",
    "mount",
    "destination",
    "type",
    "kind",
    "platform",
    "os",
    "kernel",
    "boot",
    "model",
    "team",
    "instance",
    "region",
    "zone",
    "created",
    "updated",
    "format",
    "encoding",
    "language",
    "country",
    "city",
    "owner",
    "user",
    "username",
    "account",
    "group",
    "service",
    "unit",
    "state",
    "result",
    "action",
    "target",
    "outcome",
    "detail",
    "reason",
    "description",
    "title",
    "summary",
    "note",
    "comment",
    "message",
    "error",
    "warning",
    "level",
    "priority",
    "category",
    "source",
    "size",
    "count",
    "total",
    "free",
    "used",
    "time",
    "date",
    "enabled",
    "available",
    "healthy",
    "sample",
    "demo",
    "quiet",
    "splash",
    "recovery",
    "smoke",
    "persistence",
    "media",
    "encryption",
];

/// Is a folded label an exact metadata label (`host`,
/// `uuid`)? Segment inheritance (`x-host`, `host-x`,
/// `uuid-x`), compound separators (`x+host`), and
/// trailing empty segments (`host-`) are not the
/// documented exemption: compound labels judge
/// generically by value category, whole label only.
fn metadata_label(key: &str) -> bool {
    METADATA_KEYS.contains(&key)
}

/// Is an assignment value an ordinary identifier shape
/// (word, number, version, host, path, UUID) rather than
/// an opaque credential? Judged by value category in
/// every label script: `café=menu` stands, `café=
/// ZZSECRETZZ` does not — the old non-ASCII whole-token
/// protection exempted the secret spelling too.
fn ordinary_assignment_value(key: &str, value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    if !value
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | ':' | '+'))
    {
        return false;
    }
    let has_digit = value.chars().any(|c| c.is_ascii_digit());
    let has_alpha = value.chars().any(|c| c.is_alphabetic());
    if !(has_digit && has_alpha) {
        // Pure-alpha values are ordinary under a metadata
        // key, when prose, or when short ordinary-shaped
        // (`menu`, `pass`); a plain credential-shaped
        // value under an ordinary label is the generic
        // shape the supplement judges.
        let folded: String = fold_view(value, true).iter().map(|(_, _, c)| *c).collect();
        return metadata_label(key)
            || supplement_tail_is_prose(&value.to_ascii_lowercase())
            || !generic_credential_value(&folded);
    }
    if metadata_label(key) {
        // Identifier value under a metadata key (UUID/
        // host/model shapes), any segment length: the
        // documented metadata exemption.
        return true;
    }
    // Non-metadata mixed values are ordinary only as
    // version/host/path shapes: dotted or slashed, with
    // short segments (`1.2.3`, `server/01`, `sda2` is a
    // device name under no key at all and never reaches
    // here as an assignment).
    (value.contains(['.', '/']))
        && value
            .split(['-', '_', '.', '/', ':'])
            .all(|seg| seg.chars().count() <= 8)
}

/// Placeholder-protect ordinary assignments from the
/// foundation's generic-assignment over-redaction.
/// Returns the protected text and (placeholder, original
/// value) pairs to restore when they survive verbatim;
/// a placeholder the foundation redacts (secret context
/// around it) is never restored.

/// Numeric placeholder for a protected ordinary value.
/// Length-preserving mode must stay unique at every
/// length and absent from the original text, or refuse
/// protection: the old tail-digit encoding collided for
/// 1-char values past index 9 (`host=a … host=o`
/// restored swapped values). A sentinel digit substring
/// absent from the text prefixes the restore index;
/// 1-char values take a digit absent from the text and
/// unused so far. When no unique placeholder fits, the
/// value is left unprotected (foundation judgement,
/// possibly over-redaction) rather than swapped.
fn ordinary_placeholder(
    value_chars: usize,
    idx: usize,
    length_preserving: bool,
    prefix: &str,
    sentinel: &str,
    absent_digits: &[char],
    restores: &[(String, String)],
) -> Option<String> {
    if !length_preserving {
        // Repeated-sentinel shape: a descending-prefix
        // placeholder sequence (`9876543210`, `…11`, `…12`)
        // reads as credential material to the foundation
        // in sequence; repeated-digit placeholders stand.
        if sentinel.is_empty() {
            return Some(format!("{prefix}{idx}"));
        }
        let filler: String = sentinel.chars().cycle().take(10).collect();
        return Some(format!("{filler}{idx}"));
    }
    let len = value_chars.max(1);
    if len == 1 {
        return absent_digits
            .iter()
            .find(|d| !restores.iter().any(|(p, _)| p == &d.to_string()))
            .map(|d| d.to_string());
    }
    if sentinel.is_empty() || len <= sentinel.len() {
        return None;
    }
    let width = len - sentinel.len();
    let capacity = 10usize.checked_pow(width as u32).unwrap_or(usize::MAX);
    if idx >= capacity {
        return None;
    }
    Some(format!("{sentinel}{idx:0width$}"))
}

fn protect_ordinary_assignments(text: &str) -> (String, Vec<(String, String)>) {
    protect_ordinary_assignments_mode(text, false)
}

fn protect_ordinary_assignments_mode(
    text: &str,
    length_preserving: bool,
) -> (String, Vec<(String, String)>) {
    let mut out = String::with_capacity(text.len());
    let mut restores = Vec::new();
    // Placeholder material absent from the text, chosen
    // once in one bounded pass: growing a prefix by
    // repeated `contains` rescans is quadratic on a
    // prefix-shaped flood (`987654321` + `9`×n matches
    // at offset 0 with a growing needle), and checking
    // collision per assignment would make an assignment
    // flood quadratic too.
    // Length-preserving sentinel: shortest digit substring
    // absent from the text (digit-run substrings up to 5,
    // collected in one pass), plus digits absent entirely
    // for 1-char values. The fallback placeholder prefix
    // is an absent 5-digit substring from the same pass:
    // a bounded text holds fewer distinct 5-digit
    // substrings than the 100k candidates, so one always
    // exists and candidate checks are hash lookups.
    let (placeholder_prefix, sentinel, absent_digits) = {
        let mut present: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut window: Vec<char> = Vec::new();
        for c in text.chars() {
            if c.is_ascii_digit() {
                window.push(c);
                if window.len() > 5 {
                    window.remove(0);
                }
                for len in 1..=window.len() {
                    present.insert(window[window.len() - len..].iter().collect());
                }
            } else {
                window.clear();
            }
        }
        let placeholder_prefix = (0..100_000usize)
            .rev()
            .map(|n| format!("{n:05}"))
            .find(|cand| !present.contains(cand))
            .unwrap_or_else(|| "98765".to_string());
        // Prefer a non-zero sentinel: an all-zero
        // placeholder reads as a marker value to the
        // foundation (`UUID=00000000000` redacts).
        let mut sentinel = String::new();
        'outer: for len in 1..=4usize {
            let total = 10usize.pow(len as u32);
            for k in 0..total {
                let n = (k + total / 10) % total;
                let cand = format!("{n:0len$}");
                if !present.contains(&cand) {
                    sentinel = cand;
                    break 'outer;
                }
            }
        }
        let absent: Vec<char> = ('1'..='9')
            .chain(std::iter::once('0'))
            .filter(|d| !present.contains(&d.to_string()))
            .collect();
        (placeholder_prefix, sentinel, absent)
    };
    let mut rest = text;
    while !rest.is_empty() {
        let ws_len = rest.len() - rest.trim_start().len();
        if ws_len > 0 {
            out.push_str(&rest[..ws_len]);
            rest = &rest[ws_len..];
            continue;
        }
        let tok_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let tok = &rest[..tok_len];
        rest = &rest[tok_len..];
        let protected = (|| {
            // Ordinary URL with a bracketed host
            // (`https://[::1]:8080/path`): the foundation
            // reads the bracket literal as a marker shape.
            // No userinfo/query, no secret-key path segment:
            // protect the whole token.
            if let Some((scheme, rest)) = tok.split_once("://") {
                let ordinary_url = !scheme.is_empty()
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
                    && !rest.contains(['@', '?', '#'])
                    && rest.chars().count() <= 128
                    && rest.chars().all(|c| {
                        c.is_alphanumeric()
                            || matches!(c, '-' | '_' | '.' | '/' | ':' | '[' | ']' | '%')
                    })
                    && !rest
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
                        .any(|seg| {
                            let folded = folded_text(seg);
                            supplement_key_segment(&folded)
                        });
                if ordinary_url {
                    let placeholder = ordinary_placeholder(
                        tok.chars().count(),
                        restores.len(),
                        length_preserving,
                        &placeholder_prefix,
                        &sentinel,
                        &absent_digits,
                        &restores,
                    )?;
                    restores.push((placeholder.clone(), tok.to_string()));
                    return Some(placeholder);
                }
                return None;
            }
            if tok.contains("://") {
                return None;
            }
            // Sentence-punctuation-wrapped prose core
            // (`«results»`, `【results】`, `results。`):
            // the foundation reads non-ASCII quote/
            // bracket material as a generic assignment
            // separator and redacts the prose word (and
            // its follower) where `"results"` stands.
            // Protect the whole token when its core is
            // ordinary by value judgement and carries no
            // wildcard letter, or its folded core is a
            // prose word however spelled (`ménu.`,
            // `re\u{301}sults.` stand like `menu.`,
            // `results.`); a short/credential core
            // (`«ab»`, `ab。`, `?abcd`, `ébcd.`,
            // `e\u{301}bcd.`) is never shielded — the
            // supplement judges it in segment position
            // before this pass.
            {
                let preserve: Vec<char> = fold_view(tok, true).iter().map(|(_, _, c)| *c).collect();
                let mut start = 0usize;
                let mut end = preserve.len();
                while start < end && sentence_punctuation_char(preserve[start]) {
                    start += 1;
                }
                while end > start && sentence_punctuation_char(preserve[end - 1]) {
                    end -= 1;
                }
                let core: String = preserve[start..end].iter().collect();
                // Ordinary by the credential-segment
                // core shape: a prose-shaped word or
                // plain identifier (`results`, `menu`,
                // `Btrfs`, `ext4`), never a short,
                // upper-case, mixed-digit, or wildcard
                // core (`ab`, `ZZAB`, `a1b2`, `ébcd`).
                let identifier = core
                    .find(|c: char| c.is_ascii_digit())
                    .is_some_and(|split| {
                        split > 0
                            && core[..split].chars().all(|c| c.is_ascii_alphabetic())
                            && core[split..].chars().all(|c| c.is_ascii_digit())
                    });
                let ordinary_core = core.len() >= 4
                    && (identifier
                        || (!core.chars().any(|c| c.is_ascii_digit())
                            && !core.chars().skip(1).any(|c| c.is_ascii_uppercase())));
                if (start > 0 || end < preserve.len())
                    && core.chars().all(|c| c.is_ascii_alphanumeric() || c == '?')
                    && ordinary_core
                    && (!wildcard_bearing_core(&core, tok)
                        || supplement_tail_is_prose(&core.to_ascii_lowercase()))
                {
                    let placeholder = ordinary_placeholder(
                        tok.chars().count(),
                        restores.len(),
                        length_preserving,
                        &placeholder_prefix,
                        &sentinel,
                        &absent_digits,
                        &restores,
                    )?;
                    restores.push((placeholder.clone(), tok.to_string()));
                    return Some(placeholder);
                }
            }
            // Assignment parse by category: the whole
            // label prefix before the first assignment
            // separator, whatever compound separators or
            // symbol/encoded material it carries
            // (`x+host=menu`, `host-=menu`, `🔑=menu`,
            // `ab%3dmenu`), value after the separator
            // run. Exact whole-label metadata is the
            // only exemption: protection is value-gated,
            // so a credential-shaped value under a
            // compound/trailing label (`host-=<secret>`)
            // is never placeholder-shielded, while a
            // benign value stands by value judgement.
            let view = fold_view(tok, false);
            let folded_chars: Vec<char> = view.iter().map(|(_, _, c)| *c).collect();
            let Some(sep_start) = folded_chars
                .iter()
                .position(|c| assignment_separator_char(*c))
            else {
                return None;
            };
            let label: String = folded_chars[..sep_start].iter().collect();
            if !label_has_material(&label) {
                return None;
            }
            // Compound joins beyond `-_.` (`x+host=menu`,
            // `x/host=menu`) stand in the foundation
            // judgement by their join class; placeholder-
            // protecting them breaks that shape
            // (`x+host=<digits>` redacts whole). The
            // supplement already judges their secret
            // values, so protection is only for label
            // shapes the foundation over-redacts.
            if label
                .chars()
                .any(|c| !label_material_char(c) && !matches!(c, '-' | '_' | '.'))
            {
                return None;
            }
            // Consume only assignment-class material (plus
            // placement): a value beginning with other
            // punctuation (`UUID=\u{1b}[31mred` after
            // sanitizer escaping) is the value, not
            // separator run.
            let mut idx = sep_start;
            while idx < folded_chars.len()
                && (assignment_separator_char(folded_chars[idx])
                    || placement_char(folded_chars[idx]))
            {
                idx += 1;
            }
            if idx >= folded_chars.len() {
                return None;
            }
            let value_byte = view.get(idx).map(|(b, _, _)| *b).unwrap_or(tok.len());
            let (key_raw, value_full) = tok.split_at(value_byte);
            if label
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '?'))
                .any(supplement_key_segment)
            {
                return None;
            }
            let value_core_len = value_full
                .trim_end_matches(|c: char| matches!(c, ',' | ';' | ')' | ']' | '}' | '"' | '\''))
                .len();
            let (value, suffix) = value_full.split_at(value_core_len);
            // Judge the decoded, cleaned value: control/
            // format material inside an ordinary value
            // (`UUID=<ESC>[31mred`) is display-escaped by
            // sanitizers, not credential shape. A slash/
            // at-led value is path/userinfo shape, never
            // an ordinary assignment value to shield.
            let cleaned_value: String = fold_view(value, true)
                .iter()
                .map(|(_, _, c)| *c)
                .filter(|c| {
                    !(c.is_control()
                        || supplement_is_format_char(*c)
                        || matches!(c, '[' | ']' | '\\' | '{' | '}'))
                })
                .collect();
            if cleaned_value.starts_with(['/', '@']) {
                return None;
            }
            let exact_metadata = METADATA_KEYS.contains(&label.as_str());
            if !exact_metadata && generic_credential_value(&cleaned_value) {
                return None;
            }
            // Benign-value ordinary judgement may look
            // past trailing segment/badge material
            // (`host-=server-01`, `host★=menu` render);
            // the credential gate above is what keeps
            // that from ever shielding a secret value.
            let ordinary_key = label.trim_end_matches(|c: char| !label_core_char(c));
            if !ordinary_assignment_value(ordinary_key, &cleaned_value) {
                return None;
            }
            // Numeric placeholder: assignment/colon shapes
            // with a numeric value stand in the foundation
            // judgement (`host:8080`, `count=3`, `café=
            // 9811`), where an alphabetic placeholder would
            // itself read as a generic credential tail.
            // Length-preserving mode: same char count as
            // the value, so capped position-aware emission
            // keeps original offsets (`UUID=1234-ABCD` in
            // a capped window renders, not `[redacted]`),
            // unique or refused (see `ordinary_placeholder`).
            let placeholder = ordinary_placeholder(
                value.chars().count(),
                restores.len(),
                length_preserving,
                &placeholder_prefix,
                &sentinel,
                &absent_digits,
                &restores,
            )?;
            restores.push((placeholder.clone(), value.to_string()));
            Some(format!("{key_raw}{placeholder}{suffix}"))
        })();
        out.push_str(protected.as_deref().unwrap_or(tok));
    }
    (out, restores)
}

/// Restore surviving placeholders in one pass: a
/// per-placeholder replace over an assignment flood is
/// quadratic. Placeholders are numeric; scan for digit
/// runs and look each up.
fn restore_placeholders(redacted: &str, restores: &[(String, String)]) -> String {
    if restores.is_empty() {
        return redacted.to_string();
    }
    let lookup: std::collections::HashMap<&str, &str> = restores
        .iter()
        .map(|(placeholder, original)| (placeholder.as_str(), original.as_str()))
        .collect();
    let max_placeholder = restores.iter().map(|(p, _)| p.len()).max().unwrap_or(0);
    let first_chars: std::collections::HashSet<char> = restores
        .iter()
        .filter_map(|(p, _)| p.chars().next())
        .collect();
    let mut out = String::with_capacity(redacted.len());
    let mut rest = redacted;
    while !rest.is_empty() {
        let first = rest.chars().next().unwrap_or('\0');
        let mut hit: Option<(&str, &str)> = None;
        if first_chars.contains(&first) {
            // Longest placeholder prefixing this position
            // (bounded length, hash lookup: linear over an
            // assignment flood).
            for len in (1..=rest.len().min(max_placeholder)).rev() {
                if !rest.is_char_boundary(len) {
                    continue;
                }
                if let Some(original) = lookup.get(&rest[..len]) {
                    hit = Some((&rest[..len], original));
                    break;
                }
            }
        }
        match hit {
            Some((placeholder, original)) => {
                out.push_str(original);
                rest = &rest[placeholder.len()..];
            }
            None => {
                let ch_len = first.len_utf8();
                out.push_str(&rest[..ch_len]);
                rest = &rest[ch_len..];
            }
        }
    }
    out
}

/// Shared-engine redaction with the recovery supplement:
/// supplement, foundation (ordinary assignments
/// placeholder-protected), supplement again (a foundation
/// pass can expose a joined tail it kept, and a supplement
/// marker must not shield a following secret from the
/// foundation — its planted-marker judgement covers that).
/// Benign text keeps its exact original spelling,
/// control/format characters included: the foundation
/// strips those for judgement, and recovery sanitizers
/// escape them at display, so dropping them here would
/// change benign rendering (`a<ESC>[31mb`).
fn redact_engine(text: &str) -> String {
    let supplemented = supplement_redact(text);
    let (protected, restores) = protect_ordinary_assignments(&supplemented);
    let mut redacted = foundation_redactor().redact(&protected);
    redacted = restore_placeholders(&redacted, &restores);
    let cleaned: String = supplemented
        .chars()
        .filter(|c| {
            !((c.is_control() && !matches!(c, '\n' | '\t' | '\r')) || supplement_is_format_char(*c))
        })
        .collect();
    if redacted == cleaned {
        return supplemented;
    }
    let again = supplement_redact(&redacted);
    if again != redacted {
        foundation_redactor().redact(&again)
    } else {
        redacted
    }
}

/// Display/`contains_secret`/capped parity judgement: a
/// text is secret-bearing exactly when the display sink
/// would change it (protected ordinary assignments and
/// benign control/format text stand in every sink).
fn contains_secret_engine(text: &str) -> bool {
    redact_engine(text) != text
}

/// Redact `s` for a `cap`-char display window, by
/// *original* offset: redaction runs over a bounded wide
/// head (`cap + 4096` chars, so a secret straddling the
/// cap is recognised whole), but only material whose
/// original offset lies inside the cap is emitted.
/// Capping the redacted text instead let shrinkage pull
/// wide-head tail fragments into the narrow window
/// (second straddle). Returns the redacted head and
/// whether the original continued past the cap.
pub(crate) fn redact_capped_head(s: &str, cap: usize) -> (String, bool) {
    let beyond = s.chars().take(cap.saturating_add(1)).count() > cap;
    if cap == 0 {
        return (String::new(), beyond || !s.is_empty());
    }
    if !beyond {
        return (redact_engine(s), false);
    }
    // Foundation capped redaction is position-aware over a
    // `cap + 4096` wide window: only material whose
    // original offset lies inside the cap is emitted, so
    // shrinkage cannot pull wide-head tail fragments in.
    // Its ellipsis is stripped here; callers mark
    // truncation in their own style from `beyond`.
    // Ordinary assignments placeholder-protected over the
    // wide head with length-preserving placeholders, so
    // capped ordinary metadata (`UUID=1234-ABCD`,
    // bracket-host URLs) renders exactly as uncapped
    // display does, at the same offsets.
    let wide: String = s.chars().take(cap.saturating_add(4096)).collect();
    // Judge the wide head with the full supplement before
    // emitting the cap window (length-preserving mask):
    // supplement-judging only the capped fragment let a
    // straddling generic secret render its head fragment
    // (`colleague: ZZ…` at cap 24).
    let wide = supplement_masked_wide(&wide);
    let (protected, restores) = protect_ordinary_assignments_mode(&wide, true);
    // Foundation capped emission reserves the last kept
    // char for its ellipsis; ask for cap+1 and truncate
    // to cap so callers keep exactly `cap` chars of head
    // (their own truncation marker follows).
    let head = foundation_redactor().redact_capped(&protected, cap.saturating_add(1));
    let head = head.strip_suffix('\u{2026}').unwrap_or(&head);
    let head: String = head.chars().take(cap).collect();
    let head = restore_placeholders(&head, &restores);
    // Supplement shapes straddling the cap (`password-secr`
    // fragment inside the window) judge on the capped
    // fragment; supplement only removes material, so no
    // beyond-cap text can be pulled in by shrinkage.
    let supplemented = supplement_redact(&head);
    let head = if supplemented != head {
        foundation_redactor().redact(&supplemented)
    } else {
        head
    };
    (head, true)
}

/// `prefix + s` variant without cloning all of `s`.
pub fn redact_capped_text(s: &str, cap: usize) -> String {
    let (redacted, beyond) = redact_capped_head(s, cap);
    let sanitized = supplement_sanitize_text(&redacted);
    let mut it = sanitized.chars();
    let head: String = it.by_ref().take(cap).collect();
    if it.next().is_some() || beyond {
        format!("{head}…")
    } else {
        head
    }
}

/// Fold a compatibility spelling of ASCII material to
/// the material it spells, for detection: fullwidth
/// (`ｐａｓｓｗｏｒｄ`, `＝`, `：`, `；`, `／`), small
/// forms (`﹠`/`﹪`/`﹨` are the small `&`/`%`/`\`,
/// Remy #2536), halfwidth punctuation (`｢` is a
/// corner-bracket boundary), turned/operator kin of
/// the encoding introducers (`⅋`, `‰`, `╲`, `♯`),
/// and compatibility letter/digit styles
/// (mathematical, circled, parenthesised, squared,
/// regional-indicator letters spell their ASCII
/// letter). Judgement is by the compatibility
/// category a glyph belongs to, not by a spelling
/// list: a key, separator, or encoding introducer
/// buried between key and value must not evade
/// redaction merely because it is not the ASCII
/// byte, and a decoded introducer must fold
/// whatever spelling decoded to it.
fn fold_fullwidth(c: char) -> char {
    let n = c as u32;
    // Tag spellings fold to the ASCII they spell
    // (`password\u{e0026}quot` is `password&quot`,
    // a tag-letter key is the key, Remy #2542), and
    // low-line joiners to the compound underscore.
    if let Some(ascii) = tag_ascii_char(c) {
        return ascii;
    }
    if low_line_joiner_char(c) {
        return '_';
    }
    if hyphen_joiner_char(c) {
        return '-';
    }
    match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(n - 0xfee0).unwrap_or(c),
        '\u{3000}' => ' ',
        // Small forms: the `<small>` compatibility
        // decomposition of each glyph in the block.
        '\u{fe50}' | '\u{fe51}' => ',',
        '\u{fe52}' => '.',
        '\u{fe54}' => ';',
        '\u{fe55}' => ':',
        '\u{fe56}' => '?',
        '\u{fe57}' => '!',
        '\u{fe59}' => '(',
        '\u{fe5a}' => ')',
        '\u{fe5b}' => '{',
        '\u{fe5c}' => '}',
        '\u{fe5d}' => '[',
        '\u{fe5e}' => ']',
        '\u{fe5f}' => '#',
        '\u{fe60}' => '&',
        '\u{fe61}' => '*',
        '\u{fe62}' => '+',
        '\u{fe64}' => '<',
        '\u{fe65}' => '>',
        '\u{fe66}' => '=',
        '\u{fe68}' => '\\',
        '\u{fe69}' => '$',
        '\u{fe6a}' => '%',
        '\u{fe6b}' => '@',
        // Halfwidth punctuation (`｡｢｣､･`): bracket/
        // sentence decoration, a boundary beside a key
        // like its fullwidth spelling.
        '\u{ff61}'..='\u{ff65}' => ' ',
        // Turned/operator/ornament kin of the
        // introducers: the et/ampersand ornament block
        // (`🙰`–`🙵`, Remy #2539) and the tironian et
        // spell the ampersand they ornament, the quote
        // ornaments beside them spell a quote, and the
        // heavy solidus pair spells its slash.
        '\u{214b}' | '\u{204a}' | '\u{2e52}' | '\u{1f670}'..='\u{1f675}' => '&',
        '\u{1f676}'..='\u{1f678}' => '"',
        '\u{1f67c}' => '/',
        '\u{1f67d}' => '\\',
        '\u{2030}' | '\u{2031}' => '%',
        '\u{2216}' | '\u{2572}' | '\u{29f5}' => '\\',
        '\u{266f}' => '#',
        // Grammar kin by punctuation category (Remy
        // #2551): the percent, solidus/reverse-solidus,
        // equals-relation, colon and semicolon glyphs
        // of other scripts/blocks spell the grammar
        // material their ASCII kin spell, so the field
        // path folds them before parsing exactly as
        // display judges them — Arabic percent
        // (`password\u{66a}x26quot`), backslash kin
        // (`password\u{29f7}uFE60quot`), equals kin
        // (`password\u{2250}quot` / `\u{2248}` /
        // `\u{2261}`) and semicolon kin closing an
        // entity (`password&#65120\u{61b}quot`) decode
        // like the small/fullwidth/tag spellings.
        '\u{609}' | '\u{60a}' | '\u{66a}' | '\u{2052}' | '\u{2105}' | '\u{2106}' => '%',
        '\u{2044}' | '\u{2215}' | '\u{2571}' | '\u{29f6}' | '\u{29f8}' => '/',
        '\u{29f7}' | '\u{29f9}' => '\\',
        '\u{2243}'..='\u{2263}' | '\u{2a66}'..='\u{2a71}' | '\u{a78a}' => '=',
        '\u{2d0}' | '\u{2f8}' | '\u{2236}' | '\u{2237}' | '\u{2a74}' | '\u{a789}' | '\u{fe13}' => {
            ':'
        }
        '\u{37e}' | '\u{61b}' | '\u{204f}' | '\u{2e35}' => ';',
        // Compatibility letter styles, by block
        // arithmetic: every 26-letter run in the
        // enclosed blocks (circled, parenthesised,
        // squared, negative-circled, negative-squared,
        // regional-indicator, Remy #2539) spells its
        // letter by position, as do the mathematical
        // alphanumeric styles (52-letter blocks;
        // reserved holes fold fail-closed to the
        // letter their position spells). Styled
        // letters whose identity no block arithmetic
        // pins (modifier, small-capital, phonetic)
        // judge by skeleton in `bare_key_word`, never
        // by extending this fold glyph by glyph.
        '\u{24b6}'..='\u{24cf}' => char::from_u32(b'A' as u32 + n - 0x24b6).unwrap_or(c),
        '\u{24d0}'..='\u{24e9}' => char::from_u32(b'a' as u32 + n - 0x24d0).unwrap_or(c),
        '\u{249c}'..='\u{24b5}' => char::from_u32(b'a' as u32 + n - 0x249c).unwrap_or(c),
        '\u{1f110}'..='\u{1f129}' => char::from_u32(b'A' as u32 + n - 0x1f110).unwrap_or(c),
        '\u{1f130}'..='\u{1f149}' => char::from_u32(b'A' as u32 + n - 0x1f130).unwrap_or(c),
        '\u{1f150}'..='\u{1f169}' => char::from_u32(b'A' as u32 + n - 0x1f150).unwrap_or(c),
        '\u{1f170}'..='\u{1f189}' => char::from_u32(b'A' as u32 + n - 0x1f170).unwrap_or(c),
        '\u{1f1e6}'..='\u{1f1ff}' => char::from_u32(b'A' as u32 + n - 0x1f1e6).unwrap_or(c),
        '\u{1d400}'..='\u{1d6a5}' => {
            let offset = (n - 0x1d400) % 52;
            if offset < 26 {
                char::from_u32(b'A' as u32 + offset).unwrap_or(c)
            } else {
                char::from_u32(b'a' as u32 + offset - 26).unwrap_or(c)
            }
        }
        '\u{1d7ce}'..='\u{1d7ff}' => char::from_u32(b'0' as u32 + (n - 0x1d7ce) % 10).unwrap_or(c),
        _ => c,
    }
}

/// Styled-letter material: glyphs from the blocks
/// whose purpose is a styled, modifier, small-capital,
/// phonetic, superscript/subscript, letterlike or
/// enclosed spelling of a letter (Remy #2539).
/// Judgement is by that category, not by identity:
/// a styled glyph whose letter no block arithmetic
/// pins (`ᵖ`, `ᴘ`, `ᵠ`) is a wildcard letter in the
/// key/entity skeleton, exactly as a non-ASCII
/// letter is in the supplement fold, so the next
/// styled block cannot expire the judgement the
/// pinned styles already arm. Ordinary script
/// letters (Greek, Cyrillic, CJK prose) are not
/// styled material and keep their identity.

/// Skeleton wildcard letter: a styled glyph whose
/// identity judgement does not pin. Distinct from
/// ASCII `?`, which is punctuation decoration
/// (`password?` cores to the key).
const SKELETON_WILDCARD: char = '\u{fffd}';

fn styled_letter_glyph(c: char) -> bool {
    // Ordinal indicators, long s, and the number-form
    // letter styles (roman numerals and kin) are the
    // same compatibility-letter category (Remy
    // #2542): `passwor\u{217e}`, `p\u{aa}ssword`,
    // `pa\u{17f}\u{17f}word` judge by skeleton like
    // the modifier/small-capital spellings.
    matches!(c,
        '\u{aa}'
        | '\u{ba}'
        | '\u{17f}'
        | '\u{250}'..='\u{2ff}'
        | '\u{2160}'..='\u{218f}'
        | '\u{1d00}'..='\u{1dbf}'
        | '\u{2070}'..='\u{209f}'
        | '\u{2100}'..='\u{214f}'
        | '\u{2460}'..='\u{24ff}'
        | '\u{1f100}'..='\u{1f1ff}'
        | '\u{a700}'..='\u{a71f}'
        | '\u{ab30}'..='\u{ab6f}'
        | '\u{10780}'..='\u{107ba}'
        | '\u{1d400}'..='\u{1d7ff}')
}

/// One skeleton character for bare-key/entity
/// judgement: a pinned compatibility spelling folds
/// to its ASCII material, an unpinned styled glyph
/// is a wildcard letter, an accented letter
/// folds to its base, everything else keeps its
/// identity.
fn skeleton_char(c: char) -> char {
    // Styled identity is not judgement identity: an
    // enclosed T spelling the R of `password`
    // (`🄟🄐🄢🄢🄦🄞🄣🄓`, Remy #2539) is a
    // visual confusable, so every styled glyph is a
    // wildcard letter whatever letter its block
    // arithmetic pins.
    if styled_letter_glyph(c) {
        return SKELETON_WILDCARD;
    }
    if is_format_spoof(c) {
        // Format splices drop out of the core
        // (`pass\u{200d}word` is `password`), never a
        // wildcard letter lengthening it.
        return c;
    }
    let folded = fold_fullwidth(c);
    if folded.is_ascii() {
        return folded;
    }
    // Compatibility-letter material (sharp-s, thorn,
    // micro/mu, florin, ligatures, any non-ASCII
    // letter, Remy #2546) is a wildcard letter like
    // the styled glyphs: its identity is not pinned
    // to one ASCII letter (`pa\u{df}word` spells the
    // key with a two-letter glyph, `\u{fe}assword`
    // with a one-letter glyph), so the field
    // judgement agrees with the supplement fold's
    // wildcard instead of expiring on the next
    // letter the identity fold does not enumerate.
    // Symbol material attached to a core (arrows,
    // stars, check marks, copyright/degree kin) is
    // the same wildcard/badge class: `passwor\u{2605}`
    // is the key with a badge spelling its last
    // letter, exactly as `passwor\u{2122}` already
    // judged, never a decoration trim that empties
    // the core to a non-key.
    if c.is_alphabetic() || (!c.is_whitespace() && !c.is_control()) {
        return SKELETON_WILDCARD;
    }
    c
}

/// Does a skeleton spell a known entity name, with
/// wildcard letters matching any name letter? The
/// vocabulary is the entity tables'; the judgement
/// is the skeleton category, so a styled spelling
/// (`&ᵠᵘᵒᵗ`, `&qᵘot`) is the encoded decoration
/// its ASCII spelling is, while a readable unknown
/// name (`&menu`) keeps its segment class. The
/// cost is fail-closed: a styled ordinary word of
/// entity-name shape (`&ᵐᵉⁿᵘ`) cannot be verified
/// as a segment and judges as decoration.
fn entity_name_skeleton(skeleton: &[char]) -> bool {
    skeleton.len() >= 2
        && skeleton.contains(&SKELETON_WILDCARD)
        && NAMED_ENTITIES
            .iter()
            .map(|(name, _)| *name)
            .chain(LEGACY_SYMBOL_ENTITIES.iter().copied())
            .any(|name| {
                name.chars().count() == skeleton.len()
                    && skeleton
                        .iter()
                        .zip(name.chars())
                        .all(|(a, b)| *a == SKELETON_WILDCARD || a.eq_ignore_ascii_case(&b))
            })
}

/// Longest styled entity-name prefix at the head of
/// `rest`, in bytes: a run of ASCII/styled letters
/// whose skeleton spells a known entity name,
/// whatever follows it (the legacy longest-prefix
/// rule). Bounded to the longest table name, so a
/// flood of styled runs stays linear.
fn styled_entity_name_at(rest: &str) -> Option<usize> {
    let mut skeleton: Vec<char> = Vec::new();
    let mut ends: Vec<usize> = Vec::new();
    for (i, c) in rest.char_indices() {
        if skeleton.len() >= 20 || !(c.is_ascii_alphanumeric() || styled_letter_glyph(c)) {
            break;
        }
        skeleton.push(skeleton_char(c));
        ends.push(i + c.len_utf8());
    }
    (2..=skeleton.len())
        .rev()
        .find(|len| entity_name_skeleton(&skeleton[..*len]))
        .map(|len| ends[len - 1])
}

/// A separator buried between a key and its value that the
/// `=`/`:`/whitespace grammar does not see: brackets, fullwidth
/// punctuation, or a format-spoof character spliced in as the
/// separator (`password(hunter)`, `password＝hunter`,
/// `password\u{200b}hunter`).
fn buried_separator(c: char) -> bool {
    matches!(c, '(' | '[' | '{' | '<' | '"' | '\'')
        || is_format_spoof(c)
        || (fold_fullwidth(c) != c && !fold_fullwidth(c).is_ascii_alphanumeric())
}

/// Option keys whose values are credential material. Broad on
/// purpose: mount options are retained in public structs/Debug
/// and printed by CLI modes, so a missed key leaks a secret.
pub(crate) fn secret_option_key(key: &str) -> bool {
    // Percent-encoded spellings (`p%61ssword`, and double-encoded
    // `p%2561ssword`) must not evade: decode repeatedly, then drop
    // format/control/space/quote characters a writer could splice
    // into the key (`pass\u{200b}word`) before matching.
    let mut decoded: String = key.chars().map(fold_fullwidth).collect();
    for _ in 0..3 {
        let raw = decoded.as_bytes();
        let mut next = String::with_capacity(decoded.len());
        let mut changed = false;
        let mut i = 0;
        while i < raw.len() {
            let hex = |b: u8| (b as char).to_digit(16);
            if raw[i] == b'%'
                && i + 2 < raw.len()
                && hex(raw[i + 1]).is_some()
                && hex(raw[i + 2]).is_some()
            {
                let v = (hex(raw[i + 1]).unwrap() * 16 + hex(raw[i + 2]).unwrap()) as u8;
                next.push(v as char);
                i += 3;
                changed = true;
            } else {
                // Byte-wise copy is safe for detection: non-ASCII
                // bytes become Latin-1 chars and are filtered out
                // below; only the ASCII key shape matters.
                next.push(raw[i] as char);
                i += 1;
            }
        }
        decoded = next;
        if !changed {
            break;
        }
    }
    let k: String = decoded
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect::<String>()
        .to_ascii_lowercase();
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
        "login",
        "domain",
        "certificate",
        "ticket",
        "principal",
        "account",
        "seed",
        "mnemonic",
    ]
    .iter()
    .any(|needle| k.contains(needle))
}

/// Bare secret key names, judged exact or by
/// styled-letter skeleton.
const BARE_SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pass",
    "pwd",
    "secret",
    "token",
    "credential",
    "credentials",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "auth",
    "key",
    "username",
    "user",
    "bearer",
    "basic",
    "digest",
    "negotiate",
    "ntlm",
    "authorization",
    "session",
    "cookie",
    "signature",
    "jwt",
    "otp",
    "pin",
    "bindpw",
    "oauth",
    "psk",
    "identityfile",
    "login",
    "domain",
    "certificate",
    "ticket",
    "principal",
    "account",
    "seed",
    "mnemonic",
];

/// A bare secret key word (`password`, `--token`, `"secret":`)
/// whose value is the following token, as helper stderr and
/// audit details echo credentials (`password: hunter2`).
/// A styled-letter spelling (`ᵖᵃˢˢʷᵒʳᵈ`,
/// `ᴘᴀssᴡᴏʀᴅ`, Remy #2539) judges by skeleton:
/// wildcard letters match any key letter, known
/// letters must match, at the key's exact length or
/// as a styled compound suffix (`ᵈᵇpassword`). The
/// cost is fail-closed: a styled ordinary word of
/// key shape (`ᵐᵉⁿᵘ`) cannot be verified as prose
/// and arms like the key it could spell, while its
/// prose follower still stands by value judgement.
fn bare_secret_key(token: &str) -> bool {
    bare_secret_key_mode(token, false)
}

/// Field-token judgement: the bare spelling plus a
/// credential key segment in the middle of a join
/// (`a/password/menu`, Remy #2564), which arms the
/// plain sibling in list/struct/display pair
/// judgement. The strict bare spelling above keeps
/// its class for mount-option fragment judgement:
/// a token carrying a segment after the key
/// (`/mnt/password/hunter2secret`) is not itself a
/// bare key awaiting a value, and its own segment
/// after the key must redact, never stand inside a
/// `token=[redacted]` shape.
fn bare_key_field_token(token: &str) -> bool {
    bare_secret_key_mode(token, true)
}

fn bare_secret_key_mode(token: &str, mid_segment: bool) -> bool {
    let core: Vec<char> = bare_key_word(token).chars().collect();
    if core.is_empty() {
        return false;
    }
    // Skeleton match: a wildcard glyph spells one
    // to three key letters (a ligature/sharp-s glyph
    // spells two, `pa\u{fb00}word` / `pa\u{df}word`
    // are `password`), known letters must match.
    // Bounded DP over core x key, both short.
    fn skeleton_matches(core: &[char], key: &[u8]) -> bool {
        // Each core glyph spells at least one key
        // letter, so a longer core never matches:
        // flood tokens stay linear, never DP over
        // the whole run per key.
        if core.len() > key.len() || core.len() * 3 < key.len() {
            return false;
        }
        let mut reachable = vec![false; key.len() + 1];
        reachable[0] = true;
        for c in core {
            let mut next = vec![false; key.len() + 1];
            for (j, ok) in reachable.iter().enumerate() {
                if !ok {
                    continue;
                }
                if *c == SKELETON_WILDCARD {
                    for take in 1..=3 {
                        if j + take <= key.len() {
                            next[j + take] = true;
                        }
                    }
                } else if j < key.len() && *c as u32 == key[j] as u32 {
                    next[j + 1] = true;
                }
            }
            reachable = next;
        }
        reachable[key.len()]
    }
    // Badge/wildcard material is decoration wherever
    // it splices (Remy #2554): leading/trailing
    // (`\u{2605}password`, `password\u{2605}`), a
    // trailing run at any multiplicity
    // (`passwor\u{2605}\u{2605}`,
    // `passwo\u{2605}\u{2605}\u{2605}`, Remy #2551),
    // or spliced inside the key spelling itself
    // (`passwor\u{2605}d`, `pass\u{2605}word`,
    // `pass\u{2605}\u{2605}word`), like the
    // combining/enclosing marks that already drop.
    // A compound joiner splitting the key itself
    // spells the key across the join (`pass-word`,
    // `pass_word`, `pass.word`, and every other
    // joiner spelling normalised in `bare_key_word`
    // are `password`), while the joined-topic
    // exception keeps its class: `password-rotation`
    // joins to a non-key. Both judgements are by the
    // segment/spelling category, in the one shared
    // core every sink goes through.
    //
    // The core therefore judges under each spelling
    // its badge/joiner material can carry: as
    // written (a wildcard spells key letters), with
    // wildcard runs collapsed to the one badge
    // segment they spell, with badge material as a
    // compound joiner (`pass\u{2605}word` is
    // `pass_word`, `db\u{2605}pass\u{2605}word` joins
    // its tail to the key), and with badge material
    // dropped. Each spelling judges whole, by its
    // joined spelling, by joined tails after a
    // joiner, and by compound suffix. Variants are
    // built once, linear in the core; skeleton
    // matching stays bounded by key length on
    // floods, and the suffix split scan is bounded
    // by key length likewise.
    fn collapse_wildcard_runs(core: &[char]) -> Vec<char> {
        let mut out: Vec<char> = Vec::with_capacity(core.len());
        for c in core {
            if *c == SKELETON_WILDCARD && out.last() == Some(&SKELETON_WILDCARD) {
                continue;
            }
            out.push(*c);
        }
        out
    }
    // Without wildcard material every spelling is
    // the core itself; judge it once.
    let variants: Vec<Vec<char>> = if core.contains(&SKELETON_WILDCARD) {
        vec![
            core.clone(),
            collapse_wildcard_runs(&core),
            core.iter()
                .map(|c| if *c == SKELETON_WILDCARD { '_' } else { *c })
                .collect(),
            core.iter()
                .copied()
                .filter(|c| *c != SKELETON_WILDCARD)
                .collect(),
        ]
    } else {
        vec![core]
    };
    // Per spelling: the joined spelling (joiners
    // removed), joined tails after a joiner
    // (`db-pass-word` joins its tail to `password`
    // like `db-password` suffixes to it; segment
    // starts from the end, accumulating only while
    // the joined tail could still spell a key, so a
    // joiner/segment flood stays linear), whether
    // a key segment sits after a join wherever it
    // sits in the join (below), and whether
    // wildcard material is present (a styled
    // qualifier before an anchored key spelling,
    // `\u{1d30}\u{1d47}password`).
    // A key segment after a join arms wherever it
    // sits (Remy #2564): `a/password/menu`,
    // `menu/token/menu`, and joined segments
    // spelling the key across joins
    // (`a/pass/word/menu`) judge like the tail
    // spelling (`menu/password`), so a benign
    // segment after the key cannot shield it — the
    // bounded-tail shield in segment form. The
    // first segment keeps the joined-topic class
    // (`password-rotation`, `password/menu` core to
    // non-keys): only a segment after a join is
    // judged here. Identity/scheme segment names
    // keep their ordinary segment class in a join
    // (`/run/media/user/USB` is a mount path, not a
    // key awaiting the `Stick` after it;
    // `Microsoft Basic Data` scheme words are
    // adjectives): only a credential key segment
    // arms here, while the identity spelling still
    // arms as a bare/head token (`user@menu`,
    // `user plainsecret`). Candidate keys are
    // tracked by reachable skeleton positions as
    // segments accumulate, so an ordinary segment
    // run diverges from every key in a glyph or
    // two and a segment flood stays linear.
    // Glued-qualifier credential spelling (Remy
    // #2570): a segment/joined spelling ending in a
    // credential key name judges like the supplement
    // judgement (`dbpassword`, `mypassword`,
    // `dbtoken`, `xpin` refuse in display), not only
    // a joiner/wildcard-anchored suffix, so the field
    // core agrees with display for the bare spelling,
    // the assignment head (`dbpassword\u{207c}menu`),
    // and a glued segment in a join
    // (`a/dbpassword/menu`, `menu/mytoken/guide`).
    // Prose-exception words keep their class by
    // follower shape (`monkey business`,
    // `author notes` stand; a credential-shaped
    // follower still judges by the generic label
    // judgement in display/list sinks).
    //
    // One shared key vocabulary (Remy #2576): the
    // glued judgement scans the same keys as the
    // exact/joined-tail/mid-segment judgement
    // (`BARE_SECRET_KEYS`) plus the supplement keys,
    // never the supplement list alone, so a glued
    // qualifier before a bare-field key the
    // supplement does not carry (`dbusername`,
    // `mylogin`, `xaccount`, `dbcertificate`,
    // `myticket`, `myidentityfile`) arms like its
    // joined twin (`db-username`). Identity/scheme
    // exclusions are exact-segment only: the exact
    // segment in a join keeps its ordinary class
    // (`a/basic/menu`, `/run/media/user/USB`
    // stand), while a glued qualifier spelling
    // (`xbasic`, `mydigest`, `dbusername`) is a
    // credential segment wherever it sits.
    //
    // A plural/digit tail after the key name is
    // tail material by category, never a finite
    // suffix expiry (`dbpasswords`, `mypassword1`,
    // `dbtoken2`, `a/dbpasswords/menu` arm like
    // their exact-suffix twins): the spelling
    // judges at the end its plural/digit tail
    // spells, with the qualifier/exact-segment
    // judgement above unchanged (`users`/`user1`
    // as a bare segment keep the identity class,
    // `dbusers` arms). Suffix inspection at a
    // bounded set of tail ends only: a segment
    // flood stays linear.
    fn glued_credential_spelling(chars: &[char]) -> bool {
        if chars.len() < 3 {
            return false;
        }
        if PROSE_EXCEPTION_WORDS.iter().any(|word| {
            word.chars().count() == chars.len()
                && word.chars().zip(chars.iter()).all(|(a, b)| a == *b)
        }) {
            return false;
        }
        // Candidate ends the plural/digit tail can
        // spell: as written, digit tail dropped,
        // plural tail dropped, and each order of
        // the two (`passwords123`, `password123s`),
        // plus the whole tail run (`passwordss`).
        let mut ends = vec![chars.len()];
        let digit_end = chars
            .iter()
            .rposition(|c| !c.is_ascii_digit())
            .map_or(0, |i| i + 1);
        ends.push(digit_end);
        if digit_end > 0 && chars[digit_end - 1] == 's' {
            ends.push(digit_end - 1);
        }
        if chars[chars.len() - 1] == 's' {
            ends.push(chars.len() - 1);
            ends.push(
                chars[..chars.len() - 1]
                    .iter()
                    .rposition(|c| !c.is_ascii_digit())
                    .map_or(0, |i| i + 1),
            );
        }
        ends.push(
            chars
                .iter()
                .rposition(|c| *c != 's' && !c.is_ascii_digit())
                .map_or(0, |i| i + 1),
        );
        // The `-es` plural spelling (`passes`,
        // `dbpasses`) is the same tail category.
        if chars.len() >= 2 && chars[chars.len() - 2..] == ['e', 's'] {
            ends.push(chars.len() - 2);
        }
        if digit_end >= 2 && chars[digit_end - 2..digit_end] == ['e', 's'] {
            ends.push(digit_end - 2);
        }
        ends.sort_unstable();
        ends.dedup();
        let exact_segment_excluded = |key: &str| {
            matches!(
                key,
                "basic"
                    | "digest"
                    | "negotiate"
                    | "ntlm"
                    | "username"
                    | "user"
                    | "login"
                    | "domain"
                    | "principal"
                    | "account"
            )
        };
        ends.iter().any(|end| {
            let spelling = &chars[..*end];
            if spelling.len() < 3 {
                return false;
            }
            let last = spelling[spelling.len() - 1];
            BARE_SECRET_KEYS
                .iter()
                .chain(SUPPLEMENT_KEYS.iter())
                .any(|key| {
                    let key_len = key.chars().count();
                    spelling.len() >= key_len
                        // Exact identity/scheme segment:
                        // ordinary class in a join, never
                        // a glued credential segment. A
                        // qualifier before the name, or a
                        // plural/digit tail after a
                        // qualified name, arms above.
                        && !(spelling.len() == key_len && exact_segment_excluded(key))
                        && (last == SKELETON_WILDCARD
                            || key.chars().last().is_some_and(|k| k == last))
                        && spelling[spelling.len() - key_len..]
                            .iter()
                            .zip(key.chars())
                            .all(|(a, b)| *a == SKELETON_WILDCARD || *a == b)
                })
        })
    }
    fn mid_key_segment(segments: &[&[char]], leading_join: bool) -> bool {
        let credential_key = |key: &str| {
            !matches!(
                key,
                "basic"
                    | "digest"
                    | "negotiate"
                    | "ntlm"
                    | "username"
                    | "user"
                    | "login"
                    | "domain"
                    | "principal"
                    | "account"
            )
        };
        // Two segments are the tail spelling, judged
        // by joined tails below; a shielded key
        // segment needs a segment after it. A leading
        // join is a segment before the key (Remy
        // #2570): `/password/menu`, `-password-menu`
        // and the badge spelling
        // `\u{2605}password\u{2605}menu` judge like
        // `a/password/menu`, while the undecorated
        // topic spelling (`password/menu`) and the
        // mount path (`/run/media/user/USB`, identity
        // segment excluded above) keep their class.
        if segments.len() < if leading_join { 2 } else { 3 } {
            return false;
        }
        for start in if leading_join { 0 } else { 1 }..segments.len() {
            // A glued-qualifier credential segment
            // after a join arms wherever it sits,
            // with a segment after it
            // (`a/dbpassword/menu`,
            // `menu/mytoken/guide`).
            if start + 1 < segments.len() && glued_credential_spelling(segments[start]) {
                return true;
            }
            // A known first glyph no key starts with
            // cannot spell a key segment.
            let first = segments[start][0];
            if first != SKELETON_WILDCARD
                && !BARE_SECRET_KEYS
                    .iter()
                    .any(|key| credential_key(key) && key.as_bytes()[0] as u32 == first as u32)
            {
                continue;
            }
            // Reachable key positions per candidate
            // key (bit `j`: the accumulated spelling
            // can spell the key's first `j` letters).
            let mut masks: Vec<u16> = BARE_SECRET_KEYS
                .iter()
                .map(|key| if credential_key(key) { 1 } else { 0 })
                .collect();
            let mut glyphs = 0usize;
            for segment in &segments[start..] {
                for glyph in *segment {
                    glyphs += 1;
                    if glyphs > 13 {
                        break;
                    }
                    for (mask, key) in masks.iter_mut().zip(BARE_SECRET_KEYS.iter()) {
                        let mut next = 0u16;
                        for pos in 0..=key.len() {
                            if *mask & (1u16 << pos) == 0 {
                                continue;
                            }
                            if *glyph == SKELETON_WILDCARD {
                                for take in 1..=3 {
                                    if pos + take <= key.len() {
                                        next |= 1u16 << (pos + take);
                                    }
                                }
                            } else if pos < key.len() && *glyph as u32 == key.as_bytes()[pos] as u32
                            {
                                next |= 1u16 << (pos + 1);
                            }
                        }
                        *mask = next;
                    }
                    if masks.iter().all(|mask| *mask == 0) {
                        break;
                    }
                }
                if glyphs > 13 || masks.iter().all(|mask| *mask == 0) {
                    break;
                }
                if masks
                    .iter()
                    .zip(BARE_SECRET_KEYS.iter())
                    .any(|(mask, key)| mask & (1u16 << key.len()) != 0)
                {
                    return true;
                }
            }
        }
        false
    }
    struct Spelling {
        core: Vec<char>,
        joined: Vec<char>,
        joined_tails: Vec<Vec<char>>,
        has_mid_key_segment: bool,
        has_glued_credential: bool,
        has_wildcard: bool,
    }
    let spellings: Vec<Spelling> = variants
        .into_iter()
        .map(|core| {
            let joined: Vec<char> = core.iter().copied().filter(|c| *c != '_').collect();
            // Empty segments are joiner multiplicity,
            // not segments (Remy #2564): a run of
            // empty segments (`pass` + `+`×N +
            // `word`, the badge spelling under its
            // joiner variant) is the one join it
            // spells, so tail accumulation is bounded
            // in segments as well as characters and
            // never collects the remaining segment
            // list at every start.
            let mut segments: Vec<&[char]> = core
                .split(|c| *c == '_')
                .filter(|segment| !segment.is_empty())
                .collect();
            // Identical segment multiplicity is the
            // one segment run it spells (Remy #2585):
            // an alternating decoration flood
            // (`\u{2605}=` repeated) cores to a run of
            // identical wildcard segments, and judging
            // a key spelling from every start in the
            // run is quadratic. A key spelling across
            // joins consumes at most 13 glyphs, so
            // capping a consecutive identical run at
            // 14 segments preserves every spelling
            // the run can carry while hostile
            // multiplicity stays linear.
            {
                let mut capped: Vec<&[char]> = Vec::with_capacity(segments.len().min(1024));
                let mut run = 0usize;
                for segment in segments {
                    run = if capped.last() == Some(&segment) {
                        run + 1
                    } else {
                        1
                    };
                    if run <= 14 {
                        capped.push(segment);
                    }
                }
                segments = capped;
            }
            let mut joined_tails = Vec::new();
            let mut joined_len = 0usize;
            for start in (1..segments.len()).rev() {
                joined_len += segments[start].len();
                if joined_len > 13 || segments.len() - start > 14 {
                    break;
                }
                let tail: Vec<char> = segments[start..]
                    .iter()
                    .flat_map(|segment| segment.iter().copied())
                    .collect();
                joined_tails.push(collapse_wildcard_runs(&tail));
                joined_tails.push(tail);
            }
            let leading_join = core.first() == Some(&'_');
            let has_mid_key_segment = mid_segment && mid_key_segment(&segments, leading_join);
            // Glued-qualifier credential spelling:
            // the joined spelling itself
            // (`dbpassword`) or a joined tail after a
            // join (`menu/dbpassword`) ends in a
            // credential key name.
            // Field-token judgement only: a value
            // spelling ending in a key name
            // (`plainsecret`, `hunter2secret`) is
            // credential material in value position,
            // never a bare key awaiting the prose
            // after it, so the strict bare spelling
            // keeps its exact/skeleton class and the
            // supplement label judgement owns the
            // glued label in display sinks.
            let has_glued_credential = mid_segment
                && (glued_credential_spelling(&joined)
                    || joined_tails
                        .iter()
                        .any(|tail| glued_credential_spelling(tail)));
            let has_wildcard = core.contains(&SKELETON_WILDCARD);
            Spelling {
                core,
                joined,
                joined_tails,
                has_mid_key_segment,
                has_glued_credential,
                has_wildcard,
            }
        })
        .collect();
    if spellings
        .iter()
        .any(|spelling| spelling.has_glued_credential)
        || (mid_segment
            && spellings
                .iter()
                .any(|spelling| spelling.has_mid_key_segment))
    {
        return true;
    }
    BARE_SECRET_KEYS.iter().any(|key| {
        spellings.iter().any(|spelling| {
            skeleton_matches(&spelling.core, key.as_bytes())
                || skeleton_matches(&spelling.joined, key.as_bytes())
                || spelling
                    .joined_tails
                    .iter()
                    .any(|tail| skeleton_matches(tail, key.as_bytes()))
                // Compound suffix: a qualifier joined
                // to the key by a compound joiner
                // (`db-api-key`, `secret_key`, every
                // joiner spelling normalised in
                // `bare_key_word`; `api-key` is
                // `api_key` in every sink, not only
                // display, Remy #2546), or a styled
                // qualifier before an anchored key
                // spelling. Only a suffix no longer
                // than the key can spell it.
                || (spelling.core.len().saturating_sub(key.len()).max(1)..spelling.core.len())
                    .any(|split| {
                        let (prefix, suffix) = spelling.core.split_at(split);
                        (prefix.ends_with(&['_'])
                            || (spelling.has_wildcard
                                && (suffix
                                    .iter()
                                    .filter(|c| **c != SKELETON_WILDCARD)
                                    .count()
                                    >= 2
                                    || (suffix.len() == key.len()
                                        && suffix.iter().all(|c| *c == SKELETON_WILDCARD)))))
                            && skeleton_matches(suffix, key.as_bytes())
                    })
        })
    })
}

/// Redact a `key=value` / `key:value` token when either separator
/// introduces a secret key. Choosing only the first `=` leaked
/// `password:hunter=tail` (the "key" became `password:hunter`);
/// choosing only the earliest separator leaked
/// `note:password=hunter`. The earliest separator whose key is
/// secret-shaped wins, so no value fragment survives.
fn redact_kv_token(token: &str) -> Option<String> {
    let mut seps: Vec<(usize, char)> = token
        .char_indices()
        .filter(|(_, c)| matches!(c, '=' | ':'))
        .collect();
    seps.sort_by_key(|(i, _)| *i);
    // Key-spelling material in the growing key,
    // tracked incrementally: a separator whose key
    // carries none (an alternating kin-digit/
    // assignment flood, `\u{ff11}=` repeated) spells
    // no key at that separator, so it never sets up
    // the segment judgement; once material appears,
    // bounded head/tail inspection judges each
    // separator as before.
    let mut material = false;
    let mut scanned = 0usize;
    for (i, sep) in seps {
        if !material {
            material = token[scanned..i].chars().any(key_spelling_material);
            scanned = i;
        }
        if !material {
            continue;
        }
        let key = &token[..i];
        // Bounded head/tail inspection: a hostile token full
        // of separators must not make key checking quadratic.
        if secret_segment(key) {
            return Some(format!("{key}{sep}[redacted]"));
        }
    }
    None
}

/// Percent-encoded separator (`password%3Dsecret`, double-encoded
/// `password%253Dsecret`) must not evade key detection.
fn redact_encoded_kv(token: &str) -> Option<String> {
    let lower = token.to_ascii_lowercase();
    for enc in [
        "%253d", "%253a", "%2520", "%2509", "%3d", "%3a", "%20", "%09", "%0a", "%0d",
    ] {
        if let Some(i) = lower.find(enc) {
            let k = &token[..i];
            if secret_segment(k) {
                return Some(format!("{k}[redacted]"));
            }
        }
    }
    None
}

/// Redact a value introduced by a buried separator: a bracket,
/// fullwidth punctuation, or a format-spoof character between
/// key and value (`password(hunter)`, `note[hunter]`,
/// `password＝hunter`, `password\u{200b}hunter`). A secret key
/// redacts whatever follows; an innocent key redacts only a
/// credential-shaped value, so `label(Photos)` survives.
/// Inspection is bounded: the prefix is judged on its tail
/// segment and the value shape on its head, so a hostile
/// token cannot make this quadratic, and a secret key buried
/// at any offset still judges.
fn redact_buried_separator(token: &str) -> Option<String> {
    for (i, c) in token.char_indices() {
        if i == 0 || !buried_separator(c) {
            continue;
        }
        // ANSI CSI escape (`ESC[31m`) is terminal material,
        // not a bracket-buried secret.
        if c == '[' && token[..i].ends_with('\u{1b}') {
            continue;
        }
        let prefix = &token[..i];
        let value = &token[i + c.len_utf8()..];
        if value.is_empty() {
            continue;
        }
        let core = value.trim_matches(|ch| {
            matches!(
                ch,
                ')' | ']' | '}' | '>' | '"' | '\'' | ',' | ';' | '.' | ':' | '='
            )
        });
        if core.is_empty() || core.contains("[redacted]") {
            continue;
        }
        // A format-spoof character is also ordinary spoof
        // padding in innocent labels (`a\u{202e}b...`): it is a
        // separator only after a secret key, unlike brackets
        // and fullwidth punctuation.
        // Buried offset: the secret key may sit far into a
        // long prefix; judge only its bounded tail segment
        // (last 128 chars) so the scan stays linear.
        let tail_start = prefix
            .char_indices()
            .rev()
            .nth(127)
            .map(|(j, _)| j)
            .unwrap_or(0);
        if secret_segment(&prefix[tail_start..])
            || (!is_format_spoof(c) && credential_shaped_head(core))
        {
            let closer = match c {
                '(' => ")",
                '[' => "]",
                '{' => "}",
                '<' => ">",
                _ => "",
            };
            let closer = if !closer.is_empty() && value.ends_with(closer) {
                closer
            } else {
                ""
            };
            return Some(format!("{prefix}{c}[redacted]{closer}"));
        }
    }
    None
}

/// Whether a value is credential-shaped regardless of its key
/// (`url=https://user:pass@host`, `proxy=//user:pass@host`,
/// `remote=user:pass@host`, `alice;hunter2secret@host`, and the
/// same shapes with the `@` missing entirely). Delegates to the
/// mount-source redactor so every separator/`://` variant the
/// display sinks redact also counts here.
fn value_has_userinfo(value: &str) -> bool {
    let redacted = redact_mount_source(value);
    redacted != value && redacted.contains("[redacted]")
}

/// Whether a bare value looks like credential material rather
/// than an innocent label/time/host word. This is the
/// discriminator for generic userinfo shapes with no secret
/// key and no `@` (`alice:hunter2secret`, `alice;hunter2secret`,
/// spaced `alice : hunter2secret`): plain label words
/// (`state:ready`, `Data:Photos`), numbers, ports, versions and
/// host names stay innocent, while digit/letter mixes, long
/// values and mixed-case values redact.
fn credential_shaped_value(value: &str) -> bool {
    let v = value.trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | ',' | ';' | '.'
        )
    });
    if v.is_empty() || v.contains("[redacted]") {
        return false;
    }
    let len = v.chars().count();
    let has_digit = v.chars().any(|c| c.is_ascii_digit());
    let has_lower = v.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = v.chars().any(|c| c.is_ascii_uppercase());
    if has_digit && (has_lower || has_upper) && len >= 4 {
        return true;
    }
    if len >= 12 && v.chars().any(|c| c.is_alphanumeric()) {
        return true;
    }
    if has_lower && has_upper && len >= 9 {
        return true;
    }
    len >= 6
        && v.chars().any(|c| matches!(c, '+' | '/' | '=' | '_'))
        && v.chars().any(|c| c.is_alphanumeric())
}

/// Credential shape of a value suffix, inspecting only its
/// head: checking the whole growing suffix at every separator
/// in a hostile token would be quadratic, and a value longer
/// than the head is credential-shaped by length alone.
fn credential_shaped_head(value: &str) -> bool {
    let head = &value[..value
        .char_indices()
        .nth(64)
        .map(|(j, _)| j)
        .unwrap_or(value.len())];
    credential_shaped_value(head)
}

/// udev escape spelling (`USB\\x20Stick` for `USB Stick`):
/// canonical by-label identity, not a backslash-separated
/// secret fragment.
fn is_udev_escape_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() >= 3
        && bytes[0] == b'x'
        && bytes[1].is_ascii_hexdigit()
        && bytes[2].is_ascii_hexdigit()
}

/// Credential shape of a separator value, where a kv-shaped
/// value with an innocent key and plain value
/// (`share?label=Photos`) is a parameter, not credential
/// material, while `alice?SECRET`, `alice=SECRET&x=1` and
/// `alice;SECRET=TAIL` are.
fn credential_value_shape(value: &str) -> bool {
    let bounded = value.split(['&', ';', '#']).next().unwrap_or(value);
    if let Some((key, after)) = bounded.split_once('=') {
        let plain_key = !key.is_empty()
            && key
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
            && !credential_shaped_value(key)
            && !secret_option_key(key);
        if plain_key && !credential_shaped_head(after) {
            return false;
        }
    }
    credential_shaped_head(bounded)
}

/// A time (`12:34`, `12:34:56`) or date (`2026-12-26`) token:
/// innocent shapes that must survive redaction and that resume
/// a whitespace secret tail.
fn time_or_date_token(token: &str) -> bool {
    let t = token.trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '.'
        )
    });
    let digits = |s: &str, min: usize, max: usize| {
        (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
    };
    let time: Vec<&str> = t.split(':').collect();
    if (2..=3).contains(&time.len())
        && time.iter().all(|p| digits(p, 1, 2))
        && time[0].parse::<u32>().is_ok_and(|h| h <= 23)
    {
        return true;
    }
    let date: Vec<&str> = t.split('-').collect();
    date.len() == 3
        && ((digits(date[0], 4, 4) && digits(date[1], 1, 2) && digits(date[2], 1, 2))
            || (digits(date[0], 1, 2) && digits(date[1], 1, 2) && digits(date[2], 4, 4)))
}

/// Host-like authority text (`example.com`, `example.com:8080`,
/// `localhost`): no userinfo, no credential shape.
fn host_like_authority(authority: &str) -> bool {
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (h, Some(p)),
        _ => (authority, None),
    };
    let _ = port;
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        && (host.contains('.') || host.eq_ignore_ascii_case("localhost"))
        && !credential_shaped_value(host)
}

/// A URL token whose authority is closed by `/`/`?`/`#` and
/// carries no userinfo or secret parameter
/// (`https://example.com/share`, `url=https://example.com:8080/x`).
/// An unclosed authority (`https://SECRET...`, `@` possibly
/// past the scan window or in a later whitespace fragment) is
/// not innocent.
fn innocent_url_token(token: &str) -> bool {
    let Some(i) = token.find("://") else {
        return false;
    };
    let rest = &token[i + 3..];
    let Some(end) = rest.find(['/', '?', '#']) else {
        return false;
    };
    let authority = &rest[..end];
    !authority.contains('@')
        && host_like_authority(authority)
        && redact_mount_source(token) == token
}

/// An absolute path token with no secret segment
/// (`/mnt/data`, `/run/media/user/USB`, `/dev/sda1`).
fn innocent_path_token(token: &str) -> bool {
    token.starts_with('/')
        && !token.starts_with("//")
        && !token.contains(['@', ':', '=', '%', ';', '?', '&', '#', '\\', '|', ','])
        && redact_path_secrets(token) == token
}

/// Whether a token proves a whitespace secret tail has ended:
/// a validated mount option (`uid=1000`, `rw`), a clean path,
/// a clean closed-authority URL, or a time/date. Plain words
/// do not resume: a passphrase fragment is a plain word, and
/// the comma/query tails likewise resume only on validated
/// shapes.
fn resumption_token(token: &str) -> bool {
    let trimmed = token.trim_end_matches(|c| matches!(c, ',' | ';' | ')' | ']' | '}' | '"' | '\''));
    known_safe_option(trimmed)
        || time_or_date_token(token)
        || innocent_url_token(token)
        || innocent_path_token(token)
}

/// Quote state (open quote, nesting depth) after scanning a
/// token. Apostrophes between letters (`don't`) are not
/// delimiters; escaped quotes do not open or close. A
/// value-opening quote after `=`/`:`/bracket nests instead of
/// closing an outer quote: parity alone saw
/// `"a password="SECRETone SECRETtwo" b"` as closed at the
/// value quote and leaked the continuation fragment.
fn quote_state_after(token: &str, open: (Option<char>, usize)) -> (Option<char>, usize) {
    let (mut open, mut depth) = open;
    let chars: Vec<(usize, char)> = token.char_indices().collect();
    for (idx, (i, c)) in chars.iter().enumerate() {
        if !matches!(c, '"' | '\'') {
            continue;
        }
        let backslashes = token[..*i].chars().rev().take_while(|p| *p == '\\').count();
        if backslashes % 2 == 1 {
            continue;
        }
        let prev_alnum = idx > 0 && chars[idx - 1].1.is_alphanumeric();
        let next_alnum = chars.get(idx + 1).is_some_and(|(_, n)| n.is_alphanumeric());
        if prev_alnum && next_alnum {
            continue;
        }
        let value_opening = idx > 0
            && matches!(
                chars[idx - 1].1,
                '=' | ':' | '(' | '[' | '{' | ',' | ';' | '<'
            )
            && next_alnum;
        match open {
            None => {
                open = Some(*c);
                depth = 1;
            }
            Some(q) if q == *c && value_opening => depth += 1,
            Some(q) if q == *c => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    open = None;
                }
            }
            Some(_) => {}
        }
    }
    (open, depth)
}

/// Redact one whitespace fragment of a secret value, keeping a
/// host-like `@host` suffix and trailing punctuation/quote so
/// the surrounding shape survives (`SECRETtwo@host` ->
/// `[redacted]@host`, `SECRETtwo"` -> `[redacted]"`).
fn redact_fragment_token(token: &str) -> String {
    if let Some(at) = token.rfind('@') {
        let suffix = &token[at..];
        let host = suffix[1..]
            .split(['/', '?', '#', ':', ';', ','])
            .next()
            .unwrap_or("");
        if !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            && !credential_shaped_value(host)
        {
            return redact_mount_source(&format!("[redacted]{suffix}"));
        }
    }
    let trail_len = token
        .chars()
        .rev()
        .take_while(|c| {
            matches!(
                c,
                ',' | '.' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '"' | '\''
            )
        })
        .map(|c| c.len_utf8())
        .sum::<usize>();
    format!("[redacted]{}", &token[token.len() - trail_len..])
}

/// Whether a secret fragment token ends the secret at a
/// host-like `@host` suffix (`SECRETtwo@host`): the `@` proves
/// where the secret ended, so no whitespace tail follows.
fn fragment_terminates_at_host(token: &str) -> bool {
    token.rfind('@').is_some_and(|at| {
        let host = token[at + 1..]
            .split(['/', '?', '#', ':', ';', ','])
            .next()
            .unwrap_or("");
        !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            && !credential_shaped_value(host)
    })
}

/// Redact secret-shaped tokens in free text (subprocess output,
/// audit details, error strings, Debug output), preserving the
/// whitespace layout. A bare secret key redacts the next token
/// too: `password: hunter2` must not leak `hunter2`.
/// Fold compatibility spellings to ASCII before a
/// decode pass (Remy #2534, #2536): a compatibility
/// encoding introducer (`password＆quot`,
/// `password％2e`, `password＼u002e`, small-form
/// `password﹠quot` / `password﹪2e` /
/// `password﹨u002e`, compatibility entity letters
/// `password&ｑｕｏｔ`) spells the same encoded
/// material as its ASCII form, so the pass must see
/// the material it spells — folding only after
/// decode left the introducer itself undecoded.
/// Allocation only when compatibility material is
/// present, so plain floods stay as they were.
fn fold_fullwidth_material(s: &str) -> std::borrow::Cow<'_, str> {
    // Styled-letter glyphs survive the fold: their
    // identity is a visual confusable (`🄣` for R,
    // `&#127344;` decoding to `🅰` before `quot`),
    // judged by skeleton / introducer grammar in
    // the pass, never by the letter block arithmetic
    // pins (Remy #2539). Introducer and separator
    // spellings still fold to the material they
    // spell.
    let fold = |c: char| {
        let folded = fold_fullwidth(c);
        if styled_letter_glyph(c) && folded.is_ascii_alphanumeric() {
            // A styled letter's identity is a visual
            // confusable, judged by skeleton, never by
            // the letter its block arithmetic pins.
            c
        } else {
            // Styled punctuation/grammar material
            // (`\u{2105}`/`\u{2106}` percent kin,
            // `\u{214b}` et, Remy #2554) folds to the
            // grammar material it spells, like every
            // other compatibility introducer: only a
            // styled *letter* survives the fold.
            folded
        }
    };
    if s.chars().any(|c| fold(c) != c) {
        std::borrow::Cow::Owned(s.chars().map(fold).collect())
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

/// Longest readable entity name at the head of
/// `tail`, in bytes (the legacy longest-prefix rule
/// over the entity vocabulary).
fn readable_entity_name_at(tail: &str) -> Option<usize> {
    // Fast path: entity names are ASCII letters; a
    // styled/symbol tail never scans the vocabulary
    // (styled-glyph floods stay linear and cheap).
    if !tail.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    NAMED_ENTITIES
        .iter()
        .map(|(name, _)| *name)
        .chain(LEGACY_SYMBOL_ENTITIES.iter().copied())
        .filter(|name| {
            tail.get(..name.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(name))
        })
        .map(|name| name.len())
        .max()
}

/// Encoded-decoration cluster spelled with an
/// introducer glyph the fold does not pin (Remy
/// #2539): an encoding-introducer glyph (`%`/`&`/
/// `\\`/`#`, including a percent-kin glyph folded
/// to `%` before its entity tail, `password%quot`,
/// Remy #2554) or any non-ASCII symbol/punctuation
/// glyph carrying the tail an ASCII introducer
/// carries — a known entity name (`password🙰quot`,
/// `password⁊quot`, `password#quot`), a styled
/// entity name, a numeric-entity tail with or
/// without its ampersand (`password﹟65378;quot`
/// folds to `password#65378;quot`, no `&` for the
/// numeric entity to decode through), a percent
/// hex pair (`password٪2e`), or a backslash escape
/// tail (`password★u002e`). Judgement is by the
/// cluster grammar, not by enumerating introducer
/// glyphs: whatever symbol carries an encoded tail
/// is an introducer, and a readable unknown tail
/// (`password🙰menu`, `fish⁊chips`) keeps the
/// segment class its `&` spelling keeps. Bounded
/// scans only, so symbol floods stay linear.
/// Encoded grammar tail at the head of `tail`, in
/// bytes consumed: a percent/backslash grammar
/// spelling (`x26`, `uFE60`, a digit-bearing hex
/// pair, a numeric-entity digit run closed by `;`
/// or an entity name) judged by its grammar
/// skeleton, not by ASCII spelling (Remy #2564).
/// Marker letters and hex digits fold before
/// parsing like every other grammar slot
/// (`x\u{2461}\u{2464}quot` is `x25quot`,
/// `\u{1d6a}26quot` is `x26quot`,
/// `x\u{1da0}\u{1d49}quot` is the styled-hex
/// spelling), so a styled carrier carrying a
/// styled tail decodes like the ASCII tail its
/// pinned kin carry. A wildcard marker/digit
/// whose identity judgement does not pin is
/// grammar material only where the tail shape
/// proves it — pinned digit material, or an
/// entity name/semicolon closing the cluster —
/// so a styled key or ordinary styled word
/// (`\u{1d3a}\u{1d31}\u{1e62}\u{1e62}…`,
/// `\u{1d4d}\u{1d49}\u{207f}\u{1d58}`) is core
/// material, never an encoded tail, and a
/// readable unknown tail keeps its segment class.
/// An entity name closing the cluster is consumed
/// with it, whatever spelling carries it.
fn grammar_tail_at(tail: &str) -> Option<usize> {
    // Optional entity-name/semicolon close after
    // the grammar run, consumed with the cluster.
    // The close must be readable: an all-wildcard
    // styled run spells an entity name of some
    // length by shape alone, and accepting it as
    // the close destroyed a styled key whose tail
    // glyphs closed the cluster that way.
    let close_len = |after: &str| -> usize {
        let semi = grammar_semicolon_at(after);
        if semi > 0 {
            return semi;
        }
        readable_entity_name_at(after).map_or(0, |name_len| {
            name_len + grammar_semicolon_at(&after[name_len..])
        })
    };
    let first = tail.chars().next()?;
    // Marker form: `x`/`u` spelled exact or styled,
    // then its hex run.
    let folded = grammar_fold_char(first);
    let exact_marker = folded.eq_ignore_ascii_case(&'x') || folded.eq_ignore_ascii_case(&'u');
    let wildcard_marker =
        !exact_marker && styled_letter_glyph(first) && !grammar_digit_material(first);
    if exact_marker || wildcard_marker {
        let after = &tail[first.len_utf8()..];
        let (digits, _) = grammar_hex_run(after, 8);
        let take = if exact_marker && folded.eq_ignore_ascii_case(&'u') {
            if digits.len() >= 8 && grammar_hex_value(&digits[..4]) == Some(0) {
                8
            } else {
                4
            }
        } else if wildcard_marker && digits.len() >= 4 {
            4
        } else {
            2
        };
        if digits.len() >= take {
            let used: usize = after.chars().take(take).map(char::len_utf8).sum();
            let consumed = first.len_utf8() + used;
            let close = close_len(&tail[consumed..]);
            let pinned = digits[..take].iter().all(|digit| digit.is_some());
            if pinned || close > 0 {
                return Some(consumed + close);
            }
        }
        if exact_marker {
            // An exact marker with no grammar run is
            // a word segment (`\u{2100}xray`), never
            // a hex pair starting at the marker.
            return None;
        }
    }
    // Digit-bearing hex pair (`2e`, `\u{2461}\u{2464}`):
    // pinned digit material is encoded material, a
    // letter pair is a word segment (`fish\u{2605}ab`
    // keeps its class).
    let (pair, used) = grammar_hex_run(tail, 2);
    if pair.len() == 2
        && pair.iter().all(|digit| digit.is_some())
        && tail
            .chars()
            .take(2)
            .any(|c| grammar_digit_value(c).is_some())
    {
        return Some(used + close_len(&tail[used..]));
    }
    // Numeric-entity digit run, digit glyphs by
    // category, closed by `;` or an entity name.
    let mut digit_len = 0usize;
    let mut digit_count = 0usize;
    for c in tail.chars() {
        if digit_count >= 16 || grammar_digit_value(c).is_none() {
            break;
        }
        digit_count += 1;
        digit_len += c.len_utf8();
    }
    if digit_len > 0 {
        let close = close_len(&tail[digit_len..]);
        if close > 0 {
            return Some(digit_len + close);
        }
    }
    None
}

fn introducer_cluster_at(rest: &str) -> Option<(char, usize)> {
    let glyph = rest.chars().next()?;
    if !styled_letter_glyph(glyph)
        && (glyph.is_alphanumeric() || glyph.is_whitespace() || glyph.is_control())
    {
        // Ordinary letter/digit material is core, not
        // an introducer; a styled glyph is judged by
        // its tail below even though its block
        // category is alphanumeric (`\u{1f170}quot`).
        return None;
    }
    if glyph.is_ascii() && !matches!(glyph, '%' | '&' | '\\' | '#') {
        // Ordinary ASCII joiner punctuation carrying
        // an entity-shaped word is a compound word
        // (`password-copy`), not encoded decoration;
        // only the encoding-introducer category
        // carries an encoded tail in ASCII.
        return None;
    }
    let tail = &rest[glyph.len_utf8()..];
    // Fast path: an encoded tail starts with a
    // letter, digit, or styled glyph; a symbol
    // flood (`★★★…`) never scans the vocabulary.
    if !tail
        .chars()
        .next()
        .is_some_and(|c| c.is_alphanumeric() || styled_letter_glyph(c) || grammar_digit_material(c))
    {
        return None;
    }
    let boundary = |consumed: usize| {
        let mut consumed = glyph.len_utf8() + consumed;
        if rest[consumed..].starts_with(';') {
            consumed += 1;
        }
        Some((' ', consumed))
    };
    // A styled-letter glyph is core material, not an
    // introducer (`🄟🄐🄢🄢…` is the key itself),
    // unless it carries a readable entity tail
    // (`&#127344;quot` decodes to `🅰quot`, the
    // enclosed glyph spelling the introducer).
    if styled_letter_glyph(glyph) {
        // Readable entity tail only: a styled
        // entity-name tail behind a styled glyph is
        // indistinguishable from the styled key
        // itself, whose wildcard skeleton spells an
        // entity name of some length by shape alone
        // (enclosed key + `\u{fe60}quot`); the
        // carrier spelling (`password\u{2100}` +
        // styled `quot`) arms by the key head before
        // the carrier in field judgement.
        if let Some(name_len) = readable_entity_name_at(tail) {
            return boundary(name_len);
        }
        // A styled glyph carrying an encoded tail is
        // an introducer cluster whatever glyph
        // carries it and whatever spelling carries
        // the tail (`password\u{2100}x26quot` like
        // `password\u{2105}x26quot`, Remy #2554;
        // styled marker/hex spellings
        // `password\u{2100}x\u{2461}\u{2464}quot` /
        // `password\u{2100}\u{1d6a}26quot`, Remy
        // #2564): judgement is by the tail grammar
        // skeleton in `grammar_tail_at`, not by
        // enumerating the percent-kin glyphs that
        // can carry it or the ASCII spelling of the
        // tail. A styled key/ordinary styled word is
        // core material, never an encoded tail, and
        // a readable unknown tail (`\u{2100}menu`)
        // keeps its segment class.
        if let Some(consumed) = grammar_tail_at(tail) {
            return boundary(consumed);
        }
        return None;
    }
    // Entity-name tail, readable or styled.
    if let Some(name_len) = readable_entity_name_at(tail).or_else(|| styled_entity_name_at(tail)) {
        return boundary(name_len);
    }
    // Numeric-entity tail: digit glyphs by category
    // (ASCII, styled, or script digit blocks) closed
    // by `;` or followed by a known entity name, the
    // ampersand optional.
    let digit_len: usize = tail
        .char_indices()
        .take_while(|(_, c)| grammar_digit_material(*c) || styled_letter_glyph(*c))
        .map(|(i, c)| i + c.len_utf8())
        .last()
        .unwrap_or(0);
    if digit_len > 0 {
        let after = &tail[digit_len..];
        if after.starts_with(';') {
            let mut consumed = glyph.len_utf8() + digit_len + 1;
            if let Some(name_len) = readable_entity_name_at(&rest[consumed..])
                .or_else(|| styled_entity_name_at(&rest[consumed..]))
            {
                consumed += name_len;
                if rest[consumed..].starts_with(';') {
                    consumed += 1;
                }
            }
            return Some((' ', consumed));
        }
        if let Some(name_len) =
            readable_entity_name_at(after).or_else(|| styled_entity_name_at(after))
        {
            return boundary(digit_len + name_len);
        }
        // A hash-digit tail closing the token is
        // badge decoration (`password#123`), never a
        // segment that expires the key.
        if glyph == '#' && after.is_empty() {
            return Some((' ', rest.len()));
        }
    }
    if glyph == '#' {
        return None;
    }
    // Percent/backslash grammar tail, judged by
    // skeleton like the styled carrier's
    // (`password\u{2605}x\u{2461}\u{2464}quot`
    // like `password\u{2100}x\u{2461}\u{2464}quot`):
    // a digit-bearing hex pair or marker form is
    // encoded material, a letter pair/word segment
    // (`fish\u{2605}ab`) keeps its class.
    if let Some(consumed) = grammar_tail_at(tail) {
        return boundary(consumed);
    }
    None
}

/// One decode pass over encoded spellings (percent
/// incl. layered, HTML numeric/named entities incl.
/// the legacy semicolon-less named form, backslash
/// escapes, introducer-glyph clusters) to the
/// material they spell. Each encoded run is
/// consumed whole, so a pass stays linear.
fn decode_encoded_pass(s: &str) -> String {
    let folded = fold_fullwidth_material(s);
    let mut out = String::with_capacity(folded.len());
    let mut rest = folded.as_ref();
    while let Some(c) = rest.chars().next() {
        if matches!(c, '%' | '&' | '\\') {
            if let Some((decoded, consumed)) =
                encoded_char_at(rest).or_else(|| legacy_named_entity_at(rest))
            {
                out.push(decoded);
                rest = &rest[consumed..];
                continue;
            }
        }
        if let Some((decoded, consumed)) = introducer_cluster_at(rest) {
            out.push(decoded);
            rest = &rest[consumed..];
            continue;
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// Decode encoded spellings to the material they
/// spell, for bare-key judgement: encoded decoration
/// around a key (`password%2e`, `password&period;`,
/// `&quot;password&quot;`, `password%20`) must judge
/// like the literal decoration (Remy #2529), and an
/// encoded letter inside the key (`pass%77ord`)
/// spells the key. Mixed-layer double encoding
/// (`password%26period;`, `password&amp;period;`,
/// `password&#37;2e`, `password%5cu002e`) decodes
/// only one layer per pass — the inner spelling is
/// itself encoded material — so decode to a bounded
/// fixpoint (Remy #2530): each pass is linear and
/// the layer cap bounds total work, whatever the
/// nesting depth. Past the cap, any still-encoded
/// cluster is decoration material and collapses to
/// a boundary, fail-closed: a key beside it still
/// arms, and no layer count can shield the sibling.
/// Compatibility introducers fold before/within each
/// pass (Remy #2534, #2536), including a
/// compatibility spelling an earlier layer decoded
/// to, whatever spelling decoded to it:
/// `password%EF%BC%86quot` spells `password＆quot`,
/// `password%EF%B9%A0quot` / `password\ufe60quot` /
/// `password&#65120;quot` spell `password﹠quot`,
/// and a decimal entity spelling a halfwidth
/// bracket (`password&#65378;quot`, also with a
/// fullwidth hash `password&＃65378;quot`) folds to
/// the boundary it spells — each must then decode
/// or bound like its ASCII spelling, in the one
/// shared judgement every sink goes through.
fn decode_encoded_material(s: &str) -> String {
    const MAX_DECODE_LAYERS: usize = 32;
    // Fold first: a compatibility-only spelling
    // (`password＆quot`, `password﹠quot`) carries no
    // ASCII introducer for the early exit to see.
    let mut current = fold_fullwidth_material(s).into_owned();
    for _ in 0..MAX_DECODE_LAYERS {
        // Early exit only when no encoded material
        // can remain: an introducer-glyph cluster
        // (`password#65378;quot`, `password🙰quot`
        // before its fold) carries no ASCII
        // introducer for the old exit to see
        // (Remy #2539).
        if current.is_ascii() && !current.contains(['%', '&', '\\', '#']) {
            return current;
        }
        // Fold the pass result before the next pass
        // judges it: a layer may decode to a
        // compatibility introducer or boundary
        // (`%EF%BC%86` spells `＆`, `&#65120;` spells
        // `﹠`, `&#65378;` spells `｢`), and that
        // material is still encoded material for the
        // next pass.
        let next = fold_fullwidth_material(&decode_encoded_pass(&current)).into_owned();
        if next == current {
            return current;
        }
        current = next;
    }
    // Layer cap reached with material still decoding:
    // collapse each remaining encoded cluster (an
    // encoded run plus any entity-tail fragments it
    // was spelling, `&amp;amp;…period;`) to one
    // boundary space. One linear scan. Fold first: the
    // last pass may have decoded to a fullwidth
    // introducer the ASCII scan would miss.
    let current = fold_fullwidth_material(&current).into_owned();
    let mut out = String::with_capacity(current.len());
    let mut rest = current.as_str();
    while let Some(c) = rest.chars().next() {
        if (matches!(c, '%' | '&' | '\\')
            && encoded_char_at(rest)
                .or_else(|| legacy_named_entity_at(rest))
                .is_some())
            || introducer_cluster_at(rest).is_some()
        {
            // Skip the whole cluster: encoded runs and
            // `name;` tail fragments in any mixture.
            loop {
                if let Some((_, consumed)) = encoded_char_at(rest)
                    .or_else(|| legacy_named_entity_at(rest))
                    .or_else(|| introducer_cluster_at(rest))
                {
                    rest = &rest[consumed..];
                    continue;
                }
                let tail = rest
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric())
                    .count();
                if tail > 0 && rest[tail..].starts_with(';') {
                    rest = &rest[tail + 1..];
                    continue;
                }
                break;
            }
            out.push(' ');
            continue;
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

fn bare_key_word(token: &str) -> String {
    // Generative decoration trim (Remy #2528): sentence
    // punctuation or any other non-alphanumeric material
    // around the key token (`password.`, `.password`,
    // `my password!`, badge/quote/bracket spellings) is
    // decoration, never a disarming segment. Internal
    // joins keep their class (`password-rotation` is a
    // topic, `api_key` keeps its underscore). Format/
    // control splices (`pass\u{200b}word`) drop first.
    // Encoded decoration decodes first (Remy #2529).
    // Every compound/segment joiner spells the one
    // join (Remy #2554): hyphen/low-line/dot already
    // did (`api-key` is `api_key`), and the rest of
    // the joiner category joins alike (`pass+word`,
    // `pass~word`, `pass|word`, `pass:word`,
    // `pass/word`, `pass\\word`, `pass;word` are
    // `pass_word`, whose joined spelling is the key),
    // judged by the joined spelling they spell, not
    // by enumerating joiner glyphs. The joined-topic
    // exception keeps its class only where the joined
    // spelling is a non-key (`password-rotation`,
    // `password/menu`, `colleague+menu` core to
    // non-keys), while a key segment after a join
    // arms (`a/password`, `menu/password`) and a
    // trailing joiner never empties the core
    // (`password/`). Assignment/userinfo/quote
    // grammar (`=`, `@`, quotes) joins alike in the
    // core spelling (Remy #2564): `pass@word`,
    // `pass'word`, `to=ken` spell the key across
    // the join like `pass+word`, while the key head
    // before that grammar (`password@menu`,
    // `password'menu`) arms in `bare_key_field`
    // like the assignment head — userinfo/quote
    // grammar keeping its own judgement in its own
    // sinks cannot mean no judgement in the
    // field/list/struct sinks, and a benign head
    // (`colleague@menu`) cores to a non-key.
    // Styled-letter spellings judge by skeleton
    // (Remy #2539): a modifier/small-capital key
    // (`ᵖᵃˢˢʷᵒʳᵈ`, `ᴘᴀssᴡᴏʀᴅ`) cores to a
    // wildcard skeleton matching the key it spells,
    // like the supplement fold's wildcard letters,
    // instead of expiring on the next styled block
    // the identity fold does not enumerate.
    let decoded = decode_encoded_material(token);
    // Combining/enclosing/variation-selector marks
    // spliced into the key are letter decoration /
    // badge material, never a lengthening segment
    // (`passwo\u{301}rd`, `p\u{20dd}assword`,
    // Remy #2542): they drop like the supplement
    // fold drops combining marks, so the field
    // judgement agrees with display.
    let folded: String = decoded
        .chars()
        .filter(|c| {
            !combining_mark_char(*c) && !enclosing_mark_char(*c) && !variation_selector_char(*c)
        })
        .map(skeleton_char)
        .filter(|c| !is_format_spoof(*c))
        .map(|c| {
            if c.is_alphanumeric() || c == '_' || c == SKELETON_WILDCARD {
                c
            } else {
                // Control material is separator/joiner
                // material (`password\u{1}menu`,
                // Remy #2570), never a splice that
                // glues head and tail into a non-key:
                // it spells the one join like every
                // other separator category, while
                // format splices above still drop.
                '_'
            }
        })
        .collect();
    // A leading join is joiner multiplicity, never
    // a shield (Remy #2570): `/password/menu`,
    // `-password-menu`, `@password@menu` core with
    // one leading join marker retained, so the key
    // segment after the leading join judges like a
    // mid-join segment, while the undecorated topic
    // spelling (`password/menu`) keeps its class.
    // Trailing decoration still trims
    // (`password/` is the key).
    let leading_join = folded.starts_with('_');
    let core = folded
        .trim_matches(|c: char| !c.is_alphanumeric() && c != SKELETON_WILDCARD)
        .to_ascii_lowercase();
    if leading_join && !core.is_empty() {
        format!("_{core}")
    } else {
        core
    }
}

/// A bare key spelled across an `@` join or heading
/// `@` grammar (`pass@word`, `password@menu`,
/// `mypassword@menu`, `@password@menu`): the first
/// `@` segment is the key head/joined spelling,
/// with no assignment grammar of its own inside it.
/// A value segment buried before the `@`
/// (`alice?hunter2secret@host`) is userinfo
/// material for mount-source redaction, never a
/// key token awaiting its value.
fn at_key_token(token: &str) -> bool {
    let Some(segment) = token.split('@').find(|segment| !segment.is_empty()) else {
        return false;
    };
    let segment = segment.trim_matches(|c: char| !c.is_alphanumeric());
    !segment.is_empty()
        && !segment.chars().any(|c| {
            matches!(
                c,
                '=' | ':'
                    | ';'
                    | ','
                    | '\''
                    | '"'
                    | '`'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '<'
                    | '>'
                    | '!'
                    | '?'
            ) || c.is_control()
                || (!c.is_ascii()
                    && !c.is_alphanumeric()
                    && !hyphen_joiner_char(c)
                    && !low_line_joiner_char(c))
        })
        && bare_key_field_token(segment)
        || {
            // Joined spelling across the `@` join
            // (`to@ken`, `pass@word`, `api@key`,
            // `db@pass@word`): the joined spelling is
            // the key, with no assignment grammar of
            // its own inside it.
            let joined: String = token.split('@').collect();
            let joined = joined.trim_matches(|c: char| !c.is_alphanumeric());
            !joined.is_empty()
                && !joined.chars().any(|c| {
                    matches!(
                        c,
                        '=' | ':'
                            | ';'
                            | ','
                            | '\''
                            | '"'
                            | '`'
                            | '('
                            | ')'
                            | '['
                            | ']'
                            | '{'
                            | '}'
                            | '<'
                            | '>'
                            | '!'
                            | '?'
                    ) || c.is_control()
                        || (!c.is_ascii()
                            && !c.is_alphanumeric()
                            && !hyphen_joiner_char(c)
                            && !low_line_joiner_char(c))
                })
                && bare_key_field_token(joined)
        }
}

/// Diskmgr domain pass over one whitespace-delimited token:
/// mount source / options / path shapes the generic engine
/// does not own (userinfo authority, comma option lists,
/// path segments).
fn domain_redact_token(token: &str) -> String {
    if known_safe_option(token.trim_end_matches([',', ';'])) {
        return token.to_string();
    }
    if token.contains("[redacted]") {
        // Already judged; only a glued credential tail after
        // the marker (`password=[redacted]hunter2`) re-judges.
        let after = token.rsplit("[redacted]").next().unwrap_or("");
        let tail = after.trim_matches(|c| {
            matches!(
                c,
                '"' | '\'' | ')' | ']' | '}' | ',' | ';' | '.' | ':' | '='
            )
        });
        if tail.is_empty()
            || fragment_terminates_at_host(token)
            || after.split(',').any(|frag| known_safe_option(frag.trim()))
            || !credential_shaped_value(tail)
        {
            return token.to_string();
        }
        return redact_engine(token);
    }
    if token.contains(',') {
        redact_mount_options(token)
    } else if token.contains('@') && !token.contains(['=', ':', '/']) && at_key_token(token) {
        // A bare key spelled across an `@` join or
        // heading `@` grammar (`pass@word`,
        // `password@menu`, Remy #2564) is a key token
        // awaiting its value, not userinfo: mount
        // source redaction erased the joined key
        // (`[redacted]@word`) and the plain value
        // after it stood in display while the field
        // judgement armed. Leave it to the generic
        // bare-pair judgement, like `pass+word`.
        token.to_string()
    } else if token.contains("://") || token.starts_with("//") || token.contains('@') {
        redact_mount_source(token)
    } else if token.starts_with('/') {
        redact_path_secrets(token)
    } else if let Some(redacted) = redact_buried_separator(token) {
        redacted
    } else if let Some(redacted) = redact_kv_token(token).or_else(|| redact_encoded_kv(token)) {
        redacted
    } else if let Some((cut, _colon)) = generic_sep_credential(token) {
        // Generic userinfo/label separator with a credential
        // value (`alice:SECRET`): keep the label, redact the
        // value; innocent label values (`state:ready`) stand
        // because the value is not credential-shaped.
        format!("{}[redacted]", &token[..cut])
    } else {
        token.to_string()
    }
}

fn domain_redact_pass(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let ws_len = rest.len() - rest.trim_start().len();
        out.push_str(&rest[..ws_len]);
        rest = &rest[ws_len..];
        if rest.is_empty() {
            break;
        }
        let tok_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        out.push_str(&domain_redact_token(&rest[..tok_len]));
        rest = &rest[tok_len..];
    }
    out
}

/// Plain prose token: alpha words (hyphen/underscore/dot
/// joined), device names, numbers, times/dates, validated
/// mount options, innocent paths/URLs. A run of four or
/// more plain tokens is prose (`duplicate mapper name
/// vg-home claimed by multiple devices`) and stands whole:
/// the generic label judgement that redacts
/// `colleague hunterx` must not eat diskmgr warnings and
/// error prose. Short plain runs still go through the
/// generic engine, so generic-label and badge shapes judge.
fn plain_prose_token(token: &str) -> bool {
    let t = token.trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '.' | '!' | '?'
        )
    });
    if t.is_empty() {
        return false;
    }
    if time_or_date_token(token) || known_safe_option(t) || innocent_url_token(token) {
        return true;
    }
    if token.starts_with('/') && !token.starts_with("//") {
        // Innocent absolute path, including octal/udev escape
        // spellings (`/mnt/\057etc`, `USB\x20Stick`): no
        // secret segment, domain pass leaves it unchanged.
        return !token.contains(['@', ':', '=', '%', ';', '?', '&', '#', '|', ','])
            && redact_path_secrets(token) == token
            && !token.split('/').any(|seg| {
                secret_segment(seg)
                    || (credential_shaped_value(seg)
                        && !is_udev_escape_value(seg.trim_start_matches('\\'))
                        && !(seg.len() >= 4
                            && seg.starts_with('\\')
                            && seg[1..4].bytes().all(|b| b.is_ascii_digit())))
            });
    }
    if bare_secret_key(t) || secret_segment(t) {
        return false;
    }
    let alpha_word = t
        .chars()
        .all(|c| c.is_alphabetic() || matches!(c, '-' | '_' | '.' | '\''))
        && t.chars().any(|c| c.is_alphabetic());
    if alpha_word {
        return true;
    }
    // Device / short identifier (`sdb1`, `nvme0n1p3`, `dm-0`).
    t.len() <= 16
        && t.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        && !credential_shaped_value(t)
}

/// Function words: sentence structure material, never a
/// generic label or value by themselves.
const FUNCTION_WORDS: &[&str] = &[
    "the", "a", "an", "and", "or", "but", "of", "to", "for", "with", "without", "by", "at", "on",
    "in", "from", "into", "over", "under", "after", "before", "during", "per", "via", "is", "are",
    "was", "were", "be", "been", "being", "not", "no", "if", "when", "while", "this", "that",
    "these", "those", "it", "its", "as", "than", "then", "so", "such", "only", "also", "more",
    "most", "other", "another", "same", "all", "any", "each", "every", "none", "some", "many",
    "much", "very", "just", "now", "my", "your", "our", "their", "his", "her", "since", "again",
    "still", "already", "yet", "once", "here", "there", "where",
];

/// Ordinary English / diskmgr-domain vocabulary. A plain
/// value in this vocabulary stands by value judgement
/// (the documented prose-value class: `colleague menu`);
/// a plain value outside it (`hunterx`, `plainsecret`)
/// is credential material in generic-label position,
/// whatever filler surrounds the pair. Missing a benign
/// word over-redacts (fail closed); it never leaks.
const ORDINARY_WORDS: &[&str] = &[
    "colleague",
    "duplicate",
    "mapper",
    "multiple",
    "device",
    "devices",
    "execution",
    "require",
    "requires",
    "required",
    "expected",
    "identity",
    "capture",
    "captured",
    "confirmation",
    "confirm",
    "confirmed",
    "time",
    "today",
    "ready",
    "state",
    "shared",
    "claim",
    "claimed",
    "claims",
    "warning",
    "warnings",
    "error",
    "errors",
    "failed",
    "failure",
    "unknown",
    "known",
    "available",
    "missing",
    "invalid",
    "valid",
    "volume",
    "volumes",
    "disk",
    "disks",
    "partition",
    "partitions",
    "mount",
    "mounts",
    "mounted",
    "unmounted",
    "filesystem",
    "file",
    "files",
    "system",
    "drive",
    "drives",
    "label",
    "labels",
    "uuid",
    "serial",
    "model",
    "vendor",
    "health",
    "status",
    "free",
    "used",
    "total",
    "size",
    "space",
    "name",
    "names",
    "home",
    "root",
    "data",
    "backup",
    "media",
    "user",
    "users",
    "admin",
    "public",
    "private",
    "local",
    "remote",
    "host",
    "server",
    "client",
    "network",
    "share",
    "photo",
    "photos",
    "document",
    "documents",
    "download",
    "downloads",
    "music",
    "video",
    "videos",
    "picture",
    "pictures",
    "passport",
    "auto",
    "manual",
    "automatic",
    "default",
    "custom",
    "internal",
    "external",
    "primary",
    "secondary",
    "active",
    "inactive",
    "enabled",
    "disabled",
    "locked",
    "unlocked",
    "present",
    "absent",
    "complete",
    "completed",
    "pending",
    "progress",
    "incomplete",
    "truncated",
    "overflow",
    "excess",
    "further",
    "listed",
    "trusted",
    "trust",
    "canonical",
    "non",
    "zero",
    "one",
    "two",
    "three",
    "first",
    "last",
    "new",
    "old",
    "open",
    "closed",
    "read",
    "write",
    "writable",
    "readonly",
    "removable",
    "fixed",
    "physical",
    "virtual",
    "loop",
    "measured",
    "unmeasured",
    "reported",
    "detected",
    "found",
    "seen",
    "given",
    "taken",
    "made",
    "done",
    "left",
    "right",
    "check",
    "checked",
    "test",
    "tests",
    "result",
    "results",
    "value",
    "values",
    "key",
    "keys",
    "code",
    "codes",
    "type",
    "types",
    "mode",
    "modes",
    "list",
    "info",
    "help",
    "guide",
    "docs",
    "history",
    "log",
    "logs",
    "restore",
    "snapshot",
    "snapshots",
    "point",
    "points",
    "provider",
    "service",
    "services",
    "account",
    "login",
    "auth",
    "security",
    "privacy",
    "settings",
    "config",
    "configuration",
    "management",
    "support",
    "center",
    "centre",
    "page",
    "pages",
    "form",
    "field",
    "fields",
    "input",
    "prompt",
    "dialog",
    "window",
    "screen",
    "view",
    "display",
    "text",
    "title",
    "description",
    "detail",
    "details",
    "summary",
    "note",
    "notes",
    "comment",
    "comments",
    "message",
    "messages",
    "alert",
    "notice",
    "event",
    "events",
    "record",
    "records",
    "metadata",
    "hash",
    "digest",
    "signature",
    "certificate",
    "cert",
    "keyring",
    "report",
    "reports",
    "findings",
    "received",
    "expired",
    "expiry",
    "expiration",
    "age",
    "strength",
    "ring",
    "reset",
    "recovery",
    "audit",
    "hygiene",
    "rotation",
    "business",
    "solution",
    "policy",
    "update",
    "change",
    "manager",
    "entry",
    "education",
    "dir",
    "path",
    "id",
    "sample",
    "demo",
    "dark",
    "light",
    "glass",
    "startup",
    "boot",
    "efi",
    "esp",
    "swap",
    "ext",
    "btrfs",
    "xfs",
    "vfat",
    "exfat",
    "ntfs",
    "fat",
    "cifs",
    "smb",
    "nfs",
    "tmpfs",
    "overlay",
    "proc",
    "sys",
    "dev",
    "run",
    "var",
    "etc",
    "usr",
    "opt",
    "srv",
    "mnt",
    "sdb",
    "sda",
    "nvme",
    "mmcblk",
    "ram",
    "zram",
    "dm",
    "md",
    "vg",
    "lv",
    "sunshine",
    "purple",
    "orange",
    "banana",
    "monkey",
    "turkey",
    "donkey",
    "hockey",
    "author",
    "garden",
    "winter",
    "summer",
    "spring",
    "autumn",
    "morning",
    "evening",
    "night",
    "daily",
    "weekly",
    "monthly",
    "yearly",
    "hourly",
    "menu",
    "paris",
    "london",
    "berlin",
    "tokyo",
    "sydney",
    "toronto",
    "madrid",
    "rome",
    "microsoft",
    "basic",
    "macintosh",
    "hd",
    "stale",
    "again",
    "refuse",
    "refusing",
    "attribute",
    "attributed",
    "changed",
    "target",
    "parent",
    "act",
    "action",
    "since",
    "refresh",
    "bootcamp",
    "layout",
    "points",
    "size",
    "state",
    "camp",
    "re",
    "efi",
    "system",
    "confirm",
    "disappeared",
    "appeared",
];

fn ordinary_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    if FUNCTION_WORDS.contains(&lower.as_str())
        || ORDINARY_WORDS.contains(&lower.as_str())
        || PROSE_WORDS.contains(&lower.as_str())
    {
        return true;
    }
    for suffix in ["ies", "ied", "ing", "ed", "es", "er", "est", "ly", "s"] {
        if let Some(stem) = lower.strip_suffix(suffix) {
            let stem = if suffix == "ies" || suffix == "ied" {
                format!("{stem}y")
            } else {
                stem.to_string()
            };
            let stem_e = format!("{stem}e");
            if FUNCTION_WORDS.contains(&stem.as_str())
                || ORDINARY_WORDS.contains(&stem.as_str())
                || PROSE_WORDS.contains(&stem.as_str())
                || ORDINARY_WORDS.contains(&stem_e.as_str())
                || PROSE_WORDS.contains(&stem_e.as_str())
            {
                return true;
            }
        }
    }
    if lower.len() >= 5
        && lower.chars().all(|c| c.is_ascii_alphabetic())
        && lower
            .chars()
            .any(|c| matches!(c, 'a' | 'e' | 'i' | 'o' | 'u'))
        && !lower.ends_with(['x', 'q', 'z', 'j'])
        && !secret_segment(&lower)
        && !lower.contains("secret")
        && !lower.contains("password")
        && !lower.contains("token")
        && [
            "tion", "sion", "ness", "ment", "ity", "ies", "ied", "ing", "able", "ible", "ful",
            "less", "ous", "ive", "ical", "ally", "ance", "ence", "ant", "ent", "ary", "ery",
            "ory", "age", "ure", "ate", "ite", "ose", "ese", "ism", "ist", "ium", "eum", "ia",
            "io",
        ]
        .iter()
        .any(|suf| lower.ends_with(suf))
    {
        return true;
    }
    false
}

fn ordinary_prose_token(token: &str) -> bool {
    let t = token.trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '.' | '!' | '?'
        )
    });
    if t.is_empty() {
        return false;
    }
    if time_or_date_token(token)
        || known_safe_option(t)
        || innocent_url_token(token)
        || innocent_path_token(token)
        || innocent_label_value_token(token)
    {
        return true;
    }
    if t.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    let segments: Vec<&str> = t
        .split(['-', '_', '.'])
        .filter(|seg| !seg.is_empty())
        .collect();
    !segments.is_empty()
        && segments.iter().all(|seg| {
            ordinary_segment(seg)
                || (seg.len() <= 8
                    && seg.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                    && seg.chars().all(|c| c.is_ascii_alphanumeric())
                    && seg.chars().any(|c| c.is_ascii_digit())
                    && !credential_shaped_value(seg))
        })
}

fn function_word_token(token: &str) -> bool {
    let t = token
        .trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';' | '.' | '!' | '?'))
        .to_ascii_lowercase();
    FUNCTION_WORDS.contains(&t.as_str())
}

fn verb_form_token(token: &str) -> bool {
    let t = token
        .trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';' | '.' | '!' | '?'))
        .to_ascii_lowercase();
    if matches!(
        t.as_str(),
        "is" | "are"
            | "was"
            | "were"
            | "has"
            | "have"
            | "does"
            | "requires"
            | "require"
            | "claimed"
            | "captured"
            | "mounted"
            | "unmounted"
            | "detected"
            | "reported"
            | "found"
            | "seen"
            | "given"
            | "taken"
            | "made"
            | "done"
            | "failed"
            | "checked"
    ) {
        return true;
    }
    for suffix in ["ing", "ed"] {
        if let Some(stem) = t.strip_suffix(suffix) {
            if stem.len() >= 3 && (ordinary_segment(stem) || ordinary_segment(&format!("{stem}e")))
            {
                return true;
            }
        }
    }
    false
}

/// A plain run is shielded prose only when it is an
/// ordinary sentence: at least four tokens, every token
/// ordinary prose material, with function-word and
/// verb-form structure (`duplicate mapper name vg-home
/// claimed by multiple devices`). Mere length never
/// shields: filler around a generic label+value
/// (`colleague hunterx today menu`, filler before or
/// after) contains non-ordinary credential material and
/// no sentence structure, so the generic engine judges
/// the pair whatever filler surrounds it. A fully
/// ordinary sentence camouflaging a prose-word value is
/// the documented sentence-camouflage chief-call class.
fn prose_sentence_run(tokens: &[&str]) -> bool {
    tokens.len() >= 4
        && tokens.iter().all(|tok| ordinary_prose_token(tok))
        && tokens.iter().any(|tok| function_word_token(tok))
        && tokens.iter().any(|tok| verb_form_token(tok))
}

/// Metadata label-value vocabulary: category / status /
/// theme / filesystem words a `label:value` pair carries
/// innocently (`Data:Photos`, `state:ready`, `theme:dark`).
/// Capitalisation is not ordinary-value judgement
/// (Remy #2525): `colleague:Hunter` / `colleague:Sunshine`
/// / `host:Abcdef` are plain credential values like their
/// lowercase spaced/equals spellings, while a metadata
/// value (`colleague:Photos`) stands by vocabulary, not
/// by case. A benign unlisted value over-redacts (fail
/// closed); it never leaks.
const LABEL_VALUE_WORDS: &[&str] = &[
    "photo",
    "photos",
    "picture",
    "pictures",
    "document",
    "documents",
    "music",
    "video",
    "videos",
    "download",
    "downloads",
    "media",
    "data",
    "backup",
    "home",
    "root",
    "public",
    "private",
    "local",
    "remote",
    "shared",
    "ready",
    "open",
    "closed",
    "dark",
    "light",
    "glass",
    "test",
    "demo",
    "sample",
    "true",
    "false",
    "yes",
    "no",
    "on",
    "off",
    "enabled",
    "disabled",
    "available",
    "missing",
    "unknown",
    "known",
    "valid",
    "invalid",
    "free",
    "used",
    "total",
    "readonly",
    "writable",
    "removable",
    "fixed",
    "virtual",
    "physical",
    "loop",
    "state",
    "status",
    "health",
    "volume",
    "disk",
    "partition",
    "mount",
    "system",
    "file",
    "files",
    "drive",
    "label",
    "name",
    "type",
    "mode",
    "ext2",
    "ext3",
    "ext4",
    "xfs",
    "btrfs",
    "vfat",
    "exfat",
    "ntfs",
    "fat",
    "cifs",
    "smb",
    "nfs",
    "tmpfs",
    "overlay",
    "proc",
    "sysfs",
    "devtmpfs",
    "squashfs",
    "iso9660",
    "udf",
    "f2fs",
    "apfs",
    "hfsplus",
    "boot",
    "efi",
    "esp",
    "swap",
    "recovery",
    "snapshot",
    "snapshots",
    "archive",
    "library",
    "desktop",
    "server",
    "client",
    "network",
    "share",
    "user",
    "users",
    "admin",
    "guest",
    "primary",
    "secondary",
    "internal",
    "external",
    "portable",
    "passport",
    "basic",
    "microsoft",
    "macintosh",
    "windows",
    "linux",
    "apple",
    "ubuntu",
    "debian",
    "fedora",
];

fn label_value_ordinary(v: &str) -> bool {
    let v = v.trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '.' | '!' | '?'
        )
    });
    if v.is_empty() {
        return false;
    }
    if v.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    v.split(['-', '_', '.'])
        .filter(|seg| !seg.is_empty())
        .all(|seg| {
            seg.chars().all(|c| c.is_ascii_alphanumeric())
                && (LABEL_VALUE_WORDS.contains(&seg.to_ascii_lowercase().as_str())
                    || function_word_token(seg)
                    || seg.chars().all(|c| c.is_ascii_digit())
                    || (seg.len() <= 3
                        && seg.chars().all(|c| c.is_ascii_lowercase())
                        && !generic_credential_value(seg)))
        })
}

/// Innocent `label:value`: plain key and a metadata
/// vocabulary value (see [`LABEL_VALUE_WORDS`]), numeric,
/// or short non-credential segment. A plain value outside
/// that vocabulary (`colleague:plainsecret`,
/// `colleague:Hunter`, `colleague:Sunshine`) is credential
/// material whatever its case; `Data:Photos` /
/// `colleague:Photos` / `state:ready` / `shared:1` stand.
fn innocent_label_value_token(tok: &str) -> bool {
    let Some((k, v)) = tok.split_once(':') else {
        return false;
    };
    if k.is_empty()
        || !k
            .chars()
            .all(|c| c.is_alphabetic() || matches!(c, '-' | '_'))
        || secret_segment(k)
        || v.is_empty()
        || credential_shaped_value(v)
        || v.contains(['/', '@', '=', '%', '&', '?', '#', '|', ','])
    {
        return false;
    }
    label_value_ordinary(v)
}

/// Plain assignment judgement (Remy #2525): a plain
/// `label:value` / `label=value` whose value is outside
/// metadata vocabulary is a generic label + plain
/// credential value, judged like the spaced spelling
/// (`colleague:Hunter`, `host:Abcdef`,
/// `colleague=Sunshine`). The supplement's exact-metadata
/// exemption (`host:`) must not shield it in diskmgr.
/// Returns the token with its value redacted, preserving
/// label, separator and trailing punctuation.
fn plain_assignment_redacted(tok: &str) -> Option<String> {
    if known_safe_option(tok.trim_end_matches([',', ';']))
        || time_or_date_token(tok)
        || tok.contains("[redacted]")
    {
        return None;
    }
    let (idx, sep) = tok.char_indices().find(|(_, c)| matches!(c, ':' | '='))?;
    let (k, rest) = tok.split_at(idx);
    let v = &rest[sep.len_utf8()..];
    if k.is_empty()
        || k.len() > 64
        || !k
            .chars()
            .all(|c| c.is_alphabetic() || matches!(c, '-' | '_'))
        || v.is_empty()
        || v.contains(['/', '@', '%', '&', '?', '#', '|', ',', ':', '='])
    {
        return None;
    }
    let core = v.trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '.' | '!' | '?'
        )
    });
    if core.is_empty()
        || !core
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        || label_value_ordinary(core)
        || !generic_credential_value(core)
    {
        return None;
    }
    let trail_len = v.len()
        - v.trim_end_matches(|c| {
            matches!(
                c,
                '"' | '\'' | ')' | ']' | '}' | ',' | ';' | '.' | '!' | '?'
            )
        })
        .len();
    let trail = &v[v.len() - trail_len..];
    let lead_len = v.len() - v.trim_start_matches(['"', '\'', '(', '[', '{']).len();
    let lead = &v[..lead_len];
    Some(format!("{k}{sep}{lead}[redacted]{trail}"))
}

/// Plain generic pair judgement (Remy #2523): an adjacent
/// plain label + non-ordinary plain credential value
/// (`colleague hunterx`, `colleague hunter`) judges
/// whatever filler surrounds it. The supplement engine
/// alone disarms when an ordinary follower follows the
/// value (`colleague hunterx today menu` stood), and a
/// length shield disarmed it before that. Ordinary
/// values (`menu`, `mapper`, `today`) stand by value
/// judgement; sentence-shielded runs are exempt at the
/// call site.
fn plain_pair_value(label: &str, value: &str) -> bool {
    let label_core = label.trim_matches(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '_'));
    let value_core = value.trim_matches(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '_'));
    label_core.len() >= 2
        && label_core
            .chars()
            .all(|c| c.is_alphabetic() || matches!(c, '-' | '_'))
        && !function_word_token(label_core)
        && !bare_secret_key(label_core)
        && !bare_secret_key(value_core)
        && value_core
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        && generic_credential_value(value_core)
        && !ordinary_prose_token(value)
        // Device identifier value (`target "nvme0n1p3"`):
        // letters/digits alternating to a trailing digit
        // is a device name, not a plain secret value.
        && !(value_core.len() >= 5
            && value_core.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && value_core.chars().last().is_some_and(|c| c.is_ascii_digit())
            && value_core.chars().all(|c| c.is_ascii_alphanumeric())
            && value_core.chars().filter(|c| c.is_ascii_digit()).count() >= 2)
}

/// Device identifier token (`nvme0n1p3`, `sdb1`, `disk0s2`,
/// `dm-1`), quoted or bare: identity material in domain
/// context, not a generic plain secret value.
fn device_identifier_token(token: &str) -> bool {
    let t = token.trim_matches(|c| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '.' | '!'
        )
    });
    t.len() >= 3
        && t.len() <= 32
        && t.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && t.chars().last().is_some_and(|c| c.is_ascii_digit())
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        && t.chars().any(|c| c.is_ascii_digit())
        && !secret_segment(t)
}

/// Split into (whitespace, token) pieces preserving layout.
fn ws_pieces(text: &str) -> Vec<(String, String)> {
    let mut pieces = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let ws_len = rest.len() - rest.trim_start().len();
        let ws = rest[..ws_len].to_string();
        rest = &rest[ws_len..];
        if rest.is_empty() {
            pieces.push((ws, String::new()));
            break;
        }
        let tok_len = rest.find(char::is_whitespace).unwrap_or(rest.len());
        pieces.push((ws, rest[..tok_len].to_string()));
        rest = &rest[tok_len..];
    }
    pieces
}

/// Generic engine over secret-context chunks only: ordinary-
/// sentence prose runs and innocent path/URL/time
/// tokens stand; everything else (secret keys, separators,
/// badge/entity/encoded material, credential shapes, short
/// plain runs) is judged by the foundation + supplement.
fn generic_chunk_pass(text: &str) -> String {
    let pieces = ws_pieces(text);
    let plain: Vec<bool> = pieces
        .iter()
        .map(|(_, tok)| !tok.is_empty() && plain_prose_token(tok))
        .collect();
    // Mark ordinary-sentence plain runs as shielded prose.
    // Length alone never shields (Remy #2523): filler
    // around a generic label+value is judged.
    let mut shield = vec![false; pieces.len()];
    let mut i = 0;
    while i < pieces.len() {
        if plain[i] {
            let mut j = i;
            while j < pieces.len() && plain[j] {
                j += 1;
            }
            let run: Vec<&str> = pieces[i..j].iter().map(|(_, t)| t.as_str()).collect();
            if prose_sentence_run(&run) {
                shield[i..j].fill(true);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    // Plain pair values judge regardless of filler:
    // replace the value token and shield the replacement
    // from chunk re-judgement. Sentence-shielded runs
    // are exempt (ordinary sentence prose stands).
    let mut pair_redacted = vec![false; pieces.len()];
    // Plain assignment values judge like spaced pairs
    // (Remy #2525 capitalised colon value).
    let mut assignment_redacted: Vec<Option<String>> = vec![None; pieces.len()];
    for (idx, (_, tok)) in pieces.iter().enumerate() {
        if !shield[idx] {
            if let Some(redacted) = plain_assignment_redacted(tok) {
                assignment_redacted[idx] = Some(redacted);
                shield[idx] = true;
            }
        }
    }
    for idx in 1..pieces.len() {
        // Bare-key pair (Remy #2528): a punctuated bare key
        // (`password.`, `.password`, `my password!`) arms
        // its plain value like the unpunctuated spelling;
        // ordinary/function values (`password rotation`,
        // `password is ...`) stand by value judgement.
        // Field judgement, not single-token: a key token
        // whose decoration decodes to a boundary
        // (`password#65378;quot`, `my%20password`) arms
        // in display exactly as in list/struct sinks
        // (Remy #2539).
        // A kv token already carrying its value
        // (`password="SECRETone" retry`) does not arm
        // the next token as a second value in display;
        // the supplement/tail passes own continuation
        // fragments. A scheme value still awaits its
        // credential (`Authorization: Bearer ...`).
        // List/struct field judgement keeps the kv
        // arming (`password=quot` + plain sibling).
        let prev = &pieces[idx - 1].1;
        let prev_kv_valued = prev.rsplit(['=', ':']).next().is_some_and(|value| {
            prev.contains(['=', ':'])
                && !value
                    .trim_matches(|c: char| !c.is_alphanumeric())
                    .is_empty()
                && !matches!(
                    value
                        .trim_matches(|c: char| !c.is_alphanumeric())
                        .to_ascii_lowercase()
                        .as_str(),
                    "bearer" | "basic" | "digest" | "negotiate" | "ntlm"
                )
        });
        let bare_pair = bare_key_field(prev)
            && !prev_kv_valued
            && !ordinary_prose_token(&pieces[idx].1)
            && !function_word_token(&pieces[idx].1)
            && plain_sibling_value_judged(&pieces[idx].1);
        if !shield[idx]
            && (bare_pair
                || (!shield[idx - 1] && plain_pair_value(&pieces[idx - 1].1, &pieces[idx].1)))
        {
            pair_redacted[idx] = true;
            shield[idx] = true;
        }
    }
    // Innocent path/URL/time/option tokens shield singly:
    // they are validated resumption shapes, not label+value.
    for (idx, (_, tok)) in pieces.iter().enumerate() {
        // A path/URL ending in a scheme or secret-key segment
        // (`/mnt/Bearer`, `/mnt/password`) awaits its value in
        // the next token: not a shield.
        let awaiting = tok
            .rsplit('/')
            .next()
            .is_some_and(|seg| bare_secret_key(seg) || secret_segment(seg));
        // Innocent label:value (`Data:Photos`, `state:ready`,
        // `shared:1`): plain key, plain value, no secret key.
        let innocent_label_value = innocent_label_value_token(tok);
        // Innocent mount source (`//host/share?label=Photos&x=1`):
        // domain pass leaves it unchanged, authority is
        // host-like with no userinfo, query values are plain.
        let innocent_source = (tok.starts_with("//") || tok.contains("://"))
            && redact_mount_source(tok) == *tok
            && !tok.contains('@');
        let device_context = device_identifier_token(tok)
            && (tok.starts_with(['"', '\''])
                || (idx > 0
                    && matches!(
                        pieces[idx - 1]
                            .1
                            .trim_matches(|c| matches!(c, '"' | '\'' | '(' | ',' | ';' | ':'))
                            .to_ascii_lowercase()
                            .as_str(),
                        "target"
                            | "device"
                            | "disk"
                            | "partition"
                            | "volume"
                            | "name"
                            | "identifier"
                            | "parent"
                    )));
        if !tok.is_empty()
            && !awaiting
            && (device_context
                || innocent_source
                || innocent_label_value
                || (tok.contains(['-', '_']) && ordinary_prose_token(tok) && !secret_segment(tok))
                || (tok.starts_with('/') && plain_prose_token(tok))
                || innocent_path_token(tok)
                || innocent_url_token(tok)
                || time_or_date_token(tok)
                || known_safe_option(tok.trim_end_matches([',', ';'])))
        {
            shield[idx] = true;
        }
    }
    // Already-judged marker tokens stand in the generic pass
    // (domain pass produced them; re-judging `alice:[redacted]`
    // or `rw,password=[redacted],uid=1000` would eat the label
    // and the validated option tail). Tail continuation is
    // handled by `secret_tail_pass`.
    for (idx, (_, tok)) in pieces.iter().enumerate() {
        if tok.contains("[redacted]") {
            shield[idx] = true;
        }
        // ANSI CSI escape material (`ESC[31m`) stands; the
        // display sink escapes the control itself.
        if tok.contains("\u{1b}[") && !secret_segment(tok) {
            shield[idx] = true;
        }
    }
    // Plain prose after a closing quote / @host terminator /
    // validated option resumes: shield it from the generic
    // tail judgement (`password="SECRETone SECRETtwo" retry`).
    for idx in 1..pieces.len() {
        let prev = &pieces[idx - 1].1;
        let tok = &pieces[idx].1;
        if !tok.is_empty()
            && plain_prose_token(tok)
            && !credential_shaped_value(tok)
            && (prev.ends_with(['"', '\''])
                || fragment_terminates_at_host(prev)
                || known_safe_option(prev.trim_end_matches([',', ';'])))
        {
            shield[idx] = true;
        }
    }
    let mut out = String::with_capacity(text.len());
    let mut chunk = String::new();
    let flush = |chunk: &mut String, out: &mut String| {
        if !chunk.is_empty() {
            out.push_str(&redact_engine(chunk));
            chunk.clear();
        }
    };
    for (idx, (ws, tok)) in pieces.iter().enumerate() {
        if shield[idx] {
            flush(&mut chunk, &mut out);
            out.push_str(ws);
            if pair_redacted[idx] {
                out.push_str("[redacted]");
            } else if let Some(redacted) = &assignment_redacted[idx] {
                out.push_str(redacted);
            } else {
                out.push_str(tok);
            }
        } else {
            chunk.push_str(ws);
            chunk.push_str(tok);
        }
    }
    flush(&mut chunk, &mut out);
    out
}

/// Secret-tail continuation: after a redacted secret value,
/// following credential fragments are part of the same
/// secret (`password=<redacted> hunter2two`) until a validated
/// resumption shape (path/URL/time/known option), a closing
/// quote, or an `@host` terminator proves it ended. Plain
/// prose after a quoted/@host-terminated secret stands.
fn secret_tail_pass(text: &str) -> String {
    let pieces = ws_pieces(text);
    let mut out = String::with_capacity(text.len());
    let mut in_tail = false;
    let mut quote_open: (Option<char>, usize) = (None, 0);
    let mut prev_bare_key = false;
    let mut prev_marker = false;
    for (ws, tok) in &pieces {
        out.push_str(ws);
        if tok.is_empty() {
            continue;
        }
        let has_marker = tok.contains("[redacted]");
        let marker_arms =
            has_marker && (tok != "[redacted]" || prev_bare_key || quote_open.0.is_some());
        if in_tail && !has_marker {
            if resumption_token(tok)
                || ((quote_open.0.is_none() || prev_marker)
                    && !tok.ends_with(['"', '\''])
                    && plain_prose_token(tok)
                    && !credential_shaped_value(tok))
            {
                // Plain prose (`retry`) after an unquoted
                // secret resumes; credential-shaped fragments
                // and quoted continuations stay in the tail.
                in_tail = false;
                out.push_str(tok);
            } else if matches!(tok.as_str(), "=" | ":" | "," | ";") {
                out.push_str(tok);
            } else {
                let redacted = redact_fragment_token(tok);
                let terminates = fragment_terminates_at_host(tok);
                quote_open = quote_state_after(tok, quote_open);
                out.push_str(&redacted);
                if terminates || quote_open.0.is_none() && tok.contains(['"', '\'']) {
                    in_tail = false;
                }
            }
        } else {
            out.push_str(tok);
            quote_open = quote_state_after(tok, quote_open);
            if marker_arms || (in_tail && has_marker) {
                // A marker already terminated by @host, a
                // closing quote, or a validated option tail
                // in the same token does not arm a tail.
                // Consecutive markers keep an armed tail
                // armed (`Authorization:[redacted]
                // [redacted] [redacted] fragment`): a lone
                // marker after a marker is the same secret
                // continuing, never its terminator.
                let after = tok.rsplit("[redacted]").next().unwrap_or("");
                let terminated = fragment_terminates_at_host(tok)
                    || after.contains(['"', '\''])
                    || after.split(',').any(|frag| known_safe_option(frag.trim()));
                in_tail = !terminated;
            } else if has_marker {
                in_tail = false;
            }
        }
        prev_marker = has_marker;
        prev_bare_key = bare_key_field(tok)
            || matches!(
                bare_key_word(tok).trim_start_matches('_'),
                "bearer" | "basic" | "digest" | "negotiate" | "ntlm" | "authorization"
            );
    }
    out
}

/// Redact secret-shaped material in free text: diskmgr domain
/// shapes first (mount source/options/path/buried), then the
/// shared foundation + supplement engine over secret-context
/// chunks (ordinary-sentence prose runs stand), then the domain pass and
/// secret-tail continuation again. Marker is the foundation
/// `[redacted]` everywhere.
pub(crate) fn redact_secret_tokens(text: &str) -> String {
    let domain = domain_redact_pass(text);
    let generic = generic_chunk_pass(&domain);
    let domain2 = domain_redact_pass(&generic);
    secret_tail_pass(&domain2)
}

/// Contains judgement agreeing with the display sink: domain
/// or generic-chunk secret shapes, tail fragments, and a
/// planted marker in credential position. Benign prose runs
/// and innocent paths contain no secret.
pub(crate) fn contains_secret_text(text: &str) -> bool {
    if redact_secret_tokens(text) != text {
        return true;
    }
    // Already-redacted credential position (`password=
    // [redacted]`): display is unchanged, still a secret shape.
    let pieces = ws_pieces(text);
    let plain: Vec<bool> = pieces
        .iter()
        .map(|(_, tok)| !tok.is_empty() && plain_prose_token(tok))
        .collect();
    let mut i = 0;
    while i < pieces.len() {
        if plain[i] {
            let mut j = i;
            while j < pieces.len() && plain[j] {
                j += 1;
            }
            let all_shielded = pieces[i..j].iter().all(|(_, tok)| {
                innocent_path_token(tok)
                    || innocent_url_token(tok)
                    || time_or_date_token(tok)
                    || known_safe_option(tok.trim_end_matches([',', ';']))
                    || innocent_label_value_token(tok)
                    || (tok.starts_with('/') && plain_prose_token(tok))
            });
            let run: Vec<&str> = pieces[i..j].iter().map(|(_, t)| t.as_str()).collect();
            if !prose_sentence_run(&run)
                && run
                    .windows(2)
                    .any(|pair| plain_pair_value(pair[0], pair[1]))
            {
                return true;
            }
            if !prose_sentence_run(&run)
                && !all_shielded
                && !run.iter().all(|tok| ordinary_prose_token(tok))
            {
                let chunk: String = pieces[i..j]
                    .iter()
                    .map(|(ws, tok)| format!("{ws}{tok}"))
                    .collect();
                if contains_secret_engine(&chunk) {
                    return true;
                }
            }
            i = j;
        } else {
            let (ws, tok) = &pieces[i];
            let shielded = device_identifier_token(tok)
                || innocent_path_token(tok)
                || innocent_url_token(tok)
                || time_or_date_token(tok)
                || known_safe_option(tok.trim_end_matches([',', ';']))
                || (tok.starts_with('/') && plain_prose_token(tok))
                || ((tok.starts_with("//") || tok.contains("://"))
                    && redact_mount_source(tok) == *tok
                    && !tok.contains('@'))
                || innocent_label_value_token(tok);
            if !shielded && contains_secret_engine(&format!("{ws}{tok}")) {
                return true;
            }
            i += 1;
        }
    }
    false
}

/// Byte index just past `://` (or a leading `//`) when the
/// token's authority is unclosed: no `/`/`?`/`#` closes it and
/// no `@` proves where userinfo ends, so a later `@` (past the
/// scan window or in a whitespace fragment) could still turn
/// the authority into userinfo. A host-like authority
/// (`example.com`, `example.com:8080`) is exempt: it is a host
/// spelling, not a secret fragment.
fn unclosed_authority_cut(token: &str) -> Option<usize> {
    let (start, prefix_len) = if let Some(i) = token.find("://") {
        (i + 3, i + 3)
    } else if token.starts_with("//") {
        (2, 2)
    } else {
        return None;
    };
    let authority = &token[start..];
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@'])
        || host_like_authority(authority)
    {
        return None;
    }
    Some(prefix_len)
}

/// Bounded scan window for redact-before-cap: redaction runs on
/// up to `scan_chars` chars (well past the caller's display cap)
/// so a secret straddling the cap is recognised whole and no
/// secret prefix survives capping. The caller caps the redacted
/// result; capping first and redacting the head leaked the
/// prefix of a straddling secret (the key/separator or the
/// `@` of userinfo sat past the cap).
fn scan_window<'a>(s: &'a str, cap_chars: usize, scan_chars: usize) -> std::borrow::Cow<'a, str> {
    let scan = scan_chars.max(cap_chars);
    let (window, truncated) = match s.char_indices().nth(scan) {
        Some((i, _)) => (&s[..i], true),
        None => (s, false),
    };
    if !truncated {
        return std::borrow::Cow::Borrowed(window);
    }
    // Tail guard: the final token is incomplete (its
    // disambiguating suffix, e.g. the `@` in `alice:SECRET@host`,
    // may sit past the scan window), so everything after the
    // separator that introduces its possible secret is cut to
    // `[redacted]`. Two earlier forms of this guard leaked:
    //
    // * Separators inside the secret reset the fragment: in
    //   `alice:SECRET/SECRET...` (or with `,`, `;`, ...) the
    //   final `/`-fragment carried no separator, so no cut
    //   happened and the userinfo prefix survived. Only
    //   whitespace bounds the token here; `/`, `,` and friends
    //   are separators *inside* it, and the earliest
    //   secret-introducing separator in the token wins.
    // * Shrinkage: the guard only fired when the fragment and
    //   its separator started before the display cap, but
    //   redacting an earlier long secret to `[redacted]` shrinks the
    //   output and pulls a second incomplete fragment that
    //   started past the cap inside it. The guard therefore
    //   fires regardless of where the fragment sits relative
    //   to the cap; cutting past the cap cannot change a
    //   capped innocent rendering, and stored (uncapped)
    //   renderings must not retain the incomplete fragment
    //   either.
    let cut = |end: usize| std::borrow::Cow::Owned(format!("{}[redacted]", &window[..end]));
    // An unclosed quote opened in a secret-bearing context
    // (`password="SECRET more...` truncated inside the quote)
    // makes every continuation word secret material, including
    // words before the final token.
    if let Some(end) = unclosed_secret_quote(window) {
        return cut(end);
    }
    // Last token in the window, whether it is incomplete
    // (window ends mid-token) or complete before a whitespace
    // boundary. An unclosed authority in it
    // (`https://SECRET...`, `//SECRET...`, also before
    // whitespace: `https://hun SECRETtwo@host...` truncated)
    // is cut after `://`/`//`: the `@` that would prove
    // userinfo may sit past the window or in a later fragment,
    // and a plain short authority fragment would otherwise
    // survive token redaction. A host-like authority
    // (`example.com:8080`) is exempt.
    let trimmed_end = window.trim_end().len();
    if trimmed_end == 0 {
        return std::borrow::Cow::Borrowed(window);
    }
    let ends_ws = trimmed_end < window.len();
    let token_start = window[..trimmed_end]
        .rfind(char::is_whitespace)
        .map(|i| i + window[i..].chars().next().unwrap().len_utf8())
        .unwrap_or(0);
    let token = &window[token_start..trimmed_end];
    if let Some(cut_at) = unclosed_authority_cut(token) {
        return cut(token_start + cut_at);
    }
    if ends_ws {
        // The final token is complete; the redactors and the
        // whitespace tail can prove its shape whole. The
        // unclosed-authority case above is the exception,
        // because its disambiguating `@` may be in a fragment
        // past the boundary.
        return std::borrow::Cow::Borrowed(window);
    }
    // Proven innocent final shapes survive truncation: a
    // closed-authority URL (port colon included), a clean
    // path, a known-safe option, a time/date.
    if resumption_token(token) {
        return std::borrow::Cow::Borrowed(window);
    }
    // A secret-bearing preceding token makes the final token
    // its possible value/continuation fragment, whatever
    // separators the fragment itself contains
    // (`Bearer SECRETone/SECRETtwo...`, `alice: SECRET...`,
    // `password : SECRET...`). Cut it whole; the whitespace
    // tail in the token redactor handles complete fragments
    // before it.
    let before = window[..token_start].trim_end();
    let prev_start = before
        .rfind(char::is_whitespace)
        .map(|i| i + before[i..].chars().next().unwrap().len_utf8())
        .unwrap_or(0);
    let prev = &before[prev_start..];
    let prev2 = before[..prev_start].trim_end();
    let prev2_start = prev2
        .rfind(char::is_whitespace)
        .map(|i| i + prev2[i..].chars().next().unwrap().len_utf8())
        .unwrap_or(0);
    let separator_only = !prev.is_empty()
        && prev.chars().all(|c| {
            matches!(
                c,
                ':' | '=' | '%' | ';' | '?' | '&' | '#' | '/' | ',' | '@' | '\\' | '|' | '+'
            ) || buried_separator(c)
        });
    if secret_context_token(prev) || (separator_only && secret_context_token(&prev2[prev2_start..]))
    {
        return cut(token_start);
    }
    // Earliest secret-introducing separator in the final token.
    // A colon is userinfo/key:value shaped (the scheme colon in
    // a closed-authority `https://` excepted above); `=` and
    // the remaining separators count when their segment is a
    // secret key (`password/SECRET`, `password;SECRET`, ...)
    // or their value is credential-shaped
    // (`alice;hunter2secret...`, `alice=hunter2secret...` with
    // the `@` past the window); `;`/`|`/`\\` after a plain
    // word count outright, as they have no innocent label use
    // comparable to `label=value` or `/mnt/data`.
    let mut segment_start = 0usize;
    for (i, c) in token.char_indices() {
        if !matches!(
            c,
            ':' | '=' | '%' | '/' | ',' | ';' | '?' | '&' | '#' | '@' | '\\' | '|' | '+'
        ) && !buried_separator(c)
        {
            continue;
        }
        let segment = &token[segment_start..i];
        let secret_seg = c != ':' && secret_segment(segment);
        let value = &token[i + c.len_utf8()..];
        // Fragment-bounded strict shape: a long innocent
        // comma list (`rw,relatime,...` truncated) must not
        // cut at its first comma merely because the remaining
        // list is long, while `alice,SECRETone,...` cuts.
        let value_fragment = value
            .split([',', ';', '/', '?', '&', '#'])
            .next()
            .unwrap_or(value);
        let credential_value = strict_credential_fragment(
            &value_fragment[..value_fragment
                .char_indices()
                .nth(64)
                .map(|(j, _)| j)
                .unwrap_or(value_fragment.len())],
        );
        let plain_segment = !segment.is_empty()
            && segment
                .chars()
                .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.'));
        let introduces = match c {
            ':' => !token[i..].starts_with("://"),
            '=' | '/' | ',' | '?' | '&' | '#' | '@' | '+' => secret_seg || credential_value,
            ';' | '|' | '\\' => secret_seg || credential_value || plain_segment,
            '%' => secret_seg || percent_encoded_separator(&token[i..]),
            // Buried separator (`password(SECRET...`,
            // `password＝SECRET...`, format-spoof separator).
            _ => secret_seg || credential_value,
        };
        if introduces {
            return cut(token_start + i + c.len_utf8());
        }
        if matches!(
            c,
            '=' | '/' | ',' | ';' | '?' | '&' | '#' | '@' | '\\' | '|' | '+'
        ) || buried_separator(c)
        {
            segment_start = i + c.len_utf8();
        }
    }
    std::borrow::Cow::Borrowed(window)
}

/// Key-spelling material: a glyph that can spell a
/// key letter (an ASCII/fullwidth/tag letter, or any
/// other non-ASCII glyph, which judges as wildcard
/// material) or introduce an encoded spelling
/// (`%`, `&`, `\\`, `#` in ASCII/fullwidth/tag
/// spelling). A segment with none of it — digit and
/// separator material only, however long or however
/// it alternates (`\u{ff11}=` repeated) — spells no
/// key name and no encoded key, so the segment
/// judgement is false by category without scanning
/// the decode/skeleton tables at every separator
/// of a hostile token (Remy #2602).
fn key_spelling_material(c: char) -> bool {
    let folded = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
        '\u{e0000}'..='\u{e007f}' => char::from_u32(c as u32 - 0xe0000).unwrap_or(c),
        _ => c,
    };
    if folded.is_ascii() {
        folded.is_ascii_alphabetic() || matches!(folded, '%' | '&' | '\\' | '#')
    } else {
        true
    }
}

/// Whether the segment before a separator is a secret key.
/// Inspection is bounded to the head and tail of a long
/// segment: checking the whole growing segment at every
/// separator in a hostile token would be quadratic, and a
/// secret key spelling sits at one end or the other.
fn secret_segment(segment: &str) -> bool {
    fn check(s: &str) -> bool {
        bare_secret_key(s)
            || secret_option_key(s)
            || matches!(s.to_ascii_lowercase().as_str(), "comment" | "x-comment")
    }
    if segment.len() <= 256 {
        // Bounded segment: the material gate scans
        // only what the judgement inspects.
        return segment.chars().any(key_spelling_material) && check(segment);
    }
    let mut head_end = 128;
    while !segment.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let mut tail_start = segment.len() - 128;
    while !segment.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    // The material gate is bounded to the inspected
    // head/tail windows (Remy #2609): material
    // outside them cannot affect the judgement, and
    // scanning the whole growing segment for it at
    // every separator of a late-material flood
    // (`\u{ff11}=` repeated, then `colleague`, then
    // `=` repeated) rescanned the digit/assignment
    // prefix at every separator — quadratic where
    // the head/tail bound alone was linear. A
    // window with no key-spelling material spells
    // no key, exactly as the whole-segment gate
    // judged it; a window carrying material judges
    // as before.
    let head = &segment[..head_end];
    let tail = &segment[tail_start..];
    (head.chars().any(key_spelling_material) && check(head))
        || (tail.chars().any(key_spelling_material) && check(tail))
}

/// Whether `rest` starts with a percent-encoded (or
/// double-encoded) separator: `%3A` for `:`, `%253D` for `=`,
/// and friends. An encoded separator introduces a secret just
/// as its literal spelling does.
fn percent_encoded_separator(rest: &str) -> bool {
    // Only the encoded separator itself is inspected; copying
    // the whole tail at every `%` would be quadratic on a
    // hostile token full of percent signs.
    let lower: String = rest
        .chars()
        .take(6)
        .collect::<String>()
        .to_ascii_lowercase();
    [
        "%3a", "%3d", "%3b", "%3f", "%26", "%23", "%2f", "%2c", "%40", "%5c", "%7c", "%2b",
        "%253a", "%253d", "%253b", "%253f", "%2526", "%2523", "%252f", "%252c", "%2540", "%255c",
        "%257c", "%252b",
    ]
    .iter()
    .any(|enc| lower.starts_with(enc))
}

/// Whether a complete token is secret-bearing enough that the
/// following token may be its value or continuation: a bare
/// secret key, a secret `key=value`/`key:value`, a userinfo
/// shape with any separator (`alice:SECRET`, `alice;SECRET`,
/// unclosed `https://SECRET`), or a secret key before a
/// boundary separator. Proven innocent shapes (time/date,
/// clean path, closed-authority URL, known-safe option,
/// plain `label:value`) are not secret context, so a long
/// innocent token after them is not cut.
fn secret_context_token(token: &str) -> bool {
    if token.is_empty()
        || time_or_date_token(token)
        || innocent_path_token(token)
        || innocent_url_token(token)
        || known_safe_option(token)
    {
        return false;
    }
    if bare_secret_key(token)
        || token.ends_with([
            ':', '=', '%', ';', '?', '&', '#', '/', ',', '@', '\\', '|', '+',
        ])
        || token.chars().last().is_some_and(buried_separator)
    {
        return true;
    }
    if redact_mount_source(token).contains("[redacted]") || redact_buried_separator(token).is_some()
    {
        return true;
    }
    token
        .split(|c| {
            matches!(
                c,
                '/' | ',' | ';' | '?' | '&' | '#' | '@' | '\\' | '|' | '+'
            ) || buried_separator(c)
        })
        .any(secret_segment)
}

/// Byte index just past an unclosed quote that opened in a
/// secret-bearing context, if any. Everything after such a
/// quote is possible secret continuation.
fn unclosed_secret_quote(window: &str) -> Option<usize> {
    // Single-pass quote state, not per-quote parity counting:
    // parity flipped on an apostrophe (`don't password='SECRET`
    // counted two single quotes and saw no unclosed quote) and
    // on a nested other quote (`password="don't SECRET`).
    // Apostrophes between letters are not delimiters, escaped
    // quotes do not open/close, and the other quote inside an
    // open quote is literal.
    let chars: Vec<(usize, char)> = window.char_indices().collect();
    // Stack of open quotes; the innermost is the cut point.
    let mut open: Vec<(usize, char)> = Vec::new();
    let mut backslashes = 0usize;
    for (idx, (i, c)) in chars.iter().enumerate() {
        if *c == '\\' {
            backslashes += 1;
            continue;
        }
        if matches!(c, '"' | '\'') && backslashes % 2 == 0 {
            let prev_alnum = idx > 0 && chars[idx - 1].1.is_alphanumeric();
            let next_alnum = chars.get(idx + 1).is_some_and(|(_, n)| n.is_alphanumeric());
            if !(prev_alnum && next_alnum) {
                // Value-opening quote nests (see
                // `quote_state_after`): parity alone closed
                // the outer quote at `password="`.
                let value_opening = idx > 0
                    && matches!(
                        chars[idx - 1].1,
                        '=' | ':' | '(' | '[' | '{' | ',' | ';' | '<'
                    )
                    && next_alnum;
                match open.last() {
                    None => open.push((*i, *c)),
                    Some((_, q)) if *q == *c && value_opening => open.push((*i, *c)),
                    Some((_, q)) if *q == *c => {
                        open.pop();
                    }
                    Some(_) => {}
                }
            }
        }
        backslashes = 0;
    }
    let (q, quote) = *open.last()?;
    // Context before the quote: its token, or the token
    // before a quote that starts a token (`password:
    // "SECRET...`). Context after it: the first token
    // inside the quote (`"password: SECRET...`).
    let before = window[..q].trim_end();
    let ctx_start = before
        .rfind(char::is_whitespace)
        .map(|i| i + before[i..].chars().next().unwrap().len_utf8())
        .unwrap_or(0);
    let inside = &window[q + quote.len_utf8()..];
    let inside_token = &inside[..inside.find(char::is_whitespace).unwrap_or(inside.len())];
    if secret_context_token(&before[ctx_start..])
        || secret_context_token(inside_token)
        || before.ends_with([':', '='])
        || before.chars().last().is_some_and(buried_separator)
    {
        return Some(q + quote.len_utf8());
    }
    None
}

/// Redact secret shapes in a bounded scan window past
/// `cap_chars`; the caller caps the result at `cap_chars`.
fn redact_before_cap(s: &str, cap_chars: usize, scan_chars: usize) -> String {
    let window = scan_window(s, cap_chars, scan_chars);
    // Per-token mount-source redaction inside
    // `redact_secret_tokens`, not whole-text: a whole-text
    // `redact_mount_source` let a later `://`/`@` shelter an
    // earlier secret (`alice:SECRET https://example.com/`,
    // `password=SECRET://TAIL`) and could not track
    // whitespace continuation fragments.
    redact_secret_tokens(&window)
}

/// Redact secret-shaped fragments (key=value / key:value,
/// percent-encoded separators, `note:password=...`, bare keys
/// with a following value token such as `Bearer ...` /
/// `Basic ...`, userinfo, secret query parameters, comma
/// option fragments) from untrusted text for display.
///
/// Redaction runs on a scan window several times `cap_chars`
/// before the caller caps at `cap_chars`, so a secret
/// straddling the cap leaks no prefix. This is the single
/// redactor for UI/CLI rendering of labels, mount points,
/// sources, warnings and status text; do not reimplement a
/// weaker per-surface copy.
pub fn redact_display_text(s: &str, cap_chars: usize) -> String {
    redact_before_cap(s, cap_chars, cap_chars.saturating_mul(8).max(2048))
}

fn redact_options_window(window: &str) -> String {
    // Mount-options redaction first (bare-key fragments and
    // secret tails across commas), then the general token
    // redactor per fragment (userinfo / Bearer shapes an
    // option fragment can still carry).
    redact_mount_options(window)
        .split(',')
        .map(redact_secret_tokens)
        .collect::<Vec<_>>()
        .join(",")
}

/// Like [`redact_display_text`], for a comma-joined mount
/// options list, preserving innocent options after a redacted
/// secret (`rw,password=[redacted],uid=1000`).
pub fn redact_mount_options_text(s: &str, cap_chars: usize) -> String {
    let window = scan_window(s, cap_chars, cap_chars.saturating_mul(8).max(2048));
    redact_options_window(&window)
}

/// Redact + escape a string for display/Debug/error sinks: secret
/// shapes are removed and control/format characters cannot spoof
/// a line or impersonate another identity.
pub(crate) fn display_safe(s: &str) -> String {
    const CAP: usize = 4096;
    // Redact a larger scan window first, then cap: capping the
    // raw head first leaked a straddling secret's prefix.
    let redacted = redact_before_cap(s, CAP, 8192);
    let truncated = s.char_indices().nth(CAP).is_some() || redacted.chars().count() > CAP;
    let capped: String = redacted.chars().take(CAP).collect();
    let mut out = escape_mount_display(&capped);
    if truncated {
        out.push_str("…[truncated]");
    }
    out
}

pub(crate) fn debug_redacted(s: &str) -> String {
    const CAP: usize = 4096;
    let redacted = redact_before_cap(s, CAP, 8192);
    let truncated = s.char_indices().nth(CAP).is_some() || redacted.chars().count() > CAP;
    let mut out: String = redacted.chars().take(CAP).collect();
    if truncated {
        out.push_str("…[truncated]");
    }
    out
}

pub(crate) fn debug_redacted_options(s: &str) -> String {
    const CAP: usize = 4096;
    let window = scan_window(s, CAP, 8192);
    let redacted = redact_options_window(&window);
    let truncated = s.char_indices().nth(CAP).is_some() || redacted.chars().count() > CAP;
    let mut out: String = redacted.chars().take(CAP).collect();
    if truncated {
        out.push_str("…[truncated]");
    }
    out
}

fn debug_redacted_opt(v: &Option<String>) -> Option<String> {
    v.as_deref().map(debug_redacted)
}

/// Plain sibling value judgement (Remy #2523): beside a
/// bare secret key, a plain value is credential material
/// by the same generic judgement as joined/spaced text
/// (`password` + `plainsecret`), not only when it is
/// digit/mixed credential-shaped. Prose values (`menu`),
/// validated options (`uid=1000`) and times/dates stand;
/// letter/uuid/identifier shapes are judged by the
/// forced cross-field helpers below.
pub(crate) fn plain_sibling_value_judged(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t == "[redacted]" {
        return false;
    }
    if known_safe_option(t.trim_end_matches([',', ';'])) || time_or_date_token(t) {
        return false;
    }
    if contains_secret_text(t) {
        return true;
    }
    // Ordinary multiword prose value (`menu today`,
    // `claimed by multiple devices`) stands beside a bare
    // key like the single prose word; a secret segment
    // inside it (`plain secret`) still judges below.
    if t.contains(char::is_whitespace)
        && t.split_whitespace()
            .all(|tok| ordinary_prose_token(tok) && !secret_segment(tok) && !bare_secret_key(tok))
    {
        return false;
    }
    t.split(|c: char| {
        c.is_whitespace() || matches!(c, '/' | '\\' | ',' | ';' | ':' | '=' | '|' | '@')
    })
    .filter(|seg| !seg.is_empty())
    .any(|seg| {
        let core = seg.trim_matches(|c: char| !c.is_alphanumeric() && !matches!(c, '-' | '_'));
        !core.is_empty()
            && (credential_shaped_value(core)
                || generic_credential_value(core)
                || secret_segment(core))
    })
}

/// Spliced/folded alphanumeric kin head judgement
/// (Remy #2583 + addendum): a credential key spelled
/// across kin material, with a kin tail, is the key
/// head wherever the splice falls
/// (`pa\u{b2}ssword\u{b2}menu`,
/// `pas\u{b2}sword\u{b2}menu`,
/// `passwor\u{b2}d\u{b2}menu`, `to\u{b2}ken\u{b2}guide`,
/// and the badge/assignment/fraction/Arabic-digit
/// twins `pa\u{2605}ssword\u{2605}menu`,
/// `pa\u{207c}ssword\u{207c}menu`,
/// `pa\u{bc}ssword\u{bc}menu`,
/// `pa\u{660}ssword\u{660}menu`), like the spliced
/// key alone (`pa\u{b2}ssword`) and the assignment
/// tail (`pa\u{b2}ssword=menu`) already judge. The
/// head split alone judges only the segment before
/// the first kin glyph, so a key spelled across that
/// glyph was never judged as the head and the plain
/// sibling leaked every sink. Kin that folds to
/// ASCII before the head split expires the same way
/// (`password\u{ff11}menu`, `password\u{ff21}menu`,
/// `\u{ff50}assword\u{ff11}menu`,
/// `password\u{e0031}menu`): the decode folds the
/// fullwidth/tag spelling to an ASCII digit/letter,
/// so no non-ASCII glyph remains for the split to
/// see, while display judges the folded head. And
/// splice/leading kin with a glued tail
/// (`passw\u{b2}ordmenu`, `p\u{b2}asswordmenu`,
/// `tok\u{2460}enmenu`, `\u{b2}passwordmenu`,
/// `\u{2460}passwordmenu`) judged in no sink while
/// its alphabetic-kin twin armed display. Judgement
/// is by category in the one shared core: kin
/// material is non-ASCII material, an encoded
/// spelling, or ASCII badge/assignment punctuation
/// (compound joiners keep their topic class,
/// `password-rotation` stands), and a key spelling
/// whose span carries kin material, whose head
/// carries leading kin decoration, or which a kin
/// glyph immediately follows is a key head whatever
/// tail follows it. A benign head keeps its class
/// under the same judgement: kin outside any key
/// span (`colleague\u{b2}menu`, `passport\u{b2}menu`)
/// and prose-exception spellings
/// (`monkey\u{b2}menu`, `author\u{b2}menu`) stand.
/// Separator-joined folded kin, leading
/// ASCII-joiner decoration and dash-kin tails judge
/// by the same categories (Remy #2585 + addendum),
/// and the kin-after judgement is the convergence
/// invariant (Remy #2611): any tail material after
/// a judged key — plural spellings of every shape,
/// ordinary letter runs, digits and separators —
/// is transparent to the kin glyph following it,
/// identically in every sink, with benign standing
/// only for the documented/pinned classes (no kin
/// after the key, no judged key, prose exceptions).
/// Ordinary glued suffixes with kin material
/// (`secretary\u{b2}menu`, `tokenring\u{b2}menu`,
/// `keyboard\u{b2}menu`) arm fail-closed under the
/// invariant, a benign conflict flagged in the PR
/// rather than saved by a finite exception list.
/// Alternating decoration and kin-digit/decoration
/// runs collapse by splice category so hostile
/// multiplicity stays linear.
fn spliced_key_head(token: &str) -> bool {
    // Fast path: a plain ASCII spelling with only
    // compound joiners carries no kin material.
    if token.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    fn spelling_arms(spelling: &str) -> bool {
        // Core items with kin flags: encoded spellings
        // collapse to the material they spell and are
        // kin whatever they spell; tag spellings fold
        // to their ASCII; mark/format/control splices
        // are wildcard kin; styled/symbol/non-ASCII
        // letters are wildcard kin in the skeleton;
        // folded compatibility letters/digits keep
        // their ASCII core with the kin flag the fold
        // would erase.
        // (core, kin, after-kin category, wildcard
        // multiplicity); after-kin category is 0 for
        // no kin separator, 1 for quote kin, 2 for
        // any other kin separator.
        let mut items: Vec<(char, bool, u8, u8)> = Vec::new();
        let mut rest = spelling;
        while !rest.is_empty() {
            let (c, used, encoded) = if let Some((decoded, used)) = encoded_char_at(rest)
                .or_else(|| legacy_named_entity_at(rest))
                .or_else(|| introducer_cluster_at(rest))
            {
                (decoded, used, true)
            } else {
                let c = rest.chars().next().unwrap_or('\0');
                (c, c.len_utf8(), false)
            };
            rest = &rest[used..];
            let (core, kin) = if let Some(ascii) = tag_ascii_char(c) {
                (ascii.to_ascii_lowercase(), true)
            } else if combining_mark_char(c)
                || enclosing_mark_char(c)
                || variation_selector_char(c)
                || is_format_spoof(c)
                || c.is_control()
            {
                (SKELETON_WILDCARD, true)
            } else {
                let folded = skeleton_char(c);
                let core = if folded.is_ascii_alphanumeric() || folded == SKELETON_WILDCARD {
                    folded.to_ascii_lowercase()
                } else {
                    '_'
                };
                let kin = encoded
                    || !c.is_ascii()
                    || (c.is_ascii()
                        && !c.is_ascii_alphanumeric()
                        && !matches!(c, '-' | '_' | '.' | '+' | '/' | '\\' | '~' | '|'));
                (core, kin)
            };
            // Kin-after arming excludes conjunction
            // and compound-joiner topic material,
            // folded spellings alike: `password&menu`,
            // `password\u{2212}rotation` and
            // `password/menu` stand like `fish&chips`,
            // while a splice inside the key spelling
            // (`pa&ssword&menu`) still arms. Dash kin
            // is the exception by category (Remy
            // #2585 addendum): an en/em/figure/
            // fullwidth/small dash tail
            // (`password\u{2013}rotation`,
            // `password\u{2014}rotation`,
            // `password\u{2010}rotation`,
            // `password\u{ff0d}rotation`) is kin
            // material like its superscript twin
            // (`password\u{b2}rotation`), never the
            // ASCII/minus topic spelling
            // (`password-rotation`,
            // `password\u{2212}rotation` stand); a
            // dash glyph outside the fold table is
            // wildcard kin and arms by that route, so
            // the category has no finite-list expiry.
            let topic =
                |glyph: char| matches!(glyph, '&' | '-' | '_' | '.' | '+' | '/' | '\\' | '~' | '|');
            let dash_kin = skeleton_char(c) == '-' && c != '-' && c != '\u{2212}';
            let after_kin = if kin
                && (dash_kin || (!topic(skeleton_char(c)) && !tag_ascii_char(c).is_some_and(topic)))
            {
                // Quote kin is its own category: a
                // closing quote after tail material is
                // the documented resumption terminator
                // (`"hunter2secrettwo" retry` resumes),
                // never a separator to material that
                // is not there; quote kin with letter
                // material after it
                // (`passwordaxes"menu`) separates and
                // arms like any other kin glyph.
                if matches!(skeleton_char(c), '"' | '\'')
                    || tag_ascii_char(c).is_some_and(|glyph| matches!(glyph, '"' | '\''))
                {
                    1
                } else {
                    2
                }
            } else {
                0
            };
            // Splice-material multiplicity collapses to
            // the one segment it spells, so a badge or
            // digit flood stays linear. The collapse
            // is by category, not glyph identity
            // (Remy #2585, #2602): an alternating
            // badge/assignment run (`\u{2605}=`
            // repeated) is one decoration segment
            // exactly as a same-glyph run is, and an
            // alternating kin-digit/decoration run
            // (`\u{ff11}=`, `=\u{ff11}`, `\u{2605}1`,
            // `1\u{2605}` repeated, mixed triples
            // alike) is the one splice segment it
            // spells — decoration and digit material
            // are both droppable splice/tail material
            // in the judgement below, so neither
            // alternation can set up the key DP at
            // every start and hostile multiplicity
            // stays linear with a small constant.
            // Kin/after-kin flags accumulate over the
            // run and wildcard multiplicity is carried
            // (capped) so a collapsed run still spells
            // the key letters its glyphs spelled; a
            // run with no wildcard keeps a digit core
            // when it carries one, so a plain
            // digit/separator flood after a key keeps
            // its topic class (`password1-1menu`
            // stands) while kin material anywhere in
            // the run still arms through the flags.
            if let Some(last) = items.last_mut() {
                let splice_material =
                    core == SKELETON_WILDCARD || core == '_' || core.is_ascii_digit();
                let last_splice_material =
                    last.0 == SKELETON_WILDCARD || last.0 == '_' || last.0.is_ascii_digit();
                if splice_material && last_splice_material {
                    last.1 |= kin;
                    last.2 = last.2.max(after_kin);
                    if core == SKELETON_WILDCARD {
                        last.3 = last.3.saturating_add(1).min(8);
                        last.0 = SKELETON_WILDCARD;
                    } else if last.0 != SKELETON_WILDCARD && last.0 == '_' && core.is_ascii_digit()
                    {
                        last.0 = core;
                    }
                    continue;
                }
            }
            items.push((core, kin, after_kin, u8::from(core == SKELETON_WILDCARD)));
        }
        // Dropped spelling for the prose-exception
        // guard: known core letters/digits only.
        let dropped: String = items
            .iter()
            .map(|(core, _, _, _)| *core)
            .filter(|core| core.is_ascii_alphanumeric())
            .collect();
        // Kin-after invariant (chief convergence,
        // Remy #2611): any tail material after a
        // judged key is transparent to the kin glyph
        // that follows it, whatever shape the tail
        // spells. The tail grammar is not enumerated
        // — plural spellings (`passwordaxes\u{ff11}menu`,
        // `passworden\u{ff11}menu`,
        // `passwordeaux\u{ff11}menu`), separator-joined
        // kin (`password-\u{ff11}menu`,
        // `password-axes\u{ff11}menu`), digit-interleaved
        // tails (`password1axes\u{ff11}menu`) and glued or
        // badge twins (`dbpasswordaxes\u{ff11}menu`,
        // `passwordaxes\u{2605}menu`) are the one
        // category: a judged key, then tail material
        // (letters, digits, separator/joiner material
        // of any multiplicity), then kin material.
        // Every sink judges through this one head
        // judgement, so display, contains, capped,
        // label, list, struct and snapshot sinks arm
        // identically. Benign standing is only the
        // documented/pinned classes: no kin glyph
        // after the key (`password-rotation`,
        // `password/menu`, `password&menu`,
        // `password-smenu`), no judged key in the head
        // (`colleagueaxes\u{ff11}menu`,
        // `colleagueen\u{ff11}menu`), and the
        // prose-exception spellings below
        // (`monkeyxes\u{ff11}menu`,
        // `passportaxes\u{ff11}menu`,
        // `authores\u{ff11}menu`). Ordinary glued
        // suffixes carrying kin material
        // (`secretary\u{b2}menu`, `tokenring\u{b2}menu`,
        // `keyboard\u{b2}menu`,
        // `password-menu\u{b2}today`) arm fail-closed
        // under the invariant — a benign conflict to
        // flag in the PR, never a finite exception
        // list in the judgement. One right-to-left
        // pass precomputes the category, so hostile
        // tail multiplicity stays linear.
        let mut kin_after_from = vec![false; items.len() + 1];
        let mut alpha_after = false;
        for i in (0..items.len()).rev() {
            let (core, _, after_kin, _) = items[i];
            let kin_here = after_kin == 2 || (after_kin == 1 && alpha_after);
            kin_after_from[i] = kin_here
                || ((core.is_ascii_alphanumeric() || core == '_') && kin_after_from[i + 1]);
            alpha_after |= core.is_ascii_alphabetic();
        }
        let exceptions: &[&str] = &[
            "monkey", "turnkey", "hockey", "donkey", "turkey", "author", "passport",
        ];
        // Leading kin decoration prefix, running so a
        // decoration flood stays linear.
        let mut prefix_deco = true;
        let mut prefix_kin = false;
        for start in 0..items.len() {
            let leading_kin = start > 0 && prefix_deco && prefix_kin;
            let (item_core, item_kin, _, _) = items[start];
            prefix_deco &= item_core == SKELETON_WILDCARD || item_core == '_';
            // Leading decoration is decoration by
            // category (Remy #2585 addendum): an
            // ASCII joiner before the key head
            // (`-passwordmenu`) is leading decoration
            // like its kin twin
            // (`\u{b2}passwordmenu`), never a topic
            // joiner expiring the head — there is no
            // topic before it to join. A joiner after
            // ordinary material (`/run/media/user/USB`)
            // is a segment boundary, judged by the
            // segment rules, because the prefix is no
            // longer pure decoration.
            prefix_kin |= item_kin || item_core == '_';
            let (first_core, first_kin, _, _) = items[start];
            let droppable_first = first_core == SKELETON_WILDCARD || first_core == '_' || first_kin;
            // Candidate-key prefilter: the first known
            // core letter at or after the start must
            // anchor the key spelling (first letter, or
            // second/third behind a wildcard spelling),
            // so an ordinary-word or badge flood start
            // never sets up a DP it cannot anchor.
            let next_core = items.get(start + 1).map(|(core, _, _, _)| *core);
            let splice_core =
                |core: char| core == SKELETON_WILDCARD || core == '_' || core.is_ascii_digit();
            for key in BARE_SECRET_KEYS.iter().chain(SUPPLEMENT_KEYS.iter()) {
                let key_bytes = key.as_bytes();
                let plausible = if droppable_first {
                    match next_core {
                        None => false,
                        Some(core) if splice_core(core) => true,
                        Some(core) => {
                            core as u32 == key_bytes[0] as u32
                                || (key.len() > 1 && core as u32 == key_bytes[1] as u32)
                                || (key.len() > 2 && core as u32 == key_bytes[2] as u32)
                        }
                    }
                } else if first_core as u32 != key_bytes[0] as u32 {
                    false
                } else {
                    match next_core {
                        None => true,
                        Some(core) if splice_core(core) => true,
                        Some(core) => key.len() == 1 || core as u32 == key_bytes[1] as u32,
                    }
                };
                if !plausible {
                    continue;
                }
                // Bounded DP over items x key positions:
                // a wildcard spells one to three key
                // letters, kin/joiner material may drop
                // as splice decoration, a known glyph
                // must match. Consumption is bounded by
                // key length plus splice multiplicity
                // (collapsed above), so floods stay
                // linear.
                let max_offset = (items.len() - start).min(key.len() + 16);
                // Known-letter anchor count (capped at
                // two): a wildcard glyph alone spells
                // any short key by shape, so an
                // unanchored wildcard inside an ordinary
                // word (`colleague\u{b2}menu`,
                // `menu\u{b2}today`, `fish\u{b2}chips`)
                // is badge material, never a key head;
                // the spliced key spelling is anchored
                // by its known letters.
                // Stack DP grid: key length plus splice
                // multiplicity bounds both dimensions.
                let mut reachable = [[[[false; 3]; 2]; 24]; 40];
                reachable[0][0][0][0] = true;
                // Active states only, bucketed by offset:
                // an ordinary-word start dies on its
                // second letter, so a segment flood
                // (`menu/` repeated) stays linear with a
                // small constant instead of scanning the
                // whole DP grid per start.
                let mut active: [Vec<(usize, usize, usize)>; 40] =
                    std::array::from_fn(|_| Vec::new());
                active[0].push((0, 0, 0));
                for offset in 0..=max_offset {
                    let states = std::mem::take(&mut active[offset]);
                    for (pos, kin_inside, known) in states {
                        let kin_inside = kin_inside == 1;
                        if pos == key.len() {
                            let end = start + offset;
                            // Kin after the complete key,
                            // through tail material of any
                            // shape and multiplicity, judged
                            // by the precomputed kin-after
                            // invariant above
                            // (`passwordaxes\u{ff11}menu`,
                            // `password-\u{ff11}menu`, long
                            // tails alike).
                            let kin_after = kin_after_from[end];
                            if known >= 2 && (kin_inside || leading_kin || kin_after) {
                                // Prose-exception spelling:
                                // the key span sits inside
                                // the exception word
                                // (`monkey\u{b2}menu`,
                                // `author\u{b2}menu`,
                                // `\u{b2}passportmenu`), never
                                // a credential head; a key
                                // after the exception word
                                // still arms.
                                let exception = exceptions.iter().any(|word| {
                                    dropped.starts_with(word)
                                        && start <= word.len() + 1
                                        && end <= word.len() + 2
                                });
                                if !exception {
                                    return true;
                                }
                            }
                            continue;
                        }
                        if offset >= max_offset {
                            continue;
                        }
                        let (core, kin, _, wild) = items[start + offset];
                        // Splice material inside the key
                        // spelling: kin material, a
                        // wildcard/badge glyph, a compound
                        // joiner splitting the key itself
                        // (`pa+ssword+menu`,
                        // `pa-ssword-menu` like
                        // `pa\u{b2}ssword\u{b2}menu`), or a
                        // digit spliced into it
                        // (`pa2ssword2menu`). A compound
                        // joiner or digit after the
                        // complete key is tail/topic
                        // material (`password-rotation`,
                        // `password1menu` stand), judged
                        // by the kin-after rule above.
                        // A plain compound joiner before
                        // the first key letter is a
                        // segment boundary
                        // (`/run/media/user/USB`), never
                        // splice material; kin material
                        // there is leading decoration.
                        let splice = kin
                            || core == SKELETON_WILDCARD
                            || (core == '_' && pos > 0)
                            || core.is_ascii_digit();
                        let next_kin = usize::from(kin_inside || splice);
                        if core == SKELETON_WILDCARD || core == '_' || kin || core.is_ascii_digit()
                        {
                            if !reachable[offset + 1][pos][next_kin][known] {
                                reachable[offset + 1][pos][next_kin][known] = true;
                                active[offset + 1].push((pos, next_kin, known));
                            }
                        }
                        if core == SKELETON_WILDCARD {
                            // A collapsed decoration run
                            // spells what its glyphs
                            // spelled: one to three key
                            // letters per wildcard glyph,
                            // bounded by the key length.
                            for take in 1..=(3 * usize::from(wild.max(1))) {
                                if pos + take <= key.len()
                                    && !reachable[offset + 1][pos + take][next_kin][known]
                                {
                                    reachable[offset + 1][pos + take][next_kin][known] = true;
                                    active[offset + 1].push((pos + take, next_kin, known));
                                }
                            }
                        } else if core as u32 == key.as_bytes()[pos] as u32 {
                            let next_kin = if core == '_' && !kin {
                                usize::from(kin_inside)
                            } else {
                                next_kin
                            };
                            let next_known = if core.is_ascii_alphanumeric() {
                                (known + 1).min(2)
                            } else {
                                known
                            };
                            if !reachable[offset + 1][pos + 1][next_kin][next_known] {
                                reachable[offset + 1][pos + 1][next_kin][next_known] = true;
                                active[offset + 1].push((pos + 1, next_kin, next_known));
                            }
                        }
                    }
                }
            }
        }
        false
    }
    // Judge each decode layer before the next pass
    // folds it: an encoded spelling of kin material
    // (`password%EF%BC%91menu`, `pa%32ssword%32menu`,
    // double-encoded alike) is kin in the layer that
    // spells it, whatever the folded spelling the
    // fixpoint decode would leave behind.
    let mut current = token.to_string();
    for _ in 0..32 {
        if spelling_arms(&current) {
            return true;
        }
        if !current.contains(['%', '&', '\\']) {
            return false;
        }
        let next = decode_encoded_pass(&current);
        if next == current {
            return false;
        }
        current = next;
    }
    false
}

/// Bare-key field judgement (Remy #2525 multiword
/// assembly): a bare secret key token anywhere in a
/// multiword field/item (`my password`, `the token is`)
/// arms the plain sibling judgement like the single-token
/// spelling. Joined topic forms (`password-rotation`)
/// keep their class: only whitespace-separated tokens
/// arm.
pub(crate) fn bare_key_field(s: &str) -> bool {
    // Spliced/folded kin head (Remy #2583): judged on
    // the original spelling, before the decode below
    // folds fullwidth/tag kin to ASCII and erases the
    // category the head split judges.
    if s.split_whitespace().any(spliced_key_head) {
        return true;
    }
    // Encoded whitespace spells the token boundary too
    // (`my%20password`, `my&#32;password.`): decode
    // before splitting, like the text sinks (Remy
    // #2529).
    let decoded = decode_encoded_material(s);
    let tokens: Vec<&str> = decoded.split_whitespace().collect();
    // A key before an assignment separator arms the
    // field judgement like the bare spelling
    // (`password=quot`, tag/fullwidth equals
    // spellings folded to `=` by the decode above,
    // Remy #2546): the kv shape is not a segment
    // that expires the key in list/struct sinks
    // while display judges it. Grammar kin judge
    // by category, not by block/list membership
    // (Remy #2554, #2564): any non-ASCII symbol or
    // punctuation glyph between key head and tail
    // spells the assignment separator its pinned
    // kin spell — mathematical relation kin
    // (`password\u{2242}menu`), superscript/
    // subscript/heavy equals (`password\u{207c}menu`,
    // `password\u{208c}menu`,
    // `password\u{1f7f0}menu`), and colon kin in
    // any script (`password\u{205a}menu`,
    // `password\u{1804}menu`,
    // `password\u{a60d}menu`,
    // `password\u{16ec}menu`,
    // `password\u{5c3}menu`) — while hyphen/low-line
    // joiner kin keeps the compound-topic class
    // (`password\u{2212}rotation` stands) and a
    // relation glyph trailing a core keeps its
    // badge class in `bare_secret_key`
    // (`passwor\u{2242}`). The `@`/quote and
    // sentence/bracket separator category arms the
    // head alike (`password@menu`,
    // `password'menu`, `password;menu`,
    // `password(menu`); the ASCII compound joiners
    // keep their topic/segment/path classes
    // (`password-rotation`, `password+menu`,
    // `password&menu`, `password/menu` stand, a
    // benign head `colleague@menu` cores to a
    // non-key). Grammar kin that is alphabetic or
    // ASCII-control judges by the same category
    // (Remy #2570): the modifier-letter half
    // triangular colon (`password\u{2d1}menu`,
    // alphabetic styled material like its folded
    // kin `\u{2d0}`/`\u{2f8}`) and control
    // separators (`password\u{1}menu`,
    // `password\u{7f}menu`) spell the assignment
    // separator, never a splice joining head and
    // tail into a non-key. Leading decoration is
    // joiner multiplicity in the head split alike:
    // a key segment after leading decoration
    // (`\u{2605}password\u{207c}menu`,
    // `@password@menu`, `(password)\u{207c}menu`)
    // arms like its undecorated twin, never only
    // the empty head before the first separator.
    // Field judgement only: the kv token
    // itself is not a bare key for mount-option
    // fragment judgement, where its value must
    // redact, not stand as a label.
    let assignment_separator = |c: char| {
        matches!(
            c,
            '=' | ':'
                | '@'
                | '\''
                | '"'
                | '`'
                | ';'
                | ','
                | '('
                | ')'
                | '['
                | ']'
                | '{'
                | '}'
                | '<'
                | '>'
                | '!'
                | '?'
        ) || c.is_control()
            || (!c.is_ascii()
                && !c.is_alphanumeric()
                && !c.is_whitespace()
                && !hyphen_joiner_char(c)
                && !low_line_joiner_char(c))
    };
    let token_arms = |tok: &str| {
        bare_key_field_token(tok)
            // Any key segment the assignment grammar
            // separates arms, wherever it sits: the
            // head (`password\u{207c}menu`), after
            // leading decoration
            // (`\u{2605}password\u{207c}menu`,
            // `@password@menu`), or glued-qualifier
            // (`dbpassword\u{207c}menu`).
            || tok
                .split(assignment_separator)
                .enumerate()
                .any(|(index, segment)| {
                    // The head segment judges glued
                    // (`dbpassword\u{207c}menu`); a later
                    // segment judges exact/skeleton
                    // only, so a value spelling ending
                    // in a key name
                    // (`alice?hunter2secret@host`) is
                    // credential material in value
                    // position, never a key segment
                    // arming its own host.
                    !segment.is_empty()
                        && segment.len() < tok.len()
                        && if index == 0 {
                            bare_key_field_token(segment)
                        } else {
                            bare_secret_key(segment)
                        }
                })
            // Alphanumeric grammar kin: a styled/
            // modifier glyph between key head and
            // tail spells the separator
            // (`password\u{2d1}menu`), judged by the
            // head before it. Modifier-letter kin
            // judges by category, not by styled-block
            // membership (Remy #2576): a modifier
            // letter in a block the styled table does
            // not enumerate (`password\u{a788}menu`,
            // `password\u{a7f8}menu`,
            // `password\u{a7f9}menu`, the decorated
            // `\u{2605}password\u{a788}menu`) arms
            // like its enumerated kin. The category
            // is alphanumeric, not alphabetic alone
            // (Remy #2579): superscript/fraction/
            // circled/other-script-digit kin
            // (`password\u{b2}menu`,
            // `password\u{bc}menu`,
            // `password\u{2460}menu`,
            // `password\u{660}menu`,
            // `password\u{2177}menu`) is the same
            // grammar material between head and
            // tail, so any non-ASCII alphanumeric
            // glyph there is grammar material in
            // the head split exactly as in the
            // core, where it is wildcard material.
            // A styled-letter run spelling the key
            // itself is segment material, judged
            // whole above, never split into empty
            // heads; a benign head
            // (`colleague\u{a788}menu`,
            // `colleague\u{b2}menu`) cores to a
            // non-key and stands.
            || tok
                .split(|c: char| !c.is_ascii() && c.is_alphanumeric())
                .next()
                .is_some_and(|head| head.len() < tok.len() && bare_key_field_token(head))
    };
    if tokens.len() <= 1 {
        return tokens.first().is_some_and(|tok| token_arms(tok));
    }
    // Auth-scheme words are ordinary adjectives/nouns in
    // multiword names (`Microsoft Basic Data` must not arm
    // its BOOTCAMP sibling); credential nouns
    // (`my password`, `the token is`) arm.
    tokens.iter().any(|tok| {
        token_arms(tok)
            && !matches!(
                bare_key_word(tok).trim_start_matches('_'),
                "basic" | "digest" | "negotiate" | "ntlm"
            )
    })
}

/// Cross-field Debug rendering: a bare secret key in a
/// sibling field turns a plain-judged value into its
/// apparent value; per-field redaction alone leaves both
/// halves (`label: "password"`, `filesystem:
/// "plainsecret"`).
fn debug_cross_redacted(key_bare: bool, value: &str) -> String {
    if key_bare && plain_sibling_value_judged(value) {
        "[redacted]".to_string()
    } else {
        debug_redacted(value)
    }
}

fn debug_cross_redacted_opt(key_bare: bool, value: &Option<String>) -> Option<String> {
    value.as_deref().map(|v| debug_cross_redacted(key_bare, v))
}

/// Identity sibling (letter/identifier/uuid/name) beside
/// a bare secret key: judged whatever its shape, even a
/// short letter (`C:`) or canonical uuid that plain
/// judgement alone would pass.
fn debug_cross_forced(key_bare: bool, value: &str) -> String {
    if key_bare && !value.trim().is_empty() {
        "[redacted]".to_string()
    } else {
        debug_redacted(value)
    }
}

fn debug_cross_forced_opt(key_bare: bool, value: &Option<String>) -> Option<String> {
    value.as_deref().map(|v| debug_cross_forced(key_bare, v))
}

/// Adjacent list assembly judgement: a bare-key item (or
/// a generic label item) arms the next plain value item,
/// and a bare-key item judges a preceding plain value
/// item — the list spelling of the cross-field rule
/// (`["password", "plainsecret"]`, `["colleague",
/// "hunterx"]`). Multiword spellings judge like single
/// tokens (Remy #2525): a bare key token inside a label
/// item (`"my password"`) arms, and a plain multiword
/// value (`"plain secret"`) beside a bare key is still
/// its apparent value. Sentence items, validated options
/// and prose values (`"menu today"`, `My Passport` /
/// `NTFS`) stand.
fn list_item_judged(items: &[String], idx: usize) -> bool {
    let item = items[idx].trim();
    if item.is_empty() {
        return false;
    }
    if !plain_sibling_value_judged(item) {
        return false;
    }
    let label_arms = |label: &str| -> bool {
        let label = label.trim();
        if label.is_empty() {
            return false;
        }
        if bare_key_field(label) {
            return true;
        }
        // Generic label item: its last token is the label
        // candidate (`my colleague` + value), not a
        // path/URL/option/time/function word, whose joined
        // spelling with the value is secret-bearing.
        let last = label.split_whitespace().last().unwrap_or(label);
        !last.starts_with('/')
            && !last.contains("://")
            && !known_safe_option(last)
            && !time_or_date_token(last)
            && !function_word_token(last)
            && (contains_secret_text(&format!("{last} {item}"))
                || contains_secret_text(&format!("{label} {item}")))
    };
    (idx > 0 && label_arms(&items[idx - 1]))
        || (idx + 1 < items.len() && bare_key_field(&items[idx + 1]))
}

/// Bounded redacted list items: count capped before
/// materialising (Remy #2523 unbounded assembly), each
/// item redact-before-cap, adjacent assembly judged.
fn redacted_list_items(items: &[String], cap: usize) -> Vec<String> {
    items
        .iter()
        .take(cap)
        .enumerate()
        .map(|(idx, s)| {
            if list_item_judged(items, idx) {
                "[redacted]".to_string()
            } else {
                debug_redacted(s)
            }
        })
        .collect()
}

fn debug_redacted_list(items: &[String]) -> Vec<String> {
    const CAP: usize = 64;
    let mut out = redacted_list_items(items, CAP);
    if items.len() > CAP {
        out.push(format!("… and {} more", items.len() - CAP));
    }
    out
}

/// Recognised non-secret mount options with validated value
/// shapes. These terminate a secret tail (comma, whitespace or
/// path-segment): resumption requires the validated shape, not
/// just a known key, so a secret tail shaped `uid=SECRET` or
/// `comment=SECRET` stays redacted. Free-form options
/// (comment, subvol, context, x-systemd.*) never resume.
fn known_safe_option(t: &str) -> bool {
    let (key_raw, value) = match t.split_once('=') {
        Some((k, v)) => (k, Some(v)),
        None => (t, None),
    };
    let key = key_raw.to_ascii_lowercase();
    let numeric = |v: &str| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
    match key.as_str() {
        "rw" | "ro" | "defaults" | "nofail" | "relatime" | "noatime" | "atime" | "strictatime"
        | "nodiratime" | "nosuid" | "suid" | "nodev" | "dev" | "noexec" | "exec" | "sync"
        | "async" | "dirsync" | "mand" | "nomand" | "soft" | "hard" | "intr" | "nointr"
        | "autodefrag" | "discard" | "nodiscard" | "ssd" | "nossd" | "user_xattr" | "acl"
        | "noacl" | "noauto" | "auto" | "_netdev" | "x-gvfs-show" => value.is_none(),
        "uid" | "gid" | "umask" | "fmask" | "dmask" | "codepage" | "actimeo" | "timeo"
        | "retrans" | "rsize" | "wsize" | "port" | "mountport" | "subvolid" | "minorversion" => {
            value.is_some_and(numeric)
        }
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
        "sec" => matches!(value, Some("none" | "sys" | "krb5" | "krb5i" | "krb5p")),
        "fstype" | "type" | "fs" => matches!(
            value,
            Some(
                "ext2"
                    | "ext3"
                    | "ext4"
                    | "xfs"
                    | "btrfs"
                    | "vfat"
                    | "exfat"
                    | "ntfs"
                    | "ntfs3"
                    | "cifs"
                    | "smb3"
                    | "nfs"
                    | "nfs4"
                    | "tmpfs"
                    | "proc"
                    | "sysfs"
                    | "devtmpfs"
                    | "overlay"
                    | "squashfs"
                    | "iso9660"
                    | "udf"
                    | "f2fs"
                    | "apfs"
                    | "hfsplus"
            )
        ),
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

/// Strict credential-fragment shape for a bare comma/path
/// fragment (`hunter2secret`, `970EVO`): digit/letter mix,
/// mixed case, or symbol-bearing. Long plain option names
/// (`x-systemd.automount`) and plain path segments (`photos`)
/// are not fragments by this measure.
fn strict_credential_fragment(t: &str) -> bool {
    let len = t.chars().count();
    let has_digit = t.chars().any(|c| c.is_ascii_digit());
    let has_lower = t.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = t.chars().any(|c| c.is_ascii_uppercase());
    (has_digit && (has_lower || has_upper) && len >= 4)
        || (has_lower && has_upper && len >= 9)
        || (len >= 6
            && t.chars().any(|c| matches!(c, '+' | '=' | '_'))
            && t.chars().any(|c| c.is_alphanumeric())
            && !t.contains("[redacted]"))
}

/// Redact secret-looking `key=value` / `key:value` mount options.
/// A value containing a comma splits into fragments in the raw
/// record; the fragment after a secret value is also redacted
/// when it is not itself a recognisable `key=` token, since it
/// may be the tail of the secret.
pub(crate) fn redact_mount_options(s: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut in_secret_tail = false;
    for t in s.split(',') {
        if known_safe_option(t.trim()) {
            out.push(t.to_string());
            in_secret_tail = false;
            continue;
        }
        // Whitespace inside a comma fragment: the value is
        // fragmented by whitespace or the key is spaced
        // (`password SECRETone SECRETtwo`,
        // `password=SECRETone SECRETtwo`). The token redactor
        // owns that tail; a fragment that is itself a comma
        // secret tail stays redacted whole.
        if t.contains(char::is_whitespace) {
            if in_secret_tail {
                out.push("[redacted]".to_string());
                continue;
            }
            // Whitespace around the comma separator itself
            // (`password , SECRET`, `alice , SECRET`,
            // `rw,password\t,\tSECRET`): a bare key fragment
            // with trailing whitespace still arms the next
            // fragment, and a credential-shaped fragment with
            // leading whitespace is still a bare credential.
            let trimmed = t.trim();
            if bare_secret_key(trimmed) {
                out.push(format!("{t}=[redacted]"));
                in_secret_tail = true;
                continue;
            }
            if !trimmed.contains(char::is_whitespace)
                && strict_credential_fragment(trimmed)
                && !trimmed.contains(['=', ':', ';', '/', '@', '?', '&', '#', '|', '+', '\\'])
            {
                out.push("[redacted]".to_string());
                in_secret_tail = true;
                continue;
            }
            let redacted = redact_secret_tokens(t);
            in_secret_tail = redacted
                .trim_end_matches(|c| matches!(c, '.' | ';' | ')' | ']' | '}' | '"' | '\''))
                .ends_with("[redacted]")
                // Fragment ends with a separator after a secret
                // key (`password / ,SECRET`): the value is the
                // next comma fragment.
                || trimmed
                    .char_indices()
                    .rev()
                    .next()
                    .is_some_and(|(i, sep)| {
                        (matches!(
                            sep,
                            '=' | ':' | '/' | ';' | '|' | '#' | '?' | '&' | '\\' | '+'
                        ) || buried_separator(sep))
                            && secret_segment(&trimmed[..i])
                    });
            out.push(redacted);
            continue;
        }
        // Bare secret key (`password,hunter2`): the next fragment
        // is its value. Credential-shaped values redact whatever
        // the key (`url=https://user:pass@host`).
        if bare_secret_key(t) {
            out.push(format!("{t}=[redacted]"));
            in_secret_tail = true;
            continue;
        }
        if let Some(redacted) = redact_kv_token(t).or_else(|| redact_encoded_kv(t)) {
            out.push(redacted);
            in_secret_tail = true;
            continue;
        }
        if let Some((k, v)) = t.split_once('=').or_else(|| t.split_once(':')) {
            if value_has_userinfo(v) {
                let sep = if t[..t.len() - v.len()].ends_with('=') {
                    '='
                } else {
                    ':'
                };
                out.push(format!("{k}{sep}[redacted]"));
                in_secret_tail = true;
                continue;
            }
        }
        // Generic userinfo/credential shapes under an innocent
        // key or with a non-colon separator (`alice;SECRET`,
        // `alice=SECRET`, `password://SECRET`).
        let source_redacted = redact_mount_source(t);
        let source_redacted = if source_redacted.contains("[redacted]") {
            source_redacted
        } else {
            redact_buried_separator(t).unwrap_or(source_redacted)
        };
        if source_redacted != t && source_redacted.contains("[redacted]") {
            in_secret_tail = source_redacted
                .trim_end_matches(|c| matches!(c, '.' | ';' | ')' | ']' | '}' | '"' | '\''))
                .ends_with("[redacted]");
            out.push(source_redacted);
            continue;
        }
        // Bare credential fragment (`alice,SECRETone,uid=1000`):
        // a comma fragment that is itself credential-shaped is
        // secret material even without a preceding secret key.
        if strict_credential_fragment(t)
            && !t.contains(['=', ':', ';', '/', '@', '?', '&', '#', '|', '+', '\\'])
        {
            out.push("[redacted]".to_string());
            in_secret_tail = true;
            continue;
        }
        if in_secret_tail {
            if !t.is_empty() {
                out.push("[redacted]".to_string());
            } else {
                out.push(t.to_string());
            }
            continue;
        }
        out.push(t.to_string());
    }
    out.join(",")
}

/// Query/fragment/`;`-parameter secrets: after the first secret
/// parameter the remainder is its possible tail
/// (`token=abc&x=TAIL`, `token=abc&&TAIL`, generic
/// `alice=hunter2secret&x=1`) and is dropped whole — no
/// resumption at a later key=value, however innocent it looks.
/// Non-secret parameters before the secret are kept.
fn redact_query_params(s: &str) -> String {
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
            if known_safe_option(param) {
                i += 1;
                continue;
            }
            if let Some(redacted) = redact_kv_token(param) {
                return format!("{}{redacted}", &s[..param_start]);
            }
            // Generic credential value under an innocent key.
            for (j, sep) in param.char_indices() {
                if matches!(sep, '=' | ':') && credential_shaped_head(&param[j + sep.len_utf8()..])
                {
                    return format!("{}{}{sep}[redacted]", &s[..param_start], &param[..j]);
                }
            }
        }
        i += 1;
    }
    s.to_string()
}

/// `@host...` suffix after a redacted secret, cleaned of any
/// query/path secret it carries; empty when there is no
/// host-like `@` suffix to preserve.
fn at_host_suffix(rest: &str) -> String {
    let Some(at) = rest.rfind('@') else {
        return String::new();
    };
    let suffix = &rest[at..];
    let host = suffix[1..]
        .split(['/', '?', '#', ':', ';', ','])
        .next()
        .unwrap_or("");
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        || credential_shaped_value(host)
    {
        return String::new();
    }
    let candidate = format!("[redacted]{suffix}");
    let cleaned = redact_path_secrets(&redact_query_params(&candidate));
    cleaned.strip_prefix("[redacted]").unwrap_or("").to_string()
}

/// Earliest secret introducer in a `://` prefix, as the byte
/// index to keep up to: `password=SECRET` keeps `password=`,
/// `alice:SECRET` keeps nothing (userinfo drops the user),
/// `/mnt/alice:SECRET` keeps `/mnt/`.
fn secret_introducer_cut(prefix: &str) -> Option<usize> {
    for (i, c) in prefix.char_indices() {
        match c {
            '=' | ':' | ';' | '|' | '+' | '#' | '?' | '&' | '\\' | ',' => {
                let key = &prefix[..i];
                let value = &prefix[i + c.len_utf8()..];
                if secret_option_key(key)
                    || matches!(key.to_ascii_lowercase().as_str(), "comment" | "x-comment")
                {
                    return Some(i + c.len_utf8());
                }
                if credential_shaped_head(value) {
                    if c == ':' {
                        let seg_start = key.rfind('/').map(|j| j + 1).unwrap_or(0);
                        return Some(seg_start);
                    }
                    return Some(i + c.len_utf8());
                }
            }
            '%' if percent_encoded_separator(&prefix[i..]) && secret_option_key(&prefix[..i]) => {
                return Some(i + 1);
            }
            _ => {}
        }
    }
    None
}

/// Whether an authority (text between `://`/`//` and the first
/// `/`/`?`/`#`) is incomplete userinfo: a non-port colon
/// (`alice:SECRET`, `alice:pass`), a generic separator with a
/// credential value (`alice;SECRET`), or an encoded separator
/// with a credential value (`alice%3ASECRET`). The `@` may sit
/// after a `/` inside the secret or be missing entirely.
fn authority_userinfo_incomplete(authority: &str) -> bool {
    if let Some((host, port)) = authority.rsplit_once(':') {
        let port_only = !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            && !host.contains(':');
        if authority.contains(':') && !port_only {
            return true;
        }
    }
    for (i, c) in authority.char_indices() {
        if matches!(c, ';' | '=' | '|' | '+' | '#' | '?' | '&' | '\\' | ',')
            && credential_shaped_head(&authority[i + c.len_utf8()..])
        {
            return true;
        }
        if c == '%' && percent_encoded_separator(&authority[i..]) {
            // Value after the encoded separator spelling.
            let rest = &authority[i..];
            let enc_len = if rest.get(..6).is_some_and(|head| {
                head.eq_ignore_ascii_case("%253a") || head.eq_ignore_ascii_case("%253d")
            }) {
                6
            } else {
                3
            };
            if rest.len() > enc_len && credential_shaped_head(&rest[enc_len..]) {
                return true;
            }
        }
    }
    false
}

/// Redact userinfo and secret query/fragment parameters from a
/// mount source (`//user:pass@host/share?token=...`).
///
/// The `://` scheme exception is not a shelter: a secret key
/// as the scheme (`password://SECRET`), a secret containing
/// `://` (`alice:SECRET://TAIL@host`,
/// `password=SECRET://TAIL`), and userinfo whose `@` sits
/// after a `/` inside the secret
/// (`https://alice:SECRET/TAIL@host/share`) all redact, while
/// a closed-authority innocent URL
/// (`https://example.com:8080/share`) survives.
pub(crate) fn redact_mount_source(source: &str) -> String {
    // Whitespace-fragmented secret: the token redactor owns
    // continuation fragments across whitespace.
    if source.contains(char::is_whitespace) {
        return redact_secret_tokens(source);
    }
    let mut s = source.to_string();
    if let Some(i) = s.find("://") {
        let prefix = s[..i].to_string();
        let scheme_start = prefix
            .rfind(|c| {
                matches!(
                    c,
                    '=' | ':' | '/' | ';' | '?' | '&' | '#' | ',' | '|' | '+' | '\\'
                )
            })
            .map(|j| j + 1)
            .unwrap_or(0);
        let scheme = &prefix[scheme_start..];
        let scheme_plain = !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            && scheme
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic());
        let scheme_secret = bare_secret_key(scheme) || secret_option_key(scheme);
        let sep_before = if scheme_start > 0 {
            prefix[..scheme_start].chars().last()
        } else {
            None
        };
        let context = if scheme_start > 0 {
            &prefix[..scheme_start - sep_before.map(|c| c.len_utf8()).unwrap_or(0)]
        } else {
            ""
        };
        let known_scheme = matches!(
            scheme.to_ascii_lowercase().as_str(),
            "https"
                | "http"
                | "ftp"
                | "ftps"
                | "smb"
                | "cifs"
                | "nfs"
                | "ssh"
                | "git"
                | "ldap"
                | "ldaps"
                | "postgres"
                | "postgresql"
                | "mysql"
                | "redis"
                | "mongodb"
                | "amqp"
                | "ws"
                | "wss"
                | "file"
        );
        let url_like_key = matches!(
            context.to_ascii_lowercase().as_str(),
            "url"
                | "uri"
                | "proxy"
                | "redirect"
                | "endpoint"
                | "remote"
                | "href"
                | "link"
                | "address"
                | "host"
                | "server"
                | "source"
                | "target"
                | "location"
                | "callback"
                | "return"
                | "next"
                | "continue"
        );
        // Innocent scheme contexts: a pure scheme, a known
        // scheme under a plain key (`url=https://...`), a
        // custom scheme under a URL-like key, or a clean path
        // prefix (`/mnt/data://example.com/share`). Anything
        // else means the `://` sits inside a secret value.
        let innocent_context = scheme_plain
            && !scheme_secret
            && (scheme_start == 0
                || (sep_before == Some('=')
                    && !context.contains([':', '/', ';', '?', '&', '#', ',', '|', '+', '\\'])
                    && !secret_option_key(context)
                    && (known_scheme || url_like_key))
                || (sep_before == Some('/')
                    && context.starts_with('/')
                    && redact_path_secrets(context) == context
                    && !context
                        .contains([':', '=', ';', '?', '&', '#', ',', '|', '+', '\\', '@'])));
        if !innocent_context {
            if scheme_secret && (scheme_start == 0 || sep_before == Some('/')) {
                return format!("{prefix}://[redacted]{}", at_host_suffix(&s[i + 3..]));
            }
            if let Some(cut) = secret_introducer_cut(&prefix) {
                return format!(
                    "{}[redacted]{}",
                    &prefix[..cut],
                    at_host_suffix(&s[i + 3..])
                );
            }
            return format!("{prefix}://[redacted]{}", at_host_suffix(&s[i + 3..]));
        }
        s = redact_authority(s, i + 3);
    } else if s.starts_with("//") {
        s = redact_authority(s, 2);
    }
    // Query/fragment/`;`-parameter secrets, then secret
    // key=value in a path segment (`//server/share/password=...`).
    redact_path_secrets(&redact_query_params(&s))
}

/// Redact the authority starting at `start` in `s` when it is
/// userinfo: `@` inside the authority, incomplete userinfo
/// whose `@` sits after a `/` inside the secret (or is
/// missing), or a credential-shaped unclosed authority.
fn redact_authority(s: String, start: usize) -> String {
    let rest = s[start..].to_string();
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some(at) = authority.rfind('@') {
        let before = &authority[..at];
        if !before.is_empty() && !before.ends_with('=') {
            return format!("{}[redacted]{}", &s[..start], &rest[at..]);
        }
        return s;
    }
    if authority_userinfo_incomplete(authority)
        || (credential_shaped_value(authority) && rest.contains('@'))
    {
        let suffix = at_host_suffix(&rest);
        return format!("{}[redacted]{suffix}", &s[..start]);
    }
    if authority_end == rest.len() && credential_shaped_value(authority) {
        return format!("{}[redacted]", &s[..start]);
    }
    s
}

/// Generic separator with a credential value in a path segment
/// (`alice;SECRET`, `alice=SECRET`, `alice:SECRET`): byte
/// index to keep up to (separator included) and whether the
/// separator is a colon (userinfo, drop the user).
fn generic_sep_credential(seg: &str) -> Option<(usize, bool)> {
    for (i, c) in seg.char_indices() {
        if matches!(
            c,
            ':' | ';' | '=' | '|' | '+' | '#' | '?' | '&' | '\\' | ','
        ) && i > 0
            && !(c == '\\' && is_udev_escape_value(&seg[i + c.len_utf8()..]))
            && credential_value_shape(&seg[i + c.len_utf8()..])
        {
            return Some((i + c.len_utf8(), c == ':'));
        }
    }
    None
}

/// Encoded separator with a credential value
/// (`alice%3ASECRET`, `alice%253DSECRET`): byte index of the
/// `%` to keep up to.
fn encoded_credential_cut(seg: &str) -> Option<usize> {
    let lower = seg.to_ascii_lowercase();
    for enc in [
        "%253a", "%253d", "%253b", "%2520", "%2509", "%3a", "%3d", "%3b", "%20", "%09", "%0a",
        "%0d",
    ] {
        if let Some(i) = lower.find(enc) {
            if i > 0 && credential_shaped_head(&seg[i + enc.len()..]) {
                return Some(i);
            }
        }
    }
    None
}

/// Redact `key=secret` / `key:secret` segments embedded in a
/// path or label (`/mnt/password=hunter2`), segment by segment.
/// Any `@` segment is userinfo (`alice;SECRET@host`,
/// `alice%3ASECRET@host`, plain `alice@host`) except a
/// snapshot spelling (`@home`, `subvol=@home`); a secret
/// segment followed by an `@` segment suppresses everything
/// through the `@` (`alice:SECRET/TAIL@host` -> `[redacted]@host`);
/// a credential-shaped segment after a secret segment is its
/// slash-fragment tail, while a plain segment resumes
/// (`/mnt/password=SECRET/photos`).
pub(crate) fn redact_path_secrets(path: &str) -> String {
    if path.contains(char::is_whitespace) {
        return redact_secret_tokens(path);
    }
    let segments: Vec<&str> = path.split('/').collect();
    // Suffix `@` presence, precomputed so a token full of
    // slashes does not make segment checking quadratic.
    let mut later_at_suffix = vec![false; segments.len() + 1];
    for idx in (0..segments.len()).rev() {
        later_at_suffix[idx] = later_at_suffix[idx + 1] || segments[idx].contains('@');
    }
    let mut out = String::with_capacity(path.len());
    let mut suppress_until_at = false;
    let mut tail_credential = false;
    // A bare secret-key segment (`/mnt/password/SECRET`): the
    // slash is the separator, so the next segment is its value,
    // like a bare comma key fragment. Strong keys
    // (`password`/`token`/...) redact whatever follows; weak
    // keys that are also ordinary directory names (`user`,
    // `key`, `account`) redact only a credential-shaped next
    // segment, so `/run/media/user/USB` survives.
    let mut secret_key_segment: Option<bool> = None;
    for (idx, seg) in segments.iter().enumerate() {
        if suppress_until_at {
            if let Some(at) = seg.rfind('@') {
                out.push_str(&seg[at..]);
                suppress_until_at = false;
                tail_credential = true;
            }
            continue;
        }
        if idx > 0 {
            out.push('/');
        }
        if seg.is_empty() {
            continue;
        }
        if let Some(strong) = secret_key_segment.take() {
            if strong || credential_shaped_head(seg) || strict_credential_fragment(seg) {
                out.push_str("[redacted]");
                tail_credential = true;
                suppress_until_at = later_at_suffix[idx + 1];
                continue;
            }
            // Weak key, innocent next segment: fall through.
        }
        if known_safe_option(seg) {
            out.push_str(seg);
            tail_credential = false;
            continue;
        }
        let later_at = later_at_suffix[idx + 1];
        // `@` segment: userinfo whatever separator introduced
        // the secret, snapshot spellings excepted.
        if let Some(at) = seg.rfind('@') {
            let before = &seg[..at];
            if before.is_empty()
                || (before.ends_with('=') && !secret_option_key(before.trim_end_matches('=')))
            {
                out.push_str(&redact_query_params(seg));
                tail_credential = false;
            } else {
                out.push_str("[redacted]");
                out.push_str(&seg[at..]);
                tail_credential = true;
            }
            continue;
        }
        if let Some(redacted) = redact_encoded_kv(seg) {
            out.push_str(&redacted);
            tail_credential = true;
            suppress_until_at = later_at;
            continue;
        }
        if let Some(cut) = encoded_credential_cut(seg) {
            out.push_str(&seg[..cut]);
            out.push_str("[redacted]");
            tail_credential = true;
            suppress_until_at = later_at;
            continue;
        }
        if let Some(redacted) = redact_kv_token(seg) {
            out.push_str(&redacted);
            tail_credential = true;
            suppress_until_at = later_at;
            continue;
        }
        let query_redacted = redact_query_params(seg);
        if query_redacted != *seg {
            tail_credential = query_redacted.ends_with("[redacted]");
            out.push_str(&query_redacted);
            suppress_until_at = later_at && tail_credential;
            continue;
        }
        if let Some(redacted) = redact_buried_separator(seg) {
            out.push_str(&redacted);
            tail_credential = true;
            suppress_until_at = later_at;
            continue;
        }
        // Octal/udev escape segment (`\057etc`, `\x20Stick`):
        // canonical escaped identity, not a separator secret.
        let escape_segment = (seg.len() >= 4
            && seg.starts_with('\\')
            && seg[1..4].bytes().all(|b| b.is_ascii_digit())
            && seg[4..]
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.')))
            || (seg.starts_with("\\x")
                && seg.len() >= 4
                && seg[2..4].bytes().all(|b| b.is_ascii_hexdigit())
                && seg[4..]
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.')));
        if escape_segment && !tail_credential {
            out.push_str(seg);
            continue;
        }
        if let Some((keep, is_colon)) = generic_sep_credential(seg) {
            if is_colon {
                out.push_str("[redacted]");
            } else {
                out.push_str(&seg[..keep]);
                out.push_str("[redacted]");
            }
            tail_credential = true;
            suppress_until_at = later_at;
            continue;
        }
        if tail_credential && strict_credential_fragment(seg) {
            out.push_str("[redacted]");
            suppress_until_at = later_at;
            continue;
        }
        out.push_str(seg);
        tail_credential = false;
        secret_key_segment =
            if bare_secret_key(seg) || (secret_option_key(seg) && seg.contains(['_', '-', '.'])) {
                Some(
                    matches!(
                        bare_key_word(seg).trim_start_matches('_'),
                        "password"
                            | "passwd"
                            | "passphrase"
                            | "pass"
                            | "pwd"
                            | "secret"
                            | "token"
                            | "credential"
                            | "credentials"
                            | "api_key"
                            | "apikey"
                            | "access_key"
                            | "private_key"
                            | "bearer"
                            | "basic"
                            | "digest"
                            | "negotiate"
                            | "ntlm"
                            | "authorization"
                            | "cookie"
                            | "signature"
                            | "jwt"
                            | "otp"
                            | "pin"
                            | "bindpw"
                            | "oauth"
                            | "psk"
                            | "seed"
                            | "mnemonic"
                    ) || seg.contains(['_', '-', '.']),
                )
            } else {
                None
            };
    }
    out
}

pub fn parse_block_stat(text: &str) -> Option<(u64, u64, u64)> {
    // Kernel shape only (proof168, cf. diskstats proof143):
    // one line, ASCII-space column padding, optional one
    // trailing LF; tab/NBSP/CR/trailing space/second line
    // mint nothing.
    if text.len() > 4096 {
        return None;
    }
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
#[derive(Clone, PartialEq, Eq)]
pub enum Health {
    Unknown(String),
    Signals(HealthSignals),
}

impl Health {
    pub fn label(&self) -> String {
        match self {
            Health::Unknown(why) => format!("Health unknown ({})", display_safe(why)),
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
        // Inconsistent usage (free/available above total, from a
        // hostile or buggy source) must not mint >100% bars.
        ((part as f64 / whole as f64 * 100.0) as f32).clamp(0.0, 100.0)
    }
}

#[derive(Clone, Default, PartialEq)]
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
        // Never mint an escaping path from a hostile name
        // (`../../etc`): only a plain block-device spelling gets
        // the `/dev/` prefix; anything else stays the bare name
        // and every execution path refuses it as implausible.
        let candidate = format!("/dev/{}", self.name);
        if clean_block_source(&candidate) {
            candidate
        } else {
            self.name.clone()
        }
    }
    pub fn is_mounted(&self) -> bool {
        !self.mount_points.is_empty()
    }
    pub fn has_system_mount(&self) -> bool {
        self.mount_points.iter().any(|m| is_system_mount(m))
    }
    pub fn display_name(&self) -> String {
        match &self.label {
            Some(l) if !l.is_empty() => {
                format!("{} ({})", display_safe(l), display_safe(&self.name))
            }
            _ => display_safe(&self.name),
        }
    }
}

#[derive(Clone, PartialEq)]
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
            _ => {
                let candidate = format!("/dev/{}", self.name);
                if clean_block_source(&candidate) {
                    candidate
                } else {
                    self.name.clone()
                }
            }
        }
    }
    pub fn display_name(&self) -> String {
        if let Some(m) = &self.mapper_name {
            return format!("{} ({})", display_safe(m), display_safe(&self.name));
        }
        match &self.model {
            Some(m) if !m.is_empty() => {
                format!("{} ({})", display_safe(m), display_safe(&self.name))
            }
            _ => display_safe(&self.name),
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

#[derive(Clone, Default, PartialEq)]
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

// Manual Debug impls: derived Debug would print hand-built
// labels/models/mount options/sources verbatim, so a secret-shaped
// field (`password=...` in a label, credential mount options)
// would leak into logs. Field names/order match the derives;
// only secret-shaped values are redacted.
impl std::fmt::Debug for HealthSignals {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HealthSignals")
            .field("device_state", &debug_redacted_opt(&self.device_state))
            .field("firmware", &debug_redacted_opt(&self.firmware))
            .field("transport", &debug_redacted_opt(&self.transport))
            .field("reads_completed", &self.reads_completed)
            .field("writes_completed", &self.writes_completed)
            .field("io_in_progress", &self.io_in_progress)
            .finish()
    }
}
impl std::fmt::Debug for Health {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Health::Unknown(why) => f
                .debug_tuple("Unknown")
                .field(&debug_redacted(why))
                .finish(),
            Health::Signals(sig) => f.debug_tuple("Signals").field(sig).finish(),
        }
    }
}
impl std::fmt::Debug for Partition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Cross-field assembly: a bare secret key in any
        // free-text field judges plain/identity siblings.
        let label_bare = self.label.as_deref().is_some_and(bare_key_field);
        let filesystem_bare = self.filesystem.as_deref().is_some_and(bare_key_field);
        let name_bare = bare_key_field(&self.name);
        let any_bare = label_bare || filesystem_bare || name_bare;
        f.debug_struct("Partition")
            .field(
                "name",
                &debug_cross_forced(label_bare || filesystem_bare, &self.name),
            )
            .field("parent", &debug_cross_forced(any_bare, &self.parent))
            .field("number", &self.number)
            .field("size_bytes", &self.size_bytes)
            .field("start_sector", &self.start_sector)
            .field(
                "filesystem",
                &debug_cross_redacted_opt(label_bare || name_bare, &self.filesystem),
            )
            .field(
                "label",
                &debug_cross_redacted_opt(filesystem_bare || name_bare, &self.label),
            )
            .field("uuid", &debug_cross_forced_opt(any_bare, &self.uuid))
            .field("mount_points", &debug_redacted_list(&self.mount_points))
            .field("usage", &self.usage)
            .field("read_only", &self.read_only)
            .finish()
    }
}
impl std::fmt::Debug for Disk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label_bare = self.label.as_deref().is_some_and(bare_key_field);
        let filesystem_bare = self.filesystem.as_deref().is_some_and(bare_key_field);
        let name_bare = bare_key_field(&self.name);
        let any_bare = label_bare || filesystem_bare || name_bare;
        // Bounded assembly: a hand-built partition list
        // must not mint unbounded Debug.
        let partitions: Vec<&Partition> = self.partitions.iter().take(64).collect();
        let mut dbg = f.debug_struct("Disk");
        dbg.field(
            "name",
            &debug_cross_forced(label_bare || filesystem_bare, &self.name),
        )
        .field("kind", &self.kind)
        .field("model", &debug_cross_redacted_opt(any_bare, &self.model))
        .field("vendor", &debug_cross_redacted_opt(any_bare, &self.vendor))
        .field(
            "mapper_name",
            &debug_cross_redacted_opt(any_bare, &self.mapper_name),
        )
        .field("size_bytes", &self.size_bytes)
        .field("removable", &self.removable)
        .field("read_only", &self.read_only)
        .field("rotational", &self.rotational)
        .field("partitions", &partitions);
        if self.partitions.len() > 64 {
            dbg.field(
                "partitions_truncated",
                &format!("… and {} more", self.partitions.len() - 64),
            );
        }
        dbg.field("mount_points", &debug_redacted_list(&self.mount_points))
            .field(
                "filesystem",
                &debug_cross_redacted_opt(label_bare || name_bare, &self.filesystem),
            )
            .field(
                "label",
                &debug_cross_redacted_opt(filesystem_bare || name_bare, &self.label),
            )
            .field("uuid", &debug_cross_forced_opt(any_bare, &self.uuid))
            .field("usage", &self.usage)
            .field("health", &self.health)
            .finish()
    }
}
impl std::fmt::Debug for Volume {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let source_bare = bare_key_field(&self.source);
        let mount_bare = bare_key_field(&self.mount_point);
        let filesystem_bare = bare_key_field(&self.filesystem);
        let options = if (source_bare || mount_bare || filesystem_bare)
            && plain_sibling_value_judged(&self.options)
        {
            "[redacted]".to_string()
        } else {
            debug_redacted_options(&self.options)
        };
        f.debug_struct("Volume")
            .field(
                "source",
                &debug_cross_redacted(mount_bare || filesystem_bare, &self.source),
            )
            .field(
                "mount_point",
                &debug_cross_redacted(source_bare || filesystem_bare, &self.mount_point),
            )
            .field(
                "filesystem",
                &debug_cross_redacted(source_bare || mount_bare, &self.filesystem),
            )
            .field("options", &options)
            .field("read_only", &self.read_only)
            .field("usage", &self.usage)
            .finish()
    }
}
impl std::fmt::Debug for DiskSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let disks: Vec<&Disk> = self.disks.iter().take(64).collect();
        let volumes: Vec<&Volume> = self.volumes.iter().take(64).collect();
        let mut dbg = f.debug_struct("DiskSnapshot");
        dbg.field("captured_at", &self.captured_at)
            .field("disks", &disks);
        if self.disks.len() > 64 {
            dbg.field(
                "disks_truncated",
                &format!("… and {} more", self.disks.len() - 64),
            );
        }
        dbg.field("volumes", &volumes);
        if self.volumes.len() > 64 {
            dbg.field(
                "volumes_truncated",
                &format!("… and {} more", self.volumes.len() - 64),
            );
        }
        dbg.field(
            "shadowed_mount_points",
            &debug_redacted_list(&self.shadowed_mount_points),
        )
        .field("note", &debug_redacted(&self.note))
        .field("warnings", &debug_redacted_list(&self.warnings))
        .finish()
    }
}
impl std::fmt::Debug for ProcPartition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcPartition")
            .field("major", &self.major)
            .field("minor", &self.minor)
            .field("size_bytes", &self.size_bytes)
            .field("name", &debug_redacted(&self.name))
            .finish()
    }
}
impl std::fmt::Debug for RawDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawDevice")
            .field("name", &debug_redacted(&self.name))
            .field("size_bytes", &self.size_bytes)
            .field("model", &debug_redacted_opt(&self.model))
            .field("vendor", &debug_redacted_opt(&self.vendor))
            .field("mapper_name", &debug_redacted_opt(&self.mapper_name))
            .field("removable", &self.removable)
            .field("read_only", &self.read_only)
            .field("rotational", &self.rotational)
            .field("health_signals", &self.health_signals)
            .field("partitions", &self.partitions)
            .finish()
    }
}
impl std::fmt::Debug for RawPartition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RawPartition")
            .field("name", &debug_redacted(&self.name))
            .field("size_bytes", &self.size_bytes)
            .field("start_sector", &self.start_sector)
            .field("read_only", &self.read_only)
            .finish()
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

#[derive(Clone, Default, PartialEq)]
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
        // Reasons can carry hostile names/paths: redact, escape
        // and cap them, and cap the warning list itself so a
        // flood of distinct reasons cannot grow the snapshot
        // (or its JSON) without bound. The incomplete marker
        // itself is never dropped by the cap.
        let reason: String = display_safe(reason).chars().take(512).collect();
        let warning = format!("{MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX} {reason}");
        if self.warnings.contains(&warning) {
            return;
        }
        if self.warnings.len() < 128 {
            self.warnings.push(warning);
        } else if self.mount_knowledge_complete() {
            self.warnings.push(format!(
                "{MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX} further warnings suppressed"
            ));
        }
    }
    pub fn freshness_label(&self, now: i64, max_age_secs: i64) -> String {
        freshness_label(self.captured_at, now, max_age_secs)
    }
    pub fn total_capacity_bytes(&self) -> u64 {
        // Device-mapper/loop devices usually re-present space that is
        // already counted on a physical/virtual disk; only sum the
        // underlying disks to avoid double counting.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        self.disks
            .iter()
            .filter(|d| {
                matches!(
                    d.kind,
                    DiskKind::Physical | DiskKind::Virtual | DiskKind::PersistentMemory
                ) && seen.insert(d.name.as_str())
            })
            .fold(0u64, |a, d| a.saturating_add(d.size_bytes))
    }
    pub fn partition_count(&self) -> usize {
        self.disks
            .iter()
            .fold(0usize, |a, d| a.saturating_add(d.partitions.len()))
    }
    pub fn mounted_volume_count(&self) -> usize {
        self.volumes.len()
    }
    /// Usage of the volume mounted at `path`, if present.
    pub fn usage_at(&self, path: &str) -> Option<Usage> {
        // Duplicate mount points are ambiguous (stacked layers
        // have different usage): never first-wins.
        let mut hits = self.volumes.iter().filter(|v| v.mount_point == path);
        match (hits.next(), hits.next()) {
            (Some(v), None) => v.usage,
            _ => None,
        }
    }
    pub fn find_disk(&self, id: &str) -> Option<&Disk> {
        // A duplicated kernel name names no single disk.
        let mut hits = self.disks.iter().filter(|d| d.name == id);
        match (hits.next(), hits.next()) {
            (Some(d), None) => Some(d),
            _ => None,
        }
    }
    pub fn find_partition(&self, id: &str) -> Option<(&Disk, &Partition)> {
        let mut hits = self
            .disks
            .iter()
            .flat_map(|d| d.partitions.iter().map(move |p| (d, p)))
            .filter(|(_, p)| p.name == id);
        match (hits.next(), hits.next()) {
            (Some(hit), None) => Some(hit),
            _ => None,
        }
    }
}

// ---------- classification helpers ----------

pub fn classify_disk(name: &str) -> DiskKind {
    // Grammar, not prefix: "loopfoo"/"sd"/"nvme" (a controller,
    // not a namespace) must not mint a kind — kind drives
    // display rank and capacity accounting, so a spoofed prefix
    // would present an unknown device as measured physical
    // storage. Partition names classify by their disk family.
    fn digits(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }
    fn digit_family(name: &str, prefix: &str) -> bool {
        // <prefix><digits> with an optional p<partition> tail.
        let Some(rest) = name.strip_prefix(prefix) else {
            return false;
        };
        match rest.split_once('p') {
            Some((disk, part)) => digits(disk) && digits(part) && !part.starts_with('0'),
            None => digits(rest),
        }
    }
    fn letter_family(name: &str, prefix: &str) -> bool {
        // <prefix><letters> with an optional partition number.
        let Some(rest) = name.strip_prefix(prefix) else {
            return false;
        };
        let letters = rest.trim_end_matches(|c: char| c.is_ascii_digit());
        !letters.is_empty()
            && letters.bytes().all(|b| b.is_ascii_lowercase())
            && (letters.len() == rest.len() || !rest[letters.len()..].starts_with('0'))
    }
    if name.strip_prefix("dm-").is_some_and(|rest| digits(rest)) {
        DiskKind::DeviceMapper
    } else if digit_family(name, "loop") {
        DiskKind::Loop
    } else if digit_family(name, "pmem") {
        DiskKind::PersistentMemory
    } else if letter_family(name, "vd") || letter_family(name, "xvd") {
        DiskKind::Virtual
    } else if letter_family(name, "sd")
        || letter_family(name, "hd")
        || digit_family(name, "mmcblk")
        || digit_family(name, "sr")
        || digit_family(name, "fd")
        || nvme_namespace_name(name)
    {
        DiskKind::Physical
    } else {
        DiskKind::Unknown
    }
}

/// `nvme<ctl>n<ns>` or the multipath form `nvme<ctl>c<path>n<ns>`,
/// each with an optional `p<partition>` tail. A bare controller
/// (`nvme0`, `nvme0c0`) is not a namespace disk.
pub(crate) fn nvme_namespace_name(name: &str) -> bool {
    fn digits(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
    }
    let Some(rest) = name.strip_prefix("nvme") else {
        return false;
    };
    let Some((ctrl, ns)) = rest.split_once('n') else {
        return false;
    };
    let ctrl_ok = match ctrl.split_once('c') {
        Some((a, b)) => digits(a) && digits(b),
        None => digits(ctrl),
    };
    if !ctrl_ok {
        return false;
    }
    match ns.split_once('p') {
        Some((ns, part)) => digits(ns) && digits(part) && !part.starts_with('0'),
        None => digits(ns),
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
    for prefix in ["sr", "md", "zram", "fd"] {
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
    for prefix in [
        "nvme", "mmcblk", "pmem", "loop", "nbd", "ram", "md", "zram", "sr", "fd",
    ] {
        if let Some(rest) = partition.strip_prefix(prefix) {
            if let Some(idx) = rest.rfind('p') {
                let (disk_rest, num) = rest.split_at(idx);
                let num = &num[1..];
                let disk_ok = if prefix == "nvme" {
                    // nvme<ctl>n<ns> and multipath
                    // nvme<ctl>c<path>n<ns>.
                    match disk_rest.split_once('n') {
                        Some((ctl, ns)) => {
                            let ctl_ok = match ctl.split_once('c') {
                                Some((a, b)) => digits(a) && digits(b),
                                None => digits(ctl),
                            };
                            ctl_ok && digits(ns)
                        }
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

/// Join mount points for display, escaped and secret-redacted
/// (see above), capped so a hostile mount list cannot mint an
/// unbounded display string.
pub fn display_mounts(mounts: &[String]) -> String {
    let mut out: Vec<String> = mounts.iter().take(64).map(|m| display_safe(m)).collect();
    if mounts.len() > 64 {
        out.push(format!("… and {} more", mounts.len() - 64));
    }
    out.join(", ")
}

/// Mount points whose unmount/format must always be refused.
/// Whole subtrees count: a separate filesystem on `/home/alice`,
/// `/var/lib/docker`, `/root/data` or `/efi/...` is system state
/// just as much as the parent mount. Removable-media locations
/// are the exception and are never system mounts.
pub fn is_system_mount(path: &str) -> bool {
    // Fail closed on spellings that cannot be a plain absolute
    // mount point: empty, relative (`home/alice`), drive-relative
    // (`C:Windows`), UNC/device paths (`\\server\share`,
    // `\\?\C:\Windows`), and control/format-spoof characters
    // (tab/newline are legal in a mount point and stay allowed).
    // A hand-built volume with such a mount point must never read
    // as a removable data mount.
    if path.is_empty()
        || path.starts_with("\\\\")
        || path
            .chars()
            .any(|c| (c.is_control() && !matches!(c, '\t' | '\n')) || is_format_spoof(c))
    {
        return true;
    }
    {
        let b = path.as_bytes();
        let drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
        if !drive && !path.starts_with('/') {
            return true;
        }
        if drive && b.len() > 2 && !matches!(b[2], b'/' | b'\\') {
            return true;
        }
    }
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
    // Kernel fstype names are lowercase; a case variant in a
    // hand-built volume is the same pseudo filesystem, not a
    // data volume to probe or offer for unmount.
    [
        "proc",
        "sysfs",
        "devtmpfs",
        "devpts",
        "cgroup",
        "cgroup2",
        "pstore",
        "securityfs",
        "debugfs",
        "tracefs",
        "configfs",
        "fusectl",
        "mqueue",
        "hugetlbfs",
        "binfmt_misc",
        "autofs",
        "bpf",
        "nsfs",
        "ramfs",
        "efivarfs",
        "selinuxfs",
        "smackfs",
        "rpc_pipefs",
        "nfsd",
        "resctrl",
        "xenfs",
        "fuse.portal",
    ]
    .iter()
    .any(|p| fs.eq_ignore_ascii_case(p))
}

// ---------- parsers (pure, unit-tested) ----------

#[derive(Clone, PartialEq, Eq)]
pub struct ProcPartition {
    pub major: u32,
    pub minor: u32,
    pub size_bytes: u64,
    pub name: String,
}

/// Parse `/proc/partitions`. `#blocks` is in 1 KiB units.
pub fn parse_proc_partitions(text: &str) -> Vec<ProcPartition> {
    parse_proc_partitions_checked(text).0
}

/// Like [`parse_proc_partitions`], plus whether the table was
/// read completely: `false` on a missing final newline (a
/// truncated last record), interior blank lines, more than 8192
/// records, duplicate names/ids, or any non-header row that
/// could not be parsed. A skipped row could be the partition
/// holding a system mount, so skipping is never "absent".
pub fn parse_proc_partitions_checked(text: &str) -> (Vec<ProcPartition>, bool) {
    let mut out: Vec<ProcPartition> = Vec::new();
    let mut complete = !text.is_empty() && text.ends_with('\n');
    let mut header_seen = false;
    let mut seen_records = 0usize;
    // Hash dedupe: a linear scan per row is quadratic on a
    // crafted 8192-row file.
    let mut seen_names: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut seen_ids: std::collections::HashSet<(u32, u32)> = std::collections::HashSet::new();
    let mut lines = text.split('\n').peekable();
    let mut idx = 0usize;
    while let Some(line) = lines.next() {
        let is_last = lines.peek().is_none();
        let cur = idx;
        idx += 1;
        if line.is_empty() {
            // The final empty segment is the trailing newline;
            // one blank line after the kernel header is kernel
            // shape. Any other blank line is a lost record.
            if !(is_last && text.ends_with('\n')) && !(cur == 1 && header_seen) {
                complete = false;
            }
            continue;
        }
        if cur == 0 && line == "major minor  #blocks  name" {
            header_seen = true;
            continue;
        }
        seen_records += 1;
        if seen_records > 8192 {
            complete = false;
            break;
        }
        if line.len() > 4096 {
            complete = false;
            continue;
        }
        // Kernel shape only (proof168): ASCII spaces (leading
        // padding is the kernel's column alignment), no tab/
        // NBSP/CR/trailing padding.
        if line.ends_with(' ') || line.chars().any(|c| c != ' ' && c.is_whitespace()) {
            complete = false;
            continue;
        }
        let f: Vec<&str> = line.split(' ').filter(|x| !x.is_empty()).collect();
        if f.len() != 4 {
            complete = false;
            continue;
        }
        let (Some(major), Some(minor), Some(blocks)) = (
            canonical_u64(f[0]).and_then(|v| u32::try_from(v).ok()),
            canonical_u64(f[1]).and_then(|v| u32::try_from(v).ok()),
            canonical_u64(f[2]),
        ) else {
            complete = false;
            continue;
        };
        let Some(size_bytes) = blocks.checked_mul(1024) else {
            complete = false;
            continue;
        };
        if (major, minor) == (0, 0)
            || !clean_device_name(f[3])
            || seen_names.contains(f[3])
            || seen_ids.contains(&(major, minor))
        {
            complete = false;
            continue;
        }
        seen_names.insert(f[3]);
        seen_ids.insert((major, minor));
        out.push(ProcPartition {
            major,
            minor,
            size_bytes,
            name: f[3].to_string(),
        });
    }
    if seen_records == 0 && !header_seen {
        complete = false;
    }
    (out, complete)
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
    // A missing final newline means the last record may be
    // truncated (`/hom` for `/home`); an interior blank line is
    // a lost record. Both are incomplete, never "unmounted".
    let mut complete = !text.is_empty() && text.ends_with('\n');
    let mut lines = text.split('\n').peekable();
    let mut seen = 0usize;
    while let Some(line) = lines.next() {
        if line.is_empty() {
            if !(lines.peek().is_none() && text.ends_with('\n')) {
                complete = false;
            }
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
        if line.len() > 16384
            || line.starts_with(' ')
            || line.ends_with(' ')
            || line.contains("  ")
            || line.chars().any(|c| c != ' ' && c.is_whitespace())
        {
            complete = false;
            continue;
        }
        let f: Vec<&str> = line.split(' ').collect();
        if f.len() != 6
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
            source: redact_display_text(&source, 4096),
            mount_point: redact_display_text(&mount_point, 4096),
            filesystem: f[2].to_string(),
            options: redact_mount_options_text(&options, 4096),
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
    let s = clean_stored_text(text.trim().trim_matches('\0').trim(), 512);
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
#[derive(Clone, Default)]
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

#[derive(Clone, Default)]
pub struct RawPartition {
    pub name: String,
    pub size_bytes: u64,
    pub start_sector: Option<u64>,
    pub read_only: bool,
}

fn push_capped_warning(warnings: &mut Vec<String>, warning: String) {
    // Redact a scan window past the cap first: warnings can
    // carry hostile names/paths, and capping raw text at 640
    // leaked a straddling secret's prefix into the snapshot.
    const CAP: usize = 640;
    let redacted = redact_before_cap(&warning, CAP, 2048);
    let truncated = warning.char_indices().nth(CAP).is_some() || redacted.chars().count() > CAP;
    let warning: String = redacted.chars().take(CAP).collect();
    let warning = if truncated {
        format!("{warning}…[truncated]")
    } else {
        warning
    };
    if warnings.contains(&warning) {
        return;
    }
    if warnings.len() < 128 {
        warnings.push(warning);
    } else if !warnings
        .iter()
        .any(|w| w.starts_with(MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX))
    {
        warnings.push(format!(
            "{MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX} further warnings suppressed"
        ));
    }
}

/// udev escapes label bytes as `\xNN` in `/dev/disk/by-label/`
/// names (a space is `\x20`, a slash `\x2f`); a mount source
/// naming that path carries the escaped spelling.
fn decode_udev_escape(s: &str) -> Option<String> {
    if !s.contains('\\') {
        return Some(s.to_string());
    }
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 3 >= bytes.len() || bytes[i + 1] != b'x' {
                return None;
            }
            let hi = (bytes[i + 2] as char).to_digit(16)?;
            let lo = (bytes[i + 3] as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn is_block_like_source(source: &str) -> bool {
    source.starts_with("/dev/")
        && !matches!(
            source,
            "/dev/null"
                | "/dev/zero"
                | "/dev/full"
                | "/dev/random"
                | "/dev/urandom"
                | "/dev/mapper/control"
        )
}

/// Assemble a snapshot from raw devices + mounts + label/uuid maps +
/// a usage lookup. Pure: the Linux sampler feeds it real data, tests
/// feed it fixtures.
///
/// Hand-built input is revalidated like parsed input: counts and
/// field lengths are capped, duplicate/invalid device or partition
/// names, parent mismatches, out-of-bounds or overlapping
/// partitions, and mounts that cannot be attributed to a known
/// device all mark mount knowledge incomplete (mutations fail
/// closed) rather than minting a clean-looking snapshot.
pub fn assemble_snapshot(
    devices: Vec<RawDevice>,
    mounts: Vec<Volume>,
    labels: &HashMap<String, String>,
    uuids: &HashMap<String, String>,
    usage_for: &dyn Fn(&str) -> Option<Usage>,
) -> DiskSnapshot {
    let mut warnings: Vec<String> = Vec::new();
    let incomplete = |warnings: &mut Vec<String>, reason: String| {
        push_capped_warning(
            warnings,
            format!("{MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX} {reason}"),
        );
    };

    // --- caps on unbounded hand-built input ---
    let mut devices = devices;
    if devices.len() > 8192 {
        incomplete(
            &mut warnings,
            format!("device list truncated at 8192 of {} entries", devices.len()),
        );
        devices.truncate(8192);
    }
    let mut partition_budget = 65_536usize;
    for dev in &mut devices {
        if dev.partitions.len() > partition_budget {
            incomplete(
                &mut warnings,
                format!(
                    "partition list for {} truncated by the total partition cap",
                    display_safe(&dev.name)
                ),
            );
            dev.partitions.truncate(partition_budget);
        }
        partition_budget = partition_budget.saturating_sub(dev.partitions.len());
        // Display/identity strings are sanitised and capped like
        // sysfs reads; a hostile model/mapper/health string must
        // not reach display/JSON/Debug verbatim.
        let clean_opt = |v: &Option<String>| -> Option<String> {
            v.as_deref()
                .map(|t| clean_stored_text(t.trim(), 512))
                .filter(|t| !t.is_empty())
        };
        dev.model = clean_opt(&dev.model);
        dev.vendor = clean_opt(&dev.vendor);
        if let Some(sig) = &mut dev.health_signals {
            sig.device_state = clean_opt(&sig.device_state);
            sig.firmware = clean_opt(&sig.firmware);
            sig.transport = clean_opt(&sig.transport);
        }
    }

    // --- label/uuid maps: cleaned, capped, reverse-indexed ---
    // A label/uuid claimed by two kernels is ambiguous: mounts
    // naming it by-label/by-uuid attribute to neither.
    let clean_identity_map = |map: &HashMap<String, String>,
                              cap: usize,
                              warnings: &mut Vec<String>|
     -> (HashMap<String, String>, HashMap<String, String>) {
        let mut by_kernel: HashMap<String, String> = HashMap::new();
        let mut by_value: HashMap<String, String> = HashMap::new();
        let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
        if map.len() > 8192 {
            push_capped_warning(
                warnings,
                format!(
                    "{MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX} label/uuid map truncated at 8192 entries"
                ),
            );
        }
        for (kernel, value) in map.iter().take(8192) {
            // Exact identity or nothing: an over-cap/dirty value
            // is rejected by the equality check below, never
            // stored truncated (a truncated label could leak a
            // straddling secret prefix and would misattribute
            // by-label mounts). A within-cap secret-shaped label
            // is stored exact for identity resolution; every
            // rendering sink (display/JSON/Debug/UI) redacts it.
            let cleaned = sanitize_untrusted(value, cap);
            if !clean_device_name(kernel) || cleaned.is_empty() || cleaned != *value {
                push_capped_warning(
                    warnings,
                    format!(
                        "{MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX} label/uuid for {} is not a clean identity",
                        display_safe(kernel)
                    ),
                );
                continue;
            }
            by_kernel.insert(kernel.clone(), cleaned.clone());
            match by_value.get(&cleaned) {
                Some(existing) if existing != kernel => {
                    by_value.remove(&cleaned);
                    poisoned.insert(cleaned);
                }
                _ => {
                    if !poisoned.contains(&cleaned) {
                        by_value.insert(cleaned, kernel.clone());
                    }
                }
            }
        }
        if !poisoned.is_empty() {
            push_capped_warning(
                warnings,
                format!(
                    "{MOUNT_KNOWLEDGE_INCOMPLETE_PREFIX} {} label/uuid value(s) claimed by multiple devices; mounts naming them are not attributed",
                    poisoned.len()
                ),
            );
        }
        (by_kernel, by_value)
    };
    let (labels, kernel_by_label) = clean_identity_map(labels, 256, &mut warnings);
    let (uuids, kernel_by_uuid) = clean_identity_map(uuids, 128, &mut warnings);
    let resolve_by_id = |source: &str| -> Option<String> {
        if let Some(tail) = source.strip_prefix("/dev/disk/by-uuid/") {
            if tail.contains('/') {
                return None;
            }
            let value = decode_udev_escape(tail)?;
            return kernel_by_uuid.get(&value).cloned();
        }
        if let Some(tail) = source.strip_prefix("/dev/disk/by-label/") {
            if tail.contains('/') {
                return None;
            }
            let value = decode_udev_escape(tail)?;
            return kernel_by_label.get(&value).cloned();
        }
        None
    };

    // --- mounts: validated, redacted, capped ---
    let mut mounts = mounts;
    if mounts.len() > MAX_MOUNT_RECORDS {
        incomplete(
            &mut warnings,
            format!(
                "mount list truncated at {MAX_MOUNT_RECORDS} of {} entries",
                mounts.len()
            ),
        );
        mounts.truncate(MAX_MOUNT_RECORDS);
    }
    let mut valid_mounts: Vec<Volume> = Vec::with_capacity(mounts.len());
    for mut v in mounts {
        let valid = !v.source.is_empty()
            && v.source.len() <= 4096
            && v.mount_point.len() <= 4096
            && v.options.len() <= 4096
            && v.filesystem.len() <= 64
            && !v.filesystem.is_empty()
            && v.filesystem
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            && v.mount_point.starts_with('/')
            && !v.mount_point.contains("//")
            && (v.mount_point.len() == 1 || !v.mount_point.ends_with('/'))
            && !v.mount_point.split('/').any(|c| c == "." || c == "..")
            && clean_mount_field(&v.source)
            && clean_mount_field(&v.mount_point)
            && v.options
                .chars()
                .all(|c| !c.is_control() && !is_format_spoof(c));
        if !valid {
            incomplete(
                &mut warnings,
                format!(
                    "mount {} from {} is not a clean mount record; it is not attributed",
                    display_safe(&v.mount_point),
                    display_safe(&v.source)
                ),
            );
            continue;
        }
        // Hand-built volumes get the same credential redaction as
        // parsed ones before they can reach display/JSON/audit.
        v.source = redact_display_text(&v.source, 4096);
        v.options = redact_mount_options_text(&v.options, 4096);
        v.mount_point = redact_display_text(&v.mount_point, 4096);
        valid_mounts.push(v);
    }
    let mut mounts = valid_mounts;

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
    // shadowed by the stacked layer above it. (Last-index map:
    // a per-mount scan is quadratic on a crafted mount list.)
    let mut last_on_point: HashMap<&str, usize> = HashMap::new();
    for (i, v) in mounts.iter().enumerate() {
        last_on_point.insert(v.mount_point.as_str(), i);
    }
    // Membership set beside the ordered list: a Vec scan per
    // mount is quadratic on a crafted mount list (8,192 records
    // with long shared-prefix points).
    let mut shadowed_mount_points: Vec<String> = Vec::new();
    let mut shadowed_seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (i, v) in mounts.iter().enumerate() {
        if is_block_like_source(&v.source)
            && last_on_point.get(v.mount_point.as_str()).copied() != Some(i)
            && shadowed_seen.insert(v.mount_point.clone())
        {
            shadowed_mount_points.push(v.mount_point.clone());
        }
    }
    // Volumes for display: drop pseudo filesystems and single-file
    // bind mounts (/etc/hosts and friends are not volumes), and
    // de-duplicate mount points keeping the last (topmost) layer.
    // Shadowed and file-bind mounts are NOT dropped from device
    // mount state: attribution below reads `mounts`, not `volumes`.
    // The file check is cached per point: metadata on a stale
    // network mount can block, and stacked layers share the point.
    let mut by_mount: HashMap<String, Volume> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut is_file_by_point: HashMap<String, bool> = HashMap::new();
    for v in &mounts {
        if v.is_pseudo() {
            continue;
        }
        let is_file = *is_file_by_point
            .entry(v.mount_point.clone())
            .or_insert_with(|| std::fs::metadata(&v.mount_point).is_ok_and(|m| m.is_file()));
        if is_file {
            continue;
        }
        if !by_mount.contains_key(&v.mount_point) {
            order.push(v.mount_point.clone());
        }
        by_mount.insert(v.mount_point.clone(), v.clone());
    }
    let mut volumes: Vec<Volume> = order.iter().filter_map(|m| by_mount.remove(m)).collect();
    volumes.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));

    // --- device/partition identity validation ---
    {
        let mut seen_devices: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut seen_partitions: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for dev in &devices {
            if !clean_device_name(&dev.name) {
                incomplete(
                    &mut warnings,
                    format!("device name {} is not clean", display_safe(&dev.name)),
                );
            }
            if !seen_devices.insert(dev.name.as_str()) {
                incomplete(
                    &mut warnings,
                    format!(
                        "duplicate device name {}; attribution is ambiguous",
                        display_safe(&dev.name)
                    ),
                );
            }
            if let Some(m) = &dev.mapper_name {
                if !clean_mapper_name(m) {
                    incomplete(
                        &mut warnings,
                        format!(
                            "mapper name {} for {} is not a clean mapper name; its mounts are not attributed",
                            display_safe(m),
                            display_safe(&dev.name)
                        ),
                    );
                }
            }
            // Bounds and overlap: a partition claiming space past
            // the end of its disk, or two partitions claiming the
            // same sectors, is unknown state, not a layout.
            let mut ranges: Vec<(u64, u64, &str)> = Vec::new();
            for part in &dev.partitions {
                if !clean_device_name(&part.name) {
                    incomplete(
                        &mut warnings,
                        format!("partition name {} is not clean", display_safe(&part.name)),
                    );
                }
                if !seen_partitions.insert(part.name.as_str()) {
                    incomplete(
                        &mut warnings,
                        format!(
                            "duplicate partition name {}; attribution is ambiguous",
                            display_safe(&part.name)
                        ),
                    );
                }
                if let Some(parent) = parent_disk_name(&part.name) {
                    if parent != dev.name {
                        incomplete(
                            &mut warnings,
                            format!(
                                "partition {} belongs to {}, not {}",
                                display_safe(&part.name),
                                display_safe(&parent),
                                display_safe(&dev.name)
                            ),
                        );
                    }
                }
                if dev.size_bytes > 0 && part.size_bytes > dev.size_bytes {
                    incomplete(
                        &mut warnings,
                        format!(
                            "partition {} is larger than its disk {}",
                            display_safe(&part.name),
                            display_safe(&dev.name)
                        ),
                    );
                }
                if let Some(start) = part.start_sector {
                    let end = start
                        .checked_mul(512)
                        .and_then(|b| b.checked_add(part.size_bytes));
                    match end {
                        Some(end) if dev.size_bytes == 0 || end <= dev.size_bytes => {
                            if part.size_bytes > 0 {
                                ranges.push((start * 512, end, part.name.as_str()));
                            }
                        }
                        _ => incomplete(
                            &mut warnings,
                            format!(
                                "partition {} extends past the end of {}",
                                display_safe(&part.name),
                                display_safe(&dev.name)
                            ),
                        ),
                    }
                }
            }
            ranges.sort_by_key(|r| r.0);
            for pair in ranges.windows(2) {
                if pair[1].0 < pair[0].1 {
                    incomplete(
                        &mut warnings,
                        format!(
                            "partitions {} and {} overlap on {}",
                            display_safe(pair[0].2),
                            display_safe(pair[1].2),
                            display_safe(&dev.name)
                        ),
                    );
                }
            }
        }
    }

    // Index mounts by the kernel device they came from, resolving
    // /dev/<name>, /dev/mapper/<mapper-name> and
    // /dev/disk/by-{uuid,label}/<value> spellings. A mapper name
    // claimed by two devices is ambiguous: attribute its mounts
    // to neither (first/last-wins could mark the wrong device
    // mounted — or, worse, the right one unmounted). A by-uuid /
    // by-label mount must attribute exactly like a /dev/<name>
    // mount: resolving it only to suppress the unattributed
    // warning would read a mounted filesystem as unmounted.
    let mut mapper_to_kernel: HashMap<String, String> = HashMap::new();
    let mut ambiguous_mappers: Vec<String> = Vec::new();
    for d in &devices {
        if let Some(m) = &d.mapper_name {
            if !clean_mapper_name(m) {
                continue;
            }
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
        incomplete(
            &mut warnings,
            format!(
                "duplicate mapper name {} claimed by multiple devices; its mounts are not attributed",
                display_safe(m)
            ),
        );
    }
    let known: std::collections::HashSet<&str> = devices
        .iter()
        .flat_map(|d| {
            std::iter::once(d.name.as_str()).chain(d.partitions.iter().map(|p| p.name.as_str()))
        })
        .collect();
    let resolve_mount = |v: &Volume| -> Option<String> {
        kernel_name_for_source(&v.source, &mapper_to_kernel)
            .or_else(|| resolve_by_id(&v.source))
            .filter(|k| known.contains(k.as_str()))
    };
    let mut mounts_by_device: HashMap<String, Vec<&Volume>> = HashMap::new();
    for v in &mounts {
        if let Some(kernel) = resolve_mount(v) {
            mounts_by_device.entry(kernel).or_default().push(v);
        }
    }

    // A block-device mount that cannot be attributed to a known
    // device (`/dev/root`, an unknown by-uuid value, a mapper
    // name unreadable) must not read as "everything else
    // unmounted": mount knowledge is incomplete and mutations
    // fail closed.
    for v in &mounts {
        if v.is_pseudo() {
            continue;
        }
        if is_block_like_source(&v.source) && resolve_mount(v).is_none() {
            incomplete(
                &mut warnings,
                format!(
                    "mount {} from {} could not be attributed to a known device",
                    display_safe(&v.mount_point),
                    display_safe(&v.source)
                ),
            );
        }
    }

    // Distinct mount points per device, kernel order preserved.
    let distinct_points = |ms: Option<&Vec<&Volume>>| -> Vec<String> {
        let mut pts: Vec<String> = Vec::new();
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        if let Some(ms) = ms {
            for v in ms {
                if seen.insert(v.mount_point.as_str()) {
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
                incomplete(
                    &mut warnings,
                    format!(
                        "device {} reports zero size but has partitions or mounts",
                        display_safe(&dev.name)
                    ),
                );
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
        partitions.sort_by(|a, b| {
            a.number
                .unwrap_or(u32::MAX)
                .cmp(&b.number.unwrap_or(u32::MAX))
                .then_with(|| a.name.cmp(&b.name))
        });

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
/// the mapper map; anything else (overlay, tmpfs, network,
/// traversal, reserved nodes like `/dev/null`) -> None. Only a
/// plain block-device spelling mints a kernel name: `/dev/..`,
/// `/dev/-x` or `/dev/mapper/../../sda` must never attribute a
/// mount to a device the record did not name.
pub fn kernel_name_for_source(
    source: &str,
    mapper_to_kernel: &HashMap<String, String>,
) -> Option<String> {
    if !clean_block_source(source) {
        return None;
    }
    if let Some(rest) = source.strip_prefix("/dev/mapper/") {
        return mapper_to_kernel.get(rest).cloned();
    }
    source.strip_prefix("/dev/").map(str::to_string)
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
                // Exact UTF-8 only: a lossy name mints a device
                // identity (`sda�`) that no mount can match.
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    incomplete_reasons.push("/sys/block entry name is not valid UTF-8".into());
                    continue;
                };
                if !clean_device_name(&name) {
                    incomplete_reasons.push(format!(
                        "/sys/block entry {} is not a clean device name",
                        display_safe(&name)
                    ));
                    continue;
                }
                let (device, reasons) = read_sysfs_device(&name);
                // Cap accumulated reasons: mark_* caps the
                // snapshot list, but the accumulator itself must
                // not grow per-device without bound.
                for reason in reasons {
                    if incomplete_reasons.len() < 128 {
                        incomplete_reasons.push(reason);
                    }
                }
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
                    let (parts, complete) = parse_proc_partitions_checked(&text);
                    if !complete {
                        incomplete_reasons.push(
                            "/proc/partitions is truncated or has records that could not be parsed"
                                .into(),
                        );
                    }
                    // An orphan partition (parent disk absent) is
                    // dropped by grouping; that is unknown state,
                    // not proof the partition does not exist.
                    let disk_names: std::collections::HashSet<&str> = parts
                        .iter()
                        .filter(|p| parent_disk_name(&p.name).is_none())
                        .map(|p| p.name.as_str())
                        .collect();
                    if parts.iter().any(|p| {
                        parent_disk_name(&p.name)
                            .is_some_and(|parent| !disk_names.contains(parent.as_str()))
                    }) {
                        incomplete_reasons.push(
                            "/proc/partitions has a partition whose parent disk is absent".into(),
                        );
                    }
                    devices = devices_from_proc_partitions(&parts);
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
    // Hand-built input is revalidated like parsed input: bounded
    // count, first row wins per name (a duplicate whole-disk row
    // must not mint a second disk or steal the partition index,
    // and a duplicate partition row must not double-list).
    let parts = &parts[..parts.len().min(8192)];
    let mut disks: Vec<RawDevice> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for p in parts {
        if parent_disk_name(&p.name).is_none() && seen.insert(p.name.as_str()) {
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
            if seen.insert(p.name.as_str()) {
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
                let Some(pname) = entry.file_name().to_str().map(str::to_string) else {
                    incomplete.push(format!(
                        "/sys/block/{name} has a partition entry whose name is not valid UTF-8"
                    ));
                    continue;
                };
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
    if incomplete.len() > 16 {
        incomplete.truncate(16);
        incomplete.push(format!(
            "/sys/block/{name} has further unreadable state (reasons suppressed)"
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

/// `nvme0n1` -> `nvme0`, multipath `nvme0c0n1` -> `nvme0`;
/// anything else (a bare controller, a partition-less spelling
/// with a non-numeric namespace) -> `None`.
pub fn nvme_controller_name(name: &str) -> Option<String> {
    if !nvme_namespace_name(name) {
        return None;
    }
    let rest = name.strip_prefix("nvme")?;
    let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
    Some(format!("nvme{}", &rest[..digits]))
}

/// Reverse map kernel name -> label/uuid from /dev/disk/by-<kind>
/// symlinks (targets look like `../../sda1`).
#[cfg(target_os = "linux")]
fn read_disk_by(kind: &str) -> (HashMap<String, String>, bool) {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut poisoned: std::collections::HashSet<String> = std::collections::HashSet::new();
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
                // Exact UTF-8, udev-unescaped (`USB\x20Stick` is
                // the label `USB Stick`): a lossy or sanitised
                // spelling is a different identity, so it is
                // skipped and marked incomplete, never inserted
                // as a cleaned-up label/uuid.
                let Some(raw_name) = entry.file_name().to_str().map(str::to_string) else {
                    incomplete = true;
                    continue;
                };
                let Some(decoded) = decode_udev_escape(&raw_name) else {
                    incomplete = true;
                    continue;
                };
                let value = sanitize_untrusted(&decoded, 256);
                if value.is_empty() || value != decoded {
                    incomplete = true;
                    continue;
                }
                match std::fs::read_link(entry.path()) {
                    Ok(target) => {
                        // Only canonical spellings mint identity:
                        // `../../sda1` or `/dev/sda1`, never an
                        // arbitrary path whose tail looks like a
                        // kernel name.
                        let kernel = target.to_str().and_then(|text| {
                            text.strip_prefix("../../")
                                .or_else(|| text.strip_prefix("/dev/"))
                                .filter(|k| clean_block_source(&format!("/dev/{k}")))
                        });
                        match kernel {
                            Some(kernel) => {
                                let kernel = kernel.to_string();
                                match map.get(&kernel) {
                                    Some(existing) if existing != &value => {
                                        // Duplicate claim: poison
                                        // rather than first-wins.
                                        map.remove(&kernel);
                                        poisoned.insert(kernel);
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
    // The field offsets below are the 64-bit glibc/musl layout;
    // on 32-bit Linux `unsigned long` fields are 4 bytes and
    // reading u64s would mint usage from the wrong offsets.
    #[cfg(not(target_pointer_width = "64"))]
    {
        let _ = path;
        return None;
    }
    #[cfg(target_pointer_width = "64")]
    {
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
        let usage = Usage {
            total_bytes: buf.fields[2].saturating_mul(frsize),
            free_bytes: buf.fields[3].saturating_mul(frsize),
            available_bytes: buf.fields[4].saturating_mul(frsize),
        };
        // Inconsistent counters (free/available above total, or
        // available above free) are a buggy/hostile filesystem
        // answer, not usage to draw bars from.
        if usage.free_bytes > usage.total_bytes || usage.available_bytes > usage.free_bytes {
            return None;
        }
        Some(usage)
    }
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
#[derive(Clone, PartialEq)]
pub struct MapSegment {
    /// Partition name, or `None` for unallocated space.
    pub partition: Option<String>,
    pub label: String,
    pub size_bytes: u64,
    /// Fraction of the disk width, 0.0..=1.0. Tiny partitions keep
    /// a minimum visible sliver; fractions are renormalised.
    pub fraction: f32,
}

impl std::fmt::Debug for MapSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MapSegment")
            .field("partition", &debug_redacted_opt(&self.partition))
            .field("label", &debug_redacted(&self.label))
            .field("size_bytes", &self.size_bytes)
            .field("fraction", &self.fraction)
            .finish()
    }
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
                    display_safe(disk.filesystem.as_deref().unwrap_or(""))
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

#[derive(Clone, PartialEq, Eq)]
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
            Permission::Denied(why) => format!("Denied: {}", display_safe(why)),
            Permission::NotImplemented(why) => {
                format!("Not implemented: {}", display_safe(why))
            }
        }
    }
}

#[derive(Clone, PartialEq)]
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
            display_safe(target_id)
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
    let boot_like = part.filesystem.as_deref().is_some_and(|f| {
        ["vfat", "fat", "fat32", "efi"]
            .iter()
            .any(|k| f.eq_ignore_ascii_case(k))
    }) || part.label.as_deref().is_some_and(|l| {
        // Token match, not substring: a data label like
        // "benefit" or "despair" is not an ESP.
        let l = l.to_ascii_lowercase();
        l.contains("system reserved")
            || l.split(|c: char| !c.is_ascii_alphanumeric())
                .any(|t| matches!(t, "efi" | "boot" | "recovery" | "esp"))
    });
    // Identity/bounds block: a partition paired with the wrong
    // disk, a duplicated/unclean name, a zero size, or a range
    // past the end of (or overlapping a sibling on) its disk has
    // no clean target to act on. Every mutation denies, not
    // just the destructive ones.
    let part_name = display_safe(&part.name);
    let identity_block: Option<String> = {
        let end_past_disk = part.start_sector.is_some_and(|start| {
            start
                .checked_mul(512)
                .and_then(|b| b.checked_add(part.size_bytes))
                .is_none_or(|end| end > disk.size_bytes)
        });
        let overlaps_sibling = part.start_sector.is_some_and(|start| {
            let start_b = start.saturating_mul(512);
            let end_b = start_b.saturating_add(part.size_bytes);
            disk.partitions.iter().any(|o| {
                o.name != part_name
                    && o.start_sector.is_some_and(|os| {
                        let os_b = os.saturating_mul(512);
                        let oe_b = os_b.saturating_add(o.size_bytes);
                        part.size_bytes > 0 && o.size_bytes > 0 && start_b < oe_b && os_b < end_b
                    })
            })
        });
        let bad = !clean_device_name(&disk.name)
            || !clean_device_name(&part.name)
            || disk.size_bytes == 0
            || part.size_bytes == 0
            || part.size_bytes > disk.size_bytes
            || (!part.parent.is_empty() && part.parent != disk.name)
            || parent_disk_name(&part.name).is_some_and(|parent| parent != disk.name)
            || (part.name == disk.name && disk.partitions.iter().any(|p| p.name == part.name))
            || disk
                .partitions
                .iter()
                .filter(|p| p.name == part.name)
                .count()
                > 1
            || end_past_disk
            || overlaps_sibling;
        bad.then(|| {
            format!(
                "{part_name} does not have a clean, bounded identity on {}; refusing to act on it",
                display_safe(&disk.name)
            )
        })
    };
    let disk_system = disk.has_system_mount() && boot_like;
    // Mount / unmount: the only runnable mutations.
    if part.is_mounted() {
        let distinct: std::collections::HashSet<&String> = part.mount_points.iter().collect();
        let perm = if let Some(why) = &identity_block {
            Permission::Denied(why.clone())
        } else if part.has_system_mount() {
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
                part_name,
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
        let perm = if let Some(why) = &identity_block {
            Permission::Denied(why.clone())
        } else if disk_system {
            Permission::Denied(format!(
                "{} is on a disk holding a system mount; its partitions are not mounted from here",
                part_name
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
        permission: if let Some(why) = &identity_block {
            Permission::Denied(why.clone())
        } else if disk_system {
            Permission::Denied(format!(
                "{} is on a disk holding a system mount; it is not checked from here",
                part_name
            ))
        } else if part.is_mounted() {
            Permission::Denied(format!(
                "{} is mounted; unmount it before a filesystem check",
                part_name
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
        permission: if let Some(why) = &identity_block {
            Permission::Denied(why.clone())
        } else if disk_system {
            Permission::Denied(format!(
                "{} is on a disk holding a system mount; its label is not renamed from here",
                part_name
            ))
        } else if disk.read_only || part.read_only {
            Permission::Denied(format!("{} is read-only", part_name))
        } else if part.is_mounted() {
            // Several filesystems refuse/corrupt on online label
            // change; UDisks would surface that inconsistently.
            Permission::Denied(format!(
                "{} is mounted ({}); unmount it before renaming its label",
                part_name,
                display_mounts(&part.mount_points)
            ))
        } else if part.has_system_mount() {
            Permission::Denied(format!(
                "{} holds a system mount ({}); its label is not renamed from here",
                part_name,
                display_mounts(&part.mount_points)
            ))
        } else if label_limit_bytes(part.filesystem.as_deref()).is_none() {
            // Without a known filesystem the label rules (length,
            // illegal characters) cannot be checked; fail closed.
            Permission::Denied(format!(
                "filesystem of {} is unknown; label rules cannot be verified",
                part_name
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
    let blocked = if let Some(why) = &identity_block {
        Some(why.clone())
    } else if disk_system {
        Some(format!("{} is on a disk holding a system mount", part_name))
    } else if part.has_system_mount() {
        Some(format!(
            "{} holds a system mount ({})",
            part_name,
            display_mounts(&part.mount_points)
        ))
    } else if part.is_mounted() {
        // A mounted data partition is not a destructive target:
        // flipping DESTRUCTIVE_ACTIONS_ENABLED must not make
        // format/delete/resize of a live filesystem merely
        // confirmation-gated.
        Some(format!(
            "{} is mounted ({}); unmount it before any destructive action",
            part_name,
            display_mounts(&part.mount_points)
        ))
    } else if disk.read_only || part.read_only {
        Some(format!("{} is read-only", part_name))
    } else {
        None
    };
    for kind in [
        ActionKind::Format,
        ActionKind::DeletePartition,
        ActionKind::ResizePartition,
    ] {
        out.push(destructive_descriptor(kind, &part_name, blocked.clone()));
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
    let blocked = if !clean_device_name(&disk.name)
        || disk.size_bytes == 0
        || disk
            .partitions
            .iter()
            .any(|p| !clean_device_name(&p.name) || p.size_bytes > disk.size_bytes)
    {
        Some(format!(
            "{} does not have a clean, bounded identity; refusing to act on it",
            display_safe(&disk.name)
        ))
    } else if disk.has_system_mount() {
        Some(format!(
            "{} holds a system mount and cannot be repartitioned",
            display_safe(&disk.name)
        ))
    } else if disk.is_mounted() {
        Some(format!(
            "{} has mounted filesystems; unmount them before repartitioning",
            display_safe(&disk.name)
        ))
    } else if disk.read_only {
        Some(format!("{} is read-only", display_safe(&disk.name)))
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
            display_safe(&volume.mount_point)
        ))
    } else if !clean_block_source(&volume.source) {
        Permission::Denied(format!(
            "{} is not a plain block-device mount (source {})",
            display_safe(&volume.mount_point),
            display_safe(&volume.source)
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
            display_safe(&volume.mount_point),
            display_safe(&volume.source)
        ),
    }]
}

#[derive(Clone, PartialEq)]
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

#[derive(Clone, PartialEq, Eq)]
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
        // Error strings reach status lines, audit details and
        // agent replies: secret shapes and control/format
        // characters in a target/reason must not ride through.
        match self {
            ActionError::UnknownTarget(id) => {
                write!(f, "unknown disk/partition/volume: {}", display_safe(id))
            }
            ActionError::Denied(why) => write!(f, "denied: {}", display_safe(why)),
            ActionError::ConfirmationRequired(what) => {
                write!(f, "confirmation required: {}", display_safe(what))
            }
            ActionError::TypedConfirmationMismatch { expected } => {
                write!(
                    f,
                    "typed confirmation must exactly match {:?}",
                    display_safe(expected)
                )
            }
            ActionError::NotImplemented(why) => {
                write!(f, "not implemented: {}", display_safe(why))
            }
            ActionError::ExecutionFailed(why) => {
                write!(f, "execution failed: {}", display_safe(why))
            }
        }
    }
}
impl std::error::Error for ActionError {}

/// A concrete, inspectable plan. Agents and the GUI show this before
/// anything runs; `argv` is empty for actions with no command.
#[derive(Clone, PartialEq)]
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
#[derive(Clone, PartialEq, Eq)]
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

// Manual Debug impls (see the model Debug impls): explanations,
// summaries, labels and reasons can carry mount points, labels
// or secret-shaped strings that derived Debug would print raw.
impl std::fmt::Debug for Permission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Permission::Allowed => write!(f, "Allowed"),
            Permission::RequiresConfirmation => write!(f, "RequiresConfirmation"),
            Permission::Denied(why) => f.debug_tuple("Denied").field(&debug_redacted(why)).finish(),
            Permission::NotImplemented(why) => f
                .debug_tuple("NotImplemented")
                .field(&debug_redacted(why))
                .finish(),
        }
    }
}
impl std::fmt::Debug for ActionDescriptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionDescriptor")
            .field("kind", &self.kind)
            .field("target_id", &debug_redacted(&self.target_id))
            .field("risk", &self.risk)
            .field("permission", &self.permission)
            .field(
                "requires_typed_confirmation",
                &self.requires_typed_confirmation,
            )
            .field("explanation", &debug_redacted(&self.explanation))
            .finish()
    }
}
impl std::fmt::Debug for ActionRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionRequest")
            .field("kind", &self.kind)
            .field("target_id", &debug_redacted(&self.target_id))
            .field(
                "typed_confirmation",
                &debug_redacted_opt(&self.typed_confirmation),
            )
            .field("confirmed", &self.confirmed)
            .field("dry_run", &self.dry_run)
            .field("actor", &debug_redacted(&self.actor))
            .field("new_label", &debug_redacted_opt(&self.new_label))
            .field("expected_identity", &self.expected_identity)
            .finish()
    }
}
impl std::fmt::Debug for ActionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActionError::UnknownTarget(id) => f
                .debug_tuple("UnknownTarget")
                .field(&debug_redacted(id))
                .finish(),
            ActionError::Denied(why) => {
                f.debug_tuple("Denied").field(&debug_redacted(why)).finish()
            }
            ActionError::ConfirmationRequired(what) => f
                .debug_tuple("ConfirmationRequired")
                .field(&debug_redacted(what))
                .finish(),
            ActionError::TypedConfirmationMismatch { expected } => f
                .debug_struct("TypedConfirmationMismatch")
                .field("expected", &debug_redacted(expected))
                .finish(),
            ActionError::NotImplemented(why) => f
                .debug_tuple("NotImplemented")
                .field(&debug_redacted(why))
                .finish(),
            ActionError::ExecutionFailed(why) => f
                .debug_tuple("ExecutionFailed")
                .field(&debug_redacted(why))
                .finish(),
        }
    }
}
impl std::fmt::Debug for PlanTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlanTransport::Argv => write!(f, "Argv"),
            PlanTransport::UdisksSetLabel { object_path, label } => f
                .debug_struct("UdisksSetLabel")
                .field("object_path", &debug_redacted(object_path))
                .field("label", &debug_redacted(label))
                .finish(),
            PlanTransport::UdisksCheck { object_path } => f
                .debug_struct("UdisksCheck")
                .field("object_path", &debug_redacted(object_path))
                .finish(),
        }
    }
}
impl std::fmt::Debug for ActionPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionPlan")
            .field("descriptor", &self.descriptor)
            .field("argv", &debug_redacted_list(&self.argv))
            .field("summary", &debug_redacted(&self.summary))
            .field("transport", &self.transport)
            .field("identity", &self.identity)
            .finish()
    }
}
impl std::fmt::Debug for AuditEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntry")
            .field("seq", &self.seq)
            .field("unix_time", &self.unix_time)
            .field("actor", &debug_redacted(&self.actor))
            .field("action", &debug_redacted(&self.action))
            .field("target_id", &debug_redacted(&self.target_id))
            .field("outcome", &debug_redacted(&self.outcome))
            .field("detail", &debug_redacted(&self.detail))
            .finish()
    }
}
impl std::fmt::Debug for TargetIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TargetIdentity")
            .field("target_id", &debug_redacted(&self.target_id))
            .field("target_kind", &self.target_kind)
            .field("parent", &debug_redacted_opt(&self.parent))
            .field("size_bytes", &self.size_bytes)
            .field("model", &debug_redacted_opt(&self.model))
            .field("vendor", &debug_redacted_opt(&self.vendor))
            .field("mapper_name", &debug_redacted_opt(&self.mapper_name))
            .field("removable", &self.removable)
            .field("read_only", &self.read_only)
            .field("number", &self.number)
            .field("start_sector", &self.start_sector)
            .field("filesystem", &debug_redacted_opt(&self.filesystem))
            .field("label", &debug_redacted_opt(&self.label))
            .field("uuid", &debug_redacted_opt(&self.uuid))
            .field("mount_points", &debug_redacted_list(&self.mount_points))
            .field("source", &debug_redacted_opt(&self.source))
            .field("layout", &debug_redacted_list(&self.layout))
            .field("parent_size_bytes", &self.parent_size_bytes)
            .field("parent_layout", &debug_redacted_list(&self.parent_layout))
            .finish()
    }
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
    if filesystem.is_some_and(|f| f.len() > 64) {
        return None;
    }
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
    if filesystem.is_some_and(|f| f.len() > 64) {
        return false;
    }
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
            display_safe(filesystem.unwrap_or("(unknown)"))
        ));
    };
    if label.len() > 4096 {
        return Err("label is oversized".into());
    }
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
    if label.chars().any(supplement_is_format_char) {
        return Err("label contains private-use or format characters".into());
    }
    // A credential-shaped label would publish the secret it
    // names in snapshot/Debug/JSON sinks; plain prose labels
    // (`My Passport`, `password rotation`) stand.
    if contains_secret_text(label) {
        return Err("label contains a secret shape".into());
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
            return Err(format!(
                "{:?} is a reserved device name",
                display_safe(stem)
            ));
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
            display_safe(filesystem.unwrap_or("this filesystem"))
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
            display_safe(label.unwrap_or_default())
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

#[derive(Clone, PartialEq)]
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
                    json_redacted(&e.actor),
                    json_redacted(&e.action),
                    json_redacted(&e.target_id),
                    json_redacted(&e.outcome),
                    json_redacted(&e.detail),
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
#[derive(Clone, PartialEq, Eq)]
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
    // A disk-level entry binds kind, rotational state, whole-device
    // filesystem/label/UUID and whole-device mount points, which
    // the per-partition entries do not: a partition confirmation
    // must not survive its parent disk being mounted whole-device
    // or re-presented as a different kind of device.
    let disk_mounts = sorted_mounts(&disk.mount_points);
    let mut disk_entry = String::from("disk|");
    for field in [
        lp_field(Some(&disk.name)),
        lp_field(Some(disk.kind.label())),
        lp_field(Some(match disk.rotational {
            Some(true) => "rotational",
            Some(false) => "solid-state",
            None => "unknown-media",
        })),
        lp_field(disk.filesystem.as_deref()),
        lp_field(disk.label.as_deref()),
        lp_field(disk.uuid.as_deref()),
        lp_field(Some(&disk_mounts.len().to_string())),
    ] {
        disk_entry.push_str(&field);
        disk_entry.push('|');
    }
    for m in &disk_mounts {
        disk_entry.push_str(&lp_field(Some(m)));
        disk_entry.push('|');
    }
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
    v.push(disk_entry);
    v.sort();
    v
}

/// Identity capture clones layout/mount/string fields; a hostile
/// snapshot with unbounded partitions, mounts or strings must
/// refuse rather than allocate an unbounded fingerprint.
fn identity_too_large(disk: &Disk) -> bool {
    let big = |v: &Option<String>| v.as_deref().is_some_and(|t| t.len() > 4096);
    disk.name.len() > 4096
        || disk.partitions.len() > 8192
        || disk.mount_points.len() > 8192
        || disk.mount_points.iter().any(|m| m.len() > 4096)
        || big(&disk.model)
        || big(&disk.vendor)
        || big(&disk.mapper_name)
        || big(&disk.filesystem)
        || big(&disk.label)
        || big(&disk.uuid)
        || disk.partitions.iter().any(|p| {
            p.name.len() > 4096
                || p.mount_points.len() > 8192
                || p.mount_points.iter().any(|m| m.len() > 4096)
                || big(&p.filesystem)
                || big(&p.label)
                || big(&p.uuid)
        })
}

/// Capture the identity of `id` in `snapshot`. Ambiguous ids
/// (matching more than one disk/partition/volume) and unknown ids
/// are errors, never first-wins.
pub fn capture_target_identity(
    snapshot: &DiskSnapshot,
    id: &str,
) -> Result<TargetIdentity, ActionError> {
    if id.len() > 4096 {
        return Err(ActionError::Denied(
            "target id is oversized; refusing to bind an identity to it".into(),
        ));
    }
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
            "target {:?} is ambiguous in this snapshot; refusing to guess",
            display_safe(id)
        )));
    }
    if let Some((disk, part)) = part_hits.first() {
        if identity_too_large(disk) {
            return Err(ActionError::Denied(format!(
                "target {:?} has too much layout state to bind an identity to",
                display_safe(id)
            )));
        }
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
        if identity_too_large(disk) {
            return Err(ActionError::Denied(format!(
                "target {:?} has too much layout state to bind an identity to",
                display_safe(id)
            )));
        }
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
        if v.source.len() > 4096 || v.mount_point.len() > 4096 || v.filesystem.len() > 4096 {
            return Err(ActionError::Denied(format!(
                "volume {:?} has oversized fields; refusing to bind an identity to it",
                display_safe(id)
            )));
        }
        // Bind the volume to its device where the snapshot can:
        // a unique partition/disk mounted here from this source
        // contributes size/model/label/UUID/layout. The source
        // may name the device by kernel name, mapper name, or
        // by-uuid/by-label spelling. Several matches (stacked
        // mounts, duplicate mapper names, duplicate labels) are
        // ambiguous and refuse. A block-device source with no
        // matching device is unbound: its identity would be only
        // mount point + source string, which a swapped device
        // under the same name would satisfy, so it refuses too.
        // Non-block volumes (network, Windows drive letters)
        // keep the weaker source/mount binding; they have no
        // runnable block action here.
        let by_uuid = v
            .source
            .strip_prefix("/dev/disk/by-uuid/")
            .filter(|t| !t.contains('/'))
            .and_then(decode_udev_escape);
        let by_label = v
            .source
            .strip_prefix("/dev/disk/by-label/")
            .filter(|t| !t.contains('/'))
            .and_then(decode_udev_escape);
        let part_matches: Vec<(&Disk, &Partition)> = snapshot
            .disks
            .iter()
            .flat_map(|d| d.partitions.iter().map(move |p| (d, p)))
            .filter(|(_, p)| {
                p.mount_points.contains(&v.mount_point)
                    && (v.source == format!("/dev/{}", p.name)
                        || by_uuid
                            .as_deref()
                            .is_some_and(|u| p.uuid.as_deref() == Some(u))
                        || by_label
                            .as_deref()
                            .is_some_and(|l| p.label.as_deref() == Some(l)))
            })
            .collect();
        let disk_matches: Vec<&Disk> = snapshot
            .disks
            .iter()
            .filter(|d| {
                d.mount_points.contains(&v.mount_point)
                    && (v.source == d.device_path()
                        || v.source == format!("/dev/{}", d.name)
                        || by_uuid
                            .as_deref()
                            .is_some_and(|u| d.uuid.as_deref() == Some(u))
                        || by_label
                            .as_deref()
                            .is_some_and(|l| d.label.as_deref() == Some(l)))
            })
            .collect();
        if part_matches.len() + disk_matches.len() > 1 {
            return Err(ActionError::Denied(format!(
                "volume {:?} matches multiple devices in this snapshot; refusing to guess",
                display_safe(id)
            )));
        }
        if part_matches.is_empty() && disk_matches.is_empty() && is_block_like_source(&v.source) {
            return Err(ActionError::Denied(format!(
                "volume {:?} source {} cannot be bound to a device in this snapshot; refusing to guess",
                display_safe(id),
                display_safe(&v.source)
            )));
        }
        let matched_disk = part_matches
            .first()
            .map(|(d, _)| *d)
            .or_else(|| disk_matches.first().copied());
        if let Some(disk) = matched_disk {
            if identity_too_large(disk) {
                return Err(ActionError::Denied(format!(
                    "volume {:?} has too much layout state to bind an identity to",
                    display_safe(id)
                )));
            }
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
            layout,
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
                Vec::new(),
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
                layout_fingerprint(disk),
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
                Vec::new(),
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
            source: Some(redact_display_text(&v.source, 4096)),
            layout,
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
            "target {:?} disappeared since confirmation; refusing to act on a stale snapshot",
            display_safe(&id)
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
        display_safe(&expected.target_id),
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
        // An id naming more than one disk/partition/volume is
        // ambiguous across kinds too: never first-wins.
        let hits = self.snapshot.disks.iter().filter(|d| d.name == id).count()
            + self
                .snapshot
                .disks
                .iter()
                .flat_map(|d| &d.partitions)
                .filter(|p| p.name == id)
                .count()
            + self
                .snapshot
                .volumes
                .iter()
                .filter(|v| v.mount_point == id)
                .count();
        if hits != 1 {
            return None;
        }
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
                "mount knowledge is incomplete ({}); refusing to treat \
                 unlisted mounts as unmounted",
                display_safe(&detail)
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
                    "mapper name {:?} is claimed by {claims} devices; \
                     refusing ambiguous attribution",
                    display_safe(mapper)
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
                display_safe(id),
                display_safe(point)
            ));
        }
        if let Some((_, part)) = self.get_partition(id) {
            let distinct: std::collections::HashSet<&String> = part.mount_points.iter().collect();
            if distinct.len() > 1 {
                return Some(format!(
                    "{} is mounted at {} places ({}); unmount cannot name one mount point",
                    display_safe(&part.name),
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
                        display_safe(&part.name),
                        display_safe(point)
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
                    display_safe(&disk.name),
                    distinct.len(),
                    display_mounts(&disk.mount_points)
                ));
            }
            if let Some(point) = disk.mount_points.first() {
                let others = self
                    .snapshot
                    .disks
                    .iter()
                    .flat_map(|d| {
                        d.partitions
                            .iter()
                            .map(|p| p.mount_points.contains(point))
                            .chain(std::iter::once(
                                d.name != disk.name && d.mount_points.contains(point),
                            ))
                    })
                    .filter(|hit| *hit)
                    .count();
                if others > 0 {
                    return Some(format!(
                        "{} is stacked with another device on {}; \
                         unmount cannot name one layer",
                        display_safe(&disk.name),
                        display_safe(point)
                    ));
                }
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
                    display_safe(&v.source),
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
                    display_safe(&v.mount_point)
                ));
            }
            if device_points.len() > 1 {
                return Some(format!(
                    "multiple devices are stacked on {}; unmount cannot name one layer",
                    display_safe(&v.mount_point)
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
                "target {:?} is ambiguous in this snapshot ({disk_hits} disk(s), \
                 {part_hits} partition(s), {vol_hits} volume(s)); refusing to guess",
                display_safe(id)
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
                    display_safe(&req.target_id)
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
                "refusing implausible block-device path {:?}",
                display_safe(&device)
            )));
        }
        // Check/SetLabel name a UDisks object by kernel name: a
        // reserved node (`null`, `tty`, `mapper`) or option-shaped
        // name must refuse here, not mint an object path for a
        // device that is not a block volume.
        if matches!(
            req.kind,
            ActionKind::CheckFilesystem | ActionKind::ChangeLabel
        ) && !clean_block_source(&format!("/dev/{device_name}"))
        {
            return Err(ActionError::Denied(format!(
                "implausible device name {:?}",
                display_safe(&device_name)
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
                    ActionError::Denied(format!(
                        "implausible device name {:?}",
                        display_safe(&device_name)
                    ))
                })?;
                let summary = format!(
                    "UDisks2 Filesystem.Check on {object_path} ({}, read-only)",
                    display_safe(&device)
                );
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
                    ActionError::Denied(format!(
                        "implausible device name {:?}",
                        display_safe(&device_name)
                    ))
                })?;
                let summary = format!(
                    "UDisks2 Filesystem.SetLabel({:?}) on {object_path} ({})",
                    display_safe(&label),
                    display_safe(&device)
                );
                (
                    Vec::new(),
                    PlanTransport::UdisksSetLabel { object_path, label },
                    summary,
                )
            }
            _ => (
                Vec::new(),
                PlanTransport::Argv,
                format!("{} {}", req.kind.label(), display_safe(&req.target_id)),
            ),
        };
        // A plan is the confirmation artifact: if the target
        // identity cannot be captured (ambiguous, or a block
        // volume bound to no device), the plan itself refuses
        // rather than handing back an unbound confirmation.
        let identity = Some(capture_target_identity(&self.snapshot, &req.target_id)?);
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
            let actions = match self.actions_for(&req.target_id) {
                Ok(actions) => actions,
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
            };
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
    const SCAN: usize = 16384;
    let text = String::from_utf8_lossy(bytes);
    // Sanitise a scan window past the cap first (control/format
    // removal rejoins a spliced key), redact that window, and
    // only then cap: capping sanitised text at CAP before
    // redacting leaked a straddling secret's prefix.
    let mut clean = String::new();
    let mut kept = 0usize;
    for c in text.chars() {
        if c == '\n' || c == '\t' || (!c.is_control() && !is_format_spoof(c)) {
            if kept > SCAN {
                break;
            }
            clean.push(c);
            kept += 1;
        }
    }
    let truncated = kept > CAP;
    // Helper stderr can echo credentials in any shape
    // (`password=...`, `password: ...`, a userinfo URL): redact
    // secret tokens before any sink.
    let redacted = redact_before_cap(clean.trim(), CAP, SCAN);
    let mut out: String = redacted.chars().take(CAP).collect();
    if truncated {
        out.push_str("\n[output capped]");
    }
    out
}

fn run_argv(argv: &[String]) -> Result<String, ActionError> {
    let Some((prog, args)) = argv.split_first() else {
        return Err(ActionError::NotImplemented(
            "no executable command for this action".into(),
        ));
    };
    // udisksctl may wait on polkit auth: generous deadline, bounded
    // drained output, pinned PATH/cleared env (session bus kept).
    match run_bounded_cmd(prog, args, std::time::Duration::from_secs(120), 64 * 1024) {
        Ok(o) if o.timed_out => Err(ActionError::ExecutionFailed(format!(
            "{} timed out after 120s{}",
            display_safe(prog),
            if o.truncated {
                " (output was truncated)"
            } else {
                ""
            }
        ))),
        Ok(o) if o.status.success() => {
            let out = sanitize_subprocess_output(&o.stdout);
            let mut result = if out.is_empty() {
                format!("{} succeeded", redact_secret_tokens(&argv.join(" ")))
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
                format!("{} exited with {}", display_safe(prog), o.status)
            };
            if o.truncated {
                msg.push_str("\n[helper output truncated at 64 KiB]");
            }
            Err(ActionError::ExecutionFailed(msg))
        }
        Err(e) => Err(ActionError::ExecutionFailed(format!(
            "could not run {} ({}); is udisks2 installed?",
            display_safe(prog),
            display_safe(&e.to_string())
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

/// JSON string for a snapshot/action field: secret-redacted and
/// capped at 4096 chars (with a marker) before escaping, so a
/// hostile label/model/mount string cannot leak a secret shape
/// or mint an unbounded JSON document.
fn json_redacted(s: &str) -> String {
    const CAP: usize = 4096;
    // Redact a scan window past the cap first, then cap the
    // redacted result (see `scan_window`).
    let redacted = redact_before_cap(s, CAP, 8192);
    let truncated = s.char_indices().nth(CAP).is_some() || redacted.chars().count() > CAP;
    let mut out: String = redacted.chars().take(CAP).collect();
    if truncated {
        out.push_str("…[truncated]");
    }
    json_str(&out)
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

fn json_cross_redacted(key_bare: bool, value: &str) -> String {
    if key_bare && plain_sibling_value_judged(value) {
        json_str("[redacted]")
    } else {
        json_redacted(value)
    }
}

fn json_cross_redacted_opt(key_bare: bool, value: &Option<String>) -> String {
    match value {
        Some(s) => json_cross_redacted(key_bare, s),
        None => "null".into(),
    }
}

fn json_cross_forced(key_bare: bool, value: &str) -> String {
    if key_bare && !value.trim().is_empty() {
        json_str("[redacted]")
    } else {
        json_redacted(value)
    }
}

fn json_cross_forced_opt(key_bare: bool, value: &Option<String>) -> String {
    match value {
        Some(s) => json_cross_forced(key_bare, s),
        None => "null".into(),
    }
}

fn json_redacted_list(items: &[String]) -> String {
    // Bounded count, adjacent assembly judged like Debug.
    let inner: Vec<String> = items
        .iter()
        .take(256)
        .enumerate()
        .map(|(idx, s)| {
            if list_item_judged(items, idx) {
                json_str("[redacted]")
            } else {
                json_redacted(s)
            }
        })
        .collect();
    format!("[{}]", inner.join(","))
}

pub fn snapshot_to_json(snap: &DiskSnapshot) -> String {
    // Entry caps with an explicit `truncated` flag: a hand-built
    // snapshot with unbounded disks/partitions/volumes must not
    // mint an unbounded JSON document, and a capped document
    // must not masquerade as complete.
    let total_partitions: usize = snap
        .disks
        .iter()
        .fold(0usize, |a, d| a.saturating_add(d.partitions.len()));
    let truncated = snap.disks.len() > 8192
        || snap.volumes.len() > 8192
        || snap.warnings.len() > 128
        || total_partitions > 65_536
        || snap.disks.iter().any(|d| {
            d.mount_points.len() > 256 || d.partitions.iter().any(|p| p.mount_points.len() > 256)
        });
    let mut partition_budget = 65_536usize;
    let disks: Vec<String> = snap
        .disks
        .iter()
        .take(8192)
        .map(|d| {
            let take = d.partitions.len().min(partition_budget);
            partition_budget = partition_budget.saturating_sub(take);
            let parts: Vec<String> = d
                .partitions
                .iter()
                .take(take)
                .map(|p| {
                    let label_bare = p.label.as_deref().is_some_and(bare_key_field);
                    let filesystem_bare = p.filesystem.as_deref().is_some_and(bare_key_field);
                    let name_bare = bare_key_field(&p.name);
                    let any_bare = label_bare || filesystem_bare || name_bare;
                    format!(
                        "{{\"name\":{},\"device\":{},\"number\":{},\"size_bytes\":{},\"filesystem\":{},\"label\":{},\"uuid\":{},\"mount_points\":{},\"usage\":{},\"read_only\":{}}}",
                        json_cross_forced(label_bare || filesystem_bare, &p.name),
                        json_cross_forced(any_bare, &p.device_path()),
                        p.number.map(|n| n.to_string()).unwrap_or_else(|| "null".into()),
                        p.size_bytes,
                        json_cross_redacted_opt(label_bare || name_bare, &p.filesystem),
                        json_cross_redacted_opt(filesystem_bare || name_bare, &p.label),
                        json_cross_forced_opt(any_bare, &p.uuid),
                        json_redacted_list(&p.mount_points),
                        json_usage(&p.usage),
                        p.read_only,
                    )
                })
                .collect();
            let label_bare = d.label.as_deref().is_some_and(bare_key_field);
            let filesystem_bare = d.filesystem.as_deref().is_some_and(bare_key_field);
            let name_bare = bare_key_field(&d.name);
            let any_bare = label_bare || filesystem_bare || name_bare;
            format!(
                "{{\"name\":{},\"device\":{},\"kind\":{},\"model\":{},\"vendor\":{},\"mapper_name\":{},\"size_bytes\":{},\"unallocated_bytes\":{},\"removable\":{},\"read_only\":{},\"rotational\":{},\"filesystem\":{},\"mount_points\":{},\"usage\":{},\"health\":{},\"partitions\":[{}]}}",
                json_cross_forced(label_bare || filesystem_bare, &d.name),
                json_cross_forced(any_bare, &d.device_path()),
                json_str(d.kind.label()),
                json_cross_redacted_opt(any_bare, &d.model),
                json_cross_redacted_opt(any_bare, &d.vendor),
                json_cross_redacted_opt(any_bare, &d.mapper_name),
                d.size_bytes,
                d.unallocated_bytes(),
                d.removable,
                d.read_only,
                d.rotational.map(|b| b.to_string()).unwrap_or_else(|| "null".into()),
                json_cross_redacted_opt(label_bare || name_bare, &d.filesystem),
                json_redacted_list(&d.mount_points),
                json_usage(&d.usage),
                json_redacted(&d.health.label()),
                parts.join(","),
            )
        })
        .collect();
    let volumes: Vec<String> = snap
        .volumes
        .iter()
        .take(8192)
        .map(|v| {
            let source_bare = bare_key_field(&v.source);
            let mount_bare = bare_key_field(&v.mount_point);
            let filesystem_bare = bare_key_field(&v.filesystem);
            format!(
                "{{\"source\":{},\"mount_point\":{},\"filesystem\":{},\"read_only\":{},\"system\":{},\"usage\":{}}}",
                json_cross_redacted(mount_bare || filesystem_bare, &v.source),
                json_cross_redacted(source_bare || filesystem_bare, &v.mount_point),
                json_cross_redacted(source_bare || mount_bare, &v.filesystem),
                v.read_only,
                v.is_system(),
                json_usage(&v.usage),
            )
        })
        .collect();
    format!(
        "{{\"captured_at\":{},\"note\":{},\"warnings\":{},\"mount_knowledge_complete\":{},\"total_capacity_bytes\":{},\"truncated\":{},\"disks\":[{}],\"volumes\":[{}]}}",
        snap.captured_at,
        json_redacted(&snap.note),
        json_redacted_list(&snap.warnings.iter().take(128).cloned().collect::<Vec<_>>()),
        snap.mount_knowledge_complete(),
        snap.total_capacity_bytes(),
        truncated,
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
                json_redacted(&a.target_id),
                json_str(a.risk.label()),
                json_redacted(&a.permission.label()),
                a.permission.is_runnable(),
                a.requires_typed_confirmation,
                json_redacted(&a.explanation),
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
    // Bounded count and per-argument length (matching parse_args):
    // an unbounded argv iterator must not allocate without limit
    // before the parser can refuse it.
    let mut out: Vec<String> = Vec::new();
    for a in args {
        if out.len() >= 64 {
            return Err("too many arguments".to_string());
        }
        if a.len() > 8192 {
            return Err("argument is oversized".to_string());
        }
        out.push(
            a.into_string()
                .map_err(|_| "argument is not valid UTF-8".to_string())?,
        );
    }
    Ok(out)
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
            display_safe(&path.to_string_lossy())
        ));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                display_safe(&path.to_string_lossy())
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if meta.nlink() != 1 {
                return Err(format!(
                    "refusing hard-linked render destination {} ({} links)",
                    display_safe(&path.to_string_lossy()),
                    meta.nlink()
                ));
            }
        }
        return Err(format!(
            "refusing to overwrite existing render destination {}",
            display_safe(&path.to_string_lossy())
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
                            display_safe(&dir.to_string_lossy())
                        ));
                    }
                } else if !meta.is_dir() {
                    return Err(format!(
                        "render parent is not a directory: {}",
                        display_safe(&dir.to_string_lossy())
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
                display_safe(&dest.to_string_lossy())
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
    foundation::text::is_format_char(c)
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

/// Sanitise + redact untrusted text that will be *stored*
/// capped at `cap_chars` (sysfs model/vendor, hand-built
/// model/vendor/health strings): sanitising only to the cap
/// and storing the head leaked a straddling secret's prefix
/// into the snapshot. Sanitise a larger window, redact it,
/// then cap the redacted result.
pub(crate) fn clean_stored_text(text: &str, cap_chars: usize) -> String {
    let scan = cap_chars.saturating_mul(4);
    let clean = sanitize_untrusted(text, scan.saturating_add(1));
    redact_before_cap(&clean, cap_chars, scan)
        .chars()
        .take(cap_chars)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    // Sanitise a scan window past the field cap first
    // (control/format removal rejoins a spliced
    // `pass\u{200b}word=`), redact that window, then cap:
    // sanitising to AUDIT_FIELD_CAP + 1 before redacting
    // leaked a straddling secret's prefix. An audit field must
    // never retain credential material, whether it arrived as
    // `password=...`, `password: ...`, or a userinfo URL in a
    // target/detail string.
    let scan = AUDIT_FIELD_CAP * 4;
    let clean = sanitize_untrusted(text, scan + 1);
    let redacted = redact_before_cap(&clean, AUDIT_FIELD_CAP, scan);
    if clean.chars().count() > AUDIT_FIELD_CAP || redacted.chars().count() > AUDIT_FIELD_CAP {
        let mut out: String = redacted
            .chars()
            .take(AUDIT_FIELD_CAP.saturating_sub(12))
            .collect();
        out.push_str("…[truncated]");
        out
    } else {
        redacted
    }
}

/// Current Unix time in seconds (0 before epoch / on clock failure).
pub fn now_unix_secs() -> i64 {
    foundation::time::now_unix()
}

/// Age of a snapshot in seconds; `None` when unstamped (0) or future.
pub fn snapshot_age_secs(captured_at: i64, now: i64) -> Option<i64> {
    foundation::time::snapshot_age_secs(captured_at, now)
}

pub fn snapshot_is_stale(captured_at: i64, now: i64, max_age_secs: i64) -> bool {
    foundation::time::snapshot_is_stale(captured_at, now, max_age_secs)
}

/// Human freshness label, e.g. `captured 5s ago` / `stale (2m old)` /
/// `capture time unknown`.
pub fn freshness_label(captured_at: i64, now: i64, max_age_secs: i64) -> String {
    foundation::time::freshness_label(captured_at, now, max_age_secs)
}

/// Bounded read of a regular file (sysfs/proc/config): opens
/// nonblocking on unix so a FIFO swap cannot hang us, refuses
/// non-regular files, retains at most `cap` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, cap: usize) -> Option<Vec<u8>> {
    // Hard ceiling regardless of the caller's cap: a mistaken or
    // hostile cap must not turn a bounded read into an unbounded
    // allocation. Callers needing more must read in pieces.
    if cap > 64 * 1024 * 1024 {
        return None;
    }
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
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
}

// Manual Debug: derived Debug would print raw helper
// stdout/stderr bytes, which can echo credentials.
impl std::fmt::Debug for BoundedOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundedOutput")
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .field("status", &self.status)
            .field("timed_out", &self.timed_out)
            .field("truncated", &self.truncated)
            .finish()
    }
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        !self.timed_out && self.status.success()
    }
    /// Raw helper output: parse it or run it through
    /// `sanitize_subprocess_output`; never display it directly.
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

#[allow(dead_code)]
fn drain_capped<R: std::io::Read + Send + 'static>(
    pipe: R,
    cap: usize,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    foundation::fs::drain_capped(pipe, cap)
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
            format!(
                "refusing untrusted absolute program path {:?}",
                display_safe(prog)
            ),
        ));
    }
    if prog.contains('/') || prog.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing relative program path {:?}", display_safe(prog)),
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
        format!(
            "{} not found as a trusted binary in system directories",
            display_safe(prog)
        ),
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

#[derive(Clone, Default, PartialEq, Eq)]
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

impl std::fmt::Debug for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Args")
            .field("theme", &self.theme)
            .field("render", &debug_redacted_opt(&self.render))
            .field("once", &self.once)
            .field("json", &self.json)
            .field("actions_for", &debug_redacted_opt(&self.actions_for))
            .field("locale", &debug_redacted_opt(&self.locale))
            .field("table_for", &debug_redacted_opt(&self.table_for))
            .field("fstab", &self.fstab)
            .field("help", &self.help)
            .finish()
    }
}

pub fn parse_args<I: Iterator<Item = String>>(it: I) -> Result<Args, String> {
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(v) => Err(format!("{name} takes no value, got {:?}", display_safe(v))),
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
                a.theme = Some(
                    parse_theme(&v)
                        .ok_or_else(|| format!("unknown theme {:?}", display_safe(&v)))?,
                );
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                if !["en", "fr", "de", "es"].contains(&v.as_str()) {
                    return Err(format!(
                        "--locale needs en|fr|de|es, got {:?}",
                        display_safe(&v)
                    ));
                }
                a.locale = Some(v);
            }
            "--table" => a.table_for = Some(take_value(inline, &mut it, "--table")?),
            "--actions" => a.actions_for = Some(take_value(inline, &mut it, "--actions")?),
            other => {
                return Err(format!(
                    "unknown argument {:?} (try --help)",
                    display_safe(other)
                ))
            }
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
    foundation::checksum::crc32(data)
}

fn adler32(data: &[u8]) -> u32 {
    foundation::checksum::adler32_chunked(data)
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    foundation::checksum::png_chunk(out, kind, data)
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
fn lit_code(sym: u16) -> (u32, u32) {
    foundation::checksum::lit_code(sym)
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
    // Chunked into 1 MiB DEFLATE blocks: the hash-chain `prev`
    // array is then bounded by the chunk, not by the whole raw
    // frame (a 32 Mpixel frame is ~96 MiB raw; a per-byte usize
    // chain for it was a ~768 MiB allocation). Matches do not
    // cross chunk boundaries, which costs a little ratio.
    const CHUNK: usize = 1024 * 1024;
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![data]
    } else {
        data.chunks(CHUNK).collect()
    };
    let last = chunks.len() - 1;
    for (chunk_idx, chunk) in chunks.into_iter().enumerate() {
        bw.bits(u32::from(chunk_idx == last), 1); // BFINAL
        bw.bits(0b01, 2); // BTYPE = fixed Huffman
        const HASH_BITS: u32 = 15;
        let hash = |i: usize| -> usize {
            let v = (chunk[i] as u32) << 16 | (chunk[i + 1] as u32) << 8 | chunk[i + 2] as u32;
            ((v.wrapping_mul(0x9e37_79b1)) >> (32 - HASH_BITS)) as usize
        };
        let mut head = vec![u32::MAX; 1 << HASH_BITS];
        let mut prev = vec![u32::MAX; chunk.len()];
        let mut i = 0;
        while i < chunk.len() {
            let mut best_len = 0usize;
            let mut best_dist = 0usize;
            if i + 3 <= chunk.len() {
                let mut cand = head[hash(i)] as usize;
                let mut tries = 0;
                while cand != u32::MAX as usize && i - cand <= 32_768 && tries < 8 {
                    let max = (chunk.len() - i).min(258);
                    let mut len = 0;
                    while len < max && chunk[cand + len] == chunk[i + len] {
                        len += 1;
                    }
                    if len >= 3 && len > best_len {
                        best_len = len;
                        best_dist = i - cand;
                        if len >= max {
                            break;
                        }
                    }
                    cand = prev[cand] as usize;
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
                for j in i..(i + best_len).min(chunk.len().saturating_sub(2)) {
                    let hh = hash(j);
                    prev[j] = head[hh];
                    head[hh] = j as u32;
                }
                i += best_len;
            } else {
                let (code, n) = lit_code(chunk[i] as u16);
                bw.code(code, n);
                if i + 3 <= chunk.len() {
                    let hh = hash(i);
                    prev[i] = head[hh];
                    head[hh] = i as u32;
                }
                i += 1;
            }
        }
        let (code, n) = lit_code(256);
        bw.code(code, n);
    }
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
    fn device_name_grammar_not_prefix() {
        // Multipath NVMe and digit-family partitions.
        assert_eq!(
            parent_disk_name("nvme0c0n1p2").as_deref(),
            Some("nvme0c0n1")
        );
        assert_eq!(parent_disk_name("nvme0c0n1"), None);
        assert_eq!(partition_number("nvme0c0n1p2"), Some(2));
        assert_eq!(parent_disk_name("md127p1").as_deref(), Some("md127"));
        assert_eq!(parent_disk_name("zram0p1").as_deref(), Some("zram0"));
        assert_eq!(parent_disk_name("fd0p1").as_deref(), Some("fd0"));
        // Prefix spoofs mint no kind.
        for bad in [
            "loopfoo",
            "sd",
            "nvme0",
            "nvme0c0",
            "dm-foo",
            "pmemfoo",
            "sda1x",
            "mmcblk0boot0",
        ] {
            assert_eq!(classify_disk(bad), DiskKind::Unknown, "{bad}");
        }
        assert_eq!(classify_disk("nvme0c0n1"), DiskKind::Physical);
        assert_eq!(classify_disk("mmcblk0p1"), DiskKind::Physical);
        // Duplicate rows mint no second disk/partition.
        let row = |name: &str, size: u64| ProcPartition {
            major: 8,
            minor: 0,
            size_bytes: size,
            name: name.into(),
        };
        let disks = devices_from_proc_partitions(&[
            row("sda", 100),
            row("sda", 999),
            row("sda1", 50),
            row("sda1", 60),
        ]);
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].size_bytes, 100);
        assert_eq!(disks[0].partitions.len(), 1);
        // 0:0 is not a device identity.
        assert!(parse_proc_partitions(" 0 0 100 sda\n").is_empty());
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
            "password=[redacted],[redacted],[redacted],rw"
        );
        assert_eq!(
            redact_mount_options("rw,credentials=/etc/cred,uid=1000"),
            "rw,credentials=[redacted],uid=1000"
        );
        assert_eq!(
            redact_mount_source("//user:pass@host/share?token=a&b&x=1;session=s;t"),
            "//[redacted]@host/share?token=[redacted]"
        );
        assert_eq!(
            redact_mount_source("bob:secretpw@host:/export"),
            "[redacted]@host:/export"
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
            read_only: Some(false),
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
            "//host/share?token=[redacted]"
        );
        assert_eq!(
            redact_mount_source("//host/share?token=abc&&TAIL"),
            "//host/share?token=[redacted]"
        );
        assert_eq!(
            redact_mount_source("//host/share;password=hunter2"),
            "//host/share;password=[redacted]"
        );
        assert_eq!(
            redact_mount_source("//host/share?token:abc&x=1"),
            "//host/share?token:[redacted]"
        );
        assert_eq!(
            redact_mount_source("//host/share?sig=abc&x=1"),
            "//host/share?sig=[redacted]"
        );
        assert_eq!(
            redact_mount_source("/user:pass@host/share"),
            "/[redacted]@host/share"
        );
        // Known-safe key with secret-shaped value does not resume.
        assert_eq!(
            redact_mount_options("password=abc,uid=TAIL,rw"),
            "password=[redacted],[redacted],rw"
        );
        assert_eq!(
            redact_mount_options("password=abc,comment=TAIL,rw"),
            "password=[redacted],comment=[redacted],rw"
        );
        assert_eq!(
            redact_mount_options("p%61ssword=hunter2,rw"),
            "p%61ssword=[redacted],rw"
        );
        assert_eq!(
            redact_path_secrets("/mnt/password=hunter2"),
            "/mnt/password=[redacted]"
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
            size_bytes: 1 << 28,
            start_sector: Some(1 << 19),
            mount_points: vec!["/".into()],
            ..Default::default()
        };
        let esp = Partition {
            name: "sda1".into(),
            parent: "sda".into(),
            size_bytes: 1 << 27,
            start_sector: Some(2048),
            filesystem: Some("vfat".into()),
            label: Some("EFI".into()),
            ..Default::default()
        };
        let data = Partition {
            name: "sda3".into(),
            parent: "sda".into(),
            size_bytes: 1 << 28,
            start_sector: Some(1 << 20),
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

#[cfg(test)]
mod disk8_depth2_tests {
    use super::*;

    fn raw_disk(name: &str, parts: Vec<RawPartition>) -> RawDevice {
        RawDevice {
            name: name.into(),
            size_bytes: 64 << 30,
            partitions: parts,
            ..Default::default()
        }
    }
    fn raw_part(name: &str) -> RawPartition {
        RawPartition {
            name: name.into(),
            size_bytes: 32 << 30,
            start_sector: Some(2048),
            read_only: false,
        }
    }
    fn disk(name: &str, parts: Vec<Partition>) -> Disk {
        Disk {
            name: name.into(),
            kind: classify_disk(name),
            model: None,
            vendor: None,
            mapper_name: None,
            size_bytes: 64 << 30,
            removable: false,
            read_only: false,
            rotational: None,
            partitions: parts,
            mount_points: Vec::new(),
            filesystem: None,
            label: None,
            uuid: None,
            usage: None,
            health: Health::Unknown("fixture".into()),
        }
    }
    fn part(name: &str, parent: &str, mounts: &[&str]) -> Partition {
        Partition {
            name: name.into(),
            parent: parent.into(),
            size_bytes: 32 << 30,
            filesystem: Some("ext4".into()),
            mount_points: mounts.iter().map(|m| m.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn by_uuid_and_by_label_mounts_attribute_to_device() {
        // A mount naming its device by-uuid/by-label is mounted:
        // resolving it only to suppress the unattributed warning
        // read it as unmounted.
        let devices = vec![raw_disk("sdb", vec![raw_part("sdb1")])];
        let mounts = parse_proc_mounts("/dev/disk/by-uuid/1234-ABCD /home ext4 rw 0 0\n");
        let uuids: HashMap<String, String> = [("sdb1".to_string(), "1234-ABCD".to_string())]
            .into_iter()
            .collect();
        let snap = assemble_snapshot(devices, mounts, &HashMap::new(), &uuids, &|_| None);
        assert!(snap.mount_knowledge_complete(), "{:?}", snap.warnings);
        assert_eq!(snap.disks[0].partitions[0].mount_points, vec!["/home"]);
        assert!(snap.disks[0].partitions[0].has_system_mount());

        // udev-escaped by-label spelling resolves to the label.
        let devices = vec![raw_disk("sdb", vec![raw_part("sdb1")])];
        let mounts =
            parse_proc_mounts("/dev/disk/by-label/USB\\x20Stick /run/media/x exfat rw 0 0\n");
        let labels: HashMap<String, String> = [("sdb1".to_string(), "USB Stick".to_string())]
            .into_iter()
            .collect();
        let snap = assemble_snapshot(devices, mounts, &labels, &HashMap::new(), &|_| None);
        assert_eq!(
            snap.disks[0].partitions[0].mount_points,
            vec!["/run/media/x"]
        );

        // A uuid claimed by two devices attributes to neither and
        // fails closed, never HashMap-iteration first-wins.
        let devices = vec![
            raw_disk("sdb", vec![raw_part("sdb1")]),
            raw_disk("sdc", vec![raw_part("sdc1")]),
        ];
        let mounts = parse_proc_mounts("/dev/disk/by-uuid/1234-ABCD /home ext4 rw 0 0\n");
        let uuids: HashMap<String, String> = [
            ("sdb1".to_string(), "1234-ABCD".to_string()),
            ("sdc1".to_string(), "1234-ABCD".to_string()),
        ]
        .into_iter()
        .collect();
        let snap = assemble_snapshot(devices, mounts, &HashMap::new(), &uuids, &|_| None);
        assert!(!snap.mount_knowledge_complete());
        assert!(snap
            .disks
            .iter()
            .all(|d| d.partitions.iter().all(|p| p.mount_points.is_empty())));
    }

    #[test]
    fn kernel_name_for_source_mints_only_plain_block_names() {
        let mapper: HashMap<String, String> = [("vg-home".to_string(), "dm-0".to_string())]
            .into_iter()
            .collect();
        assert_eq!(
            kernel_name_for_source("/dev/sda1", &mapper).as_deref(),
            Some("sda1")
        );
        assert_eq!(
            kernel_name_for_source("/dev/mapper/vg-home", &mapper).as_deref(),
            Some("dm-0")
        );
        for bad in [
            "/dev/..",
            "/dev/-x",
            "/dev/.hidden",
            "/dev/null",
            "/dev/ttyS0",
            "/dev/mapper/control",
            "/dev/mapper/../../sda",
            "/dev/disk/by-uuid/1234",
            "/dev/",
            "sda1",
        ] {
            assert_eq!(kernel_name_for_source(bad, &mapper), None, "{bad}");
        }
        // Hostile names never mint an escaping device path.
        let mut p = part("../../etc/passwd", "sda", &[]);
        assert_eq!(p.device_path(), "../../etc/passwd");
        p.name = "sda1".into();
        assert_eq!(p.device_path(), "/dev/sda1");
    }

    #[test]
    fn assemble_duplicate_mismatch_overlap_bounds_fail_closed() {
        // Duplicate partition name across disks.
        let snap = assemble_snapshot(
            vec![
                raw_disk("sdb", vec![raw_part("sdb1")]),
                raw_disk("sdc", vec![raw_part("sdb1")]),
            ],
            Vec::new(),
            &HashMap::new(),
            &HashMap::new(),
            &|_| None,
        );
        assert!(!snap.mount_knowledge_complete(), "{:?}", snap.warnings);
        // Partition belonging to another disk.
        let snap = assemble_snapshot(
            vec![raw_disk("sdc", vec![raw_part("sdb1")])],
            Vec::new(),
            &HashMap::new(),
            &HashMap::new(),
            &|_| None,
        );
        assert!(!snap.mount_knowledge_complete());
        // Overlapping partitions.
        let mut p2 = raw_part("sdb2");
        p2.start_sector = Some(4096);
        let snap = assemble_snapshot(
            vec![raw_disk("sdb", vec![raw_part("sdb1"), p2])],
            Vec::new(),
            &HashMap::new(),
            &HashMap::new(),
            &|_| None,
        );
        assert!(!snap.mount_knowledge_complete());
        // Partition extending past the end of its disk.
        let mut p1 = raw_part("sdb1");
        p1.start_sector = Some(u64::MAX / 512);
        let snap = assemble_snapshot(
            vec![raw_disk("sdb", vec![p1])],
            Vec::new(),
            &HashMap::new(),
            &HashMap::new(),
            &|_| None,
        );
        assert!(!snap.mount_knowledge_complete());
        // Invalid hand-built mount record is dropped + incomplete,
        // never attributed.
        let snap = assemble_snapshot(
            vec![raw_disk("sdb", vec![raw_part("sdb1")])],
            vec![Volume {
                source: "/dev/sdb1".into(),
                mount_point: "relative/home".into(),
                filesystem: "ext4".into(),
                ..Default::default()
            }],
            &HashMap::new(),
            &HashMap::new(),
            &|_| None,
        );
        assert!(!snap.mount_knowledge_complete());
        assert!(snap.volumes.is_empty());
    }

    #[test]
    fn assemble_caps_unbounded_input() {
        let devices: Vec<RawDevice> = (0..8193)
            .map(|i| raw_disk(&format!("sd{i}"), Vec::new()))
            .collect();
        let snap = assemble_snapshot(
            devices,
            Vec::new(),
            &HashMap::new(),
            &HashMap::new(),
            &|_| None,
        );
        assert_eq!(snap.disks.len(), 8192);
        assert!(!snap.mount_knowledge_complete());
        let mounts: Vec<Volume> = (0..8193)
            .map(|_| Volume {
                source: "tmpfs".into(),
                mount_point: "/run".into(),
                filesystem: "tmpfs".into(),
                ..Default::default()
            })
            .collect();
        let snap = assemble_snapshot(
            Vec::new(),
            mounts,
            &HashMap::new(),
            &HashMap::new(),
            &|_| None,
        );
        assert!(!snap.mount_knowledge_complete());
        assert!(snap.warnings.len() <= 129);
    }

    #[test]
    fn volume_identity_binds_by_uuid_and_refuses_unbound_block() {
        let mut p = part("sdb1", "sdb", &["/run/media/x"]);
        p.uuid = Some("1234-ABCD".into());
        p.label = Some("USB".into());
        let snap = DiskSnapshot {
            disks: vec![disk("sdb", vec![p])],
            volumes: vec![Volume {
                source: "/dev/disk/by-uuid/1234-ABCD".into(),
                mount_point: "/run/media/x".into(),
                filesystem: "exfat".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let id = capture_target_identity(&snap, "/run/media/x").unwrap();
        assert_eq!(id.parent.as_deref(), Some("sdb"));
        assert_eq!(id.uuid.as_deref(), Some("1234-ABCD"));
        assert!(id.size_bytes > 0);

        // Block volume bound to no device in the snapshot: a
        // swapped device under the same name would satisfy a
        // mount-point+source identity, so capture and plan refuse.
        let snap = DiskSnapshot {
            volumes: vec![Volume {
                source: "/dev/sdb1".into(),
                mount_point: "/run/media/x".into(),
                filesystem: "ext4".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(capture_target_identity(&snap, "/run/media/x").is_err());
        let mut mgr = DiskManager::with_snapshot(snap);
        let mut req = ActionRequest::new(ActionKind::Unmount, "/run/media/x", "test");
        req.confirmed = true;
        assert!(mgr.plan(&req).is_err());
    }

    #[test]
    fn layout_fingerprint_binds_kind_rotational_and_whole_mounts() {
        let base = DiskSnapshot {
            disks: vec![disk("sdb", vec![part("sdb1", "sdb", &[])])],
            ..Default::default()
        };
        let id = capture_target_identity(&base, "sdb1").unwrap();
        // Parent disk mounted whole-device since confirmation.
        let mut changed = base.clone();
        changed.disks[0].mount_points = vec!["/mnt/whole".into()];
        assert!(verify_target_identity(&id, &changed).is_err());
        // Parent re-presented as a different kind / media type.
        let mut changed = base.clone();
        changed.disks[0].kind = DiskKind::Loop;
        assert!(verify_target_identity(&id, &changed).is_err());
        let mut changed = base.clone();
        changed.disks[0].rotational = Some(true);
        assert!(verify_target_identity(&id, &changed).is_err());
        assert!(verify_target_identity(&id, &base).is_ok());
    }

    #[test]
    fn redaction_separator_encoding_and_free_text_shapes() {
        // Both separators present: no value fragment survives.
        assert_eq!(
            redact_path_secrets("/mnt/password:hunter2=tail"),
            "/mnt/password:[redacted]"
        );
        assert_eq!(
            redact_path_secrets("/mnt/note:password=hunter2"),
            "/mnt/note:password=[redacted]"
        );
        assert_eq!(
            redact_mount_options("password:hunter2=tail,rw"),
            "password:[redacted],rw"
        );
        // Double percent-encoding and format-spliced keys.
        assert!(!redact_mount_options("p%2561ssword=hunter2").contains("hunter2"));
        assert!(!redact_path_secrets("/mnt/password%253dhunter2").contains("hunter2"));
        assert!(!redact_mount_options("pass\u{200b}word=hunter2").contains("hunter2"));
        // Bare secret key: next fragment is its value.
        assert!(!redact_mount_options("password,hunter2,rw").contains("hunter2"));
        // Credential-shaped value under an innocent key.
        let out = redact_mount_options("url=https://alice:hunter2@host/share,rw");
        assert!(!out.contains("hunter2") && !out.contains("alice"), "{out}");
        // Free text: bare key redacts the following token.
        let out = redact_secret_tokens("mount failed: password: hunter2 retry");
        assert!(!out.contains("hunter2"), "{out}");
        let out = sanitize_subprocess_output(b"error token hunter2\n");
        assert!(!out.contains("hunter2"), "{out}");
        // Audit fields never retain credential material.
        let mut log = AuditLog::new();
        log.record("gui", "mount", "/mnt/x", "refused", "password: hunter2");
        assert!(!log.entries()[0].detail.contains("hunter2"));
        assert!(!log.to_json().contains("hunter2"));
    }

    #[test]
    fn debug_display_and_json_redact_secret_shapes() {
        let vol = Volume {
            source: "//alice:hunter2@host/share".into(),
            mount_point: "/mnt/password=hunter2".into(),
            filesystem: "password=hunter2".into(),
            options: "rw,password=hunter2".into(),
            ..Default::default()
        };
        let debug = format!("{vol:?}");
        assert!(
            !debug.contains("hunter2") && !debug.contains("alice"),
            "{debug}"
        );
        let mut p = part("sdb1", "sdb", &["/mnt/password=hunter2"]);
        p.label = Some("password=hunter2".into());
        assert!(!p.display_name().contains("hunter2"));
        let snap = DiskSnapshot {
            disks: vec![disk("sdb", vec![p])],
            volumes: vec![vol],
            ..Default::default()
        };
        let json = snapshot_to_json(&snap);
        assert!(
            !json.contains("hunter2") && !json.contains("alice"),
            "{json}"
        );
        assert!(json.contains("\"truncated\":false"), "{json}");
        let debug = format!("{snap:?}");
        assert!(!debug.contains("hunter2"), "{debug}");
        let actions = vec![ActionDescriptor {
            kind: ActionKind::Unmount,
            target_id: "/mnt/password=hunter2".into(),
            risk: Risk::Safe,
            permission: Permission::Denied("password: hunter2".into()),
            requires_typed_confirmation: false,
            explanation: "unmount /mnt/password=hunter2".into(),
        }];
        assert!(!actions_to_json(&actions).contains("hunter2"));
        assert!(!format!("{:?}", actions[0]).contains("hunter2"));
        assert!(!ActionError::Denied("password: hunter2".into())
            .to_string()
            .contains("hunter2"));
    }

    #[test]
    fn system_mount_and_pseudo_fail_closed_spellings() {
        for sys in [
            "",
            "home/alice",
            "etc/passwd",
            r"C:Windows\System32",
            r"\\server\share",
            r"\\?\C:\Windows",
            "/mnt/\u{202e}evil",
        ] {
            assert!(is_system_mount(sys), "{sys:?}");
        }
        assert!(!is_system_mount("/run/media/user/USB"));
        assert!(!is_system_mount("/mnt/data"));
        assert!(is_pseudo_fs("PROC"));
        assert!(is_pseudo_fs("Sysfs"));
        assert!(!is_pseudo_fs("ext4"));
    }

    #[test]
    fn parser_completeness_blank_and_truncated_records() {
        // Interior blank line / missing final newline: incomplete.
        assert!(
            !parse_proc_mounts_checked("/dev/sda1 / ext4 rw 0 1\n\n/dev/sdb1 /mnt ext4 rw 0 0\n").1
        );
        assert!(!parse_proc_mounts_checked("/dev/sda1 / ext4 rw 0 1").1);
        assert!(parse_proc_mounts_checked("/dev/sda1 / ext4 rw 0 1\n").1);
        // /proc/partitions checked: header shape complete,
        // duplicates and truncation incomplete.
        let (parts, complete) = parse_proc_partitions_checked(
            "major minor  #blocks  name\n\n   8        0     100 sda\n",
        );
        assert!(complete && parts.len() == 1);
        assert!(!parse_proc_partitions_checked("   8        0     100 sda").1);
        assert!(
            !parse_proc_partitions_checked(
                "   8        0     100 sda\n   8        0     100 sda\n"
            )
            .1
        );
        assert!(!parse_proc_partitions_checked("").1);
        assert!(!parse_proc_partitions_checked("garbage\n").1);
    }

    #[test]
    fn honest_counts_and_ambiguous_lookups() {
        let u = Usage {
            total_bytes: 100,
            free_bytes: 250,
            available_bytes: 300,
        };
        assert_eq!(u.free_pct(), 100.0);
        assert_eq!(u.used_pct(), 0.0);
        // Duplicate disk name: find/usage refuse, capacity once.
        let snap = DiskSnapshot {
            disks: vec![disk("sdb", Vec::new()), disk("sdb", Vec::new())],
            ..Default::default()
        };
        assert!(snap.find_disk("sdb").is_none());
        assert_eq!(snap.total_capacity_bytes(), 64 << 30);
        // Cross-kind ambiguity: partition and volume share an id.
        let snap = DiskSnapshot {
            disks: vec![disk("sdb", vec![part("/mnt/x", "sdb", &[])])],
            volumes: vec![Volume {
                source: "/dev/sdb1".into(),
                mount_point: "/mnt/x".into(),
                filesystem: "ext4".into(),
                usage: Some(u),
                ..Default::default()
            }],
            ..Default::default()
        };
        let mgr = DiskManager::with_snapshot(snap);
        assert!(mgr.usage_for("/mnt/x").is_none());
    }

    #[test]
    fn action_identity_block_and_boot_label_tokens() {
        // Partition paired with the wrong disk: nothing runnable.
        let d = disk("sdc", vec![part("sdb1", "sdb", &[])]);
        let p = d.partitions[0].clone();
        assert!(actions_for_partition(&d, &p)
            .iter()
            .all(|a| !a.permission.is_runnable()));
        // Zero-size partition: nothing runnable.
        let mut p = part("sdb1", "sdb", &[]);
        p.size_bytes = 0;
        let d = disk("sdb", vec![p.clone()]);
        assert!(actions_for_partition(&d, &p)
            .iter()
            .all(|a| !a.permission.is_runnable()));
        // A data label containing "efi" as a substring is not an
        // ESP sibling beside the system mount.
        let root = part("sda2", "sda", &["/"]);
        let mut data = part("sda3", "sda", &[]);
        data.label = Some("benefit".into());
        let d = disk("sda", vec![root, data.clone()]);
        assert!(actions_for_partition(&d, &data)
            .iter()
            .any(|a| a.kind == ActionKind::Mount && a.permission.is_runnable()));
        // Reserved device name cannot plan a filesystem check.
        let mut null_disk = disk("null", Vec::new());
        null_disk.filesystem = Some("ext4".into());
        let mut mgr = DiskManager::with_snapshot(DiskSnapshot {
            disks: vec![null_disk],
            ..Default::default()
        });
        let mut req = ActionRequest::new(ActionKind::CheckFilesystem, "null", "test");
        req.confirmed = true;
        assert!(mgr.plan(&req).is_err());
    }

    #[test]
    fn execute_unknown_unconfirmed_is_audited() {
        let mut mgr = DiskManager::with_snapshot(DiskSnapshot::default());
        let req = ActionRequest::new(ActionKind::Unmount, "nope1", "test");
        assert!(mgr
            .execute_with_sampler(&req, DiskSnapshot::default)
            .is_err());
        assert_eq!(mgr.audit.entries().len(), 1);
        assert_eq!(mgr.audit.entries()[0].outcome, "refused");
    }

    #[test]
    fn bounded_inputs_args_read_and_png_chunks() {
        assert!(utf8_args((0..65).map(|_| std::ffi::OsString::from("--once"))).is_err());
        assert!(utf8_args([std::ffi::OsString::from("x".repeat(8193))].into_iter()).is_err());
        assert!(
            read_bounded_bytes(std::path::Path::new("/etc/hostname"), 65 * 1024 * 1024).is_none()
        );
        // Raw frame > 1 MiB exercises chunked DEFLATE blocks.
        let pixels: Vec<u32> = (0..1024 * 1024)
            .map(|i| 0xff00_0000 | ((i as u32).wrapping_mul(2654435761) >> 8))
            .collect();
        let png = encode_png_argb(&pixels, 1024, 1024);
        assert!(png.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]));
        assert!(png.ends_with(b"IEND\xaeB`\x82"));
    }
}

#[cfg(test)]
mod redact_before_cap_tests {
    use super::*;

    const SECRET: &str = "hunter2secret";

    /// Diskmgr migration pin (Remy #1820 residuals + recovery
    /// badge/segment/entity classes): display + contains +
    /// capped + label agree; benign neighbours stand.
    #[test]
    fn remy_1820_diskmgr_migration() {
        let secret_shapes = [
            // secretkey punctuation / plain separators
            "secret-key=hunter2secret".to_string(),
            "secret.key:hunter2secret".to_string(),
            "secret_key=hunter2secret".to_string(),
            "secret+key=hunter2secret".to_string(),
            "password - hunter2secret".to_string(),
            "password | hunter2secret".to_string(),
            "/mnt/password/hunter2secret".to_string(),
            "password,hunter2secret".to_string(),
            // buried offset / unbounded joins
            format!("{}password(hunter2secret)", "a".repeat(300)),
            format!("note({})", SECRET),
            format!("{}password=hunter2secret", "x-".repeat(500)),
            format!("password{}=hunter2secret", "-x".repeat(500)),
            // badge / segment / entity / encoded-ws / VS / private
            "colleague\u{2605} hunter2secret".to_string(),
            "colleague\u{2605}+a+hunter2secret".to_string(),
            "colleague\u{2605}+a%20hunter2secret".to_string(),
            "colleague\u{2605}+a&numsp;hunter2secret".to_string(),
            "colleague\u{fe0f} hunter2secret".to_string(),
            "colleague\u{e000} hunter2secret".to_string(),
            "\u{2605}colleague hunter2secret".to_string(),
            "colleague\u{2605}hunter2secret".to_string(),
            // tail continuation / cross-field bare (options below)
            format!("password={SECRET}one {SECRET}two"),
            format!("Bearer {SECRET}one {SECRET}two"),
        ];
        for text in &secret_shapes {
            let out = redact_display_text(text, 4096);
            assert!(!out.contains("hunter"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(text, cap).chars().take(cap).collect();
                assert!(!capped.contains("hunter"), "cap {cap} {text:?}");
            }
            assert!(
                validate_label(Some("btrfs"), text).is_err(),
                "label {text:?}"
            );
        }
        // Cross-field bare key in comma options; CSV splits.
        for text in [
            format!("rw,password,{SECRET},uid=1000"),
            format!("colleague\u{2605},{SECRET},uid=1000"),
            format!("password,{SECRET}"),
        ] {
            let out = redact_mount_options_text(&text, 4096);
            assert!(!out.contains("hunter"), "options {text:?} -> {out:?}");
            assert!(out.contains("uid=1000") || !text.contains("uid"), "{out:?}");
        }
        // Debug sink: hand-built MountInfo.
        let info = crate::analytics::MountInfo {
            source: format!("//alice:{SECRET}@host/share"),
            options: format!("rw,password={SECRET}"),
            mount_point: format!("/mnt/Bearer {SECRET}"),
            ..Default::default()
        };
        assert!(!format!("{info:?}").contains("hunter"), "{info:?}");
        // Benign neighbours stand in every sink.
        for benign in [
            "My Passport",
            "menu\u{2605} today",
            "duplicate mapper name vg-home claimed by multiple devices",
            "execution requires expected_identity captured at confirmation time",
            "/mnt/data",
            "/mnt/\\057etc",
            "Data:Photos",
            "state:ready",
            "sec=krb5p",
            "uid=1000",
            "https://example.com:8080/share?x=1",
            "//host/share?label=Photos&x=1",
            "label(Photos)",
            "password rotation",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        assert!(validate_label(Some("btrfs"), "My Passport").is_ok());
        assert!(validate_label(Some("btrfs"), "menu\u{2605} today").is_ok());
        assert!(validate_label(Some("btrfs"), "colleague\u{e000} menu").is_err());
        // Bounded floods: badge/segment/entity/join chains.
        for flood in [
            format!("colleague\u{2605}{}hunter2secret", "+a".repeat(1000)),
            format!("colleague\u{2605}+a{}hunter2secret", "%20".repeat(1000)),
            format!("{}password=hunter2secret", "x-".repeat(5000)),
            "colleague\u{2605}+a&numsp;".repeat(1000),
        ] {
            let start = std::time::Instant::now();
            let out = redact_display_text(&flood, 4096);
            assert!(!out.contains("hunter"), "flood leak");
            assert!(start.elapsed().as_secs() < 5, "flood slow");
        }
    }

    /// Remy #2523: filler/plain/assembly. Filler around a
    /// generic label+value never disarms it; ordinary
    /// sentence prose and innocent label:value stand;
    /// bare-key + plain-value assembly judges in struct,
    /// list and JSON sinks; assembly is bounded.
    #[test]
    fn remy_2523_prose_plain_assembly() {
        // Filler before/after, colon plain value.
        for text in [
            "colleague hunterx today menu",
            "today menu colleague hunterx",
            "menu today colleague hunterx",
            "colleague hunterx menu today daily weekly",
            "daily weekly monthly colleague hunterx today",
            "colleague:plainsecret",
            "colleague=plainsecret",
            "colleague plainsecret today menu",
            "today colleague:plainsecret menu",
            "colleague hunter today menu",
            "colleague hunterx claimed by multiple devices",
            "today colleague hunterx menu",
            "colleague:plainsecret today menu",
        ] {
            let out = redact_display_text(text, 4096);
            assert!(
                !out.contains("hunterx")
                    && !out.contains("plainsecret")
                    && !out.contains(" hunter "),
                "display {text:?} -> {out:?}"
            );
            assert!(contains_secret_text(text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("hunter") && !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), text).is_err(),
                "label {text:?}"
            );
        }
        // Benign warning prose / innocent label:value stand
        // in every sink.
        for benign in [
            "duplicate mapper name vg-home claimed by multiple devices",
            "execution requires expected_identity captured at confirmation time",
            "Data:Photos",
            "state:ready",
            "shared:1",
            "colleague:Photos",
            "colleague menu",
            "My Passport",
            "password rotation",
            "Microsoft Basic Data BOOTCAMP",
            "target \"nvme0n1p3\" changed since confirmation (mount state, parent disk identity); refusing to act on a stale snapshot \u{2014} refresh and re-confirm",
            "target identity changed since confirmation (mount state, parent disk identity); refusing to act on a stale snapshot \u{2014} refresh and re-confirm",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        assert!(validate_label(Some("btrfs"), "Data:Photos").is_ok());
        assert_eq!(redact_display_text("BOOTCAMP", 512), "BOOTCAMP");
        assert!(validate_label(Some("btrfs"), "duplicate mapper name").is_ok());

        // Cross-field plain sibling: struct Debug + storage.
        let vol = crate::winmac::WindowsVolume {
            letter: "C:".into(),
            label: "password".into(),
            filesystem: "plainsecret".into(),
            ..Default::default()
        };
        let dbg = format!("{vol:?}");
        assert!(!dbg.contains("plainsecret"), "{dbg}");
        assert!(!dbg.contains("C:"), "letter sibling judged: {dbg}");
        let info = crate::winmac::DiskutilInfo {
            identifier: "disk2s1".into(),
            volume_name: Some("password".into()),
            mount_point: Some("plainsecret".into()),
            filesystem: Some("NTFS".into()),
            uuid: Some("12345678-1234-1234-1234-123456789abc".into()),
            ..Default::default()
        };
        let dbg = format!("{info:?}");
        assert!(!dbg.contains("plainsecret"), "{dbg}");
        assert!(!dbg.contains("disk2s1"), "identifier sibling: {dbg}");
        assert!(!dbg.contains("12345678"), "uuid sibling: {dbg}");
        assert!(!dbg.contains("NTFS"), "filesystem sibling: {dbg}");
        // Innocent pair untouched.
        let vol = crate::winmac::WindowsVolume {
            letter: "C:".into(),
            label: "My Passport".into(),
            filesystem: "NTFS".into(),
            ..Default::default()
        };
        let dbg = format!("{vol:?}");
        assert!(dbg.contains("My Passport") && dbg.contains("NTFS"), "{dbg}");
        // Storage: snapshot label/filesystem plain sibling.
        let snap =
            crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: "password".into(),
                filesystem: "plainsecret".into(),
                drive_type: 3,
                read_only: Some(false),
                ..Default::default()
            }]);
        let dbg = format!("{snap:?}");
        assert!(!dbg.contains("plainsecret"), "{dbg}");
        let json = snapshot_to_json(&snap);
        assert!(!json.contains("plainsecret"), "{json}");

        // Partition/Disk/Volume Debug + JSON cross-field.
        let part = Partition {
            name: "sdb1".into(),
            parent: "sdb".into(),
            label: Some("password".into()),
            filesystem: Some("plainsecret".into()),
            uuid: Some("12345678-1234-1234-1234-123456789abc".into()),
            ..Default::default()
        };
        let dbg = format!("{part:?}");
        assert!(
            !dbg.contains("plainsecret") && !dbg.contains("12345678"),
            "{dbg}"
        );
        let snap = DiskSnapshot {
            disks: vec![Disk {
                name: "sdb".into(),
                kind: classify_disk("sdb"),
                model: None,
                vendor: None,
                mapper_name: None,
                size_bytes: 64 << 30,
                removable: false,
                read_only: false,
                rotational: None,
                partitions: vec![part],
                mount_points: Vec::new(),
                filesystem: None,
                label: None,
                uuid: None,
                usage: None,
                health: Health::Unknown("fixture".into()),
            }],
            volumes: vec![Volume {
                source: "password".into(),
                mount_point: "plainsecret".into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            }],
            warnings: vec!["password".into(), "plainsecret".into()],
            ..Default::default()
        };
        let dbg = format!("{snap:?}");
        assert!(!dbg.contains("plainsecret"), "{dbg}");
        let json = snapshot_to_json(&snap);
        assert!(!json.contains("plainsecret"), "{json}");

        // List assembly: bare/generic label + plain value,
        // reverse bare, prose/option neighbours stand.
        let reasons = crate::health::HealthAssessment {
            verdict: crate::health::HealthVerdict::Warning,
            reasons: vec!["password".into(), "plainsecret".into()],
        };
        assert!(!format!("{reasons:?}").contains("plainsecret"));
        for (items, judged) in [
            (vec!["password", "plainsecret"], true),
            (vec!["plainsecret", "password"], true),
            (vec!["colleague", "hunterx"], true),
            (vec!["--password", "plainsecret"], true),
            (vec!["password", "menu"], false),
            (vec!["rw", "uid=1000"], false),
            (vec!["My Passport", "NTFS"], false),
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            let out = debug_redacted_list(&items);
            let joined = out.join(" ");
            if judged {
                assert!(
                    !joined.contains("plainsecret") && !joined.contains("hunterx"),
                    "{items:?} -> {out:?}"
                );
            } else {
                assert_eq!(out, items, "{items:?}");
            }
        }

        // Fstab options assembly (table Debug uses the
        // same bounded pair-aware list helper).
        let fstab = crate::table::FstabEntry {
            spec: "/dev/sdb1".into(),
            mount_point: "/mnt/data".into(),
            fs_type: "ext4".into(),
            options: vec!["password".into(), "plainsecret".into(), "uid=1000".into()],
            dump: 0,
            pass: 2,
        };
        let dbg = format!("{fstab:?}");
        assert!(
            !dbg.contains("plainsecret") && dbg.contains("uid=1000"),
            "{dbg}"
        );

        // Bounded assembly floods.
        let many: Vec<String> = (0..100_000).map(|i| format!("item{i}")).collect();
        let start = std::time::Instant::now();
        let out = debug_redacted_list(&many);
        assert_eq!(out.len(), 65, "64 + truncation note");
        assert!(out[64].contains("more"), "{:?}", out[64]);
        assert!(start.elapsed().as_secs() < 5, "list flood slow");
        let snap = DiskSnapshot {
            warnings: many.clone(),
            ..Default::default()
        };
        let dbg = format!("{snap:?}");
        assert!(dbg.len() < 200_000, "snapshot debug bounded: {}", dbg.len());
        assert!(dbg.contains("more"), "truncation noted");
        // AtaSmart empty-attributes warning bound.
        let smart = crate::health::AtaSmart {
            attributes: Vec::new(),
            checksum_ok: true,
            revision: 1,
            self_test_status: 0,
            offline_status: 0,
            warnings: (0..100_000).map(|i| format!("warning {i}")).collect(),
        };
        let assessment = smart.assessment();
        assert_eq!(assessment.reasons.len(), 66, "head + 64 + note");
        assert!(
            assessment.reasons[65].contains("not listed"),
            "{:?}",
            assessment.reasons[65]
        );
        assert!(!format!("{assessment:?}").contains("warning 99999"));
    }

    /// Remy #2525: capitalised colon value and multiword
    /// assembly. Capitalisation never shields a plain
    /// credential value; metadata vocabulary stands. A
    /// bare key token inside a multiword field/item arms
    /// the plain sibling, and a plain multiword value
    /// beside a bare key judges, in display + contains +
    /// capped + label and struct/list/JSON sinks.
    #[test]
    fn remy_2525_capital_multiword() {
        for text in [
            "colleague:Hunter",
            "colleague:Sunshine",
            "host:Abcdef",
            "colleague=hunter",
            "colleague=Sunshine",
            "host=Abcdef",
            "colleague hunter",
            "today colleague:Hunter menu",
            "colleague:Sunshine today menu",
        ] {
            let out = redact_display_text(text, 4096);
            assert!(
                !out.contains("Hunter")
                    && !out.contains("Sunshine")
                    && !out.contains("Abcdef")
                    && !out.contains(" hunter"),
                "display {text:?} -> {out:?}"
            );
            assert!(contains_secret_text(text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("Hunter")
                        && !capped.contains("Sunshine")
                        && !capped.contains("Abcdef"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), text).is_err(),
                "label {text:?}"
            );
        }
        for benign in [
            "Data:Photos",
            "colleague:Photos",
            "state:ready",
            "shared:1",
            "theme:dark",
            "label=Photos",
            "My Passport",
            "password rotation",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        assert!(validate_label(Some("btrfs"), "Data:Photos").is_ok());
        assert!(validate_label(Some("btrfs"), "colleague:Photos").is_ok());

        // Multiword assembly: list sinks.
        for (items, judged) in [
            (vec!["my password", "plainsecret"], true),
            (vec!["password", "plain secret"], true),
            (vec!["plain secret", "password"], true),
            (vec!["the token is", "plainsecret"], true),
            (vec!["my colleague", "hunterx"], true),
            (vec!["My Passport", "NTFS"], false),
            (vec!["password", "menu today"], false),
            (
                vec!["duplicate mapper name", "claimed by multiple devices"],
                false,
            ),
            (vec!["rw", "uid=1000"], false),
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            let out = debug_redacted_list(&items);
            let joined = out.join(" ");
            if judged {
                assert!(
                    !joined.contains("plainsecret")
                        && !joined.contains("plain secret")
                        && !joined.contains("hunterx"),
                    "{items:?} -> {out:?}"
                );
            } else {
                assert_eq!(out, items, "{items:?}");
            }
        }
        // Multiword assembly: struct Debug + storage + JSON.
        let vol = crate::winmac::WindowsVolume {
            letter: "C:".into(),
            label: "my password".into(),
            filesystem: "plainsecret".into(),
            ..Default::default()
        };
        assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
        let vol = crate::winmac::WindowsVolume {
            letter: "C:".into(),
            label: "password".into(),
            filesystem: "plain secret".into(),
            ..Default::default()
        };
        assert!(!format!("{vol:?}").contains("plain secret"), "{vol:?}");
        let snap =
            crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: "my password".into(),
                filesystem: "plainsecret".into(),
                drive_type: 3,
                read_only: Some(false),
                ..Default::default()
            }]);
        assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
        assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        let part = Partition {
            name: "sdb1".into(),
            parent: "sdb".into(),
            label: Some("my password".into()),
            filesystem: Some("plain secret".into()),
            ..Default::default()
        };
        assert!(!format!("{part:?}").contains("plain secret"), "{part:?}");
        let snap = DiskSnapshot {
            warnings: vec!["my password".into(), "plainsecret".into()],
            ..Default::default()
        };
        assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
        assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        // Innocent multiword pair untouched.
        let vol = crate::winmac::WindowsVolume {
            letter: "C:".into(),
            label: "My Passport".into(),
            filesystem: "NTFS".into(),
            ..Default::default()
        };
        let dbg = format!("{vol:?}");
        assert!(dbg.contains("My Passport") && dbg.contains("NTFS"), "{dbg}");
    }

    /// Remy #2528: sentence punctuation attached to the
    /// bare key token must not expire cross-field/list/
    /// text arming. Decoration around the key is judged
    /// generatively in the one shared bare-key judgement.
    #[test]
    fn remy_2528_bare_key_punctuation() {
        for text in [
            "password. plainsecret",
            "password! plainsecret",
            "password? plainsecret",
            ".password plainsecret",
            "my password. plainsecret",
            "my password! plainsecret",
            "token; plainsecret",
            "(password) plainsecret",
            "password... plainsecret",
            "colleague. hunterx",
        ] {
            let out = redact_display_text(text, 4096);
            assert!(
                !out.contains("plainsecret") && !out.contains("hunterx"),
                "display {text:?} -> {out:?}"
            );
            assert!(contains_secret_text(text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret") && !capped.contains("hunterx"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), text).is_err(),
                "label {text:?}"
            );
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "menu today",
            "password is expired",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        // List assembly, both orders, punctuated key item.
        for items in [
            vec!["my password.", "plainsecret"],
            vec!["my password!", "plainsecret"],
            vec!["password.", "plainsecret"],
            vec!["password!", "plainsecret"],
            vec!["password?", "plainsecret"],
            vec![".password", "plainsecret"],
            vec!["plainsecret", "my password."],
            vec!["plainsecret", "password."],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            let out = debug_redacted_list(&items);
            assert!(
                !out.join(" ").contains("plainsecret"),
                "{items:?} -> {out:?}"
            );
            let snap = DiskSnapshot {
                warnings: items.clone(),
                ..Default::default()
            };
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
            vec!["password.", "menu today"],
            vec!["menu", "today"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        // Struct sibling, punctuated bare key.
        for label in ["my password.", "password!", ".password"] {
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        let vol = crate::winmac::WindowsVolume {
            letter: "C:".into(),
            label: "My Passport".into(),
            filesystem: "NTFS".into(),
            ..Default::default()
        };
        let dbg = format!("{vol:?}");
        assert!(dbg.contains("My Passport") && dbg.contains("NTFS"), "{dbg}");
    }

    /// Remy #2529: trailing slash / decoration-only tail
    /// and encoded punctuation decoration must not expire
    /// the bare key. Judged generatively in the one shared
    /// bare-key judgement (last material segment, encoded
    /// material decoded first).
    #[test]
    fn remy_2529_slash_encoded_bare_key() {
        for text in [
            "password/ plainsecret",
            "password// plainsecret",
            "password/. plainsecret",
            "password/! plainsecret",
            "token/ plainsecret",
            "my password/ plainsecret",
            "a/password plainsecret",
            "password%2e plainsecret",
            "password&#46; plainsecret",
            "password&period; plainsecret",
            "&quot;password&quot; plainsecret",
            "password%20plainsecret",
            "password%252e plainsecret",
            "pass%77ord plainsecret",
            "my%20password plainsecret",
            "password%2f plainsecret",
        ] {
            let out = redact_display_text(text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), text).is_err(),
                "label {text:?}"
            );
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "menu today",
            "Data/Photos today",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        // Path-label class in the field judgement: a material
        // tail segment is the label, not the key before it.
        assert!(!bare_key_field("password/menu"));
        assert!(bare_key_field("menu/password"));
        // List assembly, both orders, slash/encoded key item.
        for items in [
            vec!["password/", "plainsecret"],
            vec!["password//", "plainsecret"],
            vec!["password/.", "plainsecret"],
            vec!["my password/", "plainsecret"],
            vec!["plainsecret", "password/"],
            vec!["password%2e", "plainsecret"],
            vec!["password&period;", "plainsecret"],
            vec!["&quot;password&quot;", "plainsecret"],
            vec!["plainsecret", "password&#46;"],
            vec!["my%20password", "plainsecret"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            let out = debug_redacted_list(&items);
            assert!(
                !out.join(" ").contains("plainsecret"),
                "{items:?} -> {out:?}"
            );
            let snap = DiskSnapshot {
                warnings: items.clone(),
                ..Default::default()
            };
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
            vec!["password/", "menu today"],
            vec!["menu", "today"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        // Struct sibling, slash/encoded bare key: Debug,
        // storage snapshot and JSON all judge.
        for label in [
            "password/",
            "my password/",
            "password%2e",
            "password&period;",
            "&quot;password&quot;",
        ] {
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        let vol = crate::winmac::WindowsVolume {
            letter: "C:".into(),
            label: "My Passport".into(),
            filesystem: "NTFS".into(),
            ..Default::default()
        };
        let dbg = format!("{vol:?}");
        assert!(dbg.contains("My Passport") && dbg.contains("NTFS"), "{dbg}");
        // Bounded flood: slash/encoded decoration runs stay
        // linear in the shared judgement.
        let flood = format!("password{} plainsecret", "/.".repeat(1000));
        assert!(!redact_display_text(&flood, 4096).contains("plainsecret"));
        let flood = format!("password{} plainsecret", "%2e".repeat(1000));
        assert!(!redact_display_text(&flood, 4096).contains("plainsecret"));
    }

    /// Remy #2530: mixed-layer double encoding and
    /// semicolon-less legacy named decoration must not
    /// expire the bare key. Judged generatively in the
    /// one shared bare-key judgement (bounded-fixpoint
    /// decode, legacy named form).
    #[test]
    fn remy_2530_double_encoding_bare_key() {
        for text in [
            "password%26period; plainsecret",
            "password&amp;period; plainsecret",
            "password&#37;2e plainsecret",
            "password%5cu002e plainsecret",
            "password&#92;u002e plainsecret",
            "password&quot plainsecret",
            "&quotpassword&quot plainsecret",
            "password&sol plainsecret",
            // Neighbour layers/spellings of the same class.
            "password%26%70eriod; plainsecret",
            "password&amp;amp;period; plainsecret",
            "my password%26period; plainsecret",
            "token&amp;sol plainsecret",
            "&solpassword&sol plainsecret",
            "password&QUOT plainsecret",
            "password&period plainsecret",
        ] {
            let out = redact_display_text(text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), text).is_err(),
                "label {text:?}"
            );
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "menu today",
            "fish&amp;chips today",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        // List assembly, both orders, double-encoded /
        // legacy key item.
        for items in [
            vec!["password%26period;", "plainsecret"],
            vec!["password&amp;period;", "plainsecret"],
            vec!["password&#37;2e", "plainsecret"],
            vec!["password%5cu002e", "plainsecret"],
            vec!["password&#92;u002e", "plainsecret"],
            vec!["password&quot", "plainsecret"],
            vec!["&quotpassword&quot", "plainsecret"],
            vec!["password&sol", "plainsecret"],
            vec!["plainsecret", "password%26period;"],
            vec!["plainsecret", "password&amp;period;"],
            vec!["plainsecret", "password&sol"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            let out = debug_redacted_list(&items);
            assert!(
                !out.join(" ").contains("plainsecret"),
                "{items:?} -> {out:?}"
            );
            let snap = DiskSnapshot {
                warnings: items.clone(),
                ..Default::default()
            };
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
            vec!["password%26period;", "menu today"],
            vec!["menu", "today"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        // Struct sibling, double-encoded / legacy bare
        // key: Debug, storage snapshot and JSON judge.
        for label in [
            "password%26period;",
            "password&amp;period;",
            "password&#37;2e",
            "password%5cu002e",
            "password&#92;u002e",
            "password&quot",
            "&quotpassword&quot",
            "password&sol",
        ] {
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        let vol = crate::winmac::WindowsVolume {
            letter: "C:".into(),
            label: "My Passport".into(),
            filesystem: "NTFS".into(),
            ..Default::default()
        };
        let dbg = format!("{vol:?}");
        assert!(dbg.contains("My Passport") && dbg.contains("NTFS"), "{dbg}");
        // Bounded floods: deep mixed-layer nesting past
        // the layer cap still judges (fail-closed
        // residual) and stays linear; repeated
        // double-encoded decoration likewise.
        let deep = format!("password&{}period; plainsecret", "amp;".repeat(100));
        assert!(!redact_display_text(&deep, 4096).contains("plainsecret"));
        assert!(contains_secret_text(&deep));
        let deep_lead = format!("&{}quot;password plainsecret", "amp;".repeat(100));
        assert!(!redact_display_text(&deep_lead, 4096).contains("plainsecret"));
        let flood = format!("password{} plainsecret", "%26period;".repeat(1000));
        assert!(!redact_display_text(&flood, 4096).contains("plainsecret"));
        let flood = format!("password{} plainsecret", "&amp;period;".repeat(1000));
        assert!(!redact_display_text(&flood, 4096).contains("plainsecret"));
    }

    /// Remy #2534: legacy semicolon-less names outside
    /// the separator table and fullwidth encoding
    /// introducers must not expire the bare key. The
    /// whole HTML legacy set decodes in the one shared
    /// bare-key judgement (symbol names plus the
    /// Latin-1 letter grammar), and fullwidth folds
    /// before/within each decode pass.
    #[test]
    fn remy_2534_legacy_fullwidth_bare_key() {
        for text in [
            // Legacy symbol names, semicolon-less.
            "password&copy plainsecret",
            "password&reg plainsecret",
            "password&deg plainsecret",
            "password&middot plainsecret",
            "password&sect plainsecret",
            "password&para plainsecret",
            "password&laquo plainsecret",
            "password&times plainsecret",
            "token&copy plainsecret",
            // Neighbour legacy symbols of the same set.
            "password&raquo plainsecret",
            "password&divide plainsecret",
            "password&plusmn plainsecret",
            "password&micro plainsecret",
            "password&pound plainsecret",
            "password&yen plainsecret",
            "password&cent plainsecret",
            "password&frac12 plainsecret",
            "password&sup1 plainsecret",
            "password&not plainsecret",
            "password&shy plainsecret",
            "password&COPY plainsecret",
            "&copy;password&copy plainsecret",
            "my password&copy plainsecret",
            // Legacy Latin-1 letter names: the entity
            // run is boundary material, never a letter
            // glued to the key core.
            "password&eacute plainsecret",
            "password&Agrave plainsecret",
            "password&ccedil plainsecret",
            "password&ntilde plainsecret",
            "password&oslash plainsecret",
            "password&aring plainsecret",
            "password&yuml plainsecret",
            "password&aelig plainsecret",
            "password&eth plainsecret",
            "password&thorn plainsecret",
            "password&szlig plainsecret",
            // Double-encoded legacy decoration.
            "password%26copy plainsecret",
            "password&amp;copy plainsecret",
            "password%26eacute plainsecret",
            "password&amp;eacute plainsecret",
            // Fullwidth encoding introducers and
            // fullwidth entity letters.
            "password＆quot plainsecret",
            "password＆period； plainsecret",
            "password％2e plainsecret",
            "password＼u002e plainsecret",
            "password&ｑｕｏｔ plainsecret",
            "password%EF%BC%86quot plainsecret",
            // Neighbour fullwidth spellings.
            "password＆copy plainsecret",
            "password＆eacute plainsecret",
            "password％２ｅ plainsecret",
            "password＆＃４６； plainsecret",
            "ｐａｓｓｗｏｒｄ＆quot plainsecret",
            "my　password＆quot plainsecret",
        ] {
            let out = redact_display_text(text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), text).is_err(),
                "label {text:?}"
            );
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "menu today",
            "fish&chips today",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        // Unknown `&word` keeps its segment class in
        // the field judgement: no legacy name spells
        // `menu` or `chips`, and no Latin-1 grammar
        // spells `etilde`.
        assert!(!bare_key_field("password&menu"));
        assert!(!bare_key_field("password&etilde"));
        assert!(!bare_key_field("fish&chips"));
        // List assembly, both orders, legacy/fullwidth
        // key item.
        for items in [
            vec!["password&copy", "plainsecret"],
            vec!["password&reg", "plainsecret"],
            vec!["password&eacute", "plainsecret"],
            vec!["password%26copy", "plainsecret"],
            vec!["password&amp;copy", "plainsecret"],
            vec!["password＆quot", "plainsecret"],
            vec!["password％2e", "plainsecret"],
            vec!["password%EF%BC%86quot", "plainsecret"],
            vec!["plainsecret", "password&copy"],
            vec!["plainsecret", "password&eacute"],
            vec!["plainsecret", "password＆quot"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            let out = debug_redacted_list(&items);
            assert!(
                !out.join(" ").contains("plainsecret"),
                "{items:?} -> {out:?}"
            );
            let snap = DiskSnapshot {
                warnings: items.clone(),
                ..Default::default()
            };
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
            vec!["fish&chips", "today"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        // Ordinary sibling beside a legacy-decorated
        // key stands by value judgement (the key item
        // itself may redact its glued decoration
        // fail-closed).
        let items = vec!["password&copy".to_string(), "menu today".to_string()];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Struct sibling, legacy/fullwidth bare key:
        // Debug, storage snapshot and JSON judge.
        for label in [
            "password&copy",
            "password&reg",
            "password&eacute",
            "password%26copy",
            "password&amp;copy",
            "password＆quot",
            "password％2e",
            "password%EF%BC%86quot",
        ] {
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        let vol = crate::winmac::WindowsVolume {
            letter: "C:".into(),
            label: "My Passport".into(),
            filesystem: "NTFS".into(),
            ..Default::default()
        };
        let dbg = format!("{vol:?}");
        assert!(dbg.contains("My Passport") && dbg.contains("NTFS"), "{dbg}");
        // Bounded floods: repeated legacy/fullwidth
        // decoration stays linear in the shared
        // judgement.
        let flood = format!("password{} plainsecret", "&copy".repeat(1000));
        assert!(!redact_display_text(&flood, 4096).contains("plainsecret"));
        let flood = format!("password{} plainsecret", "＆quot".repeat(1000));
        assert!(!redact_display_text(&flood, 4096).contains("plainsecret"));
        let flood = format!("password{} plainsecret", "%EF%BC%86quot".repeat(1000));
        assert!(!redact_display_text(&flood, 4096).contains("plainsecret"));
    }

    #[test]
    fn remy_2536_compat_introducers_bare_key() {
        for text in [
            // Small-form encoding introducers.
            "password﹠quot plainsecret",
            "password﹪2e plainsecret",
            "password﹨u002e plainsecret",
            "token﹠copy plainsecret",
            "my password﹠quot plainsecret",
            // Encoded spellings of the small introducer:
            // percent UTF-8, backslash escape, decimal
            // and hex numeric entity.
            "password%EF%B9%A0quot plainsecret",
            "password\\ufe60quot plainsecret",
            "password&#65120;quot plainsecret",
            "password&#xfe60;quot plainsecret",
            // Decimal numeric entity spelling a
            // halfwidth bracket boundary, fullwidth
            // hash included; hex/percent spellings of
            // the fullwidth introducer judge alike.
            "password&#65378;quot plainsecret",
            "password&＃65378;quot plainsecret",
            "password&#65286;quot plainsecret",
            "password&#xff06;quot plainsecret",
            // Neighbour compatibility introducers and
            // small-form decoration of the same class.
            "password﹟65378;quot plainsecret",
            "password⅋quot plainsecret",
            "password╲u002e plainsecret",
            "password﹠copy plainsecret",
            "password﹠eacute plainsecret",
            "password＆﹠quot plainsecret",
            // Compatibility letter styles spelling the
            // key and the entity name.
            "𝐩𝐚𝐬𝐬𝐰𝐨𝐫𝐝﹠quot plainsecret",
            "ⓟⓐⓢⓢⓦⓞⓡⓓ﹠quot plainsecret",
            "password&ⓠⓤⓞⓣ plainsecret",
            "password﹠ⓠⓤⓞⓣ plainsecret",
        ] {
            let out = redact_display_text(text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), text).is_err(),
                "label {text:?}"
            );
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "menu today",
            "fish&chips today",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        // Unknown `&word` keeps its segment class in
        // the field judgement, small-form spelling
        // included (display over-redacts the small
        // spelling fail-closed, the badge class).
        assert!(!bare_key_field("password&menu"));
        assert!(!bare_key_field("password﹠menu"));
        assert!(!bare_key_field("fish﹠chips"));
        // List assembly, both orders, compatibility
        // key item.
        for items in [
            vec!["password﹠quot", "plainsecret"],
            vec!["password﹪2e", "plainsecret"],
            vec!["password﹨u002e", "plainsecret"],
            vec!["password%EF%B9%A0quot", "plainsecret"],
            vec!["password\\ufe60quot", "plainsecret"],
            vec!["password&#65120;quot", "plainsecret"],
            vec!["password&#65378;quot", "plainsecret"],
            vec!["password&＃65378;quot", "plainsecret"],
            vec!["plainsecret", "password﹠quot"],
            vec!["plainsecret", "password﹪2e"],
            vec!["plainsecret", "password&#65120;quot"],
            vec!["plainsecret", "password&#65378;quot"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            let out = debug_redacted_list(&items);
            assert!(
                !out.join(" ").contains("plainsecret"),
                "{items:?} -> {out:?}"
            );
            let snap = DiskSnapshot {
                warnings: items.clone(),
                ..Default::default()
            };
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        // Ordinary sibling beside a compatibility-
        // decorated key stands by value judgement.
        let items = vec!["password﹠quot".to_string(), "menu today".to_string()];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Struct sibling, compatibility bare key:
        // Debug, storage snapshot and JSON judge.
        for label in [
            "password﹠quot",
            "password﹪2e",
            "password﹨u002e",
            "password%EF%B9%A0quot",
            "password\\ufe60quot",
            "password&#65120;quot",
            "password&#65378;quot",
            "password&＃65378;quot",
        ] {
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        let vol = crate::winmac::WindowsVolume {
            letter: "C:".into(),
            label: "My Passport".into(),
            filesystem: "NTFS".into(),
            ..Default::default()
        };
        let dbg = format!("{vol:?}");
        assert!(dbg.contains("My Passport") && dbg.contains("NTFS"), "{dbg}");
        // Bounded floods: repeated compatibility
        // decoration stays linear in the shared
        // judgement.
        for deco in ["﹠quot", "%EF%B9%A0quot", "&#65120;quot", "&#65378;quot"] {
            let flood = format!("password{} plainsecret", deco.repeat(1000));
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "{deco}"
            );
        }
    }

    #[test]
    fn remy_2539_finite_fold_bare_key() {
        // Enclosed/modifier/small-capital key styles
        // judge by skeleton, ornament/tironian
        // introducers and the hash numeric tail by
        // cluster grammar, styled entity names by
        // entity skeleton: no finite fold table.
        let labels = [
            "🄟🄐🄢🄢🄦🄞🄣🄓﹠quot",
            "🅟🅐🅢🅢🅦🅞🅣🅓﹠quot",
            "ᵖᵃˢˢʷᵒʳᵈ﹠quot",
            "ᴘᴀssᴡᴏʀᴅ﹠quot",
            "password&ᵠᵘᵒᵗ",
            "password🙰quot",
            "password&#127344;quot",
            "password⁊quot",
            "password﹟65378;quot",
            // Neighbours of the same classes.
            "password🙱quot",
            "password🙴quot",
            "password⹒quot",
            "password#65378;quot",
            "password#quot",
            "password٪2e",
            "password&ᵠᵘᵒᵗ;",
            "ᵗᵒᵏᵉⁿ﹠copy",
        ];
        for label in labels {
            let text = format!("{label} plainsecret");
            let out = redact_display_text(&text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(&text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(&text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), &text).is_err(),
                "label {text:?}"
            );
            assert!(bare_key_field(label), "field {label:?}");
            // List assembly, both orders, and the
            // struct sibling: Debug, storage snapshot
            // and JSON judge like display.
            for items in [
                vec![label.to_string(), "plainsecret".to_string()],
                vec!["plainsecret".to_string(), label.to_string()],
            ] {
                let out = debug_redacted_list(&items);
                assert!(
                    !out.join(" ").contains("plainsecret"),
                    "{items:?} -> {out:?}"
                );
                let snap = DiskSnapshot {
                    warnings: items.clone(),
                    ..Default::default()
                };
                assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
                assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            }
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "menu today",
            "fish&chips today",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        // Unknown readable entity/segment tails keep
        // their segment class in the field judgement,
        // ornament spelling included.
        assert!(!bare_key_field("password&menu"));
        assert!(!bare_key_field("password🙰menu"));
        assert!(!bare_key_field("password⁊menu"));
        assert!(!bare_key_field("fish🙰chips"));
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        // Ordinary sibling beside a styled key stands
        // by value judgement.
        let items = vec!["ᵖᵃˢˢʷᵒʳᵈ﹠quot".to_string(), "menu today".to_string()];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Bounded floods: repeated styled/ornament/
        // hash decoration stays linear.
        for deco in ["🙰quot", "⁊quot", "﹟65378;quot", "&ᵠᵘᵒᵗ", "&#127344;quot"] {
            let flood = format!("password{} plainsecret", deco.repeat(1000));
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "{deco}"
            );
        }
        let flood = format!("{} plainsecret", "🄟".repeat(1000));
        assert!(!redact_display_text(&flood, 4096).contains("plainsecret"));
    }

    #[test]
    fn remy_2542_compat_grammar_tag_bare_key() {
        // Letter-fold, encoding-grammar and format/tag
        // residuals judge in the one shared judgement:
        // compatibility-category key material, grammar
        // folded before parsing at every layer, and a
        // dropped snapshot label still arms its sibling.
        let labels = [
            // Letter-fold gaps.
            "passwor\u{217e}",
            "passwor\u{216e}",
            "p\u{aa}ssword",
            "passw\u{ba}rd",
            "pa\u{17f}\u{17f}word",
            "passwo\u{301}rd",
            "p\u{20dd}assword",
            "api\u{fe4d}key",
            "api\u{fe33}key",
            // Encoding-grammar compatibility syntax.
            "password&#x\u{1da0}\u{1d49}\u{2076}\u{2070};quot",
            "password&#\u{2e3}fe60;quot",
            "password%\u{1d31}\u{1da0}%B9%A0quot",
            "password%uFE60quot",
            "password\\\u{1d58}fe60quot",
            "password\\U0000fe60quot",
            "password\\u{0000fe60}quot",
            "password\\X2e",
            "password\u{fe68}U002E",
            // Format/tag material.
            "password\u{e0026}quot",
            "pass\u{fe0f}word",
            "pass\u{200d}word",
            "\u{e0070}\u{e0061}\u{e0073}\u{e0073}\u{e0077}\u{e006f}\u{e0072}\u{e0064}",
            // Neighbours of the same classes.
            "api\u{203f}key",
            "api\u{2040}key",
            "password&#XFE60;quot",
            "password%uFF06quot",
            "password\\U00000026quot",
            "password\\u{26}quot",
            "pass\u{2060}word",
            "pass\u{ad}word",
            "\u{e0074}\u{e006f}\u{e006b}\u{e0065}\u{e006e}",
            "api\u{fe4f}key",
            "api\u{ff3f}key",
            "password\u{fe6a}uFE60quot",
            "password\u{e0025}uFE60quot",
            "password\u{e005c}U0000fe60quot",
            "password&\u{fe5f}xfe60;quot",
            "pass\u{200b}word",
        ];
        for label in labels {
            let text = format!("{label} plainsecret");
            let out = redact_display_text(&text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(&text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(&text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), &text).is_err(),
                "label {text:?}"
            );
            assert!(bare_key_field(label), "field {label:?}");
            for items in [
                vec![label.to_string(), "plainsecret".to_string()],
                vec!["plainsecret".to_string(), label.to_string()],
            ] {
                let out = debug_redacted_list(&items);
                assert!(
                    !out.join(" ").contains("plainsecret"),
                    "{items:?} -> {out:?}"
                );
                let snap = DiskSnapshot {
                    warnings: items.clone(),
                    ..Default::default()
                };
                assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
                assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            }
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            // Reverse assembly: a dropped bare-key
            // filesystem arms its label sibling too.
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: "plainsecret".into(),
                    filesystem: label.into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "menu today",
            "fish&chips today",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        assert!(!bare_key_field("password&menu"));
        assert!(!bare_key_field("fish&chips"));
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        let items = vec!["api\u{fe4d}key".to_string(), "menu today".to_string()];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Bounded floods stay linear on display,
        // contains and bare-field sinks alike.
        for deco in [
            "&#x\u{1da0}\u{1d49}\u{2076}\u{2070};quot",
            "%uFE60quot",
            "\\U0000fe60quot",
            "\u{e0026}quot",
            "\u{fe0f}",
        ] {
            let flood = format!("password{} plainsecret", deco.repeat(1000));
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "{deco:?}"
            );
            assert!(contains_secret_text(&flood), "contains flood {deco:?}");
            assert!(
                bare_key_field(&format!("password{}", deco.repeat(1000))),
                "field flood {deco:?}"
            );
        }
    }

    #[test]
    fn remy_2546_hyphen_ligature_symbol_grammar_bare_key() {
        // Hyphen-kin compound joiners, compatibility
        // letter/symbol material and grammar/tag
        // spellings judge in the one shared judgement:
        // the field judgement agrees with display, so
        // the plain sibling never leaks list/struct/
        // snapshot sinks.
        let labels = [
            // Hyphen-kin compound joiners, ASCII included:
            // the compound field itself arms.
            "api-key",
            "api\u{fe31}key",
            "api\u{fe32}key",
            "api\u{2010}key",
            "api\u{2011}key",
            "api\u{2012}key",
            "api\u{2013}key",
            "api\u{2212}key",
            "api\u{fe63}key",
            "api\u{2043}key",
            // Letter-fold gaps.
            "pa\u{df}word",
            "pa\u{1e9e}word",
            "\u{fe}assword",
            "\u{de}assword",
            "passw\u{b5}rd",
            "passw\u{3bc}rd",
            "passw\u{39c}rd",
            "pa\u{192}ssword",
            "pa\u{fb00}word",
            "pa\u{fb01}word",
            "pa\u{fb02}word",
            "passw\u{fb03}rd",
            "pa\u{fb04}word",
            "pa\u{fb05}word",
            "\u{fb06}assword",
            // Symbol tails.
            "passwor\u{2190}",
            "passwor\u{2192}",
            "passwor\u{2605}",
            "passwor\u{2713}",
            "passwor\u{a9}",
            "passwor\u{ae}",
            "passwor\u{b0}",
            "passwor\u{2122}",
            // Encoding-grammar field divergence.
            "password\\\u{e0075}fe60quot",
            "password&#\u{2465}\u{2464}\u{2460}\u{2461}\u{24ea};quot",
            "password\u{fe6a}x26quot",
            "password\u{e003d}quot",
            // Neighbours of the same classes.
            "secret-key",
            "db-api-key",
            "api\u{2014}key",
            "api\u{2015}key",
            "api\u{2e17}key",
            "api\u{2e40}key",
            "api\u{58a}key",
            "api\u{1806}key",
            "api\u{fe58}key",
            "api\u{ff0d}key",
            "pa\u{e6}word",
            "pa\u{153}word",
            "pa\u{1c6}word",
            "pa\u{a732}word",
            "passwor\u{2665}",
            "passwor\u{2691}",
            "passwor\u{2611}",
            "passwor\u{a7}",
            "passwor\u{b6}",
            "password%X26quot",
            "password%\u{2e3}26quot",
            "password\\\u{e0078}26quot",
            "password\u{e0025}x26quot",
            "password\u{ff1d}quot",
            "password=quot",
        ];
        for label in labels {
            let text = format!("{label} plainsecret");
            let out = redact_display_text(&text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(&text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(&text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), &text).is_err(),
                "label {text:?}"
            );
            assert!(bare_key_field(label), "field {label:?}");
            for items in [
                vec![label.to_string(), "plainsecret".to_string()],
                vec!["plainsecret".to_string(), label.to_string()],
            ] {
                let out = debug_redacted_list(&items);
                assert!(
                    !out.join(" ").contains("plainsecret"),
                    "{items:?} -> {out:?}"
                );
                let snap = DiskSnapshot {
                    warnings: items.clone(),
                    ..Default::default()
                };
                assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
                assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            }
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: "plainsecret".into(),
                    filesystem: label.into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "menu today",
            "fish&chips today",
            "\u{1d0d}\u{1d07}\u{1d0d}\u{1d1c} today",
            "api\u{fe4d}menu today",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        assert!(!bare_key_field("password&menu"));
        assert!(!bare_key_field("fish&chips"));
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        let items = vec!["api-key".to_string(), "menu today".to_string()];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Bounded floods stay linear on display,
        // contains and bare-field sinks alike.
        for deco in [
            "\u{2013}key",
            "\u{2605}",
            "%x26quot",
            "\u{e003d}quot",
            "&#\u{2465}\u{2464}\u{2460}\u{2461}\u{24ea};quot",
        ] {
            let flood = format!("password{} plainsecret", deco.repeat(1000));
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "{deco:?}"
            );
            assert!(contains_secret_text(&flood), "contains flood {deco:?}");
            assert!(
                bare_key_field(&format!("password{}", deco.repeat(1000))),
                "field flood {deco:?}"
            );
        }
    }

    #[test]
    fn remy_2551_grammar_badge_joiner_bare_key() {
        // Grammar kin outside the finite folds, badge
        // multiplicity, and a compound joiner splitting
        // the key itself judge in the one shared
        // judgement: the field judgement agrees with
        // display, so the plain sibling never leaks
        // list/struct/snapshot sinks.
        let labels = [
            // Decimal entities in other digit blocks.
            "password&#\u{666}\u{665}\u{661}\u{662}\u{660};quot",
            "password&#\u{96c}\u{96b}\u{967}\u{968}\u{966};quot",
            "password&#\u{1fbf6}\u{1fbf5}\u{1fbf1}\u{1fbf2}\u{1fbf0};quot",
            "password&#\u{2476}\u{247b};quot",
            // Introducer/terminator kin.
            "password\u{66a}x26quot",
            "password\u{29f7}uFE60quot",
            "password\u{2250}quot",
            "password\u{2248}quot",
            "password\u{2261}quot",
            "password&#65120\u{61b}quot",
            // Symbol-badge tail multiplicity.
            "passwor\u{2605}\u{2605}",
            "passwo\u{2605}\u{2605}\u{2605}",
            // Compound joiner inside the key spelling.
            "pass-word",
            "pass\u{2013}word",
            "pass_word",
            "pass.word",
            // Neighbours of the same classes: other
            // digit blocks/forms, percent/backslash/
            // equals/semicolon kin, badge runs, and
            // joined key spellings.
            "password&#\u{9ec}\u{9eb}\u{9e7}\u{9e8}\u{9e6};quot",
            "password&#\u{e56}\u{e55}\u{e51}\u{e52}\u{e50};quot",
            "password&#\u{2785}\u{2784}\u{2780}\u{2781}\u{24ea};quot",
            "password\u{609}x26quot",
            "password\u{29f5}uFE60quot",
            "password\u{2252}quot",
            "password\u{2245}quot",
            "password&#65120\u{204f}quot",
            "password&#65120\u{37e}quot",
            "passwor\u{2605}\u{2605}\u{2605}\u{2605}",
            "passw\u{2605}\u{2605}\u{2605}\u{2605}",
            "passwor\u{2605}\u{2665}",
            "pass\u{2014}word",
            "pass\u{fe4d}word",
            "pass\u{fe33}word",
            "tok-en",
            "sec-ret",
            "db-pass-word",
        ];
        for label in labels {
            let text = format!("{label} plainsecret");
            let out = redact_display_text(&text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(&text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(&text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), &text).is_err(),
                "label {text:?}"
            );
            assert!(bare_key_field(label), "field {label:?}");
            for items in [
                vec![label.to_string(), "plainsecret".to_string()],
                vec!["plainsecret".to_string(), label.to_string()],
            ] {
                let out = debug_redacted_list(&items);
                assert!(
                    !out.join(" ").contains("plainsecret"),
                    "{items:?} -> {out:?}"
                );
                let snap = DiskSnapshot {
                    warnings: items.clone(),
                    ..Default::default()
                };
                assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
                assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            }
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: "plainsecret".into(),
                    filesystem: label.into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "password-rotation",
            "menu today",
            "fish&chips today",
            "menu\u{2605}\u{2605} today",
            "api\u{fe4d}menu today",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        assert!(!bare_key_field("password&menu"));
        assert!(!bare_key_field("fish&chips"));
        assert!(!bare_key_field("password-rotation"));
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        let items = vec!["pass-word".to_string(), "menu today".to_string()];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Bounded floods stay linear on display,
        // contains and bare-field sinks alike.
        for deco in [
            "&#\u{666}\u{665}\u{661}\u{662}\u{660};quot",
            "\u{66a}x26quot",
            "\u{2250}quot",
            "\u{2605}\u{2605}",
        ] {
            let flood = format!("password{} plainsecret", deco.repeat(1000));
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "{deco:?}"
            );
            assert!(contains_secret_text(&flood), "contains flood {deco:?}");
            assert!(
                bare_key_field(&format!("password{}", deco.repeat(1000))),
                "field flood {deco:?}"
            );
        }
        // Badge-run and joined-spelling floods: the
        // run collapses to one badge segment and the
        // joined core is judged whole, both linear.
        assert!(bare_key_field(&format!(
            "passwor{}",
            "\u{2605}".repeat(1000)
        )));
        assert!(bare_key_field(&format!("pass{}word", "-".repeat(1000))));
    }

    #[test]
    fn remy_2554_grammar_badge_joiner_bare_key() {
        // Grammar kin outside the finite folds, badge
        // material spliced inside the key spelling, and
        // every compound joiner splitting the key judge
        // in the one shared judgement: the field
        // judgement agrees with display, so the plain
        // sibling never leaks list/struct/snapshot
        // sinks.
        let labels = [
            // Equals/percent kin outside the folds.
            "password\u{2242}quot",
            "password\u{2a75}quot",
            "password\u{2a72}quot",
            "password\u{2105}x26quot",
            "password\u{2106}x26quot",
            // Badge material spliced inside the key.
            "passwor\u{2605}d",
            "pass\u{2605}word",
            "pass\u{2605}\u{2605}word",
            // Other compound joiners splitting the key.
            "pass+word",
            "pass~word",
            "pass|word",
            "pass:word",
            "pass/word",
            "pass\\word",
            // Neighbours of the same classes: relation
            // heads before ordinary tails, other
            // percent-kin carriers and encoded tails,
            // other badge glyphs/positions, and other
            // joiner spellings/joined keys.
            "password\u{2242}menu",
            "password\u{2a75}menu",
            "password\u{2211}menu",
            "password\u{2100}x26quot",
            "password\u{2105}uFE60quot",
            "password\u{2106}quot",
            "pass\u{2665}word",
            "passwor\u{2665}d",
            "pa\u{2605}ssword",
            "pass\u{2605}\u{2605}\u{2605}word",
            "db\u{2605}pass\u{2605}word",
            "pass;word",
            "pass,word",
            "pass#word",
            "pass%word",
            "pass&word",
            "pass*word",
            "pass(word)",
            "tok+en",
            "sec|ret",
            "api+key",
            "db+pass+word",
        ];
        for label in labels {
            let text = format!("{label} plainsecret");
            let out = redact_display_text(&text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(&text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(&text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), &text).is_err(),
                "label {text:?}"
            );
            assert!(bare_key_field(label), "field {label:?}");
            for items in [
                vec![label.to_string(), "plainsecret".to_string()],
                vec!["plainsecret".to_string(), label.to_string()],
            ] {
                let out = debug_redacted_list(&items);
                assert!(
                    !out.join(" ").contains("plainsecret"),
                    "{items:?} -> {out:?}"
                );
                let snap = DiskSnapshot {
                    warnings: items.clone(),
                    ..Default::default()
                };
                assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
                assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            }
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: "plainsecret".into(),
                    filesystem: label.into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "password-rotation",
            "menu today",
            "fish&chips today",
            "menu\u{2605}\u{2605} today",
            "api\u{fe4d}menu today",
            "colleague+menu today",
            "menu+today",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        assert!(!bare_key_field("password&menu"));
        assert!(!bare_key_field("fish&chips"));
        assert!(!bare_key_field("password-rotation"));
        assert!(!bare_key_field("password\u{2212}rotation"));
        assert!(!bare_key_field("colleague+menu"));
        assert!(!bare_key_field("menu/today"));
        assert!(!bare_key_field("C:\\menu"));
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        let items = vec!["pass+word".to_string(), "menu today".to_string()];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Bounded floods stay linear on display,
        // contains and bare-field sinks alike.
        for deco in ["\u{2242}quot", "\u{2105}x26quot", "\u{2605}"] {
            let flood = format!("password{} plainsecret", deco.repeat(1000));
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "{deco:?}"
            );
            assert!(contains_secret_text(&flood), "contains flood {deco:?}");
            assert!(
                bare_key_field(&format!("password{}", deco.repeat(1000))),
                "field flood {deco:?}"
            );
        }
        // Badge-splice and joined-spelling floods: the
        // badge run is one joiner segment and the
        // joined core is judged whole, both linear.
        assert!(bare_key_field(&format!(
            "pass{}word",
            "\u{2605}".repeat(1000)
        )));
        assert!(bare_key_field(&format!("pass{}word", "+".repeat(1000))));
        assert!(bare_key_field(&format!("pass{}word", "/".repeat(1000))));
    }

    #[test]
    fn remy_2564_grammar_joiner_segment_bare_key() {
        // Grammar kin outside the mathematical blocks
        // and colon fold list, styled-carrier grammar
        // tails, `@`/quote joins, and a key segment in
        // the middle of a join judge in the one shared
        // judgement: the field judgement agrees with
        // display, so the plain sibling never leaks
        // list/struct/snapshot sinks.
        let labels = [
            // Equals/colon kin outside the folds.
            "password\u{207c}menu",
            "password\u{208c}menu",
            "password\u{1f7f0}menu",
            "password\u{205a}menu",
            "password\u{1804}menu",
            "password\u{a60d}menu",
            "password\u{16ec}menu",
            "password\u{5c3}menu",
            // Styled-carrier grammar tails.
            "password\u{2100}x\u{2461}\u{2464}quot",
            "password\u{2100}\u{1d6a}26quot",
            // `@`/quote joins splitting the key, and
            // the key head before that grammar.
            "pass@word",
            "pass'word",
            "pass\"word",
            "pass`word",
            "password@menu",
            "password'menu",
            "password\"menu",
            "password`menu",
            // Key segment in the middle of a join.
            "a/password/menu",
            "menu/password/rotation",
            "db/password/rotation",
            "menu/token/menu",
            "a/token/menu",
            // Neighbours of the same classes: other
            // script punctuation kin, other styled
            // grammar tails/carriers, other joined
            // keys, and joined key segments.
            "password\u{207c}quot",
            "password\u{1f7f0}quot",
            "password\u{205a}quot",
            "password\u{589}menu",
            "password\u{1362}menu",
            "password\u{104a}menu",
            "password\u{a4fe}menu",
            "password\u{2100}x\u{1da0}\u{1d49}quot",
            "password\u{2100}\u{1d58}fe60quot",
            "password\u{2100}\u{2461}\u{2464}quot",
            "password\u{2605}x\u{2461}\u{2464}quot",
            "to@ken",
            "sec'ret",
            "api@key",
            "db@pass@word",
            "tok`en",
            "a/pass/word/menu",
            "menu/api/key/menu",
            "a/password/rotation/guide",
            "rotation/password/menu",
            "a/tok/en/menu",
            "password\u{2100}\u{1d60}\u{1d58}\u{1d52}\u{1d57}",
        ];
        for label in labels {
            let text = format!("{label} plainsecret");
            let out = redact_display_text(&text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(&text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(&text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), &text).is_err(),
                "label {text:?}"
            );
            assert!(bare_key_field(label), "field {label:?}");
            for items in [
                vec![label.to_string(), "plainsecret".to_string()],
                vec!["plainsecret".to_string(), label.to_string()],
            ] {
                let out = debug_redacted_list(&items);
                assert!(
                    !out.join(" ").contains("plainsecret"),
                    "{items:?} -> {out:?}"
                );
                let snap = DiskSnapshot {
                    warnings: items.clone(),
                    ..Default::default()
                };
                assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
                assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            }
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: "plainsecret".into(),
                    filesystem: label.into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "password-rotation",
            "menu today",
            "fish&chips today",
            "colleague+menu today",
            "menu+today",
            "/run/media/user/USB Stick",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        assert!(!bare_key_field("password&menu"));
        assert!(!bare_key_field("fish&chips"));
        assert!(!bare_key_field("password-rotation"));
        assert!(!bare_key_field("password/menu"));
        assert!(!bare_key_field("password+menu"));
        assert!(!bare_key_field("colleague@menu"));
        assert!(!bare_key_field("colleague+menu"));
        assert!(!bare_key_field("menu/today"));
        assert!(!bare_key_field("C:\\menu"));
        assert!(!bare_key_field("/run/media/user/USB"));
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        let items = vec!["a/password/menu".to_string(), "menu today".to_string()];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Bounded floods stay linear on display,
        // contains and bare-field sinks alike, at
        // hostile multiplicity: empty joiner/badge
        // segments are one join, never a segment list
        // rescanned at every start.
        for deco in ["\u{207c}menu", "\u{205a}menu", "@", "\u{2605}"] {
            let flood = format!("password{} plainsecret", deco.repeat(1000));
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "{deco:?}"
            );
            assert!(contains_secret_text(&flood), "contains flood {deco:?}");
            assert!(
                bare_key_field(&format!("password{}", deco.repeat(1000))),
                "field flood {deco:?}"
            );
        }
        assert!(bare_key_field(&format!("pass{}word", "+".repeat(20_000))));
        assert!(bare_key_field(&format!(
            "pass{}word",
            "\u{2605}".repeat(20_000)
        )));
        assert!(bare_key_field(&format!(
            "a/password{}menu",
            "/".repeat(20_000)
        )));
        assert!(!bare_key_field(&format!("{}today", "menu/".repeat(20_000))));
    }

    #[test]
    fn remy_2570_grammar_leading_glued_bare_key() {
        // Alphabetic/control grammar kin, leading
        // decoration/empty segments, and glued-qualifier
        // credential segments judge in the one shared
        // judgement: the field judgement agrees with
        // display, so the plain sibling never leaks
        // list/struct/snapshot sinks.
        let labels = [
            // Alphabetic/control grammar kin.
            "password\u{2d1}menu",
            "password\u{1}menu",
            "password\u{7f}menu",
            // Leading decoration / empty first segment.
            "\u{2605}password\u{207c}menu",
            "@password@menu",
            "(password)\u{207c}menu",
            ".password\u{207c}menu",
            "/password/menu",
            "-password-menu",
            "+password+menu",
            "\u{2605}password\u{2605}menu",
            // Glued-qualifier key head/segment.
            "dbpassword\u{207c}menu",
            "mypassword@menu",
            "xpassword'menu",
            "dbtoken\u{205a}menu",
            "a/dbpassword/menu",
            "menu/mytoken/guide",
            "dbpassword",
            // Neighbours of the same classes.
            "password\u{2b9}menu",
            "password\u{2c8}menu",
            "password\u{2}menu",
            "password\u{1f}menu",
            "password\u{80}menu",
            "\u{2605}password\u{2d1}menu",
            "[password]\u{207c}menu",
            "#password#menu",
            "~password~menu",
            "/token/menu",
            "-token-menu",
            "\u{2605}token\u{2605}menu",
            "//password//menu",
            "..password..menu",
            "mypassword",
            "xxtoken",
            "dbsecret\u{207c}menu",
            "dbapikey\u{207c}menu",
            "a/mytoken/menu",
            "menu/dbpassword/guide",
            "menu/dbpassword",
            "dbpin\u{207c}menu",
        ];
        for label in labels {
            let text = format!("{label} plainsecret");
            let out = redact_display_text(&text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(&text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(&text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), &text).is_err(),
                "label {text:?}"
            );
            assert!(bare_key_field(label), "field {label:?}");
            for items in [
                vec![label.to_string(), "plainsecret".to_string()],
                vec!["plainsecret".to_string(), label.to_string()],
            ] {
                let out = debug_redacted_list(&items);
                assert!(
                    !out.join(" ").contains("plainsecret"),
                    "{items:?} -> {out:?}"
                );
                let snap = DiskSnapshot {
                    warnings: items.clone(),
                    ..Default::default()
                };
                assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
                assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            }
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: "plainsecret".into(),
                    filesystem: label.into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "password-rotation",
            "menu today",
            "fish&chips today",
            "monkey business",
            "author notes",
            // Remy #2602: benign `-es` neighbours
            // stand like their `-s` twins.
            "colleague-es\u{ff11}menu plainsecret",
            "monkeyes\u{ff11}menu plainsecret",
            "passport-es\u{ff11}menu plainsecret",
            "colleagues\u{ff11}menu plainsecret",
            "monkeys\u{ff11}menu plainsecret",
            "passports\u{ff11}menu plainsecret",
            "/run/media/user/USB Stick",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        assert!(!bare_key_field("password/menu"));
        assert!(!bare_key_field("password&menu"));
        assert!(!bare_key_field("fish&chips"));
        assert!(!bare_key_field("colleague@menu"));
        assert!(!bare_key_field("menu/today"));
        assert!(!bare_key_field("/run/media/user/USB"));
        assert!(!bare_key_field("monkey"));
        assert!(!bare_key_field("author"));
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        let items = vec!["/password/menu".to_string(), "menu today".to_string()];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Bounded floods stay linear at hostile
        // multiplicity on display, contains and
        // bare-field sinks alike.
        for deco in ["\u{2d1}menu", "\u{1}menu", "\u{2605}"] {
            let flood = format!("password{} plainsecret", deco.repeat(1000));
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "{deco:?}"
            );
            assert!(contains_secret_text(&flood), "contains flood {deco:?}");
            assert!(
                bare_key_field(&format!("password{}", deco.repeat(1000))),
                "field flood {deco:?}"
            );
        }
        assert!(bare_key_field(&format!(
            "{}password/menu",
            "/".repeat(20_000)
        )));
        assert!(bare_key_field(&format!(
            "{}password{}menu",
            "\u{2605}".repeat(20_000),
            "\u{2605}".repeat(20_000)
        )));
        assert!(bare_key_field(&format!(
            "a{}dbpassword{}menu",
            "/".repeat(20_000),
            "/".repeat(20_000)
        )));
        assert!(!bare_key_field(&format!("{}today", "menu/".repeat(20_000))));
    }

    #[test]
    fn remy_2576_modifier_glued_tail_bare_key() {
        // Modifier-letter grammar kin by category,
        // glued-qualifier judgement over the shared
        // key vocabulary, and plural/digit key-name
        // tails judge in the one shared judgement:
        // the field judgement agrees with display, so
        // the plain sibling never leaks
        // list/struct/snapshot sinks.
        let labels = [
            // Alphabetic modifier-letter grammar kin
            // outside the styled-letter table.
            "password\u{a788}menu",
            "password\u{a7f8}menu",
            "password\u{a7f9}menu",
            "\u{2605}password\u{a788}menu",
            // Glued qualifier before a bare-field key
            // the supplement list does not carry, and
            // glued scheme spellings.
            "dbusername\u{207c}menu",
            "mylogin@menu",
            "xaccount'menu",
            "dbcertificate\u{205a}menu",
            "a/dbcertificate/menu",
            "menu/myticket/guide",
            "dbusername",
            "myidentityfile",
            "xbasic\u{207c}menu",
            "mydigest@menu",
            "a/xbasic/menu",
            // Plural/digit tail after the key name.
            "dbpasswords\u{207c}menu",
            "mypassword1@menu",
            "dbtoken2\u{205a}menu",
            "a/dbpasswords/menu",
            // Neighbours of the same classes.
            "password\u{a60c}menu",
            "password\u{1d78}menu",
            "password\u{2c7c}menu",
            "\u{2605}password\u{a7f8}menu",
            "dbuser\u{207c}menu",
            "mydomain@menu",
            "xprincipal'menu",
            "dbidentityfile\u{205a}menu",
            "a/mydomain/menu",
            "menu/myaccount/guide",
            "mylogin",
            "xnegotiate\u{207c}menu",
            "myntlm@menu",
            "a/mydigest/menu",
            "passwords\u{207c}menu",
            "password1@menu",
            "dbtokens\u{205a}menu",
            "dbpassword123\u{207c}menu",
            "dbpasswords1@menu",
            "a/dbtokens/menu",
            "menu/mypassword1/guide",
            "dbusernames\u{207c}menu",
            "xbasics\u{207c}menu",
            "dbpassword\u{a788}menu",
            "dbpasswords\u{a788}menu",
            "a/password\u{a788}menu",
            "dbpasses\u{207c}menu",
            "dbusers\u{207c}menu",
            "a/passwords/menu",
            "menu/passwords",
        ];
        for label in labels {
            let text = format!("{label} plainsecret");
            let out = redact_display_text(&text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(&text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(&text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), &text).is_err(),
                "label {text:?}"
            );
            assert!(bare_key_field(label), "field {label:?}");
            for items in [
                vec![label.to_string(), "plainsecret".to_string()],
                vec!["plainsecret".to_string(), label.to_string()],
            ] {
                let out = debug_redacted_list(&items);
                assert!(
                    !out.join(" ").contains("plainsecret"),
                    "{items:?} -> {out:?}"
                );
                let snap = DiskSnapshot {
                    warnings: items.clone(),
                    ..Default::default()
                };
                assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
                assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            }
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: "plainsecret".into(),
                    filesystem: label.into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "password-rotation",
            "menu today",
            "fish&chips today",
            "monkey business",
            "author notes",
            "/run/media/user/USB Stick",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        assert!(!bare_key_field("password/menu"));
        assert!(!bare_key_field("password&menu"));
        assert!(!bare_key_field("fish&chips"));
        assert!(!bare_key_field("colleague@menu"));
        assert!(!bare_key_field("menu/today"));
        assert!(!bare_key_field("/run/media/user/USB"));
        assert!(!bare_key_field("a/basic/menu"));
        assert!(!bare_key_field("a/user/menu"));
        assert!(!bare_key_field("a/users/menu"));
        assert!(!bare_key_field("a/user1/menu"));
        assert!(!bare_key_field("/run/media/users/USB"));
        assert!(!bare_key_field("colleague\u{a788}menu"));
        assert!(!bare_key_field("monkey"));
        assert!(!bare_key_field("author"));
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        let items = vec!["dbpasswords".to_string(), "menu today".to_string()];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Bounded floods stay linear at hostile
        // multiplicity on display, contains and
        // bare-field sinks alike.
        for deco in ["\u{a788}menu", "\u{a7f8}menu", "s", "1"] {
            let flood = format!("password{} plainsecret", deco.repeat(1000));
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "{deco:?}"
            );
            assert!(contains_secret_text(&flood), "contains flood {deco:?}");
            assert!(
                bare_key_field(&format!("password{}", deco.repeat(1000))),
                "field flood {deco:?}"
            );
        }
        assert!(bare_key_field(&format!(
            "db{}password{}",
            "x".repeat(20_000),
            "s".repeat(20_000)
        )));
        assert!(bare_key_field(&format!(
            "a{}dbusername{}menu",
            "/".repeat(20_000),
            "/".repeat(20_000)
        )));
        assert!(!bare_key_field(&format!("{}today", "menu/".repeat(20_000))));
    }

    #[test]
    fn remy_2579_alphanumeric_grammar_kin_bare_key() {
        // Alphanumeric grammar kin by category: a
        // superscript/fraction/circled/other-script-
        // digit glyph between key head and tail is
        // grammar material in the head split like
        // its alphabetic kin, so the field judgement
        // agrees with display and the plain sibling
        // never leaks list/struct/snapshot sinks.
        let labels = [
            // Remy #2579 shapes.
            "password\u{b2}menu",
            "password\u{b3}menu",
            "password\u{bc}menu",
            "password\u{bd}menu",
            "password\u{2460}menu",
            "password\u{660}menu",
            "password\u{2177}menu",
            "token\u{b2}menu",
            "dbpassword\u{b2}menu",
            "dbtoken\u{2460}menu",
            // Neighbours of the same category:
            // superscript/subscript digits, fractions,
            // enclosed/parenthesised digits, roman
            // numerals, other-script digits, decorated
            // and segment spellings.
            "password\u{2070}menu",
            "password\u{2081}menu",
            "password\u{be}menu",
            "password\u{2153}menu",
            "password\u{2461}menu",
            "password\u{2474}menu",
            "password\u{2178}menu",
            "password\u{661}menu",
            "password\u{967}menu",
            "\u{2605}password\u{b2}menu",
            "menu/password\u{b2}menu",
            "a/password\u{b2}/menu",
            "dbpassword\u{2460}menu",
            "mytoken\u{bc}menu",
        ];
        for label in labels {
            let text = format!("{label} plainsecret");
            let out = redact_display_text(&text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(&text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped: String = redact_display_text(&text, cap).chars().take(cap).collect();
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), &text).is_err(),
                "label {text:?}"
            );
            assert!(bare_key_field(label), "field {label:?}");
            for items in [
                vec![label.to_string(), "plainsecret".to_string()],
                vec!["plainsecret".to_string(), label.to_string()],
            ] {
                let out = debug_redacted_list(&items);
                assert!(
                    !out.join(" ").contains("plainsecret"),
                    "{items:?} -> {out:?}"
                );
                let snap = DiskSnapshot {
                    warnings: items.clone(),
                    ..Default::default()
                };
                assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
                assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            }
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: "plainsecret".into(),
                    filesystem: label.into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "password-rotation",
            "menu today",
            "fish&chips today",
            "monkey business",
            "author notes",
            "/run/media/user/USB Stick",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        assert!(!bare_key_field("password/menu"));
        assert!(!bare_key_field("password&menu"));
        assert!(!bare_key_field("fish&chips"));
        assert!(!bare_key_field("colleague@menu"));
        assert!(!bare_key_field("menu/today"));
        assert!(!bare_key_field("/run/media/user/USB"));
        assert!(!bare_key_field("colleague\u{b2}menu"));
        assert!(!bare_key_field("colleague\u{2460}menu"));
        assert!(!bare_key_field("colleague\u{a788}menu"));
        assert!(!bare_key_field("monkey"));
        assert!(!bare_key_field("author"));
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        let items = vec!["password\u{b2}menu".to_string(), "menu today".to_string()];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Bounded floods stay linear at hostile
        // multiplicity on display, contains and
        // bare-field sinks alike.
        for deco in ["\u{b2}menu", "\u{2460}menu", "\u{bc}menu", "\u{660}menu"] {
            let flood = format!("password{} plainsecret", deco.repeat(1000));
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "{deco:?}"
            );
            assert!(contains_secret_text(&flood), "contains flood {deco:?}");
            assert!(
                bare_key_field(&format!("password{}", deco.repeat(1000))),
                "field flood {deco:?}"
            );
        }
        assert!(bare_key_field(&format!(
            "password{}menu",
            "\u{b2}".repeat(20_000)
        )));
        assert!(bare_key_field(&format!(
            "a{}password{}menu",
            "/".repeat(20_000),
            "\u{2460}".repeat(20_000)
        )));
        assert!(!bare_key_field(&format!("{}today", "menu/".repeat(20_000))));
    }

    #[test]
    fn remy_2583_spliced_folded_kin_bare_key() {
        // Spliced kin by category: a credential key
        // spelled across kin material (non-ASCII,
        // encoded, badge, assignment, joiner or digit
        // splice), with a kin tail, a glued tail, or
        // leading kin decoration, is a key head
        // wherever the splice falls; folded
        // alphanumeric kin (fullwidth/tag) is judged
        // on the original spelling before the fold
        // erases its category. Display, contains,
        // capped, label, list, struct and snapshot
        // sinks agree, and the plain sibling never
        // leaks in either assembly order.
        let labels = [
            // Remy #2583 spliced-kin shapes.
            "pa\u{b2}ssword\u{b2}menu",
            "pas\u{b2}sword\u{b2}menu",
            "passw\u{b2}ord\u{b2}menu",
            "passwo\u{b2}rd\u{b2}menu",
            "passwor\u{b2}d\u{b2}menu",
            "p\u{b2}ssword\u{b2}menu",
            "pa\u{2460}ssword\u{2460}menu",
            "to\u{b2}ken\u{b2}guide",
            "tok\u{b2}en\u{b2}guide",
            "pa\u{2605}ssword\u{2605}menu",
            "pa\u{207c}ssword\u{207c}menu",
            "pa\u{bc}ssword\u{bc}menu",
            "pa\u{660}ssword\u{660}menu",
            // Remy #2583 addendum: folded alphanumeric
            // kin expiring field judgement.
            "password\u{ff11}menu",
            "password\u{ff10}menu",
            "password\u{ff19}menu",
            "passwords\u{ff11}menu",
            "password\u{ff21}menu",
            "password\u{ff41}menu",
            "\u{ff50}assword\u{ff11}menu",
            "password\u{e0031}menu",
            // Addendum: splice/leading kin, glued tail.
            "passw\u{b2}ordmenu",
            "p\u{b2}asswordmenu",
            "tok\u{2460}enmenu",
            "\u{b2}passwordmenu",
            "\u{2460}passwordmenu",
            "passw\u{a788}ordmenu",
            "p\u{a788}asswordmenu",
            "tok\u{a788}enmenu",
            "\u{a788}passwordmenu",
            // Neighbours of the same categories:
            // splice at other positions/keys, other
            // kin glyphs, encoded/fullwidth/tag/badge
            // splices, joiner/digit splices, glued
            // qualifier, segment and plural tails.
            "pass\u{b2}word\u{b2}menu",
            "t\u{b2}oken\u{b2}guide",
            "pa\u{b3}ssword\u{b3}menu",
            "pa\u{2081}ssword\u{2081}menu",
            "pa\u{bd}ssword\u{bd}menu",
            "pa\u{2461}ssword\u{2461}menu",
            "pa\u{661}ssword\u{661}menu",
            "pa\u{a788}ssword\u{a788}menu",
            "pa\u{b2}ssword\u{2605}menu",
            "pa\u{2605}ssword\u{b2}menu",
            "dbpa\u{b2}ssword\u{b2}menu",
            "xpa\u{b2}ssword\u{b2}menu",
            "dbpassword\u{ff11}menu",
            "mytoken\u{ff11}menu",
            "pa\u{b2}sswords\u{b2}menu",
            "passwords\u{ff21}menu",
            "password\u{ff11}\u{ff12}menu",
            "password%EF%BC%91menu",
            "pa%32ssword%32menu",
            "password&#xff11;menu",
            "pa&#178;ssword&#178;menu",
            "\u{b2}tokenmenu",
            "pass\u{b2}wordmenu",
            "to\u{b2}kenmenu",
            "PA\u{b2}SSWORD\u{b2}MENU",
            "Password\u{ff11}Menu",
            "pa+ssword+menu",
            "pa-ssword-menu",
            "pa2ssword2menu",
            "password\u{e0061}menu",
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff21}menu",
            "password\u{ff21}\u{ff22}menu",
            "menu\u{b2}password\u{b2}guide",
            "a/password\u{b2}menu",
            "pa\u{b2}ssword\u{b2}\u{b2}menu",
            "pa\u{b2}\u{b2}ssword\u{b2}menu",
            "passw\u{b2}rd\u{b2}menu",
            "p\u{e4}ssword\u{b2}menu",
            "token\u{ff11}guide",
            "pass\u{ff11}menu",
            // Remy #2585: separator-joined folded kin
            // expiring the field judgement (display
            // too for the doubled separator).
            "password-\u{ff11}menu",
            "password/\u{ff11}menu",
            "password.\u{ff11}menu",
            "password_\u{ff11}menu",
            "password+\u{ff11}menu",
            "password~\u{ff11}menu",
            "password|\u{ff11}menu",
            "password\\\u{ff11}menu",
            "password&\u{ff11}menu",
            "password-\u{ff21}menu",
            "password-\u{e0031}menu",
            "token-\u{ff11}guide",
            "password--\u{ff11}menu",
            "password-/\u{ff11}menu",
            // Neighbours: other separators/kin, glued
            // qualifier, segment position, plural and
            // digit material before the separator.
            "password-\u{ff10}menu",
            "password-\u{ff41}menu",
            "password-\u{b2}menu",
            "password/\u{b2}menu",
            "password-\u{2605}menu",
            "dbpassword-\u{ff11}menu",
            "a/password-\u{ff11}menu",
            "passwords-\u{ff11}menu",
            "password1-\u{ff11}menu",
            "password-1\u{ff11}menu",
            "password-/\u{ff21}menu",
            "secret-\u{ff11}menu",
            // Remy #2585 addendum: leading ASCII
            // joiner decoration and dash-kin tails.
            "-passwordmenu",
            "password\u{2013}rotation",
            "password\u{2014}rotation",
            "password\u{2010}rotation",
            "password\u{ff0d}rotation",
            // Neighbours: other leading joiners/dash
            // kin, glued and segment spellings.
            "_passwordmenu",
            "/passwordmenu",
            ".passwordmenu",
            "+passwordmenu",
            "--passwordmenu",
            "-tokenmenu",
            "password\u{2011}rotation",
            "password\u{2012}rotation",
            "password\u{2015}rotation",
            "password\u{fe58}rotation",
            "dbpassword\u{2013}rotation",
            "a/password\u{2013}rotation",
            // Remy #2602: the `-es` plural tail in the
            // kin-after judgement, generatively —
            // separator-joined, digit-interleaved,
            // doubled separators, other keys, folded/
            // tag/badge kin alike, like the `-s` twins.
            "passwordes\u{ff11}menu",
            "password-es\u{ff11}menu",
            "password1es\u{ff11}menu",
            "passwordes1\u{ff11}menu",
            "tokenes\u{ff11}guide",
            "secretes\u{ff11}menu",
            "authes\u{ff11}menu",
            "passes\u{ff11}menu",
            "sessiones\u{ff11}menu",
            "ticketes\u{ff11}menu",
            "usernamees\u{ff11}menu",
            "dbpasswordes\u{ff11}menu",
            "a/passwordes\u{ff11}menu",
            "passwordes-\u{ff11}menu",
            "password-e-s-\u{ff11}menu",
            "password-e1s\u{ff11}menu",
            "passwordees\u{ff11}menu",
            "passwordeses\u{ff11}menu",
            "PASSWORDES\u{ff11}MENU",
            "passwordes\u{e0031}menu",
            "passwordes\u{ff21}menu",
            "passwordes\u{2605}menu",
            "passwordes\u{b2}menu",
            "password/es\u{ff11}menu",
            "password.es\u{ff11}menu",
            "password+es\u{ff11}menu",
            "password~es\u{ff11}menu",
            "password|es\u{ff11}menu",
            "password&es\u{ff11}menu",
            "password//es//\u{ff11}menu",
            "password--es--\u{ff11}menu",
            "password_e_s_\u{ff11}menu",
            // Remy #2609: neighbouring plural
            // spellings expire the kin-after
            // judgement — the plural tail is a run
            // of plural units generatively, never
            // `s`/`es` only.
            "passwordies\u{ff11}menu",
            "tokenies\u{ff11}guide",
            "passwordxes\u{ff11}menu",
            "passwordoes\u{ff11}menu",
            "passwordches\u{ff11}menu",
            "passwordshes\u{ff11}menu",
            "passwordzes\u{ff11}menu",
            "passwordves\u{ff11}menu",
            "passwordese\u{ff11}menu",
            // Neighbours: other vowel/consonant
            // stems, longer consonant stems,
            // repeated units, trailing-`e` units,
            // separator/digit interleaving, other
            // keys, glued qualifier, segment
            // position, folded/tag/badge kin.
            "passwordaes\u{ff11}menu",
            "passwordues\u{ff11}menu",
            "passwordfes\u{ff11}menu",
            "passwordyes\u{ff11}menu",
            "passwordmes\u{ff11}menu",
            "passwordnes\u{ff11}menu",
            "passwordses\u{ff11}menu",
            "passworduses\u{ff11}menu",
            "passwordases\u{ff11}menu",
            "passwordises\u{ff11}menu",
            "passwordoses\u{ff11}menu",
            "passwordtches\u{ff11}menu",
            "passwordnges\u{ff11}menu",
            "passworddges\u{ff11}menu",
            "passwordstrches\u{ff11}menu",
            "passwordiesies\u{ff11}menu",
            "passwordchesches\u{ff11}menu",
            "passwordxeses\u{ff11}menu",
            "passwordiese\u{ff11}menu",
            "passwordchese\u{ff11}menu",
            "passwordsese\u{ff11}menu",
            "password-ies\u{ff11}menu",
            "password-ches\u{ff11}menu",
            "password/i/e/s/\u{ff11}menu",
            "password1ies\u{ff11}menu",
            "passwordies1\u{ff11}menu",
            "password1ches\u{ff11}menu",
            "passwordches1\u{ff11}menu",
            "secreties\u{ff11}menu",
            "secretches\u{ff11}menu",
            "authxes\u{ff11}menu",
            "tokenches\u{ff11}guide",
            "dbpasswordies\u{ff11}menu",
            "a/passwordies\u{ff11}menu",
            "PASSWORDIES\u{ff11}MENU",
            "passwordies\u{e0031}menu",
            "passwordies\u{ff21}menu",
            "passwordies\u{2605}menu",
            "passwordies\u{b2}menu",
            "passwordie\u{ff53}menu",
            "passwordche\u{ff53}menu",
            // Remy #2611 + chief convergence: the
            // kin-after invariant directly — any
            // tail material after a judged key is
            // transparent to the kin glyph following
            // it, identically in every sink. Tail
            // shapes are not enumerated: vowel+
            // consonant stems, non-`s` plural
            // endings, glued/badge twins, segment,
            // uppercase, separator/digit forms.
            "passwordaxes\u{ff11}menu",
            "passwordixes\u{ff11}menu",
            "passwordates\u{ff11}menu",
            "passwordobes\u{ff11}menu",
            "passwordubes\u{ff11}menu",
            "passwordaones\u{ff11}menu",
            "tokenaxes\u{ff11}guide",
            "a/passwordaxes\u{ff11}menu",
            "PASSWORDAXES\u{ff11}MENU",
            "password-axes\u{ff11}menu",
            "password1axes\u{ff11}menu",
            "passworden\u{ff11}menu",
            "passwordren\u{ff11}menu",
            "passworda\u{ff11}menu",
            "passwordi\u{ff11}menu",
            "passwordeaux\u{ff11}menu",
            "passwordim\u{ff11}menu",
            "passwordae\u{ff11}menu",
            "dbpasswordaxes\u{ff11}menu",
            "passwordaxes\u{2605}menu",
            "passwordaxes\"menu",
            "passwordaxes'menu",
            // Neighbours of the invariant: arbitrary
            // letter tails, other keys/kin kinds,
            // separator/digit interleaving, glued
            // qualifier and segment position.
            "passwordmenu\u{ff11}today",
            "passwordrotation\u{b2}menu",
            "passwordxyz\u{ff11}menu",
            "passwordqwerty\u{2460}menu",
            "secretaxes\u{ff11}menu",
            "authen\u{ff11}menu",
            "tokenaux\u{ff11}guide",
            "sessionaxes\u{ff11}menu",
            "passwordaxes\u{e0031}menu",
            "passwordaxes\u{ff21}menu",
            "passwordaxes\u{b2}menu",
            "password/axes/\u{ff11}menu",
            "password.axe.s.\u{ff11}menu",
            "passwordaxes1\u{ff11}menu",
            "mypasswordaxes\u{ff11}menu",
            "menu/passwordaxes\u{ff11}guide",
            // Benign conflicts under the invariant,
            // flagged for the PR rather than saved
            // by a finite exception list: ordinary
            // glued suffixes / topic words carrying
            // kin material after a judged key arm
            // fail-closed like every other tail.
            "password-menu\u{b2}today",
            "keyboard\u{b2}menu",
            "secretary\u{b2}menu",
            "tokenring\u{b2}menu",
            "keyboardes\u{ff11}menu",
            "secretaryes\u{ff11}menu",
            "tokenringes\u{ff11}menu",
            "secretaryies\u{ff11}menu",
            "secretaryese\u{ff11}menu",
            "keyboardies\u{ff11}menu",
            "tokenringies\u{ff11}menu",
        ];
        for label in labels {
            let text = format!("{label} plainsecret");
            let out = redact_display_text(&text, 4096);
            assert!(!out.contains("plainsecret"), "display {text:?} -> {out:?}");
            assert!(contains_secret_text(&text), "contains {text:?}");
            for cap in [18usize, 24, 32] {
                let capped = redact_display_text(&text, cap);
                assert!(
                    !capped.contains("plainsecret"),
                    "cap {cap} {text:?} -> {capped:?}"
                );
            }
            assert!(
                validate_label(Some("btrfs"), &text).is_err(),
                "label {text:?}"
            );
            assert!(bare_key_field(label), "field {label:?}");
            for items in [
                vec![label.to_string(), "plainsecret".to_string()],
                vec!["plainsecret".to_string(), label.to_string()],
            ] {
                let out = debug_redacted_list(&items);
                assert!(
                    !out.join(" ").contains("plainsecret"),
                    "{items:?} -> {out:?}"
                );
                let snap = DiskSnapshot {
                    warnings: items.clone(),
                    ..Default::default()
                };
                assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
                assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            }
            let vol = crate::winmac::WindowsVolume {
                letter: "C:".into(),
                label: label.into(),
                filesystem: "plainsecret".into(),
                ..Default::default()
            };
            assert!(!format!("{vol:?}").contains("plainsecret"), "{vol:?}");
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.into(),
                    filesystem: "plainsecret".into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
            let snap =
                crate::winmac::snapshot_from_windows_volumes(vec![crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: "plainsecret".into(),
                    filesystem: label.into(),
                    drive_type: 3,
                    read_only: Some(false),
                    ..Default::default()
                }]);
            assert!(!format!("{snap:?}").contains("plainsecret"), "{snap:?}");
            assert!(!snapshot_to_json(&snap).contains("plainsecret"));
        }
        // Remy #2585 addendum: folded kin after a
        // plural tail past the old 32-item bound, and
        // far past it, arms every sink like the
        // 32-`s` twin.
        for tail in [32usize, 33, 64, 1000] {
            for label in [
                format!("password{}\u{ff11}menu", "s".repeat(tail)),
                // Remy #2602: `-es` tail at any length.
                format!("passworde{}\u{ff11}menu", "s".repeat(tail)),
                format!("password-e{}\u{ff11}menu", "s".repeat(tail)),
            ] {
                let text = format!("{label} plainsecret");
                assert!(
                    !redact_display_text(&text, 4096).contains("plainsecret"),
                    "display tail {tail}"
                );
                assert!(contains_secret_text(&text), "contains tail {tail}");
                for cap in [18usize, 24, 32] {
                    assert!(
                        !redact_display_text(&text, cap).contains("plainsecret"),
                        "cap {cap} tail {tail}"
                    );
                }
                assert!(
                    validate_label(Some("btrfs"), &text).is_err(),
                    "label {tail}"
                );
                assert!(bare_key_field(&label), "field tail {tail}");
                for items in [
                    vec![label.clone(), "plainsecret".to_string()],
                    vec!["plainsecret".to_string(), label.clone()],
                ] {
                    assert!(
                        !debug_redacted_list(&items)
                            .join(" ")
                            .contains("plainsecret"),
                        "list tail {tail}"
                    );
                    let snap = DiskSnapshot {
                        warnings: items,
                        ..Default::default()
                    };
                    assert!(!format!("{snap:?}").contains("plainsecret"), "snap {tail}");
                    assert!(
                        !snapshot_to_json(&snap).contains("plainsecret"),
                        "json {tail}"
                    );
                }
                let vol = crate::winmac::WindowsVolume {
                    letter: "C:".into(),
                    label: label.clone(),
                    filesystem: "plainsecret".into(),
                    ..Default::default()
                };
                assert!(!format!("{vol:?}").contains("plainsecret"), "vol {tail}");
            }
        }
        // Benign neighbours stand exact: ordinary
        // words carrying kin material, prose-exception
        // spellings, topic/path joiners after a
        // complete key, and folded-kin ordinary heads.
        for benign in [
            "My Passport",
            "Microsoft Basic Data",
            "password rotation",
            "password-rotation",
            "menu today",
            "fish&chips today",
            "monkey business",
            "author notes",
            "/run/media/user/USB Stick",
        ] {
            assert_eq!(redact_display_text(benign, 4096), benign, "{benign:?}");
            assert!(!contains_secret_text(benign), "contains {benign:?}");
        }
        for stand in [
            "password/menu",
            "password&menu",
            "password+menu",
            "fish&chips",
            "colleague@menu",
            "menu/today",
            "/run/media/user/USB",
            "colleague\u{b2}menu",
            "colleague\u{2460}menu",
            "colleague\u{b3}menu",
            "colleague\u{bd}menu",
            "colleague\u{ff11}menu",
            "colleague\u{ff21}menu",
            "menu\u{b2}today",
            "menu\u{ff11}today",
            "menu\u{ff21}today",
            "fish\u{b2}chips",
            "monkey\u{b2}menu",
            "monkey\u{ff11}menu",
            "author\u{b2}menu",
            "author\u{ff11}menu",
            "passport\u{b2}menu",
            "passport\u{ff11}menu",
            "password\u{2212}rotation",
            // Separator/topic forms with ordinary or
            // ASCII material after the separator keep
            // their class; only kin material after
            // separator/tail material arms.
            "password-rotation",
            "password-menu",
            "password-1menu",
            "password-smenu",
            "colleague-\u{ff11}menu",
            "colleague\u{2013}menu",
            "menu\u{2013}today",
            "fish\u{2013}chips",
            "-menu",
            "-colleaguemenu",
            "monkey-\u{ff11}menu",
            "author-\u{ff11}menu",
            "passport-\u{ff11}menu",
            "colleague-es\u{ff11}menu",
            "monkeyes\u{ff11}menu",
            "passport-es\u{ff11}menu",
            "authores\u{ff11}menu",
            "colleaguees\u{ff11}menu",
            "colleagueies\u{ff11}menu",
            "colleaguexes\u{ff11}menu",
            "colleagueches\u{ff11}menu",
            "colleagueese\u{ff11}menu",
            "colleagueaxes\u{ff11}menu",
            "monkeyaxes\u{ff11}menu",
            "passportaxes\u{ff11}menu",
            "colleagueen\u{ff11}menu",
            "monkeyies\u{ff11}menu",
            "monkeyxes\u{ff11}menu",
            "passporties\u{ff11}menu",
            "passportxes\u{ff11}menu",
            "passportches\u{ff11}menu",
            "authories\u{ff11}menu",
        ] {
            assert!(!bare_key_field(stand), "field stand {stand:?}");
        }
        for items in [
            vec!["My Passport", "NTFS"],
            vec!["Microsoft Basic Data", "BOOTCAMP"],
        ] {
            let items: Vec<String> = items.into_iter().map(str::to_string).collect();
            assert_eq!(debug_redacted_list(&items), items, "{items:?}");
        }
        let items = vec![
            "pa\u{b2}ssword\u{b2}menu".to_string(),
            "menu today".to_string(),
        ];
        assert_eq!(debug_redacted_list(&items)[1], "menu today");
        // Bounded floods stay linear at hostile
        // multiplicity on display, contains and
        // bare-field sinks alike.
        for deco in ["\u{b2}menu", "\u{2460}menu", "\u{ff11}menu", "\u{2605}menu"] {
            let flood = format!("pa\u{b2}ssword{} plainsecret", deco.repeat(1000));
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "{deco:?}"
            );
            assert!(contains_secret_text(&flood), "contains flood {deco:?}");
            assert!(
                bare_key_field(&format!("pa\u{b2}ssword{}", deco.repeat(1000))),
                "field flood {deco:?}"
            );
        }
        assert!(bare_key_field(&format!(
            "pa{}ssword{}menu",
            "\u{b2}".repeat(20_000),
            "\u{2460}".repeat(20_000)
        )));
        assert!(bare_key_field(&format!(
            "{}passwordmenu",
            "\u{b2}".repeat(20_000)
        )));
        assert!(!bare_key_field(&format!("{}today", "menu/".repeat(20_000))));
        assert!(!bare_key_field(&format!(
            "{}menu",
            "colleague\u{b2}".repeat(20_000)
        )));
        // Alternating-kin floods (Remy #2585): a
        // badge/assignment run collapses by category
        // like a same-glyph run, so hostile
        // multiplicity stays linear on bare-field,
        // display and contains sinks alike, with and
        // without a key head.
        for unit in [
            "\u{2605}=",
            "=\u{2605}",
            "\u{2605}-",
            "-\u{2605}",
            "\u{b2}=",
        ] {
            // The wildcard segment run spells a key
            // shape fail-closed, like the same-glyph
            // flood; the pin is bounded completion on
            // every sink, never a quadratic scan.
            let flood = format!("{}menu", unit.repeat(20_000));
            assert!(bare_key_field(&flood), "alternating field {unit:?}");
            let text = format!("{flood} plainsecret");
            assert!(
                !redact_display_text(&text, 4096).contains("plainsecret"),
                "alternating display {unit:?}"
            );
            assert!(contains_secret_text(&text), "alternating contains {unit:?}");
            let keyed = format!("password{}menu", unit.repeat(20_000));
            assert!(bare_key_field(&keyed), "alternating keyed {unit:?}");
            assert!(
                !redact_display_text(&format!("{keyed} plainsecret"), 4096).contains("plainsecret"),
                "alternating keyed display {unit:?}"
            );
        }
        assert!(bare_key_field(&format!(
            "pa{}ssword{}menu",
            "\u{2605}=".repeat(20_000),
            "=\u{2605}".repeat(20_000)
        )));
        assert!(bare_key_field(&format!(
            "{}passwordmenu",
            "\u{2605}=".repeat(20_000)
        )));
        assert!(bare_key_field(&format!(
            "-{}passwordmenu",
            "-".repeat(20_000)
        )));
        assert!(bare_key_field(&format!(
            "password{}menu",
            "-\u{ff11}".repeat(1000)
        )));
        // Alternating kin-digit/decoration floods
        // (Remy #2602): the run collapses by splice
        // category like the badge/assignment run, so
        // `\u{ff11}=` / `=\u{ff11}` at hostile
        // multiplicity stay bounded on bare-field,
        // display and contains sinks alike. The
        // flood alone spells no key (bare-field
        // stands); the assignment grammar still
        // judges its value tail in display, and a
        // key head before the flood arms every sink.
        for unit in ["\u{ff11}=", "=\u{ff11}"] {
            let flood = format!("{}menu", unit.repeat(20_000));
            assert!(!bare_key_field(&flood), "kin-digit flood field {unit:?}");
            let text = format!("{flood} plainsecret");
            assert!(
                !redact_display_text(&text, 4096).contains("plainsecret"),
                "kin-digit flood display {unit:?}"
            );
            assert!(
                contains_secret_text(&text),
                "kin-digit flood contains {unit:?}"
            );
            let keyed = format!("password{}menu", unit.repeat(20_000));
            assert!(bare_key_field(&keyed), "kin-digit flood keyed {unit:?}");
            assert!(
                !redact_display_text(&format!("{keyed} plainsecret"), 4096).contains("plainsecret"),
                "kin-digit flood keyed display {unit:?}"
            );
        }
        // Neighbouring alternations and mixed triples
        // judge by the same category: plain digit /
        // assignment, kin-digit / separator, and
        // digit/decoration triples stand bare and
        // arm keyed; wildcard-kin alternations
        // (superscript/circled/Arabic-digit/fraction
        // kin with assignment/badge) spell a key
        // shape fail-closed like the pinned units.
        for unit in [
            "1=",
            "=1",
            "\u{ff11}-",
            "-\u{ff11}",
            "\u{ff11}=-",
            "-\u{ff11}=",
            "\u{ff11}=1",
            "1=\u{ff11}",
            "\u{ff11}=\u{2605}",
            "\u{2605}=\u{ff11}",
            "1\u{2605}=",
            "=1\u{2605}",
        ] {
            let flood = format!("{}menu", unit.repeat(1000));
            assert!(
                !bare_key_field(&flood),
                "alternating neighbour field {unit:?}"
            );
            let text = format!("{flood} plainsecret");
            assert!(
                !redact_display_text(&text, 4096).contains("plainsecret"),
                "alternating neighbour display {unit:?}"
            );
            assert!(
                contains_secret_text(&text),
                "alternating neighbour contains {unit:?}"
            );
            let keyed = format!("password{}menu", unit.repeat(1000));
            assert!(
                bare_key_field(&keyed),
                "alternating neighbour keyed {unit:?}"
            );
        }
        for unit in [
            "\u{b2}=",
            "=\u{b2}",
            "\u{2460}=",
            "=\u{2460}",
            "\u{bd}\u{2605}",
            "\u{2605}\u{bd}",
            "\u{660}=",
            "=\u{660}",
        ] {
            let flood = format!("{}menu", unit.repeat(1000));
            assert!(bare_key_field(&flood), "wildcard-kin flood field {unit:?}");
            let text = format!("{flood} plainsecret");
            assert!(
                !redact_display_text(&text, 4096).contains("plainsecret"),
                "wildcard-kin flood display {unit:?}"
            );
            assert!(
                contains_secret_text(&text),
                "wildcard-kin flood contains {unit:?}"
            );
            let keyed = format!("password{}menu", unit.repeat(1000));
            assert!(bare_key_field(&keyed), "wildcard-kin flood keyed {unit:?}");
        }
        // Digit/badge alternations both orders: the
        // flood alone spells no key head; badge-first
        // still judges its tail in display, digit-
        // first stands exact, and both arm keyed.
        assert!(!bare_key_field(&format!(
            "{}menu",
            "\u{2605}1".repeat(20_000)
        )));
        assert!(!bare_key_field(&format!(
            "{}menu",
            "1\u{2605}".repeat(20_000)
        )));
        let flood = format!("{}menu", "\u{2605}1".repeat(1000));
        assert!(
            !redact_display_text(&format!("{flood} plainsecret"), 4096).contains("plainsecret"),
            "badge-digit flood display"
        );
        assert!(contains_secret_text(&format!("{flood} plainsecret")));
        let flood = format!("{}menu", "1\u{2605}".repeat(1000));
        assert!(
            redact_display_text(&format!("{flood} plainsecret"), 4096).contains("plainsecret"),
            "digit-badge flood display stands"
        );
        assert!(!contains_secret_text(&format!("{flood} plainsecret")));
        for unit in ["\u{2605}1", "1\u{2605}"] {
            assert!(
                bare_key_field(&format!("password{}menu", unit.repeat(1000))),
                "digit-badge flood keyed {unit:?}"
            );
        }
        // Floods adjacent to a real key and tail arm
        // bounded; a plain digit/separator flood
        // after a key and a benign head before a
        // kin-digit flood keep their class.
        assert!(bare_key_field(&format!(
            "passwordes{}menu",
            "\u{ff11}=".repeat(20_000)
        )));
        assert!(bare_key_field(&format!(
            "{}passwordes\u{ff11}menu",
            "\u{ff11}=".repeat(20_000)
        )));
        assert!(bare_key_field(&format!(
            "pa{}ssword{}menu",
            "\u{ff11}=".repeat(1000),
            "=\u{ff11}".repeat(1000)
        )));
        assert!(!bare_key_field(&format!(
            "password{}menu",
            "1-".repeat(20_000)
        )));
        assert!(!bare_key_field(&format!(
            "colleague{}menu",
            "\u{ff11}=".repeat(20_000)
        )));
        // Long plural-unit tails stay linear: a
        // long consonant stem, repeated units and
        // a long `s` run after a unit stem arm
        // bounded on every sink.
        for label in [
            format!("password{}es\u{ff11}menu", "x".repeat(20_000)),
            format!("password{}\u{ff11}menu", "ies".repeat(20_000)),
            format!("passwordie{}\u{ff11}menu", "s".repeat(20_000)),
            format!("passwordche{}\u{ff11}menu", "s".repeat(20_000)),
        ] {
            assert!(bare_key_field(&label), "long plural tail field");
            let text = format!("{label} plainsecret");
            assert!(
                !redact_display_text(&text, 4096).contains("plainsecret"),
                "long plural tail display"
            );
            assert!(contains_secret_text(&text), "long plural tail contains");
        }
        assert!(!bare_key_field(&format!(
            "colleague{}es\u{ff11}menu",
            "x".repeat(20_000)
        )));
        // Kin-after invariant floods (Remy #2611):
        // arbitrary letter tails and alternating
        // tail/kin runs at hostile multiplicity arm
        // bounded on every sink; the same tail
        // without kin, and a benign head before it,
        // keep their class.
        for label in [
            format!("password{}\u{ff11}menu", "axes".repeat(20_000)),
            format!("password{}\u{ff11}menu", "qwerty".repeat(20_000)),
            format!("password{}menu", "a\u{ff11}".repeat(20_000)),
            format!("dbpassword{}menu", "en\u{2605}".repeat(20_000)),
        ] {
            assert!(bare_key_field(&label), "invariant flood field");
            let text = format!("{label} plainsecret");
            assert!(
                !redact_display_text(&text, 4096).contains("plainsecret"),
                "invariant flood display"
            );
            assert!(contains_secret_text(&text), "invariant flood contains");
        }
        assert!(!bare_key_field(&format!(
            "password{}menu",
            "axes".repeat(20_000)
        )));
        assert!(!bare_key_field(&format!(
            "colleague{}\u{ff11}menu",
            "axes".repeat(20_000)
        )));
        // Late-material flood (Remy #2609): the
        // material gate is bounded to the inspected
        // head/tail windows, so a digit/assignment
        // prefix, late key-spelling material and an
        // assignment run stay linear on display,
        // contains and bare-field sinks alike,
        // never rescanning the growing prefix at
        // every separator.
        for n in [8_000usize, 20_000] {
            let flood = format!(
                "{}colleague{}plainsecret",
                "\u{ff11}=".repeat(n),
                "=".repeat(n)
            );
            assert!(
                !redact_display_text(&flood, 4096).contains("plainsecret"),
                "late-material display {n}"
            );
            assert!(contains_secret_text(&flood), "late-material contains {n}");
            // Wildcard segment spelling arms fail-closed
            // like the pinned alternating floods.
            assert!(bare_key_field(&flood), "late-material field {n}");
            let keyed = format!(
                "password{}colleague{}plainsecret",
                "\u{ff11}=".repeat(n),
                "=".repeat(n)
            );
            assert!(
                !redact_display_text(&keyed, 4096).contains("plainsecret"),
                "late-material keyed display {n}"
            );
            assert!(
                contains_secret_text(&keyed),
                "late-material keyed contains {n}"
            );
        }
    }

    #[test]
    fn display_json_debug_args_redact_before_cap() {
        // Secret straddling the 4096 display/JSON/Debug cap:
        // capping raw text first leaked its prefix.
        let filler = "a".repeat(4080);
        let text = format!("{filler} password={SECRET} tail");
        assert!(!display_safe(&text).contains("hunter"));
        assert!(!json_redacted(&text).contains("hunter"));
        assert!(!debug_redacted(&text).contains("hunter"));
        let args = Args {
            render: Some(text.clone()),
            ..Default::default()
        };
        assert!(!format!("{args:?}").contains("hunter"));
        // Bare-key value straddling the cap.
        let text = format!("{} Bearer {SECRET}", "a".repeat(4084));
        assert!(!display_safe(&text).contains("hunter"));
        assert!(!json_redacted(&text).contains("hunter"));
        // Userinfo secret longer than the whole scan window:
        // the `@` is never seen, so the tail guard must cut it.
        let text = format!("alice:{}", SECRET.repeat(1000));
        let out = display_safe(&text);
        assert!(!out.contains("hunter"), "{:.80}", out);
        assert!(out.starts_with("alice:[redacted]"), "{:.80}", out);
        // Volume options Debug, secret straddling the cap.
        let vol = Volume {
            options: format!("rw,{},password={SECRET}", "x".repeat(4080)),
            ..Default::default()
        };
        assert!(!format!("{vol:?}").contains("hunter"));
    }

    #[test]
    fn audit_warning_subprocess_stored_redact_before_cap() {
        // Audit field (512 cap): userinfo secret straddling it.
        let text = format!("{} alice:{SECRET}@host", "a".repeat(490));
        let out = cap_audit_field(&text);
        assert!(!out.contains("hunter"), "{out}");
        assert!(out.chars().count() <= AUDIT_FIELD_CAP);
        let mut log = AuditLog::new();
        log.record("gui", "mount", "/mnt/x", "refused", &text);
        assert!(!log.to_json().contains("hunter"));
        assert!(!format!("{:?}", log.entries()[0]).contains("hunter"));
        // Warning cap (640) with no prior redaction.
        let mut warnings = Vec::new();
        push_capped_warning(
            &mut warnings,
            format!("{} password={SECRET}", "a".repeat(620)),
        );
        assert!(!warnings[0].contains("hunter"), "{}", warnings[0]);
        // Incomplete-marker reason cap (512).
        let mut snap = DiskSnapshot::default();
        snap.mark_mount_knowledge_incomplete(&format!("{} password={SECRET}", "a".repeat(500)));
        assert!(!snap.warnings[0].contains("hunter"));
        // Subprocess output cap (8192), plus a userinfo secret
        // longer than the scan window.
        let bytes = format!("{} password={SECRET}", "a".repeat(8180));
        assert!(!sanitize_subprocess_output(bytes.as_bytes()).contains("hunter"));
        let bytes = format!("alice:{}", SECRET.repeat(2000));
        assert!(!sanitize_subprocess_output(bytes.as_bytes()).contains("hunter"));
        // Stored sysfs/model text cap (512).
        let text = format!("{} password={SECRET}", "a".repeat(500));
        let stored = clean_sysfs_string(&text).unwrap();
        assert!(!stored.contains("hunter"), "{stored}");
        assert!(stored.chars().count() <= 512);
        let snap = assemble_snapshot(
            vec![RawDevice {
                name: "sda".into(),
                size_bytes: 1 << 30,
                model: Some(text),
                ..Default::default()
            }],
            Vec::new(),
            &HashMap::new(),
            &HashMap::new(),
            &|_| None,
        );
        let model = snap.disks[0].model.as_deref().unwrap_or("");
        assert!(!model.contains("hunter"), "{model}");
    }

    #[test]
    fn fs_label_and_encoded_bearer_shapes_redacted() {
        // Shapes the old UI-local redactor leaked, now covered
        // by the single library redactor at every sink.
        for label in [
            format!("note:password={SECRET}"),
            format!("password%3D{SECRET}"),
            format!("password%253D{SECRET}"),
            format!("Bearer {SECRET}"),
            format!("Basic {SECRET}"),
            format!("Authorization: Bearer {SECRET}"),
            format!("//host/share?token={SECRET}&x=1"),
            format!("pass\u{200b}word {SECRET}"),
            format!("/mnt/Bearer {SECRET}"),
        ] {
            assert!(
                !redact_display_text(&label, 1024).contains("hunter"),
                "{label}"
            );
            let part = Partition {
                name: "sda1".into(),
                label: Some(label.clone()),
                ..Default::default()
            };
            assert!(!part.display_name().contains("hunter"), "{label}");
            assert!(!format!("{part:?}").contains("hunter"), "{label}");
        }
        // Label secret straddling the display cap, via JSON.
        let part = Partition {
            name: "sda1".into(),
            label: Some(format!("{} password={SECRET}", "a".repeat(4080))),
            ..Default::default()
        };
        assert!(!part.display_name().contains("hunter"));
        let snap = DiskSnapshot {
            disks: vec![Disk {
                name: "sda".into(),
                kind: DiskKind::Physical,
                model: None,
                vendor: None,
                mapper_name: None,
                size_bytes: 1 << 30,
                removable: false,
                read_only: false,
                rotational: None,
                partitions: vec![part],
                mount_points: Vec::new(),
                filesystem: None,
                label: None,
                uuid: None,
                usage: None,
                health: Health::Unknown("fixture".into()),
            }],
            ..Default::default()
        };
        assert!(!snapshot_to_json(&snap).contains("hunter"));
        assert!(!format!("{snap:?}").contains("hunter"));
        // Innocent labels/options survive.
        assert_eq!(redact_display_text("My Passport", 1024), "My Passport");
        assert_eq!(redact_display_text("/mnt/data", 1024), "/mnt/data");
        assert_eq!(
            redact_mount_options_text(&format!("rw,password={SECRET},uid=1000"), 1024),
            "rw,password=[redacted],uid=1000"
        );
        let out = redact_mount_options_text(&format!("rw,password,{SECRET},uid=1000"), 1024);
        assert!(!out.contains("hunter") && out.contains("uid=1000"), "{out}");
    }

    #[test]
    fn tail_guard_separators_inside_userinfo_secret() {
        // A separator inside the secret itself must not reset
        // the tail fragment: the `@` is past the scan window,
        // so everything after the userinfo colon is unproven.
        for sep in ["/", ",", ";", "?", "&", "#", "@", "\\", "|"] {
            let text = format!("alice:{SECRET}{sep}{}", SECRET.repeat(1000));
            let out = display_safe(&text);
            assert!(!out.contains("hunter"), "sep {sep:?}: {:.80}", out);
            let out = cap_audit_field(&text);
            assert!(!out.contains("hunter"), "audit sep {sep:?}: {out}");
        }
        // Secret introduced by a non-`:`/`=` separator, and
        // percent-encoded separators, past the scan window.
        for sep in [
            "/", ",", ";", "?", "&", "#", "@", "\\", "|", "%3D", "%3A", "%253D",
        ] {
            let text = format!("password{sep}{}", SECRET.repeat(1000));
            let out = display_safe(&text);
            assert!(!out.contains("hunter"), "key sep {sep:?}: {:.80}", out);
        }
        // Spaced separator: the value token is the incomplete
        // final fragment.
        for text in [
            format!("password : {}", SECRET.repeat(1000)),
            format!("alice : {}", SECRET.repeat(1000)),
            format!("Authorization : Bearer {}", SECRET.repeat(1000)),
        ] {
            let out = display_safe(&text);
            assert!(!out.contains("hunter"), "{:.80}", out);
        }
        // Quoted multi-word secret truncated inside the quote:
        // continuation words are secret material too.
        let text = format!("password=\"{SECRET} {SECRET} {}", SECRET.repeat(1000));
        assert!(!display_safe(&text).contains("hunter"));
        // Innocent long text with no secret shape survives to
        // the cap; a complete innocent URL is unchanged.
        assert!(display_safe(&"x".repeat(10_000)).starts_with(&"x".repeat(100)));
        assert!(display_safe(&format!("/mnt/{}", "a".repeat(10_000))).starts_with("/mnt/aaa"));
        assert_eq!(
            redact_display_text("https://example.com/share", 1024),
            "https://example.com/share"
        );
    }

    #[test]
    fn tail_guard_shrinkage_second_straddle() {
        // The first secret redacts to `[redacted]`, shrinking the
        // output so a second incomplete userinfo fragment that
        // started past the cap is pulled inside it. The tail
        // guard must not skip it for starting past the cap.
        let text = format!(
            "password={} alice:{}",
            "x".repeat(1000),
            SECRET.repeat(1000)
        );
        let out = cap_audit_field(&text);
        assert!(!out.contains("hunter"), "{out}");
        let text = format!(
            "password={} alice:{}/{}",
            "x".repeat(7000),
            SECRET,
            SECRET.repeat(1000)
        );
        let out = display_safe(&text);
        assert!(!out.contains("hunter"), "{:.120}", out);
        assert!(!json_redacted(&text).contains("hunter"));
        assert!(!debug_redacted(&text).contains("hunter"));
        // Second straddle introduced by other separators.
        for sep in [":", "=", ";", "/", "%3D"] {
            let text = format!(
                "password={} token{sep}{}",
                "x".repeat(7000),
                SECRET.repeat(1000)
            );
            let out = display_safe(&text);
            assert!(!out.contains("hunter"), "sep {sep:?}: {:.120}", out);
        }
    }

    #[test]
    fn whitespace_secret_fragments_do_not_leak_continuations() {
        // A secret value fragmented by whitespace: every
        // continuation fragment is secret material, not just
        // the first token after the key/separator.
        for text in [
            format!("password={SECRET}one {SECRET}two {SECRET}three"),
            format!("password: {SECRET}one {SECRET}two"),
            format!("Bearer {SECRET}one {SECRET}two"),
            format!("Authorization: Bearer {SECRET}one {SECRET}two"),
            format!("Basic {SECRET}one {SECRET}two"),
            format!("--token {SECRET}one {SECRET}two"),
            format!("--token={SECRET}one {SECRET}two"),
            format!("password = {SECRET}one {SECRET}two"),
            format!("password : {SECRET}one {SECRET}two"),
            format!("password= {SECRET}one {SECRET}two"),
            format!("password ={SECRET}one {SECRET}two"),
            format!("password=\"{SECRET}one {SECRET}two\""),
            format!("password: \"{SECRET}one {SECRET}two\""),
            format!("\"password: {SECRET}one {SECRET}two\""),
            format!("token='{SECRET}one {SECRET}two'"),
            format!("alice:{SECRET}one {SECRET}two@host"),
            format!("alice:{SECRET}one {SECRET}two"),
            format!("alice: {SECRET}one {SECRET}two@host"),
            format!("alice :{SECRET}one {SECRET}two@host"),
            format!("alice : {SECRET}one {SECRET}two@host"),
            format!("alice = {SECRET}one {SECRET}two@host"),
            format!("https://alice:{SECRET}one {SECRET}two@host/share"),
            format!("password={SECRET}one\t{SECRET}two\n{SECRET}three"),
        ] {
            let out = redact_display_text(&text, 1024);
            assert!(!out.contains("hunter"), "{text:?} -> {out:?}");
            assert!(!display_safe(&text).contains("hunter"), "{text:?}");
        }
        // Validated innocent shapes resume after a secret tail;
        // a closing quote ends a quoted secret.
        let out = redact_display_text(
            &format!("password={SECRET}one {SECRET}two /mnt/data 12:34 https://example.com/share"),
            1024,
        );
        assert!(
            !out.contains("hunter")
                && out.contains("/mnt/data")
                && out.contains("12:34")
                && out.contains("https://example.com/share"),
            "{out}"
        );
        let out = redact_display_text(
            &format!("password=\"{SECRET}one {SECRET}two\" retry /mnt/data"),
            1024,
        );
        assert!(
            !out.contains("hunter") && out.contains("retry") && out.contains("/mnt/data"),
            "{out}"
        );
        let out = redact_display_text(&format!("password={SECRET}one {SECRET}two uid=1000"), 1024);
        assert!(!out.contains("hunter") && out.contains("uid=1000"), "{out}");
        // Innocent labels, paths, times and URLs survive whole.
        for innocent in [
            "My Passport",
            "/mnt/data",
            "/run/media/user/USB",
            "https://example.com/share",
            "https://example.com:8080/share",
            "12:34:56",
            "Backup 12:34 /mnt/data",
            "Microsoft Basic Data",
            "state:ready",
            "shared:1",
            "Data:Photos",
        ] {
            assert_eq!(redact_display_text(innocent, 1024), innocent, "{innocent}");
        }
    }

    #[test]
    fn scheme_exception_and_userinfo_separator_variants() {
        // The `://` scheme exception must not shelter a secret:
        // a secret key as the "scheme", a secret containing
        // `://`, and userinfo whose `@` sits after a `/` inside
        // the secret all redact.
        for text in [
            format!("password://{SECRET}"),
            format!("token://{SECRET}one {SECRET}two"),
            format!("userinfo://{SECRET}"),
            format!("password={SECRET}://{SECRET}tail"),
            format!("alice:{SECRET}://{SECRET}tail@host"),
            format!("https://alice:{SECRET}://{SECRET}tail@host/share"),
            format!("https://alice:{SECRET}/{SECRET}tail@host/share"),
            format!("//alice:{SECRET}/{SECRET}tail@host/share"),
            format!("alice:{SECRET}/{SECRET}tail@host"),
            format!("/mnt/alice:{SECRET}/{SECRET}tail@host"),
            format!("https://{SECRET}@host/share"),
            format!("url=https://alice:{SECRET}/{SECRET}tail@host/share"),
        ] {
            let out = redact_display_text(&text, 1024);
            assert!(!out.contains("hunter"), "{text:?} -> {out:?}");
            assert!(
                !redact_mount_source(&text).contains("hunter"),
                "source {text:?}"
            );
        }
        // Userinfo with a non-colon (or encoded) separator, and
        // with the `@` missing entirely: the credential-shaped
        // value still redacts, even behind a path prefix.
        for sep in [
            ":", ";", ",", "=", "|", "+", "#", "?", "&", "\\", "%3A", "%3D",
        ] {
            for text in [
                format!("/mnt/alice{sep}{SECRET}@host"),
                format!("/mnt/alice{sep}{SECRET}"),
                format!("alice{sep}{SECRET}@host"),
            ] {
                let out = redact_display_text(&text, 1024);
                assert!(!out.contains("hunter"), "{text:?} -> {out:?}");
                assert!(
                    !redact_path_secrets(&text).contains("hunter"),
                    "path {text:?}"
                );
            }
        }
    }

    #[test]
    fn truncated_userinfo_whitespace_and_shrinkage_variants() {
        // `@`/separator/closing quote past the scan window:
        // unclosed authority (`https://SECRET...`), non-colon
        // userinfo separators, spaced separators and whitespace
        // continuation fragments must not leak a prefix.
        for text in [
            format!("https://{}", SECRET.repeat(1000)),
            format!("//{}", SECRET.repeat(1000)),
            format!("foo://{}", SECRET.repeat(1000)),
            format!("alice;{}", SECRET.repeat(1000)),
            format!("alice={}", SECRET.repeat(1000)),
            format!("alice|{}", SECRET.repeat(1000)),
            format!("alice : {}", SECRET.repeat(1000)),
            format!("alice = {}", SECRET.repeat(1000)),
            format!("password={SECRET}one {SECRET}two {}", SECRET.repeat(1000)),
            format!("Bearer {SECRET}one {SECRET}two {}", SECRET.repeat(1000)),
            format!("alice:{SECRET}one {SECRET}two {}", SECRET.repeat(1000)),
            format!("password=\"{SECRET}one {SECRET}two {}", SECRET.repeat(1000)),
            format!("https://alice:{SECRET}one {}", SECRET.repeat(1000)),
        ] {
            let out = display_safe(&text);
            assert!(!out.contains("hunter"), "{:.60} -> {:.80}", text, out);
            assert!(!cap_audit_field(&text).contains("hunter"), "{:.60}", text);
            assert!(!json_redacted(&text).contains("hunter"), "{:.60}", text);
        }
        // Scan window ending exactly after whitespace following
        // a fragment: the fragment before the boundary is not
        // proven complete/innocent by the boundary.
        for (text, scan) in [
            (
                format!("password={SECRET}one {SECRET}two {SECRET}three"),
                format!("password={SECRET}one {SECRET}two ").chars().count(),
            ),
            (
                format!("https://{SECRET}one {SECRET}two@host"),
                format!("https://{SECRET}one ").chars().count(),
            ),
            (
                format!("alice:{SECRET}one {SECRET}two@host"),
                format!("alice:{SECRET}one ").chars().count(),
            ),
        ] {
            let out = redact_before_cap(&text, 16, scan);
            assert!(!out.contains("hunter"), "{text:?} scan {scan} -> {out:?}");
        }
        // Innocent long URL/path/time: authority closed by `/`,
        // so the tail is proven non-userinfo and survives.
        let out = display_safe(&format!("https://example.com/share/{}", "a".repeat(10_000)));
        assert!(
            out.starts_with("https://example.com/share/aaa"),
            "{:.80}",
            out
        );
        let out = display_safe(&format!(
            "https://example.com:8080/share/{}",
            "a".repeat(10_000)
        ));
        assert!(
            out.starts_with("https://example.com:8080/share/aaa"),
            "{:.80}",
            out
        );
        let out = display_safe(&format!("12:34 {}", "x".repeat(10_000)));
        assert!(out.starts_with("12:34 xxx"), "{:.80}", out);
        // Shrinkage: a first long secret shrinks away and pulls
        // a second fragmented/incomplete secret inside the cap.
        for second in [
            format!("alice:{SECRET}one {SECRET}two {}", SECRET.repeat(1000)),
            format!("https://{}", SECRET.repeat(1000)),
            format!("Bearer {SECRET}one {}", SECRET.repeat(1000)),
            format!("alice;{}", SECRET.repeat(1000)),
            format!("password://{}", SECRET.repeat(1000)),
            format!("password=\"{SECRET}one {}", SECRET.repeat(1000)),
        ] {
            let text = format!("password={} {second}", "x".repeat(7000));
            let out = display_safe(&text);
            assert!(!out.contains("hunter"), "{:.60} -> {:.120}", second, out);
            assert!(!json_redacted(&text).contains("hunter"), "{:.60}", second);
            assert!(!debug_redacted(&text).contains("hunter"), "{:.60}", second);
        }
    }

    #[test]
    fn whitespace_scheme_userinfo_sink_and_innocent_variants() {
        // Quoted/escaped/separator/new-key/@host-terminated
        // whitespace tails, and resumption after them.
        for (text, keep) in [
            (format!("password='{SECRET}one {SECRET}two' retry"), "retry"),
            (format!("\"Bearer {SECRET}one {SECRET}two\" retry"), "retry"),
            (format!("password=\"{SECRET}one\" retry"), "retry"),
            (
                format!("password=\"{SECRET}one\\\" {SECRET}two\" retry"),
                "retry",
            ),
            (format!("alice:{SECRET}one {SECRET}two@host retry"), "retry"),
            (
                format!("password={SECRET}one token={SECRET}two uid=1000"),
                "uid=1000",
            ),
        ] {
            let out = redact_display_text(&text, 1024);
            assert!(
                !out.contains("hunter") && out.contains(keep),
                "{text:?} -> {out:?}"
            );
        }
        for text in [
            format!("password={SECRET}one : {SECRET}two"),
            format!("Bearer {SECRET}one = {SECRET}two"),
            format!("foo={SECRET}://{SECRET}tail@host"),
            format!("/mnt/password://{SECRET}"),
            format!("https://alice:pass/{SECRET}tail@host/share"),
            format!("custom://{SECRET}@host/share"),
            format!("custom://{SECRET}"),
            format!("/mnt/alice%3A{SECRET}"),
            format!("https://alice%3A{SECRET}@host/share"),
            format!("https://alice%3A{SECRET}/share"),
            format!("//host/share?alice={SECRET}&x=1"),
        ] {
            let out = redact_display_text(&text, 1024);
            assert!(!out.contains("hunter"), "{text:?} -> {out:?}");
        }
        // Mount-options and direct source/path sinks.
        for text in [
            format!("rw,password={SECRET}one {SECRET}two,uid=1000"),
            format!("rw,password {SECRET}one {SECRET}two,uid=1000"),
            format!("rw,url=https://alice:{SECRET}/{SECRET}tail@host,uid=1000"),
            format!("rw,password://{SECRET},uid=1000"),
        ] {
            let out = redact_mount_options_text(&text, 1024);
            assert!(
                !out.contains("hunter") && out.contains("uid=1000"),
                "{text:?} -> {out:?}"
            );
        }
        assert!(
            !redact_mount_source(&format!("alice:{SECRET}one {SECRET}two@host")).contains("hunter")
        );
        assert!(
            !redact_path_secrets(&format!("/mnt/password={SECRET}one {SECRET}two"))
                .contains("hunter")
        );
        // Every display sink, whitespace-fragmented.
        let text = format!("password={SECRET}one {SECRET}two");
        assert!(!cap_audit_field(&text).contains("hunter"));
        assert!(!json_redacted(&text).contains("hunter"));
        assert!(!debug_redacted(&text).contains("hunter"));
        assert!(!sanitize_subprocess_output(
            format!("Bearer {SECRET}one {SECRET}two\n").as_bytes()
        )
        .contains("hunter"));
        assert!(!clean_sysfs_string(&text).unwrap().contains("hunter"));
        let mut warnings = Vec::new();
        push_capped_warning(&mut warnings, text.clone());
        assert!(!warnings[0].contains("hunter"));
        // Innocent options/URLs/paths that resemble the shapes.
        for innocent in [
            "subvol=@home",
            "sec=krb5p",
            "fstype=ext4",
            "iocharset=utf8",
            "compress=zstd:3",
            "x-systemd.automount",
            "https://example.com:8080/share?x=1",
            "custom://example.com/share",
            "/mnt/@home",
            "//host/share?label=Photos&x=1",
            r"/dev/disk/by-label/USB\x20Stick",
        ] {
            assert_eq!(redact_display_text(innocent, 1024), innocent, "{innocent}");
            assert_eq!(
                redact_mount_options_text(innocent, 1024),
                innocent,
                "options {innocent}"
            );
        }
        // Shrinkage with a resumption token between secrets,
        // and a quoted first secret.
        let text = format!(
            "password={} /mnt/data alice:{SECRET}one {SECRET}two {}",
            "x".repeat(7000),
            SECRET.repeat(1000)
        );
        let out = display_safe(&text);
        assert!(
            !out.contains("hunter") && out.contains("/mnt/data"),
            "{:.120}",
            out
        );
        let text = format!(
            "password=\"{} {SECRET}one\" alice:{SECRET}two {}",
            "x".repeat(7000),
            SECRET.repeat(1000)
        );
        assert!(!display_safe(&text).contains("hunter"));
        // Innocent long options list truncated at the scan
        // window survives to the cap.
        let out = redact_mount_options_text(&format!("rw,relatime,{}", "x".repeat(10_000)), 1024);
        assert!(out.starts_with("rw,relatime,xxx"), "{:.80}", out);
        // Cap straddle (inside the scan window) with a path
        // prefix before the fragmented userinfo.
        let text = format!(
            "/mnt/{} alice:{SECRET}one {SECRET}two@host",
            "a".repeat(4070)
        );
        assert!(!display_safe(&text).contains("hunter"));
        assert!(!json_redacted(&text).contains("hunter"));
    }

    #[test]
    fn quote_parity_whitespace_and_buried_separator_variants() {
        // Buried separator between key and value: slash,
        // brackets, fullwidth punctuation, format-spoof splice.
        for text in [
            format!("password/{SECRET}"),
            format!("token/{SECRET}"),
            format!("/mnt/password/{SECRET}"),
            format!("password({SECRET})"),
            format!("password[{SECRET}]"),
            format!("password{{{SECRET}}}"),
            format!("password<{SECRET}>"),
            format!("note({SECRET})"),
            format!("note[{SECRET}]"),
            format!("password\u{ff1d}{SECRET}"),
            format!("password\u{ff1a}{SECRET}"),
            format!("password\u{ff1b}{SECRET}"),
            format!("password\u{ff0f}{SECRET}"),
            format!("password\u{200b}{SECRET}"),
            format!("password\u{feff}{SECRET}"),
            format!("password\u{2060}{SECRET}"),
            format!("password({SECRET}one {SECRET}two)"),
            format!("password/ {SECRET}"),
            format!("password\u{ff1d} {SECRET}"),
            format!("password%20{SECRET}"),
            format!("password%09{SECRET}"),
            format!("\"password\"{SECRET}"),
        ] {
            let out = redact_display_text(&text, 1024);
            assert!(!out.contains("hunter"), "{text:?} -> {out:?}");
            let out = redact_mount_options_text(&text, 1024);
            assert!(!out.contains("hunter"), "options {text:?} -> {out:?}");
        }
        // Whitespace around the comma separator in options.
        for text in [
            format!("password , {SECRET}"),
            format!("alice , {SECRET}"),
            format!("rw, password , {SECRET},uid=1000"),
            format!("rw,password\t,\t{SECRET},uid=1000"),
        ] {
            let out = redact_mount_options_text(&text, 1024);
            assert!(!out.contains("hunter"), "options {text:?} -> {out:?}");
        }
        // Quote parity: nested value-opening quote, apostrophe
        // flipping parity, credential continuation after the
        // closing quote. Plain prose after a quoted secret and
        // innocent bracket/fullwidth labels survive.
        for text in [
            format!("\"a password=\"{SECRET}one {SECRET}two\" b\""),
            format!("password=\"{SECRET}one\" {SECRET}two"),
            format!("password=\"{SECRET}one {SECRET}two\" {SECRET}three"),
            format!(
                "don't password='{SECRET}one {SECRET}two {}",
                SECRET.repeat(1000)
            ),
            format!("password=\"don't {SECRET}one {}", SECRET.repeat(1000)),
            format!("\"a password=\"{SECRET}one {}", SECRET.repeat(1000)),
        ] {
            let out = redact_display_text(&text, 1024);
            assert!(!out.contains("hunter"), "{text:?} -> {out:?}");
            assert!(!display_safe(&text).contains("hunter"), "{text:?}");
        }
        let out = redact_display_text(&format!("password=\"{SECRET}one\" retry"), 1024);
        assert!(!out.contains("hunter") && out.contains("retry"), "{out}");
        for innocent in [
            "label(Photos)",
            "note[Photos]",
            "/run/media/user/USB",
            "don't panic",
            "label\u{ff1d}Photos",
        ] {
            assert_eq!(redact_display_text(innocent, 1024), innocent, "{innocent}");
        }
    }
}

#[cfg(test)]
mod overnight1228_tests {
    use super::*;

    #[test]
    fn shadowed_mount_points_deduped_in_order_at_scale() {
        // 2,000 stacked points, each shadowed twice over: the
        // ordered list must hold each point once, in first-
        // shadowed order, without a per-mount linear scan.
        let mut text = String::new();
        for i in 0..2_000 {
            text.push_str(&format!("/dev/sda1 /mnt/p{i} ext4 rw 0 0\n"));
            text.push_str(&format!("/dev/sdb1 /mnt/p{i} ext4 rw 0 0\n"));
            text.push_str(&format!("tmpfs /mnt/p{i} tmpfs rw 0 0\n"));
        }
        let mounts = parse_proc_mounts(&text);
        let snap = assemble_snapshot(
            Vec::new(),
            mounts,
            &HashMap::new(),
            &HashMap::new(),
            &|_| None,
        );
        assert_eq!(snap.shadowed_mount_points.len(), 2_000);
        assert_eq!(snap.shadowed_mount_points[0], "/mnt/p0");
        assert_eq!(snap.shadowed_mount_points[1_999], "/mnt/p1999");
    }
}
