//! Disk analytics depth: `/proc/diskstats` I/O rates + history,
//! `/proc/self/mountinfo` parsing (bind-mount aware), and
//! sortable/filterable volume rollups. Pure std, read-only: nothing
//! here mounts, formats, or writes to a device.

use crate::{DiskSnapshot, Usage, Volume};
use std::collections::{HashMap, HashSet, VecDeque};

/// Fixed-capacity history ring (oldest falls off; flat memory).
#[derive(Clone, Debug, PartialEq)]
pub struct RingBuffer {
    cap: usize,
    buf: VecDeque<f64>,
}
impl RingBuffer {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.clamp(1, 10_000),
            buf: VecDeque::new(),
        }
    }
    pub fn push(&mut self, v: f64) {
        // A non-finite or negative sample is unknown, not an
        // idle 0.0 point minted into the history.
        if !v.is_finite() || v < 0.0 {
            return;
        }
        if self.buf.len() == self.cap {
            self.buf.pop_front();
        }
        self.buf.push_back(v);
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn peak(&self) -> f64 {
        self.buf.iter().copied().fold(0.0, f64::max)
    }
    pub fn values(&self) -> Vec<f64> {
        self.buf.iter().copied().collect()
    }
    pub fn scaled_pct(&self) -> Vec<f32> {
        // Scale to the real peak; flooring it at 1.0 flattened
        // every sub-1.0 series toward zero.
        let peak = self.peak();
        let peak = if peak > 0.0 { peak } else { 1.0 };
        self.buf.iter().map(|v| (v / peak * 100.0) as f32).collect()
    }
}
impl Default for RingBuffer {
    fn default() -> Self {
        Self::new(60)
    }
}

// ---------- /proc/diskstats ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiskIo {
    pub name: String,
    /// Kernel device identity (`major:minor` from diskstats). A name
    /// can be reused by a different device after removal/reattach;
    /// rates must not be computed across an identity change.
    pub major: u32,
    pub minor: u32,
    pub reads: u64,
    pub sectors_read: u64,
    pub writes: u64,
    pub sectors_written: u64,
    pub io_ms: u64,
    pub weighted_io_ms: u64,
}
impl DiskIo {
    pub fn read_bytes(&self) -> u64 {
        self.sectors_read.saturating_mul(512)
    }
    pub fn write_bytes(&self) -> u64 {
        self.sectors_written.saturating_mul(512)
    }
    pub fn is_whole_disk(&self) -> bool {
        let n = self.name.as_str();
        if n.is_empty() {
            return false;
        }
        if n.starts_with("loop") || n.starts_with("ram") || n.starts_with("dm-") {
            return false;
        }
        // Digit-ending whole-disk families: nbd0, sr0, md0, pmem0,
        // zram0 are whole disks even though they end in a digit;
        // their partitions carry a `p<N>` suffix (nbd0p1, md0p1,
        // pmem0p1). The bare family name with no number is not a
        // device.
        for family in ["nbd", "sr", "md", "pmem", "zram", "fd", "ubd", "zd"] {
            if let Some(rest) = n.strip_prefix(family) {
                return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
            }
        }
        if let Some(rest) = n.strip_prefix("mmcblk") {
            // mmcblk0 is whole; mmcblk0p1 is a partition and the
            // boot/rpmb areas (mmcblk0boot0, mmcblk0rpmb) are not
            // the user-area disk and must not be totalled as one.
            return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
        }
        if let Some(rest) = n.strip_prefix("nvme") {
            // nvme0n1 whole, nvme0n1p1 partition, nvme0 is only a
            // controller, not a namespace disk. Multipath
            // namespaces insert a controller path: nvme0c0n1 is
            // whole, nvme0c0n1p1 is its partition, and nvme0c0
            // alone is still only a controller path.
            let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            let Some((ctrl, ns)) = rest.split_once('n') else {
                return false;
            };
            let ctrl_ok = match ctrl.split_once('c') {
                Some((a, b)) => digits(a) && digits(b),
                None => digits(ctrl),
            };
            return ctrl_ok && digits(ns);
        }
        // Letter-suffixed families only: sd/vd/hd/xvd/dasd plus
        // letters (sda, xvdaa). A bare family name (`sd`) or an
        // arbitrary alphabetic name (`mapper`, `control`) is not
        // a whole disk and must not enter IO totals.
        ["xvd", "dasd", "sd", "vd", "hd"].iter().any(|family| {
            n.strip_prefix(family).is_some_and(|rest| {
                !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_lowercase())
            })
        })
    }
}
pub fn parse_diskstats(text: &str) -> Vec<DiskIo> {
    let mut out: Vec<DiskIo> = Vec::new();
    let mut seen_names: HashSet<&str> = HashSet::new();
    let mut seen_ids: HashSet<(u64, u64)> = HashSet::new();
    for line in text.split('\n').take(8192) {
        if line.len() > 4096 {
            continue;
        }
        // Kernel shape only (proof143): ASCII-space separators with
        // optional leading padding; tab/NBSP/CR/trailing padding
        // mint no record.
        if line.is_empty()
            || line.ends_with(' ')
            || line.chars().any(|c| c != ' ' && c.is_whitespace())
        {
            continue;
        }
        let f: Vec<&str> = line.split(' ').filter(|x| !x.is_empty()).collect();
        // Kernel field counts are exactly 14, 18 (discard), or
        // 20 (flush); partial extended records mint no device.
        // Duplicate name or major:minor (alias) counts once, and
        // 0:0 is not a device identity.
        if !matches!(f.len(), 14 | 18 | 20)
            || crate::canonical_u64(f[0]).is_none_or(|v| v > u32::MAX as u64)
            || crate::canonical_u64(f[1]).is_none_or(|v| v > u32::MAX as u64)
            || !crate::clean_device_name(f[2])
            || seen_names.contains(f[2])
            || f[3..].iter().any(|v| crate::canonical_u64(v).is_none())
        {
            continue;
        }
        let num = |i: usize| crate::canonical_u64(f[i]).unwrap_or(0);
        if (num(0), num(1)) == (0, 0) || !seen_ids.insert((num(0), num(1))) {
            continue;
        }
        seen_names.insert(f[2]);
        out.push(DiskIo {
            name: f[2].to_string(),
            major: num(0) as u32,
            minor: num(1) as u32,
            reads: num(3),
            sectors_read: num(5),
            writes: num(7),
            sectors_written: num(9),
            io_ms: num(12),
            weighted_io_ms: num(13),
        });
    }
    out
}
/// Checked variant: `complete` is false when the line cap or
/// any dropped record means absence is unknown, not clean.
/// Completeness for a kernel record file: every line must be a
/// parsed record, the file must end with a newline (a missing
/// terminator is a truncated final record), blank interior
/// lines are corruption, and counting stops just past the cap
/// instead of scanning unbounded hostile text to the end.
fn records_complete(text: &str, parsed: usize) -> bool {
    if text.is_empty() {
        return parsed == 0;
    }
    let Some(body) = text.strip_suffix('\n') else {
        return false;
    };
    let mut count = 0usize;
    for line in body.split('\n') {
        if line.is_empty() {
            return false;
        }
        count += 1;
        if count > 8192 {
            return false;
        }
    }
    parsed == count
}
pub fn parse_diskstats_checked(text: &str) -> (Vec<DiskIo>, bool) {
    let out = parse_diskstats(text);
    let complete = records_complete(text, out.len());
    (out, complete)
}
pub fn sample_disk_io() -> Vec<DiskIo> {
    #[cfg(target_os = "linux")]
    {
        match crate::read_bounded_text_checked(
            std::path::Path::new("/proc/diskstats"),
            4 * 1024 * 1024,
        ) {
            Some((s, false)) if !s.contains('\u{fffd}') => {
                let (out, complete) = parse_diskstats_checked(&s);
                if complete {
                    out
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiskIoRate {
    pub name: String,
    pub read_bps: f64,
    pub write_bps: f64,
    pub busy_pct: f32,
    /// Average queue depth proxy: weighted_io_ms delta / wall ms.
    pub avg_queue: f32,
}
/// Plausibility ceiling for a byte rate (1 TB/s). A computed rate
/// above it, or a non-finite one, is rejected as 0 rather than
/// clamped into a believable-looking number: the counters or the
/// interval are not trustworthy.
const MAX_RATE_BPS: f64 = 1e12;
fn rate(now: u64, prev: u64, dt: f64) -> f64 {
    rate_capped(now, prev, dt, MAX_RATE_BPS)
}
fn rate_capped(now: u64, prev: u64, dt: f64, max: f64) -> f64 {
    if now < prev || !dt.is_finite() || dt <= 0.0 {
        return 0.0;
    }
    let r = (now - prev) as f64 / dt;
    if r.is_finite() && r <= max {
        r
    } else {
        0.0
    }
}

#[derive(Clone, Debug, Default)]
pub struct IoTracker {
    prev: HashMap<String, DiskIo>,
    pub rates: Vec<DiskIoRate>,
    pub read_history: RingBuffer,
    pub write_history: RingBuffer,
    primed: bool,
}
impl IoTracker {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn update(&mut self, now: &[DiskIo], dt_secs: f32) {
        // A non-positive/non-finite interval has no honest rate:
        // clamping it to a floor would mint inflated throughput.
        // Intervals under 1 ms are likewise rejected: counter
        // granularity over such a window mints absurd rates. The
        // baseline still advances, so the next honest interval is
        // measured from the newest counters.
        // An interval over a day is a suspended/stale sample,
        // not a current rate: dividing by it mints an idle
        // looking 0. Baseline still advances.
        let dt_valid = dt_secs.is_finite() && (0.001..=86_400.0).contains(&dt_secs);
        let dt = if dt_valid { dt_secs as f64 } else { 0.0 };
        // Duplicate device rows: first wins, never double-counted
        // in rates, totals or the next sample's baseline.
        let mut seen: HashSet<&str> = HashSet::new();
        let mut seen_id: HashSet<(u32, u32)> = HashSet::new();
        // Alias rows (same major:minor under another name),
        // identity-less rows and empty/oversized names mint no
        // rate and never double-count totals. Cap retained rows.
        // Scan is capped too: filtering an unbounded hostile
        // slice for 8192 valid rows must not walk all of it.
        // Names must be clean device names (no control/format
        // spoofing into rate labels or logs).
        let now: Vec<&DiskIo> = now
            .iter()
            .take(8192)
            .filter(|d| {
                crate::clean_device_name(&d.name)
                    && (d.major, d.minor) != (0, 0)
                    && seen.insert(d.name.as_str())
                    && seen_id.insert((d.major, d.minor))
            })
            .collect();
        let mut measured_whole = false;
        self.rates = now
            .iter()
            .copied()
            .map(|d| {
                // Identity change under a reused name (device
                // removed, another attached as the same name):
                // reset the baseline instead of diffing counters
                // from two different devices.
                let p = self
                    .prev
                    .get(&d.name)
                    .filter(|p| p.major == d.major && p.minor == d.minor)
                    // Counter reset (device re-registered under
                    // the same identity, driver reload): if ANY
                    // monotonic counter went backwards, the whole
                    // interval is unmeasurable. Zeroing only the
                    // regressed field would let the surviving
                    // fields mint rates diffed across the reset
                    // (e.g. sectors that happen to exceed the old
                    // baseline after re-registration).
                    .filter(|p| {
                        d.reads >= p.reads
                            && d.sectors_read >= p.sectors_read
                            && d.writes >= p.writes
                            && d.sectors_written >= p.sectors_written
                            && d.io_ms >= p.io_ms
                            && d.weighted_io_ms >= p.weighted_io_ms
                    });
                if p.is_some() && d.is_whole_disk() {
                    measured_whole = true;
                }
                // Sector counters so large the byte conversion
                // saturates cannot diff honestly; reject the
                // rate instead of reporting a saturated 0.
                let read_ok = d.sectors_read <= u64::MAX / 512;
                let write_ok = d.sectors_written <= u64::MAX / 512;
                DiskIoRate {
                    name: d.name.clone(),
                    read_bps: p
                        .filter(|_| read_ok)
                        .map(|p| rate(d.read_bytes(), p.read_bytes(), dt))
                        .unwrap_or(0.0),
                    write_bps: p
                        .filter(|_| write_ok)
                        .map(|p| rate(d.write_bytes(), p.write_bytes(), dt))
                        .unwrap_or(0.0),
                    // io_ms advances at most 1000 ms per wall
                    // second for one device; a faster advance is
                    // rejected, not clamped to a busy-looking 100%.
                    busy_pct: p
                        .map(|p| (rate_capped(d.io_ms, p.io_ms, dt, 1000.0) / 10.0) as f32)
                        .unwrap_or(0.0),
                    // Queue-depth proxy ceiling: 100k average queue.
                    avg_queue: p
                        .map(|p| {
                            (rate_capped(d.weighted_io_ms, p.weighted_io_ms, dt, 1e8) / 1000.0)
                                as f32
                        })
                        .unwrap_or(0.0),
                }
            })
            .collect();
        // An empty sample is unknown, not idle: never push a
        // minted 0.0 history point for it.
        // Only a measured whole-disk interval mints a history
        // point: an empty sample, all-new devices, an identity
        // change or a counter reset are unknown, not idle.
        if self.primed && dt_valid && measured_whole {
            self.read_history.push(self.total_read_bps());
            self.write_history.push(self.total_write_bps());
        }
        self.prev = now.iter().map(|d| (d.name.clone(), (*d).clone())).collect();
        self.primed = true;
    }
    fn whole(&self) -> impl Iterator<Item = &DiskIoRate> {
        self.rates.iter().filter(|r| {
            DiskIo {
                name: r.name.clone(),
                ..Default::default()
            }
            .is_whole_disk()
        })
    }
    pub fn total_read_bps(&self) -> f64 {
        self.whole().map(|r| r.read_bps).sum()
    }
    pub fn total_write_bps(&self) -> f64 {
        self.whole().map(|r| r.write_bps).sum()
    }
    pub fn rate_for(&self, name: &str) -> Option<&DiskIoRate> {
        self.rates.iter().find(|r| r.name == name)
    }
}
pub fn human_rate(bps: f64) -> String {
    if !bps.is_finite() || bps < 0.0 {
        return "unknown".into();
    }
    const UNITS: [&str; 5] = ["B/s", "KiB/s", "MiB/s", "GiB/s", "TiB/s"];
    let mut v = bps;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 1023.5 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 100_000.0 {
        // Beyond the largest unit, fixed notation would mint a
        // hundreds-of-digits string from a hostile f64.
        format!("{v:.3e} {}", UNITS[i])
    } else if i == 0 || v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

// ---------- /proc/self/mountinfo ----------

#[derive(Clone, Default, PartialEq, Eq)]
pub struct MountInfo {
    pub mount_id: u32,
    pub parent_id: u32,
    pub major_minor: String,
    pub root: String,
    pub mount_point: String,
    pub options: String,
    pub filesystem: String,
    pub source: String,
    pub super_options: String,
}
// Manual Debug: derived Debug would print hand-built
// source/options strings raw (userinfo, secret options).
impl std::fmt::Debug for MountInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MountInfo")
            .field("mount_id", &self.mount_id)
            .field("parent_id", &self.parent_id)
            .field("major_minor", &crate::debug_redacted(&self.major_minor))
            .field("root", &crate::debug_redacted(&self.root))
            .field("mount_point", &crate::debug_redacted(&self.mount_point))
            .field("options", &crate::debug_redacted_options(&self.options))
            .field("filesystem", &crate::debug_redacted(&self.filesystem))
            .field("source", &crate::debug_redacted(&self.source))
            .field(
                "super_options",
                &crate::debug_redacted_options(&self.super_options),
            )
            .finish()
    }
}

impl MountInfo {
    /// A bind mount exposes a subdirectory of another mount.
    pub fn is_bind(&self) -> bool {
        self.root != "/"
    }
}
/// Parse mountinfo. Optional fields sit between mount options and
/// the ` - ` separator; paths use octal escapes (`\040` = space).
///
/// Hostile-input bounds: line length, field count and option-token
/// count are capped before allocation, and duplicate mount ids are
/// checked with a hash set (a linear scan per line is a quadratic
/// DoS on a crafted file). Secret-bearing option values and source
/// userinfo are redacted, and contradictory option pairs
/// (suid/nosuid, exec/noexec, dev/nodev, sync/async, ro/rw) reject
/// the record rather than guessing which side won.
pub fn parse_mountinfo(text: &str) -> Vec<MountInfo> {
    const MAX_LINE: usize = 16_384;
    const MAX_OPTION_TOKENS: usize = 128;
    fn clean_abs_path(s: &str) -> bool {
        s.len() <= 4096
            && (s == "/"
                || (s.starts_with('/')
                    && !s.ends_with('/')
                    && !s.contains("//")
                    && s.split('/').all(|c| c != "." && c != "..")))
            // Tab/newline are legal in mount points (octal
            // escaped in the record); other control/format
            // characters are not.
            && s.chars()
                .all(|c| c == '\t' || c == '\n' || (!c.is_control() && !crate::is_format_spoof(c)))
    }
    fn option_tokens(s: &str) -> Option<Vec<&str>> {
        if s.is_empty() || s.len() > 4096 {
            return None;
        }
        // Bounded collect: a comma flood mints no huge token vec.
        let toks: Vec<&str> = s.split(',').take(MAX_OPTION_TOKENS + 1).collect();
        if toks.len() > MAX_OPTION_TOKENS
            || toks.iter().any(|t| {
                t.is_empty()
                    || t.len() > 1024
                    || !t.chars().all(|c| {
                        c.is_ascii_alphanumeric() || "._-=:/+@%\"'()[]{}<>|!#$^&*~`?".contains(c)
                    })
            })
        {
            return None;
        }
        // Repeated tokens occur in real records (e.g. layered
        // defaults); they are not corruption.
        Some(toks)
    }
    fn contradictory(toks: &[&str]) -> bool {
        [
            ("ro", "rw"),
            ("suid", "nosuid"),
            ("exec", "noexec"),
            ("dev", "nodev"),
            ("sync", "async"),
        ]
        .iter()
        .any(|(a, b)| toks.contains(a) && toks.contains(b))
    }
    let mut out: Vec<MountInfo> = Vec::new();
    let mut seen_ids: HashSet<u32> = HashSet::new();
    for line in text.split('\n').take(8192) {
        // Kernel shape only (proof143): single ASCII spaces, no
        // leading/trailing padding, tab/NBSP/CR mint no record.
        if line.len() > MAX_LINE
            || line.starts_with(' ')
            || line.ends_with(' ')
            || line.contains("  ")
            || line.chars().any(|c| c != ' ' && c.is_whitespace())
        {
            continue;
        }
        let Some((head, tail)) = line.split_once(" - ") else {
            continue;
        };
        // Bounded field collects: 6 fixed + at most 4 optional
        // head fields, exactly 3 tail fields.
        let h: Vec<&str> = head.split(' ').take(11).collect();
        let t: Vec<&str> = tail.split(' ').take(4).collect();
        if h.len() < 6 || h.len() > 10 || t.len() != 3 {
            continue;
        }
        let ids = (
            h.first()
                .and_then(|v| crate::canonical_u64(v))
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| *v > 0),
            h.get(1)
                .and_then(|v| crate::canonical_u64(v))
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| *v > 0),
        );
        let major_minor_ok = h.get(2).is_some_and(|mm| {
            mm.split_once(':').is_some_and(|(a, b)| {
                [a, b]
                    .iter()
                    .all(|v| crate::canonical_u64(v).is_some_and(|n| n <= u32::MAX as u64))
            })
        });
        // Optional fields are a closed grammar (shared/master/
        // propagate_from peer ids, unbindable), each kind at most
        // once; junk there means the record is not kernel-shaped.
        let mut opt_kinds: HashSet<&str> = HashSet::new();
        let optional_ok = h[6..].iter().all(|f| {
            let (kind, id_ok) = if *f == "unbindable" {
                ("unbindable", true)
            } else if let Some((k, v)) = f.split_once(':') {
                (
                    k,
                    matches!(k, "shared" | "master" | "propagate_from")
                        && crate::canonical_u64(v).is_some_and(|n| n > 0 && n <= u32::MAX as u64),
                )
            } else {
                (*f, false)
            };
            id_ok && opt_kinds.insert(kind)
        });
        let root = crate::unescape_mount_field(h[3]);
        let mount_point = crate::unescape_mount_field(h[4]);
        let source = crate::unescape_mount_field(t[1]);
        let fs_ok = !t[0].is_empty()
            && t[0].len() <= 64
            && t[0]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c));
        let source_ok = !source.is_empty()
            && source.len() <= 4096
            && crate::sanitize_untrusted(&source, source.chars().count()) == source;
        let (Some(opts), Some(super_opts)) = (option_tokens(h[5]), option_tokens(t[2])) else {
            continue;
        };
        // Contradictions are judged within each list only: a
        // read-only bind mount legitimately has mount option
        // `ro` over super option `rw`.
        let combined: Vec<&str> = Vec::new();
        let _ = &combined;
        if ids.0.is_none()
            || ids.1.is_none()
            || !major_minor_ok
            || !optional_ok
            || !fs_ok
            || !source_ok
            || contradictory(&opts)
            || contradictory(&super_opts)
            || seen_ids.contains(&ids.0.unwrap_or(0))
            || !clean_abs_path(&mount_point)
            || !clean_abs_path(&root)
        {
            continue;
        }
        seen_ids.insert(ids.0.unwrap_or(0));
        out.push(MountInfo {
            mount_id: ids.0.unwrap_or(0),
            parent_id: ids.1.unwrap_or(0),
            major_minor: h[2].to_string(),
            root: crate::redact_path_secrets(&root),
            mount_point: crate::redact_path_secrets(&mount_point),
            options: crate::redact_mount_options(h[5]),
            filesystem: t[0].to_string(),
            source: crate::redact_mount_source(&source),
            super_options: crate::redact_mount_options(t[2]),
        });
    }
    out
}
pub fn parse_mountinfo_checked(text: &str) -> (Vec<MountInfo>, bool) {
    let out = parse_mountinfo(text);
    let complete = records_complete(text, out.len());
    (out, complete)
}
pub fn sample_mountinfo() -> Vec<MountInfo> {
    #[cfg(target_os = "linux")]
    {
        // Truncated input yields no records rather than a
        // silently partial mount list.
        match crate::read_bounded_text_checked(
            std::path::Path::new("/proc/self/mountinfo"),
            4 * 1024 * 1024,
        ) {
            Some((s, false)) if !s.contains('\u{fffd}') => {
                let (out, complete) = parse_mountinfo_checked(&s);
                if complete {
                    out
                } else {
                    Vec::new()
                }
            }
            _ => Vec::new(),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

// ---------- volume rollup / sort / filter ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeSort {
    UsedPct,
    Total,
    Free,
    MountPoint,
}
impl VolumeSort {
    pub fn label(self) -> &'static str {
        match self {
            Self::UsedPct => "Used %",
            Self::Total => "Size",
            Self::Free => "Free",
            Self::MountPoint => "Mount",
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::UsedPct => Self::Total,
            Self::Total => Self::Free,
            Self::Free => Self::MountPoint,
            Self::MountPoint => Self::UsedPct,
        }
    }
}
pub fn sort_volumes(vols: &mut [&Volume], key: VolumeSort, descending: bool) {
    vols.sort_by(|a, b| {
        let ord = match key {
            // Invalid usage (free/available above total) is
            // unknown, not a huge free space or a negative pct
            // that sorts as emptiest.
            VolumeSort::UsedPct => a
                .usage
                .and_then(valid_usage)
                .map(|u| u.used_pct())
                .unwrap_or(-1.0)
                .partial_cmp(
                    &b.usage
                        .and_then(valid_usage)
                        .map(|u| u.used_pct())
                        .unwrap_or(-1.0),
                )
                .unwrap_or(std::cmp::Ordering::Equal),
            VolumeSort::Total => a
                .usage
                .and_then(valid_usage)
                .map(|u| u.total_bytes)
                .unwrap_or(0)
                .cmp(
                    &b.usage
                        .and_then(valid_usage)
                        .map(|u| u.total_bytes)
                        .unwrap_or(0),
                ),
            VolumeSort::Free => a
                .usage
                .and_then(valid_usage)
                .map(|u| u.available_bytes)
                .unwrap_or(0)
                .cmp(
                    &b.usage
                        .and_then(valid_usage)
                        .map(|u| u.available_bytes)
                        .unwrap_or(0),
                ),
            VolumeSort::MountPoint => a.mount_point.cmp(&b.mount_point),
        }
        .then_with(|| a.mount_point.cmp(&b.mount_point));
        if descending {
            ord.reverse()
        } else {
            ord
        }
    });
}
pub fn filter_volumes<'a>(vols: &[&'a Volume], q: &str) -> Vec<&'a Volume> {
    // Bounded work: an oversized query matches nothing rather
    // than allocating a lowercased copy of it (and of every
    // field) at hostile size. Fields past the cap are not
    // lowercased; honest mount/source/fs fields are far below.
    if q.len() > 4096 {
        return Vec::new();
    }
    let q = q.trim().to_lowercase();
    let hit = |field: &str| field.len() <= 16_384 && field.to_lowercase().contains(&q);
    vols.iter()
        .copied()
        .filter(|v| q.is_empty() || hit(&v.mount_point) || hit(&v.source) || hit(&v.filesystem))
        .collect()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapacitySummary {
    pub volumes: usize,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub warning: usize,
    pub critical: usize,
}
impl CapacitySummary {
    pub fn used_pct(&self) -> f32 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.used_bytes as f64 / self.total_bytes as f64 * 100.0) as f32
        }
    }
}
fn valid_usage(u: Usage) -> Option<Usage> {
    // available/free above total is not a measurement; skipping
    // the row (without marking its source seen) lets a later
    // honest row for the same volume still count.
    (u.total_bytes > 0 && u.free_bytes <= u.total_bytes && u.available_bytes <= u.free_bytes)
        .then_some(u)
}

/// De-duplication identity for a volume row. Bind mounts of one
/// device share its source and count once, but `overlay` is not
/// an identity: distinct overlay mounts (containers) all report
/// source `overlay`, so they de-duplicate by mount point instead
/// and distinct overlays each count.
fn volume_dedupe_key(v: &Volume) -> String {
    // Generic sources are not identities: distinct tmpfs/none/shm
    // mounts all report the same source string and must each
    // count, keyed by mount point like overlay.
    if v.filesystem == "overlay"
        || matches!(
            v.source.as_str(),
            "" | "overlay"
                | "tmpfs"
                | "none"
                | "shm"
                | "devpts"
                | "proc"
                | "sysfs"
                | "cgroup"
                | "cgroup2"
                | "mqueue"
                | "debugfs"
                | "tracefs"
                | "fusectl"
                | "configfs"
                | "securityfs"
                | "pstore"
                | "bpf"
                | "ramfs"
                | "hugetlbfs"
                | "autofs"
        )
    {
        format!("generic\0{}", v.mount_point)
    } else if crate::clean_block_source(&v.source) {
        v.source.clone()
    } else {
        // Distinct exports/filesystems can share a source string
        // (same NFS export path from different servers is in the
        // source, but FUSE/sshfs sources repeat): bind identity
        // to filesystem + measured size too.
        format!(
            "{}\0{}\0{}",
            v.source,
            v.filesystem,
            v.usage.map(|u| u.total_bytes).unwrap_or(0)
        )
    }
}

/// One row per de-duplicated volume, preferring a row with valid
/// measured usage over an earlier usage-less/invalid row for the
/// same volume (a usage-less first row must not poison a later
/// measured one).
fn selected_volumes(snap: &DiskSnapshot) -> Vec<&Volume> {
    let mut order: Vec<&Volume> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for v in &snap.volumes {
        if v.is_pseudo() {
            continue;
        }
        let key = volume_dedupe_key(v);
        match index.get(&key) {
            None => {
                index.insert(key, order.len());
                order.push(v);
            }
            Some(&i) => {
                let current_valid = order[i].usage.and_then(valid_usage).is_some();
                if !current_valid && v.usage.and_then(valid_usage).is_some() {
                    order[i] = v;
                }
            }
        }
    }
    order
}

/// Sum mounted-volume usage, de-duplicated so bind mounts of one
/// volume are counted once while distinct overlays each count.
/// Pseudo filesystems are excluded (snapshot already filters them,
/// but be defensive for hand-built snapshots in tests/callers).
pub fn capacity_summary(snap: &DiskSnapshot) -> CapacitySummary {
    let mut s = CapacitySummary::default();
    for v in selected_volumes(snap) {
        if let Some(u) = v.usage.and_then(valid_usage) {
            s.volumes += 1;
            s.total_bytes = s.total_bytes.saturating_add(u.total_bytes);
            s.used_bytes = s.used_bytes.saturating_add(u.used_bytes());
            s.available_bytes = s.available_bytes.saturating_add(u.available_bytes);
            match u.pressure() {
                crate::Pressure::Warning => s.warning += 1,
                crate::Pressure::Critical => s.critical += 1,
                crate::Pressure::Normal => {}
            }
        }
    }
    s
}
/// Filesystem mix: (fs, volume count, total bytes), largest first.
pub fn filesystem_mix(snap: &DiskSnapshot) -> Vec<(String, usize, u64)> {
    let mut map: HashMap<String, (usize, u64)> = HashMap::new();
    for v in selected_volumes(snap) {
        let e = map.entry(v.filesystem.clone()).or_default();
        e.0 += 1;
        e.1 = e.1.saturating_add(
            v.usage
                .and_then(valid_usage)
                .map(|u: Usage| u.total_bytes)
                .unwrap_or(0),
        );
    }
    let mut out: Vec<_> = map.into_iter().map(|(f, (c, b))| (f, c, b)).collect();
    out.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const DISK: &str = "   8 0 sda 1000 0 80000 500 2000 0 160000 900 0 1200 1400\n   8 1 sda1 900 0 70000 400 1800 0 150000 800 0 1000 1200\n 259 0 nvme0n1 5000 0 400000 2000 6000 0 480000 3000 2 4000 5000\n";
    #[test]
    fn diskstats_and_whole() {
        let v = parse_diskstats(DISK);
        assert_eq!(v.len(), 3);
        assert!(v[0].is_whole_disk() && !v[1].is_whole_disk() && v[2].is_whole_disk());
        assert_eq!(v[0].write_bytes(), 160_000 * 512);
    }
    #[test]
    fn io_tracker_rates_and_busy() {
        let mut t = IoTracker::new();
        t.update(&parse_diskstats(DISK), 1.0);
        assert_eq!(t.total_read_bps(), 0.0);
        let mut now = parse_diskstats(DISK);
        now[0].sectors_read += 2048;
        now[0].io_ms += 500;
        now[0].weighted_io_ms += 1000;
        now[1].sectors_read += 999_999;
        t.update(&now, 1.0);
        assert_eq!(t.total_read_bps(), 1024.0 * 1024.0);
        let r = t.rate_for("sda").unwrap();
        assert_eq!(r.busy_pct, 50.0);
        assert_eq!(r.avg_queue, 1.0);
        assert_eq!(t.read_history.len(), 1);
    }
    #[test]
    fn mountinfo_with_optional_fields_and_escapes() {
        let text = "36 25 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n37 36 8:1 /home/user /mnt/my\\040dir rw,relatime shared:2 - ext4 /dev/sda1 rw\nbad line\n";
        let v = parse_mountinfo(text);
        assert_eq!(v.len(), 2);
        assert!(!v[0].is_bind());
        assert!(v[1].is_bind());
        assert_eq!(v[1].mount_point, "/mnt/my dir");
        assert_eq!(v[1].source, "/dev/sda1");
    }
    fn vol(mp: &str, src: &str, fs: &str, total: u64, free: u64) -> Volume {
        Volume {
            mount_point: mp.into(),
            source: src.into(),
            filesystem: fs.into(),
            usage: Some(Usage {
                total_bytes: total,
                free_bytes: free,
                available_bytes: free,
            }),
            ..Default::default()
        }
    }
    #[test]
    fn capacity_dedupes_bind_mounts() {
        let snap = DiskSnapshot {
            captured_at: crate::now_unix_secs(),
            volumes: vec![
                vol("/", "/dev/sda1", "ext4", 1000, 100),
                vol("/bind", "/dev/sda1", "ext4", 1000, 100),
                vol("/data", "/dev/sdb1", "xfs", 2000, 1500),
                vol("/proc", "proc", "proc", 0, 0),
            ],
            ..Default::default()
        };
        let s = capacity_summary(&snap);
        assert_eq!((s.volumes, s.total_bytes, s.used_bytes), (2, 3000, 1400));
        assert_eq!(s.warning, 1); // / at 90%
        assert_eq!(filesystem_mix(&snap)[0].0, "xfs");
    }
    #[test]
    fn sort_and_filter_volumes() {
        let a = vol("/", "/dev/sda1", "ext4", 1000, 900);
        let b = vol("/data", "/dev/sdb1", "xfs", 5000, 500);
        let mut v = vec![&a, &b];
        sort_volumes(&mut v, VolumeSort::UsedPct, true);
        assert_eq!(v[0].mount_point, "/data");
        assert_eq!(filter_volumes(&v, "XFS").len(), 1);
        assert_eq!(VolumeSort::UsedPct.next(), VolumeSort::Total);
    }
    #[test]
    fn ring_and_rate_format() {
        let mut r = RingBuffer::new(2);
        r.push(1.0);
        r.push(3.0);
        r.push(2.0);
        assert_eq!(r.values(), [3.0, 2.0]);
        assert_eq!(human_rate(1536.0), "1.5 KiB/s");
    }
}

#[cfg(test)]
mod proof39_tests {
    use super::*;
    #[test]
    fn proof39_diskstats_mountinfo_strict() {
        let good = "8 0 sda 1 0 2 0 3 0 4 0 0 5 6\n";
        assert_eq!(parse_diskstats(good).len(), 1);
        assert!(parse_diskstats("8 0 sda 1 0 x 0 3 0 4 0 0 5 6\n").is_empty());
        assert!(parse_diskstats(&format!("{good}{good}")).len() == 1);
        assert!(parse_diskstats("8 0 ../evil 1 0 2 0 3 0 4 0 0 5 6\n").is_empty());
        assert_eq!(human_rate(f64::NAN), "unknown");
        assert_eq!(human_rate(f64::INFINITY), "unknown");
        let mi = "36 25 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n";
        assert_eq!(parse_mountinfo(mi).len(), 1);
        assert!(parse_mountinfo(&format!("{mi}{mi}")).len() == 1);
        assert!(parse_mountinfo("x 25 8:1 / / rw - ext4 /dev/sda1 rw\n").is_empty());
        assert!(parse_mountinfo("36 25 bogus / / rw - ext4 /dev/sda1 rw\n").is_empty());
        assert!(parse_mountinfo("36 25 8:1 / relative rw - ext4 /dev/sda1 rw\n").is_empty());
    }
}

#[cfg(test)]
mod proof72_tests {
    use super::*;
    const DISK: &str = "   8 0 sda 1000 0 80000 500 2000 0 160000 900 0 1200 1400\n";
    #[test]
    fn proof72_mountinfo_hostile_fields_refused() {
        let base = |opt: &str, root: &str, mp: &str, opts: &str, fs: &str, src: &str, sup: &str| {
            format!("36 25 8:1 {root} {mp} {opts} {opt} - {fs} {src} {sup}\n")
        };
        let good = base(
            "shared:1",
            "/",
            "/",
            "rw,relatime",
            "ext4",
            "/dev/sda1",
            "rw",
        );
        assert_eq!(parse_mountinfo(&good).len(), 1);
        for bad in [
            base("bogus", "/", "/", "rw", "ext4", "/dev/sda1", "rw"),
            base("shared:0", "/", "/", "rw", "ext4", "/dev/sda1", "rw"),
            base("shared:01", "/", "/", "rw", "ext4", "/dev/sda1", "rw"),
            base(
                "shared:1 shared:2",
                "/",
                "/",
                "rw",
                "ext4",
                "/dev/sda1",
                "rw",
            ),
            base("shared:1", "/../etc", "/", "rw", "ext4", "/dev/sda1", "rw"),
            base("shared:1", "/", "//etc", "rw", "ext4", "/dev/sda1", "rw"),
            base("shared:1", "/", "/mnt/", "rw", "ext4", "/dev/sda1", "rw"),
            base(
                "shared:1",
                "/",
                "/",
                "rw,,relatime",
                "ext4",
                "/dev/sda1",
                "rw",
            ),
            base("shared:1", "/", "/", "ro,rw", "ext4", "/dev/sda1", "rw"),
            base(
                "shared:1",
                "/",
                "/",
                "rw",
                "ext4\u{202e}",
                "/dev/sda1",
                "rw",
            ),
            base(
                "shared:1",
                "/",
                "/",
                "rw",
                "ext4",
                "/dev/sda1\u{200b}",
                "rw",
            ),
            base("shared:1", "/", "/", "rw", "ext4", "/dev/sda1", "rw,,x"),
            "36 25 4294967296:1 / / rw shared:1 - ext4 /dev/sda1 rw\n".into(),
        ] {
            assert!(parse_mountinfo(&bad).is_empty(), "{bad:?}");
        }
    }
    #[test]
    fn proof72_io_tracker_bad_dt_and_duplicates() {
        for dt in [0.0f32, -1.0, f32::NAN, f32::INFINITY] {
            let mut t = IoTracker::new();
            t.update(&parse_diskstats(DISK), 1.0);
            let mut now = parse_diskstats(DISK);
            now[0].sectors_read += 2048;
            now[0].io_ms += 500;
            t.update(&now, dt);
            assert_eq!(t.total_read_bps(), 0.0, "dt={dt}");
            assert_eq!(t.rate_for("sda").unwrap().busy_pct, 0.0, "dt={dt}");
        }
        let mut t = IoTracker::new();
        t.update(&parse_diskstats(DISK), 1.0);
        let mut now = parse_diskstats(DISK);
        now[0].sectors_read += 2048;
        let dup = now[0].clone();
        now.push(dup);
        t.update(&now, 1.0);
        assert_eq!(t.rates.iter().filter(|r| r.name == "sda").count(), 1);
        assert_eq!(t.total_read_bps(), 1024.0 * 1024.0);
    }
}

#[cfg(test)]
mod proof143_tests {
    use super::*;
    #[test]
    fn proof143_kernel_records_ascii_space_separators_only() {
        let good = "8 0 sda 1 0 2 0 3 0 4 0 0 5 6\n";
        assert_eq!(parse_diskstats(good).len(), 1);
        assert_eq!(parse_diskstats(&format!("   {good}")).len(), 1);
        for bad in [
            good.replace(' ', "\t"),
            good.replace(' ', "\u{a0}"),
            good.replace("sda", "sda\u{200b}"),
            good.replace('\n', "\r\n"),
            good.replace('\n', " \n"),
        ] {
            assert!(parse_diskstats(&bad).is_empty(), "{bad:?}");
        }
        let mi = "36 25 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n";
        assert_eq!(parse_mountinfo(mi).len(), 1);
        for bad in [
            mi.replace(' ', "\t"),
            mi.replace("36 25", "36\u{a0}25"),
            mi.replace("36 25", "36  25"),
            mi.replace('\n', "\r\n"),
            format!(" {mi}"),
            mi.replace(" - ", "  -  "),
        ] {
            assert!(parse_mountinfo(&bad).is_empty(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod audit_disk3_tests {
    use super::*;

    fn io(name: &str) -> DiskIo {
        DiskIo {
            name: name.into(),
            ..Default::default()
        }
    }

    #[test]
    fn whole_disk_families_and_mmc_areas() {
        for whole in [
            "sda", "vda", "nvme0n1", "mmcblk0", "nbd0", "nbd15", "sr0", "md0", "md127", "pmem0",
            "zram0",
        ] {
            assert!(io(whole).is_whole_disk(), "{whole}");
        }
        for part in [
            "sda1",
            "nvme0n1p1",
            "nvme0",
            "mmcblk0p1",
            "mmcblk0boot0",
            "mmcblk0boot1",
            "mmcblk0rpmb",
            "nbd0p1",
            "md0p1",
            "pmem0p1",
            "loop0",
            "ram0",
            "dm-0",
        ] {
            assert!(!io(part).is_whole_disk(), "{part}");
        }
    }

    #[test]
    fn io_tracker_identity_tiny_dt_and_huge_rates() {
        let base = "8 0 sda 1000 0 80000 500 2000 0 160000 900 0 1200 1400\n";
        let mut t = IoTracker::new();
        t.update(&parse_diskstats(base), 1.0);
        // Same name, different major:minor, higher counters: the
        // baseline resets, no cross-device rate is minted.
        let swapped = "8 16 sda 1000 0 999999 500 2000 0 160000 900 0 1200 1400\n";
        t.update(&parse_diskstats(swapped), 1.0);
        assert_eq!(t.total_read_bps(), 0.0);
        assert_eq!(t.rates[0].read_bps, 0.0);
        // Next interval diffs against the new device's counters.
        let mut now = parse_diskstats(swapped);
        now[0].sectors_read += 2048;
        t.update(&now, 1.0);
        assert_eq!(t.total_read_bps(), 1024.0 * 1024.0);
        // Tiny dt rejected, and no history sample is minted.
        let hist = t.read_history.len();
        let mut now2 = now.clone();
        now2[0].sectors_read += 2048;
        t.update(&now2, 0.0005);
        assert_eq!(t.total_read_bps(), 0.0);
        assert_eq!(t.read_history.len(), hist);
        // Absurd byte rate rejected as 0, not clamped.
        let mut now3 = now2.clone();
        now3[0].sectors_read = u64::MAX / 512;
        now3[0].io_ms += 60_000; // >1000 ms per wall second
        t.update(&now3, 1.0);
        assert_eq!(t.rate_for("sda").unwrap().read_bps, 0.0);
        assert_eq!(t.rate_for("sda").unwrap().busy_pct, 0.0);
        // Major/minor are stored from diskstats.
        let parsed = parse_diskstats(base);
        assert_eq!((parsed[0].major, parsed[0].minor), (8, 0));
    }

    #[test]
    fn mountinfo_caps_redaction_and_contradictions() {
        // Secret option values and source userinfo are redacted.
        let text = "36 25 0:40 / /mnt/share rw,relatime shared:1 - cifs //alice:hunter2@server/share rw,password=hunter2,secret=abc,token=xyz,pass=pw\n";
        let v = parse_mountinfo(text);
        assert_eq!(v.len(), 1, "{v:?}");
        assert!(
            !v[0].super_options.contains("hunter2"),
            "{}",
            v[0].super_options
        );
        assert!(!v[0].super_options.contains("abc"));
        assert!(!v[0].super_options.contains("xyz"));
        assert!(v[0].super_options.contains("password=[redacted]"));
        assert_eq!(v[0].source, "//[redacted]@server/share");
        let v =
            parse_mountinfo("36 25 0:40 / /mnt rw shared:1 - nfs bob:secretpw@host:/export rw\n");
        assert_eq!(v[0].source, "[redacted]@host:/export");
        // Contradictory pairs reject within a list; across
        // lists ro-over-rw is a legitimate read-only bind.
        for (opts, sup) in [
            ("rw,suid,nosuid", "rw"),
            ("rw,dev,nodev", "rw"),
            ("rw,sync,async", "rw"),
        ] {
            let line = format!("36 25 8:1 / / {opts} shared:1 - ext4 /dev/sda1 {sup}\n");
            assert!(parse_mountinfo(&line).is_empty(), "{line}");
        }
        // Token flood and over-long lines mint no record.
        let many = (0..300)
            .map(|i| format!("opt{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let line = format!("36 25 8:1 / / rw,{many} shared:1 - ext4 /dev/sda1 rw\n");
        assert!(parse_mountinfo(&line).is_empty());
        let long = format!(
            "36 25 8:1 / /{} rw shared:1 - ext4 /dev/sda1 rw\n",
            "a".repeat(20_000)
        );
        assert!(parse_mountinfo(&long).is_empty());
        // Field flood in the head mints no record.
        let fields = format!(
            "36 25 8:1 / / rw {} - ext4 /dev/sda1 rw\n",
            "shared:1 ".repeat(50).trim_end()
        );
        assert!(parse_mountinfo(&fields).is_empty());
        // Duplicate mount ids still de-duplicated (hash set path).
        let one = "36 25 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n";
        assert_eq!(parse_mountinfo(&format!("{one}{one}")).len(), 1);
    }

    fn vol2(mp: &str, src: &str, fs: &str, usage: Option<Usage>) -> Volume {
        Volume {
            mount_point: mp.into(),
            source: src.into(),
            filesystem: fs.into(),
            usage,
            ..Default::default()
        }
    }

    #[test]
    fn capacity_usageless_first_and_overlay_dedupe() {
        let usage = |total: u64, free: u64, avail: u64| {
            Some(Usage {
                total_bytes: total,
                free_bytes: free,
                available_bytes: avail,
            })
        };
        let snap = DiskSnapshot {
            volumes: vec![
                // Usage-less first row must not poison the
                // measured row for the same source.
                vol2("/", "/dev/sda1", "ext4", None),
                vol2("/bind", "/dev/sda1", "ext4", usage(1000, 100, 100)),
                // Invalid usage (available > total) is skipped and
                // does not poison the later honest row.
                vol2("/bad", "/dev/sdb1", "xfs", usage(1000, 100, 2000)),
                vol2("/data", "/dev/sdb1", "xfs", usage(2000, 500, 500)),
                // Distinct overlays sharing source `overlay` each
                // count; a repeat of the same mount does not.
                vol2("/c1", "overlay", "overlay", usage(3000, 1000, 1000)),
                vol2("/c2", "overlay", "overlay", usage(4000, 1000, 1000)),
                vol2("/c1", "overlay", "overlay", usage(3000, 1000, 1000)),
            ],
            ..Default::default()
        };
        let s = capacity_summary(&snap);
        assert_eq!(s.volumes, 4, "{s:?}");
        assert_eq!(s.total_bytes, 1000 + 2000 + 3000 + 4000);
        let mix = filesystem_mix(&snap);
        let overlay = mix.iter().find(|(f, _, _)| f == "overlay").unwrap();
        assert_eq!((overlay.1, overlay.2), (2, 7000));
        let ext4 = mix.iter().find(|(f, _, _)| f == "ext4").unwrap();
        assert_eq!((ext4.1, ext4.2), (1, 1000));
    }
}

#[cfg(test)]
mod disk4_analytics_tests {
    use super::*;
    #[test]
    fn mountinfo_redaction_broad_keys_and_query() {
        let line = "36 25 0:32 / /mnt/share rw,relatime shared:1 - cifs //server/share?api_key=sekrit1 credentials=sekrit2,pwd=sekrit3,password:sekrit4,uid=1000\n";
        let _ = line;
        let v = parse_mountinfo(line);
        assert_eq!(v.len(), 1, "{v:?}");
        for secret in ["sekrit1", "sekrit2", "sekrit3", "sekrit4"] {
            assert!(!v[0].source.contains(secret), "{}", v[0].source);
            assert!(
                !v[0].super_options.contains(secret),
                "{}",
                v[0].super_options
            );
        }
        assert!(v[0].super_options.contains("uid=1000"));
    }
    #[test]
    fn diskstats_alias_partial_and_zero_identity_refused() {
        let text = "8 0 sda 1 0 2 0 3 0 4 0 0 5 6\n8 0 sdb 1 0 2 0 3 0 4 0 0 5 6\n8 16 sdc 1 0 2 0 3 0 4 0 0 5 6 7\n0 0 sdd 1 0 2 0 3 0 4 0 0 5 6\n";
        let v = parse_diskstats(text);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "sda");
        assert!(!DiskIo::default().is_whole_disk());
    }
    #[test]
    fn capacity_generic_sources_and_available_bound() {
        let mk = |mount: &str, total: u64, free: u64, avail: u64| Volume {
            source: "tmpfs".into(),
            mount_point: mount.into(),
            filesystem: "tmpfs".into(),
            options: String::new(),
            read_only: false,
            usage: Some(Usage {
                total_bytes: total,
                free_bytes: free,
                available_bytes: avail,
            }),
        };
        let snap = DiskSnapshot {
            volumes: vec![
                mk("/run/a", 1000, 500, 500),
                mk("/run/b", 2000, 1000, 1000),
                mk("/run/c", 1000, 100, 900),
            ],
            ..Default::default()
        };
        let s = capacity_summary(&snap);
        assert_eq!(s.volumes, 2);
        assert_eq!(s.total_bytes, 3000);
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    fn io(name: &str) -> DiskIo {
        DiskIo {
            name: name.into(),
            major: 8,
            minor: 0,
            reads: 100,
            sectors_read: 10_000,
            writes: 100,
            sectors_written: 10_000,
            io_ms: 1_000,
            weighted_io_ms: 1_000,
        }
    }

    #[test]
    fn whole_disk_multipath_and_floppy() {
        for whole in ["nvme0c0n1", "nvme12c3n2", "fd0", "fd1"] {
            assert!(io(whole).is_whole_disk(), "{whole}");
        }
        for part in ["nvme0c0n1p1", "nvme0c0", "nvme0cn1", "fd0p1"] {
            assert!(!io(part).is_whole_disk(), "{part}");
        }
    }

    #[test]
    fn counter_reset_zeroes_whole_interval() {
        let mut t = IoTracker::new();
        t.update(&[io("sda")], 1.0);
        // Reads regressed (reset) but sectors already exceed the
        // old baseline: no field may mint a cross-reset rate.
        let mut now = io("sda");
        now.reads = 5;
        now.sectors_read = 99_000;
        now.sectors_written = 99_000;
        now.io_ms = 1_500;
        t.update(&[now.clone()], 1.0);
        let r = t.rate_for("sda").unwrap();
        assert_eq!((r.read_bps, r.write_bps, r.busy_pct), (0.0, 0.0, 0.0));
        // Next interval diffs against the post-reset baseline.
        now.sectors_read += 2048;
        t.update(&[now], 1.0);
        assert_eq!(t.rate_for("sda").unwrap().read_bps, 1024.0 * 1024.0);
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    fn io(name: &str, minor: u32) -> DiskIo {
        DiskIo {
            name: name.into(),
            major: 8,
            minor,
            reads: 100,
            sectors_read: 10_000,
            writes: 100,
            sectors_written: 10_000,
            io_ms: 1_000,
            weighted_io_ms: 1_000,
        }
    }

    #[test]
    fn whole_disk_bare_and_generic_names_refused() {
        for whole in ["sda", "sdaa", "vda", "xvda", "hda", "dasda", "ubd0", "zd0"] {
            assert!(io(whole, 0).is_whole_disk(), "{whole}");
        }
        for not in [
            "sd", "vd", "xvd", "mapper", "control", "tty", "ubd0p1", "zd0p1", "sda1",
        ] {
            assert!(!io(not, 0).is_whole_disk(), "{not}");
        }
    }

    #[test]
    fn tracker_history_only_for_measured_intervals() {
        let mut t = IoTracker::new();
        t.update(&[io("sda", 0)], 1.0);
        assert_eq!(t.read_history.len(), 0);
        let mut now = io("sda", 0);
        now.sectors_read += 2048;
        t.update(&[now.clone()], 1.0);
        assert_eq!(t.read_history.len(), 1);
        // Empty sample, then reappearance: no idle points minted.
        t.update(&[], 1.0);
        t.update(&[now.clone()], 1.0);
        assert_eq!(t.read_history.len(), 1);
        // Identity change under the same name: no history point.
        let mut swapped = now.clone();
        swapped.minor = 16;
        swapped.sectors_read += 2048;
        t.update(&[swapped.clone()], 1.0);
        assert_eq!(t.read_history.len(), 1);
        // Counter reset: no history point.
        let mut reset = swapped.clone();
        reset.reads = 1;
        t.update(&[reset], 1.0);
        assert_eq!(t.read_history.len(), 1);
        // Absurd interval: rates zero, no history point.
        let mut t2 = IoTracker::new();
        t2.update(&[io("sda", 0)], 1.0);
        let mut now = io("sda", 0);
        now.sectors_read += 2048;
        t2.update(&[now], 1e30);
        assert_eq!(t2.total_read_bps(), 0.0);
        assert_eq!(t2.read_history.len(), 0);
        // Spoofed device name mints no rate row.
        let mut t3 = IoTracker::new();
        t3.update(&[io("sda\u{202e}", 0)], 1.0);
        assert!(t3.rates.is_empty());
        // Saturating sector counters reject the byte rate.
        let mut t4 = IoTracker::new();
        let mut big = io("sda", 0);
        big.sectors_read = u64::MAX / 512 + 1;
        t4.update(&[big.clone()], 1.0);
        big.sectors_read += 2048;
        t4.update(&[big], 1.0);
        assert_eq!(t4.rate_for("sda").unwrap().read_bps, 0.0);
    }

    #[test]
    fn checked_parsers_require_terminated_records() {
        let good = "8 0 sda 1 0 2 0 3 0 4 0 0 5 6\n";
        assert!(parse_diskstats_checked(good).1);
        assert!(!parse_diskstats_checked(good.trim_end()).1); // truncated tail
        assert!(!parse_diskstats_checked(&format!("{good}\n{good}")).1); // blank line
        assert!(!parse_diskstats_checked("\n").1);
        assert!(parse_diskstats_checked("").1);
        let mi = "36 25 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n";
        assert!(parse_mountinfo_checked(mi).1);
        assert!(!parse_mountinfo_checked(mi.trim_end()).1);
        assert!(!parse_mountinfo_checked(&format!("{mi}\n")).1);
    }

    #[test]
    fn ring_human_rate_and_sort_filter_honesty() {
        let mut r = RingBuffer::new(4);
        r.push(f64::NAN);
        r.push(-5.0);
        r.push(f64::INFINITY);
        assert!(r.is_empty());
        r.push(0.25);
        r.push(0.5);
        assert_eq!(r.scaled_pct(), vec![50.0, 100.0]);
        assert_eq!(human_rate(-1.0), "unknown");
        assert!(human_rate(1e308).len() < 24, "{}", human_rate(1e308));
        // Invalid usage sorts as unknown, not as huge free space.
        let mk = |mp: &str, total: u64, free: u64, avail: u64| Volume {
            mount_point: mp.into(),
            source: "/dev/sda1".into(),
            filesystem: "ext4".into(),
            usage: Some(Usage {
                total_bytes: total,
                free_bytes: free,
                available_bytes: avail,
            }),
            ..Default::default()
        };
        let bad = mk("/bad", 1000, 100, 999_999);
        let good = mk("/good", 1000, 500, 500);
        let mut v = vec![&bad, &good];
        sort_volumes(&mut v, VolumeSort::Free, true);
        assert_eq!(v[0].mount_point, "/good");
        // Oversized filter query matches nothing, allocates nothing huge.
        assert!(filter_volumes(&v, &"x".repeat(100_000)).is_empty());
        assert_eq!(filter_volumes(&v, "good").len(), 1);
    }
}
