//! Resource Monitor model: network / disk I/O / pressure sampling
//! (Linux `/proc`, Windows IP Helper + disk performance counters
//! and macOS NET_RT_IFLIST2 + IOKit block-storage statistics
//! via `platform::system_io`), fixed-capacity history ring
//! buffers, rate deltas, and sortable/filterable rows. Read-only:
//! this module never writes to `/proc` or signals anything.
//!
//! Honesty rule: a rate is `Option<f64>` end to end. `None` means
//! "not measured" — first sample for a device, a counter reset, an
//! unusable interval, or no counter source on this platform — and
//! the UI renders it as an explicit unavailable/sampling state,
//! never as `0 B/s`. A measured idle device is `Some(0.0)`. When
//! a source cannot be read (unreadable `/proc` file, a Windows
//! API failure, no sampler on this platform yet) the snapshot
//! says which, per source and with the reason, so one missing
//! source cannot zero the other.

use std::collections::{HashMap, VecDeque};

/// Fixed-capacity ring buffer: oldest samples fall off the front.
/// Backs every history graph so memory stays flat however long the
/// app runs (no unbounded Vec growth).
#[derive(Clone, Debug, PartialEq)]
pub struct RingBuffer {
    cap: usize,
    buf: VecDeque<f64>,
}

impl RingBuffer {
    pub fn new(cap: usize) -> Self {
        Self {
            // Bounded capacity: a hostile/huge cap must not
            // turn the ring into unbounded storage. Graphs
            // here use 60; 100k is generous headroom.
            cap: cap.clamp(1, 100_000),
            buf: VecDeque::new(),
        }
    }
    pub fn push(&mut self, v: f64) {
        if self.buf.len() == self.cap {
            self.buf.pop_front();
        }
        self.buf
            .push_back(if v.is_finite() { v.max(0.0) } else { 0.0 });
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn capacity(&self) -> usize {
        self.cap
    }
    pub fn last(&self) -> f64 {
        self.buf.back().copied().unwrap_or(0.0)
    }
    pub fn peak(&self) -> f64 {
        self.buf.iter().copied().fold(0.0, f64::max)
    }
    pub fn mean(&self) -> f64 {
        // Incremental mean: summing huge finite rates first
        // would overflow to infinity.
        let mut mean = 0.0f64;
        for (i, v) in self.buf.iter().enumerate() {
            mean += (v - mean) / (i + 1) as f64;
        }
        if mean.is_finite() {
            mean
        } else {
            0.0
        }
    }
    /// Oldest-first copy for graph drawing.
    pub fn values(&self) -> Vec<f64> {
        self.buf.iter().copied().collect()
    }
    /// Values scaled to 0..=100 against the peak (min scale avoids a
    /// flat-zero graph looking like a spike). For area graphs whose
    /// axis is a rate, not a percentage.
    pub fn scaled_pct(&self) -> Vec<f32> {
        let peak = self.peak().max(1.0);
        self.buf.iter().map(|v| (v / peak * 100.0) as f32).collect()
    }
}

impl Default for RingBuffer {
    fn default() -> Self {
        Self::new(60)
    }
}

// ---------- /proc/net/dev ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetDev {
    pub name: String,
    /// Loopback interface (Linux `lo`, Windows
    /// `IF_TYPE_SOFTWARE_LOOPBACK`): listed as a row, excluded
    /// from headline totals.
    pub loopback: bool,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_drops: u64,
}
impl NetDev {
    pub fn is_loopback(&self) -> bool {
        self.loopback || self.name == "lo"
    }
}

/// Parse `/proc/net/dev`. Header lines (containing `|`) are skipped;
/// a row whose first 16 counters do not all parse is dropped whole,
/// never repaired with invented zeros. Duplicate names keep the
/// first row (the kernel reports each interface once).
pub fn parse_net_dev(text: &str) -> Vec<NetDev> {
    let mut out: Vec<NetDev> = Vec::new();
    // HashSet dedup: scanning `out` per line is quadratic on a
    // hostile body (8192 lines x 1024 kept rows).
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for line in text.lines().take(8_192) {
        if out.len() >= 1_024 {
            break;
        }
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty()
            || name.chars().count() > crate::bounded::MAX_NAME_CHARS
            || name.contains('|')
            || name.contains(char::is_whitespace)
        {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().take(32).collect();
        if fields.len() < 16 {
            continue;
        }
        let mut f = [0u64; 16];
        let mut ok = true;
        for (slot, raw) in f.iter_mut().zip(&fields) {
            match raw.parse::<u64>() {
                Ok(v) => *slot = v,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok || !seen.insert(name.to_string()) {
            continue;
        }
        out.push(NetDev {
            name: name.to_string(),
            loopback: name == "lo",
            rx_bytes: f[0],
            rx_packets: f[1],
            rx_errors: f[2],
            rx_drops: f[3],
            tx_bytes: f[8],
            tx_packets: f[9],
            tx_errors: f[10],
            tx_drops: f[11],
        });
    }
    out
}

// ---------- /proc/diskstats ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiskStat {
    pub name: String,
    /// Whole physical device (not a partition / virtual layer):
    /// the rows headline totals sum. Set by the sampler (Linux
    /// name classification, Windows `PhysicalDriveN`).
    pub whole_disk: bool,
    pub reads: u64,
    pub sectors_read: u64,
    pub read_ms: u64,
    pub writes: u64,
    pub sectors_written: u64,
    pub write_ms: u64,
    pub io_in_progress: u64,
    /// Cumulative busy milliseconds. Linux: time with I/O in
    /// flight (`io_ms`). Windows: read + write service time,
    /// the basis of "% Disk Time" (can exceed wall time under
    /// queued parallelism; the percent is capped at 100).
    pub io_ms: u64,
    /// Exact cumulative byte totals when the source reports
    /// bytes directly (Windows `DISK_PERFORMANCE`); `None` on
    /// Linux, where bytes derive from 512-byte sectors.
    pub read_bytes_total: Option<u64>,
    pub write_bytes_total: Option<u64>,
}
impl DiskStat {
    pub fn read_bytes(&self) -> u64 {
        self.read_bytes_total
            .unwrap_or_else(|| self.sectors_read.saturating_mul(512))
    }
    pub fn write_bytes(&self) -> u64 {
        self.write_bytes_total
            .unwrap_or_else(|| self.sectors_written.saturating_mul(512))
    }
    /// Whole disks only (not partitions / loop / ram / device-mapper
    /// / RAID): the rows a Resource Monitor disk graph should sum to
    /// avoid double counting the same bytes at two layers.
    pub fn is_whole_disk(&self) -> bool {
        self.whole_disk || is_whole_disk_name(&self.name)
    }
}

/// Whole-device classification for `/proc/diskstats` names.
/// Partition suffixes differ per driver (`sda1`, `nvme0n1p1`,
/// `mmcblk0p1`, `pmem0p1`), and some digit-ending names are whole
/// devices (`sr0`, `nbd0`, `pmem0`); eMMC boot/RPMB areas and NVMe
/// controllers (`nvme0`, no namespace) are not data disks.
pub fn is_whole_disk_name(n: &str) -> bool {
    fn digits(s: &str) -> bool {
        !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
    }
    fn letters(s: &str) -> bool {
        !s.is_empty() && s.chars().all(|c| c.is_ascii_alphabetic())
    }
    // Virtual layers whose bytes also appear on an underlying disk.
    if n.starts_with("loop")
        || n.starts_with("ram")
        || n.starts_with("zram")
        || n.starts_with("dm-")
        || (n.starts_with("md") && digits(&n[2..]))
    {
        return false;
    }
    if let Some(rest) = n.strip_prefix("nvme") {
        // nvme<ctrl>n<ns> is a namespace; nvme<ctrl> alone and
        // nvme<ctrl>n<ns>p<part> are not summed.
        return match rest.split_once('n') {
            Some((ctrl, ns)) => digits(ctrl) && digits(ns),
            None => false,
        };
    }
    if let Some(rest) = n.strip_prefix("mmcblk") {
        return digits(rest);
    }
    for prefix in ["sr", "nbd", "pmem"] {
        if let Some(rest) = n.strip_prefix(prefix) {
            return digits(rest);
        }
    }
    for prefix in ["sd", "vd", "xvd", "hd"] {
        if let Some(rest) = n.strip_prefix(prefix) {
            return letters(rest);
        }
    }
    // Unknown driver: an alphabetic name (dasda) is a whole device;
    // a trailing digit or boot/rpmb suffix reads as a sub-device.
    letters(n)
}

/// Parse `/proc/diskstats` (major minor name + 11+ counters). Rows
/// with a non-numeric major/minor or any non-numeric counter among
/// the first 11 are dropped whole, never zero-filled. Duplicate
/// names keep the first row.
pub fn parse_diskstats(text: &str) -> Vec<DiskStat> {
    let mut out: Vec<DiskStat> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for line in text.lines().take(8_192) {
        if out.len() >= 1_024 {
            break;
        }
        let f: Vec<&str> = line.split_whitespace().take(32).collect();
        if f.len() < 14
            || f[2].chars().count() > crate::bounded::MAX_NAME_CHARS
            || f[0].parse::<u64>().is_err()
            || f[1].parse::<u64>().is_err()
            || seen.contains(f[2])
        {
            continue;
        }
        let mut c = [0u64; 11];
        let mut ok = true;
        for (slot, raw) in c.iter_mut().zip(&f[3..14]) {
            match raw.parse::<u64>() {
                Ok(v) => *slot = v,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        seen.insert(f[2].to_string());
        out.push(DiskStat {
            name: f[2].to_string(),
            whole_disk: is_whole_disk_name(f[2]),
            reads: c[0],
            sectors_read: c[2],
            read_ms: c[3],
            writes: c[4],
            sectors_written: c[6],
            write_ms: c[7],
            io_in_progress: c[8],
            io_ms: c[9],
            read_bytes_total: None,
            write_bytes_total: None,
        });
    }
    out
}

// ---------- /proc/pressure/* (PSI) ----------

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Pressure {
    pub some_avg10: f32,
    pub some_avg60: f32,
    pub full_avg10: f32,
    pub full_avg60: f32,
}
/// Parse one PSI file (`some avg10=.. avg60=.. avg300=.. total=..`).
/// `None` when no recognized `avg10`/`avg60` value parses — an
/// absent or garbled PSI file is unavailable, not 0% stall.
pub fn parse_pressure(text: &str) -> Option<Pressure> {
    let mut p = Pressure::default();
    let mut seen = false;
    for line in text.lines().take(64) {
        let mut it = line.split_whitespace().take(16);
        let kind = it.next().unwrap_or("");
        for tok in it {
            if let Some((k, v)) = tok.split_once('=') {
                let Ok(val) = v.parse::<f32>() else { continue };
                if !val.is_finite() || val < 0.0 {
                    continue;
                }
                let val = val.min(100.0);
                match (kind, k) {
                    ("some", "avg10") => p.some_avg10 = val,
                    ("some", "avg60") => p.some_avg60 = val,
                    ("full", "avg10") => p.full_avg10 = val,
                    ("full", "avg60") => p.full_avg60 = val,
                    _ => continue,
                }
                seen = true;
            }
        }
    }
    seen.then_some(p)
}

// ---------- /proc/<pid>/io ----------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcIo {
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub cancelled_write_bytes: u64,
}
pub fn parse_proc_io(text: &str) -> ProcIo {
    let mut io = ProcIo::default();
    for line in text.lines().take(64) {
        if let Some((k, v)) = line.split_once(':') {
            // A malformed value never overwrites a parsed one
            // with an invented zero.
            let Ok(n) = v.trim().parse::<u64>() else {
                continue;
            };
            match k.trim() {
                "read_bytes" => io.read_bytes = n,
                "write_bytes" => io.write_bytes = n,
                "cancelled_write_bytes" => io.cancelled_write_bytes = n,
                _ => {}
            }
        }
    }
    io
}

// ---------- snapshot + rates ----------

/// Where one counter family (network or disk) came from. Kept per
/// source: `/proc/net/dev` can be readable while `/proc/diskstats`
/// is not (containers, restricted procfs), and vice versa.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CounterSource {
    Available,
    /// No sampler exists for this platform yet (Linux, Windows
    /// and macOS have one).
    UnsupportedPlatform,
    /// The platform could report counters, but none were readable
    /// (missing/unreadable file, no parseable rows, or a Windows
    /// API failure). The snapshot's reason fields say why.
    #[default]
    Unreadable,
}
impl CounterSource {
    pub fn is_available(self) -> bool {
        self == CounterSource::Available
    }
    /// Short user-facing reason, e.g. for an empty panel.
    pub fn unavailable_label(self, what: &str) -> String {
        match self {
            CounterSource::Available => format!("{what} counters available"),
            CounterSource::UnsupportedPlatform => {
                format!("{what} counters are not available on this platform yet")
            }
            CounterSource::Unreadable => {
                format!("{what} counters could not be read on this system")
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResourceSnapshot {
    pub net: Vec<NetDev>,
    pub disks: Vec<DiskStat>,
    pub net_source: CounterSource,
    pub disk_source: CounterSource,
    /// Why the network source is unavailable, when it is
    /// (unreadable file / API error). Shown to the user instead
    /// of a bare "unavailable".
    pub net_reason: Option<String>,
    /// Same, for the disk source.
    pub disk_reason: Option<String>,
    /// `None` = PSI file absent/unreadable/garbled, not 0% stall.
    pub cpu_pressure: Option<Pressure>,
    pub mem_pressure: Option<Pressure>,
    pub io_pressure: Option<Pressure>,
    /// True when at least one of net/disk counters is available.
    pub available: bool,
}

pub fn sample_resources() -> ResourceSnapshot {
    #[cfg(target_os = "linux")]
    {
        fn read_rows<T>(
            path: &str,
            parse: fn(&str) -> Vec<T>,
        ) -> (Vec<T>, CounterSource, Option<String>) {
            match crate::bounded::read_capped_text(
                std::path::Path::new(path),
                crate::bounded::MAX_PROC_SYSTEM_BYTES,
            ) {
                Ok(text) => {
                    let rows = parse(&text);
                    if rows.is_empty() {
                        (
                            rows,
                            CounterSource::Unreadable,
                            Some(format!("no parseable rows in {path}")),
                        )
                    } else {
                        (rows, CounterSource::Available, None)
                    }
                }
                Err(e) => (
                    Vec::new(),
                    CounterSource::Unreadable,
                    Some(format!("{path}: {e}")),
                ),
            }
        }
        let (net, net_source, net_reason) = read_rows("/proc/net/dev", parse_net_dev);
        let (disks, disk_source, disk_reason) = read_rows("/proc/diskstats", parse_diskstats);
        let psi = |n: &str| {
            crate::bounded::read_capped_text(
                std::path::Path::new(&format!("/proc/pressure/{n}")),
                crate::bounded::MAX_PROC_ENTRY_BYTES,
            )
            .ok()
            .and_then(|s| parse_pressure(&s))
        };
        ResourceSnapshot {
            available: net_source.is_available() || disk_source.is_available(),
            net,
            disks,
            net_source,
            disk_source,
            net_reason,
            disk_reason,
            cpu_pressure: psi("cpu"),
            mem_pressure: psi("memory"),
            io_pressure: psi("io"),
        }
    }
    #[cfg(windows)]
    {
        windows_resource_snapshot(
            platform::system_io::sample_windows_network(),
            platform::system_io::sample_windows_disks(),
        )
    }
    #[cfg(target_os = "macos")]
    {
        macos_resource_snapshot(
            platform::system_io::sample_macos_network(),
            platform::system_io::sample_macos_disks(),
        )
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        // No counter sampler on this platform yet. Say so per
        // source; invent nothing.
        ResourceSnapshot {
            net_source: CounterSource::UnsupportedPlatform,
            disk_source: CounterSource::UnsupportedPlatform,
            ..Default::default()
        }
    }
}

/// Convert Windows counter samples into the cross-platform
/// model. Pure and compiled everywhere, so the mapping is
/// unit-tested on Linux with synthetic samples; only filling
/// the samples needs Windows (`platform::system_io`). Each
/// source converts independently: a `GetIfTable2` failure does
/// not zero the disks and vice versa, and an empty-but-OK
/// sample (no connected interfaces, no physical drives) is
/// unavailable with that reason, never an "available" source
/// with no rows. Windows has no PSI, so pressure stays `None`.
pub fn windows_resource_snapshot(
    net: Result<Vec<platform::system_io::WindowsNetInterface>, String>,
    disks: Result<Vec<platform::system_io::WindowsDiskCounters>, String>,
) -> ResourceSnapshot {
    let (net, net_source, net_reason) = match net {
        Ok(rows) if !rows.is_empty() => (
            rows.into_iter()
                .take(1_024)
                .map(|i| NetDev {
                    name: crate::bounded::truncate_chars(&i.name, crate::bounded::MAX_NAME_CHARS),
                    loopback: i.loopback,
                    rx_bytes: i.rx_bytes,
                    rx_packets: i.rx_packets,
                    rx_errors: i.rx_errors,
                    rx_drops: i.rx_drops,
                    tx_bytes: i.tx_bytes,
                    tx_packets: i.tx_packets,
                    tx_errors: i.tx_errors,
                    tx_drops: i.tx_drops,
                })
                .collect(),
            CounterSource::Available,
            None,
        ),
        Ok(_) => (
            Vec::new(),
            CounterSource::Unreadable,
            Some("GetIfTable2 reported no connected interfaces".to_string()),
        ),
        Err(e) => (
            Vec::new(),
            CounterSource::Unreadable,
            Some(crate::bounded::truncate_chars(&e, 512)),
        ),
    };
    let (disks, disk_source, disk_reason) = match disks {
        Ok(rows) if !rows.is_empty() => (
            rows.into_iter()
                .take(1_024)
                .map(|d| DiskStat {
                    name: crate::bounded::truncate_chars(&d.name, crate::bounded::MAX_NAME_CHARS),
                    whole_disk: true,
                    reads: d.read_count,
                    // Floor sectors for sector-based consumers;
                    // read_bytes() prefers the exact totals.
                    sectors_read: d.read_bytes / 512,
                    read_ms: d.read_ms(),
                    writes: d.write_count,
                    sectors_written: d.write_bytes / 512,
                    write_ms: d.write_ms(),
                    io_in_progress: d.queue_depth,
                    io_ms: d.busy_ms(),
                    read_bytes_total: Some(d.read_bytes),
                    write_bytes_total: Some(d.write_bytes),
                })
                .collect(),
            CounterSource::Available,
            None,
        ),
        Ok(_) => (
            Vec::new(),
            CounterSource::Unreadable,
            Some("no physical drives reported counters".to_string()),
        ),
        Err(e) => (
            Vec::new(),
            CounterSource::Unreadable,
            Some(crate::bounded::truncate_chars(&e, 512)),
        ),
    };
    ResourceSnapshot {
        available: net_source.is_available() || disk_source.is_available(),
        net,
        disks,
        net_source,
        disk_source,
        net_reason,
        disk_reason,
        ..Default::default()
    }
}

/// Convert macOS counter samples into the cross-platform
/// model. Pure and compiled everywhere, like
/// [`windows_resource_snapshot`]: each source converts
/// independently, and an empty-but-OK sample is unavailable
/// with a reason, never an "available" source with no rows.
/// macOS has no PSI and IOKit reports no queue depth, so
/// pressure stays `None` and `io_in_progress` stays 0
/// (unreported, not a measured idle queue).
pub fn macos_resource_snapshot(
    net: Result<Vec<platform::system_io::MacNetInterface>, String>,
    disks: Result<Vec<platform::system_io::MacDiskCounters>, String>,
) -> ResourceSnapshot {
    let (net, net_source, net_reason) = match net {
        Ok(rows) if !rows.is_empty() => (
            rows.into_iter()
                .take(1_024)
                .map(|i| NetDev {
                    name: crate::bounded::truncate_chars(&i.name, crate::bounded::MAX_NAME_CHARS),
                    loopback: i.loopback,
                    rx_bytes: i.rx_bytes,
                    rx_packets: i.rx_packets,
                    rx_errors: i.rx_errors,
                    rx_drops: i.rx_drops,
                    tx_bytes: i.tx_bytes,
                    tx_packets: i.tx_packets,
                    tx_errors: i.tx_errors,
                    tx_drops: i.tx_drops,
                })
                .collect(),
            CounterSource::Available,
            None,
        ),
        Ok(_) => (
            Vec::new(),
            CounterSource::Unreadable,
            Some("NET_RT_IFLIST2 reported no up interfaces".to_string()),
        ),
        Err(e) => (
            Vec::new(),
            CounterSource::Unreadable,
            Some(crate::bounded::truncate_chars(&e, 512)),
        ),
    };
    let (disks, disk_source, disk_reason) = match disks {
        Ok(rows) if !rows.is_empty() => (
            rows.into_iter()
                .take(1_024)
                .map(|d| DiskStat {
                    name: crate::bounded::truncate_chars(&d.name, crate::bounded::MAX_NAME_CHARS),
                    whole_disk: true,
                    reads: d.read_count,
                    sectors_read: d.read_bytes / 512,
                    read_ms: d.read_ms(),
                    writes: d.write_count,
                    sectors_written: d.write_bytes / 512,
                    write_ms: d.write_ms(),
                    io_in_progress: 0,
                    io_ms: d.busy_ms(),
                    read_bytes_total: Some(d.read_bytes),
                    write_bytes_total: Some(d.write_bytes),
                })
                .collect(),
            CounterSource::Available,
            None,
        ),
        Ok(_) => (
            Vec::new(),
            CounterSource::Unreadable,
            Some("no IOBlockStorageDriver reported Statistics".to_string()),
        ),
        Err(e) => (
            Vec::new(),
            CounterSource::Unreadable,
            Some(crate::bounded::truncate_chars(&e, 512)),
        ),
    };
    ResourceSnapshot {
        available: net_source.is_available() || disk_source.is_available(),
        net,
        disks,
        net_source,
        disk_source,
        net_reason,
        disk_reason,
        ..Default::default()
    }
}

/// Per-interface counters plus measured rates. A rate is `None`
/// until the interface has been seen in two samples (and after a
/// counter reset); the cumulative counters are always the real
/// kernel totals from the latest sample.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NetRate {
    pub name: String,
    pub loopback: bool,
    pub rx_bps: Option<f64>,
    pub tx_bps: Option<f64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub errors: u64,
}
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DiskRate {
    pub name: String,
    pub whole_disk: bool,
    pub read_bps: Option<f64>,
    pub write_bps: Option<f64>,
    pub reads_per_sec: Option<f64>,
    pub writes_per_sec: Option<f64>,
    /// % of wall time the device had I/O in flight (io_ms delta).
    pub busy_pct: Option<f32>,
    /// Cumulative kernel totals from the latest sample.
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub io_in_progress: u64,
}

/// Bytes (or operations) per second between two cumulative
/// counters. `None` — not zero — when the interval is unusable
/// (non-finite, non-positive, or too short to measure against
/// counter granularity) or the counter went backwards (interface
/// bounce / device reset / wrap): the next sample re-primes.
fn rate(now: u64, prev: u64, dt: f64) -> Option<f64> {
    if !dt.is_finite() || dt < 0.05 || now < prev {
        None
    } else {
        Some((now - prev) as f64 / dt)
    }
}

/// Stateful rate tracker with history ring buffers for the graphs.
/// Totals exclude loopback (net) and partitions/virtual layers
/// (disk) so the headline numbers match what a user means by
/// "network/disk". A total is `None` while any eligible device is
/// still unmeasured (first sighting, reset) or when no eligible
/// device exists — summing only the measured subset would
/// understate the total and read as a real number.
#[derive(Clone, Debug)]
pub struct ResourceTracker {
    prev_net: HashMap<String, NetDev>,
    prev_disks: HashMap<String, DiskStat>,
    pub net_rates: Vec<NetRate>,
    pub disk_rates: Vec<DiskRate>,
    pub rx_history: RingBuffer,
    pub tx_history: RingBuffer,
    pub read_history: RingBuffer,
    pub write_history: RingBuffer,
    pub cpu_pressure_history: RingBuffer,
    pub net_source: CounterSource,
    pub disk_source: CounterSource,
    /// Unavailable reasons from the latest snapshot, for display.
    pub net_reason: Option<String>,
    pub disk_reason: Option<String>,
    pub available: bool,
}
impl Default for ResourceTracker {
    fn default() -> Self {
        Self {
            prev_net: HashMap::new(),
            prev_disks: HashMap::new(),
            net_rates: Vec::new(),
            disk_rates: Vec::new(),
            rx_history: RingBuffer::new(60),
            tx_history: RingBuffer::new(60),
            read_history: RingBuffer::new(60),
            write_history: RingBuffer::new(60),
            cpu_pressure_history: RingBuffer::new(60),
            net_source: CounterSource::Unreadable,
            disk_source: CounterSource::Unreadable,
            net_reason: None,
            disk_reason: None,
            available: false,
        }
    }
}
impl ResourceTracker {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn update(&mut self, snap: &ResourceSnapshot, dt_secs: f32) {
        let dt = dt_secs as f64;
        // Bounded rows/names even for an injected snapshot:
        // samplers cap at 1024, the tracker does not trust it.
        // Excess is reported in the reason fields, not hidden.
        let net_truncated = snap.net.len() > 1_024;
        let disk_truncated = snap.disks.len() > 1_024;
        let net_rows: Vec<NetDev> = snap
            .net
            .iter()
            .take(1_024)
            .map(|n| NetDev {
                name: crate::bounded::truncate_chars(&n.name, crate::bounded::MAX_NAME_CHARS),
                ..n.clone()
            })
            .collect();
        let disk_rows: Vec<DiskStat> = snap
            .disks
            .iter()
            .take(1_024)
            .map(|d| DiskStat {
                name: crate::bounded::truncate_chars(&d.name, crate::bounded::MAX_NAME_CHARS),
                ..d.clone()
            })
            .collect();
        let bounded_snap = ResourceSnapshot {
            net: net_rows,
            disks: disk_rows,
            net_source: snap.net_source,
            disk_source: snap.disk_source,
            net_reason: snap.net_reason.clone(),
            disk_reason: snap.disk_reason.clone(),
            cpu_pressure: snap.cpu_pressure,
            mem_pressure: snap.mem_pressure,
            io_pressure: snap.io_pressure,
            available: snap.available,
        };
        let snap = &bounded_snap;
        // Rows present means the source worked, whatever a
        // hand-built snapshot claimed; no rows keeps its reason.
        self.net_source = if snap.net.is_empty() {
            snap.net_source
        } else {
            CounterSource::Available
        };
        self.disk_source = if snap.disks.is_empty() {
            snap.disk_source
        } else {
            CounterSource::Available
        };
        self.net_reason = if net_truncated {
            Some("interface list truncated at 1024 rows".into())
        } else if self.net_source.is_available() {
            None
        } else {
            snap.net_reason
                .as_deref()
                .map(|r| crate::bounded::truncate_chars(r, 512))
        };
        self.disk_reason = if disk_truncated {
            Some("disk list truncated at 1024 rows".into())
        } else if self.disk_source.is_available() {
            None
        } else {
            snap.disk_reason
                .as_deref()
                .map(|r| crate::bounded::truncate_chars(r, 512))
        };
        self.available = self.net_source.is_available() || self.disk_source.is_available();
        self.net_rates = snap
            .net
            .iter()
            .map(|n| {
                let p = self.prev_net.get(&n.name);
                NetRate {
                    name: n.name.clone(),
                    loopback: n.is_loopback(),
                    rx_bps: p.and_then(|p| rate(n.rx_bytes, p.rx_bytes, dt)),
                    tx_bps: p.and_then(|p| rate(n.tx_bytes, p.tx_bytes, dt)),
                    rx_bytes: n.rx_bytes,
                    tx_bytes: n.tx_bytes,
                    rx_packets: n.rx_packets,
                    tx_packets: n.tx_packets,
                    errors: n
                        .rx_errors
                        .saturating_add(n.tx_errors)
                        .saturating_add(n.rx_drops)
                        .saturating_add(n.tx_drops),
                }
            })
            .collect();
        self.disk_rates = snap
            .disks
            .iter()
            .map(|d| {
                let p = self.prev_disks.get(&d.name);
                DiskRate {
                    name: d.name.clone(),
                    whole_disk: d.is_whole_disk(),
                    read_bps: p.and_then(|p| rate(d.read_bytes(), p.read_bytes(), dt)),
                    write_bps: p.and_then(|p| rate(d.write_bytes(), p.write_bytes(), dt)),
                    reads_per_sec: p.and_then(|p| rate(d.reads, p.reads, dt)),
                    writes_per_sec: p.and_then(|p| rate(d.writes, p.writes, dt)),
                    busy_pct: p
                        .and_then(|p| rate(d.io_ms, p.io_ms, dt))
                        .map(|r| (r / 10.0).min(100.0) as f32),
                    read_bytes: d.read_bytes(),
                    write_bytes: d.write_bytes(),
                    io_in_progress: d.io_in_progress,
                }
            })
            .collect();
        // History records measured totals only; an unmeasured
        // interval leaves a gap in time, not a fake zero sample.
        if let Some(v) = self.total_rx_bps() {
            self.rx_history.push(v);
        }
        if let Some(v) = self.total_tx_bps() {
            self.tx_history.push(v);
        }
        if let Some(v) = self.total_read_bps() {
            self.read_history.push(v);
        }
        if let Some(v) = self.total_write_bps() {
            self.write_history.push(v);
        }
        if let Some(psi) = snap.cpu_pressure {
            self.cpu_pressure_history.push(psi.some_avg10 as f64);
        }
        self.prev_net = snap
            .net
            .iter()
            .map(|n| (n.name.clone(), n.clone()))
            .collect();
        self.prev_disks = snap
            .disks
            .iter()
            .map(|d| (d.name.clone(), d.clone()))
            .collect();
    }

    fn net_total(&self, pick: fn(&NetRate) -> Option<f64>) -> Option<f64> {
        if !self.net_source.is_available() {
            return None;
        }
        let mut sum = 0.0;
        let mut eligible = 0usize;
        for r in self.net_rates.iter().filter(|r| !r.loopback) {
            eligible += 1;
            sum += pick(r)?;
        }
        (eligible > 0).then_some(sum)
    }
    fn disk_total(&self, pick: fn(&DiskRate) -> Option<f64>) -> Option<f64> {
        if !self.disk_source.is_available() {
            return None;
        }
        let mut sum = 0.0;
        let mut eligible = 0usize;
        for r in self.disk_rates.iter().filter(|r| r.whole_disk) {
            eligible += 1;
            sum += pick(r)?;
        }
        (eligible > 0).then_some(sum)
    }
    pub fn total_rx_bps(&self) -> Option<f64> {
        self.net_total(|r| r.rx_bps)
    }
    pub fn total_tx_bps(&self) -> Option<f64> {
        self.net_total(|r| r.tx_bps)
    }
    pub fn total_read_bps(&self) -> Option<f64> {
        self.disk_total(|r| r.read_bps)
    }
    pub fn total_write_bps(&self) -> Option<f64> {
        self.disk_total(|r| r.write_bps)
    }

    /// One-line headline for the tab strip / `--once`: measured
    /// rates, an explicit sampling state while counters prime, or
    /// the unavailable reason per source. Never a fake `0 B/s`.
    pub fn summary_label(&self) -> String {
        fn with_reason(base: &str, reason: &Option<String>) -> String {
            match reason {
                Some(r) => format!("{base} ({r})"),
                None => base.to_string(),
            }
        }
        let net = if !self.net_source.is_available() {
            match self.net_source {
                CounterSource::UnsupportedPlatform => {
                    "net counters unavailable on this platform".to_string()
                }
                _ => with_reason("net counters unreadable", &self.net_reason),
            }
        } else if !self.net_rates.is_empty() && self.net_rates.iter().all(|r| r.loopback) {
            // Rows exist but every one is loopback: there is no
            // external total to measure, which is not "sampling".
            "net loopback only (no external interface)".to_string()
        } else if self.total_rx_bps().is_none() && self.total_tx_bps().is_none() {
            "net sampling\u{2026}".to_string()
        } else {
            format!(
                "net down {} \u{b7} up {}",
                rate_label(self.total_rx_bps()),
                rate_label(self.total_tx_bps())
            )
        };
        let disk = if !self.disk_source.is_available() {
            match self.disk_source {
                CounterSource::UnsupportedPlatform => {
                    "disk counters unavailable on this platform".to_string()
                }
                _ => with_reason("disk counters unreadable", &self.disk_reason),
            }
        } else if !self.disk_rates.is_empty() && self.disk_rates.iter().all(|r| !r.whole_disk) {
            "disk: no whole-device counters".to_string()
        } else if self.total_read_bps().is_none() && self.total_write_bps().is_none() {
            "disk sampling\u{2026}".to_string()
        } else {
            format!(
                "disk read {} \u{b7} write {}",
                rate_label(self.total_read_bps()),
                rate_label(self.total_write_bps())
            )
        };
        format!("{net} \u{b7} {disk}")
    }
}

/// Sort net rows busiest-first; unmeasured rows sort below a
/// measured idle (0 B/s) row. Filter by substring (search box).
fn opt_sum(a: Option<f64>, b: Option<f64>) -> f64 {
    match (a, b) {
        (None, None) => -1.0,
        (x, y) => x.unwrap_or(0.0) + y.unwrap_or(0.0),
    }
}
pub fn sort_net_rates(rows: &mut [NetRate]) {
    // Busiest first; ties put real interfaces before loopback and
    // larger cumulative totals first, so an idle machine still
    // lists its actual NICs at the top.
    rows.sort_by(|a, b| {
        opt_sum(b.rx_bps, b.tx_bps)
            .partial_cmp(&opt_sum(a.rx_bps, a.tx_bps))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| (a.loopback || a.name == "lo").cmp(&(b.loopback || b.name == "lo")))
            .then_with(|| {
                b.rx_bytes
                    .saturating_add(b.tx_bytes)
                    .cmp(&a.rx_bytes.saturating_add(a.tx_bytes))
            })
            .then_with(|| a.name.cmp(&b.name))
    });
}
pub fn sort_disk_rates(rows: &mut [DiskRate]) {
    // Busiest first; ties put whole devices before partitions /
    // virtual layers and larger cumulative totals first, so idle
    // loop/dm rows cannot bury the real disks out of the list.
    rows.sort_by(|a, b| {
        opt_sum(b.read_bps, b.write_bps)
            .partial_cmp(&opt_sum(a.read_bps, a.write_bps))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                (b.whole_disk || is_whole_disk_name(&b.name))
                    .cmp(&(a.whole_disk || is_whole_disk_name(&a.name)))
            })
            .then_with(|| {
                b.read_bytes
                    .saturating_add(b.write_bytes)
                    .cmp(&a.read_bytes.saturating_add(a.write_bytes))
            })
            .then_with(|| a.name.cmp(&b.name))
    });
}
pub fn filter_net<'a>(rows: &'a [NetRate], q: &str) -> Vec<&'a NetRate> {
    let q = crate::bounded::truncate_chars(q.trim(), 256).to_lowercase();
    rows.iter()
        .filter(|r| {
            q.is_empty()
                || crate::bounded::truncate_chars(&r.name, 8_192)
                    .to_lowercase()
                    .contains(&q)
        })
        .collect()
}
pub fn filter_disks<'a>(rows: &'a [DiskRate], q: &str) -> Vec<&'a DiskRate> {
    let q = crate::bounded::truncate_chars(q.trim(), 256).to_lowercase();
    rows.iter()
        .filter(|r| {
            q.is_empty()
                || crate::bounded::truncate_chars(&r.name, 8_192)
                    .to_lowercase()
                    .contains(&q)
        })
        .collect()
}

fn human_scaled<const N: usize>(v: f64, units: [&str; N]) -> String {
    let mut v = if v.is_finite() { v.max(0.0) } else { 0.0 };
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 || v >= 100.0 {
        format!("{v:.0} {}", units[i])
    } else {
        format!("{v:.1} {}", units[i])
    }
}

/// "1.2 MB/s" style rate; B/KB/MB/GB per second, 1024-based.
pub fn human_rate(bps: f64) -> String {
    human_scaled(bps, ["B/s", "KB/s", "MB/s", "GB/s", "TB/s", "PB/s", "EB/s"])
}

/// Display a possibly-unmeasured rate: measured values format
/// normally (including a real `0 B/s`); `None` is an em dash,
/// never a zero.
pub fn rate_label(bps: Option<f64>) -> String {
    bps.map(human_rate)
        .unwrap_or_else(|| "\u{2014}".to_string())
}

/// Group process rows by name (Windows 11 "Apps" style rollup):
/// (name, count, total cpu%, total rss_kb), busiest first.
pub fn group_by_name(rows: &[crate::ProcRow]) -> Vec<(String, usize, f32, u64)> {
    let mut map: HashMap<String, (usize, f32, u64)> = HashMap::new();
    for r in rows {
        let e = map
            .entry(crate::bounded::truncate_chars(
                &r.proc.name,
                crate::bounded::MAX_NAME_CHARS,
            ))
            .or_default();
        e.0 += 1;
        if r.cpu_pct.is_finite() {
            e.1 = (e.1 + r.cpu_pct.clamp(0.0, 100_000.0)).min(1_000_000.0);
        }
        e.2 = e.2.saturating_add(r.proc.rss_kb);
    }
    let mut out: Vec<_> = map
        .into_iter()
        .map(|(n, (c, cpu, rss))| (n, c, cpu, rss))
        .collect();
    out.sort_by(|a, b| {
        b.2.partial_cmp(&a.2)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.0.cmp(&b.0))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const NET: &str = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo: 1000000    5000    0    0    0     0          0         0  1000000    5000    0    0    0     0       0          0\n  eth0: 5000000   20000    2    1    0     0          0         0  2000000   10000    3    0    0    0       0          0\nbad line without colon\n wlan0: 1 2 3\n";
    const DISK: &str = "   8       0 sda 1000 0 80000 500 2000 0 160000 900 0 1200 1400\n   8       1 sda1 900 0 70000 400 1800 0 150000 800 0 1000 1200\n 259       0 nvme0n1 5000 0 400000 2000 6000 0 480000 3000 2 4000 5000\n 259       1 nvme0n1p1 100 0 8000 50 100 0 8000 60 0 100 110\n   7       0 loop0 10 0 80 1 0 0 0 0 0 1 1\n";
    fn snap() -> ResourceSnapshot {
        ResourceSnapshot {
            net: parse_net_dev(NET),
            disks: parse_diskstats(DISK),
            available: true,
            ..Default::default()
        }
    }
    #[test]
    fn leap5_ring_tracker_and_group_saturate_and_cap() {
        let mut ring = RingBuffer::new(usize::MAX);
        assert_eq!(ring.capacity(), 100_000);
        ring.push(1e308);
        ring.push(1e308);
        assert!(ring.mean().is_finite());
        // Malformed io value does not zero a parsed one.
        let io = parse_proc_io("read_bytes: 10\nread_bytes: junk\nwrite_bytes: 5\n");
        assert_eq!((io.read_bytes, io.write_bytes), (10, 5));
        // Tracker caps injected rows and says so.
        let snap = ResourceSnapshot {
            net: (0..2000)
                .map(|i| NetDev {
                    name: format!("eth{i}"),
                    ..Default::default()
                })
                .collect(),
            net_source: CounterSource::Available,
            available: true,
            ..Default::default()
        };
        let mut tracker = ResourceTracker::new();
        tracker.update(&snap, 1.0);
        assert_eq!(tracker.net_rates.len(), 1024);
        assert!(tracker.net_reason.as_deref().unwrap().contains("truncated"));
    }

    #[test]
    fn net_dev_parses_and_skips_headers() {
        let v = parse_net_dev(NET);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].name, "eth0");
        assert_eq!(
            (v[1].rx_bytes, v[1].tx_bytes, v[1].rx_errors),
            (5_000_000, 2_000_000, 2)
        );
        assert!(v[0].is_loopback());
    }
    #[test]
    fn malformed_rows_drop_whole_never_zero_filled() {
        // One non-numeric counter poisons the row, not just that field.
        let net = " eth0: 100 1 0 0 0 0 0 0 50 1 0 0 0 0 0 0\n\
                   eth1: x 1 0 0 0 0 0 0 50 1 0 0 0 0 0 0\n\
                   eth0: 999 1 0 0 0 0 0 0 50 1 0 0 0 0 0 0\n";
        let v = parse_net_dev(net);
        assert_eq!(v.len(), 1, "bad + duplicate rows dropped");
        assert_eq!(v[0].rx_bytes, 100);
        let disk = "8 0 sda 1 0 8 1 1 0 8 1 0 1 1\n\
                    8 16 sdb 1 0 x 1 1 0 8 1 0 1 1\n\
                    x 32 sdc 1 0 8 1 1 0 8 1 0 1 1\n";
        let v = parse_diskstats(disk);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].name, "sda");
    }
    #[test]
    fn diskstats_parses_sectors_to_bytes() {
        let v = parse_diskstats(DISK);
        assert_eq!(v.len(), 5);
        assert_eq!(v[0].read_bytes(), 80_000 * 512);
        assert_eq!(v[2].io_in_progress, 2);
    }
    #[test]
    fn whole_disk_classification() {
        let v = parse_diskstats(DISK);
        let whole: Vec<&str> = v
            .iter()
            .filter(|d| d.is_whole_disk())
            .map(|d| d.name.as_str())
            .collect();
        assert_eq!(whole, ["sda", "nvme0n1"]);
        for (name, whole) in [
            ("nvme0", false), // controller, no namespace
            ("nvme0n1", true),
            ("nvme0n1p2", false),
            ("mmcblk0", true),
            ("mmcblk0p1", false),
            ("mmcblk0boot0", false),
            ("mmcblk0rpmb", false),
            ("sda", true),
            ("sda1", false),
            ("vda", true),
            ("vda1", false),
            ("xvda", true),
            ("sr0", true),
            ("nbd0", true),
            ("nbd0p1", false),
            ("pmem0", true),
            ("pmem0p1", false),
            ("md0", false), // RAID layer double-counts members
            ("dm-0", false),
            ("zram0", false),
            ("loop0", false),
        ] {
            assert_eq!(is_whole_disk_name(name), whole, "{name}");
        }
    }
    #[test]
    fn pressure_parses_some_and_full() {
        let p = parse_pressure("some avg10=1.50 avg60=0.75 avg300=0.10 total=123\nfull avg10=0.25 avg60=0.10 avg300=0.00 total=45\n").unwrap();
        assert_eq!((p.some_avg10, p.full_avg10), (1.5, 0.25));
        // Absent/garbled PSI is unavailable, never 0% stall.
        assert_eq!(parse_pressure(""), None);
        assert_eq!(parse_pressure("some avg10=x total=1\n"), None);
        assert_eq!(parse_pressure("garbage\n"), None);
    }
    #[test]
    fn proc_io_parses() {
        let io = parse_proc_io(
            "rchar: 9\nread_bytes: 4096\nwrite_bytes: 8192\ncancelled_write_bytes: 512\n",
        );
        assert_eq!((io.read_bytes, io.write_bytes), (4096, 8192));
    }
    #[test]
    fn ring_buffer_caps_and_scales() {
        let mut r = RingBuffer::new(3);
        for v in [1.0, 2.0, 3.0, 4.0] {
            r.push(v);
        }
        assert_eq!(r.values(), [2.0, 3.0, 4.0]);
        assert_eq!(r.peak(), 4.0);
        assert_eq!(r.scaled_pct(), [50.0, 75.0, 100.0]);
        r.push(f64::NAN);
        assert_eq!(r.last(), 0.0);
    }
    #[test]
    fn first_sample_is_sampling_not_zero() {
        let mut t = ResourceTracker::new();
        t.update(&snap(), 1.0);
        assert_eq!(t.total_rx_bps(), None);
        assert_eq!(t.total_read_bps(), None);
        assert!(t.net_rates.iter().all(|r| r.rx_bps.is_none()));
        assert_eq!(t.rx_history.len(), 0, "no fake zero in history");
        assert_eq!(
            t.summary_label(),
            "net sampling\u{2026} \u{b7} disk sampling\u{2026}"
        );
        // Cumulative counters are real from the first sample.
        assert_eq!(t.net_rates[1].rx_bytes, 5_000_000);
        assert_eq!(t.disk_rates[0].read_bytes, 80_000 * 512);
    }
    #[test]
    fn tracker_rates_exclude_loopback_and_partitions() {
        let mut t = ResourceTracker::new();
        let s1 = snap();
        t.update(&s1, 1.0);
        let mut s2 = s1.clone();
        s2.net[0].rx_bytes += 10_000_000; // lo: must not count
        s2.net[1].rx_bytes += 2_000_000;
        s2.net[1].tx_bytes += 1_000_000;
        s2.disks[0].sectors_read += 2048; // sda +1 MiB
        s2.disks[1].sectors_read += 999_999; // sda1 partition: must not count
        s2.disks[2].sectors_written += 4096; // nvme +2 MiB written
        t.update(&s2, 2.0);
        assert_eq!(t.total_rx_bps(), Some(1_000_000.0));
        assert_eq!(t.total_tx_bps(), Some(500_000.0));
        assert_eq!(t.total_read_bps(), Some(512.0 * 1024.0));
        assert_eq!(t.total_write_bps(), Some(1024.0 * 1024.0));
        assert_eq!(t.rx_history.len(), 1);
        assert!(t.summary_label().contains("net down"));
    }
    #[test]
    fn measured_idle_is_some_zero() {
        let mut t = ResourceTracker::new();
        let s = snap();
        t.update(&s, 1.0);
        t.update(&s, 1.0); // identical counters: genuinely idle
        assert_eq!(t.total_rx_bps(), Some(0.0));
        assert_eq!(rate_label(t.total_rx_bps()), "0 B/s");
    }
    #[test]
    fn counter_reset_is_unmeasured_not_zero_or_spike() {
        let mut t = ResourceTracker::new();
        let s1 = snap();
        t.update(&s1, 1.0);
        let mut s2 = s1.clone();
        s2.net[1].rx_bytes = 10; // reset; tx keeps counting
        s2.net[1].tx_bytes += 1000;
        t.update(&s2, 1.0);
        assert_eq!(t.total_rx_bps(), None);
        assert_eq!(t.total_tx_bps(), Some(1000.0));
        // Next interval re-primes from the reset value.
        let mut s3 = s2.clone();
        s3.net[1].rx_bytes += 2000;
        t.update(&s3, 1.0);
        assert_eq!(t.total_rx_bps(), Some(2000.0));
    }
    #[test]
    fn new_device_makes_total_unmeasured_for_one_interval() {
        let mut t = ResourceTracker::new();
        let s1 = snap();
        t.update(&s1, 1.0);
        t.update(&s1, 1.0);
        assert_eq!(t.total_rx_bps(), Some(0.0));
        let mut s2 = s1.clone();
        s2.net.push(NetDev {
            name: "wlan0".into(),
            rx_bytes: 50_000,
            ..Default::default()
        });
        t.update(&s2, 1.0);
        assert_eq!(t.total_rx_bps(), None, "partial sum would understate");
        t.update(&s2, 1.0);
        assert_eq!(t.total_rx_bps(), Some(0.0));
    }
    #[test]
    fn loopback_only_and_partition_only_have_no_total() {
        let mut t = ResourceTracker::new();
        let s = ResourceSnapshot {
            net: vec![NetDev {
                name: "lo".into(),
                rx_bytes: 100,
                ..Default::default()
            }],
            disks: parse_diskstats(
                "8 1 sda1 1 0 8 1 1 0 8 1 0 1 1\n7 0 loop0 1 0 8 1 0 0 0 0 0 1 1\n",
            ),
            available: true,
            ..Default::default()
        };
        t.update(&s, 1.0);
        t.update(&s, 1.0);
        assert_eq!(t.total_rx_bps(), None);
        assert_eq!(t.total_read_bps(), None);
        // Available rows but nothing eligible is its own state,
        // not an eternal "sampling…".
        assert_eq!(
            t.summary_label(),
            "net loopback only (no external interface) \u{b7} disk: no whole-device counters"
        );
    }
    #[test]
    fn unavailable_sources_are_explicit_per_source() {
        // Unsupported platform: both sources say so, totals None.
        let mut t = ResourceTracker::new();
        t.update(
            &ResourceSnapshot {
                net_source: CounterSource::UnsupportedPlatform,
                disk_source: CounterSource::UnsupportedPlatform,
                ..Default::default()
            },
            1.0,
        );
        assert!(!t.available);
        assert_eq!(t.total_rx_bps(), None);
        assert_eq!(
            t.summary_label(),
            "net counters unavailable on this platform \u{b7} disk counters unavailable on this platform"
        );
        // One source readable, the other not: only the missing
        // side is unavailable; the readable side still measures.
        let mut t = ResourceTracker::new();
        let s = ResourceSnapshot {
            net: parse_net_dev(NET),
            disk_source: CounterSource::Unreadable,
            available: true,
            ..Default::default()
        };
        t.update(&s, 1.0);
        t.update(&s, 1.0);
        assert_eq!(t.total_rx_bps(), Some(0.0));
        assert_eq!(t.total_read_bps(), None);
        assert!(t.summary_label().contains("disk counters unreadable"));
        assert_eq!(
            CounterSource::UnsupportedPlatform.unavailable_label("Network"),
            "Network counters are not available on this platform yet"
        );
    }
    #[test]
    fn unusable_interval_is_unmeasured_then_reprimes() {
        let mut t = ResourceTracker::new();
        let s = snap();
        t.update(&s, 1.0);
        for dt in [0.0, -1.0, f32::NAN, 0.01] {
            t.update(&s, dt);
            assert_eq!(t.total_rx_bps(), None, "dt {dt}");
        }
        t.update(&s, 1.0);
        assert_eq!(t.total_rx_bps(), Some(0.0));
    }
    #[test]
    fn absent_pressure_pushes_no_history() {
        let mut t = ResourceTracker::new();
        t.update(&snap(), 1.0); // cpu_pressure: None
        assert_eq!(t.cpu_pressure_history.len(), 0);
        let mut s = snap();
        s.cpu_pressure = parse_pressure("some avg10=2.50 avg60=1.00 total=9\n");
        t.update(&s, 1.0);
        assert_eq!(t.cpu_pressure_history.values(), [2.5]);
    }
    #[test]
    fn human_rate_units() {
        assert_eq!(human_rate(0.0), "0 B/s");
        assert_eq!(human_rate(512.0), "512 B/s");
        assert_eq!(human_rate(1536.0), "1.5 KB/s");
        assert_eq!(human_rate(5.0 * 1024.0 * 1024.0), "5.0 MB/s");
        assert_eq!(rate_label(None), "\u{2014}");
        assert_eq!(rate_label(Some(0.0)), "0 B/s");
    }
    #[test]
    fn sort_and_filter_rows() {
        let mut rows = vec![
            NetRate {
                name: "eth0".into(),
                rx_bps: Some(10.0),
                ..Default::default()
            },
            NetRate {
                name: "wlan0".into(),
                rx_bps: Some(99.0),
                ..Default::default()
            },
            NetRate {
                name: "new0".into(),
                rx_bps: None,
                ..Default::default()
            },
            NetRate {
                name: "idle0".into(),
                rx_bps: Some(0.0),
                ..Default::default()
            },
        ];
        sort_net_rates(&mut rows);
        assert_eq!(rows[0].name, "wlan0");
        assert_eq!(rows[2].name, "idle0", "measured idle above unmeasured");
        assert_eq!(rows[3].name, "new0");
        let mut disks = vec![
            DiskRate {
                name: "loop0".into(),
                read_bps: Some(0.0),
                ..Default::default()
            },
            DiskRate {
                name: "dm-0".into(),
                read_bps: Some(0.0),
                read_bytes: 1_000_000,
                ..Default::default()
            },
            DiskRate {
                name: "vda".into(),
                read_bps: Some(0.0),
                read_bytes: 10,
                ..Default::default()
            },
            DiskRate {
                name: "sda1".into(),
                read_bps: Some(5.0),
                ..Default::default()
            },
        ];
        sort_disk_rates(&mut disks);
        assert_eq!(disks[0].name, "sda1", "busiest first");
        assert_eq!(
            disks[1].name, "vda",
            "whole disk before virtual layers on ties"
        );
        assert_eq!(filter_net(&rows, "ETH").len(), 1);
        assert_eq!(filter_net(&rows, "").len(), 4);
    }
    fn win_net(
        name: &str,
        loopback: bool,
        rx: u64,
        tx: u64,
    ) -> platform::system_io::WindowsNetInterface {
        platform::system_io::WindowsNetInterface {
            name: name.into(),
            loopback,
            rx_bytes: rx,
            tx_bytes: tx,
            ..Default::default()
        }
    }
    fn win_disk(n: u32, read: u64, write: u64) -> platform::system_io::WindowsDiskCounters {
        platform::system_io::WindowsDiskCounters {
            name: format!("PhysicalDrive{n}"),
            device_number: n,
            read_bytes: read,
            write_bytes: write,
            read_count: 10,
            write_count: 20,
            queue_depth: 1,
            // 500ms read + 500ms write service time.
            read_time_100ns: 5_000_000,
            write_time_100ns: 5_000_000,
            idle_time_100ns: 0,
        }
    }

    #[test]
    fn windows_snapshot_maps_counters_and_excludes_loopback() {
        let snap = windows_resource_snapshot(
            Ok(vec![
                win_net("Ethernet", false, 5_000_000, 2_000_000),
                win_net("Loopback Pseudo-Interface 1", true, 9_000_000, 9_000_000),
            ]),
            Ok(vec![win_disk(0, 40_960_001, 81_920_000)]),
        );
        assert!(snap.available);
        assert_eq!(snap.net_source, CounterSource::Available);
        assert_eq!(snap.disk_source, CounterSource::Available);
        assert!(snap.net[1].is_loopback());
        // Exact byte totals win over floored sectors.
        assert_eq!(snap.disks[0].read_bytes(), 40_960_001);
        assert!(snap.disks[0].is_whole_disk());
        assert_eq!(snap.disks[0].io_ms, 1000);

        let mut t = ResourceTracker::new();
        t.update(&snap, 1.0);
        assert_eq!(t.total_rx_bps(), None, "first sample primes");
        let snap2 = windows_resource_snapshot(
            Ok(vec![
                win_net("Ethernet", false, 7_000_000, 3_000_000),
                // Loopback traffic must not enter the total.
                win_net("Loopback Pseudo-Interface 1", true, 99_000_000, 99_000_000),
            ]),
            Ok(vec![win_disk(0, 42_008_577, 81_920_000)]),
        );
        t.update(&snap2, 2.0);
        assert_eq!(t.total_rx_bps(), Some(1_000_000.0));
        assert_eq!(t.total_tx_bps(), Some(500_000.0));
        // (42_008_577 - 40_960_001) / 2s, exact bytes not sectors.
        assert_eq!(t.total_read_bps(), Some(524_288.0));
        assert_eq!(t.total_write_bps(), Some(0.0), "measured idle disk");
        // Busy from service-time delta: io_ms unchanged here.
        assert_eq!(t.disk_rates[0].busy_pct, Some(0.0));
    }

    #[test]
    fn windows_snapshot_failures_are_per_source_with_reasons() {
        let snap = windows_resource_snapshot(
            Err("GetIfTable2 failed: Windows error 8".into()),
            Ok(vec![win_disk(0, 1000, 2000)]),
        );
        assert!(snap.available, "disk half still live");
        assert_eq!(snap.net_source, CounterSource::Unreadable);
        assert_eq!(
            snap.net_reason.as_deref(),
            Some("GetIfTable2 failed: Windows error 8")
        );
        assert_eq!(snap.disk_reason, None);

        let mut t = ResourceTracker::new();
        t.update(&snap, 1.0);
        t.update(&snap, 1.0);
        assert_eq!(t.total_rx_bps(), None);
        assert_eq!(t.total_read_bps(), Some(0.0));
        assert!(
            t.summary_label()
                .contains("net counters unreadable (GetIfTable2 failed: Windows error 8)"),
            "{}",
            t.summary_label()
        );

        // Empty-but-OK is unavailable with a reason, not an
        // available source with no rows.
        let snap = windows_resource_snapshot(Ok(vec![]), Ok(vec![]));
        assert!(!snap.available);
        assert_eq!(snap.net_source, CounterSource::Unreadable);
        assert!(snap.net_reason.unwrap().contains("no connected interfaces"));
        assert!(snap.disk_reason.unwrap().contains("no physical drives"));
    }

    #[test]
    fn windows_counter_reset_is_unmeasured_then_reprimes() {
        let mut t = ResourceTracker::new();
        let s1 = windows_resource_snapshot(
            Ok(vec![win_net("Ethernet", false, 5_000_000, 0)]),
            Ok(vec![win_disk(0, 5_000_000, 0)]),
        );
        t.update(&s1, 1.0);
        // Adapter bounce / driver reload: counters restart.
        let s2 = windows_resource_snapshot(
            Ok(vec![win_net("Ethernet", false, 10, 0)]),
            Ok(vec![win_disk(0, 10, 0)]),
        );
        t.update(&s2, 1.0);
        assert_eq!(t.total_rx_bps(), None);
        assert_eq!(t.total_read_bps(), None);
        let s3 = windows_resource_snapshot(
            Ok(vec![win_net("Ethernet", false, 2010, 0)]),
            Ok(vec![win_disk(0, 4010, 0)]),
        );
        t.update(&s3, 1.0);
        assert_eq!(t.total_rx_bps(), Some(2000.0));
        assert_eq!(t.total_read_bps(), Some(4000.0));
    }

    fn mac_net(
        name: &str,
        loopback: bool,
        rx: u64,
        tx: u64,
    ) -> platform::system_io::MacNetInterface {
        platform::system_io::MacNetInterface {
            name: name.into(),
            loopback,
            rx_bytes: rx,
            tx_bytes: tx,
            ..Default::default()
        }
    }
    fn mac_disk(name: &str, read: u64, write: u64) -> platform::system_io::MacDiskCounters {
        platform::system_io::MacDiskCounters {
            name: name.into(),
            read_bytes: read,
            write_bytes: write,
            read_count: 10,
            write_count: 20,
            read_time_ns: 300_000_000,
            write_time_ns: 700_000_000,
        }
    }

    #[test]
    fn macos_snapshot_maps_counters_and_excludes_loopback() {
        let snap = macos_resource_snapshot(
            Ok(vec![
                mac_net("en0", false, 5_000_000, 2_000_000),
                mac_net("lo0", true, 9_000_000, 9_000_000),
            ]),
            Ok(vec![mac_disk("disk0", 40_960_001, 81_920_000)]),
        );
        assert!(snap.available);
        assert_eq!(snap.net_source, CounterSource::Available);
        assert_eq!(snap.disk_source, CounterSource::Available);
        assert!(snap.net[1].is_loopback());
        assert_eq!(snap.disks[0].read_bytes(), 40_960_001);
        assert!(snap.disks[0].is_whole_disk());
        assert_eq!(snap.disks[0].io_ms, 1000);
        assert_eq!(snap.cpu_pressure, None, "no PSI on macOS");

        let mut t = ResourceTracker::new();
        t.update(&snap, 1.0);
        assert_eq!(t.total_rx_bps(), None, "first sample primes");
        let snap2 = macos_resource_snapshot(
            Ok(vec![
                mac_net("en0", false, 7_000_000, 3_000_000),
                mac_net("lo0", true, 99_000_000, 99_000_000),
            ]),
            Ok(vec![mac_disk("disk0", 42_008_577, 81_920_000)]),
        );
        t.update(&snap2, 2.0);
        assert_eq!(t.total_rx_bps(), Some(1_000_000.0));
        assert_eq!(t.total_read_bps(), Some(524_288.0));
        assert_eq!(t.total_write_bps(), Some(0.0), "measured idle disk");
    }

    #[test]
    fn macos_snapshot_failures_are_per_source_with_reasons() {
        let snap = macos_resource_snapshot(
            Err("NET_RT_IFLIST2 query failed: errno 1".into()),
            Ok(vec![mac_disk("disk0", 1000, 2000)]),
        );
        assert!(snap.available, "disk half still live");
        assert_eq!(snap.net_source, CounterSource::Unreadable);
        assert!(snap.net_reason.unwrap().contains("NET_RT_IFLIST2"));
        assert_eq!(snap.disk_reason, None);

        let snap = macos_resource_snapshot(Ok(vec![]), Ok(vec![]));
        assert!(!snap.available);
        assert!(snap.net_reason.unwrap().contains("no up interfaces"));
        assert!(snap.disk_reason.unwrap().contains("IOBlockStorageDriver"));
    }

    #[test]
    fn group_by_name_rolls_up() {
        let mk = |pid: u32, name: &str, cpu: f32, rss: u64| crate::ProcRow {
            proc: crate::ProcInfo {
                pid,
                name: name.into(),
                rss_kb: rss,
                ..Default::default()
            },
            cpu_pct: cpu,
        };
        let g = group_by_name(&[
            mk(1, "firefox", 10.0, 100),
            mk(2, "firefox", 5.0, 50),
            mk(3, "code", 20.0, 10),
        ]);
        assert_eq!(g[0].0, "code");
        assert_eq!(g[1], ("firefox".to_string(), 2, 15.0, 150));
    }

    #[test]
    fn chief1141_parse_dedup_keeps_first_valid_row() {
        // Malformed first disk row must not claim the name; the
        // valid second row wins, a third duplicate is dropped.
        let disks = parse_diskstats(
            "8 0 sda x 0 0 0 0 0 0 0 0 0 0\n\
             8 0 sda 1 0 8 0 2 0 16 0 0 0 0\n\
             8 0 sda 9 0 9 0 9 0 9 0 0 0 0\n",
        );
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].reads, 1);
        let net = parse_net_dev(
            "eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n\
             eth0: 99 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n",
        );
        assert_eq!(net.len(), 1);
        assert_eq!(net[0].rx_bytes, 1);
        // Filter still matches within the bounded prefix.
        let rates = vec![NetRate {
            name: "Eth0".into(),
            ..Default::default()
        }];
        assert_eq!(filter_net(&rates, "eth").len(), 1);
        assert_eq!(filter_net(&rates, "zzz").len(), 0);
    }
}
