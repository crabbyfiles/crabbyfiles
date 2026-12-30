//! Process inspector: the deep per-process view behind the
//! Processes tab's Details panel — threads, open file
//! descriptors, memory composition, resource limits, signal
//! masks, cgroup, CPU affinity, and wait channel.
//!
//! Windows Task Manager's Details tab + Resource Monitor show
//! most of this; Crabby previously showed only the sampler row.
//! This module reads it honestly:
//!
//! - Linux reads `/proc/<pid>/` (`status`, `limits`, `cgroup`,
//!   `wchan`, `smaps_rollup`, `task/`, `fd/`, `exe`, `cwd`)
//!   with the same bounded-read discipline as the sampler
//!   ([`crate::bounded`]): capped bytes, capped entries, and
//!   truncation flags instead of unbounded growth from a
//!   hostile or merely huge process.
//! - Every field is `Option`/empty-with-a-note when unreadable
//!   (other users' processes, kernel threads, races with exit).
//!   Unavailable is never rendered as zero.
//! - Open-fd targets and exe/cwd paths are *paths*: they can
//!   name documents, so the agent facade gates them behind the
//!   cmdline grant (see `agent::process_inspector`). The local
//!   GUI shows them to the machine's own user, like `lsof`.
//! - Signal masks are decoded to names (blocked/ignored/caught
//!   pending), the wait channel names where a sleeping process
//!   is parked, and `smaps_rollup` gives PSS/USS-style memory
//!   composition instead of RSS alone.
//! - Non-Linux platforms return an honestly-labelled empty
//!   inspection for now; the Windows/macOS samplers do not yet
//!   expose thread/fd enumeration, and inventing rows would be
//!   worse than saying so. Parsers are platform-independent and
//!   unit-tested with synthetic `/proc` bodies.
//!
//! Affinity and efficiency-mode *control* live in the crate
//! root beside priority control (`set_affinity`,
//! `set_efficiency_mode`); this module is read-only.

use std::path::PathBuf;

use crate::bounded::{read_capped_text, truncate_chars, MAX_NAME_CHARS, MAX_PROC_ENTRY_BYTES};

/// Cap on thread rows returned for one process.
pub const MAX_THREADS_LISTED: usize = 256;
/// Cap on open-fd rows returned for one process.
pub const MAX_FDS_LISTED: usize = 256;
/// Cap on fd target / exe / cwd path characters kept.
pub const MAX_PATH_CHARS: usize = 512;
/// Cap on cgroup path characters kept.
pub const MAX_CGROUP_CHARS: usize = 256;
/// Cap on `task/` / `fd/` directory items examined in one
/// inspection. Totals saturate at this bound (with the
/// truncation flag set) instead of iterating — and first
/// collecting and sorting — every thread/fd of a process
/// with a million of them on every GUI refresh.
pub const MAX_INSPECT_DIR_ITEMS: usize = 65_536;

/// One thread of the inspected process.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ThreadInfo {
    pub tid: u32,
    pub name: String,
    /// Single-letter state (R/S/D/Z/T/I), `?` when unreadable.
    pub state: char,
    /// utime+stime ticks (CLK_TCK units, like ProcInfo).
    pub ticks: u64,
    /// Last CPU the thread ran on, when reported.
    pub last_cpu: Option<u32>,
}

impl ThreadInfo {
    pub fn cpu_time_secs(&self) -> f64 {
        self.ticks as f64 / crate::CLK_TCK
    }
}

/// What an open fd points at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdKind {
    File,
    Directory,
    Socket,
    Pipe,
    AnonInode,
    Device,
    DeletedFile,
    Other,
}

impl FdKind {
    pub fn label(self) -> &'static str {
        match self {
            FdKind::File => "file",
            FdKind::Directory => "directory",
            FdKind::Socket => "socket",
            FdKind::Pipe => "pipe",
            FdKind::AnonInode => "anon",
            FdKind::Device => "device",
            FdKind::DeletedFile => "deleted file",
            FdKind::Other => "other",
        }
    }
}

/// One open file descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FdInfo {
    pub fd: u32,
    pub kind: FdKind,
    /// Link target as reported (`socket:[123]`, a path, ...),
    /// truncated to [`MAX_PATH_CHARS`].
    pub target: String,
}

/// Memory composition from `smaps_rollup` (KiB). RSS alone
/// double-counts shared pages; PSS charges each process its
/// share, USS (private clean+dirty) is what exiting frees.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryComposition {
    pub rss_kb: Option<u64>,
    pub pss_kb: Option<u64>,
    pub shared_clean_kb: Option<u64>,
    pub shared_dirty_kb: Option<u64>,
    pub private_clean_kb: Option<u64>,
    pub private_dirty_kb: Option<u64>,
    pub swap_kb: Option<u64>,
    pub anonymous_kb: Option<u64>,
    pub locked_kb: Option<u64>,
}

impl MemoryComposition {
    /// Unique set size: private pages, freed on exit.
    pub fn uss_kb(&self) -> Option<u64> {
        match (self.private_clean_kb, self.private_dirty_kb) {
            (Some(a), Some(b)) => Some(a.saturating_add(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
    pub fn shared_kb(&self) -> Option<u64> {
        match (self.shared_clean_kb, self.shared_dirty_kb) {
            (Some(a), Some(b)) => Some(a.saturating_add(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
}

/// One resource limit row (`/proc/<pid>/limits`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimitInfo {
    pub name: String,
    /// Soft limit text (`unlimited` kept as-is).
    pub soft: String,
    pub hard: String,
    pub units: String,
}

/// Decoded signal masks from `/proc/<pid>/status`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignalMasks {
    pub pending: Vec<&'static str>,
    pub blocked: Vec<&'static str>,
    pub ignored: Vec<&'static str>,
    pub caught: Vec<&'static str>,
}

/// The full inspection of one process. Fields are honest
/// `Option`s; `notes` names what could not be read and why.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProcessInspection {
    pub pid: u32,
    /// Process name (comm) captured with the inspection, and
    /// its `/proc` start-time ticks (`0` = unknown, non-Linux
    /// or unreadable). Together with `pid` this is the
    /// instance identity the fields below belong to: callers
    /// holding an older snapshot identity must refuse the
    /// inspection when these do not match, or a reused pid's
    /// exe/cwd/fd paths would be disclosed under the previous
    /// process's name.
    pub name: String,
    pub start_ticks: u64,
    /// False when the platform has no inspector backend; the
    /// struct is then empty except `notes`.
    pub available: bool,
    pub exe: Option<String>,
    pub cwd: Option<String>,
    /// Kernel wait channel (`wchan`), e.g. `do_sys_poll`.
    pub wait_channel: Option<String>,
    pub cgroup: Option<String>,
    /// CPUs the process may run on (`Cpus_allowed_list`).
    pub affinity: Option<Vec<u32>>,
    /// NUMA nodes allowed (`Mems_allowed_list`).
    pub mems_allowed: Option<Vec<u32>>,
    pub voluntary_ctx_switches: Option<u64>,
    pub nonvoluntary_ctx_switches: Option<u64>,
    pub peak_rss_kb: Option<u64>,
    pub peak_vsize_kb: Option<u64>,
    pub signals: SignalMasks,
    pub memory: MemoryComposition,
    pub threads: Vec<ThreadInfo>,
    /// Total threads seen (may exceed `threads.len()`).
    pub thread_total: usize,
    pub threads_truncated: bool,
    pub fds: Vec<FdInfo>,
    pub fd_total: usize,
    pub fds_truncated: bool,
    pub limits: Vec<LimitInfo>,
    pub notes: Vec<String>,
}

impl ProcessInspection {
    fn unavailable(pid: u32, note: String) -> Self {
        ProcessInspection {
            pid,
            available: false,
            notes: vec![note],
            ..ProcessInspection::default()
        }
    }

    /// Fd counts by kind, for the summary line.
    pub fn fd_kind_counts(&self) -> Vec<(FdKind, usize)> {
        let mut out: Vec<(FdKind, usize)> = Vec::new();
        for fd in &self.fds {
            match out.iter_mut().find(|(k, _)| *k == fd.kind) {
                Some((_, n)) => *n += 1,
                None => out.push((fd.kind, 1)),
            }
        }
        out.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        out
    }

    /// One-line summary for the details panel / agent reply.
    pub fn summary_line(&self) -> String {
        if !self.available {
            return self
                .notes
                .first()
                .cloned()
                .unwrap_or_else(|| "inspector unavailable".into());
        }
        let mut parts = vec![format!(
            "{} thread{}",
            self.thread_total,
            if self.thread_total == 1 { "" } else { "s" }
        )];
        parts.push(format!(
            "{} open fd{}",
            self.fd_total,
            if self.fd_total == 1 { "" } else { "s" }
        ));
        if let Some(aff) = &self.affinity {
            parts.push(format!("affinity {}", format_cpu_list(aff)));
        }
        if let Some(pss) = self.memory.pss_kb {
            parts.push(format!("PSS {}", crate::human_kb(pss)));
        }
        if let Some(uss) = self.memory.uss_kb() {
            parts.push(format!("USS {}", crate::human_kb(uss)));
        }
        if let Some(w) = &self.wait_channel {
            parts.push(format!("waiting in {w}"));
        }
        parts.join(" · ")
    }
}

/// Signal names 1..=31 (Linux x86_64/arm64 numbering).
const SIGNAL_NAMES: [&str; 31] = [
    "SIGHUP",
    "SIGINT",
    "SIGQUIT",
    "SIGILL",
    "SIGTRAP",
    "SIGABRT",
    "SIGBUS",
    "SIGFPE",
    "SIGKILL",
    "SIGUSR1",
    "SIGSEGV",
    "SIGUSR2",
    "SIGPIPE",
    "SIGALRM",
    "SIGTERM",
    "SIGSTKFLT",
    "SIGCHLD",
    "SIGCONT",
    "SIGSTOP",
    "SIGTSTP",
    "SIGTTIN",
    "SIGTTOU",
    "SIGURG",
    "SIGXCPU",
    "SIGXFSZ",
    "SIGVTALRM",
    "SIGPROF",
    "SIGWINCH",
    "SIGIO",
    "SIGPWR",
    "SIGSYS",
];

/// Decode a hex signal mask (`SigBlk:` value) to names.
/// Bit 0 = signal 1. Real-time signals 32+ are named `SIGRTn`.
pub fn decode_signal_mask(hex: &str) -> Vec<&'static str> {
    // Strict: `from_str_radix` accepts a leading `+`, and a
    // longer-than-64-bit mask must not decode as "no signals"
    // indistinguishable from a real zero mask in a way callers
    // could misread -- both are refused to the empty decode,
    // and only canonical kernel hex (1..=16 digits) parses.
    let hex = hex.trim();
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Vec::new();
    }
    let Ok(mask) = u64::from_str_radix(hex, 16) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for bit in 0..64 {
        if mask & (1u64 << bit) == 0 {
            continue;
        }
        let sig = bit + 1;
        if sig <= 31 {
            out.push(SIGNAL_NAMES[sig - 1]);
        } else {
            // Leak-free: a small static table for RT signals.
            out.push(match sig {
                32 => "SIGRT0",
                33 => "SIGRT1",
                34 => "SIGRT2",
                _ => "SIGRTn",
            });
        }
    }
    out
}

/// Parse a CPU list (`0-3,8,10-11`) as in `Cpus_allowed_list`.
/// Ranges are capped so a hostile mask cannot allocate hugely.
pub fn parse_cpu_list(text: &str) -> Option<Vec<u32>> {
    const MAX_CPUS: usize = 4096;
    let mut out = Vec::new();
    for part in text.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            // `0,,1` / trailing comma is not kernel output;
            // guessing around it could misstate affinity.
            return None;
        }
        if let Some((lo, hi)) = part.split_once('-') {
            let lo: u32 = lo.trim().parse().ok()?;
            let hi: u32 = hi.trim().parse().ok()?;
            if hi < lo || (hi - lo) as usize >= MAX_CPUS {
                return None;
            }
            out.extend(lo..=hi);
        } else {
            out.push(part.parse().ok()?);
        }
        if out.len() > MAX_CPUS {
            return None;
        }
    }
    if out.is_empty() {
        None
    } else {
        out.sort_unstable();
        out.dedup();
        Some(out)
    }
}

/// Format a CPU set back to compact list form (`0-3,8`).
pub fn format_cpu_list(cpus: &[u32]) -> String {
    if cpus.is_empty() {
        return "none".into();
    }
    let mut sorted = cpus.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut parts = Vec::new();
    let mut start = sorted[0];
    let mut prev = sorted[0];
    for &cpu in &sorted[1..] {
        if prev.checked_add(1) == Some(cpu) {
            prev = cpu;
        } else {
            parts.push(range_label(start, prev));
            start = cpu;
            prev = cpu;
        }
    }
    parts.push(range_label(start, prev));
    parts.join(",")
}

fn range_label(lo: u32, hi: u32) -> String {
    if lo == hi {
        lo.to_string()
    } else {
        format!("{lo}-{hi}")
    }
}

/// Fields pulled from `/proc/<pid>/status`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StatusFields {
    pub affinity: Option<Vec<u32>>,
    pub mems_allowed: Option<Vec<u32>>,
    pub voluntary_ctx_switches: Option<u64>,
    pub nonvoluntary_ctx_switches: Option<u64>,
    pub peak_rss_kb: Option<u64>,
    pub peak_vsize_kb: Option<u64>,
    pub signals: SignalMasks,
}

fn parse_kb_value(rest: &str) -> Option<u64> {
    // Kernel reports these in kB; a different unit token means
    // the value is not what the field name claims, so refuse
    // rather than mislabel bytes/MB as kB.
    let mut tokens = rest.split_whitespace();
    let value: u64 = tokens.next()?.parse().ok()?;
    match tokens.next() {
        None | Some("kB") => Some(value),
        Some(_) => None,
    }
}

/// Keep the first successfully parsed value for a field: a
/// duplicated malformed line later in a hostile status/smaps
/// body must not erase a good earlier reading into
/// "unavailable".
fn keep_first(slot: &mut Option<u64>, value: Option<u64>) {
    if slot.is_none() {
        *slot = value;
    }
}

pub fn parse_status_fields(text: &str) -> StatusFields {
    let mut out = StatusFields::default();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let rest = rest.trim();
        match key {
            "Cpus_allowed_list" => {
                if out.affinity.is_none() {
                    out.affinity = parse_cpu_list(rest);
                }
            }
            "Mems_allowed_list" => {
                if out.mems_allowed.is_none() {
                    out.mems_allowed = parse_cpu_list(rest);
                }
            }
            "voluntary_ctxt_switches" => {
                keep_first(&mut out.voluntary_ctx_switches, rest.parse().ok())
            }
            "nonvoluntary_ctxt_switches" => {
                keep_first(&mut out.nonvoluntary_ctx_switches, rest.parse().ok())
            }
            "VmHWM" => keep_first(&mut out.peak_rss_kb, parse_kb_value(rest)),
            "VmPeak" => keep_first(&mut out.peak_vsize_kb, parse_kb_value(rest)),
            "SigPnd" => out.signals.pending = decode_signal_mask(rest),
            "SigBlk" => out.signals.blocked = decode_signal_mask(rest),
            "SigIgn" => out.signals.ignored = decode_signal_mask(rest),
            "SigCgt" => out.signals.caught = decode_signal_mask(rest),
            _ => {}
        }
    }
    out
}

/// Parse `/proc/<pid>/smaps_rollup` into memory composition.
pub fn parse_smaps_rollup(text: &str) -> MemoryComposition {
    let mut mem = MemoryComposition::default();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value = parse_kb_value(rest.trim());
        match key {
            "Rss" => keep_first(&mut mem.rss_kb, value),
            "Pss" => keep_first(&mut mem.pss_kb, value),
            "Shared_Clean" => keep_first(&mut mem.shared_clean_kb, value),
            "Shared_Dirty" => keep_first(&mut mem.shared_dirty_kb, value),
            "Private_Clean" => keep_first(&mut mem.private_clean_kb, value),
            "Private_Dirty" => keep_first(&mut mem.private_dirty_kb, value),
            "Swap" => keep_first(&mut mem.swap_kb, value),
            "Anonymous" => keep_first(&mut mem.anonymous_kb, value),
            "Locked" => keep_first(&mut mem.locked_kb, value),
            _ => {}
        }
    }
    mem
}

/// Parse `/proc/<pid>/limits`. Columns are fixed-width with
/// multi-word names; values are the last three whitespace
/// tokens when units exist, else the last two.
pub fn parse_limits(text: &str) -> Vec<LimitInfo> {
    // Bounded like every other inspector surface: the kernel
    // emits ~16 rows; a hostile body must not allocate freely.
    const MAX_LIMIT_ROWS: usize = 256;
    const MAX_LIMIT_LINE_CHARS: usize = 512;
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        if out.len() >= MAX_LIMIT_ROWS {
            break;
        }
        if line.chars().count() > MAX_LIMIT_LINE_CHARS {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        // Soft/hard are numeric or "unlimited"; units is a
        // trailing non-numeric token after them.
        let is_value = |t: &str| t == "unlimited" || t.chars().all(|c| c.is_ascii_digit());
        let mut idx = tokens.len();
        let mut units = "";
        if !is_value(tokens[idx - 1]) {
            units = tokens[idx - 1];
            idx -= 1;
        }
        if idx < 3 || !is_value(tokens[idx - 1]) || !is_value(tokens[idx - 2]) {
            continue;
        }
        out.push(LimitInfo {
            name: tokens[..idx - 2].join(" "),
            soft: tokens[idx - 2].to_string(),
            hard: tokens[idx - 1].to_string(),
            units: units.to_string(),
        });
    }
    out
}

/// Parse `/proc/<pid>/cgroup`: prefer the unified (v2) line,
/// else the first hierarchy path.
pub fn parse_cgroup(text: &str) -> Option<String> {
    let mut fallback = None;
    for line in text.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(_id), Some(controllers), Some(path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let path = truncate_chars(path.trim(), MAX_CGROUP_CHARS);
        if controllers.is_empty() {
            return Some(path); // cgroup v2 unified hierarchy
        }
        if fallback.is_none() {
            fallback = Some(path);
        }
    }
    fallback
}

/// Classify an fd link target.
pub fn classify_fd_target(target: &str) -> FdKind {
    if target.starts_with("socket:[") {
        FdKind::Socket
    } else if target.starts_with("pipe:[") {
        FdKind::Pipe
    } else if target.starts_with("anon_inode:") {
        FdKind::AnonInode
    } else if target.ends_with(" (deleted)") {
        FdKind::DeletedFile
    } else if target.starts_with("/dev/") {
        FdKind::Device
    } else if target.starts_with('/') {
        FdKind::File
    } else {
        FdKind::Other
    }
}

/// Parse one `/proc/<pid>/task/<tid>/stat` body into a thread
/// row. Same last-`)` rule as the process sampler.
pub fn parse_thread_stat(tid: u32, stat: &str) -> Option<ThreadInfo> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    if close <= open {
        return None;
    }
    let name = truncate_chars(&stat[open + 1..close], MAX_NAME_CHARS);
    let fields: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    // After ')': index = field - 3. state=3, utime=14, stime=15,
    // processor=39.
    let state = fields.first()?.chars().next()?;
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    let last_cpu = fields.get(36).and_then(|v| v.parse::<u32>().ok());
    Some(ThreadInfo {
        tid,
        name,
        state,
        ticks: utime.saturating_add(stime),
        last_cpu,
    })
}

/// Stream `items`, counting every one examined (saturating
/// at `examine_cap`, past which examination stops) while
/// retaining only the `keep` smallest values. The previous
/// collect-all-then-sort made a process with very many
/// threads/fds allocate and sort the whole set on every
/// refresh just to display 256 rows. Returns
/// `(retained_sorted, total_examined, truncated)` where
/// `truncated` means rows were dropped or examination hit
/// the cap, so `total_examined` is then a floor.
fn bounded_smallest(
    items: impl Iterator<Item = u32>,
    keep: usize,
    examine_cap: usize,
) -> (Vec<u32>, usize, bool) {
    let mut retained: Vec<u32> = Vec::with_capacity(keep.saturating_mul(2).min(1024));
    let mut total = 0usize;
    let mut truncated = false;
    for item in items {
        if total >= examine_cap {
            truncated = true;
            break;
        }
        total += 1;
        retained.push(item);
        // Compact periodically so retention stays O(keep),
        // not O(total), while still ending with the smallest.
        if retained.len() >= keep.saturating_mul(4).max(64) {
            retained.sort_unstable();
            retained.dedup();
            if retained.len() > keep {
                truncated = true;
                retained.truncate(keep);
            }
        }
    }
    retained.sort_unstable();
    retained.dedup();
    if retained.len() > keep {
        truncated = true;
        retained.truncate(keep);
    }
    if total > retained.len() {
        truncated = true;
    }
    (retained, total, truncated)
}

/// Inspect one process. Linux reads `/proc`; other platforms
/// return an honestly unavailable inspection.
pub fn inspect_process(pid: u32) -> ProcessInspection {
    #[cfg(target_os = "linux")]
    {
        inspect_linux(pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        ProcessInspection::unavailable(
            pid,
            "process inspector backend is Linux-only for now; \
             thread/fd enumeration is not yet wired on this platform"
                .into(),
        )
    }
}

/// Inspect only if the live process is still the instance
/// `identity` names, checked before and after the read: a
/// pid reused since the caller's snapshot (or mid-inspection)
/// is an error, and no field of the replacement process is
/// returned under the old identity. On platforms without a
/// start-time to check, the inspection's own name/start
/// fields are still compared when known.
pub fn inspect_process_verified(
    identity: &crate::ProcessIdentity,
) -> Result<ProcessInspection, String> {
    crate::verify_process_identity(identity)?;
    let insp = inspect_process(identity.pid);
    crate::verify_process_identity(identity)?;
    if insp.available
        && ((identity.start_ticks != 0
            && insp.start_ticks != 0
            && insp.start_ticks != identity.start_ticks)
            || (!insp.name.is_empty() && insp.name != identity.name))
    {
        return Err(format!(
            "pid {} changed identity during inspection; refusing to report a reused pid",
            identity.pid
        ));
    }
    Ok(insp)
}

#[cfg(target_os = "linux")]
fn read_proc(pid: u32, name: &str) -> Option<String> {
    read_capped_text(
        &PathBuf::from(format!("/proc/{pid}/{name}")),
        MAX_PROC_ENTRY_BYTES,
    )
    .ok()
}

#[cfg(target_os = "linux")]
fn inspect_linux(pid: u32) -> ProcessInspection {
    let base = PathBuf::from(format!("/proc/{pid}"));
    if !base.is_dir() {
        return ProcessInspection::unavailable(
            pid,
            format!("pid {pid} is not running (or /proc is unavailable)"),
        );
    }
    // Identity first: name + start ticks from `stat`, so the
    // fields below are attributable to one process instance
    // and a reuse mid-inspection is detectable at the end.
    let identity_of = |pid: u32| -> Option<(String, u64)> {
        let stat = read_proc(pid, "stat")?;
        let info = crate::parse_stat(&stat)?;
        Some((info.name, info.start_ticks))
    };
    let Some((name, start_ticks)) = identity_of(pid) else {
        return ProcessInspection::unavailable(
            pid,
            format!("pid {pid} exited or its identity is unreadable"),
        );
    };
    let mut out = ProcessInspection {
        pid,
        name,
        start_ticks,
        available: true,
        ..ProcessInspection::default()
    };
    match read_proc(pid, "status") {
        Some(text) => {
            let fields = parse_status_fields(&text);
            out.affinity = fields.affinity;
            out.mems_allowed = fields.mems_allowed;
            out.voluntary_ctx_switches = fields.voluntary_ctx_switches;
            out.nonvoluntary_ctx_switches = fields.nonvoluntary_ctx_switches;
            out.peak_rss_kb = fields.peak_rss_kb;
            out.peak_vsize_kb = fields.peak_vsize_kb;
            out.signals = fields.signals;
        }
        None => out.notes.push("status unreadable".into()),
    }
    if let Some(text) = read_proc(pid, "smaps_rollup") {
        out.memory = parse_smaps_rollup(&text);
    } else {
        out.notes
            .push("memory composition unavailable (smaps_rollup unreadable)".into());
    }
    if let Some(text) = read_proc(pid, "limits") {
        out.limits = parse_limits(&text);
    }
    if let Some(text) = read_proc(pid, "cgroup") {
        out.cgroup = parse_cgroup(&text);
    }
    if let Some(text) = read_proc(pid, "wchan") {
        let w = text.trim();
        if !w.is_empty() && w != "0" {
            out.wait_channel = Some(truncate_chars(w, MAX_NAME_CHARS));
        }
    }
    for (name, slot) in [("exe", &mut out.exe), ("cwd", &mut out.cwd)] {
        if let Ok(target) = std::fs::read_link(base.join(name)) {
            *slot = Some(truncate_chars(&target.to_string_lossy(), MAX_PATH_CHARS));
        }
    }
    // Threads.
    match std::fs::read_dir(base.join("task")) {
        Ok(read) => {
            let (tids, total, truncated) = bounded_smallest(
                read.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok()),
                MAX_THREADS_LISTED,
                MAX_INSPECT_DIR_ITEMS,
            );
            out.thread_total = total;
            out.threads_truncated = truncated;
            for tid in tids {
                let stat =
                    read_capped_text(&base.join(format!("task/{tid}/stat")), MAX_PROC_ENTRY_BYTES)
                        .ok();
                match stat.as_deref().and_then(|s| parse_thread_stat(tid, s)) {
                    Some(thread) => out.threads.push(thread),
                    None => out.threads.push(ThreadInfo {
                        tid,
                        name: String::new(),
                        state: '?',
                        ticks: 0,
                        last_cpu: None,
                    }),
                }
            }
            // Busiest threads first; main thread stays findable
            // by tid == pid.
            out.threads
                .sort_by(|a, b| b.ticks.cmp(&a.ticks).then(a.tid.cmp(&b.tid)));
        }
        Err(_) => out.notes.push("thread list unreadable".into()),
    }
    // Open fds.
    match std::fs::read_dir(base.join("fd")) {
        Ok(read) => {
            let (fds, total, truncated) = bounded_smallest(
                read.filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok()),
                MAX_FDS_LISTED,
                MAX_INSPECT_DIR_ITEMS,
            );
            out.fd_total = total;
            out.fds_truncated = truncated;
            for fd in fds {
                let target = std::fs::read_link(base.join(format!("fd/{fd}")))
                    .map(|t| truncate_chars(&t.to_string_lossy(), MAX_PATH_CHARS))
                    .unwrap_or_else(|_| "(unreadable)".into());
                let kind = classify_fd_target(&target);
                out.fds.push(FdInfo { fd, kind, target });
            }
        }
        Err(_) => out
            .notes
            .push("open fd list unreadable (permission?)".into()),
    }
    // Identity last: if the pid was reused while the fields
    // above were read, they may mix two process instances.
    // Discard everything rather than attribute the mixture.
    match identity_of(pid) {
        Some((name, start)) if name == out.name && start == out.start_ticks => out,
        _ => ProcessInspection::unavailable(
            pid,
            format!("pid {pid} changed identity during inspection; fields discarded"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_list_round_trip() {
        assert_eq!(
            parse_cpu_list("0-3,8,10-11"),
            Some(vec![0, 1, 2, 3, 8, 10, 11])
        );
        assert_eq!(format_cpu_list(&[0, 1, 2, 3, 8, 10, 11]), "0-3,8,10-11");
        assert_eq!(parse_cpu_list(""), None);
        assert_eq!(parse_cpu_list("3-1"), None);
        assert_eq!(parse_cpu_list("0-99999"), None);
        assert_eq!(format_cpu_list(&[]), "none");
    }

    #[test]
    fn signal_masks_decode() {
        // SIGINT(2)+SIGTERM(15): bits 1 and 14.
        let mask = format!("{:016x}", (1u64 << 1) | (1u64 << 14));
        assert_eq!(decode_signal_mask(&mask), vec!["SIGINT", "SIGTERM"]);
        assert!(decode_signal_mask("0000000000000000").is_empty());
        assert!(decode_signal_mask("not hex").is_empty());
    }

    #[test]
    fn status_and_smaps_parse() {
        let status = "Name:\tapp\nCpus_allowed_list:\t0-3,8\nMems_allowed_list:\t0\n\
                      VmPeak:\t  100000 kB\nVmHWM:\t   50000 kB\n\
                      SigBlk:\t0000000000014000\nSigIgn:\t0000000000001000\n\
                      voluntary_ctxt_switches:\t1234\nnonvoluntary_ctxt_switches:\t56\n";
        let f = parse_status_fields(status);
        assert_eq!(f.affinity, Some(vec![0, 1, 2, 3, 8]));
        assert_eq!(f.peak_rss_kb, Some(50000));
        assert_eq!(f.voluntary_ctx_switches, Some(1234));
        assert_eq!(f.signals.ignored, vec!["SIGPIPE"]);
        let smaps = "Rss:               10240 kB\nPss:                5120 kB\n\
                     Shared_Clean:       4096 kB\nShared_Dirty:          0 kB\n\
                     Private_Clean:      2048 kB\nPrivate_Dirty:      4096 kB\n\
                     Swap:                  0 kB\nAnonymous:          4096 kB\n";
        let mem = parse_smaps_rollup(smaps);
        assert_eq!(mem.pss_kb, Some(5120));
        assert_eq!(mem.uss_kb(), Some(6144));
        assert_eq!(mem.shared_kb(), Some(4096));
    }

    #[test]
    fn limits_and_cgroup_parse() {
        let limits = "Limit                     Soft Limit           Hard Limit           Units\n\
                      Max cpu time              unlimited            unlimited            seconds\n\
                      Max open files            1024                 1048576              files\n\
                      Max realtime priority     0                    0\n";
        let parsed = parse_limits(limits);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[1].name, "Max open files");
        assert_eq!(parsed[1].soft, "1024");
        assert_eq!(parsed[1].units, "files");
        assert_eq!(parsed[2].units, "");
        assert_eq!(
            parse_cgroup("0::/user.slice/user-1000.slice/session-3.scope\n"),
            Some("/user.slice/user-1000.slice/session-3.scope".into())
        );
        assert_eq!(
            parse_cgroup("12:cpu:/docker/abc\n0::/init.scope\n"),
            Some("/init.scope".into())
        );
    }

    #[test]
    fn fd_and_thread_parse() {
        assert_eq!(classify_fd_target("socket:[12345]"), FdKind::Socket);
        assert_eq!(classify_fd_target("pipe:[99]"), FdKind::Pipe);
        assert_eq!(
            classify_fd_target("anon_inode:[eventpoll]"),
            FdKind::AnonInode
        );
        assert_eq!(classify_fd_target("/tmp/x (deleted)"), FdKind::DeletedFile);
        assert_eq!(classify_fd_target("/dev/null"), FdKind::Device);
        assert_eq!(classify_fd_target("/home/u/doc.txt"), FdKind::File);
        // stat: pid (comm) state ppid ... utime field14 stime15
        let mut fields = vec!["S", "1"];
        fields.extend(std::iter::repeat("0").take(9)); // fields 5..13
        fields.push("300"); // utime
        fields.push("100"); // stime
        fields.extend(std::iter::repeat("0").take(23)); // 16..38
        fields.push("7"); // processor field 39
        let stat = format!("4242 (my (thread)) {}", fields.join(" "));
        let thread = parse_thread_stat(4242, &stat).unwrap();
        assert_eq!(thread.name, "my (thread)");
        assert_eq!(thread.ticks, 400);
        assert_eq!(thread.last_cpu, Some(7));
    }

    #[test]
    fn bounded_smallest_keeps_smallest_and_caps_examination() {
        // Under the keep bound: everything, sorted, exact total.
        let (kept, total, truncated) = bounded_smallest([9, 3, 7, 3].into_iter(), 256, 65_536);
        assert_eq!(kept, vec![3, 7, 9]);
        assert_eq!(total, 4);
        // Duplicates dropped count as truncation (conservative:
        // real task/fd names are unique, so this never fires
        // on genuine /proc data).
        assert!(truncated);
        let (kept, total, truncated) = bounded_smallest([9, 3, 7].into_iter(), 256, 65_536);
        assert_eq!((kept, total, truncated), (vec![3, 7, 9], 3, false));
        // Over keep: smallest retained regardless of arrival
        // order, total exact, truncation flagged.
        let (kept, total, truncated) = bounded_smallest(
            (0..10_000u32).rev(),
            MAX_THREADS_LISTED,
            MAX_INSPECT_DIR_ITEMS,
        );
        assert_eq!(kept.len(), MAX_THREADS_LISTED);
        assert_eq!(kept[0], 0);
        assert_eq!(*kept.last().unwrap(), MAX_THREADS_LISTED as u32 - 1);
        assert_eq!(total, 10_000);
        assert!(truncated);
        // Hostile count: examination saturates at the cap
        // instead of iterating a million entries per refresh;
        // total is then a floor and truncation says so.
        let (kept, total, truncated) = bounded_smallest(0..1_000_000u32, 256, 65_536);
        assert_eq!(kept.len(), 256);
        assert_eq!(total, 65_536);
        assert!(truncated);
        // Degenerate keep.
        let (kept, total, truncated) = bounded_smallest([1, 2].into_iter(), 0, 65_536);
        assert!(kept.is_empty() && total == 2 && truncated);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_inspection_refuses_reused_identity() {
        let pid = std::process::id();
        let insp = inspect_process(pid);
        assert!(insp.available && !insp.name.is_empty() && insp.start_ticks != 0);
        let identity = crate::ProcessIdentity {
            pid,
            name: insp.name.clone(),
            start_ticks: insp.start_ticks,
        };
        let ok = inspect_process_verified(&identity).unwrap();
        assert_eq!(ok.name, insp.name);
        assert_eq!(ok.start_ticks, insp.start_ticks);
        // Same pid, different start time = a reused pid: refuse
        // and disclose nothing of the live process.
        let reused = crate::ProcessIdentity {
            start_ticks: insp.start_ticks + 1,
            ..identity.clone()
        };
        assert!(inspect_process_verified(&reused).is_err());
        let renamed = crate::ProcessIdentity {
            name: "not-this-process".into(),
            ..identity
        };
        assert!(inspect_process_verified(&renamed).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inspect_self_is_real() {
        let pid = std::process::id();
        let insp = inspect_process(pid);
        assert!(insp.available, "{:?}", insp.notes);
        assert!(insp.thread_total >= 1);
        assert!(insp.threads.iter().any(|t| t.tid == pid));
        assert!(insp.fd_total >= 3);
        assert!(insp.affinity.is_some());
        assert!(insp.exe.is_some());
        assert!(!insp.summary_line().is_empty());
        let missing = inspect_process(u32::MAX - 1);
        assert!(!missing.available);
    }

    #[test]
    fn parser_strictness_hostile_bodies() {
        // Signal mask: only canonical 1..=16 hex digits.
        assert!(decode_signal_mask("+1").is_empty());
        assert!(decode_signal_mask("10000000000000000").is_empty());
        assert!(decode_signal_mask("").is_empty());
        assert_eq!(decode_signal_mask("0000000000000001").len(), 1);
        // CPU list: empty segments are malformed, not skipped.
        assert_eq!(parse_cpu_list("0,,1"), None);
        assert_eq!(parse_cpu_list("0-1,"), None);
        assert_eq!(parse_cpu_list("0-1,3"), Some(vec![0, 1, 3]));
        // Duplicate malformed lines do not erase good readings;
        // wrong units are refused.
        let status = "VmHWM:\t  1024 kB\nVmHWM:\t  garbage\nvoluntary_ctxt_switches:\t7\nvoluntary_ctxt_switches:\tnope\nCpus_allowed_list:\t0-1\nCpus_allowed_list:\tbad\n";
        let fields = parse_status_fields(status);
        assert_eq!(fields.peak_rss_kb, Some(1024));
        assert_eq!(fields.voluntary_ctx_switches, Some(7));
        assert_eq!(fields.affinity, Some(vec![0, 1]));
        assert_eq!(parse_status_fields("VmPeak:\t 5 MB\n").peak_vsize_kb, None);
        let smaps = "Rss:\t 10 kB\nRss:\t xx kB\nPss:\t 4 kB\n";
        let mem = parse_smaps_rollup(smaps);
        assert_eq!(mem.rss_kb, Some(10));
        assert_eq!(mem.pss_kb, Some(4));
        // Limits rows/lines are capped.
        let mut body = String::from("Limit Soft Hard Units\n");
        for i in 0..1000 {
            body.push_str(&format!("Max thing {i} 1 2 units\n"));
        }
        body.push_str(&format!("{} 1 2 units\n", "x".repeat(600)));
        assert!(parse_limits(&body).len() <= 256);
    }

    #[test]
    fn chief1141_format_cpu_list_max_boundary() {
        assert_eq!(format_cpu_list(&[u32::MAX]), u32::MAX.to_string());
        assert_eq!(
            format_cpu_list(&[u32::MAX, u32::MAX - 1, u32::MAX]),
            format!("{}-{}", u32::MAX - 1, u32::MAX)
        );
        assert_eq!(format_cpu_list(&[0, u32::MAX]), format!("0,{}", u32::MAX));
    }
}
