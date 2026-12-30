//! Windows process controls for Task Manager: suspend/resume and
//! priority-class get/set, plus per-process I/O counters.
//!
//! Like [`crate::windows_com`] and [`crate::windows_mouse`], the
//! pure model (priority-class values, nice-value mapping, access
//! masks, error hints, counter layout) is compiled and unit-tested
//! on every OS; only the Win32/NT FFI inside is `cfg(windows)`.
//! Off Windows every operation refuses honestly — Unix callers use
//! SIGSTOP/SIGCONT and `renice` (see `crabby-task-manager`), and
//! this module does not pretend those are the same machinery.
//!
//! Suspend/resume has no documented Win32 API. It uses
//! `NtSuspendProcess` / `NtResumeProcess` from `ntdll.dll`, loaded
//! dynamically with `LoadLibraryW` + `GetProcAddress` (the same
//! pattern `windows.rs` uses for DPI APIs) so a missing export is
//! an honest error, never a link-time or load-time failure of the
//! whole app. The handle is opened with the least access each
//! operation needs (`PROCESS_SUSPEND_RESUME` for suspend/resume,
//! `PROCESS_SET_INFORMATION` for `SetPriorityClass`,
//! `PROCESS_QUERY_INFORMATION` for reads) and closed on every path.
//!
//! Caller responsibility: refusing pid 0/1 and the caller's own
//! process (suspending yourself or a critical system process can
//! hang the session) belongs to the caller — Task Manager's
//! `kill_guard` does it before asking here. This layer only
//! refuses pid 0 outright (the System Idle Process is never a
//! valid target) and otherwise lets the OS enforce ownership and
//! privilege, reporting its refusal verbatim-ish (code + hint).

/// Windows priority classes, ordered lowest to highest. The
/// `windows_value` constants are the documented
/// `*_PRIORITY_CLASS` values for `Get/SetPriorityClass`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PriorityClass {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
    Realtime,
}

impl PriorityClass {
    pub const ALL: [Self; 6] = [
        Self::Idle,
        Self::BelowNormal,
        Self::Normal,
        Self::AboveNormal,
        Self::High,
        Self::Realtime,
    ];

    /// Documented `*_PRIORITY_CLASS` constant.
    pub fn windows_value(self) -> u32 {
        match self {
            Self::Idle => 0x0000_0040,        // IDLE_PRIORITY_CLASS
            Self::BelowNormal => 0x0000_4000, // BELOW_NORMAL_PRIORITY_CLASS
            Self::Normal => 0x0000_0020,      // NORMAL_PRIORITY_CLASS
            Self::AboveNormal => 0x0000_8000, // ABOVE_NORMAL_PRIORITY_CLASS
            Self::High => 0x0000_0080,        // HIGH_PRIORITY_CLASS
            Self::Realtime => 0x0000_0100,    // REALTIME_PRIORITY_CLASS
        }
    }

    /// Inverse of [`Self::windows_value`]. `GetPriorityClass` can
    /// also return 0 on failure (with `GetLastError` set); unknown
    /// values map to `None`, never to a guessed class.
    pub fn from_windows_value(value: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.windows_value() == value)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::BelowNormal => "Below normal",
            Self::Normal => "Normal",
            Self::AboveNormal => "Above normal",
            Self::High => "High",
            Self::Realtime => "Realtime",
        }
    }

    /// Representative Unix nice value for this class, so the
    /// cross-platform nice-based API (agent `set_priority`, undo
    /// capture) can round-trip a class: `for_nice(rep) == class`
    /// for every class. It is an approximation for display/undo,
    /// not a real nice value Windows tracks.
    pub fn representative_nice(self) -> i32 {
        match self {
            Self::Idle => 19,
            Self::BelowNormal => 10,
            Self::Normal => 0,
            Self::AboveNormal => -7,
            Self::High => -12,
            Self::Realtime => -20,
        }
    }

    /// Class for a requested nice value (-20..=19; out-of-range
    /// values clamp to the nearest band — range validation is the
    /// caller's job). Bands are coarse on purpose: Windows has
    /// six classes, not forty nice levels, so several nice values
    /// land on the same class and the read-back class is what
    /// gets reported.
    pub fn for_nice(nice: i32) -> Self {
        match nice {
            i32::MIN..=-15 => Self::Realtime,
            -14..=-10 => Self::High,
            -9..=-5 => Self::AboveNormal,
            -4..=4 => Self::Normal,
            5..=14 => Self::BelowNormal,
            _ => Self::Idle,
        }
    }

    /// One step up (`raise = true`) or down the class ladder, for
    /// the UI Priority +/- buttons. Stepping up never *enters*
    /// Realtime: a realtime process can starve the whole system,
    /// so the stepper caps at High and Realtime is reachable only
    /// through an explicit nice <= -15 request (which the OS then
    /// privilege-gates). Stepping down from Realtime lands on
    /// High. At either end the class is returned unchanged so the
    /// caller can report "already at ...".
    pub fn stepped(self, raise: bool) -> Self {
        let idx = Self::ALL.iter().position(|c| *c == self).unwrap_or(2);
        let next = if raise {
            // Cap at High (index 4) unless already Realtime.
            (idx + 1).min(if self == Self::Realtime { 5 } else { 4 })
        } else {
            idx.saturating_sub(1)
        };
        Self::ALL[next]
    }
}

/// Which control operation is being performed; determines the
/// least-privilege `OpenProcess` access mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessControlOp {
    Suspend,
    Resume,
    GetPriority,
    SetPriority,
    IoCounters,
}

impl ProcessControlOp {
    /// `PROCESS_*` access mask for `OpenProcess`.
    pub fn access_mask(self) -> u32 {
        const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
        const PROCESS_SET_INFORMATION: u32 = 0x0200;
        const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
        match self {
            Self::Suspend | Self::Resume => PROCESS_SUSPEND_RESUME,
            Self::SetPriority => PROCESS_SET_INFORMATION,
            Self::GetPriority | Self::IoCounters => PROCESS_QUERY_INFORMATION,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Suspend => "suspend",
            Self::Resume => "resume",
            Self::GetPriority => "read priority class of",
            Self::SetPriority => "set priority class of",
            Self::IoCounters => "read I/O counters of",
        }
    }
}

/// Friendly hint for the Win32 errors these calls realistically
/// produce. `None` for anything else — the numeric code is still
/// reported by callers.
pub fn win32_error_hint(code: u32) -> Option<&'static str> {
    match code {
        5 => {
            Some("access denied (another user's or a protected process; elevation may be required)")
        }
        6 => Some("invalid handle"),
        87 => Some("invalid parameter (no such process?)"),
        _ => None,
    }
}

/// Friendly hint for NTSTATUS values from
/// `NtSuspendProcess`/`NtResumeProcess` (success is >= 0).
pub fn ntstatus_hint(status: i32) -> Option<&'static str> {
    match status as u32 {
        0xC000_0022 => {
            Some("access denied (another user's or a protected process; elevation may be required)")
        }
        0xC000_0008 => Some("invalid handle"),
        0xC000_010A => Some("process is terminating"),
        _ => None,
    }
}

/// Per-process I/O counters (`GetProcessIoCounters` /
/// `IO_COUNTERS`). Transfer counts cover *all* I/O the process
/// issued (files, pipes, devices), not disk alone — callers must
/// not label them "disk I/O". Counters are cumulative since
/// process start; rates need two samples.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessIoCounters {
    pub read_operations: u64,
    pub write_operations: u64,
    pub other_operations: u64,
    pub read_transfer_bytes: u64,
    pub write_transfer_bytes: u64,
    pub other_transfer_bytes: u64,
}

impl ProcessIoCounters {
    /// Field order of the Win32 `IO_COUNTERS` struct (six
    /// `ULONGLONG`s, 48 bytes, no padding).
    pub fn from_raw(raw: [u64; 6]) -> Self {
        Self {
            read_operations: raw[0],
            write_operations: raw[1],
            other_operations: raw[2],
            read_transfer_bytes: raw[3],
            write_transfer_bytes: raw[4],
            other_transfer_bytes: raw[5],
        }
    }

    /// Counter delta since `earlier`, saturating per field: a
    /// counter reset/wrap reads as 0 for that field, never as a
    /// huge wrapped rate.
    pub fn delta_since(self, earlier: Self) -> Self {
        Self {
            read_operations: self.read_operations.saturating_sub(earlier.read_operations),
            write_operations: self
                .write_operations
                .saturating_sub(earlier.write_operations),
            other_operations: self
                .other_operations
                .saturating_sub(earlier.other_operations),
            read_transfer_bytes: self
                .read_transfer_bytes
                .saturating_sub(earlier.read_transfer_bytes),
            write_transfer_bytes: self
                .write_transfer_bytes
                .saturating_sub(earlier.write_transfer_bytes),
            other_transfer_bytes: self
                .other_transfer_bytes
                .saturating_sub(earlier.other_transfer_bytes),
        }
    }

    pub fn to_raw(self) -> [u64; 6] {
        [
            self.read_operations,
            self.write_operations,
            self.other_operations,
            self.read_transfer_bytes,
            self.write_transfer_bytes,
            self.other_transfer_bytes,
        ]
    }
}

fn refuse_pid_zero(pid: u32, op: ProcessControlOp) -> Result<(), String> {
    if pid == 0 {
        Err(format!(
            "refusing to {} pid 0 (System Idle Process)",
            op.label()
        ))
    } else {
        Ok(())
    }
}

/// Defense in depth for state-changing ops: pid 1 (init/System)
/// and our own process are refused here too, not only by the
/// caller's kill guard — suspending either can hang the session,
/// and a caller bug must not be able to do it through this layer.
fn refuse_dangerous_pid(pid: u32, op: ProcessControlOp) -> Result<(), String> {
    refuse_pid_zero(pid, op)?;
    if pid == 1 {
        return Err(format!("refusing to {} pid 1 (system process)", op.label()));
    }
    if pid == std::process::id() {
        return Err(format!("refusing to {} our own process", op.label()));
    }
    Ok(())
}

#[cfg(not(windows))]
fn unsupported(op: ProcessControlOp) -> String {
    format!(
        "cannot {} a process here: Windows process-control machinery \
         (NtSuspendProcess/SetPriorityClass) is not available on this platform",
        op.label()
    )
}

/// Suspend every thread of `pid` (`NtSuspendProcess`). Reversible
/// with [`resume_process`]; suspending a process that holds locks
/// other processes wait on can stall them, so callers confirm
/// first.
pub fn suspend_process(pid: u32) -> Result<(), String> {
    refuse_dangerous_pid(pid, ProcessControlOp::Suspend)?;
    #[cfg(windows)]
    {
        win::suspend_resume(pid, true)
    }
    #[cfg(not(windows))]
    {
        Err(unsupported(ProcessControlOp::Suspend))
    }
}

/// Resume a process suspended with [`suspend_process`]
/// (`NtResumeProcess`).
pub fn resume_process(pid: u32) -> Result<(), String> {
    refuse_dangerous_pid(pid, ProcessControlOp::Resume)?;
    #[cfg(windows)]
    {
        win::suspend_resume(pid, false)
    }
    #[cfg(not(windows))]
    {
        Err(unsupported(ProcessControlOp::Resume))
    }
}

/// Current priority class of `pid` (`GetPriorityClass`).
/// `None` off Windows or when the OS refuses the read — unknown
/// is reported as unknown, never guessed.
pub fn priority_class(pid: u32) -> Option<PriorityClass> {
    if pid == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        win::get_priority_class(pid).ok()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Set `pid`'s priority class (`SetPriorityClass`) and return
/// the class read back afterwards when readable. The read-back
/// matters: without `SE_INC_BASE_PRIORITY_NAME` privilege,
/// Windows may not grant Realtime, and the caller must report
/// the class actually in effect, not the one requested. When
/// the read-back itself is refused, the requested class is
/// returned (the set call itself reported success).
pub fn set_priority_class(pid: u32, class: PriorityClass) -> Result<PriorityClass, String> {
    refuse_dangerous_pid(pid, ProcessControlOp::SetPriority)?;
    #[cfg(windows)]
    {
        win::set_priority_class(pid, class)
    }
    #[cfg(not(windows))]
    {
        let _ = class;
        Err(unsupported(ProcessControlOp::SetPriority))
    }
}

/// Cumulative I/O counters for `pid` (`GetProcessIoCounters`).
/// `None` off Windows or when the OS refuses the read.
pub fn process_io_counters(pid: u32) -> Option<ProcessIoCounters> {
    if pid == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        win::io_counters(pid).ok()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
mod win {
    use super::{
        ntstatus_hint, win32_error_hint, PriorityClass, ProcessControlOp, ProcessIoCounters,
    };
    use std::ffi::c_void;

    type Handle = *mut c_void;
    type Dword = u32;
    type Bool = i32;
    type NtStatus = i32;
    type NtProcessFn = unsafe extern "system" fn(Handle) -> NtStatus;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: Dword, inherit: Bool, pid: Dword) -> Handle;
        fn CloseHandle(handle: Handle) -> Bool;
        fn GetLastError() -> Dword;
        fn GetPriorityClass(process: Handle) -> Dword;
        fn SetPriorityClass(process: Handle, class: Dword) -> Bool;
        fn GetProcessIoCounters(process: Handle, counters: *mut [u64; 6]) -> Bool;
        fn LoadLibraryW(name: *const u16) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    }

    /// RAII process handle: closed on every path, including
    /// early returns and panics.
    struct ProcessHandle(Handle);

    impl Drop for ProcessHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: handle came from OpenProcess and is
                // closed exactly once, here.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        foundation::text::wide(s)
    }

    fn last_error(op: ProcessControlOp, pid: u32) -> String {
        // SAFETY: GetLastError has no preconditions.
        let code = unsafe { GetLastError() };
        match win32_error_hint(code) {
            Some(hint) => format!(
                "could not {} pid {pid}: Windows error {code} ({hint})",
                op.label()
            ),
            None => format!("could not {} pid {pid}: Windows error {code}", op.label()),
        }
    }

    fn open(pid: u32, op: ProcessControlOp) -> Result<ProcessHandle, String> {
        // SAFETY: plain Win32 call; inherit=false, pid is a value.
        let handle = unsafe { OpenProcess(op.access_mask(), 0, pid) };
        if handle.is_null() {
            Err(last_error(op, pid))
        } else {
            Ok(ProcessHandle(handle))
        }
    }

    /// Resolve `NtSuspendProcess`/`NtResumeProcess` from
    /// ntdll.dll at call time. The library handle is deliberately
    /// not freed: ntdll is mapped into every Windows process for
    /// its whole lifetime, and unloading could race other
    /// threads resolving the same export.
    fn nt_process_fn(suspend: bool) -> Result<NtProcessFn, String> {
        let name = if suspend {
            "NtSuspendProcess"
        } else {
            "NtResumeProcess"
        };
        // SAFETY: NUL-terminated wide/byte strings; the returned
        // address, when non-null, is the documented NT export
        // with the `NtStatus(HANDLE)` signature.
        unsafe {
            let ntdll = LoadLibraryW(wide("ntdll.dll").as_ptr());
            if ntdll.is_null() {
                return Err(format!(
                    "could not load ntdll.dll to resolve {name}: Windows error {}",
                    GetLastError()
                ));
            }
            let mut cname = name.as_bytes().to_vec();
            cname.push(0);
            let addr = GetProcAddress(ntdll, cname.as_ptr());
            if addr.is_null() {
                return Err(format!(
                    "{name} is not exported by ntdll.dll on this Windows version"
                ));
            }
            Ok(std::mem::transmute::<*mut c_void, NtProcessFn>(addr))
        }
    }

    pub fn suspend_resume(pid: u32, suspend: bool) -> Result<(), String> {
        let op = if suspend {
            ProcessControlOp::Suspend
        } else {
            ProcessControlOp::Resume
        };
        let handle = open(pid, op)?;
        let f = nt_process_fn(suspend)?;
        // SAFETY: handle is a live process handle opened with
        // PROCESS_SUSPEND_RESUME; f is the resolved NT export.
        let status = unsafe { f(handle.0) };
        if status >= 0 {
            Ok(())
        } else {
            match ntstatus_hint(status) {
                Some(hint) => Err(format!(
                    "could not {} pid {pid}: NTSTATUS 0x{:08X} ({hint})",
                    op.label(),
                    status as u32
                )),
                None => Err(format!(
                    "could not {} pid {pid}: NTSTATUS 0x{:08X}",
                    op.label(),
                    status as u32
                )),
            }
        }
    }

    pub fn get_priority_class(pid: u32) -> Result<PriorityClass, String> {
        let op = ProcessControlOp::GetPriority;
        let handle = open(pid, op)?;
        // SAFETY: live process handle with PROCESS_QUERY_INFORMATION.
        let value = unsafe { GetPriorityClass(handle.0) };
        if value == 0 {
            return Err(last_error(op, pid));
        }
        PriorityClass::from_windows_value(value)
            .ok_or_else(|| format!("pid {pid} reported unknown priority class value 0x{value:08X}"))
    }

    pub fn set_priority_class(pid: u32, class: PriorityClass) -> Result<PriorityClass, String> {
        let op = ProcessControlOp::SetPriority;
        {
            let handle = open(pid, op)?;
            // SAFETY: live process handle with
            // PROCESS_SET_INFORMATION; class is a documented
            // *_PRIORITY_CLASS constant.
            if unsafe { SetPriorityClass(handle.0, class.windows_value()) } == 0 {
                return Err(last_error(op, pid));
            }
        }
        // Read back with a separate least-privilege handle (see
        // the public wrapper's docs). A refused read-back does
        // not undo a successful set.
        Ok(get_priority_class(pid).unwrap_or(class))
    }

    pub fn io_counters(pid: u32) -> Result<ProcessIoCounters, String> {
        let op = ProcessControlOp::IoCounters;
        let handle = open(pid, op)?;
        let mut raw = [0u64; 6];
        // SAFETY: live process handle with
        // PROCESS_QUERY_INFORMATION; raw is exactly the 48-byte
        // IO_COUNTERS layout (six ULONGLONGs).
        if unsafe { GetProcessIoCounters(handle.0, &mut raw) } == 0 {
            return Err(last_error(op, pid));
        }
        Ok(ProcessIoCounters::from_raw(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn priority_class_windows_values_round_trip() {
        // Documented *_PRIORITY_CLASS constants.
        assert_eq!(PriorityClass::Idle.windows_value(), 0x40);
        assert_eq!(PriorityClass::BelowNormal.windows_value(), 0x4000);
        assert_eq!(PriorityClass::Normal.windows_value(), 0x20);
        assert_eq!(PriorityClass::AboveNormal.windows_value(), 0x8000);
        assert_eq!(PriorityClass::High.windows_value(), 0x80);
        assert_eq!(PriorityClass::Realtime.windows_value(), 0x100);
        for class in PriorityClass::ALL {
            assert_eq!(
                PriorityClass::from_windows_value(class.windows_value()),
                Some(class)
            );
        }
        // 0 is GetPriorityClass's failure return, not a class.
        assert_eq!(PriorityClass::from_windows_value(0), None);
        assert_eq!(PriorityClass::from_windows_value(0xFFFF), None);
        // Ladder order is by class, not by constant value.
        assert!(PriorityClass::Idle < PriorityClass::Normal);
        assert!(PriorityClass::Normal < PriorityClass::Realtime);
    }

    #[test]
    fn nice_mapping_bands_and_round_trip() {
        assert_eq!(PriorityClass::for_nice(-20), PriorityClass::Realtime);
        assert_eq!(PriorityClass::for_nice(-15), PriorityClass::Realtime);
        assert_eq!(PriorityClass::for_nice(-14), PriorityClass::High);
        assert_eq!(PriorityClass::for_nice(-10), PriorityClass::High);
        assert_eq!(PriorityClass::for_nice(-9), PriorityClass::AboveNormal);
        assert_eq!(PriorityClass::for_nice(-5), PriorityClass::AboveNormal);
        assert_eq!(PriorityClass::for_nice(-4), PriorityClass::Normal);
        assert_eq!(PriorityClass::for_nice(0), PriorityClass::Normal);
        assert_eq!(PriorityClass::for_nice(4), PriorityClass::Normal);
        assert_eq!(PriorityClass::for_nice(5), PriorityClass::BelowNormal);
        assert_eq!(PriorityClass::for_nice(14), PriorityClass::BelowNormal);
        assert_eq!(PriorityClass::for_nice(15), PriorityClass::Idle);
        assert_eq!(PriorityClass::for_nice(19), PriorityClass::Idle);
        // Every class's representative nice maps back to itself,
        // so agent undo (restore previous nice) restores the class.
        for class in PriorityClass::ALL {
            assert_eq!(PriorityClass::for_nice(class.representative_nice()), class);
        }
        // Monotonic: a lower nice never maps to a lower class.
        for nice in -20..19 {
            assert!(PriorityClass::for_nice(nice) >= PriorityClass::for_nice(nice + 1));
        }
    }

    #[test]
    fn stepper_never_enters_realtime() {
        assert_eq!(
            PriorityClass::Normal.stepped(true),
            PriorityClass::AboveNormal
        );
        assert_eq!(
            PriorityClass::AboveNormal.stepped(true),
            PriorityClass::High
        );
        // Capped: High is the highest class the stepper offers.
        assert_eq!(PriorityClass::High.stepped(true), PriorityClass::High);
        assert_eq!(
            PriorityClass::Realtime.stepped(true),
            PriorityClass::Realtime
        );
        assert_eq!(PriorityClass::Realtime.stepped(false), PriorityClass::High);
        assert_eq!(
            PriorityClass::Normal.stepped(false),
            PriorityClass::BelowNormal
        );
        assert_eq!(PriorityClass::Idle.stepped(false), PriorityClass::Idle);
    }

    #[test]
    fn access_masks_are_least_privilege() {
        assert_eq!(ProcessControlOp::Suspend.access_mask(), 0x0800);
        assert_eq!(ProcessControlOp::Resume.access_mask(), 0x0800);
        assert_eq!(ProcessControlOp::SetPriority.access_mask(), 0x0200);
        assert_eq!(ProcessControlOp::GetPriority.access_mask(), 0x0400);
        assert_eq!(ProcessControlOp::IoCounters.access_mask(), 0x0400);
        // No operation asks for PROCESS_ALL_ACCESS (0x1F0FFF-ish).
        for op in [
            ProcessControlOp::Suspend,
            ProcessControlOp::Resume,
            ProcessControlOp::GetPriority,
            ProcessControlOp::SetPriority,
            ProcessControlOp::IoCounters,
        ] {
            assert_eq!(op.access_mask().count_ones(), 1);
        }
    }

    #[test]
    fn error_hints_cover_realistic_failures() {
        assert!(win32_error_hint(5).unwrap().contains("access denied"));
        assert!(win32_error_hint(87).unwrap().contains("no such process"));
        assert_eq!(win32_error_hint(12345), None);
        assert!(ntstatus_hint(0xC000_0022u32 as i32)
            .unwrap()
            .contains("access denied"));
        assert_eq!(ntstatus_hint(0), None);
    }

    #[test]
    fn io_counters_layout() {
        assert_eq!(std::mem::size_of::<[u64; 6]>(), 48);
        let c = ProcessIoCounters::from_raw([1, 2, 3, 4000, 5000, 6000]);
        assert_eq!(c.read_operations, 1);
        assert_eq!(c.write_operations, 2);
        assert_eq!(c.other_operations, 3);
        assert_eq!(c.read_transfer_bytes, 4000);
        assert_eq!(c.write_transfer_bytes, 5000);
        assert_eq!(c.other_transfer_bytes, 6000);
        assert_eq!(c.to_raw(), [1, 2, 3, 4000, 5000, 6000]);
    }

    #[test]
    fn pid_zero_refused_everywhere() {
        assert!(suspend_process(0).is_err());
        assert!(resume_process(0).is_err());
        assert!(set_priority_class(0, PriorityClass::Normal).is_err());
        assert_eq!(priority_class(0), None);
        assert_eq!(process_io_counters(0), None);
    }

    #[cfg(not(windows))]
    #[test]
    fn off_windows_refuses_honestly() {
        let e = suspend_process(4242).unwrap_err();
        assert!(e.contains("not available on this platform"), "{e}");
        assert!(resume_process(4242).is_err());
        assert!(set_priority_class(4242, PriorityClass::High).is_err());
        assert_eq!(priority_class(4242), None);
        assert_eq!(process_io_counters(4242), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_self_priority_and_io_counters_readable() {
        // Read-only checks against our own process: no suspend
        // (would hang the test) and no priority change.
        let me = std::process::id();
        assert!(priority_class(me).is_some());
        let io = process_io_counters(me).expect("own I/O counters");
        assert!(io.read_operations + io.write_operations > 0);
    }

    #[test]
    fn dangerous_pids_refused_for_state_changes() {
        assert!(suspend_process(0).is_err());
        assert!(suspend_process(1).is_err());
        assert!(suspend_process(std::process::id()).is_err());
        assert!(resume_process(1).is_err());
        assert!(set_priority_class(1, PriorityClass::Idle).is_err());
        assert!(set_priority_class(std::process::id(), PriorityClass::Idle).is_err());
        let a = ProcessIoCounters::from_raw([10, 5, 0, 100, 50, 0]);
        let b = ProcessIoCounters::from_raw([3, 9, 0, 40, 80, 0]);
        assert_eq!(b.delta_since(a).to_raw(), [0, 4, 0, 0, 30, 0]);
    }
}
