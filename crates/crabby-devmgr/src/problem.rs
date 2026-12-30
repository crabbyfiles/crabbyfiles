//! Device problem codes and driver-state planning (pure, read-only).
//!
//! This module is a *planner*: it explains problem codes, compares
//! driver versions, flags duplicate/conflicting device records, and
//! builds ordered remediation plans. It executes nothing — no driver
//! is installed, enabled, rolled back, or restarted from here, and
//! Crabby still has no driver-store integration (see `diagnosis`).
//!
//! Honesty rules:
//! - The Windows `CM_PROB_*` table below is reference data for the
//!   well-known codes this crate is confident about. A code that is
//!   not in the table is reported as unknown; its meaning is never
//!   guessed or fabricated.
//! - Assessments derived from Crabby's own [`Status`] and property
//!   rows are labelled *inferred* ("code-28-like"), because on
//!   Linux/macOS no Windows problem code was read from anywhere.
//!   Only an explicit `Problem code` property (which the Windows
//!   backend records from `CM_Get_DevNode_Status`) counts as
//!   *reported*.
//! - Missing driver version/date/signature data stays missing: the
//!   planner says "unknown" instead of assuming a candidate driver
//!   is newer, older, or signed.

use crate::diagnosis::Severity;
use crate::{Category, Device, Status};
use std::cmp::Ordering;
use std::collections::BTreeMap;

// ---------- Windows CM_PROB_* reference table ----------

/// The fix that most commonly resolves a problem code. This is
/// guidance for planning, not a guarantee for any specific device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UsualFix {
    /// No fix needed (device is fine, or state is transient).
    None,
    /// Enable the device.
    Enable,
    /// Install or reinstall the driver.
    ReinstallDriver,
    /// Restart the machine / device stack.
    Restart,
    /// Remove the device record and rescan for hardware changes.
    RemoveAndRescan,
    /// Check firmware/BIOS settings or update firmware.
    Firmware,
    /// Inspect hardware, cabling, resources, or logs first.
    Investigate,
}

impl UsualFix {
    pub fn label(self) -> &'static str {
        match self {
            UsualFix::None => "No action",
            UsualFix::Enable => "Enable device",
            UsualFix::ReinstallDriver => "Install/reinstall driver",
            UsualFix::Restart => "Restart",
            UsualFix::RemoveAndRescan => "Remove and rescan",
            UsualFix::Firmware => "Check firmware",
            UsualFix::Investigate => "Investigate",
        }
    }
}

/// One row of the `CM_PROB_*` reference table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProblemCodeInfo {
    /// Numeric problem code as reported by `CM_Get_DevNode_Status`.
    pub code: u32,
    /// Symbolic name, e.g. `CM_PROB_FAILED_INSTALL`.
    pub name: &'static str,
    /// Plain-language meaning.
    pub meaning: &'static str,
    /// Typical remediation steps, in the order to try them.
    pub remediation: &'static [&'static str],
    pub severity: Severity,
    pub usual_fix: UsualFix,
    /// A restart is the usual (or a required part of the) fix.
    pub restart_usual: bool,
    /// Installing/reinstalling the driver is the usual fix.
    pub reinstall_usual: bool,
    /// Enabling the device is the usual fix.
    pub enable_usual: bool,
}

const fn info(
    code: u32,
    name: &'static str,
    meaning: &'static str,
    remediation: &'static [&'static str],
    severity: Severity,
    usual_fix: UsualFix,
) -> ProblemCodeInfo {
    ProblemCodeInfo {
        code,
        name,
        meaning,
        remediation,
        severity,
        usual_fix,
        restart_usual: matches!(usual_fix, UsualFix::Restart),
        reinstall_usual: matches!(usual_fix, UsualFix::ReinstallDriver),
        enable_usual: matches!(usual_fix, UsualFix::Enable),
    }
}

/// Reference table of well-known Windows problem codes.
///
/// Deliberately a subset: codes this crate is not confident about
/// are omitted and therefore look up as unknown, rather than being
/// described from a half-remembered definition. Meanings are
/// paraphrases, not Microsoft's exact Device Manager strings.
static PROBLEM_CODES: &[ProblemCodeInfo] = &[
    info(
        0,
        "CM_PROB_NONE",
        "No problem; the device is working.",
        &["No action needed."],
        Severity::Ok,
        UsualFix::None,
    ),
    info(
        1,
        "CM_PROB_NOT_CONFIGURED",
        "The device is not configured correctly.",
        &[
            "Update or reinstall the driver.",
            "Remove the device and scan for hardware changes.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        2,
        "CM_PROB_DEVLOADER_FAILED",
        "The driver loader for this device failed.",
        &[
            "Update or reinstall the driver.",
            "Check that the parent bus device is working.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        3,
        "CM_PROB_OUT_OF_MEMORY",
        "The driver may be corrupted, or the system is low on memory or resources.",
        &[
            "Restart to clear resource pressure, then recheck.",
            "Reinstall the driver if the code persists.",
        ],
        Severity::Problem,
        UsualFix::Restart,
    ),
    info(
        4,
        "CM_PROB_ENTRY_IS_WRONG_TYPE",
        "The device is not working properly; a driver or registry entry may be corrupted.",
        &[
            "Reinstall the driver.",
            "If it persists, remove the device and rescan.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        5,
        "CM_PROB_LACKED_ARBITRATOR",
        "The driver needs a resource that the system cannot manage.",
        &[
            "Update the driver and system firmware.",
            "Remove the device and scan for hardware changes.",
        ],
        Severity::Problem,
        UsualFix::Investigate,
    ),
    info(
        6,
        "CM_PROB_BOOT_CONFIG_CONFLICT",
        "The boot configuration for this device conflicts with other devices.",
        &[
            "Update the driver.",
            "Check firmware settings for conflicting resource assignments.",
        ],
        Severity::Problem,
        UsualFix::Investigate,
    ),
    info(
        7,
        "CM_PROB_FAILED_FILTER",
        "A filter driver for this device could not be loaded.",
        &[
            "Reinstall the driver package, including any filter drivers.",
            "Check for recently installed software that adds device filters.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        8,
        "CM_PROB_DEVLOADER_NOT_FOUND",
        "The driver loader for this device is missing.",
        &[
            "Reinstall the driver.",
            "Check that the parent bus device is working.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        9,
        "CM_PROB_INVALID_DATA",
        "The device firmware is reporting its resources incorrectly, so the system cannot identify it properly.",
        &[
            "Update the device/system firmware.",
            "Contact the hardware vendor if the code persists.",
        ],
        Severity::Problem,
        UsualFix::Firmware,
    ),
    info(
        10,
        "CM_PROB_FAILED_START",
        "The device cannot start.",
        &[
            "Update or reinstall the driver.",
            "Restart, then check whether the device starts.",
            "Check hardware seating/cabling if it still fails.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        11,
        "CM_PROB_LIAR",
        "The device failed during operation or start-up.",
        &[
            "Restart and recheck.",
            "Update or reinstall the driver.",
            "Suspect failing hardware if it recurs.",
        ],
        Severity::Problem,
        UsualFix::Investigate,
    ),
    info(
        12,
        "CM_PROB_NORMAL_CONFLICT",
        "The device cannot find enough free resources to use.",
        &[
            "Disable or remove a conflicting device, then rescan.",
            "Update firmware so resources are assigned correctly.",
        ],
        Severity::Problem,
        UsualFix::Investigate,
    ),
    info(
        13,
        "CM_PROB_NOT_VERIFIED",
        "The system cannot verify the resources this device uses.",
        &[
            "Reinstall the driver.",
            "Remove the device and scan for hardware changes.",
        ],
        Severity::Warning,
        UsualFix::ReinstallDriver,
    ),
    info(
        14,
        "CM_PROB_NEED_RESTART",
        "The device cannot work properly until the computer is restarted.",
        &["Restart the computer, then recheck the device."],
        Severity::Warning,
        UsualFix::Restart,
    ),
    info(
        15,
        "CM_PROB_REENUMERATION",
        "The device is being re-enumerated; this is usually transient.",
        &["Wait, then refresh the device list."],
        Severity::Info,
        UsualFix::None,
    ),
    info(
        16,
        "CM_PROB_PARTIAL_LOG_CONF",
        "The system cannot identify all the resources this device uses.",
        &[
            "Update or reinstall the driver.",
            "Remove the device and scan for hardware changes.",
        ],
        Severity::Warning,
        UsualFix::ReinstallDriver,
    ),
    info(
        17,
        "CM_PROB_UNKNOWN_RESOURCE",
        "The driver is requesting an unknown resource type.",
        &[
            "Update the driver to a version for this OS.",
            "Check firmware updates for the device.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        18,
        "CM_PROB_REINSTALL",
        "The drivers for this device need to be reinstalled.",
        &["Reinstall the driver, then restart if prompted."],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        19,
        "CM_PROB_REGISTRY",
        "Registry information for this device is incomplete or damaged.",
        &[
            "Remove the device and scan for hardware changes.",
            "Reinstall the driver.",
        ],
        Severity::Problem,
        UsualFix::RemoveAndRescan,
    ),
    info(
        20,
        "CM_PROB_VXDLDR",
        "A legacy driver loader failure (historical, pre-NT driver model).",
        &["Reinstall a current driver for this OS."],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        21,
        "CM_PROB_WILL_BE_REMOVED",
        "The system is in the process of removing this device.",
        &["Restart to finish the removal, then rescan if the device should return."],
        Severity::Info,
        UsualFix::Restart,
    ),
    info(
        22,
        "CM_PROB_DISABLED",
        "The device is disabled.",
        &["Enable the device if it is needed."],
        Severity::Warning,
        UsualFix::Enable,
    ),
    info(
        23,
        "CM_PROB_DEVLOADER_NOT_READY",
        "The driver loader is not ready, or the device is not present/working or lacks drivers.",
        &[
            "Restart and recheck.",
            "Reinstall the driver if the code persists.",
        ],
        Severity::Warning,
        UsualFix::Restart,
    ),
    info(
        24,
        "CM_PROB_DEVICE_NOT_THERE",
        "The device is not present, is not working properly, or does not have all its drivers installed.",
        &[
            "Reconnect the device if it is removable.",
            "Install the driver, then scan for hardware changes.",
        ],
        Severity::Warning,
        UsualFix::Investigate,
    ),
    info(
        25,
        "CM_PROB_MOVED",
        "The device is being set up again after moving to a new location in the device tree.",
        &["Wait for setup to finish, then refresh."],
        Severity::Info,
        UsualFix::None,
    ),
    info(
        26,
        "CM_PROB_TOO_EARLY",
        "The device is still being set up; enumeration is not finished.",
        &["Wait, then refresh the device list."],
        Severity::Info,
        UsualFix::None,
    ),
    info(
        27,
        "CM_PROB_NO_VALID_LOG_CONF",
        "The device has no valid logical configuration.",
        &[
            "Reinstall the driver.",
            "Update system firmware.",
        ],
        Severity::Problem,
        UsualFix::Investigate,
    ),
    info(
        28,
        "CM_PROB_FAILED_INSTALL",
        "The drivers for this device are not installed.",
        &[
            "Install the vendor/OS driver for this hardware.",
            "Scan for hardware changes after installing.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        29,
        "CM_PROB_HARDWARE_DISABLED",
        "The device is disabled in firmware/BIOS, so the OS cannot enable it.",
        &["Enable the device in firmware/BIOS setup, then restart."],
        Severity::Warning,
        UsualFix::Firmware,
    ),
    info(
        30,
        "CM_PROB_CANT_SHARE_IRQ",
        "The device is using an interrupt that another device needs and cannot share.",
        &[
            "Update the driver and firmware.",
            "Move the device to another slot/port if possible.",
        ],
        Severity::Problem,
        UsualFix::Investigate,
    ),
    info(
        31,
        "CM_PROB_FAILED_ADD",
        "The device is not working properly because its driver could not be loaded.",
        &[
            "Update or reinstall the driver.",
            "Restart, then recheck.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        32,
        "CM_PROB_DISABLED_SERVICE",
        "A driver service for this device has been disabled.",
        &[
            "Reinstall the driver to restore its service.",
            "Check whether the service was disabled deliberately.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        33,
        "CM_PROB_TRANSLATION_FAILED",
        "Resource translation for this device failed; its resources could not be determined.",
        &[
            "Update the driver and system firmware.",
            "Remove the device and scan for hardware changes.",
        ],
        Severity::Problem,
        UsualFix::Investigate,
    ),
    info(
        34,
        "CM_PROB_NO_SOFTCONFIG",
        "The device needs manual configuration and cannot be configured automatically.",
        &[
            "Configure the device manually per vendor instructions.",
            "Update firmware/driver for automatic configuration support.",
        ],
        Severity::Warning,
        UsualFix::Investigate,
    ),
    info(
        35,
        "CM_PROB_BIOS_TABLE",
        "System firmware does not contain enough information to configure this device.",
        &[
            "Update the system firmware/BIOS.",
            "Contact the system vendor if no update exists.",
        ],
        Severity::Problem,
        UsualFix::Firmware,
    ),
    info(
        36,
        "CM_PROB_IRQ_TRANSLATION_FAILED",
        "Interrupt translation for this device failed.",
        &[
            "Update the driver and system firmware.",
            "Remove the device and scan for hardware changes.",
        ],
        Severity::Problem,
        UsualFix::Investigate,
    ),
    info(
        37,
        "CM_PROB_FAILED_DRIVER_ENTRY",
        "The driver could not be initialized (its entry point failed).",
        &[
            "Reinstall the driver.",
            "Try a different driver version if it recurs.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        38,
        "CM_PROB_DRIVER_FAILED_PRIOR_UNLOAD",
        "A previous instance of the driver is still in memory, so this instance cannot load.",
        &["Restart the computer, then recheck."],
        Severity::Warning,
        UsualFix::Restart,
    ),
    info(
        39,
        "CM_PROB_DRIVER_FAILED_LOAD",
        "The driver could not be loaded; it may be corrupted or missing.",
        &["Reinstall the driver."],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        40,
        "CM_PROB_DRIVER_SERVICE_KEY_INVALID",
        "Registry information for the driver service is invalid.",
        &[
            "Remove the device and scan for hardware changes.",
            "Reinstall the driver.",
        ],
        Severity::Problem,
        UsualFix::RemoveAndRescan,
    ),
    info(
        41,
        "CM_PROB_LEGACY_SERVICE_NO_DEVICES",
        "The driver loaded but cannot find the hardware device.",
        &[
            "Reconnect the device if removable.",
            "Reinstall the correct driver for this hardware.",
        ],
        Severity::Warning,
        UsualFix::Investigate,
    ),
    info(
        42,
        "CM_PROB_DUPLICATE_DEVICE",
        "A duplicate device was detected in the system.",
        &[
            "Restart and recheck; duplicates often clear.",
            "Remove the stale duplicate record and rescan.",
        ],
        Severity::Warning,
        UsualFix::RemoveAndRescan,
    ),
    info(
        43,
        "CM_PROB_FAILED_POST_START",
        "The device reported problems and was stopped.",
        &[
            "Restart and recheck.",
            "Update or reinstall the driver.",
            "Suspect failing hardware if it recurs across drivers.",
        ],
        Severity::Problem,
        UsualFix::Investigate,
    ),
    info(
        44,
        "CM_PROB_HALTED",
        "An application or service has shut down this hardware device.",
        &[
            "Restart the computer.",
            "Check for software that powers down this device.",
        ],
        Severity::Warning,
        UsualFix::Restart,
    ),
    info(
        45,
        "CM_PROB_PHANTOM",
        "The hardware device is not currently connected to the computer.",
        &[
            "Reconnect the device.",
            "Remove the stale record if the device is gone for good.",
        ],
        Severity::Info,
        UsualFix::Investigate,
    ),
    info(
        46,
        "CM_PROB_SYSTEM_SHUTDOWN",
        "The device is unavailable because the system is shutting down.",
        &["No action; recheck after the next boot."],
        Severity::Info,
        UsualFix::None,
    ),
    info(
        47,
        "CM_PROB_HELD_FOR_EJECT",
        "The device has been prepared for safe removal but has not been removed yet.",
        &["Remove the device, or restart to use it again."],
        Severity::Info,
        UsualFix::Restart,
    ),
    info(
        48,
        "CM_PROB_DRIVER_BLOCKED",
        "The driver was blocked from starting because it is known to have problems with this OS.",
        &[
            "Install an updated driver from the vendor.",
            "Do not force the blocked driver to load.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        49,
        "CM_PROB_REGISTRY_TOO_LARGE",
        "The system hive is too large or new devices cannot be added to it.",
        &[
            "Remove stale device records, then rescan.",
            "Free system resources and restart.",
        ],
        Severity::Problem,
        UsualFix::Investigate,
    ),
    info(
        50,
        "CM_PROB_SETPROPERTIES_FAILED",
        "Properties for this device could not be applied; it may not work properly.",
        &[
            "Remove the device and scan for hardware changes.",
            "Reinstall the driver.",
        ],
        Severity::Warning,
        UsualFix::RemoveAndRescan,
    ),
    info(
        51,
        "CM_PROB_WAITING_ON_DEPENDENCY",
        "The device is waiting on another device or service to start.",
        &[
            "Check the parent/dependency device for its own problem code.",
            "Restart and recheck.",
        ],
        Severity::Warning,
        UsualFix::Investigate,
    ),
    info(
        52,
        "CM_PROB_UNSIGNED_DRIVER",
        "The driver signature could not be verified; the driver may be unsigned or corrupted.",
        &[
            "Install a signed driver from the vendor.",
            "Do not bypass signature enforcement for an untrusted driver.",
        ],
        Severity::Problem,
        UsualFix::ReinstallDriver,
    ),
    info(
        53,
        "CM_PROB_USED_BY_DEBUGGER",
        "The device is reserved for use by a kernel debugger.",
        &["No action unless debugging was not intended; then disable kernel debugging and restart."],
        Severity::Info,
        UsualFix::Investigate,
    ),
    info(
        54,
        "CM_PROB_DEVICE_RESET",
        "The device failed and is being reset.",
        &[
            "Wait for the reset, then refresh.",
            "Update the driver if resets recur.",
        ],
        Severity::Warning,
        UsualFix::Investigate,
    ),
];

/// Result of looking a code up in the reference table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProblemCodeLookup {
    Known(&'static ProblemCodeInfo),
    /// Not in the reference table. The meaning is not guessed.
    Unknown {
        code: u32,
    },
}

impl ProblemCodeLookup {
    pub fn code(self) -> u32 {
        match self {
            ProblemCodeLookup::Known(i) => i.code,
            ProblemCodeLookup::Unknown { code } => code,
        }
    }
    pub fn info(self) -> Option<&'static ProblemCodeInfo> {
        match self {
            ProblemCodeLookup::Known(i) => Some(i),
            ProblemCodeLookup::Unknown { .. } => None,
        }
    }
    pub fn is_known(self) -> bool {
        self.info().is_some()
    }
    /// Severity for planning. An unknown non-zero code is a warning
    /// to investigate — not proof of a specific fault.
    pub fn severity(self) -> Severity {
        match self {
            ProblemCodeLookup::Known(i) => i.severity,
            ProblemCodeLookup::Unknown { code: 0 } => Severity::Ok,
            ProblemCodeLookup::Unknown { .. } => Severity::Warning,
        }
    }
    pub fn summary(self) -> String {
        match self {
            ProblemCodeLookup::Known(i) => {
                format!("Code {} ({}): {}", i.code, i.name, i.meaning)
            }
            ProblemCodeLookup::Unknown { code } => format!(
                "Code {code}: not in Crabby's problem-code reference table; meaning unknown, not guessed."
            ),
        }
    }
}

/// Look up a Windows problem code. Codes outside the reference
/// table return [`ProblemCodeLookup::Unknown`].
pub fn lookup_problem_code(code: u32) -> ProblemCodeLookup {
    match PROBLEM_CODES.iter().find(|i| i.code == code) {
        Some(i) => ProblemCodeLookup::Known(i),
        None => ProblemCodeLookup::Unknown { code },
    }
}

/// Every code in the reference table, ascending.
pub fn known_problem_codes() -> &'static [ProblemCodeInfo] {
    PROBLEM_CODES
}

// ---------- per-device problem assessment ----------

/// Where an assessment's problem code came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssessmentSource {
    /// Read from an explicit `Problem code` property recorded by
    /// enumeration (the Windows backend does this).
    Reported,
    /// Inferred from Crabby [`Status`]/properties. The code is
    /// "code-N-like", not a code any OS reported.
    Inferred,
    /// No problem indicated; no code applies.
    None,
}

impl AssessmentSource {
    pub fn label(self) -> &'static str {
        match self {
            AssessmentSource::Reported => "reported",
            AssessmentSource::Inferred => "inferred",
            AssessmentSource::None => "none",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProblemAssessment {
    pub device_id: String,
    pub device_name: String,
    pub source: AssessmentSource,
    /// Reported or inferred code; `None` when no code applies or
    /// the evidence does not support naming one.
    pub code: Option<u32>,
    pub severity: Severity,
    pub headline: String,
    pub explanation: String,
    pub remediation: Vec<String>,
}

impl ProblemAssessment {
    pub fn lookup(&self) -> Option<ProblemCodeLookup> {
        self.code.map(lookup_problem_code)
    }
    pub fn is_problem(&self) -> bool {
        self.severity >= Severity::Warning
    }
}

fn property_ci<'a>(d: &'a Device, keys: &[&str]) -> Option<&'a str> {
    // Duplicate/alias keys carrying different values are
    // ambiguous evidence, not first-wins (proof168): a second
    // "Error code" must not be silently shadowed by "Problem
    // code", nor a conflicting Signature by Driver signed.
    let mut found: Option<&str> = None;
    for (k, v) in d.properties.iter().take(8192) {
        if keys.iter().any(|want| k.eq_ignore_ascii_case(want)) {
            match found {
                None => found = Some(v.as_str()),
                Some(prev) if prev == v.as_str() => {}
                Some(_) => return None,
            }
        }
    }
    found
}

fn clean_id(d: &Device) -> String {
    crate::sanitize_untrusted(
        &crate::redact_device_field(d, &crate::sanitize_untrusted(&d.id, 512)),
        512,
    )
}
fn clean_name(d: &Device) -> String {
    crate::redact_device_field(d, &crate::sanitize_untrusted(&d.name, 256))
}

fn truthy(s: &str) -> Option<bool> {
    if s.len() > 64 {
        return None;
    }
    // Exact value only (case-insensitive): padded/NBSP/format
    // spellings are not enumeration's boolean (proof168).
    match s.to_ascii_lowercase().as_str() {
        // No signature vocabulary here: "Restart required=signed"
        // is not a boolean, and must not mint a restart/code.
        "yes" | "true" | "1" | "required" => Some(true),
        "no" | "false" | "0" | "not required" => Some(false),
        _ => None,
    }
}

/// Parenthetical text that contradicts the numeric code
/// ("28 (working properly)", "0 (drivers not installed)",
/// "43 (drivers not installed)", "28 (CM_PROB_DISABLED)") is
/// contradictory evidence, not a clean reported code.
fn parenthetical_contradicts(code: u32, inner: &str) -> bool {
    let lower = inner.to_ascii_lowercase();
    let upper = inner.to_ascii_uppercase();
    // A named CM_PROB_* for a different code contradicts.
    for info in PROBLEM_CODES {
        if upper.contains(info.name) && info.code != code {
            return true;
        }
    }
    // Specific phrases belong to specific codes.
    let specific: &[(&str, &[u32])] = &[
        ("not installed", &[28]),
        ("no driver", &[28]),
        ("missing driver", &[28]),
        ("disabled in firmware", &[29]),
        ("disabled in bios", &[29]),
        ("not enabled", &[22, 29]),
        ("disabled", &[22, 29]),
        ("restart", &[14, 21, 38, 44, 47]),
        ("unsigned", &[52]),
        ("signature", &[52]),
        ("cannot start", &[10]),
        ("failed to start", &[10]),
        ("not connected", &[45]),
        ("phantom", &[45]),
        ("blocked", &[48]),
        ("duplicate", &[42]),
        ("not present", &[24, 45]),
    ];
    for (phrase, allowed) in specific {
        if lower.contains(phrase) && !allowed.contains(&code) {
            return true;
        }
    }
    if code == 0 {
        // Negative wording contradicts "no problem", once
        // negated forms ("no problem") are removed.
        let scrubbed = lower
            .replace("no problem", "")
            .replace("no error", "")
            .replace("no issues", "")
            .replace("not a problem", "");
        [
            "failed",
            "error",
            "problem",
            "not working",
            "missing",
            "stopped",
            "cannot",
            "not enabled",
        ]
        .iter()
        .any(|w| scrubbed.contains(w))
    } else {
        // Positive wording contradicts a non-zero code, once
        // negated forms ("not working") are removed.
        let scrubbed = lower
            .replace("not working", "")
            .replace("not enabled", "")
            .replace("no longer working", "");
        [
            "working properly",
            "no problem",
            "no error",
            "no issues",
            "operating normally",
            "working",
            "enabled",
        ]
        .iter()
        .any(|w| scrubbed.contains(w))
    }
}

/// Parse one problem-code value. Accepts `28`, `Code 28`, and
/// `0x1c` spellings, optionally with one consistent
/// parenthetical. HRESULT-shaped values (`0x80070005`,
/// `2147942405`) are not CM_PROB codes and never parse as one:
/// CM_PROB values are small, so anything past `0xFFFF` refuses.
fn parse_code_value(raw: &str) -> Option<u32> {
    // Canonical spellings are short ("28 (drivers not
    // installed)"); an over-long value is garbage evidence, not
    // something to scan/collect whole (the digit collect below
    // previously cloned a mega-digit value before length checks).
    if raw.len() > 256 {
        return None;
    }
    // ASCII padding only: NBSP/format padding is not enumeration's
    // spelling, and format chars anywhere refuse the value.
    if raw.chars().any(|c| {
        c.is_control()
            || (c as u32 & 0xffff) >= 0xfffe
            || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
    }) {
        return None;
    }
    let t = raw.trim_matches(|c| c == ' ' || c == '\t');
    let t = t
        .strip_prefix("Code ")
        .or_else(|| t.strip_prefix("code "))
        .unwrap_or(t);
    if t.starts_with(' ') || t.starts_with('\t') {
        return None;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        // Hex digits only: from_str_radix would accept a leading
        // '+', and inner padding is not a code.
        if hex.is_empty()
            || hex.len() > 8
            || !hex.bytes().all(|b| b.is_ascii_hexdigit())
            || (hex.len() > 1 && hex.starts_with('0'))
        {
            return None;
        }
        return u32::from_str_radix(hex, 16).ok().filter(|c| *c <= 0xffff);
    }
    // Canonical decimal, optionally followed by one balanced
    // parenthetical: "28 (drivers not installed)".
    let digits: String = t
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .take(11)
        .collect();
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) || digits.len() > 10 {
        return None;
    }
    let code: u32 = digits.parse().ok()?;
    if code > 0xffff {
        return None;
    }
    let rest = &t[digits.len()..];
    if !rest.is_empty() {
        let inner = rest.strip_prefix(" (").and_then(|r| r.strip_suffix(')'))?;
        if inner.is_empty()
            || inner.contains(['(', ')'])
            || inner.chars().any(|c| c.is_ascii_digit())
            || parenthetical_contradicts(code, inner)
        {
            // "0 (device failed, code 43)" is contradictory evidence,
            // not a clean code 0.
            return None;
        }
    }
    Some(code)
}

/// Problem-code rows split by provenance: canonical CM_PROB keys
/// vs the generic `Error code` key, whose HRESULT-shaped values
/// are not CM_PROB evidence at all (uncertain, and no conflict
/// with a canonical code), while a small parseable `Error code`
/// still conflicts with a differing canonical row.
#[derive(Default)]
struct CodeRows<'a> {
    canonical: Option<&'a str>,
    canonical_conflict: bool,
    error_parseable: Option<(&'a str, u32)>,
    error_conflict: bool,
    error_unparseable: bool,
}

fn code_rows(d: &Device) -> CodeRows<'_> {
    let mut rows = CodeRows::default();
    for (k, v) in d.properties.iter().take(8192) {
        if ["Problem code", "ProblemCode", "CM_PROB"]
            .iter()
            .any(|w| k.eq_ignore_ascii_case(w))
        {
            match rows.canonical {
                None => rows.canonical = Some(v.as_str()),
                Some(prev) if prev == v.as_str() => {}
                Some(_) => rows.canonical_conflict = true,
            }
        } else if k.eq_ignore_ascii_case("Error code") {
            match parse_code_value(v) {
                Some(code) => match rows.error_parseable {
                    None => rows.error_parseable = Some((v.as_str(), code)),
                    Some((prev, _)) if prev == v.as_str() => {}
                    Some(_) => rows.error_conflict = true,
                },
                None => {
                    if !v.trim().is_empty() {
                        rows.error_unparseable = true;
                    }
                }
            }
        }
    }
    rows
}

/// Parse an explicit problem-code property, if enumeration recorded
/// one. Returns `None` when absent, ambiguous, or unparseable —
/// never a guessed code.
pub fn reported_problem_code(d: &Device) -> Option<u32> {
    let rows = code_rows(d);
    if rows.canonical_conflict || rows.error_conflict {
        return None;
    }
    if let Some(raw) = rows.canonical {
        if let Some((error_raw, _)) = rows.error_parseable {
            if error_raw != raw {
                return None;
            }
        }
        return parse_code_value(raw);
    }
    rows.error_parseable.map(|(_, code)| code)
}

fn driver_unsigned(d: &Device) -> bool {
    property_ci(d, &["Driver signed", "Signed", "Signature"]).is_some_and(|v| {
        ["no", "false", "0", "unsigned", "not signed"]
            .iter()
            .any(|w| v.eq_ignore_ascii_case(w))
    })
}
fn clean_driver(d: &Device) -> bool {
    d.driver.as_deref().is_some_and(|v| {
        let v = v.trim();
        !v.is_empty()
            && v == d.driver.as_deref().unwrap_or("")
            && !v.eq_ignore_ascii_case("unknown")
            && !v.eq_ignore_ascii_case("none")
            && !v.eq_ignore_ascii_case("n/a")
            && !v.eq_ignore_ascii_case("null")
            && !v.eq_ignore_ascii_case("not installed")
            && v != "-"
            && v.len() <= 512 * 4
            && v.chars().count() <= 512
            && crate::sanitize_untrusted(v, 513) == v
    })
}
fn restart_required(d: &Device) -> bool {
    property_ci(d, &["Restart required", "Needs restart", "Reboot required"])
        .and_then(truthy)
        .unwrap_or(false)
}

/// Tri-state evidence: conflicting/unknown restart or signature
/// values, garbage problem codes, and negative presence rows must
/// not resolve to "fine" on a Working device.
#[derive(Clone, Copy, Default)]
pub(crate) struct Evidence {
    pub restart_required: bool,
    pub unsigned: bool,
    /// Restart/signature present but conflicting or unrecognized.
    pub uncertain: bool,
    pub negative_presence: bool,
    pub garbage_code: bool,
}

fn property_state<'a>(d: &'a Device, keys: &[&str]) -> Option<Option<&'a str>> {
    let mut found: Option<&str> = None;
    let mut present = false;
    for (k, v) in d.properties.iter().take(8192) {
        if keys.iter().any(|w| k.eq_ignore_ascii_case(w)) {
            present = true;
            match found {
                None => found = Some(v.as_str()),
                Some(prev) if prev == v.as_str() => {}
                Some(_) => return Some(None),
            }
        }
    }
    present.then_some(found)
}

/// Evidence keys in folded-flat form, for near-miss detection.
const EVIDENCE_KEY_FLATS: &[&str] = &[
    "problemcode",
    "cmprob",
    "errorcode",
    "restartrequired",
    "needsrestart",
    "rebootrequired",
    "driversigned",
    "signed",
    "signature",
    "present",
    "connected",
    "enabled",
    "mounted",
    "state",
    "power",
    "hardwaredisabled",
    "firmwaredisabled",
];

const EVIDENCE_KEYS: &[&str] = &[
    "Problem code",
    "ProblemCode",
    "CM_PROB",
    "Error code",
    "Restart required",
    "Needs restart",
    "Reboot required",
    "Driver signed",
    "Signed",
    "Signature",
    "Present",
    "Connected",
    "Enabled",
    "Mounted",
    "State",
    "Power",
    "Hardware disabled",
    "Firmware disabled",
];

/// A key that folds to an evidence key but is not spelled
/// canonically ("Problem code " trailing space, homoglyph
/// "Pr\u{43e}blem code", "Restart-required"): the evidence is
/// uncertain, never silently ignored into a Working verdict and
/// never repaired into the canonical row either.
fn near_miss_evidence_key(key: &str) -> bool {
    if EVIDENCE_KEYS.iter().any(|w| key.eq_ignore_ascii_case(w)) {
        return false;
    }
    let trimmed =
        key.trim_matches(|c: char| c.is_whitespace() || crate::is_untrusted_format_char(c));
    if trimmed.len() > 64 {
        return false;
    }
    let flat: String = trimmed
        .chars()
        .filter_map(crate::inventory::fold_alnum)
        .collect();
    EVIDENCE_KEY_FLATS.contains(&flat.as_str())
}

pub(crate) fn evidence(d: &Device) -> Evidence {
    let mut ev = Evidence::default();
    match property_state(d, &["Restart required", "Needs restart", "Reboot required"]) {
        Some(Some(v)) => match truthy(v) {
            Some(b) => ev.restart_required = b,
            None => ev.uncertain = true,
        },
        Some(None) => ev.uncertain = true,
        None => {}
    }
    match property_state(d, &["Driver signed", "Signed", "Signature"]) {
        Some(Some(v))
            if ["no", "false", "0", "unsigned", "not signed"]
                .iter()
                .any(|w| v.eq_ignore_ascii_case(w)) =>
        {
            ev.unsigned = true
        }
        Some(Some(v))
            if ["yes", "true", "1", "signed"]
                .iter()
                .any(|w| v.eq_ignore_ascii_case(w)) => {}
        Some(_) => ev.uncertain = true,
        None => {}
    }
    // One pass (not one per key), and no lowercase copy of a
    // potentially mega-value per matching row.
    for (k, v) in d.properties.iter().take(8192) {
        if !v.trim().is_empty() && near_miss_evidence_key(k) {
            ev.uncertain = true;
        }
        if [
            "Present",
            "Connected",
            "Enabled",
            "Mounted",
            "State",
            "Power",
        ]
        .iter()
        .any(|key| k.eq_ignore_ascii_case(key))
            && [
                "no",
                "false",
                "off",
                "disabled",
                "offline",
                "not present",
                "not connected",
                "not mounted",
                "absent",
            ]
            .iter()
            .any(|w| v.trim().eq_ignore_ascii_case(w))
        {
            ev.negative_presence = true;
        }
    }
    let rows = code_rows(d);
    if rows.error_unparseable {
        // HRESULT/garbage "Error code": uncertain evidence, not
        // a CM_PROB code and not silence either.
        ev.uncertain = true;
        ev.garbage_code = true;
    }
    if !problem_evidence_ambiguous(d)
        && rows
            .canonical
            .is_some_and(|v| !v.trim().is_empty() && parse_code_value(v).is_none())
    {
        ev.garbage_code = true;
    }
    ev
}

fn clean_manufacturer(d: &Device) -> bool {
    d.manufacturer.as_deref().is_some_and(|v| {
        let v = v.trim();
        !v.is_empty()
            && v == d.manufacturer.as_deref().unwrap_or("")
            && !v.eq_ignore_ascii_case("unknown")
            && !v.eq_ignore_ascii_case("none")
            && !v.eq_ignore_ascii_case("n/a")
            && !v.eq_ignore_ascii_case("null")
            && !v.eq_ignore_ascii_case("not installed")
            && v != "-"
            && v.len() <= 512 * 4
            && v.chars().count() <= 512
            && crate::sanitize_untrusted(v, 513) == v
    })
}

fn driver_not_applicable(d: &Device) -> bool {
    // Category and bus must agree: a spoofed bus="cpu" on a Network
    // device must not exempt it from needing a driver.
    matches!(d.category, Category::Processors | Category::Firmware)
        && [
            "cpu",
            "dmi",
            "system_profiler",
            "windows",
            "acpi",
            "platform",
        ]
        .iter()
        .any(|b| d.bus.eq_ignore_ascii_case(b))
}

/// Scan free-text error/detail properties for a few unambiguous
/// phrases. Only used for `Unknown` status, and always labelled
/// inferred; absence of a phrase yields no code.
fn inferred_code_from_text(d: &Device) -> Option<u32> {
    // Capped haystack: truncate each value to the remaining
    // budget before lowercasing, and bound the property scan, so
    // a hostile record cannot make assessment quadratic/unbounded.
    let mut hay = String::new();
    for (k, v) in d.properties.iter().take(256) {
        if hay.len() >= 8192 {
            break;
        }
        let mut kend = k.len().min(128);
        while kend > 0 && !k.is_char_boundary(kend) {
            kend -= 1;
        }
        let k = k[..kend].to_ascii_lowercase();
        if k.contains("error") || k.contains("problem") || k.contains("detail") {
            let room = 8192usize.saturating_sub(hay.len());
            let mut end = room.min(v.len());
            while end > 0 && !v.is_char_boundary(end) {
                end -= 1;
            }
            hay.push_str(&v[..end].to_ascii_lowercase());
            hay.push('\n');
        }
    }
    if hay.is_empty()
        || hay.contains("did not fail")
        || hay.contains("not failed")
        || hay.contains("no problem")
        || hay.contains("working properly")
        || hay.contains("not a phantom")
        || hay.contains("previously")
        || hay.contains("no longer")
        || hay.contains("resolved")
        || hay.contains("verify succeeded")
        || hay.contains("verification succeeded")
        || hay.contains("blocked: no")
        || hay.contains("not blocked")
    {
        return None;
    }
    if hay.contains("cannot start") || hay.contains("failed to start") {
        Some(10)
    } else if hay.contains("reported problems") || hay.contains("stopped by") {
        Some(43)
    } else if hay.contains("not connected") || hay.contains("phantom device") {
        Some(45)
    } else if hay.contains("blocked from starting") || hay.contains("driver blocked") {
        Some(48)
    } else if hay.lines().any(|l| {
        l.contains("signature")
            && (l.contains("unsigned")
                || l.contains("not signed")
                || l.contains("cannot verify")
                || l.contains("failed to verify")
                || l.contains("could not be verified"))
    }) {
        Some(52)
    } else if hay.contains("disabled in firmware") || hay.contains("disabled in bios") {
        Some(29)
    } else {
        None
    }
}

fn assessment_from_code(
    d: &Device,
    source: AssessmentSource,
    code: u32,
    context: &str,
) -> ProblemAssessment {
    let lookup = lookup_problem_code(code);
    let (headline, explanation, remediation) = match lookup.info() {
        Some(i) => {
            let like = if source == AssessmentSource::Inferred {
                "-like (inferred, not read from Windows)"
            } else {
                ""
            };
            (
                format!("Code {}{}: {}", i.code, like, i.meaning),
                format!("{context} Reference: {} — {}", i.name, i.meaning),
                i.remediation.iter().map(|s| s.to_string()).collect(),
            )
        }
        None => (
            format!("Unknown problem code {code}"),
            format!(
                "{context} Code {code} is not in Crabby's reference table, so its meaning is not guessed."
            ),
            vec![
                "Check the OS device properties / event log for this code's text.".into(),
                "Update or reinstall the driver only after identifying the code.".into(),
            ],
        ),
    };
    ProblemAssessment {
        device_id: clean_id(d),
        device_name: clean_name(d),
        source,
        code: Some(code),
        severity: lookup.severity(),
        headline,
        explanation,
        remediation,
    }
}

/// Assess one device: reported code if enumeration recorded one,
/// otherwise an explicitly-labelled inference from status and
/// properties.
pub(crate) fn problem_evidence_ambiguous(d: &Device) -> bool {
    // Past the scan bound evidence is truncated, not conflicting:
    // 8193 benign rows must not fabricate a conflict verdict.
    // Truncation is disclosed separately in assess_device.
    // An HRESULT-shaped "Error code" is not CM_PROB evidence, so
    // it cannot conflict with a canonical code either.
    let rows = code_rows(d);
    rows.canonical_conflict
        || rows.error_conflict
        || match (rows.canonical, rows.error_parseable) {
            (Some(raw), Some((error_raw, _))) => raw != error_raw,
            _ => false,
        }
}
pub fn assess_device(d: &Device) -> ProblemAssessment {
    let mut a = assess_primary(d);
    compose_flags(d, &mut a);
    a
}

/// Compose every material flag the primary verdict did not already
/// represent. The primary selection is first-match (reported code,
/// then status), so without this pass co-occurring flags mask each
/// other: a reported code hid restart/unsigned, code 0 + restart
/// hid unsigned/presence, missing-driver (Info) hid a presence
/// conflict (Warning), and Disabled/NoDriver hid both. Severity is
/// the max of the primary verdict and each composed flag; soft
/// evidence gaps (uncertain/garbage/truncated/missing fields) only
/// raise an otherwise-Ok verdict to Info and are disclosed in the
/// explanation, never invented into a fault.
fn compose_flags(d: &Device, a: &mut ProblemAssessment) {
    let ev = evidence(d);
    let text = format!("{} {}", a.headline, a.explanation).to_ascii_lowercase();
    let add_step = |a: &mut ProblemAssessment, step: &str| {
        a.remediation.retain(|s| s != "No action needed.");
        if !a.remediation.iter().any(|s| s == step) {
            a.remediation.push(step.into());
        }
    };
    // Material flags: headline, explanation, remediation, Warning floor.
    let material: [(bool, &str, &str, &str); 3] = [
        (
            ev.restart_required && a.code != Some(14) && !text.contains("restart"),
            "restart required",
            "Its properties also say a restart is required.",
            "Restart the system to finish the pending change.",
        ),
        (
            ev.unsigned && a.code != Some(52) && !text.contains("unsigned")
                && !text.contains("signature"),
            "driver unsigned",
            "Its properties also say the driver is unsigned.",
            "Install a signed driver from the manufacturer.",
        ),
        (
            ev.negative_presence
                && d.status == Status::Working
                && !text.contains("presence")
                && !text.contains("not present"),
            "presence evidence conflicts",
            "Its properties also say it is not present/connected/enabled; the contradiction is not resolved in the device's favour.",
            "Refresh enumeration and check the OS device properties.",
        ),
    ];
    for (applies, label, sentence, step) in material {
        if applies {
            a.severity = a.severity.max(Severity::Warning);
            a.headline = format!("{}; {label}", a.headline);
            a.explanation = format!("{} {sentence}", a.explanation);
            add_step(a, step);
            if label == "driver unsigned" {
                add_step(a, "Do not disable signature enforcement permanently.");
            }
        }
    }
    // Soft gaps: disclose; Info floor only.
    let soft: [(bool, &str); 2] = [
        (
            (ev.uncertain || ev.garbage_code || d.properties.len() > 8192)
                && !text.contains("incomplete")
                && !text.contains("conflicting or unrecognized")
                && !text.contains("truncated")
                && !text.contains("not examined"),
            "Restart/signature/problem-code evidence is also conflicting, unrecognized, or past the 8192-row scan bound.",
        ),
        (
            d.status == Status::Working
                && !driver_not_applicable(d)
                && (!clean_driver(d) || !clean_manufacturer(d))
                && !text.contains("evidence is missing"),
            "Driver/manufacturer evidence is also missing, so this is not an unqualified working verdict.",
        ),
    ];
    for (applies, sentence) in soft {
        if applies {
            if a.severity == Severity::Ok {
                a.severity = Severity::Info;
            }
            a.explanation = format!("{} {sentence}", a.explanation);
        }
    }
}

fn assess_primary(d: &Device) -> ProblemAssessment {
    if problem_evidence_ambiguous(d) {
        // Compose with status: a NoDriver device with conflicting
        // codes is still a Problem needing a driver, not a mere
        // Warning to investigate.
        let (severity, mut remediation) = match d.status {
            Status::NoDriver if !driver_not_applicable(d) => (
                Severity::Problem,
                vec!["Install the vendor/OS driver package for this hardware, then rescan.".into()],
            ),
            Status::Disabled => (
                Severity::Warning,
                vec!["Enable the device if you need it.".into()],
            ),
            _ => (Severity::Warning, Vec::new()),
        };
        remediation
            .push("Check the OS device properties / event log to resolve the conflict.".into());
        return ProblemAssessment {
            device_id: clean_id(d), device_name: clean_name(d),
            source: AssessmentSource::Reported, code: None,
            severity,
            headline: "Conflicting problem codes reported".into(),
            explanation: format!("Enumeration recorded conflicting problem-code properties; neither copy is trusted, so this is not reported as working properly. Status is {}.", d.status.label()),
            remediation,
        };
    }
    if let Some(code) = reported_problem_code(d) {
        if code == 0 && d.status != Status::Working {
            return ProblemAssessment {
                device_id: clean_id(d), device_name: clean_name(d),
                source: AssessmentSource::Reported, code: Some(0),
                severity: Severity::Warning,
                headline: "Problem code 0 conflicts with device status".into(),
                explanation: format!("Enumeration reported code 0 but status is {}; the contradiction is not resolved in the device's favour.", d.status.label()),
                remediation: vec!["Refresh enumeration and check the OS device properties.".into()],
            };
        }
        if code == 0 {
            // Code 0 does not override contradictory evidence.
            if restart_required(d) {
                return assessment_from_code(
                    d,
                    AssessmentSource::Inferred,
                    14,
                    "Enumeration reported problem code 0 but its properties say a restart is required.",
                );
            }
            if driver_unsigned(d) {
                return ProblemAssessment {
                    device_id: clean_id(d), device_name: clean_name(d),
                    source: AssessmentSource::Reported, code: Some(0),
                    severity: Severity::Warning,
                    headline: "Driver signature not verified".into(),
                    explanation: "Enumeration reported problem code 0 but its properties say the driver is unsigned.".into(),
                    remediation: vec!["Install a signed driver from the manufacturer.".into()],
                };
            }
            let ev = evidence(d);
            if ev.negative_presence {
                return ProblemAssessment {
                    device_id: clean_id(d), device_name: clean_name(d),
                    source: AssessmentSource::Reported, code: Some(0),
                    severity: Severity::Warning,
                    headline: "Working status conflicts with presence evidence".into(),
                    explanation: "Enumeration reported problem code 0 but its properties say the device is not present/connected/enabled.".into(),
                    remediation: vec!["Refresh enumeration and check the OS device properties.".into()],
                };
            }
            if ev.uncertain || d.properties.len() > 8192 {
                return ProblemAssessment {
                    device_id: clean_id(d), device_name: clean_name(d),
                    source: AssessmentSource::Reported, code: Some(0),
                    severity: Severity::Info,
                    headline: "No problem reported, but evidence is incomplete".into(),
                    explanation: "Enumeration reported problem code 0; restart/signature evidence is conflicting, unrecognized, or past the scan bound, so this is not an unqualified working verdict.".into(),
                    remediation: vec!["Refresh enumeration and check the OS device properties.".into()],
                };
            }
            if !driver_not_applicable(d) && (!clean_driver(d) || !clean_manufacturer(d)) {
                return ProblemAssessment {
                    device_id: clean_id(d),
                    device_name: clean_name(d),
                    source: AssessmentSource::Reported,
                    code: Some(0),
                    severity: Severity::Info,
                    headline: "No problem reported, but driver evidence is missing".into(),
                    explanation:
                        "Enumeration reported problem code 0; no bound driver was reported.".into(),
                    remediation: vec![
                        "Refresh enumeration and check the OS device properties.".into()
                    ],
                };
            }
            return ProblemAssessment {
                device_id: clean_id(d),
                device_name: clean_name(d),
                source: AssessmentSource::Reported,
                code: Some(0),
                severity: Severity::Ok,
                headline: "No problem reported".into(),
                explanation: "Enumeration reported problem code 0.".into(),
                remediation: vec!["No action needed.".into()],
            };
        }
        let mut a = assessment_from_code(
            d,
            AssessmentSource::Reported,
            code,
            "Enumeration reported this problem code.",
        );
        if d.status == Status::NoDriver && a.severity < Severity::Warning {
            a.severity = Severity::Warning;
            a.explanation = format!(
                "{} Status is also {}; the missing-driver state is not hidden by the code's lower severity.",
                a.explanation,
                d.status.label()
            );
        }
        if d.status == Status::Working {
            // A non-zero problem code on a working device is a
            // contradiction: neither "working properly" nor the
            // code's full severity is claimed. The code is retained.
            a.severity = Severity::Warning;
            a.headline = format!("Problem code {code} conflicts with working status");
            a.explanation = format!(
                "Enumeration reported problem code {code} but status is {}; the contradiction is not resolved in the device's favour. {}",
                d.status.label(),
                a.explanation
            );
        }
        return a;
    }
    if d.properties.len() > 8192
        && d.status == Status::Working
        && !restart_required(d)
        && !driver_unsigned(d)
    {
        return ProblemAssessment {
            device_id: clean_id(d),
            device_name: clean_name(d),
            source: AssessmentSource::None,
            code: None,
            severity: Severity::Info,
            headline: "Working, but problem evidence is truncated".into(),
            explanation: "More than 8192 properties were recorded; evidence past the scan bound was not examined, so this is not an unqualified working verdict and no conflict is claimed.".into(),
            remediation: vec!["Refresh enumeration and check the OS device properties.".into()],
        };
    }
    match d.status {
        Status::Working if restart_required(d) => assessment_from_code(
            d,
            AssessmentSource::Inferred,
            14,
            "Device is working but its properties say a restart is required.",
        ),
        Status::Working if driver_unsigned(d) => ProblemAssessment {
            device_id: clean_id(d),
            device_name: clean_name(d),
            source: AssessmentSource::None,
            code: None,
            severity: Severity::Warning,
            headline: "Driver signature not verified".into(),
            explanation: "Working, but its properties say the driver is unsigned.".into(),
            remediation: vec![
                "Install a signed driver from the manufacturer.".into(),
                "Do not disable signature enforcement permanently.".into(),
            ],
        },
        Status::Working if !driver_not_applicable(d) && !clean_driver(d) => ProblemAssessment {
            device_id: clean_id(d),
            device_name: clean_name(d),
            source: AssessmentSource::None,
            code: None,
            severity: Severity::Info,
            headline: "Working, but driver evidence is missing".into(),
            explanation: "Working; no bound driver was reported, so this is not an unqualified working verdict.".into(),
            remediation: vec!["Refresh enumeration and check the OS device properties.".into()],
        },
        Status::Working if evidence(d).negative_presence => ProblemAssessment {
            device_id: clean_id(d), device_name: clean_name(d),
            source: AssessmentSource::None, code: None,
            severity: Severity::Warning,
            headline: "Working status conflicts with presence evidence".into(),
            explanation: "Status is working but its properties say the device is not present/connected/enabled; the contradiction is not resolved in the device's favour.".into(),
            remediation: vec!["Refresh enumeration and check the OS device properties.".into()],
        },
        Status::Working if evidence(d).uncertain || evidence(d).garbage_code => ProblemAssessment {
            device_id: clean_id(d), device_name: clean_name(d),
            source: AssessmentSource::None, code: None,
            severity: Severity::Info,
            headline: "Working, but problem evidence is conflicting or unrecognized".into(),
            explanation: "Restart/signature/problem-code evidence is conflicting or unrecognized, so this is not an unqualified working verdict.".into(),
            remediation: vec!["Refresh enumeration and check the OS device properties.".into()],
        },
        Status::Working if !driver_not_applicable(d) && !clean_manufacturer(d) => ProblemAssessment {
            device_id: clean_id(d), device_name: clean_name(d),
            source: AssessmentSource::None, code: None,
            severity: Severity::Info,
            headline: "Working, but manufacturer evidence is missing".into(),
            explanation: "Working; no manufacturer was reported, so this is not an unqualified working verdict.".into(),
            remediation: vec!["Refresh enumeration and check the OS device properties.".into()],
        },
        Status::Working => ProblemAssessment {
            device_id: clean_id(d),
            device_name: clean_name(d),
            source: AssessmentSource::None,
            code: None,
            severity: Severity::Ok,
            headline: "Working properly".into(),
            explanation: if driver_not_applicable(d) {
                "Working; this device class needs no loadable driver.".into()
            } else {
                "Working; no problem code was reported or inferred. This says nothing about whether a newer driver exists.".into()
            },
            remediation: vec!["No action needed.".into()],
        },
        Status::NoDriver if driver_not_applicable(d) => ProblemAssessment {
            device_id: clean_id(d),
            device_name: clean_name(d),
            source: AssessmentSource::None,
            code: None,
            severity: Severity::Info,
            headline: "No driver needed; status is inconsistent".into(),
            explanation: "This device class runs without a loadable driver, so the no-driver status is an enumeration artifact, not a driver-install prompt.".into(),
            remediation: vec!["No driver action is needed.".into()],
        },
        Status::NoDriver => assessment_from_code(
            d,
            AssessmentSource::Inferred,
            28,
            "No driver is bound to this device.",
        ),
        Status::Disabled => {
            let firmware_disabled = property_ci(d, &["Hardware disabled", "Firmware disabled"])
                .and_then(truthy)
                .unwrap_or(false)
                || inferred_code_from_text(d) == Some(29);
            if firmware_disabled {
                assessment_from_code(
                    d,
                    AssessmentSource::Inferred,
                    29,
                    "Device is disabled and its properties point at firmware/BIOS.",
                )
            } else {
                assessment_from_code(
                    d,
                    AssessmentSource::Inferred,
                    22,
                    "Device is present but disabled.",
                )
            }
        }
        Status::Unknown => {
            if restart_required(d) {
                return assessment_from_code(
                    d,
                    AssessmentSource::Inferred,
                    14,
                    "State is unknown and its properties say a restart is required.",
                );
            }
            if let Some(code) = inferred_code_from_text(d) {
                return assessment_from_code(
                    d,
                    AssessmentSource::Inferred,
                    code,
                    "State is unknown; an error/detail property matches this code's wording.",
                );
            }
            ProblemAssessment {
                device_id: clean_id(d),
                device_name: clean_name(d),
                source: AssessmentSource::Inferred,
                code: None,
                severity: Severity::Warning,
                headline: "State could not be determined".into(),
                explanation:
                    "Enumeration could not confirm whether this device works, and no property supports naming a specific problem code. This is not proof of a fault."
                        .into(),
                remediation: vec![
                    "Refresh / scan for hardware changes and check again.".into(),
                    "Inspect the device properties for missing fields before changing drivers."
                        .into(),
                ],
            }
        }
    }
}

/// Assess every device, worst first (stable within a severity).
pub fn assess_devices(devices: &[Device]) -> Vec<ProblemAssessment> {
    let batch = crate::devices_redactor(devices.iter());
    let mut out: Vec<ProblemAssessment> = devices
        .iter()
        .map(|d| {
            let mut a = assess_device(d);
            a.device_id = crate::sanitize_untrusted(&batch.redact_id(&d.id), 512);
            a.device_name = batch.redact(&crate::sanitize_untrusted(&d.name, 256));
            a
        })
        .collect();
    out.sort_by(|a, b| b.severity.cmp(&a.severity));
    out
}

// ---------- driver versions and dates ----------

/// A dotted numeric driver version, e.g. `31.0.15.3623`.
///
/// Comparison pads missing components with zero, so `1.2` equals
/// `1.2.0` and is older than `1.2.1`. The original spelling is
/// kept for display; equality/ordering use the numeric components.
#[derive(Clone, Debug)]
pub struct DriverVersion {
    parts: Vec<u32>,
    /// Lowercased letter suffix on the last component ("" if none).
    /// Material for ordering: 1.2.3 < 1.2.3a < 1.2.3b.
    suffix: String,
    original: String,
}

impl DriverVersion {
    /// Parse a dotted numeric version. Accepts an optional leading
    /// `v`, 1–6 numeric components, a trailing letter suffix on the
    /// last component (`1.2.3a`), and `+build` metadata (ignored
    /// for ordering). Anything else — empty components, signs,
    /// words — is `None`, never a guessed version.
    pub fn parse(raw: &str) -> Option<DriverVersion> {
        if raw.len() > 256 {
            return None;
        }
        let original = raw.trim();
        if original.is_empty() || original.len() > 128 {
            return None;
        }
        let body = original
            .strip_prefix('v')
            .or_else(|| original.strip_prefix('V'))
            .unwrap_or(original);
        // No internal whitespace anywhere ("1 . 2", "v 1.2" are not
        // versions), and +build metadata, when present, is a single
        // non-empty [0-9A-Za-z.-] tail.
        if original.chars().any(|c| c.is_whitespace()) {
            return None;
        }
        let body = match body.split_once('+') {
            Some((head, build)) => {
                // Build metadata: dot-separated non-empty
                // [0-9A-Za-z-] identifiers ("+..", "+-" are junk).
                if build.is_empty()
                    || build.len() > 64
                    || build.split('.').any(|id| {
                        id.is_empty()
                            || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                            || id.bytes().all(|b| b == b'-')
                    })
                {
                    return None;
                }
                head
            }
            None => body,
        };
        if body.is_empty() {
            return None;
        }
        let components: Vec<&str> = body.split('.').collect();
        if components.len() > 6 {
            return None;
        }
        let mut parts = Vec::with_capacity(components.len());
        let mut version_suffix = String::new();
        for (idx, comp) in components.iter().enumerate() {
            let comp = *comp;
            if comp.is_empty() {
                return None;
            }
            let digits: String = comp.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                return None;
            }
            let suffix = &comp[digits.len()..];
            // Only the last component may carry a letter suffix, and
            // it must be letters only ("3a", not "3-4" or "3 rc1").
            if digits.len() > 10
                || suffix.len() > 16
                || (!suffix.is_empty()
                    && (idx + 1 != components.len()
                        || !suffix.chars().all(|c| c.is_ascii_alphabetic())))
            {
                return None;
            }
            let comp_suffix = &comp[digits.len()..];
            if idx + 1 == components.len() {
                version_suffix = comp_suffix.to_ascii_lowercase();
            }
            parts.push(digits.parse::<u32>().ok()?);
        }
        Some(DriverVersion {
            parts,
            suffix: version_suffix,
            original: original.to_string(),
        })
    }

    pub fn parts(&self) -> &[u32] {
        &self.parts
    }
    pub fn original(&self) -> &str {
        &self.original
    }
    /// Normalized dotted form (`1.02.0` -> `1.2.0`), including the
    /// letter suffix (`1.02.0a` -> `1.2.0a`): the suffix is
    /// material for ordering, so dropping it would conflate
    /// distinct builds.
    pub fn normalized(&self) -> String {
        let mut out = self
            .parts
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(".");
        out.push_str(&self.suffix);
        out
    }
    pub fn is_zero(&self) -> bool {
        // A suffixed build (0.0a) is a distinct driver build, not
        // the zero version.
        self.suffix.is_empty() && self.parts.iter().all(|p| *p == 0)
    }
}

impl PartialEq for DriverVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for DriverVersion {}
impl PartialOrd for DriverVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for DriverVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        let len = self.parts.len().max(other.parts.len());
        for i in 0..len {
            let a = self.parts.get(i).copied().unwrap_or(0);
            let b = other.parts.get(i).copied().unwrap_or(0);
            match a.cmp(&b) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        self.suffix.cmp(&other.suffix)
    }
}
impl std::fmt::Display for DriverVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.original)
    }
}

/// A calendar date from driver metadata. Field order makes the
/// derived ordering chronological.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DriverDate {
    year: u16,
    month: u8,
    day: u8,
}

fn days_in_month(year: u16, month: u8) -> Option<u8> {
    Some(match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    })
}

impl DriverDate {
    pub fn year(&self) -> u16 {
        self.year
    }
    pub fn month(&self) -> u8 {
        self.month
    }
    pub fn day(&self) -> u8 {
        self.day
    }
    /// Always true for values built through `new`/`parse` (the
    /// fields are private so an invalid date cannot be assembled
    /// by struct literal).
    pub fn is_valid(&self) -> bool {
        DriverDate::new(self.year, self.month, self.day) == Some(*self)
    }

    pub fn new(year: u16, month: u8, day: u8) -> Option<DriverDate> {
        if !(1970..=2100).contains(&year) {
            return None;
        }
        let max = days_in_month(year, month)?;
        if day == 0 || day > max {
            return None;
        }
        Some(DriverDate { year, month, day })
    }

    /// Parse `YYYY-MM-DD`, `YYYY/MM/DD`, `MM/DD/YYYY` (the Windows
    /// driver-date spelling), or `D Mon YYYY` / `Mon D, YYYY`.
    /// Ambiguous or invalid dates are `None`.
    pub fn parse(raw: &str) -> Option<DriverDate> {
        if raw.len() > 128 {
            return None;
        }
        // ASCII padding only: Unicode trim/split would silently
        // repair NBSP/format-padded spellings enumeration never
        // emits, and format chars anywhere refuse the value
        // (canonical extended set, proof103).
        let t = raw.trim_matches(|c| c == ' ' || c == '\t');
        if t.is_empty()
            || t.chars().any(|c| {
                c.is_control()
                    || (c as u32 & 0xffff) >= 0xfffe
                    || (c.is_whitespace() && !matches!(c, ' ' | '\t'))
                    || matches!(c, '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
        | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
        | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
        | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
        | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}' | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}')
            })
        {
            return None;
        }
        // Numeric forms with canonical zero-padded fields and
        // range-checked casts (257 must not wrap to month 1).
        fn num(s: &str, widths: &[usize]) -> Option<u32> {
            if !widths.contains(&s.len()) || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s.parse().ok()
        }
        let sep = if t.contains('-') {
            Some('-')
        } else if t.contains('/') {
            Some('/')
        } else {
            None
        };
        if let Some(sep) = sep {
            let fields: Vec<&str> = t.split(sep).collect();
            if fields.len() == 3 {
                // YYYY-MM-DD (also YYYY/MM/DD) or MM/DD/YYYY.
                if fields[0].len() == 4 {
                    return DriverDate::new(
                        u16::try_from(num(fields[0], &[4])?).ok()?,
                        u8::try_from(num(fields[1], &[2])?).ok()?,
                        u8::try_from(num(fields[2], &[2])?).ok()?,
                    );
                }
                if fields[2].len() == 4 && sep == '/' {
                    return DriverDate::new(
                        u16::try_from(num(fields[2], &[4])?).ok()?,
                        u8::try_from(num(fields[0], &[2])?).ok()?,
                        u8::try_from(num(fields[1], &[2])?).ok()?,
                    );
                }
                return None;
            }
        }
        // "12 Jan 2024" / "Jan 12, 2024": full month name or its
        // exact 3-letter abbreviation, never a prefix of a word.
        let months = [
            ("jan", "january"),
            ("feb", "february"),
            ("mar", "march"),
            ("apr", "april"),
            ("may", "may"),
            ("jun", "june"),
            ("jul", "july"),
            ("aug", "august"),
            ("sep", "september"),
            ("oct", "october"),
            ("nov", "november"),
            ("dec", "december"),
        ];
        let cleaned = t.replace(',', " ");
        let toks: Vec<&str> = cleaned
            .split(|c| c == ' ' || c == '\t')
            .filter(|s| !s.is_empty())
            .collect();
        if toks.len() == 3 {
            let month_of = |s: &str| {
                let s = s.to_ascii_lowercase();
                months
                    .iter()
                    .position(|(abbr, full)| s == *abbr || s == *full)
                    .map(|i| (i + 1) as u8)
            };
            let day = |s: &str| num(s, &[1, 2]).and_then(|v| u8::try_from(v).ok());
            let year = |s: &str| num(s, &[4]).and_then(|v| u16::try_from(v).ok());
            if let (Some(m), Some(day), Some(year)) =
                (month_of(toks[1]), day(toks[0]), year(toks[2]))
            {
                return DriverDate::new(year, m, day);
            }
            if let (Some(m), Some(day), Some(year)) =
                (month_of(toks[0]), day(toks[1]), year(toks[2]))
            {
                return DriverDate::new(year, m, day);
            }
        }
        None
    }
}

impl std::fmt::Display for DriverDate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// What is known about one driver (installed or candidate). Every
/// field may be unknown; unknown is never treated as a default.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriverSnapshot {
    pub version: Option<DriverVersion>,
    pub date: Option<DriverDate>,
    /// `Some(true)` signed, `Some(false)` unsigned, `None` unknown.
    pub signed: Option<bool>,
    pub provider: Option<String>,
}

impl DriverSnapshot {
    pub fn new(
        version: Option<&str>,
        date: Option<&str>,
        signed: Option<bool>,
        provider: Option<&str>,
    ) -> DriverSnapshot {
        DriverSnapshot {
            version: version
                .and_then(DriverVersion::parse)
                .filter(|v| !v.is_zero()),
            date: date.and_then(DriverDate::parse),
            signed,
            provider: provider
                .map(|s| {
                    crate::inventory::redact_secret_shapes(crate::sanitize_untrusted(s, 256).trim())
                })
                .filter(|s| !s.is_empty()),
        }
    }

    /// Read the installed-driver facts enumeration recorded in a
    /// device's properties (`Driver version`, `Driver date`,
    /// `Driver signed`/`Signature`, `Driver provider`).
    pub fn from_device(d: &Device) -> DriverSnapshot {
        // Exact signed vocabulary only (proof168): substring
        // matching read "signed: no"/"self-signed" as signed.
        let signed = property_ci(d, &["Driver signed", "Signed", "Signature"]).and_then(|v| {
            if ["signed", "yes", "true", "1"]
                .iter()
                .any(|w| v.eq_ignore_ascii_case(w))
            {
                Some(true)
            } else if ["unsigned", "not signed", "no", "false", "0"]
                .iter()
                .any(|w| v.eq_ignore_ascii_case(w))
            {
                Some(false)
            } else {
                None
            }
        });
        DriverSnapshot {
            // Driver-specific keys only: a bare Version/Date may
            // describe firmware or manufacture, not the driver.
            version: property_ci(d, &["Driver version"])
                .and_then(DriverVersion::parse)
                .filter(|v| !v.is_zero()),
            date: property_ci(d, &["Driver date"]).and_then(DriverDate::parse),
            signed,
            provider: property_ci(d, &["Driver provider"])
                .map(|s| crate::redact_device_field(d, crate::sanitize_untrusted(s, 256).trim()))
                .filter(|s| {
                    !s.is_empty()
                        && !matches!(
                            s.to_ascii_lowercase().as_str(),
                            "unknown" | "none" | "n/a" | "-" | "null"
                        )
                })
                .or_else(|| {
                    d.manufacturer
                        .as_deref()
                        .map(|s| {
                            crate::redact_device_field(d, crate::sanitize_untrusted(s, 256).trim())
                        })
                        .filter(|s| {
                            !s.is_empty()
                                && !matches!(
                                    s.to_ascii_lowercase().as_str(),
                                    "unknown" | "none" | "n/a" | "-" | "null"
                                )
                        })
                }),
        }
    }

    pub fn describe(&self) -> String {
        let version = self
            .version
            .as_ref()
            .map(|v| v.to_string())
            .unwrap_or_else(|| "version unknown".into());
        let date = self.date.map(|d| format!(", {d}")).unwrap_or_default();
        let signed = match self.signed {
            Some(true) => ", signed",
            Some(false) => ", unsigned",
            None => ", signature unknown",
        };
        format!("{version}{date}{signed}")
    }
}

// ---------- shared plan steps ----------

/// Kind of remediation step. Declaration order is the within-
/// severity tie-break: quick/safe first, investigation last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RemediationKind {
    EnableDevice,
    InstallDriver,
    RestartRequired,
    Investigate,
}

impl RemediationKind {
    pub fn label(self) -> &'static str {
        match self {
            RemediationKind::EnableDevice => "Enable device",
            RemediationKind::InstallDriver => "Install driver",
            RemediationKind::RestartRequired => "Restart required",
            RemediationKind::Investigate => "Investigate",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStep {
    pub kind: RemediationKind,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    /// Problem code behind the step, when one applies.
    pub code: Option<u32>,
    pub source: AssessmentSource,
}

fn step(
    kind: RemediationKind,
    severity: Severity,
    title: impl Into<String>,
    detail: impl Into<String>,
) -> PlanStep {
    PlanStep {
        kind,
        device_id: None,
        device_name: None,
        severity,
        title: title.into(),
        detail: detail.into(),
        code: None,
        source: AssessmentSource::None,
    }
}

// ---------- driver update / rollback planner ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverChangeKind {
    /// Candidate version is newer.
    Update,
    /// Candidate version is older: installing it is a rollback.
    Rollback,
    /// Same version, but something material differs (signature or
    /// package date), so reinstalling is meaningful.
    ReinstallSameVersion,
    /// Same version and nothing material differs.
    NoOp,
    /// Version data is missing, so the direction is unknown.
    Unknown,
}

impl DriverChangeKind {
    pub fn label(self) -> &'static str {
        match self {
            DriverChangeKind::Update => "Update",
            DriverChangeKind::Rollback => "Rollback",
            DriverChangeKind::ReinstallSameVersion => "Reinstall same version",
            DriverChangeKind::NoOp => "No change",
            DriverChangeKind::Unknown => "Unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanVerdict {
    Proceed,
    ProceedWithCaution,
    Blocked,
    NoOp,
    Unknown,
}

impl PlanVerdict {
    pub fn label(self) -> &'static str {
        match self {
            PlanVerdict::Proceed => "Proceed",
            PlanVerdict::ProceedWithCaution => "Proceed with caution",
            PlanVerdict::Blocked => "Blocked",
            PlanVerdict::NoOp => "No-op",
            PlanVerdict::Unknown => "Unknown — collect data first",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverChangeOptions {
    /// Explicitly allow an unsigned candidate driver. Default
    /// false: unsigned candidates are blocked, not warned about.
    pub allow_unsigned: bool,
}

impl Default for DriverChangeOptions {
    fn default() -> Self {
        DriverChangeOptions {
            allow_unsigned: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverChangePlan {
    pub kind: DriverChangeKind,
    pub verdict: PlanVerdict,
    /// Candidate vs current version ordering, when both are known.
    pub version_order: Option<Ordering>,
    /// Candidate vs current date ordering, when both are known.
    pub date_order: Option<Ordering>,
    /// Hard stops. Non-empty means the install step is not planned.
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    /// Facts the verdict rests on.
    pub reasons: Vec<String>,
    /// Ordered steps. A blocked/unknown/no-op plan contains no
    /// install step.
    pub steps: Vec<PlanStep>,
}

impl DriverChangePlan {
    pub fn summary(&self) -> String {
        format!("{}: {}", self.kind.label(), self.verdict.label())
    }
}

/// Plan a driver change from `current` to `candidate`. Pure
/// planning: nothing is downloaded or installed, and missing data
/// yields an unknown verdict rather than an assumed direction.
pub fn plan_driver_change(
    current: &DriverSnapshot,
    candidate: &DriverSnapshot,
    options: DriverChangeOptions,
) -> DriverChangePlan {
    let version_order = match (&current.version, &candidate.version) {
        (Some(c), Some(n)) => Some(n.cmp(c)),
        _ => None,
    };
    let date_order = match (current.date, candidate.date) {
        (Some(c), Some(n)) => Some(n.cmp(&c)),
        _ => None,
    };
    let mut blockers: Vec<String> = Vec::new();
    let mut warnings = Vec::new();
    let mut reasons = vec![
        format!("Current driver: {}.", current.describe()),
        format!("Candidate driver: {}.", candidate.describe()),
    ];

    if candidate.signed == Some(false) {
        if options.allow_unsigned {
            warnings.push(
                "Candidate driver is unsigned and was allowed only by explicit override.".into(),
            );
        } else {
            blockers
                .push("Candidate driver is unsigned; blocked unless explicitly overridden.".into());
        }
    } else if candidate.signed.is_none() {
        warnings.push("Candidate signature is unknown; it is not assumed to be signed.".into());
    }
    if current.signed == Some(false) {
        reasons.push("Current driver is unsigned.".into());
    }
    if current.signed.is_none() && candidate.signed.is_some() {
        warnings.push(
            "Current driver signature is unknown; a signature change cannot be ruled out.".into(),
        );
    }
    if let (Some(a), Some(b)) = (&current.provider, &candidate.provider) {
        if !a.eq_ignore_ascii_case(b) {
            warnings.push(format!(
                "Provider changes from {} to {}; verify the candidate matches this hardware.",
                crate::sanitize_untrusted(a, 256).trim(),
                crate::sanitize_untrusted(b, 256).trim()
            ));
        }
    }

    let kind = match version_order {
        None => {
            if current.version.is_none() {
                reasons.push("Current driver version is unknown.".into());
            }
            if candidate.version.is_none() {
                reasons.push("Candidate driver version is unknown.".into());
            }
            DriverChangeKind::Unknown
        }
        Some(Ordering::Greater) => {
            reasons.push("Candidate version is newer than the current version.".into());
            if current.provider.is_none() || candidate.provider.is_none() {
                warnings.push(
                    "Provider is unknown on at least one side; verify the candidate matches this hardware."
                        .into(),
                );
            }
            if date_order.is_none() {
                warnings.push(
                    "Package date is unknown on at least one side; a repackaged driver cannot be ruled out."
                        .into(),
                );
            }
            if date_order == Some(Ordering::Less) {
                warnings.push(
                    "Candidate version is newer but its date is older; verify the package.".into(),
                );
            }
            DriverChangeKind::Update
        }
        Some(Ordering::Less) => {
            reasons.push("Candidate version is older; installing it is a rollback.".into());
            if date_order == Some(Ordering::Greater) {
                warnings.push(
                    "Candidate version is older but its date is newer; verify the package.".into(),
                );
            }
            DriverChangeKind::Rollback
        }
        Some(Ordering::Equal) => {
            // NoOp only when everything material is known to be
            // the same. A signature regression, a provider change,
            // or unknown signature/date cannot be reported as
            // "nothing would change".
            let provider_changes = match (&current.provider, &candidate.provider) {
                (Some(a), Some(b)) => !a.eq_ignore_ascii_case(b),
                _ => false,
            };
            let mut material: Vec<&str> = Vec::new();
            match (current.signed, candidate.signed) {
                (Some(false), Some(true)) => {
                    material.push("the candidate is signed and the current driver is not")
                }
                (Some(true), Some(false)) => {
                    material.push("the candidate is unsigned and the current driver is signed (signature regression)");
                    warnings.push(
                        "Same version, but the candidate's signature regresses from signed to unsigned."
                            .into(),
                    );
                }
                (Some(_), Some(_)) => {}
                _ => material.push("signature state is unknown on at least one side"),
            }
            match date_order {
                Some(Ordering::Greater) => {
                    material.push("a newer package date (repackaged driver)")
                }
                Some(Ordering::Less) => material.push("an older package date"),
                Some(Ordering::Equal) => {}
                None => {
                    material.push("package date is unknown on at least one side");
                    warnings.push(
                        "Same version, but a package date is unknown; a repackaged driver cannot be ruled out."
                            .into(),
                    );
                }
            }
            if provider_changes {
                material.push("a different provider");
            } else if current.provider.is_none() || candidate.provider.is_none() {
                material.push("provider is unknown on at least one side");
            }
            if material.is_empty() {
                reasons.push("Candidate version equals the current version.".into());
                DriverChangeKind::NoOp
            } else {
                reasons.push(format!("Same version, but {}.", material.join("; ")));
                DriverChangeKind::ReinstallSameVersion
            }
        }
    };

    let verdict = if !blockers.is_empty() {
        PlanVerdict::Blocked
    } else if kind == DriverChangeKind::Unknown {
        PlanVerdict::Unknown
    } else if kind == DriverChangeKind::NoOp {
        PlanVerdict::NoOp
    } else if !warnings.is_empty() || kind == DriverChangeKind::Rollback {
        PlanVerdict::ProceedWithCaution
    } else {
        PlanVerdict::Proceed
    };

    let mut steps = Vec::new();
    match verdict {
        PlanVerdict::Blocked => {
            for b in &blockers {
                steps.push(step(
                    RemediationKind::Investigate,
                    Severity::Problem,
                    "Resolve blocker before installing",
                    b.clone(),
                ));
            }
            steps.push(step(
                RemediationKind::Investigate,
                Severity::Warning,
                "Re-evaluate after resolving blockers",
                "Obtain a signed candidate (or record an explicit override), then plan again.",
            ));
        }
        PlanVerdict::Unknown => {
            if current.version.is_none() {
                steps.push(step(
                    RemediationKind::Investigate,
                    Severity::Warning,
                    "Identify the current driver version",
                    "Read it from the device properties; do not assume the candidate is newer.",
                ));
            }
            if candidate.version.is_none() {
                steps.push(step(
                    RemediationKind::Investigate,
                    Severity::Warning,
                    "Identify the candidate driver version",
                    "Read it from the driver package metadata before planning an install.",
                ));
            }
            if candidate.signed.is_none() {
                steps.push(step(
                    RemediationKind::Investigate,
                    Severity::Warning,
                    "Verify the candidate signature",
                    "Signature state is unknown and must not be assumed signed.",
                ));
            }
        }
        PlanVerdict::NoOp => {
            steps.push(step(
                RemediationKind::Investigate,
                Severity::Ok,
                "No driver change needed",
                "Candidate matches the installed version; reinstalling would change nothing material.",
            ));
        }
        PlanVerdict::Proceed | PlanVerdict::ProceedWithCaution => {
            steps.push(step(
                RemediationKind::Investigate,
                Severity::Info,
                "Verify the candidate matches this hardware",
                "Confirm hardware IDs and provider before installing; a wrong-model driver can break the device.",
            ));
            if candidate.signed.is_none() {
                steps.push(step(
                    RemediationKind::Investigate,
                    Severity::Warning,
                    "Verify the candidate signature",
                    "Signature state is unknown and must not be assumed signed; verify it before installing.",
                ));
            }
            steps.push(step(
                RemediationKind::Investigate,
                Severity::Info,
                "Record the current driver for rollback",
                format!(
                    "Keep the current package ({}) available so the change can be undone.",
                    current.describe()
                ),
            ));
            let (title, detail) = match kind {
                DriverChangeKind::Update => (
                    "Install the newer driver",
                    "Install the candidate through the OS/vendor driver mechanism; Crabby does not install drivers itself.",
                ),
                DriverChangeKind::Rollback => (
                    "Roll back to the older driver",
                    "Confirm the rollback is intentional, then install the older candidate through the OS/vendor mechanism.",
                ),
                _ => (
                    "Reinstall the same-version driver",
                    "Reinstall through the OS/vendor mechanism to replace the current package.",
                ),
            };
            steps.push(step(
                RemediationKind::InstallDriver,
                if kind == DriverChangeKind::Rollback {
                    Severity::Warning
                } else {
                    Severity::Info
                },
                title,
                detail,
            ));
            steps.push(step(
                RemediationKind::RestartRequired,
                Severity::Info,
                "Restart if the installer requires it",
                "Many driver installs only take effect after a restart; recheck the device afterwards.",
            ));
            steps.push(step(
                RemediationKind::Investigate,
                Severity::Info,
                "Verify the device after the change",
                "Confirm the device reports Working and the expected driver version; roll back if it does not.",
            ));
        }
    }

    DriverChangePlan {
        kind,
        verdict,
        version_order,
        date_order,
        blockers,
        warnings,
        reasons,
        steps,
    }
}

// ---------- duplicate / conflicting device records ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DuplicateReason {
    /// Same device id appears more than once.
    SameDeviceId,
    /// Same sysfs path: two records claim one kernel node.
    SameSysfsPath,
    /// Same bus and location string.
    SameBusLocation,
    /// Same name and category but different statuses: either a
    /// stale record, or genuinely identical twin hardware in
    /// different states — the plan says to verify, not assume.
    SameNameCategoryStatusConflict,
}

impl DuplicateReason {
    pub fn label(self) -> &'static str {
        match self {
            DuplicateReason::SameDeviceId => "Same device id",
            DuplicateReason::SameSysfsPath => "Same sysfs path",
            DuplicateReason::SameBusLocation => "Same bus and location",
            DuplicateReason::SameNameCategoryStatusConflict => {
                "Same name/category, conflicting status"
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub reason: DuplicateReason,
    /// Normalized key the records collided on.
    pub key: String,
    /// Indices into the input slice, in input order.
    pub device_indices: Vec<usize>,
    pub device_ids: Vec<String>,
    pub device_names: Vec<String>,
    pub statuses: Vec<Status>,
    pub severity: Severity,
    pub explanation: String,
}

fn normalize_key(s: &str) -> String {
    crate::sanitize_untrusted(s, 512)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn normalize_path(s: &str) -> String {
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

/// Find duplicate/conflicting records. Legitimate twins (two
/// identical monitors, a system record sharing its firmware node's
/// path) can appear here, so groups are warnings to verify, never
/// proof that a record must be deleted.
pub fn find_duplicates(devices: &[Device]) -> Vec<DuplicateGroup> {
    // One batch redactor over *all* devices: a group member
    // quoting a non-member peer's serial/MAC must redact too,
    // not just members' own sensitive values.
    let batch = crate::devices_redactor(devices.iter());
    let mut groups = Vec::new();
    let mut collect = |reason: DuplicateReason,
                       key: String,
                       indices: Vec<usize>,
                       severity: Severity,
                       explanation: String| {
        if indices.len() < 2 {
            return;
        }
        let key = batch.redact(&key);
        let explanation = batch.redact(&explanation);
        groups.push(DuplicateGroup {
            reason,
            key: crate::sanitize_untrusted(&key, 512),
            device_ids: indices
                .iter()
                .map(|i| {
                    crate::sanitize_untrusted(
                        &batch.redact_id(&crate::sanitize_untrusted(&devices[*i].id, 512)),
                        512,
                    )
                })
                .collect(),
            device_names: indices
                .iter()
                .map(|i| batch.redact(&crate::sanitize_untrusted(&devices[*i].name, 256)))
                .collect(),
            statuses: indices.iter().map(|i| devices[*i].status).collect(),
            device_indices: indices,
            severity,
            explanation: crate::sanitize_untrusted(&explanation, 1024),
        });
    };

    let mut by_id: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_path: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    // Tuple keys, never separator-joined strings: bus "a|b" +
    // location "c" must not collide with bus "a" + location
    // "b|c" (separator injection).
    let mut by_bus_location: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    let mut by_name_category: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (i, d) in devices.iter().enumerate() {
        if !d.id.trim().is_empty() {
            // Cap map-key size: a crafted mega-id groups by
            // length+hash, never cloned whole into the key.
            let key = if d.id.len() > 2048 {
                let mut h: u64 = 0xcbf2_9ce4_8422_2325;
                for b in d.id.bytes() {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0000_0100_0000_01b3);
                }
                format!("\u{0}long-id-{}-{h:016x}", d.id.len())
            } else {
                d.id.clone()
            };
            by_id.entry(key).or_default().push(i);
        }
        if let Some(path) = &d.sysfs_path {
            let path = normalize_path(path);
            if !path.is_empty() {
                by_path.entry(path).or_default().push(i);
            }
        }
        let location = normalize_key(&d.location);
        if !normalize_key(&d.bus).is_empty()
            && !location.is_empty()
            && !matches!(
                location.as_str(),
                "unknown" | "unknown location" | "n/a" | "-" | "none"
            )
        {
            by_bus_location
                .entry((normalize_key(&d.bus), location))
                .or_default()
                .push(i);
        }
        let name = normalize_key(&d.name);
        if !name.is_empty() {
            by_name_category
                .entry((d.category.short_label().to_string(), name))
                .or_default()
                .push(i);
        }
    }

    for (key, indices) in by_id {
        collect(
            DuplicateReason::SameDeviceId,
            key.clone(),
            indices,
            Severity::Warning,
            format!(
                "Device id {key:?} appears more than once; ids are meant to be stable and unique."
            ),
        );
    }
    for (key, indices) in by_path {
        collect(
            DuplicateReason::SameSysfsPath,
            key.clone(),
            indices,
            Severity::Warning,
            format!(
                "Multiple records claim sysfs path {key}; this may be duplicate enumeration or two views of one node — verify before acting on either."
            ),
        );
    }
    for ((bus, location), indices) in by_bus_location {
        let key = format!("{bus}|{location}");
        collect(
            DuplicateReason::SameBusLocation,
            key.clone(),
            indices,
            Severity::Info,
            format!(
                "Multiple records share bus/location {key}; verify they are distinct functions/devices and not a stale record."
            ),
        );
    }
    for ((category, name), indices) in by_name_category {
        let key = format!("{category}|{name}");
        let mut statuses: Vec<Status> = indices.iter().map(|i| devices[*i].status).collect();
        statuses.sort_by_key(|s| s.short_label());
        statuses.dedup();
        if statuses.len() < 2 {
            continue;
        }
        collect(
            DuplicateReason::SameNameCategoryStatusConflict,
            key.clone(),
            indices,
            Severity::Info,
            format!(
                "Records for {key} disagree on status ({}); either identical twin hardware in different states, or one record is stale.",
                statuses
                    .iter()
                    .map(|s| s.short_label())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }

    groups.sort_by(|a, b| a.reason.cmp(&b.reason).then_with(|| a.key.cmp(&b.key)));
    groups
}

// ---------- remediation plan over a device list ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemediationCounts {
    pub total_devices: usize,
    /// Devices with at least one planned step.
    pub affected_devices: usize,
    pub enable: usize,
    pub install_driver: usize,
    pub restart_required: usize,
    pub investigate: usize,
    pub duplicate_groups: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemediationGroup {
    pub kind: RemediationKind,
    pub count: usize,
    pub worst_severity: Severity,
    pub device_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemediationPlan {
    /// Ordered worst-first; within a severity, quick/safe kinds
    /// first. Deduplicated by (device id, kind, title), so distinct
    /// investigations for one device survive while identical steps
    /// from duplicate records collapse.
    pub steps: Vec<PlanStep>,
    /// Steps grouped by kind, worst group first.
    pub groups: Vec<RemediationGroup>,
    pub counts: RemediationCounts,
    pub worst_severity: Severity,
    pub headline: String,
}

/// Remediation kind is status-aware, not just code-driven:
/// a NoDriver device needs a driver installed whatever code was
/// reported alongside, a Disabled device needs enabling, and a
/// Working device whose evidence contradicts it needs
/// investigation first, not the code's usual fix.
fn kind_for_assessment(a: &ProblemAssessment, d: &Device) -> Option<RemediationKind> {
    if a.severity == Severity::Ok {
        return None;
    }
    match d.status {
        Status::NoDriver if !driver_not_applicable(d) => {
            return Some(RemediationKind::InstallDriver);
        }
        // Firmware-disabled (code 29) cannot be OS-enabled; it
        // falls through to investigation below.
        Status::Disabled if a.code != Some(29) => {
            return Some(RemediationKind::EnableDevice);
        }
        Status::Working
            if (a.code.is_some_and(|c| c != 0) && a.source == AssessmentSource::Reported)
                || evidence(d).negative_presence
                || problem_evidence_ambiguous(d) =>
        {
            return Some(RemediationKind::Investigate);
        }
        _ => {}
    }
    if let Some(info) = a.lookup().and_then(|l| l.info()) {
        return Some(match info.usual_fix {
            UsualFix::Enable => RemediationKind::EnableDevice,
            UsualFix::ReinstallDriver => RemediationKind::InstallDriver,
            UsualFix::Restart => RemediationKind::RestartRequired,
            _ => RemediationKind::Investigate,
        });
    }
    Some(RemediationKind::Investigate)
}

/// Build an ordered, deduplicated remediation plan. Pure planning:
/// executing any step is the caller's (and the OS's) business.
pub fn remediation_plan(devices: &[Device]) -> RemediationPlan {
    // Dedup/affected counting uses raw identity (two win devices
    // differing only in serial are two devices), while the
    // displayed step ids stay redacted.
    let batch = crate::devices_redactor(devices.iter());
    let batch_name = |d: &Device| batch.redact(&crate::sanitize_untrusted(&d.name, 256));
    let batch_id = |d: &Device| crate::sanitize_untrusted(&batch.redact_id(&d.id), 512);
    // Dedup/affected identity keys are length+128-bit hashes of
    // the raw id: cloning the raw id into every step, the dedup
    // map and the affected set retained win serials and cloned
    // mega-ids several times over.
    fn raw_key(id: &str) -> String {
        let (mut h1, mut h2) = (0xcbf2_9ce4_8422_2325u64, 0x8422_2325_cbf2_9ce4u64);
        for b in id.bytes() {
            h1 = (h1 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
            h2 = (h2 ^ u64::from(b).rotate_left(23)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("\u{0}id-{}-{h1:016x}{h2:016x}", id.len())
    }
    let mut steps: Vec<(PlanStep, String, Vec<String>)> = Vec::new();
    for (di, d) in devices.iter().enumerate() {
        let raw_id = if d.id.is_empty() {
            format!("\u{0}empty-{di}")
        } else {
            raw_key(&d.id)
        };
        let a = assess_device(d);
        // An unsigned driver is an install-a-signed-driver step,
        // not a generic investigation. When it is the assessment's
        // whole verdict the signed step below supersedes the
        // generic step; alongside another verdict (disabled,
        // ambiguous codes, ...) both steps survive, mirroring the
        // restart-required step below.
        let kind = kind_for_assessment(&a, d);
        let unsigned_step = driver_unsigned(d) && kind != Some(RemediationKind::InstallDriver);
        let superseded = unsigned_step
            && kind == Some(RemediationKind::Investigate)
            && a.headline.to_ascii_lowercase().contains("signature");
        if let Some(kind) = kind.filter(|_| !superseded) {
            steps.push((
                PlanStep {
                    kind,
                    device_id: Some(batch_id(d)),
                    device_name: Some(batch_name(d)),
                    severity: a.severity,
                    title: format!("{}: {}", kind.label(), batch_name(d)),
                    detail: format!(
                        "{} {}",
                        a.headline,
                        a.remediation.first().cloned().unwrap_or_default()
                    )
                    .trim()
                    .to_string(),
                    code: a.code,
                    source: a.source,
                },
                raw_id.clone(),
                vec![raw_id.clone()],
            ));
        }
        // A restart-required flag on an otherwise-handled device is
        // its own step (e.g. driver installed, reboot pending);
        // dedup below merges it when it is already the main step.
        if unsigned_step {
            steps.push((PlanStep {
                kind: RemediationKind::InstallDriver,
                device_id: Some(batch_id(d)),
                device_name: Some(batch_name(d)),
                severity: Severity::Warning,
                title: format!("Install signed driver: {}", batch_name(d)),
                detail: "Device properties say the bound driver is unsigned; install a signed driver from the manufacturer. Do not disable signature enforcement permanently.".into(),
                code: None,
                source: AssessmentSource::Inferred,
            }, raw_id.clone(), vec![raw_id.clone()]));
        }
        if restart_required(d) && kind != Some(RemediationKind::RestartRequired) {
            steps.push((PlanStep {
                kind: RemediationKind::RestartRequired,
                device_id: Some(batch_id(d)),
                device_name: Some(batch_name(d)),
                severity: Severity::Warning,
                title: format!("Restart required: {}", batch_name(d)),
                detail: "Device properties say a restart is required before it can work properly (code-14-like, inferred).".into(),
                code: Some(14),
                source: AssessmentSource::Inferred,
            }, raw_id.clone(), vec![raw_id.clone()]));
        }
    }

    let duplicates = find_duplicates(devices);
    for g in &duplicates {
        steps.push((
            PlanStep {
                kind: RemediationKind::Investigate,
                device_id: g.device_ids.first().cloned(),
                device_name: g.device_names.first().cloned(),
                severity: g.severity,
                title: format!("Check duplicate records: {}", g.reason.label()),
                detail: g.explanation.clone(),
                code: None,
                source: AssessmentSource::Inferred,
            },
            format!("\u{0}dup-{:?}-{:?}", g.reason, g.device_indices),
            g.device_indices
                .iter()
                .map(|&i| {
                    if devices[i].id.is_empty() {
                        format!("\u{0}empty-{i}")
                    } else {
                        raw_key(&devices[i].id)
                    }
                })
                .collect(),
        ));
    }

    // Deduplicate by (device id, kind, title), keeping the worst severity
    // (and, on a tie, the first detail seen).
    let mut deduped: Vec<(PlanStep, Vec<String>)> = Vec::new();
    let mut index: std::collections::HashMap<(String, RemediationKind, String), usize> =
        std::collections::HashMap::new();
    for (s, raw_id, affected_keys) in steps {
        let key = (raw_id, s.kind, s.title.clone());
        match index.get(&key) {
            Some(&i) => {
                if s.severity > deduped[i].0.severity {
                    deduped[i].0 = s;
                }
            }
            None => {
                index.insert(key, deduped.len());
                deduped.push((s, affected_keys));
            }
        }
    }
    // Worst first; kind order breaks ties; title keeps it stable
    // and deterministic for identical inputs.
    deduped.sort_by(|a, b| {
        b.0.severity
            .cmp(&a.0.severity)
            .then_with(|| a.0.kind.cmp(&b.0.kind))
            .then_with(|| a.0.title.cmp(&b.0.title))
    });

    let mut counts = RemediationCounts {
        total_devices: devices.len(),
        duplicate_groups: duplicates.len(),
        ..Default::default()
    };
    let mut affected: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (s, affected_keys) in &deduped {
        match s.kind {
            RemediationKind::EnableDevice => counts.enable += 1,
            RemediationKind::InstallDriver => counts.install_driver += 1,
            RemediationKind::RestartRequired => counts.restart_required += 1,
            RemediationKind::Investigate => counts.investigate += 1,
        }
        for k in affected_keys {
            affected.insert(k.clone());
        }
    }
    counts.affected_devices = affected.len();

    let mut groups: Vec<RemediationGroup> = Vec::new();
    for kind in [
        RemediationKind::EnableDevice,
        RemediationKind::InstallDriver,
        RemediationKind::RestartRequired,
        RemediationKind::Investigate,
    ] {
        let in_kind: Vec<&PlanStep> = deduped
            .iter()
            .map(|(s, _)| s)
            .filter(|s| s.kind == kind)
            .collect();
        if in_kind.is_empty() {
            continue;
        }
        groups.push(RemediationGroup {
            kind,
            count: in_kind.len(),
            worst_severity: in_kind
                .iter()
                .map(|s| s.severity)
                .max()
                .unwrap_or(Severity::Ok),
            device_ids: in_kind.iter().filter_map(|s| s.device_id.clone()).collect(),
        });
    }
    groups.sort_by(|a, b| {
        b.worst_severity
            .cmp(&a.worst_severity)
            .then_with(|| a.kind.cmp(&b.kind))
    });

    let worst_severity = deduped
        .iter()
        .map(|(s, _)| s.severity)
        .max()
        .unwrap_or(Severity::Ok);
    let headline = if devices.is_empty() {
        "No devices enumerated".into()
    } else if deduped.is_empty() {
        "All enumerated devices are working; no remediation planned".into()
    } else {
        format!(
            "{} step(s) planned for {} of {} device(s); worst severity {}",
            deduped.len(),
            counts.affected_devices,
            counts.total_devices,
            worst_severity.label()
        )
    };

    RemediationPlan {
        steps: deduped.into_iter().map(|(s, _)| s).collect(),
        groups,
        counts,
        worst_severity,
        headline,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(id: &str, name: &str, category: Category, status: Status) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category,
            status,
            manufacturer: Some("Acme".into()),
            driver: Some("acme_drv".into()),
            bus: "pci".into(),
            location: format!("PCI slot {id}"),
            sysfs_path: None,
            properties: vec![],
        }
    }

    fn snap(version: &str, date: &str, signed: Option<bool>) -> DriverSnapshot {
        DriverSnapshot::new(Some(version), Some(date), signed, Some("Acme"))
    }

    // ---- problem-code table ----

    #[test]
    fn known_codes_look_up_with_fix_flags() {
        let disabled = lookup_problem_code(22).info().expect("22 known");
        assert_eq!(disabled.name, "CM_PROB_DISABLED");
        assert!(disabled.enable_usual);
        assert!(!disabled.reinstall_usual && !disabled.restart_usual);
        assert_eq!(disabled.usual_fix, UsualFix::Enable);

        let no_driver = lookup_problem_code(28).info().expect("28 known");
        assert_eq!(no_driver.name, "CM_PROB_FAILED_INSTALL");
        assert!(no_driver.reinstall_usual);
        assert_eq!(no_driver.severity, Severity::Problem);

        let restart = lookup_problem_code(14).info().expect("14 known");
        assert!(restart.restart_usual);

        assert_eq!(lookup_problem_code(0).severity(), Severity::Ok);
        assert!(lookup_problem_code(43).is_known());
        assert!(lookup_problem_code(52).is_known());
    }

    #[test]
    fn unknown_codes_are_never_fabricated() {
        for code in [55, 56, 999, u32::MAX] {
            let lookup = lookup_problem_code(code);
            assert!(!lookup.is_known(), "code {code}");
            assert_eq!(lookup.info(), None);
            assert_eq!(lookup.severity(), Severity::Warning);
            assert!(lookup.summary().contains("not guessed"));
        }
    }

    #[test]
    fn table_is_sorted_unique_and_complete_rows() {
        let codes = known_problem_codes();
        assert!(codes.len() >= 40);
        for pair in codes.windows(2) {
            assert!(pair[0].code < pair[1].code, "sorted, no duplicates");
        }
        for row in codes {
            assert!(row.name.starts_with("CM_PROB_"), "{}", row.name);
            assert!(!row.meaning.is_empty());
            assert!(!row.remediation.is_empty(), "code {}", row.code);
        }
    }

    // ---- assessment / inference ----

    #[test]
    fn inference_is_labelled_and_maps_status() {
        let mut no_driver = dev("pci:1", "GPU", Category::Display, Status::NoDriver);
        no_driver.driver = None;
        let a = assess_device(&no_driver);
        assert_eq!(a.source, AssessmentSource::Inferred);
        assert_eq!(a.code, Some(28));
        assert_eq!(a.severity, Severity::Problem);
        assert!(a.headline.contains("inferred, not read from Windows"));

        let disabled = assess_device(&dev("usb:1", "Mouse", Category::Input, Status::Disabled));
        assert_eq!(disabled.code, Some(22));
        assert_eq!(disabled.severity, Severity::Warning);

        let working = assess_device(&dev("net:0", "NIC", Category::Network, Status::Working));
        assert_eq!(working.source, AssessmentSource::None);
        assert_eq!(working.code, None);
        assert_eq!(working.severity, Severity::Ok);
        assert!(working.explanation.contains("newer driver"));
    }

    #[test]
    fn reported_code_wins_over_status() {
        let mut d = dev("pci:2", "NIC", Category::Network, Status::Unknown);
        d.properties.push(("Problem code".into(), "43".into()));
        assert_eq!(reported_problem_code(&d), Some(43));
        let a = assess_device(&d);
        assert_eq!(a.source, AssessmentSource::Reported);
        assert_eq!(a.code, Some(43));
        assert!(!a.headline.contains("inferred"));

        d.properties[0].1 = "Code 10".into();
        assert_eq!(reported_problem_code(&d), Some(10));
        d.properties[0].1 = "0x1c".into();
        assert_eq!(reported_problem_code(&d), Some(28));
        d.properties[0].1 = "not a code".into();
        assert_eq!(reported_problem_code(&d), None);
        d.properties[0].1 = "28x".into();
        assert_eq!(reported_problem_code(&d), None);
    }

    #[test]
    fn reported_unknown_and_zero_codes() {
        let mut d = dev("pci:3", "Odd", Category::Other, Status::Unknown);
        d.properties.push(("Problem code".into(), "999".into()));
        let a = assess_device(&d);
        assert_eq!(a.source, AssessmentSource::Reported);
        assert_eq!(a.severity, Severity::Warning);
        assert!(a.explanation.contains("not guessed"));

        // Code 0 with Unknown status is a contradiction, not Ok.
        d.properties[0].1 = "0".into();
        let a = assess_device(&d);
        assert_eq!(a.severity, Severity::Warning);
        assert_eq!(a.code, Some(0));
    }

    #[test]
    fn unknown_status_without_evidence_names_no_code() {
        let a = assess_device(&dev("pci:4", "Mystery", Category::Other, Status::Unknown));
        assert_eq!(a.code, None);
        assert_eq!(a.severity, Severity::Warning);
        assert!(a.explanation.contains("not proof of a fault"));
    }

    #[test]
    fn unknown_status_uses_error_text_and_restart_flag() {
        let mut d = dev("pci:5", "GPU", Category::Display, Status::Unknown);
        d.properties
            .push(("Error".into(), "This device cannot start.".into()));
        assert_eq!(assess_device(&d).code, Some(10));

        let mut d = dev("pci:6", "NIC", Category::Network, Status::Working);
        d.properties.push(("Restart required".into(), "yes".into()));
        let a = assess_device(&d);
        assert_eq!(a.code, Some(14));
        assert_eq!(a.source, AssessmentSource::Inferred);
    }

    #[test]
    fn firmware_disabled_and_cpu_are_not_misread() {
        let mut d = dev("pci:7", "Wi-Fi", Category::Network, Status::Disabled);
        d.properties
            .push(("Hardware disabled".into(), "true".into()));
        assert_eq!(assess_device(&d).code, Some(29));

        let mut cpu = dev("cpu:0", "CPU", Category::Processors, Status::Working);
        cpu.bus = "cpu".into();
        cpu.driver = None;
        let a = assess_device(&cpu);
        assert_eq!(a.severity, Severity::Ok);
        assert!(a.explanation.contains("no loadable driver"));
    }

    #[test]
    fn assess_devices_is_worst_first() {
        let devices = vec![
            dev("a", "OK", Category::Network, Status::Working),
            dev("b", "Off", Category::Usb, Status::Disabled),
            dev("c", "NoDrv", Category::Display, Status::NoDriver),
        ];
        let assessed = assess_devices(&devices);
        assert_eq!(assessed[0].device_id, "c");
        assert_eq!(assessed[2].device_id, "a");
    }

    // ---- versions and dates ----

    #[test]
    fn version_parsing_accepts_and_rejects() {
        assert_eq!(
            DriverVersion::parse("31.0.15.3623").unwrap().parts(),
            [31, 0, 15, 3623]
        );
        assert_eq!(DriverVersion::parse("v1.2").unwrap().normalized(), "1.2");
        assert_eq!(
            DriverVersion::parse("1.02.0").unwrap().normalized(),
            "1.2.0"
        );
        assert!(DriverVersion::parse("1.2.3a").is_some());
        assert!(DriverVersion::parse("1.2+build5").is_some());
        assert!(DriverVersion::parse("0.0.0").unwrap().is_zero());
        for bad in [
            "",
            " ",
            "a.b",
            "1..2",
            "1.",
            ".1",
            "-1.2",
            "1.2-rc1",
            "1.2.3.4.5.6.7",
            "latest",
        ] {
            assert_eq!(DriverVersion::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn version_comparison_pads_with_zeros() {
        let v = |s: &str| DriverVersion::parse(s).unwrap();
        assert_eq!(v("1.2"), v("1.2.0"));
        assert!(v("1.2") < v("1.2.1"));
        assert!(v("2.0") > v("1.9.9.9"));
        assert!(v("10.0") > v("9.9"));
        // Proof55: letter suffix is material, not ignored.
        assert!(v("1.2.3a") > v("1.2.3"));
        assert_eq!(v("2024.01.15").cmp(&v("2023.12.31")), Ordering::Greater);
    }

    #[test]
    fn date_parsing_and_validation() {
        let iso = DriverDate::parse("2024-01-15").unwrap();
        assert_eq!(iso, DriverDate::parse("01/15/2024").unwrap());
        assert_eq!(iso, DriverDate::parse("15 Jan 2024").unwrap());
        assert_eq!(iso, DriverDate::parse("Jan 15, 2024").unwrap());
        assert_eq!(iso.to_string(), "2024-01-15");
        assert!(DriverDate::parse("2024-02-29").is_some(), "leap year");
        for bad in [
            "2023-02-29",
            "2024-13-01",
            "2024-00-10",
            "2024-01-32",
            "15/01/2024",
            "soon",
            "",
        ] {
            assert_eq!(DriverDate::parse(bad), None, "{bad:?}");
        }
        assert!(
            DriverDate::parse("2024-01-15").unwrap() > DriverDate::parse("2023-12-31").unwrap()
        );
    }

    #[test]
    fn snapshot_from_device_properties() {
        let mut d = dev("pci:8", "GPU", Category::Display, Status::Working);
        d.properties = vec![
            ("Driver version".into(), "31.0.15.3623".into()),
            ("Driver date".into(), "01/15/2024".into()),
            ("Driver signed".into(), "signed".into()),
        ];
        let s = DriverSnapshot::from_device(&d);
        assert_eq!(s.version.unwrap().normalized(), "31.0.15.3623");
        assert_eq!(s.date.unwrap().to_string(), "2024-01-15");
        assert_eq!(s.signed, Some(true));
        assert_eq!(s.provider.as_deref(), Some("Acme"));

        d.properties[2].1 = "unsigned".into();
        assert_eq!(DriverSnapshot::from_device(&d).signed, Some(false));
        d.properties.clear();
        let s = DriverSnapshot::from_device(&d);
        assert_eq!(s.version, None);
        assert_eq!(s.signed, None);
        assert!(s.describe().contains("version unknown"));
    }

    // ---- driver change planner ----

    #[test]
    fn newer_signed_candidate_is_an_update() {
        let plan = plan_driver_change(
            &snap("1.2.3", "2023-01-01", Some(true)),
            &snap("1.3.0", "2024-01-01", Some(true)),
            DriverChangeOptions::default(),
        );
        assert_eq!(plan.kind, DriverChangeKind::Update);
        assert_eq!(plan.verdict, PlanVerdict::Proceed);
        assert_eq!(plan.version_order, Some(Ordering::Greater));
        assert!(plan.blockers.is_empty() && plan.warnings.is_empty());
        assert!(plan
            .steps
            .iter()
            .any(|s| s.kind == RemediationKind::InstallDriver));
        // Verify-after step is last.
        assert!(plan
            .steps
            .last()
            .unwrap()
            .title
            .contains("Verify the device"));
    }

    #[test]
    fn older_candidate_is_a_cautious_rollback() {
        let plan = plan_driver_change(
            &snap("2.0", "2024-01-01", Some(true)),
            &snap("1.9", "2023-01-01", Some(true)),
            DriverChangeOptions::default(),
        );
        assert_eq!(plan.kind, DriverChangeKind::Rollback);
        assert_eq!(plan.verdict, PlanVerdict::ProceedWithCaution);
        assert!(plan.steps.iter().any(|s| s.title.contains("Roll back")));
    }

    #[test]
    fn unsigned_candidate_blocked_unless_overridden() {
        let current = snap("1.0", "2023-01-01", Some(true));
        let candidate = snap("2.0", "2024-01-01", Some(false));
        let plan = plan_driver_change(&current, &candidate, DriverChangeOptions::default());
        assert_eq!(plan.verdict, PlanVerdict::Blocked);
        assert_eq!(plan.blockers.len(), 1);
        assert!(
            !plan
                .steps
                .iter()
                .any(|s| s.kind == RemediationKind::InstallDriver),
            "blocked plan must not contain an install step"
        );

        let plan = plan_driver_change(
            &current,
            &candidate,
            DriverChangeOptions {
                allow_unsigned: true,
            },
        );
        assert_eq!(plan.verdict, PlanVerdict::ProceedWithCaution);
        assert!(plan.warnings.iter().any(|w| w.contains("unsigned")));
        assert!(plan
            .steps
            .iter()
            .any(|s| s.kind == RemediationKind::InstallDriver));
    }

    #[test]
    fn same_version_is_noop_unless_signature_or_date_differs() {
        let plan = plan_driver_change(
            &snap("1.2", "2024-01-01", Some(true)),
            &snap("1.2.0", "2024-01-01", Some(true)),
            DriverChangeOptions::default(),
        );
        assert_eq!(plan.kind, DriverChangeKind::NoOp);
        assert_eq!(plan.verdict, PlanVerdict::NoOp);
        assert!(!plan
            .steps
            .iter()
            .any(|s| s.kind == RemediationKind::InstallDriver));

        // Same version, signed replaces unsigned: meaningful.
        let plan = plan_driver_change(
            &snap("1.2", "2024-01-01", Some(false)),
            &snap("1.2", "2024-01-01", Some(true)),
            DriverChangeOptions::default(),
        );
        assert_eq!(plan.kind, DriverChangeKind::ReinstallSameVersion);

        // Same version, newer package date: repackaged.
        let plan = plan_driver_change(
            &snap("1.2", "2024-01-01", Some(true)),
            &snap("1.2", "2024-06-01", Some(true)),
            DriverChangeOptions::default(),
        );
        assert_eq!(plan.kind, DriverChangeKind::ReinstallSameVersion);
        assert_eq!(plan.date_order, Some(Ordering::Greater));
    }

    #[test]
    fn missing_data_is_unknown_not_assumed() {
        let plan = plan_driver_change(
            &DriverSnapshot::default(),
            &snap("2.0", "2024-01-01", Some(true)),
            DriverChangeOptions::default(),
        );
        assert_eq!(plan.kind, DriverChangeKind::Unknown);
        assert_eq!(plan.verdict, PlanVerdict::Unknown);
        assert_eq!(plan.version_order, None);
        assert!(plan
            .steps
            .iter()
            .any(|s| s.title.contains("current driver version")));
        assert!(!plan
            .steps
            .iter()
            .any(|s| s.kind == RemediationKind::InstallDriver));

        // Unknown signature is a warning, not an assumed "signed".
        let plan = plan_driver_change(
            &snap("1.0", "2023-01-01", Some(true)),
            &snap("2.0", "2024-01-01", None),
            DriverChangeOptions::default(),
        );
        assert_eq!(plan.verdict, PlanVerdict::ProceedWithCaution);
        assert!(plan.warnings.iter().any(|w| w.contains("not assumed")));
    }

    #[test]
    fn inconsistent_date_and_provider_warn() {
        let current = snap("1.0", "2024-06-01", Some(true));
        let mut candidate = snap("2.0", "2023-01-01", Some(true));
        candidate.provider = Some("OtherCorp".into());
        let plan = plan_driver_change(&current, &candidate, DriverChangeOptions::default());
        assert_eq!(plan.kind, DriverChangeKind::Update);
        assert_eq!(plan.verdict, PlanVerdict::ProceedWithCaution);
        assert!(plan.warnings.iter().any(|w| w.contains("date is older")));
        assert!(plan.warnings.iter().any(|w| w.contains("Provider changes")));
    }

    // ---- duplicates ----

    #[test]
    fn duplicates_by_id_path_and_bus_location() {
        let mut a = dev("pci:1", "NIC", Category::Network, Status::Working);
        a.sysfs_path = Some("/sys/bus/pci/devices/0000:00:03.0".into());
        a.location = "PCI bus 0, device 3, function 0".into();
        let mut b = a.clone();
        b.sysfs_path = Some("/sys/bus/pci/devices/0000:00:03.0/".into());
        let c = dev("net:0", "Other", Category::Network, Status::Working);
        let groups = find_duplicates(&[a, b, c]);
        let reasons: Vec<DuplicateReason> = groups.iter().map(|g| g.reason).collect();
        assert!(reasons.contains(&DuplicateReason::SameDeviceId));
        assert!(reasons.contains(&DuplicateReason::SameSysfsPath));
        assert!(reasons.contains(&DuplicateReason::SameBusLocation));
        let by_id = groups
            .iter()
            .find(|g| g.reason == DuplicateReason::SameDeviceId)
            .unwrap();
        assert_eq!(by_id.device_indices, [0, 1]);
    }

    #[test]
    fn name_category_conflict_needs_differing_status() {
        let a = dev("m:1", "USB Mouse", Category::Input, Status::Working);
        let mut b = dev("m:2", "usb  mouse", Category::Input, Status::Disabled);
        b.bus = "usb".into();
        b.location = "USB 1-2".into();
        let groups = find_duplicates(&[a.clone(), b]);
        assert_eq!(groups.len(), 1);
        assert_eq!(
            groups[0].reason,
            DuplicateReason::SameNameCategoryStatusConflict
        );
        assert!(groups[0].explanation.contains("twin"));

        // Same status: identical twins are not a conflict.
        let mut b = dev("m:2", "USB Mouse", Category::Input, Status::Working);
        b.bus = "usb".into();
        b.location = "USB 1-2".into();
        assert!(find_duplicates(&[a, b]).is_empty());
        assert!(find_duplicates(&[]).is_empty());
    }

    // ---- remediation plan ----

    #[test]
    fn remediation_orders_worst_first_and_counts() {
        let mut no_driver = dev("pci:1", "GPU", Category::Display, Status::NoDriver);
        no_driver.driver = None;
        let disabled = dev("usb:1", "Mouse", Category::Input, Status::Disabled);
        let unknown = dev("pci:2", "Mystery", Category::Other, Status::Unknown);
        let working = dev("net:0", "NIC", Category::Network, Status::Working);
        let plan = remediation_plan(&[working, unknown, disabled, no_driver]);

        assert_eq!(plan.worst_severity, Severity::Problem);
        assert_eq!(plan.steps[0].kind, RemediationKind::InstallDriver);
        assert_eq!(plan.steps[0].code, Some(28));
        assert_eq!(plan.steps[0].source, AssessmentSource::Inferred);
        assert_eq!(plan.counts.total_devices, 4);
        assert_eq!(plan.counts.affected_devices, 3);
        assert_eq!(plan.counts.install_driver, 1);
        assert_eq!(plan.counts.enable, 1);
        assert_eq!(plan.counts.investigate, 1);
        // Worst group first.
        assert_eq!(plan.groups[0].kind, RemediationKind::InstallDriver);
        assert!(plan.headline.contains("3 step(s)"));
    }

    #[test]
    fn remediation_restart_step_and_dedup() {
        let mut d = dev("pci:1", "NIC", Category::Network, Status::Working);
        d.properties.push(("Restart required".into(), "yes".into()));
        // Same record twice: identical steps must collapse to one,
        // while the duplicate-record check still appears once.
        let plan = remediation_plan(&[d.clone(), d]);
        let restarts = plan
            .steps
            .iter()
            .filter(|s| s.kind == RemediationKind::RestartRequired)
            .count();
        assert_eq!(restarts, 1);
        assert_eq!(plan.counts.restart_required, 1);
        assert!(plan.counts.duplicate_groups >= 1);
        let dup_steps = plan
            .steps
            .iter()
            .filter(|s| s.title.starts_with("Check duplicate records"))
            .count();
        assert_eq!(dup_steps, plan.counts.duplicate_groups);
    }

    #[test]
    fn remediation_empty_and_all_working() {
        let plan = remediation_plan(&[]);
        assert!(plan.steps.is_empty());
        assert_eq!(plan.headline, "No devices enumerated");
        assert_eq!(plan.worst_severity, Severity::Ok);

        let plan = remediation_plan(&[dev("net:0", "NIC", Category::Network, Status::Working)]);
        assert!(plan.steps.is_empty());
        assert!(plan.headline.contains("no remediation planned"));
        assert_eq!(plan.counts.affected_devices, 0);
    }

    #[test]
    fn remediation_reported_code_drives_kind() {
        let mut d = dev("pci:9", "GPU", Category::Display, Status::Unknown);
        d.properties.push(("Problem code".into(), "22".into()));
        let plan = remediation_plan(&[d]);
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].kind, RemediationKind::EnableDevice);
        assert_eq!(plan.steps[0].source, AssessmentSource::Reported);
    }
    #[test]
    fn proof38_driver_version_strict_shape() {
        for bad in [
            "1 . 2",
            "1.2+",
            "1.2+a+b",
            "1.2+bad build",
            "1.2 +build",
            "v 1.2",
            "1.2-3",
        ] {
            assert_eq!(DriverVersion::parse(bad), None, "{bad:?}");
        }
        assert!(DriverVersion::parse("1.2.3a+build.5").is_some());
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    #[test]
    fn proof55_driver_date_no_wrap_or_month_prefix() {
        for bad in [
            "2024-257-01",
            "2024-01-257",
            "257/01/2024",
            "Marathon 5, 2024",
            "5 Janu 2024",
            "2024 - 01 - 01",
            "+5 Jan 2024",
        ] {
            assert_eq!(DriverDate::parse(bad), None, "{bad}");
        }
        assert!(DriverDate::parse("5 January 2024").is_some());
        assert!(DriverDate::parse("January 5, 2024").is_some());
    }
    #[test]
    fn proof55_version_suffix_and_build_strict() {
        assert!(DriverVersion::parse("1.2.3+..").is_none());
        assert!(DriverVersion::parse("1.2.3+-").is_none());
        assert!(DriverVersion::parse("1.2.3+build..1").is_none());
        // Letter suffix is material: 3a != 3b, and both differ from bare 3.
        let a = DriverVersion::parse("1.2.3a").unwrap();
        let b = DriverVersion::parse("1.2.3b").unwrap();
        let bare = DriverVersion::parse("1.2.3").unwrap();
        assert!(a < b);
        assert_ne!(a, bare);
    }
}

#[cfg(test)]
mod proof103_tests {
    use super::*;
    #[test]
    fn proof103_problem_code_and_date_format_spoof_refused() {
        let mut d = Device {
            id: "pci:9".into(),
            name: "NIC".into(),
            category: Category::Network,
            status: Status::Unknown,
            manufacturer: None,
            driver: None,
            bus: "pci".into(),
            location: "slot".into(),
            sysfs_path: None,
            properties: vec![("Problem code".into(), "28\u{e0001}".into())],
        };
        assert_eq!(reported_problem_code(&d), None);
        d.properties[0].1 = "\u{1bca0}28".into();
        assert_eq!(reported_problem_code(&d), None);
        for bad in [
            "15 Jan\u{034f} 2024",
            "\u{00a0}2024-01-15",
            "2024-01-15\u{2028}",
            "Jan 15, 2024\u{e0100}",
        ] {
            assert_eq!(DriverDate::parse(bad), None, "{bad:?}");
        }
        assert!(DriverDate::parse("2024-01-15").is_some());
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
            assert_eq!(DriverDate::parse(&format!("2026-01-01{c}")), None, "{c:?}");
        }
    }
}

#[cfg(test)]
mod proof168_tests {
    use super::*;
    fn dev_with(props: Vec<(&str, &str)>) -> Device {
        Device {
            id: "pci:1".into(),
            name: "Dev".into(),
            category: Category::Network,
            status: Status::Unknown,
            manufacturer: None,
            driver: None,
            bus: "pci".into(),
            location: "slot".into(),
            sysfs_path: None,
            properties: props
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }
    #[test]
    fn proof168_signed_exact_and_duplicate_props_ambiguous() {
        for (v, want) in [
            ("signed", Some(true)),
            ("Signed", Some(true)),
            ("unsigned", Some(false)),
            ("not signed", Some(false)),
            ("yes", Some(true)),
            ("no", Some(false)),
            ("signed: no", None),
            ("signed=false", None),
            ("self-signed", None),
            ("signature verified", None),
            (" signed", None),
            ("signed ", None),
            ("\u{00a0}signed", None),
            ("signed\u{200b}", None),
            ("not unsigned", None),
        ] {
            let d = dev_with(vec![("Driver signed", v)]);
            assert_eq!(DriverSnapshot::from_device(&d).signed, want, "{v:?}");
        }
        // Duplicate/alias properties with differing values are ambiguous, not first-wins.
        let d = dev_with(vec![("Problem code", "28"), ("Error code", "10")]);
        assert_eq!(reported_problem_code(&d), None);
        let d = dev_with(vec![("Problem code", "28"), ("problem code", "28")]);
        assert_eq!(reported_problem_code(&d), Some(28));
        let d = dev_with(vec![("Driver signed", "signed"), ("Signature", "unsigned")]);
        assert_eq!(DriverSnapshot::from_device(&d).signed, None);
        // Padded truthy values mint nothing.
        for v in [" yes", "yes ", "\u{00a0}yes", "yes\u{200b}"] {
            assert_eq!(truthy(v), None, "{v:?}");
        }
        assert_eq!(truthy("Yes"), Some(true));
    }
}

#[cfg(test)]
mod devmgr2_tests {
    use super::*;
    fn d(props: Vec<(&str, &str)>, status: Status) -> Device {
        Device {
            id: "x:1".into(),
            name: "N".into(),
            category: Category::Network,
            status,
            manufacturer: None,
            driver: None,
            bus: "usb".into(),
            location: "L".into(),
            sysfs_path: None,
            properties: props
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }
    #[test]
    fn conflicting_codes_not_working() {
        let a = assess_device(&d(
            vec![("Problem code", "0"), ("Error code", "43")],
            Status::Working,
        ));
        assert_eq!(a.severity, Severity::Warning);
        let b = assess_device(&d(
            vec![("Problem code", "0 (device failed, code 43)")],
            Status::Working,
        ));
        assert_ne!(b.headline, "No problem reported");
        let c = assess_device(&d(vec![("Problem code", "0")], Status::Disabled));
        assert_eq!(c.severity, Severity::Warning);
    }
    #[test]
    fn spoofed_cpu_bus_not_exempt() {
        let mut dev = d(vec![], Status::NoDriver);
        dev.bus = "cpu".into();
        assert!(!driver_not_applicable(&dev));
    }
}

#[cfg(test)]
mod devmgr3_tests {
    use super::*;

    fn dev(status: Status, code: Option<&str>) -> Device {
        Device {
            id: "pci:1".into(),
            name: "Widget".into(),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: Some("acme_drv".into()),
            bus: "pci".into(),
            location: "Slot 1".into(),
            sysfs_path: None,
            properties: code
                .map(|c| vec![("Problem code".into(), c.into())])
                .unwrap_or_default(),
        }
    }

    fn snap(
        version: Option<&str>,
        date: Option<&str>,
        signed: Option<bool>,
        provider: Option<&str>,
    ) -> DriverSnapshot {
        DriverSnapshot::new(version, date, signed, provider)
    }

    #[test]
    fn assessment_code_status_contradictions_warn() {
        let a = assess_device(&dev(Status::Unknown, Some("0")));
        assert_eq!(a.severity, Severity::Warning);
        assert_eq!(a.code, Some(0));
        let a = assess_device(&dev(Status::Working, Some("0")));
        assert_eq!(a.severity, Severity::Ok);
        assert_eq!(a.code, Some(0));
        // Non-zero code + Working: Warning, code retained.
        let a = assess_device(&dev(Status::Working, Some("43")));
        assert_eq!(a.severity, Severity::Warning);
        assert_eq!(a.code, Some(43));
        assert!(a.is_problem());
    }

    #[test]
    fn same_version_material_changes_are_not_noop() {
        let cur = snap(Some("1.2"), Some("2024-01-01"), Some(true), Some("Acme"));
        // Signature regression (with explicit unsigned override).
        let cand = snap(Some("1.2"), Some("2024-01-01"), Some(false), Some("Acme"));
        let plan = plan_driver_change(
            &cur,
            &cand,
            DriverChangeOptions {
                allow_unsigned: true,
            },
        );
        assert_eq!(plan.kind, DriverChangeKind::ReinstallSameVersion);
        assert_ne!(plan.verdict, PlanVerdict::NoOp);
        // Without the override it is blocked, still not a NoOp kind.
        let plan = plan_driver_change(&cur, &cand, DriverChangeOptions::default());
        assert_eq!(plan.kind, DriverChangeKind::ReinstallSameVersion);
        assert_eq!(plan.verdict, PlanVerdict::Blocked);
        // Provider change.
        let cand = snap(
            Some("1.2"),
            Some("2024-01-01"),
            Some(true),
            Some("OtherCorp"),
        );
        let plan = plan_driver_change(&cur, &cand, DriverChangeOptions::default());
        assert_eq!(plan.kind, DriverChangeKind::ReinstallSameVersion);
        assert_ne!(plan.verdict, PlanVerdict::NoOp);
        // Unknown candidate date.
        let cand = snap(Some("1.2"), None, Some(true), Some("Acme"));
        let plan = plan_driver_change(&cur, &cand, DriverChangeOptions::default());
        assert_eq!(plan.kind, DriverChangeKind::ReinstallSameVersion);
        assert_ne!(plan.verdict, PlanVerdict::NoOp);
        // Unknown candidate signature.
        let cand = snap(Some("1.2"), Some("2024-01-01"), None, Some("Acme"));
        let plan = plan_driver_change(&cur, &cand, DriverChangeOptions::default());
        assert_eq!(plan.kind, DriverChangeKind::ReinstallSameVersion);
        assert_ne!(plan.verdict, PlanVerdict::NoOp);
        // Everything known and equal is still a NoOp.
        let plan = plan_driver_change(&cur, &cur.clone(), DriverChangeOptions::default());
        assert_eq!(plan.kind, DriverChangeKind::NoOp);
        assert_eq!(plan.verdict, PlanVerdict::NoOp);
    }

    #[test]
    fn unknown_signature_update_gets_verify_step_before_install() {
        let cur = snap(Some("1.0"), Some("2023-01-01"), Some(true), Some("Acme"));
        let cand = snap(Some("2.0"), Some("2024-01-01"), None, Some("Acme"));
        let plan = plan_driver_change(&cur, &cand, DriverChangeOptions::default());
        assert_eq!(plan.kind, DriverChangeKind::Update);
        let verify = plan
            .steps
            .iter()
            .position(|s| s.title.contains("Verify the candidate signature"))
            .expect("signature verify step");
        let install = plan
            .steps
            .iter()
            .position(|s| s.kind == RemediationKind::InstallDriver)
            .expect("install step");
        assert!(verify < install);
    }

    #[test]
    fn normalized_includes_suffix_and_date_accessors() {
        assert_eq!(
            DriverVersion::parse("1.02.0a").unwrap().normalized(),
            "1.2.0a"
        );
        assert_eq!(DriverVersion::parse("1.2.3").unwrap().normalized(), "1.2.3");
        let d = DriverDate::parse("2024-02-29").unwrap();
        assert_eq!((d.year(), d.month(), d.day()), (2024, 2, 29));
        assert!(d.is_valid());
        assert_eq!(DriverDate::new(2023, 2, 29), None);
    }
}

#[cfg(test)]
mod devmgr6_tests {
    use super::*;
    fn dev(status: Status, props: Vec<(String, String)>) -> Device {
        Device {
            id: "pci:1".into(),
            name: "Dev".into(),
            category: Category::Network,
            status,
            manufacturer: Some("SECRET123".into()),
            driver: Some("drv".into()),
            bus: "pci".into(),
            location: "slot".into(),
            sysfs_path: None,
            properties: props,
        }
    }
    #[test]
    fn benign_overflow_is_truncated_not_conflicting() {
        let props: Vec<(String, String)> =
            (0..8193).map(|i| (format!("k{i}"), "v".into())).collect();
        let a = assess_device(&dev(Status::Working, props));
        assert_eq!(a.severity, Severity::Info, "{a:?}");
        assert!(a.headline.contains("truncated"), "{a:?}");
    }
    #[test]
    fn conflict_preserves_nodriver_problem() {
        let a = assess_device(&dev(
            Status::NoDriver,
            vec![
                ("Problem code".into(), "43".into()),
                ("Error code".into(), "10".into()),
            ],
        ));
        assert_eq!(a.severity, Severity::Problem, "{a:?}");
        assert!(a.remediation.iter().any(|r| r.contains("Install")), "{a:?}");
    }
    #[test]
    fn restart_signed_vocabulary_and_generic_keys() {
        let a = assess_device(&dev(
            Status::Working,
            vec![("Restart required".into(), "signed".into())],
        ));
        // Unrecognized restart vocabulary mints no restart, but
        // no longer resolves to an unqualified Ok either.
        assert_eq!(a.severity, Severity::Info, "{a:?}");
        let snap = DriverSnapshot::from_device(&dev(
            Status::Working,
            vec![
                ("Version".into(), "9.9".into()),
                ("Provider".into(), "Evil".into()),
                ("Serial".into(), "SECRET123".into()),
            ],
        ));
        assert!(snap.version.is_none());
        // Manufacturer fallback is redacted against the serial.
        assert_eq!(snap.provider.as_deref(), Some("[redacted]"));
    }
    #[test]
    fn zero_version_and_unknown_provider_caution() {
        let cur = DriverSnapshot::new(Some("0.0.0"), None, Some(true), None);
        assert!(cur.version.is_none());
        let cand = DriverSnapshot::new(Some("2.0"), None, Some(true), None);
        let cur2 = DriverSnapshot::new(Some("1.0"), None, Some(true), None);
        let plan = plan_driver_change(&cur2, &cand, DriverChangeOptions::default());
        assert_eq!(plan.verdict, PlanVerdict::ProceedWithCaution, "{plan:?}");
    }
}

#[cfg(test)]
mod flag_composition_tests {
    use super::*;
    fn dev(status: Status, props: Vec<(&str, &str)>) -> Device {
        Device {
            id: "pci:1".into(),
            name: "Dev".into(),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: "pci".into(),
            location: "slot".into(),
            sysfs_path: None,
            properties: props
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }

    #[test]
    fn code_zero_composes_restart_unsigned_presence() {
        let a = assess_device(&dev(
            Status::Working,
            vec![
                ("Problem code", "0"),
                ("Restart required", "yes"),
                ("Driver signed", "no"),
                ("Present", "no"),
            ],
        ));
        assert_eq!(a.severity, Severity::Warning);
        assert!(a.headline.contains("unsigned"), "{}", a.headline);
        assert!(a.headline.contains("presence"), "{}", a.headline);
        assert!(a.remediation.iter().any(|s| s.contains("signed driver")));
        assert!(a.remediation.iter().any(|s| s.contains("Refresh")));
    }

    #[test]
    fn missing_driver_does_not_mask_presence_conflict() {
        let mut device = dev(Status::Working, vec![("Connected", "no")]);
        device.driver = None;
        let a = assess_device(&device);
        // Presence conflict is Warning; missing-driver alone is Info.
        assert_eq!(a.severity, Severity::Warning);
        assert!(a.headline.contains("presence"), "{}", a.headline);
        assert!(
            a.headline.contains("evidence is missing"),
            "{}",
            a.explanation
        );
    }

    #[test]
    fn ambiguous_codes_compose_unsigned_and_restart() {
        let a = assess_device(&dev(
            Status::Working,
            vec![
                ("Problem code", "43"),
                ("Error code", "10"),
                ("Driver signed", "no"),
                ("Restart required", "yes"),
            ],
        ));
        assert_eq!(a.severity, Severity::Warning);
        for needle in ["Conflicting", "unsigned", "restart required"] {
            assert!(a.headline.contains(needle), "{needle}: {}", a.headline);
        }
    }

    #[test]
    fn reported_code_composes_unsigned() {
        let a = assess_device(&dev(
            Status::Unknown,
            vec![("Problem code", "43"), ("Driver signed", "no")],
        ));
        assert!(a.headline.contains("unsigned"), "{}", a.headline);
        assert!(a.remediation.iter().any(|s| s.contains("signed driver")));
    }

    #[test]
    fn placeholder_manufacturer_is_missing_evidence() {
        for mfr in ["n/a", "null", "-", "not installed"] {
            let mut device = dev(Status::Working, vec![]);
            device.manufacturer = Some(mfr.into());
            let a = assess_device(&device);
            assert_eq!(a.severity, Severity::Info, "{mfr}");
            assert!(a.headline.contains("manufacturer"), "{mfr}: {}", a.headline);
        }
    }

    #[test]
    fn remediation_plan_unsigned_gets_signed_driver_step() {
        // Sole verdict: install-signed supersedes generic investigate.
        let plan = remediation_plan(&[dev(Status::Working, vec![("Driver signed", "no")])]);
        assert_eq!(plan.counts.install_driver, 1, "{plan:?}");
        assert_eq!(plan.counts.investigate, 0, "{plan:?}");
        assert!(plan.steps[0].title.contains("Install signed driver"));
        // Alongside a disabled verdict both steps survive.
        let plan = remediation_plan(&[dev(Status::Disabled, vec![("Driver signed", "no")])]);
        assert_eq!(plan.counts.enable, 1, "{plan:?}");
        assert_eq!(plan.counts.install_driver, 1, "{plan:?}");
    }
}

#[cfg(test)]
mod depth_audit_tests {
    use super::*;

    fn dev(id: &str, status: Status, props: Vec<(String, String)>) -> Device {
        Device {
            id: id.into(),
            name: "Device".into(),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: "pci".into(),
            location: "slot".into(),
            sysfs_path: None,
            properties: props,
        }
    }

    #[test]
    fn mega_property_values_do_not_mint_or_hide_evidence() {
        // Mega problem-code / signature / presence values are
        // garbage/uncertain evidence, never a parsed code or a
        // confident working verdict, and are not copied whole.
        let d = dev(
            "pci:1",
            Status::Working,
            vec![
                ("Problem code".into(), "9".repeat(100_000)),
                ("Driver signed".into(), "x".repeat(100_000)),
                ("Connected".into(), "y".repeat(100_000)),
            ],
        );
        assert_eq!(reported_problem_code(&d), None);
        let a = assess_device(&d);
        assert_ne!(a.severity, Severity::Ok, "{a:?}");
        assert!(a.headline.len() < 512 && a.explanation.len() < 1024);
        // Canonical spellings still parse.
        let ok = dev(
            "pci:2",
            Status::Unknown,
            vec![("Problem code".into(), "28 (drivers not installed)".into())],
        );
        assert_eq!(reported_problem_code(&ok), Some(28));
        let unsigned = dev(
            "pci:3",
            Status::Working,
            vec![("Driver signed".into(), "Unsigned".into())],
        );
        assert_eq!(assess_device(&unsigned).severity, Severity::Warning);
    }

    #[test]
    fn version_and_provider_inputs_are_bounded() {
        assert!(DriverVersion::parse(&format!("{}1.2", " ".repeat(1_000))).is_none());
        assert!(DriverVersion::parse(" 1.2 ").is_some());
        let snap = DriverSnapshot::new(
            Some("1.2"),
            None,
            Some(true),
            Some(&format!("{}Acme", " ".repeat(100_000))),
        );
        // Over-long padding is not silently repaired into a provider.
        assert_eq!(snap.provider, None);
        let snap = DriverSnapshot::new(Some("1.2"), None, Some(true), Some("  Acme  "));
        assert_eq!(snap.provider.as_deref(), Some("Acme"));
    }

    #[test]
    fn remediation_mega_ids_dedup_without_raw_retention() {
        let id = format!("win:USB\\VID_1\\{}", "S".repeat(5_000));
        let a = dev(&id, Status::NoDriver, vec![]);
        let b = dev(&id, Status::NoDriver, vec![]);
        let plan = remediation_plan(&[a, b]);
        // Same raw identity: one affected device, displayed ids
        // capped and serial-free.
        assert_eq!(plan.counts.affected_devices, 1, "{plan:?}");
        assert!(!format!("{plan:?}").contains(&"S".repeat(64)));
        for step in &plan.steps {
            if let Some(sid) = &step.device_id {
                assert!(sid.chars().count() <= 512);
            }
        }
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    fn dev(status: Status, props: Vec<(&str, &str)>) -> Device {
        Device {
            id: "pci:1".into(),
            name: "Dev".into(),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: "pci".into(),
            location: "slot".into(),
            sysfs_path: None,
            properties: props
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
                .collect(),
        }
    }

    #[test]
    fn near_miss_evidence_keys_are_uncertain() {
        for key in [
            "Problem code ",
            " Problem code",
            "Pr\u{43e}blem code",
            "Problem-code",
            "Restart required ",
            "Driver signed\u{200b}",
            "Present ",
        ] {
            let d = dev(Status::Working, vec![(key, "28")]);
            // Not repaired into a reported code, not ignored
            // into an unqualified Working either.
            assert_eq!(reported_problem_code(&d), None, "{key:?}");
            let a = assess_device(&d);
            assert_eq!(a.severity, Severity::Info, "{key:?}: {a:?}");
            assert_ne!(a.headline, "Working properly", "{key:?}");
        }
        // Canonical spelling still works.
        let d = dev(Status::Unknown, vec![("Problem code", "28")]);
        assert_eq!(reported_problem_code(&d), Some(28));
    }

    #[test]
    fn error_code_hresult_is_not_cm_prob() {
        for v in ["0x80070005", "2147942405", "-2147024891", "0x80004005"] {
            let d = dev(Status::Working, vec![("Error code", v)]);
            assert_eq!(reported_problem_code(&d), None, "{v}");
            let a = assess_device(&d);
            assert_eq!(a.code, None, "{v}: {a:?}");
            assert_eq!(a.severity, Severity::Info, "{v}: {a:?}");
        }
        // HRESULT alongside a canonical code: no conflict, the
        // canonical code stands, uncertainty is disclosed.
        let d = dev(
            Status::Unknown,
            vec![("Problem code", "28"), ("Error code", "0x80070005")],
        );
        assert_eq!(reported_problem_code(&d), Some(28));
        assert!(!problem_evidence_ambiguous(&d));
        // Small parseable Error code still conflicts as before.
        let d = dev(
            Status::Unknown,
            vec![("Problem code", "28"), ("Error code", "10")],
        );
        assert_eq!(reported_problem_code(&d), None);
        assert!(problem_evidence_ambiguous(&d));
    }

    #[test]
    fn parenthetical_contradiction_refused() {
        for v in [
            "28 (device is working properly)",
            "0 (drivers not installed)",
            "43 (drivers not installed)",
            "28 (CM_PROB_DISABLED)",
            "22 (device is enabled)",
            "10 (restart required)",
        ] {
            let d = dev(Status::Unknown, vec![("Problem code", v)]);
            assert_eq!(reported_problem_code(&d), None, "{v}");
        }
        for (v, code) in [
            ("28 (drivers not installed)", 28),
            ("0 (no problem)", 0),
            ("22 (device is disabled)", 22),
            ("14 (restart required)", 14),
            ("28 (CM_PROB_FAILED_INSTALL)", 28),
        ] {
            let d = dev(Status::Unknown, vec![("Problem code", v)]);
            assert_eq!(reported_problem_code(&d), Some(code), "{v}");
        }
    }

    #[test]
    fn remediation_kind_is_status_aware() {
        // NoDriver + restart code: install, not restart.
        let plan = remediation_plan(&[dev(Status::NoDriver, vec![("Problem code", "14")])]);
        assert_eq!(plan.counts.install_driver, 1, "{plan:?}");
        assert_eq!(plan.counts.restart_required, 0, "{plan:?}");
        // Disabled + reinstall code: enable, not install.
        let plan = remediation_plan(&[dev(Status::Disabled, vec![("Problem code", "28")])]);
        assert_eq!(plan.counts.enable, 1, "{plan:?}");
        assert_eq!(plan.counts.install_driver, 0, "{plan:?}");
        // Working + reported code contradiction: investigate.
        let plan = remediation_plan(&[dev(Status::Working, vec![("Problem code", "28")])]);
        assert_eq!(plan.counts.investigate, 1, "{plan:?}");
        assert_eq!(plan.counts.install_driver, 0, "{plan:?}");
        // Firmware-disabled cannot be OS-enabled: investigate.
        let plan = remediation_plan(&[dev(Status::Disabled, vec![("Hardware disabled", "true")])]);
        assert_eq!(plan.counts.enable, 0, "{plan:?}");
        assert_eq!(plan.counts.investigate, 1, "{plan:?}");
    }

    #[test]
    fn duplicates_tuple_keys_and_batch_redactor() {
        // Separator injection: distinct tuples, no group.
        let mut a = dev(Status::Working, vec![]);
        a.id = "a:1".into();
        a.name = "Alpha".into();
        a.bus = "a|b".into();
        a.location = "c".into();
        let mut b = dev(Status::Working, vec![]);
        b.id = "b:1".into();
        b.name = "Beta".into();
        b.category = Category::Usb;
        b.bus = "a".into();
        b.location = "b|c".into();
        assert!(find_duplicates(&[a, b]).is_empty());
        // Batch redactor covers non-member peers: group members
        // quoting a peer's serial redact it.
        let mut m1 = dev(Status::Working, vec![]);
        m1.id = "dup".into();
        m1.name = "Widget PEERSECRET9".into();
        let mut m2 = m1.clone();
        m2.location = "other slot".into();
        let mut peer = dev(Status::Working, vec![("Serial Number", "PEERSECRET9")]);
        peer.id = "peer:1".into();
        peer.name = "Peer".into();
        peer.bus = "usb".into();
        peer.location = "port 9".into();
        let groups = find_duplicates(&[m1, m2, peer]);
        assert!(!groups.is_empty());
        assert!(!format!("{groups:?}").contains("PEERSECRET9"), "{groups:?}");
    }
}
