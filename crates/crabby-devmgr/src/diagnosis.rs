//! Device diagnosis: turn raw enumeration facts into an honest,
//! evidence-backed health verdict plus next steps.
//!
//! Honesty rules: a bound driver is reported as "working", never as
//! "driver up to date" (Crabby has no driver-store integration on any
//! platform, so it cannot know whether a newer driver exists).
//! Devices that legitimately have no driver (CPUs, firmware) are not
//! flagged as problems. Every verdict carries the evidence rows it
//! was derived from so the UI/agent can show its work.

use crate::{Category, Device, Status};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Ok,
    Info,
    Warning,
    Problem,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Ok => "OK",
            Severity::Info => "Info",
            Severity::Warning => "Attention",
            Severity::Problem => "Problem",
        }
    }
}

/// What "update driver" can honestly promise for this device today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverUpdateState {
    /// No driver-store integration exists; Crabby cannot check for,
    /// download, or install a newer driver.
    NotAvailable,
    /// This device class does not use a loadable driver.
    NotApplicable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverUpdatePlan {
    pub state: DriverUpdateState,
    pub summary: String,
    pub steps: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnosis {
    pub severity: Severity,
    pub headline: String,
    pub detail: String,
    /// Facts the verdict rests on, e.g. "driver: nvme", "status: …".
    pub evidence: Vec<String>,
    pub next_steps: Vec<String>,
    pub driver_update: DriverUpdatePlan,
}

/// Categories whose devices normally have no loadable driver bound;
/// `driver: None` there is expected, not a fault.
fn driver_not_applicable(d: &Device) -> bool {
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

/// Cap on a driver/manufacturer field treated as identity evidence.
/// Longer values are absence, not proof: they would otherwise be
/// copied verbatim into headlines, details and evidence rows.
pub const CLEAN_FIELD_MAX_CHARS: usize = 512;

/// A driver/manufacturer field is identity evidence only when it is
/// exact, non-blank, bounded text: empty, padded, oversized, or
/// format-spoofed values (proof143) are absence, never proof a
/// driver is bound.
fn clean_field(v: &Option<String>) -> Option<&str> {
    v.as_deref().filter(|s| {
        !s.is_empty()
            && !s.eq_ignore_ascii_case("unknown")
            && !s.eq_ignore_ascii_case("none")
            && !s.eq_ignore_ascii_case("n/a")
            && !matches!(*s, "-" | "null" | "not installed")
            && !s.eq_ignore_ascii_case("null")
            && !s.eq_ignore_ascii_case("not installed")
            && s.len() <= CLEAN_FIELD_MAX_CHARS * 4
            && s.chars().take(CLEAN_FIELD_MAX_CHARS + 1).count() <= CLEAN_FIELD_MAX_CHARS
            && s.trim() == *s
            && crate::sanitize_untrusted(s, CLEAN_FIELD_MAX_CHARS + 1) == *s
    })
}

fn driver_plan(d: &Device) -> DriverUpdatePlan {
    if driver_not_applicable(d) {
        return DriverUpdatePlan {
            state: DriverUpdateState::NotApplicable,
            summary: "No loadable driver applies to this device.".into(),
            steps: vec![
                "Firmware/CPU updates come from the system vendor, not a driver store.".into(),
            ],
        };
    }
    let mut steps = vec![
        "Crabby has no driver-store integration yet, so it cannot check for or install a newer driver.".into(),
    ];
    match clean_field(&d.driver) {
        Some(driver) => steps.push(format!(
            "Currently bound driver: {}. Whether a newer one exists is unknown to Crabby.",
            crate::redact_device_field(d, driver)
        )),
        None => steps.push(
            "No driver is bound. Check the vendor/OS package source for this hardware ID.".into(),
        ),
    }
    if let Some(mfr) = clean_field(&d.manufacturer) {
        steps.push(format!(
            "Vendor of record: {}.",
            crate::redact_device_field(d, mfr)
        ));
    }
    DriverUpdatePlan {
        state: DriverUpdateState::NotAvailable,
        summary: "Driver update unavailable: no driver store.".into(),
        steps,
    }
}

pub fn diagnose(d: &Device) -> Diagnosis {
    let redact = |f: &str| crate::redact_device_field(d, f);
    let mut evidence = vec![
        format!("status: {}", d.status.label()),
        format!("bus: {}", redact(&crate::sanitize_untrusted(&d.bus, 128))),
        format!(
            "location: {}",
            redact(&crate::sanitize_untrusted(&d.location, 256))
        ),
    ];
    evidence.push(match clean_field(&d.driver) {
        Some(driver) => format!("driver: {}", redact(driver)),
        None => "driver: none bound".into(),
    });
    if let Some(mfr) = clean_field(&d.manufacturer) {
        evidence.push(format!("manufacturer: {}", redact(mfr)));
    }
    if d.properties.len() > 8192 {
        evidence.push("properties truncated: evidence past 8192 rows not examined".into());
    }
    let problem_code = crate::problem::reported_problem_code(d).filter(|c| *c != 0);
    if let Some(code) = problem_code {
        evidence.push(format!("problem code: {code}"));
    }
    let ev = crate::problem::evidence(d);
    let restart_required = ev.restart_required;
    let unsigned = ev.unsigned;
    if ev.uncertain {
        evidence.push("restart/signature evidence: conflicting or unrecognized".into());
    }
    if ev.negative_presence {
        evidence.push("presence evidence: not present/connected/enabled".into());
    }
    if ev.garbage_code {
        evidence.push("problem code: unrecognized value".into());
    }
    let ambiguous_code = crate::problem::problem_evidence_ambiguous(d);
    if ambiguous_code {
        evidence.push("problem code: conflicting reports".into());
    }
    if restart_required {
        evidence.push("restart required: yes".into());
    }
    if unsigned {
        evidence.push("driver signed: no".into());
    }
    let plan = driver_plan(d);
    let (severity, headline, detail, next_steps): (Severity, String, String, Vec<String>) =
        match d.status {
            Status::Working if driver_not_applicable(d) => (
                Severity::Ok,
                "Working; no driver needed".into(),
                "This device class runs without a loadable driver, so the empty driver field is expected.".into(),
                vec!["No action needed.".into()],
            ),
            Status::Working => (
                Severity::Ok,
                "Working properly".into(),
                match clean_field(&d.driver) {
                    Some(driver) => format!(
                        "Driver {} is bound. Crabby cannot tell whether a newer driver exists.",
                        crate::redact_device_field(d, driver)
                    ),
                    None => "Present and usable; no bound driver was reported by enumeration."
                        .into(),
                },
                vec!["No action needed.".into()],
            ),
            // A CPU/firmware device reporting NoDriver is an
            // enumeration inconsistency, not a fault: this class
            // legitimately has no loadable driver (same verdict as
            // Working above, downgraded to Info because the status
            // itself disagrees with the device class).
            Status::NoDriver if driver_not_applicable(d) => (
                Severity::Info,
                "No driver needed; status is inconsistent".into(),
                "This device class runs without a loadable driver, so the reported no-driver status is an enumeration artifact, not evidence of a fault.".into(),
                vec![
                    "No driver action is needed.".into(),
                    "Refresh / scan for hardware changes if the status persists.".into(),
                ],
            ),
            Status::NoDriver => (
                Severity::Problem,
                "No driver bound".into(),
                "The hardware is present but nothing is driving it, so it is not usable until a driver binds.".into(),
                vec![
                    "Scan for hardware changes to retry binding.".into(),
                    "Install the vendor/OS driver package for this hardware, then rescan.".into(),
                    "Crabby cannot download or install drivers yet.".into(),
                ],
            ),
            Status::Disabled => (
                Severity::Warning,
                "Device is disabled".into(),
                "The device is present but switched off; it will not function until enabled."
                    .into(),
                vec![
                    "Enable the device if you need it.".into(),
                    "If it was disabled deliberately, no action is needed.".into(),
                ],
            ),
            Status::Unknown => (
                Severity::Warning,
                "State could not be determined".into(),
                "Enumeration found the device but could not confirm whether it works. This is not proof of a fault.".into(),
                vec![
                    "Refresh / scan for hardware changes and check again.".into(),
                    "If it persists, inspect the device properties for missing fields.".into(),
                ],
            ),
        };
    // A working device with missing manufacturer/driver evidence is
    // only an informational gap; never upgrade it to a problem, but
    // the headline must disclose the gap instead of an unqualified
    // "Working properly".
    let mut missing: Vec<&str> = Vec::new();
    if !driver_not_applicable(d) {
        if clean_field(&d.manufacturer).is_none() {
            missing.push("manufacturer");
        }
        if clean_field(&d.driver).is_none() {
            missing.push("driver");
        }
    }
    let mut next_steps = next_steps;
    let (severity, headline, detail) = if ambiguous_code {
        // Preserve status remediation (install/enable) and append
        // conflict handling; replacing steps hid the real fault.
        if next_steps == ["No action needed."] {
            next_steps.clear();
        }
        next_steps
            .push("Check the OS device properties / event log to resolve the conflict.".into());
        if restart_required {
            next_steps.push("Restart the system to finish the pending change.".into());
        }
        if unsigned {
            next_steps.push("Install a signed driver from the manufacturer.".into());
        }
        (
            severity.max(Severity::Warning),
            "Conflicting problem codes reported".into(),
            format!(
                "{detail} Enumeration recorded conflicting problem-code properties; neither copy is trusted."
            ),
        )
    } else if let Some(code) = problem_code {
        // A reported non-zero problem code contradicts an
        // unqualified Working verdict; never resolve it in the
        // device's favour.
        if next_steps == ["No action needed."] {
            next_steps = vec![
                "Check the OS device properties / event log for this code.".into(),
                "Refresh / scan for hardware changes and check again.".into(),
            ];
        }
        (
            severity.max(Severity::Warning),
            format!("Problem code {code} reported"),
            format!(
                "{detail} Enumeration also reported problem code {code}; the contradiction is not resolved in the device's favour."
            ),
        )
    } else if restart_required || unsigned {
        // Compose every material flag: Disabled+unsigned+restart
        // and Unknown+restart previously hid all but one.
        if next_steps == ["No action needed."] {
            next_steps.clear();
        }
        let mut flags: Vec<&str> = Vec::new();
        if restart_required {
            flags.push("restart required");
            next_steps.push("Restart the system to finish the pending change.".into());
        }
        if unsigned {
            flags.push("driver unsigned");
            next_steps.push("Install a signed driver from the manufacturer.".into());
            next_steps.push("Do not disable signature enforcement permanently.".into());
        }
        (
            severity.max(Severity::Warning),
            if severity < Severity::Warning {
                if restart_required && unsigned {
                    "Restart required; driver signature not verified".into()
                } else if restart_required {
                    "Restart required".into()
                } else {
                    "Driver signature not verified".into()
                }
            } else {
                format!("{headline}; {}", flags.join("; "))
            },
            format!("{detail} Its properties say: {}.", flags.join(", ")),
        )
    } else if ev.negative_presence && d.status == Status::Working {
        if next_steps == ["No action needed."] {
            next_steps = vec!["Refresh enumeration and check the OS device properties.".into()];
        }
        (
            severity.max(Severity::Warning),
            "Working status conflicts with presence evidence".into(),
            format!(
                "{detail} Its properties say it is not present/connected/enabled; the contradiction is not resolved in the device's favour."
            ),
        )
    } else if severity == Severity::Ok
        && (ev.uncertain || ev.garbage_code || d.properties.len() > 8192)
    {
        (
            Severity::Info,
            "Working, but problem evidence is incomplete".into(),
            format!(
                "{detail} Restart/signature/problem-code evidence is conflicting, unrecognized, or past the 8192-row scan bound, so this is not an unqualified working verdict."
            ),
        )
    } else if severity == Severity::Ok && !missing.is_empty() {
        (
            Severity::Info,
            format!("Working, but {} evidence is missing", missing.join(" and ")),
            format!("{detail} Missing evidence: {}.", missing.join(", ")),
        )
    } else {
        (severity, headline, detail)
    };
    Diagnosis {
        severity,
        headline,
        detail,
        evidence,
        next_steps,
        driver_update: plan,
    }
}

/// Cap on `HealthSummary::attention_ids` (counts stay exact; only
/// the id list is truncated, problems first).
pub const ATTENTION_IDS_CAP: usize = 128;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HealthSummary {
    /// Unix seconds when the devices were enumerated, if the
    /// caller stamped it (0 = unknown; `health_summary` never
    /// stamps it, since the slice age is unknown to it).
    pub captured_at: i64,
    pub total: usize,
    pub ok: usize,
    pub info: usize,
    pub warning: usize,
    pub problem: usize,
    /// Ids needing attention, problems first, then warnings.
    /// Sanitized, deduplicated and capped at [`ATTENTION_IDS_CAP`].
    pub attention_ids: Vec<String>,
    /// True when attention ids were dropped (cap, empty-after-
    /// sanitize, or sanitized collisions); counts stay exact.
    pub attention_truncated: bool,
}

impl HealthSummary {
    pub fn freshness_label(&self, now: i64, max_age_secs: i64) -> String {
        crate::freshness_label(self.captured_at, now, max_age_secs)
    }
    pub fn headline(&self) -> String {
        if self.total == 0 {
            return "No devices enumerated".into();
        }
        if self.problem > 0 {
            return format!("{} device(s) need a driver or repair", self.problem);
        }
        if self.warning > 0 {
            return format!("{} device(s) need attention", self.warning);
        }
        if self.info > 0 {
            return format!("{} device(s) working with incomplete evidence", self.info);
        }
        "All enumerated devices are working".into()
    }
}

pub fn health_summary(devices: &[Device]) -> HealthSummary {
    // Freshness honesty: this function receives a device slice of
    // unknown age, so it must not stamp `captured_at` with "now" --
    // an old slice would read as freshly captured. `captured_at`
    // stays 0 (unknown; `freshness_label` says so) and a caller that
    // knows the enumeration time may stamp the returned summary.
    let mut s = HealthSummary {
        captured_at: 0,
        total: devices.len(),
        ..Default::default()
    };
    let mut attention: Vec<(Severity, &Device)> = Vec::new();
    for d in devices {
        match diagnose(d).severity {
            Severity::Ok => s.ok += 1,
            Severity::Info => s.info += 1,
            Severity::Warning => {
                s.warning += 1;
                attention.push((Severity::Warning, d));
            }
            Severity::Problem => {
                s.problem += 1;
                attention.push((Severity::Problem, d));
            }
        }
    }
    // Problems first; stable within a severity (enumeration order).
    attention.sort_by(|a, b| b.0.cmp(&a.0));
    // Ids are untrusted enumeration text: sanitize, drop empties,
    // dedupe (keeping the highest-severity occurrence, which sorts
    // first) and cap the list. Counts above remain exact.
    let mut seen: Vec<String> = Vec::new();
    let mut truncated = false;
    let batch = crate::devices_redactor(devices.iter());
    for (_, d) in attention {
        let clean = crate::sanitize_untrusted(&batch.redact_id(&d.id), 256);
        if clean.is_empty() || seen.contains(&clean) {
            truncated = true;
            continue;
        }
        if seen.len() >= ATTENTION_IDS_CAP {
            truncated = true;
            break;
        }
        seen.push(clean);
    }
    s.attention_ids = seen;
    s.attention_truncated = truncated;
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(status: Status, category: Category, driver: Option<&str>) -> Device {
        Device {
            id: "pci:0000:00:03.0".into(),
            name: "Test device".into(),
            category,
            status,
            manufacturer: Some("Acme".into()),
            driver: driver.map(str::to_string),
            bus: "pci".into(),
            location: "PCI bus 0, device 3, function 0".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }

    #[test]
    fn working_never_claims_driver_is_current() {
        let d = diagnose(&dev(Status::Working, Category::Network, Some("e1000e")));
        assert_eq!(d.severity, Severity::Ok);
        assert!(d.detail.contains("cannot tell whether a newer driver"));
        assert_eq!(d.driver_update.state, DriverUpdateState::NotAvailable);
        assert!(d.evidence.iter().any(|e| e == "driver: e1000e"));
    }

    #[test]
    fn cpu_without_driver_is_not_a_problem() {
        let mut cpu = dev(Status::Working, Category::Processors, None);
        cpu.bus = "cpu".into();
        let d = diagnose(&cpu);
        assert_eq!(d.severity, Severity::Ok);
        assert_eq!(d.driver_update.state, DriverUpdateState::NotApplicable);
    }

    #[test]
    fn no_driver_is_problem_with_honest_steps() {
        let d = diagnose(&dev(Status::NoDriver, Category::Display, None));
        assert_eq!(d.severity, Severity::Problem);
        assert!(d.next_steps.iter().any(|s| s.contains("cannot download")));
    }

    #[test]
    fn disabled_and_unknown_are_warnings_not_problems() {
        assert_eq!(
            diagnose(&dev(Status::Disabled, Category::Usb, Some("usbhid"))).severity,
            Severity::Warning
        );
        let u = diagnose(&dev(Status::Unknown, Category::Other, None));
        assert_eq!(u.severity, Severity::Warning);
        assert!(u.detail.contains("not proof of a fault"));
    }

    #[test]
    fn missing_manufacturer_is_info_only() {
        let mut d = dev(Status::Working, Category::Storage, Some("nvme"));
        d.manufacturer = None;
        assert_eq!(diagnose(&d).severity, Severity::Info);
    }

    #[test]
    fn health_summary_counts_and_orders_attention() {
        let mut disabled = dev(Status::Disabled, Category::Usb, Some("usbhid"));
        disabled.id = "usb:1-2".into();
        let mut display = dev(Status::NoDriver, Category::Display, None);
        display.id = "pci:0000:01:00.0".into();
        let devices = vec![
            dev(Status::Working, Category::Network, Some("e1000e")),
            disabled,
            display,
        ];
        let s = health_summary(&devices);
        assert_eq!((s.total, s.ok, s.warning, s.problem), (3, 1, 1, 1));
        assert_eq!(s.attention_ids.len(), 2);
        // Problem (display, same id in fixture order last) listed first.
        assert!(s.headline().contains("need a driver"));
        assert_eq!(health_summary(&[]).headline(), "No devices enumerated");
    }
}

#[cfg(test)]
mod proof143_tests {
    use super::*;
    fn dev(driver: Option<&str>, mfr: Option<&str>) -> Device {
        Device {
            id: "pci:1".into(),
            name: "GPU".into(),
            category: Category::Display,
            status: Status::Working,
            manufacturer: mfr.map(str::to_string),
            driver: driver.map(str::to_string),
            bus: "pci".into(),
            location: "PCI 0".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }
    #[test]
    fn proof143_blank_or_spoofed_driver_manufacturer_not_working_proof() {
        for driver in ["", " ", "\u{200b}", "xe\u{202e}", " xe "] {
            let d = diagnose(&dev(Some(driver), Some("Acme")));
            assert_ne!(d.severity, Severity::Ok, "driver {driver:?}");
            assert!(!d.detail.contains("is bound"), "{driver:?}: {}", d.detail);
        }
        for mfr in ["", " ", "\u{feff}"] {
            assert_eq!(
                diagnose(&dev(Some("xe"), Some(mfr))).severity,
                Severity::Info,
                "mfr {mfr:?}"
            );
        }
        assert_eq!(
            diagnose(&dev(Some("xe"), Some("Acme"))).severity,
            Severity::Ok
        );
    }
}

#[cfg(test)]
mod resume1_tests {
    use super::*;

    fn dev(status: Status, category: Category, bus: &str, driver: Option<&str>) -> Device {
        Device {
            id: "pci:0000:00:03.0".into(),
            name: "Test device".into(),
            category,
            status,
            manufacturer: Some("Acme".into()),
            driver: driver.map(str::to_string),
            bus: bus.into(),
            location: "PCI bus 0".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }

    #[test]
    fn no_driver_cpu_and_firmware_are_info_not_problem() {
        for (cat, bus) in [
            (Category::Processors, "cpu"),
            (Category::Firmware, "dmi"),
            (Category::Firmware, "acpi"),
        ] {
            let d = diagnose(&dev(Status::NoDriver, cat, bus, None));
            assert_eq!(d.severity, Severity::Info, "{cat:?}/{bus}");
            assert_eq!(d.driver_update.state, DriverUpdateState::NotApplicable);
            assert!(d.headline.contains("No driver needed"), "{}", d.headline);
        }
        // Same categories on a bus that does bind drivers stay problems.
        let d = diagnose(&dev(Status::NoDriver, Category::Firmware, "pci", None));
        assert_eq!(d.severity, Severity::Problem);
        assert_eq!(d.driver_update.state, DriverUpdateState::NotAvailable);
    }

    #[test]
    fn info_headline_discloses_missing_evidence() {
        let mut d = dev(Status::Working, Category::Storage, "pci", Some("nvme"));
        d.manufacturer = None;
        let diag = diagnose(&d);
        assert_eq!(diag.severity, Severity::Info);
        assert!(diag.headline.contains("manufacturer"), "{}", diag.headline);
        assert!(diag.headline.contains("missing"), "{}", diag.headline);
        assert_ne!(diag.headline, "Working properly");

        let d = dev(Status::Working, Category::Network, "pci", None);
        let diag = diagnose(&d);
        assert_eq!(diag.severity, Severity::Info);
        assert!(diag.headline.contains("driver"), "{}", diag.headline);

        let mut d = dev(Status::Working, Category::Network, "pci", None);
        d.manufacturer = None;
        let diag = diagnose(&d);
        assert!(
            diag.headline.contains("manufacturer and driver"),
            "{}",
            diag.headline
        );
    }

    #[test]
    fn oversized_driver_or_manufacturer_is_not_evidence() {
        let long = "x".repeat(CLEAN_FIELD_MAX_CHARS + 1);
        let d = diagnose(&dev(Status::Working, Category::Display, "pci", Some(&long)));
        assert_eq!(d.severity, Severity::Info);
        assert!(!d.detail.contains(&long));
        assert!(d.evidence.iter().all(|e| e.chars().count() <= 600));

        let mut d = dev(Status::Working, Category::Display, "pci", Some("xe"));
        d.manufacturer = Some(long);
        assert_eq!(diagnose(&d).severity, Severity::Info);

        // Exactly at the cap is still evidence.
        let at_cap = "y".repeat(CLEAN_FIELD_MAX_CHARS);
        let d = diagnose(&dev(
            Status::Working,
            Category::Display,
            "pci",
            Some(&at_cap),
        ));
        assert_eq!(d.severity, Severity::Ok);
    }

    #[test]
    fn health_headline_discloses_info_only_evidence_gaps() {
        let mut d = dev(Status::Working, Category::Storage, "pci", Some("nvme"));
        d.manufacturer = None;
        let s = health_summary(&[d]);
        assert_eq!(s.info, 1);
        assert!(
            s.headline().contains("incomplete evidence"),
            "{}",
            s.headline()
        );
    }

    #[test]
    fn health_summary_does_not_stamp_freshness() {
        let devices = vec![dev(
            Status::Working,
            Category::Network,
            "pci",
            Some("e1000e"),
        )];
        let s = health_summary(&devices);
        assert_eq!(s.captured_at, 0);
        assert_eq!(
            s.freshness_label(crate::now_unix_secs(), 60),
            "capture time unknown"
        );
    }

    #[test]
    fn attention_ids_sanitized_deduped_and_capped() {
        let mut dup = dev(Status::NoDriver, Category::Display, "pci", None);
        dup.id = "pci:\u{1b}[31mevil\n".into();
        let mut dup_warn = dev(Status::Disabled, Category::Usb, "usb", Some("usbhid"));
        dup_warn.id = dup.id.clone();
        let mut blank = dev(Status::NoDriver, Category::Display, "pci", None);
        blank.id = "\u{1b}\n".into();
        let s = health_summary(&[dup_warn, dup, blank]);
        assert_eq!(s.attention_ids.len(), 1);
        assert!(!s.attention_ids[0].contains('\u{1b}'));
        assert!(!s.attention_ids[0].contains('\n'));

        let many: Vec<Device> = (0..ATTENTION_IDS_CAP + 50)
            .map(|i| {
                let mut d = dev(Status::NoDriver, Category::Display, "pci", None);
                d.id = format!("pci:{i}");
                d
            })
            .collect();
        let s = health_summary(&many);
        assert_eq!(s.problem, ATTENTION_IDS_CAP + 50);
        assert_eq!(s.attention_ids.len(), ATTENTION_IDS_CAP);
    }
}

#[cfg(test)]
mod devmgr4_tests {
    use super::*;
    #[test]
    fn problem_code_property_overrides_working_verdict() {
        let mut d = Device {
            id: "pci:1".into(),
            name: "NIC".into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("e1000e".into()),
            bus: "pci".into(),
            location: "PCI".into(),
            sysfs_path: None,
            properties: vec![],
        };
        d.properties.push(("Problem code".into(), "43".into()));
        let diag = diagnose(&d);
        assert_eq!(diag.severity, Severity::Warning);
        assert!(diag.headline.contains("43"));
    }
}

#[cfg(test)]
mod devmgr6_tests {
    use super::*;
    fn dev(status: Status, bus: &str, props: Vec<(String, String)>) -> Device {
        Device {
            id: "pci:1".into(),
            name: "Dev".into(),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: bus.into(),
            location: "slot".into(),
            sysfs_path: None,
            properties: props,
        }
    }
    #[test]
    fn disabled_unsigned_restart_composes() {
        let d = diagnose(&dev(
            Status::Disabled,
            "pci",
            vec![
                ("Restart required".into(), "yes".into()),
                ("Driver signed".into(), "no".into()),
            ],
        ));
        assert!(d.headline.contains("restart"), "{d:?}");
        assert!(d.headline.contains("unsigned"), "{d:?}");
        assert!(d.next_steps.iter().any(|s| s.contains("Enable")), "{d:?}");
        assert!(d.next_steps.iter().any(|s| s.contains("Restart")), "{d:?}");
        assert!(d.evidence.iter().any(|e| e.contains("restart")), "{d:?}");
    }
    #[test]
    fn cpu_bus_case_and_placeholder_driver() {
        let mut d = dev(Status::NoDriver, "CPU", Vec::new());
        d.category = Category::Processors;
        d.driver = None;
        assert_eq!(diagnose(&d).severity, Severity::Info);
        let mut w = dev(Status::Working, "pci", Vec::new());
        w.driver = Some("not installed".into());
        assert_eq!(diagnose(&w).severity, Severity::Info);
    }
}
