//! Windows + macOS security probes.
//!
//! Read-only, like the Linux probes: each check names its evidence
//! (the exact tool + field) and returns [`Status::Unknown`] when the
//! tool cannot answer (no admin rights, tool missing, unparseable
//! output) instead of upgrading silence to "protected".
//!
//! - Windows: firewall via `netsh advfirewall show allprofiles`,
//!   malware via Defender `Get-MpComputerStatus` (PowerShell),
//!   disk encryption via `manage-bde -status` (BitLocker, needs
//!   elevation), updates via `Get-HotFix` recency.
//! - macOS: firewall via `socketfilterfw --getglobalstate`,
//!   FileVault via `fdesetup status`, SIP via `csrutil status`,
//!   Gatekeeper via `spctl --status`, updates via
//!   `softwareupdate --history` + automatic-check preference.
//!
//! Parsers are pure and fixture-tested on Linux; execution is
//! cross-checked for `x86_64-pc-windows-gnu` / `aarch64-apple-darwin`
//! but **not yet run on real Windows/macOS hardware**.

use crate::{Category, Check, Status};

// ---------- pure parsers -> checks ----------

fn kv_fields(text: &str) -> Vec<(String, String)> {
    // "Key : Value" (PowerShell Format-List) and "Key: Value".
    bounded(text)
        .lines()
        .take(10_000)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            let k = k.trim();
            if k.is_empty() || k.len() > 64 {
                return None;
            }
            Some((k.to_string(), v.trim().to_string()))
        })
        .collect()
}

fn field<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    // Duplicate keys with different values are ambiguous tool
    // output; report the field as unreadable, not first-wins.
    let mut found: Option<&str> = None;
    for (k, v) in fields {
        if k.eq_ignore_ascii_case(key) {
            match found {
                None => found = Some(v.as_str()),
                Some(prev) if prev != v.as_str() => return None,
                _ => {}
            }
        }
    }
    found
}

/// Tool output past this bound is unread evidence, not absent
/// evidence: parsers must refuse (Unknown) rather than judge a
/// truncated prefix as the complete output (proof87).
const MAX_TOOL_TEXT: usize = 1024 * 1024;

fn oversized_unknown(id: &'static str, cat: Category, title: &str, evidence: &str) -> Check {
    Check::new(
        id,
        cat,
        title.to_string(),
        Status::Unknown,
        "The tool output exceeds the bounded parse limit, so the state past the cap is not verified.",
        crate::sanitize_display(evidence, 256),
        None,
    )
}

fn bounded(text: &str) -> &str {
    // Parsers are pure but must not scan unbounded hostile text.
    let mut end = text.len().min(MAX_TOOL_TEXT);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Exact state line (trimmed, lowercased, optional trailing
/// period): a qualified or quoted mention ("Note: FileVault is
/// On. (example)", "assessments enabled: no") contains the good
/// substring without being the tool's state claim.
fn exact_state_count(text: &str, phrase: &str) -> usize {
    text.lines()
        .filter(|line| {
            let line = line.trim().trim_end_matches('.').trim();
            line.eq_ignore_ascii_case(phrase)
        })
        .count()
}

fn truthy(v: Option<&str>) -> Option<bool> {
    // Format-List emits exactly True/False; "1"/"yes"/"on" is
    // not Defender output and must not verify a component.
    match v?.trim() {
        "True" => Some(true),
        "False" => Some(false),
        _ => None,
    }
}

/// Only the three real profile names are ever echoed: a fake
/// header is hostile text (it can carry a secret-looking token)
/// and must not ride into Check detail/evidence/Debug output.
fn display_profile_name(name: &str) -> &'static str {
    if name.eq_ignore_ascii_case("Domain Profile Settings") {
        "Domain Profile Settings"
    } else if name.eq_ignore_ascii_case("Private Profile Settings") {
        "Private Profile Settings"
    } else if name.eq_ignore_ascii_case("Public Profile Settings") {
        "Public Profile Settings"
    } else {
        "(unrecognized profile)"
    }
}

/// `netsh advfirewall show allprofiles` -> firewall check.
pub fn check_from_netsh_profiles(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            "netsh advfirewall show allprofiles",
        );
    }
    let text = bounded(text);
    let mut states: Vec<(String, Option<bool>)> = Vec::new();
    // Indexed duplicate check: a linear scan per header over
    // long common-prefix names is quadratic within the caps.
    let mut seen_profiles: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Evidence past the parse caps, duplicate profiles/State
    // lines, and malformed State lines are conflicting evidence,
    // not last-wins: they bar every claim except a verified OFF
    // on one of the three real profiles.
    let mut conflict: Option<String> = None;
    if text.lines().count() > 1000 {
        conflict = Some("output exceeds the 1000-line parse cap".into());
    }
    for line in text.lines().take(1000) {
        let line = line.trim();
        let lower = line.to_ascii_lowercase();
        if lower.ends_with("profile settings:") {
            let name = line.trim_end_matches(':').trim().to_string();
            if name.len() > 256 {
                conflict = Some("profile header exceeds the bounded name length".into());
            }
            if !seen_profiles.insert(name.to_ascii_lowercase()) {
                conflict = Some(format!(
                    "duplicate profile header {}",
                    display_profile_name(&name)
                ));
            }
            states.push((name, None));
        } else if lower == "state" || lower.starts_with("state ") || lower.starts_with("state\t") {
            let mut tokens = line.split_whitespace();
            let _ = tokens.next();
            let value = match (tokens.next(), tokens.next()) {
                (Some(v), None) if v.eq_ignore_ascii_case("ON") => Some(true),
                (Some(v), None) if v.eq_ignore_ascii_case("OFF") => Some(false),
                _ => None,
            };
            match states.last_mut() {
                None => {
                    conflict = Some("State line before any profile header".into());
                }
                Some(cur) => {
                    if cur.1.is_some() {
                        conflict = Some(format!(
                            "duplicate State lines for {}",
                            display_profile_name(&cur.0)
                        ));
                    } else if value.is_none() {
                        conflict = Some(format!(
                            "malformed State line for {}",
                            display_profile_name(&cur.0)
                        ));
                    }
                    if cur.1.is_none() {
                        cur.1 = value;
                    }
                }
            }
        }
    }
    let summary = if states.is_empty() {
        "no profiles reported".to_string()
    } else {
        states
            .iter()
            .take(8)
            .map(|(name, s)| {
                format!(
                    "{} {}",
                    display_profile_name(name),
                    match s {
                        Some(true) => "ON",
                        Some(false) => "OFF",
                        None => "unknown",
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let exact_profiles = {
        let mut names: Vec<String> = states.iter().map(|(n, _)| n.to_ascii_lowercase()).collect();
        names.sort();
        names
            == [
                "domain profile settings",
                "private profile settings",
                "public profile settings",
            ]
    };
    let real_off = states.iter().any(|(name, s)| {
        *s == Some(false)
            && [
                "domain profile settings",
                "private profile settings",
                "public profile settings",
            ]
            .iter()
            .any(|real| name.eq_ignore_ascii_case(real))
    });
    let all_on =
        exact_profiles && states.len() == 3 && states.iter().all(|(_, s)| *s == Some(true));
    let all_off =
        exact_profiles && states.len() == 3 && states.iter().all(|(_, s)| *s == Some(false));
    if conflict.is_none() && all_on {
        // Profiles on is not verified filtering: individual
        // rules and the default inbound/outbound policy were
        // not inspected, so this caps at Attention.
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            Status::Attention,
            format!(
                "All firewall profiles are on ({summary}). Individual rules and default policy were not inspected, so filtering is not verified here."
            ),
            "netsh advfirewall show allprofiles: State ON for every profile",
            Some("Review inbound rules and default policy in Windows Security > Firewall & network protection.".into()),
        )
    } else if conflict.is_none() && all_off {
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            Status::AtRisk,
            format!("The firewall is off on every profile ({summary})."),
            "netsh advfirewall show allprofiles: State OFF",
            Some("Turn the firewall on now in Windows Security.".into()),
        )
    } else if real_off {
        // A verified OFF on a real profile stands even when the
        // rest of the output is duplicate/fake/incomplete; the
        // detail says exactly that and no more.
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            Status::Attention,
            format!(
                "At least one real firewall profile is off ({summary}); traffic on that network is not filtered.{}",
                conflict
                    .as_ref()
                    .map(|c| format!(" The remaining profile evidence is conflicting ({c})."))
                    .unwrap_or_default()
            ),
            "netsh advfirewall show allprofiles",
            Some("Turn on every profile in Windows Security > Firewall & network protection.".into()),
        )
    } else {
        // Duplicate, fake, missing, or stateless profiles: the
        // honest verdict is Unknown, never "some profiles are
        // off" when none reported OFF.
        let why = conflict.unwrap_or_else(|| {
            if states.is_empty() {
                "no profile state could be read (localized output is not parsed yet)".into()
            } else if !exact_profiles {
                "the reported profiles are not exactly the Domain, Private and Public profiles"
                    .into()
            } else {
                "a profile did not report exactly one readable State".into()
            }
        });
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            Status::Unknown,
            format!("Firewall profile state is not verified: {why} ({summary})."),
            "netsh advfirewall show allprofiles",
            Some(
                "Confirm the firewall is on in Windows Security > Firewall & network protection."
                    .into(),
            ),
        )
    }
}

/// PowerShell `Get-MpComputerStatus | Format-List ...` -> malware check.
/// This reports Defender's own state; it never claims "clean".
pub fn check_from_defender_status(text: &str) -> Check {
    check_from_defender_status_at(text, crate::now_unix())
}

/// Parse a Defender `AntivirusSignatureLastUpdated` date
/// (`12/14/2026 8:00:00 AM`, ISO `2026-12-14T...`) to epoch
/// days. Ambiguous slash dates are read month-first (the
/// Format-List fixture culture), swapping only when the first
/// field cannot be a month.
fn defender_updated_epoch_days(raw: &str) -> Option<i64> {
    let raw = raw.trim();
    // A time part, when present, must be a real time:
    // `12/14/2026 99:99:99` is malformed evidence, not a date
    // with decoration to ignore.
    if let Some((_, time)) = raw.split_once([' ', 'T']) {
        // One exact meridiem suffix (` AM`/` PM`) or none:
        // stripping any trailing A/P/M run accepted
        // `8:00:00MMMM` and `13:00:00 PM` as a real time.
        let time = time.trim();
        let (time, meridiem) = if time.len() >= 3
            && time.get(time.len() - 3..).is_some_and(|suffix| {
                suffix.eq_ignore_ascii_case(" am") || suffix.eq_ignore_ascii_case(" pm")
            }) {
            (&time[..time.len() - 3], true)
        } else {
            (time, false)
        };
        let mut parts = time.split(':');
        let (h, m, s) = (parts.next()?, parts.next()?, parts.next().unwrap_or("0"));
        let canon = |v: &str| v.len() == 2 && v.bytes().all(|b| b.is_ascii_digit());
        let canon_h = (1..=2).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_digit());
        if !canon_h || !canon(m) || !canon(s) || parts.next().is_some() {
            return None;
        }
        let (h, m, s): (u32, u32, u32) = (h.parse().ok()?, m.parse().ok()?, s.parse().ok()?);
        let hour_ok = if meridiem {
            (1..=12).contains(&h)
        } else {
            h <= 23
        };
        if !hour_ok || m > 59 || s > 60 {
            return None;
        }
    }
    let token = raw.split([' ', 'T']).next()?;
    let (y, m, d) = if token.contains('-') {
        let mut parts = token.split('-');
        let (ys, ms, ds) = (parts.next()?, parts.next()?, parts.next()?);
        // Canonical ISO widths only: 2026-2-3 is not tool output.
        if ys.len() != 4 || ms.len() != 2 || ds.len() != 2 {
            return None;
        }
        let y: i64 = ys.parse().ok()?;
        let m: u32 = ms.parse().ok()?;
        let d: u32 = ds.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        (y, m, d)
    } else if token.contains('/') {
        // Canonical MM/DD/YYYY only, month-first, never
        // swapped: `13/02/2026` and `1/2/2026` are ambiguous
        // or noncanonical, not dates to reinterpret.
        let mut parts = token.split('/');
        let (ms, ds, ys) = (parts.next()?, parts.next()?, parts.next()?);
        if ms.len() != 2 || ds.len() != 2 || ys.len() != 4 || parts.next().is_some() {
            return None;
        }
        let m: u32 = ms.parse().ok()?;
        let d: u32 = ds.parse().ok()?;
        let y: i64 = ys.parse().ok()?;
        (y, m, d)
    } else {
        return None;
    };
    if !(2000..=2100).contains(&y) || !valid_date(y, m, d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

fn check_from_defender_status_at(text: &str, now_unix: u64) -> Check {
    if text.len() > MAX_TOOL_TEXT || text.lines().count() > 10_000 {
        return oversized_unknown(
            "malware-scan",
            Category::MalwareScan,
            "Malware protection (Microsoft Defender)",
            "powershell Get-MpComputerStatus",
        );
    }
    let fields = kv_fields(text);
    // Every protection component Defender reports must be on:
    // behavior monitoring, IOAV (download scanning), network
    // inspection, antispyware, and tamper protection are not
    // implied by AntivirusEnabled alone.
    let required: [(&str, Option<bool>); 8] = [
        (
            "AMServiceEnabled",
            truthy(field(&fields, "AMServiceEnabled")),
        ),
        (
            "AntivirusEnabled",
            truthy(field(&fields, "AntivirusEnabled")),
        ),
        (
            "RealTimeProtectionEnabled",
            truthy(field(&fields, "RealTimeProtectionEnabled")),
        ),
        (
            "BehaviorMonitorEnabled",
            truthy(field(&fields, "BehaviorMonitorEnabled")),
        ),
        (
            "IoavProtectionEnabled",
            truthy(field(&fields, "IoavProtectionEnabled")),
        ),
        ("NISEnabled", truthy(field(&fields, "NISEnabled"))),
        (
            "AntispywareEnabled",
            truthy(field(&fields, "AntispywareEnabled")),
        ),
        (
            "IsTamperProtected",
            truthy(field(&fields, "IsTamperProtected")),
        ),
    ];
    // Canonical decimal only: "+0"/"0001"/"1.0" is not
    // Format-List output and must not verify as fresh. Ages
    // are u32 fields (QuickScanAge's never-scanned sentinel is
    // u32::MAX); a larger value is malformed, and capping here
    // also keeps the i64 cross-check below overflow-free for
    // hostile values near u64::MAX.
    let canonical_age = |v: &str| {
        (!v.is_empty()
            && v.bytes().all(|b| b.is_ascii_digit())
            && (v.len() == 1 || !v.starts_with('0')))
        .then(|| v.parse::<u64>().ok())
        .flatten()
        .filter(|age| *age <= u64::from(u32::MAX))
    };
    let sig_age = field(&fields, "AntivirusSignatureAge").and_then(canonical_age);
    let quick_scan_present = fields
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("QuickScanAge"));
    let quick_scan_age = field(&fields, "QuickScanAge").and_then(canonical_age);
    // Running mode is part of the verdict: in Passive/SxS
    // Passive another antivirus is primary, so Defender's own
    // components reporting on does not verify protection here.
    // Only known mode strings are ever echoed.
    let running_mode = match field(&fields, "AMRunningMode") {
        Some(v) if v.eq_ignore_ascii_case("Normal") => Some("Normal"),
        Some(v) if v.eq_ignore_ascii_case("Passive") => Some("Passive"),
        Some(v) if v.eq_ignore_ascii_case("SxS Passive") => Some("SxS Passive"),
        _ => None,
    };
    let sig_updated_raw = field(&fields, "AntivirusSignatureLastUpdated").unwrap_or("");
    let sig_updated_days = defender_updated_epoch_days(sig_updated_raw);
    // Echo the date only when it parsed as one: an unparsed
    // value is hostile text and must not ride into evidence,
    // detail, or Debug output as a secret-looking token.
    let sig_updated = if sig_updated_days.is_some() {
        crate::sanitize_display(sig_updated_raw, 64)
    } else {
        String::new()
    };
    let evidence = format!(
        "Get-MpComputerStatus: {} AMRunningMode={} QuickScanAge={:?} AntivirusSignatureAge={:?} signatures {}",
        required
            .iter()
            .map(|(name, v)| format!("{name}={v:?}"))
            .collect::<Vec<_>>()
            .join(" "),
        running_mode.unwrap_or("unreadable"),
        quick_scan_age,
        sig_age,
        if sig_updated.is_empty() {
            "unknown".into()
        } else {
            format!("updated {sig_updated}")
        }
    );
    // A required field that is missing or unparseable is
    // unverified, not "reports OFF": only an explicit false is
    // a verified bad state. (Duplicate conflicting fields read
    // as None via `field`, so they land here too.)
    let off: Vec<&str> = required
        .iter()
        .filter(|(_, v)| *v == Some(false))
        .map(|(name, _)| *name)
        .collect();
    if !off.is_empty() {
        return Check::new(
            "malware-scan",
            Category::MalwareScan,
            "Malware protection (Microsoft Defender)",
            Status::AtRisk,
            format!("Defender reports OFF: {}.", off.join(", ")),
            evidence,
            Some(
                "Turn on real-time protection in Windows Security > Virus & threat protection."
                    .into(),
            ),
        );
    }
    if let Some(mode) = running_mode.filter(|mode| *mode != "Normal") {
        return Check::new(
            "malware-scan",
            Category::MalwareScan,
            "Malware protection (Microsoft Defender)",
            Status::Attention,
            format!(
                "Defender is in {mode} mode, so another antivirus is expected to be primary; that primary protection is not verified here."
            ),
            evidence,
            Some("Check Windows Security > Virus & threat protection for the active antivirus.".into()),
        );
    }
    let mut unreadable: Vec<&str> = required
        .iter()
        .filter(|(_, v)| v.is_none())
        .map(|(name, _)| *name)
        .collect();
    if running_mode.is_none() {
        unreadable.push("AMRunningMode");
    }
    if !unreadable.is_empty() {
        return Check::new(
            "malware-scan",
            Category::MalwareScan,
            "Malware protection (Microsoft Defender)",
            Status::Unknown,
            format!(
                "Defender status could not be fully read ({} missing or unparseable; another antivirus may be registered instead), so malware protection is not verified.",
                unreadable.join(", ")
            ),
            evidence,
            Some("Check Windows Security > Virus & threat protection.".into()),
        );
    }
    // All required fields report on. Freshness still caps the
    // verdict: stale/unreadable signatures, a missing or stale
    // quick scan, or a signature age that contradicts the
    // last-updated date.
    let mut reasons: Vec<String> = Vec::new();
    match sig_age {
        None => {
            reasons.push("signature age could not be read, so freshness is not verified".into())
        }
        Some(d) if d > 7 => reasons.push(format!("signatures are {d} day(s) old")),
        Some(_) => {}
    }
    // Cross-check the two freshness fields against each other
    // and the clock: an age of 0 beside a last-updated date
    // months ago (or in the future) is contradictory evidence,
    // not fresh signatures.
    match sig_updated_days {
        None => reasons.push(
            "AntivirusSignatureLastUpdated could not be read, so signature freshness is not cross-checked"
                .into(),
        ),
        Some(updated_days) => {
            let age_days = (now_unix / 86_400) as i64 - updated_days;
            if age_days < -1 {
                reasons.push(format!(
                    "AntivirusSignatureLastUpdated ({sig_updated}) is in the future, contradicting the signature age"
                ));
            } else if let Some(reported) = sig_age {
                if (reported as i64 - age_days.max(0)).abs() > 2 {
                    reasons.push(format!(
                        "AntivirusSignatureAge ({reported} day(s)) contradicts AntivirusSignatureLastUpdated ({sig_updated}, about {} day(s) ago)",
                        age_days.max(0)
                    ));
                }
            }
        }
    }
    match quick_scan_age {
        // 4294967295 (u32::MAX) is Defender's never-scanned
        // sentinel; any implausibly huge age means the same.
        Some(d) if d > 3650 => {
            reasons.push("no completed quick scan is on record (QuickScanAge sentinel)".into())
        }
        Some(d) if d > 30 => reasons.push(format!("the last quick scan was {d} day(s) ago")),
        Some(_) => {}
        None if quick_scan_present => {
            reasons.push("QuickScanAge could not be read, so scan recency is not verified".into())
        }
        // QuickScanAge is requested explicitly; its absence is
        // unverified scan recency, not a fresh scan.
        None => {
            reasons.push("QuickScanAge was not reported, so scan recency is not verified".into())
        }
    }
    if reasons.is_empty() {
        Check::new(
            "malware-scan",
            Category::MalwareScan,
            "Malware protection (Microsoft Defender)",
            Status::Protected,
            "Defender is in Normal mode; antivirus, real-time, behavior, IOAV, network-inspection and antispyware protection report on, tamper protection is on, and signatures and the last quick scan are fresh. That is Defender's own status, not a guarantee the system is clean.",
            evidence,
            None,
        )
    } else {
        Check::new(
            "malware-scan",
            Category::MalwareScan,
            "Malware protection (Microsoft Defender)",
            Status::Attention,
            format!(
                "Defender protection components are on, but {}.",
                reasons.join("; ")
            ),
            evidence,
            Some("Update Defender signatures and run a quick scan in Windows Security.".into()),
        )
    }
}

/// `manage-bde -status` (all volumes or one) -> disk-encryption check.
///
/// Per-volume block parsing in one linear pass: a volume is
/// verified only by its own exact `Conversion Status: Fully
/// Encrypted`, `Protection Status: Protection On`, and
/// `Percentage Encrypted: 100%` lines. Good phrases in stray
/// notes, other volumes, or negated/qualified values
/// ("Not Fully Encrypted", "Protection On (example)") never
/// count, and a missing percentage is not complete encryption.
pub fn check_from_bitlocker_status(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT || text.lines().count() > 10_000 {
        return oversized_unknown(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            "manage-bde -status",
        );
    }
    #[derive(Default)]
    struct Volume {
        id: String,
        conversion: Option<String>,
        protection: Option<String>,
        percentage: Option<String>,
        method: Option<String>,
        conflict: bool,
    }
    // Canonical percentage: "100", "100.0", "100.00" are
    // complete; "0100.0", "+100", "NaN", "100.1", a missing '%'
    // are malformed; a canonical value below 100 is partial.
    // Parsed digit-wise in the same single pass over blocks.
    enum Pct {
        Complete,
        Partial,
        Malformed,
    }
    let judge_pct = |raw: &str| -> Pct {
        let Some(number) = raw.strip_suffix('%') else {
            return Pct::Malformed;
        };
        // No trim: `100 %` is not manage-bde output.
        let (int, frac) = match number.split_once('.') {
            Some((int, frac)) => (int, Some(frac)),
            None => (number, None),
        };
        let canonical = !int.is_empty()
            && int.bytes().all(|b| b.is_ascii_digit())
            && (int.len() == 1 || !int.starts_with('0'))
            && frac.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
        if !canonical {
            return Pct::Malformed;
        }
        let int_value: u64 = match int.parse() {
            Ok(v) => v,
            Err(_) => return Pct::Malformed,
        };
        let frac_nonzero = frac.is_some_and(|f| f.bytes().any(|b| b != b'0'));
        if int_value == 100 && !frac_nonzero {
            Pct::Complete
        } else if int_value < 100 {
            Pct::Partial
        } else {
            Pct::Malformed
        }
    };
    let mut volumes: Vec<Volume> = Vec::new();
    for line in bounded(text).lines() {
        if volumes.len() > 256 {
            return oversized_unknown(
                "disk-encryption",
                Category::DiskEncryption,
                "Disk encryption (BitLocker)",
                "manage-bde -status",
            );
        }
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Volume ") {
            // Any `Volume ...` header line starts a new volume
            // block. One whose id cannot be parsed (empty or
            // over-long, e.g. a GUID device path) is a
            // conflicting volume: its fields must never be
            // attributed to the previous volume.
            let id = rest
                .split_once(':')
                .map(|(id, _)| id.trim().to_string())
                .unwrap_or_default();
            if id.is_empty() || id.len() > 32 {
                volumes.push(Volume {
                    id: "(unparsable volume header)".into(),
                    conflict: true,
                    ..Volume::default()
                });
            } else if volumes.iter().any(|v| v.id.eq_ignore_ascii_case(&id))
                || !(id.len() == 1 && id.bytes().all(|b| b.is_ascii_alphabetic()))
            {
                // A repeated volume block, or one whose id is
                // not a drive letter, is fake or conflicting
                // evidence, not a second vote. (GUID device
                // paths already land in the unparsable arm.)
                volumes.push(Volume {
                    id,
                    conflict: true,
                    ..Volume::default()
                });
            } else {
                volumes.push(Volume {
                    id,
                    ..Volume::default()
                });
            }
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let slot = if key.eq_ignore_ascii_case("Conversion Status") {
            0
        } else if key.eq_ignore_ascii_case("Protection Status") {
            1
        } else if key.eq_ignore_ascii_case("Percentage Encrypted") {
            2
        } else if key.eq_ignore_ascii_case("Encryption Method") {
            3
        } else {
            continue;
        };
        if volumes.is_empty() {
            // Field lines with no Volume header: one implicit
            // volume (single-volume invocation shape).
            volumes.push(Volume {
                id: "(unnamed volume)".into(),
                ..Volume::default()
            });
        }
        let volume = volumes.last_mut().expect("volume just pushed");
        let field = match slot {
            0 => &mut volume.conversion,
            1 => &mut volume.protection,
            2 => &mut volume.percentage,
            _ => &mut volume.method,
        };
        if field.is_some() {
            volume.conflict = true;
            // A duplicate explicitly-bad value must not be
            // downgraded to Unknown by keeping only the first:
            // bad evidence wins the slot (conflict still bars
            // Protected).
            let v = value.trim();
            let bad = [
                "Fully Decrypted",
                "Encryption in Progress",
                "Decryption in Progress",
                "Used Space Only Encrypted",
                "Not Fully Encrypted",
                "Protection Off",
                "Protection Unknown",
                "None",
            ]
            .iter()
            .any(|b| v.eq_ignore_ascii_case(b));
            // A duplicate canonical partial percentage is
            // explicitly-bad evidence too, not merely a
            // conflict to downgrade to Unknown.
            if bad || (slot == 2 && matches!(judge_pct(v), Pct::Partial)) {
                *field = Some(v.to_string());
            }
        } else {
            *field = Some(value.trim().to_string());
        }
    }
    // Stray field lines before a real header created an
    // implicit volume beside named ones: that shape is not
    // the single-volume invocation, so it cannot verify.
    if volumes.len() > 1 {
        for v in &mut volumes {
            if v.id == "(unnamed volume)" {
                v.conflict = true;
            }
        }
    }
    let mut bad: Vec<String> = Vec::new();
    let mut incomplete: Vec<String> = Vec::new();
    for volume in &volumes {
        // Only a drive letter (or our own placeholders) is
        // echoed: any other header id is hostile text that can
        // carry a secret-looking token into detail/Debug.
        let id = if volume.id.len() == 1 && volume.id.bytes().all(|b| b.is_ascii_alphabetic()) {
            volume.id.clone()
        } else if matches!(
            volume.id.as_str(),
            "(unnamed volume)" | "(unparsable volume header)"
        ) {
            volume.id.clone()
        } else {
            "(unrecognized volume)".to_string()
        };
        let conversion_bad = matches!(
            volume.conversion.as_deref(),
            Some(v) if [
                "Fully Decrypted",
                "Encryption in Progress",
                "Decryption in Progress",
                "Used Space Only Encrypted",
                "Not Fully Encrypted",
            ]
            .iter()
            .any(|bad| v.eq_ignore_ascii_case(bad))
        );
        let protection_bad = matches!(
            volume.protection.as_deref(),
            Some(v) if v.eq_ignore_ascii_case("Protection Off")
                || v.eq_ignore_ascii_case("Protection Unknown")
        );
        let method_none = matches!(
            volume.method.as_deref(),
            Some(v) if v.eq_ignore_ascii_case("None")
        );
        let pct = volume.percentage.as_deref().map(&judge_pct);
        if conversion_bad || protection_bad || method_none || matches!(pct, Some(Pct::Partial)) {
            bad.push(id);
            continue;
        }
        // A recognized encryption method is required: Fully
        // Encrypted + Protection On + 100% with method
        // "Banana" (or no method line) is not verified.
        let method_ok = matches!(
            volume.method.as_deref(),
            Some(v) if [
                "XTS-AES 128",
                "XTS-AES 256",
                "AES 128",
                "AES 256",
                "AES 128 with Diffuser",
                "AES 256 with Diffuser",
                "Hardware Encryption",
            ]
            .iter()
            .any(|m| v.eq_ignore_ascii_case(m))
        );
        let verified = !volume.conflict
            && method_ok
            && matches!(volume.conversion.as_deref(), Some(v) if v.eq_ignore_ascii_case("Fully Encrypted"))
            && matches!(volume.protection.as_deref(), Some(v) if v.eq_ignore_ascii_case("Protection On"))
            && matches!(pct, Some(Pct::Complete));
        if !verified {
            incomplete.push(id);
        }
    }
    if !volumes.is_empty() && bad.is_empty() && incomplete.is_empty() {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            Status::Protected,
            format!(
                "BitLocker reports {} volume(s) fully encrypted (100%) with protection on. Recovery-key backup was not verified.",
                volumes.len()
            ),
            "manage-bde -status: per-volume Conversion Status Fully Encrypted, Percentage Encrypted 100%, Protection Status Protection On",
            None,
        )
    } else if !bad.is_empty() {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            Status::Attention,
            format!(
                "BitLocker protection is off, partial, or still converting on volume(s): {}; a removed disk can be read elsewhere.",
                bad.iter().take(16).cloned().collect::<Vec<_>>().join(", ")
            ),
            "manage-bde -status",
            Some("Turn on BitLocker for the system drive, let encryption finish, and back up the recovery key.".into()),
        )
    } else {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            Status::Unknown,
            if volumes.is_empty() {
                "BitLocker state could not be read (manage-bde usually needs administrator rights)."
                    .into()
            } else {
                format!(
                    "BitLocker state is not verified: volume(s) {} did not each report exact Fully Encrypted, Protection On, and Percentage Encrypted 100%.",
                    incomplete.iter().take(16).cloned().collect::<Vec<_>>().join(", ")
                )
            },
            "manage-bde -status",
            Some(
                "Run as administrator or check Settings > Privacy & security > Device encryption."
                    .into(),
            ),
        )
    }
}

/// Latest `InstalledOn` date from `Get-HotFix` JSON-ish output.
///
/// The key must match exactly: a JSON `"InstalledOn"` key
/// (structural boundary before it, `:` after it) or a bare
/// `InstalledOn` token at line start (Format-List shape).
/// `InstalledOnExtra`, `XInstalledOn`, and mentions inside a
/// description string are not install dates. One linear pass
/// line by line; no prefix rescans per match.
pub fn latest_hotfix_epoch(text: &str) -> Option<i64> {
    if text.len() > MAX_TOOL_TEXT {
        return None;
    }
    fn date_at(bytes: &[u8], i: usize) -> Option<i64> {
        if i + 10 > bytes.len() {
            return None;
        }
        let b = &bytes[i..i + 10];
        if b[4] != b'-'
            || b[7] != b'-'
            || !b[..4].iter().all(|c| c.is_ascii_digit())
            || !b[5..7].iter().all(|c| c.is_ascii_digit())
            || !b[8..10].iter().all(|c| c.is_ascii_digit())
        {
            return None;
        }
        // The date must be the whole token: a digit or letter
        // glued to either end (`2026-12-20abc`) is not a date
        // value, it is a longer string that contains one.
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            return None;
        }
        if i + 10 < bytes.len() && bytes[i + 10].is_ascii_alphanumeric() {
            // An ISO `T` separator is the date value only with
            // a real canonical time after it: `T99:99:99` and
            // `T1abc` are malformed evidence, not a datetime.
            // (Input is lowercased by the caller.)
            if bytes[i + 10] != b't' {
                return None;
            }
            let t = i + 11;
            if t + 8 > bytes.len() {
                return None;
            }
            let time = &bytes[t..t + 8];
            let digits = |s: &[u8]| s.iter().all(|c| c.is_ascii_digit());
            if !digits(&time[0..2])
                || time[2] != b':'
                || !digits(&time[3..5])
                || time[5] != b':'
                || !digits(&time[6..8])
            {
                return None;
            }
            let num2 = |s: &[u8]| u32::from(s[0] - b'0') * 10 + u32::from(s[1] - b'0');
            if num2(&time[0..2]) > 23 || num2(&time[3..5]) > 59 || num2(&time[6..8]) > 60 {
                return None;
            }
            // Optional fractional seconds, then `z` or a
            // `+HH:MM`/`-HH:MM` offset, then a terminator.
            let mut j = t + 8;
            if j < bytes.len() && bytes[j] == b'.' {
                let frac_start = j + 1;
                while j + 1 < bytes.len() && bytes[j + 1].is_ascii_digit() && j + 1 - frac_start < 9
                {
                    j += 1;
                }
                if j + 1 == frac_start {
                    return None;
                }
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'z' {
                j += 1;
            } else if j < bytes.len() && matches!(bytes[j], b'+' | b'-') {
                if j + 6 > bytes.len()
                    || !digits(&bytes[j + 1..j + 3])
                    || bytes[j + 3] != b':'
                    || !digits(&bytes[j + 4..j + 6])
                    || num2(&bytes[j + 1..j + 3]) > 14
                    || num2(&bytes[j + 4..j + 6]) > 59
                {
                    return None;
                }
                j += 6;
            }
            if j < bytes.len()
                && !matches!(bytes[j], b' ' | b'\t' | b'"' | b',' | b'}' | b']' | b';')
            {
                return None;
            }
        }
        let num = |s: &[u8]| s.iter().fold(0i64, |a, c| a * 10 + i64::from(c - b'0'));
        let (y, m, d) = (num(&b[..4]), num(&b[5..7]) as u32, num(&b[8..10]) as u32);
        if !(2000..=2100).contains(&y) || !valid_date(y, m, d) {
            return None;
        }
        Some(days_from_civil(y, m, d) * 86_400)
    }
    let lower = text.to_ascii_lowercase();
    let mut best: Option<i64> = None;
    let mut record = |epoch: Option<i64>| {
        if let Some(epoch) = epoch {
            best = Some(best.map_or(epoch, |cur| cur.max(epoch)));
        }
    };
    for line in lower.lines() {
        let bytes = line.as_bytes();
        // Bare form: exact `InstalledOn` token at line start.
        // The date is the first valid ISO date later on that
        // same line, found in one forward scan.
        let start = line.len() - line.trim_start().len();
        if line[start..].starts_with("installedon") {
            let after = start + "installedon".len();
            let boundary = after >= bytes.len()
                || !(bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
            if boundary {
                // The date must be the immediate value:
                // `InstalledOn: unknown; warranty 2026-12-20`
                // is not an install date.
                let mut j = after;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if j < bytes.len() && matches!(bytes[j], b':' | b'=') {
                    j += 1;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t' | b'"') {
                        j += 1;
                    }
                }
                record(date_at(bytes, j));
            }
        }
        // JSON form: exact quoted key anywhere on the line,
        // cursor only moves forward.
        let mut cursor = 0usize;
        while let Some(rel) = line[cursor..].find("\"installedon\"") {
            let key_at = cursor + rel;
            // Structural boundary: an escaped quote inside a
            // description string is not a JSON key.
            let structural =
                key_at == 0 || matches!(bytes[key_at - 1], b'{' | b',' | b'[' | b' ' | b'\t');
            let mut i = key_at + "\"installedon\"".len();
            if !structural {
                cursor = i;
                continue;
            }
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b':' {
                cursor = i.max(key_at + 1);
                continue;
            }
            i += 1;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'"') {
                i += 1;
            }
            // PowerShell 5.1 ConvertTo-Json emits DateTime as
            // \/Date(<unix-ms>)\/; accept that exact shape too.
            let rest = &line[i..];
            let ms_epoch = rest
                .strip_prefix("\\/date(")
                .and_then(|r| r.split_once(')'))
                .filter(|(ms, tail)| {
                    // Canonical unsigned milliseconds only, the
                    // exact `\/` close, and a terminator after
                    // it: `\/Date(+…)`, a leading zero, or a
                    // junk tail is not PowerShell output.
                    !ms.is_empty()
                        && ms.bytes().all(|b| b.is_ascii_digit())
                        && (ms.len() == 1 || !ms.starts_with('0'))
                        && tail.strip_prefix("\\/").is_some_and(|after| {
                            after.is_empty()
                                || matches!(
                                    after.as_bytes()[0],
                                    b' ' | b'\t' | b'"' | b',' | b'}' | b']' | b';'
                                )
                        })
                })
                .and_then(|(ms, _)| ms.parse::<i64>().ok())
                .map(|ms| ms.div_euclid(1000))
                .filter(|epoch| (946_684_800..4_102_444_800).contains(epoch));
            record(date_at(bytes, i).or(ms_epoch));
            cursor = (i + 10).min(bytes.len()).max(key_at + 1);
            if cursor >= bytes.len() {
                break;
            }
        }
    }
    best
}

fn valid_date(y: i64, m: u32, d: u32) -> bool {
    if !(1..=12).contains(&m) || d == 0 {
        return false;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    d <= dim[(m - 1) as usize]
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    foundation::time::days_from_civil(y, m, d)
}

pub fn check_from_hotfix(text: &str, now_unix: u64) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "updates",
            Category::Updates,
            "System updates (Windows Update)",
            "powershell Get-HotFix",
        );
    }
    match latest_hotfix_epoch(text) {
        // i128: a hostile/absurd now_unix must not wrap the
        // cast and invert the future check.
        Some(epoch) if i128::from(epoch) > i128::from(now_unix) + 86_400 => Check::new(
            "updates",
            Category::Updates,
            "System updates (Windows Update)",
            Status::Unknown,
            "The latest installed-hotfix date is in the future, so update freshness is not verified (check the system clock).",
            "powershell Get-HotFix: latest InstalledOn",
            Some("Check the system clock, then run Windows Update.".into()),
        ),
        Some(epoch) => {
            let days = ((i128::from(now_unix) - i128::from(epoch)).max(0)) / 86_400;
            if days <= 45 {
                // Recency only: pending updates were not
                // checked, so this caps at Attention.
                Check::new(
                    "updates",
                    Category::Updates,
                    "System updates (Windows Update)",
                    Status::Attention,
                    format!("Most recent installed hotfix is {days} day(s) old. Pending updates were not checked, so being up to date is not verified here."),
                    "powershell Get-HotFix: latest InstalledOn",
                    Some("Check Settings > Windows Update for pending updates.".into()),
                )
            } else {
                Check::new(
                    "updates",
                    Category::Updates,
                    "System updates (Windows Update)",
                    Status::Attention,
                    format!("Most recent installed hotfix is {days} days old; security fixes may be waiting."),
                    "powershell Get-HotFix: latest InstalledOn",
                    Some("Run Windows Update now.".into()),
                )
            }
        }
        None => Check::new(
            "updates",
            Category::Updates,
            "System updates (Windows Update)",
            Status::Unknown,
            "Installed-update history could not be read, so update freshness is not verified.",
            "powershell Get-HotFix",
            Some("Check Settings > Windows Update.".into()),
        ),
    }
}

/// `socketfilterfw --getglobalstate` -> firewall check.
///
/// Only the tool's exact state line counts
/// (`Firewall is enabled. (State = 1|2)` /
/// `Firewall is disabled. (State = 0)`): a bare `State = 1`,
/// a qualified mention, or a second conflicting state line is
/// unverified evidence, not a firewall state.
pub fn check_from_socketfilterfw(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "firewall",
            Category::Firewall,
            "Firewall (macOS Application Firewall)",
            "socketfilterfw --getglobalstate",
        );
    }
    let lower = bounded(text).to_ascii_lowercase();
    // Counters, not a Vec: hostile repeated state lines must
    // not allocate per line.
    let mut states = [0usize; 3];
    let mut malformed = false;
    for line in lower.lines() {
        match line.trim() {
            "firewall is enabled. (state = 1)" => states[1] += 1,
            "firewall is enabled. (state = 2)" => states[2] += 1,
            "firewall is disabled. (state = 0)" => states[0] += 1,
            other
                if other.contains("state =")
                    || other.starts_with("firewall is enabled")
                    || other.starts_with("firewall is disabled") =>
            {
                malformed = true;
            }
            _ => {}
        }
    }
    let total_states: usize = states.iter().sum();
    if !malformed && total_states == 1 && states[1] + states[2] == 1 {
        // Global state on is not verified filtering: per-app
        // rules and pf were not inspected, so this caps at
        // Attention (including block-all state 2).
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (macOS Application Firewall)",
            Status::Attention,
            if states[2] == 1 {
                "Application Firewall is on and blocking all incoming connections. pf rules were not inspected here, so filtering is not verified here."
            } else {
                "Application Firewall is on. Per-app rules and pf were not inspected here, so filtering is not verified here."
            },
            "socketfilterfw --getglobalstate",
            Some("Review per-app firewall rules in System Settings > Network > Firewall.".into()),
        )
    } else if !malformed && states == [1, 0, 0] {
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (macOS Application Firewall)",
            Status::Attention,
            "Application Firewall is off; incoming connections are not filtered by it (pf may still filter, unverified here).",
            "socketfilterfw --getglobalstate: State = 0",
            Some("Turn it on in System Settings > Network > Firewall.".into()),
        )
    } else {
        Check::new(
            "firewall",
            Category::Firewall,
            "Firewall (macOS Application Firewall)",
            Status::Unknown,
            if total_states > 1 {
                "Application Firewall state is not verified: multiple exact state lines conflict."
            } else if malformed {
                "Application Firewall state is not verified: the output contains a qualified or malformed state line, not the tool's exact state line."
            } else {
                "Application Firewall state could not be read."
            },
            "socketfilterfw --getglobalstate",
            Some("Check System Settings > Network > Firewall.".into()),
        )
    }
}

/// `fdesetup status` -> disk-encryption check.
pub fn check_from_fdesetup(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            "fdesetup status",
        );
    }
    let lower = bounded(text).to_ascii_lowercase();
    // Encryption still running/deferred is not a protected disk
    // even when the headline says On: that is Attention with
    // the reason, not Unknown and never Protected.
    let incomplete = [
        "in progress",
        "deferred",
        "paused",
        "not yet encrypted",
        "encryption is incomplete",
        "encrypting",
        "has not completed",
        "not completed",
        "not fully encrypted",
        "encryption incomplete",
        "will be enabled",
        "pending",
    ]
    .iter()
    .any(|phrase| lower.contains(phrase));
    // Any other non-empty line beside the exact state line is
    // unrecognized evidence: it caps Protected at Unknown
    // rather than being ignored by a denylist.
    let extra_lines = lower.lines().any(|line| {
        let line = line.trim().trim_end_matches('.').trim();
        !line.is_empty() && line != "filevault is on" && line != "filevault is off"
    });
    let on_count = exact_state_count(&lower, "filevault is on");
    let off_count = exact_state_count(&lower, "filevault is off");
    let on = on_count == 1;
    let off = off_count == 1;
    if on_count + off_count > 1 {
        // The tool prints one state line; a repeated or
        // contradictory headline is conflicting evidence.
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            Status::Unknown,
            "FileVault state is not verified: the output repeats or contradicts its On/Off state line.",
            "fdesetup status",
            Some("Check System Settings > Privacy & Security > FileVault.".into()),
        )
    } else if on && incomplete {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            Status::Attention,
            "FileVault is on but encryption is incomplete, deferred, paused, or still in progress, so the disk is not yet fully protected.",
            "fdesetup status: FileVault is On, encryption incomplete",
            Some("Keep the Mac plugged in and let FileVault finish, then re-check.".into()),
        )
    } else if on && extra_lines {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            Status::Unknown,
            "FileVault reports On with additional unrecognized status lines, so full encryption is not verified.",
            "fdesetup status",
            Some("Check System Settings > Privacy & Security > FileVault.".into()),
        )
    } else if on {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            Status::Protected,
            "FileVault is on. Recovery-key escrow was not verified.",
            "fdesetup status: FileVault is On",
            None,
        )
    } else if off {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            Status::Attention,
            "FileVault is off; a removed disk can be read elsewhere.",
            "fdesetup status: FileVault is Off",
            Some("Turn on FileVault in System Settings > Privacy & Security.".into()),
        )
    } else {
        Check::new(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            Status::Unknown,
            "FileVault state could not be read.",
            "fdesetup status",
            Some("Check System Settings > Privacy & Security > FileVault.".into()),
        )
    }
}

/// `csrutil status` -> SIP check (Account category: system integrity).
///
/// Only the exact SIP status line counts; the word "disabled"
/// in a note or in a per-feature configuration line is not SIP
/// being off, and a custom configuration is Attention.
pub fn check_from_csrutil(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            "csrutil status",
        );
    }
    let lower = bounded(text).to_ascii_lowercase();
    let enabled_count = exact_state_count(&lower, "system integrity protection status: enabled");
    let disabled_count = exact_state_count(&lower, "system integrity protection status: disabled");
    let custom_enabled_count = exact_state_count(
        &lower,
        "system integrity protection status: enabled (custom configuration)",
    );
    let custom_disabled_count = exact_state_count(
        &lower,
        "system integrity protection status: disabled (custom configuration)",
    );
    let headline_count =
        enabled_count + disabled_count + custom_enabled_count + custom_disabled_count;
    let enabled = enabled_count == 1;
    let disabled = disabled_count == 1;
    let custom_disabled = custom_disabled_count == 1;
    let custom = custom_enabled_count == 1 || custom_disabled;
    // Per-feature lines under a custom configuration
    // ("Kext Signing: disabled") mean some protection is off
    // individually even beside an enabled headline.
    let feature_disabled = lower.lines().any(|line| {
        let line = line.trim().trim_end_matches('.');
        // The value after the single colon must start with the
        // word `disabled`: qualified forms (`disabled
        // (custom)`, `disabled, ...`) count, while a note
        // mentioning disabled later in its value does not.
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        let value = value.trim();
        !key.trim().is_empty()
            && !line.starts_with("system integrity protection status")
            && (value == "disabled"
                || value
                    .strip_prefix("disabled")
                    .is_some_and(|rest| rest.starts_with([' ', '(', ',', ';'])))
    });
    if headline_count > 1 {
        // One headline from the tool; repeated or contradictory
        // headlines (enabled beside disabled-custom, say) are
        // conflicting evidence, not a verdict either way.
        Check::new(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            Status::Unknown,
            "SIP state is not verified: the output repeats or contradicts its status headline.",
            "csrutil status",
            None,
        )
    } else if disabled || custom_disabled {
        Check::new(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            Status::AtRisk,
            "SIP is disabled, so malware or a mistaken command can modify protected system locations.",
            "csrutil status: disabled",
            Some("Re-enable SIP from macOS Recovery (csrutil enable) unless you deliberately turned it off.".into()),
        )
    } else if custom || feature_disabled {
        Check::new(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            Status::Attention,
            "SIP reports a custom configuration; some protections may be disabled individually.",
            "csrutil status: custom configuration",
            Some(
                "Review csrutil status output; re-enable SIP fully unless deliberately customized."
                    .into(),
            ),
        )
    } else if enabled {
        Check::new(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            Status::Protected,
            "SIP is enabled; system files and protected locations cannot be modified by ordinary processes.",
            "csrutil status: enabled",
            None,
        )
    } else {
        Check::new(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            Status::Unknown,
            "SIP state could not be read.",
            "csrutil status",
            None,
        )
    }
}

/// `spctl --status` -> Gatekeeper check (AppPermissions category).
pub fn check_from_spctl(text: &str) -> Check {
    if text.len() > MAX_TOOL_TEXT {
        return oversized_unknown(
            "gatekeeper",
            Category::AppPermissions,
            "Gatekeeper",
            "spctl --status",
        );
    }
    let lower = bounded(text).to_ascii_lowercase();
    // Qualified/contradictory lines (`assessments disabled
    // for unsigned apps`) cap at Unknown: only the exact
    // state lines may mint Protected/AtRisk.
    let qualified = lower.lines().any(|line| {
        let line = line.trim().trim_end_matches('.');
        line.contains("assessments")
            && line != "assessments enabled"
            && line != "assessments disabled"
    });
    if qualified {
        return Check::new(
            "gatekeeper",
            Category::AppPermissions,
            "Gatekeeper",
            Status::Unknown,
            "Gatekeeper state is not verified: the output carries qualified assessment lines beside the headline state.",
            "spctl --status",
            None,
        );
    }
    let enabled_count = exact_state_count(&lower, "assessments enabled");
    let disabled_count = exact_state_count(&lower, "assessments disabled");
    if enabled_count == 1 && disabled_count == 0 {
        Check::new(
            "gatekeeper",
            Category::AppPermissions,
            "Gatekeeper",
            Status::Protected,
            "Gatekeeper assessments are enabled; downloaded apps are checked for signing/notarization. Individual app grants were not enumerated.",
            "spctl --status: assessments enabled",
            None,
        )
    } else if disabled_count == 1 && enabled_count == 0 {
        Check::new(
            "gatekeeper",
            Category::AppPermissions,
            "Gatekeeper",
            Status::AtRisk,
            "Gatekeeper assessments are disabled; unsigned downloaded apps run without the signing check.",
            "spctl --status: assessments disabled",
            Some("Re-enable Gatekeeper in System Settings > Privacy & Security.".into()),
        )
    } else {
        Check::new(
            "gatekeeper",
            Category::AppPermissions,
            "Gatekeeper",
            Status::Unknown,
            "Gatekeeper state could not be read.",
            "spctl --status",
            None,
        )
    }
}

/// `softwareupdate --history` table -> updates check. Dates are the
/// trailing MM/DD/YYYY column. Automatic-check preference is reported
/// separately by the caller when known.
pub fn check_from_softwareupdate_history(text: &str, now_unix: u64) -> Check {
    if text.len() > MAX_TOOL_TEXT || text.lines().count() > 10_000 {
        return oversized_unknown(
            "updates",
            Category::Updates,
            "System updates (macOS)",
            "softwareupdate --history",
        );
    }
    let mut latest: Option<i64> = None;
    for line in bounded(text).lines().take(10_000) {
        // Only table rows count: a labelled next-check /
        // error / uninstall line ending in a date is not an
        // installed update, and neither is any line whose
        // token before the date is not a canonical Version
        // column (`Warranty expires on 12/14/2026`).
        let lower = line.to_ascii_lowercase();
        if ["error", "next ", "scheduled", "uninstall", "failed"]
            .iter()
            .any(|w| lower.contains(w))
        {
            continue;
        }
        // Last two tokens + count in one pass, no collection:
        // a hostile line can hold ~500k tokens within the cap.
        let (mut count, mut version, mut token) = (0usize, "", "");
        for tok in line.split_whitespace() {
            count += 1;
            version = token;
            token = tok;
        }
        let version_ok = count >= 3
            && (1..=32).contains(&version.len())
            && version.bytes().next().is_some_and(|b| b.is_ascii_digit())
            && version.bytes().last().is_some_and(|b| b.is_ascii_digit())
            && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && !version.contains("..");
        if !version_ok {
            continue;
        }
        // Canonical MM/DD/YYYY digits only, split without a
        // Vec: signed or zero-padded-to-three fields are not
        // tool output, and a slash-flood token must not
        // allocate per field.
        let mut parts = token.split('/');
        let (Some(ms), Some(ds), Some(ys), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let canonical = (1..=2).contains(&ms.len())
            && (1..=2).contains(&ds.len())
            && ys.len() == 4
            && [ms, ds, ys]
                .iter()
                .all(|part| part.bytes().all(|b| b.is_ascii_digit()));
        if canonical {
            if let (Ok(m), Ok(d), Ok(y)) = (ms.parse::<u32>(), ds.parse::<u32>(), ys.parse::<i64>())
            {
                if (2000..=2100).contains(&y) && valid_date(y, m, d) {
                    let epoch = days_from_civil(y, m, d) * 86_400;
                    latest = Some(latest.map_or(epoch, |cur| cur.max(epoch)));
                }
            }
        }
    }
    match latest {
        Some(epoch) if i128::from(epoch) > i128::from(now_unix) + 86_400 => Check::new(
            "updates",
            Category::Updates,
            "System updates (macOS)",
            Status::Unknown,
            "The latest installed-update date is in the future, so update freshness is not verified (check the system clock).",
            "softwareupdate --history: latest install date",
            Some("Check the system clock, then check Software Update.".into()),
        ),
        Some(epoch) => {
            let days = ((i128::from(now_unix) - i128::from(epoch)).max(0)) / 86_400;
            if days <= 45 {
                // Recency only: pending updates were not
                // checked (that needs a network query), so
                // this caps at Attention.
                Check::new(
                    "updates",
                    Category::Updates,
                    "System updates (macOS)",
                    Status::Attention,
                    format!("Most recent installed update is {days} day(s) old. Pending updates were not checked (that needs a network query), so being up to date is not verified here."),
                    "softwareupdate --history: latest install date",
                    Some("Check System Settings > General > Software Update for pending updates.".into()),
                )
            } else {
                Check::new(
                    "updates",
                    Category::Updates,
                    "System updates (macOS)",
                    Status::Attention,
                    format!("Most recent installed update is {days} days old; security fixes may be waiting."),
                    "softwareupdate --history: latest install date",
                    Some("Check System Settings > General > Software Update.".into()),
                )
            }
        }
        None => Check::new(
            "updates",
            Category::Updates,
            "System updates (macOS)",
            Status::Unknown,
            "Update history could not be read, so update freshness is not verified.",
            "softwareupdate --history",
            Some("Check System Settings > General > Software Update.".into()),
        ),
    }
}

// ---------- execution ----------

/// Re-verify the tool target at exec time: it must still be a
/// regular file, not a symlink/reparse point swapped in at the
/// system path. (A race between this check and exec remains;
/// the parent directories are OS-owned, so this narrows, and
/// honestly does not eliminate, wrong-target substitution.)
#[allow(dead_code)] // exercised by tests off Windows/macOS
fn tool_is_regular_file(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|md| md.is_file() && !md.file_type().is_symlink())
}

#[cfg(any(windows, target_os = "macos"))]
fn run_capture(prog: &str, args: &[&str]) -> Result<String, String> {
    // Absolute system-tool paths only (callers pass them), hard
    // timeout, bounded output, cleared environment: a PATH or
    // cwd-planted "powershell"/"spctl" must never run as a
    // security probe.
    if !tool_is_regular_file(std::path::Path::new(prog)) {
        return Err(format!(
            "{prog} is not a verified regular system tool file; refusing to run it"
        ));
    }
    let (stdout, code) = crate::run_bounded(std::path::Path::new(prog), args, None, 30)?;
    // Nonzero exit output is error/partial text, not authority.
    if code == Some(0) {
        Ok(stdout)
    } else {
        Err(format!("{prog} exited with code {:?}", code))
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn unknown(id: &'static str, cat: Category, title: &str, why: String, evidence: &str) -> Check {
    Check::new(
        id,
        cat,
        title.to_string(),
        Status::Unknown,
        format!("Could not verify: {}", crate::sanitize_display(&why, 512)),
        crate::sanitize_display(evidence, 256),
        None,
    )
}

/// Validate a `SystemRoot` value as an absolute drive path
/// (`C:\Windows`). Relative, drive-relative (`C:Windows`), UNC,
/// unexpanded-variable, or control/format-bearing values are
/// refused: a guessed `C:\Windows` on a system installed
/// elsewhere would run (or fail to find) the wrong tool, so
/// absent/invalid means Unknown, never a guess.
#[allow(dead_code)] // exercised by tests off Windows; used by probes on Windows
fn validated_system_root(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    if value.is_empty()
        || value.len() > 260
        || value
            .chars()
            .any(|c| c.is_control() || crate::is_format_char(c) || matches!(c, '"' | '%' | ';'))
    {
        return None;
    }
    let bytes = value.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || !matches!(bytes[2], b'\\' | b'/')
    {
        return None;
    }
    // One trailing separator is fine; doubled separators
    // (UNC-style or empty components) are not.
    let rest = value[3..].strip_suffix(['\\', '/']).unwrap_or(&value[3..]);
    let mut components: Vec<&str> = Vec::new();
    if !rest.is_empty() {
        for component in rest.split(['\\', '/']) {
            // Windows aliasing must not smuggle a different
            // target past validation: alternate-data-stream
            // colons, illegal characters, leading/trailing
            // space or trailing dot (stripped by Win32), and
            // reserved device names all resolve elsewhere.
            let reserved = {
                let base = component
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .to_ascii_uppercase();
                matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                    || ((base.starts_with("COM") || base.starts_with("LPT"))
                        && base.len() == 4
                        && base.as_bytes()[3].is_ascii_digit())
            };
            if component.is_empty()
                || component == "."
                || component == ".."
                || component.len() > 255
                || component.trim() != component
                || component.ends_with('.')
                || component
                    .chars()
                    .any(|c| matches!(c, '<' | '>' | ':' | '|' | '?' | '*'))
                || reserved
            {
                return None;
            }
            components.push(component);
        }
    }
    let drive = (bytes[0] as char).to_ascii_uppercase();
    if components.is_empty() {
        Some(format!("{drive}:\\"))
    } else {
        Some(format!("{drive}:\\{}", components.join("\\")))
    }
}

/// Windows root from a system directory path, accepting any
/// casing of the final `System32`/`SysWOW64` component
/// (`C:\\Windows\\SYSTEM32` is valid OS output).
#[cfg(any(windows, test))]
fn system_dir_root(system_dir: &str) -> Option<&str> {
    let (root, last) = system_dir.rsplit_once('\\')?;
    if last.eq_ignore_ascii_case("System32") || last.eq_ignore_ascii_case("SysWOW64") {
        Some(root)
    } else {
        None
    }
}

/// Absolute path of a fixed Windows system tool under the
/// validated `SystemRoot`, or `None` (probe reports Unknown).
#[cfg(windows)]
fn windows_tool_path(relative: &str) -> Option<String> {
    // Never trust the SystemRoot environment variable: a
    // planted `SystemRoot=C:\\Users\\me\\fake` would make
    // probes execute planted netsh/powershell/manage-bde.
    // Ask the OS for the system directory instead.
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buffer = [0u16; 260];
    // SAFETY: buffer is valid for 260 u16; the API writes at
    // most `size` u16 including the NUL and returns the length
    // written (0 on failure, >size if too small).
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if len == 0 || len as usize >= buffer.len() {
        return None;
    }
    let system_dir = String::from_utf16(&buffer[..len as usize]).ok()?;
    // system_dir is e.g. C:\\Windows\\System32; tools are
    // addressed relative to the Windows root.
    let root = system_dir_root(&system_dir)?;
    let root = validated_system_root(Some(root))?;
    Some(format!("{}\\{relative}", root.trim_end_matches('\\')))
}

#[cfg(windows)]
fn windows_tool_unknown(id: &'static str, cat: Category, title: &str, evidence: &str) -> Check {
    unknown(
        id,
        cat,
        title,
        "The Windows system directory could not be obtained from the OS, so the system tool path is not verified (refusing to guess C:\\Windows or trust the SystemRoot environment variable)".into(),
        evidence,
    )
}

#[cfg(windows)]
pub(crate) fn probe_firewall_windows() -> Check {
    let Some(prog) = windows_tool_path(r"System32\netsh.exe") else {
        return windows_tool_unknown(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            "netsh advfirewall show allprofiles",
        );
    };
    match run_capture(&prog, &["advfirewall", "show", "allprofiles"]) {
        Ok(text) => check_from_netsh_profiles(&text),
        Err(e) => unknown(
            "firewall",
            Category::Firewall,
            "Firewall (Windows Defender)",
            e,
            "netsh advfirewall show allprofiles",
        ),
    }
}

#[cfg(windows)]
pub(crate) fn probe_updates_windows() -> Check {
    let Some(prog) = windows_tool_path(r"System32\WindowsPowerShell\v1.0\powershell.exe") else {
        return windows_tool_unknown(
            "updates",
            Category::Updates,
            "System updates (Windows Update)",
            "powershell Get-HotFix",
        );
    };
    match run_capture(
        &prog,
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-HotFix | Select-Object HotFixID,@{n='InstalledOn';e={if ($_.InstalledOn) {$_.InstalledOn.ToString('yyyy-MM-dd')}}} | ConvertTo-Json",
        ],
    ) {
        Ok(text) => check_from_hotfix(&text, crate::now_unix()),
        Err(e) => unknown(
            "updates",
            Category::Updates,
            "System updates (Windows Update)",
            e,
            "powershell Get-HotFix",
        ),
    }
}

#[cfg(windows)]
pub(crate) fn probe_encryption_windows() -> Check {
    let Some(prog) = windows_tool_path(r"System32\manage-bde.exe") else {
        return windows_tool_unknown(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            "manage-bde -status",
        );
    };
    match run_capture(&prog, &["-status"]) {
        Ok(text) => check_from_bitlocker_status(&text),
        Err(e) => unknown(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (BitLocker)",
            e,
            "manage-bde -status",
        ),
    }
}

#[cfg(windows)]
pub(crate) fn probe_malware_windows() -> Check {
    let Some(prog) = windows_tool_path(r"System32\WindowsPowerShell\v1.0\powershell.exe") else {
        return windows_tool_unknown(
            "malware-scan",
            Category::MalwareScan,
            "Malware protection (Microsoft Defender)",
            "powershell Get-MpComputerStatus",
        );
    };
    match run_capture(
        &prog,
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-MpComputerStatus | Format-List AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,NISEnabled,AntispywareEnabled,IsTamperProtected,AMRunningMode,AntivirusSignatureAge,AntivirusSignatureLastUpdated,QuickScanAge",
        ],
    ) {
        Ok(text) => check_from_defender_status(&text),
        Err(e) => unknown("malware-scan", Category::MalwareScan, "Malware protection (Microsoft Defender)", e, "powershell Get-MpComputerStatus"),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn probe_firewall_macos() -> Check {
    match run_capture(
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &["--getglobalstate"],
    ) {
        Ok(text) => check_from_socketfilterfw(&text),
        Err(e) => unknown(
            "firewall",
            Category::Firewall,
            "Firewall (macOS Application Firewall)",
            e,
            "socketfilterfw --getglobalstate",
        ),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn probe_updates_macos() -> Check {
    match run_capture("/usr/sbin/softwareupdate", &["--history"]) {
        Ok(text) => check_from_softwareupdate_history(&text, crate::now_unix()),
        Err(e) => unknown(
            "updates",
            Category::Updates,
            "System updates (macOS)",
            e,
            "softwareupdate --history",
        ),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn probe_encryption_macos() -> Check {
    match run_capture("/usr/bin/fdesetup", &["status"]) {
        Ok(text) => check_from_fdesetup(&text),
        Err(e) => unknown(
            "disk-encryption",
            Category::DiskEncryption,
            "Disk encryption (FileVault)",
            e,
            "fdesetup status",
        ),
    }
}

/// Extra macOS checks with no Linux/Windows analogue in this model.
#[cfg(target_os = "macos")]
pub(crate) fn extra_checks_macos() -> Vec<Check> {
    let mut out = Vec::new();
    match run_capture("/usr/bin/csrutil", &["status"]) {
        Ok(text) => out.push(check_from_csrutil(&text)),
        Err(e) => out.push(unknown(
            "sip",
            Category::Account,
            "System Integrity Protection (SIP)",
            e,
            "csrutil status",
        )),
    }
    match run_capture("/usr/sbin/spctl", &["--status"]) {
        Ok(text) => out.push(check_from_spctl(&text)),
        Err(e) => out.push(unknown(
            "gatekeeper",
            Category::AppPermissions,
            "Gatekeeper",
            e,
            "spctl --status",
        )),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netsh_firewall_fixture() {
        let on = "Domain Profile Settings:\nState                                 ON\n\nPrivate Profile Settings:\nState                                 ON\n\nPublic Profile Settings:\nState                                 ON\n";
        // Profiles on, rules/policy uninspected: Attention, not Protected.
        assert_eq!(check_from_netsh_profiles(on).status, Status::Attention);
        let mixed = on.replace(
            "Public Profile Settings:\nState                                 ON",
            "Public Profile Settings:\nState                                 OFF",
        );
        assert_eq!(check_from_netsh_profiles(&mixed).status, Status::Attention);
        let off = on.replace("ON", "OFF");
        assert_eq!(check_from_netsh_profiles(&off).status, Status::AtRisk);
        assert_eq!(check_from_netsh_profiles("garbage").status, Status::Unknown);
    }

    #[test]
    fn defender_fixture() {
        let good = "\
AMServiceEnabled              : True
AntivirusEnabled              : True
RealTimeProtectionEnabled     : True
BehaviorMonitorEnabled        : True
IoavProtectionEnabled         : True
NISEnabled                    : True
AntispywareEnabled            : True
IsTamperProtected             : True
AMRunningMode                 : Normal
AntivirusSignatureAge         : 1
AntivirusSignatureLastUpdated : 12/14/2026 8:00:00 AM
QuickScanAge                  : 3
";
        // Fixed clock one day after the signature update, so the
        // age/last-updated cross-check agrees.
        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        assert_eq!(
            check_from_defender_status_at(good, now).status,
            Status::Protected
        );
        let stale = good.replace(": 1\n", ": 21\n");
        assert_eq!(check_from_defender_status(&stale).status, Status::Attention);
        let off = good.replace(
            "RealTimeProtectionEnabled     : True",
            "RealTimeProtectionEnabled     : False",
        );
        assert_eq!(check_from_defender_status(&off).status, Status::AtRisk);
        assert_eq!(check_from_defender_status("").status, Status::Unknown);
        // A missing required field is unverified, not
        // "reports OFF": Unknown, never AtRisk.
        let missing_rt = good.replace("RealTimeProtectionEnabled     : True\n", "");
        let c = check_from_defender_status(&missing_rt);
        assert_eq!(c.status, Status::Unknown);
        assert!(
            c.detail.contains("RealTimeProtectionEnabled"),
            "{}",
            c.detail
        );
        let missing_service = good.replace("AMServiceEnabled              : True\n", "");
        assert_eq!(
            check_from_defender_status(&missing_service).status,
            Status::Unknown
        );
        // Unparseable required field likewise.
        let garbled = good.replace(
            "AntivirusEnabled              : True",
            "AntivirusEnabled              : maybe",
        );
        assert_eq!(check_from_defender_status(&garbled).status, Status::Unknown);
        // Explicit OFF still wins over a missing field.
        let off_and_missing = off.replace("AMServiceEnabled              : True\n", "");
        assert_eq!(
            check_from_defender_status(&off_and_missing).status,
            Status::AtRisk
        );
        // QuickScanAge: recent keeps Protected; stale (>30d),
        // never-scanned sentinel, and present-but-unparseable
        // cap at Attention.
        assert_eq!(
            check_from_defender_status_at(good, now).status,
            Status::Protected
        );
        for age in ["31", "4294967295", "never"] {
            let text = good.replace(
                "QuickScanAge                  : 3",
                &format!("QuickScanAge                  : {age}"),
            );
            let c = check_from_defender_status_at(&text, now);
            assert_eq!(c.status, Status::Attention, "{age}: {}", c.detail);
        }
        // Missing QuickScanAge is unverified scan recency.
        let no_scan = good.replace("QuickScanAge                  : 3\n", "");
        assert_eq!(
            check_from_defender_status_at(&no_scan, now).status,
            Status::Attention
        );
        let stale_scan = good.replace(
            "QuickScanAge                  : 3",
            "QuickScanAge                  : 45",
        );
        assert!(check_from_defender_status_at(&stale_scan, now)
            .detail
            .contains("45 day(s) ago"));
    }

    #[test]
    fn bitlocker_fixture() {
        let on = "Volume C: [Windows]\n    Conversion Status:    Fully Encrypted\n    Percentage Encrypted: 100.0%\n    Encryption Method:    XTS-AES 256\n    Protection Status:    Protection On\n";
        assert_eq!(check_from_bitlocker_status(on).status, Status::Protected);
        let off =
            "    Conversion Status:    Fully Decrypted\n    Protection Status:    Protection Off\n";
        assert_eq!(check_from_bitlocker_status(off).status, Status::Attention);
        assert_eq!(
            check_from_bitlocker_status(
                "ERROR: An attempt to access a required resource was denied."
            )
            .status,
            Status::Unknown
        );
    }

    #[test]
    fn hotfix_recency_fixture() {
        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        let recent = r#"[{"HotFixID":"KB1","InstalledOn":"2026-12-01T00:00:00"}]"#;
        // Recency only, pending unchecked: Attention, not Protected.
        assert_eq!(check_from_hotfix(recent, now).status, Status::Attention);
        let old = r#"[{"HotFixID":"KB1","InstalledOn":"2026-08-01T00:00:00"}]"#;
        assert_eq!(check_from_hotfix(old, now).status, Status::Attention);
        assert_eq!(check_from_hotfix("[]", now).status, Status::Unknown);
    }

    #[test]
    fn macos_checks_fixture() {
        // On, but per-app rules/pf uninspected: Attention.
        assert_eq!(
            check_from_socketfilterfw("Firewall is enabled. (State = 1)").status,
            Status::Attention
        );
        assert_eq!(
            check_from_socketfilterfw("Firewall is enabled. (State = 2)").status,
            Status::Attention
        );
        assert_eq!(
            check_from_socketfilterfw("Firewall is disabled. (State = 0)").status,
            Status::Attention
        );
        assert_eq!(
            check_from_fdesetup("FileVault is On.").status,
            Status::Protected
        );
        assert_eq!(
            check_from_fdesetup("FileVault is Off.").status,
            Status::Attention
        );
        assert_eq!(
            check_from_csrutil("System Integrity Protection status: enabled.").status,
            Status::Protected
        );
        assert_eq!(
            check_from_csrutil("System Integrity Protection status: disabled.").status,
            Status::AtRisk
        );
        assert_eq!(
            check_from_spctl("assessments enabled").status,
            Status::Protected
        );
        assert_eq!(
            check_from_spctl("assessments disabled").status,
            Status::AtRisk
        );

        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        let history = "\
Display Name                                       Version    Date
------------                                       -------    ----
macOS Sonoma 14.7.1                                14.7.1     12/01/2026
XProtectPlistConfigData                            1.0        11/20/2026
";
        // Recency only, pending unchecked: Attention.
        assert_eq!(
            check_from_softwareupdate_history(history, now).status,
            Status::Attention
        );
        let stale = history
            .replace("12/01/2026", "01/01/2026")
            .replace("11/20/2026", "01/02/2026");
        assert_eq!(
            check_from_softwareupdate_history(&stale, now).status,
            Status::Attention
        );
        assert_eq!(
            check_from_softwareupdate_history("", now).status,
            Status::Unknown
        );
    }
}

#[cfg(test)]
mod hostile_tests {
    use super::*;

    #[test]
    fn netsh_partial_profiles_not_protected() {
        let text = "Domain Profile Settings:\nState ON\nPrivate Profile Settings:\nState ON\n";
        assert_ne!(check_from_netsh_profiles(text).status, Status::Protected);
        let full = "Domain Profile Settings:\nState ON\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\n";
        assert_eq!(check_from_netsh_profiles(full).status, Status::Attention);
    }

    #[test]
    fn bitlocker_one_bad_volume_wins() {
        let text = "Volume C: [Windows]\n    Conversion Status:    Fully Encrypted\n    Percentage Encrypted: 100.0%\n    Protection Status:    Protection On\nVolume D: [Data]\n    Conversion Status:    Fully Decrypted\n    Percentage Encrypted: 0.0%\n    Protection Status:    Protection Off\n";
        assert_eq!(check_from_bitlocker_status(text).status, Status::Attention);
    }

    #[test]
    fn hotfix_dates_validated_no_panic() {
        assert!(latest_hotfix_epoch("x 2026-02-30 y").is_none());
        assert!(latest_hotfix_epoch("InstalledOn: 2026-01-15 caf\u{e9}").is_some());
        assert!(latest_hotfix_epoch("InstalledOn: unknown; warranty 2026-01-15").is_none());
        assert!(latest_hotfix_epoch("Description 2026-01-15").is_none());
        assert!(latest_hotfix_epoch(&"9".repeat(100_000)).is_none());
        assert!(latest_hotfix_epoch("9999-01-01").is_none());
    }

    #[test]
    fn mac_conflicting_states_unknown() {
        assert_eq!(
            check_from_fdesetup("FileVault is On.\nFileVault is Off.").status,
            Status::Unknown
        );
        assert_eq!(
            check_from_spctl("assessments enabled\nassessments disabled").status,
            Status::Unknown
        );
    }

    #[test]
    fn defender_duplicate_field_not_protected() {
        let text = "AntivirusEnabled : True\nAntivirusEnabled : False\nRealTimeProtectionEnabled : True\nAMServiceEnabled : True\nAntivirusSignatureAge : 1\n";
        // Conflicting duplicates are unreadable: Unknown, not
        // Protected and not a verified OFF either.
        assert_eq!(check_from_defender_status(text).status, Status::Unknown);
    }

    #[test]
    fn hostile_winmac_conflicts_not_protected() {
        let dup = "Domain Profile Settings:\nState OFF\nState ON\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\n";
        assert_ne!(check_from_netsh_profiles(dup).status, Status::Protected);
        let fake = "A Profile Settings:\nState ON\nB Profile Settings:\nState ON\nC Profile Settings:\nState ON\n";
        assert_ne!(check_from_netsh_profiles(fake).status, Status::Protected);
        let partial = "Volume C: [Windows]\n    Conversion Status:    Fully Encrypted\n    Percentage Encrypted: 100.0%\n    Protection Status:    Protection On\nVolume D: [Data]\n    Conversion Status:    Encryption in Progress\n    Percentage Encrypted: 42.0%\n    Protection Status:    Protection On\n";
        assert_eq!(
            check_from_bitlocker_status(partial).status,
            Status::Attention
        );
        assert_ne!(
            check_from_socketfilterfw("State = 10").status,
            Status::Protected
        );
        assert_eq!(
            check_from_csrutil(
                "System Integrity Protection status: enabled (Custom Configuration).\nKext Signing: disabled"
            )
            .status,
            Status::Attention
        );
    }

    #[test]
    fn proof58_bitlocker_negated_unknown_partial_not_protected() {
        for text in [
            "Conversion Status: Not Fully Encrypted\nProtection Status: Protection On\n",
            "Volume C: [Windows]\n    Conversion Status: Fully Encrypted\n    Percentage Encrypted: 100.0%\n    Protection Status: Protection On\nVolume D: [Data]\n    Conversion Status: Fully Encrypted\n    Percentage Encrypted: 100.0%\n    Protection Status: Protection Unknown\n",
            "Conversion Status: Fully Encrypted\nPercentage Encrypted: 50.0%\nProtection Status: Protection On\n",
        ] {
            assert_ne!(check_from_bitlocker_status(text).status, Status::Protected, "{text}");
        }
    }
    #[test]
    fn proof58_socketfilterfw_malformed_state_token_not_protected() {
        for text in ["State = 1junk", "State = 01", "State = 2.0"] {
            assert_ne!(
                check_from_socketfilterfw(text).status,
                Status::Protected,
                "{text}"
            );
        }
        // Valid on-state caps at Attention (rules uninspected).
        assert_eq!(
            check_from_socketfilterfw("Firewall is enabled. (State = 1)").status,
            Status::Attention
        );
    }
    #[test]
    fn proof58_hotfix_date_digit_boundaries() {
        assert!(latest_hotfix_epoch("InstalledOn 12026-12-01").is_none());
        assert!(latest_hotfix_epoch("InstalledOn 2026-12-011").is_none());
        assert!(latest_hotfix_epoch("InstalledOn 2026-12-01T00:00:00").is_some());
    }
    #[test]
    fn proof58_softwareupdate_noncanonical_date_not_protected() {
        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        for token in ["+12/+01/+2026", "012/001/02026", "12/01/2026"] {
            let status =
                check_from_softwareupdate_history(&format!("Update 1.0 {token}"), now).status;
            if token == "12/01/2026" {
                // Recent install, pending unchecked: Attention.
                assert_eq!(status, Status::Attention);
            } else {
                assert_ne!(status, Status::Protected, "{token}");
            }
        }
    }
    #[test]
    fn proof58_netsh_beyond_line_cap_not_protected() {
        let mut text = "Domain Profile Settings:\nState ON\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\n".to_string();
        for _ in 0..1000 {
            text.push_str("filler\n");
        }
        text.push_str("Public Profile Settings:\nState OFF\n");
        assert_ne!(check_from_netsh_profiles(&text).status, Status::Protected);
    }
}

#[cfg(test)]
mod proof87_tests {
    use super::*;

    fn oversized(good: &str, bad_tail: &str) -> String {
        let mut text = good.to_string();
        text.push('\n');
        text.push_str(&"x".repeat(1024 * 1024));
        text.push('\n');
        text.push_str(bad_tail);
        text
    }

    #[test]
    fn proof87_oversized_tool_output_not_protected() {
        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        let cases: Vec<Status> = vec![
            check_from_netsh_profiles(&oversized(
                "Domain Profile Settings:\nState ON\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\n",
                "Public Profile Settings:\nState OFF\n",
            ))
            .status,
            check_from_defender_status(&oversized(
                "AMServiceEnabled : True\nAntivirusEnabled : True\nRealTimeProtectionEnabled : True\nAntivirusSignatureAge : 1\n",
                "AntivirusEnabled : False\n",
            ))
            .status,
            check_from_bitlocker_status(&oversized(
                "Conversion Status: Fully Encrypted\nPercentage Encrypted: 100.0%\nProtection Status: Protection On\n",
                "Volume D: Fully Decrypted Protection Off\n",
            ))
            .status,
            check_from_socketfilterfw(&oversized(
                "Firewall is enabled. (State = 1)",
                "Firewall is disabled. (State = 0)",
            ))
            .status,
            check_from_fdesetup(&oversized("FileVault is On.", "FileVault is Off.")).status,
            check_from_csrutil(&oversized(
                "System Integrity Protection status: enabled.",
                "System Integrity Protection status: disabled.",
            ))
            .status,
            check_from_spctl(&oversized("assessments enabled", "assessments disabled")).status,
            check_from_hotfix(
                &oversized(
                    "[{\"InstalledOn\":\"2026-12-01T00:00:00\"}]",
                    "[{\"InstalledOn\":\"2027-06-01T00:00:00\"}]",
                ),
                now,
            )
            .status,
            check_from_softwareupdate_history(
                &oversized("Update 1.0 12/01/2026", "Update 2.0 06/01/2027"),
                now,
            )
            .status,
        ];
        for status in cases {
            assert_ne!(status, Status::Protected);
        }
    }

    #[test]
    fn proof87_defender_beyond_line_cap_and_noncanonical_age() {
        let mut text = "AMServiceEnabled : True\nAntivirusEnabled : True\nRealTimeProtectionEnabled : True\nAntivirusSignatureAge : 1\n".to_string();
        for _ in 0..10_001 {
            text.push_str("Filler : x\n");
        }
        text.push_str("AntivirusEnabled : False\n");
        assert_ne!(check_from_defender_status(&text).status, Status::Protected);
        for age in ["+0", "0001", "1.0"] {
            let text = format!(
                "AMServiceEnabled : True\nAntivirusEnabled : True\nRealTimeProtectionEnabled : True\nAntivirusSignatureAge : {age}\n"
            );
            assert_ne!(
                check_from_defender_status(&text).status,
                Status::Protected,
                "{age}"
            );
        }
    }

    #[test]
    fn proof87_bitlocker_incoherent_percentage_not_protected() {
        for pct in ["NaN%", "inf%", "100.1%", "100.0", "-0.0%", "0100.0%"] {
            let text = format!(
                "Conversion Status: Fully Encrypted\nPercentage Encrypted: {pct}\nProtection Status: Protection On\n"
            );
            assert_ne!(
                check_from_bitlocker_status(&text).status,
                Status::Protected,
                "{pct}"
            );
        }
    }

    #[test]
    fn proof87_mac_qualified_or_quoted_state_not_protected() {
        assert_ne!(
            check_from_fdesetup("Note: FileVault is On. (example only)").status,
            Status::Protected
        );
        assert_ne!(
            check_from_fdesetup("FileVault is On, but encryption is deferred.").status,
            Status::Protected
        );
        assert_ne!(
            check_from_spctl("assessments enabled: no").status,
            Status::Protected
        );
        assert_ne!(
            check_from_csrutil("Note: System Integrity Protection status: enabled.").status,
            Status::Protected
        );
        assert_ne!(
            check_from_socketfilterfw("Firewall is enabled: false").status,
            Status::Protected
        );
    }

    #[test]
    fn proof87_hotfix_date_bound_to_installedon_value() {
        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        let text = "[{\"InstalledOn\":\"2020-01-01T00:00:00\",\"Description\":\"InstalledOn 2026-12-01\"}]";
        assert_ne!(check_from_hotfix(text, now).status, Status::Protected);
    }
}

#[cfg(test)]
mod security3_tests {
    use super::*;

    const DEFENDER_GOOD: &str = "\
AMServiceEnabled : True
AntivirusEnabled : True
RealTimeProtectionEnabled : True
BehaviorMonitorEnabled : True
IoavProtectionEnabled : True
NISEnabled : True
AntispywareEnabled : True
IsTamperProtected : True
AMRunningMode : Normal
AntivirusSignatureAge : 1
AntivirusSignatureLastUpdated : 12/14/2026 8:00:00 AM
QuickScanAge : 3
";

    fn defender_now() -> u64 {
        (days_from_civil(2026, 12, 15) * 86_400) as u64
    }

    #[test]
    fn defender_all_components_and_cross_check() {
        let now = defender_now();
        assert_eq!(
            check_from_defender_status_at(DEFENDER_GOOD, now).status,
            Status::Protected
        );
        // Each extra component off bars Protected; missing is Unknown.
        for field in [
            "BehaviorMonitorEnabled",
            "IoavProtectionEnabled",
            "NISEnabled",
            "AntispywareEnabled",
            "IsTamperProtected",
        ] {
            let off =
                DEFENDER_GOOD.replace(&format!("{field} : True"), &format!("{field} : False"));
            assert_ne!(
                check_from_defender_status_at(&off, now).status,
                Status::Protected,
                "{field} off"
            );
            let missing = DEFENDER_GOOD.replace(&format!("{field} : True\n"), "");
            assert_eq!(
                check_from_defender_status_at(&missing, now).status,
                Status::Unknown,
                "{field} missing"
            );
        }
        // Signature age contradicting last-updated: age 1 beside
        // a months-old update date, and a future update date.
        let contra = DEFENDER_GOOD.replace("12/14/2026", "01/14/2026");
        let c = check_from_defender_status_at(&contra, now);
        assert_eq!(c.status, Status::Attention, "{}", c.detail);
        assert!(c.detail.contains("contradicts"), "{}", c.detail);
        let future = DEFENDER_GOOD.replace("12/14/2026", "12/14/2027");
        assert_ne!(
            check_from_defender_status_at(&future, now).status,
            Status::Protected
        );
        let no_updated = DEFENDER_GOOD.replace(
            "AntivirusSignatureLastUpdated : 12/14/2026 8:00:00 AM\n",
            "",
        );
        assert_ne!(
            check_from_defender_status_at(&no_updated, now).status,
            Status::Protected
        );
    }

    #[test]
    fn bitlocker_per_volume_exact_fields() {
        let good = "Volume C: [Windows]\n    Conversion Status:    Fully Encrypted\n    Percentage Encrypted: 100.0%\n    Encryption Method:    XTS-AES 256\n    Protection Status:    Protection On\nVolume D: [Data]\n    Conversion Status:    Fully Encrypted\n    Percentage Encrypted: 100%\n    Encryption Method:    XTS-AES 128\n    Protection Status:    Protection On\n";
        assert_eq!(check_from_bitlocker_status(good).status, Status::Protected);
        for text in [
            // Missing percentage on one volume.
            "Volume C: [Windows]\n    Conversion Status: Fully Encrypted\n    Protection Status: Protection On\n",
            // Stray note phrases are not a volume block.
            "Note: Conversion Status: Fully Encrypted\nNote: Protection Status: Protection On\nNote: Percentage Encrypted: 100%\n",
            // Qualified values are not exact values.
            "Volume C: [Windows]\n    Conversion Status: Fully Encrypted (example)\n    Percentage Encrypted: 100%\n    Protection Status: Protection On\n",
            "Volume C: [Windows]\n    Conversion Status: Not Fully Encrypted\n    Percentage Encrypted: 100%\n    Protection Status: Protection On\n",
            // Good volume cannot cover an incomplete second one.
            "Volume C: [Windows]\n    Conversion Status: Fully Encrypted\n    Percentage Encrypted: 100%\n    Protection Status: Protection On\nVolume D: [Data]\n    Conversion Status: Fully Encrypted\n    Protection Status: Protection On\n",
            // Duplicate volume block.
            "Volume C: [Windows]\n    Conversion Status: Fully Encrypted\n    Percentage Encrypted: 100%\n    Protection Status: Protection On\nVolume C: [Fake]\n    Conversion Status: Fully Encrypted\n    Percentage Encrypted: 100%\n    Protection Status: Protection On\n",
        ] {
            assert_ne!(
                check_from_bitlocker_status(text).status,
                Status::Protected,
                "{text}"
            );
        }
    }

    #[test]
    fn hotfix_exact_key_boundary() {
        assert!(latest_hotfix_epoch(r#"[{"InstalledOn":"2026-12-01T00:00:00"}]"#).is_some());
        assert!(latest_hotfix_epoch("InstalledOn : 2026-12-01").is_some());
        for text in [
            r#"[{"InstalledOnExtra":"2026-12-01"}]"#,
            r#"[{"XInstalledOn":"2026-12-01"}]"#,
            r#"[{"Description":"InstalledOn: 2026-12-01"}]"#,
            "InstalledOnExtra 2026-12-01",
            "Description InstalledOn 2026-12-01",
        ] {
            assert!(latest_hotfix_epoch(text).is_none(), "{text}");
        }
        // Many decoy mentions stay a single linear scan and the
        // real key at the end is still found.
        let mut text = "InstalledOnExtra 2026-12-01 ".repeat(20_000);
        text.push_str(r#"{"InstalledOn":"2026-11-01"}"#);
        assert!(latest_hotfix_epoch(&text).is_some());
    }

    #[test]
    fn system_root_validation() {
        assert_eq!(
            validated_system_root(Some(r"C:\Windows")).as_deref(),
            Some(r"C:\Windows")
        );
        assert_eq!(
            validated_system_root(Some("d:/WinNT/")).as_deref(),
            Some(r"D:\WinNT")
        );
        for bad in [
            None,
            Some(""),
            Some("Windows"),
            Some(r"C:Windows"),
            Some(r"\\server\share\Windows"),
            Some(r"%SystemRoot%"),
            Some(r"C:\Windows\..\evil"),
            Some(r"C:\\Windows"),
        ] {
            assert!(validated_system_root(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn netsh_fake_or_duplicate_profiles_unknown_honest_detail() {
        let fake = "A Profile Settings:\nState ON\nB Profile Settings:\nState ON\nC Profile Settings:\nState ON\n";
        let c = check_from_netsh_profiles(fake);
        assert_eq!(c.status, Status::Unknown, "{}", c.detail);
        assert!(!c.detail.contains("are off"), "{}", c.detail);
        let dup = "Domain Profile Settings:\nState ON\nState ON\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\n";
        let c = check_from_netsh_profiles(dup);
        assert_eq!(c.status, Status::Unknown, "{}", c.detail);
        assert!(c.detail.contains("duplicate"), "{}", c.detail);
        // A real OFF still stands beside fake extra profiles.
        let mixed = "Domain Profile Settings:\nState OFF\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\nFake Profile Settings:\nState ON\n";
        assert_eq!(check_from_netsh_profiles(mixed).status, Status::Attention);
    }

    #[test]
    fn mac_exact_state_lines_and_fdesetup_incomplete() {
        assert_eq!(
            check_from_socketfilterfw("Firewall is enabled. (State = 1)").status,
            Status::Attention
        );
        for text in [
            "State = 1",
            "Note: Firewall is enabled. (State = 1)",
            "Firewall is enabled. (State = 1)\nFirewall is disabled. (State = 0)",
            "Firewall is enabled. (State = 0)",
        ] {
            assert_eq!(
                check_from_socketfilterfw(text).status,
                Status::Unknown,
                "{text}"
            );
        }
        // Exact SIP line only: a stray "disabled" is not SIP off.
        assert_eq!(
            check_from_csrutil("System Integrity Protection status: enabled.\nNote: kext signing was disabled in the example.")
                .status,
            Status::Protected
        );
        assert_eq!(
            check_from_csrutil("Note: System Integrity Protection status: disabled.").status,
            Status::Unknown
        );
        // FileVault on but incomplete is Attention, not Unknown.
        let c =
            check_from_fdesetup("FileVault is On.\nEncryption in progress: Percent completed = 42");
        assert_eq!(c.status, Status::Attention, "{}", c.detail);
        assert!(c.detail.contains("incomplete"), "{}", c.detail);
    }
}

#[cfg(test)]
mod security4_tests {
    use super::*;

    #[test]
    fn bitlocker_requires_recognized_method() {
        let text = "Volume D: [Data]\n    Conversion Status:    Fully Encrypted\n    Percentage Encrypted: 100.0%\n    Encryption Method:    Banana\n    Protection Status:    Protection On\n";
        let c = check_from_bitlocker_status(text);
        assert_eq!(c.status, Status::Unknown, "{}", c.detail);
        let text = text.replace("Banana", "XTS-AES 256");
        let c = check_from_bitlocker_status(&text);
        assert_eq!(c.status, Status::Protected, "{}", c.detail);
    }
}

#[cfg(test)]
mod security5_tests {
    use super::*;

    #[test]
    fn filevault_extra_lines_and_sip_custom_disabled() {
        assert_ne!(
            check_from_fdesetup("FileVault is On.\nEncryption has not completed.\n").status,
            Status::Protected
        );
        assert_eq!(
            check_from_fdesetup("FileVault is On.\n").status,
            Status::Protected
        );
        assert_eq!(
            check_from_csrutil(
                "System Integrity Protection status: disabled (custom configuration)."
            )
            .status,
            Status::AtRisk
        );
    }

    #[test]
    fn bitlocker_duplicate_bad_is_attention() {
        let text = "Volume C:\nConversion Status: Fully Encrypted\nConversion Status: Fully Decrypted\nProtection Status: Protection On\nPercentage Encrypted: 100%\nEncryption Method: XTS-AES 256\n";
        assert_eq!(check_from_bitlocker_status(text).status, Status::Attention);
    }

    #[test]
    fn hotfix_powershell_date_shape() {
        // 2026-12-14T00:00:00Z in unix milliseconds.
        let text = r#"[{"HotFixID":"KB1","InstalledOn":"\/Date(1797206400000)\/"}]"#;
        assert_eq!(latest_hotfix_epoch(text), Some(1_797_206_400));
    }

    #[test]
    fn defender_noncanonical_boolean_not_protected() {
        let good = "AMServiceEnabled : True\nAntivirusEnabled : True\nRealTimeProtectionEnabled : True\nBehaviorMonitorEnabled : True\nIoavProtectionEnabled : True\nNISEnabled : True\nAntispywareEnabled : True\nIsTamperProtected : True\nAMRunningMode : Normal\nAntivirusSignatureAge : 1\nAntivirusSignatureLastUpdated : 12/14/2026 8:00:00 AM\nQuickScanAge : 3\n";
        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        assert_eq!(
            check_from_defender_status_at(good, now).status,
            Status::Protected
        );
        let bad = good.replace("AntivirusEnabled : True", "AntivirusEnabled : 1");
        assert_ne!(
            check_from_defender_status_at(&bad, now).status,
            Status::Protected
        );
    }
}

#[cfg(test)]
mod security6_tests {
    use super::*;
    #[test]
    fn bitlocker_unparsable_header_fields_not_attributed_to_prior() {
        let text = "Volume C:\nVolume \\\\?\\Volume{12345678-1234-1234-1234-123456789abc}:\n    Conversion Status:    Fully Encrypted\n    Percentage Encrypted: 100.0%\n    Protection Status:    Protection On\n    Encryption Method:    XTS-AES-256\n";
        assert_ne!(check_from_bitlocker_status(text).status, Status::Protected);
    }
    #[test]
    fn mac_qualified_state_lines_not_protected() {
        assert_eq!(
            check_from_spctl("assessments enabled\nassessments disabled for unsigned apps").status,
            Status::Unknown
        );
        assert_eq!(
            check_from_csrutil(
                "System Integrity Protection status: enabled.\nKext Signing: disabled (custom)"
            )
            .status,
            Status::Attention
        );
    }
    #[test]
    fn defender_and_update_dates_bound() {
        assert!(defender_updated_epoch_days("13/02/2026 08:00:00").is_none());
        assert!(defender_updated_epoch_days("1/2/2026 08:00:00").is_none());
        assert!(defender_updated_epoch_days("12/14/2026 99:99:99").is_none());
        assert!(defender_updated_epoch_days("12/14/2026 8:00:00 AM").is_some());
        let now = (days_from_civil(2026, 12, 15) * 86_400) as u64;
        assert_eq!(
            check_from_softwareupdate_history("Next scheduled check 12/14/2026", now).status,
            Status::Unknown
        );
    }
    #[test]
    fn system_dir_root_any_casing() {
        assert_eq!(
            system_dir_root("C:\\Windows\\SYSTEM32"),
            Some("C:\\Windows")
        );
        assert_eq!(
            system_dir_root("C:\\Windows\\SysWOW64"),
            Some("C:\\Windows")
        );
        assert_eq!(system_dir_root("C:\\Windows\\Temp"), None);
    }
}

#[cfg(test)]
mod security7_tests {
    use super::*;
    #[test]
    fn netsh_duplicate_and_hotfix_junk() {
        let long = "A".repeat(300);
        let text = format!("{long} Profile Settings:\nState ON\n");
        assert_ne!(check_from_netsh_profiles(&text).status, Status::Protected);
        assert!(latest_hotfix_epoch("{\"InstalledOn\": \"2026-12-20abc\"}").is_none());
        assert!(latest_hotfix_epoch("{\"InstalledOn\": \"\\/Date(+1766000000000)\\/\"}").is_none());
        assert!(latest_hotfix_epoch("{\"InstalledOn\": \"2026-12-20\"}").is_some());
    }
}

#[cfg(test)]
mod security8_tests {
    use super::*;

    const DEFENDER_GOOD: &str = "\
AMServiceEnabled : True
AntivirusEnabled : True
RealTimeProtectionEnabled : True
BehaviorMonitorEnabled : True
IoavProtectionEnabled : True
NISEnabled : True
AntispywareEnabled : True
IsTamperProtected : True
AMRunningMode : Normal
AntivirusSignatureAge : 1
AntivirusSignatureLastUpdated : 12/14/2026 8:00:00 AM
QuickScanAge : 3
";
    const SECRET: &str = "SECRETTOKEN1234567890";

    fn now() -> u64 {
        (days_from_civil(2026, 12, 15) * 86_400) as u64
    }

    #[test]
    fn defender_passive_mode_and_huge_age_no_panic() {
        assert_eq!(
            check_from_defender_status_at(DEFENDER_GOOD, now()).status,
            Status::Protected
        );
        // Passive: another AV is primary, unverified here.
        let passive = DEFENDER_GOOD.replace("AMRunningMode : Normal", "AMRunningMode : Passive");
        let c = check_from_defender_status_at(&passive, now());
        assert_eq!(c.status, Status::Attention, "{}", c.detail);
        assert!(c.detail.contains("Passive"), "{}", c.detail);
        // Missing/unrecognized mode is Unknown, never Protected,
        // and the unrecognized value is not echoed.
        for text in [
            DEFENDER_GOOD.replace("AMRunningMode : Normal\n", ""),
            DEFENDER_GOOD.replace("Normal", SECRET),
        ] {
            let c = check_from_defender_status_at(&text, now());
            assert_eq!(c.status, Status::Unknown, "{}", c.detail);
            assert!(!format!("{c:?}").contains(SECRET), "{c:?}");
        }
        // Age above u32::MAX is malformed, not an i64-overflow
        // panic in the freshness cross-check (debug builds).
        for age in ["9223372036854775808", "18446744073709551615"] {
            let text = DEFENDER_GOOD.replace(
                "AntivirusSignatureAge : 1",
                &format!("AntivirusSignatureAge : {age}"),
            );
            assert_eq!(
                check_from_defender_status_at(&text, now()).status,
                Status::Attention,
                "{age}"
            );
        }
    }

    #[test]
    fn defender_unparsed_date_and_meridiem_grammar() {
        // An unparsed signature date is hostile text: it must
        // not ride into detail/evidence/Debug.
        let text = DEFENDER_GOOD.replace("12/14/2026 8:00:00 AM", SECRET);
        let c = check_from_defender_status_at(&text, now());
        assert_eq!(c.status, Status::Attention, "{}", c.detail);
        assert!(!format!("{c:?}").contains(SECRET), "{c:?}");
        assert!(defender_updated_epoch_days("12/14/2026 8:00:00 AM").is_some());
        assert!(defender_updated_epoch_days("12/14/2026 8:00:00").is_some());
        for bad in [
            "12/14/2026 13:00:00 PM",
            "12/14/2026 00:00:00 AM",
            "12/14/2026 8:00:00MMMM",
            "12/14/2026 8:00:00AM",
            "12/14/2026 8:00:00 AM UTC",
        ] {
            assert!(defender_updated_epoch_days(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn hostile_names_not_echoed_netsh_bitlocker() {
        let netsh = format!(
            "{SECRET} Profile Settings:\nState OFF\nDomain Profile Settings:\nState ON\nPrivate Profile Settings:\nState ON\nPublic Profile Settings:\nState ON\n"
        );
        let c = check_from_netsh_profiles(&netsh);
        assert!(!format!("{c:?}").contains(SECRET), "{c:?}");
        let bitlocker = format!(
            "Volume {SECRET}:\n    Conversion Status: Fully Encrypted\n    Percentage Encrypted: 100%\n    Encryption Method: XTS-AES 256\n    Protection Status: Protection On\n"
        );
        let c = check_from_bitlocker_status(&bitlocker);
        assert_eq!(c.status, Status::Unknown, "{}", c.detail);
        assert!(!format!("{c:?}").contains(SECRET), "{c:?}");
        // A parenthesized fake id is not our placeholder either.
        let bitlocker = bitlocker.replace(SECRET, &format!("({SECRET}"));
        let c = check_from_bitlocker_status(&bitlocker);
        assert!(!format!("{c:?}").contains(SECRET), "{c:?}");
    }

    #[test]
    fn bitlocker_duplicate_partial_percentage_is_attention() {
        let text = "Volume C:\nConversion Status: Fully Encrypted\nPercentage Encrypted: 100%\nPercentage Encrypted: 42.0%\nProtection Status: Protection On\nEncryption Method: XTS-AES 256\n";
        assert_eq!(check_from_bitlocker_status(text).status, Status::Attention);
        // Space before % is not manage-bde output.
        let spaced = "Volume C:\nConversion Status: Fully Encrypted\nPercentage Encrypted: 100 %\nProtection Status: Protection On\nEncryption Method: XTS-AES 256\n";
        assert_eq!(check_from_bitlocker_status(spaced).status, Status::Unknown);
    }

    #[test]
    fn hotfix_datetime_and_ms_grammar() {
        assert!(latest_hotfix_epoch(r#"{"InstalledOn":"2026-12-01T00:00:00"}"#).is_some());
        assert!(
            latest_hotfix_epoch(r#"{"InstalledOn":"2026-12-01T00:00:00.1234567+00:00"}"#).is_some()
        );
        for text in [
            r#"{"InstalledOn":"2026-12-01T99:99:99"}"#,
            r#"{"InstalledOn":"2026-12-01T1abc"}"#,
            r#"{"InstalledOn":"2026-12-01T00:00:00.abc"}"#,
            r#"{"InstalledOn":"2026-12-01T00:00:00+99:99"}"#,
            r#"{"InstalledOn":"\/Date(01797206400000)\/"}"#,
            r#"{"InstalledOn":"\/Date(1797206400000)\/junk"}"#,
        ] {
            assert!(latest_hotfix_epoch(text).is_none(), "{text}");
        }
        // Absurd clock must not wrap into a future verdict.
        assert_eq!(
            check_from_hotfix(r#"[{"InstalledOn":"2026-12-01"}]"#, u64::MAX).status,
            Status::Attention
        );
        assert_eq!(
            check_from_softwareupdate_history("Update 1.0 12/01/2026", u64::MAX).status,
            Status::Attention
        );
    }

    #[test]
    fn mac_duplicate_or_contradictory_headlines_unknown() {
        assert_eq!(
            check_from_fdesetup("FileVault is On.\nFileVault is On.").status,
            Status::Unknown
        );
        assert_eq!(
            check_from_spctl("assessments enabled\nassessments enabled").status,
            Status::Unknown
        );
        assert_eq!(
            check_from_csrutil(
                "System Integrity Protection status: enabled.\nSystem Integrity Protection status: disabled (custom configuration)."
            )
            .status,
            Status::Unknown
        );
        // Feature value starting with disabled (comma form)
        // caps an enabled headline at Attention.
        assert_eq!(
            check_from_csrutil(
                "System Integrity Protection status: enabled.\nKext Signing: disabled, by policy"
            )
            .status,
            Status::Attention
        );
    }

    #[test]
    fn softwareupdate_requires_version_column() {
        assert_eq!(
            check_from_softwareupdate_history("Warranty expires on 12/14/2026", now()).status,
            Status::Unknown
        );
        assert_eq!(
            check_from_softwareupdate_history("macOS Update 14.7.1 12/14/2026", now()).status,
            Status::Attention
        );
        // Slash-flood token: no panic, no date.
        let flood = format!("Update 1.0 {}", "/".repeat(100_000));
        assert_eq!(
            check_from_softwareupdate_history(&flood, now()).status,
            Status::Unknown
        );
    }

    #[test]
    fn system_root_aliasing_rejected() {
        assert_eq!(
            validated_system_root(Some(r"C:\Windows")).as_deref(),
            Some(r"C:\Windows")
        );
        for bad in [
            r"C:\Windows:evil",
            r"C:\Windows.",
            r"C:\ Windows",
            r"C:\Windows \System32",
            r"C:\CON",
            r"C:\Windows\NUL.txt",
            r"C:\Win<dows",
            r"C:\Windows|evil",
        ] {
            assert!(validated_system_root(Some(bad)).is_none(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn tool_target_must_be_regular_file_not_symlink() {
        let dir =
            std::env::temp_dir().join(format!("crabby-winmac-tool-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let tool = dir.join("tool");
        std::fs::write(&tool, b"fixture").expect("fixture tool");
        assert!(tool_is_regular_file(&tool));
        let link = dir.join("link");
        std::os::unix::fs::symlink(&tool, &link).expect("symlink");
        assert!(!tool_is_regular_file(&link));
        assert!(!tool_is_regular_file(&dir));
        assert!(!tool_is_regular_file(&dir.join("missing")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
