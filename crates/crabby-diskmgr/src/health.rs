//! Drive-health log parsers and partition-layout analysis.
//!
//! Honesty boundary: these are pure parsers over bytes a caller
//! already obtained (an NVMe SMART/Health log page, an ATA SMART
//! attribute table, a disk image/header dump). This crate does not
//! issue privileged ioctls, so nothing here claims a live SMART
//! verdict for an attached drive; assessments say exactly which
//! logged counters drove them. GPT recovery is a plan only — no
//! function here writes to a disk.

use crate::table::{parse_partition_table, PartitionTable, TablePartition};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum HealthVerdict {
    Unknown,
    Ok,
    Warning,
    Critical,
}

impl HealthVerdict {
    pub fn label(self) -> &'static str {
        match self {
            HealthVerdict::Unknown => "Unknown",
            HealthVerdict::Ok => "OK (logged counters)",
            HealthVerdict::Warning => "Warning",
            HealthVerdict::Critical => "Critical",
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct HealthAssessment {
    pub verdict: HealthVerdict,
    pub reasons: Vec<String>,
}

// Manual Debug impls (here and below): derived Debug would print
// hand-built reasons/names/warnings/notes verbatim, leaking
// secret-shaped fields into logs. Field names/order match the
// derives; only string fields are redacted, nested manual
// Debugs compose.
impl std::fmt::Debug for HealthAssessment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HealthAssessment")
            .field("verdict", &self.verdict)
            .field("reasons", &crate::debug_redacted_list(&self.reasons))
            .finish()
    }
}

fn assess(reasons: Vec<(HealthVerdict, String)>, ok_reason: &str) -> HealthAssessment {
    let verdict = reasons
        .iter()
        .map(|(v, _)| *v)
        .max()
        .unwrap_or(HealthVerdict::Ok);
    HealthAssessment {
        verdict,
        reasons: if reasons.is_empty() {
            vec![ok_reason.to_string()]
        } else {
            reasons.into_iter().map(|(_, r)| r).collect()
        },
    }
}

// ---------- NVMe SMART / Health Information log (512 bytes) ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvmeHealth {
    /// Critical-warning bitfield (byte 0).
    pub critical_warning: u8,
    pub temperature_c: Option<i32>,
    pub available_spare_pct: u8,
    pub available_spare_threshold_pct: u8,
    pub percentage_used: u8,
    /// Data units are 1000 x 512 bytes per the NVMe spec.
    pub data_units_read: u128,
    pub data_units_written: u128,
    pub host_read_commands: u128,
    pub host_write_commands: u128,
    pub controller_busy_minutes: u128,
    pub power_cycles: u128,
    pub power_on_hours: u128,
    pub unsafe_shutdowns: u128,
    pub media_errors: u128,
    pub error_log_entries: u128,
    /// Endurance Group Critical Warning Summary (byte 6).
    pub endurance_group_warning: u8,
    /// Nonzero reserved bytes (7..32, 232..512): corrupt/newer
    /// log. Bytes 216..232 are thermal-management transition
    /// counters/times, not reserved.
    pub reserved_nonzero: bool,
    /// Thermal-management transitions (bytes 216..232): the log
    /// carries two levels, each a transition count and a total
    /// time in seconds (TMT1: 216/220, TMT2: 224/228). Nonzero
    /// means the controller throttled itself. The aggregate
    /// fields sum both levels (saturating).
    pub thermal_transition_count: u32,
    pub thermal_transition_seconds: u32,
    pub thermal_temp1_transition_count: u32,
    pub thermal_temp1_total_seconds: u32,
    pub thermal_temp2_transition_count: u32,
    pub thermal_temp2_total_seconds: u32,
    pub warning_temp_minutes: u32,
    pub critical_temp_minutes: u32,
    pub sensors_c: Vec<Option<i32>>,
}

fn u128_le(b: &[u8]) -> u128 {
    let mut v = 0u128;
    for (i, byte) in b.iter().take(16).enumerate() {
        v |= (*byte as u128) << (8 * i);
    }
    v
}

fn kelvin_to_c(k: u16) -> Option<i32> {
    // 0 means "not reported" for composite/sensor temperatures.
    (k != 0).then(|| k as i32 - 273)
}

pub fn parse_nvme_health_log(data: &[u8]) -> Result<NvmeHealth, String> {
    if data.len() != 512 {
        return Err(format!(
            "NVMe health log needs exactly 512 bytes, got {}",
            data.len()
        ));
    }
    let d = &data[..512];
    let u16le = |off: usize| u16::from_le_bytes([d[off], d[off + 1]]);
    let u32le = |off: usize| u32::from_le_bytes(d[off..off + 4].try_into().unwrap());
    Ok(NvmeHealth {
        critical_warning: d[0],
        temperature_c: kelvin_to_c(u16le(1)),
        available_spare_pct: d[3],
        available_spare_threshold_pct: d[4],
        percentage_used: d[5],
        data_units_read: u128_le(&d[32..48]),
        data_units_written: u128_le(&d[48..64]),
        host_read_commands: u128_le(&d[64..80]),
        host_write_commands: u128_le(&d[80..96]),
        controller_busy_minutes: u128_le(&d[96..112]),
        power_cycles: u128_le(&d[112..128]),
        power_on_hours: u128_le(&d[128..144]),
        unsafe_shutdowns: u128_le(&d[144..160]),
        media_errors: u128_le(&d[160..176]),
        error_log_entries: u128_le(&d[176..192]),
        endurance_group_warning: d[6],
        reserved_nonzero: d[7..32].iter().chain(&d[232..512]).any(|b| *b != 0),
        // 216/220 = TMT1 count/total-seconds, 224/228 = TMT2.
        // (224 is the TMT2 *count*, not a duration.)
        thermal_transition_count: u32le(216).saturating_add(u32le(224)),
        thermal_transition_seconds: u32le(220).saturating_add(u32le(228)),
        thermal_temp1_transition_count: u32le(216),
        thermal_temp1_total_seconds: u32le(220),
        thermal_temp2_transition_count: u32le(224),
        thermal_temp2_total_seconds: u32le(228),
        warning_temp_minutes: u32le(192),
        critical_temp_minutes: u32le(196),
        sensors_c: (0..8).map(|i| kelvin_to_c(u16le(200 + i * 2))).collect(),
    })
}

impl NvmeHealth {
    pub fn bytes_read(&self) -> u128 {
        self.data_units_read.saturating_mul(512_000)
    }
    pub fn bytes_written(&self) -> u128 {
        self.data_units_written.saturating_mul(512_000)
    }
    pub fn critical_warning_reasons(&self) -> Vec<String> {
        const BITS: [(u8, &str); 6] = [
            (0x01, "available spare below threshold"),
            (0x02, "temperature above/below threshold"),
            (0x04, "NVM subsystem reliability degraded"),
            (0x08, "media placed in read-only mode"),
            (0x10, "volatile memory backup device failed"),
            (0x20, "persistent memory region read-only/unreliable"),
        ];
        BITS.iter()
            .filter(|(bit, _)| self.critical_warning & bit != 0)
            .map(|(_, label)| label.to_string())
            .collect()
    }
    pub fn assessment(&self) -> HealthAssessment {
        let mut reasons: Vec<(HealthVerdict, String)> = Vec::new();
        if self.reserved_nonzero {
            reasons.push((
                HealthVerdict::Warning,
                "reserved NVMe health-log bytes are nonzero; log may be corrupt or from a newer spec".into(),
            ));
        }
        if self.endurance_group_warning & 0x3f != 0 {
            reasons.push((
                HealthVerdict::Critical,
                format!(
                    "endurance group critical warning summary {:#04x}",
                    self.endurance_group_warning
                ),
            ));
        }
        if self.endurance_group_warning & 0xc0 != 0 {
            // Reserved bits alone are corrupt/newer-spec evidence,
            // not a known critical condition (mirrors the
            // critical-warning reserved-bit handling below).
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "reserved endurance-group warning bits set ({:#04x}); log may be corrupt or from a newer spec",
                    self.endurance_group_warning & 0xc0
                ),
            ));
        }
        if self.critical_warning & 0xc0 != 0 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "reserved critical-warning bits set ({:#04x}); log may be corrupt or from a newer spec",
                    self.critical_warning & 0xc0
                ),
            ));
        }
        if self.available_spare_pct > 100 || self.available_spare_threshold_pct > 100 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "implausible spare values ({}% / threshold {}%); log may be corrupt",
                    self.available_spare_pct, self.available_spare_threshold_pct
                ),
            ));
        }
        for r in self.critical_warning_reasons() {
            reasons.push((HealthVerdict::Critical, format!("critical warning: {r}")));
        }
        if self.available_spare_threshold_pct == 0 {
            reasons.push((
                HealthVerdict::Warning,
                "available-spare threshold is 0; log may be fabricated or uninitialised".into(),
            ));
        }
        // Implausible spare values are corrupt evidence: they must
        // not mint a precise Critical (or a clean pass) below.
        let spare_plausible =
            self.available_spare_pct <= 100 && self.available_spare_threshold_pct <= 100;
        if spare_plausible && self.available_spare_pct <= self.available_spare_threshold_pct {
            reasons.push((
                HealthVerdict::Critical,
                format!(
                    "available spare {}% at/below threshold {}%",
                    self.available_spare_pct, self.available_spare_threshold_pct
                ),
            ));
        } else if spare_plausible
            && self.available_spare_pct <= self.available_spare_threshold_pct.saturating_add(10)
        {
            reasons.push((
                HealthVerdict::Warning,
                format!("available spare down to {}%", self.available_spare_pct),
            ));
        }
        if self.percentage_used >= 100 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "percentage used {}% (rated endurance consumed; not itself a failure)",
                    self.percentage_used
                ),
            ));
        } else if self.percentage_used >= 90 {
            reasons.push((
                HealthVerdict::Warning,
                format!("percentage used {}%", self.percentage_used),
            ));
        }
        if self.media_errors > 0 {
            reasons.push((
                HealthVerdict::Warning,
                format!("{} media/data-integrity errors logged", self.media_errors),
            ));
        }
        if self.error_log_entries > 0 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "{} error-log entries recorded; the drive has logged errors even if no media errors are counted",
                    self.error_log_entries
                ),
            ));
        }
        if self.thermal_transition_count > 0 || self.thermal_transition_seconds > 0 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "thermal management throttled the controller ({} transitions, {}s total)",
                    self.thermal_transition_count, self.thermal_transition_seconds
                ),
            ));
        }
        // A throttling duration with no transition that could have
        // started it, or durations exceeding powered time, are
        // corrupt counters rather than a thermal history.
        if (self.thermal_temp1_total_seconds > 0 && self.thermal_temp1_transition_count == 0)
            || (self.thermal_temp2_total_seconds > 0 && self.thermal_temp2_transition_count == 0)
        {
            reasons.push((
                HealthVerdict::Warning,
                "thermal-management time recorded with no transition count; log may be corrupt"
                    .into(),
            ));
        }
        if (self.thermal_transition_seconds as u128) > self.power_on_hours.saturating_mul(3600)
            || (self.warning_temp_minutes as u128) > self.power_on_hours.saturating_mul(60)
            || (self.critical_temp_minutes as u128) > self.power_on_hours.saturating_mul(60)
        {
            reasons.push((
                HealthVerdict::Warning,
                "temperature-exposure time exceeds power-on time; log may be corrupt".into(),
            ));
        }
        // Data transferred with no host command that could have
        // moved it is likewise impossible evidence.
        if (self.data_units_read > 0 && self.host_read_commands == 0)
            || (self.data_units_written > 0 && self.host_write_commands == 0)
        {
            reasons.push((
                HealthVerdict::Warning,
                "data units transferred with no host commands recorded; log may be corrupt".into(),
            ));
        }
        // Cross-field plausibility: unsafe shutdowns cannot
        // exceed power cycles, busy time cannot exceed powered
        // time. Impossible counters are corrupt evidence, not Ok.
        if self.unsafe_shutdowns > self.power_cycles {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "unsafe shutdowns ({}) exceed power cycles ({}); log may be corrupt",
                    self.unsafe_shutdowns, self.power_cycles
                ),
            ));
        }
        if self.controller_busy_minutes > self.power_on_hours.saturating_mul(60) {
            reasons.push((
                HealthVerdict::Warning,
                "controller busy time exceeds power-on time; log may be corrupt".into(),
            ));
        }
        if self.warning_temp_minutes > 0 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "{} minutes above warning temperature threshold",
                    self.warning_temp_minutes
                ),
            ));
        }
        // No temperature reported anywhere (composite and every
        // sensor zero) is missing evidence, not a cool drive.
        if self.temperature_c.is_none() && self.sensors_c.iter().all(|t| t.is_none()) {
            reasons.push((
                HealthVerdict::Warning,
                "no temperature reported in this log page (composite and sensors all zero); thermal state is unknown".into(),
            ));
        }
        if let Some(t) = self.temperature_c {
            if !(-40..=150).contains(&t) {
                reasons.push((
                    HealthVerdict::Warning,
                    format!("implausible composite temperature {t} C; log may be corrupt"),
                ));
            } else if t >= 80 {
                reasons.push((
                    HealthVerdict::Critical,
                    format!("composite temperature {t} C"),
                ));
            } else if t >= 70 {
                reasons.push((
                    HealthVerdict::Warning,
                    format!("composite temperature {t} C"),
                ));
            }
        }
        for (i, sensor) in self.sensors_c.iter().take(8).enumerate() {
            if let Some(t) = sensor {
                if !(-40..=150).contains(t) {
                    reasons.push((
                        HealthVerdict::Warning,
                        format!("implausible sensor {} temperature {t} C", i + 1),
                    ));
                } else if *t >= 80 {
                    reasons.push((
                        HealthVerdict::Critical,
                        format!("sensor {} temperature {t} C", i + 1),
                    ));
                } else if *t >= 70 {
                    reasons.push((
                        HealthVerdict::Warning,
                        format!("sensor {} temperature {t} C", i + 1),
                    ));
                }
            }
        }
        if self.critical_temp_minutes > 0 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "{} minutes above critical temperature threshold",
                    self.critical_temp_minutes
                ),
            ));
        }
        // Cross-field plausibility the counters above do not
        // cover: powered time with no power cycle, a power-on
        // span beyond any service life, every shutdown unsafe,
        // and per-command transfer sizes no controller issues.
        if self.power_on_hours > 0 && self.power_cycles == 0 {
            reasons.push((
                HealthVerdict::Warning,
                "power-on hours recorded with no power cycles; log may be corrupt".into(),
            ));
        }
        if self.power_on_hours > 2_000_000 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "implausible power-on hours ({}); log may be corrupt",
                    self.power_on_hours
                ),
            ));
        }
        if self.power_cycles > 0 && self.unsafe_shutdowns == self.power_cycles {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "every recorded shutdown was unsafe ({} of {} power cycles)",
                    self.unsafe_shutdowns, self.power_cycles
                ),
            ));
        }
        // One host command cannot move ~512 GiB (1M data units);
        // a larger average is corrupt counters, not throughput.
        if self.data_units_read > self.host_read_commands.saturating_mul(1_000_000)
            || self.data_units_written > self.host_write_commands.saturating_mul(1_000_000)
        {
            reasons.push((
                HealthVerdict::Warning,
                "data units per host command are implausible; log may be corrupt".into(),
            ));
        }
        if self.sensors_c.len() > 8 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "health log carries {} temperature sensors; the log page defines 8, extras not assessed",
                    self.sensors_c.len()
                ),
            ));
        }
        assess(
            reasons,
            "no critical-warning bits, spare and endurance within thresholds in this log page",
        )
    }
}

// ---------- ATA SMART attribute table (512 bytes) ----------

#[derive(Clone, PartialEq, Eq)]
pub struct SmartAttribute {
    pub id: u8,
    pub name: &'static str,
    pub pre_failure: bool,
    pub online: bool,
    pub value: u8,
    pub worst: u8,
    pub threshold: Option<u8>,
    pub raw: u64,
}
impl std::fmt::Debug for SmartAttribute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmartAttribute")
            .field("id", &self.id)
            .field("name", &crate::debug_redacted(self.name))
            .field("pre_failure", &self.pre_failure)
            .field("online", &self.online)
            .field("value", &self.value)
            .field("worst", &self.worst)
            .field("threshold", &self.threshold)
            .field("raw", &self.raw)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct AtaSmart {
    pub attributes: Vec<SmartAttribute>,
    pub checksum_ok: bool,
    pub revision: u16,
    /// Self-test execution status byte (offset 363): high nibble
    /// is the last self-test result (0 ok/never, 1 aborted,
    /// 2 interrupted, 3 fatal, 4 unknown failure, 5 electrical,
    /// 6 servo, 7 read, 8 handling damage, 15 in progress).
    pub self_test_status: u8,
    /// Offline data-collection status (byte 362).
    pub offline_status: u8,
    /// Structural problems (duplicate ids, bad threshold table)
    /// that keep the assessment from ever reading as a clean OK.
    pub warnings: Vec<String>,
}
impl std::fmt::Debug for AtaSmart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtaSmart")
            .field("attributes", &self.attributes)
            .field("checksum_ok", &self.checksum_ok)
            .field("revision", &self.revision)
            .field("self_test_status", &self.self_test_status)
            .field("offline_status", &self.offline_status)
            .field("warnings", &crate::debug_redacted_list(&self.warnings))
            .finish()
    }
}

pub fn smart_attribute_name(id: u8) -> &'static str {
    match id {
        1 => "Raw Read Error Rate",
        2 => "Throughput Performance",
        3 => "Spin-Up Time",
        4 => "Start/Stop Count",
        5 => "Reallocated Sectors Count",
        7 => "Seek Error Rate",
        8 => "Seek Time Performance",
        9 => "Power-On Hours",
        10 => "Spin Retry Count",
        11 => "Calibration Retry Count",
        12 => "Power Cycle Count",
        13 => "Soft Read Error Rate",
        170 => "Available Reserved Space",
        171 => "SSD Program Fail Count",
        172 => "SSD Erase Fail Count",
        173 => "SSD Wear Leveling Count",
        174 => "Unexpected Power Loss Count",
        177 => "Wear Range Delta",
        179 => "Used Reserved Block Count",
        180 => "Unused Reserved Block Count",
        181 => "Program Fail Count",
        182 => "Erase Fail Count",
        183 => "Runtime Bad Block",
        184 => "End-to-End Error",
        187 => "Reported Uncorrectable Errors",
        188 => "Command Timeout",
        189 => "High Fly Writes",
        190 => "Airflow Temperature",
        191 => "G-Sense Error Rate",
        192 => "Power-Off Retract Count",
        193 => "Load/Unload Cycle Count",
        194 => "Temperature",
        195 => "Hardware ECC Recovered",
        196 => "Reallocation Event Count",
        197 => "Current Pending Sector Count",
        198 => "Offline Uncorrectable",
        199 => "UDMA CRC Error Count",
        200 => "Multi-Zone Error Rate",
        201 => "Soft Read Error Rate",
        202 => "Data Address Mark Errors",
        220 => "Disk Shift",
        222 => "Loaded Hours",
        223 => "Load/Unload Retry Count",
        224 => "Load Friction",
        225 => "Load/Unload Cycle Count",
        226 => "Load-In Time",
        227 => "Torque Amplification Count",
        228 => "Power-Off Retract Cycle",
        230 => "Head Amplitude",
        231 => "SSD Life Left",
        232 => "Endurance Remaining",
        233 => "Media Wearout Indicator",
        234 => "Average Erase Count",
        235 => "Good Block Count",
        240 => "Head Flying Hours",
        241 => "Total LBAs Written",
        242 => "Total LBAs Read",
        243 => "Total LBAs Written Expanded",
        244 => "Total LBAs Read Expanded",
        245 => "Remaining Rated Write Endurance",
        246 => "Cumulative Host Sectors Written",
        247 => "Host Program Page Count",
        248 => "FTL Program Page Count",
        249 => "NAND Writes (1 GiB)",
        250 => "Read Error Retry Rate",
        251 => "Minimum Spares Remaining",
        252 => "Newly Added Bad Flash Block",
        254 => "Free Fall Sensor",
        _ => "Vendor Specific",
    }
}

/// Parse the 512-byte ATA SMART READ DATA structure, optionally with
/// the 512-byte SMART READ THRESHOLDS structure for thresholds.
/// Attribute entries are 12 bytes starting at offset 2, at most 30.
pub fn parse_ata_smart(data: &[u8], thresholds: Option<&[u8]>) -> Result<AtaSmart, String> {
    if data.len() != 512 {
        return Err(format!(
            "ATA SMART data needs exactly 512 bytes, got {}",
            data.len()
        ));
    }
    let d = &data[..512];
    let checksum_ok = d.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0;
    let mut warnings: Vec<String> = Vec::new();
    let mut threshold_by_id: std::collections::HashMap<u8, u8> = Default::default();
    if let Some(t) = thresholds {
        if t.len() != 512 {
            warnings.push(format!(
                "SMART threshold table needs exactly 512 bytes, got {}; thresholds ignored",
                t.len()
            ));
        } else if t.iter().fold(0u8, |a, b| a.wrapping_add(*b)) != 0 {
            // A corrupt threshold table must not mint a Critical
            // (or hide one): its thresholds are ignored entirely
            // and the assessment warns instead.
            warnings.push(
                "SMART threshold table checksum mismatch; thresholds ignored as corrupt".into(),
            );
        } else {
            for i in 0..30 {
                let off = 2 + i * 12;
                let e = &t[off..off + 12];
                let id = e[0];
                if id == 0 {
                    // Ghost threshold slot carrying data is not a
                    // clean table.
                    if e[1..].iter().any(|b| *b != 0) {
                        warnings.push(format!(
                            "SMART threshold slot {} has id 0 but carries data",
                            i + 1
                        ));
                    }
                    continue;
                }
                if e[2..].iter().any(|b| *b != 0) {
                    warnings.push(format!(
                        "SMART threshold for attribute {id} has nonzero reserved bytes"
                    ));
                }
                // First wins: an appended duplicate must not
                // lower a threshold and hide a failure.
                if threshold_by_id.contains_key(&id) {
                    warnings.push(format!("duplicate SMART threshold for attribute {id}"));
                } else {
                    threshold_by_id.insert(id, e[1]);
                }
            }
        }
    }
    let mut attributes = Vec::new();
    for i in 0..30 {
        let off = 2 + i * 12;
        let e = &d[off..off + 12];
        let id = e[0];
        if id == 0 {
            // Ghost entry (proof143): an empty slot carrying data
            // is not a clean table.
            if e[1..].iter().any(|b| *b != 0) {
                warnings.push(format!(
                    "SMART attribute slot {} has id 0 but carries data",
                    i + 1
                ));
            }
            continue;
        }
        if e[11] != 0 {
            warnings.push(format!("SMART attribute {id} reserved byte is nonzero"));
        }
        if e[3] == 0 || e[4] == 0 {
            warnings.push(format!(
                "SMART attribute {id} normalized value/worst is 0 ({} / {}); not a healthy reading",
                e[3], e[4]
            ));
        }
        if e[3] >= 254 || e[4] >= 254 {
            warnings.push(format!(
                "SMART attribute {id} normalized value/worst is reserved ({} / {})",
                e[3], e[4]
            ));
        }
        if e[4] > e[3] {
            warnings.push(format!(
                "SMART attribute {id} worst {} exceeds current value {}; worst is the historical low",
                e[4], e[3]
            ));
        }
        let flags = u16::from_le_bytes([e[1], e[2]]);
        if flags & !0x003f != 0 {
            warnings.push(format!(
                "SMART attribute {id} has reserved flag bits set ({flags:#06x})"
            ));
        }
        let mut raw = 0u64;
        for (j, byte) in e[5..11].iter().enumerate() {
            raw |= (*byte as u64) << (8 * j);
        }
        attributes.push(SmartAttribute {
            id,
            name: smart_attribute_name(id),
            pre_failure: flags & 0x0001 != 0,
            online: flags & 0x0002 != 0,
            value: e[3],
            worst: e[4],
            threshold: threshold_by_id.get(&id).copied(),
            raw,
        });
    }
    {
        let mut seen: Vec<u8> = Vec::new();
        for a in &attributes {
            if seen.contains(&a.id) {
                warnings.push(format!("duplicate SMART attribute id {}", a.id));
            } else {
                seen.push(a.id);
            }
        }
    }
    if u16::from_le_bytes([d[0], d[1]]) == 0 {
        warnings.push("SMART data revision is 0; table may be fabricated".into());
    }
    Ok(AtaSmart {
        attributes,
        checksum_ok,
        revision: u16::from_le_bytes([d[0], d[1]]),
        self_test_status: d[363],
        offline_status: d[362],
        warnings,
    })
}

/// Warnings and attribute names are hand-buildable strings;
/// formatting them into assessment reasons verbatim would leak
/// secret-shaped or control/format-bearing text. Sanitise a
/// scan window, redact it, then cap (equivalent to
/// `sanitize_untrusted(&redact_display_text(s, 512), 512)`, but
/// sanitising first also rejoins a format-spliced secret key
/// before redaction instead of after it). Innocent parser
/// reasons and attribute names survive unchanged.
fn clean_reason_text(s: &str) -> String {
    crate::clean_stored_text(s, 512)
}

impl AtaSmart {
    pub fn attribute(&self, id: u8) -> Option<&SmartAttribute> {
        self.attributes.iter().find(|a| a.id == id)
    }
    pub fn assessment(&self) -> HealthAssessment {
        if self.attributes.is_empty() {
            let mut reasons =
                vec!["no SMART attributes in this table; health is unknown, not OK".to_string()];
            // Bounded assembly in every arm (Remy #2523):
            // the empty-attributes arm must not bypass the
            // warning cap below.
            reasons.extend(self.warnings.iter().take(64).map(|w| clean_reason_text(w)));
            if self.warnings.len() > 64 {
                reasons.push(format!(
                    "{} further SMART structural warnings not listed",
                    self.warnings.len() - 64
                ));
            }
            return HealthAssessment {
                verdict: HealthVerdict::Unknown,
                reasons,
            };
        }
        let mut reasons: Vec<(HealthVerdict, String)> = Vec::new();
        // A hand-built table can carry unbounded warnings /
        // attributes (the parser caps both); assessment output
        // must stay bounded and say so rather than flood.
        for w in self.warnings.iter().take(64) {
            reasons.push((HealthVerdict::Warning, clean_reason_text(w)));
        }
        if self.warnings.len() > 64 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "{} further SMART structural warnings not listed",
                    self.warnings.len() - 64
                ),
            ));
        }
        if self.attributes.len() > 30 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "SMART table carries {} attributes; the structure defines at most 30, extras not assessed",
                    self.attributes.len()
                ),
            ));
        }
        if !self.checksum_ok {
            reasons.push((
                HealthVerdict::Warning,
                "SMART data checksum mismatch; table may be corrupt or truncated".into(),
            ));
        }
        // A failed self-test is direct evidence even when every
        // attribute looks clean; ignoring the status tail minted
        // OK for drives that failed their own diagnostics.
        // Offline collection aborted/fatal (0x04/0x05/0x06-ish
        // low nibble) and in-progress self-test are incomplete
        // evidence, not clean completion.
        match self.offline_status & 0x0f {
            0 | 2 => {}
            3 => reasons.push((
                HealthVerdict::Warning,
                "SMART offline data collection is in progress; diagnostics incomplete".into(),
            )),
            _ => reasons.push((
                HealthVerdict::Warning,
                format!(
                    "SMART offline data collection did not complete cleanly (status {:#04x})",
                    self.offline_status
                ),
            )),
        }
        if self.self_test_status >> 4 != 15 && self.self_test_status & 0x0f != 0 {
            reasons.push((
                HealthVerdict::Warning,
                format!(
                    "SMART self-test percent-remaining is nonzero with no test in progress (status {:#04x}); table may be corrupt",
                    self.self_test_status
                ),
            ));
        }
        match self.self_test_status >> 4 {
            0 => {}
            15 => reasons.push((
                HealthVerdict::Warning,
                "SMART self-test in progress; diagnostics incomplete, not a clean pass".into(),
            )),
            1..=3 => reasons.push((
                HealthVerdict::Warning,
                format!(
                    "last SMART self-test did not complete cleanly (status {:#04x})",
                    self.self_test_status
                ),
            )),
            4..=8 => reasons.push((
                HealthVerdict::Critical,
                format!(
                    "last SMART self-test failed (status {:#04x}: {})",
                    self.self_test_status,
                    match self.self_test_status >> 4 {
                        5 => "electrical failure",
                        6 => "servo failure",
                        7 => "read failure",
                        8 => "handling damage",
                        _ => "unknown failure",
                    }
                ),
            )),
            _ => reasons.push((
                HealthVerdict::Warning,
                format!(
                    "reserved SMART self-test status {:#04x}; table may be corrupt",
                    self.self_test_status
                ),
            )),
        }
        for a in self.attributes.iter().take(30) {
            let name = clean_reason_text(a.name);
            // A pre-failure attribute with no usable threshold
            // (table absent, entry missing, threshold 0, or a
            // corrupt table whose thresholds were ignored) cannot
            // be checked against its failure line: not a clean OK.
            if (a.pre_failure || matches!(a.id, 5 | 179 | 189 | 191 | 197 | 198 | 200 | 252))
                && a.threshold.is_none_or(|t| t == 0)
            {
                reasons.push((
                    HealthVerdict::Warning,
                    format!(
                        "pre-failure attribute {} ({}) has no usable threshold; it cannot be checked against its failure threshold",
                        a.id, name
                    ),
                ));
            }
            if let Some(t) = a.threshold {
                if t > 0 && a.value > t && a.worst <= t {
                    reasons.push((
                        HealthVerdict::Warning,
                        format!(
                            "attribute {} ({}) worst {} previously crossed threshold {} (now {})",
                            a.id, name, a.worst, t, a.value
                        ),
                    ));
                }
                if t > 0 && a.value <= t {
                    reasons.push((
                        if a.pre_failure {
                            HealthVerdict::Critical
                        } else {
                            HealthVerdict::Warning
                        },
                        format!(
                            "attribute {} ({}) value {} at/below threshold {}",
                            a.id, name, a.value, t
                        ),
                    ));
                }
            }
        }
        // Raw counters that matter regardless of normalised values.
        for (id, verdict, what) in [
            (5u8, HealthVerdict::Warning, "reallocated sectors"),
            (197, HealthVerdict::Warning, "sectors pending reallocation"),
            (198, HealthVerdict::Warning, "offline uncorrectable sectors"),
            (187, HealthVerdict::Warning, "reported uncorrectable errors"),
            (10, HealthVerdict::Warning, "spin retries"),
            (
                199,
                HealthVerdict::Warning,
                "UDMA CRC errors (often cabling)",
            ),
            (171, HealthVerdict::Warning, "SSD program failures"),
            (172, HealthVerdict::Warning, "SSD erase failures"),
            (181, HealthVerdict::Warning, "program failures"),
            (182, HealthVerdict::Warning, "erase failures"),
            (183, HealthVerdict::Warning, "runtime bad blocks"),
            (
                184,
                HealthVerdict::Critical,
                "end-to-end errors (data-path corruption detected)",
            ),
            (188, HealthVerdict::Warning, "command timeouts"),
            (196, HealthVerdict::Warning, "reallocation events"),
            (179, HealthVerdict::Warning, "used reserved blocks"),
            (189, HealthVerdict::Warning, "high fly writes"),
            (191, HealthVerdict::Warning, "G-sense errors"),
            (200, HealthVerdict::Warning, "multi-zone errors"),
            (252, HealthVerdict::Warning, "newly added bad flash blocks"),
            (202, HealthVerdict::Warning, "data address mark errors"),
            (254, HealthVerdict::Warning, "free-fall (shock) events"),
        ] {
            let raw = self
                .attributes
                .iter()
                .take(30)
                .filter(|a| a.id == id)
                .map(|a| a.raw)
                .max()
                .unwrap_or(0);
            if raw > 0 {
                reasons.push((verdict, format!("{}: raw count {}", what, raw)));
            }
        }
        // Life/spare-remaining attributes whose normalised
        // value is a remaining-life percentage: near zero is a
        // worn-out drive even when no threshold table was
        // supplied and another attribute supplied the evidence
        // for OK.
        for a in self.attributes.iter().take(30) {
            let name = clean_reason_text(a.name);
            if matches!(a.id, 170 | 180 | 231 | 232 | 233 | 245 | 251) && a.value <= 10 {
                reasons.push((
                    HealthVerdict::Warning,
                    format!(
                        "attribute {} ({}) remaining-life value is down to {}",
                        a.id, name, a.value
                    ),
                ));
            }
        }
        // 194 temperature / 190 airflow: low byte is signed
        // Celsius on many drives (0xff is -1, not 255).
        let temps: Vec<i64> = self
            .attributes
            .iter()
            .take(30)
            .filter(|a| a.id == 194 || a.id == 190)
            .map(|a| (a.raw & 0xff) as u8 as i8 as i64)
            .collect();
        if !temps.is_empty() && temps.iter().all(|t| *t == 0) {
            // A temperature attribute reporting exactly 0 is an
            // unreported sensor on most drives, not evidence of
            // a cool drive.
            reasons.push((
                HealthVerdict::Warning,
                "drive temperature attribute reports 0 C; sensor may be unreported".into(),
            ));
        }
        if let Some(temp) = temps.iter().copied().filter(|t| *t != 0).max() {
            if temp < -20 || temp > 100 {
                reasons.push((
                    HealthVerdict::Warning,
                    format!("implausible drive temperature {temp} C; sensor data may be corrupt"),
                ));
            } else if temp >= 80 {
                reasons.push((
                    HealthVerdict::Critical,
                    format!("drive temperature {temp} C"),
                ));
            } else if temp >= 60 {
                reasons.push((
                    HealthVerdict::Warning,
                    format!("drive temperature {temp} C"),
                ));
            }
        }
        // Benign-only tables (e.g. power-on hours alone) are
        // insufficient evidence for OK.
        let has_evidence = self.attributes.iter().take(30).any(|a| {
            a.pre_failure
                || matches!(
                    a.id,
                    5 | 10 | 171 | 172 | 181 | 182 | 183 | 184 | 187 | 188 | 196 | 197 | 198 | 199
                )
        });
        if !has_evidence {
            reasons.push((
                HealthVerdict::Unknown,
                "no pre-failure or defect attribute in this table; health is unknown, not OK"
                    .into(),
            ));
        }
        assess(
            reasons,
            "no attribute at/below threshold and no defect counters in this table",
        )
    }
}

// ---------- GPT backup-header assessment + layout ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GptRecovery {
    /// Primary and backup agree and both CRCs pass.
    Consistent,
    /// Primary is damaged; backup is usable. Plan only.
    UseBackup,
    /// Backup is damaged/missing; primary is usable.
    UsePrimary,
    /// Both damaged, or they disagree on disk GUID/partitions.
    ManualReview,
    /// Not a GPT disk (MBR or unrecognised).
    NotGpt,
}

#[derive(Clone, PartialEq, Eq)]
pub struct GptAssessment {
    pub recovery: GptRecovery,
    pub primary: Option<PartitionTable>,
    pub backup_header_ok: bool,
    pub backup_entries_crc_ok: Option<bool>,
    pub hybrid_mbr: bool,
    pub sector_size: usize,
    pub notes: Vec<String>,
}
impl std::fmt::Debug for GptAssessment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GptAssessment")
            .field("recovery", &self.recovery)
            .field("primary", &self.primary)
            .field("backup_header_ok", &self.backup_header_ok)
            .field("backup_entries_crc_ok", &self.backup_entries_crc_ok)
            .field("hybrid_mbr", &self.hybrid_mbr)
            .field("sector_size", &self.sector_size)
            .field("notes", &crate::debug_redacted_list(&self.notes))
            .finish()
    }
}

fn crc32(data: &[u8]) -> u32 {
    foundation::checksum::crc32(data)
}

/// Structural problems in a GPT entry array (ghost slots, zero
/// unique GUIDs, reserved attribute bits, malformed names, invalid
/// or out-of-usable ranges, overlaps, duplicate GUIDs). Used for
/// the backup array, which `parse_partition_table` never reads:
/// a backup carrying any of these is not a clean restore source.
fn gpt_entry_structural_problems(
    entries: &[u8],
    num: usize,
    entry_size: usize,
    first_usable: u64,
    last_usable: u64,
) -> Vec<String> {
    let mut problems = Vec::new();
    let mut ranges: Vec<(u32, u64, u64)> = Vec::new();
    // Set membership: a Vec scan per entry is quadratic at the
    // 4,096-entry shape cap.
    let mut guids: std::collections::HashSet<String> = std::collections::HashSet::new();
    for i in 0..num {
        if entry_size > 128 {
            if let Some(tail) = entries.get(i * entry_size + 128..(i + 1) * entry_size) {
                if tail.iter().any(|&b| b != 0) {
                    problems.push(format!(
                        "GPT entry {} reserved tail bytes are nonzero",
                        i + 1
                    ));
                }
            }
        }
        let Some(e) = entries.get(i * entry_size..i * entry_size + 128) else {
            problems.push(format!("GPT entry {} is truncated", i + 1));
            break;
        };
        if e[0..16].iter().all(|&b| b == 0) {
            if e[16..128].iter().any(|&b| b != 0) {
                problems.push(format!(
                    "GPT entry {} has unused type GUID but carries data (ghost slot)",
                    i + 1
                ));
            }
            continue;
        }
        if e[16..32].iter().all(|&b| b == 0) {
            problems.push(format!("GPT entry {} unique GUID is all zero", i + 1));
        }
        let attrs = u64::from_le_bytes(e[48..56].try_into().unwrap());
        if attrs & !0xffff_0000_0000_0007 != 0 {
            problems.push(format!(
                "GPT entry {} has reserved attribute bits set ({attrs:#018x})",
                i + 1
            ));
        }
        let units: Vec<u16> = e[56..128]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Some(nul) = units.iter().position(|&u| u == 0) {
            if units[nul + 1..].iter().any(|&u| u != 0) {
                problems.push(format!(
                    "GPT entry {} name has data after its NUL terminator",
                    i + 1
                ));
            }
        }
        let name_units: Vec<u16> = units.iter().copied().take_while(|&u| u != 0).collect();
        if char::decode_utf16(name_units.iter().copied())
            .any(|r| r.is_ok_and(|c| c.is_control() || crate::is_format_spoof(c)))
        {
            problems.push(format!(
                "GPT entry {} name contains control/format characters",
                i + 1
            ));
        }
        if char::decode_utf16(name_units.iter().copied()).any(|r| r.is_err()) {
            problems.push(format!(
                "GPT entry {} name has unpaired UTF-16 surrogates",
                i + 1
            ));
        }
        let first_lba = u64::from_le_bytes(e[32..40].try_into().unwrap());
        let last_lba = u64::from_le_bytes(e[40..48].try_into().unwrap());
        if first_lba == 0 || last_lba < first_lba {
            problems.push(format!(
                "GPT entry {} has invalid range {first_lba}..{last_lba}",
                i + 1
            ));
        } else if first_lba < first_usable || last_lba > last_usable {
            problems.push(format!(
                "GPT entry {} range {first_lba}..{last_lba} outside usable {first_usable}..{last_usable}",
                i + 1
            ));
        }
        let guid = crate::table::guid_string(&e[16..32]);
        if guids.contains(&guid) {
            // Do not echo the full GUID into notes/logs; it is a
            // disk identifier, and the slot is enough to act on.
            problems.push(format!(
                "GPT entry {} duplicates an earlier unique GUID",
                i + 1
            ));
        } else {
            guids.insert(guid);
        }
        if last_lba >= first_lba {
            ranges.push((i as u32 + 1, first_lba, last_lba));
        }
    }
    ranges.sort_by_key(|r| r.1);
    // Track the widest span so far: adjacent-only comparison
    // misses nested overlaps (A contains B and C).
    let mut widest: Option<(u32, u64, u64)> = None;
    for r in &ranges {
        if let Some(w) = widest {
            if r.1 <= w.2 {
                problems.push(format!(
                    "GPT partitions #{} and #{} overlap ({}..{} vs {}..{})",
                    w.0, r.0, w.1, w.2, r.1, r.2
                ));
            }
        }
        if widest.is_none_or(|w| r.2 > w.2) {
            widest = Some(*r);
        }
    }
    problems
}

/// What the final sector says about a backup GPT header.
/// `PresentCorrupt` (signature present, header size/CRC does not
/// verify) and `Unknown` (the final sector cannot even be
/// located) must never be reported as "no backup GPT": a corrupt
/// backup is still evidence of a GPT layout, and an unlocatable
/// one is unverified, not absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BackupHeaderProbe {
    Absent,
    PresentCrcValid,
    PresentCorrupt,
    Unknown,
}

/// Backup-header probe for images whose primary header is
/// unreadable or is a plain MBR. A protective-MBR disk with a
/// destroyed primary header still has a backup; reporting it as
/// "not GPT" would hide the only recovery source.
fn backup_header_probe(image: &[u8], sector_size: usize) -> BackupHeaderProbe {
    if image.len() % sector_size != 0 || image.len() < sector_size * 2 {
        return BackupHeaderProbe::Unknown;
    }
    let off = image.len() - sector_size;
    if &image[off..off + 8] != b"EFI PART" {
        return BackupHeaderProbe::Absent;
    }
    let header_size = u32::from_le_bytes(image[off + 12..off + 16].try_into().unwrap()) as usize;
    if !(92..=sector_size).contains(&header_size) {
        return BackupHeaderProbe::PresentCorrupt;
    }
    let mut hdr = image[off..off + header_size].to_vec();
    let stored = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
    hdr[16..20].copy_from_slice(&[0; 4]);
    if crc32(&hdr) == stored {
        BackupHeaderProbe::PresentCrcValid
    } else {
        BackupHeaderProbe::PresentCorrupt
    }
}

/// `(protective, legacy)` MBR evidence from the raw first sector:
/// a 0xee entry marks a GPT disk even when its primary header is
/// unreadable, and a 0xee entry beside legacy entries is a hybrid
/// layout. `parse_partition_table` returning `None` must not be
/// read as "no GPT evidence" when this says otherwise.
fn mbr_protective_and_legacy(image: &[u8]) -> (bool, bool) {
    if image.len() < 512 || image[510] != 0x55 || image[511] != 0xaa {
        return (false, false);
    }
    let mut protective = false;
    let mut legacy = false;
    for i in 0..4 {
        match image[446 + i * 16 + 4] {
            0xee => protective = true,
            0 => {}
            _ => legacy = true,
        }
    }
    (protective, legacy)
}

/// Assess primary vs backup GPT from a full image (or a header+tail
/// concatenation is NOT accepted — offsets must be real). Works for
/// 512- and 4096-byte sectors. Never writes; `UseBackup` is a plan a
/// human confirms in a partitioning tool.
///
/// `Consistent` and `UseBackup` are gated, not just CRC-gated: the
/// trusted side must carry no structural warnings, the image must
/// be sector-aligned, the usable range must be sane, the entry
/// shape must be nonzero, the disk GUIDs must agree, the backup
/// entry array must sit in its canonical location immediately
/// before the backup header, and the primary/backup entry arrays
/// are byte-compared when both are present. A GUID mismatch with a
/// damaged primary is `ManualReview`, never `UseBackup`: the backup
/// may belong to a different disk.
pub fn assess_gpt_image(image: &[u8], sector_size: usize) -> GptAssessment {
    // Local precondition: header indexing/division below assumes
    // a real sector size and a full primary header present. A
    // caller error must yield ManualReview, never a panic.
    if !matches!(sector_size, 512 | 4096) || image.len() < sector_size + 92 {
        return GptAssessment {
            recovery: GptRecovery::ManualReview,
            primary: None,
            backup_header_ok: false,
            backup_entries_crc_ok: None,
            hybrid_mbr: false,
            sector_size,
            notes: vec![format!(
                "cannot assess GPT image: sector size {sector_size} or image length {} is implausible",
                image.len()
            )],
        };
    }
    let mut notes: Vec<String> = Vec::new();
    let primary = parse_partition_table(image, sector_size);
    let Some(table) = primary.clone() else {
        // Protective/hybrid MBR with an unreadable primary
        // header, or no signature at all: a backup header at
        // the final sector — CRC-valid or corrupt — and equally
        // a protective MBR on its own, mean this is a damaged
        // GPT disk needing manual review, never "not GPT" and
        // never "no backup exists". Only a final sector that
        // was actually located and carries no signature proves
        // the backup absent, and even then a protective MBR
        // says the primary side was GPT.
        let probe = backup_header_probe(image, sector_size);
        let (protective, legacy) = mbr_protective_and_legacy(image);
        let note = match (protective, probe) {
            (_, BackupHeaderProbe::PresentCrcValid) => {
                "primary GPT header is unreadable but a CRC-valid backup GPT header is present at the final sector; manual review before any restore"
            }
            (_, BackupHeaderProbe::PresentCorrupt) => {
                "primary GPT header is unreadable and a backup GPT header signature is present at the final sector but its header size/CRC does not verify (present but corrupt, not absent); manual review before any restore"
            }
            (true, BackupHeaderProbe::Absent) => {
                "protective MBR present but the primary GPT header is unreadable and no backup GPT header signature is at the final sector; damaged GPT disk, manual review"
            }
            (true, BackupHeaderProbe::Unknown) => {
                "protective MBR present but the primary GPT header is unreadable and the image is not sector-aligned, so a backup GPT header cannot be located or ruled out; manual review"
            }
            (false, _) => "no readable MBR/GPT signature",
        };
        if protective
            || matches!(
                probe,
                BackupHeaderProbe::PresentCrcValid | BackupHeaderProbe::PresentCorrupt
            )
        {
            return GptAssessment {
                recovery: GptRecovery::ManualReview,
                primary: None,
                backup_header_ok: probe == BackupHeaderProbe::PresentCrcValid,
                backup_entries_crc_ok: None,
                hybrid_mbr: protective && legacy,
                sector_size,
                notes: vec![note.into()],
            };
        }
        return GptAssessment {
            recovery: GptRecovery::NotGpt,
            primary: None,
            backup_header_ok: false,
            backup_entries_crc_ok: None,
            hybrid_mbr: false,
            sector_size,
            notes: vec![note.into()],
        };
    };
    if table.kind == "MBR" {
        // A backup GPT header behind a plain MBR is a
        // conflicting layout (converted/spliced disk), not a
        // clean "no backup exists" — and that holds when the
        // backup header is present but corrupt: a signature
        // with a failing header size/CRC is evidence of a GPT
        // layout, not proof that no backup exists. (A
        // protective/hybrid MBR cannot reach this branch:
        // `parse_partition_table` returns `None` for a
        // protective MBR with no readable GPT header and
        // kind "hybrid" when one is readable, both handled
        // elsewhere without claiming the backup absent.)
        return match backup_header_probe(image, sector_size) {
            BackupHeaderProbe::PresentCrcValid => GptAssessment {
                recovery: GptRecovery::ManualReview,
                primary,
                backup_header_ok: true,
                backup_entries_crc_ok: None,
                hybrid_mbr: false,
                sector_size,
                notes: vec![
                    "MBR primary table but a CRC-valid backup GPT header is present at the final sector; manual review"
                        .into(),
                ],
            },
            BackupHeaderProbe::PresentCorrupt => GptAssessment {
                recovery: GptRecovery::ManualReview,
                primary,
                backup_header_ok: false,
                backup_entries_crc_ok: None,
                hybrid_mbr: false,
                sector_size,
                notes: vec![
                    "MBR primary table but a backup GPT header signature is present at the final sector and its header size/CRC does not verify (present but corrupt, not absent); manual review"
                        .into(),
                ],
            },
            BackupHeaderProbe::Absent => GptAssessment {
                recovery: GptRecovery::NotGpt,
                primary,
                backup_header_ok: false,
                backup_entries_crc_ok: None,
                hybrid_mbr: false,
                sector_size,
                notes: vec![
                    "plain MBR table; no backup GPT header signature at the final sector".into(),
                ],
            },
            BackupHeaderProbe::Unknown => GptAssessment {
                recovery: GptRecovery::NotGpt,
                primary,
                backup_header_ok: false,
                backup_entries_crc_ok: None,
                hybrid_mbr: false,
                sector_size,
                notes: vec![
                    "plain MBR table; image is not sector-aligned, so a backup GPT header cannot be located or ruled out"
                        .into(),
                ],
            },
        };
    }
    let hybrid_mbr = table.kind == "hybrid";
    if hybrid_mbr {
        notes.push(
            "hybrid MBR: legacy entries mirror only some GPT partitions; \
             tools that edit one table can desynchronise the other"
                .into(),
        );
    }
    let primary_header_crc_ok = table.header_crc_ok == Some(true);
    let primary_entries_crc_ok = table.entries_crc_ok == Some(true);
    let primary_crc_ok = primary_header_crc_ok && primary_entries_crc_ok;
    // Structural warnings are everything except the CRC-mismatch
    // reports themselves: a CRC mismatch names the damaged side,
    // a structural warning (overlap, ghost entry, zero GUID,
    // reserved bits, ...) means the table is not clean even when
    // its CRCs were recomputed over the damage.
    let primary_structural: Vec<&String> = table
        .warnings
        .iter()
        .filter(|w| !w.contains("CRC mismatch"))
        .collect();
    for w in &primary_structural {
        notes.push(format!("primary structural warning: {w}"));
    }
    let aligned = sector_size > 0 && image.len() % sector_size == 0;
    if !aligned {
        notes.push(format!(
            "image length {} is not a multiple of the {sector_size}-byte sector size; \
             the backup location is not trusted",
            image.len()
        ));
    }

    // Primary header fields (signature was readable: the table
    // parsed as GPT/hybrid).
    let hdr_off = sector_size;
    let ph = &image[hdr_off..];
    let p_u64 = |a: usize| u64::from_le_bytes(ph[a..a + 8].try_into().unwrap());
    let p_u32 = |a: usize| u32::from_le_bytes(ph[a..a + 4].try_into().unwrap());
    let alternate_lba = p_u64(32);
    let first_usable = p_u64(40);
    let last_usable = p_u64(48);
    let primary_entries_lba = p_u64(72);
    let primary_num = p_u32(80) as usize;
    let primary_entry_size = p_u32(84) as usize;
    let primary_stored_ecrc = p_u32(88);

    let total_sectors = (image.len() / sector_size) as u64;
    let last_lba = total_sectors.saturating_sub(1);
    let mut backup_agrees = true;
    if alternate_lba != last_lba {
        backup_agrees = false;
        notes.push(format!(
            "primary alternate LBA {alternate_lba} is not the final sector {last_lba}; backup location is not trusted"
        ));
    }

    // Entry shape must be nonzero and sane on the trusted side;
    // a zero-count array CRCs trivially and proves nothing.
    let shape_sane = |num: usize, entry_size: usize| {
        num > 0 && num <= 4096 && (128..=4096).contains(&entry_size) && entry_size.is_power_of_two()
    };
    let primary_shape_ok = shape_sane(primary_num, primary_entry_size);
    if !primary_shape_ok {
        notes.push(format!(
            "primary GPT entry shape is not sane (count={primary_num} entry_size={primary_entry_size})"
        ));
    }
    let entry_sectors = |num: usize, entry_size: usize| -> u64 {
        (num as u64)
            .saturating_mul(entry_size as u64)
            .div_ceil(sector_size as u64)
    };
    // Sane usable range: inside the disk, after the primary entry
    // array, and ending before the backup entry array.
    let canonical_backup_entries_lba = if primary_shape_ok {
        last_lba.checked_sub(entry_sectors(primary_num, primary_entry_size))
    } else {
        None
    };
    let usable_sane = primary_shape_ok
        && first_usable > primary_entries_lba
        && first_usable
            >= primary_entries_lba.saturating_add(entry_sectors(primary_num, primary_entry_size))
        && first_usable <= last_usable
        && canonical_backup_entries_lba.is_some_and(|b| last_usable < b)
        && last_usable < last_lba;
    if !usable_sane {
        notes.push(format!(
            "GPT usable range {first_usable}..{last_usable} is not sane for a {total_sectors}-sector image"
        ));
    }
    let primary_entries: Option<&[u8]> = if primary_shape_ok {
        usize::try_from(primary_entries_lba)
            .ok()
            .and_then(|l| l.checked_mul(sector_size))
            .and_then(|start| {
                primary_num
                    .checked_mul(primary_entry_size)
                    .and_then(|n| image.get(start..start.checked_add(n)?))
            })
    } else {
        None
    };

    let backup_lba = last_lba;
    let backup_off = usize::try_from(backup_lba)
        .ok()
        .and_then(|l| l.checked_mul(sector_size));
    let mut backup_header_ok = false;
    let mut backup_entries_crc_ok: Option<bool> = None;
    let mut backup_disk_guid: Option<String> = None;
    let mut backup_structural_ok = false;
    let mut backup_entries: Option<&[u8]> = None;
    if let Some(off) = backup_off {
        if image.len() >= off + 92 && &image[off..off + 8] == b"EFI PART" {
            let h = &image[off..];
            let b_u64 = |a: usize| u64::from_le_bytes(h[a..a + 8].try_into().unwrap());
            let b_u32 = |a: usize| u32::from_le_bytes(h[a..a + 4].try_into().unwrap());
            let mut structural: Vec<String> = Vec::new();
            let header_size = b_u32(12) as usize;
            if (92..=sector_size).contains(&header_size) && image.len() >= off + header_size {
                let mut hdr = h[..header_size].to_vec();
                let stored = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
                hdr[16..20].copy_from_slice(&[0; 4]);
                backup_header_ok = crc32(&hdr) == stored;
                if !backup_header_ok {
                    notes.push("backup GPT header CRC mismatch".into());
                }
            } else {
                structural.push("backup GPT header size out of range".into());
            }
            if h[20..24].iter().any(|b| *b != 0) {
                structural.push("backup GPT header reserved bytes are nonzero".into());
            }
            // Bytes past the declared header size, to the end of
            // the sector, are reserved and must be zero.
            if (92..=sector_size).contains(&header_size)
                && h.get(header_size..sector_size)
                    .is_some_and(|tail| tail.iter().any(|b| *b != 0))
            {
                structural.push("backup GPT header sector tail is nonzero".into());
            }
            let revision = b_u32(8);
            if revision != 0x0001_0000 {
                structural.push(format!(
                    "backup GPT header revision {revision:#010x} is not 1.0 (0x00010000)"
                ));
            }
            if h[56..72].iter().all(|&b| b == 0) {
                structural.push("backup GPT disk GUID is all zero".into());
            }
            let entries_lba = b_u64(72);
            let num = b_u32(80) as usize;
            let entry_size = b_u32(84) as usize;
            let stored_ecrc = b_u32(88);
            backup_disk_guid = Some(crate::table::guid_string(&h[56..72]));
            // The backup must describe the same disk as the primary:
            // its own LBA, pointing back at LBA 1, same usable range,
            // same entry shape and the same entries CRC. A spliced
            // header from another disk must not read as Consistent.
            let backup_my = b_u64(24);
            let backup_alt = b_u64(32);
            if backup_my != backup_lba || backup_alt != 1 {
                backup_agrees = false;
                notes.push(format!(
                    "backup GPT header LBA fields disagree (my={backup_my} alternate={backup_alt})"
                ));
            }
            if b_u64(40) != first_usable || b_u64(48) != last_usable {
                backup_agrees = false;
                notes.push("primary and backup usable ranges differ".into());
            }
            if num != primary_num
                || entry_size != primary_entry_size
                || stored_ecrc != primary_stored_ecrc
            {
                backup_agrees = false;
                notes.push("primary and backup entry arrays differ (shape or CRC)".into());
            }
            if !shape_sane(num, entry_size) {
                structural.push(format!(
                    "backup GPT entry shape is not sane (count={num} entry_size={entry_size})"
                ));
            } else {
                // Canonical location: the backup entry array sits
                // immediately before the backup header. An array
                // elsewhere (e.g. pointing at the primary array or
                // into the usable range) is not a backup.
                let canonical = backup_lba.checked_sub(entry_sectors(num, entry_size));
                if canonical != Some(entries_lba) {
                    backup_agrees = false;
                    notes.push(format!(
                        "backup GPT entries LBA {entries_lba} is not the canonical pre-backup-header location {:?}",
                        canonical
                    ));
                }
                if let Some(start) = usize::try_from(entries_lba)
                    .ok()
                    .and_then(|l| l.checked_mul(sector_size))
                {
                    if let Some(slice) = num
                        .checked_mul(entry_size)
                        .and_then(|n| image.get(start..start.checked_add(n)?))
                    {
                        backup_entries = Some(slice);
                        let ok = crc32(slice) == stored_ecrc;
                        backup_entries_crc_ok = Some(ok);
                        if !ok {
                            notes.push("backup GPT entries CRC mismatch".into());
                        }
                        structural.extend(gpt_entry_structural_problems(
                            slice,
                            num,
                            entry_size,
                            first_usable,
                            last_usable,
                        ));
                    }
                }
            }
            for p in &structural {
                notes.push(format!("backup structural warning: {p}"));
            }
            backup_structural_ok = structural.is_empty();
        } else if aligned {
            notes.push(format!(
                "no backup GPT header signature at LBA {backup_lba} (image may be truncated)"
            ));
        } else {
            // The final sector cannot be located in an
            // unaligned image, so the backup is unverified —
            // claiming its signature absent at a computed LBA
            // would state a fact the bytes do not support.
            notes.push(
                "backup GPT header cannot be located in a sector-unaligned image; \
                 its presence is unverified, not absent"
                    .into(),
            );
        }
    }
    // Byte-compare the entry arrays when both are present. A
    // difference where both CRCs pass means the two sides describe
    // different partitions; a difference where the primary entries
    // CRC fails names the primary as the damaged side.
    let arrays_equal = match (primary_entries, backup_entries) {
        (Some(a), Some(b)) => {
            let equal = a == b;
            if !equal {
                notes.push("primary and backup GPT entry arrays differ byte-for-byte".into());
            }
            Some(equal)
        }
        _ => None,
    };
    let guid_mismatch = match (&table.disk_guid, &backup_disk_guid) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    };
    if guid_mismatch {
        notes.push("primary and backup disk GUIDs differ".into());
    }
    let primary_trusted = primary_crc_ok
        && primary_structural.is_empty()
        && aligned
        && usable_sane
        && primary_shape_ok;
    let backup_trusted = backup_header_ok
        && backup_entries_crc_ok == Some(true)
        && backup_agrees
        && backup_structural_ok
        && aligned
        && usable_sane
        && !guid_mismatch;
    let recovery = if hybrid_mbr && primary_trusted && backup_trusted {
        // Legacy hybrid entries are not cross-checked against
        // the GPT ranges here, so "Consistent" would overclaim.
        notes.push(
            "hybrid MBR legacy entries were not verified against GPT ranges; manual review".into(),
        );
        GptRecovery::ManualReview
    } else if primary_trusted && backup_trusted && arrays_equal == Some(true) {
        GptRecovery::Consistent
    } else if guid_mismatch {
        // Never restore from a backup that names a different disk.
        // With a trusted primary the backup is simply the damaged
        // side; with a damaged primary this needs a human.
        if primary_trusted {
            notes.push(
                "plan only: regenerate the backup GPT from the primary in a \
                 partitioning tool after confirming; nothing was written"
                    .into(),
            );
            GptRecovery::UsePrimary
        } else {
            GptRecovery::ManualReview
        }
    } else if !primary_crc_ok
        && backup_trusted
        && (arrays_equal == Some(true) || !primary_entries_crc_ok)
    {
        // Primary CRC damage with a structurally clean, agreeing
        // backup. If the arrays differ, the primary entries CRC
        // must be the failing check, so the damaged side is
        // identified; a header-only failure with differing arrays
        // is ambiguous about which entries are newer.
        notes.push(
            "plan only: restore primary GPT from the backup header in a \
             partitioning tool after confirming; nothing was written"
                .into(),
        );
        GptRecovery::UseBackup
    } else if primary_trusted && arrays_equal != Some(false) {
        notes.push(
            "plan only: regenerate the backup GPT from the primary in a \
             partitioning tool after confirming; nothing was written"
                .into(),
        );
        GptRecovery::UsePrimary
    } else {
        // Both damaged, structurally unclean, unaligned, or the two
        // sides disagree on partitions with both CRCs passing.
        GptRecovery::ManualReview
    };
    GptAssessment {
        recovery,
        primary,
        backup_header_ok,
        backup_entries_crc_ok,
        hybrid_mbr,
        sector_size,
        notes,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutGap {
    pub first_lba: u64,
    pub last_lba: u64,
}

impl LayoutGap {
    pub fn sectors(&self) -> u64 {
        // An inverted gap contains no sectors; saturating
        // arithmetic must not mint one.
        if self.last_lba < self.first_lba {
            0
        } else {
            (self.last_lba - self.first_lba).saturating_add(1)
        }
    }
    pub fn bytes(&self, sector_size: u64) -> u64 {
        self.sectors().saturating_mul(sector_size)
    }
}

/// Free gaps between partitions inside `[first_usable, last_usable]`,
/// plus 1 MiB-alignment warnings for partition starts. An inverted
/// partition (last < first) warns and its span is treated as
/// occupied/unknown, never reported as free space.
pub fn partition_gaps(
    partitions: &[TablePartition],
    first_usable: u64,
    last_usable: u64,
    sector_size: u64,
) -> (Vec<LayoutGap>, Vec<String>) {
    let mut warnings = Vec::new();
    if !matches!(sector_size, 512 | 4096) {
        warnings.push(format!(
            "implausible sector size {sector_size}; alignment judged at 512-byte sectors"
        ));
    }
    let align = if matches!(sector_size, 512 | 4096) {
        1024 * 1024 / sector_size
    } else {
        2048
    };
    if partitions.len() > 4096 {
        // Truncating the span list could report occupied space
        // as free; fail closed with no gaps at all.
        warnings.push(format!(
            "{} partitions exceeds the 4096-partition layout cap; no free gaps reported",
            partitions.len()
        ));
        return (Vec::new(), warnings);
    }
    // Occupied spans, normalised: an inverted partition still
    // claims the span between its endpoints as not-free.
    let mut spans: Vec<(&TablePartition, u64, u64)> = Vec::new();
    for p in partitions {
        if p.last_lba < p.first_lba {
            warnings.push(format!(
                "partition #{} range {}..{} is inverted; its span is not reported as free",
                p.index, p.first_lba, p.last_lba
            ));
            spans.push((p, p.last_lba, p.first_lba));
        } else {
            spans.push((p, p.first_lba, p.last_lba));
        }
    }
    spans.sort_by_key(|(_, first, _)| *first);
    if first_usable > last_usable {
        warnings.push(format!(
            "usable range {first_usable}..{last_usable} is inverted"
        ));
    }
    let mut widest: Option<(&TablePartition, u64, u64)> = None;
    for span in &spans {
        if let Some(w) = widest {
            if span.1 <= w.2 {
                warnings.push(format!(
                    "partitions #{} and #{} overlap ({}..{} vs {}..{})",
                    w.0.index, span.0.index, w.1, w.2, span.1, span.2
                ));
            }
        }
        if widest.is_none_or(|w| span.2 > w.2) {
            widest = Some(*span);
        }
    }
    for (p, first, last) in &spans {
        if *first < first_usable || *last > last_usable {
            warnings.push(format!(
                "partition #{} range {}..{} outside usable {first_usable}..{last_usable}",
                p.index, p.first_lba, p.last_lba
            ));
        }
        if p.first_lba % align != 0 {
            warnings.push(format!(
                "partition #{} starts at LBA {} (not 1 MiB aligned)",
                p.index, p.first_lba
            ));
        }
    }
    if first_usable > last_usable {
        return (Vec::new(), warnings);
    }
    let mut gaps = Vec::new();
    // `None` once a span reaches u64::MAX: saturating_add would
    // leave the cursor on the partition's own last sector and
    // mint it as a one-sector free gap.
    let mut cursor: Option<u64> = Some(first_usable);
    for (_, first, last) in &spans {
        let Some(cur) = cursor else { break };
        if cur > last_usable {
            break;
        }
        if *first > cur {
            gaps.push(LayoutGap {
                first_lba: cur,
                last_lba: (first - 1).min(last_usable),
            });
        }
        cursor = last.checked_add(1).map(|next| next.max(cur));
    }
    if let Some(cur) = cursor {
        if cur <= last_usable {
            gaps.push(LayoutGap {
                first_lba: cur,
                last_lba: last_usable,
            });
        }
    }
    gaps.retain(|g| g.last_lba >= g.first_lba);
    (gaps, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nvme_fixture() -> Vec<u8> {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&313u16.to_le_bytes()); // 40 C
        d[3] = 100;
        d[4] = 10;
        d[5] = 12;
        d[32..40].copy_from_slice(&1000u64.to_le_bytes());
        d[64..72].copy_from_slice(&2000u64.to_le_bytes()); // host read commands
        d[112..120].copy_from_slice(&10u64.to_le_bytes()); // power cycles
        d[128..136].copy_from_slice(&5000u64.to_le_bytes());
        d[200..202].copy_from_slice(&318u16.to_le_bytes());
        d
    }

    #[test]
    fn nvme_parse_and_assess() {
        let h = parse_nvme_health_log(&nvme_fixture()).unwrap();
        assert_eq!(h.temperature_c, Some(40));
        assert_eq!(h.bytes_read(), 512_000_000);
        assert_eq!(h.power_on_hours, 5000);
        assert_eq!(h.sensors_c[0], Some(45));
        assert_eq!(h.assessment().verdict, HealthVerdict::Ok);

        let mut bad = nvme_fixture();
        bad[0] = 0x09; // spare + read-only
        bad[3] = 5;
        bad[160..168].copy_from_slice(&3u64.to_le_bytes());
        let h = parse_nvme_health_log(&bad).unwrap();
        assert_eq!(h.assessment().verdict, HealthVerdict::Critical);
        assert!(h.critical_warning_reasons().len() == 2);
        assert!(parse_nvme_health_log(&[0u8; 100]).is_err());
    }

    fn ata_fixture() -> (Vec<u8>, Vec<u8>) {
        let mut d = vec![0u8; 512];
        let mut t = vec![0u8; 512];
        // id 5 reallocated: pre-failure+online, value 98, raw 12
        d[2] = 5;
        d[3] = 0x03;
        d[5] = 98;
        d[6] = 98;
        d[7] = 12;
        t[2] = 5;
        t[3] = 10;
        // id 194 temperature raw low byte 45
        d[14] = 194;
        d[17] = 100;
        d[19] = 45;
        let sum: u8 = d.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d[511] = 0u8.wrapping_sub(sum);
        let tsum: u8 = t.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        t[511] = 0u8.wrapping_sub(tsum);
        (d, t)
    }

    #[test]
    fn ata_parse_thresholds_and_assess() {
        let (d, t) = ata_fixture();
        let s = parse_ata_smart(&d, Some(&t)).unwrap();
        assert!(s.checksum_ok);
        assert_eq!(s.attributes.len(), 2);
        let a = s.attribute(5).unwrap();
        assert!(a.pre_failure && a.online);
        assert_eq!(a.raw, 12);
        assert_eq!(a.threshold, Some(10));
        let assessment = s.assessment();
        assert_eq!(assessment.verdict, HealthVerdict::Warning);
        assert!(assessment.reasons.iter().any(|r| r.contains("reallocated")));

        // Value at threshold on a pre-failure attribute is critical.
        let mut d2 = d.clone();
        d2[5] = 10;
        d2[511] = 0;
        let sum: u8 = d2.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d2[511] = 0u8.wrapping_sub(sum);
        let s2 = parse_ata_smart(&d2, Some(&t)).unwrap();
        assert_eq!(s2.assessment().verdict, HealthVerdict::Critical);
        assert!(parse_ata_smart(&[0u8; 10], None).is_err());
    }

    /// Build a GPT image with primary+backup at a given sector size.
    fn gpt_image(sector: usize, total_sectors: usize, hybrid: bool) -> Vec<u8> {
        let mut img = vec![0u8; sector * total_sectors];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        if hybrid {
            img[462] = 0x80;
            img[462 + 4] = 0x83;
            img[462 + 8..462 + 12].copy_from_slice(&2048u32.to_le_bytes());
            img[462 + 12..462 + 16].copy_from_slice(&4096u32.to_le_bytes());
        }
        img[510] = 0x55;
        img[511] = 0xaa;
        let entries_sectors = (128 * 128) / sector; // 128 entries x 128 B = 16 KiB
        let write_header = |img: &mut Vec<u8>, hdr_lba: usize, entries_lba: usize, alt: usize| {
            let h = hdr_lba * sector;
            img[h..h + 8].copy_from_slice(b"EFI PART");
            img[h + 8..h + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            img[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
            img[h + 24..h + 32].copy_from_slice(&(hdr_lba as u64).to_le_bytes());
            img[h + 32..h + 40].copy_from_slice(&(alt as u64).to_le_bytes());
            img[h + 40..h + 48].copy_from_slice(&((entries_sectors + 2) as u64).to_le_bytes());
            img[h + 48..h + 56]
                .copy_from_slice(&((total_sectors - entries_sectors - 2) as u64).to_le_bytes());
            img[h + 56..h + 72].copy_from_slice(&[0x11; 16]);
            img[h + 72..h + 80].copy_from_slice(&(entries_lba as u64).to_le_bytes());
            img[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
            img[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
            let e = entries_lba * sector;
            let ecrc = crc32(&img[e..e + 128 * 128]);
            img[h + 88..h + 92].copy_from_slice(&ecrc.to_le_bytes());
            let mut hdr = img[h..h + 92].to_vec();
            hdr[16..20].copy_from_slice(&[0; 4]);
            let hcrc = crc32(&hdr);
            img[h + 16..h + 20].copy_from_slice(&hcrc.to_le_bytes());
        };
        // One Linux partition in both entry arrays.
        for entries_lba in [2usize, total_sectors - 1 - entries_sectors] {
            let e = entries_lba * sector;
            img[e..e + 16].copy_from_slice(&[
                0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47,
                0x7d, 0xe4,
            ]);
            img[e + 16..e + 32].copy_from_slice(&[0x22; 16]);
            img[e + 32..e + 40].copy_from_slice(&1024u64.to_le_bytes());
            img[e + 40..e + 48].copy_from_slice(&2047u64.to_le_bytes());
        }
        write_header(&mut img, 1, 2, total_sectors - 1);
        write_header(
            &mut img,
            total_sectors - 1,
            total_sectors - 1 - entries_sectors,
            1,
        );
        img
    }

    #[test]
    fn gpt_consistent_backup_and_4k() {
        let img = gpt_image(512, 20000, false);
        let a = assess_gpt_image(&img, 512);
        assert_eq!(a.recovery, GptRecovery::Consistent, "{:?}", a.notes);
        assert!(a.backup_header_ok);
        assert_eq!(a.backup_entries_crc_ok, Some(true));
        assert!(!a.hybrid_mbr);

        let img4k = gpt_image(4096, 3000, false);
        let a = assess_gpt_image(&img4k, 4096);
        assert_eq!(a.recovery, GptRecovery::Consistent, "{:?}", a.notes);
        assert_eq!(a.primary.unwrap().partitions.len(), 1);
    }

    #[test]
    fn gpt_damaged_primary_plans_backup_restore() {
        let mut img = gpt_image(512, 20000, true);
        img[1024 + 60] ^= 0xff; // corrupt primary entries
        let a = assess_gpt_image(&img, 512);
        assert_eq!(a.recovery, GptRecovery::UseBackup);
        assert!(a.hybrid_mbr);
        assert!(a.notes.iter().any(|n| n.contains("plan only")));

        let mut img = gpt_image(512, 20000, false);
        let tail = img.len() - 512;
        img[tail + 60] ^= 0xff; // corrupt backup header body
        let a = assess_gpt_image(&img, 512);
        assert_eq!(a.recovery, GptRecovery::UsePrimary, "{:?}", a.notes);

        assert_eq!(
            assess_gpt_image(&[0u8; 4096], 512).recovery,
            GptRecovery::NotGpt
        );
    }

    #[test]
    fn gaps_and_alignment() {
        let parts = vec![
            TablePartition {
                index: 1,
                type_name: "EFI System".into(),
                raw_type: "0x83".into(),
                attributes: 0,
                first_lba: 2048,
                last_lba: 4095,
                name: "ESP".into(),
                unique_guid: None,
                bootable: false,
            },
            TablePartition {
                index: 2,
                type_name: "Linux filesystem".into(),
                raw_type: "0x83".into(),
                attributes: 0,
                first_lba: 10000,
                last_lba: 19999,
                name: String::new(),
                unique_guid: None,
                bootable: false,
            },
        ];
        let (gaps, warnings) = partition_gaps(&parts, 34, 30000, 512);
        assert_eq!(gaps.len(), 3);
        assert_eq!(gaps[1].first_lba, 4096);
        assert_eq!(gaps[1].sectors(), 5904);
        assert!(warnings.iter().any(|w| w.contains("#2")));
        assert!(!warnings.iter().any(|w| w.contains("#1")));
    }
}

#[cfg(test)]
mod proof55_tests {
    use super::*;
    fn nvme_ok() -> Vec<u8> {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&313u16.to_le_bytes());
        d[3] = 100;
        d[4] = 10;
        d[5] = 12;
        d
    }
    #[test]
    fn proof55_nvme_reserved_and_implausible_not_ok() {
        let mut d = nvme_ok();
        d[0] = 0xc0;
        assert_ne!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        let mut d = nvme_ok();
        d[3] = 200;
        assert_ne!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        let mut d = nvme_ok();
        d[1..3].copy_from_slice(&1u16.to_le_bytes());
        assert_ne!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        let mut d = nvme_ok();
        d[200..202].copy_from_slice(&400u16.to_le_bytes());
        assert_ne!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        // Trailing garbage beyond 512 must not be silently accepted as same log.
        let mut d = nvme_ok();
        d.push(0xff);
        assert!(parse_nvme_health_log(&d).is_err());
    }
    #[test]
    fn proof55_ata_duplicates_empty_and_thresholds_not_ok() {
        // Empty table, checksum trivially ok: not a healthy verdict.
        let s = parse_ata_smart(&[0u8; 512], None).unwrap();
        assert_eq!(s.assessment().verdict, HealthVerdict::Unknown);
        // Duplicate id 5: first raw 0 hides second raw 9 pre-fix.
        let mut d = vec![0u8; 512];
        d[2] = 5;
        d[5] = 100;
        d[14] = 5;
        d[17] = 100;
        d[19] = 9;
        let sum: u8 = d.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d[511] = 0u8.wrapping_sub(sum);
        let s = parse_ata_smart(&d, None).unwrap();
        assert_ne!(s.assessment().verdict, HealthVerdict::Ok);
        // Duplicate threshold: later low threshold must not hide failure.
        let mut d = vec![0u8; 512];
        d[2] = 5;
        d[3] = 1;
        d[5] = 50;
        let sum: u8 = d.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d[511] = 0u8.wrapping_sub(sum);
        let mut t = vec![0u8; 512];
        t[2] = 5;
        t[3] = 60;
        t[14] = 5;
        t[15] = 10;
        let tsum: u8 = t.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        t[511] = 0u8.wrapping_sub(tsum);
        let s = parse_ata_smart(&d, Some(&t)).unwrap();
        assert_eq!(s.assessment().verdict, HealthVerdict::Critical);
        // Short / bad-checksum threshold table must warn, not vanish.
        let s = parse_ata_smart(&d, Some(&[5u8, 60])).unwrap();
        assert_ne!(s.assessment().verdict, HealthVerdict::Ok);
        let mut t = vec![0u8; 512];
        t[2] = 5;
        t[3] = 10;
        let s = parse_ata_smart(&d, Some(&t)).unwrap();
        assert_ne!(s.assessment().verdict, HealthVerdict::Ok);
        let mut d2 = d.clone();
        d2.push(1);
        assert!(parse_ata_smart(&d2, None).is_err());
    }
    #[test]
    fn proof55_gpt_backup_must_agree_and_be_at_end() {
        // Reuse fixture builder from sibling tests via assess on a
        // mutated consistent image is covered in table tests; here
        // gaps: overlap/outside/inverted usable must warn.
        let parts = vec![
            TablePartition {
                index: 1,
                type_name: "x".into(),
                raw_type: "0x83".into(),
                attributes: 0,
                first_lba: 2048,
                last_lba: 8191,
                name: String::new(),
                unique_guid: None,
                bootable: false,
            },
            TablePartition {
                index: 2,
                type_name: "x".into(),
                raw_type: "0x83".into(),
                attributes: 0,
                first_lba: 4096,
                last_lba: 99999,
                name: String::new(),
                unique_guid: None,
                bootable: false,
            },
        ];
        let (_g, w) = partition_gaps(&parts, 34, 30000, 512);
        assert!(w.iter().any(|x| x.contains("overlap")), "{w:?}");
        assert!(w.iter().any(|x| x.contains("outside")), "{w:?}");
        let (_g, w) = partition_gaps(&parts, 30000, 34, 512);
        assert!(w.iter().any(|x| x.contains("usable")), "{w:?}");
    }
}

#[cfg(test)]
mod proof143_tests {
    use super::*;
    #[test]
    fn proof143_nvme_reserved_and_ata_ghost_entries_not_ok() {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&313u16.to_le_bytes());
        d[3] = 100;
        d[4] = 10;
        d[5] = 12;
        assert_eq!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        for off in [7usize, 31, 232, 511] {
            let mut bad = d.clone();
            bad[off] = 1;
            let h = parse_nvme_health_log(&bad).unwrap();
            assert_ne!(
                h.assessment().verdict,
                HealthVerdict::Ok,
                "reserved byte {off}"
            );
            assert!(
                h.assessment()
                    .reasons
                    .iter()
                    .any(|r| r.contains("reserved")),
                "{off}: {:?}",
                h.assessment().reasons
            );
        }
        // ATA: one good attribute plus ghost/reserved junk must warn.
        let mk = |mutate: &dyn Fn(&mut Vec<u8>)| {
            let mut a = vec![0u8; 512];
            a[0] = 0x10; // nonzero SMART revision
            a[2] = 9;
            a[3] = 0x02; // online, old-age (not pre-failure)
            a[5] = 100;
            a[6] = 100;
            a[7] = 0xe8;
            a[8] = 3;
            mutate(&mut a);
            a[511] = 0;
            let s: u8 = a.iter().fold(0u8, |x, b| x.wrapping_add(*b));
            a[511] = 0u8.wrapping_sub(s);
            a
        };
        assert_eq!(
            parse_ata_smart(&mk(&|_| {}), None)
                .unwrap()
                .assessment()
                .verdict,
            // Benign-only attribute table: insufficient evidence.
            HealthVerdict::Unknown
        );
        for bad in [
            mk(&|a| a[14 + 5] = 7), // id-0 entry with data
            mk(&|a| a[2 + 11] = 1), // reserved entry byte
            mk(&|a| a[5] = 0),      // normalized value 0
            mk(&|a| a[6] = 0),
        ] {
            // worst 0
            let s = parse_ata_smart(&bad, None).unwrap();
            assert_ne!(
                s.assessment().verdict,
                HealthVerdict::Ok,
                "{:?}",
                s.assessment()
            );
        }
    }
}

#[cfg(test)]
mod audit_disk3_tests {
    use super::*;

    fn nvme_base() -> Vec<u8> {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&313u16.to_le_bytes()); // 40 C
        d[3] = 100;
        d[4] = 10;
        d[5] = 12;
        d
    }

    #[test]
    fn nvme_warning_temp_error_log_and_no_temperature_not_ok() {
        assert_eq!(
            parse_nvme_health_log(&nvme_base())
                .unwrap()
                .assessment()
                .verdict,
            HealthVerdict::Ok
        );
        let mut d = nvme_base();
        d[192..196].copy_from_slice(&7u32.to_le_bytes()); // warning temp minutes
        assert_eq!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Warning
        );
        let mut d = nvme_base();
        d[176..184].copy_from_slice(&3u64.to_le_bytes()); // error log entries
        assert_eq!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Warning
        );
        // All temperatures zero: unknown, not OK.
        let mut d = nvme_base();
        d[1..3].copy_from_slice(&0u16.to_le_bytes());
        let a = parse_nvme_health_log(&d).unwrap().assessment();
        assert_eq!(a.verdict, HealthVerdict::Warning);
        assert!(a.reasons.iter().any(|r| r.contains("no temperature")));
        // A reported sensor temperature is enough evidence.
        d[200..202].copy_from_slice(&313u16.to_le_bytes());
        assert_eq!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
    }

    fn ata_one(id: u8, flags: u8, value: u8, raw: u64) -> Vec<u8> {
        let mut d = vec![0u8; 512];
        d[0] = 0x10; // nonzero SMART revision
        d[2] = id;
        d[3] = flags;
        d[5] = value;
        d[6] = value;
        d[7..13].copy_from_slice(&raw.to_le_bytes()[..6]);
        let sum: u8 = d.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d[511] = 0u8.wrapping_sub(sum);
        d
    }
    fn thresholds(entries: &[(u8, u8)]) -> Vec<u8> {
        let mut t = vec![0u8; 512];
        for (i, (id, thr)) in entries.iter().enumerate() {
            t[2 + i * 12] = *id;
            t[3 + i * 12] = *thr;
        }
        let sum: u8 = t.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        t[511] = 0u8.wrapping_sub(sum);
        t
    }

    #[test]
    fn ata_raw_defect_ids_warn_or_critical() {
        for id in [171u8, 172, 181, 182, 183, 188, 196] {
            let s = parse_ata_smart(&ata_one(id, 0x02, 100, 1), None).unwrap();
            assert_eq!(
                s.assessment().verdict,
                HealthVerdict::Warning,
                "id {id}: {:?}",
                s.assessment().reasons
            );
        }
        let s = parse_ata_smart(&ata_one(184, 0x02, 100, 1), None).unwrap();
        assert_eq!(s.assessment().verdict, HealthVerdict::Critical);
        // Zero raw stays clean for these ids.
        let s = parse_ata_smart(&ata_one(183, 0x02, 100, 0), None).unwrap();
        assert_eq!(s.assessment().verdict, HealthVerdict::Ok);
    }

    #[test]
    fn ata_missing_thresholds_and_bad_threshold_table() {
        // Pre-failure attribute, thresholds absent entirely.
        let d = ata_one(5, 0x03, 100, 0);
        assert_eq!(
            parse_ata_smart(&d, None).unwrap().assessment().verdict,
            HealthVerdict::Warning
        );
        // Threshold table present but entry missing / zero.
        assert_eq!(
            parse_ata_smart(&d, Some(&thresholds(&[(9, 0)])))
                .unwrap()
                .assessment()
                .verdict,
            HealthVerdict::Warning
        );
        assert_eq!(
            parse_ata_smart(&d, Some(&thresholds(&[(5, 0)])))
                .unwrap()
                .assessment()
                .verdict,
            HealthVerdict::Warning
        );
        // Usable threshold present and value above it: clean.
        assert_eq!(
            parse_ata_smart(&d, Some(&thresholds(&[(5, 10)])))
                .unwrap()
                .assessment()
                .verdict,
            HealthVerdict::Ok
        );
        // Bad-checksum threshold table must not mint Critical.
        let d_low = ata_one(5, 0x03, 10, 0);
        let mut t = thresholds(&[(5, 60)]);
        t[511] ^= 0xff; // break checksum
        let s = parse_ata_smart(&d_low, Some(&t)).unwrap();
        assert_eq!(s.attribute(5).unwrap().threshold, None);
        assert_eq!(s.assessment().verdict, HealthVerdict::Warning);
        // Id-0 threshold ghost and reserved threshold bytes warn.
        let d9 = ata_one(9, 0x02, 100, 1000);
        let mut t = thresholds(&[(9, 0)]);
        t[14 + 5] = 7; // second slot: id 0 carrying data
        t[511] = 0;
        let sum: u8 = t.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        t[511] = 0u8.wrapping_sub(sum);
        assert_eq!(
            parse_ata_smart(&d9, Some(&t)).unwrap().assessment().verdict,
            HealthVerdict::Warning
        );
        let mut t = thresholds(&[(9, 0)]);
        t[2 + 5] = 1; // reserved byte in id 9 threshold entry
        t[511] = 0;
        let sum: u8 = t.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        t[511] = 0u8.wrapping_sub(sum);
        assert_eq!(
            parse_ata_smart(&d9, Some(&t)).unwrap().assessment().verdict,
            HealthVerdict::Warning
        );
    }

    // --- GPT fixture (512-byte sectors, 20000 sectors) ---
    const SECTOR: usize = 512;
    const TOTAL: usize = 20000;
    fn fix_header_crc(img: &mut [u8], hdr_lba: usize) {
        let h = hdr_lba * SECTOR;
        img[h + 16..h + 20].copy_from_slice(&[0; 4]);
        let crc = crc32(&img[h..h + 92]);
        img[h + 16..h + 20].copy_from_slice(&crc.to_le_bytes());
    }
    fn fix_entries_crc(img: &mut [u8], hdr_lba: usize, entries_lba: usize) {
        let e = entries_lba * SECTOR;
        let ecrc = crc32(&img[e..e + 128 * 128]);
        let h = hdr_lba * SECTOR;
        img[h + 88..h + 92].copy_from_slice(&ecrc.to_le_bytes());
        fix_header_crc(img, hdr_lba);
    }
    fn gpt_image() -> Vec<u8> {
        let mut img = vec![0u8; SECTOR * TOTAL];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let write_header = |img: &mut Vec<u8>, hdr_lba: usize, entries_lba: usize, alt: usize| {
            let h = hdr_lba * SECTOR;
            img[h..h + 8].copy_from_slice(b"EFI PART");
            img[h + 8..h + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            img[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
            img[h + 24..h + 32].copy_from_slice(&(hdr_lba as u64).to_le_bytes());
            img[h + 32..h + 40].copy_from_slice(&(alt as u64).to_le_bytes());
            img[h + 40..h + 48].copy_from_slice(&34u64.to_le_bytes());
            img[h + 48..h + 56].copy_from_slice(&((TOTAL - 34) as u64).to_le_bytes());
            img[h + 56..h + 72].copy_from_slice(&[0x11; 16]);
            img[h + 72..h + 80].copy_from_slice(&(entries_lba as u64).to_le_bytes());
            img[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
            img[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
        };
        for entries_lba in [2usize, TOTAL - 1 - 32] {
            let e = entries_lba * SECTOR;
            img[e..e + 16].copy_from_slice(&[
                0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47,
                0x7d, 0xe4,
            ]);
            img[e + 16..e + 32].copy_from_slice(&[0x22; 16]);
            img[e + 32..e + 40].copy_from_slice(&2048u64.to_le_bytes());
            img[e + 40..e + 48].copy_from_slice(&6143u64.to_le_bytes());
        }
        write_header(&mut img, 1, 2, TOTAL - 1);
        write_header(&mut img, TOTAL - 1, TOTAL - 1 - 32, 1);
        fix_entries_crc(&mut img, 1, 2);
        fix_entries_crc(&mut img, TOTAL - 1, TOTAL - 1 - 32);
        img
    }

    #[test]
    fn gpt_gates_alignment_guid_canonical_and_byte_compare() {
        let img = gpt_image();
        assert_eq!(
            assess_gpt_image(&img, SECTOR).recovery,
            GptRecovery::Consistent
        );
        // Sector-unaligned image length: never Consistent.
        let mut unaligned = img.clone();
        unaligned.push(0);
        assert_ne!(
            assess_gpt_image(&unaligned, SECTOR).recovery,
            GptRecovery::Consistent
        );
        // GUID mismatch + damaged primary: ManualReview, not UseBackup.
        let mut img2 = img.clone();
        let bh = (TOTAL - 1) * SECTOR;
        img2[bh + 56] ^= 0xff;
        fix_header_crc(&mut img2, TOTAL - 1);
        img2[2 * SECTOR + 20] ^= 0xff; // damage primary entries
        assert_eq!(
            assess_gpt_image(&img2, SECTOR).recovery,
            GptRecovery::ManualReview
        );
        // Backup entries LBA not canonical (points at primary array).
        let mut img3 = img.clone();
        img3[bh + 72..bh + 80].copy_from_slice(&2u64.to_le_bytes());
        fix_header_crc(&mut img3, TOTAL - 1);
        let a = assess_gpt_image(&img3, SECTOR);
        assert_ne!(a.recovery, GptRecovery::Consistent);
        assert!(
            a.notes.iter().any(|n| n.contains("canonical")),
            "{:?}",
            a.notes
        );
        // Spliced backup entries (CRCs recomputed) differing from
        // primary: byte-compare catches the disagreement.
        let mut img4 = img.clone();
        let be = (TOTAL - 1 - 32) * SECTOR;
        img4[be + 40..be + 48].copy_from_slice(&8191u64.to_le_bytes());
        fix_entries_crc(&mut img4, TOTAL - 1, TOTAL - 1 - 32);
        assert_eq!(
            assess_gpt_image(&img4, SECTOR).recovery,
            GptRecovery::ManualReview
        );
        // Structural damage with recomputed CRCs (overlapping
        // second partition in both arrays): not Consistent.
        let mut img5 = img.clone();
        for entries_lba in [2usize, TOTAL - 1 - 32] {
            let e = entries_lba * SECTOR + 128;
            img5[e..e + 16].copy_from_slice(&[0xaf; 16]);
            img5[e + 16..e + 32].copy_from_slice(&[0x33; 16]);
            img5[e + 32..e + 40].copy_from_slice(&4096u64.to_le_bytes());
            img5[e + 40..e + 48].copy_from_slice(&9000u64.to_le_bytes());
        }
        fix_entries_crc(&mut img5, 1, 2);
        fix_entries_crc(&mut img5, TOTAL - 1, TOTAL - 1 - 32);
        assert_ne!(
            assess_gpt_image(&img5, SECTOR).recovery,
            GptRecovery::Consistent
        );
        // Zero entry shape on both headers: not Consistent.
        let mut img6 = img.clone();
        for hdr_lba in [1usize, TOTAL - 1] {
            let h = hdr_lba * SECTOR;
            img6[h + 80..h + 84].copy_from_slice(&0u32.to_le_bytes());
            img6[h + 88..h + 92].copy_from_slice(&0u32.to_le_bytes());
            fix_header_crc(&mut img6, hdr_lba);
        }
        assert_ne!(
            assess_gpt_image(&img6, SECTOR).recovery,
            GptRecovery::Consistent
        );
        // Insane usable range on both headers: not Consistent.
        let mut img7 = img.clone();
        for hdr_lba in [1usize, TOTAL - 1] {
            let h = hdr_lba * SECTOR;
            img7[h + 48..h + 56].copy_from_slice(&u64::MAX.to_le_bytes());
            fix_header_crc(&mut img7, hdr_lba);
        }
        assert_ne!(
            assess_gpt_image(&img7, SECTOR).recovery,
            GptRecovery::Consistent
        );
        // Damaged primary entries with a clean agreeing backup
        // still plans UseBackup.
        let mut img8 = img.clone();
        img8[2 * SECTOR + 20] ^= 0xff;
        assert_eq!(
            assess_gpt_image(&img8, SECTOR).recovery,
            GptRecovery::UseBackup
        );
    }

    #[test]
    fn gaps_inverted_partition_not_free() {
        let parts = vec![TablePartition {
            index: 1,
            type_name: "Linux filesystem".into(),
            raw_type: "0x83".into(),
            attributes: 0,
            first_lba: 5000,
            last_lba: 4000,
            name: String::new(),
            unique_guid: None,
            bootable: false,
        }];
        let (gaps, warnings) = partition_gaps(&parts, 34, 10000, 512);
        assert!(
            warnings.iter().any(|w| w.contains("inverted")),
            "{warnings:?}"
        );
        assert!(
            gaps.iter().all(|g| g.last_lba < 4000 || g.first_lba > 5000),
            "{gaps:?}"
        );
        assert_eq!(
            LayoutGap {
                first_lba: 5000,
                last_lba: 4000
            }
            .sectors(),
            0
        );
        assert_eq!(
            LayoutGap {
                first_lba: 5000,
                last_lba: 4000
            }
            .bytes(512),
            0
        );
    }
}

#[cfg(test)]
mod disk4_health_tests {
    use super::*;
    fn ata_clean() -> [u8; 512] {
        let mut d = [0u8; 512];
        d[0] = 0x10;
        // One old-age attribute, value/worst 100, no raw defects.
        d[2] = 9;
        d[5] = 100;
        d[6] = 100;
        d[363] = 0x00;
        let sum: u8 = d.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d[511] = 0u8.wrapping_sub(sum);
        d
    }
    #[test]
    fn failed_self_test_is_critical_not_ok() {
        let mut d = ata_clean();
        d[363] = 0x70; // read failure
        let sum: u8 = d[..511].iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d[511] = 0u8.wrapping_sub(sum);
        let s = parse_ata_smart(&d, None).unwrap();
        assert_eq!(s.assessment().verdict, HealthVerdict::Critical);
        assert!(s
            .assessment()
            .reasons
            .iter()
            .any(|r| r.contains("self-test")));
    }
    #[test]
    fn nvme_implausible_spare_not_critical_and_zero_threshold_warns() {
        let mut d = [0u8; 512];
        d[1] = 0x2c;
        d[2] = 0x01; // ~27 C
        d[3] = 200;
        d[4] = 255;
        let h = parse_nvme_health_log(&d).unwrap();
        assert_ne!(h.assessment().verdict, HealthVerdict::Critical);
        d[3] = 100;
        d[4] = 0;
        let h = parse_nvme_health_log(&d).unwrap();
        assert_eq!(h.assessment().verdict, HealthVerdict::Warning);
    }
    #[test]
    fn gpt_image_bad_sector_size_no_panic() {
        for ss in [0usize, 1, 100, 8192] {
            assert_eq!(
                assess_gpt_image(&[0u8; 1024], ss).recovery,
                GptRecovery::ManualReview
            );
        }
        assert_eq!(
            assess_gpt_image(&[0u8; 100], 512).recovery,
            GptRecovery::ManualReview
        );
    }
}

#[cfg(test)]
mod disk7_health_tests {
    use super::*;
    #[test]
    fn disk7_nvme_thermal_and_plausibility() {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&313u16.to_le_bytes());
        d[3] = 100;
        d[4] = 10;
        d[112..120].copy_from_slice(&10u64.to_le_bytes()); // power cycles
        d[128..136].copy_from_slice(&5000u64.to_le_bytes());
        assert_eq!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        let mut t = d.clone();
        t[216..220].copy_from_slice(&3u32.to_le_bytes());
        assert_ne!(
            parse_nvme_health_log(&t).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
        let mut u = d.clone();
        u[144..152].copy_from_slice(&999u64.to_le_bytes());
        assert_ne!(
            parse_nvme_health_log(&u).unwrap().assessment().verdict,
            HealthVerdict::Ok
        );
    }
    #[test]
    fn disk7_ata_offline_selftest_raw() {
        // Build via existing parser shape: reuse a minimal table
        // from tests by constructing bytes directly.
        let mut d = vec![0u8; 512];
        d[0..2].copy_from_slice(&0x10u16.to_le_bytes());
        // attribute 5 at offset 2: id, flags, value, worst, raw(6), reserved
        d[2] = 5;
        d[3] = 0x02;
        d[5] = 100;
        d[6] = 100;
        d[362] = 0x02;
        let mut thr = vec![0u8; 512];
        thr[2] = 5;
        thr[3] = 10;
        // checksums
        for buf in [&mut d, &mut thr] {
            let sum: u32 = buf[..511].iter().map(|b| *b as u32).sum();
            buf[511] = ((256 - (sum % 256)) % 256) as u8;
        }
        let ok = parse_ata_smart(&d, Some(&thr)).unwrap();
        assert_eq!(
            ok.assessment().verdict,
            HealthVerdict::Ok,
            "{:?}",
            ok.assessment().reasons
        );
        let mut bad = d.clone();
        bad[362] = 0x06;
        let sum: u32 = bad[..511].iter().map(|b| *b as u32).sum();
        bad[511] = ((256 - (sum % 256)) % 256) as u8;
        assert_ne!(
            parse_ata_smart(&bad, Some(&thr))
                .unwrap()
                .assessment()
                .verdict,
            HealthVerdict::Ok
        );
        let mut prog = d.clone();
        prog[363] = 0xf0;
        let sum: u32 = prog[..511].iter().map(|b| *b as u32).sum();
        prog[511] = ((256 - (sum % 256)) % 256) as u8;
        assert_ne!(
            parse_ata_smart(&prog, Some(&thr))
                .unwrap()
                .assessment()
                .verdict,
            HealthVerdict::Ok
        );
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;

    fn clean() -> Vec<u8> {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&313u16.to_le_bytes());
        d[3] = 100;
        d[4] = 10;
        d[112..120].copy_from_slice(&10u64.to_le_bytes());
        d[128..136].copy_from_slice(&5000u64.to_le_bytes());
        d
    }

    #[test]
    fn nvme_thermal_levels_parse_counts_and_times() {
        let mut d = clean();
        d[216..220].copy_from_slice(&3u32.to_le_bytes()); // TMT1 count
        d[220..224].copy_from_slice(&40u32.to_le_bytes()); // TMT1 seconds
        d[224..228].copy_from_slice(&2u32.to_le_bytes()); // TMT2 count
        d[228..232].copy_from_slice(&7u32.to_le_bytes()); // TMT2 seconds
        let h = parse_nvme_health_log(&d).unwrap();
        assert_eq!(h.thermal_temp1_transition_count, 3);
        assert_eq!(h.thermal_temp1_total_seconds, 40);
        assert_eq!(h.thermal_temp2_transition_count, 2);
        assert_eq!(h.thermal_temp2_total_seconds, 7);
        assert_eq!(h.thermal_transition_count, 5);
        assert_eq!(h.thermal_transition_seconds, 47);
        assert_eq!(h.assessment().verdict, HealthVerdict::Warning);
    }

    #[test]
    fn nvme_implausible_cross_field_counters_warn() {
        // Duration with no transition.
        let mut d = clean();
        d[220..224].copy_from_slice(&40u32.to_le_bytes());
        let a = parse_nvme_health_log(&d).unwrap().assessment();
        assert_eq!(a.verdict, HealthVerdict::Warning);
        assert!(a.reasons.iter().any(|r| r.contains("no transition")));
        // Data with no host commands.
        let mut d = clean();
        d[48..56].copy_from_slice(&10u64.to_le_bytes());
        let a = parse_nvme_health_log(&d).unwrap().assessment();
        assert!(a.reasons.iter().any(|r| r.contains("no host commands")));
        // Reserved endurance bits alone: warning, not critical.
        let mut d = clean();
        d[6] = 0x80;
        assert_eq!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Warning
        );
        // Known endurance bit: critical.
        let mut d = clean();
        d[6] = 0x01;
        assert_eq!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Critical
        );
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    fn nvme_clean() -> Vec<u8> {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&313u16.to_le_bytes());
        d[3] = 100;
        d[4] = 10;
        d[112..120].copy_from_slice(&10u64.to_le_bytes());
        d[128..136].copy_from_slice(&5000u64.to_le_bytes());
        d
    }
    fn ata(id: u8, flags: u16, value: u8, raw: u64) -> Vec<u8> {
        let mut d = vec![0u8; 512];
        d[0] = 0x10;
        d[2] = id;
        d[3..5].copy_from_slice(&flags.to_le_bytes());
        d[5] = value;
        d[6] = value;
        d[7..13].copy_from_slice(&raw.to_le_bytes()[..6]);
        let sum: u8 = d.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d[511] = 0u8.wrapping_sub(sum);
        d
    }
    fn fix_checksum(d: &mut [u8]) {
        d[511] = 0;
        let sum: u8 = d.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        d[511] = 0u8.wrapping_sub(sum);
    }

    #[test]
    fn nvme_cross_field_plausibility_warns() {
        assert_eq!(
            parse_nvme_health_log(&nvme_clean())
                .unwrap()
                .assessment()
                .verdict,
            HealthVerdict::Ok
        );
        // Hours with no cycles; absurd hours; all shutdowns unsafe;
        // absurd data-per-command.
        let mut d = nvme_clean();
        d[112..120].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Warning
        );
        let mut d = nvme_clean();
        d[128..136].copy_from_slice(&9_000_000u64.to_le_bytes());
        assert_eq!(
            parse_nvme_health_log(&d).unwrap().assessment().verdict,
            HealthVerdict::Warning
        );
        let mut d = nvme_clean();
        d[144..152].copy_from_slice(&10u64.to_le_bytes());
        let a = parse_nvme_health_log(&d).unwrap().assessment();
        assert!(
            a.reasons
                .iter()
                .any(|r| r.contains("every recorded shutdown")),
            "{:?}",
            a.reasons
        );
        let mut d = nvme_clean();
        d[32..40].copy_from_slice(&2_000_000u64.to_le_bytes());
        d[64..72].copy_from_slice(&1u64.to_le_bytes());
        let a = parse_nvme_health_log(&d).unwrap().assessment();
        assert!(
            a.reasons.iter().any(|r| r.contains("per host command")),
            "{:?}",
            a.reasons
        );
        // Hand-built sensor flood is capped and warned.
        let mut h = parse_nvme_health_log(&nvme_clean()).unwrap();
        h.sensors_c = vec![Some(200); 10_000];
        let a = h.assessment();
        assert!(a.reasons.len() < 32, "{}", a.reasons.len());
        assert!(a.reasons.iter().any(|r| r.contains("extras not assessed")));
    }

    #[test]
    fn ata_flags_wear_and_temp_zero() {
        // Reserved flag bits.
        let s = parse_ata_smart(&ata(5, 0x8002, 100, 0), None).unwrap();
        assert!(
            s.warnings.iter().any(|w| w.contains("reserved flag")),
            "{:?}",
            s.warnings
        );
        let mut t = vec![0u8; 512];
        t[2] = 5;
        t[3] = 10;
        fix_checksum(&mut t);
        // Worn-out life attribute beside a clean evidence attribute.
        let mut d = ata(5, 0x02, 100, 0);
        d[14] = 233;
        d[15] = 0x02;
        d[17] = 2;
        d[18] = 2;
        fix_checksum(&mut d);
        let mut t = vec![0u8; 512];
        t[0] = 0x10;
        t[2] = 5;
        t[3] = 10;
        fix_checksum(&mut t);
        let a = parse_ata_smart(&d, Some(&t)).unwrap().assessment();
        assert_eq!(a.verdict, HealthVerdict::Warning);
        assert!(
            a.reasons.iter().any(|r| r.contains("remaining-life")),
            "{:?}",
            a.reasons
        );
        // Raw defect ids 202/254.
        for id in [202u8, 254] {
            assert_eq!(
                parse_ata_smart(&ata(id, 0x02, 100, 1), None)
                    .unwrap()
                    .assessment()
                    .verdict,
                HealthVerdict::Warning,
                "id {id}"
            );
        }
        // Temperature attribute reporting 0 beside clean evidence.
        let mut d = ata(5, 0x02, 100, 0);
        d[14] = 194;
        d[17] = 100;
        d[18] = 100;
        fix_checksum(&mut d);
        let a = parse_ata_smart(&d, Some(&t)).unwrap().assessment();
        assert!(
            a.reasons.iter().any(|r| r.contains("reports 0 C")),
            "{:?}",
            a.reasons
        );
        // Self-test percent with no test in progress.
        let mut d = ata(5, 0x02, 100, 0);
        d[363] = 0x05;
        fix_checksum(&mut d);
        let a = parse_ata_smart(&d, Some(&t)).unwrap().assessment();
        assert!(
            a.reasons.iter().any(|r| r.contains("percent-remaining")),
            "{:?}",
            a.reasons
        );
        // Hand-built attribute/warning flood stays bounded.
        let mut s = parse_ata_smart(&ata(5, 0x02, 100, 0), Some(&t)).unwrap();
        s.attributes = vec![s.attributes[0].clone(); 10_000];
        s.warnings = vec!["x".to_string(); 10_000];
        let a = s.assessment();
        assert!(a.reasons.len() < 128, "{}", a.reasons.len());
    }

    #[test]
    fn gpt_backup_only_and_reserved_tails() {
        // Protective MBR, destroyed primary header, CRC-valid
        // backup header at the final sector: ManualReview.
        let sector = 512usize;
        let total = 200usize;
        let mut img = vec![0u8; sector * total];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let bh = (total - 1) * sector;
        img[bh..bh + 8].copy_from_slice(b"EFI PART");
        img[bh + 8..bh + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        img[bh + 12..bh + 16].copy_from_slice(&92u32.to_le_bytes());
        let crc = crc32(&img[bh..bh + 92]);
        img[bh + 16..bh + 20].copy_from_slice(&crc.to_le_bytes());
        let a = assess_gpt_image(&img, sector);
        assert_eq!(a.recovery, GptRecovery::ManualReview, "{:?}", a.notes);
        assert!(a.backup_header_ok);
        // Entry reserved tail + control-char name are structural.
        let mut entries = vec![0u8; 256];
        entries[0] = 0xaf;
        entries[16] = 0x22;
        entries[32..40].copy_from_slice(&2048u64.to_le_bytes());
        entries[40..48].copy_from_slice(&4095u64.to_le_bytes());
        entries[56..58].copy_from_slice(&0x0007u16.to_le_bytes()); // BEL in name
        entries[200] = 1; // reserved tail past 128
        let problems = gpt_entry_structural_problems(&entries, 1, 256, 34, 10000);
        assert!(
            problems.iter().any(|p| p.contains("reserved tail")),
            "{problems:?}"
        );
        assert!(
            problems.iter().any(|p| p.contains("control/format")),
            "{problems:?}"
        );
        // Duplicate GUID note does not echo the GUID.
        let mut entries = vec![0u8; 256];
        for slot in 0..2 {
            let e = slot * 128;
            entries[e] = 0xaf;
            entries[e + 16..e + 32].copy_from_slice(&[0x42; 16]);
            entries[e + 32..e + 40].copy_from_slice(&((2048 + slot * 4096) as u64).to_le_bytes());
            entries[e + 40..e + 48].copy_from_slice(&((4095 + slot * 4096) as u64).to_le_bytes());
        }
        let problems = gpt_entry_structural_problems(&entries, 2, 128, 34, 20000);
        assert!(
            problems.iter().any(|p| p.contains("duplicates")),
            "{problems:?}"
        );
        assert!(
            !problems.iter().any(|p| p.contains("42424242")),
            "{problems:?}"
        );
    }

    #[test]
    fn gaps_max_lba_and_caps() {
        let part = |first: u64, last: u64| TablePartition {
            index: 1,
            type_name: "x".into(),
            raw_type: "0x83".into(),
            attributes: 0,
            first_lba: first,
            last_lba: last,
            name: String::new(),
            unique_guid: None,
            bootable: false,
        };
        // Span reaching u64::MAX mints no free sector inside it.
        let (gaps, _) = partition_gaps(&[part(34, u64::MAX)], 34, u64::MAX, 512);
        assert!(gaps.is_empty(), "{gaps:?}");
        // Implausible sector size warns.
        let (_, w) = partition_gaps(&[part(2048, 4095)], 34, 10000, 1000);
        assert!(w.iter().any(|x| x.contains("sector size")), "{w:?}");
        // Over-cap partition list fails closed.
        let many: Vec<_> = (0..5000)
            .map(|i| part(2048 + i * 2, 2049 + i * 2))
            .collect();
        let (gaps, w) = partition_gaps(&many, 34, 1_000_000, 512);
        assert!(gaps.is_empty());
        assert!(w.iter().any(|x| x.contains("cap")), "{w:?}");
    }
}

#[cfg(test)]
mod remy_backup_presence_tests {
    use super::*;

    const SECTOR: usize = 512;
    const TOTAL: usize = 200;

    fn mbr_image() -> Vec<u8> {
        let mut img = vec![0u8; SECTOR * TOTAL];
        img[440..444].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        img[446] = 0x80;
        img[446 + 4] = 0x83;
        img[446 + 8..446 + 12].copy_from_slice(&2048u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&4096u32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        img
    }

    fn protective_image(hybrid: bool) -> Vec<u8> {
        let mut img = vec![0u8; SECTOR * TOTAL];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&((TOTAL - 1) as u32).to_le_bytes());
        if hybrid {
            img[462 + 4] = 0x83;
            img[462 + 8..462 + 12].copy_from_slice(&2048u32.to_le_bytes());
            img[462 + 12..462 + 16].copy_from_slice(&4096u32.to_le_bytes());
        }
        img[510] = 0x55;
        img[511] = 0xaa;
        img
    }

    /// Plant a backup header at the final sector; `crc_valid`
    /// decides whether its stored header CRC actually verifies.
    fn plant_backup(img: &mut [u8], crc_valid: bool) {
        let bh = (TOTAL - 1) * SECTOR;
        img[bh..bh + 8].copy_from_slice(b"EFI PART");
        img[bh + 8..bh + 12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        img[bh + 12..bh + 16].copy_from_slice(&92u32.to_le_bytes());
        img[bh + 24..bh + 32].copy_from_slice(&((TOTAL - 1) as u64).to_le_bytes());
        img[bh + 32..bh + 40].copy_from_slice(&1u64.to_le_bytes());
        let crc = crc32(&img[bh..bh + 92]);
        let stored = if crc_valid { crc } else { crc ^ 0xffff_ffff };
        img[bh + 16..bh + 20].copy_from_slice(&stored.to_le_bytes());
    }

    #[test]
    fn mbr_with_crc_invalid_backup_is_present_but_corrupt_not_no_backup() {
        let mut img = mbr_image();
        plant_backup(&mut img, false);
        let a = assess_gpt_image(&img, SECTOR);
        assert_eq!(a.recovery, GptRecovery::ManualReview, "{:?}", a.notes);
        assert!(!a.backup_header_ok);
        assert!(
            a.notes.iter().any(|n| n.contains("present but corrupt")),
            "{:?}",
            a.notes
        );
        assert!(
            !a.notes.iter().any(|n| n.contains("no GPT backup exists")),
            "{:?}",
            a.notes
        );

        // Signature with an out-of-range header size is likewise
        // present-but-corrupt, never absent.
        let mut img = mbr_image();
        plant_backup(&mut img, true);
        let bh = (TOTAL - 1) * SECTOR;
        img[bh + 12..bh + 16].copy_from_slice(&10u32.to_le_bytes());
        let a = assess_gpt_image(&img, SECTOR);
        assert_eq!(a.recovery, GptRecovery::ManualReview, "{:?}", a.notes);
        assert!(
            a.notes.iter().any(|n| n.contains("present but corrupt")),
            "{:?}",
            a.notes
        );

        // CRC-valid backup behind MBR stays ManualReview, and a
        // genuinely absent backup is the only "no signature" case.
        let mut img = mbr_image();
        plant_backup(&mut img, true);
        let a = assess_gpt_image(&img, SECTOR);
        assert_eq!(a.recovery, GptRecovery::ManualReview, "{:?}", a.notes);
        assert!(a.backup_header_ok);

        let a = assess_gpt_image(&mbr_image(), SECTOR);
        assert_eq!(a.recovery, GptRecovery::NotGpt, "{:?}", a.notes);
        assert!(
            a.notes
                .iter()
                .any(|n| n.contains("no backup GPT header signature")),
            "{:?}",
            a.notes
        );
    }

    #[test]
    fn protective_or_hybrid_mbr_never_claims_no_backup() {
        // Protective MBR, unreadable primary, backup absent:
        // damaged GPT, not "not GPT".
        let a = assess_gpt_image(&protective_image(false), SECTOR);
        assert_eq!(a.recovery, GptRecovery::ManualReview, "{:?}", a.notes);
        assert!(!a.hybrid_mbr);
        assert!(
            a.notes.iter().any(|n| n.contains("protective MBR")),
            "{:?}",
            a.notes
        );

        // Hybrid MBR, unreadable primary, corrupt backup.
        let mut img = protective_image(true);
        plant_backup(&mut img, false);
        let a = assess_gpt_image(&img, SECTOR);
        assert_eq!(a.recovery, GptRecovery::ManualReview, "{:?}", a.notes);
        assert!(a.hybrid_mbr);
        assert!(
            a.notes.iter().any(|n| n.contains("present but corrupt")),
            "{:?}",
            a.notes
        );

        // Protective MBR in a sector-unaligned image: the backup
        // cannot be located or ruled out.
        let mut img = protective_image(false);
        img.push(0);
        let a = assess_gpt_image(&img, SECTOR);
        assert_eq!(a.recovery, GptRecovery::ManualReview, "{:?}", a.notes);
        assert!(
            a.notes
                .iter()
                .any(|n| n.contains("cannot be located or ruled out")),
            "{:?}",
            a.notes
        );

        // Plain MBR in a sector-unaligned image must not claim
        // the backup absent either.
        let mut img = mbr_image();
        img.push(0);
        let a = assess_gpt_image(&img, SECTOR);
        assert!(
            a.notes
                .iter()
                .any(|n| n.contains("cannot be located or ruled out")),
            "{:?}",
            a.notes
        );
        assert!(
            !a.notes.iter().any(|n| n.contains("no GPT backup exists")),
            "{:?}",
            a.notes
        );
    }
}
