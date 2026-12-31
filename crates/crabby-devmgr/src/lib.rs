//! Crabby Device Manager — core logic (no GUI, no new dependencies).
//!
//! Enumerates hardware devices, groups them into Windows-Device-Manager
//! style categories, and exposes a semantic agent API
//! ([`DeviceManager::list_devices`], [`DeviceManager::get_device`],
//! [`DeviceManager::search`], [`DeviceManager::perform_action`]) with
//! permission gating, mandatory confirmation for destructive actions, an
//! audit log, and undo where an inverse action exists.
//!
//! Platform honesty:
//! - Linux: real enumeration from `/sys` (PCI, USB, net, block, input,
//!   DRM, sound, power, thermal, DMI) and `/proc/cpuinfo` (+ ALSA cards).
//!   Enable/disable/uninstall/rescan write the documented sysfs control
//!   files (`enable`, `authorized`, `remove`, `rescan`) and surface the
//!   OS error verbatim (e.g. permission denied when not root).
//! - Windows: real enumeration via SetupAPI/CfgMgr32 FFI, with
//!   enable/disable/remove (`SetupDiCallClassInstaller`) and rescan
//!   (`CM_Reenumerate_DevNode`); see `winmac`.
//! - macOS: real enumeration via `system_profiler` parsing; actions
//!   are not implemented (no IOKit mutation) and say so.
//!   Both are cross-checked for windows-gnu / macos-arm64 and
//!   parser-tested, but not yet run on real hardware.
//! - "Update driver" is not implemented on any platform yet (there is no
//!   driver-store integration); it reports that instead of pretending.

use std::collections::{BTreeMap, HashSet};

pub mod bundle;
pub mod diagnosis;
pub mod inventory;
pub use bundle::{
    accessibility_tree, announcement, export_csv, export_text, is_problem, problem_devices,
    A11yNode, Locale, Prefs,
};
mod winmac;
pub use diagnosis::{
    diagnose, health_summary, Diagnosis, DriverUpdateState, HealthSummary, Severity,
};
pub mod problem;
pub use inventory::{
    compare_driver_versions, diff_inventories, export_inventory_csv, export_inventory_json,
    parse_driver_date, problem_code, problem_code_devices, stale_drivers, status_counts,
    DeviceChange, DriverAge, InventoryDiff, ProblemCode, EXPORT_MAX_ROWS,
};
pub use problem::{
    assess_device, assess_devices, find_duplicates, known_problem_codes, lookup_problem_code,
    plan_driver_change, remediation_plan, reported_problem_code, AssessmentSource,
    DriverChangeKind, DriverChangeOptions, DriverChangePlan, DriverDate, DriverSnapshot,
    DriverVersion, DuplicateGroup, DuplicateReason, PlanStep, PlanVerdict, ProblemAssessment,
    ProblemCodeInfo, ProblemCodeLookup, RemediationCounts, RemediationGroup, RemediationKind,
    RemediationPlan, UsualFix,
};
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
pub use winmac::{parse_system_profiler, status_from_devnode, windows_class_to_category};

// ---------- categories & status ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Category {
    Processors,
    Display,
    Network,
    Storage,
    Usb,
    Input,
    Audio,
    Power,
    System,
    Firmware,
    Other,
}

impl Category {
    pub fn all() -> [Category; 11] {
        [
            Category::Processors,
            Category::Display,
            Category::Network,
            Category::Storage,
            Category::Usb,
            Category::Input,
            Category::Audio,
            Category::Power,
            Category::System,
            Category::Firmware,
            Category::Other,
        ]
    }
    pub fn label(self) -> &'static str {
        match self {
            Category::Processors => "Processors",
            Category::Display => "Display adapters",
            Category::Network => "Network adapters",
            Category::Storage => "Disk drives",
            Category::Usb => "Universal Serial Bus controllers",
            Category::Input => "Human Interface Devices",
            Category::Audio => "Sound, video and game controllers",
            Category::Power => "Batteries",
            Category::System => "System devices",
            Category::Firmware => "Firmware",
            Category::Other => "Other devices",
        }
    }
    pub fn short_label(self) -> &'static str {
        match self {
            Category::Processors => "Processors",
            Category::Display => "Display",
            Category::Network => "Network",
            Category::Storage => "Storage",
            Category::Usb => "USB",
            Category::Input => "Input",
            Category::Audio => "Audio",
            Category::Power => "Power",
            Category::System => "System",
            Category::Firmware => "Firmware",
            Category::Other => "Other",
        }
    }
    pub fn parse(s: &str) -> Option<Category> {
        if s.len() > 64 {
            return None;
        }
        let s = s.to_ascii_lowercase();
        Category::all().into_iter().find(|c| {
            c.short_label().to_ascii_lowercase() == s || c.label().to_ascii_lowercase() == s
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Status {
    /// Driver bound / device present and usable.
    Working,
    /// Present, but no driver is bound to it.
    NoDriver,
    /// Present but disabled (sysfs `enable`/`authorized` is 0).
    Disabled,
    /// Present, state could not be determined.
    Unknown,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Working => "Working properly",
            Status::NoDriver => "No driver",
            Status::Disabled => "Disabled",
            Status::Unknown => "Unknown",
        }
    }
    pub fn short_label(self) -> &'static str {
        match self {
            Status::Working => "Working",
            Status::NoDriver => "No driver",
            Status::Disabled => "Disabled",
            Status::Unknown => "Unknown",
        }
    }
}

// ---------- device ----------

#[derive(Clone, PartialEq)]
pub struct Device {
    /// Stable id, e.g. `pci:0000:00:03.0`, `net:eth0`, `cpu:0`.
    pub id: String,
    pub name: String,
    pub category: Category,
    pub status: Status,
    pub manufacturer: Option<String>,
    pub driver: Option<String>,
    /// Bus/source: "pci", "usb", "net", "block", "cpu", "input", ...
    pub bus: String,
    /// Human location, e.g. "PCI bus 0, device 3, function 0".
    pub location: String,
    pub sysfs_path: Option<String>,
    /// Ordered detail rows for the properties pane / agent API.
    pub properties: Vec<(String, String)>,
}

impl Device {
    pub fn property(&self, key: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
    /// Unique-or-refuse lookup for identity keys: duplicate rows
    /// with differing values poison the key, never first-wins.
    pub fn property_unique(&self, key: &str) -> Option<&str> {
        let mut found: Option<&str> = None;
        for (k, v) in &self.properties {
            if k == key {
                match found {
                    None => found = Some(v.as_str()),
                    Some(prev) if prev == v.as_str() => {}
                    Some(_) => return None,
                }
            }
        }
        found
    }
    /// Every whitespace-separated query token must appear somewhere in
    /// the device's searchable text (case-insensitive).
    pub fn matches(&self, query: &str) -> bool {
        // Bounded search: an uncapped query/property set made every
        // keystroke rebuild+scan an unbounded haystack per token.
        // 512 chars (matching the CLI --search cap); the byte
        // pre-check bounds the char count on a hostile query.
        if query.len() > 2048
            || query.chars().count() > 512
            || query.split_whitespace().count() > 16
        {
            return false;
        }
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return true;
        }
        // Truncate each field to the remaining budget *before*
        // lowercasing, so a huge field is never copied whole just
        // to be discarded past the cap.
        fn push_capped(hay: &mut String, field: &str) {
            let room = 8192usize.saturating_sub(hay.len());
            if room == 0 {
                return;
            }
            if !hay.is_empty() {
                hay.push(' ');
            }
            let room = 8192usize.saturating_sub(hay.len());
            let mut end = room.min(field.len());
            while end > 0 && !field.is_char_boundary(end) {
                end -= 1;
            }
            hay.push_str(&field[..end].to_ascii_lowercase());
        }
        let mut hay = String::new();
        // Search must not be a secret-confirmation oracle: the win
        // serial segment and sensitive property values (which JSON
        // redacts) are excluded from the haystack.
        // Every field is serial-redacted, not just id/name: a
        // manufacturer/location/property quoting the serial must
        // not confirm it either.
        let redactor = device_redactor(self);
        let redact = |f: &str| redact_capped(&redactor, f, 512);
        let fields = [
            redact(&self.id),
            redact(&self.name),
            self.category.label().to_string(),
            self.status.label().to_string(),
            redact(self.manufacturer.as_deref().unwrap_or("")),
            redact(self.driver.as_deref().unwrap_or("")),
            redact(&self.bus),
            redact(&self.location),
        ];
        for field in &fields {
            push_capped(&mut hay, field);
        }
        for (k, v) in self.properties.iter().take(64) {
            if hay.len() >= 8192 {
                break;
            }
            push_capped(&mut hay, &redact(k));
            if !is_sensitive_property(k) {
                push_capped(&mut hay, &redact(v));
            }
        }
        q.split_whitespace().all(|tok| hay.contains(tok))
    }
    /// Name/id/driver with serials, sensitive values and
    /// secret-shaped tokens masked, for labels/status/stdout.
    pub fn display_name(&self) -> String {
        redact_device_field_capped(self, &self.name, 256)
    }
    pub fn display_id(&self) -> String {
        redact_device_field(self, &self.id)
    }
    pub fn display_driver(&self) -> String {
        redact_device_field_capped(self, self.driver.as_deref().unwrap_or("none"), 256)
    }
    pub fn summary(&self) -> String {
        let redactor = device_redactor(self);
        let clean = |f: &str| redact_capped(&redactor, f, 512);
        format!(
            "{} [{}] {} — driver: {}",
            clean(&self.name),
            self.category.short_label(),
            self.status.label(),
            clean(self.driver.as_deref().unwrap_or("none"))
        )
    }
}

/// Manual `Debug`: derived would print the raw id (win instance
/// serial), sensitive property values, and every field quoting
/// them. Every string is sanitized, capped and run through the
/// device redactor; sensitive property values are masked whole
/// and the property list is bounded.
impl std::fmt::Debug for Device {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redactor = device_redactor(self);
        let clean = |v: &str| redact_capped(&redactor, v, 256);
        let opt = |v: &Option<String>| v.as_deref().map(&clean);
        let properties: Vec<(String, String)> = self
            .properties
            .iter()
            .take(64)
            .map(|(k, v)| {
                (
                    clean(k),
                    if is_sensitive_property(k) {
                        "[redacted]".to_string()
                    } else {
                        clean(v)
                    },
                )
            })
            .collect();
        f.debug_struct("Device")
            .field("id", &redact_id_capped(&redactor, &self.id, 256))
            .field("name", &clean(&self.name))
            .field("category", &self.category)
            .field("status", &self.status)
            .field("manufacturer", &opt(&self.manufacturer))
            .field("driver", &opt(&self.driver))
            .field("bus", &clean(&self.bus))
            .field("location", &clean(&self.location))
            .field("sysfs_path", &opt(&self.sysfs_path))
            .field("properties", &properties)
            .field("properties_len", &self.properties.len())
            .finish()
    }
}

/// Redact a display/export/search field for one device: the
/// `win:` instance serial AND every sensitive-property value
/// (serial/MAC/UUID/...) the record carries, wherever the field
/// quotes it. Non-`win:` devices previously leaked their serial
/// through name/location/manufacturer/search/audit/export
/// because only the win segment was ever masked.
pub(crate) fn device_redactor(d: &Device) -> crate::inventory::FieldRedactor {
    // Past the evidence scan bound a sensitive row could hide
    // anywhere in the list; fail closed instead of rescanning an
    // unbounded property list on every display/diagnose call.
    if d.properties.len() > 8192 {
        return crate::inventory::FieldRedactor::overflow();
    }
    crate::inventory::FieldRedactor::from_values(
        crate::inventory::win_serial_segment(&d.id)
            .into_iter()
            .chain(
                d.properties
                    .iter()
                    .filter(|(k, _)| is_sensitive_property(k))
                    .map(|(_, v)| v.as_str()),
            ),
    )
}

/// Redactor over every device in a batch: a field quoting a
/// peer device's serial/MAC must redact in multi-device export,
/// not just the row's own.
pub(crate) fn devices_redactor<'a>(
    devices: impl Iterator<Item = &'a Device>,
) -> crate::inventory::FieldRedactor {
    // Streamed, not collected: collecting every device (and a
    // Vec per device) made the redactor allocate proportionally
    // to the whole batch before its own needle caps could trip.
    crate::inventory::FieldRedactor::from_values(devices.flat_map(|d| {
        crate::inventory::win_serial_segment(&d.id)
            .into_iter()
            .chain(
                d.properties
                    .iter()
                    .filter(|(k, _)| is_sensitive_property(k))
                    .map(|(_, v)| v.as_str()),
            )
    }))
}

pub(crate) fn redact_device_field(d: &Device, field: &str) -> String {
    // No property-count or value-length gate: a serial past row
    // 256 or longer than 512 chars previously disabled redaction
    // entirely (Remy #1351). The AC scan is linear in the field.
    if field == d.id {
        return device_redactor(d).redact_id(field);
    }
    device_redactor(d).redact(field)
}

/// Redact a bare attempted id / free text with no device record:
/// win segment + secret shapes.
pub(crate) fn redact_bare_id(id: &str) -> String {
    crate::inventory::FieldRedactor::from_values(
        crate::inventory::win_serial_segment(id).into_iter(),
    )
    .redact_id(id)
}
pub(crate) fn redact_bare_text(text: &str) -> String {
    crate::inventory::redact_secret_shapes(text)
}

/// Scan bound for redact-before-cap: capping to the display
/// length first left a secret straddling the cap as a short
/// prefix that neither shape nor assignment matching could
/// recognize (Remy #1721). Redact a wider sanitized window,
/// then cap the redacted result to the display length. A
/// secret starting inside the display cap extends far enough
/// into the scan window for assignment/shape/needle-boundary
/// matching to mask it whole.
pub(crate) const REDACT_SCAN_CAP: usize = 2048;

pub(crate) fn redact_capped(
    redactor: &crate::inventory::FieldRedactor,
    field: &str,
    cap: usize,
) -> String {
    sanitize_untrusted(
        &redactor.redact(&sanitize_untrusted(field, REDACT_SCAN_CAP)),
        cap,
    )
}

pub(crate) fn redact_id_capped(
    redactor: &crate::inventory::FieldRedactor,
    id: &str,
    cap: usize,
) -> String {
    sanitize_untrusted(
        &redactor.redact_id(&sanitize_untrusted(id, REDACT_SCAN_CAP)),
        cap,
    )
}

pub(crate) fn redact_device_field_capped(d: &Device, field: &str, cap: usize) -> String {
    if field == d.id {
        return redact_id_capped(&device_redactor(d), field, cap);
    }
    redact_capped(&device_redactor(d), field, cap)
}

pub(crate) fn redact_bare_text_capped(text: &str, cap: usize) -> String {
    sanitize_untrusted(
        &redact_bare_text(&sanitize_untrusted(text, REDACT_SCAN_CAP)),
        cap,
    )
}

#[derive(Clone, Default)]
pub struct DeviceFilter {
    pub category: Option<Category>,
    pub status: Option<Status>,
    pub query: String,
}

/// Manual `Debug`: the query is user text that may itself be a
/// serial/secret being searched for; never echo it.
impl std::fmt::Debug for DeviceFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceFilter")
            .field("category", &self.category)
            .field("status", &self.status)
            .field(
                "query",
                &if self.query.is_empty() {
                    String::new()
                } else {
                    "[redacted]".to_string()
                },
            )
            .finish()
    }
}

impl DeviceFilter {
    pub fn accepts(&self, d: &Device) -> bool {
        self.category.map_or(true, |c| c == d.category)
            && self.status.map_or(true, |s| s == d.status)
            && d.matches(&self.query)
    }
}

pub fn filter_devices<'a>(devices: &'a [Device], filter: &DeviceFilter) -> Vec<&'a Device> {
    devices.iter().filter(|d| filter.accepts(d)).collect()
}

pub fn category_counts(devices: &[Device]) -> Vec<(Category, usize)> {
    let mut map: BTreeMap<Category, usize> = BTreeMap::new();
    for d in devices {
        *map.entry(d.category).or_default() += 1;
    }
    Category::all()
        .into_iter()
        .filter_map(|c| map.get(&c).map(|n| (c, *n)))
        .collect()
}

fn sort_devices(devices: &mut [Device]) {
    // Precompute capped lowercase keys once, not per comparison.
    devices.sort_by_cached_key(|d| {
        (
            d.category,
            sanitize_untrusted(&d.name, 256).to_ascii_lowercase(),
            sanitize_untrusted(&d.id, 256),
        )
    });
}

// ---------- pure parsing helpers (unit-tested) ----------

pub fn parse_hex_u32(s: &str) -> Option<u32> {
    let s = s.trim();
    let s = s.strip_prefix("0x").unwrap_or(s);
    // from_str_radix accepts a leading '+'; hex ids never carry a sign.
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(s, 16).ok()
}

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 100.0 {
        format!("{v:.0} {}", UNITS[i])
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// PCI vendor id -> vendor name for common vendors (subset; unknown
/// vendors render as `Vendor 0xXXXX` rather than a guessed name).
pub fn pci_vendor_name(vendor: u32) -> String {
    let name = match vendor {
        0x8086 | 0x8087 => "Intel",
        0x1022 | 0x1002 => "AMD",
        0x10de => "NVIDIA",
        0x1af4 | 0x1b36 => "Red Hat",
        0x14e4 => "Broadcom",
        0x10ec => "Realtek",
        0x168c | 0x17cb => "Qualcomm",
        0x1234 => "QEMU",
        0x15ad => "VMware",
        0x80ee => "VirtualBox",
        0x1d0f => "Amazon",
        0x1414 => "Microsoft",
        0x1a03 => "ASPEED",
        0x1028 => "Dell",
        0x103c => "HP",
        0x17aa => "Lenovo",
        0x1043 => "ASUS",
        0x1458 => "Gigabyte",
        0x1462 => "MSI",
        0x1c5c => "SK hynix",
        0x144d => "Samsung",
        0x15b7 => "SanDisk",
        0x1987 => "Phison",
        0x1e0f => "KIOXIA",
        0x1344 => "Micron",
        0x1e4b => "Crucial",
        0x1106 => "VIA",
        0x1969 => "Qualcomm Atheros",
        0x1c2c => "Silicon Motion",
        0x106b => "Apple",
        _ => return format!("Vendor 0x{vendor:04x}"),
    };
    name.to_string()
}

/// Modern virtio PCI device id (0x1040 + virtio type) -> description.
pub fn virtio_device_name(device: u32) -> Option<&'static str> {
    Some(match device {
        0x1000 | 0x1041 => "Virtio network adapter",
        0x1001 | 0x1042 => "Virtio storage controller",
        0x1003 | 0x1043 => "Virtio console",
        0x1005 | 0x1044 => "Virtio entropy device",
        0x1045 => "Virtio memory balloon",
        0x1048 => "Virtio SCSI controller",
        0x1049 => "Virtio 9p transport",
        0x1050 => "Virtio GPU",
        0x1052 => "Virtio input device",
        0x1053 => "Virtio socket device",
        0x1054 => "Virtio crypto device",
        0x1057 => "Virtio IOMMU",
        0x1058 => "Virtio memory device",
        0x1059 => "Virtio sound device",
        0x105a => "Virtio filesystem device",
        0x105b => "Virtio persistent memory device",
        _ => return None,
    })
}

/// PCI class code (24-bit) -> (category, description).
pub fn pci_class_info(class: u32) -> (Category, &'static str) {
    let base = (class >> 16) & 0xff;
    let sub = (class >> 8) & 0xff;
    match (base, sub) {
        (0x01, 0x01) => (Category::Storage, "IDE controller"),
        (0x01, 0x06) => (Category::Storage, "SATA controller"),
        (0x01, 0x08) => (Category::Storage, "NVMe controller"),
        (0x01, _) => (Category::Storage, "Mass storage controller"),
        (0x02, 0x00) => (Category::Network, "Ethernet controller"),
        (0x02, 0x07) => (Category::Network, "InfiniBand controller"),
        (0x02, _) => (Category::Network, "Network controller"),
        (0x03, 0x00) => (Category::Display, "VGA compatible controller"),
        (0x03, 0x02) => (Category::Display, "3D controller"),
        (0x03, _) => (Category::Display, "Display controller"),
        (0x04, 0x01) => (Category::Audio, "Audio device"),
        (0x04, _) => (Category::Audio, "Multimedia controller"),
        (0x05, _) => (Category::System, "Memory controller"),
        (0x06, 0x00) => (Category::System, "Host bridge"),
        (0x06, 0x04) => (Category::System, "PCI bridge"),
        (0x06, _) => (Category::System, "Bridge device"),
        (0x07, _) => (Category::Other, "Communication controller"),
        (0x08, _) => (Category::System, "System peripheral"),
        (0x09, _) => (Category::Input, "Input device controller"),
        (0x0c, 0x03) => (Category::Usb, "USB controller"),
        (0x0c, _) => (Category::Other, "Serial bus controller"),
        (0x0d, _) => (Category::Network, "Wireless controller"),
        (0x0e, _) => (Category::Other, "Intelligent controller"),
        (0x10, _) => (Category::Other, "Encryption controller"),
        (0x11, _) => (Category::Other, "Signal processing controller"),
        (0xff, _) => (Category::Other, "Unclassified device"),
        _ => (Category::Other, "PCI device"),
    }
}

/// "0000:00:03.0" -> "PCI bus 0, device 3, function 0"
pub fn pci_location(address: &str) -> String {
    // Canonical sysfs form only: DDDD:BB:DD.F, hex, device <= 31,
    // function <= 7. Junk fields must not mint a clean-looking
    // "bus 0, device 0" location; they fall back to the raw text.
    let parts: Vec<&str> = address.split(|c| c == ':' || c == '.').collect();
    let field = |s: &str, width: usize| -> Option<u32> {
        if s.len() != width || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(s, 16).ok()
    };
    if parts.len() == 4 {
        if let (Some(_domain), Some(bus), Some(device), Some(function)) = (
            field(parts[0], 4),
            field(parts[1], 2),
            field(parts[2], 2).filter(|d| *d <= 31),
            field(parts[3], 1).filter(|f| *f <= 7),
        ) {
            return format!("PCI bus {bus}, device {device}, function {function}");
        }
    }
    format!("PCI {}", sanitize_untrusted(address, 256))
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CpuInfo {
    pub index: u32,
    pub model: String,
    pub vendor: String,
    pub mhz: Option<f64>,
    pub cache: String,
    pub cores: Option<u32>,
    pub microcode: String,
    pub flags: usize,
}

fn canonical_u32(s: &str) -> Option<u32> {
    foundation::text::canonical_u32_option(s)
}

pub fn parse_cpuinfo(text: &str) -> Vec<CpuInfo> {
    let mut cpus: Vec<CpuInfo> = Vec::new();
    let mut cur: Option<CpuInfo> = None;
    let mut seen: HashSet<&str> = HashSet::new();
    let mut seen_index: HashSet<u32> = HashSet::new();
    let mut index_ok = true;
    let mut index_seen = false;
    for line in text.lines().take(262_144).chain(std::iter::once("")) {
        let line = line.trim_matches(|c| c == ' ' || c == '\t');
        if line.is_empty() {
            if let Some(c) = cur.take() {
                // A block whose processor index was non-canonical,
                // or a duplicate index, is not a second CPU that
                // silently shares cpu:0's identity.
                if index_ok
                    && index_seen
                    && !c.model.is_empty()
                    && cpus.len() < 8192
                    && seen_index.insert(c.index)
                {
                    cpus.push(c);
                }
            }
            seen.clear();
            index_ok = true;
            index_seen = false;
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (
            k.trim_matches(|c| c == ' ' || c == '\t'),
            v.trim_matches(|c| c == ' ' || c == '\t'),
        );
        // First occurrence of each key wins; a repeated key later
        // in the block cannot rewrite the model/index already read.
        if !seen.insert(k) {
            continue;
        }
        let c = cur.get_or_insert_with(CpuInfo::default);
        match k {
            "processor" => {
                index_seen = true;
                match canonical_u32(v) {
                    Some(i) => c.index = i,
                    None => index_ok = false,
                }
            }
            "model name" | "Model" | "Hardware" => {
                if c.model.is_empty() {
                    c.model = sanitize_untrusted(v, 256);
                }
            }
            "vendor_id" => {
                c.vendor = sanitize_untrusted(
                    match v {
                        "AuthenticAMD" => "AMD",
                        "GenuineIntel" => "Intel",
                        other => other,
                    },
                    256,
                )
            }
            "cpu MHz" => {
                // Plain decimal only: inf/NaN/signs/exponents are
                // not a clock speed, and absurd values are junk.
                let shape_ok = {
                    let (i, f) = match v.split_once('.') {
                        Some((i, f)) => (i, Some(f)),
                        None => (v, None),
                    };
                    !i.is_empty()
                        && i.bytes().all(|b| b.is_ascii_digit())
                        && !(i.len() > 1 && i.starts_with('0'))
                        && f.is_none_or(|f| {
                            !f.is_empty() && f.len() <= 6 && f.bytes().all(|b| b.is_ascii_digit())
                        })
                };
                c.mhz = shape_ok
                    .then(|| v.parse::<f64>().ok())
                    .flatten()
                    .filter(|m| m.is_finite() && *m > 0.0 && *m <= 20_000.0);
            }
            "cache size" => c.cache = sanitize_untrusted(v, 256),
            "cpu cores" => {
                c.cores = canonical_u32(v).filter(|n| (1..=65_536).contains(n));
            }
            "microcode" => c.microcode = sanitize_untrusted(v, 256),
            "flags" | "Features" => {
                let uniq: HashSet<&str> = v.split_ascii_whitespace().take(4096).collect();
                c.flags = uniq.len();
            }
            _ => {}
        }
    }
    cpus
}

/// ALSA `/proc/asound/cards` first lines:
/// ` 0 [PCH            ]: HDA-Intel - HDA Intel PCH`
pub fn parse_asound_cards(text: &str) -> Vec<(u32, String, String)> {
    let mut out: Vec<(u32, String, String)> = Vec::new();
    let mut seen_idx: HashSet<u32> = HashSet::new();
    for line in text.lines().take(8192) {
        let t = line.trim_start_matches(|c| c == ' ' || c == '\t');
        let Some((num, rest)) = t.split_once(' ') else {
            continue;
        };
        // Canonical card index only (`+0`/`00` are not ALSA's
        // spelling), and a duplicate index never shadows the first.
        let Some(idx) = canonical_u32(num) else {
            continue;
        };
        if seen_idx.contains(&idx) || out.len() >= 1024 {
            continue;
        }
        if rest
            .trim_start_matches(|c| c == ' ' || c == '\t')
            .starts_with('[')
        {
            if let Some((_, after)) = rest.split_once("]:") {
                let after = after.trim_matches(|c| c == ' ' || c == '\t');
                let (driver, name) = match after.split_once(" - ") {
                    Some((d, n)) => (
                        sanitize_untrusted(d.trim_matches(|c| c == ' ' || c == '\t'), 256),
                        sanitize_untrusted(n.trim_matches(|c| c == ' ' || c == '\t'), 256),
                    ),
                    None => (String::new(), sanitize_untrusted(after, 256)),
                };
                if !name.is_empty() {
                    seen_idx.insert(idx);
                    out.push((idx, name, driver));
                }
            }
        }
    }
    out
}

// ---------- enumeration ----------

fn read_trim(root: &Path, path: &Path) -> Option<String> {
    // Bounded + sanitized: sysfs strings are untrusted (USB/DMI
    // descriptors can carry control/bidi chars and be huge in a
    // fixture/hostile tree); cap at 64KiB read, 512 chars kept.
    // Canonical containment: a symlinked attribute (or a symlinked
    // device directory) must not redirect the read outside the
    // enumeration root. Real sysfs device dirs are symlinks into
    // /sys/devices, which is still under the /sys root.
    read_contained_text(root, path, 64 * 1024)
        .map(|s| sanitize_untrusted(s.trim().trim_matches('\0').trim(), 512))
        .filter(|s| !s.is_empty())
}

fn list_sorted(dir: &Path) -> Vec<String> {
    // Sanitized names are reused as path components/ids, so a name
    // that sanitizes to `.`/`..`/a separator, or collides with
    // another entry after sanitizing/truncation, must not redirect
    // enumeration to a different directory: drop it entirely.
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .take(65_536)
                .filter_map(|e| {
                    // Non-UTF8 names are refused outright: a lossy
                    // name reused as a path component/id would point
                    // at a different (or no) directory.
                    let raw = e.file_name().into_string().ok()?;
                    let clean = sanitize_untrusted(&raw, 256);
                    if clean != raw
                        || clean.is_empty()
                        || clean == "."
                        || clean == ".."
                        || clean.contains(['/', '\\'])
                    {
                        None
                    } else {
                        Some(clean)
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    names.dedup();
    // Cap after sorting so the retained set is deterministic, not
    // readdir-order dependent.
    names.truncate(8192);
    names
}

fn driver_of(sys: &Path, device_dir: &Path) -> Option<String> {
    // Canonical containment, like read_trim: the `driver` symlink
    // must resolve inside the enumeration root's drivers tree. A
    // link escaping the root (fixture/hostile tree, swapped node)
    // is not evidence a driver is bound, and its basename must
    // not be reused as a module path by driver_version.
    let root = std::fs::canonicalize(sys).ok()?;
    let target = std::fs::canonicalize(device_dir.join("driver")).ok()?;
    if !target.starts_with(&root) || !target.is_dir() {
        return None;
    }
    // A driver symlink must point into a drivers tree; any other
    // target basename is not evidence a driver is bound. Judged
    // on the canonical path, so `drivers/../../elsewhere`
    // spellings cannot fake the component.
    if !target.components().any(|c| c.as_os_str() == "drivers") {
        return None;
    }
    // Refuse non-UTF8 / sanitize-changing names: a lossy name
    // reused as a module path attributes another module's version.
    let name = target.file_name()?.to_str()?;
    (!name.is_empty() && name != "." && name != ".." && sanitize_untrusted(name, 257) == name)
        .then(|| name.to_string())
}

fn driver_version(sys: &Path, driver: &Option<String>) -> Option<String> {
    let d = driver.as_ref()?;
    read_trim(
        sys,
        &sys.join("module").join(d.replace('-', "_")).join("version"),
    )
}
fn props(pairs: Vec<(&str, Option<String>)>) -> Vec<(String, String)> {
    pairs
        .into_iter()
        .filter_map(|(k, v)| v.filter(|s| !s.is_empty()).map(|v| (k.to_string(), v)))
        .collect()
}

/// Enumerate from explicit sys/proc roots (fixture-testable).
pub fn enumerate_from(sys: &Path, proc_: &Path) -> Vec<Device> {
    let mut out = Vec::new();
    enumerate_cpus(proc_, &mut out);
    enumerate_pci(sys, &mut out);
    enumerate_usb(sys, &mut out);
    enumerate_net(sys, &mut out);
    enumerate_block(sys, &mut out);
    enumerate_input(sys, &mut out);
    enumerate_drm(sys, &mut out);
    enumerate_sound(sys, proc_, &mut out);
    enumerate_power(sys, &mut out);
    enumerate_thermal(sys, &mut out);
    enumerate_bluetooth(sys, &mut out);
    enumerate_dmi(sys, &mut out);
    sort_devices(&mut out);
    out
}

/// Enumerate the host. Linux reads real `/sys` + `/proc`; Windows
/// uses SetupAPI; macOS parses `system_profiler`.
pub fn enumerate_devices() -> Vec<Device> {
    #[cfg(target_os = "linux")]
    {
        enumerate_from(Path::new("/sys"), Path::new("/proc"))
    }
    #[cfg(windows)]
    {
        let mut devices = winmac::enumerate_windows();
        sort_devices(&mut devices);
        devices
    }
    #[cfg(target_os = "macos")]
    {
        let mut devices = winmac::enumerate_macos();
        sort_devices(&mut devices);
        devices
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        Vec::new()
    }
}

pub fn platform_note() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "Linux: devices enumerated live from /sys and /proc."
    }
    #[cfg(windows)]
    {
        "Windows: devices enumerated live via SetupAPI/CfgMgr32 (unverified on hardware)."
    }
    #[cfg(target_os = "macos")]
    {
        "macOS: devices enumerated via system_profiler (unverified on hardware); actions are not implemented."
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        "Device enumeration is not implemented on this platform yet."
    }
}

fn enumerate_bluetooth(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/bluetooth");
    for name in list_sorted(&base) {
        if !name.starts_with("hci") || name.contains(':') {
            continue;
        }
        let dir = base.join(&name);
        let address = read_trim(sys, &dir.join("address"));
        let driver = driver_of(sys, &dir);
        out.push(Device {
            id: format!("bluetooth:{name}"),
            name: format!("Bluetooth adapter {name}"),
            category: Category::Network,
            // Presence in sysfs is not proof the adapter works; only a
            // bound driver earns Working (adapter up/down is not read).
            status: if driver.is_some() {
                Status::Working
            } else {
                Status::NoDriver
            },
            manufacturer: None,
            driver: driver.clone(),
            bus: "bluetooth".into(),
            location: format!("Bluetooth {name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Address", address),
                ("Driver version", driver_version(sys, &driver)),
            ]),
        });
    }
}
fn enumerate_cpus(proc_: &Path, out: &mut Vec<Device>) {
    let Some(text) = read_contained_text(proc_, &proc_.join("cpuinfo"), 4 * 1024 * 1024) else {
        return;
    };
    let cpus = parse_cpuinfo(&text);
    let total = cpus.len();
    for cpu in cpus {
        let mut p = vec![
            ("Logical processor", Some(cpu.index.to_string())),
            ("Logical processors total", Some(total.to_string())),
        ];
        if let Some(mhz) = cpu.mhz {
            p.push(("Current speed", Some(format!("{:.2} GHz", mhz / 1000.0))));
        }
        p.push(("Cache", Some(cpu.cache.clone())));
        p.push(("Cores per socket", cpu.cores.map(|c| c.to_string())));
        p.push(("Microcode", Some(cpu.microcode.clone())));
        if cpu.flags > 0 {
            p.push(("Feature flags", Some(cpu.flags.to_string())));
        }
        out.push(Device {
            id: format!("cpu:{}", cpu.index),
            name: sanitize_untrusted(&cpu.model, 256),
            category: Category::Processors,
            status: Status::Working,
            manufacturer: (!cpu.vendor.is_empty()).then(|| sanitize_untrusted(&cpu.vendor, 256)),
            driver: None,
            bus: "cpu".into(),
            location: format!("Processor {}", cpu.index),
            sysfs_path: None,
            properties: props(p),
        });
    }
}

fn enumerate_pci(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("bus/pci/devices");
    for addr in list_sorted(&base) {
        let dir = base.join(&addr);
        // Missing/unparseable identity fields stay missing: no
        // fabricated 0000:0000 vendor/device, no invented class.
        // Vendor 0 is not a real PCI vendor id either.
        let vendor = read_trim(sys, &dir.join("vendor"))
            .and_then(|s| parse_hex_u32(&s))
            .filter(|v| *v != 0 && *v <= 0xffff);
        let device = read_trim(sys, &dir.join("device"))
            .and_then(|s| parse_hex_u32(&s))
            .filter(|v| *v <= 0xffff);
        let class = read_trim(sys, &dir.join("class")).and_then(|s| parse_hex_u32(&s));
        let identity_complete = vendor.is_some() && device.is_some() && class.is_some();
        let (category, desc) = match class {
            Some(c) => pci_class_info(c),
            None => (Category::Other, "PCI device"),
        };
        let vendor_name = vendor.map(pci_vendor_name);
        let name = match (&vendor_name, vendor, device) {
            (Some(vn), Some(0x1af4), Some(dev)) => match virtio_device_name(dev) {
                Some(v) => format!("{vn} {v}"),
                None => format!("{vn} {desc}"),
            },
            (Some(vn), _, _) => format!("{vn} {desc}"),
            (None, _, _) => desc.to_string(),
        };
        let driver = driver_of(sys, &dir);
        let enabled = read_trim(sys, &dir.join("enable"));
        // Host bridges etc. report enable=0 with no driver bound; that
        // is "no driver", not a user-disabled device. An incomplete
        // identity is Unknown, never Working/NoDriver by default.
        let status = if !identity_complete {
            Status::Unknown
        } else if enabled.as_deref() == Some("0") && driver.is_some() {
            Status::Disabled
        } else if driver.is_some() && enabled.as_deref() == Some("1") {
            Status::Working
        } else if driver.is_some() {
            // Driver bound but enable missing/garbage: not proof
            // the device is working.
            Status::Unknown
        } else {
            Status::NoDriver
        };
        let subsystem = match (
            read_trim(sys, &dir.join("subsystem_vendor")),
            read_trim(sys, &dir.join("subsystem_device")),
        ) {
            (Some(v), Some(d)) => Some(format!("{v}:{d}")),
            _ => None,
        };
        out.push(Device {
            id: format!("pci:{addr}"),
            name,
            category,
            status,
            manufacturer: vendor_name,
            driver: driver.clone(),
            bus: "pci".into(),
            location: pci_location(&addr),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("PCI address", Some(addr.clone())),
                (
                    "Vendor / device ID",
                    match (vendor, device) {
                        (Some(v), Some(d)) => Some(format!("{v:04x}:{d:04x}")),
                        _ => None,
                    },
                ),
                ("Class code", class.map(|c| format!("{c:06x}"))),
                ("Subsystem", subsystem),
                ("IRQ", read_trim(sys, &dir.join("irq"))),
                ("Modalias", read_trim(sys, &dir.join("modalias"))),
                ("Enabled (sysfs)", enabled),
                ("Revision", read_trim(sys, &dir.join("revision"))),
                ("Driver version", driver_version(sys, &driver)),
            ]),
        });
    }
}

fn enumerate_usb(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("bus/usb/devices");
    for name in list_sorted(&base) {
        if name.contains(':') {
            continue; // interface, not a device
        }
        let dir = base.join(&name);
        let Some(vid) = read_trim(sys, &dir.join("idVendor")) else {
            continue;
        };
        let pid = read_trim(sys, &dir.join("idProduct"));
        let product = read_trim(sys, &dir.join("product"));
        let manufacturer = read_trim(sys, &dir.join("manufacturer"));
        let authorized = read_trim(sys, &dir.join("authorized"));
        // Only an exact "1"/"0" is evidence; garbage or a missing
        // authorized file is Unknown, not Working by default.
        let status = match authorized.as_deref() {
            Some("1") => Status::Working,
            Some("0") => Status::Disabled,
            _ => Status::Unknown,
        };
        let vendor_product = match (
            parse_hex_u32(&vid).filter(|v| *v != 0 && *v <= 0xffff),
            pid.as_deref()
                .and_then(parse_hex_u32)
                .filter(|v| *v <= 0xffff),
        ) {
            (Some(v), Some(p)) => Some(format!("{v:04x}:{p:04x}")),
            _ => None,
        };
        out.push(Device {
            id: format!("usb:{name}"),
            name: product.clone().unwrap_or_else(|| match &vendor_product {
                Some(vp) => format!("USB device {vp}"),
                None => format!("USB device {name}"),
            }),
            category: Category::Usb,
            status,
            manufacturer,
            driver: driver_of(sys, &dir),
            bus: "usb".into(),
            location: format!("USB {name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Vendor / product ID", vendor_product),
                ("Serial", read_trim(sys, &dir.join("serial"))),
                (
                    "Speed",
                    read_trim(sys, &dir.join("speed")).map(|s| format!("{s} Mbit/s")),
                ),
                ("Device class", read_trim(sys, &dir.join("bDeviceClass"))),
                ("Authorized (sysfs)", authorized),
            ]),
        });
    }
}

fn enumerate_net(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/net");
    for name in list_sorted(&base) {
        let dir = base.join(&name);
        let operstate = read_trim(sys, &dir.join("operstate"));
        let speed = read_trim(sys, &dir.join("speed")).filter(|s| s != "-1");
        let driver = driver_of(sys, &dir.join("device"));
        out.push(Device {
            id: format!("net:{name}"),
            name: format!("Network interface {name}"),
            category: Category::Network,
            // Only operstate "up" is Working. "down", "unknown",
            // missing, or garbage link state is Unknown, not a
            // working adapter by presence alone.
            status: if operstate.as_deref() == Some("up") {
                Status::Working
            } else {
                Status::Unknown
            },
            manufacturer: None,
            driver,
            bus: "net".into(),
            location: format!("Interface {name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("MAC address", read_trim(sys, &dir.join("address"))),
                ("Link state", operstate),
                ("Speed", speed.map(|s| format!("{s} Mbit/s"))),
                ("Duplex", read_trim(sys, &dir.join("duplex"))),
                ("MTU", read_trim(sys, &dir.join("mtu"))),
                (
                    "Type",
                    read_trim(sys, &dir.join("type")).map(|t| match t.as_str() {
                        "1" => "Ethernet".to_string(),
                        "772" => "Loopback".to_string(),
                        other => other.to_string(),
                    }),
                ),
            ]),
        });
    }
}

fn enumerate_block(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/block");
    for name in list_sorted(&base) {
        if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("dm-") {
            continue; // virtual devices, not physical disks
        }
        let dir = base.join(&name);
        if dir.join("partition").exists() {
            continue; // partitions are volumes, not disk drives
        }
        let sectors: u64 = read_trim(sys, &dir.join("size"))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let model = read_trim(sys, &dir.join("device/model"));
        let vendor = read_trim(sys, &dir.join("device/vendor"));
        let rotational = read_trim(sys, &dir.join("queue/rotational"));
        let kind = match rotational.as_deref() {
            Some("0") => "Solid state / virtual disk",
            Some("1") => "Rotational disk",
            _ => "Disk drive",
        };
        let driver = driver_of(sys, &dir.join("device"));
        let display = match (&vendor, &model) {
            (Some(v), Some(m)) => format!("{v} {m}"),
            (None, Some(m)) => m.clone(),
            _ if driver.as_deref().map_or(false, |d| d.contains("virtio")) => {
                format!("Virtio disk {name}")
            }
            _ if name.starts_with("pmem") => format!("Persistent memory {name}"),
            _ => format!("{kind} {name}"),
        };
        out.push(Device {
            id: format!("block:{name}"),
            name: display,
            category: Category::Storage,
            status: Status::Working,
            manufacturer: vendor,
            driver,
            bus: "block".into(),
            location: format!("/dev/{name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Device node", Some(format!("/dev/{name}"))),
                (
                    "Capacity",
                    (sectors > 0).then(|| human_bytes(sectors.saturating_mul(512))),
                ),
                ("Media type", Some(kind.to_string())),
                ("Model", model),
                ("Serial", read_trim(sys, &dir.join("device/serial"))),
                ("Removable", read_trim(sys, &dir.join("removable"))),
                ("Read-only", read_trim(sys, &dir.join("ro"))),
            ]),
        });
    }
}

fn enumerate_input(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/input");
    for name in list_sorted(&base) {
        if !name.starts_with("event") {
            continue;
        }
        let dir = base.join(&name);
        let dev = dir.join("device");
        let Some(dev_name) = read_trim(sys, &dev.join("name")) else {
            continue;
        };
        out.push(Device {
            id: format!("input:{name}"),
            name: dev_name,
            category: Category::Input,
            status: Status::Working,
            manufacturer: None,
            driver: driver_of(sys, &dev),
            bus: "input".into(),
            location: format!("/dev/input/{name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Device node", Some(format!("/dev/input/{name}"))),
                ("Physical path", read_trim(sys, &dev.join("phys"))),
                ("Unique ID", read_trim(sys, &dev.join("uniq"))),
                (
                    "Vendor / product ID",
                    match (
                        read_trim(sys, &dev.join("id/vendor")),
                        read_trim(sys, &dev.join("id/product")),
                    ) {
                        (Some(v), Some(p)) => Some(format!("{v}:{p}")),
                        _ => None,
                    },
                ),
            ]),
        });
    }
}

fn enumerate_drm(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/drm");
    let all = list_sorted(&base);
    // Group connectors by card in one linear pass; scanning the
    // whole listing per card was quadratic in connector count.
    let cards: Vec<&String> = all
        .iter()
        .filter(|n| n.starts_with("card") && !n.contains('-'))
        .collect();
    let card_set: HashSet<&str> = cards.iter().map(|c| c.as_str()).collect();
    let mut connectors_by_card: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for conn in &all {
        let Some((card, _rest)) = conn.split_once('-') else {
            continue;
        };
        if !card_set.contains(card) {
            continue;
        }
        let entry = connectors_by_card.entry(card).or_default();
        if entry.len() >= 64 {
            continue;
        }
        if let Some(st) = read_trim(sys, &base.join(conn).join("status")) {
            entry.push(format!("{conn}: {st}"));
        }
    }
    for name in cards {
        let dir = base.join(name);
        let driver = driver_of(sys, &dir.join("device"));
        let connectors = connectors_by_card.get(name.as_str());
        out.push(Device {
            id: format!("drm:{name}"),
            name: format!("Display adapter {name}"),
            category: Category::Display,
            status: if driver.is_some() {
                Status::Working
            } else {
                Status::NoDriver
            },
            manufacturer: None,
            driver,
            bus: "drm".into(),
            location: format!("/dev/dri/{name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Device node", Some(format!("/dev/dri/{name}"))),
                (
                    "Connectors",
                    connectors.filter(|c| !c.is_empty()).map(|c| c.join(", ")),
                ),
            ]),
        });
    }
}

fn enumerate_sound(sys: &Path, proc_: &Path, out: &mut Vec<Device>) {
    if let Some(text) = read_contained_text(proc_, &proc_.join("asound/cards"), 256 * 1024) {
        let cards = parse_asound_cards(&text);
        if !cards.is_empty() {
            for (idx, name, driver) in cards {
                out.push(Device {
                    id: format!("sound:card{idx}"),
                    name: sanitize_untrusted(&name, 256),
                    category: Category::Audio,
                    status: Status::Working,
                    manufacturer: None,
                    driver: (!driver.is_empty()).then(|| sanitize_untrusted(&driver, 256)),
                    bus: "sound".into(),
                    location: format!("ALSA card {idx}"),
                    sysfs_path: Some(
                        sys.join(format!("class/sound/card{idx}"))
                            .to_string_lossy()
                            .into_owned(),
                    ),
                    properties: props(vec![("ALSA card", Some(idx.to_string()))]),
                });
            }
            return;
        }
    }
    let base = sys.join("class/sound");
    for name in list_sorted(&base) {
        if !name.starts_with("card") {
            continue;
        }
        let dir = base.join(&name);
        let id = read_trim(sys, &dir.join("id")).unwrap_or_else(|| name.clone());
        out.push(Device {
            id: format!("sound:{name}"),
            name: format!("Audio device {id}"),
            category: Category::Audio,
            status: Status::Working,
            manufacturer: None,
            driver: driver_of(sys, &dir.join("device")),
            bus: "sound".into(),
            location: format!("ALSA {name}"),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![("Card ID", Some(id))]),
        });
    }
}

fn enumerate_power(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/power_supply");
    for name in list_sorted(&base) {
        let dir = base.join(&name);
        let kind = read_trim(sys, &dir.join("type")).unwrap_or_else(|| "Power supply".into());
        let model = read_trim(sys, &dir.join("model_name"));
        out.push(Device {
            id: format!("power:{name}"),
            name: model.clone().unwrap_or_else(|| format!("{kind} {name}")),
            category: Category::Power,
            status: Status::Working,
            manufacturer: read_trim(sys, &dir.join("manufacturer")),
            driver: None,
            bus: "power".into(),
            location: name.clone(),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Type", Some(kind)),
                (
                    "Charge",
                    read_trim(sys, &dir.join("capacity")).map(|c| format!("{c}%")),
                ),
                ("State", read_trim(sys, &dir.join("status"))),
                ("Model", model),
                ("Serial", read_trim(sys, &dir.join("serial_number"))),
            ]),
        });
    }
}

fn enumerate_thermal(sys: &Path, out: &mut Vec<Device>) {
    let base = sys.join("class/thermal");
    for name in list_sorted(&base) {
        if !name.starts_with("thermal_zone") {
            continue;
        }
        let dir = base.join(&name);
        let kind = read_trim(sys, &dir.join("type")).unwrap_or_else(|| name.clone());
        let temp = read_trim(sys, &dir.join("temp"))
            .and_then(|s| s.parse::<i64>().ok())
            .map(|milli| format!("{:.1} °C", milli as f64 / 1000.0));
        out.push(Device {
            id: format!("thermal:{name}"),
            name: format!("Thermal zone {kind}"),
            category: Category::System,
            status: Status::Working,
            manufacturer: None,
            driver: None,
            bus: "thermal".into(),
            location: name.clone(),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Sensor type", Some(kind)),
                ("Temperature", temp),
                ("Policy", read_trim(sys, &dir.join("policy"))),
            ]),
        });
    }
}

fn enumerate_dmi(sys: &Path, out: &mut Vec<Device>) {
    let dir = sys.join("class/dmi/id");
    let vendor = read_trim(sys, &dir.join("sys_vendor"));
    let product = read_trim(sys, &dir.join("product_name"));
    if vendor.is_none() && product.is_none() {
        return;
    }
    let name = match (&vendor, &product) {
        (Some(v), Some(p)) if !p.to_ascii_lowercase().contains(&v.to_ascii_lowercase()) => {
            format!("{v} {p}")
        }
        (Some(v), Some(p)) => {
            let _ = v;
            p.clone()
        }
        (Some(v), None) => v.clone(),
        (None, Some(p)) => p.clone(),
        _ => unreachable!(),
    };
    out.push(Device {
        id: "system:dmi".into(),
        name,
        category: Category::System,
        status: Status::Working,
        manufacturer: vendor,
        driver: None,
        bus: "dmi".into(),
        location: "System board".into(),
        sysfs_path: Some(dir.to_string_lossy().into_owned()),
        properties: props(vec![
            ("Product", product),
            (
                "Product version",
                read_trim(sys, &dir.join("product_version")),
            ),
            (
                "Product family",
                read_trim(sys, &dir.join("product_family")),
            ),
            ("Board", read_trim(sys, &dir.join("board_name"))),
            ("BIOS vendor", read_trim(sys, &dir.join("bios_vendor"))),
            ("BIOS version", read_trim(sys, &dir.join("bios_version"))),
            ("BIOS date", read_trim(sys, &dir.join("bios_date"))),
            // Deliberately no product_serial: serials stay out of the UI,
            // screenshots and agent output by default.
        ]),
    });
    if let Some(bios) = read_trim(sys, &dir.join("bios_version")) {
        out.push(Device {
            id: "firmware:bios".into(),
            name: format!(
                "{} firmware {}",
                read_trim(sys, &dir.join("bios_vendor")).unwrap_or_else(|| "System".into()),
                bios
            ),
            category: Category::Firmware,
            status: Status::Working,
            manufacturer: read_trim(sys, &dir.join("bios_vendor")),
            driver: None,
            bus: "dmi".into(),
            location: "System firmware".into(),
            sysfs_path: Some(dir.to_string_lossy().into_owned()),
            properties: props(vec![
                ("Version", Some(bios)),
                ("Release date", read_trim(sys, &dir.join("bios_date"))),
            ]),
        });
    }
}

// ---------- semantic agent API: actions, permissions, audit, undo ----------

/// Shared suite permission level (crabby-agent-types) under the
/// historical name. Device actions use ReadOnly < Operator < Admin;
/// the shared `Deny`/`ReadWrite` levels simply order around them.
pub type Permission = crabby_agent_types::PermissionLevel;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Enable,
    Disable,
    Uninstall,
    UpdateDriver,
    /// Global: rescan buses for hardware changes (no device id).
    Rescan,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::Enable => "Enable device",
            Action::Disable => "Disable device",
            Action::Uninstall => "Uninstall device",
            Action::UpdateDriver => "Update driver",
            Action::Rescan => "Scan for hardware changes",
        }
    }
    pub fn required_permission(self) -> Permission {
        match self {
            Action::Enable | Action::Disable | Action::Rescan => Permission::Operator,
            Action::Uninstall | Action::UpdateDriver => Permission::Admin,
        }
    }
    pub fn needs_confirmation(self) -> bool {
        // Enable is weakening (it silently reverses a confirmed
        // Disable of e.g. a camera/NIC), so it confirms too.
        // Rescan confirms conditionally: see
        // `DeviceManager::rescan_needs_confirmation`.
        matches!(
            self,
            Action::Enable | Action::Disable | Action::Uninstall | Action::UpdateDriver
        )
    }
    pub fn inverse(self) -> Option<Action> {
        match self {
            Action::Enable => Some(Action::Disable),
            Action::Disable => Some(Action::Enable),
            // A removed PCI/USB device comes back on bus rescan.
            Action::Uninstall => Some(Action::Rescan),
            Action::UpdateDriver | Action::Rescan => None,
        }
    }
}

/// Whether `action` makes sense for `device` at all (before permission
/// and confirmation checks). Err carries the human reason.
pub fn can_perform(device: &Device, action: Action) -> Result<(), String> {
    match action {
        Action::Enable if device.status != Status::Disabled => Err(format!(
            "{} is not disabled",
            redact_device_field_capped(device, &device.name, 256)
        )),
        Action::Disable if device.status == Status::Disabled => Err(format!(
            "{} is already disabled",
            redact_device_field_capped(device, &device.name, 256)
        )),
        Action::Disable
            if matches!(
                device.category,
                Category::Processors | Category::Firmware | Category::System
            ) =>
        {
            Err(format!(
                "{} devices cannot be disabled from Device Manager",
                device.category.short_label()
            ))
        }
        Action::Uninstall
            if matches!(
                device.category,
                Category::Processors | Category::Firmware | Category::System
            ) =>
        {
            Err(format!(
                "{} devices cannot be uninstalled from Device Manager",
                device.category.short_label()
            ))
        }
        Action::Uninstall if !matches!(device.bus.as_str(), "pci" | "usb") => Err(format!(
            "uninstall is only supported for PCI/USB devices, not {} devices",
            redact_device_field_capped(device, &device.bus, 64)
        )),
        Action::Enable
            if matches!(
                device.category,
                Category::Processors | Category::Firmware | Category::System
            ) =>
        {
            Err(format!(
                "{} devices cannot be enabled from Device Manager",
                device.category.short_label()
            ))
        }
        Action::UpdateDriver
            if matches!(
                device.category,
                Category::Processors | Category::Firmware | Category::System
            ) =>
        {
            Err(format!(
                "{} devices have no loadable driver to update",
                device.category.short_label()
            ))
        }
        Action::Rescan => Err("rescan is a global action, not a per-device action".into()),
        _ => Ok(()),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActionError {
    NotFound(String),
    PermissionDenied {
        needed: Permission,
        have: Permission,
    },
    ConfirmationRequired(Action),
    NotApplicable(String),
    NotImplemented(String),
    Failed(String),
}

impl std::fmt::Display for ActionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ActionError::NotFound(id) => write!(f, "no device with id {id:?}"),
            ActionError::PermissionDenied { needed, have } => write!(
                f,
                "permission denied: needs {}, actor has {}",
                needed.label(),
                have.label()
            ),
            ActionError::ConfirmationRequired(a) => {
                write!(f, "{} requires explicit confirmation", a.label())
            }
            ActionError::NotApplicable(m) => write!(f, "{m}"),
            ActionError::NotImplemented(m) => write!(f, "not implemented: {m}"),
            ActionError::Failed(m) => write!(f, "{m}"),
        }
    }
}
impl std::error::Error for ActionError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionOutcome {
    pub action: Action,
    pub device_id: Option<String>,
    pub message: String,
    pub undoable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub actor: String,
    pub permission: Permission,
    pub action: Action,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub result: Result<String, String>,
}

impl AuditEntry {
    /// Project onto the shared audit shape for suite-wide trails.
    pub fn to_shared(&self, at_unix: i64) -> crabby_agent_types::AuditEntry {
        // Defense in depth: entries recorded through
        // DeviceManager are already redacted, but AuditEntry's
        // fields are public, so a hand-built entry must not carry
        // a raw win serial / secret shape into the shared trail.
        let raw_id = self.device_id.as_deref().unwrap_or("");
        let redact = |v: &str| {
            cap_audit_field(&redact_bare_text(&crate::inventory::redact_win_field(
                raw_id, v,
            )))
        };
        let (ok, detail) = match &self.result {
            Ok(m) => (true, redact(m)),
            Err(m) => (false, redact(m)),
        };
        let mut entry =
            crabby_agent_types::AuditEntry::new(at_unix, self.action.label(), detail, ok, "");
        entry.seq = self.seq;
        entry.actor = redact(&self.actor);
        entry.target = self
            .device_id
            .as_deref()
            .map(|id| cap_audit_field(&redact_bare_id(id)))
            .unwrap_or_default();
        entry
    }
}

impl From<ActionError> for crabby_agent_types::AgentError {
    fn from(e: ActionError) -> Self {
        use crabby_agent_types::AgentError as E;
        match e {
            // A device id is not a filesystem path; never hand it
            // downstream as one.
            ActionError::NotFound(_id) => E::NotFound {
                path: std::path::PathBuf::new(),
            },
            ActionError::PermissionDenied { needed, have } => E::PermissionDenied {
                reason: format!("needs {}, actor has {}", needed.label(), have.label()),
            },
            ActionError::ConfirmationRequired(a) => E::ConfirmationRequired {
                action: a.label().to_string(),
            },
            ActionError::NotApplicable(m) => E::InvalidInput { reason: m },
            ActionError::NotImplemented(m) => E::NotImplemented { reason: m },
            ActionError::Failed(m) => E::Io { reason: m },
        }
    }
}

/// Executes an already-authorized, already-confirmed action. The real
/// implementation is the crate-private system executor (reached via
/// [`DeviceManager::system`]); tests inject a fake.
pub trait ActionExecutor: Send {
    fn execute(&mut self, device: Option<&Device>, action: Action) -> Result<String, ActionError>;
}

pub(crate) struct SystemExecutor;

impl ActionExecutor for SystemExecutor {
    fn execute(&mut self, device: Option<&Device>, action: Action) -> Result<String, ActionError> {
        if action == Action::UpdateDriver {
            return Err(ActionError::NotImplemented(
                "driver update needs a driver-store backend, which does not exist yet; \
                 install drivers through your OS package manager"
                    .into(),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            linux_execute(device, action)
        }
        #[cfg(windows)]
        {
            winmac::execute_windows(device, action)
        }
        #[cfg(target_os = "macos")]
        {
            let _ = device;
            Err(ActionError::NotImplemented(
                "device actions are not implemented on macOS (enumeration via system_profiler is read-only; no IOKit mutation)".into(),
            ))
        }
        #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
        {
            let _ = device;
            Err(ActionError::NotImplemented(platform_note().into()))
        }
    }
}

#[cfg(target_os = "linux")]
fn sysfs_write(path: &Path, value: &str, what: &str) -> Result<String, ActionError> {
    std::fs::write(path, value).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            ActionError::Failed(format!(
                "permission denied writing {} ({} needs root/elevated privileges)",
                path.display(),
                what
            ))
        } else {
            ActionError::Failed(format!("writing {} failed: {e}", path.display()))
        }
    })?;
    Ok(format!("{what}: wrote {value:?} to {}", path.display()))
}

/// Verify a PCI/USB record's claimed vendor/device (or
/// vendor/product) identity against the values read back from the
/// sysfs node about to be written. The record property is required:
/// a record without one, with an unparseable one, or one that does
/// not match the node (device swapped at the same address/port) is
/// refused rather than acted on.
#[allow(dead_code)]
fn verify_vendor_identity(
    record: Option<&str>,
    sysfs_first: Option<&str>,
    sysfs_second: Option<&str>,
) -> Result<(), String> {
    let parse_pair = |v: &str| -> Option<(u32, u32)> {
        let (a, b) = v.split_once(':')?;
        Some((parse_hex_u32(a)?, parse_hex_u32(b)?))
    };
    let (want_a, want_b) = record
        .and_then(parse_pair)
        .ok_or("record has no usable vendor/device identity property")?;
    let got_a = sysfs_first
        .and_then(parse_hex_u32)
        .ok_or("sysfs vendor id is missing or unparseable")?;
    let got_b = sysfs_second
        .and_then(parse_hex_u32)
        .ok_or("sysfs device/product id is missing or unparseable")?;
    if want_a == 0 || want_a > 0xffff || want_b > 0xffff || got_a == 0 {
        return Err("vendor/device identity is out of range".into());
    }
    if (want_a, want_b) != (got_a, got_b) {
        return Err(format!(
            "record identity {want_a:04x}:{want_b:04x} does not match sysfs node {got_a:04x}:{got_b:04x}"
        ));
    }
    Ok(())
}

/// Whether a PCI class is protected from disable/uninstall,
/// derived from the class code itself (not the record's claimed
/// category): host/PCI bridges (0x06), memory controllers (0x05),
/// and system peripherals (0x08) all map to the System category
/// that `can_perform` protects.
#[allow(dead_code)]
fn pci_protected_for_action(class: u32, action: Action) -> bool {
    matches!(action, Action::Disable | Action::Uninstall)
        && matches!(
            pci_class_info(class).0,
            Category::Processors | Category::Firmware | Category::System
        )
}

#[cfg(target_os = "linux")]
fn linux_execute(device: Option<&Device>, action: Action) -> Result<String, ActionError> {
    if action == Action::Rescan {
        return sysfs_write(Path::new("/sys/bus/pci/rescan"), "1", "PCI bus rescan");
    }
    let device = device.ok_or_else(|| ActionError::NotFound("<none>".into()))?;
    let base = device
        .sysfs_path
        .as_deref()
        .map(PathBuf::from)
        .ok_or_else(|| {
            ActionError::NotImplemented(format!("{} has no sysfs control path", device.name))
        })?;
    // The control-file write below must stay inside the real sysfs
    // device tree. `sysfs_path` normally comes from enumeration, but
    // `with_devices` accepts caller-supplied records; without this
    // check a crafted record could point enable/remove/authorized
    // writes at any same-named file the process can write (which,
    // when elevated for device control, is a privilege boundary).
    // Enumeration paths are /sys/bus/{pci,usb}/devices/<id>, whose
    // canonical form is under /sys/devices.
    let base = std::fs::canonicalize(&base)
        .map_err(|e| ActionError::Failed(format!("sysfs path {}: {e}", base.display())))?;
    if !base.starts_with("/sys/devices") {
        return Err(ActionError::Failed(format!(
            "refusing sysfs control write outside /sys/devices: {}",
            base.display()
        )));
    }
    // Bind target to displayed identity: canonical final component
    // must equal the id suffix (pci:<addr> / usb:<port>), so a
    // crafted/stale record cannot act on a different device.
    let (prefix, want) = device.id.split_once(':').unwrap_or(("", ""));
    let got = base.file_name().and_then(|s| s.to_str()).unwrap_or("");
    // ID prefix must agree with the claimed bus: `pci:1-2` pointing
    // at a USB node (or vice versa) is a wrong-target write.
    if prefix != device.bus || want.is_empty() || got != want {
        return Err(ActionError::Failed(format!(
            "refusing sysfs control write: path {} does not match device id {}",
            base.display(),
            device.id
        )));
    }
    // Verify the node really is that bus's device, and re-derive
    // protected PCI classes from sysfs (a crafted record claiming
    // category=Other for a host bridge must not disable it).
    match device.bus.as_str() {
        "pci" => {
            let vendor = read_trim(&base, &base.join("vendor"));
            let dev_id = read_trim(&base, &base.join("device"));
            let class = read_trim(&base, &base.join("class")).and_then(|c| parse_hex_u32(&c));
            let Some(class) = class else {
                return Err(ActionError::Failed(format!(
                    "refusing sysfs control write: {} is not a PCI device node",
                    base.display()
                )));
            };
            // Bind to the displayed identity: the node now at this
            // address must be the vendor/device the record claims.
            verify_vendor_identity(
                device.property_unique("Vendor / device ID"),
                vendor.as_deref(),
                dev_id.as_deref(),
            )
            .map_err(|e| {
                ActionError::Failed(format!(
                    "refusing sysfs control write for {}: {e}",
                    device.id
                ))
            })?;
            if pci_protected_for_action(class, action) {
                return Err(ActionError::NotApplicable(format!(
                    "refusing {} of protected PCI device {} (class {class:06x}, {})",
                    action.label(),
                    device.id,
                    pci_class_info(class).1
                )));
            }
        }
        "usb" => {
            let vendor = read_trim(&base, &base.join("idVendor"));
            let product = read_trim(&base, &base.join("idProduct"));
            verify_vendor_identity(
                device.property_unique("Vendor / product ID"),
                vendor.as_deref(),
                product.as_deref(),
            )
            .map_err(|e| {
                ActionError::Failed(format!(
                    "refusing sysfs control write for {}: {e}",
                    device.id
                ))
            })?;
            // Identical-model swap at the same port: when either
            // side reports a serial, both must agree exactly.
            let sysfs_serial = read_trim(&base, &base.join("serial"));
            if device.property_unique("Serial") != sysfs_serial.as_deref() {
                return Err(ActionError::Failed(format!(
                    "refusing sysfs control write for {}: serial identity does not match the device now at this port",
                    device.id
                )));
            }
        }
        _ => {}
    }
    let (file, value): (&str, &str) = match (device.bus.as_str(), action) {
        ("pci", Action::Enable) => ("enable", "1"),
        ("pci", Action::Disable) => ("enable", "0"),
        ("pci", Action::Uninstall) => ("remove", "1"),
        ("usb", Action::Enable) => ("authorized", "1"),
        ("usb", Action::Disable) => ("authorized", "0"),
        ("usb", Action::Uninstall) => ("remove", "1"),
        (bus, _) => {
            return Err(ActionError::NotImplemented(format!(
                "{} for {bus} devices on Linux (only PCI/USB sysfs control files are wired up)",
                action.label()
            )))
        }
    };
    sysfs_write(
        &base.join(file),
        value,
        &format!("{} {}", action.label(), device.display_name()),
    )
}

struct UndoRecord {
    device_id: Option<String>,
    inverse: Action,
    description: String,
    /// Permission the original action required; undoing an Admin
    /// uninstall (inverse: Operator rescan) still needs Admin.
    original_permission: Permission,
    /// Identity snapshot; a different device reusing the id after
    /// replug/refresh must not receive the inverse action.
    identity: Option<String>,
    device_name: Option<String>,
}
fn device_identity(d: &Device) -> String {
    // Hashed identity: the undo stack retains this for the life
    // of the manager, so it must not retain raw serial/MAC/unique
    // values, nor clone/sort/join an unbounded duplicate-row set
    // into a retained string. Two independent 64-bit FNV streams
    // over length-prefixed fields; duplicate identity rows are
    // combined order-independently (count + xor + sum of per-value
    // hashes), so a differing duplicate changes the identity
    // instead of hiding behind the first copy. Volatile fields
    // (name/driver/manufacturer) are excluded: a refresh after
    // disable unbinds the driver and must not void undo.
    fn hash_field(h: &mut (u64, u64), bytes: &[u8]) {
        for b in (bytes.len() as u64).to_le_bytes().iter().chain(bytes) {
            h.0 = (h.0 ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3);
            h.1 = (h.1 ^ u64::from(*b).rotate_left(23)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    let mut h = (0xcbf2_9ce4_8422_2325u64, 0x8422_2325_cbf2_9ce4u64);
    for f in [
        d.bus.as_str(),
        d.location.as_str(),
        d.sysfs_path.as_deref().unwrap_or(""),
    ] {
        hash_field(&mut h, f.as_bytes());
    }
    const IDENTITY_KEYS: [&str; 6] = [
        "Vendor / device ID",
        "Vendor / product ID",
        "Serial",
        "MAC address",
        "Address",
        "Unique ID",
    ];
    // One pass over the property list, not one per key.
    let mut agg = [(0u64, (0u64, 0u64), (0u64, 0u64)); 6];
    for (k, v) in &d.properties {
        if let Some(i) = IDENTITY_KEYS.iter().position(|key| k == key) {
            let mut vh = (0xcbf2_9ce4_8422_2325u64, 0x8422_2325_cbf2_9ce4u64);
            hash_field(&mut vh, v.as_bytes());
            let (count, xor, sum) = &mut agg[i];
            *count += 1;
            xor.0 ^= vh.0;
            xor.1 ^= vh.1;
            sum.0 = sum.0.wrapping_add(vh.0);
            sum.1 = sum.1.wrapping_add(vh.1);
        }
    }
    for (key, (count, xor, sum)) in IDENTITY_KEYS.iter().zip(agg) {
        hash_field(&mut h, key.as_bytes());
        for n in [count, xor.0, xor.1, sum.0, sum.1] {
            hash_field(&mut h, &n.to_le_bytes());
        }
    }
    format!("{:016x}{:016x}", h.0, h.1)
}
pub struct DeviceManager {
    devices: Vec<Device>,
    audit: Vec<AuditEntry>,
    audit_dropped: u64,
    undo_stack: Vec<UndoRecord>,
    undo_dropped: u64,
    executor: Box<dyn ActionExecutor>,
    seq: u64,
}

impl DeviceManager {
    pub fn new(executor: Box<dyn ActionExecutor>) -> Self {
        Self {
            devices: enumerate_devices(),
            audit: Vec::new(),
            audit_dropped: 0,
            undo_stack: Vec::new(),
            undo_dropped: 0,
            executor,
            seq: 0,
        }
    }
    /// Manager over a fixed device list (tests, previews, agents that
    /// enumerated elsewhere).
    pub fn with_devices(devices: Vec<Device>, executor: Box<dyn ActionExecutor>) -> Self {
        let mut devices = devices;
        sort_devices(&mut devices);
        Self {
            devices,
            audit: Vec::new(),
            audit_dropped: 0,
            undo_stack: Vec::new(),
            undo_dropped: 0,
            executor,
            seq: 0,
        }
    }
    pub fn system() -> Self {
        Self::new(Box::new(SystemExecutor))
    }

    pub fn refresh(&mut self) -> usize {
        self.devices = enumerate_devices();
        self.devices.len()
    }
    pub fn devices(&self) -> &[Device] {
        &self.devices
    }
    pub fn list_devices(&self, filter: &DeviceFilter) -> Vec<&Device> {
        filter_devices(&self.devices, filter)
    }
    pub fn get_device(&self, id: &str) -> Option<&Device> {
        // Ambiguous duplicate ids resolve to None, never an
        // arbitrary first copy (same refusal as perform_action).
        let mut hits = self.devices.iter().filter(|d| d.id == id);
        match (hits.next(), hits.next()) {
            (Some(d), None) => Some(d),
            _ => None,
        }
    }
    pub fn search(&self, query: &str) -> Vec<&Device> {
        self.devices.iter().filter(|d| d.matches(query)).collect()
    }
    pub fn category_counts(&self) -> Vec<(Category, usize)> {
        category_counts(&self.devices)
    }
    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit
    }
    /// Older audit entries dropped by the retention cap.
    pub fn audit_dropped(&self) -> u64 {
        self.audit_dropped
    }
    /// Older undo records dropped by the retention cap.
    pub fn undo_dropped(&self) -> u64 {
        self.undo_dropped
    }
    fn push_undo(&mut self, rec: UndoRecord) {
        self.undo_stack.push(rec);
        if self.undo_stack.len() > AUDIT_CAP {
            let excess = self.undo_stack.len() - AUDIT_CAP;
            self.undo_stack.drain(..excess);
            self.undo_dropped += excess as u64;
        }
    }
    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    fn record(
        &mut self,
        actor: &str,
        permission: Permission,
        action: Action,
        device: Option<&Device>,
        result: &Result<String, ActionError>,
    ) {
        // Pre-redact against the full record (sensitive-property
        // values included); record_attempt only sees id/name.
        let name = device.map(|d| redact_device_field(d, &d.name));
        let result = result
            .clone()
            .map(|m| device.map_or(m.clone(), |d| redact_device_field(d, &m)))
            .map_err(|e| {
                // ActionError text embeds device name/bus; rebuild the
                // free-text variants redacted, keep typed ones as-is.
                match (device, e) {
                    (Some(d), ActionError::NotApplicable(m)) => {
                        ActionError::NotApplicable(cap_audit_field(&redact_device_field(d, &m)))
                    }
                    (Some(d), ActionError::Failed(m)) => {
                        ActionError::Failed(cap_audit_field(&redact_device_field(d, &m)))
                    }
                    (Some(d), ActionError::NotImplemented(m)) => {
                        ActionError::NotImplemented(cap_audit_field(&redact_device_field(d, &m)))
                    }
                    (_, e) => e,
                }
            });
        // Actor pre-redacted against the full record too: an
        // actor string quoting the device serial/MAC must not
        // land in the trail beside the redacted name/result.
        let actor_owned = device.map(|d| redact_device_field(d, actor));
        self.record_attempt(
            actor_owned.as_deref().unwrap_or(actor),
            permission,
            action,
            device.map(|d| d.id.as_str()),
            name.as_deref(),
            &result,
        );
    }

    /// Audit one attempt by attempted id/name, for refusals where
    /// no (single) device record exists: not-found, ambiguous id,
    /// rescan-with-id, and undo refusals. The attempted id is
    /// recorded so the trail shows what was targeted.
    fn record_attempt(
        &mut self,
        actor: &str,
        permission: Permission,
        action: Action,
        device_id: Option<&str>,
        device_name: Option<&str>,
        result: &Result<String, ActionError>,
    ) {
        self.seq += 1;
        self.audit.push(AuditEntry {
            seq: self.seq,
            actor: cap_audit_field(&redact_bare_text(&crate::inventory::redact_win_field(
                device_id.unwrap_or(""),
                actor,
            ))),
            permission,
            action,
            device_id: device_id.map(|id| cap_audit_field(&redact_bare_id(id))),
            device_name: device_name.map(|n| {
                cap_audit_field(&redact_bare_text(&crate::inventory::redact_win_field(
                    device_id.unwrap_or(""),
                    n,
                )))
            }),
            // The result text embeds attempted ids/names; redact
            // it like the id/name fields beside it.
            result: result
                .clone()
                .map(|m| {
                    cap_audit_field(&redact_bare_text(&crate::inventory::redact_win_field(
                        device_id.unwrap_or(""),
                        &m,
                    )))
                })
                .map_err(|e| {
                    cap_audit_field(&redact_bare_text(&crate::inventory::redact_win_field(
                        device_id.unwrap_or(""),
                        &e.to_string(),
                    )))
                }),
        });
        if self.audit.len() > AUDIT_CAP {
            let excess = self.audit.len() - AUDIT_CAP;
            self.audit.drain(..excess);
            self.audit_dropped += excess as u64;
        }
    }

    /// Authorize + confirm + execute one action. Every attempt —
    /// including denied ones — lands in the audit log.
    pub fn perform_action(
        &mut self,
        actor: &str,
        permission: Permission,
        device_id: Option<&str>,
        action: Action,
        confirmed: bool,
    ) -> Result<ActionOutcome, ActionError> {
        // Permission and confirmation are checked before any
        // device lookup: a denied actor must not learn whether a
        // guessed id/serial exists from the error kind.
        let needed = if action == Action::Rescan && self.rescan_needs_confirmation() {
            Permission::Admin
        } else {
            action.required_permission()
        };
        if permission < needed {
            let err = ActionError::PermissionDenied {
                needed,
                have: permission,
            };
            self.record_attempt(
                actor,
                permission,
                action,
                device_id,
                None,
                &Err(err.clone()),
            );
            return Err(err);
        }
        if (action.needs_confirmation()
            || (action == Action::Rescan && self.rescan_needs_confirmation()))
            && !confirmed
        {
            let err = ActionError::ConfirmationRequired(action);
            self.record_attempt(
                actor,
                permission,
                action,
                device_id,
                None,
                &Err(err.clone()),
            );
            return Err(err);
        }
        if action == Action::Rescan && device_id.is_some() {
            let err = ActionError::NotApplicable(
                "rescan is a global action, not a per-device action".into(),
            );
            self.record_attempt(
                actor,
                permission,
                action,
                device_id,
                None,
                &Err(err.clone()),
            );
            return Err(err);
        }
        if let Some(id) = device_id {
            if self.devices.iter().filter(|d| d.id == id).count() > 1 {
                let err = ActionError::NotApplicable(format!(
                    "ambiguous device id {}: multiple records; refusing to act on an arbitrary one",
                    cap_audit_field(&redact_bare_id(id))
                ));
                self.record_attempt(actor, permission, action, Some(id), None, &Err(err.clone()));
                return Err(err);
            }
        }
        let device = match device_id {
            Some(id) => match self.get_device(id).cloned() {
                Some(d) => Some(d),
                None => {
                    let err = ActionError::NotFound(cap_audit_field(&redact_bare_id(id)));
                    self.record_attempt(
                        actor,
                        permission,
                        action,
                        Some(id),
                        None,
                        &Err(err.clone()),
                    );
                    return Err(err);
                }
            },
            None => None,
        };
        let result = self.authorize_and_run(permission, device.as_ref(), action, confirmed);
        self.record(
            actor,
            permission,
            action,
            device.as_ref(),
            &result
                .as_ref()
                .map(|o| o.message.clone())
                .map_err(|e| e.clone()),
        );
        if result.is_ok() && action == Action::Rescan {
            // A direct rescan that reverses a recorded uninstall
            // consumes that undo record.
            if let Some(pos) = self
                .undo_stack
                .iter()
                .rposition(|r| r.inverse == Action::Rescan)
            {
                self.undo_stack.remove(pos);
            }
        }
        if result.is_ok() {
            // Keep the cached snapshot consistent with the action just
            // performed (callers may also refresh() for ground truth).
            if let Some(id) = device_id {
                match action {
                    Action::Disable => {
                        if let Some(d) = self.devices.iter_mut().find(|d| d.id == id) {
                            d.status = Status::Disabled;
                        }
                    }
                    Action::Enable => {
                        if let Some(d) = self.devices.iter_mut().find(|d| d.id == id) {
                            d.status = if d.driver.as_deref().is_some_and(|v| {
                                let v = v.trim();
                                !v.is_empty()
                                    && !v.eq_ignore_ascii_case("unknown")
                                    && !v.eq_ignore_ascii_case("none")
                            }) {
                                Status::Working
                            } else {
                                Status::NoDriver
                            };
                        }
                    }
                    Action::Uninstall => self.devices.retain(|d| d.id != id),
                    _ => {}
                }
            }
        }
        if let Ok(outcome) = &result {
            if outcome.undoable {
                if let Some(inverse) = action.inverse() {
                    self.push_undo(UndoRecord {
                        device_id: device_id.map(|s| s.to_string()),
                        inverse,
                        original_permission: action.required_permission(),
                        identity: device.as_ref().map(device_identity),
                        device_name: device
                            .as_ref()
                            .map(|d| redact_device_field_capped(d, &d.name, 256)),
                        description: {
                            let raw = format!(
                                "undo {} {}",
                                action.label(),
                                device
                                    .as_ref()
                                    .map(|d| redact_device_field_capped(d, &d.name, 256))
                                    .unwrap_or_else(|| "(global)".into())
                            );
                            cap_audit_field(&device.as_ref().map_or_else(
                                || {
                                    crate::inventory::redact_win_field(
                                        device_id.unwrap_or(""),
                                        &raw,
                                    )
                                },
                                |d| redact_device_field(d, &raw),
                            ))
                        },
                    });
                }
            }
        }
        result
    }

    fn authorize_and_run(
        &mut self,
        permission: Permission,
        device: Option<&Device>,
        action: Action,
        confirmed: bool,
    ) -> Result<ActionOutcome, ActionError> {
        let needed = if action == Action::Rescan && self.rescan_needs_confirmation() {
            Permission::Admin
        } else {
            action.required_permission()
        };
        if permission < needed {
            return Err(ActionError::PermissionDenied {
                needed,
                have: permission,
            });
        }
        if (action.needs_confirmation()
            || (action == Action::Rescan && self.rescan_needs_confirmation()))
            && !confirmed
        {
            return Err(ActionError::ConfirmationRequired(action));
        }
        match (action, device) {
            (Action::Rescan, _) => {}
            (_, Some(d)) => can_perform(d, action).map_err(ActionError::NotApplicable)?,
            (_, None) => {
                return Err(ActionError::NotApplicable(format!(
                    "{} needs a device id",
                    action.label()
                )))
            }
        }
        let message = self.executor.execute(device, action).map_err(|e| {
            // Returned errors embed raw name/id/path from the
            // executor; redact like the Ok message and audit copy.
            match (device, e) {
                (Some(d), ActionError::NotApplicable(m)) => {
                    ActionError::NotApplicable(cap_audit_field(&redact_device_field(d, &m)))
                }
                (Some(d), ActionError::Failed(m)) => {
                    ActionError::Failed(cap_audit_field(&redact_device_field(d, &m)))
                }
                (Some(d), ActionError::NotImplemented(m)) => {
                    ActionError::NotImplemented(cap_audit_field(&redact_device_field(d, &m)))
                }
                (Some(d), ActionError::NotFound(m)) => {
                    ActionError::NotFound(cap_audit_field(&redact_device_field(d, &m)))
                }
                (None, ActionError::Failed(m)) => {
                    ActionError::Failed(cap_audit_field(&redact_bare_text(&m)))
                }
                (None, ActionError::NotApplicable(m)) => {
                    ActionError::NotApplicable(cap_audit_field(&redact_bare_text(&m)))
                }
                (None, ActionError::NotImplemented(m)) => {
                    ActionError::NotImplemented(cap_audit_field(&redact_bare_text(&m)))
                }
                (None, ActionError::NotFound(m)) => {
                    ActionError::NotFound(cap_audit_field(&redact_bare_id(&m)))
                }
                (_, e) => e,
            }
        })?;
        let message = cap_audit_field(&device.map_or_else(
            || redact_bare_text(&message),
            |d| redact_device_field(d, &message),
        ));
        Ok(ActionOutcome {
            action,
            device_id: device.map(|d| cap_audit_field(&redact_device_field(d, &d.id))),
            message,
            undoable: action.inverse().is_some(),
        })
    }

    /// A direct Rescan that would reverse a recorded Admin
    /// uninstall needs Admin + confirmation, like the undo path;
    /// an ordinary rescan needs neither beyond Operator.
    pub fn rescan_needs_confirmation(&self) -> bool {
        self.undo_stack.iter().any(|r| r.inverse == Action::Rescan)
    }
    /// Whether undoing would perform a confirmation-requiring
    /// inverse (enable->disable); UIs must confirm first.
    pub fn undo_needs_confirmation(&self) -> bool {
        self.undo_stack
            .last()
            .is_some_and(|r| r.inverse.needs_confirmation())
    }
    /// Undo the most recent undoable action. Requires operator permission.
    pub fn undo_last(
        &mut self,
        actor: &str,
        permission: Permission,
        confirmed: bool,
    ) -> Result<ActionOutcome, ActionError> {
        let Some(rec) = self.undo_stack.pop() else {
            return Err(ActionError::NotApplicable("nothing to undo".into()));
        };
        // Confirmation is enforced here, not advisory: undoing an
        // Enable performs a Disable. Permission must cover the
        // original action too, not only the inverse.
        if rec.inverse.needs_confirmation() && !confirmed {
            let err = ActionError::ConfirmationRequired(rec.inverse);
            self.record_attempt(
                actor,
                permission,
                rec.inverse,
                rec.device_id.as_deref(),
                rec.device_name.as_deref(),
                &Err(err.clone()),
            );
            self.undo_stack.push(rec);
            return Err(err);
        }
        if permission < rec.original_permission {
            let err = ActionError::PermissionDenied {
                needed: rec.original_permission,
                have: permission,
            };
            self.record_attempt(
                actor,
                permission,
                rec.inverse,
                rec.device_id.as_deref(),
                rec.device_name.as_deref(),
                &Err(err.clone()),
            );
            self.undo_stack.push(rec);
            return Err(err);
        }
        if let (Some(id), Some(want)) = (&rec.device_id, &rec.identity) {
            if rec.inverse != Action::Rescan {
                match self.get_device(id) {
                    Some(cur) if &device_identity(cur) == want => {}
                    _ => {
                        // Replacement/gone device: drop the record
                        // (pushing it back would poison the stack).
                        let err = ActionError::NotApplicable(format!(
                            "undo target {} no longer matches the device that was acted on; refusing to act on a replacement",
                            cap_audit_field(&redact_bare_id(id))
                        ));
                        self.record_attempt(
                            actor,
                            permission,
                            rec.inverse,
                            rec.device_id.as_deref(),
                            rec.device_name.as_deref(),
                            &Err(err.clone()),
                        );
                        return Err(err);
                    }
                }
            }
        }
        // The inverse of an uninstall is a global rescan.
        let target = if rec.inverse == Action::Rescan {
            None
        } else {
            rec.device_id.as_deref()
        };
        match self.perform_action(actor, permission, target, rec.inverse, confirmed) {
            Ok(mut outcome) => {
                outcome.message = format!("{}: {}", rec.description, outcome.message);
                // perform_action pushed its own inverse only when the
                // inverse is itself undoable (Rescan is not); pop only
                // then, else we'd discard an unrelated undo record.
                if outcome.undoable {
                    self.undo_stack.pop();
                }
                Ok(outcome)
            }
            Err(e) => {
                self.undo_stack.push(rec);
                Err(e)
            }
        }
    }
}

// ---------- JSON (agent-facing, hand-rolled, no dependencies) ----------

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Control/format chars are escaped, never emitted raw
            // (bidi/zero-width spoofing in agent JSON). Astral chars
            // need a surrogate pair: a single \\u{...} with five+
            // hex digits is not a valid JSON escape.
            c if is_untrusted_format_char(c) => {
                let v = c as u32;
                if v > 0xffff {
                    let v = v - 0x1_0000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (v >> 10),
                        0xdc00 + (v & 0x3ff)
                    ));
                } else {
                    out.push_str(&format!("\\u{v:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out
}

fn json_opt(v: &Option<String>) -> String {
    match v {
        Some(s) => format!("\"{}\"", json_escape(&sanitize_untrusted(s, 512))),
        None => "null".into(),
    }
}

/// Property keys whose values are unique hardware identifiers;
/// redacted in agent/export output by default (serial policy).
/// Matching is token-normalized: format/zero-width chars are
/// stripped and separators collapsed first, so "Serial_Number",
/// "MAC-Address", or a zero-width-spoofed "bluetooth address"
/// cannot slip past, while "PCI address" (a public bus address)
/// stays visible — only an exact "address" key is sensitive.
pub fn is_sensitive_property(key: &str) -> bool {
    // Streaming scan of the whole key (no 256-char prefix cap a
    // padded key could hide behind): fold fullwidth and common
    // Cyrillic/Greek homoglyphs, strip format chars, and check
    // the alphanumeric stream against sensitive patterns with a
    // bounded suffix window.
    const PATTERNS: &[&str] = &[
        "serial",
        "macaddress",
        "bluetoothmac",
        "devicemac",
        "ethernetaddress",
        "uniqueid",
        "uuid",
        "guid",
        "provisioningudid",
        "udid",
        "bluetoothaddress",
        "assettag",
        "servicetag",
        "instancepath",
        "instanceid",
        "hardwareid",
        "imei",
        "meid",
        "eui64",
        "bssid",
        "wwn",
        "ethernetmac",
        "physicaladdress",
        "imsi",
        "iccid",
        "wwpn",
        "wwnn",
        "esn",
        "password",
        "passwd",
        "passphrase",
        "token",
        "secret",
        "apikey",
        "privatekey",
        "credential",
        "authkey",
        "wwid",
        "machineid",
        "hostid",
        "chipid",
        "psid",
        "eui48",
        "macaddr",
        "hwaddr",
        "permanentaddress",
        "currentaddress",
        "deviceaddress",
        "wifiaddress",
        "ipaddress",
        "nodename",
        "portname",
        "disksignature",
        "fingerprint",
        "thumbprint",
        "hardwareaddress",
        "adapteraddress",
        "networkaddress",
        "linkaddress",
        "bdaddr",
        "productkey",
        "licensekey",
        "activationkey",
        "accesskey",
        "encryptionkey",
        "masterkey",
        // pin/psk/otp anywhere in the key (`device_pin`,
        // `PIN code`, `otpCode`), not only as the exact key.
        "pin",
        "psk",
        "otp",
        // Shared supplement union keys: a property naming
        // one of these carries credential material whole,
        // like the joined/spaced forms the shared pass arms.
        "bindpw",
        "oauthcode",
        "authenticate",
        "mnemonic",
        "sessionid",
        "cookie",
        "csrf",
        "jwt",
    ];
    // Norm capped at the scan bound, so a compound
    // label however long its residue sequence runs
    // judges whole in the property sink exactly like
    // the display sink, with no length bound shielding
    // it; past the cap an identity compound prefix
    // reaching the cap fails closed below.
    let mut norm = String::new();
    let mut flat_tail = String::new();
    let mut flat_len = 0usize;
    let mut pattern_match = false;
    for c in key.chars() {
        if is_untrusted_format_char(c) {
            continue;
        }
        if let Some(lc) = crate::inventory::fold_alnum(c) {
            if norm.len() < 8192 {
                norm.push(lc);
            }
            flat_tail.push(lc);
            if flat_tail.len() > 32 {
                flat_tail.drain(..flat_tail.len() - 32);
            }
            flat_len += 1;
            // Only patterns ending in this char can newly match.
            if PATTERNS
                .iter()
                .filter(|p| p.ends_with(lc))
                .any(|p| flat_tail.ends_with(p))
            {
                pattern_match = true;
            }
        } else if norm.len() < 8192 && !norm.ends_with(' ') && !norm.is_empty() {
            norm.push(' ');
        }
    }
    let norm = norm.trim();
    // Compound label category decides before the
    // pattern scan, so every sink agrees: an identity
    // compound key (`studentid`, `information`,
    // `operator` plus a residue sequence however long)
    // is sensitive whole, a metadata or ordinary
    // compound key (`operatorid`, `generalinfo`,
    // `filenameid`) stands exact even where a pattern
    // spelling is buried in its compound spelling.
    let flat: String = norm.chars().filter(|c| *c != ' ').collect();
    if flat_len > 8192 {
        if crate::inventory::identity_compound_prefix_near(&flat) {
            return true;
        }
    } else if !flat.is_empty() {
        if crate::inventory::identity_compound_label(&flat)
            || crate::inventory::identity_label_segment(&flat)
        {
            return true;
        }
        // An address identifier compound (`Adapter
        // address`, `Network address`) stays sensitive
        // by its pattern, never an ordinary compound
        // standing exact.
        if pattern_match && flat.ends_with("address") {
            return true;
        }
        // An exact identifier form (`Device ID`) stays
        // sensitive whole, never an ordinary compound
        // standing exact.
        if flat_len <= 64 && matches!(norm, "device id" | "address" | "physical path") {
            return true;
        }
        // An exact identifier pattern key (`machineid`,
        // `hardwareid`, `macaddress`) stays sensitive
        // whole by its pattern, never an ordinary
        // topic compound standing exact (`machinexyz`,
        // `hardwareinfo` stand by the pinned topic
        // boundary, `filenameid`/`hostnameid` stand
        // exact with no pattern spelling).
        if PATTERNS.contains(&flat.as_str()) {
            return true;
        }
        if crate::inventory::metadata_agent_compound(&flat)
            || crate::inventory::ordinary_compound_label(&flat)
        {
            return false;
        }
    }
    if pattern_match {
        return true;
    }
    // Exact forms only when the whole key fit the norm cap.
    if flat_len <= 64
        && matches!(
            norm,
            "address"
                | "physical path"
                | "instance id"
                | "device instance id"
                | "mac"
                | "uuid"
                | "guid"
                | "s n"
                | "sn"
                | "asset tag"
                | "service tag"
                | "wwn"
                | "imei"
                | "meid"
                | "eui 64"
                | "bssid"
                | "device id"
                | "physical address"
                | "ethernet mac"
                | "imsi"
                | "iccid"
                | "pin"
                | "psk"
                | "iqn"
                | "cred"
                | "seed"
                | "sid"
                | "oauth code"
        )
    {
        return true;
    }
    // Shared label category, judged on the whole
    // concatenated key (`login`, `user name`, `auth`,
    // `api`, `code`, `mfa`, `client id`, `session`):
    // a property key in supplement-key, identity or
    // foundation-key category carries its value whole,
    // exactly where the spaced/joined free-text form
    // arms its follower, so every sink agrees. Ordinary
    // metadata keys stand (`PCI address`, `Product
    // name`, `Driver version`, `Vendor ID`).
    if flat_len <= 8192 {
        if !flat.is_empty()
            && (crabby_redact::supplement::supplement_bare_key_word(&flat)
                || crate::inventory::identity_label_segment(&flat)
                || crate::inventory::glued_label_tail_split(&flat).is_some()
                || crate::inventory::foundation_label_category(&flat, "correcthorse"))
        {
            return true;
        }
    }
    false
}
pub fn device_to_json(d: &Device) -> String {
    device_to_json_redacted(d, &device_redactor(d))
}

fn device_to_json_redacted(d: &Device, redactor: &crate::inventory::FieldRedactor) -> String {
    // Duplicate keys: first wins (matching Device::property), never
    // last-wins ambiguity for JSON consumers. Serials redacted.
    // Every field is capped: a hostile record must not emit an
    // unbounded JSON document through any single field.
    let mut seen: HashSet<String> = HashSet::new();
    let mut props: Vec<String> = d
        .properties
        .iter()
        .take(128)
        .filter_map(|(k, v)| {
            // Sensitivity is judged on the full key, before capping.
            let sensitive = is_sensitive_property(k);
            let k = redact_capped(redactor, k, 256);
            if !seen.insert(k.clone()) {
                return None;
            }
            let v = if sensitive {
                "[redacted]".to_string()
            } else {
                redact_capped(redactor, v, 512)
            };
            Some(format!("\"{}\":\"{}\"", json_escape(&k), json_escape(&v)))
        })
        .collect();
    if d.properties.len() > 128 {
        // Disclosed, not silent: evidence past the cap (a problem
        // code, a sensitive row) is not examined here.
        props.push(format!(
            "\"properties-truncated\":\"omitted {}\"",
            d.properties.len() - 128
        ));
    }
    format!(
        "{{\"id\":\"{}\",\"name\":\"{}\",\"category\":\"{}\",\"status\":\"{}\",\
         \"manufacturer\":{},\"driver\":{},\"bus\":\"{}\",\"location\":\"{}\",\
         \"properties\":{{{}}}}}",
        json_escape(&redact_id_capped(redactor, &d.id, 512)),
        json_escape(&redact_capped(redactor, &d.name, 512)),
        d.category.label(),
        d.status.label(),
        json_opt(
            &d.manufacturer
                .as_deref()
                .map(|m| redact_capped(redactor, m, 512)),
        ),
        json_opt(&d.driver.as_deref().map(|m| redact_capped(redactor, m, 512)),),
        json_escape(&redact_capped(redactor, &d.bus, 64)),
        json_escape(&redact_capped(redactor, &d.location, 512)),
        props.join(",")
    )
}

pub fn devices_to_json(devices: &[&Device]) -> String {
    // One batch redactor: peer-quoting fields redact too.
    let redactor = devices_redactor(devices.iter().copied());
    let mut items: Vec<String> = devices
        .iter()
        .take(crate::inventory::EXPORT_MAX_ROWS)
        .map(|d| device_to_json_redacted(d, &redactor))
        .collect();
    if devices.len() > crate::inventory::EXPORT_MAX_ROWS {
        items.push(format!(
            "{{\"truncated\":true,\"omitted\":{}}}",
            devices.len() - crate::inventory::EXPORT_MAX_ROWS
        ));
    }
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
    // Bounded collect (mirrors parse_args' per-argument cap): an
    // unbounded argv iterator must not be materialized whole
    // before the parser can refuse it.
    let mut out = Vec::new();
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

/// Refuse a render destination written through a symlink: the file
/// itself and every existing parent component must be plain
/// (macOS canonical /tmp, /var, /etc links exempt).
pub fn check_render_destination(path: &std::path::Path) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "refusing symlinked/non-regular render destination {}",
                path.display()
            ));
        }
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
            // Missing component: keep walking up — a symlinked
            // ancestor above it must still refuse before
            // create_dir_all creates directories through it.
            Err(_) => {}
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Write a render PNG through the destination guard; errors, never panics.
pub fn write_render_png(path: &str, png: &[u8]) -> Result<(), String> {
    // Refuse empty/non-PNG payloads before touching the
    // destination: a failed/empty encode must not truncate an
    // existing render. Signature + IHDR + IEND trailer required.
    const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
    const IEND: [u8; 12] = [0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82];
    if png.len() < PNG_SIG.len() + 12 + IEND.len()
        || png[..8] != PNG_SIG
        || &png[12..16] != b"IHDR"
        || png[png.len() - IEND.len()..] != IEND
    {
        return Err("refusing to write empty or non-PNG render payload".into());
    }
    let dest = std::path::Path::new(path);
    check_render_destination(dest)?;
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create render parent: {e}"))?;
            check_render_destination(dest)?;
        }
    }
    // Open once, no-follow, and write through the handle: a symlink
    // or hardlink swapped in after the check must not redirect the
    // truncation onto a victim file. New files are 0600 (the pane
    // can show serials/MACs).
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        // O_NONBLOCK too: a FIFO swapped in at the destination
        // must fail the open, not hang the render. (Parent-dir
        // symlink swap between check and open is not fully closed
        // without an openat dirfd walk; the final component is
        // no-follow and parents are checked above.)
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc_o_nofollow() | libc_o_nonblock())
            .mode(0o600)
            .open(dest)
            .map_err(|e| format!("write screenshot png: {e}"))?;
        let md = f
            .metadata()
            .map_err(|e| format!("write screenshot png: {e}"))?;
        if !md.is_file() || md.nlink() > 1 {
            return Err(format!(
                "refusing render destination {}: not a singly-linked regular file",
                dest.display()
            ));
        }
        // Tighten a pre-existing file (e.g. 0644) to 0600 through
        // the handle before writing: the pane can show serials/MACs.
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("write screenshot png: {e}"))?;
        f.set_len(0)
            .and_then(|_| f.write_all(png))
            .map_err(|e| format!("write screenshot png: {e}"))
    }
    #[cfg(not(unix))]
    std::fs::write(dest, png).map_err(|e| format!("write screenshot png: {e}"))
}

#[cfg(unix)]
pub(crate) fn libc_o_nonblock() -> i32 {
    // O_NONBLOCK: Linux/Android 0o4000, macOS/BSD 0x0004. The
    // Linux value is O_EXCL on macOS, so values must not be shared.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0o4000
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        0x0004
    }
}

#[cfg(unix)]
pub(crate) fn libc_o_nofollow() -> i32 {
    // O_NOFOLLOW: Linux 0o400000, macOS/BSD 0x0100.
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        0o400000
    }
}
/// In-memory audit retention cap (oldest dropped, counted).
pub const AUDIT_CAP: usize = 512;
/// Per-field audit string cap (chars).
pub const AUDIT_FIELD_CAP: usize = 512;

/// Strip control/bidi-override chars and cap length for untrusted
/// strings (device names, audit fields, partition names, ...).
#[allow(dead_code)]
pub(crate) fn is_untrusted_format_char(c: char) -> bool {
    c.is_control()
        || (c as u32 & 0xffff) >= 0xfffe
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffc}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e007f}'
                | '\u{e0100}'..='\u{e01ef}' | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
        )
}

#[allow(dead_code)]
pub(crate) fn sanitize_untrusted(text: &str, max_chars: usize) -> String {
    // Bounded scan: a field of millions of format chars must not
    // be walked whole to produce a capped string.
    text.chars()
        .take(max_chars.saturating_mul(8).saturating_add(1024))
        .filter(|c| !is_untrusted_format_char(*c))
        .take(max_chars)
        .collect()
}

#[allow(dead_code)]
pub(crate) fn cap_audit_field(text: &str) -> String {
    sanitize_untrusted(text, AUDIT_FIELD_CAP)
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
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // No-follow: a symlink swap must not redirect this read
        // to a credential file outside the intended tree.
        opts.custom_flags(libc_o_nofollow() | libc_o_nonblock());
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

/// Bounded read confined to `root`: canonical containment checked,
/// then the canonical path is opened no-follow so a symlink swap
/// after the check cannot redirect the read outside the root.
pub fn read_contained_text(
    root: &std::path::Path,
    path: &std::path::Path,
    cap: usize,
) -> Option<String> {
    use std::io::Read as _;
    let root = std::fs::canonicalize(root).ok()?;
    let canon = std::fs::canonicalize(path).ok()?;
    if !canon.starts_with(&root) {
        return None;
    }
    // Capture the canonical inode *before* opening: comparing
    // the handle against a fresh stat of the path afterwards
    // would bless an intermediate-component swap that redirected
    // the open outside the root (both would name the swapped-in
    // file). A hardlink must not smuggle an outside inode in.
    #[cfg(unix)]
    let canon_md = std::fs::metadata(&canon).ok()?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc_o_nofollow() | libc_o_nonblock());
    }
    let mut f = opts.open(&canon).ok()?;
    let md = f.metadata().ok()?;
    if !md.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if md.dev() != canon_md.dev() || md.ino() != canon_md.ino() || md.nlink() > 1 {
            return None;
        }
    }
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Output of a bounded subprocess run.
#[allow(dead_code)]
pub(crate) struct BoundedOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: std::process::ExitStatus,
    pub timed_out: bool,
    pub truncated: bool,
    /// Capture was lost entirely (pipe held past grace), as
    /// opposed to capped truncation of a complete drain.
    pub capture_lost: bool,
}

/// Manual `Debug`: subprocess output can carry serials/secrets
/// (e.g. a profiler dump); show lengths and outcome only.
impl std::fmt::Debug for BoundedOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BoundedOutput")
            .field("stdout_len", &self.stdout.len())
            .field("stderr_len", &self.stderr.len())
            .field("status", &self.status)
            .field("timed_out", &self.timed_out)
            .field("truncated", &self.truncated)
            .field("capture_lost", &self.capture_lost)
            .finish()
    }
}

#[allow(dead_code)]
impl BoundedOutput {
    pub fn success(&self) -> bool {
        // Truncated/lost capture is not success: a grandchild
        // holding the pipes must not read as a clean run.
        !self.timed_out && !self.capture_lost && self.status.success()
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
    pipe: R,
    cap: usize,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    foundation::fs::drain_capped(pipe, cap)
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
    let mut cmd = std::process::Command::new(prog);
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
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    let mut child = cmd.spawn()?;
    let out_thread = child.stdout.take().map(|p| drain_capped(p, cap));
    let err_thread = child.stderr.take().map(|p| drain_capped(p, cap));
    let deadline = std::time::Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(std::time::Instant::now);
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
    // Bounded join: a grandchild inheriting the pipes must not hang
    // us past the deadline; held pipe = truncated capture.
    let grace = std::time::Duration::from_secs(2);
    let (stdout, t1, lost1) = match out_thread {
        Some(rx) => match rx.recv_timeout(grace) {
            Ok((buf, t)) => (buf, t, false),
            Err(_) => (Vec::new(), true, true),
        },
        None => Default::default(),
    };
    let (stderr, t2, lost2) = match err_thread {
        Some(rx) => match rx.recv_timeout(grace) {
            Ok((buf, t)) => (buf, t, false),
            Err(_) => (Vec::new(), true, true),
        },
        None => Default::default(),
    };
    Ok(BoundedOutput {
        stdout,
        stderr,
        status,
        timed_out,
        truncated: t1 || t2,
        capture_lost: lost1 || lost2,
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
        assert!(write_render_png(
            base.join("real/new.png").to_str().unwrap(),
            &encode_png_argb(&[0xff00_0000], 1, 1)
        )
        .is_ok());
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
            vec!["--once=x"],
            vec!["--render", "a.png", "--render=b.png"],
            vec!["--render", "--once"],
            vec!["--render="],
            vec!["--help", "-h"],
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
    pub search: String,
    pub category: Option<Category>,
    pub help: bool,
    pub locale: Option<Locale>,
    pub problems_only: bool,
    pub export: Option<String>,
}

/// Manual `Debug`: `render` is a filesystem path and `search`
/// is user query text (possibly a serial being searched for);
/// neither is echoed. Presence is still visible.
impl std::fmt::Debug for Args {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Args")
            .field("theme", &self.theme)
            .field(
                "render",
                &self.render.as_ref().map(|_| "[redacted]".to_string()),
            )
            .field("once", &self.once)
            .field("json", &self.json)
            .field(
                "search",
                &if self.search.is_empty() {
                    String::new()
                } else {
                    "[redacted]".to_string()
                },
            )
            .field("category", &self.category)
            .field("help", &self.help)
            .field("locale", &self.locale)
            .field("problems_only", &self.problems_only)
            .field(
                "export",
                &self
                    .export
                    .as_deref()
                    .map(|v| redact_bare_text_capped(v, 64)),
            )
            .finish()
    }
}

pub fn parse_theme(s: &str) -> Option<ThemeChoice> {
    if s.len() > 64 {
        return None;
    }
    match s.to_ascii_lowercase().as_str() {
        "light" => Some(ThemeChoice::Light),
        "dark" => Some(ThemeChoice::Dark),
        "glass" => Some(ThemeChoice::Glass),
        _ => None,
    }
}

pub fn parse_args<I: Iterator<Item = String>>(it: I) -> Result<Args, String> {
    // Parse errors name the flag only, never echo the supplied
    // value (argv can carry paths/queries that must not land in
    // logs or screenshots via an error message).
    fn no_value(inline: &Option<String>, name: &str) -> Result<(), String> {
        match inline {
            Some(_) => Err(format!("{name} takes no value")),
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
        if v.len() > 8192 {
            return Err("argument is oversized".into());
        }
        if v.is_empty() {
            return Err(format!("{name} needs a non-empty value"));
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
            "--problems" => "--problems",
            "--locale" => "--locale",
            "--export" => "--export",
            "--theme" => "--theme",
            "--render" => "--render",
            "--search" => "--search",
            "--category" => "--category",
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
            "--problems" => {
                no_value(&inline, "--problems")?;
                a.problems_only = true;
            }
            "--locale" => {
                let v = take_value(inline, &mut it, "--locale")?;
                a.locale = Some(Locale::parse(&v).ok_or("unknown --locale value".to_string())?);
            }
            "--export" => {
                let v = take_value(inline, &mut it, "--export")?;
                if v != "csv" && v != "text" {
                    return Err("unknown --export value (expected csv or text)".into());
                }
                a.export = Some(v);
            }
            "--theme" => {
                let v = take_value(inline, &mut it, "--theme")?;
                a.theme = Some(parse_theme(&v).ok_or("unknown --theme value".to_string())?);
            }
            "--render" => a.render = Some(take_value(inline, &mut it, "--render")?),
            "--search" => {
                let v = take_value(inline, &mut it, "--search")?;
                // An over-long query is a parse error, not a silent
                // zero-result search (Device::matches caps at the
                // same limits).
                if v.chars().count() > 512 {
                    return Err("--search query is too long (max 512 characters)".into());
                }
                if v.split_whitespace().count() > 16 {
                    return Err("--search query has too many terms (max 16)".into());
                }
                a.search = v;
            }
            "--category" => {
                let v = take_value(inline, &mut it, "--category")?;
                a.category =
                    Some(Category::parse(&v).ok_or("unknown --category value".to_string())?);
            }
            _ => return Err("unknown argument (try --help)".into()),
        }
    }
    Ok(a)
}

pub const HELP: &str = "\
Crabby Device Manager — hardware devices on the Crabby UI engine

Usage: crabby-devmgr [--theme light|dark|glass] [--render out.png]
                     [--once] [--json] [--search <query>]
                     [--category <name>]

  --theme <name>     Start in Light, Dark or Glass (default: glass;
                     env CRABBY_DEVMGR_THEME works too)
  --render <path>    Render one frame headlessly to a PNG and exit
                     (env CRABBY_DEVMGR_RENDER works too)
  --once             Print a one-shot device table to stdout and exit
  --json             With --once: print devices as JSON (agent API)
  --search <query>   Filter --once output / initial GUI search
  --category <name>  Filter --once output (e.g. network, storage)
  --locale <code>    Chrome labels en|fr|de|es (device names untranslated)
  --problems         Only devices needing attention
  --export csv|text  Print inventory export and exit
  --help             This text

In the window: type to search, click a category to filter, Up/Down to
select, F5 refreshes. Enable/Disable/Uninstall ask first; uninstall
needs administrator permission. Linux enumerates /sys + /proc live;
Windows uses SetupAPI and macOS system_profiler (both unverified\non real hardware; macOS actions are read-only).
";

// ---------- PNG writer (stored zlib blocks, no dependencies) ----------

fn crc32(data: &[u8]) -> u32 {
    foundation::checksum::crc32(data)
}

fn adler32(data: &[u8]) -> u32 {
    foundation::checksum::adler32(data)
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    debug_assert!(data.len() <= u32::MAX as usize);
    out.extend_from_slice(&(data.len().min(u32::MAX as usize) as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_data = Vec::with_capacity(4 + data.len());
    crc_data.extend_from_slice(kind);
    crc_data.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_data).to_be_bytes());
}

/// Encode an ARGB framebuffer (`0xAARRGGBB`) as an RGB PNG using stored
/// (uncompressed) DEFLATE blocks — larger than a compressed PNG but
/// dependency-free and readable by every decoder.
pub fn encode_png_argb(pixels: &[u32], width: u32, height: u32) -> Vec<u8> {
    // Hostile dimensions must not overflow/OOM/hang or emit an
    // invalid zero-size IHDR: refuse (empty) past a hard cap.
    let (w, h) = (width as usize, height as usize);
    let Some(npix) = w.checked_mul(h) else {
        return Vec::new();
    };
    if w == 0 || h == 0 || npix > 64 * 1024 * 1024 || pixels.len() < npix {
        return Vec::new();
    }
    let Some(raw_len) = h.checked_mul(1 + w * 3) else {
        return Vec::new();
    };
    let mut raw = Vec::with_capacity(raw_len);
    for y in 0..h {
        raw.push(0); // filter: none
        for x in 0..w {
            let px = pixels.get(y * w + x).copied().unwrap_or(0xff00_0000);
            raw.push(((px >> 16) & 0xff) as u8);
            raw.push(((px >> 8) & 0xff) as u8);
            raw.push((px & 0xff) as u8);
        }
    }
    let mut zlib = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65_535).peekable();
    if raw.is_empty() {
        zlib.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        let last = chunks.peek().is_none();
        zlib.push(if last { 1 } else { 0 });
        let len = chunk.len() as u16;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &ihdr);
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

// ---------- tests ----------

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(id: &str, name: &str, cat: Category, status: Status, bus: &str) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: cat,
            status,
            manufacturer: Some("Acme".into()),
            driver: Some("acme_drv".into()),
            bus: bus.into(),
            location: "Slot 1".into(),
            sysfs_path: Some("/sys/fake".into()),
            properties: vec![("Vendor / device ID".into(), "1234:5678".into())],
        }
    }

    #[derive(Default)]
    struct FakeExecutor {
        calls: Vec<(Option<String>, Action)>,
        fail: bool,
    }
    impl ActionExecutor for FakeExecutor {
        fn execute(
            &mut self,
            device: Option<&Device>,
            action: Action,
        ) -> Result<String, ActionError> {
            self.calls.push((device.map(|d| d.id.clone()), action));
            if self.fail {
                Err(ActionError::Failed("boom".into()))
            } else {
                Ok(format!("did {}", action.label()))
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_execute_refuses_sysfs_path_outside_device_tree() {
        // Caller-supplied device record pointing at a temp dir with a
        // same-named control file: must refuse, file untouched.
        let dir = std::env::temp_dir().join(format!("crabby-devmgr-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("enable"), "keep").unwrap();
        let mut d = dev(
            "pci:0000:00:01.0",
            "Fake",
            Category::Network,
            Status::Working,
            "pci",
        );
        d.sysfs_path = Some(dir.display().to_string());
        let err = linux_execute(Some(&d), Action::Disable).unwrap_err();
        assert!(err.to_string().contains("outside /sys/devices"), "{err}");
        assert_eq!(std::fs::read_to_string(dir.join("enable")).unwrap(), "keep");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pci_class_and_vendor_decoding() {
        assert_eq!(pci_class_info(0x020000).0, Category::Network);
        assert_eq!(pci_class_info(0x030000).0, Category::Display);
        assert_eq!(pci_class_info(0x010802).1, "NVMe controller");
        assert_eq!(pci_class_info(0x0c0330).0, Category::Usb);
        assert_eq!(pci_class_info(0x060000).1, "Host bridge");
        assert_eq!(pci_vendor_name(0x8086), "Intel");
        assert_eq!(pci_vendor_name(0x1af4), "Red Hat");
        assert_eq!(pci_vendor_name(0x9999), "Vendor 0x9999");
        assert_eq!(virtio_device_name(0x1041), Some("Virtio network adapter"));
        assert_eq!(virtio_device_name(0x9999), None);
        assert_eq!(
            pci_location("0000:00:03.0"),
            "PCI bus 0, device 3, function 0"
        );
        assert_eq!(parse_hex_u32("0x8086"), Some(0x8086));
        assert_eq!(parse_hex_u32("zz"), None);
    }

    #[test]
    fn proof116_pci_location_refuses_junk() {
        // Junk fields must not mint a clean-looking bus/device 0.
        for bad in [
            "0000:00:zz.0",
            "0000:00:20.0", // device 32 > 31
            "0000:00:03.8", // function 8 > 7
            "0:0:3.0",      // non-canonical widths
            "+000:00:03.0",
            "0000:000:03.0",
            "0000:00:03.00",
            "0000:00:03",
            "0000:00:03.0.1",
        ] {
            assert_eq!(pci_location(bad), format!("PCI {bad}"), "{bad}");
        }
        assert_eq!(
            pci_location("0000:ff:1f.7"),
            "PCI bus 255, device 31, function 7"
        );
    }

    #[test]
    fn human_bytes_scales() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1024), "1.0 KB");
        assert_eq!(human_bytes(8 * 1024 * 1024 * 1024), "8.0 GB");
        assert_eq!(human_bytes(2 * 1024u64.pow(4)), "2.0 TB");
    }

    #[test]
    fn cpuinfo_parsing() {
        let text = "processor\t: 0\nvendor_id\t: AuthenticAMD\nmodel name\t: AMD EPYC 9D25\ncpu MHz\t\t: 1497.750\ncache size\t: 1024 KB\ncpu cores\t: 4\nmicrocode\t: 0x1000065\nflags\t\t: fpu vme de pse\n\nprocessor\t: 1\nvendor_id\t: AuthenticAMD\nmodel name\t: AMD EPYC 9D25\n\n";
        let cpus = parse_cpuinfo(text);
        assert_eq!(cpus.len(), 2);
        assert_eq!(cpus[0].vendor, "AMD");
        assert_eq!(cpus[0].model, "AMD EPYC 9D25");
        assert_eq!(cpus[0].cores, Some(4));
        assert_eq!(cpus[0].flags, 4);
        assert_eq!(cpus[1].index, 1);
    }

    #[test]
    fn asound_cards_parsing() {
        let text = " 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n                      HDA Intel PCH at 0xf7f34000 irq 168\n 1 [NVidia         ]: HDA-Intel - HDA NVidia\n";
        let cards = parse_asound_cards(text);
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0], (0, "HDA Intel PCH".into(), "HDA-Intel".into()));
        assert_eq!(cards[1].1, "HDA NVidia");
    }

    #[test]
    fn search_and_filter() {
        let devices = vec![
            dev(
                "pci:1",
                "Intel Ethernet controller",
                Category::Network,
                Status::Working,
                "pci",
            ),
            dev(
                "pci:2",
                "NVIDIA 3D controller",
                Category::Display,
                Status::NoDriver,
                "pci",
            ),
            dev(
                "cpu:0",
                "AMD EPYC",
                Category::Processors,
                Status::Working,
                "cpu",
            ),
        ];
        assert!(devices[0].matches("intel ethernet"));
        assert!(devices[0].matches("1234:5678"));
        assert!(!devices[0].matches("intel nvidia"));
        assert!(devices[0].matches(""));
        let f = DeviceFilter {
            category: Some(Category::Network),
            ..Default::default()
        };
        assert_eq!(filter_devices(&devices, &f).len(), 1);
        let f = DeviceFilter {
            status: Some(Status::NoDriver),
            ..Default::default()
        };
        assert_eq!(filter_devices(&devices, &f)[0].id, "pci:2");
        let counts = category_counts(&devices);
        assert_eq!(counts[0], (Category::Processors, 1));
        assert_eq!(counts.len(), 3);
        assert_eq!(Category::parse("network"), Some(Category::Network));
        assert_eq!(Category::parse("bogus"), None);
    }

    #[test]
    fn action_gating_permissions_and_confirmation() {
        let nic = dev("pci:1", "NIC", Category::Network, Status::Working, "pci");
        let mut mgr = DeviceManager::with_devices(vec![nic], Box::new(FakeExecutor::default()));
        // Read-only cannot disable, and the attempt is audited.
        let err = mgr
            .perform_action(
                "agent",
                Permission::ReadOnly,
                Some("pci:1"),
                Action::Disable,
                true,
            )
            .unwrap_err();
        assert!(matches!(err, ActionError::PermissionDenied { .. }));
        // Operator without confirmation is refused.
        let err = mgr
            .perform_action(
                "agent",
                Permission::Operator,
                Some("pci:1"),
                Action::Disable,
                false,
            )
            .unwrap_err();
        assert_eq!(err, ActionError::ConfirmationRequired(Action::Disable));
        // Operator cannot uninstall (admin only).
        let err = mgr
            .perform_action(
                "agent",
                Permission::Operator,
                Some("pci:1"),
                Action::Uninstall,
                true,
            )
            .unwrap_err();
        assert!(matches!(err, ActionError::PermissionDenied { .. }));
        // Unknown device.
        let err = mgr
            .perform_action(
                "agent",
                Permission::Admin,
                Some("pci:nope"),
                Action::Disable,
                true,
            )
            .unwrap_err();
        assert!(matches!(err, ActionError::NotFound(_)));
        assert_eq!(mgr.audit_log().len(), 4);
        assert!(mgr.audit_log().iter().all(|e| e.result.is_err()));
        // Confirmed operator disable succeeds and is undoable.
        let out = mgr
            .perform_action(
                "agent",
                Permission::Operator,
                Some("pci:1"),
                Action::Disable,
                true,
            )
            .unwrap();
        assert!(out.undoable);
        assert!(mgr.can_undo());
        assert_eq!(mgr.audit_log().len(), 5);
        assert!(mgr.audit_log()[4].result.is_ok());
    }

    #[test]
    fn undo_runs_inverse_once() {
        let nic = dev("pci:1", "NIC", Category::Network, Status::Working, "pci");
        let mut mgr = DeviceManager::with_devices(vec![nic], Box::new(FakeExecutor::default()));
        mgr.perform_action(
            "a",
            Permission::Operator,
            Some("pci:1"),
            Action::Disable,
            true,
        )
        .unwrap();
        let out = mgr.undo_last("a", Permission::Operator, true).unwrap();
        assert_eq!(out.action, Action::Enable);
        assert!(!mgr.can_undo());
        assert!(mgr.undo_last("a", Permission::Operator, true).is_err());
    }

    #[test]
    fn can_perform_rules() {
        let cpu = dev("cpu:0", "CPU", Category::Processors, Status::Working, "cpu");
        assert!(can_perform(&cpu, Action::Disable).is_err());
        assert!(can_perform(&cpu, Action::Uninstall).is_err());
        let nic = dev("pci:1", "NIC", Category::Network, Status::Working, "pci");
        assert!(can_perform(&nic, Action::Enable).is_err()); // not disabled
        assert!(can_perform(&nic, Action::Disable).is_ok());
        assert!(can_perform(&nic, Action::Uninstall).is_ok());
        let off = dev("pci:2", "NIC2", Category::Network, Status::Disabled, "pci");
        assert!(can_perform(&off, Action::Enable).is_ok());
        assert!(can_perform(&off, Action::Disable).is_err());
    }

    #[test]
    fn update_driver_is_honest_not_implemented() {
        let mut ex = SystemExecutor;
        let nic = dev("pci:1", "NIC", Category::Network, Status::Working, "pci");
        let err = ex.execute(Some(&nic), Action::UpdateDriver).unwrap_err();
        assert!(matches!(err, ActionError::NotImplemented(_)));
    }

    #[test]
    fn json_escaping_and_shape() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        let d = dev(
            "pci:1",
            "NIC \"Pro\"",
            Category::Network,
            Status::Working,
            "pci",
        );
        let json = devices_to_json(&[&d]);
        assert!(json.starts_with("[{\"id\":\"pci:1\""));
        assert!(json.contains("NIC \\\"Pro\\\""));
        assert!(json.contains("\"category\":\"Network adapters\""));
    }

    #[test]
    fn args_parsing() {
        let a = parse_args(
            [
                "--theme",
                "dark",
                "--once",
                "--json",
                "--search=virtio",
                "--category",
                "network",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(a.theme, Some(ThemeChoice::Dark));
        assert!(a.once && a.json);
        assert_eq!(a.search, "virtio");
        assert_eq!(a.category, Some(Category::Network));
        assert!(parse_args(["--bogus".to_string()].into_iter()).is_err());
        assert!(parse_args(["--theme".to_string()].into_iter()).is_err());
    }

    #[test]
    fn png_signature_and_size() {
        let px = vec![0xff112233u32; 4 * 3];
        let png = encode_png_argb(&px, 4, 3);
        assert_eq!(&png[..8], &[137, 80, 78, 71, 13, 10, 26, 10]);
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }

    // Linux sysfs fixture: PCI addresses contain ':' which is not a
    // valid Windows filename, and the enumeration under test is the
    // Linux backend, so this fixture only runs on Unix.
    #[cfg(unix)]
    #[test]
    fn enumerate_from_fixture() {
        let root =
            std::env::temp_dir().join(format!("crabby-devmgr-fixture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sys = root.join("sys");
        let proc_ = root.join("proc");
        let pci = sys.join("bus/pci/devices/0000:00:03.0");
        std::fs::create_dir_all(&pci).unwrap();
        std::fs::create_dir_all(&proc_).unwrap();
        for (f, v) in [
            ("vendor", "0x1af4\n"),
            ("device", "0x1041\n"),
            ("class", "0x020000\n"),
            ("enable", "1\n"),
            ("irq", "24\n"),
        ] {
            std::fs::write(pci.join(f), v).unwrap();
        }
        #[cfg(unix)]
        {
            let drv = sys.join("bus/pci/drivers/virtio-pci");
            std::fs::create_dir_all(&drv).unwrap();
            std::os::unix::fs::symlink(&drv, pci.join("driver")).unwrap();
        }
        let net = sys.join("class/net/eth0");
        std::fs::create_dir_all(&net).unwrap();
        std::fs::write(net.join("address"), "52:54:00:12:34:56\n").unwrap();
        std::fs::write(net.join("operstate"), "up\n").unwrap();
        std::fs::write(
            proc_.join("cpuinfo"),
            "processor : 0\nvendor_id : GenuineIntel\nmodel name : Intel Core i7\n\n",
        )
        .unwrap();

        let devices = enumerate_from(&sys, &proc_);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(devices.len(), 3);
        let nic = devices.iter().find(|d| d.id == "pci:0000:00:03.0").unwrap();
        assert_eq!(nic.name, "Red Hat Virtio network adapter");
        assert_eq!(nic.category, Category::Network);
        #[cfg(unix)]
        {
            assert_eq!(nic.driver.as_deref(), Some("virtio-pci"));
            assert_eq!(nic.status, Status::Working);
        }
        assert_eq!(nic.property("IRQ"), Some("24"));
        let iface = devices.iter().find(|d| d.id == "net:eth0").unwrap();
        assert_eq!(iface.property("MAC address"), Some("52:54:00:12:34:56"));
        assert!(devices.iter().any(|d| d.category == Category::Processors));
    }

    #[test]
    fn host_enumeration_is_sorted_and_consistent() {
        // Linux reads /sys, macOS system_profiler, Windows PnP;
        // other hosts must honestly return nothing, not fakes.
        let devices = enumerate_devices();
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            assert!(!devices.is_empty(), "host should enumerate devices");
            let mut ids: Vec<&str> = devices.iter().map(|d| d.id.as_str()).collect();
            let n = ids.len();
            ids.sort();
            ids.dedup();
            assert_eq!(ids.len(), n, "device ids must be unique");
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        assert!(devices.is_empty());
    }
}

#[cfg(test)]
mod chunk3_audit_tests {
    use super::*;
    #[test]
    fn audit_and_undo_caps_with_dropped_count() {
        let mut mgr = DeviceManager::with_devices(vec![], Box::new(SystemExecutor));
        let long = "x".repeat(5000);
        for _ in 0..(AUDIT_CAP + 7) {
            mgr.record(
                &long,
                Permission::Operator,
                Action::Rescan,
                None,
                &Ok(long.clone()),
            );
        }
        assert_eq!(mgr.audit_log().len(), AUDIT_CAP);
        assert_eq!(mgr.audit_dropped(), 7);
        assert_eq!(mgr.audit_log()[0].seq, 8);
        assert!(mgr.audit_log()[0].actor.chars().count() <= AUDIT_FIELD_CAP);
        for _ in 0..(AUDIT_CAP + 3) {
            mgr.push_undo(UndoRecord {
                device_id: None,
                inverse: Action::Rescan,
                description: long.clone(),
                original_permission: Permission::Operator,
                identity: None,
                device_name: None,
            });
        }
        assert_eq!(mgr.undo_stack.len(), AUDIT_CAP);
        assert_eq!(mgr.undo_dropped(), 3);
    }
}

#[cfg(test)]
mod chunk3_defect_tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn usb_dmi_strings_sanitized_and_reads_capped() {
        let root =
            std::env::temp_dir().join(format!("crabby-devmgr-sanitize-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let usb = root.join("sys/bus/usb/devices/1-1");
        let dmi = root.join("sys/class/dmi/id");
        std::fs::create_dir_all(&usb).unwrap();
        std::fs::create_dir_all(&dmi).unwrap();
        std::fs::create_dir_all(root.join("proc")).unwrap();
        std::fs::write(usb.join("idVendor"), "1234\n").unwrap();
        std::fs::write(usb.join("idProduct"), "5678\n").unwrap();
        std::fs::write(
            usb.join("product"),
            format!("Evil\u{1b}[31m\u{202e}Name{}", "x".repeat(5000)),
        )
        .unwrap();
        std::fs::write(dmi.join("sys_vendor"), "Vend\u{7}or\u{2066}\n").unwrap();
        std::fs::write(dmi.join("product_name"), "Box\u{202e}evil\n").unwrap();
        let devices = enumerate_from(&root.join("sys"), &root.join("proc"));
        let _ = std::fs::remove_dir_all(&root);
        let u = devices.iter().find(|d| d.id == "usb:1-1").unwrap();
        assert!(
            !u.name.chars().any(|c| c.is_control() || c == '\u{202e}'),
            "{:?}",
            u.name
        );
        assert!(u.name.chars().count() <= 512);
        let d = devices.iter().find(|d| d.id == "system:dmi").unwrap();
        assert!(
            !d.name
                .chars()
                .any(|c| c.is_control() || matches!(c, '\u{202e}' | '\u{2066}')),
            "{:?}",
            d.name
        );
    }
    #[test]
    fn proof38_hex_and_sanitize_format_chars() {
        assert_eq!(super::parse_hex_u32("+8086"), None);
        assert_eq!(super::parse_hex_u32("0x+86"), None);
        assert_eq!(super::parse_hex_u32(""), None);
        assert_eq!(super::parse_hex_u32("0x"), None);
        assert_eq!(
            super::sanitize_untrusted("a\u{200b}b\u{2060}c\u{00ad}d\u{061c}e", 99),
            "abcde"
        );
    }
}

#[cfg(test)]
mod proof90_tests {
    use super::*;
    fn dev_with_code(v: &str) -> Device {
        Device {
            id: "pci:1".into(),
            name: "Fake".into(),
            category: Category::Other,
            status: Status::NoDriver,
            manufacturer: None,
            driver: None,
            bus: "pci".into(),
            location: String::new(),
            sysfs_path: None,
            properties: vec![("Problem code".into(), v.into())],
        }
    }
    #[test]
    fn proof90_sanitize_extended_format_set() {
        assert_eq!(
            sanitize_untrusted(
                "a\u{034f}b\u{17b4}c\u{2061}d\u{2800}e\u{fe0f}f\u{e0100}g\u{115f}h\u{ffa0}i",
                99
            ),
            "abcdefghi"
        );
    }
    #[test]
    fn proof90_cpuinfo_and_asound_hostile() {
        let text = "processor\t: 0\nmodel name\t: Real CPU\nmodel name\t: Evil CPU\ncpu MHz\t\t: inf\ncpu cores\t: +4\n\nprocessor\t: 0\nmodel name\t: Duplicate CPU\n\nprocessor\t: +2\nmodel name\t: Plus CPU\n\n";
        let cpus = parse_cpuinfo(text);
        assert_eq!(cpus.len(), 1, "{cpus:?}");
        assert_eq!(cpus[0].model, "Real CPU");
        assert_eq!(cpus[0].mhz, None);
        assert_eq!(cpus[0].cores, None);
        let cards = parse_asound_cards(
            "+0 [PCH]: drv - Plus\n0 [PCH]: drv - Real\n0 [X]: drv - Dup\n1 [Y]: drv\u{202e} - Evil\u{034f}Name\n",
        );
        assert_eq!(
            cards,
            vec![
                (0, "Real".to_string(), "drv".to_string()),
                (1, "EvilName".to_string(), "drv".to_string())
            ]
        );
    }
    #[test]
    fn proof90_problem_code_and_version_strict() {
        for bad in [
            "0x+1c",
            "0x 1c",
            "28 (unclosed",
            "028",
            "Code  28",
            "\u{a0}28",
            "28\u{034f}",
        ] {
            assert_eq!(
                problem::reported_problem_code(&dev_with_code(bad)),
                None,
                "{bad:?}"
            );
        }
        assert_eq!(
            problem::reported_problem_code(&dev_with_code("Code 28")),
            Some(28)
        );
        assert_eq!(
            problem::reported_problem_code(&dev_with_code("0x1c")),
            Some(28)
        );
        assert_eq!(
            problem::reported_problem_code(&dev_with_code("28 (drivers not installed)")),
            Some(28)
        );
        assert!(problem::DriverVersion::parse(&format!("1.2.3{}", "a".repeat(100))).is_none());
        assert!(problem::DriverVersion::parse(&format!("1.2+{}", "b".repeat(200))).is_none());
        assert!(!problem::DriverVersion::parse("0.0a").unwrap().is_zero());
    }
}

#[cfg(test)]
mod proof103_tests {
    use super::*;
    #[test]
    fn proof103_sanitize_untrusted_interlinear_anchors() {
        for c in ['\u{fff9}', '\u{fffa}', '\u{fffb}'] {
            assert_eq!(
                sanitize_untrusted(&format!("a{c}b"), 64),
                "ab",
                "U+{:04X}",
                c as u32
            );
        }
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
            assert_eq!(sanitize_untrusted(&format!("a{c}b"), 80), "ab", "{c:?}");
        }
    }
}

#[cfg(test)]
mod devmgr2_tests {
    use super::*;
    fn d(id: &str, bus: &str) -> Device {
        Device {
            id: id.into(),
            name: "N".into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: None,
            driver: None,
            bus: bus.into(),
            location: "L".into(),
            sysfs_path: None,
            properties: vec![
                ("Serial Number".into(), "SECRET".into()),
                ("Driver version".into(), "1".into()),
                ("Driver version".into(), "2".into()),
            ],
        }
    }
    #[test]
    fn png_hostile_dims_refused() {
        assert!(encode_png_argb(&[0], 0, 1).is_empty());
        assert!(encode_png_argb(&[0], u32::MAX, u32::MAX).is_empty());
        assert!(encode_png_argb(&[0], 4, 4).is_empty());
    }
    #[test]
    fn json_dedupes_and_redacts() {
        let j = device_to_json(&d("usb:1-1", "usb"));
        assert!(!j.contains("SECRET"));
        assert_eq!(j.matches("Driver version").count(), 1);
        assert!(j.contains("\"1\""));
    }
    #[test]
    fn argv_value_cap() {
        let a = parse_args(["--search".to_string(), "x".repeat(9000)].into_iter());
        assert!(a.is_err());
    }
    #[test]
    fn search_caps() {
        assert!(!d("usb:1", "usb").matches(&"x ".repeat(100)));
    }
}

#[cfg(test)]
mod devmgr3_tests {
    use super::*;

    fn dev(id: &str, bus: &str, status: Status) -> Device {
        Device {
            id: id.into(),
            name: "Widget".into(),
            category: Category::Network,
            status,
            manufacturer: Some("Acme".into()),
            driver: Some("acme_drv".into()),
            bus: bus.into(),
            location: "Slot 1".into(),
            sysfs_path: Some("/sys/devices/pci0000:00/0000:00:01.0".into()),
            properties: vec![
                ("Vendor / device ID".into(), "1234:5678".into()),
                ("Vendor / product ID".into(), "1234:5678".into()),
            ],
        }
    }

    #[derive(Default)]
    struct Fake;
    impl ActionExecutor for Fake {
        fn execute(
            &mut self,
            _device: Option<&Device>,
            action: Action,
        ) -> Result<String, ActionError> {
            Ok(format!("did {}", action.label()))
        }
    }

    fn tempdir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("crabby-devmgr3-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn executor_identity_verify_pure() {
        assert!(verify_vendor_identity(Some("1234:5678"), Some("0x1234"), Some("0x5678")).is_ok());
        assert!(verify_vendor_identity(Some("1234:5678"), Some("1234"), Some("5678")).is_ok());
        // Mismatch (swapped device), missing property, missing or
        // garbage sysfs values, and fabricated 0000 vendor refuse.
        assert!(verify_vendor_identity(Some("1234:5678"), Some("0x1234"), Some("0x9999")).is_err());
        assert!(verify_vendor_identity(None, Some("0x1234"), Some("0x5678")).is_err());
        assert!(verify_vendor_identity(Some("1234:5678"), None, Some("0x5678")).is_err());
        assert!(verify_vendor_identity(Some("1234:5678"), Some("junk"), Some("0x5678")).is_err());
        assert!(verify_vendor_identity(Some("0000:0000"), Some("0x0000"), Some("0x0000")).is_err());
        assert!(verify_vendor_identity(Some("1234"), Some("0x1234"), Some("0x5678")).is_err());
    }

    #[test]
    fn pci_protected_class_from_class_code() {
        // 0x08 system peripheral is protected, like bridges (0x06)
        // and memory controllers (0x05); network/display are not.
        for class in [0x080000, 0x060000, 0x060400, 0x050000] {
            assert!(
                pci_protected_for_action(class, Action::Disable),
                "{class:06x}"
            );
            assert!(
                pci_protected_for_action(class, Action::Uninstall),
                "{class:06x}"
            );
            assert!(
                !pci_protected_for_action(class, Action::Enable),
                "{class:06x}"
            );
        }
        for class in [0x020000, 0x030000, 0x0c0330, 0x010802] {
            assert!(
                !pci_protected_for_action(class, Action::Disable),
                "{class:06x}"
            );
        }
    }

    #[test]
    fn undo_refuses_pci_swap_with_different_vendor_device() {
        let mut mgr = DeviceManager::with_devices(
            vec![dev("pci:0000:00:01.0", "pci", Status::Working)],
            Box::new(Fake),
        );
        mgr.perform_action(
            "a",
            Permission::Operator,
            Some("pci:0000:00:01.0"),
            Action::Disable,
            true,
        )
        .unwrap();
        // Same id/name/location/sysfs path, different hardware.
        let mut swapped = dev("pci:0000:00:01.0", "pci", Status::Disabled);
        swapped.properties[0].1 = "9999:5678".into();
        assert_ne!(device_identity(&mgr.devices[0]), device_identity(&swapped));
        mgr.devices[0] = swapped;
        let err = mgr.undo_last("a", Permission::Operator, true).unwrap_err();
        assert!(err.to_string().contains("replacement"), "{err}");
        assert!(!mgr.can_undo());
        // The identity refusal is audited with the attempted id.
        let last = mgr.audit_log().last().unwrap();
        assert_eq!(last.device_id.as_deref(), Some("pci:0000:00:01.0"));
        assert!(last.result.is_err());
    }

    #[test]
    fn sensitive_property_token_normalized_and_bluetooth_json_redacted() {
        for key in [
            "Address",
            "address",
            "Physical path",
            "physical_path",
            "Serial_Number",
            "MAC-Address",
            "bluetooth\u{200b}address",
            "Bluetooth Address",
            "Unique\u{200b}ID",
            "Instance ID",
        ] {
            assert!(is_sensitive_property(key), "{key:?}");
        }
        for key in [
            "PCI address",
            "Driver version",
            "Vendor / device ID",
            "Link state",
        ] {
            assert!(!is_sensitive_property(key), "{key:?}");
        }
        let mut bt = dev("bluetooth:hci0", "bluetooth", Status::Working);
        bt.properties = vec![
            ("Address".into(), "AA:BB:CC:DD:EE:FF".into()),
            ("Physical path".into(), "/secret/phys".into()),
        ];
        let json = device_to_json(&bt);
        assert!(!json.contains("AA:BB"), "{json}");
        assert!(!json.contains("/secret/phys"), "{json}");
        assert!(json.contains("[redacted]"), "{json}");
    }

    #[cfg(unix)]
    #[test]
    fn render_refuses_non_png_and_tightens_existing_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempdir("render");
        let dest = dir.join("out.png");
        std::fs::write(&dest, b"keep-me").unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o644)).unwrap();
        let path = dest.to_str().unwrap();
        assert!(write_render_png(path, b"").is_err());
        assert!(write_render_png(path, b"not a png at all........").is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), b"keep-me");
        let png = encode_png_argb(&[0xff11_2233], 1, 1);
        write_render_png(path, &png).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), png);
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "existing 0644 must tighten to 0600");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn list_sorted_refuses_non_utf8_and_read_trim_containment() {
        use std::os::unix::ffi::OsStrExt as _;
        let dir = tempdir("names");
        let sys = dir.join("sys");
        let net = sys.join("class/net/eth0");
        std::fs::create_dir_all(&net).unwrap();
        std::fs::write(net.join("operstate"), "up\n").unwrap();
        let outside = dir.join("secret");
        std::fs::write(&outside, "outside-value\n").unwrap();
        std::os::unix::fs::symlink(&outside, net.join("address")).unwrap();
        // Symlinked attribute escaping the root is not read.
        assert_eq!(read_trim(&sys, &net.join("address")), None);
        assert_eq!(
            read_trim(&sys, &net.join("operstate")).as_deref(),
            Some("up")
        );
        let names_dir = dir.join("names");
        std::fs::create_dir_all(&names_dir).unwrap();
        std::fs::write(names_dir.join("good"), "").unwrap();
        let bad = std::ffi::OsStr::from_bytes(&[0xff, 0xfe]);
        std::fs::write(names_dir.join(bad), "").unwrap();
        assert_eq!(list_sorted(&names_dir), vec!["good".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn audit_records_undo_refusals_and_attempted_ids() {
        // Confirmation refusal (undo of Enable is a Disable).
        let mut mgr = DeviceManager::with_devices(
            vec![dev("pci:1", "pci", Status::Disabled)],
            Box::new(Fake),
        );
        mgr.perform_action(
            "a",
            Permission::Operator,
            Some("pci:1"),
            Action::Enable,
            true,
        )
        .unwrap();
        let before = mgr.audit_log().len();
        assert!(matches!(
            mgr.undo_last("a", Permission::Operator, false),
            Err(ActionError::ConfirmationRequired(Action::Disable))
        ));
        assert_eq!(mgr.audit_log().len(), before + 1);
        assert_eq!(
            mgr.audit_log().last().unwrap().device_id.as_deref(),
            Some("pci:1")
        );
        assert!(mgr.can_undo(), "refused undo stays on the stack");

        // Permission refusal (undo of Admin uninstall needs Admin).
        let mut mgr =
            DeviceManager::with_devices(vec![dev("pci:2", "pci", Status::Working)], Box::new(Fake));
        mgr.perform_action(
            "a",
            Permission::Admin,
            Some("pci:2"),
            Action::Uninstall,
            true,
        )
        .unwrap();
        assert!(matches!(
            mgr.undo_last("a", Permission::Operator, true),
            Err(ActionError::PermissionDenied { .. })
        ));
        let last = mgr.audit_log().last().unwrap();
        assert_eq!(last.device_id.as_deref(), Some("pci:2"));
        assert!(last.result.is_err());
        assert!(mgr.can_undo());

        // Attempted id on early perform_action refusals.
        let mut mgr = DeviceManager::with_devices(
            vec![
                dev("pci:dup", "pci", Status::Working),
                dev("pci:dup", "pci", Status::Working),
            ],
            Box::new(Fake),
        );
        assert!(mgr
            .perform_action(
                "a",
                Permission::Admin,
                Some("pci:missing"),
                Action::Disable,
                true
            )
            .is_err());
        assert_eq!(
            mgr.audit_log().last().unwrap().device_id.as_deref(),
            Some("pci:missing")
        );
        assert!(mgr
            .perform_action(
                "a",
                Permission::Admin,
                Some("pci:dup"),
                Action::Disable,
                true
            )
            .is_err());
        assert_eq!(
            mgr.audit_log().last().unwrap().device_id.as_deref(),
            Some("pci:dup")
        );
        assert!(mgr
            .perform_action(
                "a",
                Permission::Admin,
                Some("pci:dup"),
                Action::Rescan,
                true
            )
            .is_err());
        assert_eq!(
            mgr.audit_log().last().unwrap().device_id.as_deref(),
            Some("pci:dup")
        );
    }

    #[test]
    fn json_escape_astral_format_char_surrogate_pair_and_field_caps() {
        let esc = json_escape("\u{e0001}");
        assert_eq!(esc, "\\udb40\\udc01");
        assert!(!esc.contains("\\ue0001"), "no five-hex escape: {esc}");
        assert_eq!(json_escape("a\u{200b}b"), "a\\u200bb");
        let mut d = dev(&"i".repeat(5000), "pci", Status::Working);
        d.name = "x".repeat(5000);
        d.location = "y".repeat(5000);
        d.manufacturer = Some("m".repeat(5000));
        d.driver = Some("d".repeat(5000));
        d.properties = vec![("k".repeat(5000), "v".repeat(5000))];
        let json = device_to_json(&d);
        assert!(json.len() < 6000, "capped json: {}", json.len());
        assert!(!json.contains(&"x".repeat(600)));
        assert!(!json.contains(&"k".repeat(600)));
    }

    #[cfg(unix)]
    #[test]
    fn enumeration_honesty_pci_net_usb() {
        let dir = tempdir("honesty");
        let sys = dir.join("sys");
        let proc_ = dir.join("proc");
        std::fs::create_dir_all(&proc_).unwrap();
        // PCI node with no vendor/device/class files.
        let pci = sys.join("bus/pci/devices/0000:00:01.0");
        std::fs::create_dir_all(&pci).unwrap();
        std::fs::write(pci.join("enable"), "1\n").unwrap();
        for (name, state) in [("eth0", "down"), ("eth1", "unknown"), ("eth2", "up")] {
            let net = sys.join(format!("class/net/{name}"));
            std::fs::create_dir_all(&net).unwrap();
            std::fs::write(net.join("operstate"), format!("{state}\n")).unwrap();
        }
        for (name, authorized) in [("1-1", Some("garbage")), ("1-2", None), ("1-3", Some("1"))] {
            let usb = sys.join(format!("bus/usb/devices/{name}"));
            std::fs::create_dir_all(&usb).unwrap();
            std::fs::write(usb.join("idVendor"), "1234\n").unwrap();
            std::fs::write(usb.join("idProduct"), "5678\n").unwrap();
            if let Some(a) = authorized {
                std::fs::write(usb.join("authorized"), format!("{a}\n")).unwrap();
            }
        }
        let devices = enumerate_from(&sys, &proc_);
        let _ = std::fs::remove_dir_all(&dir);
        let pci = devices.iter().find(|d| d.bus == "pci").unwrap();
        assert_eq!(pci.status, Status::Unknown);
        assert_eq!(pci.property("Vendor / device ID"), None);
        assert_eq!(pci.property("Class code"), None);
        assert_eq!(pci.manufacturer, None);
        let net = |id: &str| devices.iter().find(|d| d.id == id).unwrap().status;
        assert_eq!(net("net:eth0"), Status::Unknown);
        assert_eq!(net("net:eth1"), Status::Unknown);
        assert_eq!(net("net:eth2"), Status::Working);
        let usb = |id: &str| devices.iter().find(|d| d.id == id).unwrap().status;
        assert_eq!(usb("usb:1-1"), Status::Unknown);
        assert_eq!(usb("usb:1-2"), Status::Unknown);
        assert_eq!(usb("usb:1-3"), Status::Working);
    }

    #[test]
    fn cli_parse_errors_do_not_echo_values_and_search_caps() {
        for argv in [
            vec!["--theme", "SECRETVALUE"],
            vec!["--locale", "SECRETVALUE"],
            vec!["--export", "SECRETVALUE"],
            vec!["--category", "SECRETVALUE"],
            vec!["--once=SECRETVALUE"],
            vec!["SECRETVALUE"],
            vec!["--bogus=SECRETVALUE"],
        ] {
            let err = parse_args(argv.iter().map(|s| s.to_string())).unwrap_err();
            assert!(!err.contains("SECRETVALUE"), "{argv:?}: {err}");
        }
        let err =
            parse_args(["--theme".to_string(), "SECRETVALUE".to_string()].into_iter()).unwrap_err();
        assert!(err.contains("--theme"), "{err}");
        assert!(parse_args(["--search".to_string(), "x".repeat(513)].into_iter()).is_err());
        assert!(parse_args(["--search".to_string(), "x".repeat(512)].into_iter()).is_ok());
        let many = (0..17)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(parse_args(["--search".to_string(), many].into_iter()).is_err());
        let ok = (0..16)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        assert!(parse_args(["--search".to_string(), ok].into_iter()).is_ok());
    }
}

#[cfg(test)]
mod devmgr4_tests {
    use super::*;
    fn dev(id: &str, name: &str) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Usb,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: "usb".into(),
            location: "Port 1".into(),
            sysfs_path: None,
            properties: vec![
                ("Serial".into(), "SECRET123".into()),
                ("MAC".into(), "AA:BB:CC:DD:EE:FF".into()),
                ("Ｓｅｒｉａｌ".into(), "FULLWIDTH".into()),
            ],
        }
    }
    #[test]
    fn search_and_json_do_not_leak_serials() {
        let d = dev("win:USB\\VID_1\\SECRET123", "SECRET\u{200b}123");
        assert!(!d.matches("SECRET123"));
        assert!(!d.matches("AA:BB:CC:DD:EE:FF"));
        let j = device_to_json(&d);
        assert!(!j.contains("SECRET123"), "{j}");
        assert!(!j.contains("AA:BB"), "{j}");
        assert!(!j.contains("FULLWIDTH"), "{j}");
        assert!(is_sensitive_property("MAC"));
        assert!(is_sensitive_property("Asset tag"));
        assert!(is_sensitive_property("Ｓｅｒｉａｌ"));
        assert!(!is_sensitive_property("PCI address"));
    }
    #[test]
    fn ambiguous_get_device_is_none_and_identity_stable() {
        struct Noop;
        impl ActionExecutor for Noop {
            fn execute(&mut self, _d: Option<&Device>, _a: Action) -> Result<String, ActionError> {
                Ok("ok".into())
            }
        }
        let a = dev("usb:1-1", "A");
        let mut b = dev("usb:1-1", "B");
        let mgr = DeviceManager::with_devices(vec![a.clone(), b.clone()], Box::new(Noop));
        assert!(mgr.get_device("usb:1-1").is_none());
        // Driver unbind after disable must not change identity;
        // a serial swap must.
        b.driver = None;
        b.name = "renamed".into();
        assert_eq!(device_identity(&a), device_identity(&b));
        b.properties[0].1 = "OTHER999".into();
        assert_ne!(device_identity(&a), device_identity(&b));
    }
    #[test]
    fn cpuinfo_without_processor_index_fabricates_nothing() {
        let cpus = parse_cpuinfo("model name: X\n\nprocessor: 0\nmodel name: Y\n");
        assert_eq!(cpus.len(), 1);
        assert_eq!(cpus[0].model, "Y");
    }
}

#[cfg(test)]
mod devmgr5_tests {
    use super::*;

    struct Fake;
    impl ActionExecutor for Fake {
        fn execute(&mut self, _d: Option<&Device>, a: Action) -> Result<String, ActionError> {
            Ok(format!("did {}", a.label()))
        }
    }
    fn dev(id: &str, status: Status) -> Device {
        Device {
            id: id.into(),
            name: "Widget".into(),
            category: Category::Usb,
            status,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: "usb".into(),
            location: "Port 1".into(),
            sysfs_path: None,
            properties: vec![],
        }
    }

    #[test]
    fn permission_checked_before_lookup_no_serial_oracle() {
        let mut mgr = DeviceManager::with_devices(
            vec![dev("win:USB\\VID_1\\SECRET123", Status::Working)],
            Box::new(Fake),
        );
        // Existing and non-existing ids both deny identically.
        for id in ["win:USB\\VID_1\\SECRET123", "win:USB\\VID_1\\WRONG999"] {
            assert!(matches!(
                mgr.perform_action("a", Permission::ReadOnly, Some(id), Action::Disable, true),
                Err(ActionError::PermissionDenied { .. })
            ));
        }
        // Audit result must not retain the serial.
        for e in mgr.audit_log() {
            assert!(!format!("{e:?}").contains("SECRET123"), "{e:?}");
        }
    }

    #[test]
    fn enable_confirms_and_rescan_after_uninstall_needs_admin() {
        let mut mgr =
            DeviceManager::with_devices(vec![dev("pci:1", Status::Disabled)], Box::new(Fake));
        assert!(matches!(
            mgr.perform_action(
                "a",
                Permission::Operator,
                Some("pci:1"),
                Action::Enable,
                false
            ),
            Err(ActionError::ConfirmationRequired(Action::Enable))
        ));
        mgr.perform_action(
            "a",
            Permission::Operator,
            Some("pci:1"),
            Action::Enable,
            true,
        )
        .unwrap();

        let mut mgr =
            DeviceManager::with_devices(vec![dev("pci:2", Status::Working)], Box::new(Fake));
        mgr.perform_action(
            "a",
            Permission::Admin,
            Some("pci:2"),
            Action::Uninstall,
            true,
        )
        .unwrap();
        assert!(mgr.rescan_needs_confirmation());
        assert!(matches!(
            mgr.perform_action("a", Permission::Operator, None, Action::Rescan, true),
            Err(ActionError::PermissionDenied { .. })
        ));
        assert!(matches!(
            mgr.perform_action("a", Permission::Admin, None, Action::Rescan, false),
            Err(ActionError::ConfirmationRequired(Action::Rescan))
        ));
        mgr.perform_action("a", Permission::Admin, None, Action::Rescan, true)
            .unwrap();
        assert!(!mgr.rescan_needs_confirmation());
    }

    #[test]
    fn sensitive_property_long_and_variant_keys() {
        assert!(is_sensitive_property(&format!("{}Serial", "x".repeat(300))));
        assert!(is_sensitive_property(&format!(
            "{}Serial",
            "\u{200b}".repeat(300)
        )));
        for k in [
            "InstanceID",
            "IMEI number",
            "EUI64",
            "Ethernet address",
            "Device instance ID",
            "Bluetooth MAC",
            "S/N",
            "MEID",
            "Unique ID",
        ] {
            assert!(is_sensitive_property(k), "{k}");
        }
        assert!(!is_sensitive_property("PCI address"));
        assert!(!is_sensitive_property("Vendor ID"));
    }

    #[test]
    fn matches_and_surfaces_do_not_leak_respelled_serial() {
        let mut d = dev("win:USB\\VID_1\\SECRET123", Status::Working);
        d.manufacturer = Some("SECRET 123".into());
        d.location = "SECRET\u{200b}123".into();
        d.properties = vec![("Notes".into(), "SECRET-123".into())];
        assert!(!d.matches("secret123"));
        assert!(!d.summary().contains("SECRET"));
        let j = device_to_json(&d);
        assert!(!j.to_ascii_lowercase().contains("secret"), "{j}");
        // Case-variant prefix still redacts.
        let d2 = dev("WIN:USB\\VID_1\\SECRET123", Status::Working);
        assert!(!crate::inventory::export_inventory_csv(&[d2]).contains("SECRET123"));
        // Short punctuated serial as a token.
        let d3 = dev("win:USB\\VID_1\\A-1", Status::Working);
        let mut d3 = d3;
        d3.location = "Port A-1 here".into();
        assert!(!crate::inventory::export_inventory_csv(&[d3]).contains("A-1"));
    }

    #[test]
    fn diagnosis_ambiguous_code_and_next_steps_honest() {
        let mut d = dev("pci:1", Status::Working);
        d.properties = vec![
            ("Problem code".into(), "43".into()),
            ("Error code".into(), "0".into()),
        ];
        let diag = crate::diagnosis::diagnose(&d);
        assert_eq!(diag.severity, crate::diagnosis::Severity::Warning);
        assert!(!diag.next_steps.iter().any(|s| s == "No action needed."));
        let mut d = dev("pci:1", Status::Working);
        d.properties = vec![("Problem code".into(), "43".into())];
        let diag = crate::diagnosis::diagnose(&d);
        assert!(!diag.next_steps.iter().any(|s| s == "No action needed."));
        // Health attention ids redacted.
        let mut d = dev("win:USB\\VID_1\\SECRET123", Status::NoDriver);
        d.driver = None;
        let h = crate::diagnosis::health_summary(&[d]);
        assert!(!format!("{:?}", h.attention_ids).contains("SECRET123"));
    }

    #[test]
    fn assess_code_zero_and_unsigned_not_ok() {
        let mut d = dev("pci:1", Status::Working);
        d.properties = vec![
            ("Problem code".into(), "0".into()),
            ("Signature".into(), "unsigned".into()),
        ];
        assert_eq!(
            crate::problem::assess_device(&d).severity,
            crate::diagnosis::Severity::Warning
        );
        let mut d = dev("pci:1", Status::Working);
        d.driver = Some("  ".into());
        assert_eq!(
            crate::problem::assess_device(&d).severity,
            crate::diagnosis::Severity::Info
        );
    }

    #[test]
    fn duplicates_and_remediation_count_raw_identity() {
        let mut a = dev("win:USB\\VID_1\\SECRET111", Status::NoDriver);
        let mut b = dev("win:USB\\VID_1\\SECRET222", Status::NoDriver);
        a.driver = None;
        b.driver = None;
        a.sysfs_path = Some("/sys/devices/x".into());
        b.sysfs_path = Some("/sys/devices/x".into());
        let groups = crate::inventory::find_duplicates(&[a.clone(), b.clone()]);
        assert!(!groups.is_empty(), "distinct serials still duplicate path");
        assert!(!format!("{groups:?}").contains("SECRET"));
        let plan = crate::problem::remediation_plan(&[a, b]);
        assert_eq!(plan.counts.affected_devices, 2, "{plan:?}");
        assert!(!format!("{plan:?}").contains("SECRET"));
    }

    #[test]
    fn mac_status_and_sensitive_respellings() {
        let text = "Bluetooth:\n\n    Headphones:\n\n      Bluetooth MAC: aa:bb:cc:dd:ee:ff\n      Manufacturer: AA-BB-CC-DD-EE-FF\n     Connected: No\n";
        let devs = crate::winmac::parse_system_profiler(text);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].status, Status::Unknown);
        assert!(!format!("{:?}", devs[0])
            .to_ascii_lowercase()
            .contains("aa:bb"));
        assert!(!format!("{:?}", devs[0]).contains("AA-BB"));
        let text = "USB:\n\n    Keyboard:\n\n      Connected:No\n";
        let devs = crate::winmac::parse_system_profiler(text);
        assert_eq!(devs[0].status, Status::Unknown);
        // Tab-indented section header invalidates the section.
        let text = "USB:\n\n    Keyboard:\n\n\tNetwork:\n\n    Mouse:\n";
        let devs = crate::winmac::parse_system_profiler(text);
        assert_eq!(devs.len(), 1, "{devs:?}");
        assert_eq!(devs[0].name, "Keyboard");
    }
}

#[cfg(test)]
mod devmgr6_tests {
    use super::*;
    fn usb() -> Device {
        Device {
            id: "usb:1-1".into(),
            name: "SECRET123".into(),
            category: Category::Other,
            status: Status::Working,
            manufacturer: Some("SECRET123 corp".into()),
            driver: Some("drv".into()),
            bus: "usb".into(),
            location: "port SECRET123".into(),
            sysfs_path: None,
            properties: vec![
                ("Serial".into(), "SECRET123".into()),
                ("Ethernet MAC".into(), "aa:bb:cc:dd:ee:ff".into()),
            ],
        }
    }
    #[test]
    fn non_win_serial_redacted_everywhere() {
        let d = usb();
        assert!(!d.matches("SECRET123"));
        assert!(!d.summary().contains("SECRET123"));
        let json = device_to_json(&d);
        assert!(!json.contains("SECRET123"), "{json}");
        assert!(!json.contains("aa:bb"), "{json}");
        let err = can_perform(&d, Action::Enable).unwrap_err();
        assert!(!err.contains("SECRET123"), "{err}");
    }
    #[test]
    fn sensitive_key_variants() {
        for k in [
            "Ethernet MAC",
            "Physical address",
            "Device ID",
            "IMSI",
            "ICCID",
            "WWPN",
            "SERI\u{0410}L",
        ] {
            assert!(is_sensitive_property(k), "{k}");
        }
        assert!(!is_sensitive_property("PCI address"));
        assert!(!is_sensitive_property("Vendor ID"));
    }
    #[cfg(unix)]
    #[test]
    fn read_bounded_refuses_symlink() {
        let base = std::env::temp_dir().join(format!("devmgr6-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("victim"), b"secret").unwrap();
        std::os::unix::fs::symlink(base.join("victim"), base.join("link")).unwrap();
        assert!(read_bounded_bytes(&base.join("link"), 64).is_none());
        assert_eq!(
            read_bounded_bytes(&base.join("victim"), 64).unwrap(),
            b"secret"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod devmgr7_tests {
    use super::*;
    fn dev(id: &str, name: &str, props: Vec<(String, String)>) -> Device {
        Device {
            id: id.into(),
            name: name.into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("drv".into()),
            bus: "usb".into(),
            location: "port 1".into(),
            sysfs_path: None,
            properties: props,
        }
    }
    #[test]
    fn serial_past_256_and_over_512_redacts_everywhere() {
        let mut props: Vec<(String, String)> =
            (0..300).map(|i| (format!("k{i}"), "v".into())).collect();
        props.push(("Serial".into(), "SECRET123".into()));
        let d = dev("usb:1-1", "SECRET123 hub", props);
        assert!(!device_to_json(&d).contains("SECRET123"));
        assert!(!d.matches("SECRET123"));
        assert!(!d.summary().contains("SECRET123"));
        // >512-char sensitive value: prefix in a capped field masks.
        let long = "A".repeat(600);
        let d2 = dev(
            "usb:1-2",
            &format!("hub {}", &long[..512]),
            vec![("Serial".into(), long)],
        );
        assert!(!device_to_json(&d2).contains(&"A".repeat(64)));
        // Homoglyph respelling.
        let d3 = dev(
            "usb:1-3",
            "S\u{0415}CRET123 hub",
            vec![("Serial".into(), "SECRET123".into())],
        );
        assert!(!device_to_json(&d3).contains("CRET123"));
    }
    #[test]
    fn diff_labels_and_peer_export_redact() {
        let victim = dev(
            "usb:1-1",
            "Victim",
            vec![
                ("Serial".into(), "SECRET123".into()),
                ("MAC address".into(), "AA:BB:CC:DD:EE:FF".into()),
            ],
        );
        let mut peer = dev("usb:1-2", "Dock SECRET123 AA-BB-CC-DD-EE-FF", vec![]);
        peer.location = "near SECRET123".into();
        let diff = inventory::diff_inventories(&[], &[victim.clone(), peer.clone()]);
        assert!(!format!("{diff:?}").contains("SECRET123"), "{diff:?}");
        let devices = vec![victim, peer];
        for out in [
            inventory::export_inventory_csv(&devices),
            inventory::export_inventory_json(&devices),
            bundle::export_csv(&devices),
            bundle::export_text(&devices),
            devices_to_json(&devices.iter().collect::<Vec<_>>()),
        ] {
            assert!(!out.contains("SECRET123"), "{out}");
            assert!(!out.contains("AA-BB-CC-DD-EE-FF"), "{out}");
        }
        let tree = bundle::accessibility_tree(&devices, None, None, bundle::Locale::En);
        assert!(!format!("{tree:?}").contains("SECRET123"));
    }
    #[test]
    fn secret_keys_and_shapes_masked_and_unsearchable() {
        let d = dev(
            "usb:2",
            "Hub",
            vec![
                ("Wi-Fi Password".into(), "hunter2secret".into()),
                ("API token".into(), "tok-abcdef".into()),
                ("Notes".into(), "aa:bb:cc:dd:ee:ff here".into()),
            ],
        );
        let json = device_to_json(&d);
        assert!(!json.contains("hunter2secret"), "{json}");
        assert!(!json.contains("tok-abcdef"), "{json}");
        assert!(!json.contains("aa:bb:cc:dd:ee:ff"), "{json}");
        assert!(!d.matches("hunter2secret"));
        assert!(is_sensitive_property("Wi-Fi Password"));
        assert!(is_sensitive_property("\u{043c}ac address"));
    }
    #[test]
    fn diagnose_assess_not_false_ready() {
        let conflict = dev(
            "pci:1",
            "Dev",
            vec![
                ("Driver signed".into(), "yes".into()),
                ("Driver signed".into(), "no".into()),
            ],
        );
        assert_ne!(
            diagnosis::diagnose(&conflict).severity,
            diagnosis::Severity::Ok
        );
        assert_ne!(
            problem::assess_device(&conflict).severity,
            diagnosis::Severity::Ok
        );
        let absent = dev("pci:2", "Dev", vec![("Connected".into(), "No".into())]);
        assert_eq!(
            diagnosis::diagnose(&absent).severity,
            diagnosis::Severity::Warning
        );
        assert_eq!(
            problem::assess_device(&absent).severity,
            diagnosis::Severity::Warning
        );
        let mut props: Vec<(String, String)> =
            (0..8193).map(|i| (format!("k{i}"), "v".into())).collect();
        props.insert(0, ("Problem code".into(), "0".into()));
        let truncated = dev("pci:3", "Dev", props);
        assert_ne!(
            problem::assess_device(&truncated).severity,
            diagnosis::Severity::Ok
        );
        assert_ne!(
            diagnosis::diagnose(&truncated).severity,
            diagnosis::Severity::Ok
        );
        let garbage = dev(
            "pci:4",
            "Dev",
            vec![("Problem code".into(), "43-ish".into())],
        );
        assert_ne!(
            problem::assess_device(&garbage).severity,
            diagnosis::Severity::Ok
        );
    }
    #[test]
    fn profiler_many_sensitive_values_linear_and_redacted() {
        // 2000 entries x (7 serials + 7 ordinary): the old
        // leaks() was ~14k x 14k substring scans with allocs.
        let mut text = String::from("USB:\n");
        for i in 0..2000 {
            text.push_str(&format!("\n    Device {i}:\n\n"));
            for j in 0..7 {
                text.push_str(&format!("      Serial Number: SERIAL{i:05}-{j}\n"));
            }
            for j in 0..7 {
                text.push_str(&format!("      Note{j}: peer SERIAL00000-{j} end\n"));
            }
        }
        let devices = parse_system_profiler(&text);
        assert!(!devices.is_empty());
        assert!(!format!(
            "{:?}",
            devices.iter().map(|d| &d.properties).collect::<Vec<_>>()
        )
        .contains("SERIAL00000"),);
    }
}

#[cfg(test)]
mod depth_audit_tests {
    use super::*;

    fn dev(props: Vec<(String, String)>) -> Device {
        Device {
            id: "usb:1-1".into(),
            name: "Hub".into(),
            category: Category::Usb,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: Some("hub".into()),
            bus: "usb".into(),
            location: "Port 1".into(),
            sysfs_path: Some("/sys/bus/usb/devices/1-1".into()),
            properties: props,
        }
    }

    #[test]
    fn undo_identity_is_hashed_bounded_and_duplicate_sensitive() {
        let a = dev(vec![
            ("Serial".into(), "SECRET123".into()),
            ("MAC address".into(), "aa:bb:cc:dd:ee:ff".into()),
        ]);
        let id = device_identity(&a);
        assert_eq!(id.len(), 32);
        assert!(!id.contains("SECRET123") && !id.contains("aa:bb"));
        // Duplicate-row order does not matter; a differing
        // duplicate copy does.
        let reordered = dev(vec![
            ("MAC address".into(), "aa:bb:cc:dd:ee:ff".into()),
            ("Serial".into(), "SECRET123".into()),
        ]);
        assert_eq!(device_identity(&reordered), id);
        let mut swapped = a.clone();
        swapped
            .properties
            .push(("Serial".into(), "OTHER999".into()));
        assert_ne!(device_identity(&swapped), id);
        // Mega-values hash to the same bounded identity shape.
        let mega = dev(vec![("Serial".into(), "S".repeat(100_000))]);
        assert_eq!(device_identity(&mega).len(), 32);
    }

    #[test]
    fn over_bound_property_list_fails_closed() {
        let mut props: Vec<(String, String)> =
            (0..8193).map(|i| (format!("k{i}"), "v".into())).collect();
        props.push(("Serial".into(), "SECRET123".into()));
        let mut d = dev(props);
        d.name = "Hub SECRET123".into();
        assert_eq!(d.display_name(), "[redacted]");
        assert!(!d.matches("SECRET123"));
    }

    #[test]
    fn secret_straddling_display_cap_redacts_before_cap() {
        // A long mixed token starting just before each display
        // cap: capping first left a short prefix no shape rule
        // recognized (Remy #1721).
        let tok = "AbC123dEf456GhI789jKl012MnO345";
        let prefix = &tok[..12];
        let mut d = dev(vec![("Note".into(), format!("{} {tok}", "y".repeat(240)))]);
        d.name = format!("{} {tok}", "x".repeat(240));
        d.driver = Some(format!("{} {tok}", "z".repeat(240)));
        for shown in [
            d.display_name(),
            d.display_driver(),
            d.summary(),
            format!("{d:?}"),
            device_to_json(&d),
        ] {
            assert!(!shown.contains(prefix), "{shown}");
        }
        // Args export cap is 64.
        let args = Args {
            export: Some(format!("{} {tok}", "e".repeat(50))),
            ..Args::default()
        };
        let shown = format!("{args:?}");
        assert!(!shown.contains(prefix), "{shown}");
        // Search haystack must not confirm the token prefix.
        assert!(!d.matches(prefix));
    }

    #[test]
    fn utf8_args_and_pci_location_are_bounded() {
        let many = (0..100).map(|i| std::ffi::OsString::from(format!("--x{i}")));
        assert!(utf8_args(many).is_err());
        let huge = [std::ffi::OsString::from("x".repeat(9_000))];
        assert!(utf8_args(huge.into_iter()).is_err());
        let loc = pci_location(&format!("\u{1b}[31m{}", "x".repeat(5_000)));
        assert!(!loc.contains('\u{1b}'));
        assert!(loc.chars().count() <= 260, "{}", loc.chars().count());
        assert_eq!(
            pci_location("0000:00:03.0"),
            "PCI bus 0, device 3, function 0"
        );
    }

    struct HugeExecutor;
    impl ActionExecutor for HugeExecutor {
        fn execute(
            &mut self,
            _device: Option<&Device>,
            action: Action,
        ) -> Result<String, ActionError> {
            if action == Action::Disable {
                Err(ActionError::Failed(format!(
                    "\u{1b}[31m{}",
                    "e".repeat(5_000)
                )))
            } else {
                Ok(format!("\u{1b}[31m{}", "m".repeat(5_000)))
            }
        }
    }

    #[test]
    fn outcome_and_error_text_are_capped() {
        let mut d = dev(vec![]);
        d.status = Status::Disabled;
        d.id = format!("usb:{}", "x".repeat(5_000));
        let id = d.id.clone();
        let mut mgr = DeviceManager::with_devices(vec![d], Box::new(HugeExecutor));
        let out = mgr
            .perform_action(
                "actor",
                Permission::Operator,
                Some(&id),
                Action::Enable,
                true,
            )
            .expect("enable outcome");
        assert!(out.message.chars().count() <= AUDIT_FIELD_CAP);
        assert!(!out.message.contains('\u{1b}'));
        assert!(out.device_id.unwrap().chars().count() <= AUDIT_FIELD_CAP);
        let err = mgr
            .perform_action(
                "actor",
                Permission::Operator,
                Some(&id),
                Action::Disable,
                true,
            )
            .expect_err("disable error");
        let text = err.to_string();
        assert!(text.chars().count() <= AUDIT_FIELD_CAP, "{}", text.len());
        assert!(!text.contains('\u{1b}'));
        // Attempted mega-id in a not-found error is capped too.
        let err = mgr
            .perform_action(
                "actor",
                Permission::Operator,
                Some(&"y".repeat(5_000)),
                Action::Enable,
                true,
            )
            .expect_err("not found");
        assert!(err.to_string().chars().count() <= AUDIT_FIELD_CAP + 32);
    }

    #[cfg(unix)]
    #[test]
    fn contained_read_refuses_escape_and_hardlink() {
        let base =
            std::env::temp_dir().join(format!("crabby-devmgr-contained-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("root")).unwrap();
        std::fs::write(base.join("root/inside"), "inside-value").unwrap();
        std::fs::write(base.join("outside"), "outside-value").unwrap();
        std::os::unix::fs::symlink(base.join("outside"), base.join("root/escape")).unwrap();
        std::fs::write(base.join("root/linked"), "linked-value").unwrap();
        std::fs::hard_link(base.join("root/linked"), base.join("root/alias")).unwrap();
        assert_eq!(
            read_contained_text(&base.join("root"), &base.join("root/inside"), 1024).as_deref(),
            Some("inside-value")
        );
        assert!(read_contained_text(&base.join("root"), &base.join("root/escape"), 1024).is_none());
        assert!(read_contained_text(&base.join("root"), &base.join("root/alias"), 1024).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod reapply_tests {
    use super::*;

    fn dev() -> Device {
        Device {
            id: "win:USB\\VID_1\\SECRET123".into(),
            name: "Hub SECRET123".into(),
            category: Category::Usb,
            status: Status::Working,
            manufacturer: Some("SECRET123 corp".into()),
            driver: Some("drv".into()),
            bus: "usb".into(),
            location: "port SECRET123".into(),
            sysfs_path: Some("/sys/SECRET123".into()),
            properties: vec![
                ("Serial".into(), "SECRET123".into()),
                ("MAC address".into(), "AA:BB:CC:DD:EE:FF".into()),
                ("Notes".into(), "password=hunter2secret".into()),
            ],
        }
    }

    #[test]
    fn debug_impls_are_redacted() {
        let dbg = format!("{:?}", dev());
        assert!(!dbg.contains("SECRET123"), "{dbg}");
        assert!(!dbg.contains("AA:BB"), "{dbg}");
        assert!(!dbg.contains("hunter2secret"), "{dbg}");
        assert!(dbg.contains("Hub"), "{dbg}");

        let args = Args {
            render: Some("/home/someone/SECRET123.png".into()),
            search: "SECRET123".into(),
            ..Args::default()
        };
        let dbg = format!("{args:?}");
        assert!(!dbg.contains("SECRET123"), "{dbg}");
        assert!(!dbg.contains("someone"), "{dbg}");

        let filter = DeviceFilter {
            category: Some(Category::Usb),
            status: None,
            query: "SECRET123".into(),
        };
        let dbg = format!("{filter:?}");
        assert!(!dbg.contains("SECRET123"), "{dbg}");
    }

    #[cfg(unix)]
    #[test]
    fn bounded_output_debug_shows_lengths_only() {
        let out = BoundedOutput {
            stdout: b"SECRET123 stdout".to_vec(),
            stderr: b"hunter2secret stderr".to_vec(),
            status: std::process::Command::new("true").status().unwrap(),
            timed_out: false,
            truncated: false,
            capture_lost: false,
        };
        let dbg = format!("{out:?}");
        assert!(!dbg.contains("SECRET123"), "{dbg}");
        assert!(!dbg.contains("hunter2secret"), "{dbg}");
        assert!(dbg.contains("stdout_len"), "{dbg}");
    }

    struct Fake;
    impl ActionExecutor for Fake {
        fn execute(&mut self, _d: Option<&Device>, a: Action) -> Result<String, ActionError> {
            Ok(format!("did {}", a.label()))
        }
    }

    #[test]
    fn audit_actor_redacted_and_to_shared_defends() {
        let mut d = dev();
        d.id = "usb:1-1".into();
        d.status = Status::Disabled;
        let mut mgr = DeviceManager::with_devices(vec![d], Box::new(Fake));
        // Actor quoting the serial and carrying an assignment.
        mgr.perform_action(
            "agent SECRET123 password=hunter2secret",
            Permission::Operator,
            Some("usb:1-1"),
            Action::Enable,
            true,
        )
        .unwrap();
        let entry = mgr.audit_log().last().unwrap();
        assert!(!entry.actor.contains("SECRET123"), "{}", entry.actor);
        assert!(!entry.actor.contains("hunter2secret"), "{}", entry.actor);

        // Hand-built entry: to_shared must not carry raw values.
        let raw = AuditEntry {
            seq: 7,
            actor: "agent SECRET123 password=hunter2secret".into(),
            permission: Permission::Operator,
            action: Action::Disable,
            device_id: Some("win:USB\\VID_1\\SECRET123".into()),
            device_name: Some("Hub SECRET123".into()),
            result: Err("failed for SECRET123 token=tokvalue1".into()),
        };
        let shared = raw.to_shared(1_700_000_000);
        for field in [&shared.actor, &shared.target, &shared.detail] {
            assert!(!field.contains("SECRET123"), "{field}");
            assert!(!field.contains("hunter2secret"), "{field}");
            assert!(!field.contains("tokvalue1"), "{field}");
        }
        assert_eq!(shared.seq, 7);
        assert!(!shared.ok);
    }

    #[test]
    fn sensitive_key_families() {
        for key in [
            "Hardware address",
            "Adapter address",
            "Network address",
            "Link address",
            "bdaddr",
            "BDADDR",
            "Product key",
            "License key",
            "Activation key",
            "Access key",
            "Encryption key",
            "Master key",
            "device_pin",
            "PIN code",
            "pinCode",
            "Wi-Fi PSK",
            "psk_value",
            "OTP code",
            "otp_code",
            "user_otp",
        ] {
            assert!(is_sensitive_property(key), "{key}");
        }
        for key in [
            "PCI address",
            "Link state",
            "Product name",
            "License type",
            "Access level",
            "Encryption type",
            "Master volume",
            "Adapter name",
            "Network name",
            "Hardware ID version",
        ] {
            // Hardware ID is sensitive via hardwareid; skip it here.
            if key != "Hardware ID version" {
                assert!(!is_sensitive_property(key), "{key}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn driver_of_requires_containment_in_sys_root() {
        let base =
            std::env::temp_dir().join(format!("crabby-devmgr-driverof-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let sys = base.join("sys");
        let devdir = sys.join("bus/pci/devices/0000:00:01.0");
        let inside = sys.join("bus/pci/drivers/gooddrv");
        let outside = base.join("outside/drivers/evildrv");
        std::fs::create_dir_all(&devdir).unwrap();
        std::fs::create_dir_all(&inside).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        // Escaping the root: refused even with a drivers component.
        std::os::unix::fs::symlink(&outside, devdir.join("driver")).unwrap();
        assert_eq!(driver_of(&sys, &devdir), None);
        std::fs::remove_file(devdir.join("driver")).unwrap();
        // Relative link inside the root: accepted.
        std::os::unix::fs::symlink("../../drivers/gooddrv", devdir.join("driver")).unwrap();
        assert_eq!(driver_of(&sys, &devdir).as_deref(), Some("gooddrv"));
        // Inside the root but not a drivers tree: refused.
        std::fs::remove_file(devdir.join("driver")).unwrap();
        let not_driver = sys.join("bus/pci/devices/other");
        std::fs::create_dir_all(&not_driver).unwrap();
        std::os::unix::fs::symlink(&not_driver, devdir.join("driver")).unwrap();
        assert_eq!(driver_of(&sys, &devdir), None);
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[cfg(test)]
mod supplement_tests {
    use super::*;

    #[test]
    fn supplement_union_property_keys_sensitive_benign_pinned() {
        for key in [
            "bindpw",
            "Bind PW",
            "oauthcode",
            "OAuth Code",
            "authenticate",
            "mnemonic phrase",
            "sessionid",
            "cookie",
            "csrf",
            "jwt",
            "cred",
            "seed",
            "sid",
        ] {
            assert!(is_sensitive_property(key), "{key:?}");
        }
        // Shared label category property keys: identity
        // and foundation-key labels carry their value
        // whole, like their spaced/joined free-text
        // forms arm a passphrase follower.
        for key in [
            "login",
            "username",
            "user name",
            "user",
            "account",
            "email",
            "auth",
            "api",
            "code",
            "mfa",
            "clientid",
            "client id",
            "private",
            "refresh",
            "session",
            "totp",
            "apikey",
            // Identity stem category, residue-independent,
            // and glued label-plus-tail keys: the property
            // sink agrees with the display sink.
            "logininfo",
            "userinfo",
            "accountinfo",
            "signin",
            "sign in",
            "signon",
            "logon",
            "log on",
            "admin",
            "sessioncorrecthorse",
            "apicorrecthorse",
            "logincorrecthorse",
            // Person-role identity category, agent-noun
            // morphology and identity residue included,
            // and glued digit-bearing tail keys: the
            // property sink agrees with the display sink.
            "operator",
            "owner",
            "mailbox",
            "contact",
            "person",
            "member",
            "customer",
            "employee",
            "guest",
            "visitor",
            "author",
            "creator",
            "assignee",
            "operatorinfo",
            "ownerinfo",
            "supervisor",
            "passwordhunter2",
            "operatorhunter2",
        ] {
            assert!(is_sensitive_property(key), "{key:?}");
        }
        for key in [
            "PCI address",
            "Driver version",
            "Link state",
            "Vendor",
            "Vendor ID",
            "Product name",
            "Adapter name",
            "name",
            "host",
            "theme",
        ] {
            assert!(!is_sensitive_property(key), "{key:?}");
        }
        // Union-key property value masks whole in JSON export.
        let mut d = Device {
            id: "usb:1".into(),
            name: "Hub".into(),
            category: Category::Network,
            status: Status::Working,
            manufacturer: Some("Acme".into()),
            driver: None,
            bus: "usb".into(),
            location: "Port 1".into(),
            sysfs_path: None,
            properties: vec![],
        };
        d.properties = vec![("bindpw".into(), "plainsecret".into())];
        let json = device_to_json(&d);
        assert!(!json.contains("plainsecret"), "{json}");
    }
}
