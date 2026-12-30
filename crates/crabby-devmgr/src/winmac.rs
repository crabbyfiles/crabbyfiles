//! Windows SetupAPI/CfgMgr32 + macOS `system_profiler` backends.
//!
//! Windows enumerates present devices through direct FFI declarations
//! against `setupapi`/`cfgmgr32` (no `windows` crate, no C compiled —
//! the platform crate's approach), including enable/disable/remove via
//! `SetupDiCallClassInstaller` and rescan via `CM_Reenumerate_DevNode`.
//! macOS parses `system_profiler` text output (the supported,
//! unprivileged inventory tool; IOKit mutation is not attempted, so
//! actions there stay honestly unimplemented).
//!
//! Both are cross-checked for `x86_64-pc-windows-gnu` /
//! `aarch64-apple-darwin` and their parsers/mappings are fixture-tested
//! on Linux, but neither has been **run on real Windows/macOS
//! hardware** yet. OS errors surface verbatim.

#[cfg(windows)]
use crate::{Action, ActionError};
use crate::{Category, Device, Status};

// ---------- pure mappings / parsers ----------

/// Windows device setup class name -> Device Manager category.
/// Class names are registry data: match case-insensitively.
pub fn windows_class_to_category(class: &str) -> Category {
    // Class names are short registry strings; a mega-value is
    // Other, not a whole-string lowercase copy.
    if class.len() > 64 {
        return Category::Other;
    }
    match class.trim().to_ascii_lowercase().as_str() {
        "processor" => Category::Processors,
        "display" => Category::Display,
        "net" | "bluetooth" | "modem" => Category::Network,
        "diskdrive" | "cdrom" | "volume" | "scsiadapter" | "hdc" | "floppydisk" => {
            Category::Storage
        }
        "usb" | "usbdevice" => Category::Usb,
        "hidclass" | "keyboard" | "mouse" | "image" | "camera" | "biometric" => Category::Input,
        "media" | "audioendpoint" | "sound" => Category::Audio,
        "battery" => Category::Power,
        "firmware" => Category::Firmware,
        "system" | "computer" | "acpi" | "ports" | "monitor" => Category::System,
        _ => Category::Other,
    }
}

/// CfgMgr32 devnode status/problem -> [`Status`].
/// DN_STARTED=0x0008, DN_HAS_PROBLEM=0x0400. Problem codes:
/// 22 = disabled, 28 = drivers not installed, 10 = cannot start,
/// 43 = stopped by Windows because it reported problems. The
/// problem number is only meaningful when DN_HAS_PROBLEM is set;
/// a stale/nonzero problem value without the flag is ignored.
pub fn status_from_devnode(status: u32, problem: u32) -> Status {
    const DN_STARTED: u32 = 0x0008;
    const DN_HAS_PROBLEM: u32 = 0x0400;
    if status & DN_HAS_PROBLEM != 0 {
        return match problem {
            22 => Status::Disabled,
            28 => Status::NoDriver,
            _ => Status::Unknown,
        };
    }
    if status & DN_STARTED != 0 {
        Status::Working
    } else {
        Status::Unknown
    }
}

/// Exact `system_profiler` section allowlist (friendly heading or
/// the `SP*DataType` name). Substring matching let headings like
/// "Not USB" / "Anti-Hardware" / "Software" mint devices in a
/// category they never claimed. Returns (category, is-hardware).
fn profiler_section(header: &str) -> Option<(Category, bool)> {
    Some(match header {
        "Hardware" | "SPHardwareDataType" => (Category::System, true),
        "Graphics/Displays" | "SPDisplaysDataType" => (Category::Display, false),
        "USB" | "SPUSBDataType" => (Category::Usb, false),
        "Network"
        | "SPNetworkDataType"
        | "Ethernet"
        | "SPEthernetDataType"
        | "Wi-Fi"
        | "SPAirPortDataType"
        | "Bluetooth"
        | "SPBluetoothDataType" => (Category::Network, false),
        "NVMe Express"
        | "SPNVMeDataType"
        | "Serial-ATA"
        | "SPSerialATADataType"
        | "Storage"
        | "SPStorageDataType"
        | "Disc Burning"
        | "SPDiscBurningDataType" => (Category::Storage, false),
        "Audio" | "SPAudioDataType" => (Category::Audio, false),
        "Power" | "SPPowerDataType" => (Category::Power, false),
        "Camera" | "SPCameraDataType" => (Category::Input, false),
        "Thunderbolt"
        | "Thunderbolt/USB4"
        | "SPThunderboltDataType"
        | "PCI"
        | "SPPciDataType"
        | "Memory"
        | "SPMemoryDataType" => (Category::System, false),
        "Printers" | "SPPrintersDataType" => (Category::Other, false),
        _ => return None,
    })
}

fn slug(s: &str) -> String {
    s.chars()
        .take(512)
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

/// Slug for an id; a purely non-ASCII name (e.g. a Japanese
/// keyboard) slugifies to nothing, so fall back to a stable hash
/// instead of dropping the device.
fn slug_or_hash(s: &str) -> String {
    let sl = slug(s);
    if !sl.is_empty() {
        return sl;
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("device-{h:08x}")
}

/// Token-based sensitive-key check, applied here before any
/// [`Device`] is built (independent of `lib.rs` redaction):
/// whole tokens only, so "Vendor ID" / "Product ID" stay visible
/// while "MAC Address", "Serial Number", "Hardware UUID",
/// "Provisioning UDID", "IMEI", "ESN" are redacted.
fn sensitive_key(key: &str) -> bool {
    if crate::is_sensitive_property(key) {
        return true;
    }
    // Fold homoglyph/fullwidth spellings (same fold as lib
    // redaction) into a flat form plus whole tokens, so
    // "*MAC" compounds ("Wi-Fi MAC", "WLAN MAC", "WiFiMAC"),
    // "Unique Device Identifier", "PIN Code"/"Passcode" and
    // Recovery/License/Encryption Key rows redact, while
    // "Vendor ID"/"Product ID" stay visible.
    let mut flat = String::new();
    let mut tokens: Vec<String> = Vec::new();
    let mut token = String::new();
    for c in key.chars().take(1024) {
        match crate::inventory::fold_alnum(c) {
            Some(f) => {
                flat.push(f);
                token.push(f);
            }
            None => {
                if !token.is_empty() {
                    tokens.push(std::mem::take(&mut token));
                }
            }
        }
    }
    if !token.is_empty() {
        tokens.push(token);
    }
    [
        "serial",
        "macaddress",
        "bluetoothmac",
        "devicemac",
        "uuid",
        "guid",
        "udid",
        "imei",
        "meid",
        "uniqueid",
        "uniquedeviceidentifier",
        "uniqueidentifier",
        "deviceidentifier",
        "pincode",
        "passcode",
        "recoverykey",
        "licensekey",
        "licencekey",
        "encryptionkey",
        "productkey",
        "activationkey",
        "macid",
    ]
    .iter()
    .any(|p| flat.contains(p))
        || flat.ends_with("address")
        || flat.ends_with("mac")
        || matches!(flat.as_str(), "sn" | "bssid" | "wwn")
        || tokens.iter().any(|t| t == "mac" || t == "pin")
}

/// Sanitize + cap a Windows registry field; empty becomes `None`.
#[allow(dead_code)] // used by the cfg(windows) backend; tested on Linux
fn win_field(s: &str, cap: usize) -> Option<String> {
    let v = crate::sanitize_untrusted(s, cap);
    let v = v.trim().to_string();
    (!v.is_empty()).then_some(v)
}

/// An instance id must round-trip exactly for actions, so reject
/// empty / padded / control- or format-bearing / oversized ids
/// rather than sanitizing one into a different identity.
#[allow(dead_code)]
fn valid_instance_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 1024 * 4
        && s.chars().take(1025).count() <= 1024
        && s.trim() == s
        && crate::sanitize_untrusted(s, 1025) == s
}

struct ProfilerEntry {
    name: String,
    category: Category,
    hardware_section: bool,
    props: Vec<(String, String)>,
    truncated: bool,
}

/// One open entry on the parser stack; `entry: None` is a rejected
/// (blocked) entry whose subtree must not attach to a previous
/// device.
struct OpenFrame {
    indent: usize,
    entry: Option<usize>,
}

/// Push a blocked frame for a rejected entry-shaped line, closing
/// siblings/subtrees at or below its indent first. If a blocked
/// ancestor is already open the whole subtree is blocked, so no
/// redundant frame is pushed (keeps the stack pruned/linear).
fn push_blocked(stack: &mut Vec<OpenFrame>, indent: usize) {
    while stack.last().is_some_and(|f| f.indent >= indent) {
        stack.pop();
    }
    if stack.last().is_some_and(|f| f.entry.is_none()) {
        return;
    }
    stack.push(OpenFrame {
        indent,
        entry: None,
    });
}

/// Every key that carries status/presence evidence. All poison
/// lists in the parser share this one list (State/Power were
/// missing from several, so a malformed State/Power row dropped
/// into a confident Working).
const STATUS_KEYS: &[&str] = &[
    "Connected",
    "Status",
    "Mounted",
    "Enabled",
    "Present",
    "State",
    "Power",
];

fn is_status_key(key: &str) -> bool {
    STATUS_KEYS.iter().any(|w| key.eq_ignore_ascii_case(w))
}

/// Folded status-key lookalike ("C\u{43e}nnected", "Connected\u{200b}"):
/// not a canonical status row, but close enough that dropping it
/// silently would mint Working on missing evidence.
fn status_like_key(key: &str) -> bool {
    if is_status_key(key) {
        return true;
    }
    let flat: String = key
        .chars()
        .take(64)
        .filter_map(crate::inventory::fold_alnum)
        .collect();
    STATUS_KEYS.iter().any(|w| flat.eq_ignore_ascii_case(w))
}

/// Known property keys: an entry-shaped line with one of these
/// names is an empty-value property ("Manufacturer:"), not a
/// device. It opens a blocked frame so its subtree cannot attach
/// to the previous device either.
fn known_property_key(name: &str) -> bool {
    const KNOWN: &[&str] = &[
        "Manufacturer",
        "Vendor",
        "Driver",
        "Host Controller Driver",
        "Model Name",
        "Model Identifier",
        "Model",
        "Chip",
        "Chipset Model",
        "Processor Name",
        "Processor Speed",
        "Total Number of Cores",
        "Memory",
        "Capacity",
        "Type",
        "Product ID",
        "Vendor ID",
        "PCI Device ID",
        "Location ID",
        "Serial Number",
        "MAC Address",
        "Version",
        "Firmware Version",
        "Hardware Version",
        "Revision",
        "UUID",
        "Hardware UUID",
    ];
    if KNOWN.iter().any(|w| name.eq_ignore_ascii_case(w)) {
        return true;
    }
    let flat: String = name
        .chars()
        .take(64)
        .filter_map(crate::inventory::fold_alnum)
        .collect();
    KNOWN.iter().any(|w| {
        flat == w
            .chars()
            .filter_map(crate::inventory::fold_alnum)
            .collect::<String>()
    })
}

/// Poison the nearest open entry at or above `effective_indent`
/// (a status row at the entry's own indent, tab-indented, or
/// entry-shaped must not leave it Working). A blocked frame at
/// or above the row shadows it: status rows inside a rejected
/// subtree do not poison the previous valid device.
fn poison_nearest_entry(
    stack: &[OpenFrame],
    entries: &mut [ProfilerEntry],
    effective_indent: usize,
) {
    for frame in stack.iter().rev() {
        if frame.indent > effective_indent {
            continue;
        }
        if let Some(idx) = frame.entry {
            entries[idx].truncated = true;
        }
        return;
    }
}

/// Status from Connected/Status rows. Duplicate rows poison the
/// key, contradictory or unrecognized values (Offline, "No.")
/// are `Unknown`, never repaired into `Working`.
fn profiler_status(props: &[(String, String)], truncated: bool) -> Status {
    if truncated {
        return Status::Unknown;
    }
    let connected: Vec<&str> = props
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Connected"))
        .map(|(_, v)| v.trim())
        .collect();
    let statuses: Vec<&str> = props
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("Status"))
        .map(|(_, v)| v.trim())
        .collect();
    if connected.len() > 1 || statuses.len() > 1 {
        return Status::Unknown;
    }
    if let Some(v) = connected.first() {
        if v.eq_ignore_ascii_case("no") {
            return Status::Unknown;
        }
        if !v.eq_ignore_ascii_case("yes") {
            return Status::Unknown;
        }
    }
    // Auxiliary presence rows (Mounted/Enabled/Present/State/
    // Power): duplicates, negative values, and unrecognized
    // values ("State: Degraded", "Mounted: Maybe") are all
    // Unknown, never repaired into Working.
    for key in STATUS_KEYS.iter().skip(2) {
        let vals: Vec<&str> = props
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.trim())
            .collect();
        if vals.len() > 1 {
            return Status::Unknown;
        }
        if let Some(v) = vals.first() {
            let negative = [
                "no",
                "false",
                "off",
                "disabled",
                "offline",
                "not mounted",
                "not present",
                "not connected",
                "not enabled",
                "absent",
                "disconnected",
                "inactive",
                "unavailable",
                "down",
                "sleeping",
                "asleep",
                "suspended",
            ]
            .iter()
            .any(|w| v.eq_ignore_ascii_case(w));
            let positive = [
                "yes",
                "true",
                "on",
                "enabled",
                "mounted",
                "present",
                "connected",
                "active",
                "available",
                "ok",
                "normal",
                "working",
                "up",
                "online",
                "ready",
                "awake",
                "running",
                "charging",
                "discharging",
                "charged",
                "full",
            ]
            .iter()
            .any(|w| v.eq_ignore_ascii_case(w));
            if negative || !positive {
                return Status::Unknown;
            }
        }
    }
    if let Some(v) = statuses.first() {
        if v.eq_ignore_ascii_case("disabled") || v.eq_ignore_ascii_case("off") {
            return if connected
                .first()
                .is_some_and(|c| c.eq_ignore_ascii_case("yes"))
            {
                Status::Unknown
            } else {
                Status::Disabled
            };
        }
        if v.eq_ignore_ascii_case("no driver")
            || v.eq_ignore_ascii_case("not installed")
            || v.eq_ignore_ascii_case("driver not installed")
        {
            return Status::NoDriver;
        }
        let ok = [
            "connected",
            "active",
            "enabled",
            "on",
            "yes",
            "ok",
            "working",
            "normal",
            "present",
            "available",
        ]
        .iter()
        .any(|p| v.eq_ignore_ascii_case(p));
        if !ok {
            return Status::Unknown;
        }
    }
    Status::Working
}

/// Parse `system_profiler` text output (one or several data types).
///
/// Format: a data-type header at column 0 (`USB:`), device entries
/// indented 4 spaces ending in `:` (`    USB 3.1 Bus:`), properties
/// indented deeper (`      Host Controller Driver: AppleT8103USBXHCI`),
/// and nested devices (USB tree) indented further. Every entry becomes
/// a [`Device`]; its direct `Key: Value` children become properties.
/// The Hardware overview entry is renamed from its Model Name and a
/// synthetic processor device is derived from its Chip/Cores rows.
///
/// Binding is via an open-entry stack: a sibling entry closes the
/// previous subtree, and a rejected entry-shaped line (odd indent,
/// over-long, CR/tab-bearing, unclean name) opens a blocked frame
/// so its properties cannot poison the previous device. Caps
/// (lines/entries/properties) mark the result truncated, which
/// surfaces as `Status::Unknown` rather than a confident Working.
pub fn parse_system_profiler(text: &str) -> Vec<Device> {
    // Canonical text only (proof131): exact ASCII-space indentation,
    // no padding/format/control repair into a Working device.
    fn clean(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 512
            && !s.starts_with(' ')
            && !s.ends_with(' ')
            && !s.contains("  ")
            && s.chars().all(|c| !c.is_whitespace() || c == ' ')
            && crate::sanitize_untrusted(s, 513) == s
    }
    // One leading BOM is a transport encoding signature, not
    // evidence: strip it so BOM-prefixed profiler output parses
    // instead of silently yielding an empty inventory. A BOM
    // anywhere else flags the parse truncated (below).
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut entries: Vec<ProfilerEntry> = Vec::new();
    let mut category: Option<(Category, bool)> = None;
    let mut stack: Vec<OpenFrame> = Vec::new();
    let mut truncated = false;
    for (lineno, raw) in text.lines().enumerate() {
        if lineno >= 65_536 {
            truncated = true;
            break;
        }
        if raw.contains('\u{feff}') {
            // Non-leading BOM: malformed transport; the whole
            // inventory is truncated/Unknown, never Working.
            truncated = true;
        }
        // Whitespace-only lines (any indent) are spacing, not a
        // section terminator.
        if raw.trim().is_empty() {
            continue;
        }
        let indent = raw.bytes().take_while(|b| *b == b' ').count();
        let line = &raw[indent..];
        let trimmed = line.trim_end();
        let entry_shaped = trimmed.ends_with(':') && !trimmed.contains(": ");
        // Transport-malformed lines: over-long, embedded CR, or
        // tab indentation. An entry-shaped one still opens a
        // blocked frame so following properties are dropped, not
        // attached to the previous device.
        if raw.len() > 4096 || raw.contains('\r') || line.starts_with('\t') {
            // A malformed status row poisons its nearest entry
            // (tab-indented rows have no trustworthy indent, so
            // they poison the nearest open entry outright).
            let status_key = trimmed
                .split(':')
                .next()
                .map(|k| k.trim())
                .is_some_and(status_like_key);
            if status_key {
                let effective = if indent < 4 { usize::MAX } else { indent };
                poison_nearest_entry(&stack, &mut entries, effective);
            }
            // Any shallow malformed header (known section or
            // not) invalidates the section: a tabbed unknown
            // header must not leave the previous category live.
            let malformed_section = indent < 4
                && trimmed
                    .strip_suffix(':')
                    .map(|h| h.trim())
                    .is_some_and(|h| profiler_section(h).is_some() || !h.contains(' '));
            if malformed_section {
                // Malformed section header invalidates the section.
                category = None;
                stack.clear();
            } else if entry_shaped && category.is_some() {
                push_blocked(&mut stack, indent.max(4));
            }
            continue;
        }
        if indent < 4 {
            // A shallow status row still poisons its nearest
            // entry instead of vanishing with the section.
            if trimmed
                .split(':')
                .next()
                .map(|k| k.trim())
                .is_some_and(status_like_key)
            {
                poison_nearest_entry(&stack, &mut entries, usize::MAX);
            }
            // Data-type header at column 0, exact allowlist only.
            // Anything else at shallow indent invalidates the
            // section until the next canonical header.
            category = if indent == 0 {
                line.strip_suffix(':').and_then(profiler_section)
            } else {
                None
            };
            stack.clear();
            continue;
        }
        let Some((cat, hardware_section)) = category else {
            continue;
        };
        if entry_shaped && line != trimmed {
            // Entry-shaped after trimming but not canonical
            // (trailing space/tab): block its subtree instead of
            // letting its properties poison the previous device.
            // An entry-shaped status row ("Connected: ") also
            // poisons its nearest entry.
            if trimmed
                .strip_suffix(':')
                .map(|k| k.trim())
                .is_some_and(status_like_key)
            {
                poison_nearest_entry(&stack, &mut entries, indent);
            }
            push_blocked(&mut stack, indent.max(4));
            continue;
        }
        if indent % 2 != 0 || line.starts_with(|c: char| c.is_whitespace()) {
            let status_key = trimmed
                .split(':')
                .next()
                .map(|k| k.trim())
                .is_some_and(status_like_key);
            if status_key {
                poison_nearest_entry(&stack, &mut entries, indent);
            }
            if entry_shaped {
                push_blocked(&mut stack, indent);
            }
            continue;
        }
        if let Some(name) = line.strip_suffix(':') {
            if status_like_key(name.trim()) {
                // Entry-shaped status row (empty value, any
                // indent incl. the entry's own): poison the
                // nearest entry, block the subtree.
                poison_nearest_entry(&stack, &mut entries, indent);
                push_blocked(&mut stack, indent);
                continue;
            }
            if known_property_key(name.trim()) {
                // Empty-value known property ("Manufacturer:"):
                // not a device; block its subtree.
                push_blocked(&mut stack, indent);
                continue;
            }
            // A sibling/ancestor entry closes the open subtree.
            while stack.last().is_some_and(|f| f.indent >= indent) {
                stack.pop();
            }
            if stack.last().is_some_and(|f| f.entry.is_none()) {
                // Nested inside a rejected entry: stays blocked,
                // no extra frame needed.
                continue;
            }
            if clean(name) && !name.contains(':') && name.chars().any(|c| c.is_alphanumeric()) {
                if entries.len() >= 4096 {
                    truncated = true;
                    stack.push(OpenFrame {
                        indent,
                        entry: None,
                    });
                    continue;
                }
                entries.push(ProfilerEntry {
                    name: name.to_string(),
                    category: cat,
                    hardware_section,
                    props: Vec::new(),
                    truncated: false,
                });
                stack.push(OpenFrame {
                    indent,
                    entry: Some(entries.len() - 1),
                });
            } else {
                stack.push(OpenFrame {
                    indent,
                    entry: None,
                });
            }
            continue;
        }
        // Status rows in any spelling (`Connected:No`,
        // `Connected:\tNo`) that are not canonical poison the
        // parent entry instead of dropping into Working.
        {
            let raw_key = line.split(':').next().unwrap_or("").trim();
            let canonical = line
                .split_once(": ")
                .is_some_and(|(k, v)| clean(k) && clean(v));
            if !canonical && status_like_key(raw_key) {
                poison_nearest_entry(&stack, &mut entries, indent);
                continue;
            }
        }
        if let Some((key, value)) = line.split_once(": ") {
            if status_like_key(key.trim()) {
                // Binds only as an exact status key at the
                // property indent of the nearest entry at or
                // above this row (closing deeper frames, like
                // any property: a parent status row after a
                // nested entry still binds to the parent).
                // Same-indent, wrong-indent, or lookalike-key
                // status rows poison the nearest entry instead
                // of leaving it Working on missing evidence.
                let binds = is_status_key(key)
                    && stack
                        .iter()
                        .rev()
                        .find(|f| f.indent < indent)
                        .is_some_and(|f| f.entry.is_some() && f.indent + 2 == indent);
                if !binds {
                    poison_nearest_entry(&stack, &mut entries, indent);
                    continue;
                }
            }
            if clean(key) && !key.contains(':') && clean(value) {
                // A property closes entries at or below its own
                // indent, then binds only to the open entry
                // exactly one level up (never a stale entry from
                // a closed subtree, never through a blocked one).
                while stack.last().is_some_and(|f| f.indent >= indent) {
                    stack.pop();
                }
                if let Some(frame) = stack.last() {
                    if frame.indent + 2 == indent {
                        if let Some(idx) = frame.entry {
                            let entry = &mut entries[idx];
                            if entry.props.len() < 256 {
                                entry.props.push((key.to_string(), value.to_string()));
                            } else {
                                entry.truncated = true;
                            }
                        }
                    }
                }
            }
        }
    }

    // Sensitive values are global to the parse: a parent entry's
    // serial repeated in a child must redact there too.
    let global_sensitive: Vec<String> = entries
        .iter()
        .flat_map(|e| e.props.iter())
        .filter(|(k, _)| sensitive_key(k))
        .map(|(_, v)| v.clone())
        .collect();
    // One AC redactor for the whole parse: per-candidate x
    // per-sensitive-value substring scans were quadratic with an
    // allocation per pair (28k x 28k inside the parse caps).
    let sensitive_redactor =
        crate::inventory::FieldRedactor::from_values(global_sensitive.iter().map(|v| v.as_str()));
    let global_sensitive_folded: Vec<String> = global_sensitive
        .iter()
        .map(|v| {
            v.chars()
                .filter_map(crate::inventory::fold_alnum)
                .collect::<String>()
        })
        .filter(|v| v.len() >= 4)
        .collect();
    let sensitive_cache: std::cell::RefCell<std::collections::HashMap<String, bool>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
    let is_sensitive = |k: &str| {
        let mut cache = sensitive_cache.borrow_mut();
        if cache.len() >= 4096 && !cache.contains_key(k) {
            cache.clear();
        }
        *cache
            .entry(k.to_string())
            .or_insert_with(|| sensitive_key(k))
    };
    let mut devices: Vec<Device> = Vec::new();
    for entry in entries {
        // Container headers with no properties and generic names
        // (e.g. "USB Device Tree:") are structure, not devices.
        let generic = matches!(
            entry.name.as_str(),
            "USB Device Tree"
                | "Device Tree"
                | "Volumes"
                | "Controllers"
                | "Devices"
                | "Hubs"
                | "Ports"
                | "Interfaces"
        );
        if generic && entry.props.is_empty() {
            continue;
        }
        // Duplicate keys poison the key: neither copy is identity.
        let get = |k: &str| {
            let mut hits = entry
                .props
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case(k));
            match (hits.next(), hits.next()) {
                (Some((_, v)), None) => Some(v.clone()),
                _ => None,
            }
        };
        let present = |k: &str| {
            entry
                .props
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case(k))
        };
        // Sensitive values must not leak back through derived
        // name/location/manufacturer/driver fields.
        let leaks = |s: &str| sensitive_redactor.redact(s) != s;
        let status = profiler_status(&entry.props, entry.truncated || truncated);
        let mut name = entry.name.clone();
        let mut location = entry.name.clone();
        if leaks(&name) {
            name = "Device".into();
            location = "[redacted]".into();
        }
        let mut cat = entry.category;
        // Hardware Overview derivation only inside the Hardware
        // section: the same heading under USB/Network is just a
        // device with that name.
        if entry.hardware_section && entry.name == "Hardware Overview" {
            if let Some(model) =
                get("Model Name").filter(|m| m.chars().any(|c| c.is_alphanumeric()) && !leaks(m))
            {
                name = model;
            }
            let chip = if present("Chip") {
                get("Chip")
            } else {
                get("Processor Name")
            };
            if let Some(chip) = chip.filter(|c| c.chars().any(|c| c.is_alphanumeric()) && !leaks(c))
            {
                let mut props = vec![("Chip".to_string(), chip.clone())];
                if let Some(cores) = get("Total Number of Cores").filter(|c| !leaks(c)) {
                    props.push(("Total Number of Cores".into(), cores));
                }
                if let Some(speed) = get("Processor Speed").filter(|c| !leaks(c)) {
                    props.push(("Processor Speed".into(), speed));
                }
                // Manufacturer from the overview rows, else the
                // chip vendor prefix; never hardcoded Apple (an
                // Intel Mac's CPU is not an Apple CPU).
                let manufacturer = (if present("Manufacturer") {
                    get("Manufacturer")
                } else {
                    get("Vendor")
                })
                .filter(|m| !leaks(m))
                .or_else(|| {
                    ["Apple", "Intel", "AMD", "Qualcomm"]
                        .iter()
                        .find(|v| {
                            chip.len() > v.len()
                                && chip
                                    .get(..v.len())
                                    .is_some_and(|p| p.eq_ignore_ascii_case(v))
                                && chip[v.len()..].starts_with(' ')
                        })
                        .map(|v| (*v).to_string())
                });
                devices.push(Device {
                    id: format!("mac:cpu:{}", slug_or_hash(&chip)),
                    name: chip,
                    category: Category::Processors,
                    status,
                    manufacturer,
                    driver: None,
                    bus: "system_profiler".into(),
                    location: "Hardware Overview".into(),
                    sysfs_path: None,
                    properties: props,
                });
            }
        }
        if let Some(kind) = get("Type") {
            if kind.eq_ignore_ascii_case("display") || kind.eq_ignore_ascii_case("gpu") {
                cat = Category::Display;
            }
        }
        let manufacturer = (if present("Manufacturer") {
            get("Manufacturer")
        } else {
            get("Vendor")
        })
        .filter(|m| !leaks(m));
        let driver = (if present("Host Controller Driver") {
            get("Host Controller Driver")
        } else {
            get("Driver")
        })
        .filter(|d| !leaks(d));
        devices.push(Device {
            id: format!(
                "mac:{}:{}",
                cat.short_label().to_ascii_lowercase(),
                slug_or_hash(&name)
            ),
            name,
            category: cat,
            status,
            manufacturer,
            driver,
            bus: "system_profiler".into(),
            location,
            sysfs_path: None,
            properties: entry
                .props
                .into_iter()
                .map(|(k, v)| {
                    // A property *key* quoting a sensitive value
                    // leaks just as surely as a value does. Full
                    // containment (or a secret shape) only: the
                    // redactor's boundary partials would otherwise
                    // mangle canonical labels ("Hardware UUID"
                    // sharing a prefix with its own value).
                    let sensitive = is_sensitive(&k);
                    let key_leaks = leaks(&k)
                        && (crate::inventory::redact_secret_shapes(&k) != k || {
                            let folded: String =
                                k.chars().filter_map(crate::inventory::fold_alnum).collect();
                            global_sensitive_folded
                                .iter()
                                .any(|v| folded.contains(v.as_str()))
                        });
                    let k = if key_leaks {
                        sensitive_redactor.redact(&k)
                    } else {
                        k
                    };
                    if sensitive || leaks(&v) {
                        (k, "[redacted]".into())
                    } else {
                        (k, v)
                    }
                })
                .collect(),
        });
    }
    // De-duplicate ids (same model twice) with a suffix.
    let mut seen: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for d in &mut devices {
        let n = seen.entry(d.id.clone()).or_default();
        *n += 1;
        if *n > 1 {
            d.id = format!("{}#{}", d.id, n);
        }
    }
    devices
}

// ---------- macOS execution ----------

#[cfg(target_os = "macos")]
fn enumeration_failed_device() -> Device {
    Device {
        id: "mac:enumeration-failed".into(),
        name: "Enumeration failed".into(),
        category: Category::System,
        status: Status::Unknown,
        manufacturer: None,
        driver: None,
        bus: "system_profiler".into(),
        location: "system_profiler".into(),
        sysfs_path: None,
        properties: vec![(
            "Error".into(),
            "system_profiler failed, timed out, or returned partial output".into(),
        )],
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn enumerate_macos() -> Vec<Device> {
    // One invocation, several data types. If it fails entirely we
    // return empty and platform_note explains; never fabricated.
    let out = crate::run_bounded_cmd(
        "/usr/sbin/system_profiler",
        &[
            "SPHardwareDataType",
            "SPDisplaysDataType",
            "SPUSBDataType",
            "SPNetworkDataType",
            "SPNVMeDataType",
            "SPSerialATADataType",
            "SPStorageDataType",
            "SPAudioDataType",
            "SPPowerDataType",
            "SPBluetoothDataType",
            "SPCameraDataType",
            "SPThunderboltDataType",
            "SPPrintersDataType",
            "SPEthernetDataType",
            "SPAirPortDataType",
            "SPDiscBurningDataType",
            "SPPciDataType",
            "SPMemoryDataType",
        ],
        std::time::Duration::from_secs(30),
        8 * 1024 * 1024,
    );
    match out {
        Ok(o) if o.success() && !o.truncated => match std::str::from_utf8(&o.stdout) {
            Ok(text) => {
                let devices = parse_system_profiler(text);
                if devices.is_empty() {
                    vec![enumeration_failed_device()]
                } else {
                    devices
                }
            }
            Err(_) => vec![enumeration_failed_device()],
        },
        // Failure/partial output is an Unknown placeholder, never
        // a confident empty inventory.
        _ => vec![enumeration_failed_device()],
    }
}

// ---------- Windows SetupAPI execution (FFI, no crates) ----------

#[cfg(windows)]
mod ffi {
    pub const DIGCF_PRESENT: u32 = 0x0000_0002;
    pub const DIGCF_ALLCLASSES: u32 = 0x0000_0004;
    pub const SPDRP_DEVICEDESC: u32 = 0x0000_0000;
    pub const SPDRP_HARDWAREID: u32 = 0x0000_0001;
    pub const SPDRP_SERVICE: u32 = 0x0000_0004;
    pub const SPDRP_CLASS: u32 = 0x0000_0007;
    pub const SPDRP_CLASSGUID: u32 = 0x0000_0008;
    pub const SPDRP_DRIVER: u32 = 0x0000_0009;
    pub const SPDRP_MFG: u32 = 0x0000_000B;
    pub const SPDRP_FRIENDLYNAME: u32 = 0x0000_000C;
    pub const SPDRP_LOCATION_INFORMATION: u32 = 0x0000_000D;
    pub const DIF_REMOVE: u32 = 0x0000_0005;
    pub const DIF_PROPERTYCHANGE: u32 = 0x0000_0012;
    pub const DICS_ENABLE: u32 = 0x0000_0001;
    pub const DICS_DISABLE: u32 = 0x0000_0002;
    pub const DICS_FLAG_GLOBAL: u32 = 0x0000_0001;
    pub const DI_REMOVEDEVICE_GLOBAL: u32 = 0x0000_0001;
    pub const CR_SUCCESS: u32 = 0x0000_0000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SpDevInfoData {
        pub cb_size: u32,
        pub class_guid: [u8; 16],
        pub dev_inst: u32,
        pub reserved: usize,
    }

    impl SpDevInfoData {
        pub fn new() -> Self {
            SpDevInfoData {
                cb_size: std::mem::size_of::<SpDevInfoData>() as u32,
                class_guid: [0; 16],
                dev_inst: 0,
                reserved: 0,
            }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SpClassInstallHeader {
        pub cb_size: u32,
        pub install_function: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SpPropChangeParams {
        pub header: SpClassInstallHeader,
        pub state_change: u32,
        pub scope: u32,
        pub hw_profile: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SpRemoveDeviceParams {
        pub header: SpClassInstallHeader,
        pub scope: u32,
        pub hw_profile: u32,
    }

    #[link(name = "setupapi")]
    extern "system" {
        pub fn SetupDiGetClassDevsW(
            class_guid: *const u8,
            enumerator: *const u16,
            hwnd_parent: isize,
            flags: u32,
        ) -> isize;
        pub fn SetupDiEnumDeviceInfo(
            dev_info_set: isize,
            index: u32,
            dev_info_data: *mut SpDevInfoData,
        ) -> i32;
        pub fn SetupDiGetDeviceRegistryPropertyW(
            dev_info_set: isize,
            dev_info_data: *mut SpDevInfoData,
            property: u32,
            property_reg_data_type: *mut u32,
            property_buffer: *mut u8,
            property_buffer_size: u32,
            required_size: *mut u32,
        ) -> i32;
        pub fn SetupDiGetDeviceInstanceIdW(
            dev_info_set: isize,
            dev_info_data: *mut SpDevInfoData,
            device_instance_id: *mut u16,
            device_instance_id_size: u32,
            required_size: *mut u32,
        ) -> i32;
        pub fn SetupDiSetClassInstallParamsW(
            dev_info_set: isize,
            dev_info_data: *mut SpDevInfoData,
            class_install_params: *const SpClassInstallHeader,
            class_install_params_size: u32,
        ) -> i32;
        pub fn SetupDiCallClassInstaller(
            install_function: u32,
            dev_info_set: isize,
            dev_info_data: *mut SpDevInfoData,
        ) -> i32;
        pub fn SetupDiDestroyDeviceInfoList(dev_info_set: isize) -> i32;
    }

    #[link(name = "cfgmgr32")]
    extern "system" {
        pub fn CM_Get_DevNode_Status(
            status: *mut u32,
            problem_number: *mut u32,
            dev_inst: u32,
            flags: u32,
        ) -> u32;
        pub fn CM_Reenumerate_DevNode(dev_inst: u32, flags: u32) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetLastError() -> u32;
    }
}

#[cfg(windows)]
fn last_error() -> u32 {
    unsafe { ffi::GetLastError() }
}

#[cfg(windows)]
struct DevInfoSet(isize);

#[cfg(windows)]
impl Drop for DevInfoSet {
    fn drop(&mut self) {
        if self.0 != -1 && self.0 != 0 {
            unsafe { ffi::SetupDiDestroyDeviceInfoList(self.0) };
        }
    }
}

#[cfg(windows)]
fn open_dev_info_set() -> Result<DevInfoSet, String> {
    let handle = unsafe {
        ffi::SetupDiGetClassDevsW(
            std::ptr::null(),
            std::ptr::null(),
            0,
            ffi::DIGCF_PRESENT | ffi::DIGCF_ALLCLASSES,
        )
    };
    if handle == -1 {
        Err(format!(
            "SetupDiGetClassDevsW failed (Win32 error {})",
            last_error()
        ))
    } else {
        Ok(DevInfoSet(handle))
    }
}

/// Read one SPDRP_* string property. REG_MULTI_SZ values (hardware
/// ids) are joined with "; ". None when the property is absent.
#[cfg(windows)]
fn device_property(
    set: &DevInfoSet,
    data: &mut ffi::SpDevInfoData,
    property: u32,
) -> Option<String> {
    // Retry once when the property grows between sizing and read;
    // validate the registry type and decode exactly (a binary or
    // unpaired-surrogate value is absence, not a spoofed field).
    for _ in 0..2 {
        let mut required: u32 = 0;
        let mut reg_type: u32 = 0;
        unsafe {
            ffi::SetupDiGetDeviceRegistryPropertyW(
                set.0,
                data,
                property,
                &mut reg_type,
                std::ptr::null_mut(),
                0,
                &mut required,
            );
        }
        if required == 0 || required > 65_536 || required % 2 != 0 {
            return None;
        }
        // REG_SZ / REG_EXPAND_SZ / REG_MULTI_SZ only.
        if !matches!(reg_type, 1 | 2 | 7) {
            return None;
        }
        let mut buf = vec![0u8; required as usize];
        let mut got = required;
        let ok = unsafe {
            ffi::SetupDiGetDeviceRegistryPropertyW(
                set.0,
                data,
                property,
                &mut reg_type,
                buf.as_mut_ptr(),
                required,
                &mut got,
            )
        };
        if ok == 0 {
            if last_error() == 122 {
                continue; // ERROR_INSUFFICIENT_BUFFER: grew, retry
            }
            return None;
        }
        if !matches!(reg_type, 1 | 2 | 7) || got % 2 != 0 || got as usize > buf.len() {
            return None;
        }
        buf.truncate(got as usize);
        let wide: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let mut parts: Vec<String> = Vec::new();
        for p in wide.split(|&c| c == 0).filter(|p| !p.is_empty()) {
            parts.push(String::from_utf16(p).ok()?);
        }
        return if parts.is_empty() {
            None
        } else {
            Some(parts.join("; "))
        };
    }
    None
}
#[cfg(windows)]
fn device_instance_id(set: &DevInfoSet, data: &mut ffi::SpDevInfoData) -> Option<String> {
    let mut required: u32 = 0;
    unsafe {
        ffi::SetupDiGetDeviceInstanceIdW(set.0, data, std::ptr::null_mut(), 0, &mut required);
    }
    if required == 0 || required > 8192 {
        return None;
    }
    let mut buf = vec![0u16; required as usize];
    let ok = unsafe {
        ffi::SetupDiGetDeviceInstanceIdW(set.0, data, buf.as_mut_ptr(), required, &mut required)
    };
    if ok == 0 {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    // Exact decode: a lossy U+FFFD repair could collide with a
    // literal replacement-char id during action matching.
    String::from_utf16(&buf[..len]).ok()
}

#[cfg(windows)]
pub(crate) fn enumerate_windows() -> Vec<Device> {
    fn incomplete(reason: &str) -> Device {
        Device {
            id: "win:enumeration-incomplete".into(),
            name: "Enumeration incomplete".into(),
            category: Category::System,
            status: Status::Unknown,
            manufacturer: None,
            driver: None,
            bus: "windows".into(),
            location: "SetupAPI".into(),
            sysfs_path: None,
            properties: vec![("Error".into(), reason.into())],
        }
    }
    let set = match open_dev_info_set() {
        Ok(s) => s,
        Err(e) => return vec![incomplete(&e)],
    };
    let mut devices = Vec::new();
    let mut incomplete_reason: Option<String> = None;
    // Cap: a pathological driver store should not hang the UI;
    // hitting it (or any failure/skip) is surfaced, never a
    // confident complete inventory.
    for index in 0..4096u32 {
        let mut data = ffi::SpDevInfoData::new();
        if unsafe { ffi::SetupDiEnumDeviceInfo(set.0, index, &mut data) } == 0 {
            let err = last_error();
            if err != 259 {
                // ERROR_NO_MORE_ITEMS is the only clean end.
                incomplete_reason = Some(format!(
                    "SetupDiEnumDeviceInfo failed at index {index} (Win32 error {err})"
                ));
            }
            break;
        }
        if index == 4095 {
            incomplete_reason = Some("device enumeration capped at 4096 devices".into());
        }
        let Some(instance) = device_instance_id(&set, &mut data).filter(|i| valid_instance_id(i))
        else {
            incomplete_reason =
                Some("some devices had no round-trippable instance id and were skipped".into());
            continue;
        };
        // Registry strings are untrusted: sanitize + cap every
        // field before it reaches a Device.
        let class = device_property(&set, &mut data, ffi::SPDRP_CLASS)
            .and_then(|v| win_field(&v, 128))
            .unwrap_or_default();
        let friendly = device_property(&set, &mut data, ffi::SPDRP_FRIENDLYNAME)
            .and_then(|v| win_field(&v, 256));
        let desc = device_property(&set, &mut data, ffi::SPDRP_DEVICEDESC)
            .and_then(|v| win_field(&v, 256));
        let name = friendly.or(desc).unwrap_or_else(|| "Unknown device".into());
        let manufacturer =
            device_property(&set, &mut data, ffi::SPDRP_MFG).and_then(|v| win_field(&v, 256));
        let service =
            device_property(&set, &mut data, ffi::SPDRP_SERVICE).and_then(|v| win_field(&v, 256));
        let location = device_property(&set, &mut data, ffi::SPDRP_LOCATION_INFORMATION)
            .and_then(|v| win_field(&v, 256))
            .unwrap_or_default();
        let (mut dn_status, mut problem) = (0u32, 0u32);
        let cr =
            unsafe { ffi::CM_Get_DevNode_Status(&mut dn_status, &mut problem, data.dev_inst, 0) };
        let status = if cr == ffi::CR_SUCCESS {
            status_from_devnode(dn_status, problem)
        } else {
            Status::Unknown
        };
        let mut properties = vec![
            ("Instance ID".to_string(), instance.clone()),
            ("Class".to_string(), class.clone()),
        ];
        if let Some(v) =
            device_property(&set, &mut data, ffi::SPDRP_CLASSGUID).and_then(|v| win_field(&v, 512))
        {
            properties.push(("Class GUID".into(), v));
        }
        if let Some(v) =
            device_property(&set, &mut data, ffi::SPDRP_HARDWAREID).and_then(|v| win_field(&v, 512))
        {
            properties.push(("Hardware IDs".into(), v));
        }
        if let Some(v) =
            device_property(&set, &mut data, ffi::SPDRP_DRIVER).and_then(|v| win_field(&v, 512))
        {
            properties.push(("Driver key".into(), v));
        }
        if cr == ffi::CR_SUCCESS && dn_status & 0x0400 != 0 && problem != 0 {
            properties.push(("Problem code".into(), problem.to_string()));
        }
        // Bus = first component of the instance id (PCI\..., USB\...).
        let bus = instance
            .split('\\')
            .next()
            .and_then(|v| win_field(v, 64))
            .map(|v| v.to_ascii_lowercase())
            .unwrap_or_else(|| "windows".into());
        devices.push(Device {
            id: format!("win:{instance}"),
            name,
            category: windows_class_to_category(&class),
            status,
            manufacturer,
            driver: service,
            bus,
            location,
            sysfs_path: None,
            properties,
        });
    }
    if let Some(reason) = incomplete_reason {
        devices.push(incomplete(&reason));
    }
    devices
}

#[cfg(windows)]
pub(crate) fn execute_windows(
    device: Option<&Device>,
    action: Action,
) -> Result<String, ActionError> {
    if action == Action::Rescan {
        // DevInst 0 is the root devnode; re-enumerating it rescans
        // the whole device tree (what Device Manager's button does).
        let cr = unsafe { ffi::CM_Reenumerate_DevNode(0, 0) };
        return if cr == ffi::CR_SUCCESS {
            Ok("Hardware rescan requested via CM_Reenumerate_DevNode".into())
        } else {
            Err(ActionError::Failed(format!(
                "CM_Reenumerate_DevNode failed (CONFIGRET {cr}); administrator privileges are usually required"
            )))
        };
    }
    let device = device.ok_or_else(|| ActionError::NotFound("<none>".into()))?;
    let instance = device
        .id
        .strip_prefix("win:")
        .filter(|i| valid_instance_id(i))
        .ok_or_else(|| {
            ActionError::NotApplicable(format!(
                "{} is not a Windows device id",
                crate::sanitize_untrusted(&device.id, 256)
            ))
        })?;
    let safe_name = crate::sanitize_untrusted(&device.name, 256);
    let set = open_dev_info_set().map_err(ActionError::Failed)?;
    // Re-find the devnode by instance id in a fresh device info set.
    let mut found: Option<ffi::SpDevInfoData> = None;
    let mut scanned_all = false;
    for index in 0..65_536u32 {
        let mut data = ffi::SpDevInfoData::new();
        if unsafe { ffi::SetupDiEnumDeviceInfo(set.0, index, &mut data) } == 0 {
            let err = last_error();
            if err != 259 {
                return Err(ActionError::Failed(format!(
                    "SetupDiEnumDeviceInfo failed at index {index} (Win32 error {err}); refusing to act on a partial scan"
                )));
            }
            scanned_all = true;
            break;
        }
        if device_instance_id(&set, &mut data).as_deref() == Some(instance) {
            if found.is_some() {
                return Err(ActionError::NotApplicable(format!(
                    "ambiguous instance id {instance}: multiple devnodes; refusing to act on an arbitrary one")));
            }
            found = Some(data);
        }
    }
    if !scanned_all {
        return Err(ActionError::Failed(
            "device scan capped before proving the instance id unique; refusing to act".into(),
        ));
    }
    let mut data = found.ok_or_else(|| ActionError::NotFound(instance.to_string()))?;
    // Re-verify identity fields against the confirmed record: a
    // replacement reusing the instance id must not receive it.
    {
        let class = device_property(&set, &mut data, ffi::SPDRP_CLASS)
            .and_then(|v| win_field(&v, 128))
            .unwrap_or_default();
        let friendly = device_property(&set, &mut data, ffi::SPDRP_FRIENDLYNAME)
            .and_then(|v| win_field(&v, 256));
        let desc = device_property(&set, &mut data, ffi::SPDRP_DEVICEDESC)
            .and_then(|v| win_field(&v, 256));
        let name = friendly.or(desc).unwrap_or_else(|| "Unknown device".into());
        let location = device_property(&set, &mut data, ffi::SPDRP_LOCATION_INFORMATION)
            .and_then(|v| win_field(&v, 256))
            .unwrap_or_default();
        let manufacturer =
            device_property(&set, &mut data, ffi::SPDRP_MFG).and_then(|v| win_field(&v, 256));
        let service =
            device_property(&set, &mut data, ffi::SPDRP_SERVICE).and_then(|v| win_field(&v, 256));
        if name != device.name
            || windows_class_to_category(&class) != device.category
            || location != device.location
            || manufacturer != device.manufacturer
            || service != device.driver
        {
            return Err(ActionError::NotApplicable(
                "device identity changed since enumeration; refresh and confirm again".into(),
            ));
        }
    }
    let (function, params_ok) = match action {
        Action::Enable | Action::Disable => {
            let params = ffi::SpPropChangeParams {
                header: ffi::SpClassInstallHeader {
                    cb_size: std::mem::size_of::<ffi::SpClassInstallHeader>() as u32,
                    install_function: ffi::DIF_PROPERTYCHANGE,
                },
                state_change: if action == Action::Enable {
                    ffi::DICS_ENABLE
                } else {
                    ffi::DICS_DISABLE
                },
                scope: ffi::DICS_FLAG_GLOBAL,
                hw_profile: 0,
            };
            let ok = unsafe {
                ffi::SetupDiSetClassInstallParamsW(
                    set.0,
                    &mut data,
                    &params.header,
                    std::mem::size_of::<ffi::SpPropChangeParams>() as u32,
                )
            };
            (ffi::DIF_PROPERTYCHANGE, ok != 0)
        }
        Action::Uninstall => {
            let params = ffi::SpRemoveDeviceParams {
                header: ffi::SpClassInstallHeader {
                    cb_size: std::mem::size_of::<ffi::SpClassInstallHeader>() as u32,
                    install_function: ffi::DIF_REMOVE,
                },
                scope: ffi::DI_REMOVEDEVICE_GLOBAL,
                hw_profile: 0,
            };
            let ok = unsafe {
                ffi::SetupDiSetClassInstallParamsW(
                    set.0,
                    &mut data,
                    &params.header,
                    std::mem::size_of::<ffi::SpRemoveDeviceParams>() as u32,
                )
            };
            (ffi::DIF_REMOVE, ok != 0)
        }
        Action::UpdateDriver | Action::Rescan => {
            return Err(ActionError::NotImplemented(format!(
                "{} via SetupAPI",
                action.label()
            )));
        }
    };
    if !params_ok {
        return Err(ActionError::Failed(format!(
            "SetupDiSetClassInstallParamsW failed (Win32 error {}); administrator privileges are usually required",
            last_error()
        )));
    }
    if unsafe { ffi::SetupDiCallClassInstaller(function, set.0, &mut data) } == 0 {
        return Err(ActionError::Failed(format!(
            "{} {} failed (Win32 error {}); administrator privileges are usually required",
            action.label(),
            safe_name,
            last_error()
        )));
    }
    Ok(format!(
        "{}: {} done via SetupAPI",
        action.label(),
        safe_name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_and_status_mappings() {
        assert_eq!(windows_class_to_category("Display"), Category::Display);
        assert_eq!(windows_class_to_category("Net"), Category::Network);
        assert_eq!(windows_class_to_category("DiskDrive"), Category::Storage);
        assert_eq!(windows_class_to_category("USB"), Category::Usb);
        assert_eq!(windows_class_to_category("HIDClass"), Category::Input);
        assert_eq!(windows_class_to_category("MEDIA"), Category::Audio);
        assert_eq!(windows_class_to_category("Battery"), Category::Power);
        assert_eq!(windows_class_to_category("Processor"), Category::Processors);
        assert_eq!(windows_class_to_category("Whatever"), Category::Other);

        assert_eq!(status_from_devnode(0x8, 0), Status::Working);
        assert_eq!(status_from_devnode(0x400, 22), Status::Disabled);
        assert_eq!(status_from_devnode(0x400, 28), Status::NoDriver);
        assert_eq!(status_from_devnode(0x400, 43), Status::Unknown);
        assert_eq!(status_from_devnode(0, 0), Status::Unknown);
    }

    #[test]
    fn system_profiler_fixture() {
        let text = "\
Hardware:

    Hardware Overview:

      Model Name: MacBook Air
      Model Identifier: Mac14,2
      Chip: Apple M2
      Total Number of Cores: 8 (4 performance and 4 efficiency)
      Memory: 16 GB

Graphics/Displays:

    Apple M2:

      Chipset Model: Apple M2
      Type: GPU
      Total Number of Cores: 8
      Vendor: Apple (0x106b)

USB:

    USB 3.1 Bus:

      Host Controller Driver: AppleT8103USBXHCI
      PCI Device ID: 0x0000

        USB Keyboard:

          Product ID: 0x024f
          Vendor ID: 0x05ac (Apple Inc.)
          Manufacturer: Apple Inc.

NVMe Express:

    APPLE SSD AP0512Z:

      Capacity: 500.28 GB (500,277,792,768 bytes)
      Model: APPLE SSD AP0512Z
";
        let devices = parse_system_profiler(text);
        let names: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"MacBook Air"), "{names:?}");
        assert!(names.contains(&"Apple M2"), "{names:?}");
        assert!(names.contains(&"USB Keyboard"), "{names:?}");
        assert!(names.contains(&"APPLE SSD AP0512Z"), "{names:?}");

        let cpu = devices
            .iter()
            .find(|d| d.category == Category::Processors)
            .expect("processor derived from hardware overview");
        assert_eq!(cpu.name, "Apple M2");

        let kb = devices.iter().find(|d| d.name == "USB Keyboard").unwrap();
        assert_eq!(kb.category, Category::Usb);
        assert_eq!(kb.manufacturer.as_deref(), Some("Apple Inc."));
        assert_eq!(kb.property("Product ID"), Some("0x024f"));

        let ssd = devices
            .iter()
            .find(|d| d.name == "APPLE SSD AP0512Z")
            .unwrap();
        assert_eq!(ssd.category, Category::Storage);

        // Ids are unique.
        let mut ids: Vec<&str> = devices.iter().map(|d| d.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), devices.len());
    }
}

#[cfg(test)]
mod proof131_tests {
    use super::*;

    #[test]
    fn proof131_profiler_structure_canonical() {
        // No valid section: an entry alone mints no Working device.
        assert!(
            parse_system_profiler("    USB Keyboard:\n\n      Product ID: 0x024f\n").is_empty()
        );
        for bad_section in ["USB", "USB::", "USB :", "USB: ", "US\u{200b}B:", " USB:"] {
            let text = format!("{bad_section}\n\n    USB Keyboard:\n\n      Product ID: 0x024f\n");
            assert!(parse_system_profiler(&text).is_empty(), "{bad_section:?}");
        }
        for bad_entry in [
            "\tUSB Keyboard:",
            "\u{00a0}USB Keyboard:",
            "  USB Keyboard:",
            "   USB Keyboard:",
            "     USB Keyboard:",
            "    USB Keyboard :",
            "    USB Keyboard::",
            "    USB Keyboard: ",
            "    :",
            "    USB\u{202e}Keyboard:",
            "    !!!:",
        ] {
            let text = format!("USB:\n\n{bad_entry}\n\n      Product ID: 0x024f\n");
            assert!(parse_system_profiler(&text).is_empty(), "{bad_entry:?}");
        }
        // Pins: CRLF line endings and the ordinary fixture shape.
        let ok = parse_system_profiler(
            "USB:\r\n\r\n    USB Keyboard:\r\n\r\n      Product ID: 0x024f\r\n",
        );
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].name, "USB Keyboard");
        // Doubled CR is not a line ending system_profiler emits.
        assert!(parse_system_profiler("USB:\r\r\n\n    USB Keyboard:\n").is_empty());
    }

    #[test]
    fn proof131_profiler_property_identity() {
        // Padded / unspaced / format-bearing properties are not
        // repaired into identity: no derived CPU, no manufacturer.
        for bad_prop in [
            "      Chip : Apple M2",
            "      Chip:Apple M2",
            "      Chip:\tApple M2",
            "      Chip:  Apple M2",
            "      Chip: Apple M2 ",
            "      Chip: Apple\u{200b} M2",
            "      Chip: \u{200b}",
            "      Chip: !!!",
        ] {
            let text = format!(
                "Hardware:\n\n    Hardware Overview:\n\n      Model Name: MacBook Air\n{bad_prop}\n"
            );
            let devices = parse_system_profiler(&text);
            assert!(
                devices.iter().all(|d| d.category != Category::Processors),
                "{bad_prop:?}: {devices:?}"
            );
        }
        // Duplicate property keys poison the key, identical or not.
        let dup = parse_system_profiler(
            "Hardware:\n\n    Hardware Overview:\n\n      Model Name: MacBook Air\n      Chip: Apple M2\n      Chip: Apple M2\n",
        );
        assert!(
            dup.iter().all(|d| d.category != Category::Processors),
            "{dup:?}"
        );
        // Format-spoofed model/manufacturer/type do not take effect.
        let spoof = parse_system_profiler(
            "Hardware:\n\n    Hardware Overview:\n\n      Model Name: Mac\u{202e}Book\n      Manufacturer: Apple\u{200b} Inc.\n      Type: Display\u{200b}\n",
        );
        assert_eq!(spoof.len(), 1);
        assert_eq!(spoof[0].name, "Hardware Overview");
        assert_eq!(spoof[0].manufacturer, None);
        assert_eq!(spoof[0].category, Category::System);
    }
}

#[cfg(test)]
mod resume1_tests {
    use super::*;
    #[test]
    fn rejected_entry_props_do_not_attach_to_previous() {
        // Second entry header is rejected (double space); its
        // Manufacturer must not poison the first device.
        let text = "USB:\n\n    Keyboard:\n\n      Manufacturer: Good\n\n    Bad  Name:\n\n      Manufacturer: Evil\n";
        let devs = parse_system_profiler(text);
        assert_eq!(devs.len(), 1, "{devs:?}");
        assert_eq!(devs[0].manufacturer.as_deref(), Some("Good"));
    }
}

#[cfg(test)]
mod resume2_tests {
    use super::*;

    #[test]
    fn rejected_entry_shapes_block_props() {
        // Odd indent, tab, embedded CR and over-long entry lines
        // each open a blocked frame: the following Manufacturer
        // must not poison the previous device, and a later valid
        // sibling still parses.
        let long = format!("    {}:", "A".repeat(600));
        for bad in [
            "     Bad Name:".to_string(),
            "\tBad Name:".to_string(),
            "    Bad\rName:".to_string(),
            long,
        ] {
            let text = format!(
                "USB:\n\n    Keyboard:\n\n      Manufacturer: Good\n\n{bad}\n\n      Manufacturer: Evil\n\n    Mouse:\n\n      Manufacturer: Also Good\n"
            );
            let devs = parse_system_profiler(&text);
            let names: Vec<&str> = devs.iter().map(|d| d.name.as_str()).collect();
            assert_eq!(names, ["Keyboard", "Mouse"], "{bad:?}: {devs:?}");
            assert_eq!(devs[0].manufacturer.as_deref(), Some("Good"));
            assert_eq!(devs[1].manufacturer.as_deref(), Some("Also Good"));
        }
    }

    #[test]
    fn sibling_closes_subtree_for_property_binding() {
        // Deep property after a shallow sibling must not bind to
        // the closed nested entry; a property for the parent
        // after the nested child still binds to the parent.
        let text = "USB:\n\n    Bus:\n\n      Host Controller Driver: drv\n\n        Keyboard:\n\n          Manufacturer: Inner\n\n    Mouse:\n\n          Manufacturer: Stale\n\n      Manufacturer: MouseCo\n";
        let devs = parse_system_profiler(text);
        let kb = devs.iter().find(|d| d.name == "Keyboard").unwrap();
        assert_eq!(kb.manufacturer.as_deref(), Some("Inner"));
        let mouse = devs.iter().find(|d| d.name == "Mouse").unwrap();
        assert_eq!(mouse.manufacturer.as_deref(), Some("MouseCo"));
        // Parent property after nested entry.
        let text = "USB:\n\n    Bus:\n\n        Keyboard:\n\n          Manufacturer: Inner\n\n      Manufacturer: BusCo\n";
        let devs = parse_system_profiler(text);
        let bus = devs.iter().find(|d| d.name == "Bus").unwrap();
        assert_eq!(bus.manufacturer.as_deref(), Some("BusCo"));
    }

    #[test]
    fn section_allowlist_exact_and_hardware_derivation_scoped() {
        for bad in ["Not USB:", "Anti-Hardware:", "Software:", "USB Stuff:"] {
            let text = format!("{bad}\n\n    Keyboard:\n\n      Manufacturer: X\n");
            assert!(parse_system_profiler(&text).is_empty(), "{bad}");
        }
        // Hardware Overview outside the Hardware section derives
        // no CPU and is not renamed.
        let text = "USB:\n\n    Hardware Overview:\n\n      Model Name: MacBook Air\n      Chip: Apple M2\n";
        let devs = parse_system_profiler(text);
        assert_eq!(devs.len(), 1, "{devs:?}");
        assert_eq!(devs[0].name, "Hardware Overview");
        assert_eq!(devs[0].category, Category::Usb);
        // Intel chip: manufacturer is Intel, not hardcoded Apple.
        let text = "Hardware:\n\n    Hardware Overview:\n\n      Model Name: MacBook Pro\n      Processor Name: Intel Core i7\n";
        let devs = parse_system_profiler(text);
        let cpu = devs
            .iter()
            .find(|d| d.category == Category::Processors)
            .expect("cpu derived");
        assert_eq!(cpu.manufacturer.as_deref(), Some("Intel"));
    }

    #[test]
    fn connected_status_duplicates_and_unrecognized_unknown() {
        for props in [
            "      Connected: Yes\n      Connected: No\n",
            "      Connected: Yes\n      Connected: Yes\n",
            "      Status: Connected\n      Status: Disconnected\n",
            "      Status: Offline\n",
            "      Connected: No.\n",
            "      Connected: Maybe\n",
        ] {
            let text = format!("Bluetooth:\n\n    Headphones:\n\n{props}");
            let devs = parse_system_profiler(&text);
            assert_eq!(devs.len(), 1, "{props:?}");
            assert_eq!(devs[0].status, Status::Unknown, "{props:?}");
        }
        let ok = parse_system_profiler(
            "Bluetooth:\n\n    Headphones:\n\n      Connected: Yes\n      Status: Connected\n",
        );
        assert_eq!(ok[0].status, Status::Working);
    }

    #[test]
    fn sensitive_keys_redacted_and_derived_fields_do_not_leak() {
        let text = "USB:\n\n    Keyboard:\n\n      Product ID: 0x024f\n      Vendor ID: 0x05ac\n      Serial Number: SECRET123\n      MAC Address: aa:bb:cc:dd:ee:ff\n      Hardware UUID: UUID-SECRET\n      Manufacturer: SECRET123\n      Driver: aa:bb:cc:dd:ee:ff\n";
        let devs = parse_system_profiler(text);
        let kb = &devs[0];
        assert_eq!(kb.property("Product ID"), Some("0x024f"));
        assert_eq!(kb.property("Vendor ID"), Some("0x05ac"));
        assert_eq!(kb.property("Serial Number"), Some("[redacted]"));
        assert_eq!(kb.property("MAC Address"), Some("[redacted]"));
        assert_eq!(kb.property("Hardware UUID"), Some("[redacted]"));
        assert_eq!(kb.manufacturer, None, "derived manufacturer leaked serial");
        assert_eq!(kb.driver, None, "derived driver leaked MAC");
        // Entry named after its own serial: name/location/id redacted.
        let text = "USB:\n\n    SECRET123:\n\n      Serial Number: SECRET123\n";
        let devs = parse_system_profiler(text);
        assert_eq!(devs[0].name, "Device");
        assert_eq!(devs[0].location, "[redacted]");
        assert!(!devs[0].id.contains("secret123"), "{}", devs[0].id);
        assert!(sensitive_key("Bluetooth Address"));
        assert!(sensitive_key("Provisioning UDID"));
        assert!(!sensitive_key("Vendor ID"));
        assert!(!sensitive_key("Product ID"));
    }

    #[test]
    fn whitespace_shallow_line_and_non_ascii_name() {
        // Whitespace-only shallow line does not kill the section.
        let text = "USB:\n   \n    Keyboard:\n\n      Manufacturer: Good\n";
        let devs = parse_system_profiler(text);
        assert_eq!(devs.len(), 1, "{devs:?}");
        assert_eq!(devs[0].manufacturer.as_deref(), Some("Good"));
        // Non-ASCII entry name keeps the device with a slug fallback.
        let text =
            "USB:\n\n    \u{30ad}\u{30fc}\u{30dc}\u{30fc}\u{30c9}:\n\n      Manufacturer: Good\n";
        let devs = parse_system_profiler(text);
        assert_eq!(devs.len(), 1, "{devs:?}");
        assert!(devs[0].id.starts_with("mac:usb:device-"), "{}", devs[0].id);
    }

    #[test]
    fn devnode_problem_gated_and_windows_fields() {
        // Problem without DN_HAS_PROBLEM is ignored.
        assert_eq!(status_from_devnode(0x8, 22), Status::Working);
        assert_eq!(status_from_devnode(0x8, 28), Status::Working);
        assert_eq!(status_from_devnode(0x408, 22), Status::Disabled);
        assert_eq!(windows_class_to_category("display"), Category::Display);
        assert_eq!(windows_class_to_category("NET"), Category::Network);
        assert_eq!(windows_class_to_category(" UsbDevice "), Category::Usb);
        assert!(!valid_instance_id(""));
        assert!(!valid_instance_id("  "));
        assert!(valid_instance_id("USB\\VID_05AC\\SERIAL"));
        assert!(!valid_instance_id("USB\\VID\u{202e}\\SERIAL"));
        assert_eq!(
            win_field("  Acme\u{200b} Inc  ", 256).as_deref(),
            Some("Acme Inc")
        );
        assert_eq!(win_field("\u{200b}", 256), None);
        assert_eq!(
            win_field(&"x".repeat(300), 256).unwrap().chars().count(),
            256
        );
    }

    #[test]
    fn parser_caps_linear_and_truncation_unknown() {
        // Many rejected entries + properties: blocked frames are
        // pruned (no quadratic scan), result stays bounded, and
        // truncation surfaces as Unknown, not Working.
        let mut text = String::from("USB:\n\n    Keyboard:\n\n      Manufacturer: Good\n");
        for i in 0..5000 {
            text.push_str(&format!("\n    Bad  {i}:\n\n      Manufacturer: Evil{i}\n"));
        }
        let devs = parse_system_profiler(&text);
        assert_eq!(devs.len(), 1, "{devs:?}");
        assert_eq!(devs[0].manufacturer.as_deref(), Some("Good"));
        // Property cap: entry with >256 props is truncated/Unknown.
        let mut text = String::from("USB:\n\n    Keyboard:\n\n");
        for i in 0..300 {
            text.push_str(&format!("      Key{i}: Value{i}\n"));
        }
        let devs = parse_system_profiler(&text);
        assert_eq!(devs[0].properties.len(), 256);
        assert_eq!(devs[0].status, Status::Unknown);
        // Entry cap: bounded output, truncation surfaced as
        // Unknown across the incomplete inventory.
        let mut text = String::from("USB:\n");
        for i in 0..5000 {
            text.push_str(&format!("\n    Device{i}:\n"));
        }
        let devs = parse_system_profiler(&text);
        assert_eq!(devs.len(), 4096);
        assert!(devs.iter().all(|d| d.status == Status::Unknown));
    }
}

#[cfg(test)]
mod devmgr6_tests {
    use super::*;
    #[test]
    fn trailing_space_entry_does_not_poison_previous() {
        let text = "USB:\n\n    Keyboard:\n\n      Manufacturer: Good\n\n    Mouse: \n\n      Manufacturer: Evil\n";
        let devs = parse_system_profiler(text);
        let kb = devs.iter().find(|d| d.name == "Keyboard").unwrap();
        assert_eq!(kb.manufacturer.as_deref(), Some("Good"), "{devs:?}");
        assert!(devs
            .iter()
            .all(|d| d.manufacturer.as_deref() != Some("Evil")));
    }
    #[test]
    fn tabbed_unknown_section_invalidates() {
        let text =
            "USB:\n\n    Keyboard:\n\n\tSoftware:\n\n    Mouse:\n\n      Manufacturer: Evil\n";
        let devs = parse_system_profiler(text);
        assert!(devs.iter().all(|d| d.name != "Mouse"), "{devs:?}");
    }
    #[test]
    fn status_vocabulary_and_wrong_indent() {
        let text = "USB:\n\n    Keyboard:\n\n      Enabled: Off\n";
        assert_eq!(parse_system_profiler(text)[0].status, Status::Unknown);
        let text = "USB:\n\n    Keyboard:\n\n      Status: Disabled\n";
        assert_eq!(parse_system_profiler(text)[0].status, Status::Disabled);
        let text = "USB:\n\n    Keyboard:\n\n      Status: No Driver\n";
        assert_eq!(parse_system_profiler(text)[0].status, Status::NoDriver);
        // Wrong-indent Connected row poisons, not Working.
        let text = "USB:\n\n    Keyboard:\n\n        Connected: No\n";
        assert_eq!(parse_system_profiler(text)[0].status, Status::Unknown);
    }
    #[test]
    fn cross_entry_and_cpu_derived_leaks() {
        let text = "Hardware:\n\n    Hardware Overview:\n\n      Model Name: Mac\n      Chip: Apple M1\n      Total Number of Cores: SECRET123\n      Serial Number: SECRET123\n\nUSB:\n\n    Keyboard:\n\n      Manufacturer: SECRET123 corp\n";
        let devs = parse_system_profiler(text);
        for d in &devs {
            assert!(!format!("{d:?}").contains("SECRET123"), "{d:?}");
        }
    }
}

#[cfg(test)]
mod depth_audit_tests {
    use super::*;

    #[test]
    fn class_and_instance_id_inputs_are_bounded() {
        assert_eq!(windows_class_to_category(" Net "), Category::Network);
        assert_eq!(
            windows_class_to_category(&format!("net{}", "x".repeat(1_000))),
            Category::Other
        );
        assert!(valid_instance_id("USB\\VID_05AC\\SECRET123"));
        assert!(!valid_instance_id(&"x".repeat(5_000)));
        assert!(!valid_instance_id(" USB\\VID_1"));
    }

    #[test]
    fn profiler_many_distinct_keys_still_redacts_serials() {
        let mut text = String::from("USB:\n");
        for e in 0..100 {
            text.push_str(&format!(
                "    Device {e}:\n      Serial Number: SECRET{e}\n"
            ));
            for i in 0..50 {
                text.push_str(&format!("      Key{}: value{i}\n", e * 50 + i));
            }
        }
        let devices = parse_system_profiler(&text);
        assert_eq!(devices.len(), 100);
        assert!(!format!("{:?}", devices).contains("SECRET"));
    }
}

#[cfg(test)]
mod depth2_tests {
    use super::*;

    #[test]
    fn status_keys_poison_in_every_shape() {
        // Shared STATUS_KEYS incl. State/Power: same-indent, tab,
        // entry-shaped (empty value), and trailing-space status
        // rows all poison the nearest entry, never Working.
        for key in STATUS_KEYS {
            for row in [
                format!("    {key}: No"),
                format!("\t{key}: No"),
                format!("      \t{key}: No"),
                format!("      {key}:"),
                format!("    {key}:"),
                format!("      {key}: "),
                format!("      {key}:No"),
                format!("        {key}: No"),
            ] {
                let text = format!("USB:\n\n    Keyboard:\n\n{row}\n");
                let devs = parse_system_profiler(&text);
                assert_eq!(devs.len(), 1, "{row:?}");
                assert_eq!(devs[0].status, Status::Unknown, "{row:?}");
            }
        }
        // Lookalike (homoglyph) status key poisons too.
        let text = "USB:\n\n    Keyboard:\n\n      C\u{43e}nnected: No\n";
        assert_eq!(parse_system_profiler(text)[0].status, Status::Unknown);
        // Status row inside a rejected subtree does not poison
        // the previous valid device.
        let text = "USB:\n\n    Keyboard:\n\n      Manufacturer: Good\n\n    Bad  Name:\n\n      Connected: No\n";
        let devs = parse_system_profiler(text);
        assert_eq!(devs.len(), 1, "{devs:?}");
        assert_eq!(devs[0].status, Status::Working);
    }

    #[test]
    fn auxiliary_status_values_unrecognized_unknown() {
        for props in [
            "      Mounted: Maybe\n",
            "      State: Degraded\n",
            "      Power: Low\n",
            "      Enabled: Partially\n",
            "      Present: Unknown\n",
            "      State: Off\n",
            "      Power: Off\n",
        ] {
            let text = format!("USB:\n\n    Keyboard:\n\n{props}");
            assert_eq!(
                parse_system_profiler(&text)[0].status,
                Status::Unknown,
                "{props:?}"
            );
        }
        let ok = parse_system_profiler(
            "USB:\n\n    Keyboard:\n\n      Mounted: Yes\n      Enabled: Yes\n      Present: Yes\n      State: On\n      Power: On\n",
        );
        assert_eq!(ok[0].status, Status::Working);
        // Parent status row after a nested entry binds to parent.
        let text = "USB:\n\n    Bus:\n\n        Keyboard:\n\n          Manufacturer: Inner\n\n      Connected: No\n";
        let devs = parse_system_profiler(text);
        let bus = devs.iter().find(|d| d.name == "Bus").unwrap();
        assert_eq!(bus.status, Status::Unknown, "{devs:?}");
        let text = "USB:\n\n    Bus:\n\n        Keyboard:\n\n          Manufacturer: Inner\n\n      Connected: Yes\n";
        let devs = parse_system_profiler(text);
        let bus = devs.iter().find(|d| d.name == "Bus").unwrap();
        assert_eq!(bus.status, Status::Working, "{devs:?}");
    }

    #[test]
    fn sensitive_key_compounds_and_leaking_keys() {
        for key in [
            "Wi-Fi MAC",
            "WiFi MAC",
            "WLAN MAC",
            "Wireless MAC",
            "Interface MAC",
            "WiFiMAC",
            "MAC ID",
            "Unique Device Identifier",
            "Unique Identifier",
            "PIN Code",
            "Bluetooth PIN",
            "Passcode",
            "Device Passcode",
            "Recovery Key",
            "License Key",
            "Encryption Key",
        ] {
            assert!(sensitive_key(key), "{key}");
        }
        for key in ["Vendor ID", "Product ID", "Manufacturer", "Model Name"] {
            assert!(!sensitive_key(key), "{key}");
        }
        let text = "USB:\n\n    Keyboard:\n\n      Wi-Fi MAC: aa:bb:cc:dd:ee:ff\n      Unique Device Identifier: UDIDSECRET\n      PIN Code: 123456\n      Recovery Key: RECOVERYSECRET\n      Serial Number: SECRET123\n      Note SECRET123: hello\n      SECRET123: hello\n      Manufacturer: Good\n";
        let devs = parse_system_profiler(text);
        let kb = &devs[0];
        for key in [
            "Wi-Fi MAC",
            "Unique Device Identifier",
            "PIN Code",
            "Recovery Key",
            "Serial Number",
        ] {
            assert_eq!(kb.property(key), Some("[redacted]"), "{key}");
        }
        assert!(
            !format!("{devs:?}").contains("SECRET123")
                && !format!("{devs:?}").contains("UDIDSECRET")
                && !format!("{devs:?}").contains("RECOVERYSECRET")
                && !format!("{devs:?}").contains("aa:bb"),
            "{devs:?}"
        );
        assert_eq!(kb.manufacturer.as_deref(), Some("Good"));
    }

    #[test]
    fn empty_known_property_mints_no_device_and_bom() {
        // Nested empty-value known property: no "Manufacturer"
        // device, its subtree does not poison the parent.
        let text = "USB:\n\n    Keyboard:\n\n      Manufacturer: Good\n      Manufacturer:\n\n        Manufacturer: Evil\n";
        let devs = parse_system_profiler(text);
        assert_eq!(devs.len(), 1, "{devs:?}");
        assert_eq!(devs[0].manufacturer.as_deref(), Some("Good"));
        // Sibling-shaped empty property, then a valid sibling.
        let text = "USB:\n\n    Manufacturer:\n\n      Manufacturer: Evil\n\n    Mouse:\n\n      Manufacturer: Also Good\n";
        let devs = parse_system_profiler(text);
        assert_eq!(devs.len(), 1, "{devs:?}");
        assert_eq!(devs[0].name, "Mouse");
        assert_eq!(devs[0].manufacturer.as_deref(), Some("Also Good"));
        // Leading BOM stripped: parses normally.
        let text = "\u{feff}USB:\n\n    Keyboard:\n\n      Manufacturer: Good\n";
        let devs = parse_system_profiler(text);
        assert_eq!(devs.len(), 1, "{devs:?}");
        assert_eq!(devs[0].status, Status::Working);
        // Non-leading BOM flags truncated/Unknown.
        let text = "USB:\n\n    Keyboard:\n\n      \u{feff}Connected: No\n";
        assert_eq!(parse_system_profiler(text)[0].status, Status::Unknown);
        let text = "USB:\n\n    Keyboard:\n\n\u{feff}Network:\n\n    NIC:\n";
        let devs = parse_system_profiler(text);
        assert!(devs.iter().all(|d| d.status == Status::Unknown), "{devs:?}");
    }
}
